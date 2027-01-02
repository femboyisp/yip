//! Epoch rekey: scheduling, initiator/responder rekey Init/Resp cores, rekey egress.
use super::*;

impl PeerManager {
    /// How many shards peer `idx` sends from, as its current epoch knows:
    /// the replay windows of the epoch a rekey builds are sized for it.
    fn peer_shard_count(&self, idx: usize) -> Option<u8> {
        match &self.peers[idx].state {
            PeerSessionState::Established(epochs) => epochs.peer_shard_count(),
            _ => None,
        }
    }

    /// The smaller static key initiates. `admit_member` refuses a peer whose
    /// key equals `local_pub`, so `<` and `<=` decide the same.
    fn smaller_key_initiates(local: [u8; 32], peer: [u8; 32]) -> bool {
        local < peer
    }

    /// The larger static key yields a simultaneous rekey. Equality cannot
    /// occur (see `smaller_key_initiates`), so `>` and `>=` decide the same.
    fn larger_key_yields(local: [u8; 32], peer: [u8; 32]) -> bool {
        local > peer
    }

    /// Emit one rekey-related datagram into `self.egress`: relay-wrapped when
    /// `via_relay` (a `relay_wrap` `None` is a clean skip — the rekey just
    /// retries), else pushed AS-IS. Used by the rekey cores so the
    /// Direct/Relay split lives in exactly one place.
    ///
    /// Takes the full `EgressDatagram` (not bare bytes) so the Direct path
    /// preserves whatever `fate`/`dst` the caller built — `fate: 0` for
    /// handshake emits (a Resp/cached-resp has no FEC object), but the REAL
    /// per-FEC-object `fate` for `rekey_resp_core`'s prime-emit (#91 Task 1
    /// review, Important). The relay path only ever needs `.bytes` (the
    /// inner `fate` rides inside the `RelaySend` payload; the outer
    /// `RelaySend`'s own fate is `relay_wrap`'s, moot for the inner one).
    pub(super) fn push_rekey_egress(&mut self, idx: usize, dg: EgressDatagram, via_relay: bool) {
        self.egress_peer = Some(idx);
        if via_relay {
            if let Some(mut d) = self.relay_wrap(idx, dg.bytes) {
                d.df_clear = dg.df_clear;
                self.egress.push(d);
            }
        } else {
            self.egress.push(dg);
        }
    }

    /// Scheduled and on-demand rekeys share the relay retry allowance.
    /// Check before constructing an Init and count only complete flights.
    /// A deferred attempt has no in-flight state or running timers.
    fn start_rekey_flight(
        &mut self,
        idx: usize,
        target: SocketAddr,
        relay: bool,
        now_ms: u64,
    ) -> Result<Option<crate::epoch::RekeyInFlight>, String> {
        if relay && !self.has_server_budget(idx, now_ms, true, 2) {
            return Ok(None);
        }
        let pubkey = self.peers[idx].pubkey;
        let cert = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        let kem = self.peers[idx].kem;
        let payload = crate::handshake::member_payload(
            kem,
            &cert,
            None,
            self.peers[idx].admitted_cert_not_after.is_some(),
        )
        .map_err(|e| format!("failed to frame rekey handshake: {e}"))?;
        if relay {
            let limit = handshake_frag_len_for_path(self.max_egress_len, true);
            let len = rekey_init_wire_len(kem, payload.len());
            let packets = handshake_packet_count(len, limit)
                .ok_or_else(|| "rekey Init exceeds relay transport limit".to_owned())?;
            if !self.has_server_budget(idx, now_ms, true, packets) {
                return Ok(None);
            }
        }
        let remote_pq_ek = self.peers[idx]
            .pq_public_key
            .as_deref()
            .or_else(|| self.membership.as_ref().and_then(|m| m.pq_key_for(&pubkey)));
        #[cfg(test)]
        let test_ek_holder;
        #[cfg(test)]
        let remote_pq_ek = if remote_pq_ek.is_none() {
            if let Some(&(privkey, _)) = testutil::peer_test_key_registry()
                .lock()
                .unwrap()
                .get(&pubkey)
            {
                let (ek, _) = yip_crypto::derive_pq_keypair(&privkey, kem);
                test_ek_holder = Some(ek.as_bytes().to_vec());
                test_ek_holder.as_deref()
            } else if let Some(privkey) = yip_crypto::lookup_test_peer_key(&pubkey) {
                let (ek, _) = yip_crypto::derive_pq_keypair(&privkey, kem);
                test_ek_holder = Some(ek.as_bytes().to_vec());
                test_ek_holder.as_deref()
            } else {
                let (ek, _dk) = yip_crypto::derive_pq_keypair(&pubkey, kem);
                yip_crypto::register_test_peer_key(pubkey, pubkey);
                test_ek_holder = Some(ek.as_bytes().to_vec());
                test_ek_holder.as_deref()
            }
        } else {
            remote_pq_ek
        };
        let (hs, init_pkt) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &self.local_priv,
            &pubkey,
            &payload,
            kem,
            remote_pq_ek,
        )
        .map_err(|e| format!("failed to start rekey handshake: {e}"))?;
        if !self.queue_rekey_flight(idx, target, relay, &init_pkt, now_ms) {
            return Ok(None);
        }
        let retry_ms = if self.obf_key.is_some() {
            jitter_ms(HANDSHAKE_RETRY_MS)
        } else {
            HANDSHAKE_RETRY_MS
        };
        Ok(Some(crate::epoch::RekeyInFlight {
            hs,
            init_pkt,
            started_ms: now_ms,
            last_sent_ms: now_ms,
            sent_us: (self.ping_clock)(),
            retry_ms,
            target,
            via_relay: relay,
        }))
    }

    /// Enqueue the whole Init or leave the queue and budget unchanged.
    fn queue_rekey_flight(
        &mut self,
        idx: usize,
        target: SocketAddr,
        relay: bool,
        init_pkt: &[u8],
        now_ms: u64,
    ) -> bool {
        let limit = handshake_frag_len_for_path(self.max_egress_len, relay);
        let Some(count) = handshake_packet_count(init_pkt.len(), limit) else {
            return false;
        };
        if relay && !self.has_server_budget(idx, now_ms, true, count) {
            return false;
        }
        let start = self.tick_egress.len();
        for bytes in handshake_packets(init_pkt, limit) {
            if relay {
                let Some(dg) = self.relay_wrap(idx, bytes) else {
                    self.tick_egress.truncate(start);
                    return false;
                };
                self.tick_egress.push(dg);
            } else {
                self.tick_egress.push(EgressDatagram {
                    fate: 0,
                    dst: target,
                    bytes,
                    df_clear: true,
                });
            }
        }
        if relay {
            self.charge_server_budget(true, count);
        }
        true
    }

    /// Mid-session rekey scheduler (9a Task 3, relay-completed in #91 Task
    /// 3), driven once per tick for an `Established` peer `idx` (`relay`
    /// mirrors `tick_dispatch`'s same-named local — whether `idx` is
    /// relay-reached). Starts a fresh initiator rekey handshake when due,
    /// retransmits one already in flight, or abandons it — entirely
    /// alongside `epochs.current`, which this function never touches: a
    /// failed/abandoned rekey is therefore a no-op on the live session
    /// (fail-closed). Any egress produced is pushed onto `self.tick_egress`.
    ///
    /// Mirrors `begin_handshake`'s initiator construction (same
    /// `cert_payload`, same relay/direct wrap, same `jitter_ms`-derived
    /// retry cadence as `HandshakingState`'s cold-start retransmit arm in
    /// `tick_dispatch`) so the rekey `Init` carries no new fingerprint
    /// distinguishing it from a cold-start one. Unlike `begin_handshake`, it
    /// does not transition `PeerSessionState` (the peer stays `Established`) and
    /// does not emit an obfuscation junk burst (Task 3 scope: scheduling
    /// only, not a new decoy shape).
    ///
    /// Relay-reached peers (`relay == true`) DO get scheduled here (#91 Task
    /// 3 removed the earlier gate, now that `rekey_resp_core`/the relay
    /// handshake handlers complete a relay rekey): the Init is emitted via
    /// `relay_wrap` (a `RelaySend` to the rendezvous server) instead of a raw
    /// datagram to a direct endpoint, and `RekeyInFlight.target` is set to
    /// `self.server_addr()` (nominal — `rekey_resp_core` uses `server_addr()`
    /// as a relay peer's `peer_addr` too). Defer a whole flight if the relay
    /// cannot carry it. The next pass begins at the first deferred peer.
    pub(super) fn drive_rekey_schedule(
        &mut self,
        idx: usize,
        relay: bool,
        epochs: &mut crate::epoch::EpochSet,
        now_ms: u64,
        first_refused: &mut Option<usize>,
    ) {
        if self.num_shards > 1 && self.shard_id != 0 {
            return;
        }
        epochs.poll_desync_rekey(now_ms);
        if epochs.rekey.is_none() {
            // Glare tiebreak: reuse the EXACT static-key-order comparison
            // `handle_handshake_init`/`relayed_handshake_init` use to decide
            // who adopts the responder role on a simultaneous cold-start
            // handshake (the smaller public key is the designated
            // initiator). The same side is the designated rekey initiator;
            // the other side only rekeys via `needs_rekey`'s loser-fallback
            // (2x the interval) if the winner never does.
            let is_glare_winner =
                Self::smaller_key_initiates(self.local_pub, self.peers[idx].pubkey);
            if !epochs.needs_rekey(now_ms, is_glare_winner, self.rekey_interval_ms) {
                return;
            }
            // Direct: target this peer's known endpoint (no known endpoint
            // this tick — shouldn't normally happen for a non-relay
            // Established peer — skips: no egress, no state change, retried
            // next tick). Relay: nominal target is the rendezvous server
            // (`rekey_resp_core` uses `server_addr()` as a relay peer's
            // `peer_addr` too), and there is no endpoint to be missing.
            let target = if relay {
                self.server_addr()
            } else {
                match self.peers[idx].endpoint {
                    Some(ep) => ep,
                    None => return,
                }
            };
            match self.start_rekey_flight(idx, target, relay, now_ms) {
                Ok(Some(flight)) => {
                    epochs.rekey = Some(flight);
                    epochs.force_rekey = false;
                }
                Ok(None) => {
                    first_refused.get_or_insert(idx);
                }
                Err(e) => eprintln!("peer_manager: {e}"),
            }
            return;
        }

        // A rekey is already in flight: retransmit (same cadence as
        // `HandshakingState`'s cold-start arm) or abandon it once
        // `HANDSHAKE_TOTAL_MS` elapses. `current` is never touched by either
        // path — abandoning just clears `epochs.rekey`, leaving the live
        // session exactly as it was; `needs_rekey` tries again next interval.
        let Some(rekey) = epochs.rekey.as_mut() else {
            return;
        };
        if now_ms.saturating_sub(rekey.started_ms) >= HANDSHAKE_TOTAL_MS {
            epochs.rekey = None;
            return;
        }
        if now_ms.saturating_sub(rekey.last_sent_ms) < rekey.retry_ms {
            return;
        }
        // Refuse before a costly refresh if the current Init cannot fit.
        // A refresh can change its size, so queue_rekey_flight checks again.
        if rekey.via_relay {
            let limit = handshake_frag_len_for_path(self.max_egress_len, true);
            let Some(count) = handshake_packet_count(rekey.init_pkt.len(), limit) else {
                return;
            };
            if !self.has_server_budget(idx, now_ms, true, count) {
                first_refused.get_or_insert(idx);
                return;
            }
        }
        self.refresh_init_if_due(&mut rekey.hs, &mut rekey.init_pkt, rekey.started_ms, now_ms);
        if !self.queue_rekey_flight(idx, rekey.target, rekey.via_relay, &rekey.init_pkt, now_ms) {
            if rekey.via_relay {
                first_refused.get_or_insert(idx);
            }
            return;
        }
        rekey.last_sent_ms = now_ms;
        let packets = rekey.via_relay.then(|| {
            let limit = handshake_frag_len_for_path(self.max_egress_len, true);
            handshake_packet_count(rekey.init_pkt.len(), limit)
        });
        let base_retry_ms = rekey_retry_base_ms(rekey.hs.init_refreshes(), packets.flatten());
        rekey.retry_ms = if self.obf_key.is_some() {
            jitter_ms(base_retry_ms)
        } else {
            base_retry_ms
        };
    }

    /// Start a direct-path upgrade rekey for a relayed `Established` peer
    /// toward `target` (never touching `current`, so the live relayed session
    /// continues uninterrupted if the direct probe gets no answer). Returns the
    /// initial direct `HandshakeInit` datagrams for the caller to emit.
    pub(super) fn start_direct_upgrade_rekey(
        &mut self,
        idx: usize,
        target: SocketAddr,
        now_ms: u64,
    ) -> Vec<EgressDatagram> {
        if (self.num_shards > 1 && self.shard_id != 0) || self.relay_only || !self.peers[idx].relay
        {
            return Vec::new();
        }
        let has_rekey = matches!(
            &self.peers[idx].state,
            PeerSessionState::Established(epochs) if epochs.rekey.is_some()
        );
        if has_rekey || !matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
            return Vec::new();
        }
        let pubkey = self.peers[idx].pubkey;
        let cert = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        let kem = self.peers[idx].kem;
        let remote_pq_ek = self.peers[idx]
            .pq_public_key
            .as_deref()
            .or_else(|| self.membership.as_ref().and_then(|m| m.pq_key_for(&pubkey)));
        #[cfg(test)]
        let test_ek_holder;
        #[cfg(test)]
        let remote_pq_ek = if remote_pq_ek.is_none() {
            if let Some(&(privkey, _)) = testutil::peer_test_key_registry()
                .lock()
                .unwrap()
                .get(&pubkey)
            {
                let (ek, _) = yip_crypto::derive_pq_keypair(&privkey, kem);
                test_ek_holder = Some(ek.as_bytes().to_vec());
                test_ek_holder.as_deref()
            } else if let Some(privkey) = yip_crypto::lookup_test_peer_key(&pubkey) {
                let (ek, _) = yip_crypto::derive_pq_keypair(&privkey, kem);
                test_ek_holder = Some(ek.as_bytes().to_vec());
                test_ek_holder.as_deref()
            } else {
                let (ek, _dk) = yip_crypto::derive_pq_keypair(&pubkey, kem);
                yip_crypto::register_test_peer_key(pubkey, pubkey);
                test_ek_holder = Some(ek.as_bytes().to_vec());
                test_ek_holder.as_deref()
            }
        } else {
            remote_pq_ek
        };
        let (hs, init_pkt) = match HandshakeState::start_member_initiator(
            &self.local_priv,
            &pubkey,
            &cert,
            kem,
            remote_pq_ek,
            self.peers[idx].admitted_cert_not_after.is_some(),
        ) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("peer_manager: failed to start direct upgrade rekey: {e}");
                return Vec::new();
            }
        };
        let retry_ms = if self.obf_key.is_some() {
            jitter_ms(HANDSHAKE_RETRY_MS)
        } else {
            HANDSHAKE_RETRY_MS
        };
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            return Vec::new();
        };
        epochs.rekey = Some(crate::epoch::RekeyInFlight {
            hs,
            init_pkt: init_pkt.clone(),
            started_ms: now_ms,
            last_sent_ms: now_ms,
            sent_us: (self.ping_clock)(),
            retry_ms,
            target,
            via_relay: false,
        });
        let frag_len = handshake_frag_len_for_path(self.max_egress_len, false);
        handshake_packets(&init_pkt, frag_len)
            .into_iter()
            .map(|p| EgressDatagram {
                fate: 0,
                dst: target,
                bytes: p,
                df_clear: true,
            })
            .collect()
    }

    /// Trigger immediate on-demand session rekeying for a peer without traffic interruption (#185).
    pub fn trigger_rekey(&mut self, target: &str, now_ms: u64) -> Result<String, String> {
        let idx = self
            .peer_index_for_command(target)?
            .ok_or_else(|| format!("peer '{target}' not found in mesh routing table"))?;

        let relay = self.peers[idx].relay;
        let pubkey = self.peers[idx].pubkey;
        let endpoint = self.peers[idx].endpoint;
        let peer_hex: String = pubkey.iter().map(|b| format!("{b:02x}")).collect();

        match &self.peers[idx].state {
            PeerSessionState::Established(epochs) => {
                if epochs.rekey.is_some() {
                    return Err(format!("rekey already in progress for peer {peer_hex}"));
                }
            }
            PeerSessionState::Handshaking(_) => {
                return Err(format!(
                    "cannot rekey peer {peer_hex}: initial handshake is in progress"
                ))
            }
            PeerSessionState::Idle => {
                return Err(format!(
                    "cannot rekey peer {peer_hex}: session is not established (state: Idle)"
                ))
            }
        }

        let target_ep = if relay {
            self.server_addr()
        } else {
            match endpoint {
                Some(ep) => ep,
                None => {
                    return Err(format!(
                        "cannot rekey peer {peer_hex}: direct endpoint is unknown"
                    ))
                }
            }
        };

        let flight = self
            .start_rekey_flight(idx, target_ep, relay, now_ms)?
            .ok_or_else(|| {
                format!("cannot send a complete rekey for peer {peer_hex} now, retry later")
            })?;
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            unreachable!()
        };
        epochs.rekey = Some(flight);
        epochs.force_rekey = false;
        let epoch_num = epochs.epoch();

        Ok(format!(
            "rekey initiated for peer {peer_hex} (epoch {epoch_num})"
        ))
    }

    /// Rekey (9a Task 4) counterpart of the `Established(_)` arm in
    /// `handle_handshake_init`: `established`/`resp_pkt` were already built
    /// by the SAME `start_responder` call (and this peer already passed
    /// admission — it was found by static-key match, not by cert) at the
    /// top of `handle_handshake_init`, so there is no re-verification to do
    /// here. `init_eph` is that Init's Noise ephemeral
    /// (`handshake::init_ephemeral`) — the per-round identity used below to
    /// tell a RETRANSMIT of an already-answered round from a genuinely new
    /// one.
    ///
    /// In order:
    ///
    /// 1. `init_eph` matches `cached_resp_init_eph` (Important-2, 9a final
    ///    review): this Init is a retransmit of the ORIGINAL cold-start (or
    ///    relayed) Init that established the *current* session — possible
    ///    even past `interval/2` since `HANDSHAKE_TOTAL_MS` (90s) exceeds it
    ///    (60s). Resend `cached_resp` verbatim; never build a rekey `next`
    ///    off it.
    /// 2. `init_eph` matches the ephemeral behind the currently-held `next`
    ///    (the Critical fix, 9a final review): this Init is a retransmit of
    ///    a rekey round already answered — e.g. the initiator retransmitted
    ///    before seeing our first `[HandshakeResp]` (RTT > retry_ms), or a
    ///    `[HandshakeResp]` was reordered/duplicated in flight. Resend that
    ///    round's cached resp verbatim and do NOT mint a second session:
    ///    minting a fresh one here would discard the `next` the initiator is
    ///    about to promote to, stranding the two sides on different epochs
    ///    (initiator locks onto the FIRST `[HandshakeResp]` it reads and
    ///    never revisits later ones) and black-holing the tunnel.
    /// 3. `!self.accept_fresh_init(idx, &init_ts)` (#34): `init_ts` is not
    ///    strictly newer than the greatest label we have accepted from this
    ///    peer in a session-building Init — a stale/replayed Init, or a
    ///    backwards-clock peer. Direct: answered with a cookie (#566), which
    ///    lets a backwards-clock peer through on its retry; relayed: SILENT
    ///    DROP (`DispatchOut::None`). Unlike the
    ///    retired age gate, this does NOT fall back to resending
    ///    `cached_resp` — a stale-ts Init is either an attacker replay or a
    ///    clock regression, and either way it gets no reply. Case 1 above
    ///    (`cached_resp_init_eph` match) already answers the legitimate "same
    ///    round, arrived again" case — with the SAME ts as when it was first
    ///    accepted — before this point is ever reached, so this only fires
    ///    for a genuinely DIFFERENT (new-ephemeral) Init whose ts fails to
    ///    advance. This keeps
    ///    `duplicate_init_after_established_does_not_tear_down_session`
    ///    green via case 1's dedup, not this gate.
    /// 4. Otherwise: a genuinely NEW, fresh-ts rekey round. Install
    ///    `established` as the responder's unconfirmed `next` epoch, keyed by
    ///    `init_eph` (`EpochSet::install_next`) — `current` is untouched, so
    ///    this side keeps SENDING on the old epoch. Record
    ///    `last_accepted_init_ts = init_ts` (#34) so a later replay of this
    ///    same round's ts can never be re-accepted. The responder's own
    ///    switch happens later, automatically, inside `EpochSet::inbound_open`
    ///    (Task 1) on the first inbound frame that authenticates under `next`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the handshake-derived values of one rekey Init, plus the time it arrived"
    )]
    pub(super) fn handle_rekey_init(
        &mut self,
        idx: usize,
        src: SocketAddr,
        established: Established,
        resp_pkt: Vec<u8>,
        init_ts: [u8; 12],
        init_eph: [u8; 32],
        cookie_issued: Option<u64>,
        init_len: usize,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        self.rekey_init_core(
            idx,
            established,
            resp_pkt,
            init_eph,
            init_ts,
            cookie_issued,
            init_len,
            src,
            false,
            now_ms,
        )
    }

    /// Whether a fresh mid-session rekey Init from peer `idx` at `now_ms` is
    /// still within the per-peer rekey cooldown window.
    pub(super) fn rekey_init_rate_limited(&self, idx: usize, now_ms: u64) -> bool {
        let min_rekey_gap = MIN_PEER_REKEY_INTERVAL_MS.min(self.rekey_interval_ms / 2);
        self.peers[idx]
            .last_rekey_init_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < min_rekey_gap)
    }

    /// Whether a repeat of an answered Init of peer `idx` may be answered at
    /// `src` though the first copy came from elsewhere: `src` is where the
    /// peer is or is seen (the first copy may have been somebody else's), or
    /// this is a later version of the Init (#568), which nobody can have
    /// recorded before. Anywhere else, a recorded Init draws nothing.
    fn repeat_is_trusted(&self, idx: usize, src: SocketAddr, ts: &[u8; 12]) -> bool {
        let canon = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
        self.peers[idx].endpoint.map(canon) == Some(src)
            || self.nat_src_plausible(idx, src)
            || self.init_is_newer(idx, ts)
    }

    /// Shared core for [`handle_rekey_init`] (`via_relay = false`) and its
    /// relay-path counterpart (#91 Task 2, `via_relay = true`). See
    /// `handle_rekey_init`'s doc comment above for the four-way dedup/gate
    /// logic (UNCHANGED here — only `peer_addr` and the emit are
    /// parameterized by `via_relay`, via [`push_rekey_egress`]).
    ///
    /// `direct_src` is the direct-path peer address (`Direct`/`Punched`
    /// `src`); for the relay path it is unused for addressing (the emit goes
    /// through `relay_wrap` instead) but is still threaded through so the
    /// two paths share one signature.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the pre-existing handle_rekey_init parameter set plus via_relay; the params are all distinct handshake-derived values"
    )]
    pub(super) fn rekey_init_core(
        &mut self,
        idx: usize,
        established: Established,
        resp_pkt: Vec<u8>,
        init_eph: [u8; 32],
        init_ts: [u8; 12],
        cookie_issued: Option<u64>,
        init_len: usize,
        direct_src: SocketAddr,
        via_relay: bool,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        let canon_src = SocketAddr::new(direct_src.ip().to_canonical(), direct_src.port());
        let reply_dst = if via_relay {
            self.server_addr()
        } else {
            direct_src
        };

        if self.peers[idx].cached_resp_init_eph == Some(init_eph) {
            if self.peers[idx]
                .cached_resp
                .as_ref()
                .is_some_and(|resp| !self.handshake_reply_fits(resp.len(), init_len, via_relay))
            {
                return DispatchOut::None;
            }
            let trusted = self.repeat_is_trusted(idx, canon_src, &init_ts);
            self.note_repeated_init(idx, init_ts, cookie_issued, now_ms);
            let peer = &mut self.peers[idx];
            if peer
                .cached_resp_at_ms
                .is_some_and(|at| now_ms.saturating_sub(at) > HANDSHAKE_TOTAL_MS)
            {
                peer.clear_cached_resp();
                return DispatchOut::None;
            }
            if !via_relay && !trusted && peer.cached_resp_src != Some(canon_src) {
                return DispatchOut::None;
            }
            return match self.peers[idx].cached_resp.clone() {
                Some(resp) => {
                    self.egress.clear();
                    self.emit_handshake_reply(idx, reply_dst, &resp, via_relay);
                    if self.egress.is_empty() {
                        DispatchOut::None
                    } else {
                        DispatchOut::Udp(&self.egress)
                    }
                }
                None => DispatchOut::None,
            };
        }

        let PeerSessionState::Established(epochs) = &self.peers[idx].state else {
            unreachable!("rekey_init_core is only called for an Established peer")
        };

        if let Some(cached) = epochs.next_cached_resp_for(&init_eph) {
            if !self.handshake_reply_fits(cached.len(), init_len, via_relay) {
                return DispatchOut::None;
            }
            let trusted = self.repeat_is_trusted(idx, canon_src, &init_ts);
            self.note_repeated_init(idx, init_ts, cookie_issued, now_ms);
            let from = (!via_relay).then_some(canon_src);
            let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                unreachable!("rekey_init_core is only called for an Established peer")
            };
            let Some(cached) = epochs.answer_init_again(&init_eph, from, trusted, now_ms) else {
                return DispatchOut::None;
            };
            self.egress.clear();
            self.emit_handshake_reply(idx, reply_dst, &cached, via_relay);
            return if self.egress.is_empty() {
                DispatchOut::None
            } else {
                DispatchOut::Udp(&self.egress)
            };
        }

        // #34: `init_ts` must be strictly newer than the greatest label we
        // have ever accepted from this peer, else this is a stale/replayed
        // Init (or a backwards-clock peer) — silently dropped, no reply. See
        // `handle_rekey_init`'s doc comment (case 3) for why this is a
        // silent drop rather than the retired age gate's cached-resp
        // fallback.
        //
        // #566: on the direct path the miss may be answered with a cookie
        // instead (`cookie_on_stale`), which a valid one echoed inside msg1 then stands in for
        // (see `init_ts_gate`): a peer whose clock went back can rekey. A
        // relayed Init's source is the relay, which a cookie cannot vouch
        // for, so it stays a silent drop.
        let verdict = self.init_ts_gate(idx, &init_ts, cookie_issued);
        if verdict == super::handshake::InitTs::Miss {
            if via_relay {
                return DispatchOut::None;
            }
            return self.answer_stale_init(direct_src, &init_eph, init_len, now_ms);
        }
        if self.rekey_init_rate_limited(idx, now_ms) {
            return DispatchOut::None;
        }

        // NOTE: `session_obf_key` (the outer anti-DPI wrap key, keyed off
        // `hp_key`) is intentionally left untouched here — see the doc
        // comment on `handle_rekey_resp`.
        let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
        // The reply goes where the Init came from, but the session does not: a
        // copy of the Init may have arrived first, from elsewhere. The peer has
        // to answer there first (see `roam`).
        let session_addr = match self.peers[idx].endpoint {
            Some(ep) if !via_relay && !self.peers[idx].relay => ep,
            _ => reply_dst,
        };
        let dp = self.new_dataplane(
            established,
            conn_tag,
            session_addr,
            self.peer_shard_count(idx),
        );
        let peer_goes_first = Self::larger_key_yields(self.local_pub, self.peers[idx].pubkey);
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            unreachable!("state cannot change between the two borrows above")
        };
        epochs.install_next(
            dp,
            init_eph,
            resp_pkt.clone(),
            (!via_relay).then_some(canon_src),
            now_ms,
        );
        // Both sides may rekey at once (#618). If both handshakes completed, each
        // side would move the other off the epoch it had just moved to. So only
        // the one of the designated initiator (the smaller key) goes on, and
        // the answer to ours finds nothing in flight.
        if peer_goes_first {
            epochs.rekey = None;
        }
        // One shard: `record_next_epoch` returns before it shares anything.
        self.record_next_epoch(idx);
        // #34: record the accepted label so a replay of this same round (or
        // anything older) can never be re-accepted.
        self.record_accepted_init(idx, init_ts, verdict, now_ms);
        self.peers[idx].last_rekey_init_ms = Some(now_ms);
        if !via_relay {
            self.heard_from(idx, direct_src, None, now_ms);
        }

        self.egress.clear();
        self.emit_handshake_reply(idx, reply_dst, &resp_pkt, via_relay);
        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::Udp(&self.egress)
        }
    }

    /// Complete an in-flight rekey handshake for an `Established` peer `idx`
    /// (initiator side of the WireGuard-style confirmed switch, 9a Task 4)
    /// on receipt of the matching `[HandshakeResp]`.
    ///
    /// A `[HandshakeResp]` that does not open (made up, or a late one of an
    /// earlier attempt) is ignored: UDP has no source authentication, so the
    /// rekey stays in flight for the peer's own reply until its time is up.
    /// One that opens takes the `RekeyInFlight` out of `epochs.rekey`, so
    /// every early return after that is a fail-closed no-op: `current` is
    /// untouched and `drive_rekey_schedule`'s `needs_rekey` tries again at
    /// the next interval.
    ///
    /// On success: builds the new epoch's `DataPlane` exactly like
    /// cold-start completion, promotes it via `EpochSet::promote_from_rekey`
    /// (switching `current` immediately — the initiator already knows the
    /// responder installed this epoch, since it just sent the `Resp`), and
    /// emits one outbound frame on the NEW epoch (draining `pending_tun`, or
    /// a bare empty-payload frame if none is queued) so the responder
    /// observes a `next`-epoch datagram and confirms its own switch inside
    /// `EpochSet::inbound_open` (Task 1).
    ///
    /// Per-epoch obfuscation key rotation (#105):
    /// The outer anti-DPI obfuscation key is derived per epoch from `hp_key`
    /// and stored inside each `DataPlane`. When `promote_from_rekey` advances
    /// the initiator's current epoch, `epochs.current_obf_key()` updates to
    /// the new epoch key, and `self.peers[idx].session_obf_key` is synchronized.
    /// The responder trials all candidate epoch keys (`current`, `next`,
    /// `previous`) via `EpochSet::candidate_obf_keys()`, guaranteeing seamless
    /// deobfuscation during the confirmed switch window before its own
    /// `EpochSet::inbound_open` promotes to `current`.
    pub(super) fn handle_rekey_resp(
        &mut self,
        idx: usize,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        self.rekey_resp_core(idx, dg, now_ms, false)
    }

    /// Shared core for [`handle_rekey_resp`] (`via_relay = false`) and its
    /// relay-path counterpart (#91 Task 2, `via_relay = true`). See
    /// `handle_rekey_resp`'s doc comment above for the full behavior
    /// (UNCHANGED here — only `peer_addr` and the prime-emit are
    /// parameterized by `via_relay`, via [`push_rekey_egress`]).
    pub(super) fn rekey_resp_core(
        &mut self,
        idx: usize,
        dg: &[u8],
        now_ms: u64,
        via_relay: bool,
    ) -> DispatchOut<'_> {
        let (rk, responder_payload) = {
            let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                unreachable!("rekey_resp_core is only called for an Established peer")
            };
            let Some(mut rk) = epochs.rekey.take() else {
                return DispatchOut::None;
            };
            match rk.hs.read_reply(dg, now_ms) {
                Ok(payload) => (rk, payload),
                Err(e) => {
                    if rk.hs.first_refusal() {
                        eprintln!("peer_manager: ignored a rekey reply that does not open: {e}");
                    }
                    epochs.rekey = Some(rk);
                    return DispatchOut::None;
                }
            }
        };
        let peer_addr = if via_relay {
            self.server_addr()
        } else {
            rk.target
        };

        let first_init = rk.hs.cookie_rebuilds() == 0;
        let established = match rk.hs.establish() {
            Ok(established) => established,
            Err(e) => {
                eprintln!("peer_manager: rekey failed: {e}");
                return DispatchOut::None;
            }
        };
        let (responder_payload, observed) =
            crate::handshake::parse_resp_payload(&responder_payload);
        if !self.is_root(self.peers[idx].pubkey)
            && !self.responder_cert_ok(responder_payload, self.peers[idx].pubkey)
        {
            eprintln!("peer_manager: rekey responder cert rejected");
            return DispatchOut::None;
        }
        if let Some(cert) = Cert::decode(responder_payload) {
            self.peers[idx].admitted_cert_not_after = Some(cert.not_after);
            self.install_cert_routes(self.peers[idx].pubkey, &cert);
        }
        // A direct rekey refreshes the peer's report of our address (#527);
        // through a relay, what a responder reports is not where we are.
        if !via_relay {
            self.learn_reflexive(idx, observed, now_ms);
        }
        // Only a rekey Init sent once, and not rebuilt for a cookie, times
        // a round trip (#558); otherwise the RTT measured before stays.
        if first_init && rk.last_sent_ms == rk.started_ms {
            self.record_rtt(idx, Some((self.ping_clock)().saturating_sub(rk.sent_us)));
        }

        let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
        let mut dp =
            self.new_dataplane(established, conn_tag, peer_addr, self.peer_shard_count(idx));

        // Prime the new epoch (BEFORE `dp` moves into `promote_from_rekey`
        // below), emitting via the helper. Clone the FULL `EgressDatagram`s
        // (not just `.bytes`) so the Direct path preserves the real
        // per-FEC-object `fate` `dp.on_tun_packet` assigns (byte-identical to
        // the pre-refactor `.cloned()`) — `push_rekey_egress` relay-wraps
        // `.bytes` alone for the relay path, so cloning the full datagram
        // here costs nothing there.
        let pending = std::mem::take(&mut self.peers[idx].pending_tun);
        self.egress.clear();
        let primed: Vec<EgressDatagram> = if pending.is_empty() {
            dp.on_tun_packet(&[], now_ms).to_vec()
        } else {
            pending
                .iter()
                .flat_map(|inner| {
                    self.peers[idx].tx_bytes += inner.len() as u64;
                    self.peers[idx].tx_packets += 1;
                    self.metrics.record_tx(inner.len() as u64, 1);
                    let out = dp.on_tun_packet(inner, now_ms);
                    self.metrics.record_fec_tx(out.len() as u64);
                    out.to_vec()
                })
                .collect()
        };
        for dg in primed {
            self.push_rekey_egress(idx, dg, via_relay);
        }

        let (old_tag, new_epoch, obf_key) = {
            let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                unreachable!("state cannot change between the borrows above")
            };
            let old_tag = epochs.current().conn_tag();
            epochs.promote_from_rekey(dp, now_ms);
            (old_tag, epochs.epoch(), epochs.current_obf_key())
        };
        self.peers[idx].clear_cached_resp();
        self.peers[idx].session_obf_key = obf_key;
        self.by_tag.remove(&old_tag);
        self.by_tag.insert(conn_tag, idx);
        if !via_relay && self.peers[idx].relay {
            let pk = self.peers[idx].pubkey;
            self.peers[idx].relay = false;
            self.set_endpoint(idx, Some(peer_addr));
            self.peers[idx].path.reset(now_ms);
            self.peers[idx]
                .path
                .committed(crate::path::PathKind::Punched);
            self.peers[idx].path_kind = Some(crate::path::PathKind::Punched);
            self.peers[idx].relay_track.via = None;
            self.nat_clear_direct_upgrade_pending(&pk);
            self.rerun_relay_pass();
            self.peer_stats_dirty = true;
            eprintln!("yipd: a peer on the relay answered on the direct path: moved to it");
        }
        self.record_new_epoch(idx);
        // #568: this node completed a handshake: a dropped one is done with.
        let pk = self.peers[idx].pubkey;
        self.nat_forget_retired(&pk);
        self.note_rekey();
        self.metrics.set_current_epoch(new_epoch);

        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::Udp(&self.egress)
        }
    }
}

/// Wire length of a v3 rekey Init datagram before fragmentation.
fn rekey_init_wire_len(kem: yip_crypto::PqKemAlgorithm, payload_len: usize) -> usize {
    1 + kem.flight_1_base_len() + payload_len + yip_wire::cookie::MAC1_LEN
}

/// Base retransmit interval for an in-flight rekey Init. A relayed Init that
/// was refreshed (it grew to fund a member reply) and now needs more than two
/// relay datagrams is retried every other second.
fn rekey_retry_base_ms(refreshes: usize, relay_packets: Option<u32>) -> u64 {
    if refreshes > 0 && relay_packets.is_some_and(|n| n > 2) {
        2 * HANDSHAKE_RETRY_MS
    } else {
        HANDSHAKE_RETRY_MS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::testutil::*;
    use yip_crypto::generate_keypair;

    #[test]
    fn tick_initiates_rekey_for_established_winner_once() {
        // local_pub = [1;32] < peer pubkey = [2;32]: local is the
        // glare-winner (the smaller static key), exactly the comparison
        // `handle_handshake_init`/`relayed_handshake_init` use to decide who
        // adopts the initiator role on a cold-start glare.
        let (mut pm, tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);

        // Past the interval (age 150 >= 100): tick emits a HandshakeInit and
        // schedules a rekey, WITHOUT touching the live `current` epoch.
        let out = pm.tick(150).map(<[EgressDatagram]>::to_vec);
        assert!(
            has_handshake_init(out.as_deref()),
            "winner past the interval must emit a rekey HandshakeInit"
        );
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag),
            "current epoch must be untouched by scheduling a rekey"
        );
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(
                epochs.rekey.is_some(),
                "EpochSet.rekey must be populated once a rekey is in flight"
            ),
            _ => panic!("peer must still be Established"),
        }

        // A second tick shortly after, before the rekey completes: one rekey
        // in flight already, so `needs_rekey` must suppress a second Init.
        let out2 = pm.tick(160).map(<[EgressDatagram]>::to_vec);
        assert!(
            !has_handshake_init(out2.as_deref()),
            "a rekey already in flight must not emit a second HandshakeInit"
        );
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag),
            "current epoch must remain untouched on the second tick too"
        );
    }

    /// A relay-reached `Established` peer (`relay == true`, mirroring how
    /// `relayed_handshake_init`/`relayed_handshake_resp` leave a peer) DOES
    /// have a mid-session rekey scheduled by `tick`/`drive_rekey_schedule`
    /// when it is the glare-winner and past `rekey_interval_ms` (#91 Task 3:
    /// rekey completion is now wired for the relay handshake handlers, so
    /// the gate that used to suppress relay scheduling is gone). The Init is
    /// relay-wrapped (`relay_wrap` → a `RelaySend` to the rendezvous server),
    /// not sent as a raw `[HandshakeInit]` to a direct endpoint. Contrast
    /// with `tick_initiates_rekey_for_established_winner_once`, whose
    /// otherwise-identical direct peer (`relay == false`) emits the Init
    /// un-wrapped.
    #[test]
    fn tick_schedules_rekey_for_relay_winner_via_relay_wrap() {
        let (mut pm, tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
        pm.peers[0].relay = true;
        // A relay-reached peer routes rekey Inits through `relay_wrap`, which
        // needs a configured `Rendezvous` to succeed. Wire up the same
        // `MockRdv` the rendezvous-wiring tests use.
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        pm.add_relay(
            mock_server().to_string(),
            Box::new(MockRdv {
                server: mock_server(),
                sent,
            }),
        );
        // Pre-mark registration done (and its self-lookup sent), so
        // `tick_dispatch`'s registration refresh (a `Register` datagram,
        // wire tag 0 — the same numeric value as `PacketType::HandshakeInit`)
        // does not fire within this test's horizon and confound the
        // `has_handshake_init`/`has_relayed_handshake_init` assertions below.
        pm.relays.registered(0, 150);
        let _ = pm.relays.due_self_lookups(150, 0);

        // Past the interval (age 150 >= 100): a relay peer now rekeys here,
        // just like a direct peer (see
        // `tick_initiates_rekey_for_established_winner_once`), but the Init
        // rides inside a relay-wrapped `RelaySend`, not a raw datagram.
        let out = pm.tick(150).map(<[EgressDatagram]>::to_vec);
        assert!(
            has_relayed_handshake_init(out.as_deref()),
            "a relay peer past the interval, as glare-winner, must emit a relay-wrapped rekey HandshakeInit"
        );
        assert!(
            !has_handshake_init(out.as_deref()),
            "the relay peer's rekey Init must never be sent as a raw (unwrapped) HandshakeInit"
        );
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(
                epochs.rekey.is_some(),
                "EpochSet.rekey must be populated once a relay rekey is in flight"
            ),
            _ => panic!("peer must still be Established"),
        }
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag),
            "current epoch must be untouched by scheduling a relay rekey"
        );
    }

    /// The epoch a rekey Init begins sends to the address the peer is known
    /// at, not to where the Init came from. A relayed peer has none.
    #[test]
    fn a_rekey_init_does_not_say_where_the_next_epoch_sends() {
        let src: SocketAddr = "198.51.100.7:40001".parse().unwrap();
        for (relayed_peer, via_relay) in [(false, false), (true, false), (false, true)] {
            let (mut pm, _, home) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
            let relay = MockRdv {
                server: mock_server(),
                sent: SentLog::default(),
            };
            pm.add_relay("r".into(), Box::new(relay));
            pm.peers[0].relay = relayed_peer;
            let ts = crate::handshake::now_tai64n();
            let init = fake_established();
            let _ = pm.rekey_init_core(0, init, vec![1], [9; 32], ts, None, 0, src, via_relay, 5);
            let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
                panic!("not established");
            };
            let want = match (relayed_peer, via_relay) {
                (false, false) => home,
                (_, true) => mock_server(),
                (true, false) => src,
            };
            assert_eq!(epochs.next_mut().unwrap().peer_addr(), want);
        }
    }

    #[test]
    fn tick_rekey_loser_waits_for_2x_interval() {
        // local_pub = [3;32] > peer pubkey = [2;32]: local is the
        // glare-LOSER, so it only rekeys via the fallback at 2x the interval.
        let (mut pm, tag, _ep) = pm_with_established_peer([3u8; 32], [2u8; 32], 100);

        // Past 1x the interval only: the loser must NOT rekey yet.
        let out = pm.tick(150).map(<[EgressDatagram]>::to_vec);
        assert!(
            !has_handshake_init(out.as_deref()),
            "a glare-loser must not rekey before 2x the interval"
        );
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => {
                assert!(epochs.rekey.is_none(), "no rekey should be scheduled yet")
            }
            _ => panic!("peer must still be Established"),
        }

        // Past 2x the interval: the loser-fallback fires.
        let out2 = pm.tick(250).map(<[EgressDatagram]>::to_vec);
        assert!(
            has_handshake_init(out2.as_deref()),
            "a glare-loser must rekey once past 2x the interval"
        );
        assert_eq!(established_tag(&pm, 0), Some(tag));
    }

    #[test]
    fn tick_rekey_retransmits_same_init_after_retry_ms() {
        let (mut pm, tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);

        let out = pm.tick(100).map(<[EgressDatagram]>::to_vec).unwrap();
        let first_init = init_to(&out, ep).expect("rekey Init on the triggering tick");

        // Before HANDSHAKE_RETRY_MS (obf off => exactly 1000ms) elapses: no
        // retransmit.
        let mid = pm.tick(100 + HANDSHAKE_RETRY_MS - 1).map(|s| s.to_vec());
        assert!(
            !has_handshake_init(mid.as_deref()),
            "must not retransmit before retry_ms elapses"
        );

        // At/after retry_ms: the SAME init_pkt is retransmitted (same
        // ephemeral, so a responder's cached reply — if any — stays valid).
        let out2 = pm
            .tick(100 + HANDSHAKE_RETRY_MS)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap();
        let retransmit = init_to(&out2, ep).expect("retransmitted rekey Init");
        assert_eq!(
            retransmit, first_init,
            "retransmit must resend the exact same Init bytes"
        );
        assert_eq!(established_tag(&pm, 0), Some(tag));
    }

    #[test]
    fn tick_rekey_abandoned_after_handshake_total_ms_keeps_current() {
        let (mut pm, tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);

        pm.tick(100);
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(epochs.rekey.is_some()),
            _ => panic!("peer must still be Established"),
        }

        // The whole HANDSHAKE_TOTAL_MS window elapses without completing:
        // the rekey is abandoned, but `current` (the live session) is a
        // no-op survivor — untouched.
        pm.tick(100 + HANDSHAKE_TOTAL_MS);
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(
                epochs.rekey.is_none(),
                "an abandoned rekey must clear EpochSet.rekey"
            ),
            _ => panic!("peer must still be Established"),
        }
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag),
            "abandoning a rekey must be a no-op on the live current epoch"
        );
    }

    #[test]
    fn rekey_resp_promotes_initiator_and_keeps_previous_for_grace() {
        let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(100);
        let old_tag = established_tag(&pm_a, 0).unwrap();

        // Capture an OLD-epoch frame (B -> A) sealed on B's still-untouched
        // `current`, to prove after the switch that `previous` still opens
        // it (the grace window).
        let old_payload = vec![0xAAu8; 24];
        let old_frame = pm_b.on_tun(&old_payload, 50)[0].bytes.clone();
        assert_eq!(old_frame[0], PacketType::Data as u8);

        // Drive a rekey `Init` directly (bypassing `tick`'s glare-winner
        // scheduling, which depends on the random keypair ordering — Task 4
        // is only exercising the COMPLETION wiring, already covered
        // separately by Task 3's scheduling tests) by splicing a
        // `RekeyInFlight` into A's `EpochSet`, exactly as
        // `drive_rekey_schedule` would have.
        let (hs, init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        {
            let PeerSessionState::Established(epochs) = &mut pm_a.peers[0].state else {
                panic!("pm_a must be Established");
            };
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: ep_b,
                via_relay: false,
            });
        }

        // B (current old enough: age 100 >= interval/2 = 50) accepts the
        // rekey Init, installs `next`, and replies — `current` untouched.
        let resp = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt, 100));
        assert_eq!(resp.len(), 1, "a genuine rekey Init must produce a Resp");
        assert_eq!(
            established_tag(&pm_b, 0),
            Some(old_tag),
            "B's current must stay on the old epoch until confirmed"
        );
        match &pm_b.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(epochs.next.is_some()),
            _ => panic!("pm_b must still be Established"),
        }

        // A completes: read_response promotes `current` to the NEW epoch
        // immediately, moves the OLD epoch to `previous`, and clears
        // `epochs.rekey`.
        let out = pm_a.on_udp(ep_b, &resp[0], 100);
        let confirm_frames: Vec<Vec<u8>> = match &out {
            DispatchOut::Udp(e) => e.iter().map(|d| d.bytes.clone()).collect(),
            _ => panic!("expected Udp egress (the new-epoch confirm frame)"),
        };
        assert!(
            !confirm_frames.is_empty(),
            "A must emit at least one NEW-epoch frame so B can confirm the switch"
        );

        let new_tag = established_tag(&pm_a, 0).unwrap();
        assert_ne!(new_tag, old_tag, "current must become the NEW epoch");
        assert_eq!(pm_a.metrics().snapshot(&[]).crypto.current_epoch, 2);
        match &pm_a.peers[0].state {
            PeerSessionState::Established(epochs) => {
                assert!(
                    epochs.rekey.is_none(),
                    "rekey must be cleared on completion"
                );
                assert!(epochs.previous.is_some(), "old epoch must move to previous");
                assert_eq!(
                    epochs.previous.as_ref().unwrap().conn_tag(),
                    old_tag,
                    "previous must hold the OLD epoch"
                );
            }
            _ => panic!("pm_a must still be Established"),
        }

        // OLD-epoch frame (captured before the switch) still opens via
        // `previous`.
        match pm_a.on_udp(ep_b, &old_frame, 101) {
            DispatchOut::Tun(buf) => assert_eq!(buf, old_payload.as_slice()),
            _ => panic!("expected the old-epoch frame to open via `previous`"),
        }

        // Feed A's confirm frame(s) to B: B's `EpochSet::inbound_open`
        // (Task 1) authenticates under `next`, promoting it there too.
        for f in &confirm_frames {
            pm_b.on_udp(ep_a, f, 101);
        }
        assert_eq!(
            established_tag(&pm_b, 0),
            Some(new_tag),
            "B must have confirmed the switch to the SAME new epoch"
        );
        assert_eq!(pm_b.metrics().snapshot(&[]).crypto.current_epoch, 2);

        // NEW-epoch frame (B -> A, now both on `current`) opens via
        // `current`.
        let new_payload = vec![0xBBu8; 24];
        let new_frame = pm_b.on_tun(&new_payload, 101)[0].bytes.clone();
        match pm_a.on_udp(ep_b, &new_frame, 102) {
            DispatchOut::Tun(buf) => assert_eq!(buf, new_payload.as_slice()),
            _ => panic!("expected the new-epoch frame to open via `current`"),
        }
    }

    /// Regression for the #91 Task 1 review Important finding: the
    /// prime-emit in `rekey_resp_core` (draining `pending_tun` through the
    /// NEW epoch's `dp.on_tun_packet(..)`) must preserve each datagram's real
    /// per-FEC-object `fate` (`sym.object_id`, distinct per queued
    /// `pending_tun` packet) on the Direct path — NOT hardcode `fate: 0` as
    /// `push_rekey_egress` does for handshake emits (correct there: a
    /// Resp/cached-resp has no FEC object). Dropping `fate` to a shared 0
    /// silently defeats GSO coalescing (`yip_io::gso::partition_fate_safe`
    /// treats equal `fate` as non-coalescable) for every 2nd+ primed
    /// datagram — a real GSO-perf divergence from the pre-refactor
    /// `.cloned()` of the full `EgressDatagram`s, even though it is never an
    /// FEC-safety violation.
    #[test]
    fn rekey_resp_prime_emit_preserves_distinct_fec_fate() {
        let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(100);

        // Queue 2 distinct TUN packets directly into `pending_tun` — the
        // field the prime-emit drains — so `rekey_resp_core` primes the new
        // epoch with 2 separate `dp.on_tun_packet(..)` calls, each of which
        // allocates a fresh FEC object id (see
        // `yip_transport::fec::Encoder::encode`, `next_object_id`). A real
        // in-flight-rekey run only ever gets pending_tun populated while
        // `Handshaking`/`Idle`, not `Established` — direct field access is
        // the pragmatic way to drive this Established-peer scenario in a
        // unit test (an Established peer's own `on_tun` sends straight
        // through `current`, never touching `pending_tun`).
        pm_a.peers[0].pending_tun.push(vec![0x11u8; 40]);
        pm_a.peers[0].pending_tun.push(vec![0x22u8; 40]);

        // Splice a `RekeyInFlight` into A's `EpochSet`, exactly as the
        // sibling `rekey_resp_promotes_initiator_and_keeps_previous_for_grace`
        // test does, to drive rekey completion without depending on
        // `tick`'s glare-winner scheduling.
        let (hs, init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        {
            let PeerSessionState::Established(epochs) = &mut pm_a.peers[0].state else {
                panic!("pm_a must be Established");
            };
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: ep_b,
                via_relay: false,
            });
        }

        let resp = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt, 100));
        assert_eq!(resp.len(), 1, "a genuine rekey Init must produce a Resp");

        // Complete the rekey on A: this drives `rekey_resp_core`'s
        // prime-emit over the 2 queued `pending_tun` packets.
        let out = pm_a.on_udp(ep_b, &resp[0], 100);
        let primed: Vec<EgressDatagram> = match out {
            DispatchOut::Udp(e) => e.to_vec(),
            _ => panic!("expected Udp egress (the primed new-epoch frames)"),
        };
        assert!(
            primed.len() >= 2,
            "2 distinct pending_tun packets must prime at least 2 egress datagrams, got {}",
            primed.len()
        );

        let fates: std::collections::HashSet<u16> = primed.iter().map(|d| d.fate).collect();
        assert!(
            fates.len() >= 2,
            "primed datagrams from 2 distinct pending_tun packets must carry DISTINCT FEC \
             fates (one per FEC object), not all collapsed to a shared value \
             (fate: 0) — got fates {:?} across {} datagrams",
            primed.iter().map(|d| d.fate).collect::<Vec<_>>(),
            primed.len()
        );
    }

    #[test]
    fn retransmitted_rekey_init_is_idempotent_new_ephemeral_builds_new_next() {
        // Critical-bug regression (9a final review): the responder must
        // treat a retransmit of the SAME rekey `Init` (identical bytes,
        // hence identical Noise ephemeral) as a no-op — resend the cached
        // Resp, do NOT mint a second `next` session. A genuinely NEW Init
        // (fresh ephemeral) must still build a new `next`, replacing the
        // old one.
        let (_pm_a, mut pm_b, ep_a, _ep_b, kp_a, kp_b) = established_pm_pair(100);

        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();

        // First delivery: B installs `next`, replies.
        pm_b.set_max_egress_len(600);
        let first = pm_b.on_udp(ep_a, &init_pkt_1, 100);
        assert!(
            matches!(&first, DispatchOut::Udp(dgs) if dgs.len()==2 && dgs.iter().all(|d|d.bytes.len()<=600))
        );
        let resp1 = resp_bytes(&first);
        assert_eq!(resp1.len(), 1, "a genuine rekey Init must produce a Resp");
        let next_tag_1 = next_conn_tag(&pm_b);

        // RETRANSMIT: the exact same Init bytes again, later. Must resend
        // the SAME cached Resp and must NOT rebuild `next`.
        let repeated = pm_b.on_udp(ep_a, &init_pkt_1, 150);
        assert!(
            matches!(&repeated, DispatchOut::Udp(dgs) if dgs.len()==2 && dgs.iter().all(|d|d.bytes.len()<=600))
        );
        let resp2 = resp_bytes(&repeated);
        assert_eq!(
            resp2, resp1,
            "a retransmitted rekey Init must resend the cached Resp verbatim"
        );
        assert_eq!(
            next_conn_tag(&pm_b),
            next_tag_1,
            "a retransmitted rekey Init must NOT mint a second `next` session"
        );

        // A second retransmit, again: still idempotent.
        let resp3 = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt_1, 200));
        assert_eq!(resp3, resp1);
        assert_eq!(next_conn_tag(&pm_b), next_tag_1);

        // A GENUINELY NEW Init (fresh ephemeral) — e.g. the initiator gave
        // up on round 1 and started a new round — DOES build a new `next`,
        // replacing the old one.
        let (_hs2, init_pkt_2) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        assert_ne!(
            init_pkt_1, init_pkt_2,
            "sanity: the two Inits must actually differ"
        );
        let resp4 = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt_2, 250));
        assert_eq!(resp4.len(), 1);
        assert_ne!(
            resp4, resp1,
            "a genuinely new rekey round must produce a NEW Resp"
        );
        assert_ne!(
            next_conn_tag(&pm_b),
            next_tag_1,
            "a genuinely new rekey round must replace `next`"
        );
    }

    #[test]
    fn rekey_init_retransmit_before_resp_converges_on_one_session() {
        // Critical-bug end-to-end regression (9a final review): under RTT >
        // retry_ms, the initiator retransmits its rekey Init before it has
        // seen the responder's first Resp. Pre-fix, the responder minted a
        // FRESH session on every Init it saw — including retransmits — so
        // the initiator (which locks onto the FIRST Resp it reads) and the
        // responder (now holding a DIFFERENT `next`) diverged onto two
        // different epochs and the tunnel black-holed. Post-fix, both sides
        // converge on ONE session regardless.
        let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(100);

        // Splice a `RekeyInFlight` into A directly (as
        // `rekey_resp_promotes_initiator_and_keeps_previous_for_grace`
        // does), so the SAME `init_pkt` bytes can be "retransmitted" to B
        // by simply calling `on_udp` twice.
        let (hs, init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        {
            let PeerSessionState::Established(epochs) = &mut pm_a.peers[0].state else {
                panic!("pm_a must be Established");
            };
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: ep_b,
                via_relay: false,
            });
        }

        // B receives Init #1 (t=100): installs `next`, replies Resp1.
        let resp1 = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt, 100));
        assert_eq!(resp1.len(), 1);
        let next_tag_after_init1 = next_conn_tag(&pm_b);

        // High RTT: A retransmits the IDENTICAL Init before it has seen
        // Resp1. B must reply with the SAME cached Resp and must NOT
        // rebuild `next`.
        let resp2 = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt, 101));
        assert_eq!(
            resp2, resp1,
            "a retransmitted rekey Init must be answered with the cached Resp verbatim"
        );
        assert_eq!(
            next_conn_tag(&pm_b),
            next_tag_after_init1,
            "a retransmitted rekey Init must NOT mint a second `next` session"
        );

        // Resp1 (produced by the FIRST Init) finally reaches A. A promotes
        // to the epoch B actually still holds as `next` (unchanged across
        // the retransmit) — the two sides converge on ONE session.
        let out = pm_a.on_udp(ep_b, &resp1[0], 102);
        let confirm_frames: Vec<Vec<u8>> = match &out {
            DispatchOut::Udp(e) => e.iter().map(|d| d.bytes.clone()).collect(),
            _ => panic!("expected Udp egress (the new-epoch confirm frame)"),
        };
        let a_new_tag = established_tag(&pm_a, 0).unwrap();
        assert_eq!(
            a_new_tag, next_tag_after_init1,
            "A must promote to the SAME epoch B is holding as `next`"
        );

        // A's confirm frame lets B's own `inbound_open` promote too.
        for f in &confirm_frames {
            pm_b.on_udp(ep_a, f, 103);
        }
        assert_eq!(
            established_tag(&pm_b, 0),
            Some(a_new_tag),
            "both sides must converge on the SAME session despite the Init retransmit"
        );
    }

    #[test]
    fn rekey_init_freshness_gate_replaces_age_gate() {
        // #34: `current`'s age is no longer the discriminator for whether a
        // NEW-ephemeral Init against an Established peer is a genuine rekey
        // — the retired `EpochSet::accept_rekey_init` age gate is replaced by
        // `PeerManager::accept_fresh_init`'s ts freshness check. This test
        // used to assert the OPPOSITE for its first case (a rekey Init
        // arriving well under interval/2 was REJECTED); that assertion is
        // now wrong by design (a fresh-ts Init completes regardless of
        // `current`'s age), so it is rewritten here per the #34 admission
        // change rather than left red.
        let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(100);
        let old_tag_a = established_tag(&pm_a, 0).unwrap();
        let old_tag_b = established_tag(&pm_b, 0).unwrap();

        // A never admitted an inbound Init (it was the cold-start
        // INITIATOR), so its `last_accepted_init_ts` is `None`: the very
        // first Init it receives is always fresh and completes — even at
        // t=10, well under the OLD interval/2 = 50 threshold that used to
        // gate this.
        let t_b = crate::handshake::now_tai64n();
        let (_hs_early, init_pkt_early) = HandshakeState::start_initiator(
            &kp_b.private,
            &kp_a.public,
            &init_payload_with_ts(t_b, &[]),
        )
        .unwrap();
        let resp_early = resp_bytes(&pm_a.on_udp(ep_b, &init_pkt_early, 10));
        assert_eq!(
            resp_early.len(),
            1,
            "a fresh-ts new-ephemeral Init must complete regardless of current's age"
        );
        match &pm_a.peers[0].state {
            PeerSessionState::Established(epochs) => {
                assert!(epochs.next.is_some(), "next must be installed")
            }
            _ => panic!("pm_a must still be Established"),
        }
        assert_eq!(established_tag(&pm_a, 0), Some(old_tag_a));
        assert_eq!(pm_a.peers[0].last_accepted_init_ts, Some(t_b));

        // B DOES have a baseline (it admitted A's cold-start Init). A
        // fresh-ts rekey Init from A installs `next`, replies with a Resp,
        // and leaves `current` untouched (B keeps sending on the OLD epoch)
        // — exactly like before, just gated on `ts` now instead of age.
        let last_b = pm_b.peers[0]
            .last_accepted_init_ts
            .expect("B admitted A's cold-start Init");
        let t_fresh = newer_ts(last_b);
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &init_payload_with_ts(t_fresh, &[]),
        )
        .unwrap();
        let resp = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt, 100));
        assert_eq!(resp.len(), 1, "an admitted rekey Init must produce a Resp");
        match &pm_b.peers[0].state {
            PeerSessionState::Established(epochs) => {
                assert!(epochs.next.is_some(), "next must be installed");
            }
            _ => panic!("pm_b must still be Established"),
        }
        assert_eq!(
            established_tag(&pm_b, 0),
            Some(old_tag_b),
            "current must be UNCHANGED — B still sends on the old epoch"
        );
        assert_eq!(pm_b.peers[0].last_accepted_init_ts, Some(t_fresh));

        // A STALE-ts new-ephemeral Init (older than the label B just
        // accepted) is dropped outright, no matter how much later in wall
        // time it arrives — `current`'s age is irrelevant either way.
        let t_stale = older_ts(t_fresh);
        let (_hs2, init_pkt_stale) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &init_payload_with_ts(t_stale, &[]),
        )
        .unwrap();
        let out = pm_b.on_udp(ep_a, &init_pkt_stale, 100_000);
        assert_cookie_reply_only(
            &out,
            ep_a,
            "a stale-ts rekey Init gets at most a cookie (#566)",
        );
        assert_eq!(
            pm_b.peers[0].last_accepted_init_ts,
            Some(t_fresh),
            "a rejected Init must not move last_accepted_init_ts"
        );

        // B still sends on the OLD epoch (current untouched throughout): a
        // frame it emits now still carries the OLD tag.
        let still_old = pm_b.on_tun(&dummy_tun_pkt(), 100_000);
        assert_eq!(still_old[0].bytes[0], PacketType::Data as u8);
    }

    #[test]
    fn cold_start_init_retransmit_past_interval_half_resends_original_not_rekey() {
        // Important-2 regression (9a final review): `HANDSHAKE_TOTAL_MS`
        // (90s) exceeds `REKEY_INTERVAL_MS`/2, so a retransmit of the
        // ORIGINAL cold-start Init can legitimately still be in flight well
        // past interval/2. It must still be recognized (by ephemeral match
        // against `cached_resp_init_eph`) as the SAME cold-start round and
        // answered with the original cached reply — never misclassified as a
        // rekey round (which would install a spurious `next`) or, post-#34,
        // dropped as stale (the retransmit's `ts` equals — not exceeds —
        // `last_accepted_init_ts`, so the ephemeral dedup MUST run before the
        // freshness gate is ever consulted; see `rekey_init_core`'s case 1).
        let kp_r = generate_keypair();
        let kp_i = generate_keypair();
        let ep_i: SocketAddr = "10.0.0.20:2000".parse().unwrap();
        let cfg_i = PeerConfig {
            public_key: kp_i.public,
            endpoint: Some(ep_i),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm_r = PeerManager::new(
            kp_r.private,
            kp_r.public,
            &[cfg_i],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm_r.rekey_interval_ms = 100; // interval/2 = 50, well under the retransmit's t=70

        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &kp_i.private,
            &kp_r.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();

        pm_r.set_max_egress_len(600);
        let first = pm_r.on_udp(ep_i, &init_pkt, 0);
        assert!(
            matches!(&first, DispatchOut::Udp(dgs) if dgs.len()==2 && dgs.iter().all(|d|d.bytes.len()<=600))
        );
        let resp1 = resp_bytes(&first);
        assert_eq!(resp1.len(), 1, "first init must produce one HandshakeResp");
        let tag1 = established_tag(&pm_r, 0).expect("responder must be Established");

        // Retransmit of the SAME cold-start Init, arriving at t=70 — past
        // interval/2 (50). It is NOT a plausible rekey: it must resend the
        // cached original reply and must NOT install a `next`.
        let repeated = pm_r.on_udp(ep_i, &init_pkt, 70);
        assert!(
            matches!(&repeated, DispatchOut::Udp(dgs) if dgs.len()==2 && dgs.iter().all(|d|d.bytes.len()<=600))
        );
        let resp2 = resp_bytes(&repeated);
        assert_eq!(
            resp2, resp1,
            "a cold-start retransmit past interval/2 must still resend the ORIGINAL cached resp"
        );
        assert_eq!(
            established_tag(&pm_r, 0),
            Some(tag1),
            "current must be unchanged"
        );
        match &pm_r.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(
                epochs.next.is_none(),
                "a cold-start retransmit must NOT install a rekey `next`"
            ),
            _ => panic!("responder must stay Established"),
        }
    }

    #[test]
    fn rekey_rotates_obf_key_and_preserves_traffic_flow() {
        let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) =
            established_pm_pair_with_obf(100, [0x42u8; 32]);

        // Ensure obfuscation is active on initial established session
        let initial_obf_a = match &pm_a.peers[0].state {
            PeerSessionState::Established(epochs) => epochs.current_obf_key(),
            _ => unreachable!(),
        };
        assert!(initial_obf_a.is_some(), "initial epoch must have obf_key");

        // Craft an explicit rekey Init from A to B
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();

        // Install RekeyInFlight on A
        if let PeerSessionState::Established(epochs) = &mut pm_a.peers[0].state {
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs: _hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: ep_b,
                via_relay: false,
            });
        }

        // B receives wrapped rekey Init and responds with wrapped rekey Resp
        let mut dgs = vec![EgressDatagram {
            fate: 0,
            dst: ep_b,
            bytes: init_pkt,
            df_clear: false,
        }];
        pm_a.obf_egress(&mut dgs);
        let wrapped_init = dgs[0].bytes.clone();

        let out_b = pm_b.on_udp(ep_a, &wrapped_init, 100);
        let resp_bytes = match out_b {
            DispatchOut::Udp(e) | DispatchOut::Both(_, e) => {
                assert_eq!(e.len(), 1, "rekey Init produces a Resp");
                e[0].bytes.clone()
            }
            _ => panic!("expected Udp egress with wrapped Resp"),
        };

        // A receives rekey Resp -> promotes new epoch!
        let out_a = pm_a.on_udp(ep_b, &resp_bytes, 100);
        let primed = match out_a {
            DispatchOut::Udp(e) => e.to_vec(),
            DispatchOut::Both(_, e) => e.to_vec(),
            _ => panic!("expected primed new-epoch frames on promotion"),
        };
        assert!(
            !primed.is_empty(),
            "initiator must prime new epoch with egress"
        );

        // Verify A's current_obf_key rotated to a new key
        let new_obf_a = match &pm_a.peers[0].state {
            PeerSessionState::Established(epochs) => epochs.current_obf_key(),
            _ => unreachable!(),
        };
        assert_ne!(
            initial_obf_a, new_obf_a,
            "initiator obf key must rotate after rekey promotion"
        );
        assert_eq!(
            pm_a.peers[0].session_obf_key, new_obf_a,
            "pm_a.session_obf_key must synchronize with current_obf_key"
        );

        // B receives A's primed datagram -> B confirms switch and promotes to new epoch!
        let out_b = pm_b.on_udp(ep_a, &primed[0].bytes, 100);
        let _ = out_b;

        let new_obf_b = match &pm_b.peers[0].state {
            PeerSessionState::Established(epochs) => epochs.current_obf_key(),
            _ => unreachable!(),
        };
        assert_eq!(
            new_obf_a, new_obf_b,
            "both sides must agree on the new rotated obf key"
        );

        // Verify traffic flow under the new rotated key:
        // A sends a TUN packet
        let tun_data = dummy_tun_pkt();
        let dgs = pm_a.on_tun(&tun_data, 110);
        assert!(!dgs.is_empty());

        // B receives the data packet, deobfuscates under new key, and yields Tun out
        let received = pm_b.on_udp(ep_a, &dgs[0].bytes, 110);
        match received {
            DispatchOut::Tun(buf) => {
                assert_eq!(buf, &tun_data[..]);
            }
            _ => panic!("expected DispatchOut::Tun with decrypted packet"),
        }
    }

    /// #390: a session that carried data is rekeyed once; the rekey's
    /// empty confirm frame must not count as data, so the new, idle epoch
    /// is not rekeyed again on the short interval.
    #[test]
    fn an_idle_session_is_rekeyed_once_after_its_last_data() {
        fn udp(out: DispatchOut<'_>) -> Vec<EgressDatagram> {
            match out {
                DispatchOut::Udp(e)
                | DispatchOut::Both(_, e)
                | DispatchOut::TunBatchThenUdp(_, e) => e.to_vec(),
                _ => Vec::new(),
            }
        }
        let interval = 1_000;
        let (mut pm_a, mut pm_b, ep_a, ep_b, _, _) = established_pm_pair(interval);
        let mut inits = 0;
        let mut wire: Vec<(bool, EgressDatagram)> = pm_a
            .on_tun(&dummy_tun_pkt(), 10)
            .iter()
            .map(|d| (true, d.clone()))
            .collect();
        for t in (10..interval * 4).step_by(5) {
            for (from_a, d) in std::mem::take(&mut wire) {
                if d.bytes.first() == Some(&u8::from(PacketType::HandshakeInit))
                    || (d.bytes.starts_with(&[
                        u8::from(PacketType::HandshakeFrag),
                        u8::from(PacketType::HandshakeInit),
                    ]) && d.bytes.get(6) == Some(&0))
                {
                    inits += 1;
                }
                let back = if from_a {
                    udp(pm_b.on_udp(ep_a, &d.bytes, t))
                } else {
                    udp(pm_a.on_udp(ep_b, &d.bytes, t))
                };
                wire.extend(back.into_iter().map(|b| (!from_a, b)));
            }
            if let Some(out) = pm_a.tick(t) {
                wire.extend(out.iter().map(|d| (true, d.clone())));
            }
            if let Some(out) = pm_b.tick(t) {
                wire.extend(out.iter().map(|d| (false, d.clone())));
            }
        }
        assert_eq!(established_tag(&pm_a, 0), established_tag(&pm_b, 0));
        assert_eq!(pm_a.metrics().snapshot(&[]).crypto.current_epoch, 2);
        assert_eq!(
            inits, 1,
            "one rekey for the data, none for the idle epoch after it"
        );
    }

    /// A repeated Init is answered where the peer is, or anywhere if it is a
    /// later version of the one answered.
    #[test]
    fn a_repeat_is_trusted_at_the_peers_address_or_if_newer() {
        let (mut pm, _, _) = established_pair_for_roaming();
        let elsewhere: SocketAddr = "203.0.113.66:5555".parse().unwrap();
        let here = pm.peers[0].endpoint.unwrap();
        pm.peers[0].last_accepted_init_ts = Some([5; 12]);
        for (src, ts, trusted) in [
            (here, 4, true),
            (here, 6, true),
            (elsewhere, 5, false),
            (elsewhere, 6, true),
        ] {
            assert_eq!(
                pm.repeat_is_trusted(0, src, &[ts; 12]),
                trusted,
                "{src} {ts}"
            );
        }
        // Where the relay sees the peer will do too.
        pm.nat_note_seen(0, "198.51.100.1:443".parse().unwrap(), elsewhere, 0);
        assert!(pm.repeat_is_trusted(0, elsewhere, &[5; 12]));
    }

    #[test]
    fn rekey_init_wire_len_adds_type_base_payload_and_mac1() {
        let kem = yip_crypto::PqKemAlgorithm::MlKem768;
        let base = kem.flight_1_base_len();
        let mac1 = yip_wire::cookie::MAC1_LEN;
        assert_eq!(rekey_init_wire_len(kem, 10), 1 + base + 10 + mac1);
        assert_eq!(rekey_init_wire_len(kem, 0), 1 + base + mac1);
    }

    #[test]
    fn start_rekey_flight_relay_budget_uses_exact_init_length() {
        let (mut pm, _, _) = established_pair_for_roaming();
        let kem = pm.peers[0].kem;
        let payload = crate::handshake::member_payload(
            kem,
            &[],
            None,
            pm.peers[0].admitted_cert_not_after.is_some(),
        )
        .unwrap();
        let exact_len = 1 + kem.flight_1_base_len() + payload.len() + yip_wire::cookie::MAC1_LEN;
        // `handshake_packet_count(len, limit)` chunks the `len - 1` bytes after
        // the packet-type discriminant. Pick `frag_payload_cap` so `exact_len`
        // needs 3 packets while `exact_len - 1` fits in 2 packets.
        let frag_payload_cap = (exact_len - 2) / 2;
        let relay_overhead = usize::try_from(super::relay::RELAY_SEND_OVERHEAD).unwrap();
        let frag_hdr = yip_wire::fragment::FRAGMENT_HEADER_LEN;
        pm.max_egress_len = Some(frag_payload_cap + frag_hdr + relay_overhead);
        let limit = handshake_frag_len_for_path(pm.max_egress_len, true);
        assert_eq!(handshake_packet_count(exact_len, limit), Some(3));
        assert_eq!(handshake_packet_count(exact_len - 1, limit), Some(2));

        // Leave exactly 2 packets of relay retry budget: 3 packets must return
        // Ok(None), whereas any shorter-length mutant (<=2 packets) would start
        // and any overflow mutant would return Err.
        let now_ms = 5_000;
        pm.lookup_window_start_ms = now_ms;
        pm.server_retries_in_window = SERVER_RETRY_BUDGET_PER_SEC - 2;
        let target = mock_server();
        let res = pm.start_rekey_flight(0, target, true, now_ms);
        assert!(
            matches!(res, Ok(None)),
            "expected Ok(None) when 3-packet rekey Init exceeds 2-packet budget"
        );
    }

    #[test]
    fn rekey_retry_base_doubles_only_when_refreshed_and_over_two_packets() {
        assert_eq!(rekey_retry_base_ms(0, None), HANDSHAKE_RETRY_MS);
        assert_eq!(rekey_retry_base_ms(1, None), HANDSHAKE_RETRY_MS);
        assert_eq!(rekey_retry_base_ms(0, Some(3)), HANDSHAKE_RETRY_MS);
        assert_eq!(rekey_retry_base_ms(1, Some(1)), HANDSHAKE_RETRY_MS);
        assert_eq!(rekey_retry_base_ms(1, Some(2)), HANDSHAKE_RETRY_MS);
        assert_eq!(rekey_retry_base_ms(1, Some(3)), 2 * HANDSHAKE_RETRY_MS);
        assert_eq!(rekey_retry_base_ms(5, Some(9)), 2 * HANDSHAKE_RETRY_MS);
    }

    #[test]
    fn drive_rekey_schedule_relay_retry_doubles_only_when_refreshed_and_over_two_packets() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let (ek, _) =
            yip_crypto::derive_pq_keypair(&peer_kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let mut peer = PeerConfig::new(peer_kp.public, Some("198.51.100.2:443".parse().unwrap()));
        peer.pq_public_key = Some(ek.as_bytes().to_vec());
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
        let (dp, _) = crate::dataplane::test_dataplane_pair(crate::mode::TunnelMode::L3Tun, false);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].relay = true;
        let target = mock_server();
        let t0 = 10_000;

        // Helper: run one retry tick of drive_rekey_schedule with a specific
        // max_egress_len and timestamp, returning the resulting retry_ms.
        let run_case =
            |pm: &mut PeerManager, max_egress: Option<usize>, now_ms: u64| -> (u32, bool, u64) {
                pm.max_egress_len = max_egress;
                pm.lookup_window_start_ms = 0;
                pm.lookups_in_window = 0;
                pm.server_retries_in_window = 0;
                let mut rekey = pm.start_rekey_flight(0, target, true, t0).unwrap().unwrap();
                let mut first_refused = None;
                let PeerSessionState::Established(mut epochs) =
                    std::mem::replace(&mut pm.peers[0].state, PeerSessionState::Idle)
                else {
                    panic!("expected Established");
                };
                rekey.last_sent_ms = now_ms.saturating_sub(rekey.retry_ms);
                epochs.rekey = Some(rekey);
                pm.drive_rekey_schedule(0, true, &mut epochs, now_ms, &mut first_refused);
                let rk = epochs.rekey.as_ref().expect("rekey still in flight");
                let limit = handshake_frag_len_for_path(pm.max_egress_len, true);
                let pkts = handshake_packet_count(rk.init_pkt.len(), limit).unwrap();
                let out = (pkts, rk.hs.init_refreshes() > 0, rk.retry_ms);
                epochs.rekey = None;
                pm.peers[0].state = PeerSessionState::Established(epochs);
                out
            };

        // Sweep egress sizes so relayed Inits span 2, 3 and more packets, both
        // before and after the first refresh. The retry doubles only when the
        // Init was refreshed AND now needs more than 2 packets.
        let mut seen = std::collections::BTreeSet::new();
        for max_egress in (500..=1400).step_by(50) {
            for (now_ms, _) in [
                (t0 + HANDSHAKE_RETRY_MS, false),
                (t0 + INIT_REFRESH_FIRST_GAP_MS, true),
            ] {
                let (pkts, refreshed, retry_ms) = run_case(&mut pm, Some(max_egress), now_ms);
                let want = if refreshed && pkts > 2 {
                    2 * HANDSHAKE_RETRY_MS
                } else {
                    HANDSHAKE_RETRY_MS
                };
                assert_eq!(
                    retry_ms, want,
                    "egress {max_egress}, {pkts} pkts, refreshed {refreshed}"
                );
                seen.insert((pkts.min(3), refreshed));
            }
        }
        for key in [(3, true), (3, false)] {
            assert!(
                seen.contains(&key),
                "sweep never produced {key:?}: {seen:?}"
            );
        }
    }
}
