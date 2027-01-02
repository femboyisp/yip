//! Cold-start Noise-IK handshake: initiator begin, responder Init/Resp handling, freshness gate, session drop.
use super::*;

/// Initial backoff after a failed `begin_handshake` start (#608).
const HANDSHAKE_START_BACKOFF_MIN_MS: u64 = 1_000;
/// Maximum backoff after repeated `begin_handshake` start failures (#608).
const HANDSHAKE_START_BACKOFF_MAX_MS: u64 = 60_000;

/// The cookie an Init echoed (#566), and its issue time if it is valid for
/// the Init's source address and ephemeral key.
#[derive(Clone, Copy)]
pub(super) struct EchoedCookie {
    cookie: yip_crypto::cookie::Cookie,
    issued_ms: Option<u64>,
}

/// What the timestamp gate made of a session-building Init (#34, #566).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InitTs {
    /// Its label is newer than any accepted before.
    Fresh,
    /// Its label is not, but it echoed a valid cookie issued at this time.
    ByCookie(u64),
    /// Refused.
    Miss,
}

/// The ephemeral key of the Init in flight, plain or with a cookie.
pub(super) fn in_flight_ephemeral(init_pkt: &[u8]) -> Option<[u8; 32]> {
    match init_pkt.first() {
        Some(&t) if t == PacketType::HandshakeInit as u8 => {
            crate::handshake::init_ephemeral(init_pkt)
        }
        // Otherwise the cookie form, or nothing: the decoder checks the type.
        _ => yip_wire::cookie::split_mac1(init_pkt)
            .and_then(yip_wire::cookie::decode_init_with_cookie)
            .and_then(|(_, msg1)| yip_wire::cookie::msg1_ephemeral(msg1)),
    }
}

/// What an Init from a peer with a live session is, before anything acts on
/// it ([`PeerManager::judge_init`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InitVerdict {
    /// One already answered: it gets the cached answer again.
    Repeat,
    /// Not newer than the last one accepted (and no valid cookie).
    Stale,
    /// New, but its certificate does not admit the peer. `ends_session` is
    /// false if this Init, or a later one, has been here before, or if the
    /// payload carried no decodable certificate.
    Refused { ends_session: bool },
    /// New, from an admitted peer.
    Fresh,
}

/// Limit per-fragment padding so a reassembled request can fund every
/// envelope of the reply. Applied in both obfuscation paths.
pub(super) const REPLY_FRAGMENT_PAD_MAX: usize = 24;

impl PeerManager {
    /// Charge the full response against the reassembled Init before
    /// committing peer state. The Init budget excludes all fragment and
    /// relay headers, and any outer cookie or obfuscation padding.
    pub(super) fn handshake_reply_fits(
        &self,
        reply_len: usize,
        init_len: usize,
        relayed: bool,
    ) -> bool {
        use yip_wire::fragment::FRAGMENT_HEADER_LEN;
        let limit = handshake_frag_len_for_path(self.max_egress_len, relayed);
        let mut overhead = if relayed {
            relay::RELAY_SEND_OVERHEAD_USIZE
        } else {
            0
        };
        if self.obf_key.is_some() {
            overhead += yip_obf::MIN_ENVELOPE;
        }
        if reply_len <= limit {
            let mut wire = reply_len + overhead;
            if self.obf_key.is_some() {
                wire = wire.max(OBF_MTU_BUDGET);
            }
            return wire <= init_len;
        }
        if limit < FRAGMENT_HEADER_LEN + 64 {
            return false;
        }
        // The type byte is replaced by a header on each fragment.
        let payload = reply_len - 1;
        let count = payload.div_ceil(limit - FRAGMENT_HEADER_LEN);
        if self.obf_key.is_some() {
            overhead += REPLY_FRAGMENT_PAD_MAX;
        }
        count <= 64 && payload + count * (FRAGMENT_HEADER_LEN + overhead) <= init_len
    }

    /// Split a new or cached response before applying relay encapsulation.
    pub(super) fn emit_handshake_reply(
        &mut self,
        idx: usize,
        dst: SocketAddr,
        resp_pkt: &[u8],
        relayed: bool,
    ) {
        let limit = handshake_frag_len_for_path(self.max_egress_len, relayed);
        for bytes in handshake_packets(resp_pkt, limit) {
            self.push_rekey_egress(
                idx,
                EgressDatagram {
                    fate: 0,
                    dst,
                    bytes,
                    df_clear: true,
                },
                relayed,
            );
        }
    }

    /// Start a fresh initiator handshake toward `target` for peer `idx`,
    /// returning the framed egress datagram(s) to send (relay-wrapped when
    /// `via_relay`), the real `HandshakeInit` always last. Transitions the
    /// peer to `Handshaking`. Returns `None` (leaving the peer as it was) if
    /// the Noise step or the relay wrap fails.
    ///
    /// When obfuscation is on (`obf_key.is_some()`) and the handshake is
    /// direct (`!via_relay`), the Init is preceded by a burst of `Jc ∈
    /// [JUNK_BURST_MIN, JUNK_BURST_MAX]` junk datagrams (`build_junk`) to the
    /// same `target`, so the flow no longer opens with a countable "2
    /// packets then data" — junk never touches Noise/session state. Relay and
    /// unobfuscated direct paths send only the Init fragments.
    ///
    /// The caller is responsible for only invoking this on a peer that is not
    /// already `Handshaking`/`Established`.
    pub(super) fn begin_handshake(
        &mut self,
        idx: usize,
        target: SocketAddr,
        via_relay: bool,
        now_ms: u64,
    ) -> Option<Vec<EgressDatagram>> {
        self.begin_handshake_inner(idx, target, via_relay, true, now_ms)
    }

    pub(super) fn begin_handshake_inner(
        &mut self,
        idx: usize,
        target: SocketAddr,
        via_relay: bool,
        emit_junk: bool,
        now_ms: u64,
    ) -> Option<Vec<EgressDatagram>> {
        let pubkey = self.peers[idx].pubkey;
        let kem = self.peers[idx].kem;
        let frag_len = handshake_frag_len_for_path(self.max_egress_len, via_relay);
        // Even the shortest v3 Init needs at least two relay datagrams.
        // Skip framing and key lookup entirely once the window is full.
        if via_relay && !self.has_server_budget(idx, now_ms, false, 2) {
            return None;
        }
        // Present our CA-signed membership cert as msg1's Noise payload so the
        // responder can admit us by cert (2c). A root may have no cert.
        let cert = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        let payload = crate::handshake::member_payload(
            kem,
            &cert,
            None,
            self.peers[idx].admitted_cert_not_after.is_some(),
        )
        .ok()?;
        let init_len = 1 + kem.flight_1_base_len() + payload.len() + yip_wire::cookie::MAC1_LEN;
        let packets = handshake_packet_count(init_len, frag_len)?;
        if via_relay && !self.has_server_budget(idx, now_ms, false, packets) {
            return None;
        }
        let remote_pq_ek = self.peers[idx]
            .pq_public_key
            .as_deref()
            .or_else(|| self.membership.as_ref().and_then(|m| m.pq_key_for(&pubkey)));
        #[cfg(test)]
        let test_ek_holder;
        #[cfg(test)]
        let remote_pq_ek = if remote_pq_ek.is_none() && !self.disable_test_pq_fallback {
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
        let Some(remote_pq_ek) = remote_pq_ek else {
            if !self.peers[idx].missing_pq_key_logged {
                self.peers[idx].missing_pq_key_logged = true;
                #[cfg(test)]
                {
                    self.missing_pq_key_log_count += 1;
                }
                let prefix = crate::config::hex_encode(&pubkey[..4]);
                let hint = if self.is_root(pubkey) {
                    "add its ML-KEM key to the root set (yip-ca sign-roots)"
                } else {
                    "add its ML-KEM key to the peer config or wait for its directory record"
                };
                eprintln!(
                    "peer_manager: skipping handshake to {prefix}: ML-KEM public key is unknown ({hint})"
                );
            }
            return None;
        };
        if self.peers[idx]
            .handshake_fail_backoff_until_ms
            .is_some_and(|until| now_ms < until)
        {
            return None;
        }
        let start_res = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &self.local_priv,
            &pubkey,
            &payload,
            kem,
            Some(remote_pq_ek),
        );
        #[cfg(test)]
        {
            self.handshake_start_attempts += 1;
        }
        let (hs, init_pkt) = match start_res {
            Ok(t) => t,
            Err(e) => {
                let streak = self.peers[idx].handshake_fail_streak.saturating_add(1);
                self.peers[idx].handshake_fail_streak = streak;
                let shift = streak.saturating_sub(1).min(6);
                let delay = HANDSHAKE_START_BACKOFF_MIN_MS
                    .saturating_mul(1u64 << shift)
                    .min(HANDSHAKE_START_BACKOFF_MAX_MS);
                self.peers[idx].handshake_fail_backoff_until_ms =
                    Some(now_ms.saturating_add(delay));
                #[cfg(test)]
                {
                    self.handshake_start_fail_log_count += 1;
                }
                let prefix = crate::config::hex_encode(&pubkey[..4]);
                eprintln!(
                    "peer_manager: failed to start handshake to {prefix}: {e} (retrying in {delay}ms)"
                );
                self.metrics.record_handshake_failure();
                return None;
            }
        };
        self.wake_peer(idx);
        self.peers[idx].missing_pq_key_logged = false;
        self.peers[idx].handshake_fail_streak = 0;
        self.peers[idx].handshake_fail_backoff_until_ms = None;
        let pkts = handshake_packets(&init_pkt, frag_len);
        let mut dgs_init = Vec::with_capacity(pkts.len());
        for pkt in pkts {
            if via_relay {
                if let Some(wrapped) = self.relay_wrap(idx, pkt) {
                    dgs_init.push(wrapped);
                }
            } else {
                dgs_init.push(EgressDatagram {
                    fate: 0,
                    dst: target,
                    bytes: pkt,
                    df_clear: true,
                });
            }
        }
        if usize::try_from(packets).ok() != Some(dgs_init.len()) {
            return None;
        }
        if via_relay {
            // #608: only a successfully built and wrapped flight costs budget.
            self.charge_server_budget(false, packets);
            self.peers[idx].relay = true;
        } else {
            // Direct/Punch probe: route this peer's traffic (and the
            // `[HandshakeResp]` match in `handle_handshake_resp`) to `target`.
            // Not relayed (#568): a relayed packet seen while Idle must not
            // send this handshake's retries over the relay.
            self.peers[idx].relay = false;
            self.set_endpoint(idx, Some(target));
        }
        let retry_ms = if self.obf_key.is_some() {
            jitter_ms(HANDSHAKE_RETRY_MS)
        } else {
            HANDSHAKE_RETRY_MS
        };
        self.peers[idx].state = PeerSessionState::Handshaking(Box::new(HandshakingState {
            hs,
            started_ms: now_ms,
            last_sent_ms: now_ms,
            sent_us: (self.ping_clock)(),
            retry_ms,
            initial_packets: dgs_init.len(),
            retries: 0,
            init_pkt,
            target,
            via_relay,
        }));
        // Direct-path junk precedes the entire Init fragment train.
        if emit_junk && !via_relay && self.obf_key.is_some() {
            let jc = self.junk_rng.gen_range(JUNK_BURST_MIN, JUNK_BURST_MAX);
            #[expect(clippy::expect_used, reason = "JUNK_BURST_MAX is a small constant")]
            let jc = usize::try_from(jc).expect("JUNK_BURST_MAX fits usize");
            let mut dgs = Vec::with_capacity(jc + dgs_init.len());
            for _ in 0..jc {
                // DF clear like the Init they precede: a DF bit of their own
                // would tell them apart.
                dgs.push(EgressDatagram {
                    fate: 0,
                    dst: target,
                    bytes: self.build_junk(),
                    df_clear: true,
                });
            }
            dgs.extend(dgs_init);
            return Some(dgs);
        }
        Some(dgs_init)
    }

    /// Whether, with membership on, `payload` does not decode as a
    /// certificate at all (#566). Such an Init is dropped rather than
    /// ending a session: a cert that decodes and fails verification is
    /// evidence of revocation, bytes that are not a cert are not.
    pub(super) fn cert_undecodable(&self, payload: &[u8]) -> bool {
        self.membership.is_some() && Cert::decode(payload).is_none()
    }

    /// Whether a handshake `payload` carries a cert that admits the peer whose
    /// static key is `peer_pub`. With membership disabled the payload is
    /// ignored (returns `true` — byte-identical to 2a/2b). With membership
    /// enabled the payload must decode to a `Cert` that `verify_cert`s against
    /// `peer_pub` at the current wall clock.
    ///
    /// Named for its original use — the initiator checking the responder's
    /// msg2 cert — but the check is symmetric and this branch also invokes it
    /// against the *initiator's* msg1 cert: the #41 rekey re-verify and
    /// re-admission gate (`is_root`-exempt) pass the initiator's cert +
    /// `remote_static`. Roots are exempted by the caller (`is_root`), not here.
    pub(super) fn responder_cert_ok(&self, payload: &[u8], peer_pub: [u8; 32]) -> bool {
        match self.membership.as_ref() {
            None => true,
            Some(m) => Cert::decode(payload)
                .is_some_and(|cert| m.verify_cert(&cert, &peer_pub, now_secs())),
        }
    }

    /// #34 anti-replay: whether `ts` is strictly newer than the greatest
    /// label we have accepted in a session-building Init from peer `idx` (or
    /// this is the first such Init). Gates both session rebuild/rekey
    /// (`rekey_init_core`) and endpoint learning (the cold-start establish
    /// arms of `handle_handshake_init`/`relayed_handshake_init`).
    /// Retransmit/`cached_resp` paths do NOT call this — they replay
    /// idempotently without a freshness check (see `rekey_init_core`'s
    /// dedup cases 1/2).
    ///
    /// On refusal this logs a single-line stderr marker (same bare
    /// `eprintln!` convention as this file's other handshake-rejection
    /// notices, e.g. "peer_manager: relayed responder cert rejected") so a
    /// black-box observer (the netns money tests) can confirm a replay was
    /// actually refused here rather than by some other gate. The marker
    /// carries no packet contents and changes no wire format — the ts still
    /// rides only inside the encrypted msg1 payload.
    pub(super) fn accept_fresh_init(&self, idx: usize, ts: &[u8; 12]) -> bool {
        match self.peers[idx].last_accepted_init_ts {
            None => {
                let fresh = *ts > self.boot_floor_ts;
                if !fresh {
                    eprintln!("peer_manager: stale/replayed Init refused (boot floor gate)");
                }
                fresh
            }
            Some(last) => {
                let fresh = *ts > last;
                if !fresh {
                    eprintln!("peer_manager: stale/replayed Init refused (freshness gate)");
                }
                fresh
            }
        }
    }

    /// Whether `ts` passes the #34 freshness gate for peer `idx`, without
    /// logging (see [`Self::accept_fresh_init`]).
    fn ts_is_fresh(&self, idx: usize, ts: &[u8; 12]) -> bool {
        match self.peers[idx].last_accepted_init_ts {
            None => *ts > self.boot_floor_ts,
            Some(last) => *ts > last,
        }
    }

    /// The timestamp gate for a session-building Init from peer `idx`
    /// (#34, #566). `cookie` is the issue time of a cookie the Init echoed,
    /// valid for its source and ephemeral key both outside and inside msg1:
    /// it stands in for a fresh `ts` if it was issued after the last cookie
    /// this peer was let in with. A miss is logged as before.
    pub(super) fn init_ts_gate(&self, idx: usize, ts: &[u8; 12], cookie: Option<u64>) -> InitTs {
        if self.ts_is_fresh(idx, ts) {
            return InitTs::Fresh;
        }
        if let Some(issued) = cookie {
            if self.peers[idx]
                .last_cookie_issued_ms
                .is_none_or(|last| issued > last)
            {
                eprintln!("peer_manager: Init outside the timestamp window admitted by cookie");
                return InitTs::ByCookie(issued);
            }
        }
        let _ = self.accept_fresh_init(idx, ts);
        InitTs::Miss
    }

    /// Record an Init from peer `idx` that `verdict` let through at
    /// `now_ms`. A cookie never lowers the freshness watermark: the label
    /// kept is the greatest of the boot floor, the last one and `ts`, so
    /// Inits captured before stay refused.
    ///
    /// Every accepted Init, fresh or not, also spends every cookie issued
    /// up to now: `last_cookie_issued_ms` moves to at least `now_ms`. An
    /// Init accepted as fresh may still have carried a valid cookie (one
    /// asked for under load); left unspent, a replay of it from the same
    /// address within the cookie's lifetime would pass as `ByCookie`.
    pub(super) fn record_accepted_init(
        &mut self,
        idx: usize,
        ts: [u8; 12],
        verdict: InitTs,
        now_ms: u64,
    ) {
        let issued = match verdict {
            InitTs::Fresh => {
                self.peers[idx].last_accepted_init_ts = Some(ts);
                None
            }
            InitTs::ByCookie(issued) => {
                let last = self.peers[idx]
                    .last_accepted_init_ts
                    .unwrap_or(self.boot_floor_ts);
                let floor = last.max(self.boot_floor_ts).max(ts);
                self.peers[idx].last_accepted_init_ts = Some(floor);
                Some(issued)
            }
            InitTs::Miss => return,
        };
        let spent = self.peers[idx]
            .last_cookie_issued_ms
            .unwrap_or(0)
            .max(now_ms)
            .max(issued.unwrap_or(0));
        self.peers[idx].last_cookie_issued_ms = Some(spent);
    }

    /// Whether `ts` is newer than every Init accepted from peer `idx`.
    pub(super) fn init_is_newer(&self, idx: usize, ts: &[u8; 12]) -> bool {
        self.peers[idx]
            .last_accepted_init_ts
            .is_some_and(|last| *ts > last)
    }

    /// A repeated Init (one whose ephemeral was already answered) from peer
    /// `idx`, even if silently dropped, also moves the freshness
    /// limit: the watermark becomes the later of its current value and
    /// `ts`. An Init rebuilt for a cookie keeps its ephemeral but carries a
    /// newer `ts`, so this keeps that Init from being accepted later. When
    /// it moves the watermark or carries a previously unspent cookie,
    /// spend all cookies issued through receipt. A delayed duplicate
    /// must leave a later round's outstanding challenge usable.
    pub(super) fn note_repeated_init(
        &mut self,
        idx: usize,
        ts: [u8; 12],
        cookie_issued: Option<u64>,
        now_ms: u64,
    ) {
        let floor = self.boot_floor_ts;
        let peer = &mut self.peers[idx];
        let last = peer.last_accepted_init_ts.unwrap_or(floor);
        let newer = ts > last;
        peer.last_accepted_init_ts = Some(last.max(ts));
        if newer || cookie_issued > peer.last_cookie_issued_ms {
            peer.last_cookie_issued_ms = Some(
                peer.last_cookie_issued_ms
                    .unwrap_or(0)
                    .max(now_ms)
                    .max(cookie_issued.unwrap_or(0)),
            );
        }
    }

    /// An authenticated Init from `src` missed the timestamp window: a
    /// cookie if [`Self::cookie_on_stale`], else nothing.
    pub(super) fn answer_stale_init(
        &mut self,
        src: SocketAddr,
        init_eph: &[u8; 32],
        init_len: usize,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if self.cookie_on_stale() {
            self.send_cookie(src, init_eph, init_len, now_ms)
        } else {
            DispatchOut::None
        }
    }

    /// #566: an Init with our `mac1` (so from someone who knows our key)
    /// but too short to be a whole Flight 1 of our KEM: most likely a peer
    /// configured with a smaller KEM. Dropped, but said so, at most once a
    /// minute with a count, so a misconfiguration does not fail silently.
    fn note_short_init(&mut self, len: usize, min_len: usize, now_ms: u64) {
        self.metrics.record_handshake_failure();
        self.short_inits.0 += 1;
        if self
            .short_inits
            .1
            .is_none_or(|last| now_ms.saturating_sub(last) >= 60_000)
        {
            eprintln!(
                "peer_manager: dropped {} Init(s) shorter than a whole Flight 1 of this \
                 node's KEM (last {len} bytes, need {min_len}); is a peer set to a \
                 smaller `kem`?",
                self.short_inits.0
            );
            self.short_inits = (0, Some(now_ms));
        }
    }

    /// Count an Init dropped for a missing or wrong `mac1` (#566) in
    /// `yip_handshake_init_bad_mac1_total`, and say so at most once a
    /// minute with the count since the last line: an older peer, or one
    /// with another public key for this node, looks like this from here.
    pub(super) fn note_bad_mac1(&mut self, now_ms: u64) {
        self.metrics.record_bad_mac1();
        self.bad_mac1_inits.0 += 1;
        if self
            .bad_mac1_inits
            .1
            .is_none_or(|last| now_ms.saturating_sub(last) >= 60_000)
        {
            eprintln!(
                "peer_manager: dropped {} Init(s) without this node's mac1; a peer \
                 running an older version, or holding another public key for this \
                 node, sends these",
                self.bad_mac1_inits.0
            );
            self.bad_mac1_inits = (0, Some(now_ms));
        }
    }

    /// Answer an Init of `init_len` bytes from `src` with ephemeral key
    /// `init_eph` with a cookie (#566) and nothing else: no handshake, no
    /// state. The reply is 41 bytes; obfuscated, its padding never takes it
    /// past `init_len` (see `obf_egress`).
    pub(super) fn send_cookie(
        &mut self,
        src: SocketAddr,
        init_eph: &[u8; 32],
        init_len: usize,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        self.cookie_reply_cap = init_len;
        let cookie = self.cookie_jar.issue(now_ms, src, init_eph);
        let tag = yip_crypto::cookie::reply_tag(&self.local_pub, init_eph, &cookie);
        let reply = yip_wire::cookie::CookieReply { cookie, tag }.encode();
        self.egress.clear();
        self.egress.push(EgressDatagram {
            fate: 0,
            dst: src,
            bytes: reply.to_vec(),
            df_clear: true,
        });
        DispatchOut::Udp(&self.egress)
    }

    /// An Init that echoes a cookie (#566): `[HandshakeInitCookie] ‖ cookie
    /// ‖ msg1`. The cookie is checked here, before any DH or KEM work, for
    /// the source address and the ephemeral key at the head of msg1; then
    /// msg1 is handled as an Init whose payload carries the cookie again.
    /// A cookie that does not check out grants nothing: the Init is handled
    /// as one without (and so may be answered with a fresh cookie).
    pub(super) fn handle_handshake_init_cookie(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if !crate::handshake::init_mac1_ok(&self.mac1_key, dg) {
            self.note_bad_mac1(now_ms);
            return DispatchOut::None;
        }
        let Some((body, mac1)) = yip_wire::cookie::split_mac1(dg).map(|b| (b, &dg[b.len()..]))
        else {
            return DispatchOut::None;
        };
        let Some((cookie, msg1)) = yip_wire::cookie::decode_init_with_cookie(body) else {
            return DispatchOut::None;
        };
        let Some(eph) = yip_wire::cookie::msg1_ephemeral(msg1) else {
            return DispatchOut::None;
        };
        let issued_ms = self.cookie_jar.verify(now_ms, src, &eph, &cookie);
        // A valid cookie buys a full handshake past the load gate, so each
        // source address and port gets only a few of those at a time.
        if issued_ms.is_some() && !self.cookie_sources.allow(src, now_ms) {
            return DispatchOut::None;
        }
        // `[HandshakeInit] ‖ msg1 ‖ mac1`. The `mac1` (checked above, over
        // the whole cookie-bearing Init) is only there to be taken off.
        let mut plain = Vec::with_capacity(1 + msg1.len() + mac1.len());
        plain.push(PacketType::HandshakeInit as u8);
        plain.extend_from_slice(msg1);
        plain.extend_from_slice(mac1);
        self.handshake_init_core(
            src,
            &plain,
            Some(EchoedCookie { cookie, issued_ms }),
            now_ms,
        )
    }

    /// An unanswered first handshake or rekey needs a newer timestamp
    /// if the peer restarted after the Init was built (#568, #605).
    /// Count each gap from the actual rebuild, even after a cookie or a
    /// delayed tick. The attempt deadline still runs from `started_ms`.
    pub(super) fn refresh_init_if_due(
        &self,
        hs: &mut HandshakeState,
        init_pkt: &mut Vec<u8>,
        started_ms: u64,
        now_ms: u64,
    ) {
        let n = hs.init_refreshes();
        if n == crate::handshake::MAX_INIT_REFRESHES
            || now_ms.saturating_sub(started_ms.max(hs.rebuilt_ms)) < INIT_REFRESH_FIRST_GAP_MS << n
        {
            return;
        }
        let cert = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        match hs.refresh_init(&cert) {
            Ok(pkt) => {
                *init_pkt = pkt;
                hs.rebuilt_ms = now_ms;
            }
            Err(e) => eprintln!("peer_manager: Init not refreshed: {e}"),
        }
    }

    /// The initiator side of #566: a cookie reply from `src`. It counts only
    /// for a direct handshake attempt or rekey in flight toward `src`, and
    /// only if its tag matches the Init in flight (so nobody who has not
    /// seen that Init can make us rebuild). The Init is rebuilt with the
    /// cookie, replaces the one retransmits resend, and goes out at once.
    pub(super) fn handle_handshake_cookie(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        let Some(reply) = yip_wire::cookie::CookieReply::decode(dg) else {
            return DispatchOut::None;
        };
        let cert = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        let target = self.peers.iter().position(|p| match &p.state {
            PeerSessionState::Handshaking(h) => !h.via_relay && h.target == src,
            PeerSessionState::Established(e) => e
                .rekey
                .as_ref()
                .is_some_and(|rk| !rk.via_relay && rk.target == src),
            PeerSessionState::Idle => false,
        });
        let Some(idx) = target else {
            return DispatchOut::None;
        };
        let pubkey = self.peers[idx].pubkey;
        let (hs, init_pkt, last_sent_ms) = match &mut self.peers[idx].state {
            PeerSessionState::Handshaking(h) => (&mut h.hs, &mut h.init_pkt, &mut h.last_sent_ms),
            PeerSessionState::Established(e) => {
                let Some(rk) = e.rekey.as_mut() else {
                    return DispatchOut::None;
                };
                (&mut rk.hs, &mut rk.init_pkt, &mut rk.last_sent_ms)
            }
            PeerSessionState::Idle => unreachable!("matched a handshake in flight above"),
        };
        let Some(eph) = in_flight_ephemeral(init_pkt) else {
            return DispatchOut::None;
        };
        if !yip_crypto::cookie::reply_tag_ok(&pubkey, &eph, &reply.cookie, &reply.tag) {
            return DispatchOut::None;
        }
        let pkt = match hs.rebuild_with_cookie(&reply.cookie, &cert) {
            Ok(pkt) => pkt,
            Err(e) => {
                eprintln!("peer_manager: not answering a handshake cookie: {e}");
                return DispatchOut::None;
            }
        };
        init_pkt.clone_from(&pkt);
        *last_sent_ms = now_ms;
        hs.rebuilt_ms = now_ms;
        let frag_len = handshake_frag_len_for(self.max_egress_len);
        self.egress.clear();
        for p in handshake_packets(&pkt, frag_len) {
            self.egress.push(EgressDatagram {
                fate: 0,
                dst: src,
                bytes: p,
                df_clear: true,
            });
        }
        DispatchOut::Udp(&self.egress)
    }

    /// Our own attempt goes on instead of an Init of peer `idx` that lost the
    /// tie: remember the newest one, so that it opens nothing once ours has
    /// (see [`Self::forget_ignored_inits`]). Only one this node would have
    /// taken counts.
    pub(super) fn note_ignored_init(&mut self, idx: usize, ts: &[u8; 12], cert: &[u8]) {
        let pk = self.peers[idx].pubkey;
        if self.ts_is_fresh(idx, ts) && (self.is_root(pk) || self.responder_cert_ok(cert, pk)) {
            let newest = &mut self.peers[idx].glare_init_ts;
            *newest = (*newest).max(Some(*ts));
        }
    }

    /// Our own handshake with peer `idx` completed: the Inits it sent
    /// meanwhile are done with, and count as accepted. While ours has not
    /// completed they do not: the peer may be repeating one of them, and an
    /// idle node has to answer it.
    pub(super) fn forget_ignored_inits(&mut self, idx: usize) {
        let peer = &mut self.peers[idx];
        peer.last_accepted_init_ts = peer.last_accepted_init_ts.max(peer.glare_init_ts.take());
        peer.last_rekey_init_ms = None;
    }

    /// Who sent `dg`, a datagram on a connection nobody has proven to own,
    /// without changing anything about that peer: `None` if it does not say,
    /// or if [`Self::on_udp`] will not open it either. Under load only an
    /// Init with a valid cookie is opened, as there (#566).
    pub(crate) fn peek_provisional_sender(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> Option<[u8; 32]> {
        let opened;
        let dg = match self.obf_key {
            Some(key) => {
                let (ptype, body) = yip_obf::deobfuscate(&key, dg)?;
                opened = [&[ptype][..], &body[..]].concat();
                &opened[..]
            }
            None => dg,
        };
        let &ptype = dg.first()?;
        let plain;
        let init = if ptype == PacketType::HandshakeInit as u8 {
            if !crate::handshake::init_mac1_ok(&self.mac1_key, dg)
                || self.handshake_load.loaded(now_ms, self.cookie_threshold)
            {
                return None;
            }
            dg
        } else if ptype == PacketType::HandshakeInitCookie as u8 {
            if !crate::handshake::init_mac1_ok(&self.mac1_key, dg) {
                return None;
            }
            let body = yip_wire::cookie::split_mac1(dg)?;
            let (cookie, msg1) = yip_wire::cookie::decode_init_with_cookie(body)?;
            let eph = yip_wire::cookie::msg1_ephemeral(msg1)?;
            self.cookie_jar.verify(now_ms, src, &eph, &cookie)?;
            plain = [
                &[PacketType::HandshakeInit as u8][..],
                msg1,
                &dg[body.len()..],
            ]
            .concat();
            &plain[..]
        } else {
            // Data names its session, at the cost of a hash for each.
            // A control packet does not.
            if ptype != PacketType::Data as u8 && ptype != PacketType::SteeredData as u8 {
                return None;
            }
            return self.peers.iter().find_map(|p| match &p.state {
                PeerSessionState::Established(epochs) if epochs.may_open(dg) => Some(p.pubkey),
                _ => None,
            });
        };
        let (_, _, remote_static, _) = HandshakeState::start_responder_with_kem_and_seed(
            &self.local_priv,
            self.local_pq_seed.as_deref(),
            init,
            &[],
            self.default_kem,
        )
        .ok()?;
        Some(remote_static)
    }

    /// An authenticated Init for a rekey that already completed needs
    /// no reply. Consume its label and any cookie before it can change
    /// the peer's path or install another epoch (#605).
    pub(super) fn confirmed_rekey_repeat(
        &mut self,
        idx: usize,
        init_eph: [u8; 32],
        init_ts: [u8; 12],
        cookie_issued: Option<u64>,
        now_ms: u64,
    ) -> bool {
        if matches!(&self.peers[idx].state, PeerSessionState::Established(e)
            if e.confirmed_init_eph.contains(&Some(init_eph)))
        {
            self.note_repeated_init(idx, init_ts, cookie_issued, now_ms);
            return true;
        }
        false
    }

    /// Remember the label of an Init from peer `idx`, whatever becomes of it,
    /// and say whether it is newer than all before.
    pub(super) fn note_init_seen(&mut self, idx: usize, ts: [u8; 12]) -> bool {
        let seen = &mut self.peers[idx].last_seen_init_ts;
        let newest = seen.is_none_or(|last| ts > last);
        if newest {
            *seen = Some(ts);
        }
        newest
    }

    /// Judge an Init from peer `idx`, which has a live session: a repeat or a
    /// stale one first, and only then its certificate, so that an old Init
    /// can neither end the session nor install the certificate it carries.
    /// `newest` is [`Self::note_init_seen`]'s answer for it. Changes nothing.
    pub(super) fn judge_init(
        &self,
        idx: usize,
        init_eph: &[u8; 32],
        init_ts: &[u8; 12],
        cookie_issued: Option<u64>,
        newest: bool,
        cert: &[u8],
    ) -> InitVerdict {
        let peer = &self.peers[idx];
        let answered = peer.cached_resp_init_eph.as_ref() == Some(init_eph)
            || matches!(&peer.state, PeerSessionState::Established(epochs)
                if epochs.next_cached_resp_for(init_eph).is_some());
        if answered {
            return InitVerdict::Repeat;
        }
        if self.init_ts_gate(idx, init_ts, cookie_issued) == InitTs::Miss {
            return InitVerdict::Stale;
        }
        if !self.is_root(peer.pubkey) && self.cert_undecodable(cert) {
            return InitVerdict::Refused {
                ends_session: false,
            };
        }
        if !self.is_root(peer.pubkey) && !self.responder_cert_ok(cert, peer.pubkey) {
            return InitVerdict::Refused {
                ends_session: newest,
            };
        }
        InitVerdict::Fresh
    }

    /// Tear down a peer's live session: remove every `conn_tag` it holds
    /// (current + any in-flight `next` + grace `previous`) from `by_tag`, and
    /// revert the peer to `Idle`. Idempotent for a non-Established peer.
    /// Re-admission is guarded by the cold-start cert check, so a revoked
    /// peer cannot re-establish.
    /// Tear down peer `idx`'s session and return it to `Idle`. The path
    /// state machine is reset too (#395): left `committed` from the old
    /// session, it would never start another lookup, punch or handshake, so
    /// the next packet to the peer would wait forever.
    pub(super) fn drop_session(&mut self, idx: usize, now_ms: u64) {
        self.wake_peer(idx);
        let pk = self.peers[idx].pubkey;
        self.nat_forget_reopen_glare(&pk);
        // Re-announce the peer's relay to worker shards once it is back (#386),
        // and recompute the carrying mask without it (#455).
        self.peers[idx].relay_track.via = None;
        self.rerun_relay_pass();
        let was_established = matches!(self.peers[idx].state, PeerSessionState::Established(_));
        let tags: Vec<u64> = if let PeerSessionState::Established(epochs) = &self.peers[idx].state {
            let mut t = vec![epochs.current.conn_tag()];
            if let Some(n) = epochs.next.as_ref() {
                t.push(n.dp.conn_tag());
            }
            if let Some(p) = epochs.previous.as_ref() {
                t.push(p.conn_tag());
            }
            t
        } else {
            Vec::new()
        };
        for tag in tags {
            self.by_tag.remove(&tag);
        }
        self.peers[idx].state = PeerSessionState::Idle;
        self.peers[idx].clear_cached_resp();
        self.peers[idx].last_rekey_init_ms = None;
        self.peers[idx].path.reset(now_ms);
        // The RTT was the dropped session's (#558).
        self.peers[idx].rtt_us = None;
        // Its report of our address stops counting a grace period later
        // (#527), unless the session comes back first.
        let pubkey = self.peers[idx].pubkey;
        let peer_node = self.peers[idx].node;
        if was_established {
            self.mdns_rate_limiter.remove_peer(&peer_node);
            self.record_mdns_evicted_peer(peer_node);
        }
        self.reflexive.session_dropped(&pubkey, now_ms);
        self.peers[idx].admitted_cert_not_after = None;
        self.peer_stats_dirty = true;
        if self.num_shards > 1 && self.shard_id == 0 {
            self.shard_msgs
                .push(crate::sharding::ShardMsg::SessionDropped(
                    self.peers[idx].pubkey,
                ));
        }
    }

    /// Tear down peer `idx`'s session because it is no longer an admitted
    /// member (revoked, cert expired, removed): unlike an ordinary drop, its
    /// report of our address stops counting at once (#527).
    pub(super) fn revoke_session(&mut self, idx: usize, now_ms: u64) {
        self.drop_session(idx, now_ms);
        let pubkey = self.peers[idx].pubkey;
        self.reflexive.forget(&pubkey);
        self.publish_reflexive();
    }

    /// Tear down a peer's session on a worker shard when Shard 0 broadcasts
    /// [`crate::sharding::ShardMsg::SessionDropped`] (e.g. cert expiry/revocation).
    pub fn drop_shard_session(&mut self, peer_pk: &[u8; 32], now_ms: u64) {
        if let Some(idx) = self.index_of_pubkey(peer_pk) {
            self.drop_session(idx, now_ms);
        }
    }

    pub(super) fn handle_handshake_init(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        // #566: nothing is answered, not even with a cookie, unless the Init
        // ends in our `mac1`, which takes knowing our public key.
        if !crate::handshake::init_mac1_ok(&self.mac1_key, dg) {
            self.note_bad_mac1(now_ms);
            return DispatchOut::None;
        }
        self.handshake_init_core(src, dg, None, now_ms)
    }

    /// A direct `[HandshakeInit] ‖ msg1 ‖ mac1` from `src`, its `mac1`
    /// already checked, with the cookie it echoed if it came as a
    /// `HandshakeInitCookie` (#566).
    fn handshake_init_core(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        echoed: Option<EchoedCookie>,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        // #566: nothing shorter than a whole Flight 1 with its timestamp is
        // answered, so no reply is ever larger than what asked for it.
        let echoed_len = if echoed.is_some() {
            yip_crypto::cookie::COOKIE_LEN
        } else {
            0
        };
        let min_len = 1
            + self.default_kem.flight_1_base_len()
            + crate::handshake::INIT_FORM_LEN
            + crate::handshake::TAI64N_LEN
            + echoed_len
            + yip_wire::cookie::MAC1_LEN;
        let Some(init_eph) = crate::handshake::init_ephemeral(dg) else {
            return DispatchOut::None;
        };
        if dg.len() < min_len {
            self.note_short_init(dg.len(), min_len, now_ms);
            return DispatchOut::None;
        }
        if dg.len() > min_len + 2 + crate::handshake::MAX_INIT_CERT_LEN {
            return DispatchOut::None;
        }
        // #566: an Init echoing a cookie valid for its source is judged by
        // that cookie: past the load gate, limited per source by
        // `cookie_sources` (already spent above), and never by the
        // ephemeral table below, which anyone who saw the Init can fill.
        let cookie_ok = echoed.is_some_and(|c| c.issued_ms.is_some());
        // #566: without one, an ephemeral seen more often than a real
        // initiator sends it is over budget, and is not counted toward the
        // load threshold, so replaying one capture cannot push the node
        // over it. The ephemeral is not authenticated, though: a replayer
        // can spend the budget of the real initiator, whose retransmits
        // must still get through. So an over-budget Init is
        // - dropped once its source address and port has sent a few (a
        //   replayer on another address leaves the initiator's alone);
        // - under load, answered with a cookie (stateless, no larger than
        //   the Init), which the initiator echoes from its own address and
        //   which then gets it past this table and the load gate;
        // - not under load, handled like any Init within a small global
        //   allowance: no reply is new here, as a stale replay still meets
        //   the timestamp gate and a real retransmit gets its handshake;
        // - past that allowance, answered as a stale Init would be (a
        //   cookie without `obf_psk`, nothing with it, so a replayed
        //   capture under `obf_psk` still draws nothing while the node is
        //   not under load).
        if !cookie_ok && !self.init_repeats.allow(&init_eph, now_ms) {
            if !self.over_budget.source(src, now_ms) {
                return DispatchOut::None;
            }
            if self.handshake_load.loaded(now_ms, self.cookie_threshold) {
                return self.send_cookie(src, &init_eph, dg.len(), now_ms);
            }
            if !self.over_budget.handle(now_ms) {
                return self.answer_stale_init(src, &init_eph, dg.len(), now_ms);
            }
        } else {
            // #566 load gate, before any DH or KEM work: past the
            // threshold, an Init without a valid cookie gets one and
            // nothing else. Counting it is the only state it touches.
            let loaded = self.handshake_load.note(now_ms, self.cookie_threshold);
            if loaded && !cookie_ok {
                return self.send_cookie(src, &init_eph, dg.len(), now_ms);
            }
        }
        // Present our cert in msg2 (2c); empty when membership is None. With
        // it, tell the initiator the address its Init came from (#527): this
        // Init arrived directly, so `src` is its public (NAT) address.
        let cert = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        if cert.len() > crate::handshake::MAX_INIT_CERT_LEN {
            return DispatchOut::None;
        }
        let mut resp_payload = crate::handshake::frame_resp_payload(&cert, Some(src));
        // The field must not cost an obfuscated msg2 its padding: past
        // `OBF_MTU_BUDGET` it gets none, and a padded handshake is what tells
        // the network key's wrapping apart (#472). It goes only when it is
        // what takes the padding away (e.g. a routed cert and IPv6 address); a
        // cert too large to be padded anyway keeps it, as it costs nothing.
        if self.obf_key.is_some() {
            let pad = |len: usize| {
                obf_pad_max(
                    PacketType::HandshakeResp as u8,
                    crate::handshake::resp_pkt_len(len, self.default_kem),
                )
            };
            let bare = crate::handshake::frame_resp_payload(&cert, None);
            if pad(resp_payload.len()) == 0 && pad(bare.len()) > 0 {
                if !self.obf_report_dropped_logged {
                    self.obf_report_dropped_logged = true;
                    eprintln!(
                        "yipd: obf: a handshake response has no room for the address the \
                         initiator was seen at; that peer learns its public address from \
                         others (logged once)"
                    );
                }
                resp_payload = bare;
            }
        }
        if !self.handshake_reply_fits(
            crate::handshake::resp_pkt_len(resp_payload.len(), self.default_kem),
            dg.len(),
            false,
        ) {
            return DispatchOut::None;
        }
        let started = HandshakeState::start_responder_with_kem_and_seed(
            &self.local_priv,
            self.local_pq_seed.as_deref(),
            dg,
            &resp_payload,
            self.default_kem,
        );
        let (established, resp_pkt, remote_static, initiator_payload) = match started {
            Ok(t) => t,
            Err(e) => {
                eprintln!("peer_manager: start_responder failed: {e}");
                self.metrics.record_handshake_failure();
                return DispatchOut::None;
            }
        };

        if !crate::handshake::init_padding_matches_kem(&initiator_payload, self.default_kem) {
            return DispatchOut::None;
        }
        // Split the anti-replay label and any authenticated padding off
        // before certificate admission.
        // Too short to hold the label ⇒ malformed ⇒ fail closed. #566: the
        // form byte must match the outer type, which is not authenticated
        // (a mismatch is dropped here, before anything reads the cert). An
        // Init that echoed a cookie carries [form || ts || cookie || cert],
        // and the cookie inside must be the one outside. Only then may a valid cookie stand in for a
        // stale ts: a replayer cannot seal it into msg1 without the
        // initiator's static key.
        let (init_ts, initiator_cert, cookie_issued) = match echoed {
            None => {
                let Some((ts, cert)) = crate::handshake::parse_init_payload(&initiator_payload)
                else {
                    return DispatchOut::None;
                };
                (ts, cert, None)
            }
            Some(outer) => {
                let Some((ts, inner, cert)) =
                    crate::handshake::parse_init_payload_with_cookie(&initiator_payload)
                else {
                    return DispatchOut::None;
                };
                if !yip_crypto::cookie::cookies_equal(&inner, &outer.cookie) {
                    return DispatchOut::None;
                }
                (ts, cert, outer.issued_ms)
            }
        };

        // Admission: a configured/root/already-admitted peer (static-key match)
        // OR — with membership enabled — the initiator presented a valid
        // CA-signed cert covering its static key (`remote_static`). A cert-admit
        // of a not-yet-known peer runs `admit_member` before completing. Neither
        // path → drop with NO reply, PRE-session, exactly like 2a's allowlist
        // drop. Membership only supplies a candidate; the Noise session that
        // `start_responder` just built still gates admission (anti-hijack).
        let idx = match self.index_of_pubkey(&remote_static) {
            Some(i) => i,
            None => {
                let cert_admits = self.membership.as_ref().is_some_and(|m| {
                    Cert::decode(initiator_cert)
                        .is_some_and(|cert| m.verify_cert(&cert, &remote_static, now_secs()))
                });
                if !cert_admits {
                    // Not a configured peer and no valid cert: drop, no peer.
                    return DispatchOut::None;
                }
                // #566: the timestamp gate before the member gets an entry,
                // so a miss creates none. Its first Init is judged against
                // the boot floor, as `accept_fresh_init` would.
                if init_ts <= self.boot_floor_ts && cookie_issued.is_none() {
                    eprintln!("peer_manager: stale/replayed Init refused (boot floor gate)");
                    return self.answer_stale_init(src, &init_eph, dg.len(), now_ms);
                }
                // Admit the cert-verified member (endpoint learned from `src`
                // in the establish arm below). Cert carries no endpoints.
                self.admit_member(remote_static, Vec::new(), now_ms);
                match self.index_of_pubkey(&remote_static) {
                    Some(i) => i,
                    None => return DispatchOut::None,
                }
            }
        };

        let newest = self.note_init_seen(idx, init_ts);
        if self.confirmed_rekey_repeat(idx, init_eph, init_ts, cookie_issued, now_ms) {
            return DispatchOut::None;
        }

        // #568: a peer on a relayed session that now reaches this node
        // directly, with a new handshake (not a retransmit of the one that
        // built the session), a valid certificate and a timestamp newer
        // than every Init accepted from it, gets the direct session as the
        // `next` epoch, as a rekey would. The relayed session keeps the
        // traffic until the peer sends on the new epoch directly
        // (`follow_next_path`); a direct handshake that never completes
        // costs it nothing. As in the #34 relay adoption, an earlier
        // accepted Init is required as the baseline for "newer". A
        // retransmit of that handshake gets its answer again.
        let last = self.peers[idx].last_accepted_init_ts;
        let fresh = last.is_some_and(|last| init_ts > last);
        if self.peers[idx].relay
            && matches!(self.peers[idx].state, PeerSessionState::Established(_))
            && (fresh || last == Some(init_ts))
        {
            if self.peers[idx].cached_resp_init_eph == Some(init_eph)
                || (!self.is_root(remote_static) && self.cert_undecodable(initiator_cert))
                || !(self.is_root(remote_static)
                    || self.responder_cert_ok(initiator_cert, remote_static))
            {
                return DispatchOut::None;
            }
            // A rebuilt Init of a round already taken (same ephemeral, newer
            // timestamp) gets that round's answer again: `next` stays the
            // session of the first version, and so does the path's tag.
            let repeat = matches!(
                &self.peers[idx].state,
                PeerSessionState::Established(e) if e.next_cached_resp_for(&init_eph).is_some()
            );
            if fresh && !repeat && !self.rekey_init_rate_limited(idx, now_ms) {
                if let Some(cert) = Cert::decode(initiator_cert) {
                    self.peers[idx].admitted_cert_not_after = Some(cert.not_after);
                    self.install_cert_routes(remote_static, &cert);
                }
                eprintln!(
                    "yipd: a peer on the relay reached this node directly: trying the direct path"
                );
                self.peers[idx].next_path = Some(super::NextPath {
                    conn_tag: conn_tag_from_keys(&established.auth_key, &established.hp_key),
                    relay: false,
                    addr: src,
                });
            }
            return self.rekey_init_core(
                idx,
                established,
                resp_pkt,
                init_eph,
                init_ts,
                cookie_issued,
                dg.len(),
                src,
                false,
                now_ms,
            );
        }

        // `start_responder` above drew a fresh Noise ephemeral, so `established`
        // is a BRAND-NEW session distinct from any we already hold — installing
        // it unconditionally would silently rekey. Branch on our current state
        // with that in mind.
        match &self.peers[idx].state {
            // Already `Established` (9a): this `Init` is either (a) a
            // duplicate/retransmit of the ORIGINAL completing handshake
            // (peer hasn't seen our reply yet) or a peer restart, or (b) a
            // genuine mid-session rekey `Init` from the peer
            // (`drive_rekey_schedule`'s counterpart on their side).
            // `PeerManager::accept_fresh_init` (#34) is the discriminator: a
            // rekey Init's `ts` must be strictly newer than the greatest
            // label we have ever accepted from this peer, else it is (a) — a
            // retransmit/replay/backwards-clock peer — handled by
            // `handle_rekey_init`'s cached-resp dedup (case 1/2) when it IS a
            // retransmit, or silently dropped otherwise. `handle_rekey_init`
            // owns the (b) path.
            //
            // `init_eph`: `start_responder` above already parsed `dg`'s
            // msg1 successfully, and Noise-IK's msg1 leads with the
            // unencrypted `e` token, so `dg[1..33]` is guaranteed present —
            // this is the same per-round identity `handle_rekey_init` uses
            // to deduplicate retransmitted Inits (9a final review).
            // Only complete a DIRECT rekey Init when this peer's live path is
            // NOT relay (final review, Important): a relay peer receiving a
            // direct Init (e.g. `peers[idx].relay == true` but the peer
            // somehow reached us directly) must NOT complete via this
            // direct-addressed core — its Inits are meant to arrive relayed.
            // Fail-closed drop instead, mirroring the guard in
            // `relayed_handshake_init`; `current` stays untouched.
            PeerSessionState::Established(_) if !self.peers[idx].relay => {
                // #41: a mid-session rekey Init must carry a currently-valid cert
                // (mesh mode). A revoked/expired member presenting a stale cert
                // loses its session within a rekey interval instead of at process
                // restart. A payload that holds no certificate at all proves
                // nothing about revocation: drop it.
                match self.judge_init(
                    idx,
                    &init_eph,
                    &init_ts,
                    cookie_issued,
                    newest,
                    initiator_cert,
                ) {
                    // `handle_rekey_init` answers it from the cache.
                    InitVerdict::Repeat => {}
                    InitVerdict::Stale => {
                        return self.answer_stale_init(src, &init_eph, dg.len(), now_ms);
                    }
                    InitVerdict::Refused { ends_session } => {
                        if ends_session {
                            self.revoke_session(idx, now_ms);
                        }
                        return DispatchOut::None;
                    }
                    InitVerdict::Fresh => {
                        if self.rekey_init_rate_limited(idx, now_ms) {
                            return DispatchOut::None;
                        }
                        self.proven_sender = Some(self.peers[idx].pubkey);
                        if let Some(cert) = Cert::decode(initiator_cert) {
                            self.peers[idx].admitted_cert_not_after = Some(cert.not_after);
                            self.install_cert_routes(remote_static, &cert);
                        }
                    }
                }
                self.handle_rekey_init(
                    idx,
                    src,
                    established,
                    resp_pkt,
                    init_ts,
                    init_eph,
                    cookie_issued,
                    dg.len(),
                    now_ms,
                )
            }
            PeerSessionState::Established(_) => DispatchOut::None,
            // Glare: both sides initiated simultaneously (e.g. the TUN's IPv6
            // autoconf multicast races the peer's traffic at startup). Break
            // the tie deterministically by static-key order so both converge on
            // ONE session: the larger public key adopts the responder role
            // (accepts this `Init`); the smaller key is the designated
            // initiator and ignores the competing `Init`, keeping its own
            // attempt (it completes when the peer's `[HandshakeResp]` arrives),
            // unless it is punching toward another address (below).
            PeerSessionState::Handshaking(_) if self.local_pub < self.peers[idx].pubkey => {
                self.note_ignored_init(idx, &init_ts, initiator_cert);
                let PeerSessionState::Handshaking(h) = &self.peers[idx].state else {
                    unreachable!("matched above")
                };
                // The peer's Init came from where ours does not go, while
                // punching (#568): behind a symmetric NAT, its handshake
                // reached us from the new mapping our prediction datagrams
                // opened, and ours, aimed at the mapping the relay saw, is
                // lost. The Init proved the peer's key from `src`: send ours
                // there instead (fresh), and the peer answers it.
                // Only once ours has had a retry's time to be answered where
                // it went (a peer that answered it completes it); only from
                // the IP address the relay sees the peer at or one it
                // signed; only with a cert the Idle arm would admit; and
                // only for an Init newer than the last one that moved the
                // punch, so a captured Init cannot move it again. A peer
                // that rebuilds its Init (#568) can move it once per version
                // (at most 8 per attempt), still bounded by the punch stage,
                // the retry's age, the address check and the cert.
                let retarget = !h.via_relay
                    && h.target != src
                    && now_ms.saturating_sub(h.started_ms) >= HANDSHAKE_RETRY_MS
                    && self.peers[idx].path.stage() == PathStage::Punching
                    && self.nat_src_plausible(idx, src)
                    && self.peers[idx].last_retarget_ts.is_none_or(|t| init_ts > t)
                    && (self.is_root(remote_static)
                        || self.responder_cert_ok(initiator_cert, remote_static))
                    && self.accept_fresh_init(idx, &init_ts);
                if retarget {
                    eprintln!(
                        "yipd: NAT: a punching peer's handshake came from a new mapping: \
                         punching there"
                    );
                    self.peers[idx].last_retarget_ts = Some(init_ts);
                    self.peers[idx].path.on_peer_candidate(src, now_ms);
                    self.peers[idx].state = PeerSessionState::Idle;
                    if let Some(dgs) = self.begin_handshake(idx, src, false, now_ms) {
                        self.peers[idx].retarget_to = Some((src, now_ms));
                        self.egress.clear();
                        self.egress.extend(dgs);
                        return DispatchOut::Udp(&self.egress);
                    }
                }
                DispatchOut::None
            }
            // `Idle` (no competition — whoever initiates first wins, preserving
            // lazy establishment) or `Handshaking` with the larger key (adopt
            // responder role): admit this session.
            PeerSessionState::Idle | PeerSessionState::Handshaking(_) => {
                // #41: re-admission gate. A tabled mesh peer re-establishing
                // (its session was dropped by the rekey re-verify or the
                // liveness sweep) must present a currently-valid cert, else a
                // revoked member reconnects by static-key match (flapping, not
                // revocation). Always-admit ROOTS are exempt (as in the #41
                // sweep). No-op for pure 2a/2b: `responder_cert_ok` returns
                // `true` when membership is `None`.
                if !self.is_root(remote_static)
                    && !self.responder_cert_ok(initiator_cert, remote_static)
                {
                    return DispatchOut::None;
                }
                // #34: gate endpoint learning on a fresh accept. A cold-start
                // (Idle) peer's first-ever Init is always fresh
                // (`last_accepted_init_ts` is `None`); a peer that reached
                // `Idle` again after `drop_session` (revocation/liveness/
                // give-up) still remembers the greatest label it ever
                // accepted, so a replayed OLD Init cannot resurrect it and
                // hijack `endpoint` toward a spoofed source.
                // #566: a miss may be answered with a cookie
                // (`cookie_on_stale`): the initiator is authenticated, and
                // only its clock is off (or this is a replay, whose sender
                // cannot use the cookie).
                let verdict = self.init_ts_gate(idx, &init_ts, cookie_issued);
                if verdict == InitTs::Miss {
                    return self.answer_stale_init(src, &init_eph, dg.len(), now_ms);
                }
                if self.nat_answer_wait(idx, now_ms) {
                    eprintln!(
                        "yipd: NAT: answered the handshake of the member that looked this node up"
                    );
                }
                let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
                let sess_obf = self.session_obf_key_for(&established.hp_key);
                let mut dp = self.new_dataplane(established, conn_tag, src, None);

                self.peers[idx].session_obf_key = sess_obf;
                self.set_endpoint(idx, Some(src)); // learn the observed endpoint
                self.record_accepted_init(idx, init_ts, verdict, now_ms);
                let decoded_init_cert = Cert::decode(initiator_cert);
                self.peers[idx].admitted_cert_not_after =
                    decoded_init_cert.as_ref().map(|c| c.not_after);
                if let Some(ref cert) = decoded_init_cert {
                    self.install_cert_routes(remote_static, cert);
                }
                self.peers[idx].cached_resp = Some(resp_pkt.clone());
                self.peers[idx].cached_resp_init_eph = Some(init_eph);
                self.peers[idx].cached_resp_at_ms = Some(now_ms);
                self.peers[idx].cached_resp_src =
                    Some(SocketAddr::new(src.ip().to_canonical(), src.port()));
                self.by_tag.insert(dp.conn_tag(), idx);
                // Commit the path we completed over. `src` is a direct address
                // (this arm is only reached for non-relayed inits — relayed
                // inits go through `relayed_handshake_init`), so the kind is
                // Direct (stage Direct) or Punched (stage Punching).
                let kind = Self::kind_for_stage(self.peers[idx].path.stage());
                self.peers[idx].path.committed(kind);
                self.peers[idx].path_kind = Some(kind);
                // A non-relayed init completed: this is a direct/punched
                // session. Clear any stale `relay` flag left by an earlier
                // escalation whose relayed attempt this direct/punch completion
                // raced (else `on_tun`/`tick` would relay-wrap direct egress).
                self.peers[idx].relay = false;
                self.proven_sender = Some(self.peers[idx].pubkey);

                self.egress.clear();
                self.emit_handshake_reply(idx, src, &resp_pkt, false);
                let pending = std::mem::take(&mut self.peers[idx].pending_tun);
                for inner in &pending {
                    self.peers[idx].tx_bytes += inner.len() as u64;
                    self.peers[idx].tx_packets += 1;
                    self.metrics.record_tx(inner.len() as u64, 1);
                    let out = dp.on_tun_packet(inner, now_ms);
                    self.metrics.record_fec_tx(out.len() as u64);
                    self.egress.extend(out.iter().cloned());
                }
                let epoch_set = Box::new(crate::epoch::EpochSet::new(dp, now_ms));
                self.peers[idx].state = PeerSessionState::Established(epoch_set);
                self.record_new_epoch(idx);
                // #568: a direct session is up: a dropped relayed
                // handshake is done with.
                let pk = self.peers[idx].pubkey;
                self.nat_forget_retired(&pk);
                self.metrics.record_handshake_success();
                self.peer_stats_dirty = true;

                DispatchOut::Udp(&self.egress)
            }
        }
    }

    /// Handle an incoming `[HandshakeResp]`: either complete an in-flight
    /// rekey for an already-`Established` peer (9a Task 4), or — the
    /// cold-start path — find the `Handshaking` peer whose endpoint matches
    /// `src`, read the reply, transition to `Established`, and drain any
    /// buffered `pending_tun`. A reply that does not open is ignored: the
    /// dial goes on.
    pub(super) fn handle_handshake_resp(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if let Some(idx) = self.peers.iter().position(|p| {
            matches!(
                &p.state,
                PeerSessionState::Established(epochs)
                    if epochs
                        .rekey
                        .as_ref()
                        .is_some_and(|rk| !rk.via_relay && rk.target == src)
            )
        }) {
            return self.handle_rekey_resp(idx, dg, now_ms);
        }

        let Some(idx) = self.peers.iter().position(|p| {
            p.endpoint == Some(src) && matches!(p.state, PeerSessionState::Handshaking(_))
        }) else {
            return DispatchOut::None;
        };

        let PeerSessionState::Handshaking(dial) = &mut self.peers[idx].state else {
            return DispatchOut::None;
        };
        // Anyone can send a reply: only one that opens ends the dial.
        let responder_payload = match dial.hs.read_reply(dg, now_ms) {
            Ok(payload) => payload,
            Err(e) => {
                if dial.hs.first_refusal() {
                    eprintln!("peer_manager: ignored a handshake reply that does not open: {e}");
                    self.metrics.record_handshake_failure();
                }
                return DispatchOut::None;
            }
        };
        let old_state = std::mem::replace(&mut self.peers[idx].state, PeerSessionState::Idle);
        let PeerSessionState::Handshaking(handshaking) = old_state else {
            unreachable!("index was matched against PeerSessionState::Handshaking above");
        };

        let first_init = handshaking.hs.cookie_rebuilds() == 0;
        match handshaking.hs.establish() {
            Ok(established) => {
                let (responder_payload, observed) =
                    crate::handshake::parse_resp_payload(&responder_payload);
                if !self.is_root(self.peers[idx].pubkey)
                    && !self.responder_cert_ok(responder_payload, self.peers[idx].pubkey)
                {
                    // Responder failed to prove membership: do not establish.
                    // State was already reverted to `Idle`; `pending_tun` stays
                    // queued for the next attempt.
                    eprintln!("peer_manager: responder cert rejected");
                    return DispatchOut::None;
                }
                let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
                let sess_obf = self.session_obf_key_for(&established.hp_key);
                // `idx` was matched above via `p.endpoint == Some(src)`, so `src`
                // is exactly this peer's endpoint.
                let mut dp = self.new_dataplane(established, conn_tag, src, None);
                self.by_tag.insert(dp.conn_tag(), idx);
                self.peers[idx].session_obf_key = sess_obf;
                let decoded_resp_cert = Cert::decode(responder_payload);
                self.peers[idx].admitted_cert_not_after =
                    decoded_resp_cert.as_ref().map(|c| c.not_after);
                if let Some(ref cert) = decoded_resp_cert {
                    let pk = self.peers[idx].pubkey;
                    self.install_cert_routes(pk, cert);
                }
                // The responder is authenticated (Noise IK) and admitted:
                // count its report of our address (#527).
                self.learn_reflexive(idx, observed, now_ms);
                // `src` == this peer's `endpoint` (matched above). Commit the
                // path stage we completed over (Direct or Punched); a relayed
                // resp is handled by `relayed_handshake_resp` instead.
                self.set_endpoint(idx, Some(src));
                let kind = Self::kind_for_stage(self.peers[idx].path.stage());
                self.peers[idx].path.committed(kind);
                self.peers[idx].path_kind = Some(kind);
                // Non-relayed resp completed a direct/punched session: clear any
                // stale `relay` flag from a raced escalation (see the mirror in
                // `handle_handshake_init`).
                self.peers[idx].relay = false;
                self.proven_sender = Some(self.peers[idx].pubkey);
                // A resent Init's reply may answer an earlier copy: the
                // round trip is known only if the Init went out once (#558),
                // and was not rebuilt for a cookie, however fast that came.
                let rtt = (first_init && handshaking.last_sent_ms == handshaking.started_ms)
                    .then(|| (self.ping_clock)().saturating_sub(handshaking.sent_us));
                self.record_rtt(idx, rtt);

                self.egress.clear();
                self.egress_peer = Some(idx);
                let pending = std::mem::take(&mut self.peers[idx].pending_tun);
                for inner in &pending {
                    self.peers[idx].tx_bytes += inner.len() as u64;
                    self.peers[idx].tx_packets += 1;
                    self.metrics.record_tx(inner.len() as u64, 1);
                    let out = dp.on_tun_packet(inner, now_ms);
                    self.metrics.record_fec_tx(out.len() as u64);
                    self.egress.extend(out.iter().cloned());
                }
                // #568: one frame on the new session even with nothing
                // queued, so a responder that kept a relayed session until
                // this one is used moves to it at once.
                if pending.is_empty() {
                    self.egress
                        .extend(dp.on_tun_packet(&[], now_ms).iter().cloned());
                }
                let epoch_set = Box::new(crate::epoch::EpochSet::new(dp, now_ms));
                self.peers[idx].state = PeerSessionState::Established(epoch_set);
                self.forget_ignored_inits(idx);
                self.record_new_epoch(idx);
                // #568: a direct session is up: a dropped relayed
                // handshake is done with.
                let pk = self.peers[idx].pubkey;
                self.nat_forget_retired(&pk);
                self.metrics.record_handshake_success();
                self.peer_stats_dirty = true;

                if self.egress.is_empty() {
                    DispatchOut::None
                } else {
                    DispatchOut::Udp(&self.egress)
                }
            }
            Err(e) => {
                eprintln!("peer_manager: handshake failed: {e}");
                self.metrics.record_handshake_failure();
                // State was already reverted to `Idle` above (via the
                // `mem::replace`); `pending_tun` stays queued and the next
                // `on_tun` call will start a fresh handshake.
                DispatchOut::None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::testutil::*;
    use ed25519_dalek::SigningKey;
    use yip_crypto::generate_keypair;
    use yip_membership::RootSet;

    #[test]
    fn membership_budget_covers_each_fragment_boundary_and_the_largest_reply() {
        use crate::handshake::{frame_member_init_payload, resp_pkt_len, MAX_INIT_CERT_LEN};
        use yip_crypto::PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        let mut pm = test_peer_manager();
        let cookie = [9; yip_crypto::cookie::COOKIE_LEN];
        for kem in [MlKem512, MlKem768, MlKem1024] {
            let init_len = |cert: &[u8], echo| {
                1 + kem.flight_1_base_len()
                    + frame_member_init_payload(kem, cert, if echo { Some(&cookie) } else { None })
                        .len()
                    + yip_wire::cookie::MAC1_LEN
            };
            let member = init_len(b"c", false);
            let bare = init_len(&[], false);
            assert_eq!(init_len(b"c", true), member + cookie.len());
            assert_eq!(init_len(&[], true), bare + cookie.len());
            // Even a cookie retry fits three relay packets at the raw UDP
            // limit. The normalized request above excludes its outer cookie.
            let max_relay_chunk =
                handshake_frag_len_for_path(None, true) - yip_wire::fragment::FRAGMENT_HEADER_LEN;
            assert!(member + 2 * cookie.len() <= 3 * max_relay_chunk + 1);
            for obf in [false, true] {
                pm.set_obf_psk(obf.then_some([7; 32]));
                // UDP uses 1400, QUIC 1162 without obfuscation. Also cover
                // each split below QUIC down to a forced 600-byte limit.
                let minimum = if obf { 1162 } else { 600 };
                for limit in minimum..=1400 {
                    pm.set_max_egress_len(limit);
                    for relay in [false, true] {
                        let max_payload = MAX_INIT_CERT_LEN + if relay { 0 } else { 21 };
                        assert!(
                            pm.handshake_reply_fits(resp_pkt_len(max_payload, kem), member, relay),
                            "{kem} limit={limit}, relay={relay}, obf={obf}"
                        );
                        assert!(pm.handshake_reply_fits(resp_pkt_len(0, kem), bare, relay));
                        assert!(!pm.handshake_reply_fits(
                            resp_pkt_len(max_payload, kem),
                            bare,
                            relay
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn reply_budget_accepts_exact_relay_and_minimum_fragment_limits() {
        use yip_wire::fragment::FRAGMENT_HEADER_LEN;
        let mut pm = test_peer_manager();
        let reply = crate::handshake::resp_pkt_len(0, pm.default_kem);
        let wrapped = reply + usize::try_from(relay::RELAY_SEND_OVERHEAD).unwrap();
        assert!(pm.handshake_reply_fits(reply, wrapped, true));
        assert!(!pm.handshake_reply_fits(reply, wrapped - 1, true));

        let limit = FRAGMENT_HEADER_LEN + 64;
        pm.set_max_egress_len(limit);
        let wire = (reply - 1) + (reply - 1).div_ceil(64) * FRAGMENT_HEADER_LEN;
        assert!(pm.handshake_reply_fits(reply, wire, false));
        assert!(!pm.handshake_reply_fits(reply, wire - 1, false));
        pm.set_max_egress_len(limit - 1);
        assert!(!pm.handshake_reply_fits(reply, usize::MAX, false));
    }

    #[test]
    fn direct_init_accepts_the_last_cert_byte_before_counting_load() {
        let local = generate_keypair();
        let peer = generate_keypair();
        let src = "192.0.2.1:2000".parse().unwrap();
        let (mut pm, _) = pm_with_mock_rdv(&local, &[PeerConfig::new(peer.public, Some(src))]);
        let cert = vec![7; crate::handshake::MAX_INIT_CERT_LEN];
        let payload = crate::handshake::frame_member_init_payload(pm.default_kem, &cert, None);
        let (_, init) =
            HandshakeState::start_initiator(&peer.private, &local.public, &payload).unwrap();
        // The core receives the complete Init after the outer check.
        // A longer frame must leave the load counter untouched.
        let mut longer = init.clone();
        longer.push(0);
        assert!(matches!(
            pm.handshake_init_core(src, &longer, None, 1),
            DispatchOut::None
        ));
        assert_eq!(pm.handshake_load.current, 0);
        assert!(matches!(
            pm.handshake_init_core(src, &init, None, 2),
            DispatchOut::Udp(_)
        ));
        assert_eq!(pm.handshake_load.current, 1);
    }

    #[test]
    fn direct_reply_accepts_exactly_the_maximum_own_certificate() {
        use crate::handshake::{frame_member_init_payload, MAX_INIT_CERT_LEN};
        use ed25519_dalek::Signer;
        use yip_membership::cert::cert_signing_body;

        let local = generate_keypair();
        let root = generate_keypair();
        let ca = test_ca();
        let key = SigningKey::from_bytes(&[201; 32]);
        let root_ep = "198.51.100.1:51820".parse().unwrap();
        let payload = frame_member_init_payload(
            yip_crypto::PqKemAlgorithm::MlKem768,
            &vec![7; MAX_INIT_CERT_LEN],
            None,
        );
        let (_, init) =
            HandshakeState::start_initiator(&root.private, &local.public, &payload).unwrap();
        for len in [MAX_INIT_CERT_LEN, MAX_INIT_CERT_LEN + 1] {
            let mut cert = mk_cert(&ca, local.public, key.verifying_key().to_bytes());
            let mut encoded = Vec::new();
            cert.encode(&mut encoded);
            cert.tags.push((0xfe, vec![0; len - encoded.len() - 3]));
            cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
            let membership = Membership::new(
                vec![ca.verifying_key().to_bytes()],
                TEST_NET,
                cert,
                key.to_bytes(),
                yip_membership::RootSet {
                    roots: vec![(root.public, root_ep)],
                    ..empty_roots()
                },
                vec![],
            );
            assert_eq!(membership.own_cert_bytes().len(), len);
            let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[], membership);
            let out = pm.handshake_init_core(root_ep, &init, None, 1);
            assert_eq!(
                matches!(out, DispatchOut::Udp(_)),
                len == MAX_INIT_CERT_LEN,
                "own cert len {len}"
            );
        }
    }

    #[test]
    fn reply_budget_includes_masking_and_relay_headers() {
        use crate::handshake::{resp_pkt_len, MAX_INIT_CERT_LEN};
        let peer = peer_cfg(9, "10.0.0.9:9000");
        let target = peer.endpoint.unwrap();
        let (mut pm, _) = pm_with_mock_rdv(&generate_keypair(), &[peer]);
        pm.set_obf_psk(Some([8; 32]));
        pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            buckets: vec![OBF_MTU_BUDGET],
            ..Default::default()
        });
        for relay in [false, true] {
            let mut reply = vec![0; resp_pkt_len(MAX_INIT_CERT_LEN, pm.default_kem)];
            reply[0] = u8::from(PacketType::HandshakeResp);
            pm.emit_handshake_reply(0, target, &reply, relay);
            let mut out = std::mem::take(&mut pm.egress);
            assert!(out.len() > 1);
            let limit = out
                .iter()
                .map(|d| d.bytes.len() + yip_obf::MIN_ENVELOPE + REPLY_FRAGMENT_PAD_MAX)
                .sum::<usize>();
            assert!(pm.handshake_reply_fits(reply.len(), limit, relay));
            assert!(!pm.handshake_reply_fits(reply.len(), limit - 1, relay));
            let fragments = out.len();
            pm.obf_egress(&mut out);
            assert_eq!(out.len(), fragments);
            assert!(out.iter().map(|d| d.bytes.len()).sum::<usize>() <= limit);
        }
    }

    #[test]
    fn init_padded_for_another_kem_is_dropped_before_admission() {
        use yip_crypto::PqKemAlgorithm::{MlKem512, MlKem768};
        let a = generate_keypair();
        let b = generate_keypair();
        let src = "192.0.2.1:2000".parse().unwrap();
        let mut pm = PeerManager::new(
            b.private,
            b.public,
            &[PeerConfig::new(a.public, Some(src))],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let payload = crate::handshake::frame_member_init_payload(MlKem512, b"c", None);
        let (_, init) =
            HandshakeState::start_initiator_with_kem(&a.private, &b.public, &payload, MlKem768)
                .unwrap();
        assert!(matches!(
            pm.handle_handshake_init(src, &init, 1),
            DispatchOut::None
        ));
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(pm.peers[0].last_accepted_init_ts.is_none());
    }

    #[test]
    fn handshake_init_from_unconfigured_key_is_not_admitted() {
        // A real local keypair, so a HandshakeInit correctly targeting it
        // completes the Noise handshake successfully — isolating the
        // admission check (not Noise itself) as the thing under test.
        let local_kp = generate_keypair();
        let peer_a = peer_cfg(1, "10.0.0.1:1000");
        let mut pm = PeerManager::new(
            local_kp.private,
            local_kp.public,
            &[peer_a],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        // A valid HandshakeInit from a real, but unconfigured, key.
        let stranger = generate_keypair();
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &stranger.private,
            &local_kp.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();

        let src: SocketAddr = "203.0.113.5:5".parse().unwrap();
        match pm.on_udp(src, &init_pkt, 0) {
            DispatchOut::None => {}
            _ => panic!("must not admit or reply to an unconfigured HandshakeInit"),
        }
        assert!(pm.by_tag.is_empty(), "no peer must have been admitted");
    }

    #[test]
    fn fresh_new_ephemeral_init_rebuilds_and_relearns_endpoint() {
        // #34: a peer that was Established, got dropped back to `Idle` (e.g.
        // a #41 cert-revocation sweep or the liveness sweep), but still
        // remembers the greatest ts it ever accepted, correctly REBUILDS on
        // a genuinely fresh-ts cold-start Init: new epoch, endpoint relearned
        // from the new source, `last_accepted_init_ts` advances — while the
        // old session's `by_tag` entry (evicted at drop time) stays gone.
        let kp_r = generate_keypair();
        let kp_i = generate_keypair();
        let ep_i: SocketAddr = "10.0.0.31:3100".parse().unwrap();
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

        let t1 = crate::handshake::now_tai64n();
        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &kp_i.private,
            &kp_r.public,
            &init_payload_with_ts(t1, &[]),
        )
        .unwrap();
        let resp1 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt_1, 0));
        assert_eq!(resp1.len(), 1);
        let old_tag = established_tag(&pm_r, 0).unwrap();
        assert!(pm_r.by_tag.contains_key(&old_tag));

        // Drop the session: reverts to Idle, evicts by_tag — but
        // `last_accepted_init_ts` is in-memory and survives (never reset by
        // `drop_session`).
        pm_r.drop_session(0, 0);
        assert!(matches!(pm_r.peers[0].state, PeerSessionState::Idle));
        assert!(
            !pm_r.by_tag.contains_key(&old_tag),
            "drop_session must evict the old tag"
        );
        assert_eq!(
            pm_r.peers[0].last_accepted_init_ts,
            Some(t1),
            "last_accepted_init_ts survives drop_session"
        );

        // A genuinely fresh-ts NEW-ephemeral cold-start Init from a NEW
        // source address rebuilds the session.
        let t2 = newer_ts(t1);
        let new_src: SocketAddr = "10.0.0.32:3200".parse().unwrap();
        let (_hs2, init_pkt_2) = HandshakeState::start_initiator(
            &kp_i.private,
            &kp_r.public,
            &init_payload_with_ts(t2, &[]),
        )
        .unwrap();
        let resp2 = resp_bytes(&pm_r.on_udp(new_src, &init_pkt_2, 200));
        assert_eq!(
            resp2.len(),
            1,
            "a fresh-ts cold-start Init must rebuild the session"
        );
        let new_tag = established_tag(&pm_r, 0).unwrap();
        assert_ne!(new_tag, old_tag);
        assert!(pm_r.by_tag.contains_key(&new_tag));
        assert!(
            !pm_r.by_tag.contains_key(&old_tag),
            "the old tag must stay evicted"
        );
        assert_eq!(
            pm_r.peers[0].endpoint,
            Some(new_src),
            "endpoint must be relearned from the new source"
        );
        assert_eq!(
            pm_r.peers[0].last_accepted_init_ts,
            Some(t2),
            "last_accepted_init_ts must advance to the new label"
        );
    }

    #[test]
    fn stale_replayed_cold_start_init_does_not_hijack_endpoint() {
        // #34 hijack fix, defensive direction: the sibling of
        // `fresh_new_ephemeral_init_rebuilds_and_relearns_endpoint`. A peer
        // that was Established (endpoint learned = `ep_i`), dropped back to
        // `Idle`, still remembers `last_accepted_init_ts = t1`. A captured
        // OLD Init (or any new-ephemeral Init with ts <= t1) replayed from a
        // SPOOFED source must be rejected by the `Idle` arm's
        // `accept_fresh_init` guard BEFORE it ever reaches the
        // `endpoint = Some(src)` line — proving the guard actually gates
        // endpoint learning, not just session admission. Without Step 3's
        // gate, this scenario would silently redirect the peer's `endpoint`
        // to the attacker's spoofed address.
        let kp_r = generate_keypair();
        let kp_i = generate_keypair();
        let ep_i: SocketAddr = "10.0.0.34:3400".parse().unwrap();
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

        let t1 = crate::handshake::now_tai64n();
        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &kp_i.private,
            &kp_r.public,
            &init_payload_with_ts(t1, &[]),
        )
        .unwrap();
        let resp1 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt_1, 0));
        assert_eq!(resp1.len(), 1);
        assert_eq!(pm_r.peers[0].endpoint, Some(ep_i));

        pm_r.drop_session(0, 0);
        assert!(matches!(pm_r.peers[0].state, PeerSessionState::Idle));
        assert_eq!(pm_r.peers[0].last_accepted_init_ts, Some(t1));

        // A NEW-ephemeral Init with ts <= t1, replayed from an attacker's
        // SPOOFED source address (not `ep_i`).
        let t0 = older_ts(t1);
        let (_hs2, init_pkt_2) = HandshakeState::start_initiator(
            &kp_i.private,
            &kp_r.public,
            &init_payload_with_ts(t0, &[]),
        )
        .unwrap();
        let spoofed: SocketAddr = "203.0.113.77:7".parse().unwrap();
        let out = pm_r.on_udp(spoofed, &init_pkt_2, 200);
        assert_cookie_reply_only(
            &out,
            spoofed,
            "a stale-ts cold-start Init gets at most a cookie (#566)",
        );
        assert!(
            matches!(pm_r.peers[0].state, PeerSessionState::Idle),
            "a rejected cold-start Init must not admit a session"
        );
        assert_eq!(
            pm_r.peers[0].endpoint,
            Some(ep_i),
            "endpoint must NOT be hijacked toward the spoofed source"
        );
        assert_eq!(
            pm_r.peers[0].last_accepted_init_ts,
            Some(t1),
            "last_accepted_init_ts must not change on a rejected Init"
        );
        assert!(
            pm_r.by_tag.is_empty(),
            "no session (hence no conn_tag) must have been admitted"
        );
    }

    #[test]
    fn accept_fresh_init_rejects_ts_older_than_boot_floor_on_cold_start() {
        let pm = test_peer_manager();
        // Simulate boot floor set to current time
        let boot = pm.boot_floor_ts;
        // An Init timestamp from 10 seconds before boot
        let old_ts =
            crate::handshake::tai64n_sub_duration(boot, std::time::Duration::from_secs(10));
        assert_eq!(pm.peers[0].last_accepted_init_ts, None);
        assert!(!pm.accept_fresh_init(0, &old_ts));
        assert_eq!(pm.peers[0].last_accepted_init_ts, None);
    }

    #[test]
    fn accept_fresh_init_accepts_ts_newer_than_boot_floor_on_cold_start() {
        let pm = test_peer_manager();
        let fresh_ts = crate::handshake::now_tai64n();
        assert!(fresh_ts > pm.boot_floor_ts);
        assert!(pm.accept_fresh_init(0, &fresh_ts));
    }

    #[test]
    fn glare_simultaneous_init_converges_on_one_session() {
        // Both peers configured with each other; neither initiates until it
        // has traffic. Drive *both* to initiate at once (the startup-glare
        // race), then cross-feed the messages and assert both converge on ONE
        // shared session (identical conn_tag) rather than two mismatched ones.
        let kp_a = generate_keypair();
        let kp_b = generate_keypair();
        let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let cfg_b = PeerConfig {
            public_key: kp_b.public,
            endpoint: Some(ep_b),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let cfg_a = PeerConfig {
            public_key: kp_a.public,
            endpoint: Some(ep_a),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm_a = PeerManager::new(
            kp_a.private,
            kp_a.public,
            &[cfg_b],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let mut pm_b = PeerManager::new(
            kp_b.private,
            kp_b.public,
            &[cfg_a],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        // Each side sends a HandshakeInit (triggered by its own outbound TUN
        // traffic) before hearing from the other — the glare.
        let pkt = dummy_tun_pkt();
        let init_a = single_handshake(pm_a.on_tun(&pkt, 0));
        let init_b = single_handshake(pm_b.on_tun(&pkt, 0));
        assert_eq!(init_a[0], PacketType::HandshakeInit as u8);
        assert_eq!(init_b[0], PacketType::HandshakeInit as u8);

        // Cross-feed the competing inits. Exactly one side (the larger key)
        // adopts the responder role and replies; the other (smaller key)
        // ignores the competing init and keeps its own attempt.
        let resp_from_a = resp_bytes(&pm_a.on_udp(ep_b, &init_b, 0));
        let resp_from_b = resp_bytes(&pm_b.on_udp(ep_a, &init_a, 0));
        let total_resps = resp_from_a.len() + resp_from_b.len();
        assert_eq!(
            total_resps, 1,
            "exactly one side must adopt the responder role under glare"
        );

        // Deliver whichever HandshakeResp was produced back to the initiator
        // that is still handshaking; it completes on the responder's session.
        for r in &resp_from_a {
            pm_b.on_udp(ep_a, r, 0);
        }
        for r in &resp_from_b {
            pm_a.on_udp(ep_b, r, 0);
        }

        let tag_a = established_tag(&pm_a, 0).expect("pm_a must be Established");
        let tag_b = established_tag(&pm_b, 0).expect("pm_b must be Established");
        assert_eq!(
            tag_a, tag_b,
            "both peers must converge on ONE shared session (matching conn_tag)"
        );
    }

    /// Build a `PeerManager` (with a `MockRdv` rendezvous, so relay egress
    /// works) whose sole peer has a configured direct `endpoint` and has
    /// already been driven into `Handshaking` on that endpoint (a single TUN
    /// packet, mirroring `on_tun`'s Idle branch — see
    /// `punch_handshake_escalates_to_relay_at_punch_window_not_90s` for the
    /// punch-stage sibling of this setup). Used by the `retarget_handshake`
    /// tests below (#36 Task 1), which need a `Handshaking` peer holding a
    /// real in-flight `init_pkt`/ephemeral to re-target.
    fn pm_handshaking_direct_peer(
        peer_pubkey: [u8; 32],
        endpoint: &str,
        started_ms: u64,
    ) -> (PeerManager, usize) {
        let local = generate_keypair();
        let ep: SocketAddr = endpoint.parse().expect("valid test endpoint");
        let peer = PeerConfig {
            public_key: peer_pubkey,
            endpoint: Some(ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
        pm.on_tun(&dummy_tun_pkt(), started_ms);
        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Handshaking(_)),
            "setup must drive the peer into Handshaking on the direct endpoint"
        );
        (pm, 0)
    }

    /// #34 Task 4: retires #36's ephemeral-preservation hack. A path
    /// re-target of an in-flight `Handshaking` attempt now sends a FRESH
    /// Init (new ephemeral, drawn by `begin_handshake` off a fresh
    /// `Idle` state) instead of resending the old `init_pkt` — the inverse
    /// of the removed `retarget_handshake_preserves_ephemeral_and_flips_relay`.
    /// The old #36 concern (a fresh ephemeral orphans the responder's
    /// `cached_resp`) is resolved on the responder side instead: it REBUILDS
    /// on a fresh new-ephemeral relayed Init (see
    /// `direct_established_responder_adopts_relay_on_fresh_relayed_init_and_rebuilds`),
    /// so preserving the ephemeral here is no longer necessary.
    #[test]
    fn path_switch_sends_fresh_init_and_responder_rebuilds() {
        // A peer mid-handshake toward a direct candidate.
        let (mut pm, idx) = pm_handshaking_direct_peer([7u8; 32], "10.0.0.9:9000", 100);
        let (orig_init, orig_target) = match &pm.peers[idx].state {
            PeerSessionState::Handshaking(h) => (h.init_pkt.clone(), h.target),
            _ => panic!("peer must be Handshaking"),
        };
        let orig_eph =
            crate::handshake::init_ephemeral(&orig_init).expect("valid Init carries an ephemeral");
        let server = pm.server_addr();

        // Re-target to the relay (Punch->Relay escalation): the #34 arm resets
        // to `Idle` (clearing `endpoint`, anti-mismatch) and calls
        // `begin_handshake`, exactly like the production `PathAction::Relay`
        // arm in `tick_dispatch`.
        pm.peers[idx].state = PeerSessionState::Idle;
        pm.peers[idx].endpoint = None;
        let out = pm
            .begin_handshake(idx, server, true, 5_000)
            .expect("emits an Init");

        // A FRESH ephemeral is drawn — NOT the byte-identical resend #36 used to do.
        match &pm.peers[idx].state {
            PeerSessionState::Handshaking(h) => {
                let new_eph = crate::handshake::init_ephemeral(&h.init_pkt)
                    .expect("valid Init carries an ephemeral");
                assert_ne!(
                    new_eph, orig_eph,
                    "path switch must draw a FRESH ephemeral, not resend the old Init (#34 inverts #36)"
                );
                assert_eq!(h.target, server, "target must update to the new path");
                assert_ne!(h.target, orig_target);
            }
            _ => panic!("peer must be Handshaking again after the fresh begin_handshake"),
        }
        assert!(
            pm.peers[idx].relay,
            "relay flag must be set for a relay re-target"
        );
        assert!(
            pm.peers[idx].endpoint.is_none(),
            "relay re-target clears endpoint (anti-mismatch)"
        );
        // The emitted datagram is the relay-wrapped Init (a RelaySend), carrying the NEW ephemeral.
        assert!(
            has_relayed_handshake_init(Some(&out)),
            "must emit a relay-wrapped Init"
        );
    }

    /// (b) `handle_handshake_init` with a valid presented cert admits + replies;
    /// with an absent or invalid cert (and not a configured peer) it drops with
    /// no reply and no session.
    #[test]
    fn cert_in_handshake_admits_valid_rejects_invalid() {
        let ca = test_ca();
        let local = generate_keypair();
        let src: SocketAddr = "203.0.113.5:5".parse().unwrap();

        // ── valid cert → admitted + reply ──
        {
            let stranger = generate_keypair();
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                &[],
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            let stranger_sign = SigningKey::from_bytes(&[210u8; 32]);
            let cert = mk_cert(
                &ca,
                stranger.public,
                stranger_sign.verifying_key().to_bytes(),
            );
            let mut cert_bytes = Vec::new();
            cert.encode(&mut cert_bytes);
            let (_hs, init_pkt) = HandshakeState::start_initiator(
                &stranger.private,
                &local.public,
                &crate::handshake::frame_init_payload(&cert_bytes),
            )
            .unwrap();

            let replies = resp_bytes(&pm.on_udp(src, &init_pkt, 0));
            assert_eq!(replies.len(), 1, "a valid cert is admitted and replied to");
            assert_eq!(pm.peers.len(), 1, "the cert-verified member was admitted");
            assert_eq!(pm.peers[0].pubkey, stranger.public);
            assert!(matches!(
                pm.peers[0].state,
                PeerSessionState::Established(_)
            ));
            assert_eq!(pm.peers[0].endpoint, Some(src), "endpoint learned from src");
        }

        // ── absent cert → dropped, no peer ──
        {
            let stranger = generate_keypair();
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                &[],
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            for payload in [
                crate::handshake::frame_init_payload(&[]),
                crate::handshake::frame_padded_init_payload(pm.default_kem, &[], None),
            ] {
                let (_hs, init_pkt) =
                    HandshakeState::start_initiator(&stranger.private, &local.public, &payload)
                        .unwrap();
                assert!(matches!(pm.on_udp(src, &init_pkt, 0), DispatchOut::None));
                assert!(pm.peers.is_empty(), "no cert ⇒ no admission");
                assert!(pm.by_tag.is_empty());
            }
        }

        // ── cert from an untrusted CA → dropped, no peer ──
        {
            let stranger = generate_keypair();
            let untrusted_ca = SigningKey::from_bytes(&[99u8; 32]);
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                &[],
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            let stranger_sign = SigningKey::from_bytes(&[211u8; 32]);
            let bad_cert = mk_cert(
                &untrusted_ca,
                stranger.public,
                stranger_sign.verifying_key().to_bytes(),
            );
            let mut cert_bytes = Vec::new();
            bad_cert.encode(&mut cert_bytes);
            let (_hs, init_pkt) = HandshakeState::start_initiator(
                &stranger.private,
                &local.public,
                &crate::handshake::frame_init_payload(&cert_bytes),
            )
            .unwrap();
            assert!(matches!(pm.on_udp(src, &init_pkt, 0), DispatchOut::None));
            assert!(pm.peers.is_empty(), "untrusted-CA cert ⇒ no admission");
            assert!(pm.by_tag.is_empty());
        }
    }

    /// #34 Task 2: the msg1 payload is now `[ts || cert]`. A properly framed
    /// Init (built via `frame_init_payload`, exactly as the real initiator's
    /// `begin_handshake`/`drive_rekey_schedule` now do) still recovers the
    /// cert remainder after the responder strips the 12-byte ts label, and
    /// admits/establishes exactly as before the wire format changed.
    ///
    /// The negative counterpart proves the framing is actually enforced on
    /// the consume side, not merely a no-op: an Init carrying a RAW cert with
    /// NO ts prefix (the pre-#34 wire format) no longer admits, because the
    /// responder's parse consumes the cert's own leading 12 bytes as the ts
    /// label, corrupting the cert remainder handed to `Cert::decode`.
    #[test]
    fn framed_init_payload_still_establishes_and_admits_by_cert() {
        let ca = test_ca();
        let local = generate_keypair();
        let src: SocketAddr = "203.0.113.5:5".parse().unwrap();

        let stranger = generate_keypair();
        let stranger_sign = SigningKey::from_bytes(&[220u8; 32]);
        let cert = mk_cert(
            &ca,
            stranger.public,
            stranger_sign.verifying_key().to_bytes(),
        );
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);

        // ── properly framed [ts || cert] → admitted + establishes ──
        {
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                &[],
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            let framed = crate::handshake::frame_init_payload(&cert_bytes);
            let (_hs, init_pkt) =
                HandshakeState::start_initiator(&stranger.private, &local.public, &framed).unwrap();

            let replies = resp_bytes(&pm.on_udp(src, &init_pkt, 0));
            assert_eq!(
                replies.len(),
                1,
                "a framed [ts || cert] Init is admitted and replied to"
            );
            assert_eq!(pm.peers.len(), 1, "the cert-verified member was admitted");
            assert!(matches!(
                pm.peers[0].state,
                PeerSessionState::Established(_)
            ));
        }

        // ── raw (unframed) cert, no ts prefix → NOT admitted ──
        {
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                &[],
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            let (_hs, init_pkt) =
                HandshakeState::start_initiator(&stranger.private, &local.public, &cert_bytes)
                    .unwrap();
            assert!(
                matches!(pm.on_udp(src, &init_pkt, 0), DispatchOut::None),
                "an unframed raw-cert Init must no longer admit: the responder mis-reads \
                 its leading 12 bytes as the ts label, corrupting the cert remainder"
            );
            assert!(pm.peers.is_empty(), "no admission from an unframed payload");
            assert!(pm.by_tag.is_empty());
        }
    }

    /// A rekey Init whose payload does not decode as a certificate at all
    /// (mesh mode) is dropped, and the live session stays: bytes that are
    /// not a cert say nothing about revocation (#566).
    /// A cert that decodes and fails verification still drops the session
    /// (`rekey_init_with_expired_cert_drops_session` below, #41).
    #[test]
    fn rekey_init_whose_payload_is_not_a_cert_is_dropped_and_the_session_stays() {
        // Mesh Established peer; `rekey_init_with_payload` crafts each rekey
        // Init with a real, later `now_tai64n()` ts, so #34's freshness gate
        // admits it regardless of `interval_ms`.
        let (mut pm, tag) =
            pm_mesh_established_peer([5u8; 32], [6u8; 32], /*age past interval/2*/ 100_000);
        assert_eq!(established_tag(&pm, 0), Some(tag));

        let init = rekey_init_with_payload(&pm, 0, /*payload=*/ b"not-a-valid-cert");
        let out = match pm.on_udp(peer_src(&pm, 0), &init, 200_000) {
            DispatchOut::Udp(e) | DispatchOut::Both(_, e) => Some(e),
            _ => None,
        }
        .map(<[EgressDatagram]>::to_vec);

        assert_eq!(established_tag(&pm, 0), Some(tag), "the session stays");
        assert!(out.is_none_or(|o| o.is_empty()), "no resp");
    }

    /// A rekey Init whose cert decodes but no longer verifies (expired, mesh
    /// mode) drops the session (revert to `Idle`, purge `by_tag`, no reply)
    /// instead of completing the rekey — else a revoked/expired member keeps
    /// its live session until process restart (#41).
    #[test]
    fn rekey_init_with_expired_cert_drops_session() {
        let (mut pm, tag) =
            pm_mesh_established_peer([5u8; 32], [6u8; 32], /*age past interval/2*/ 100_000);
        assert_eq!(established_tag(&pm, 0), Some(tag));

        let init = rekey_init_with_payload(&pm, 0, &expired_cert_bytes(&pm, 0));
        let out = match pm.on_udp(peer_src(&pm, 0), &init, 200_000) {
            DispatchOut::Udp(e) | DispatchOut::Both(_, e) => Some(e),
            _ => None,
        }
        .map(<[EgressDatagram]>::to_vec);

        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Idle),
            "expired-cert rekey drops the session"
        );
        assert!(
            !pm.by_tag.values().any(|&i| i == 0),
            "the peer's conn_tag is removed from by_tag"
        );
        assert!(
            out.is_none_or(|o| o.is_empty()),
            "no resp for a revoked rekey"
        );
    }

    /// Control for `rekey_init_with_expired_cert_drops_session`: a VALID cert on the rekey Init still
    /// rekeys normally — the #41a guard must be a no-op on the legitimate
    /// path.
    #[test]
    fn rekey_init_with_valid_cert_still_rekeys() {
        let (mut pm, tag) = pm_mesh_established_peer([5u8; 32], [6u8; 32], 100_000);
        let init = rekey_init_with_payload(&pm, 0, &valid_cert_bytes(&pm, 0));
        let out = pm.on_udp(peer_src(&pm, 0), &init, 200_000);
        let resp = resp_bytes(&out);
        assert_eq!(
            resp.len(),
            1,
            "a genuine rekey Init with a valid cert must produce a Resp, proving the \
             rekey actually proceeded rather than merely not dropping"
        );
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag),
            "current stays on the OLD epoch until the initiator confirms (9a Task 4)"
        );
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(
                epochs.next.is_some(),
                "the valid-cert rekey Init installed a next epoch"
            ),
            _ => panic!("valid cert rekeys, no drop"),
        }
    }

    // ── #41(c)/Task 2b: re-admission gate on cold-start establishment ──────
    //
    // Closes the third piece of #41: a revoked (cert-expired, non-renewed)
    // mesh member whose session was dropped (by the rekey re-verify above, or
    // the future liveness sweep) stays TABLED in `self.peers`, just `Idle`.
    // Before this gate, `handle_handshake_init`'s tabled-lookup
    // (`Some(i) => i`) admitted it back in by static-key match alone — only
    // the `None`/new-peer path verified a cert — so a revoked member could
    // flap back in on every cold-start retry instead of staying revoked.

    /// A TABLED mesh peer whose live session was dropped is `Idle` but still
    /// present by static-key match. Its next cold-start Init, carrying an
    /// EXPIRED cert, must NOT be re-admitted: no session, no reply, state
    /// stays `Idle`. Drives the real dispatch path (`on_udp` ->
    /// `handle_handshake_init`).
    #[test]
    fn revoked_tabled_peer_cold_start_reinit_rejected() {
        let (mut pm, _tag) = pm_mesh_established_peer([5u8; 32], [6u8; 32], 100_000);
        // Session dropped (as the #41a rekey guard, or the liveness sweep,
        // would do): the peer stays tabled, reverts to Idle.
        pm.drop_session(0, 0);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(pm.by_tag.is_empty());

        let init = rekey_init_with_payload(&pm, 0, &expired_cert_bytes(&pm, 0));
        let out = pm.on_udp(peer_src(&pm, 0), &init, 300_000);

        assert!(
            matches!(out, DispatchOut::None),
            "an expired cert must not re-admit a tabled peer"
        );
        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Idle),
            "peer stays Idle: no session was created for the rejected re-init"
        );
        assert!(
            pm.by_tag.is_empty(),
            "no conn_tag was installed for the rejected re-init"
        );
    }

    /// A bare root cannot predict a member's certificate size. A short
    /// first request stays unanswered, the timed refresh makes room for the
    /// reply, then the known member must be able to answer a rekey at once.
    #[test]
    fn bare_root_reaches_a_tagged_member_directly_and_through_a_relay() {
        use ed25519_dalek::Signer;
        use yip_membership::cert::cert_signing_body;

        fn forward(
            from: SocketAddr,
            to: &mut PeerManager,
            packets: &[EgressDatagram],
            now: u64,
        ) -> Vec<EgressDatagram> {
            let mut out = Vec::new();
            for d in packets {
                let reply = if d.dst == mock_server() {
                    let Some(yip_rendezvous::Message::RelaySend { src, payload, .. }) =
                        yip_rendezvous::decode(&d.bytes)
                    else {
                        continue;
                    };
                    let deliver =
                        rdv_bytes(&yip_rendezvous::Message::RelayDeliver { src, payload });
                    to.on_udp(mock_server(), &deliver, now)
                } else {
                    to.on_udp(from, &d.bytes, now)
                };
                out.extend(own_dispatch(reply).2);
            }
            out
        }

        let ca = test_ca();
        let root = generate_keypair();
        let local = generate_keypair();
        let root_ep = "198.51.100.1:51820".parse().unwrap();
        let member_ep = "198.51.100.2:51820".parse().unwrap();
        let (ek, _) =
            yip_crypto::derive_pq_keypair(&local.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let key = SigningKey::from_bytes(&[200; 32]);
        let mut cert = mk_cert(&ca, local.public, key.verifying_key().to_bytes());
        cert.tags
            .push((yip_membership::TAG_PQ_ENCAPS_KEY, ek.as_bytes().to_vec()));
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();

        for relay in [false, true] {
            let membership = Membership::new(
                vec![ca.verifying_key().to_bytes()],
                TEST_NET,
                cert.clone(),
                key.to_bytes(),
                RootSet {
                    roots: vec![(root.public, root_ep)],
                    ..empty_roots()
                },
                vec![member_ep],
            );
            let (mut member, _) = pm_with_mock_rdv_and_membership(&local, &[], membership);
            let mut peer = PeerConfig::new(local.public, Some(member_ep));
            peer.pq_public_key = Some(ek.as_bytes().to_vec());
            let (mut dial, _) = pm_with_mock_rdv(&root, &[peer]);
            dial.relay_only = relay;
            let first = dial.begin_handshake(0, member_ep, relay, 0).unwrap();
            assert_eq!(first.len(), 2);
            assert!(forward(root_ep, &mut member, &first, 1).is_empty());
            assert!(established_tag(&member, 0).is_none());

            let start = INIT_REFRESH_FIRST_GAP_MS;
            let retry = dial.tick(start).unwrap();
            let reply = forward(root_ep, &mut member, retry, start + 1);
            assert!(
                reply.len() >= 2,
                "member must return the tagged certificate"
            );
            let _ = forward(member_ep, &mut dial, &reply, start + 2);
            let old = established_tag(&dial, 0).expect("completed cold start");
            assert_eq!(established_tag(&member, 0), Some(old));
            assert_eq!(dial.peers[0].admitted_cert_not_after, Some(cert.not_after));

            let PeerSessionState::Established(epochs) = &mut dial.peers[0].state else {
                panic!("established");
            };
            epochs.trigger_rekey();
            let at = start + 10_000;
            let rekey = dial.tick(at).unwrap();
            let reply = forward(root_ep, &mut member, rekey, at + 1);
            let confirm = forward(member_ep, &mut dial, &reply, at + 2);
            let new = established_tag(&dial, 0).expect("completed rekey");
            assert_ne!(old, new);
            let _ = forward(root_ep, &mut member, &confirm, at + 3);
            assert_eq!(established_tag(&member, 0), Some(new));
            assert_eq!(dial.peers[0].relay, relay);
            assert_eq!(member.peers[0].relay, relay);
        }
    }

    /// The `is_root` exemption: a peer whose pubkey IS in the signed root set
    /// is always-admit (mirrors the future liveness sweep's root exemption).
    /// Its cold-start Init is admitted even though its payload carries no
    /// cert at all — proving the exemption, not merely a passing cert check.
    #[test]
    fn root_exempt_from_readmission_check() {
        let ca = test_ca();
        let local = generate_keypair();
        let root = generate_keypair();
        let root_ep: SocketAddr = "198.51.100.1:51820".parse().unwrap();

        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root.public, root_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[200u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        // `PeerManager::new` auto-admits the root: tabled, Idle.
        assert_eq!(pm.peers.len(), 1);
        assert_eq!(pm.peers[0].pubkey, root.public);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));

        // Cold-start Init from the root, NO cert payload — would fail
        // `responder_cert_ok` for a non-root peer.
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &root.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let out = pm.on_udp(root_ep, &init_pkt, 0);

        assert_eq!(
            resp_bytes(&out).len(),
            1,
            "the root is admitted despite presenting no cert"
        );
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
    }

    /// Task 2's rekey re-verify must exempt roots exactly like Task 2b's
    /// re-admission gate does: an always-admit ROOT that is `Established`
    /// and receives a further `[HandshakeInit]` with an EMPTY (no-cert)
    /// payload — exactly what `root_exempt_from_readmission_check` proves a
    /// root is allowed to present — must NOT have its live session torn
    /// down. This arm also handles ordinary Init retransmits (lost Resp)
    /// and peer restarts, not just genuine rekeys, so this is reachable in
    /// normal operation. Before the fix, the rekey re-verify arm lacked the
    /// `is_root` bypass the re-admission gate has, so a certless root's
    /// session was wrongly dropped the moment any Init arrived from it.
    #[test]
    fn root_established_not_dropped_on_certless_rekey_init() {
        let ca = test_ca();
        let local = generate_keypair();
        let root = generate_keypair();
        let root_ep: SocketAddr = "198.51.100.1:51820".parse().unwrap();

        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root.public, root_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[200u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        pm.rekey_interval_ms = 100_000;

        // Cold-start Init from the root, NO cert payload — admitted by the
        // Task 2b exemption (mirrors `root_exempt_from_readmission_check`).
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &root.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let out = pm.on_udp(root_ep, &init_pkt, 0);
        assert_eq!(resp_bytes(&out).len(), 1, "root cold-start admitted");
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
        let tag = established_tag(&pm, 0).expect("root established");

        // A further `[HandshakeInit]` from the root (fresh ephemeral — an
        // ordinary retransmit-of-a-different-round or a genuine rekey,
        // either reachable in normal operation), again carrying an EMPTY
        // (no-cert) payload, arriving well past interval/2.
        let (_hs2, init_pkt2) = HandshakeState::start_initiator(
            &root.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let _out2 = pm.on_udp(root_ep, &init_pkt2, 200_000);

        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Established(_)),
            "the root's session must NOT be dropped: roots are exempt from \
             cert-based revocation on rekey re-verify, same as the Task 2b gate"
        );
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag),
            "by_tag / established_tag unchanged — no drop_session teardown occurred"
        );
    }

    /// Control: with membership disabled (pure 2a/2b), the re-admission gate
    /// is a no-op — `responder_cert_ok` returns `true` unconditionally, so a
    /// configured peer re-establishing from `Idle` behaves byte-identically
    /// to before this gate existed.
    #[test]
    fn readmission_check_is_noop_without_membership() {
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let cfg_peer = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg_peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        let (_hs, init1) = HandshakeState::start_initiator(
            &peer.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let out1 = pm.on_udp(peer_ep, &init1, 0);
        assert_eq!(resp_bytes(&out1).len(), 1, "initial cold-start establishes");
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));

        // Drop the session (as a real revocation/liveness event would), then
        // re-establish from Idle with another empty-payload Init.
        pm.drop_session(0, 0);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));

        let (_hs2, init2) = HandshakeState::start_initiator(
            &peer.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let out2 = pm.on_udp(peer_ep, &init2, 1_000);
        assert_eq!(
            resp_bytes(&out2).len(),
            1,
            "re-establishment from Idle is unaffected by the gate when membership is None"
        );
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
    }

    /// (g) Fix-pass (Task 6, Minor): mutual-proof rejection on the INITIATOR
    /// side. With membership configured, a `[HandshakeResp]` whose msg2 cert
    /// payload is absent or invalid must NOT establish the session — even
    /// though the underlying Noise handshake completes cryptographically —
    /// covering `handle_handshake_resp`'s `responder_cert_ok` guard.
    /// Complements (b) `cert_in_handshake_admits_valid_rejects_invalid`,
    /// which covers only the responder side of mutual proof.
    #[test]
    fn initiator_rejects_responder_with_bad_cert() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.4:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer_kp.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };

        // ── absent cert in msg2 → rejected ──
        {
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                std::slice::from_ref(&cfg),
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            let init_out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
            let init_pkt = single_handshake(&init_out);
            assert!(matches!(
                pm.peers[0].state,
                PeerSessionState::Handshaking(_)
            ));

            // Out-of-band responder step with NO cert payload in msg2.
            let (_established, resp_pkt, _remote_static, _initiator_payload) =
                HandshakeState::start_responder_with_kem(
                    &peer_kp.private,
                    &init_pkt,
                    &[],
                    yip_crypto::PqKemAlgorithm::MlKem768,
                )
                .unwrap();

            assert!(matches!(
                pm.on_udp(peer_ep, &resp_pkt, 0),
                DispatchOut::None
            ));
            assert!(
                matches!(pm.peers[0].state, PeerSessionState::Idle),
                "no responder cert ⇒ session must not establish, reverts to Idle"
            );
        }

        // ── invalid (untrusted-CA) cert in msg2 → rejected ──
        {
            let mut pm = PeerManager::new(
                local.private,
                local.public,
                &[cfg],
                TunnelMode::L3Tun,
                None,
                Some(membership_for(&ca, local.public)),
                false,
            );
            let init_out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
            let init_pkt = single_handshake(&init_out);

            let untrusted_ca = SigningKey::from_bytes(&[77u8; 32]);
            let peer_sign = SigningKey::from_bytes(&[78u8; 32]);
            let bad_cert = mk_cert(
                &untrusted_ca,
                peer_kp.public,
                peer_sign.verifying_key().to_bytes(),
            );
            let mut bad_cert_bytes = Vec::new();
            bad_cert.encode(&mut bad_cert_bytes);

            let (_established, resp_pkt, _remote_static, _initiator_payload) =
                HandshakeState::start_responder_with_kem(
                    &peer_kp.private,
                    &init_pkt,
                    &bad_cert_bytes,
                    yip_crypto::PqKemAlgorithm::MlKem768,
                )
                .unwrap();

            assert!(matches!(
                pm.on_udp(peer_ep, &resp_pkt, 0),
                DispatchOut::None
            ));
            assert!(
                matches!(pm.peers[0].state, PeerSessionState::Idle),
                "untrusted-CA responder cert ⇒ session must not establish, reverts to Idle"
            );
        }
    }

    /// #96 — symmetry with the init-side gates: an always-admit ROOT
    /// responder is exempt from the responder-cert check. A root is trusted
    /// via the signed root set, not a member cert (you revoke a root by
    /// removing it from the root set), so an initiator completing a handshake
    /// with a root establishes even if the root's msg2 carries no valid cert.
    #[test]
    fn initiator_admits_root_responder_despite_missing_cert() {
        let ca = test_ca();
        let local = generate_keypair();
        let root = generate_keypair();
        let root_ep: SocketAddr = "198.51.100.7:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: root.public,
            endpoint: Some(root_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root.public, root_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[200u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            std::slice::from_ref(&cfg),
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        let idx = pm
            .peers
            .iter()
            .position(|p| p.pubkey == root.public)
            .expect("root is a peer");

        // We initiate toward the root.
        let init_out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
        let init_pkt = init_to(&init_out, root_ep).expect("an Init toward the root");
        assert!(matches!(
            pm.peers[idx].state,
            PeerSessionState::Handshaking(_)
        ));

        // The root responds with NO cert in msg2 — rejected for a non-root
        // peer, but the root is exempt.
        let (_established, resp_pkt, _remote_static, _initiator_payload) =
            HandshakeState::start_responder_with_kem(
                &root.private,
                &init_pkt,
                &[],
                yip_crypto::PqKemAlgorithm::MlKem768,
            )
            .unwrap();
        let _ = pm.on_udp(root_ep, &resp_pkt, 0);

        assert!(
            matches!(pm.peers[idx].state, PeerSessionState::Established(_)),
            "a root responder is admitted despite a missing cert (is_root exemption)"
        );
    }

    // ── Task 3: handshake junk burst ────────────────────────────────────────

    /// With obfuscation on and a direct (non-relay) handshake,
    /// `begin_handshake` returns `Jc ∈ [JUNK_BURST_MIN, JUNK_BURST_MAX]` junk
    /// datagrams — each a PLAINTEXT `[JUNK_TYPE][body]` (obfuscation happens
    /// one layer up, in `obf_egress`; see `single_wrap_...` below for the
    /// wrapped round-trip) — followed by exactly one real `HandshakeInit`,
    /// all addressed to `target`.
    #[test]
    fn begin_handshake_obf_on_direct_emits_junk_burst_then_init() {
        let peer = peer_cfg(9, "10.0.0.9:9000");
        let mut pm = PeerManager::new(
            [9u8; 32],
            [10u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let psk = [0x99u8; 32];
        pm.set_obf_psk(Some(psk));
        let target: SocketAddr = "203.0.113.9:9000".parse().unwrap();

        let dgs = pm
            .begin_handshake(0, target, false, 0)
            .expect("handshake starts");

        let min_len = usize::try_from(JUNK_BURST_MIN).expect("fits usize");
        let max_len = usize::try_from(JUNK_BURST_MAX).expect("fits usize");
        let n = dgs
            .iter()
            .take_while(|d| d.bytes[0] == yip_obf::JUNK_TYPE)
            .count();
        let (junk, init) = dgs.split_at(n);
        assert!((min_len..=max_len).contains(&n));
        for d in &dgs {
            assert_eq!(d.dst, target, "every datagram targets `target`");
        }

        assert!(
            dgs.iter().all(|d| d.df_clear),
            "the burst goes with DF clear, as the Init does"
        );
        assert!(!junk.is_empty(), "at least JUNK_BURST_MIN junk datagrams");
        for j in junk {
            assert_eq!(
                j.bytes[0],
                yip_obf::JUNK_TYPE,
                "junk datagram is plaintext [JUNK_TYPE][body] pre-obf_egress"
            );
        }
        // The real Init is last, still the plaintext `[PacketType]‖msg1`
        // framing `begin_handshake` has always produced (wrapping under
        // obfuscation happens one layer up, in `obf_egress`).
        assert_eq!(init.len(), 2, "one fragmented Init");
        assert_eq!(
            single_handshake(init)[0],
            u8::from(PacketType::HandshakeInit)
        );
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Handshaking(_)
        ));
    }

    /// Across many `begin_handshake` calls (obf on, direct), the junk count
    /// `Jc` varies — proving the burst size is actually drawn from
    /// `junk_rng` each time rather than a disguised constant.
    #[test]
    fn begin_handshake_obf_on_direct_junk_count_varies() {
        let peer = peer_cfg(10, "10.0.0.10:10000");
        let mut pm = PeerManager::new(
            [11u8; 32],
            [12u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_obf_psk(Some([0xAAu8; 32]));
        let target: SocketAddr = "203.0.113.10:10000".parse().unwrap();

        let mut counts = std::collections::HashSet::new();
        for _ in 0..64 {
            // Reset to Idle so begin_handshake can restart the peer each call.
            pm.peers[0].state = PeerSessionState::Idle;
            let dgs = pm
                .begin_handshake(0, target, false, 0)
                .expect("handshake starts");
            counts.insert(
                dgs.iter()
                    .take_while(|d| d.bytes[0] == yip_obf::JUNK_TYPE)
                    .count(),
            );
        }
        assert!(
            counts.len() > 1,
            "junk count must vary across 64 calls, saw only {counts:?}"
        );
    }

    /// With obfuscation OFF, `begin_handshake` on the direct path returns
    /// only the fragments of one Init.
    #[test]
    fn begin_handshake_obf_off_direct_emits_init_only() {
        let peer = peer_cfg(11, "10.0.0.11:11000");
        let mut pm = PeerManager::new(
            [13u8; 32],
            [14u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        assert!(pm.obf_key.is_none());
        let target: SocketAddr = "203.0.113.11:11000".parse().unwrap();

        let dgs = pm
            .begin_handshake(0, target, false, 0)
            .expect("handshake starts");
        assert_eq!(dgs.len(), 2, "no junk when obf is off");
        assert!(dgs.iter().all(|d| d.dst == target));
        assert_eq!(
            single_handshake(&dgs)[0],
            u8::from(PacketType::HandshakeInit)
        );
    }

    /// Scope guard: even with obfuscation on, the RELAY handshake path
    /// (`via_relay: true`) returns only Init fragments. Relay-path
    /// junk needs a different (`RelaySend`) envelope and is out of scope for
    /// Task 3 (noted as future work).
    #[test]
    fn begin_handshake_obf_on_relay_emits_wrapped_init_only_no_junk() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
        pm.set_obf_psk(Some([0xBBu8; 32]));

        let server = mock_server();
        let dgs = pm
            .begin_handshake(0, server, true, 0)
            .expect("relay handshake starts");
        assert_eq!(dgs.len(), 2, "relay path never emits junk");
        assert!(dgs.iter().all(|d| d.dst == server));
        let messages = relayed_handshakes(&dgs);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0][0], u8::from(PacketType::HandshakeInit));
        assert!(pm.peers[0].relay, "peer marked relay-routed");
    }

    #[test]
    fn drop_session_broadcasts_to_worker_shards_and_tears_down_session() {
        let ep: SocketAddr = "198.51.100.44:5000".parse().unwrap();
        let peer = peer_cfg(44, "198.51.100.44:5000");
        let pk = peer.public_key;

        let mut shard0 = PeerManager::new(
            [45u8; 32],
            [46u8; 32],
            std::slice::from_ref(&peer),
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        shard0.set_shard_id(0);
        shard0.num_shards = 4;
        let dp0 = fake_established_dataplane(4400, ep);
        shard0.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp0), 0)));
        shard0.by_tag.insert(4400, 0);

        let mut shard1 = PeerManager::new(
            [45u8; 32],
            [46u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        shard1.set_shard_id(1);
        shard1.num_shards = 4;
        let dp1 = fake_established_dataplane(4400, ep);
        shard1.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp1), 0)));
        shard1.by_tag.insert(4400, 0);

        shard0.drop_session(0, 1_000);
        assert!(matches!(shard0.peers[0].state, PeerSessionState::Idle));
        let msgs: Vec<_> = shard0.drain_shard_msgs().collect();
        assert!(
            msgs.iter()
                .any(|m| matches!(m, crate::sharding::ShardMsg::SessionDropped(p) if *p == pk)),
            "shard 0 drop_session must broadcast ShardMsg::SessionDropped"
        );

        for msg in msgs {
            if let crate::sharding::ShardMsg::SessionDropped(p) = msg {
                shard1.drop_shard_session(&p, 1_000);
            }
        }
        assert!(matches!(shard1.peers[0].state, PeerSessionState::Idle));
        assert!(!shard1.by_tag.contains_key(&4400));
        assert!(
            shard1.drain_shard_msgs().next().is_none(),
            "worker shard drop must not re-broadcast"
        );
    }

    #[test]
    fn handshake_init_core_relay_upgrade_and_retarget_boundaries() {
        let ep1: SocketAddr = "198.51.100.11:51820".parse().unwrap();
        let ep2: SocketAddr = "198.51.100.12:51820".parse().unwrap();

        // 1. Line 835 (`>` -> `>=`): relayed Established peer receives a direct
        //    Init with a NEW ephemeral but `init_ts == last_accepted_init_ts`.
        //    `fresh` must be false so `next_path` is NOT overwritten.
        let (mut pm, local_kp, peer_kp, _tag) = established_relay_pm(100);
        let ts = [0u8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 5];
        pm.peers[0].last_accepted_init_ts = Some(ts);
        let mut payload = vec![crate::handshake::INIT_FORM_PLAIN];
        payload.extend_from_slice(&ts);
        let (pq_ek, _) =
            yip_crypto::derive_pq_keypair(&local_kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let (_hs, init_same_ts) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &peer_kp.private,
            &local_kp.public,
            &payload,
            yip_crypto::PqKemAlgorithm::MlKem768,
            Some(pq_ek.as_bytes()),
        )
        .unwrap();
        let _out = pm.handle_handshake_init(ep1, &init_same_ts, 200);
        assert!(
            pm.peers[0].next_path.is_none(),
            "same-ts Init must not install next_path"
        );

        // 2. Line 844 (`delete !` on `!self.is_root`): a relayed Established
        //    ROOT peer with membership enabled sending a fresh direct Init with
        //    empty (undecodable) cert payload MUST still be admitted.
        let (mut pm_root, r_local, r_peer, _t) = established_relay_pm(100);
        let ca = test_ca();
        let own_sign = SigningKey::from_bytes(&[0x33u8; 32]);
        let own_cert = mk_cert(&ca, r_local.public, own_sign.verifying_key().to_bytes());
        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(r_peer.public, ep1)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        pm_root.membership = Some(Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            Vec::new(),
        ));
        pm_root.peers[0].last_accepted_init_ts = Some([0u8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
        let mut fresh_payload = vec![crate::handshake::INIT_FORM_PLAIN];
        fresh_payload.extend_from_slice(&[0u8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 9]);
        let (r_pq_ek, _) =
            yip_crypto::derive_pq_keypair(&r_local.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let (_hs2, root_init) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &r_peer.private,
            &r_local.public,
            &fresh_payload,
            yip_crypto::PqKemAlgorithm::MlKem768,
            Some(r_pq_ek.as_bytes()),
        )
        .unwrap();
        let out_root = pm_root.handle_handshake_init(ep1, &root_init, 300);
        assert!(
            !matches!(out_root, DispatchOut::None),
            "root peer direct upgrade with empty cert must succeed"
        );
        assert!(pm_root.peers[0].next_path.is_some());

        // 3. Line 976 (`>` -> `<` on `last_retarget_ts`): a punching peer
        //    whose handshake already retargeted at `t1` MUST retarget a second
        //    time when a newer Init (`t2 > t1`) arrives from a second plausible
        //    mapping (`ep2`).
        let mut a = generate_keypair();
        let mut b = generate_keypair();
        if a.public > b.public {
            std::mem::swap(&mut a, &mut b);
        }
        let (mut pm2, _) = pm_with_mock_rdv(&a, &[PeerConfig::new(b.public, None)]);
        pm2.peers[0].path.reset(0);
        pm2.peers[0].path.on_peer_candidate(ep1, 100);
        pm2.nat.peers.insert(
            b.public,
            super::nat::PeerNat {
                seen: Some(ep1),
                signed: Some(vec![ep1, ep2]),
                obs: Vec::new(),
                at_ms: 100,
            },
        );
        let _ = pm2.begin_handshake(0, ep1, false, 100).unwrap();
        let (a_pq_ek, _) =
            yip_crypto::derive_pq_keypair(&a.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let t1 = [0xffu8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1];
        let t2 = [0xffu8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
        let mut p1 = vec![crate::handshake::INIT_FORM_PLAIN];
        p1.extend_from_slice(&t1);
        let mut p2 = vec![crate::handshake::INIT_FORM_PLAIN];
        p2.extend_from_slice(&t2);
        let (_, init1) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &b.private,
            &a.public,
            &p1,
            yip_crypto::PqKemAlgorithm::MlKem768,
            Some(a_pq_ek.as_bytes()),
        )
        .unwrap();
        let (_, init2) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &b.private,
            &a.public,
            &p2,
            yip_crypto::PqKemAlgorithm::MlKem768,
            Some(a_pq_ek.as_bytes()),
        )
        .unwrap();
        let now1 = 100 + HANDSHAKE_RETRY_MS;
        let _ = pm2.handle_handshake_init(ep2, &init1, now1);
        assert_eq!(pm2.peers[0].last_retarget_ts, Some(t1));
        let now2 = now1 + HANDSHAKE_RETRY_MS;
        let _ = pm2.handle_handshake_init(ep1, &init2, now2);
        assert_eq!(
            pm2.peers[0].last_retarget_ts,
            Some(t2),
            "second retarget with newer timestamp must succeed"
        );
    }

    #[test]
    fn peer_manager_with_local_pq_seed_uses_seed_and_rejects_legacy_ek() {
        let kp_a = yip_crypto::generate_keypair();
        let kp_b = yip_crypto::generate_keypair();
        let seed_b = yip_crypto::generate_pq_seed();
        let kem = yip_crypto::PqKemAlgorithm::MlKem768;
        let (ek_b_seed, _) = yip_crypto::generate_pq_keypair_from_seed_for_algo(kem, &seed_b);
        let (ek_b_legacy, _) = yip_crypto::derive_pq_keypair(&kp_b.private, kem);
        assert_ne!(ek_b_seed.as_bytes(), ek_b_legacy.as_bytes());

        let ep_a: SocketAddr = "198.51.100.10:443".parse().unwrap();

        let peer_a_for_b = PeerConfig::new(kp_a.public, Some(ep_a));
        let mut pm_b = PeerManager::new(
            kp_b.private,
            kp_b.public,
            &[peer_a_for_b],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm_b.set_local_pq_seed(Some(&*seed_b));

        // 1. Initiator using legacy X25519-derived ek_b must be rejected by pm_b.
        let payload = crate::handshake::frame_init_payload(&[]);
        let (_hs_bad, init_bad) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &kp_a.private,
            &kp_b.public,
            &payload,
            kem,
            Some(ek_b_legacy.as_bytes()),
        )
        .unwrap();
        let out_bad = pm_b.handle_handshake_init(ep_a, &init_bad, 1_000);
        assert!(
            matches!(out_bad, DispatchOut::None),
            "seeded responder must reject legacy X25519-derived ML-KEM init"
        );
        assert!(matches!(pm_b.peers[0].state, PeerSessionState::Idle));

        // 2. Initiator using seed-derived ek_b must succeed and establish session.
        let (hs_ok, init_ok) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &kp_a.private,
            &kp_b.public,
            &payload,
            kem,
            Some(ek_b_seed.as_bytes()),
        )
        .unwrap();
        let resp_bytes = match pm_b.handle_handshake_init(ep_a, &init_ok, 2_000) {
            DispatchOut::Udp(dgs) => {
                assert_eq!(dgs.len(), 1);
                assert_eq!(dgs[0].dst, ep_a);
                dgs[0].bytes.clone()
            }
            _ => panic!("seeded responder must accept seed-derived ML-KEM init"),
        };
        assert!(matches!(
            pm_b.peers[0].state,
            PeerSessionState::Established(_)
        ));
        let (_est_a, _resp_payload) = hs_ok.read_response(&resp_bytes).unwrap();
    }

    #[test]
    fn missing_pq_key_root_skips_handshake_and_logs_once_over_ticks() {
        let ca = SigningKey::from_bytes(&[101u8; 32]);
        let local = generate_keypair();
        let root = generate_keypair();
        let root_ep: SocketAddr = "198.51.100.1:51820".parse().unwrap();

        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root.public, root_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[102u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        pm.disable_test_pq_fallback = true;

        // Tick every 10ms for 5 seconds (500 ticks).
        for step in 0..500u64 {
            let out = pm.tick(step * 10);
            assert!(
                out.is_none(),
                "must not emit handshake datagrams for root without ML-KEM key"
            );
        }
        assert_eq!(pm.handshake_start_attempts, 0);
        assert_eq!(pm.missing_pq_key_log_count, 1);
        assert_eq!(pm.metrics.snapshot(&[]).crypto.handshake_failures, 0);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    }

    #[test]
    fn missing_pq_key_root_does_not_block_healthy_second_root() {
        let ca = SigningKey::from_bytes(&[103u8; 32]);
        let local = generate_keypair();
        let root1 = generate_keypair();
        let root2 = generate_keypair();
        let root1_ep: SocketAddr = "198.51.100.1:51820".parse().unwrap();
        let root2_ep: SocketAddr = "198.51.100.2:51820".parse().unwrap();
        let (root2_ek, _) =
            yip_crypto::derive_pq_keypair(&root2.private, yip_crypto::PqKemAlgorithm::MlKem768);

        let mut pq_keys = std::collections::BTreeMap::new();
        pq_keys.insert(root2.public, root2_ek.as_bytes().to_vec());
        let roots = RootSet {
            pq_keys,
            roots: vec![(root1.public, root1_ep), (root2.public, root2_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[104u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        pm.disable_test_pq_fallback = true;

        let out = pm.tick(0).expect("should bootstrap healthy second root");
        assert!(out.iter().all(|dg| dg.dst == root2_ep));
        assert_eq!(pm.missing_pq_key_log_count, 1);
        assert_eq!(pm.handshake_start_attempts, 1);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(matches!(
            pm.peers[1].state,
            PeerSessionState::Handshaking(_)
        ));
    }

    #[test]
    fn failed_handshake_start_backs_off_in_gossip_with_cap_and_reset() {
        let ca = SigningKey::from_bytes(&[105u8; 32]);
        let local = generate_keypair();
        let root = generate_keypair();
        let root_ep: SocketAddr = "198.51.100.3:51820".parse().unwrap();

        // Malformed ML-KEM key (wrong length) causes start_initiator to fail.
        let mut pq_keys = std::collections::BTreeMap::new();
        pq_keys.insert(root.public, vec![0xFF; 16]);
        let roots = RootSet {
            pq_keys,
            roots: vec![(root.public, root_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[106u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );

        // Exact exponential backoff boundaries: 1s, 2s, 4s, 8s, 16s, 32s, 60s, 60s.
        let expected_delays = [
            1_000u64, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000,
        ];
        let mut now = 0u64;
        for (i, &delay) in expected_delays.iter().enumerate() {
            let _ = pm.tick(now);
            assert_eq!(pm.handshake_start_attempts, i + 1, "attempt at t={now}");
            assert_eq!(pm.handshake_start_fail_log_count, i + 1);
            assert_eq!(
                pm.metrics.snapshot(&[]).crypto.handshake_failures,
                (i + 1) as u64
            );
            // 1 ms before expiry must NOT retry (kills `<` -> `<=` and delay arithmetic).
            let _ = pm.tick(now + delay - 1);
            assert_eq!(
                pm.handshake_start_attempts,
                i + 1,
                "must stay backed off at t={}",
                now + delay - 1
            );
            now += delay;
        }

        // Supply a valid key and let backoff expire: start succeeds and resets streak & logged flags.
        let (root_ek, _) =
            yip_crypto::derive_pq_keypair(&root.private, yip_crypto::PqKemAlgorithm::MlKem768);
        pm.peers[0].pq_public_key = Some(root_ek.as_bytes().to_vec());
        pm.peers[0].missing_pq_key_logged = true;
        let out = pm.tick(now).expect("valid key starts handshake");
        assert!(!out.is_empty());
        assert!(!pm.peers[0].missing_pq_key_logged);
        assert_eq!(pm.peers[0].handshake_fail_streak, 0);
        assert_eq!(pm.peers[0].handshake_fail_backoff_until_ms, None);
    }

    #[test]
    fn tick_reflexive_skips_missing_pq_key_root_and_dials_second() {
        let ca = SigningKey::from_bytes(&[107u8; 32]);
        let local = generate_keypair();
        let root1 = generate_keypair();
        let root2 = generate_keypair();
        let root1_ep: SocketAddr = "198.51.100.11:51820".parse().unwrap();
        let root2_ep: SocketAddr = "198.51.100.12:51820".parse().unwrap();
        let (root2_ek, _) =
            yip_crypto::derive_pq_keypair(&root2.private, yip_crypto::PqKemAlgorithm::MlKem768);

        let mut pq_keys = std::collections::BTreeMap::new();
        pq_keys.insert(root2.public, root2_ek.as_bytes().to_vec());
        let roots = RootSet {
            pq_keys,
            roots: vec![(root1.public, root1_ep), (root2.public, root2_ep)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        let own_sign = SigningKey::from_bytes(&[108u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        // Empty published endpoints so `tick_reflexive` wants a root to report our address.
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            roots,
            vec![],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        pm.disable_test_pq_fallback = true;
        pm.set_learn_address(true);

        // Call tick_reflexive directly with have_established=true: root1 (missing PQ key)
        // must be skipped without setting learn_dial_ms, and root2 must be dialed.
        pm.tick_reflexive(true, 10_000);
        assert_eq!(pm.learn_dial_ms, Some(10_000));
        assert_eq!(pm.missing_pq_key_log_count, 1);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(matches!(
            pm.peers[1].state,
            PeerSessionState::Handshaking(_)
        ));
    }

    #[test]
    fn drive_path_idle_relay_preserves_server_budget_when_handshake_cannot_start() {
        let local = generate_keypair();
        let peer = generate_keypair();
        let mut cfg = PeerConfig::new(peer.public, None);
        cfg.pq_public_key = None;

        let (mut pm, _server) = pm_with_mock_rdv(&local, &[cfg]);
        pm.disable_test_pq_fallback = true;
        pm.peers[0].path.skip_to_relay(0);

        // Over 5s of 10ms passes: missing ML-KEM key must skip without
        // consuming any server send budget, and log only once.
        for step in 0..500u64 {
            pm.drive_path_idle(0, step * 10);
        }
        assert_eq!(pm.lookups_in_window, 0, "server budget must be untouched");
        assert_eq!(pm.handshake_start_attempts, 0);
        assert_eq!(pm.missing_pq_key_log_count, 1);
        assert!(pm.tick_egress.is_empty());

        // Malformed ML-KEM key: backs off and still leaves server budget untouched.
        pm.peers[0].pq_public_key = Some(vec![0xAA; 16]);
        for step in 500..1000u64 {
            pm.drive_path_idle(0, step * 10);
        }
        assert_eq!(
            pm.lookups_in_window, 0,
            "failed handshake start must not consume server budget"
        );
        assert_eq!(pm.handshake_start_attempts, 3);
        assert_eq!(pm.handshake_start_fail_log_count, 3);
        assert!(pm.tick_egress.is_empty());

        // Once a valid ML-KEM key is supplied and backoff expires, the relayed
        // handshake starts and charges one unit per relay datagram.
        let (peer_ek, _) =
            yip_crypto::derive_pq_keypair(&peer.private, yip_crypto::PqKemAlgorithm::MlKem768);
        pm.peers[0].pq_public_key = Some(peer_ek.as_bytes().to_vec());
        pm.drive_path_idle(0, 20_000);
        assert_eq!(pm.tick_egress.len(), 2);
        assert_eq!(pm.lookups_in_window, 2);
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Handshaking(_)
        ));
    }

    #[test]
    fn direct_init_is_dropped_for_established_relayed_peer_without_prior_init() {
        let kp_a = yip_crypto::generate_keypair();
        let kp_b = yip_crypto::generate_keypair();
        let ep_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let peer_a = PeerConfig::new(kp_a.public, Some(ep_a));
        let mut pm_b = PeerManager::new(
            kp_b.private,
            kp_b.public,
            &[peer_a],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let payload = crate::handshake::frame_init_payload(&[]);
        let (_hs, init1) =
            HandshakeState::start_initiator(&kp_a.private, &kp_b.public, &payload).unwrap();
        let _ = pm_b.handle_handshake_init(ep_a, &init1, 1_000);
        assert!(matches!(
            pm_b.peers[0].state,
            PeerSessionState::Established(_)
        ));
        // Simulate an established relayed peer where this node initiated the
        // relayed handshake (so `last_accepted_init_ts` is `None`).
        pm_b.peers[0].relay = true;
        pm_b.peers[0].last_accepted_init_ts = None;

        let (_hs2, init2) =
            HandshakeState::start_initiator(&kp_a.private, &kp_b.public, &payload).unwrap();
        let out = pm_b.handle_handshake_init(ep_a, &init2, 2_000);
        assert!(
            matches!(out, DispatchOut::None),
            "direct Init must be dropped for an established relayed peer"
        );
    }
}
