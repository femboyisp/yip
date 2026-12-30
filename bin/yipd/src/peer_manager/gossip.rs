//! Mesh gossip: digest targets, periodic gossip tick, inbound gossip handling.
use super::*;

/// Maximum send nonce before refusing to seal control frames to avoid nonce reuse.
pub const CTRL_NONCE_REKEY_THRESHOLD: u64 = u64::MAX - 1024;

/// Seal an inner gossip message into an authenticated, uniformly-padded
/// encrypted control datagram (#207). Callers send it with `df_clear` set:
/// a frame holding one record can be larger than a 1500-byte link takes,
/// and yip cannot cut it, so it is left to IP fragmentation (#538).
/// `None` as for [`seal_control`].
pub(super) fn seal_gossip_reply<S: ControlSession + ?Sized>(
    est: &mut S,
    msg: &GossipMsg,
    target_bucket: usize,
) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    msg.encode(&mut raw);
    seal_control(
        est,
        crate::control_codec::INNER_TYPE_GOSSIP,
        &raw,
        target_bucket,
    )
}

/// Seal `payload` as an encrypted control frame of `inner_type`, padded to
/// `target_bucket`, under the session's next control send nonce. `None`
/// when that nonce has saturated: the session is rekeyed instead.
pub(super) fn seal_control<S: ControlSession + ?Sized>(
    est: &mut S,
    inner_type: u8,
    payload: &[u8],
    target_bucket: usize,
) -> Option<Vec<u8>> {
    let nonce = est.ctrl_send_nonce();
    if nonce >= CTRL_NONCE_REKEY_THRESHOLD {
        eprintln!(
            "peer_manager: control send nonce saturated ({nonce}), refusing to seal and triggering rekey"
        );
        est.trigger_rekey();
        return None;
    }
    est.set_ctrl_send_nonce(nonce.saturating_add(1));
    Some(
        est.ctrl_codec()
            .seal(nonce, inner_type, payload, target_bucket),
    )
}

/// Seal an encoded `CTRL_SUBTAG_MDNS` payload into an authenticated,
/// uniformly-padded `PacketType::EncryptedControl` datagram (#383).
pub(super) fn seal_mdns_frame<S: ControlSession + ?Sized>(
    est: &mut S,
    encoded_ctrl: &[u8],
    target_bucket: usize,
) -> Option<Vec<u8>> {
    let nonce = est.ctrl_send_nonce();
    if nonce >= CTRL_NONCE_REKEY_THRESHOLD {
        eprintln!(
            "peer_manager: control send nonce saturated ({nonce}), refusing to seal mDNS frame and triggering rekey"
        );
        est.trigger_rekey();
        return None;
    }
    est.set_ctrl_send_nonce(nonce.saturating_add(1));
    Some(est.ctrl_codec().seal(
        nonce,
        crate::control_codec::INNER_TYPE_MDNS,
        encoded_ctrl,
        target_bucket,
    ))
}

impl PeerManager {
    // ── membership gossip ─────────────────────────────────────────────────

    /// Process an authenticated inbound encrypted control frame (#207) for peer `peer_idx`.
    ///
    /// Verifies that the peer is in `Established` state, opens and authenticates the frame
    /// against `ctrl_codec` and anti-replay sliding window `ctrl_replay`, validates that the
    /// inner payload type is `INNER_TYPE_GOSSIP`, decodes `GossipMsg`, passes it to
    /// `Membership::on_gossip`, and emits replies sealed as `PacketType::EncryptedControl`
    /// uniformly padded to `OBF_MTU_BUDGET`. `relayed`: a relay delivered it
    /// (`relay_rx_pending` names that relay); once the frame opens, that
    /// relay is credited as holding the peer (`note_relayed_ok`).
    pub(super) fn process_encrypted_control(
        &mut self,
        peer_idx: usize,
        dg: &[u8],
        now_ms: u64,
        relayed: bool,
    ) -> DispatchOut<'_> {
        match self.open_encrypted_control(peer_idx, dg, !relayed, now_ms) {
            Some((inner_type, payload)) => {
                self.on_opened_control(peer_idx, inner_type, &payload, dg.len(), now_ms, relayed)
            }
            None => DispatchOut::None,
        }
    }

    /// Open `dg` under peer `peer_idx`'s control keys: its inner type and
    /// payload, or `None` if none of its epochs opens it. `direct`: it did not
    /// come over the relay, which matters if it is the first on a new epoch.
    fn open_encrypted_control(
        &mut self,
        peer_idx: usize,
        dg: &[u8],
        direct: bool,
        now_ms: u64,
    ) -> Option<(u8, Vec<u8>)> {
        let est = self.peers[peer_idx].state.as_established_mut()?;
        let prev_epoch = est.epoch();
        let opened = est.inbound_open_control(dg, now_ms);
        let promoted = (est.epoch() != prev_epoch).then(|| (est.epoch(), est.current_obf_key()));
        if let Some((new_epoch, obf)) = promoted {
            self.peers[peer_idx].session_obf_key = obf;
            self.note_rekey();
            self.metrics.set_current_epoch(new_epoch);
            self.share_epoch_confirmed(peer_idx, direct);
            self.follow_next_path(peer_idx, direct, now_ms);
        }
        opened.ok()
    }

    /// Act on a control frame [`open_encrypted_control`](Self::open_encrypted_control)
    /// opened. `dg_len`: the length of the datagram it came in.
    fn on_opened_control(
        &mut self,
        peer_idx: usize,
        inner_type: u8,
        payload: &[u8],
        dg_len: usize,
        now_ms: u64,
        relayed: bool,
    ) -> DispatchOut<'_> {
        self.peers[peer_idx].clear_cached_resp();
        // Authenticated: a relay that delivered it holds the peer (#455),
        // whatever the inner type, so an idle peer's found bit stays fresh.
        if relayed {
            self.note_relayed_ok(peer_idx, now_ms);
            // #568: the relayed session works both ways: a dropped
            // handshake is done with.
            let pk = self.peers[peer_idx].pubkey;
            self.nat_forget_retired(&pk);
        }

        match inner_type {
            crate::control_codec::INNER_TYPE_GOSSIP => {}
            crate::control_codec::INNER_TYPE_ECHO_REQUEST => {
                return self.on_echo_request(peer_idx, payload, dg_len, now_ms);
            }
            crate::control_codec::INNER_TYPE_ECHO_REPLY => {
                self.on_echo_reply(peer_idx, payload);
                return DispatchOut::None;
            }
            crate::control_codec::INNER_TYPE_MDNS => {
                if !self.mdns_enabled {
                    return DispatchOut::None;
                }
                let Some((kind, dns_wire)) = crate::mdns::decode_mdns_ctrl(payload) else {
                    return DispatchOut::None;
                };
                let peer_node = self.peers[peer_idx].node;
                if !self.mdns_rate_limiter.allow(peer_node, now_ms) {
                    self.metrics
                        .record_mdns_dropped(crate::metrics::MdnsDropReason::RateLimit);
                    return DispatchOut::None;
                }
                if self.mdns_inbox.len() < MAX_MDNS_INBOX {
                    self.mdns_inbox
                        .push_back((peer_node, kind, dns_wire.to_vec()));
                }
                return DispatchOut::None;
            }
            crate::control_codec::INNER_TYPE_BERT => {
                // Before the membership check: BERT works in static configs too.
                self.on_bert_frame(peer_idx, payload, now_ms);
                return DispatchOut::None;
            }
            _ => return DispatchOut::None,
        }

        if !self.peers[peer_idx].allow_gossip(now_ms) {
            return DispatchOut::None;
        }

        let Some(msg) = GossipMsg::decode(payload) else {
            return DispatchOut::None;
        };

        let replies = self.apply_gossip(msg, now_ms);
        if replies.is_empty() {
            return DispatchOut::None;
        }

        let relay = self.peers[peer_idx].relay;
        let peer_ep = self.peers[peer_idx].endpoint;
        self.egress.clear();
        self.egress_peer = Some(peer_idx);
        let target_bucket = self.control_bucket();
        for reply in replies.iter().take(MAX_GOSSIP_REPLIES) {
            let bytes = {
                let Some(est) = self.peers[peer_idx].state.as_established_mut() else {
                    break;
                };
                match seal_gossip_reply(est, reply, target_bucket) {
                    Some(b) => b,
                    None => continue,
                }
            };
            if relay {
                if let Some(mut d) = self.relay_wrap(peer_idx, bytes) {
                    d.df_clear = true;
                    self.egress.push(d);
                }
            } else if let Some(dst) = peer_ep {
                self.egress.push(EgressDatagram {
                    fate: 0,
                    dst,
                    bytes,
                    df_clear: true,
                });
            }
        }

        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::Udp(&self.egress)
        }
    }

    /// Handle an inbound `[EncryptedControl]` datagram from `src`: source-restricted to
    /// `Established` peers ONLY.
    pub(super) fn on_encrypted_control(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        // Peers that roamed behind one NAT can share `src`: the keys tell.
        let candidates: Vec<usize> = self.all_established_at(src).collect();
        for idx in candidates {
            if let Some((inner_type, payload)) = self.open_encrypted_control(idx, dg, true, now_ms)
            {
                self.heard_from(idx, src, None, now_ms);
                return self.on_opened_control(idx, inner_type, &payload, dg.len(), now_ms, false);
            }
        }
        DispatchOut::None
    }

    /// Handle an inbound `[Gossip]` datagram from `src`: decode the
    /// [`GossipMsg`], feed it to `Membership::on_gossip` (which verifies every
    /// record's CA→cert→record-sig chain, so a forged/injected record is
    /// rejected — no in-session encryption is needed for integrity), and send
    /// any bounded reply back to `src` as `[Gossip ++ msg]` datagrams
    /// (relay-wrapped iff `src` maps to a `Relayed` peer). Only called with
    /// membership configured.
    ///
    /// Source-restricted to `Established` peers ONLY: gossip only ever
    /// legitimately flows between admitted members (a joining node
    /// cert-verifies into `Established` before it gossips), so a `src` that
    /// does not match a currently `Established` peer's endpoint is dropped
    /// before decoding, let alone before any per-record Ed25519 verify or
    /// reply is produced. Without this, `src` is fully attacker-controlled
    /// (UDP has no source authentication) and a spoofed `PullRequest` would
    /// be an unauthenticated reflection/amplification primitive (a small
    /// request naming known `node_id`s reflecting a much larger `Records`
    /// reply at a forged victim address) plus an unbounded per-record-verify
    /// CPU sink for inbound `Records`. Restricting to `Established` peers
    /// bounds both costs to already-admitted members.
    pub(super) fn on_gossip(&mut self, src: SocketAddr, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        let Some(peer_idx) = self.established_at(src) else {
            return DispatchOut::None;
        };
        if !self.peers[peer_idx].allow_gossip(now_ms) {
            return DispatchOut::None;
        }
        let Some(msg) = GossipMsg::decode(&dg[1..]) else {
            return DispatchOut::None;
        };
        let replies = self.apply_gossip(msg, now_ms);
        if replies.is_empty() {
            return DispatchOut::None;
        }
        // Decide the return path: if `src` is reached via the relay, wrap
        // replies through the server; otherwise reply direct to `src`. (The
        // peer's committed egress is untouched — we only read its `relay`
        // flag.)
        let relay = self.peers[peer_idx].relay;
        self.egress.clear();
        self.egress_peer = Some(peer_idx);
        let target_bucket = self.control_bucket();
        for reply in replies.iter().take(MAX_GOSSIP_REPLIES) {
            let bytes = {
                let Some(est) = self.peers[peer_idx].state.as_established_mut() else {
                    break;
                };
                match seal_gossip_reply(est, reply, target_bucket) {
                    Some(b) => b,
                    None => continue,
                }
            };
            if relay {
                if let Some(mut d) = self.relay_wrap(peer_idx, bytes) {
                    d.df_clear = true;
                    self.egress.push(d);
                }
            } else {
                self.egress.push(EgressDatagram {
                    fate: 0,
                    dst: src,
                    bytes,
                    df_clear: true,
                });
            }
        }
        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::Udp(&self.egress)
        }
    }

    /// The gossip fan-out targets for a `tick` digest: a bounded sample of
    /// Established peers (relay-wrapped when `Relayed`).
    /// Returns `(dst, peer_idx)`.
    fn gossip_targets(&self) -> Vec<(SocketAddr, usize)> {
        let mut out: Vec<(SocketAddr, usize)> = Vec::new();
        for (i, p) in self.peers.iter().enumerate() {
            if out.len() >= MAX_GOSSIP_TARGETS {
                return out;
            }
            if matches!(p.state, PeerSessionState::Established(_)) {
                if p.relay {
                    out.push((self.server_addr(), i));
                } else if let Some(ep) = p.endpoint {
                    out.push((ep, i));
                }
            }
        }
        out
    }

    /// Apply the same membership changes before replying on every path,
    /// including when a relayed notice revokes the sender's own session.
    pub(super) fn apply_gossip(&mut self, msg: GossipMsg, now_ms: u64) -> Vec<GossipMsg> {
        let Some(membership) = self.membership.as_mut() else {
            return Vec::new();
        };
        let (replies, changed) = membership.on_gossip_at(msg, now_secs(), now_ms);
        if changed {
            self.drop_revoked_peers(now_ms);
            self.reconcile_v4_owners();
            self.refresh_names();
        }
        replies
    }

    pub(super) fn drop_revoked_peers(&mut self, now_ms: u64) {
        let Some(m) = self.membership.as_mut() else {
            return;
        };
        for key in m.take_revoked_peers() {
            if !self.is_root(key) {
                if let Some(idx) = self.index_of_pubkey(&key) {
                    self.revoke_session(idx, now_ms);
                }
            }
        }
    }

    /// Periodic gossip from `tick` (membership only): emit a debounced digest to
    /// a bounded set of partners (a sample of Established peers) and, if
    /// no live session exists yet, bootstrap by handshaking to a root so gossip
    /// can seed a fresh node. Pushes into `tick_egress`.
    pub(super) fn tick_gossip(&mut self, now_ms: u64) {
        let have_established = self
            .peers
            .iter()
            .any(|p| matches!(p.state, PeerSessionState::Established(_)));

        // Debounced digest (spacing handled inside `tick_digest`), chunked
        // (#44) into one or more `GossipMsg::Digest` messages when the
        // directory exceeds `MAX_GOSSIP_DIGEST_ENTRIES` — send each chunk to
        // every gossip target exactly as a single digest was sent before.
        let obf_on = self.obf_key.is_some();
        let mut digests: Vec<GossipMsg> = self
            .membership
            .as_mut()
            .map(|m| m.tick_digest(now_ms, obf_on))
            .unwrap_or_default();
        // On the digest's beat, evict records whose certs have expired: in
        // a converged mesh no record arrives to sweep them, and an expired
        // owner would keep its mesh IPv4.
        if !digests.is_empty() {
            if let Some(m) = self.membership.as_mut() {
                m.sweep(now_secs());
            }
            self.reconcile_v4_owners();
        }
        if let Some(m) = self.membership.as_mut() {
            m.push_revocations(now_ms, &mut digests);
        }
        let target_bucket = self.control_bucket();
        let targets = self.gossip_targets();
        for digest in digests {
            for &(dst, peer_idx) in &targets {
                let relay = self.peers[peer_idx].relay;
                let bytes = {
                    let Some(est) = self.peers[peer_idx].state.as_established_mut() else {
                        continue;
                    };
                    match seal_gossip_reply(est, &digest, target_bucket) {
                        Some(b) => b,
                        None => continue,
                    }
                };
                let start = self.tick_egress.len();
                if relay {
                    if let Some(mut d) = self.relay_wrap(peer_idx, bytes) {
                        d.df_clear = true;
                        self.tick_egress.push(d);
                    }
                } else {
                    self.tick_egress.push(EgressDatagram {
                        fate: 0,
                        dst,
                        bytes,
                        df_clear: true,
                    });
                }
                self.claim_tick_egress(start, peer_idx);
            }
        }

        self.tick_reflexive(have_established, now_ms);

        // Bootstrap: with no Established peer yet, initiate a handshake to a
        // root (always-admit) so a session — and gossip — can seed. One at a
        // time; a root already Handshaking/Established is not re-probed.
        if !have_established {
            let root_addrs: Vec<SocketAddr> = self
                .membership
                .as_ref()
                .map(|m| m.roots().iter().map(|(_, a)| *a).collect())
                .unwrap_or_default();
            for addr in root_addrs {
                if let Some(i) = self.peers.iter().position(|p| {
                    p.endpoint == Some(addr) && matches!(p.state, PeerSessionState::Idle)
                }) {
                    if let Some(dgs) = self.begin_handshake(i, addr, false, now_ms) {
                        self.tick_egress.extend(dgs);
                        break;
                    }
                }
            }
        }
    }
}

/// Spacing of `tick_reflexive`'s expiry sweep.
const REFLEXIVE_SWEEP_MS: u64 = 5_000;

/// Spacing of the root dials `tick_reflexive` makes to learn our address.
pub(super) const LEARN_DIAL_MS: u64 = 30_000;

impl PeerManager {
    /// Count `observed`, the address authenticated peer `idx` reports seeing
    /// us at in its direct handshake response, and publish what the peers
    /// now agree on (#527). Shard 0 only: it alone handshakes and gossips.
    /// `None` (an older peer, or no membership) contributes nothing.
    pub(super) fn learn_reflexive(
        &mut self,
        idx: usize,
        observed: Option<SocketAddr>,
        now_ms: u64,
    ) {
        let Some(ep) = observed else {
            return;
        };
        if self.membership.is_none() || self.shard_id != 0 || !self.learn_address {
            return;
        }
        let pubkey = self.peers[idx].pubkey;
        self.reflexive.observe(pubkey, ep, now_ms);
        self.publish_reflexive();
    }

    /// Re-sign our record when the agreed address changed (#527); the next
    /// digest gossips it.
    pub(super) fn publish_reflexive(&mut self) {
        if let Some(m) = self.membership.as_ref() {
            // Not ourselves: our own report never arrives, so a root
            // that is the mesh's only root still learns from members.
            let me = self.local_pub;
            self.reflexive
                .set_roots(m.roots().iter().map(|(pk, _)| *pk).filter(|pk| *pk != me));
        }
        let Some(agreed) = self.reflexive.update() else {
            return;
        };
        let Some(m) = self.membership.as_mut() else {
            return;
        };
        if m.set_learned_endpoints(&agreed).is_none() {
            return;
        }
        if agreed.is_empty() {
            eprintln!("yipd: peers no longer agree on this node's public address; unpublished it");
        } else {
            let list: Vec<String> = agreed.iter().map(ToString::to_string).collect();
            eprintln!(
                "yipd: publishing learned public address {} to the mesh",
                list.join(", ")
            );
        }
    }

    /// Expire reports from peers no longer in session with us, and, while
    /// this node publishes no address another member can dial and its peers
    /// agree on none, open a session with a root that has not reported yet
    /// so one more can (#527): without a rendezvous server a node behind NAT
    /// talks to one root only, which alone cannot make an address agreed,
    /// and a root whose report disagrees must not stop it asking another.
    pub(super) fn tick_reflexive(&mut self, have_established: bool, now_ms: u64) {
        if self.shard_id != 0 {
            return;
        }
        if self.reflexive.observers() > 0
            && now_ms.saturating_sub(self.reflexive_swept_ms) >= REFLEXIVE_SWEEP_MS
        {
            self.reflexive_swept_ms = now_ms;
            let live: std::collections::HashSet<[u8; 32]> = self
                .peers
                .iter()
                .filter(|p| matches!(p.state, PeerSessionState::Established(_)) && !p.relay)
                .map(|p| p.pubkey)
                .collect();
            self.reflexive.expire(now_ms, |pk| live.contains(pk));
            self.publish_reflexive();
        }
        let wants = have_established
            && self.learn_address
            && self.reflexive.agreed().is_empty()
            && self
                .membership
                .as_ref()
                .is_some_and(|m| !m.publishes_endpoints());
        if !wants
            || self
                .learn_dial_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < LEARN_DIAL_MS)
        {
            return;
        }
        let roots: Vec<([u8; 32], SocketAddr)> = self
            .membership
            .as_ref()
            .map(|m| m.roots().to_vec())
            .unwrap_or_default();
        for (pk, addr) in roots {
            let Some(i) = self.index_of_pubkey(&pk) else {
                continue;
            };
            if matches!(self.peers[i].state, PeerSessionState::Idle)
                && !self.peers[i].relay
                && !self.reflexive.has_report(&pk)
            {
                if let Some(dgs) = self.begin_handshake(i, addr, false, now_ms) {
                    self.learn_dial_ms = Some(now_ms);
                    self.tick_egress.extend(dgs);
                    return;
                }
            }
        }
    }

    /// Dial a discovered member at the endpoints its directory record
    /// carries now. A member admitted before it published an endpoint has
    /// none, and one whose record changed (a newly learned NAT address,
    /// #527) has old ones: when the record's endpoints differ from those
    /// last taken from the directory, they replace the peer's endpoint and
    /// dial candidates. Only for an `Idle` member: a configured peer (config
    /// file, `yipctl add-peer`, controller), a root (its endpoint is in the
    /// signed root set) and a live session are never touched, and an endpoint learned since from the peer itself
    /// stays until the record changes again.
    pub(super) fn refresh_member_endpoints(&mut self, idx: usize) {
        let pubkey = self.peers[idx].pubkey;
        if self.peers[idx].is_static
            || self.peers[idx].configured_endpoint
            || self.ctrl_peers.contains(&pubkey)
            || !matches!(self.peers[idx].state, PeerSessionState::Idle)
            || self.is_root(pubkey)
        {
            return;
        }
        let Some(mut eps) = self
            .membership
            .as_ref()
            .and_then(|m| m.record_for(&pubkey))
            .map(|r| r.endpoints.clone())
        else {
            return;
        };
        eps.retain(|ep| !ep.ip().is_unspecified() && ep.port() != 0);
        if eps.is_empty() {
            return;
        }
        crate::membership::dial_order(&mut eps);
        if self.dir_endpoints.get(&pubkey) == Some(&eps) {
            return;
        }
        for ep in &eps {
            self.peers[idx].path.on_direct_addr(*ep);
        }
        if eps.len() > 1 {
            self.dial_candidates.insert(pubkey, eps.clone());
        } else {
            self.dial_candidates.remove(&pubkey);
        }
        self.set_endpoint(idx, Some(eps[0]));
        self.dir_endpoints.insert(pubkey, eps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_codec::{derive_control_keys, ControlCodec, INNER_TYPE_GOSSIP};
    use crate::peer_manager::testutil::*;
    use crate::wire_glue::derive_wire_keys;
    use ed25519_dalek::SigningKey;
    use yip_crypto::{generate_keypair, Handshake, ReplayWindow};

    /// (e) A `PacketType::Gossip` datagram with a valid record ingests into the
    /// directory (a subsequent `resolve` finds it); a forged record (untrusted
    /// CA) does not. Gossip is source-restricted to `Established` peers (Task
    /// 6 fix), so both datagrams are sent from a spliced-in Established
    /// peer's endpoint — a joining node handshakes into `Established` before
    /// it ever legitimately gossips.
    #[test]
    fn gossip_ingest_accepts_valid_rejects_forged() {
        let ca = test_ca();
        let local = generate_keypair();
        let gossip_peer = generate_keypair();
        let src: SocketAddr = "203.0.113.8:8".parse().unwrap();
        let cfg = PeerConfig {
            public_key: gossip_peer.public,
            endpoint: Some(src),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );
        const TAG: u64 = 0x9988_7766_5544_3322;
        pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
            Box::new(fake_established_dataplane(TAG, src)),
            0,
        )));
        pm.by_tag.insert(TAG, 0);

        // Valid record → ingested → resolvable.
        let good = generate_keypair();
        let good_ep: SocketAddr = "192.0.2.20:6666".parse().unwrap();
        let good_rec = mk_record(&ca, 214, good.public, vec![good_ep], 3);
        let mut dg = vec![PacketType::Gossip as u8];
        GossipMsg::Records(vec![good_rec]).encode(&mut dg);
        assert!(matches!(pm.on_udp(src, &dg, 0), DispatchOut::None));
        assert_eq!(
            pm.membership
                .as_ref()
                .unwrap()
                .resolve(&node_addr(&good.public))
                .map(|i| i.endpoints),
            Some(vec![good_ep]),
            "valid gossip record is ingested and resolvable"
        );

        // Forged record (untrusted CA) → not ingested → not resolvable.
        let forged_ca = SigningKey::from_bytes(&[123u8; 32]);
        let bad = generate_keypair();
        let bad_rec = mk_record(
            &forged_ca,
            215,
            bad.public,
            vec!["192.0.2.30:7000".parse().unwrap()],
            3,
        );
        let mut dg2 = vec![PacketType::Gossip as u8];
        GossipMsg::Records(vec![bad_rec]).encode(&mut dg2);
        assert!(matches!(pm.on_udp(src, &dg2, 0), DispatchOut::None));
        assert!(
            pm.membership
                .as_ref()
                .unwrap()
                .resolve(&node_addr(&bad.public))
                .is_none(),
            "a forged record is rejected by ingest_record"
        );
    }

    /// (f) Fix-pass (Task 6, Important): gossip is source-restricted to
    /// `Established` peers. A `PacketType::Gossip` datagram from a `src` that
    /// matches no currently `Established` peer's endpoint is dropped
    /// outright — not decoded, not ingested into the directory, no reply —
    /// which is what closes the unauthenticated reflection/amplification
    /// vector (UDP `src` is otherwise fully attacker-controlled: a spoofed
    /// `PullRequest` would reflect a `Records` reply at a forged victim, and
    /// every inbound `Records` costs an unbounded number of Ed25519
    /// verifies). The identical datagram from the Established peer's own
    /// endpoint is accepted and ingested normally — legitimate gossip is
    /// unaffected.
    #[test]
    fn gossip_from_non_established_src_is_dropped() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.3:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );
        const TAG: u64 = 0x1357_9bdf_2468_ace0;
        pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
            Box::new(fake_established_dataplane(TAG, peer_ep)),
            0,
        )));
        pm.by_tag.insert(TAG, 0);

        let member = generate_keypair();
        let member_ep: SocketAddr = "192.0.2.40:9000".parse().unwrap();
        let rec = mk_record(&ca, 216, member.public, vec![member_ep], 1);
        let mut dg = vec![PacketType::Gossip as u8];
        GossipMsg::Records(vec![rec]).encode(&mut dg);

        // A spoofed src matching no Established peer: dropped, not ingested.
        let spoofed_src: SocketAddr = "203.0.113.200:4000".parse().unwrap();
        assert!(matches!(pm.on_udp(spoofed_src, &dg, 0), DispatchOut::None));
        assert!(
            pm.membership
                .as_ref()
                .unwrap()
                .resolve(&node_addr(&member.public))
                .is_none(),
            "gossip from a non-Established src must be dropped, not ingested"
        );

        // The identical datagram from the Established peer's own endpoint:
        // accepted and ingested — legitimate gossip still works.
        assert!(matches!(pm.on_udp(peer_ep, &dg, 0), DispatchOut::None));
        assert_eq!(
            pm.membership
                .as_ref()
                .unwrap()
                .resolve(&node_addr(&member.public))
                .map(|i| i.endpoints),
            Some(vec![member_ep]),
            "gossip from an Established peer's endpoint is ingested normally"
        );
    }

    /// Datagrams emitted by `tick_gossip` and `on_gossip` for Established peers
    /// must be sealed via `seal_gossip_reply` as `PacketType::EncryptedControl`
    /// datagrams uniformly padded to `OBF_MTU_BUDGET` (1420 bytes) (#207).
    #[test]
    fn test_gossip_emits_encrypted() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.3:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );

        // Perform actual handshake key derivation so we hold matching peer codec
        let mut ini = Handshake::initiator(&local.private, &peer.public).unwrap();
        let mut res = Handshake::responder(&peer.private).unwrap();
        let init_msg = ini.write_message(&[]).unwrap();
        res.read_message(&init_msg).unwrap();
        let resp_msg = res.write_message(&[]).unwrap();
        ini.read_message(&resp_msg).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = derive_wire_keys(&cb);
        let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);

        let local_est = Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: ini_send_k,
            raw_recv_key: ini_recv_k,
            ctrl_codec: ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        let peer_codec = ControlCodec::new(resp_ctrl, init_ctrl);
        let mut peer_replay = ReplayWindow::new();

        const TAG: u64 = 0x1357_9bdf_2468_ace0;
        let dp = DataPlane::new(local_est, TAG, TunnelMode::L3Tun, peer_ep, false, 1200);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.by_tag.insert(TAG, 0);

        // 1. tick_gossip must emit EncryptedControl datagrams of length >= 1420
        pm.tick_gossip(0);
        let tick_egress = pm.drain_tick_egress();
        let gossip_dgs: Vec<_> = tick_egress
            .into_iter()
            .filter(|d| d.dst == peer_ep)
            .collect();
        assert!(
            !gossip_dgs.is_empty(),
            "tick_gossip must emit gossip to established peer"
        );
        for dg in &gossip_dgs {
            assert_eq!(
                dg.bytes[0],
                PacketType::EncryptedControl as u8,
                "tick_gossip egress for established peer must use PacketType::EncryptedControl"
            );
            assert_eq!(
                dg.bytes.len(),
                OBF_MTU_BUDGET,
                "tick_gossip egress must be uniformly padded to OBF_MTU_BUDGET"
            );
            let (inner_type, payload) = peer_codec
                .open(&mut peer_replay, &dg.bytes, false)
                .expect("peer must open tick_gossip EncryptedControl frame");
            assert_eq!(inner_type, INNER_TYPE_GOSSIP);
            let decoded = GossipMsg::decode(&payload).expect("payload decodes to GossipMsg");
            assert!(matches!(decoded, GossipMsg::Digest(_)));
        }

        // 2. on_gossip must emit EncryptedControl reply datagrams of length >= 1420
        let other = generate_keypair();
        let other_ep: SocketAddr = "192.0.2.77:6000".parse().unwrap();
        let other_rec = mk_record(&ca, 217, other.public, vec![other_ep], 1);
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(other_rec.clone(), now_secs()));

        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other.public)]);
        let mut pull_dg = vec![PacketType::Gossip as u8];
        pull.encode(&mut pull_dg);

        let out = pm.on_udp(peer_ep, &pull_dg, 0);
        let reply_dgs = match out {
            DispatchOut::Udp(e) => e,
            _ => panic!("expected DispatchOut::Udp from on_gossip"),
        };
        assert!(!reply_dgs.is_empty(), "on_gossip must emit reply datagrams");
        for dg in reply_dgs {
            assert_eq!(
                dg.bytes[0],
                PacketType::EncryptedControl as u8,
                "on_gossip reply must use PacketType::EncryptedControl"
            );
            assert_eq!(
                dg.bytes.len(),
                OBF_MTU_BUDGET,
                "on_gossip reply must be uniformly padded to OBF_MTU_BUDGET"
            );
            let (inner_type, payload) = peer_codec
                .open(&mut peer_replay, &dg.bytes, false)
                .expect("peer must open on_gossip EncryptedControl frame");
            assert_eq!(inner_type, INNER_TYPE_GOSSIP);
            let decoded = GossipMsg::decode(&payload).expect("payload decodes to GossipMsg");
            assert!(matches!(decoded, GossipMsg::Records(_)));
        }
    }

    /// #533: over QUIC no datagram may exceed the DATAGRAM budget (1162 B).
    /// After `set_max_egress_len`, gossip digests and `Records` replies are
    /// padded to the budget, not `OBF_MTU_BUDGET` (1420), and batched to fit
    /// it. A single record too large for one datagram (a cert with a
    /// post-quantum key) goes out alone, for the QUIC egress to split.
    #[test]
    fn gossip_egress_fits_the_transport_limit() {
        use ed25519_dalek::Signer as _;
        use yip_membership::cert::cert_signing_body;
        use yip_membership::record::{record_signing_body, sign as record_sign};
        use yip_membership::Record;
        const LIMIT: usize = 1162;
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.3:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );
        pm.set_max_egress_len(LIMIT);

        let mut ini = Handshake::initiator(&local.private, &peer.public).unwrap();
        let mut res = Handshake::responder(&peer.private).unwrap();
        let init_msg = ini.write_message(&[]).unwrap();
        res.read_message(&init_msg).unwrap();
        let resp_msg = res.write_message(&[]).unwrap();
        ini.read_message(&resp_msg).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = derive_wire_keys(&cb);
        let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);
        let local_est = Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: ini_send_k,
            raw_recv_key: ini_recv_k,
            ctrl_codec: ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        let peer_codec = ControlCodec::new(resp_ctrl, init_ctrl);
        let mut peer_replay = ReplayWindow::new();
        const TAG: u64 = 0x1357_9bdf_2468_ace1;
        let dp = DataPlane::new(local_est, TAG, TunnelMode::L3Tun, peer_ep, false, 1200);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.by_tag.insert(TAG, 0);

        // Digests: padded to the limit, not 1420.
        pm.tick_gossip(0);
        let digests: Vec<_> = pm
            .drain_tick_egress()
            .into_iter()
            .filter(|d| d.dst == peer_ep)
            .collect();
        assert!(!digests.is_empty());
        for dg in &digests {
            assert_eq!(dg.bytes.len(), LIMIT, "digest frame");
        }

        // Ten ordinary records and one with an ML-KEM-768 key (1184 B).
        let mut ids = Vec::new();
        for i in 0..10u8 {
            let other = generate_keypair();
            let ep: SocketAddr = format!("192.0.2.{}:6000", 10 + i).parse().unwrap();
            let rec = mk_record(&ca, 200 + i, other.public, vec![ep], 1);
            assert!(pm
                .membership
                .as_mut()
                .unwrap()
                .ingest_record(rec, now_secs()));
            ids.push(yip_membership::node_id(&other.public));
        }
        let big = generate_keypair();
        let big_sign = SigningKey::from_bytes(&[219u8; 32]);
        let mut big_cert = mk_cert(&ca, big.public, big_sign.verifying_key().to_bytes());
        big_cert
            .tags
            .push((yip_membership::TAG_PQ_ENCAPS_KEY, vec![0x42; 1184]));
        big_cert.ca_sig = ca.sign(&cert_signing_body(&big_cert)).to_bytes();
        let mut big_rec = Record {
            node_id: yip_membership::node_id(&big.public),
            cert: big_cert,
            endpoints: vec!["192.0.2.99:6000".parse().unwrap()],
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        big_rec.sig = record_sign(&record_signing_body(&big_rec), &big_sign.to_bytes());
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(big_rec, now_secs()));
        ids.push(yip_membership::node_id(&big.public));

        let pull = GossipMsg::PullRequest(ids.clone());
        let mut pull_dg = vec![PacketType::Gossip as u8];
        pull.encode(&mut pull_dg);
        let replies = match pm.on_udp(peer_ep, &pull_dg, 0) {
            DispatchOut::Udp(e) => e.to_vec(),
            _ => panic!("expected gossip replies"),
        };
        let mut got = 0;
        let mut oversized = 0;
        for dg in &replies {
            let (_, payload) = peer_codec
                .open(&mut peer_replay, &dg.bytes, false)
                .expect("reply opens");
            let GossipMsg::Records(recs) = GossipMsg::decode(&payload).unwrap() else {
                panic!("expected Records");
            };
            got += recs.len();
            if dg.bytes.len() > LIMIT {
                assert_eq!(recs.len(), 1, "only a lone record may exceed the limit");
                oversized += 1;
            } else {
                assert_eq!(dg.bytes.len(), LIMIT, "reply frame padded to the limit");
            }
        }
        assert_eq!(got, ids.len(), "every requested record is sent");
        assert_eq!(oversized, 1, "the post-quantum record goes alone");
    }

    /// A `PeerManager` with one established peer at `peer_ep`, and the
    /// peer's side of the control codec.
    fn pm_with_control_peer(
        ca: &SigningKey,
        peer_ep: SocketAddr,
        tag: u64,
    ) -> (PeerManager, ControlCodec) {
        let local = generate_keypair();
        let peer = generate_keypair();
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(ca, local.public)),
            false,
        );
        let mut ini = Handshake::initiator(&local.private, &peer.public).unwrap();
        let mut res = Handshake::responder(&peer.private).unwrap();
        let init_msg = ini.write_message(&[]).unwrap();
        res.read_message(&init_msg).unwrap();
        let resp_msg = res.write_message(&[]).unwrap();
        ini.read_message(&resp_msg).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = derive_wire_keys(&cb);
        let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);
        let local_est = Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: ini_send_k,
            raw_recv_key: ini_recv_k,
            ctrl_codec: ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        let dp = DataPlane::new(local_est, tag, TunnelMode::L3Tun, peer_ep, false, 1200);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.by_tag.insert(tag, 0);
        (pm, ControlCodec::new(resp_ctrl, init_ctrl))
    }

    /// #533: an encrypted control frame too large for one QUIC DATAGRAM is
    /// split by the sender into `HandshakeFrag` packets. Once reassembled it
    /// is opened and handled like one sent whole; any other reassembled type
    /// is dropped.
    #[test]
    fn a_split_control_frame_is_reassembled_and_handled() {
        let ca = test_ca();
        let peer_ep: SocketAddr = "10.0.0.7:51820".parse().unwrap();
        let (mut pm, peer_codec) = pm_with_control_peer(&ca, peer_ep, 0x1122_3344_5566_7788);
        let other = generate_keypair();
        let rec = mk_record(
            &ca,
            202,
            other.public,
            vec!["192.0.2.77:6000".parse().unwrap()],
            1,
        );
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(rec, now_secs()));

        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other.public)]);
        let mut pull_raw = Vec::new();
        pull.encode(&mut pull_raw);
        let sealed = peer_codec.seal(0, INNER_TYPE_GOSSIP, &pull_raw, OBF_MTU_BUDGET);
        let frags = yip_wire::fragment::chunk_handshake_datagram(&sealed, 600, 0xC0FF_EE00);
        assert!(frags.len() > 1);
        let (last, head) = frags.split_last().unwrap();
        for frag in head {
            assert!(matches!(pm.on_udp(peer_ep, frag, 0), DispatchOut::None));
        }
        let replies = match pm.on_udp(peer_ep, last, 0) {
            DispatchOut::Udp(e) => e.to_vec(),
            _ => panic!("the reassembled control frame must be handled"),
        };
        assert!(!replies.is_empty());
        for dg in &replies {
            assert_eq!(dg.bytes[0], PacketType::EncryptedControl as u8);
        }

        // A reassembled flight of any other type is dropped.
        let mut data = vec![0u8; 1400];
        data[0] = PacketType::Data as u8;
        for frag in yip_wire::fragment::chunk_handshake_datagram(&data, 600, 0xC0FF_EE01) {
            assert!(matches!(pm.on_udp(peer_ep, &frag, 0), DispatchOut::None));
        }
    }

    #[test]
    fn test_encrypted_control_ingress() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.5:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );

        // Derive mutual control keys
        let mut ini = Handshake::initiator(&local.private, &peer.public).unwrap();
        let mut res = Handshake::responder(&peer.private).unwrap();
        let init_msg = ini.write_message(&[]).unwrap();
        res.read_message(&init_msg).unwrap();
        let resp_msg = res.write_message(&[]).unwrap();
        ini.read_message(&resp_msg).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = derive_wire_keys(&cb);
        let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);

        let local_est = Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: ini_send_k,
            raw_recv_key: ini_recv_k,
            ctrl_codec: ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        let peer_codec = ControlCodec::new(resp_ctrl, init_ctrl);
        let mut peer_replay = ReplayWindow::new();

        const TAG: u64 = 0x2468_ace0_1357_9bdf;
        let dp = DataPlane::new(local_est, TAG, TunnelMode::L3Tun, peer_ep, false, 1200);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.by_tag.insert(TAG, 0);

        // Populate a record for another member in pm so PullRequest returns a record reply
        let other = generate_keypair();
        let other_ep: SocketAddr = "192.0.2.88:6000".parse().unwrap();
        let other_rec = mk_record(&ca, 201, other.public, vec![other_ep], 1);
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(other_rec.clone(), now_secs()));

        // 1. Peer sends sealed PullRequest
        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other.public)]);
        let mut pull_raw = Vec::new();
        pull.encode(&mut pull_raw);

        let sealed_dg = peer_codec.seal(0, INNER_TYPE_GOSSIP, &pull_raw, OBF_MTU_BUDGET);
        assert_eq!(sealed_dg[0], PacketType::EncryptedControl as u8);

        let out = pm.on_udp(peer_ep, &sealed_dg, 0);
        let reply_dgs = match out {
            DispatchOut::Udp(e) => e,
            _ => panic!("expected DispatchOut::Udp from on_encrypted_control"),
        };
        assert!(!reply_dgs.is_empty(), "must emit replies");
        for dg in reply_dgs {
            assert_eq!(dg.bytes[0], PacketType::EncryptedControl as u8);
            assert_eq!(dg.bytes.len(), OBF_MTU_BUDGET);
            let (inner_type, payload) = peer_codec
                .open(&mut peer_replay, &dg.bytes, false)
                .expect("peer must open reply");
            assert_eq!(inner_type, INNER_TYPE_GOSSIP);
            let decoded = GossipMsg::decode(&payload).expect("payload decodes to GossipMsg");
            assert!(matches!(decoded, GossipMsg::Records(_)));
        }

        // 2. Replay rejection: ingesting identical datagram again must be dropped
        let replay_out = pm.on_udp(peer_ep, &sealed_dg, 0);
        assert!(
            matches!(replay_out, DispatchOut::None),
            "replayed control datagram must be dropped"
        );

        // 3. Tamper rejection: modified ciphertext must be dropped
        let mut tampered = peer_codec.seal(1, INNER_TYPE_GOSSIP, &pull_raw, OBF_MTU_BUDGET);
        tampered[20] ^= 0x01;
        let tamper_out = pm.on_udp(peer_ep, &tampered, 0);
        assert!(
            matches!(tamper_out, DispatchOut::None),
            "tampered control datagram must be dropped"
        );

        // 4. Source isolation: sealed datagram from unknown/spoofed address must be dropped
        let spoofed_ep: SocketAddr = "198.51.100.99:51820".parse().unwrap();
        let fresh_dg = peer_codec.seal(2, INNER_TYPE_GOSSIP, &pull_raw, OBF_MTU_BUDGET);
        let spoof_out = pm.on_udp(spoofed_ep, &fresh_dg, 0);
        assert!(
            matches!(spoof_out, DispatchOut::None),
            "control datagram from non-established source must be dropped"
        );

        // 5. Inner type validation: sealed datagram with non-gossip inner type must be dropped
        let invalid_inner_dg = peer_codec.seal(3, 0x99, &pull_raw, OBF_MTU_BUDGET);
        let invalid_out = pm.on_udp(peer_ep, &invalid_inner_dg, 0);
        assert!(
            matches!(invalid_out, DispatchOut::None),
            "control datagram with invalid inner type must be dropped"
        );
    }

    #[test]
    fn test_encrypted_control_ingress_previous_epoch() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "10.0.0.6:51820".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );

        // Epoch 1 keys
        let mut ini1 = Handshake::initiator(&local.private, &peer.public).unwrap();
        let mut res1 = Handshake::responder(&peer.private).unwrap();
        let m1 = ini1.write_message(&[]).unwrap();
        res1.read_message(&m1).unwrap();
        let m2 = res1.write_message(&[]).unwrap();
        ini1.read_message(&m2).unwrap();
        let (auth_key1, hp_key1) = derive_wire_keys(&ini1.channel_binding());
        let (ini_send1, ini_recv1) = ini1.raw_split_keys();
        let (init_ctrl1, resp_ctrl1) = derive_control_keys(&auth_key1);

        let local_est1 = Established {
            session: ini1.into_session().unwrap(),
            auth_key: auth_key1,
            hp_key: hp_key1,
            raw_send_key: ini_send1,
            raw_recv_key: ini_recv1,
            ctrl_codec: ControlCodec::new(init_ctrl1, resp_ctrl1),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        let peer_codec1 = ControlCodec::new(resp_ctrl1, init_ctrl1);

        const TAG1: u64 = 0x1111_2222_3333_4444;
        let dp1 = DataPlane::new(local_est1, TAG1, TunnelMode::L3Tun, peer_ep, false, 1200);
        let mut epochs = Box::new(crate::epoch::EpochSet::new(Box::new(dp1), 0));

        // Epoch 2 keys
        let mut ini2 = Handshake::initiator(&local.private, &peer.public).unwrap();
        let mut res2 = Handshake::responder(&peer.private).unwrap();
        let m3 = ini2.write_message(&[]).unwrap();
        res2.read_message(&m3).unwrap();
        let m4 = res2.write_message(&[]).unwrap();
        ini2.read_message(&m4).unwrap();
        let (auth_key2, hp_key2) = derive_wire_keys(&ini2.channel_binding());
        let (ini_send2, ini_recv2) = ini2.raw_split_keys();
        let (init_ctrl2, resp_ctrl2) = derive_control_keys(&auth_key2);

        let local_est2 = Established {
            session: ini2.into_session().unwrap(),
            auth_key: auth_key2,
            hp_key: hp_key2,
            raw_send_key: ini_send2,
            raw_recv_key: ini_recv2,
            ctrl_codec: ControlCodec::new(init_ctrl2, resp_ctrl2),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        const TAG2: u64 = 0x5555_6666_7777_8888;
        let dp2 = DataPlane::new(local_est2, TAG2, TunnelMode::L3Tun, peer_ep, false, 1200);

        // Promote epoch: dp1 moves to previous, dp2 becomes current
        epochs.promote_from_rekey(Box::new(dp2), 100);
        assert!(epochs.previous.is_some(), "previous epoch must be retained");
        pm.peers[0].state = PeerSessionState::Established(epochs);
        pm.by_tag.insert(TAG2, 0);

        // Member record so reply is generated
        let other = generate_keypair();
        let other_ep: SocketAddr = "192.0.2.89:6000".parse().unwrap();
        let other_rec = mk_record(&ca, 202, other.public, vec![other_ep], 1);
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(other_rec.clone(), now_secs()));

        // Peer seals PullRequest using OLD epoch 1 keys (simulating in-flight packet during rekey)
        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other.public)]);
        let mut pull_raw = Vec::new();
        pull.encode(&mut pull_raw);
        let sealed_old = peer_codec1.seal(0, INNER_TYPE_GOSSIP, &pull_raw, OBF_MTU_BUDGET);

        // Deliver old-epoch encrypted control packet to pm: must succeed via `previous`
        let out = pm.on_udp(peer_ep, &sealed_old, 200);
        let reply_dgs = match out {
            DispatchOut::Udp(e) => e,
            _ => panic!("expected DispatchOut::Udp for control packet opened via previous epoch"),
        };
        assert!(
            !reply_dgs.is_empty(),
            "must emit replies for gossip opened via previous epoch"
        );
    }

    #[test]
    fn test_seal_gossip_reply_nonce_saturation_triggers_rekey() {
        let auth_key = [0x55u8; 16];
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);
        let ctrl_codec = ControlCodec::new(init_ctrl, resp_ctrl);

        let local_est = crate::handshake::Established {
            session: yip_crypto::Session::from_raw_keys(&[1u8; 32], &[2u8; 32], 0, 1).unwrap(),
            auth_key,
            hp_key: [0u8; 16],
            raw_send_key: [1u8; 32],
            raw_recv_key: [2u8; 32],
            ctrl_codec,
            ctrl_send_nonce: CTRL_NONCE_REKEY_THRESHOLD - 1,
            ctrl_replay: ReplayWindow::new(),
        };

        const TAG: u64 = 0x9988_7766_5544_3322;
        let peer_ep: SocketAddr = "192.0.2.11:51820".parse().unwrap();
        let dp = DataPlane::new(local_est, TAG, TunnelMode::L3Tun, peer_ep, false, 1200);
        let mut epochs = crate::epoch::EpochSet::new(Box::new(dp), 0);

        let msg = GossipMsg::PullRequest(vec![]);

        // 1. Nonce just below threshold: sealing succeeds, nonce increments
        assert_eq!(epochs.ctrl_send_nonce(), CTRL_NONCE_REKEY_THRESHOLD - 1);
        let sealed_ok = seal_gossip_reply(&mut epochs, &msg, 128);
        assert!(sealed_ok.is_some());
        assert_eq!(epochs.ctrl_send_nonce(), CTRL_NONCE_REKEY_THRESHOLD);
        assert!(!epochs.is_rekey_forced());

        // 2. Nonce reaches threshold: sealing refused, returns None, nonce not reused, rekey triggered
        let sealed_fail = seal_gossip_reply(&mut epochs, &msg, 128);
        assert!(sealed_fail.is_none());
        assert_eq!(epochs.ctrl_send_nonce(), CTRL_NONCE_REKEY_THRESHOLD);
        assert!(epochs.is_rekey_forced());
        assert!(epochs.needs_rekey(0, false, 30_000));

        // 3. Nonce at u64::MAX: sealing refused, returns None, rekey still forced
        epochs.set_ctrl_send_nonce(u64::MAX);
        let sealed_max = seal_gossip_reply(&mut epochs, &msg, 128);
        assert!(sealed_max.is_none());
        assert_eq!(epochs.ctrl_send_nonce(), u64::MAX);
        assert!(epochs.is_rekey_forced());
    }

    #[test]
    fn test_allow_plaintext_gossip_flag_enforcement() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "192.0.2.40:5000".parse().unwrap();

        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            Some(membership_for(&ca, local.public)),
            false,
        );

        let auth_key = [0x33u8; 16];
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);
        let local_est = crate::handshake::Established {
            session: yip_crypto::Session::from_raw_keys(&[1u8; 32], &[2u8; 32], 0, 1).unwrap(),
            auth_key,
            hp_key: [0u8; 16],
            raw_send_key: [1u8; 32],
            raw_recv_key: [2u8; 32],
            ctrl_codec: ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };

        const TAG: u64 = 0x1234_5678_9abc_def0;
        let dp = DataPlane::new(local_est, TAG, TunnelMode::L3Tun, peer_ep, false, 1200);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.by_tag.insert(TAG, 0);

        // Populate a member record to return
        let other = generate_keypair();
        let other_rec = mk_record(&ca, 202, other.public, vec![peer_ep], 1);
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(other_rec.clone(), now_secs()));

        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other.public)]);
        let mut gossip_dg = vec![PacketType::Gossip as u8];
        pull.encode(&mut gossip_dg);

        // 1. With allow_plaintext_gossip = true (default), unencrypted gossip is processed
        assert!(pm.allow_plaintext_gossip);
        let out_allowed = pm.on_udp(peer_ep, &gossip_dg, 0);
        assert!(
            matches!(out_allowed, DispatchOut::Udp(_)),
            "plaintext gossip must be processed when allow_plaintext_gossip is true"
        );

        // 2. With allow_plaintext_gossip = false, unencrypted gossip is dropped
        pm.allow_plaintext_gossip = false;
        let out_dropped = pm.on_udp(peer_ep, &gossip_dg, 0);
        assert!(
            matches!(out_dropped, DispatchOut::None),
            "plaintext gossip must be dropped when allow_plaintext_gossip is false"
        );
    }

    /// Sealed gossip is accepted only from an Established peer's address, so
    /// it must follow the peer when it roams.
    #[test]
    fn a_roamed_peers_sealed_gossip_is_answered() {
        let ca = test_ca();
        let (mut a, mut b, ep_a, _, _, kp_b) = established_pm_pair(u64::MAX);
        let mut m = membership_for(&ca, kp_b.public);
        let other = generate_keypair();
        let other_ep: SocketAddr = "192.0.2.88:6000".parse().unwrap();
        assert!(m.ingest_record(
            mk_record(&ca, 201, other.public, vec![other_ep], 1),
            now_secs()
        ));
        b.membership = Some(m);
        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other.public)]);
        let mut sealed = || {
            let est = a.peers[0].state.as_established_mut().unwrap();
            seal_gossip_reply(est, &pull, OBF_MTU_BUDGET).unwrap()
        };
        assert!(matches!(b.on_udp(ep_a, &sealed(), 1), DispatchOut::Udp(_)));

        let new = SocketAddr::new("198.51.100.7".parse().unwrap(), ep_a.port());
        b.move_endpoint(0, new);
        let DispatchOut::Udp(replies) = b.on_udp(new, &sealed(), 2) else {
            panic!("gossip from the peer's new address was dropped");
        };
        assert!(!replies.is_empty() && replies.iter().all(|d| d.dst == new));
    }

    #[test]
    fn mdns_ctrl_ignored_when_disabled_and_queued_when_enabled() {
        use crate::control_codec::INNER_TYPE_MDNS;
        use crate::mdns::{decode_mdns_ctrl, encode_mdns_ctrl, MdnsCtrlKind};

        let local = generate_keypair();
        let peer = generate_keypair();
        let peer_ep: SocketAddr = "192.0.2.55:5000".parse().unwrap();
        let peer_node = yip_rendezvous::node_id(&peer.public);

        let cfg = PeerConfig::new(peer.public, Some(peer_ep));
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        let auth_key = [0x77u8; 16];
        let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);
        let local_est = crate::handshake::Established {
            session: yip_crypto::Session::from_raw_keys(&[1u8; 32], &[2u8; 32], 0, 1).unwrap(),
            auth_key,
            hp_key: [0u8; 16],
            raw_send_key: [1u8; 32],
            raw_recv_key: [2u8; 32],
            ctrl_codec: ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        };
        let peer_codec = ControlCodec::new(resp_ctrl, init_ctrl);
        let mut peer_replay = ReplayWindow::new();

        const TAG: u64 = 0xfeed_face_cafe_babe;
        let dp = DataPlane::new(local_est, TAG, TunnelMode::L3Tun, peer_ep, false, 1200);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.by_tag.insert(TAG, 0);

        let query_wire = vec![0x00, 0x01, 0x02, 0x03, 0x04];
        let resp_wire = vec![0x84, 0x00, 0x00, 0x00, 0x00, 0x01];

        // 1. Default mdns = off: inbound CTRL_SUBTAG_MDNS silently ignored; outbound refused.
        assert!(!pm.mdns_enabled());
        let enc0 = encode_mdns_ctrl(MdnsCtrlKind::Query, &query_wire).unwrap();
        let dg0 = peer_codec.seal(0, INNER_TYPE_MDNS, &enc0, OBF_MTU_BUDGET);
        assert!(matches!(pm.on_udp(peer_ep, &dg0, 1_000), DispatchOut::None));
        assert!(pm.take_mdns_inbox().is_empty());
        assert!(!pm.queue_mdns_frame(peer_node, MdnsCtrlKind::Response, &resp_wire));
        assert_eq!(pm.broadcast_mdns_query(&query_wire), 0);

        // 2. Enable mdns with rate_limit = 1 (burst = 2).
        pm.set_mdns_config(true, 1);
        assert!(pm.mdns_enabled());

        let enc1 = encode_mdns_ctrl(MdnsCtrlKind::Query, &query_wire).unwrap();
        let dg1 = peer_codec.seal(1, INNER_TYPE_MDNS, &enc1, OBF_MTU_BUDGET);
        let enc2 = encode_mdns_ctrl(MdnsCtrlKind::Response, &resp_wire).unwrap();
        let dg2 = peer_codec.seal(2, INNER_TYPE_MDNS, &enc2, OBF_MTU_BUDGET);
        let dg3 = peer_codec.seal(3, INNER_TYPE_MDNS, &enc1, OBF_MTU_BUDGET);

        assert!(matches!(pm.on_udp(peer_ep, &dg1, 1_000), DispatchOut::None));
        assert!(matches!(pm.on_udp(peer_ep, &dg2, 1_000), DispatchOut::None));
        // 3rd frame at same timestamp exceeds burst (2) and is rate-limited.
        assert!(matches!(pm.on_udp(peer_ep, &dg3, 1_000), DispatchOut::None));

        let inbox = pm.take_mdns_inbox();
        assert_eq!(inbox.len(), 2);
        assert_eq!(
            inbox[0],
            (peer_node, MdnsCtrlKind::Query, query_wire.clone())
        );
        assert_eq!(
            inbox[1],
            (peer_node, MdnsCtrlKind::Response, resp_wire.clone())
        );

        // After 1000ms refill, another frame is accepted.
        let dg4 = peer_codec.seal(4, INNER_TYPE_MDNS, &enc1, OBF_MTU_BUDGET);
        assert!(matches!(pm.on_udp(peer_ep, &dg4, 2_000), DispatchOut::None));
        assert_eq!(pm.take_mdns_inbox().len(), 1);

        // 2b. Inbox cap (MAX_MDNS_INBOX) strictly bounds queued inbound frames.
        pm.set_mdns_config(true, 10_000);
        for seq in 10u64..(10 + super::MAX_MDNS_INBOX as u64 + 2) {
            let dg = peer_codec.seal(seq, INNER_TYPE_MDNS, &enc1, OBF_MTU_BUDGET);
            assert!(matches!(pm.on_udp(peer_ep, &dg, 2_050), DispatchOut::None));
        }
        assert_eq!(pm.take_mdns_inbox().len(), super::MAX_MDNS_INBOX);

        // 3. Outbound queue_mdns_frame & broadcast_mdns_query seal as INNER_TYPE_MDNS.
        assert!(pm.queue_mdns_frame(peer_node, MdnsCtrlKind::Response, &resp_wire));
        assert_eq!(pm.broadcast_mdns_query(&query_wire), 1);

        let dgs = pm
            .tick_dispatch(2_100)
            .expect("must emit queued mDNS frames");
        let mut opened = Vec::new();
        for d in dgs {
            if d.bytes.first() == Some(&(PacketType::EncryptedControl as u8)) {
                let (inner_type, payload) = peer_codec
                    .open(&mut peer_replay, &d.bytes, false)
                    .expect("peer must authenticate outbound mDNS control frame");
                assert_eq!(inner_type, INNER_TYPE_MDNS);
                let (kind, wire) = decode_mdns_ctrl(&payload).unwrap();
                opened.push((kind, wire.to_vec()));
            }
        }
        assert_eq!(
            opened,
            vec![
                (MdnsCtrlKind::Response, resp_wire),
                (MdnsCtrlKind::Query, query_wire),
            ]
        );

        // 4. Peer disconnect/revocation queues node in take_mdns_evicted_peers().
        pm.drop_session(0, 2_200);
        assert_eq!(pm.take_mdns_evicted_peers(), vec![peer_node]);
        assert!(pm.take_mdns_evicted_peers().is_empty());
    }
}
