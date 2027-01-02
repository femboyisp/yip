//! Relay/rendezvous path: relay-wrapping egress, rendezvous events, relayed handshake/data handling.
use super::gossip::seal_gossip_reply;
use super::handshake::InitVerdict;
use super::*;
use crate::relay_set::MAX_RELAYS;

/// Bytes a `RelaySend` wrap adds to a datagram: a tag and two node ids.
pub(super) const RELAY_SEND_OVERHEAD: u32 = 1 + 16 + 16;
pub(super) const RELAY_SEND_OVERHEAD_USIZE: usize = 1 + 16 + 16;
const _: () = assert!(RELAY_SEND_OVERHEAD as usize == RELAY_SEND_OVERHEAD_USIZE);

const PUNCH_TO_BURST: u32 = 16;
const PUNCH_TO_REFILL_PER_SEC: u64 = 8;

/// Validate a relay-supplied peer candidate or punch target address.
/// Rejects port 0, `0.0.0.0/8`, unspecified, loopback, multicast, broadcast,
/// link-local, and IPv4-mapped IPv6 equivalents.
pub(super) fn is_valid_relay_candidate_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    let v4_ok = |ip: std::net::Ipv4Addr| {
        ip.octets()[0] != 0
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.is_link_local()
    };
    match addr.ip() {
        std::net::IpAddr::V4(ip) => v4_ok(ip),
        std::net::IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return v4_ok(v4);
            }
            let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
            !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !is_link_local
        }
    }
}

/// What a peer's relays know of it (#386), per relay slot. Keyed by slot
/// index, so [`PeerManager::replace_relays`] remaps it.
#[derive(Debug, Default)]
pub(super) struct RelayTrack {
    /// Bit `i`: relay slot `i` holds the peer — it answered a lookup for it
    /// (`PeerCandidate`/`PunchTo`) or delivered a `Relayed` from it within
    /// the last [`REG_TTL_MS`]. A `NotFound` clears the bit at once.
    pub(super) found: u8,
    /// When each bit in `found` was last confirmed.
    seen_ms: [u64; MAX_RELAYS],
    /// The slot that most recently delivered a `Relayed` from the peer: its
    /// relayed egress follows it while that relay is up.
    rx_slot: Option<usize>,
    /// When a relayed peer is next looked up again on every up relay (once
    /// per registration refresh, so its bits stay confirmed).
    pub(super) relookup_ms: Option<u64>,
    /// The relay whose answer drove punching in the current lookup round;
    /// later answers from other relays only add to `found`.
    pub(super) answered_by: Option<usize>,
    /// The relay address this peer's relayed egress goes to. Shard 0: the
    /// last one announced to worker shards (`ShardMsg::RelayVia`); a worker
    /// shard: the last one announced to it (else the first relay address).
    pub(super) via: Option<SocketAddr>,
}

/// How long a relay's answer keeps it in a peer's found set: the relays'
/// own registration lifetime.
pub(super) const REG_TTL_MS: u64 = yip_rendezvous::server::REG_TTL_MS;

impl RelayTrack {
    /// Relay `slot` holds the peer, as of `now_ms`.
    fn confirm(&mut self, slot: usize, now_ms: u64) {
        if slot < MAX_RELAYS {
            self.found |= 1 << slot;
            self.seen_ms[slot] = now_ms;
        }
    }

    /// Relay `slot` does not (or no longer) hold the peer.
    fn forget(&mut self, slot: usize) {
        if slot < MAX_RELAYS {
            self.found &= !(1 << slot);
            if self.rx_slot == Some(slot) {
                self.rx_slot = None;
            }
        }
    }

    /// Clear bits not confirmed within [`REG_TTL_MS`].
    pub(super) fn age(&mut self, now_ms: u64) {
        for i in 0..MAX_RELAYS {
            if self.found & (1 << i) != 0 && now_ms.saturating_sub(self.seen_ms[i]) > REG_TTL_MS {
                self.forget(i);
            }
        }
    }

    /// After a relay-list replace: slot `i`'s state moves to `moved[i]`, or
    /// is dropped if `None`.
    pub(super) fn remap(&mut self, moved: &[Option<usize>]) {
        let old = std::mem::take(self);
        self.relookup_ms = old.relookup_ms;
        self.via = old.via;
        for (i, to) in moved.iter().enumerate().take(MAX_RELAYS) {
            let Some(to) = *to else { continue };
            if old.found & (1 << i) != 0 {
                self.confirm(to, old.seen_ms[i]);
            }
            if old.rx_slot == Some(i) {
                self.rx_slot = Some(to);
            }
            if old.answered_by == Some(i) {
                self.answered_by = Some(to);
            }
        }
    }
}

impl PeerManager {
    /// A relayed datagram from peer `idx` opened (authenticated): the relay
    /// that delivered it holds the peer, and the peer's relayed egress
    /// follows it. Every authenticated relayed packet counts (#455): a
    /// handshake, data, or an encrypted control frame (gossip and the rest),
    /// so an idle peer that only sends control traffic keeps its found bit.
    /// Plaintext `[Gossip]` does not: it is not tied to the peer's session,
    /// so a relay could make one up.
    pub(super) fn note_relayed_ok(&mut self, idx: usize, now_ms: u64) {
        if let Some(slot) = self.relay_rx_pending {
            let announces =
                self.num_shards > 1 && self.shard_id == 0 && self.relay_via_announced_for(idx);
            let track = &mut self.peers[idx].relay_track;
            track.confirm(slot, now_ms);
            let switched = track.rx_slot != Some(slot);
            track.rx_slot = Some(slot);
            // Rerun the pass now, so carrying probes start and worker shards
            // (which send through the first relay until told) hear at once,
            // when a relay-path peer's relay is up but carried nothing (the
            // pass would set its bit), the peer switched relays, or it awaits
            // its worker announcement (a new session, or one after
            // `drop_session`). At most one forced pass per 250 ms: the regular
            // pass already bounds the delay, and a remote peer must not
            // force one every tick. The last peer leaving a relay waits.
            let unannounced = announces && track.via.is_none();
            let new_carrier = self.peers[idx].relay
                && self.relays.is_up(slot)
                && self.relay_carrying & (1u8 << slot) == 0;
            let limit_ok = self
                .relay_forced_ms
                .is_none_or(|t| now_ms >= t.saturating_add(RELAY_PEER_PASS_MS));
            if limit_ok && (new_carrier || switched || unannounced) {
                self.relay_forced_ms = Some(now_ms);
                self.rerun_relay_pass();
            }
        }
    }

    /// The relay slot peer `idx`'s relayed egress uses: the slot that last
    /// delivered a `Relayed` from it while that relay is up, else
    /// [`RelaySet::pick`] over its found set. `None` without relay clients.
    pub(super) fn relay_slot(&self, idx: usize) -> Option<usize> {
        let t = &self.peers[idx].relay_track;
        t.rx_slot
            .filter(|&s| self.relays.is_up(s))
            .or_else(|| self.relays.pick(t.found))
    }

    /// Wrap a raw egress datagram destined for peer `idx` through a relay
    /// (`relay(local, peer_node, raw)` → dst = that relay): the one
    /// [`relay_slot`](Self::relay_slot) names. A worker shard (no relay clients) sends to the relay
    /// shard 0 announced for the peer, else the first relay address. Returns
    /// `None` if no relay is configured (should not happen for a peer marked
    /// `relay`).
    pub(super) fn relay_wrap(&mut self, idx: usize, raw: Vec<u8>) -> Option<EgressDatagram> {
        let node = self.peers[idx].node;
        let local = self.local_node_id;
        if !self.relays.is_empty() {
            let slot = self.relay_slot(idx).unwrap_or(0);
            return self.relays.get(slot).map(|r| r.relay(local, node, &raw));
        }
        self.peers[idx]
            .relay_track
            .via
            .filter(|a| self.rdv_server_addrs.contains(a))
            .or_else(|| self.rdv_server_addrs.first().copied())
            .map(|s| crate::rendezvous::ConfiguredServerRendezvous::new(s).relay(local, node, &raw))
    }

    /// Emit a `lookup(peer_node)` for peer `idx` to every up relay (every
    /// relay if none is up), debounced to at most one round per
    /// [`LOOKUP_INTERVAL_MS`] and one server-budget unit per round. Returns
    /// `None` if throttled or no relay is configured.
    pub(super) fn maybe_lookup(&mut self, idx: usize, now_ms: u64) -> Option<Vec<EgressDatagram>> {
        if self.relays.is_empty() || self.relays.first_registration_pending() {
            return None;
        }
        let due = match self.peers[idx].last_lookup_ms {
            None => true,
            Some(t) => now_ms.saturating_sub(t) >= LOOKUP_INTERVAL_MS,
        };
        if !due {
            return None;
        }
        // Global pacing: at most LOOKUP_BUDGET_PER_SEC per second across all
        // peers, so a node with thousands of unreached peers stays under the
        // relay's per-source limit. A refused peer stays due and is first in
        // line on the next pass (`lookup_cursor`).
        if !self.take_server_budget(idx, now_ms, false) {
            return None;
        }
        let dgs = self.lookup_on_up_relays(idx);
        self.peers[idx].last_lookup_ms = Some(now_ms);
        self.peers[idx].relay_track.answered_by = None;
        Some(dgs)
    }

    /// A `lookup` for peer `idx` to every up relay (every relay if none is
    /// up). A relay down now is asked again in a later round.
    fn lookup_on_up_relays(&mut self, idx: usize) -> Vec<EgressDatagram> {
        let node = self.peers[idx].node;
        let n = self.relays.len();
        let any_up = (0..n).any(|i| self.relays.is_up(i));
        let slots: Vec<usize> = (0..n)
            .filter(|&i| !any_up || self.relays.is_up(i))
            .collect();
        slots
            .into_iter()
            .filter_map(|i| self.relays.get(i).map(|r| r.lookup(node)))
            .collect()
    }

    /// A relayed peer is looked up again on every up relay once per
    /// registration refresh (16–24 s), so the relays holding it stay
    /// confirmed in its found set and one it left ages out. One server-budget
    /// unit per round; a refused round stays due.
    pub(super) fn maybe_relookup(&mut self, idx: usize, now_ms: u64) {
        let due = match self.peers[idx].relay_track.relookup_ms {
            None => {
                self.peers[idx].relay_track.relookup_ms =
                    Some(now_ms.saturating_add(self.relays.refresh_interval_ms()));
                false
            }
            Some(t) => now_ms >= t,
        };
        if !due || !self.take_server_budget(idx, now_ms, false) {
            return;
        }
        let dgs = self.lookup_on_up_relays(idx);
        self.tick_egress.extend(dgs);
        self.peers[idx].relay_track.relookup_ms =
            Some(now_ms.saturating_add(self.relays.refresh_interval_ms()));
    }

    fn allow_punch_to(&mut self, now_ms: u64) -> bool {
        let elapsed_ms = now_ms.saturating_sub(self.punch_to_refill_ms);
        let added = u32::try_from(elapsed_ms.saturating_mul(PUNCH_TO_REFILL_PER_SEC) / 1_000)
            .unwrap_or(u32::MAX);
        if added > 0 {
            self.punch_to_tokens = self
                .punch_to_tokens
                .saturating_add(added)
                .min(PUNCH_TO_BURST);
            self.punch_to_refill_ms = now_ms;
        }
        if self.punch_to_tokens == 0 {
            return false;
        }
        self.punch_to_tokens -= 1;
        true
    }

    /// Demux a datagram that arrived from the relay at `src`: parse it into
    /// an [`RdvEvent`] and drive the path SM / relay path accordingly. Every
    /// path-SM mutation is guarded to affect only a non-`Established` peer
    /// (anti-hijack): a live session's committed egress target is never
    /// redirected by an unauthenticated server message. (The relay found set
    /// is updated for any peer: it only chooses among our configured relays.)
    /// An answer for our own node id is a self-lookup answer: a `PeerInfo`
    /// marks the relay up and nothing else; a `NotFound` makes its
    /// registration due at once.
    pub(super) fn on_rdv(&mut self, src: SocketAddr, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        let Some(slot) = self.relays.slot_of(src) else {
            return DispatchOut::None;
        };
        let ev = match self.relays.get(slot) {
            Some(r) => r.parse(dg),
            None => return DispatchOut::None,
        };
        // It read our obfuscation key's traffic and answered in kind: its
        // address is good for the next start.
        if self.obf_key.is_some()
            && !matches!(ev, RdvEvent::Ignored)
            && !self.confirmed_relays.contains(&src)
        {
            self.confirmed_relays.push(src);
            crate::known::confirm(src.ip());
        }
        match ev {
            RdvEvent::PeerCandidate { node, .. } if node == self.local_node_id => {
                // Ignored unless a self-lookup to that relay is in flight.
                let _ = self.relays.on_self_answer(slot, now_ms);
                DispatchOut::None
            }
            RdvEvent::PeerCandidate { node, addr, record } => {
                if !is_valid_relay_candidate_addr(addr) {
                    return DispatchOut::None;
                }
                // Mesh mode (membership configured): a candidate must carry a
                // record that verifies against our roots and binds `node` before
                // we act on it.
                let record_ok = match (self.membership.as_ref(), &record) {
                    (Some(m), Some(r)) => r.node_id == node && m.verify_record(r, now_secs()),
                    (Some(m), None) => m.has_verified_node(&node, now_secs()),
                    (None, _) => true,
                };
                if record_ok {
                    if let Some(&idx) = self.by_node.get(&node) {
                        let track = &mut self.peers[idx].relay_track;
                        track.confirm(slot, now_ms);
                        // Within a lookup round the first relay to answer
                        // drives punching; the others only add to `found`.
                        let first = *track.answered_by.get_or_insert(slot) == slot;
                        // A handshake moved to where the peer's Init came
                        // from (#568) is not moved back meanwhile.
                        let est = matches!(self.peers[idx].state, PeerSessionState::Established(_));
                        if first && !est && !self.nat_retarget_active(idx) {
                            // Where the relay sees the peer, checked like any
                            // observation (#568): a private address only
                            // from a private relay.
                            let addr_ok = super::nat::observation_ok(addr, Some(src));
                            match (self.membership.as_ref(), record.as_deref()) {
                                (Some(_), Some(r)) => {
                                    if addr_ok {
                                        self.peers[idx].path.on_peer_candidate(addr, now_ms);
                                    }
                                    for ep in r.endpoints.iter().rev() {
                                        if is_valid_relay_candidate_addr(*ep) {
                                            self.peers[idx].path.on_peer_candidate(*ep, now_ms);
                                        }
                                    }
                                    self.nat_on_peer_record(idx, src, addr, r, now_ms);
                                }
                                _ => {
                                    self.nat_note_seen(idx, src, addr, now_ms);
                                    if addr_ok {
                                        self.peers[idx].path.on_peer_candidate(addr, now_ms);
                                    }
                                }
                            }
                        } else if first && est && self.peers[idx].relay {
                            // Relayed Established peer: record its current NAT
                            // address without touching the live session, and
                            // launch a pending direct-upgrade probe if our NAT
                            // just classified as predictable symmetric.
                            match (self.membership.as_ref(), record.as_deref()) {
                                (Some(_), Some(r)) => {
                                    self.nat_on_peer_record(idx, src, addr, r, now_ms);
                                }
                                _ => {
                                    self.nat_note_seen(idx, src, addr, now_ms);
                                }
                            }
                            let dgs = self.maybe_start_pending_direct_upgrade(idx, now_ms);
                            if !dgs.is_empty() {
                                self.egress.clear();
                                self.egress.extend(dgs);
                                return DispatchOut::Udp(&self.egress);
                            }
                        }
                    }
                }
                DispatchOut::None
            }
            RdvEvent::PunchTo { node, addr } => {
                if !is_valid_relay_candidate_addr(addr) {
                    return DispatchOut::None;
                }
                let Some(&idx) = self.by_node.get(&node) else {
                    return DispatchOut::None;
                };
                if !matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
                    // Mesh mode: only fire proactive begin_handshake if node is
                    // known and verified in membership.directory or is a statically
                    // configured peer in self.by_node. If unrecognized/unverified,
                    // do not call begin_handshake (drop without outbound datagrams).
                    let verified = match self.membership.as_ref() {
                        Some(m) => {
                            self.peers[idx].is_static
                                || m.member_cert_valid(&self.peers[idx].pubkey, now_secs())
                        }
                        None => true,
                    };
                    let track = &mut self.peers[idx].relay_track;
                    if verified {
                        track.confirm(slot, now_ms);
                    }
                    // As for a lookup answer: the first relay to hint in a
                    // round drives punching; the others only add to `found`.
                    if verified
                        && *track.answered_by.get_or_insert(slot) == slot
                        && !self.nat_retarget_active(idx)
                        && super::nat::observation_ok(addr, Some(src))
                    {
                        self.nat_note_seen(idx, src, addr, now_ms);
                        // Open our own binding toward `addr` immediately so the
                        // two NATs punch simultaneously — but only if we are not
                        // already probing (keep the in-flight ephemeral), and
                        // subject to per-peer cooldown + global token bucket.
                        let cooled_down = self.peers[idx]
                            .last_punch_to_ms
                            .is_none_or(|t| now_ms.saturating_sub(t) >= crate::path::PUNCH_MS);
                        let idle = matches!(self.peers[idx].state, PeerSessionState::Idle);
                        if !idle {
                            // A dial under way goes there with its next try.
                            self.peers[idx].path.on_peer_candidate(addr, now_ms);
                        } else if cooled_down && self.allow_punch_to(now_ms) {
                            self.peers[idx].path.on_peer_candidate(addr, now_ms);
                            self.peers[idx].last_punch_to_ms = Some(now_ms);
                            if let Some(dgs) =
                                self.begin_handshake_inner(idx, addr, false, false, now_ms)
                            {
                                self.egress.clear();
                                self.egress.extend(dgs);
                                return DispatchOut::Udp(&self.egress);
                            }
                        }
                    }
                }
                DispatchOut::None
            }
            RdvEvent::Relayed { src, payload } => {
                // The relay counts as the peer's only once the payload opens
                // (`note_relayed_ok`): a relay cannot claim a peer, nor pull
                // its egress, with a datagram it made up.
                // Only this arm reaches the relayed handlers, and it always
                // sets the delivering slot first, so no reset is needed.
                self.relay_rx_pending = Some(slot);
                self.on_relayed(src, &payload, now_ms)
            }
            RdvEvent::NotFound { node } if node == self.local_node_id => {
                // The relay lost our registration: register again now.
                self.relays.on_self_not_found(slot, now_ms);
                DispatchOut::None
            }
            RdvEvent::NotFound { node } => {
                if let Some(&idx) = self.by_node.get(&node) {
                    self.peers[idx].relay_track.forget(slot);
                }
                DispatchOut::None
            }
            RdvEvent::Reflected(m) => {
                self.nat.prober.on_reflected(src, &m);
                DispatchOut::None
            }
            RdvEvent::NatObs { seen, obs } => match self.nat_on_peer_obs(src, seen, &obs, now_ms) {
                Some(dgs) => {
                    self.egress.clear();
                    self.egress.extend(dgs);
                    DispatchOut::Udp(&self.egress)
                }
                None => DispatchOut::None,
            },
            RdvEvent::RegChallenge {
                relay_id,
                transport,
                nonce,
            } => {
                // Only one we asked for, once: an answer costs signatures.
                if transport != yip_rendezvous::REG_TRANSPORT_UDP
                    || !self.relays.take_challenge(slot, now_ms)
                {
                    return DispatchOut::None;
                }
                let seq = self.next_reg_seq();
                let Some(m) = self.membership.as_ref() else {
                    return DispatchOut::None;
                };
                let (record, reg_sig) = m.sign_registration_v2(seq, &relay_id, transport, &nonce);
                let obs = m.sign_nat_obs(seq, &self.nat.published);
                self.egress.clear();
                if let Some(r) = self.relays.get(slot) {
                    if let Some(dg) = r.register_v2(record, relay_id, transport, nonce, reg_sig) {
                        self.egress.push(dg);
                    }
                    if let Some(dg) = r.nat_obs(obs) {
                        self.egress.push(dg);
                        self.lookups_in_window = self.lookups_in_window.saturating_add(1);
                    }
                }
                if !self.egress.is_empty() {
                    return DispatchOut::Udp(&self.egress);
                }
                DispatchOut::None
            }
            RdvEvent::Ignored => DispatchOut::None,
        }
    }

    /// Process a peer datagram delivered *through the relay* (`RdvEvent::Relayed`):
    /// it is a handshake or data-plane packet from `src_node`, and any egress it
    /// produces must go back out through the relay (dst = server). Mirrors the
    /// direct `on_udp` demux but relay-wraps replies and commits `Relayed`.
    fn on_relayed(&mut self, src_node: NodeId, payload: &[u8], now_ms: u64) -> DispatchOut<'_> {
        if payload.is_empty() || self.worker_refuses_handshake(payload[0]) {
            return DispatchOut::None;
        }
        let Some(&idx) = self.by_node.get(&src_node) else {
            return DispatchOut::None;
        };
        // Nothing here is proof that the peer is reached through the relay:
        // the handlers below mark it so once its handshake shows it.

        if payload[0] == PacketType::HandshakeFrag as u8 {
            if !payload.get(1).is_some_and(|&t| is_handshake_flight(t)) {
                return DispatchOut::None;
            }
            // Every relayed datagram comes from the server's address: tell the
            // senders' fragments apart by node instead.
            let sender = SocketAddr::new(std::net::Ipv6Addr::from(src_node).into(), 0);
            let full = match self
                .handshake_reassembler
                .process_datagram_from(Some(sender), payload)
            {
                Ok(Some(full)) => full,
                _ => return DispatchOut::None,
            };
            match full.first() {
                Some(&t)
                    if t == PacketType::HandshakeInit as u8
                        || t == PacketType::HandshakeInitCookie as u8 =>
                {
                    self.relayed_handshake_init_any(idx, &full, now_ms)
                }
                Some(&t) if t == PacketType::HandshakeResp as u8 => {
                    self.relayed_handshake_resp(idx, &full, now_ms)
                }
                _ => DispatchOut::None,
            }
        } else if payload[0] == PacketType::HandshakeInit as u8
            || payload[0] == PacketType::HandshakeInitCookie as u8
        {
            self.relayed_handshake_init_any(idx, payload, now_ms)
        } else if payload[0] == PacketType::HandshakeResp as u8 {
            self.relayed_handshake_resp(idx, payload, now_ms)
        } else if payload[0] == PacketType::EncryptedControl as u8 {
            self.relayed_encrypted_control(idx, payload, now_ms)
        } else if self.membership.is_some() && payload[0] == PacketType::Gossip as u8 {
            if self.allow_plaintext_gossip {
                self.relayed_gossip(idx, payload, now_ms)
            } else {
                DispatchOut::None
            }
        } else {
            self.relayed_data(idx, payload, now_ms)
        }
    }

    /// A relayed Init, plain or with a cookie (#566), its `mac1` checked
    /// first like a direct one's. An initiator that got a cookie and then
    /// moved to the relay resends its cookie-bearing Init there. The cookie
    /// is bound to the address the initiator had on the direct path, and a
    /// relayed Init's source is the relay, so it grants nothing here: the
    /// Init is judged like a plain one, its payload read past the cookie.
    /// Its payload must still say it carries a cookie, and that cookie
    /// must be the one outside; otherwise it is dropped.
    fn relayed_handshake_init_any(
        &mut self,
        idx: usize,
        dg: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if !crate::handshake::init_mac1_ok(&self.mac1_key, dg) {
            self.note_bad_mac1(now_ms);
            return DispatchOut::None;
        }
        if dg[0] == PacketType::HandshakeInit as u8 {
            return self.relayed_handshake_init(idx, dg, None, now_ms);
        }
        let Some(body) = yip_wire::cookie::split_mac1(dg) else {
            return DispatchOut::None;
        };
        let Some((outer, msg1)) = yip_wire::cookie::decode_init_with_cookie(body) else {
            return DispatchOut::None;
        };
        let mut plain = Vec::with_capacity(1 + msg1.len() + yip_wire::cookie::MAC1_LEN);
        plain.push(PacketType::HandshakeInit as u8);
        plain.extend_from_slice(msg1);
        plain.extend_from_slice(&dg[body.len()..]);
        self.relayed_handshake_init(idx, &plain, Some(outer), now_ms)
    }

    /// Relay-path counterpart of [`handle_handshake_init`]: admit a relayed
    /// `[HandshakeInit]` from peer `idx` (its `mac1` already checked),
    /// reply and drain via the relay, and commit `PathKind::Relayed`.
    /// `outer_cookie`: the Init came as `HandshakeInitCookie` with this
    /// cookie outside, so its msg1 payload must be the cookie form carrying
    /// the same cookie.
    fn relayed_handshake_init(
        &mut self,
        idx: usize,
        dg: &[u8],
        outer_cookie: Option<yip_crypto::cookie::Cookie>,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        // Present our cert in msg2 (2c mutual proof); empty when membership is
        // None. The relayed peer was resolved via `by_node`, so it is already a
        // configured/root/admitted peer (always-admit) — the `remote_static`
        // pubkey match below is the admission check, as in 2b. No observed
        // address (#527): a relayed Init comes from the relay, not the peer.
        let resp_payload = self
            .membership
            .as_ref()
            .map(Membership::own_cert_bytes)
            .unwrap_or_default();
        if resp_payload.len() > crate::handshake::MAX_INIT_CERT_LEN
            || !self.handshake_reply_fits(
                crate::handshake::resp_pkt_len(resp_payload.len(), self.default_kem),
                dg.len(),
                true,
            )
        {
            return DispatchOut::None;
        }
        let (established, resp_pkt, remote_static, initiator_payload) =
            match HandshakeState::start_responder_with_kem_and_seed(
                &self.local_priv,
                self.local_pq_seed.as_deref(),
                dg,
                &resp_payload,
                self.default_kem,
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("peer_manager: relayed start_responder failed: {e}");
                    return DispatchOut::None;
                }
            };
        if remote_static != self.peers[idx].pubkey {
            return DispatchOut::None;
        }

        // #34: the anti-replay timestamp precedes the certificate. A
        // padded form must have exactly the zero padding for this KEM.
        if !crate::handshake::init_padding_matches_kem(&initiator_payload, self.default_kem) {
            return DispatchOut::None;
        }
        // #566: the authenticated form must match the outer type and a
        // cookie form's cookie must match the outer cookie.
        let parsed = match outer_cookie {
            Some(outer) => crate::handshake::parse_init_payload_with_cookie(&initiator_payload)
                .filter(|(_, inner, _)| yip_crypto::cookie::cookies_equal(inner, &outer))
                .map(|(ts, _, cert)| (ts, cert)),
            None => crate::handshake::parse_init_payload(&initiator_payload),
        };
        let Some((init_ts, initiator_cert)) = parsed else {
            return DispatchOut::None;
        };

        let newest = self.note_init_seen(idx, init_ts);

        match &self.peers[idx].state {
            // Established (9a/relay-path completion, #91 Task 2): route
            // through the shared core exactly like the direct path's
            // `handle_handshake_init` does. `rekey_init_core`'s
            // `cached_resp_init_eph` dedup subsumes the old unconditional
            // `cached_resp` resend below: a cold-start Init retransmit
            // (ephemeral matches `cached_resp_init_eph`, set when the Idle
            // branch below first cached its resp) still resends
            // `cached_resp` verbatim; a genuine mid-session rekey Init
            // installs `next` instead.
            // Only complete a relayed rekey Init when this peer's live path
            // IS relay (final review, Important): a direct peer receiving a
            // relayed Init — reachable via a source-spoofed server address
            // or a malicious/compromised blind relay (`on_relayed` only
            // requires `src == server`), or with NO attacker under
            // asymmetric reachability (the peer relays to us while we reach
            // it directly) — must NOT complete via this relay-addressed
            // core. Completing it would stamp the new epoch's
            // `DataPlane.peer_addr` to `server_addr()` while
            // `peers[idx].relay` stays `false`, so `on_tun`'s relay-wrap
            // decision (keyed off `peers[idx].relay`) would then emit BARE
            // datagrams to the server — black-holing `current`. Fail-closed
            // drop instead; `current` (and the in-flight rekey, if any)
            // stays untouched.
            //
            // #34 (retires #36): a direct/punch-established (relay==false)
            // peer receiving a relayed Init now adopts the relay only for a
            // FRESH new-ephemeral Init — never for a bare retransmit of the
            // Init that built its own session. See the freshness-gated
            // adoption block below.
            PeerSessionState::Established(_) => {
                let Some(init_eph) = crate::handshake::init_ephemeral(dg) else {
                    return DispatchOut::None; // malformed Init
                };
                if self.confirmed_rekey_repeat(idx, init_eph, init_ts, None, now_ms) {
                    return DispatchOut::None;
                }
                // #41: a mid-session rekey Init must carry a currently-valid cert
                // (mesh mode). A revoked/expired member presenting a stale cert
                // loses its session within a rekey interval instead of at process
                // restart. Checked before the #34/#36 adoption so a revoked peer
                // is never adopted onto the relay. A payload that holds no
                // certificate at all proves nothing about revocation: drop it.
                let fresh =
                    match self.judge_init(idx, &init_eph, &init_ts, None, newest, initiator_cert) {
                        // `rekey_init_core` answers it from the cache.
                        InitVerdict::Repeat => false,
                        InitVerdict::Stale => return DispatchOut::None,
                        InitVerdict::Refused { ends_session } => {
                            if ends_session {
                                self.revoke_session(idx, now_ms);
                            }
                            return DispatchOut::None;
                        }
                        InitVerdict::Fresh if self.rekey_init_rate_limited(idx, now_ms) => {
                            return DispatchOut::None;
                        }
                        InitVerdict::Fresh => true,
                    };
                // #34/#36: a direct-established (relay==false) peer receiving a
                // relayed FRESH new-ephemeral Init means the initiator escalated
                // punch->relay (or restarted) with a fresh Init — adopt the relay
                // for our egress and rebuild. Freshness-gated (accept_fresh_init),
                // so a REPLAY (stale ts) is refused → no downgrade. A seen-ephemeral
                // relayed Init is a retransmit of the escalation Init we already
                // adopted+answered (this peer is then already relay==true) and is
                // replayed by rekey_init_core's cached_resp dedup. The #91
                // path-consistency guard is preserved: a direct peer never
                // completes a relayed Init unless it adopts the relay here.
                //
                // `last_accepted_init_ts.is_some()` is REQUIRED here (not present
                // in earlier drafts of this gate): a peer that reached `Established`
                // as the INITIATOR of its own direct session (it sent the cold-start
                // Init and completed on the responder's `[HandshakeResp]`) never
                // accepted an inbound Init from this peer, so `last_accepted_init_ts`
                // stays `None` — and `accept_fresh_init` treats "no baseline yet" as
                // always-fresh (by design, for genuine cold-start admission). Without
                // this guard that same "no baseline" reading would let ANY fresh
                // relayed Init hijack such a peer onto the relay, reintroducing
                // exactly the #91 anti-hijack hole
                // (`anti_hijack_established_peer_ignores_relayed_handshake_init`) —
                // the adoption exception only ever applied to a peer that
                // *previously responded* to a direct/punch Init (cached_resp_init_eph
                // + last_accepted_init_ts set together), never to an initiator-only
                // session.
                if !self.peers[idx].relay
                    && self.peers[idx].last_accepted_init_ts.is_some()
                    && fresh
                {
                    self.peers[idx].relay = true;
                }
                if self.peers[idx].relay {
                    self.rekey_init_core(
                        idx,
                        established,
                        resp_pkt,
                        init_eph,
                        init_ts,
                        None,
                        dg.len(),
                        self.server_addr(),
                        true,
                        now_ms,
                    )
                } else {
                    DispatchOut::None
                }
            }
            PeerSessionState::Handshaking(_) if self.local_pub < self.peers[idx].pubkey => {
                self.note_ignored_init(idx, &init_ts, initiator_cert);
                // The peer's Init loses the tie. Our own attempt stays on the
                // path it is on (#568).
                DispatchOut::None
            }
            // #568: our relayed handshake was dropped for a direct attempt
            // a moment ago; the peer may have answered it already.
            PeerSessionState::Idle if self.nat_reopen_glare(idx, now_ms) => DispatchOut::None,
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
                // #34: same freshness gate as the direct cold-start arm below.
                // A relay peer doesn't learn an `endpoint` (its egress is
                // always relay-wrapped, keyed off `relay`/`server_addr`, not a
                // direct address) but still records `last_accepted_init_ts` on
                // a fresh accept, so a later direct-path replay of an old Init
                // against this same peer can't rebuild a session either.
                if !self.accept_fresh_init(idx, &init_ts) {
                    return DispatchOut::None;
                }
                let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
                let sess_obf = self.session_obf_key_for(&established.hp_key);
                // A relay peer's egress is always re-wrapped, so the DataPlane's
                // stamped `dst` is unused: seed it with the server address.
                let placeholder = self.server_addr();
                let mut dp = self.new_dataplane(established, conn_tag, placeholder, None);

                self.peers[idx].session_obf_key = sess_obf;
                self.peers[idx].cached_resp = Some(resp_pkt.clone());
                self.peers[idx].cached_resp_init_eph = crate::handshake::init_ephemeral(dg);
                self.record_accepted_init(idx, init_ts, super::handshake::InitTs::Fresh, now_ms);
                self.peers[idx].cached_resp_at_ms = Some(now_ms);
                self.peers[idx].cached_resp_src = None;
                let decoded_init_cert = Cert::decode(initiator_cert);
                self.peers[idx].admitted_cert_not_after =
                    decoded_init_cert.as_ref().map(|c| c.not_after);
                if let Some(ref cert) = decoded_init_cert {
                    self.install_cert_routes(remote_static, cert);
                }
                self.peers[idx].relay = true;
                self.peers[idx].path.committed(PathKind::Relayed);
                self.peers[idx].path_kind = Some(PathKind::Relayed);
                self.by_tag.insert(dp.conn_tag(), idx);
                self.note_relayed_ok(idx, now_ms);

                self.egress.clear();
                self.emit_handshake_reply(idx, placeholder, &resp_pkt, true);
                // #568: a reopen dropped our relayed handshake toward this
                // peer, which may have answered it and hold that session:
                // send its Init again (a repeated Init gets the cached
                // answer, and that answer then replaces this session).
                let resend = self.nat_retired_resend(idx, now_ms);
                self.egress.extend(resend);
                let pending = std::mem::take(&mut self.peers[idx].pending_tun);
                let mut owned: Vec<Vec<u8>> = Vec::new();
                for inner in &pending {
                    self.peers[idx].tx_bytes += inner.len() as u64;
                    self.peers[idx].tx_packets += 1;
                    self.metrics.record_tx(inner.len() as u64, 1);
                    let out = dp.on_tun_packet(inner, now_ms);
                    self.metrics.record_fec_tx(out.len() as u64);
                    owned.extend(out.iter().map(|d| d.bytes.clone()));
                }
                self.peers[idx].state = PeerSessionState::Established(Box::new(
                    crate::epoch::EpochSet::new(dp, now_ms),
                ));
                self.record_new_epoch(idx);
                self.metrics.record_handshake_success();
                self.peer_stats_dirty = true;
                for b in owned {
                    if let Some(d) = self.relay_wrap(idx, b) {
                        self.egress.push(d);
                    }
                }
                DispatchOut::Udp(&self.egress)
            }
        }
    }

    /// Relay-path counterpart of [`handle_handshake_resp`]: complete a relayed
    /// `[HandshakeResp]` from peer `idx` and commit `PathKind::Relayed`.
    fn relayed_handshake_resp(&mut self, idx: usize, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        // #568: a relayed handshake a reopen dropped is tried first: a peer
        // that answered it holds that session, which then replaces a
        // relayed session this node answered meanwhile, or the relayed
        // handshake in flight. Its certificate is checked before anything
        // is dropped. With no session (a direct attempt going on, or
        // waiting to dial) the reply is left alone, and the dropped
        // handshake stays: the peer sends its answer again when this node
        // repeats that Init. A direct session already up is left alone.
        let relayed_now = match &self.peers[idx].state {
            PeerSessionState::Established(_) => self.peers[idx].relay,
            PeerSessionState::Handshaking(h) => h.via_relay,
            PeerSessionState::Idle => false,
        };
        if self.nat_has_retired(idx, now_ms) {
            if !relayed_now {
                return DispatchOut::None;
            }
            if let Some((retired, responder_payload)) = self.nat_take_retired(idx, dg, now_ms) {
                let rtt_us = self.relayed_init_rtt_us(&retired);
                if let Ok(established) = retired.hs.establish() {
                    if !self.relayed_responder_cert_ok(idx, &responder_payload) {
                        eprintln!("peer_manager: relayed responder cert rejected");
                        return DispatchOut::None;
                    }
                    eprintln!(
                        "yipd: NAT: the peer answered an earlier relayed handshake: using \
                         that session"
                    );
                    if matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
                        self.drop_session(idx, now_ms);
                    }
                    self.peers[idx].state = PeerSessionState::Idle;
                    return self.finish_relayed_initiator(
                        idx,
                        rtt_us,
                        established,
                        responder_payload,
                        true,
                        now_ms,
                    );
                }
            }
        }
        // Established with a rekey in flight (#91 Task 2): this is the
        // relay-path completion of a mid-session rekey — route through the
        // shared core exactly like the direct path's `handle_rekey_resp`.
        // An Established peer with NO rekey in flight still falls through
        // to the check below and drops (unchanged). Gated on `peers[idx].relay`
        // (final review, Important): a DIRECT peer's rekey must never
        // complete via the relay-addressed core — see the matching guard in
        // `relayed_handshake_init` for the full black-hole rationale. A
        // direct peer with a relayed Resp falls through to the
        // non-`Handshaking` drop below (fail-closed; `current` untouched).
        if matches!(
            &self.peers[idx].state,
            PeerSessionState::Established(epochs)
                if epochs.rekey.as_ref().is_some_and(|rk| rk.via_relay)
        ) && self.peers[idx].relay
        {
            return self.rekey_resp_core(idx, dg, now_ms, true);
        }
        let PeerSessionState::Handshaking(dial) = &mut self.peers[idx].state else {
            return DispatchOut::None;
        };
        // Anyone can send a reply: only one that opens ends the dial.
        let responder_payload = match dial.hs.read_reply(dg, now_ms) {
            Ok(payload) => payload,
            Err(e) => {
                if dial.hs.first_refusal() {
                    eprintln!(
                        "peer_manager: ignored a relayed handshake reply that does not open: {e}"
                    );
                    self.metrics.record_handshake_failure();
                }
                return DispatchOut::None;
            }
        };
        let old_state = std::mem::replace(&mut self.peers[idx].state, PeerSessionState::Idle);
        let PeerSessionState::Handshaking(handshaking) = old_state else {
            unreachable!("just matched Handshaking above");
        };
        let rtt_us = self.relayed_init_rtt_us(&handshaking);
        match handshaking.hs.establish() {
            Ok(established) => self.finish_relayed_initiator(
                idx,
                rtt_us,
                established,
                responder_payload,
                false,
                now_ms,
            ),
            Err(e) => {
                eprintln!("peer_manager: relayed handshake failed: {e}");
                self.metrics.record_handshake_failure();
                DispatchOut::None
            }
        }
    }

    /// Whether the cert in a relayed `[HandshakeResp]`'s payload admits peer
    /// `idx` (roots are exempt).
    fn relayed_responder_cert_ok(&self, idx: usize, responder_payload: &[u8]) -> bool {
        let (cert, _) = crate::handshake::parse_resp_payload(responder_payload);
        self.is_root(self.peers[idx].pubkey) || self.responder_cert_ok(cert, self.peers[idx].pubkey)
    }

    /// The round trip a relayed handshake measured, in microseconds: only an
    /// Init sent once times one (#558).
    fn relayed_init_rtt_us(&self, h: &HandshakingState) -> Option<u64> {
        (h.last_sent_ms == h.started_ms).then(|| (self.ping_clock)().saturating_sub(h.sent_us))
    }

    /// The rest of a relayed `[HandshakeResp]` that completed our handshake
    /// (`rtt_us`: what it measured, [`Self::relayed_init_rtt_us`]): admit
    /// the responder's cert, install the session as relayed, and send what
    /// waited for it.
    #[expect(
        clippy::too_many_arguments,
        reason = "the handshake results plus whether to confirm; all distinct"
    )]
    fn finish_relayed_initiator(
        &mut self,
        idx: usize,
        rtt_us: Option<u64>,
        established: crate::handshake::Established,
        responder_payload: Vec<u8>,
        confirm: bool,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if !self.relayed_responder_cert_ok(idx, &responder_payload) {
            eprintln!("peer_manager: relayed responder cert rejected");
            return DispatchOut::None;
        }
        // An address reported over the relay is ignored (#527): the
        // responder saw the relay, not us.
        let (responder_payload, _) = crate::handshake::parse_resp_payload(&responder_payload);
        // This node completed a handshake: a dropped one is done with.
        let pk = self.peers[idx].pubkey;
        self.nat_forget_retired(&pk);
        let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
        let sess_obf = self.session_obf_key_for(&established.hp_key);
        let placeholder = self.server_addr();
        let mut dp = self.new_dataplane(established, conn_tag, placeholder, None);
        self.by_tag.insert(dp.conn_tag(), idx);
        self.peers[idx].session_obf_key = sess_obf;
        let decoded_resp_cert = Cert::decode(responder_payload);
        self.peers[idx].admitted_cert_not_after = decoded_resp_cert.as_ref().map(|c| c.not_after);
        if let Some(ref cert) = decoded_resp_cert {
            self.install_cert_routes(self.peers[idx].pubkey, cert);
        }
        self.peers[idx].relay = true;
        self.peers[idx].path.committed(PathKind::Relayed);
        self.peers[idx].path_kind = Some(PathKind::Relayed);
        self.note_relayed_ok(idx, now_ms);
        self.record_rtt(idx, rtt_us);

        self.egress.clear();
        let pending = std::mem::take(&mut self.peers[idx].pending_tun);
        let mut owned: Vec<Vec<u8>> = Vec::new();
        for inner in &pending {
            self.peers[idx].tx_bytes += inner.len() as u64;
            self.peers[idx].tx_packets += 1;
            self.metrics.record_tx(inner.len() as u64, 1);
            let out = dp.on_tun_packet(inner, now_ms);
            self.metrics.record_fec_tx(out.len() as u64);
            owned.extend(out.iter().map(|d| d.bytes.clone()));
        }
        if confirm && owned.is_empty() {
            // #568: an answer to an earlier attempt may come from a peer
            // that holds it as its next session (it answered that Init as
            // a rekey): a frame on it confirms the switch there.
            owned.extend(
                dp.on_tun_packet(&[], now_ms)
                    .iter()
                    .map(|d| d.bytes.clone()),
            );
        }
        self.peers[idx].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(dp, now_ms)));
        self.forget_ignored_inits(idx);
        self.record_new_epoch(idx);
        self.metrics.record_handshake_success();
        self.peer_stats_dirty = true;
        for b in owned {
            if let Some(d) = self.relay_wrap(idx, b) {
                self.egress.push(d);
            }
        }
        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::Udp(&self.egress)
        }
    }

    /// Relay-path counterpart of the `Data`/`Control` demux: dispatch a relayed
    /// data-plane datagram to peer `idx`'s `EpochSet` (via `inbound_open`) and
    /// relay-wrap any UDP egress it produces (TUN writes still go to the local
    /// device). Relay egress always goes through `relay_wrap`, so only the
    /// `EpochInbound::Send`/`TunThenSend` payload bytes are needed here — the
    /// real `dst`/`fate` on each `EgressDatagram` are irrelevant for a
    /// relayed peer (the actual wire destination is the relay server).
    pub(super) fn relayed_data(&mut self, idx: usize, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        let ((tun, tun_batch, udp), promoted_epoch, desync, authentic, data) = {
            let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                return DispatchOut::None;
            };
            let prev_rec = epochs.fec_recovered_count();
            let prev_burst = epochs.fec_unrecoverable_count();
            let prev_epoch = epochs.epoch();
            let opened = epochs.inbound_open(dg, now_ms);
            let authentic =
                !epochs.take_unproven() && !matches!(opened, crate::epoch::EpochInbound::None);
            let data = epochs.take_data_heard();
            // It came through the relay, so it says nothing about addresses:
            // leave no answer behind for a packet that comes directly.
            epochs.take_control_heard();
            // The relay delivers only this peer's packets, as the peer's own
            // address does on the direct path: count what fails to open.
            epochs.count_failed_open(now_ms);
            let desync = epochs.take_desync_rekey();
            let promoted_epoch = if epochs.epoch() != prev_epoch {
                let ep = epochs.epoch();
                let obf = epochs.current_obf_key();
                Some((ep, obf))
            } else {
                None
            };
            let rec_diff = epochs.fec_recovered_count().saturating_sub(prev_rec);
            if rec_diff > 0 {
                self.metrics.record_fec_recovered(rec_diff);
            }
            let burst_diff = epochs.fec_unrecoverable_count().saturating_sub(prev_burst);
            if burst_diff > 0 {
                self.metrics.record_fec_burst_drop(burst_diff);
            }
            let res = match opened {
                crate::epoch::EpochInbound::None => {
                    self.metrics.record_drop(1);
                    (None, None, Vec::new())
                }
                crate::epoch::EpochInbound::Tun(buf) => {
                    if !self.verify_ingress_ip(idx, &buf) {
                        self.metrics.record_drop(1);
                        (None, None, Vec::new())
                    } else {
                        self.peers[idx].rx_bytes += buf.len() as u64;
                        self.peers[idx].rx_packets += 1;
                        self.metrics.record_rx(buf.len() as u64, 1);
                        (Some(buf), None, Vec::new())
                    }
                }
                crate::epoch::EpochInbound::Send(dgs) => {
                    (None, None, dgs.iter().map(|d| d.bytes.clone()).collect())
                }
                crate::epoch::EpochInbound::TunThenSend(buf, dgs) => {
                    let udp = dgs.iter().map(|d| d.bytes.clone()).collect();
                    if !self.verify_ingress_ip(idx, &buf) {
                        self.metrics.record_drop(1);
                        (None, None, udp)
                    } else {
                        self.peers[idx].rx_bytes += buf.len() as u64;
                        self.peers[idx].rx_packets += 1;
                        self.metrics.record_rx(buf.len() as u64, 1);
                        (Some(buf), None, udp)
                    }
                }
                crate::epoch::EpochInbound::TunBatch(batch) => {
                    let batch = self.filter_ingress_batch(idx, batch);
                    if batch.is_empty() {
                        (None, None, Vec::new())
                    } else {
                        let total_bytes: u64 = batch.iter().map(|b| b.len() as u64).sum();
                        self.peers[idx].rx_bytes += total_bytes;
                        self.peers[idx].rx_packets += batch.len() as u64;
                        self.metrics.record_rx(total_bytes, batch.len() as u64);
                        (None, Some(batch), Vec::new())
                    }
                }
                crate::epoch::EpochInbound::TunBatchThenSend(batch, dgs) => {
                    let udp = dgs.iter().map(|d| d.bytes.clone()).collect();
                    let batch = self.filter_ingress_batch(idx, batch);
                    if batch.is_empty() {
                        (None, None, udp)
                    } else {
                        let total_bytes: u64 = batch.iter().map(|b| b.len() as u64).sum();
                        self.peers[idx].rx_bytes += total_bytes;
                        self.peers[idx].rx_packets += batch.len() as u64;
                        self.metrics.record_rx(total_bytes, batch.len() as u64);
                        (None, Some(batch), udp)
                    }
                }
            };
            (res, promoted_epoch, desync, authentic, data)
        };
        if data {
            self.peers[idx].last_activity_ms = now_ms;
            self.wake_peer(idx);
        }
        if authentic {
            self.peers[idx].clear_cached_resp();
            self.note_relayed_ok(idx, now_ms);
            // #568: the relayed session works both ways: a dropped
            // handshake is done with.
            let pk = self.peers[idx].pubkey;
            self.nat_forget_retired(&pk);
        }
        if desync {
            self.rekey_desynced(idx);
        }
        if let Some((ep, obf)) = promoted_epoch {
            self.peers[idx].clear_cached_resp();
            self.peers[idx].session_obf_key = obf;
            self.note_rekey();
            self.metrics.set_current_epoch(ep);
            self.share_epoch_confirmed(idx, false);
            self.follow_next_path(idx, false, now_ms);
        }
        self.egress.clear();
        for b in udp {
            if let Some(d) = self.relay_wrap(idx, b) {
                self.egress.push(d);
            }
        }
        match (tun, tun_batch, self.egress.is_empty()) {
            (Some(t), _, true) => {
                self.tun_scratch = t;
                DispatchOut::Tun(&self.tun_scratch)
            }
            (Some(t), _, false) => {
                self.tun_scratch = t;
                DispatchOut::Both(&self.tun_scratch, &self.egress)
            }
            (_, Some(b), true) => {
                self.tun_batch_scratch = b;
                DispatchOut::TunBatch(&self.tun_batch_scratch)
            }
            (_, Some(b), false) => {
                self.tun_batch_scratch = b;
                DispatchOut::TunBatchThenUdp(&self.tun_batch_scratch, &self.egress)
            }
            (None, None, false) => DispatchOut::Udp(&self.egress),
            (None, None, true) => DispatchOut::None,
        }
    }

    /// Relay-path counterpart of `on_encrypted_control`: handle an inbound relayed
    /// `[EncryptedControl]` datagram from peer `idx`.
    fn relayed_encrypted_control(
        &mut self,
        idx: usize,
        payload: &[u8],
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if !matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
            return DispatchOut::None;
        }
        self.process_encrypted_control(idx, payload, now_ms, true)
    }

    /// Relay-path counterpart of `on_gossip`: handle an inbound relayed `[Gossip]`
    /// datagram from peer `idx`. Feeds the decoded `GossipMsg` to
    /// `Membership::on_gossip` and emits bounded reply datagrams relay-wrapped
    /// back through the server sealed as encrypted control frames (#207).
    ///
    /// Fail-closed gate: strictly restricted to peers in `PeerSessionState::Established`.
    pub(super) fn relayed_gossip(&mut self, idx: usize, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        if !matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
            return DispatchOut::None;
        }
        if !self.peers[idx].allow_gossip(now_ms) {
            return DispatchOut::None;
        }
        let Some(msg) = GossipMsg::decode(&dg[1..]) else {
            return DispatchOut::None;
        };
        let (replies, changed) = match self.membership.as_mut() {
            Some(m) => m.on_gossip_at(msg, now_secs(), now_ms),
            None => return DispatchOut::None,
        };
        if changed {
            self.reconcile_v4_owners();
            self.refresh_names();
        }
        if replies.is_empty() {
            return DispatchOut::None;
        }
        self.egress.clear();
        let target_bucket = self.control_bucket();
        for reply in replies.iter().take(MAX_GOSSIP_REPLIES) {
            let Some(bytes) = ({
                let Some(est) = self.peers[idx].state.as_established_mut() else {
                    break;
                };
                seal_gossip_reply(est, reply, target_bucket)
            }) else {
                continue;
            };
            if let Some(mut d) = self.relay_wrap(idx, bytes) {
                d.df_clear = true;
                self.egress.push(d);
            }
        }
        if self.egress.is_empty() {
            DispatchOut::None
        } else {
            DispatchOut::Udp(&self.egress)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::testutil::*;
    use ed25519_dalek::SigningKey;
    use yip_crypto::generate_keypair;

    /// The fragments of `full`, as the relay delivers them from `src`.
    fn relayed_fragments(src: &yip_crypto::Keypair, full: &[u8], id: u32) -> Vec<Vec<u8>> {
        let frags = yip_wire::fragment::chunk_handshake_datagram(full, 600, id);
        assert!(frags.len() > 1, "the handshake must actually be fragmented");
        frags.into_iter().map(|f| relay_deliver(src, f)).collect()
    }

    /// Responder `R` and two initiators that reach it only through the relay.
    fn relay_responder() -> (PeerManager, Vec<(yip_crypto::Keypair, Vec<u8>)>) {
        let kp_r = generate_keypair();
        let initiators: Vec<_> = (0..2)
            .map(|_| {
                let kp = generate_keypair();
                let payload = crate::handshake::frame_init_payload(&[]);
                let (_, init) =
                    HandshakeState::start_initiator(&kp.private, &kp_r.public, &payload).unwrap();
                (kp, init)
            })
            .collect();
        let peers: Vec<PeerConfig> = initiators
            .iter()
            .map(|(kp, _)| PeerConfig {
                public_key: kp.public,
                endpoint: None,
                alias: None,
                kem: None,
                pq_public_key: None,
            })
            .collect();
        let (pm, _) = pm_with_mock_rdv(&kp_r, &peers);
        (pm, initiators)
    }

    /// Even a certificate-free v3 Init is fragmented over the relay.
    #[test]
    fn a_fragmented_init_through_the_relay_is_answered() {
        let (mut pm, initiators) = relay_responder();
        let (kp, init) = &initiators[0];
        let frags = relayed_fragments(kp, init, 7);
        let (last, first) = frags.split_last().unwrap();
        for f in first {
            assert!(matches!(pm.on_udp(mock_server(), f, 0), DispatchOut::None));
        }
        assert!(has_relayed_handshake_resp(&pm.on_udp(
            mock_server(),
            last,
            0
        )));
        assert!(established_tag(&pm, 0).is_some());
        assert!(pm.peers[0].relay);
    }

    #[test]
    fn relayed_reply_accepts_exactly_the_maximum_member_certificate() {
        use crate::handshake::{frame_member_init_payload, MAX_INIT_CERT_LEN};
        use ed25519_dalek::Signer;
        use yip_membership::cert::cert_signing_body;

        let local = generate_keypair();
        let root = generate_keypair();
        let ca = test_ca();
        let key = SigningKey::from_bytes(&[200; 32]);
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
            // One opaque extension plus its tag and two-byte length.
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
            let out = pm.relayed_handshake_init(0, &init, None, 1);
            assert_eq!(has_relayed_handshake_resp(&out), len == MAX_INIT_CERT_LEN);
            assert_eq!(established_tag(&pm, 0).is_some(), len == MAX_INIT_CERT_LEN);
        }
    }

    #[test]
    fn fragmented_relay_replies_fit_the_carrier_and_replay_verbatim() {
        let (mut pm, peers) = relay_responder();
        let (kp, _) = &peers[0];
        let (hs, init) = HandshakeState::start_initiator(
            &kp.private,
            &pm.local_pub,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let budget = 600;
        pm.set_max_egress_len(budget);
        let mut first = None;
        for id in [7, 8] {
            let frags = relayed_fragments(kp, &init, id);
            let (last, rest) = frags.split_last().unwrap();
            for fragment in rest {
                assert!(matches!(
                    pm.on_udp(mock_server(), fragment, 0),
                    DispatchOut::None
                ));
            }
            let out = pm.on_udp(mock_server(), last, 0);
            let DispatchOut::Udp(dgs) = out else {
                panic!("expected a relayed reply");
            };
            assert!(dgs.len() > 1);
            assert!(dgs
                .iter()
                .all(|d| d.dst == mock_server() && d.bytes.len() <= budget));
            assert!(dgs.iter().map(|d| d.bytes.len()).sum::<usize>() < init.len());
            let [resp]: [Vec<u8>; 1] = relayed_handshakes(dgs.iter().rev())
                .try_into()
                .expect("one whole answer");
            if let Some(cached) = &first {
                assert_eq!(cached, &resp);
            } else {
                first = Some(resp);
            }
        }
        let (_, payload) = hs.read_response(&first.unwrap()).unwrap();
        assert!(payload.is_empty());
    }

    /// Two peers' fragments share the relay's address, and may share an id.
    #[test]
    fn relayed_fragments_of_two_peers_are_not_mixed() {
        let (mut pm, initiators) = relay_responder();
        let frags: Vec<_> = initiators
            .iter()
            .map(|(kp, init)| relayed_fragments(kp, init, 7))
            .collect();
        for (a, b) in frags[0].iter().zip(&frags[1]) {
            let _ = pm.on_udp(mock_server(), a, 0);
            let _ = pm.on_udp(mock_server(), b, 0);
        }
        assert!(established_tag(&pm, 0).is_some());
        assert!(established_tag(&pm, 1).is_some());
    }

    /// Nothing is kept for a sender that is not a known peer.
    #[test]
    fn relayed_fragments_of_an_unknown_peer_are_dropped() {
        let (mut pm, initiators) = relay_responder();
        let stranger = generate_keypair();
        for f in relayed_fragments(&stranger, &initiators[0].1, 7) {
            assert!(matches!(pm.on_udp(mock_server(), &f, 0), DispatchOut::None));
        }
        assert!(established_tag(&pm, 0).is_none());
    }

    /// Relay-path counterpart of
    /// `stale_replayed_cold_start_init_does_not_hijack_endpoint`: the same
    /// #34 freshness gate, `if !self.accept_fresh_init(idx, &init_ts) {
    /// return DispatchOut::None; }`, guards `relayed_handshake_init`'s own
    /// `Idle | Handshaking` arm (~line 1241), not just the direct path's.
    /// A relay-reached peer that was `Established`, dropped back to `Idle`,
    /// still remembers `last_accepted_init_ts = t1`. A captured OLD Init
    /// (new ephemeral, ts <= t1) redelivered over the relay must be rejected
    /// BEFORE it re-admits a session, exactly like the direct-path sibling —
    /// proving the gate is wired into the relay cold-start arm too, not only
    /// `handle_handshake_init`'s.
    #[test]
    fn stale_replayed_relayed_cold_start_init_is_rejected() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let cfg_peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg_peer]);

        // Cold-start over the relay with a genuine ts `t1`: establishes and
        // records `last_accepted_init_ts`.
        let t1 = crate::handshake::now_tai64n();
        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &init_payload_with_ts(t1, &[]),
        )
        .unwrap();
        let out1 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init_pkt_1), 0);
        assert!(
            has_relayed_handshake_resp(&out1),
            "a genuine relayed cold-start Init must establish"
        );
        assert!(pm.peers[0].relay, "sanity: the peer adopted the relay path");
        assert_eq!(pm.peers[0].last_accepted_init_ts, Some(t1));

        // Drop the session: reverts to Idle, evicts by_tag — but
        // `last_accepted_init_ts` (and `relay`) are in-memory and survive
        // (never reset by `drop_session`), same as the direct-path sibling.
        pm.drop_session(0, 0);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert_eq!(pm.peers[0].last_accepted_init_ts, Some(t1));

        // A NEW-ephemeral Init with ts < t1, redelivered over the relay (as
        // a captured/replayed datagram forwarded by the rendezvous server).
        let t0 = older_ts(t1);
        let (_hs2, init_pkt_2) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &init_payload_with_ts(t0, &[]),
        )
        .unwrap();
        let out2 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init_pkt_2), 200);

        match out2 {
            DispatchOut::None => {}
            _ => panic!("a stale-ts relayed cold-start Init must be silently dropped"),
        }
        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Idle),
            "a rejected relayed cold-start Init must not admit a session"
        );
        assert_eq!(
            pm.peers[0].last_accepted_init_ts,
            Some(t1),
            "last_accepted_init_ts must not change on a rejected relayed Init"
        );
        assert!(
            pm.by_tag.is_empty(),
            "no session (hence no conn_tag) must have been admitted"
        );
    }

    /// (d) Anti-hijack: an `Established` peer that receives a `PeerCandidate`
    /// or `PunchTo` from the (unauthenticated) server does NOT change its
    /// egress target — no path mutation, no fresh probe.
    #[test]
    fn anti_hijack_established_peer_ignores_rendezvous_candidates() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let endpoint: SocketAddr = "10.0.0.2:51820".parse().unwrap();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: Some(endpoint),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);

        // Splice in a live Established session reaching `endpoint`.
        const TAG: u64 = 0x0102_0304_0506_0708;
        pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
            Box::new(fake_established_dataplane(TAG, endpoint)),
            0,
        )));
        pm.by_tag.insert(TAG, 0);
        pm.peers[0].path_kind = Some(PathKind::Direct);

        let hijack: SocketAddr = "198.51.100.9:40000".parse().unwrap();

        // A PeerCandidate pointing at a different address must be ignored.
        let mut buf = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PeerInfo {
                node: node_id(&peer_kp.public),
                reflexive: hijack,
                record: None,
            },
            &mut buf,
        );
        assert!(matches!(
            pm.on_udp(mock_server(), &buf, 0),
            DispatchOut::None
        ));

        // And a PunchTo must not start a competing probe.
        buf.clear();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PunchHint {
                node: node_id(&peer_kp.public),
                reflexive: hijack,
            },
            &mut buf,
        );
        assert!(matches!(
            pm.on_udp(mock_server(), &buf, 0),
            DispatchOut::None
        ));

        // Egress target unchanged: still Established, endpoint still `endpoint`,
        // relay never enabled, and the path never left Direct (on_peer_candidate
        // was never applied — it would have moved the stage to Punching).
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
        assert_eq!(pm.peers[0].endpoint, Some(endpoint));
        assert!(!pm.peers[0].relay);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Direct);
    }

    /// (f) Anti-hijack over the relay: an `RdvEvent::Relayed` HandshakeInit whose
    /// `src` maps to an ALREADY-`Established` peer must NOT disturb the live
    /// session — the `on_relayed`/`relayed_handshake_init` Established-guard keeps
    /// `relay`, `endpoint`, and the session (conn_tag) untouched. This fails if
    /// either guard is removed (the peer would be flipped onto the relay).
    #[test]
    fn anti_hijack_established_peer_ignores_relayed_handshake_init() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let endpoint: SocketAddr = "10.0.0.2:51820".parse().unwrap();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: Some(endpoint),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);

        // Splice in a live direct session reaching `endpoint`.
        const TAG: u64 = 0x1122_3344_5566_7788;
        pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
            Box::new(fake_established_dataplane(TAG, endpoint)),
            0,
        )));
        pm.by_tag.insert(TAG, 0);
        pm.peers[0].path_kind = Some(PathKind::Direct);
        assert!(!pm.peers[0].relay);
        let tag_before = established_tag(&pm, 0).expect("established");

        // A valid HandshakeInit from the peer, delivered THROUGH the relay
        // (RelayDeliver from the server, src = peer node).
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let mut buf = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::RelayDeliver {
                src: node_id(&peer_kp.public),
                payload: init_pkt,
            },
            &mut buf,
        );
        assert!(matches!(
            pm.on_udp(mock_server(), &buf, 0),
            DispatchOut::None
        ));

        // The live session is untouched: not flipped onto the relay, endpoint
        // and conn_tag unchanged.
        assert!(!pm.peers[0].relay, "relay flag must not be flipped");
        assert_eq!(pm.peers[0].endpoint, Some(endpoint), "endpoint unchanged");
        assert_eq!(
            established_tag(&pm, 0),
            Some(tag_before),
            "session (conn_tag) unchanged"
        );
    }

    /// #34 Task 4 (retires #36): a peer that adopted the responder role over
    /// a DIRECT/punch path (`Established`, `relay == false`) receives a
    /// RELAYED FRESH new-ephemeral Init — the initiator escalated
    /// punch->relay and sent a FRESH Init (#34 inverts #36's ephemeral
    /// preservation, so this is no longer a byte-identical retransmit of the
    /// original). B adopts the relay for its own egress (else B keeps
    /// sending to A's dead punch address — the reverse black hole) and
    /// REBUILDS: `rekey_init_core` installs a fresh `next` epoch (a
    /// genuinely new session round, not a `cached_resp` replay) and advances
    /// `last_accepted_init_ts`.
    #[test]
    fn direct_established_responder_adopts_relay_on_fresh_relayed_init_and_rebuilds() {
        let (mut pm_r, kp_a, _a_init_pkt) = responder_established_direct_for_initiator(100);
        let local_pub = pm_r.local_pub;
        let tag_before = established_tag(&pm_r, 0).expect("responder established");
        let last_ts = pm_r.peers[0]
            .last_accepted_init_ts
            .expect("cold-start Init recorded a ts");

        // A escalated punch->relay with a FRESH Init: new ephemeral, fresh ts.
        let t_fresh = newer_ts(last_ts);
        let (_hs2, fresh_init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &local_pub,
            &init_payload_with_ts(t_fresh, &[]),
        )
        .unwrap();
        let relayed = wrap_relay_deliver(&pm_r, &fresh_init_pkt);
        let out = pm_r.on_udp(mock_server(), &relayed, 5_000);

        assert!(
            has_relayed_handshake_resp(&out),
            "must reply with a relay-wrapped Resp"
        );
        assert!(
            pm_r.peers[0].relay,
            "must adopt the relay for B's own egress"
        );
        assert_eq!(
            established_tag(&pm_r, 0),
            Some(tag_before),
            "current epoch stays untouched (rekey semantics: B keeps sending on it \
             until the initiator confirms the new one)"
        );
        match &pm_r.peers[0].state {
            PeerSessionState::Established(epochs) => assert!(
                epochs.next.is_some(),
                "a fresh new-ephemeral Init must REBUILD: install a new `next` epoch, \
                 not replay a cached_resp"
            ),
            _ => panic!("must stay Established"),
        }
        assert_eq!(
            pm_r.peers[0].last_accepted_init_ts,
            Some(t_fresh),
            "last_accepted_init_ts must advance to the fresh label"
        );
    }

    /// #34 Task 4 (retires #36): the same direct-established peer receiving
    /// a RELAYED Init with a DIFFERENT ephemeral but a STALE ts (not
    /// strictly newer than what we already accepted from this peer) must NOT
    /// adopt the relay and must NOT rebuild — `accept_fresh_init` refuses it
    /// before `relay` is ever flipped. This is the downgrade #36 used to
    /// accept as a tradeoff (an attacker replaying a captured old Init could
    /// force a direct->relay downgrade); #34 closes it.
    #[test]
    fn direct_established_responder_ignores_relayed_new_ephemeral_init() {
        let (mut pm_r, kp_a, _a_init_pkt) = responder_established_direct_for_initiator(100);
        let local_pub = pm_r.local_pub;
        let tag_before = established_tag(&pm_r, 0).expect("responder established");
        let last_ts = pm_r.peers[0]
            .last_accepted_init_ts
            .expect("cold-start Init recorded a ts");

        // A relayed Init with a NEW ephemeral but a STALE ts (<= last accepted) — a replay.
        let t_stale = older_ts(last_ts);
        let (_hs2, stale_init_pkt) = HandshakeState::start_initiator(
            &kp_a.private,
            &local_pub,
            &init_payload_with_ts(t_stale, &[]),
        )
        .unwrap();
        let relayed = wrap_relay_deliver(&pm_r, &stale_init_pkt);
        let dropped = matches!(
            pm_r.on_udp(mock_server(), &relayed, 5_000),
            DispatchOut::None
        );

        assert!(
            !pm_r.peers[0].relay,
            "must NOT adopt relay for a stale-ts relayed init — the downgrade is closed"
        );
        assert!(dropped, "must fail-closed drop, no reply");
        assert_eq!(
            established_tag(&pm_r, 0),
            Some(tag_before),
            "must NOT rebuild: current session untouched"
        );
        assert_eq!(
            pm_r.peers[0].last_accepted_init_ts,
            Some(last_ts),
            "last_accepted_init_ts must not change on a rejected Init"
        );
    }

    // ── #91 Task 2: relay-path rekey completion ─────────────────────────────

    /// Copy out every `[HandshakeResp]` payload carried inside a
    /// relay-wrapped (`RelaySend`) egress datagram — the relay-path
    /// counterpart of `resp_bytes`, which expects the Resp unwrapped (as on
    /// the direct path).
    fn relayed_resp_bytes(out: &DispatchOut<'_>) -> Vec<Vec<u8>> {
        let egress: &[EgressDatagram] = match out {
            DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e,
            _ => &[],
        };
        relayed_handshakes(egress)
            .into_iter()
            .filter(|msg| msg[0] == u8::from(PacketType::HandshakeResp))
            .collect()
    }

    #[test]
    fn relay_rekey_init_retransmit_is_idempotent_new_ephemeral_builds_new_next() {
        // Relay-path counterpart of
        // `retransmitted_rekey_init_is_idempotent_new_ephemeral_builds_new_next`:
        // a relay-Established responder receiving a rekey `Init` through the
        // relay must dedupe identically — same ephemeral resends the SAME
        // cached (relay-wrapped) Resp and does NOT mint a second `next`; a
        // genuinely new ephemeral DOES build a new `next`.
        let (mut pm, local, peer_kp, _old_tag) = established_relay_pm(100);

        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        let buf1 = relay_deliver(&peer_kp, init_pkt_1.clone());

        // First delivery at t=100 (current age 100 >= interval/2 = 50):
        // installs `next`, replies via the relay.
        let out1 = pm.on_udp(mock_server(), &buf1, 100);
        let resp1 = relayed_resp_bytes(&out1);
        assert_eq!(
            resp1.len(),
            1,
            "a genuine relay rekey Init must produce a relay-wrapped Resp"
        );
        let next_tag_1 = next_conn_tag(&pm);

        // RETRANSMIT: identical Init bytes -> identical ephemeral. Must
        // resend the SAME cached Resp and must NOT rebuild `next`.
        let out2 = pm.on_udp(mock_server(), &buf1, 150);
        let resp2 = relayed_resp_bytes(&out2);
        assert_eq!(
            resp2, resp1,
            "a retransmitted relay rekey Init must resend the cached Resp verbatim"
        );
        assert_eq!(
            next_conn_tag(&pm),
            next_tag_1,
            "a retransmitted relay rekey Init must NOT mint a second `next` session"
        );

        // A second retransmit, again: still idempotent.
        let out3 = pm.on_udp(mock_server(), &buf1, 200);
        assert_eq!(relayed_resp_bytes(&out3), resp1);
        assert_eq!(next_conn_tag(&pm), next_tag_1);

        // A GENUINELY NEW Init (fresh ephemeral) DOES build a new `next`,
        // replacing the old one.
        let (_hs2, init_pkt_2) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        assert_ne!(
            init_pkt_1, init_pkt_2,
            "sanity: the two Inits must actually differ"
        );
        let buf2 = relay_deliver(&peer_kp, init_pkt_2);
        let out4 = pm.on_udp(mock_server(), &buf2, 250);
        let resp4 = relayed_resp_bytes(&out4);
        assert_eq!(resp4.len(), 1);
        assert_ne!(
            resp4, resp1,
            "a genuinely new relay rekey round must produce a NEW Resp"
        );
        assert_ne!(
            next_conn_tag(&pm),
            next_tag_1,
            "a genuinely new relay rekey round must replace `next`"
        );
    }

    #[test]
    fn relay_rekey_resp_completes_and_promotes() {
        // Relay-path counterpart of
        // `rekey_resp_promotes_initiator_and_keeps_previous_for_grace`: a
        // relay-Established peer with a rekey in flight, on receiving the
        // matching relayed `[HandshakeResp]`, must promote exactly like the
        // direct path — `current` becomes the new epoch, the old epoch
        // moves to `previous`, `rekey` clears, and `by_tag` is updated.
        let (mut pm, local, peer_kp, old_tag) = established_relay_pm(100);

        // Splice a `RekeyInFlight` in as the INITIATOR side (pm's own rekey
        // attempt), exactly as the direct-path sibling test does.
        let (hs, init_pkt) = HandshakeState::start_initiator(
            &local.private,
            &peer_kp.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        {
            let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
                panic!("pm must be Established");
            };
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: mock_server(), // unused: the relay path overrides addressing
                via_relay: true,
            });
        }

        // The peer's real responder completes the handshake and builds the
        // matching Resp — mirrors what a genuine peer PeerManager would send.
        let (_established, resp_pkt, remote_static, _payload) =
            HandshakeState::start_responder(&peer_kp.private, &init_pkt, &[]).unwrap();
        assert_eq!(
            remote_static, local.public,
            "sanity: Resp matches pm's own Init"
        );

        let buf = relay_deliver(&peer_kp, resp_pkt);
        let out = pm.on_udp(mock_server(), &buf, 100);

        // The prime-emit (empty pending_tun -> one bare new-epoch frame) must
        // go out relay-wrapped, not bare.
        let egress: &[EgressDatagram] = match &out {
            DispatchOut::Udp(e) => e,
            _ => panic!("expected relay-wrapped prime-emit egress"),
        };
        assert!(!egress.is_empty(), "the prime-emit must produce egress");
        assert!(
            egress.iter().all(|d| matches!(
                yip_rendezvous::decode(&d.bytes),
                Some(yip_rendezvous::Message::RelaySend { .. })
            )),
            "the prime-emit must be relay-wrapped (RelaySend), not sent bare"
        );

        let new_tag = established_tag(&pm, 0).unwrap();
        assert_ne!(new_tag, old_tag, "current must become the NEW epoch");
        match &pm.peers[0].state {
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
            _ => panic!("pm must still be Established"),
        }
        assert_eq!(
            pm.by_tag.get(&new_tag),
            Some(&0),
            "by_tag updated for the new conn_tag"
        );
        assert_eq!(
            pm.by_tag.get(&old_tag),
            None,
            "by_tag no longer maps the retired old conn_tag"
        );
    }

    #[test]
    fn direct_peer_ignores_relayed_rekey_resp() {
        // Regression (final review, Important): a DIRECT (`relay = false`)
        // Established peer with a rekey in flight must NOT complete that
        // rekey via a RELAYED `[HandshakeResp]`. Completing it would stamp
        // the new epoch's `DataPlane.peer_addr` to `server_addr()` (via
        // `rekey_resp_core(.., via_relay = true)`) while `peers[idx].relay`
        // stays `false`, so `on_tun`'s relay-wrap decision (keyed off
        // `peers[idx].relay`) would then send BARE datagrams to the
        // rendezvous server — a black hole. `current` must stay untouched
        // and the completion must not happen at all: fail-closed drop.
        let (mut pm, local, peer_kp, old_tag) = established_relay_pm(100);
        // Override to a DIRECT peer — the only difference from
        // `relay_rekey_resp_completes_and_promotes`'s setup.
        pm.peers[0].relay = false;
        pm.peers[0].path_kind = Some(PathKind::Direct);

        // Splice a `RekeyInFlight` in as the INITIATOR side (pm's own rekey
        // attempt), exactly as the relay-path sibling test does.
        let (hs, init_pkt) = HandshakeState::start_initiator(
            &local.private,
            &peer_kp.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        {
            let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
                panic!("pm must be Established");
            };
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: mock_server(), // unused: this test never reaches addressing
                via_relay: true,
            });
        }

        // The peer's real responder completes the handshake and builds the
        // matching Resp — mirrors what a genuine peer PeerManager would
        // send. Delivered here via a RELAY (`RelayDeliver`/`on_udp(server,
        // ..)`), reachable either via a source-spoofed server address or a
        // malicious/compromised blind relay (`on_relayed` only requires
        // `src == server`).
        let (_established, resp_pkt, remote_static, _payload) =
            HandshakeState::start_responder(&peer_kp.private, &init_pkt, &[]).unwrap();
        assert_eq!(
            remote_static, local.public,
            "sanity: Resp matches pm's own Init"
        );

        let buf = relay_deliver(&peer_kp, resp_pkt);
        {
            // Scoped so `out`'s borrow of `pm` ends before the state checks
            // below.
            let out = pm.on_udp(mock_server(), &buf, 100);

            // No emitted datagram may be a bare (un-wrapped) send to
            // `server_addr()` (which would black-hole against the
            // rendezvous server).
            let egress: &[EgressDatagram] = match &out {
                DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e,
                _ => &[],
            };
            assert!(
                egress.iter().all(
                    |d| !(d.dst == mock_server() && yip_rendezvous::decode(&d.bytes).is_none())
                ),
                "no bare (un-wrapped) datagram may be sent to server_addr()"
            );
        }

        // The rekey must NOT complete: `current` stays on the OLD epoch,
        // and `epochs.rekey` stays populated (still awaiting a legitimately
        // DIRECT Resp).
        assert_eq!(
            established_tag(&pm, 0),
            Some(old_tag),
            "current must remain the OLD epoch — a relayed Resp must not \
             complete a direct peer's rekey"
        );
        match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => {
                assert!(
                    epochs.rekey.is_some(),
                    "rekey must stay in flight, awaiting a genuinely direct Resp"
                );
            }
            _ => panic!("pm must still be Established"),
        }
    }

    #[test]
    fn relay_rekey_emit_is_noop_when_relay_wrap_returns_none() {
        // Fail-closed regression: if `relay_wrap` cannot emit (no rendezvous
        // configured), a relay rekey Init at an Established peer must be a
        // clean no-op — no egress, and `current` is left completely intact.
        // (No rendezvous means `on_udp` could never route a `RelayDeliver`
        // here in production; the relay handler is called directly to
        // exercise the wiring's fail-closed behavior in isolation.)
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[peer],
            TunnelMode::L3Tun,
            None, // no rendezvous configured
            None,
            false,
        );
        pm.rekey_interval_ms = 100;

        const OLD_TAG: u64 = 0x1234_5678_9ABC_DEF0;
        let placeholder: SocketAddr = "203.0.113.1:51821".parse().unwrap();
        pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
            Box::new(fake_established_dataplane(OLD_TAG, placeholder)),
            0,
        )));
        pm.by_tag.insert(OLD_TAG, 0);
        pm.peers[0].relay = true;
        pm.peers[0].path_kind = Some(PathKind::Relayed);

        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();

        assert!(
            matches!(
                pm.relayed_handshake_init(0, &init_pkt, None, 100),
                DispatchOut::None
            ),
            "no rendezvous -> relay_wrap fails -> no egress"
        );

        assert_eq!(
            established_tag(&pm, 0),
            Some(OLD_TAG),
            "current must remain intact when the relay emit fails"
        );
    }

    /// Relay-path counterpart of `revoked_tabled_peer_cold_start_reinit_rejected`:
    /// a TABLED mesh peer reached over the relay, whose session was dropped,
    /// must not be re-admitted by `relayed_handshake_init`'s Idle|Handshaking
    /// arm when its cold-start re-Init carries an expired cert.
    #[test]
    fn revoked_tabled_relay_peer_cold_start_reinit_rejected() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer = generate_keypair();

        let local_sign = SigningKey::from_bytes(&[5u8; 32]);
        let local_cert = mk_cert(&ca, local.public, local_sign.verifying_key().to_bytes());
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            local_cert,
            local_sign.to_bytes(),
            empty_roots(),
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let cfg_peer = PeerConfig {
            public_key: peer.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let rdv: Box<dyn Rendezvous> = Box::new(MockRdv {
            server: mock_server(),
            sent: sent.clone(),
        });
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg_peer],
            TunnelMode::L3Tun,
            Some(rdv),
            Some(membership),
            false,
        );

        peer_test_key_registry()
            .lock()
            .unwrap()
            .insert(peer.public, (peer.private, [6u8; 32]));

        // Cold-start over the relay: establishes. Task 2b's re-admission gate
        // requires a currently-valid cert on THIS leg too (mirroring the real
        // initiator's `begin_handshake`, which always attaches
        // `own_cert_bytes()` when membership is enabled), so mint one here.
        let (_hs, init_pkt) = HandshakeState::start_initiator(
            &peer.private,
            &local.public,
            &crate::handshake::frame_init_payload(&valid_cert_bytes(&pm, 0)),
        )
        .unwrap();
        let out = pm.on_udp(mock_server(), &relay_deliver(&peer, init_pkt), 0);
        assert!(
            has_relayed_handshake_resp(&out),
            "cold-start relayed init must establish"
        );
        assert!(pm.peers[0].relay);

        // Session dropped (revocation / sweep); the peer stays tabled, Idle.
        pm.drop_session(0, 0);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));

        // A fresh relayed cold-start Init carrying an EXPIRED cert.
        let expired = expired_cert_bytes(&pm, 0);
        let (_hs2, reinit_pkt) = HandshakeState::start_initiator(
            &peer.private,
            &local.public,
            &crate::handshake::frame_init_payload(&expired),
        )
        .unwrap();
        let out2 = pm.on_udp(mock_server(), &relay_deliver(&peer, reinit_pkt), 300_000);

        assert!(
            matches!(out2, DispatchOut::None),
            "an expired cert must not re-admit a tabled relay peer"
        );
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    }

    /// #102: when a `PeerCandidate` arrives with a verified `Record`, all
    /// `record.endpoints` are added to candidate paths and prioritized over
    /// the unauthenticated reflexive address.
    #[test]
    fn peer_candidate_probes_signed_endpoints() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

        let signed_ep1: SocketAddr = "198.51.100.10:41000".parse().unwrap();
        let signed_ep2: SocketAddr = "198.51.100.11:41000".parse().unwrap();
        let reflexive: SocketAddr = "203.0.113.50:50000".parse().unwrap();
        let valid_rec = mk_record(&ca, 55, peer_kp.public, vec![signed_ep1, signed_ep2], 1);
        let mut buf = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PeerInfo {
                node: node_id(&peer_kp.public),
                reflexive,
                record: Some(valid_rec),
            },
            &mut buf,
        );
        let out = pm.on_udp(mock_server(), &buf, 0);
        assert!(matches!(out, DispatchOut::None));

        assert_eq!(
            pm.peers[0].path.candidate(),
            Some(signed_ep1),
            "signed endpoint must be prioritized over reflexive address"
        );

        let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
        assert!(
            out.iter().any(|d| d.dst == signed_ep1),
            "probe Init must be sent toward signed endpoint"
        );
        assert!(
            !out.iter().any(|d| d.dst == reflexive),
            "probe Init must not be sent toward reflexive address when signed endpoint is present"
        );
    }

    #[test]
    fn peer_candidate_ignores_unspecified_and_zero_port_signed_endpoints() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

        let unspec_v4: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let unspec_v6: SocketAddr = "[::]:443".parse().unwrap();
        let zero_port: SocketAddr = "198.51.100.10:0".parse().unwrap();
        let reflexive: SocketAddr = "203.0.113.50:50000".parse().unwrap();
        let valid_rec = mk_record(
            &ca,
            56,
            peer_kp.public,
            vec![unspec_v4, unspec_v6, zero_port],
            1,
        );
        let mut buf = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PeerInfo {
                node: node_id(&peer_kp.public),
                reflexive,
                record: Some(valid_rec),
            },
            &mut buf,
        );
        let out = pm.on_udp(mock_server(), &buf, 0);
        assert!(matches!(out, DispatchOut::None));
        assert_eq!(
            pm.peers[0].path.candidate(),
            Some(reflexive),
            "unspecified and port-0 signed endpoints must not shadow the reflexive address"
        );

        // admit_member must also drop unspecified / port-0 endpoints while keeping valid ones.
        let before = pm.peers.len();
        let gossip_kp = generate_keypair();
        pm.admit_member(gossip_kp.public, vec![unspec_v4, unspec_v6, zero_port], 10);
        assert_eq!(pm.peers.len(), before + 1);
        assert_eq!(pm.peers[before].endpoint, None);

        let gossip_kp2 = generate_keypair();
        let valid_ep: SocketAddr = "198.51.100.12:443".parse().unwrap();
        pm.admit_member(gossip_kp2.public, vec![unspec_v4, valid_ep], 11);
        assert_eq!(pm.peers.len(), before + 2);
        assert_eq!(pm.peers[before + 1].endpoint, Some(valid_ep));
    }

    /// #102: in mesh mode, `PunchTo` for an unknown/unrecognized node must not emit
    /// outbound handshake datagrams, while a recognized peer triggers handshake.
    #[test]
    fn punch_to_refuses_unrecognized_node() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

        let unknown_node = [99u8; 16];
        let target_addr: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        let mut buf = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PunchHint {
                node: unknown_node,
                reflexive: target_addr,
            },
            &mut buf,
        );
        let out = pm.on_udp(mock_server(), &buf, 0);
        assert!(
            matches!(out, DispatchOut::None),
            "PunchTo for an unrecognized node must not emit any outbound datagrams"
        );

        // In contrast, PunchTo for a recognized peer triggers immediate handshake.
        buf.clear();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PunchHint {
                node: node_id(&peer_kp.public),
                reflexive: target_addr,
            },
            &mut buf,
        );
        let out_recognized = pm.on_udp(mock_server(), &buf, 0);
        assert!(
            matches!(out_recognized, DispatchOut::Udp(_)),
            "PunchTo for a recognized peer must initiate a handshake"
        );
    }

    /// #102: in mesh mode, `PunchTo` for a dynamically admitted peer (`is_static: false`)
    /// whose cert is missing or expired in the directory must not emit outbound handshakes.
    #[test]
    fn punch_to_refuses_dynamically_admitted_peer_with_expired_cert() {
        use ed25519_dalek::Signer;
        use yip_membership::cert::cert_signing_body;
        use yip_membership::record::{record_signing_body, sign as record_sign};
        use yip_membership::Record;

        let ca = test_ca();
        let local = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[], membership);

        // 1. Dynamically admit a peer with no cert in the directory.
        let dynamic_kp = generate_keypair();
        pm.admit_member(dynamic_kp.public, vec![], 0);
        let dynamic_idx = *pm.by_node.get(&node_id(&dynamic_kp.public)).unwrap();
        assert!(
            !pm.peers[dynamic_idx].is_static,
            "dynamically admitted peer must not be static"
        );

        let target_addr: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        let mut buf = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PunchHint {
                node: node_id(&dynamic_kp.public),
                reflexive: target_addr,
            },
            &mut buf,
        );
        let out_missing = pm.on_udp(mock_server(), &buf, 0);
        assert!(
            matches!(out_missing, DispatchOut::None),
            "PunchTo for dynamically admitted peer with missing cert must return DispatchOut::None"
        );

        // 2. Ingest an expired cert for another dynamically admitted peer.
        let expired_kp = generate_keypair();
        let expired_sign = SigningKey::from_bytes(&[123u8; 32]);
        let mut expired_cert = Cert {
            version: 1,
            member_pubkey: expired_kp.public,
            member_sign_pubkey: expired_sign.verifying_key().to_bytes(),
            network_id: TEST_NET,
            not_before: 0,
            not_after: 1, // expired in UNIX epoch past CLOCK_SKEW_SECS
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        expired_cert.ca_sig = ca.sign(&cert_signing_body(&expired_cert)).to_bytes();
        let mut expired_rec = Record {
            node_id: yip_membership::node_id(&expired_kp.public),
            cert: expired_cert,
            endpoints: vec!["10.0.0.5:5000".parse().unwrap()],
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = record_signing_body(&expired_rec);
        expired_rec.sig = record_sign(&body, &expired_sign.to_bytes());

        // Ingest at t=0 when not_after=1 is within clock skew tolerance.
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(expired_rec, 0));

        // Dynamically admit the expired peer.
        pm.admit_member(expired_kp.public, vec!["10.0.0.5:5000".parse().unwrap()], 0);
        let exp_idx = *pm.by_node.get(&node_id(&expired_kp.public)).unwrap();
        assert!(!pm.peers[exp_idx].is_static);

        buf.clear();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PunchHint {
                node: node_id(&expired_kp.public),
                reflexive: target_addr,
            },
            &mut buf,
        );
        let out_expired = pm.on_udp(mock_server(), &buf, 0);
        assert!(
            matches!(out_expired, DispatchOut::None),
            "PunchTo for dynamically admitted peer with expired cert must return DispatchOut::None"
        );

        // 3. In contrast, dynamically admitted peer with a currently VALID cert succeeds.
        let valid_kp = generate_keypair();
        let valid_rec = mk_record(
            &ca,
            200,
            valid_kp.public,
            vec!["10.0.0.6:6000".parse().unwrap()],
            1,
        );
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(valid_rec, now_secs()));
        pm.admit_member(valid_kp.public, vec!["10.0.0.6:6000".parse().unwrap()], 0);
        let valid_idx = *pm.by_node.get(&node_id(&valid_kp.public)).unwrap();
        assert!(!pm.peers[valid_idx].is_static);

        buf.clear();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::PunchHint {
                node: node_id(&valid_kp.public),
                reflexive: target_addr,
            },
            &mut buf,
        );
        let out_valid = pm.on_udp(mock_server(), &buf, 0);
        assert!(
            matches!(out_valid, DispatchOut::Udp(_)),
            "PunchTo for dynamically admitted peer with valid cert must initiate a handshake"
        );
    }

    #[test]
    fn relayed_gossip_without_membership_is_noop() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let cfg_peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg_peer]);

        // Establish a session over relay
        let t1 = crate::handshake::now_tai64n();
        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &init_payload_with_ts(t1, &[]),
        )
        .unwrap();
        let out1 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init_pkt_1), 0);
        assert!(has_relayed_handshake_resp(&out1));
        assert!(pm.peers[0].relay);
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));

        // Send a relayed Gossip PullRequest
        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&local.public)]);
        let mut gossip_bytes = vec![PacketType::Gossip as u8];
        pull.encode(&mut gossip_bytes);

        let out2 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, gossip_bytes), 10);
        // With membership None in pm_with_mock_rdv, it should return None.
        assert!(matches!(out2, DispatchOut::None));
    }

    #[test]
    fn relayed_gossip_with_membership_emits_relay_wrapped_replies() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let cfg_peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mem = membership_for(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[cfg_peer], mem);

        let peer_sign = SigningKey::from_bytes(&[210u8; 32]);
        let peer_cert = mk_cert(&ca, peer_kp.public, peer_sign.verifying_key().to_bytes());
        let mut peer_cert_bytes = Vec::new();
        peer_cert.encode(&mut peer_cert_bytes);

        // Establish a session over relay
        let t1 = crate::handshake::now_tai64n();
        let (hs1, init_pkt_1) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &init_payload_with_ts(t1, &peer_cert_bytes),
        )
        .unwrap();
        let resp_payload = {
            let out1 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init_pkt_1), 0);
            assert!(has_relayed_handshake_resp(&out1));
            let [resp]: [Vec<u8>; 1] = relayed_resp_bytes(&out1)
                .try_into()
                .expect("one relayed reply");
            resp
        };
        assert!(pm.peers[0].relay);
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));

        let (mut peer_est, _) = hs1
            .read_response(&resp_payload)
            .expect("handshake completes");

        // Ingest a record for another member into pm so a PullRequest has something to return
        let other_kp = generate_keypair();
        let other_ep: SocketAddr = "192.0.2.55:5000".parse().unwrap();
        let other_rec = mk_record(&ca, 222, other_kp.public, vec![other_ep], 1);
        assert!(pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(other_rec.clone(), now_secs()));

        // 1. Peer sends legacy Gossip PullRequest for other_kp over relay -> produces encrypted reply
        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&other_kp.public)]);
        let mut gossip_bytes = vec![PacketType::Gossip as u8];
        pull.encode(&mut gossip_bytes);

        let out2 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, gossip_bytes), 10);
        let egress: &[EgressDatagram] = match &out2 {
            DispatchOut::Udp(e) => e,
            _ => panic!("expected DispatchOut::Udp with relay-wrapped reply"),
        };
        assert!(!egress.is_empty());
        assert_eq!(egress[0].dst, mock_server());
        // Verify it is relay-wrapped RelaySend containing an EncryptedControl packet
        let decoded_msg =
            yip_rendezvous::decode(&egress[0].bytes).expect("must decode rendezvous msg");
        match decoded_msg {
            yip_rendezvous::Message::RelaySend { dst, payload, .. } => {
                assert_eq!(dst, node_id(&peer_kp.public));
                assert_eq!(payload[0], PacketType::EncryptedControl as u8);
                assert_eq!(payload.len(), OBF_MTU_BUDGET);
                let (inner_type, inner_payload) = peer_est
                    .ctrl_codec
                    .open(&mut peer_est.ctrl_replay, &payload, false)
                    .expect("peer must open reply");
                assert_eq!(inner_type, crate::control_codec::INNER_TYPE_GOSSIP);
                let gossip_reply =
                    GossipMsg::decode(&inner_payload).expect("must decode gossip msg");
                match gossip_reply {
                    GossipMsg::Records(records) => {
                        assert_eq!(records.len(), 1);
                        assert_eq!(
                            records[0].node_id,
                            yip_membership::node_id(&other_kp.public)
                        );
                    }
                    _ => panic!("expected GossipMsg::Records reply"),
                }
            }
            _ => panic!("expected RelaySend message"),
        }

        // 2. Peer sends sealed EncryptedControl PullRequest over relay
        let mut pull_raw = Vec::new();
        pull.encode(&mut pull_raw);
        let sealed_ctrl = peer_est.ctrl_codec.seal(
            peer_est.ctrl_send_nonce,
            crate::control_codec::INNER_TYPE_GOSSIP,
            &pull_raw,
            OBF_MTU_BUDGET,
        );
        peer_est.ctrl_send_nonce += 1;

        let out3 = pm.on_udp(
            mock_server(),
            &relay_deliver(&peer_kp, sealed_ctrl.clone()),
            20,
        );
        let egress3: &[EgressDatagram] = match &out3 {
            DispatchOut::Udp(e) => e,
            _ => panic!("expected DispatchOut::Udp with relay-wrapped reply for EncryptedControl"),
        };
        assert!(!egress3.is_empty());
        let decoded_msg3 =
            yip_rendezvous::decode(&egress3[0].bytes).expect("must decode rendezvous msg");
        match decoded_msg3 {
            yip_rendezvous::Message::RelaySend { dst, payload, .. } => {
                assert_eq!(dst, node_id(&peer_kp.public));
                assert_eq!(payload[0], PacketType::EncryptedControl as u8);
                let (inner_type, inner_payload) = peer_est
                    .ctrl_codec
                    .open(&mut peer_est.ctrl_replay, &payload, false)
                    .expect("peer must open reply");
                assert_eq!(inner_type, crate::control_codec::INNER_TYPE_GOSSIP);
                let gossip_reply =
                    GossipMsg::decode(&inner_payload).expect("must decode gossip msg");
                assert!(matches!(gossip_reply, GossipMsg::Records(_)));
            }
            _ => panic!("expected RelaySend message"),
        }

        // 3. Replay rejection over relay: same control datagram must be dropped
        let out_replayed = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, sealed_ctrl), 25);
        assert!(
            matches!(out_replayed, DispatchOut::None),
            "replayed control datagram over relay must be dropped"
        );
    }

    #[test]
    fn relayed_gossip_refuses_non_established_peer() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let cfg_peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mem = membership_for(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[cfg_peer], mem);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));

        let pull = GossipMsg::PullRequest(vec![yip_membership::node_id(&local.public)]);
        let mut gossip_bytes = vec![PacketType::Gossip as u8];
        pull.encode(&mut gossip_bytes);

        let out = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, gossip_bytes), 0);
        assert!(matches!(out, DispatchOut::None));
    }

    #[test]
    fn relayed_gossip_drops_malformed_payload() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let cfg_peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let mem = membership_for(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[cfg_peer], mem);

        let peer_sign = SigningKey::from_bytes(&[211u8; 32]);
        let peer_cert = mk_cert(&ca, peer_kp.public, peer_sign.verifying_key().to_bytes());
        let mut peer_cert_bytes = Vec::new();
        peer_cert.encode(&mut peer_cert_bytes);

        // Establish a session over relay
        let t1 = crate::handshake::now_tai64n();
        let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
            &peer_kp.private,
            &local.public,
            &init_payload_with_ts(t1, &peer_cert_bytes),
        )
        .unwrap();
        let out1 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init_pkt_1), 0);
        assert!(has_relayed_handshake_resp(&out1));
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));

        // Malformed payload: Gossip tag followed by garbage that cannot decode
        let malformed_bytes = vec![PacketType::Gossip as u8, 0xff, 0xff, 0xff];
        let out = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, malformed_bytes), 10);
        assert!(matches!(out, DispatchOut::None));
    }

    #[test]
    fn relayed_data_tun_then_send_enforces_ipv6_rpf() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let cfg_peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg_peer]);
        let mut peer_pm = PeerManager::new(
            peer_kp.private,
            peer_kp.public,
            &[PeerConfig {
                public_key: local.public,
                endpoint: Some("127.0.0.1:4444".parse().unwrap()),
                alias: None,
                kem: None,
                pq_public_key: None,
            }],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        // Restrict peer's allowed_ips_v6 so spoofed IPv6 sources fail RPF.
        let mut allowed_v6 = HashMap::new();
        allowed_v6.insert(
            peer_kp.public,
            vec![("fdcd:edcb:d76f::".parse().unwrap(), 64)],
        );
        pm.set_peer_allowed_ips_v6(allowed_v6);

        // Complete Noise handshake over relay using peer_pm itself.
        let peer_ep: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let init_pkt = single_handshake(peer_pm.on_tun(b"bootstrap", 0));
        let out1 = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, init_pkt), 0);
        let [resp_payload]: [Vec<u8>; 1] = relayed_resp_bytes(&out1)
            .try_into()
            .expect("one relayed reply");
        let _ = peer_pm.on_udp(peer_ep, &resp_payload, 1);

        let mk_bulk_v6 = |src: Ipv6Addr, dst: Ipv6Addr, dport: u16| -> Vec<u8> {
            let mut p = vec![0u8; 64];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&24u16.to_be_bytes());
            p[6] = 6; // TCP (Bulk)
            p[8..24].copy_from_slice(&src.octets());
            p[24..40].copy_from_slice(&dst.octets());
            p[40..42].copy_from_slice(&12345u16.to_be_bytes());
            p[42..44].copy_from_slice(&dport.to_be_bytes());
            p[52] = 0x50; // TCP data offset
            p
        };

        let valid_src: Ipv6Addr = "fdcd:edcb:d76f::10".parse().unwrap();
        let spoof_src: Ipv6Addr = "2001:db8::99".parse().unwrap();
        let dst = pm.local_addr();

        // Send 4 valid packets from peer; drop #1 so #2 opens a gap and #3 (after
        // gap expiry) triggers EpochInbound::TunThenSend with NACK feedback.
        let p0 = peer_pm.on_tun(&mk_bulk_v6(valid_src, dst, 443), 10)[0]
            .bytes
            .clone();
        let _dropped_p1 = peer_pm.on_tun(&mk_bulk_v6(valid_src, dst, 444), 11);
        let p2 = peer_pm.on_tun(&mk_bulk_v6(valid_src, dst, 445), 12)[0]
            .bytes
            .clone();
        let p3_valid = peer_pm.on_tun(&mk_bulk_v6(valid_src, dst, 446), 5_000)[0]
            .bytes
            .clone();

        let _ = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, p0), 10);
        let _ = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, p2), 12);
        let out_valid = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, p3_valid), 5_000);
        assert!(
            matches!(out_valid, DispatchOut::Both(_, _)),
            "valid IPv6 packet in relayed TunThenSend must deliver TUN + send feedback"
        );

        // Open another gap and deliver a SPOOFED IPv6 packet on TunThenSend:
        // TUN delivery must be suppressed while feedback UDP still goes out.
        let _dropped_p4 = peer_pm.on_tun(&mk_bulk_v6(valid_src, dst, 447), 5_010);
        let p5 = peer_pm.on_tun(&mk_bulk_v6(valid_src, dst, 448), 5_011)[0]
            .bytes
            .clone();
        let p6_spoof = peer_pm.on_tun(&mk_bulk_v6(spoof_src, dst, 449), 10_000)[0]
            .bytes
            .clone();
        let _ = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, p5), 5_011);
        let out_spoof = pm.on_udp(mock_server(), &relay_deliver(&peer_kp, p6_spoof), 10_000);
        assert!(
            matches!(out_spoof, DispatchOut::Udp(_)),
            "spoofed IPv6 packet in relayed TunThenSend must drop TUN and only send feedback"
        );
    }

    // ── RelayTrack and per-peer relay lookups (mutation tests, #386) ───

    #[test]
    fn a_track_ignores_slots_past_max_relays() {
        let mut t = RelayTrack::default();
        t.confirm(MAX_RELAYS, 5);
        assert_eq!(t.found, 0);
        t.rx_slot = Some(MAX_RELAYS);
        t.forget(MAX_RELAYS);
        assert_eq!(t.rx_slot, Some(MAX_RELAYS), "out of range: untouched");
    }

    #[test]
    fn forgetting_a_relay_drops_its_bit_and_only_its_rx_slot() {
        let mut t = RelayTrack::default();
        t.confirm(0, 1);
        t.confirm(1, 1);
        t.rx_slot = Some(1);
        t.forget(0);
        assert_eq!((t.found, t.rx_slot), (0b10, Some(1)));
        t.forget(1);
        assert_eq!((t.found, t.rx_slot), (0, None));
    }

    #[test]
    fn found_bits_age_out_just_after_reg_ttl() {
        let mut t = RelayTrack::default();
        t.confirm(0, 1_000);
        t.confirm(1, 1_001);
        t.age(1_000 + REG_TTL_MS);
        assert_eq!(t.found, 0b11, "exactly REG_TTL_MS old: kept");
        t.age(1_001 + REG_TTL_MS);
        assert_eq!(t.found, 0b10, "older: gone");
        // Slot 1 ages out too, one millisecond later.
        t.age(1_002 + REG_TTL_MS);
        assert_eq!(t.found, 0, "slot 1 ages out as well");
        // A slot whose bit is not set is left alone, its rx_slot included.
        let mut t = RelayTrack::default();
        t.confirm(0, 10_000_000);
        t.rx_slot = Some(1);
        t.age(10_000_000);
        assert_eq!((t.found, t.rx_slot), (0b01, Some(1)));
    }

    #[test]
    fn remap_moves_each_slots_state_with_its_relay() {
        let via: SocketAddr = "192.0.2.77:4000".parse().unwrap();
        let mut t = RelayTrack::default();
        t.confirm(0, 7);
        t.rx_slot = Some(0);
        t.answered_by = Some(1);
        t.relookup_ms = Some(9);
        t.via = Some(via);
        // The two relays swap slots.
        t.remap(&[Some(1), Some(0)]);
        assert_eq!(t.found, 0b10, "only the set bit moves");
        assert_eq!(t.seen_ms[1], 7);
        assert_eq!(t.rx_slot, Some(1));
        assert_eq!(t.answered_by, Some(0));
        assert_eq!((t.relookup_ms, t.via), (Some(9), Some(via)));
        // A dropped relay takes its state with it.
        t.remap(&[None, None]);
        assert_eq!((t.found, t.rx_slot, t.answered_by), (0, None, None));
    }

    #[test]
    fn a_peer_is_looked_up_on_up_relays_only() {
        let local = generate_keypair();
        let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[peer_cfg(0x41, "10.0.0.41:1000")]);
        let dsts = |pm: &mut PeerManager| -> Vec<SocketAddr> {
            pm.lookup_on_up_relays(0).iter().map(|d| d.dst).collect()
        };
        assert_eq!(dsts(&mut pm), vec![mock_server(), mock_server2()]);
        // The secondary goes down (three silent self-lookups).
        let _ = pm.tick(0);
        for t in [2_000, 4_000, 6_000] {
            let out = pm
                .tick(t)
                .map(<[EgressDatagram]>::to_vec)
                .unwrap_or_default();
            answer_self_lookups(&mut pm, &out, &[mock_server()], t);
        }
        assert!(!pm.relays.is_up(1));
        assert_eq!(dsts(&mut pm), vec![mock_server()]);
    }

    #[test]
    fn relookups_wait_for_their_time_then_reschedule() {
        let local = generate_keypair();
        let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[peer_cfg(0x42, "10.0.0.42:1000")]);
        // The relays' injected RNG draws the jitter: the shortest, then
        // the longest refresh.
        let mut draws = [0u64, 8_000].into_iter().cycle();
        pm.relays
            .set_rng(Box::new(move || draws.next().unwrap_or(0)));
        pm.tick_egress.clear();
        pm.maybe_relookup(0, 100);
        assert!(pm.tick_egress.is_empty(), "the first call only schedules");
        let due = pm.peers[0].relay_track.relookup_ms.expect("scheduled");
        assert_eq!(due, 16_100);
        pm.maybe_relookup(0, due - 1);
        assert!(pm.tick_egress.is_empty(), "not yet");
        pm.maybe_relookup(0, due);
        let dsts: Vec<SocketAddr> = pm.tick_egress.iter().map(|d| d.dst).collect();
        assert_eq!(dsts, vec![mock_server(), mock_server2()]);
        let next = pm.peers[0].relay_track.relookup_ms.expect("rescheduled");
        assert_eq!(next, due + 24_000);
    }

    /// An established relayed peer found on both relays of a two-relay node.
    fn relayed_peer_two_relays() -> PeerManager {
        let (mut pm, _local, peer_kp, _tag) = established_relay_pm(u64::MAX / 4);
        let _ = add_mock_secondary(&mut pm);
        let node = node_id(&peer_kp.public);
        let info = rdv_bytes(&yip_rendezvous::Message::PeerInfo {
            node,
            reflexive: "198.51.100.7:40007".parse().unwrap(),
            record: None,
        });
        let _ = pm.on_udp(mock_server(), &info, 0);
        let _ = pm.on_udp(mock_server2(), &info, 0);
        pm
    }

    /// A relay failover voids the RTT measured through the first relay
    /// (#558): the path key names the relay, not only "relayed".
    #[test]
    fn a_relay_failover_forgets_the_rtt() {
        let mut pm = relayed_peer_two_relays();
        let both = [mock_server(), mock_server2()];
        let out = pm
            .tick(0)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &both, 0);
        pm.peers[0].relay_track.rx_slot = None;
        pm.peers[0].relay_track.found = 0b01;
        assert_eq!(pm.relay_slot(0), Some(0));
        assert_eq!(pm.relay_addr(0), Some(mock_server()));
        pm.record_rtt(0, Some(12_000));
        assert_eq!(pm.peer_stats()[0].rtt_ms, Some(12.0));
        assert_eq!(pm.routes()[0].metric, Some(100 + 12 * 2), "relayed metric");
        // Fail over to the secondary.
        pm.peers[0].relay_track.found = 0b10;
        assert_eq!(pm.relay_addr(0), Some(mock_server2()));
        assert_eq!(pm.peer_stats()[0].rtt_ms, None);
        assert_eq!(pm.routes()[0].metric, None);
        assert_eq!(pm.topology("yip0").links[0].rtt_ms, None);
        // And back: the figure from the first relay does not return.
        let _ = pm.tick(0);
        pm.peers[0].relay_track.found = 0b01;
        assert_eq!(pm.peer_stats()[0].rtt_ms, None, "forgotten");
    }

    /// Without relay clients (a worker shard), the relay is the one shard 0
    /// announced for the peer if configured, else the first configured.
    #[test]
    fn relay_addr_without_relay_clients() {
        let mut pm = relayed_peer_two_relays();
        pm.relays = crate::relay_set::RelaySet::new(Vec::new());
        pm.rdv_server_addrs = vec![mock_server(), mock_server2()];
        pm.peers[0].relay_track.via = Some(mock_server2());
        assert_eq!(pm.relay_addr(0), Some(mock_server2()));
        pm.peers[0].relay_track.via = Some("192.0.2.200:9".parse().unwrap());
        assert_eq!(pm.relay_addr(0), Some(mock_server()), "not configured");
        pm.peers[0].relay_track.via = None;
        assert_eq!(pm.relay_addr(0), Some(mock_server()));
        assert!(pm.is_rendezvous_src(mock_server2()));
        assert!(!pm.is_rendezvous_src("192.0.2.200:9".parse().unwrap()));
        pm.rdv_server_addrs.clear();
        assert_eq!(pm.relay_addr(0), None);
    }

    #[test]
    fn a_relayed_peer_on_the_secondary_makes_it_carrying() {
        let mut pm = relayed_peer_two_relays();
        let me = pm.local_node_id;
        let both = [mock_server(), mock_server2()];
        let out = pm
            .tick(0)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &both, 0);
        // Its relayed egress goes through slot 1.
        pm.peers[0].relay_track.found = 0b10;
        pm.peers[0].relay_track.rx_slot = None;
        assert_eq!(pm.relay_slot(0), Some(1));
        let mut probes = 0;
        for t in (1_000..=15_000).step_by(100) {
            let out = pm
                .tick(t)
                .map(<[EgressDatagram]>::to_vec)
                .unwrap_or_default();
            probes += rdv_msgs_to(&out, mock_server2())
                .iter()
                .filter(|m| matches!(m, yip_rendezvous::Message::Lookup { node } if *node == me))
                .count();
            answer_self_lookups(&mut pm, &out, &both, t);
        }
        assert!(probes >= 2, "carrying probes to the secondary: {probes}");
    }

    #[test]
    fn only_established_relayed_peers_are_looked_up_again() {
        let local = generate_keypair();
        let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[peer_cfg(0x43, "10.0.0.43:1000")]);
        // Relayed but not established: no re-lookup schedule.
        pm.peers[0].relay = true;
        let _ = pm.tick(0);
        let _ = pm.tick(100);
        assert_eq!(pm.peers[0].relay_track.relookup_ms, None);
    }

    #[test]
    fn finish_relayed_initiator_counts_pending_tun_tx_bytes_and_packets() {
        let (mut pm, _local, _peer_kp, _tag) = established_relay_pm(100);
        pm.num_shards = 2;
        pm.shard_id = 1;
        pm.crypto_workers = 1;
        pm.peers[0].state = PeerSessionState::Idle;
        pm.peers[0].tx_bytes = 0;
        pm.peers[0].tx_packets = 0;
        pm.peers[0].pending_tun = vec![vec![0x60u8; 40], vec![0x60u8; 40]];

        let a = generate_keypair();
        let b = generate_keypair();
        let mut ini = yip_crypto::Handshake::initiator(&a.private, &b.public).unwrap();
        let mut rsp = yip_crypto::Handshake::responder(&b.private).unwrap();
        let m1 = ini.write_message(&[]).unwrap();
        rsp.read_message(&m1).unwrap();
        let m2 = rsp.write_message(&[]).unwrap();
        ini.read_message(&m2).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = crate::wire_glue::derive_wire_keys(&cb);
        let (raw_send_key, raw_recv_key) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
        let session = ini.into_session().unwrap();
        let (send_auth, send_hp) =
            crate::wire_glue::derive_direction_keys(&auth_key, &hp_key, session.send_key());
        let est = crate::handshake::Established {
            session,
            auth_key,
            hp_key,
            raw_send_key,
            raw_recv_key,
            ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        };

        let payloads: Vec<Vec<u8>> =
            match pm.finish_relayed_initiator(0, None, est, Vec::new(), false, 1_000) {
                DispatchOut::Udp(dgs) => dgs
                    .iter()
                    .map(|d| match yip_rendezvous::decode(&d.bytes).unwrap() {
                        yip_rendezvous::Message::RelaySend { payload, .. } => payload,
                        other => panic!("expected RelaySend, got {other:?}"),
                    })
                    .collect(),
                _ => panic!("expected DispatchOut::Udp for flushed pending_tun"),
            };
        assert_eq!(pm.peers[0].tx_bytes, 80);
        assert_eq!(pm.peers[0].tx_packets, 2);
        let codec = yip_wire::Codec::new(send_auth, send_hp);
        let mut obj_ids: Vec<u16> = payloads
            .iter()
            .map(|p| codec.deframe_borrowed(&p[1..]).unwrap().object_id)
            .collect();
        obj_ids.dedup();
        assert!(
            obj_ids.len() >= 2 && obj_ids[1].wrapping_sub(obj_ids[0]) == 2,
            "finish_relayed_initiator must apply set_shard(shard_id=1, num_shards=2) stride=2 before flushing pending_tun, got {obj_ids:?}"
        );
    }

    /// One punch token comes back every 125 ms, and never more than a burst.
    #[test]
    fn punch_tokens_come_back_one_at_a_time() {
        let mut pm = test_peer_manager();
        let mut taken = |now_ms: u64| (0..100).take_while(|_| pm.allow_punch_to(now_ms)).count();
        assert_eq!(taken(5_000), 16);
        assert_eq!(taken(5_124), 0);
        assert_eq!(taken(5_125), 1);
        assert_eq!(taken(6_125), 8);
        assert_eq!(taken(60_000), 16);
    }
}

#[cfg(test)]
mod relay_overhead_tests {
    use super::RELAY_SEND_OVERHEAD;

    #[test]
    fn relay_send_overhead_matches_the_encoding() {
        let msg = yip_rendezvous::Message::RelaySend {
            src: [1; 16],
            dst: [2; 16],
            payload: vec![0; 100],
        };
        let mut buf = Vec::new();
        yip_rendezvous::encode(&msg, &mut buf);
        assert_eq!(
            buf.len() - 100,
            usize::try_from(RELAY_SEND_OVERHEAD).unwrap()
        );
    }
}
