//! Obfuscation: ingress deobfuscation, egress masking, junk bursts, per-session obf keys.
use super::*;

/// Most session-key checks per second spent on obfuscated datagrams from
/// unknown sources (the roaming trial in [`PeerManager::deobf_ingress_at`]).
/// A header check is one SipHash, so this bounds that work to a few ms/s.
pub(super) const ROAM_TRIAL_KEYS_PER_SEC: u32 = 200_000;

/// The key that wrapped an obfuscated datagram, and the type it reads, as
/// judged by [`PeerManager::read_envelope`].
pub(super) enum Reading {
    /// Peer `idx`'s session key: a session type or junk.
    Session {
        idx: usize,
        key: [u8; 16],
        ptype: u8,
    },
    /// The network key: a handshake type or junk.
    Network { key: [u8; 16], ptype: u8 },
    /// No key gives a type that belongs under it.
    NoMatch,
    /// The roaming trial ran out of budget before every peer was tried.
    OverBudget,
}

/// Types an established session sends under its session obfuscation key.
pub(super) fn is_session_type(ptype: u8) -> bool {
    ptype == PacketType::Data as u8
        || ptype == PacketType::SteeredData as u8
        || ptype == PacketType::Control as u8
        || ptype == PacketType::EncryptedControl as u8
        || ptype == PacketType::Gossip as u8
}

impl PeerManager {
    /// The per-session obfuscation key for a just-established peer, derived
    /// from its handshake `hp_key` — but only when obfuscation is enabled
    /// (`obf_key.is_some()`); `None` otherwise (obf off ⇒ nothing to store,
    /// byte-identical). Both peers derive the same `hp_key` from the Noise
    /// channel binding, so both derive the same session obf key.
    pub(super) fn session_obf_key_for(&self, hp_key: &[u8; 16]) -> Option<[u8; 16]> {
        self.obf_key.map(|_| yip_obf::derive_key(hp_key))
    }

    // ── anti-DPI obfuscation (3a) ─────────────────────────────────────────
    //
    // A thin wrap/unwrap LAYER around the existing `[PacketType][…]` datagrams,
    // active only when `obf_key.is_some()`. It never weakens the inner
    // Noise/AEAD/yip-wire crypto — a wrong key deobfuscates to garbage that the
    // inner verify then rejects (fail-closed). When `obf_key` is `None` these
    // helpers are never called and every `Dispatch` method takes the exact
    // 2a/2b/2c plaintext path (byte-identical).

    /// Recover the plaintext `[ptype] ‖ body` datagram from an obfuscated
    /// ingress datagram `dg` that arrived from `src`, or `None` if it unmasks
    /// to nothing dispatchable (⇒ drop). Only called on the obfuscation-enabled
    /// path. See [`deobf_ingress_at`](Self::deobf_ingress_at).
    pub(super) fn deobf_ingress(&mut self, src: SocketAddr, dg: &[u8]) -> Option<Vec<u8>> {
        self.deobf_ingress_at(src, dg, 0)
    }

    /// Refresh the 1-second roaming-trial budget window and read the obfuscated
    /// envelope of `dg` once (#481). Both [`deobf_ingress_at`] and worker-shard
    /// dispatch ([`on_udp_for_shard`]) go through this so forwarding and
    /// receiving share one reading and cannot disagree.
    pub(super) fn read_envelope_budgeted(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> Reading {
        if now_ms.saturating_sub(self.roam_window_start_ms) >= 1_000 {
            self.roam_window_start_ms = now_ms;
            self.roam_keys_tried = 0;
        }
        let mut budget = ROAM_TRIAL_KEYS_PER_SEC.saturating_sub(self.roam_keys_tried);
        let reading = self.read_envelope(src, dg, &mut budget);
        self.roam_keys_tried = ROAM_TRIAL_KEYS_PER_SEC - budget;
        reading
    }

    /// Finish unmasking `dg` using a [`Reading`] already produced by
    /// [`read_envelope_budgeted`](Self::read_envelope_budgeted) (#481).
    pub(super) fn finish_deobf_reading(&mut self, reading: Reading, dg: &[u8]) -> Option<Vec<u8>> {
        let (key, ptype) = match reading {
            Reading::Session { idx, key, ptype } => {
                self.note_session_recv(idx, ptype);
                (key, ptype)
            }
            Reading::Network { key, ptype } => (key, ptype),
            Reading::NoMatch | Reading::OverBudget => return None,
        };
        if ptype == yip_obf::JUNK_TYPE {
            return None; // idle-cover decoy: inert, dropped
        }
        let (ptype, body) = yip_obf::deobfuscate(&key, dg)?;
        Some(reassemble(ptype, &body))
    }

    /// [`deobf_ingress`](Self::deobf_ingress) at `now_ms`: unmask `dg` with
    /// the key [`read_envelope`](Self::read_envelope) picks. Junk is dropped.
    ///
    /// The roaming trial costs up to one key check per established peer, so it
    /// is capped at [`ROAM_TRIAL_KEYS_PER_SEC`] key checks per second:
    /// unmatched datagrams cannot cost O(peers) work without bound, and a
    /// roamed peer that misses the budget gets through on a later packet,
    /// keepalive or re-handshake.
    pub(super) fn deobf_ingress_at(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let reading = self.read_envelope_budgeted(src, dg, now_ms);
        self.finish_deobf_reading(reading, dg)
    }

    /// Which key wrapped `dg`, and the type it reads. The receive path
    /// ([`deobf_ingress_at`](Self::deobf_ingress_at)) and the worker shards'
    /// forwarding check ([`is_shard0_control_datagram`]) both go by this, so
    /// they cannot disagree on what is a handshake: only the roaming trial,
    /// which comes after the network key, depends on `roam_budget`.
    ///
    /// Order:
    /// (a) If `src` is a known `Established` peer, try that peer's session
    ///     keys (each peer's, up to a small limit, when several roamed to one
    ///     address); accept only session types and junk.
    /// (b) Otherwise, or if (a) did not yield one of those, try the network
    ///     `obf_key`; accept only handshakes, whole or fragmented, and junk.
    ///     This covers a brand-new peer's `Init` and a re-handshake from a
    ///     known source.
    /// (a') Otherwise the sender may be an `Established` peer that roamed to
    ///     a new source: trial every other `Established` peer's session keys,
    ///     each key costing one of `roam_budget`.
    ///
    /// The envelope has no integrity check, so a wrong key yields a plausible
    /// type byte and length now and then. Every key is therefore read with
    /// [`yip_obf::peek_strict`]: the padding unmasks to zeros under the right
    /// key and to random bytes under a wrong one, which rules out nearly all
    /// wrong readings. A session-key reading with no padding has no such
    /// evidence; it gives way when the network key reads the datagram as a
    /// handshake whose padding checks out (#472: a rekey fragment from an
    /// established peer). Trying the network key BEFORE the roaming trial
    /// keeps a new peer's handshake from being claimed by some established
    /// peer's key; with thousands of peers that happened to a large share of
    /// handshakes. A mis-claimed datagram is still safe: the inner AEAD
    /// rejects it.
    ///
    /// [`is_shard0_control_datagram`]: Self::is_shard0_control_datagram
    pub(super) fn read_envelope(
        &self,
        src: SocketAddr,
        dg: &[u8],
        roam_budget: &mut u32,
    ) -> Reading {
        // Short/empty datagrams can never carry a valid obfuscation envelope;
        // return early so they cannot burn the roaming trial budget (#481).
        if dg.len() < yip_obf::MIN_ENVELOPE {
            return Reading::NoMatch;
        }
        // (a) established peer whose endpoint matches src.
        if let Some(reading) = self
            .all_established_at(src)
            .chain(self.trial_hint(src))
            .find_map(|idx| self.session_reading(idx, dg, &mut { u32::MAX }))
        {
            return reading;
        }
        // (b) pre-session network key → handshakes only.
        if let Some(key) = self.obf_key {
            if let Some((ptype, ..)) = yip_obf::peek_strict(&key, dg) {
                if ptype == yip_obf::JUNK_TYPE || is_handshake_type(ptype) {
                    return Reading::Network { key, ptype };
                }
            }
        }
        // (a') roaming fallback, budgeted.
        let known: Vec<usize> = self.all_established_at(src).collect();
        for (idx, peer) in self.peers.iter().enumerate() {
            if known.contains(&idx) || !matches!(peer.state, PeerSessionState::Established(_)) {
                continue;
            }
            if *roam_budget == 0 {
                return Reading::OverBudget;
            }
            if let Some(reading) = self.session_reading(idx, dg, roam_budget) {
                return reading;
            }
        }
        Reading::NoMatch
    }

    /// What peer `idx`'s session obfuscation keys read in `dg`, if it belongs
    /// under one of them. Each key tried costs one of `budget`.
    fn session_reading(&self, idx: usize, dg: &[u8], budget: &mut u32) -> Option<Reading> {
        let PeerSessionState::Established(ref epochs) = self.peers[idx].state else {
            return None;
        };
        let mut keys = epochs.candidate_obf_keys();
        if keys.is_empty() {
            keys.extend(self.peers[idx].session_obf_key);
        }
        keys.into_iter().find_map(|key| {
            *budget = budget.saturating_sub(1);
            let (ptype, _, pad) = yip_obf::peek_strict(&key, dg)?;
            if ptype != yip_obf::JUNK_TYPE && !is_session_type(ptype) {
                return None;
            }
            // No padding is no evidence for this key; a padded handshake
            // under the network key is.
            if pad == 0 && self.network_key_reads_padded_handshake(dg) {
                return None;
            }
            Some(Reading::Session { idx, key, ptype })
        })
    }

    /// Whether the network key reads `dg` as a handshake with padding that
    /// unmasks to zeros: strong evidence that it was wrapped under that key.
    fn network_key_reads_padded_handshake(&self, dg: &[u8]) -> bool {
        self.obf_key
            .and_then(|key| yip_obf::peek_strict(&key, dg))
            .is_some_and(|(ptype, _, pad)| is_handshake_type(ptype) && pad > 0)
    }

    /// Tell peer `idx`'s DAITA engine a datagram of `ptype` arrived under its
    /// session key.
    fn note_session_recv(&mut self, idx: usize, ptype: u8) {
        if let Some(engine) = &mut self.peers[idx].daita_engine {
            let now = std::time::Instant::now();
            let _ = engine.on_tunnel_recv(now);
            if ptype == yip_obf::JUNK_TYPE {
                let _ = engine.on_padding_recv(now);
            } else if ptype == PacketType::Data as u8 || ptype == PacketType::SteeredData as u8 {
                let _ = engine.on_normal_recv(now);
            }
        }
    }

    /// Whether this is a worker shard handed a handshake of type `ptype`.
    /// Shard 0 owns every handshake: only it has the membership to check the
    /// peer's certificate against, and only it shares new epochs with the
    /// other shards. A worker forwards handshakes to shard 0 before it gets
    /// here; whatever else reaches it is dropped, however it was classified.
    pub(super) fn worker_refuses_handshake(&self, ptype: u8) -> bool {
        let refuse = self.shard_id != 0 && is_handshake_type(ptype);
        if refuse {
            self.metrics.record_drop(1);
        }
        refuse
    }

    /// Build a plaintext JUNK decoy datagram `[JUNK_TYPE][random body]`. The
    /// caller's `obf_egress` pass wraps it once (network key for a
    /// handshake-burst dst, session key for an established-peer cover dst) —
    /// do NOT pre-obfuscate here, or it would be double-wrapped. Body length
    /// is random in `[JUNK_MIN_LEN, JUNK_MAX_LEN]`, drawn from `junk_rng`
    /// (content is irrelevant — masked once `obf_egress` wraps it). The
    /// receiver recovers `(JUNK_TYPE, _)` via a single `yip_obf::deobfuscate`
    /// and drops it (see `deobf_ingress`) — junk never touches
    /// Noise/AEAD/session state. Only meaningful on the obfuscation-enabled
    /// path (`begin_handshake` only calls this when `obf_key.is_some()`).
    #[expect(
        clippy::expect_used,
        reason = "JUNK_MIN_LEN and JUNK_MAX_LEN are small constants fitting u64/usize"
    )]
    pub(super) fn build_junk(&mut self) -> Vec<u8> {
        let lo = u64::try_from(JUNK_MIN_LEN).expect("JUNK_MIN_LEN fits u64");
        let hi = u64::try_from(JUNK_MAX_LEN).expect("JUNK_MAX_LEN fits u64");
        let len = usize::try_from(self.junk_rng.gen_range(lo, hi)).expect("gen_range in usize");
        let mut out = vec![0u8; 1 + len];
        out[0] = yip_obf::JUNK_TYPE;
        self.junk_rng.fill(&mut out[1..]);
        out
    }

    /// The obfuscation key to wrap an egress datagram to `dst` whose plaintext
    /// leads with `ptype`: the network `obf_key` for handshakes (pre-session);
    /// otherwise the current epoch obf key of the `Established` peer it is for:
    /// `owner`, or if that is unknown the first one at `dst`. Falls back to the network key when no session key is found (e.g. a
    /// gossip digest to a not-yet-`Established` root) so wrapping never silently
    /// drops a datagram.
    pub fn obf_key_for_egress(
        &self,
        owner: Option<usize>,
        dst: SocketAddr,
        ptype: u8,
    ) -> Option<[u8; 16]> {
        if is_handshake_type(ptype) {
            return self.obf_key;
        }
        let session = |p: &Peer| match &p.state {
            PeerSessionState::Established(epochs) => epochs.current_obf_key().or(p.session_obf_key),
            _ => None,
        };
        match owner.and_then(|i| self.peers.get(i)) {
            Some(p) => session(p),
            None => self
                .peers
                .iter()
                .filter(|p| p.endpoint == Some(dst))
                .find_map(session),
        }
        .or(self.obf_key)
    }

    /// Wrap every egress datagram in `dgs` in place via `yip_obf::obfuscate`
    /// (masked type + random-length zero padding), so the `PacketType` byte never appears on
    /// the wire. Datagrams addressed to a relay server carry a plaintext
    /// `yip_rendezvous::Message` rather than a `[PacketType][…]` tunnel
    /// datagram, so they are wrapped whole (no leading byte stripped) under the
    /// dedicated `yip_obf::RDV_TYPE` and the network `obf_key` (the server is
    /// never an `Established` peer, so it has no session key). Only called on
    /// the obfuscation-enabled path.
    ///
    /// Takes `&mut Vec` (not `&mut [_]`) so a datagram whose body can't fit
    /// the obf envelope's `u16` length field (#44 fail-soft: `obfuscate`
    /// returns `None` instead of panicking) can be dropped from `dgs`
    /// outright — unshippable, not merely emptied — rather than left behind
    /// as a stray zero-length datagram. `tick_gossip`'s digest chunking
    /// already keeps every gossip datagram well under this cap, so in
    /// practice this is defense-in-depth, not the expected path.
    ///
    /// All of `dgs` is for `egress_peer`, which this clears.
    pub(super) fn obf_egress(&mut self, dgs: &mut Vec<EgressDatagram>) {
        let owner = self.egress_peer.take();
        self.obf_egress_by(dgs, |_| owner);
    }

    /// [`obf_egress`](Self::obf_egress) for datagrams to several peers:
    /// `owner(n)` is the peer the `n`th is for, if known.
    pub(super) fn obf_egress_by(
        &mut self,
        dgs: &mut Vec<EgressDatagram>,
        owner: impl Fn(usize) -> Option<usize>,
    ) {
        // At most two relays (#386); copied out so the closure below does not
        // borrow `self` whole, and without allocating on this hot path.
        let servers = [
            self.rdv_server_addrs.first().copied(),
            self.rdv_server_addrs.get(1).copied(),
        ];
        // The primary relay's other addresses (#568): a NAT probe to one is
        // a relay message, chosen by what it is, not where it goes (a peer
        // may share the address).
        let probe_addrs = [
            self.nat.probe_addrs.first().copied(),
            self.nat.probe_addrs.get(1).copied(),
            self.nat.probe_addrs.get(2).copied(),
        ];
        let defense_active = self.traffic_defense.preset != yip_obf::TrafficDefensePreset::Off
            && !self.traffic_defense.buckets.is_empty();
        let max_budget = 1420.max(OBF_MTU_BUDGET);

        let mut n = 0;
        dgs.retain_mut(|d| {
            let owner = owner(n);
            n += 1;
            if d.bytes.is_empty() {
                return true;
            }
            let nat_probe = probe_addrs.contains(&Some(d.dst))
                && d.bytes.len() == yip_rendezvous::REFLECT_LEN
                && matches!(
                    yip_rendezvous::decode(&d.bytes),
                    Some(yip_rendezvous::Message::Reflect { .. })
                );
            if servers.contains(&Some(d.dst)) || nat_probe {
                let Some(key) = self.obf_key else {
                    return true;
                };
                let raw_wire = yip_obf::MIN_ENVELOPE + d.bytes.len();
                let pad = if defense_active {
                    let target_wire = yip_obf::round_to_bucket(
                        raw_wire,
                        &self.traffic_defense.buckets,
                        max_budget,
                    );
                    target_wire.saturating_sub(raw_wire)
                } else {
                    random_pad(obf_pad_max(yip_obf::RDV_TYPE, d.bytes.len() + 1))
                };
                let relay_offset = relay::RELAY_SEND_OVERHEAD_USIZE;
                let pad = if d.bytes.get(relay_offset..).is_some_and(|inner| {
                    inner.starts_with(&[
                        u8::from(PacketType::HandshakeFrag),
                        u8::from(PacketType::HandshakeResp),
                    ])
                }) && matches!(
                    yip_rendezvous::decode(&d.bytes),
                    Some(yip_rendezvous::Message::RelaySend { .. })
                ) {
                    pad.min(super::handshake::REPLY_FRAGMENT_PAD_MAX)
                } else {
                    pad
                };
                if yip_obf::obfuscate_into(
                    &key,
                    yip_obf::RDV_TYPE,
                    &d.bytes,
                    pad,
                    &mut self.obf_scratch,
                ) {
                    std::mem::swap(&mut d.bytes, &mut self.obf_scratch);
                    self.daita_stats.authentic_bytes_tx += raw_wire as u64;
                    self.daita_stats.padding_bytes_tx += pad as u64;
                    self.metrics.record_daita_padding(pad as u64);
                    true
                } else {
                    false
                }
            } else {
                let ptype = d.bytes[0];
                let Some(key) = self.obf_key_for_egress(owner, d.dst, ptype) else {
                    return true;
                };
                let body_len = d.bytes.len().saturating_sub(1);
                let raw_wire = yip_obf::MIN_ENVELOPE + body_len;
                let pad = if defense_active {
                    let target_wire = if ptype == yip_obf::JUNK_TYPE
                        && d.fate > 0
                        && self.traffic_defense.buckets.contains(&(d.fate as usize))
                    {
                        let tw = d.fate as usize;
                        d.fate = 0;
                        tw
                    } else if ptype == yip_obf::JUNK_TYPE && body_len == 0 {
                        let mut valid_buckets = [0usize; 8];
                        let mut valid_count = 0usize;
                        for &b in &self.traffic_defense.buckets {
                            if b <= max_budget && valid_count < valid_buckets.len() {
                                valid_buckets[valid_count] = b;
                                valid_count += 1;
                            }
                        }
                        if valid_count == 0 {
                            max_budget
                        } else {
                            let idx = usize::try_from(
                                self.junk_rng.gen_range(0, (valid_count - 1) as u64),
                            )
                            .unwrap_or(0);
                            valid_buckets[idx]
                        }
                    } else {
                        yip_obf::round_to_bucket(
                            raw_wire,
                            &self.traffic_defense.buckets,
                            max_budget,
                        )
                    };
                    target_wire.saturating_sub(raw_wire)
                } else {
                    random_pad(obf_pad_max(ptype, d.bytes.len()))
                };
                // #566: a cookie reply must stay no larger than the Init it
                // answers, so its padding is drawn within that bound (never
                // drawn wide and then clamped, which would pile replies up
                // at the cap).
                let pad = if ptype == PacketType::HandshakeCookie as u8 {
                    self.cookie_reply_pad(raw_wire, defense_active)
                } else if ptype == u8::from(PacketType::HandshakeFrag)
                    && d.bytes.get(1) == Some(&u8::from(PacketType::HandshakeResp))
                {
                    pad.min(super::handshake::REPLY_FRAGMENT_PAD_MAX)
                } else {
                    pad
                };
                if yip_obf::obfuscate_into(&key, ptype, &d.bytes[1..], pad, &mut self.obf_scratch) {
                    std::mem::swap(&mut d.bytes, &mut self.obf_scratch);
                    if ptype == yip_obf::JUNK_TYPE {
                        self.daita_stats.decoy_packets_tx += 1;
                        self.daita_stats.decoy_bytes_tx += (raw_wire + pad) as u64;
                        self.metrics.record_daita_decoy(1, (raw_wire + pad) as u64);
                    } else {
                        self.daita_stats.authentic_bytes_tx += raw_wire as u64;
                        self.daita_stats.padding_bytes_tx += pad as u64;
                        self.metrics.record_daita_padding(pad as u64);
                    }
                    true
                } else {
                    false
                }
            }
        });
    }

    /// #566: the padding of an obfuscated cookie reply whose unpadded wire
    /// length is `raw_wire`. Uniform up to [`COOKIE_REPLY_MAX_WIRE`] (or the
    /// Init's length, if smaller). With traffic-defense buckets, a bucket
    /// drawn uniformly from those that fit under that bound, else from
    /// those no larger than the Init, so the reply stays on a bucket. Only
    /// when no bucket fits under the Init's length is it padded off-bucket.
    /// The Init's length is its plaintext length (`cookie_reply_cap`),
    /// which its own obfuscation only adds to.
    pub(super) fn cookie_reply_pad(&mut self, raw_wire: usize, defense_active: bool) -> usize {
        let limit = self.cookie_reply_cap.max(raw_wire);
        let soft = COOKIE_REPLY_MAX_WIRE.min(limit).max(raw_wire);
        if defense_active {
            let fits = |hi: usize, buckets: &[usize]| -> Vec<usize> {
                buckets
                    .iter()
                    .copied()
                    .filter(|&b| b >= raw_wire && b <= hi)
                    .collect()
            };
            let mut choices = fits(soft, &self.traffic_defense.buckets);
            if choices.is_empty() {
                choices = fits(limit, &self.traffic_defense.buckets);
            }
            if !choices.is_empty() {
                let last = u64::try_from(choices.len() - 1).unwrap_or(0);
                let i = usize::try_from(self.junk_rng.gen_range(0, last)).unwrap_or(0);
                return choices[i] - raw_wire;
            }
        }
        random_pad(soft - raw_wire)
    }

    /// Obfuscate egress datagrams and apply micro-jitter scheduling to outbound data datagrams.
    pub(super) fn obf_egress_with_jitter(&mut self, dgs: &mut Vec<EgressDatagram>, now_ms: u64) {
        let mut are_data = Vec::with_capacity(dgs.len());
        for d in dgs.iter() {
            are_data.push(d.bytes.first().is_some_and(|&b| {
                b == crate::handshake::PacketType::Data as u8
                    || b == crate::handshake::PacketType::SteeredData as u8
            }));
        }
        self.obf_egress(dgs);
        self.apply_egress_jitter(dgs, &are_data, now_ms);
    }

    /// Apply micro-jitter scheduling to unobfuscated outbound datagrams.
    pub(super) fn jitter_unobfuscated_egress(
        &mut self,
        dgs: &mut Vec<EgressDatagram>,
        now_ms: u64,
    ) {
        let mut are_data = Vec::with_capacity(dgs.len());
        for d in dgs.iter() {
            are_data.push(d.bytes.first().is_some_and(|&b| {
                b == crate::handshake::PacketType::Data as u8
                    || b == crate::handshake::PacketType::SteeredData as u8
            }));
        }
        self.apply_egress_jitter(dgs, &are_data, now_ms);
    }

    /// Schedule or immediately dispatch outbound datagrams according to `traffic_defense.jitter_max_ms`.
    pub(super) fn apply_egress_jitter(
        &mut self,
        dgs: &mut Vec<EgressDatagram>,
        are_data: &[bool],
        now_ms: u64,
    ) {
        let jitter_max = self.traffic_defense.jitter_max_ms;
        if jitter_max == 0 {
            if !self.scheduled_egress.is_empty() {
                self.drain_scheduled_egress(now_ms, dgs);
            }
            return;
        }

        let mut immediate = Vec::with_capacity(dgs.len());
        for (dg, &is_data) in dgs.drain(..).zip(are_data.iter()) {
            if !is_data {
                immediate.push(dg);
                continue;
            }
            let delta = self.junk_rng.gen_range(0, jitter_max);
            if delta == 0 {
                immediate.push(dg);
            } else {
                let deliver_after_ms = now_ms.saturating_add(delta);
                self.queue_scheduled_egress(dg, deliver_after_ms, &mut immediate);
            }
        }
        self.drain_scheduled_egress(now_ms, &mut immediate);
        *dgs = immediate;
    }

    /// Wrap a single datagram under the obfuscation envelope (matching `obf_egress`),
    /// used in tests to verify datagram wire sizes under obfuscation.
    #[cfg(test)]
    pub(super) fn obf_envelope(&mut self, pkt: Vec<u8>, _now: u64) -> Vec<u8> {
        let dst = self
            .peers
            .first()
            .and_then(|p| p.endpoint)
            .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
        let mut dgs = vec![EgressDatagram {
            fate: 0,
            dst,
            bytes: pkt,
            df_clear: false,
        }];
        self.obf_egress(&mut dgs);
        dgs.pop().map(|d| d.bytes).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::testutil::*;

    // ── M2 roaming: deobf_ingress trial fallback ────────────────────────────

    /// Build an obf-on `PeerManager` with a single `Established` peer at a
    /// known endpoint and a known `session_obf_key`, plus a plaintext
    /// `[Data][body]` datagram as `deobf_ingress` would return it — the
    /// shared fixture for the roaming trial-fallback tests below. Both
    /// obfuscation keys are the same on every run.
    fn established_obf_peer_with_data() -> (PeerManager, [u8; 16], Vec<u8>) {
        established_obf_peer_with_ids([31u8; 32], [32u8; 32], [30u8; 32])
    }

    /// [`established_obf_peer_with_data`] with the given static keys, for
    /// tests that run a real handshake over it.
    fn established_obf_peer_with_ids(
        local_priv: [u8; 32],
        local_pub: [u8; 32],
        peer_pub: [u8; 32],
    ) -> (PeerManager, [u8; 16], Vec<u8>) {
        const TAG: u64 = 0x9999_1111_2222_3333;
        let peer_ep: SocketAddr = "10.0.0.30:3030".parse().unwrap();
        let peer = PeerConfig {
            public_key: peer_pub,
            ..peer_cfg(30, "10.0.0.30:3030")
        };
        let mut pm = PeerManager::new(
            local_priv,
            local_pub,
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_obf_psk(Some([0xCCu8; 32]));

        let dp = fake_established_dataplane_with_hp_key(TAG, peer_ep, true, Some([0x5E; 16]));
        let sess = dp.obf_key().unwrap();
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].session_obf_key = Some(sess);
        pm.by_tag.insert(TAG, 0);

        let mut plaintext = vec![PacketType::Data as u8];
        plaintext.extend_from_slice(&[0x55u8; 40]);
        (pm, sess, plaintext)
    }

    /// #388: the envelope has no integrity check, so some handshakes from a
    /// new source happen to unmask under an established peer's session key to
    /// a session packet type. Those must still be read as handshakes (network
    /// key first), not handed to that peer as data.
    #[test]
    fn handshake_that_a_session_key_would_claim_is_still_a_handshake() {
        let (mut pm, sess, _) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let body = vec![0x77u8; 300];
        let claimed = (0..2_000_000)
            .find_map(|_| {
                let dg = yip_obf::obfuscate(&net, PacketType::HandshakeInit as u8, &body, 0)?;
                match yip_obf::peek_header(&sess, &dg) {
                    Some((t, _)) if is_session_type(t) => Some(dg),
                    _ => None,
                }
            })
            .expect("a nonce whose header the session key misreads");
        let stranger: SocketAddr = "203.0.113.200:5000".parse().unwrap();
        let out = pm
            .deobf_ingress_at(stranger, &claimed, 0)
            .expect("dispatchable");
        assert_eq!(out[0], PacketType::HandshakeInit as u8);
        assert_eq!(&out[1..], &body[..]);
    }

    /// #388: trying established peers' keys on datagrams from unknown sources
    /// is capped per second; past the cap they are dropped, and a roamed peer
    /// gets through again in the next window.
    #[test]
    fn only_session_traffic_types_count_as_session_types() {
        for t in [
            PacketType::Data,
            PacketType::Control,
            PacketType::EncryptedControl,
            PacketType::Gossip,
        ] {
            assert!(is_session_type(t as u8), "type {}", t as u8);
        }
        for t in [
            PacketType::HandshakeInit,
            PacketType::HandshakeResp,
            PacketType::HandshakeFrag,
            PacketType::HandshakeCookie,
            PacketType::HandshakeInitCookie,
        ] {
            assert!(!is_session_type(t as u8), "type {}", t as u8);
            assert!(is_handshake_type(t as u8), "type {}", t as u8);
        }
        assert!(!is_session_type(yip_obf::JUNK_TYPE));
    }

    /// #388: a datagram from a known peer's endpoint that its keys did not
    /// open is not tried against that peer again in the roaming trial.
    #[test]
    fn roaming_trial_skips_the_peer_already_tried_by_endpoint() {
        let (mut pm, _sess, _plaintext) = established_obf_peer_with_data();
        let ep = pm.peers[0].endpoint.unwrap();
        assert!(pm.deobf_ingress_at(ep, &[0xABu8; 64], 5_000).is_none());
        assert_eq!(pm.roam_keys_tried, 0);
        let roamed: SocketAddr = "198.51.100.231:41111".parse().unwrap();
        assert!(pm.deobf_ingress_at(roamed, &[0xABu8; 64], 5_000).is_none());
        assert!(pm.roam_keys_tried >= 1, "an unknown source is trialled");
    }

    #[test]
    fn roaming_trial_is_budgeted_per_second() {
        let (mut pm, sess, plaintext) = established_obf_peer_with_data();
        let obf = yip_obf::obfuscate(&sess, PacketType::Data as u8, &plaintext[1..], 0).unwrap();
        let roamed: SocketAddr = "198.51.100.231:41111".parse().unwrap();
        assert!(pm.deobf_ingress_at(roamed, &obf, 5_000).is_some());
        pm.roam_keys_tried = ROAM_TRIAL_KEYS_PER_SEC;
        assert!(
            pm.deobf_ingress_at(roamed, &obf, 5_500).is_none(),
            "over budget"
        );
        assert!(
            pm.deobf_ingress_at(roamed, &obf, 6_000).is_some(),
            "next window"
        );
        assert_eq!(pm.roam_keys_tried, 1);
    }

    /// With obfuscation on, a `Data` datagram obfuscated under an
    /// `Established` peer's session key, but arriving from a source that does
    /// NOT match that peer's recorded `endpoint` (the peer roamed to a new
    /// NAT mapping), still deobfuscates: step (a)'s endpoint fast-path misses,
    /// but the (a') roaming trial fallback tries every `Established` peer's
    /// session key and finds this one.
    #[test]
    fn deobf_finds_roamed_peer_session_key_by_trial() {
        let (mut pm, sess, plaintext) = established_obf_peer_with_data();
        let obf = yip_obf::obfuscate(&sess, PacketType::Data as u8, &plaintext[1..], 0)
            .expect("small test body fits u16");
        let roamed: SocketAddr = "198.51.100.231:41111".parse().unwrap();
        assert_ne!(
            pm.peers[0].endpoint,
            Some(roamed),
            "fixture invariant: the roamed src must not match the peer's endpoint"
        );

        let out = pm.deobf_ingress(roamed, &obf);
        assert_eq!(
            out.as_deref(),
            Some(plaintext.as_slice()),
            "roamed peer's data must deobfuscate via the trial fallback"
        );
    }

    /// A datagram that decodes under no known key at all — not the (a)
    /// endpoint match, not the (a') trial over `Established` peers' session
    /// keys, not the (b) network key — is dropped, never mis-dispatched.
    #[test]
    fn deobf_trial_does_not_accept_foreign_datagram() {
        let (mut pm, _sess, _plaintext) = established_obf_peer_with_data();
        let garbage = vec![0xABu8; 64];
        let src: SocketAddr = "203.0.113.9:9".parse().unwrap();
        assert!(
            pm.deobf_ingress(src, &garbage).is_none(),
            "a datagram under no known session key must not deobfuscate"
        );
    }

    /// (3b-a) `build_junk()` produces a PLAINTEXT `[JUNK_TYPE][body]`
    /// datagram, `JUNK_MIN_LEN..=JUNK_MAX_LEN` bytes of body — it must NOT
    /// pre-obfuscate, since the caller's `obf_egress` pass wraps it exactly
    /// once (double-wrapping would defeat the JUNK_TYPE recognition on
    /// ingress; see `single_wrap_...` below for the full round-trip).
    #[test]
    fn build_junk_roundtrips_to_junk_type() {
        let peer = peer_cfg(5, "10.0.0.5:5000");
        let mut pm = PeerManager::new(
            [1u8; 32],
            [2u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );

        let dg = pm.build_junk();
        assert_eq!(
            dg[0],
            yip_obf::JUNK_TYPE,
            "leading byte is the plaintext JUNK_TYPE"
        );
        let body_len = dg.len() - 1;
        assert!(
            (JUNK_MIN_LEN..=JUNK_MAX_LEN).contains(&body_len),
            "body length is within [JUNK_MIN_LEN, JUNK_MAX_LEN], got {body_len}"
        );
    }

    /// The caller accumulates a burst of TUN packets in one egress batch. Each
    /// datagram must be wrapped exactly once, or only the last packet of the
    /// burst can be unwrapped by the peer.
    #[test]
    fn every_packet_of_a_tun_burst_is_wrapped_once() {
        let (mut pm_a, mut pm_b, ep_a, _ep_b, _, _) =
            established_pm_pair_with_obf(1_000_000, [0x5Au8; 32]);
        let pkt = dummy_tun_pkt();
        let mut batch = Vec::new();
        for _ in 0..8 {
            pm_a.on_tun_into(&pkt, 1, &mut batch);
        }
        assert!(batch.len() >= 8);
        for dg in &batch {
            assert!(
                pm_b.deobf_ingress(ep_a, &dg.bytes)
                    .is_some_and(|plain| plain[0] == PacketType::Data as u8),
                "datagram does not unwrap to tunnel data"
            );
        }
    }

    /// (3b-b) With obfuscation on, a junk datagram sent from an `Established`
    /// peer's source (session-keyed) is silently dropped by `on_udp`: no
    /// egress, and the peer's session state is left completely untouched.
    #[test]
    fn obf_on_session_keyed_junk_is_dropped_state_unchanged() {
        const TAG: u64 = 0xABCD_EF01;
        let peer_ep: SocketAddr = "10.0.0.6:6000".parse().unwrap();
        let peer = peer_cfg(6, "10.0.0.6:6000");
        let mut pm = PeerManager::new(
            [3u8; 32],
            [4u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_obf_psk(Some([0x66u8; 32]));

        let dp = fake_established_dataplane_with_obf(TAG, peer_ep, true);
        let sess = dp.obf_key().unwrap();
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].session_obf_key = Some(sess);
        pm.by_tag.insert(TAG, 0);

        // `build_junk()` itself is plaintext now (single-wrapped by
        // `obf_egress` on the real egress path); reproduce that one wrap by
        // hand here to get wire-format bytes for `on_udp`'s ingress test.
        let plain = pm.build_junk();
        let junk = yip_obf::obfuscate(&sess, yip_obf::JUNK_TYPE, &plain[1..], 0)
            .expect("small test body fits u16");
        let before_tag = pm.by_tag.get(&TAG).copied();

        let out = pm.on_udp(peer_ep, &junk, 0);
        assert!(
            matches!(out, DispatchOut::None),
            "session-keyed junk must be dropped, not dispatched"
        );
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
        assert_eq!(
            pm.peers[0].session_obf_key,
            Some(sess),
            "session obf key untouched by a dropped junk datagram"
        );
        assert_eq!(pm.by_tag.get(&TAG).copied(), before_tag, "by_tag untouched");
    }

    /// (3b-c) With obfuscation on, a junk datagram from an entirely unknown
    /// source (no `Established` peer at that address, so it can only unmask
    /// under the network `obf_key`) is dropped with no panic and no peer
    /// admitted.
    #[test]
    fn obf_on_network_keyed_junk_from_unknown_src_is_dropped_no_panic() {
        let peer = peer_cfg(7, "10.0.0.7:7000");
        let mut pm = PeerManager::new(
            [5u8; 32],
            [6u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let psk = [0x88u8; 32];
        pm.set_obf_psk(Some(psk));
        let obf_key = yip_obf::derive_key(&psk);

        // Same rationale as the session-keyed test above: `build_junk()` is
        // plaintext, so wrap it once by hand to get wire-format bytes.
        let plain = pm.build_junk();
        let junk = yip_obf::obfuscate(&obf_key, yip_obf::JUNK_TYPE, &plain[1..], 0)
            .expect("small test body fits u16");
        let src: SocketAddr = "203.0.113.55:5555".parse().unwrap();
        assert!(matches!(pm.on_udp(src, &junk, 0), DispatchOut::None));
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(pm.by_tag.is_empty());
    }

    /// (3b-d) With obfuscation OFF (`obf_key: None`), the `JUNK_TYPE` drop arm
    /// lives entirely inside `deobf_ingress`, which is never reached — a
    /// junk-shaped datagram (leading byte == `JUNK_TYPE`, which is not a
    /// recognized plaintext `PacketType`) takes the exact unchanged 2a/2b/2c
    /// plaintext path (falls into `handle_data_or_control`, finds no matching
    /// peer, drops with no panic) rather than being specially recognized.
    #[test]
    fn obf_off_junk_shaped_datagram_takes_unchanged_plaintext_path() {
        let peer = peer_cfg(8, "10.0.0.8:8000");
        let mut pm = PeerManager::new(
            [7u8; 32],
            [8u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        // No set_obf_psk ⇒ obf_key is None ⇒ deobf_ingress/build_junk's JUNK
        // handling is never consulted.
        assert!(pm.obf_key.is_none());

        let mut dg = vec![yip_obf::JUNK_TYPE];
        dg.extend_from_slice(&[0u8; 16]);
        let src: SocketAddr = "203.0.113.66:6666".parse().unwrap();
        assert!(matches!(pm.on_udp(src, &dg, 0), DispatchOut::None));
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    }

    /// Split a handshake datagram into fragments and mask each one exactly as
    /// egress to `dst` does.
    fn masked_fragments(pm: &mut PeerManager, dst: SocketAddr, full: &[u8]) -> Vec<Vec<u8>> {
        let mut dgs: Vec<EgressDatagram> =
            yip_wire::fragment::chunk_handshake_datagram(full, 600, 7)
                .into_iter()
                .map(|bytes| EgressDatagram {
                    fate: 0,
                    dst,
                    bytes,
                    df_clear: false,
                })
                .collect();
        assert!(dgs.len() > 1, "the handshake must actually be fragmented");
        pm.obf_egress(&mut dgs);
        dgs.into_iter().map(|d| d.bytes).collect()
    }

    /// #327: the Init arrives as masked fragments and still produces a response.
    #[test]
    fn fragmented_init_establishes_with_obfuscation() {
        let psk = [0x27u8; 32];
        let (kp_a, kp_b) = (
            yip_crypto::generate_keypair(),
            yip_crypto::generate_keypair(),
        );
        let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let build = |kp: &yip_crypto::Keypair, remote: &yip_crypto::Keypair, ep| {
            let (ek, _) = yip_crypto::derive_pq_keypair(
                &remote.private,
                yip_crypto::PqKemAlgorithm::MlKem768,
            );
            let peer = PeerConfig {
                public_key: remote.public,
                endpoint: Some(ep),
                alias: None,
                kem: None,
                pq_public_key: Some(ek.as_bytes().to_vec()),
            };
            let mut pm = PeerManager::new(
                kp.private,
                kp.public,
                &[peer],
                TunnelMode::L3Tun,
                None,
                None,
                false,
            );
            pm.set_obf_psk(Some(psk));
            pm
        };
        let mut pm_a = build(&kp_a, &kp_b, ep_b);
        let mut pm_b = build(&kp_b, &kp_a, ep_a);

        let mut init = pm_a
            .begin_handshake(0, ep_b, false, 0)
            .expect("handshake starts");
        init.retain(|d| d.bytes[0] != yip_obf::JUNK_TYPE);
        assert!(init.len() > 1);
        assert_eq!(
            single_handshake(&init)[0],
            u8::from(PacketType::HandshakeInit)
        );
        pm_a.obf_egress(&mut init);
        let mut resp = Vec::new();
        for frag in init {
            assert!(resp.is_empty(), "responded before the last fragment");
            if let DispatchOut::Udp(e) | DispatchOut::Both(_, e) = pm_b.on_udp(ep_a, &frag.bytes, 0)
            {
                resp.extend_from_slice(e);
            }
        }
        assert!(!resp.is_empty(), "a fragmented init must be answered");
        for datagram in resp {
            pm_a.on_udp(ep_b, &datagram.bytes, 0);
        }
        assert!(established_tag(&pm_a, 0).is_some());
        assert_eq!(established_tag(&pm_a, 0), established_tag(&pm_b, 0));
    }

    /// #327: fragments of a rekey sent to an `Established` peer use the network
    /// key, like the whole handshake would, and the peer accepts them.
    #[test]
    fn rekey_fragments_between_established_peers_use_the_network_key() {
        let psk = [0x28u8; 32];
        let (mut pm_a, mut pm_b, ep_a, ep_b, _, _) = established_pm_pair_with_obf(u64::MAX, psk);
        let mut full = vec![PacketType::HandshakeInit as u8];
        full.extend_from_slice(&[0x5Au8; 1500]);
        let plain = yip_wire::fragment::chunk_handshake_datagram(&full, 600, 7);

        let masked = masked_fragments(&mut pm_a, ep_b, &full);
        for (dg, want) in masked.iter().zip(&plain) {
            let (ptype, _) = yip_obf::deobfuscate(&yip_obf::derive_key(&psk), dg)
                .expect("fragment is masked with the network key");
            assert_eq!(ptype, PacketType::HandshakeFrag as u8);
            assert_eq!(pm_b.deobf_ingress(ep_a, dg).as_ref(), Some(want));
        }
    }

    // ── #472: which key wrapped a datagram ──────────────────────────────────
    //
    // These build envelopes with a chosen nonce, so each search below walks
    // nonces 0, 1, 2, ... and is deterministic for the keys at hand.

    /// The envelope keystream for `nonce`: SipHash24(key, nonce ‖ counter_be)
    /// per 8-byte block, as `yip_obf` builds it.
    fn keystream_at(key: &[u8; 16], nonce: u64, n: usize) -> Vec<u8> {
        use std::hash::Hasher;
        let mut out = Vec::with_capacity(n + 8);
        let mut counter = 0u64;
        while out.len() < n {
            let mut h = siphasher::sip::SipHasher24::new_with_key(key);
            h.write(&nonce.to_be_bytes());
            h.write(&counter.to_be_bytes());
            out.extend_from_slice(&h.finish().to_be_bytes());
            counter += 1;
        }
        out.truncate(n);
        out
    }

    /// An envelope of `(ptype, body)` with `pad` padding under `key` and
    /// `nonce`, byte for byte what `yip_obf::obfuscate` would send.
    fn wrap_at(key: &[u8; 16], nonce: u64, ptype: u8, body: &[u8], pad: usize) -> Vec<u8> {
        let mut region = vec![ptype];
        region.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        region.extend_from_slice(body);
        region.resize(region.len() + pad, 0);
        let ks = keystream_at(key, nonce, region.len());
        let mut dg = nonce.to_be_bytes().to_vec();
        dg.extend(region.iter().zip(ks).map(|(b, k)| b ^ k));
        dg
    }

    /// The type a key reads, and how many bytes it leaves after the body
    /// (`None` when the length overruns the datagram).
    fn reading(key: &[u8; 16], dg: &[u8]) -> Option<(u8, usize)> {
        yip_obf::peek_header(key, dg).map(|(t, len)| (t, dg.len() - yip_obf::NONCE_LEN - 3 - len))
    }

    /// `plain` (type byte and body) wrapped under `key` with `pad` padding, at
    /// the first nonce where `misread` holds for what `other` reads.
    fn wrap_where(
        key: &[u8; 16],
        other: &[u8; 16],
        plain: &[u8],
        pad: usize,
        misread: impl Fn(u8, usize) -> bool,
    ) -> Vec<u8> {
        (0..10_000_000u64)
            .map(|n| wrap_at(key, n, plain[0], &plain[1..], pad))
            .find(|dg| reading(other, dg).is_some_and(|(t, rest)| misread(t, rest)))
            .expect("a nonce the other key misreads")
    }

    /// The first fragment of a rekey.
    fn rekey_fragment() -> Vec<u8> {
        let mut full = vec![PacketType::HandshakeInit as u8];
        full.extend_from_slice(&[0x5Au8; 1500]);
        let frag = yip_wire::fragment::chunk_handshake_datagram(&full, 600, 7).swap_remove(0);
        assert_eq!(frag[0], PacketType::HandshakeFrag as u8);
        frag
    }

    /// Each key is believed only for the types sent under it: junk under both,
    /// handshakes under the network key, session traffic under a session key.
    /// Junk under the network key ends the search before the roaming trial.
    #[test]
    fn each_key_is_believed_only_for_its_own_types() {
        let (mut pm, sess, _) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let ep = pm.peers[0].endpoint.unwrap();
        let roamed: SocketAddr = "198.51.100.77:4242".parse().unwrap();
        for ptype in 0..=yip_obf::JUNK_TYPE + 1 {
            let junk = ptype == yip_obf::JUNK_TYPE;
            let net_dg = wrap_at(&net, 1, ptype, &[7; 40], 16);
            let sess_dg = wrap_at(&sess, 1, ptype, &[7; 40], 16);
            for src in [ep, roamed] {
                let mut budget = 9;
                let by_net = matches!(
                    pm.read_envelope(src, &net_dg, &mut budget),
                    Reading::Network { key, ptype: t } if key == net && t == ptype
                );
                assert_eq!(by_net, junk || is_handshake_type(ptype), "type {ptype}");
                assert_eq!(budget == 9, by_net || src == ep, "type {ptype}");
                let by_sess = matches!(
                    pm.read_envelope(src, &sess_dg, &mut 9),
                    Reading::Session { idx: 0, key, ptype: t } if key == sess && t == ptype
                );
                assert_eq!(by_sess, junk || is_session_type(ptype), "type {ptype}");
                assert_eq!(
                    pm.deobf_ingress(src, &net_dg).is_some(),
                    is_handshake_type(ptype)
                );
                assert_eq!(
                    pm.deobf_ingress(src, &sess_dg).is_some(),
                    is_session_type(ptype)
                );
            }
        }
    }

    /// #472: a network-key fragment from an established peer's endpoint that
    /// its session key reads as session traffic is still the fragment. On the
    /// old path the session key claimed it and the fragment was lost. (Implied
    /// padding of 1-7 bytes is skipped: those could unmask to zeros by chance.)
    #[test]
    fn rekey_fragment_a_session_key_misreads_is_still_the_fragment() {
        let (mut pm, sess, _) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let ep = pm.peers[0].endpoint.unwrap();
        let frag = rekey_fragment();
        let dg = wrap_where(&net, &sess, &frag, 16, |t, rest| {
            is_session_type(t) && (rest == 0 || rest >= 8)
        });
        assert!(yip_obf::deobfuscate(&sess, &dg).is_some_and(|(t, _)| is_session_type(t)));
        assert_eq!(pm.deobf_ingress(ep, &dg), Some(frag));
    }

    /// #472: the same when the session key reads it as a decoy, which used to
    /// drop it.
    #[test]
    fn rekey_fragment_a_session_key_reads_as_junk_is_still_the_fragment() {
        let (mut pm, sess, _) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let ep = pm.peers[0].endpoint.unwrap();
        let frag = rekey_fragment();
        let dg = wrap_where(&net, &sess, &frag, 16, |t, rest| {
            t == yip_obf::JUNK_TYPE && (rest == 0 || rest >= 8)
        });
        assert_eq!(pm.deobf_ingress(ep, &dg), Some(frag));
    }

    /// #472: a session-key reading with no padding left over passes the
    /// padding check by construction. A padded handshake under the network key
    /// then wins.
    #[test]
    fn unpadded_session_reading_gives_way_to_a_padded_handshake() {
        let (mut pm, sess, _) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let ep = pm.peers[0].endpoint.unwrap();
        let body = [0x42u8; 100];
        // The session key's length field reads `body.len() + pad` exactly when
        // the two keystreams differ there by `body.len() ^ (body.len() + pad)`.
        let (dg, _) = (0..10_000_000u64)
            .find_map(|n| {
                let probe = wrap_at(&net, n, PacketType::HandshakeFrag as u8, &body, 0);
                let (t, len) = yip_obf::peek_header(&sess, &[&probe[..], &[0u8; 65_536]].concat())?;
                let pad = len
                    .checked_sub(body.len())
                    .filter(|p| (1..=600).contains(p))?;
                is_session_type(t).then(|| {
                    let dg = wrap_at(&net, n, PacketType::HandshakeFrag as u8, &body, pad);
                    (dg, pad)
                })
            })
            .expect("a nonce whose session reading has no padding");
        let (t, _, pad) = yip_obf::peek_strict(&sess, &dg).expect("strictly plausible");
        assert!(is_session_type(t));
        assert_eq!(pad, 0);
        let mut want = vec![PacketType::HandshakeFrag as u8];
        want.extend_from_slice(&body);
        assert_eq!(pm.deobf_ingress(ep, &dg), Some(want));
    }

    /// #472: and the other way: a real session packet with no padding stays
    /// session traffic when the network key reads it as a handshake that
    /// carries no padding either (no evidence for the network key).
    #[test]
    fn unpadded_session_packet_beats_an_unpadded_handshake_reading() {
        let (mut pm, sess, plaintext) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let ep = pm.peers[0].endpoint.unwrap();
        // With the fixture's keys, the two keystreams agree on the length field
        // at this nonce, so neither key leaves padding (checked below).
        let dg = wrap_at(&sess, 2_259_357, plaintext[0], &plaintext[1..], 0);
        assert!(reading(&net, &dg).is_some_and(|(t, rest)| is_handshake_type(t) && rest == 0));
        assert_eq!(pm.deobf_ingress(ep, &dg), Some(plaintext));
    }

    /// #472: a roamed peer's session packet that the network key reads as a
    /// handshake, with padding that is not zeros, still reaches the roaming
    /// trial. On the old path it was taken for a handshake.
    #[test]
    fn roamed_session_packet_the_network_key_misreads_is_still_session_traffic() {
        let (mut pm, sess, plaintext) = established_obf_peer_with_data();
        let net = pm.obf_key.expect("obf on");
        let dg = wrap_where(&sess, &net, &plaintext, 0, |t, rest| {
            is_handshake_type(t) && rest >= 8
        });
        assert!(yip_obf::deobfuscate(&net, &dg).is_some_and(|(t, _)| is_handshake_type(t)));
        let roamed: SocketAddr = "198.51.100.77:4242".parse().unwrap();
        assert_eq!(pm.deobf_ingress_at(roamed, &dg, 0), Some(plaintext));
    }

    // ── #472: worker shards leave handshakes to shard 0 ─────────────────────

    /// A worker shard (shard 1 of 2) with an established peer, a real rekey
    /// Init from that peer whose certificate advertises a route, and the
    /// network and session obfuscation keys.
    fn worker_and_rekey_init() -> (PeerManager, Vec<u8>, [u8; 16], [u8; 16]) {
        let local = yip_crypto::generate_keypair();
        let peer = yip_crypto::generate_keypair();
        yip_crypto::register_test_peer_key(local.public, local.private);
        let (mut pm, sess, _) =
            established_obf_peer_with_ids(local.private, local.public, peer.public);
        pm.set_num_shards(2);
        pm.set_shard_id(1);
        let mut cert = mk_cert(&test_ca(), peer.public, [9u8; 32]);
        cert.set_node_ipv4(std::net::Ipv4Addr::new(10, 66, 0, 2), 24);
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);
        let (_, init) = HandshakeState::start_initiator(
            &peer.private,
            &local.public,
            &crate::handshake::frame_init_payload(&cert_bytes),
        )
        .unwrap();
        assert_eq!(init[0], PacketType::HandshakeInit as u8);
        let net = pm.obf_key.expect("obf on");
        (pm, init, net, sess)
    }

    /// Whether peer 0 gained anything from a handshake: a new epoch (in place
    /// or queued for the other shards) or certificate routes.
    fn took_handshake(pm: &mut PeerManager) -> bool {
        let PeerSessionState::Established(ref epochs) = pm.peers[0].state else {
            panic!("the session must survive");
        };
        let next = epochs.next.is_some();
        let pubkey = pm.peers[0].pubkey;
        next || !pm.route_table_v4.cert_routes_for(&pubkey).is_empty()
            || !pm.drain_new_epochs().is_empty()
            || pm
                .drain_shard_msgs()
                .any(|m| matches!(m, crate::sharding::ShardMsg::SessionEpoch(_)))
    }

    /// Any type the old worker check kept on the worker, at a nonce where the
    /// leftover bytes cannot unmask to zeros by chance.
    fn kept_on_worker(t: u8, rest: usize) -> bool {
        rest >= 8
            && (t == yip_obf::JUNK_TYPE
                || t == PacketType::Data as u8
                || t == PacketType::SteeredData as u8
                || t == PacketType::Control as u8)
    }

    /// #472: a fragment the session key misreads as data goes to shard 0.
    #[test]
    fn worker_forwards_a_fragment_the_session_key_misreads() {
        let (mut pm, _, net, sess) = worker_and_rekey_init();
        let ep = pm.peers[0].endpoint.unwrap();
        let dg = wrap_where(&net, &sess, &rekey_fragment(), 16, kept_on_worker);
        assert!(pm.is_shard0_control_datagram(ep, &dg));
        assert!(matches!(pm.on_udp(ep, &dg, 0), DispatchOut::None));
        assert!(!took_handshake(&mut pm));
    }

    /// #472: so does a whole Init, and a worker handed it anyway installs no
    /// epoch and no routes. Shard 0 takes the same datagram.
    #[test]
    fn worker_forwards_an_init_the_session_key_misreads() {
        let (mut pm, init, net, sess) = worker_and_rekey_init();
        let ep = pm.peers[0].endpoint.unwrap();
        let dg = wrap_where(&net, &sess, &init, 16, kept_on_worker);
        assert!(pm.is_shard0_control_datagram(ep, &dg));
        assert!(matches!(pm.on_udp(ep, &dg, 0), DispatchOut::None));
        assert!(!took_handshake(&mut pm));

        pm.set_shard_id(0);
        assert!(matches!(pm.on_udp(ep, &dg, 0), DispatchOut::Udp(_)));
        assert!(took_handshake(&mut pm));
    }

    /// #472: the worker's refusal alone, with nothing asked of
    /// `is_shard0_control_datagram`: an Init, whole or in fragments, with
    /// obfuscation on or off. The fragments must not reach the reassembler.
    #[test]
    fn worker_refuses_an_init_handed_to_it() {
        for (obf, max_len) in [(true, 4_000), (true, 600), (false, 4_000), (false, 600)] {
            let (mut pm, init, net, _) = worker_and_rekey_init();
            let ep = pm.peers[0].endpoint.unwrap();
            if !obf {
                pm.set_obf_psk(None);
            }
            let dgs: Vec<Vec<u8>> = yip_wire::fragment::chunk_handshake_datagram(&init, max_len, 7)
                .iter()
                .map(|p| match obf {
                    true => yip_obf::obfuscate(&net, p[0], &p[1..], 16).unwrap(),
                    false => p.clone(),
                })
                .collect();
            assert_eq!(dgs.len() > 1, max_len == 600);
            for dg in &dgs {
                assert!(matches!(pm.on_udp(ep, dg, 0), DispatchOut::None));
            }
            assert!(!took_handshake(&mut pm), "obf {obf}, max {max_len}");

            pm.set_shard_id(0);
            if dgs.len() > 1 {
                pm.on_udp(ep, dgs.last().unwrap(), 0);
                assert!(!took_handshake(&mut pm), "the worker kept fragments");
            }
            for dg in &dgs {
                pm.on_udp(ep, dg, 0);
            }
            assert!(took_handshake(&mut pm), "obf {obf}, max {max_len}");
        }
    }

    /// #472: a worker refuses a response too, and leaves its state alone.
    #[test]
    fn worker_refuses_a_handshake_response_handed_to_it() {
        let local = yip_crypto::generate_keypair();
        let peer = yip_crypto::generate_keypair();
        yip_crypto::register_test_peer_key(peer.public, peer.private);
        let ep: SocketAddr = "10.0.0.30:3030".parse().unwrap();
        let cfg = PeerConfig {
            public_key: peer.public,
            pq_public_key: None,
            ..peer_cfg(30, "10.0.0.30:3030")
        };
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let init = pm.begin_handshake(0, ep, false, 0).unwrap();
        let (_, resp, _, _) =
            HandshakeState::start_responder(&peer.private, &single_handshake(&init), &[]).unwrap();
        pm.set_num_shards(2);
        pm.set_shard_id(1);
        assert!(matches!(pm.on_udp(ep, &resp, 1), DispatchOut::None));
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Handshaking(_)
        ));
        pm.set_shard_id(0);
        pm.on_udp(ep, &resp, 1);
        assert!(established_tag(&pm, 0).is_some());
    }

    /// #472: and a handshake delivered by a relay, whole or in fragments.
    #[test]
    fn worker_refuses_a_relayed_init_handed_to_it() {
        for max_len in [4_000, 600] {
            let local = yip_crypto::generate_keypair();
            let peer = yip_crypto::generate_keypair();
            yip_crypto::register_test_peer_key(local.public, local.private);
            let cfg = PeerConfig {
                public_key: peer.public,
                endpoint: None,
                ..peer_cfg(30, "10.0.0.30:3030")
            };
            let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg]);
            pm.set_num_shards(2);
            pm.set_shard_id(1);
            let (_, init) = HandshakeState::start_initiator(
                &peer.private,
                &local.public,
                &crate::handshake::frame_init_payload(&[]),
            )
            .unwrap();
            let dgs: Vec<Vec<u8>> = yip_wire::fragment::chunk_handshake_datagram(&init, max_len, 7)
                .iter()
                .map(|p| wrap_relay_deliver(&pm, p))
                .collect();
            for dg in &dgs {
                assert!(matches!(pm.on_udp(mock_server(), dg, 0), DispatchOut::None));
            }
            assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
            assert!(!pm.peers[0].relay);
            pm.set_shard_id(0);
            for dg in &dgs {
                pm.on_udp(mock_server(), dg, 0);
            }
            assert!(established_tag(&pm, 0).is_some(), "max {max_len}");
        }
    }

    #[test]
    fn deobf_ingress_trials_candidate_epoch_keys() {
        const TAG1: u64 = 0x1111_2222_3333_4444;
        const TAG2: u64 = 0x5555_6666_7777_8888;
        let peer_ep: SocketAddr = "10.0.0.40:4040".parse().unwrap();
        let peer = peer_cfg(40, "10.0.0.40:4040");
        let mut pm = PeerManager::new(
            [41u8; 32],
            [42u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_obf_psk(Some([0xEEu8; 32]));

        let dp_curr = fake_established_dataplane_with_obf(TAG1, peer_ep, true);
        let k_curr = dp_curr.obf_key().unwrap();
        let mut epochs = crate::epoch::EpochSet::new(Box::new(dp_curr), 0);

        let dp_next = fake_established_dataplane_with_obf(TAG2, peer_ep, true);
        let k_next = dp_next.obf_key().unwrap();
        assert_ne!(k_curr, k_next);

        epochs.install_next(Box::new(dp_next), [1u8; 32], vec![], None, 0);
        pm.peers[0].state = PeerSessionState::Established(Box::new(epochs));
        // pm.peers[0].session_obf_key is deliberately left None or pointing to k_curr
        pm.peers[0].session_obf_key = Some(k_curr);

        let plain = [PacketType::Data as u8, 1, 2, 3, 4, 5];
        let dg = yip_obf::obfuscate(&k_next, PacketType::Data as u8, &[1, 2, 3, 4, 5], 0).unwrap();

        // Datagram arriving from matching endpoint masked with next epoch key:
        let out = pm.deobf_ingress(peer_ep, &dg);
        assert_eq!(
            out.as_deref(),
            Some(plain.as_slice()),
            "packet masked with next epoch candidate key must deobfuscate on matching endpoint"
        );

        // Datagram arriving from roamed endpoint masked with next epoch key:
        let roamed_ep: SocketAddr = "198.51.100.99:5050".parse().unwrap();
        let out_roamed = pm.deobf_ingress(roamed_ep, &dg);
        assert_eq!(
            out_roamed.as_deref(),
            Some(plain.as_slice()),
            "packet masked with next epoch candidate key must deobfuscate on roamed endpoint"
        );
    }

    #[test]
    fn deobf_ingress_daita_tracking_normal_vs_control() {
        use std::time::Instant;
        use yip_obf::{DaitaEngine, DaitaProfile};

        let peer_ep: SocketAddr = "10.0.0.50:5050".parse().unwrap();
        let peer = peer_cfg(50, "10.0.0.50:5050");
        let mut pm = PeerManager::new(
            [51u8; 32],
            [52u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let key = [0x55u8; 16];
        let dp = fake_established_dataplane(5555, peer_ep);
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].session_obf_key = Some(key);

        let ctl_plain = [1, 2, 3];
        let ctl_dg = yip_obf::obfuscate(&key, PacketType::Control as u8, &ctl_plain, 0).unwrap();
        let data_plain = [4, 5, 6];
        let data_dg = yip_obf::obfuscate(&key, PacketType::Data as u8, &data_plain, 0).unwrap();

        // 1. Direct endpoint: Control must not trigger on_normal_recv; Data must trigger it.
        pm.peers[0].daita_engine =
            Some(DaitaEngine::new(DaitaProfile::Front, Instant::now()).unwrap());
        let out_ctl = pm.deobf_ingress(peer_ep, &ctl_dg);
        assert!(out_ctl.is_some());
        assert!(
            pm.peers[0]
                .daita_engine
                .as_ref()
                .unwrap()
                .next_timer_deadline()
                .is_none(),
            "Control datagram must not transition Front DAITA machine"
        );

        let out_data = pm.deobf_ingress(peer_ep, &data_dg);
        assert!(out_data.is_some());
        assert!(
            pm.peers[0]
                .daita_engine
                .as_ref()
                .unwrap()
                .next_timer_deadline()
                .is_some(),
            "Data datagram must transition Front DAITA machine"
        );

        // 2. Roamed endpoint: Control must not trigger on_normal_recv; Data must trigger it.
        let roamed_ep: SocketAddr = "198.51.100.77:7070".parse().unwrap();
        pm.peers[0].daita_engine =
            Some(DaitaEngine::new(DaitaProfile::Front, Instant::now()).unwrap());
        let out_roamed_ctl = pm.deobf_ingress(roamed_ep, &ctl_dg);
        assert!(out_roamed_ctl.is_some());
        assert!(
            pm.peers[0]
                .daita_engine
                .as_ref()
                .unwrap()
                .next_timer_deadline()
                .is_none(),
            "Roamed Control datagram must not transition Front DAITA machine"
        );

        let out_roamed_data = pm.deobf_ingress(roamed_ep, &data_dg);
        assert!(out_roamed_data.is_some());
        assert!(
            pm.peers[0]
                .daita_engine
                .as_ref()
                .unwrap()
                .next_timer_deadline()
                .is_some(),
            "Roamed Data datagram must transition Front DAITA machine"
        );
    }

    #[test]
    fn steered_data_is_accepted_as_session_type_for_obf() {
        assert!(is_session_type(PacketType::SteeredData as u8));
        assert!(is_session_type(PacketType::Data as u8));
    }

    #[test]
    fn is_shard0_control_datagram_handles_rekey_overlap_and_roaming() {
        let peer_ep: SocketAddr = "198.51.100.20:5000".parse().unwrap();
        let roamed_ep: SocketAddr = "198.51.100.99:6000".parse().unwrap();
        let peer = peer_cfg(20, "198.51.100.20:5000");

        let mut pm = PeerManager::new(
            [21u8; 32],
            [22u8; 32],
            &[peer],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_obf_psk(Some([0x11u8; 32]));

        let dp_curr = fake_established_dataplane_with_obf(101, peer_ep, true);
        let curr_obf = dp_curr.obf_key().unwrap();
        let mut epochs = crate::epoch::EpochSet::new(Box::new(dp_curr), 0);

        let dp_next = fake_established_dataplane_with_obf(102, peer_ep, true);
        let next_obf = dp_next.obf_key().unwrap();
        assert_ne!(curr_obf, next_obf);
        epochs.install_next(Box::new(dp_next), [1u8; 32], vec![], None, 100);
        pm.peers[0].state = PeerSessionState::Established(Box::new(epochs));
        pm.peers[0].session_obf_key = Some(curr_obf);

        let enc_ctrl_next =
            yip_obf::obfuscate(&next_obf, PacketType::EncryptedControl as u8, &[1, 2, 3], 0)
                .unwrap();
        let gossip_next =
            yip_obf::obfuscate(&next_obf, PacketType::Gossip as u8, &[4, 5, 6], 0).unwrap();
        let data_next =
            yip_obf::obfuscate(&next_obf, PacketType::Data as u8, &[7, 8, 9], 0).unwrap();

        // Rekey overlap: next epoch's session obf key must route EncryptedControl/Gossip to shard 0.
        assert!(pm.is_shard0_control_datagram(peer_ep, &enc_ctrl_next));
        assert!(pm.is_shard0_control_datagram(peer_ep, &gossip_next));
        assert!(!pm.is_shard0_control_datagram(peer_ep, &data_next));

        // Roamed source address: must route EncryptedControl/Gossip to shard 0, not Data.
        let enc_ctrl_curr =
            yip_obf::obfuscate(&curr_obf, PacketType::EncryptedControl as u8, &[1, 2, 3], 0)
                .unwrap();
        let data_curr =
            yip_obf::obfuscate(&curr_obf, PacketType::Data as u8, &[7, 8, 9], 0).unwrap();
        assert!(pm.is_shard0_control_datagram(roamed_ep, &enc_ctrl_curr));
        assert!(!pm.is_shard0_control_datagram(roamed_ep, &data_curr));
    }

    #[test]
    fn on_udp_batch_item_handles_removed_or_shifted_peer_without_panic() {
        use crate::pipeline_work::{InboundResult, InboundWorkItem, PipelineBatchWork};
        use yip_io::pipeline::Batch;
        use yip_io::poll::Dispatch;

        let ep0: SocketAddr = "198.51.100.30:5000".parse().unwrap();
        let ep1: SocketAddr = "198.51.100.31:5001".parse().unwrap();
        let p0 = peer_cfg(30, "198.51.100.30:5000");
        let p1 = peer_cfg(31, "198.51.100.31:5001");
        let pk0 = p0.public_key;
        let pk1 = p1.public_key;

        let mut pm = PeerManager::new(
            [32u8; 32],
            [33u8; 32],
            &[p0, p1],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let dp0 = fake_established_dataplane(300, ep0);
        let dp1 = fake_established_dataplane(301, ep1);
        let (codec1, recv_cipher1, recv_phase1) = dp1.inbound_worker_keys();
        let epochs0 = crate::epoch::EpochSet::new(Box::new(dp0), 0);
        let epochs1 = crate::epoch::EpochSet::new(Box::new(dp1), 0);
        let epoch1 = epochs1.epoch();
        pm.peers[0].state = PeerSessionState::Established(Box::new(epochs0));
        pm.peers[1].state = PeerSessionState::Established(Box::new(epochs1));

        // Build a preopened batch referencing peer_idx=1 (pk1).
        let mut batch = Batch::new();
        let payload = [0x45u8; 40];
        batch.bufs[0][..payload.len()].copy_from_slice(&payload);
        batch.lens[0] = payload.len();
        batch.srcs[0] = ep1;
        batch.count = 1;
        let mut work = PipelineBatchWork::new();
        work.inbound_by_slot[0] = 0;
        work.inbound.push(InboundWorkItem {
            buf_idx: 0,
            peer_idx: 1,
            peer_pk: pk1,
            epoch: epoch1,
            codec: codec1,
            recv_cipher: recv_cipher1,
            recv_phase: recv_phase1,
            result: InboundResult::Opened {
                peer_idx: 1,
                peer_pk: pk1,
                epoch: epoch1,
                counter: 5,
                phase: false,
                class: yip_transport::FlowClass::Default,
                pt_len: payload.len(),
            },
        });
        batch.work_state = Some(Box::new(work));

        // Remove peer 0 while the batch is in flight: peer 1 shifts to index 0,
        // so peer_idx=1 is now OOB. Must resolve by pubkey without panicking.
        pm.remove_peer(&pk0).unwrap();
        let mut out = Vec::new();
        let disp = Dispatch::on_udp_batch_item(&mut pm, ep1, &mut batch, 0, 100, &mut out);
        assert!(
            !matches!(disp, yip_io::poll::DispatchOut::None),
            "shifted peer must still be resolved by pubkey"
        );

        // Now remove peer 1 completely: must return None cleanly (no panic, no fallback).
        pm.remove_peer(&pk1).unwrap();
        let disp2 = Dispatch::on_udp_batch_item(&mut pm, ep1, &mut batch, 0, 101, &mut out);
        assert!(
            matches!(disp2, yip_io::poll::DispatchOut::None),
            "removed peer must drop preopened item cleanly"
        );
    }

    #[test]
    fn on_udp_for_shard_forwards_control_and_delivers_data_in_one_read() {
        let (mut pm_a, mut pm_b, ep_a, _ep_b, _kp_a, _kp_b) =
            established_pm_pair_with_obf(0, [0x42u8; 32]);

        // 1. Obfuscated handshake init on worker shard 1 -> ForwardToShard0.
        let net_key = pm_b.obf_key.expect("obf_key");
        let init_obf =
            yip_obf::obfuscate(&net_key, PacketType::HandshakeInit as u8, &[0x42; 32], 64)
                .expect("obfuscate init");
        assert!(matches!(
            pm_b.on_udp_for_shard(1, ep_a, &init_obf, 100),
            ShardUdpOutcome::ForwardToShard0
        ));

        // 2. Real obfuscated encrypted data packet on worker shard 1 -> Local(Tun(...)) in one read.
        let mut inner = vec![0u8; 48];
        inner[0] = 0x60;
        let dgs = pm_a.on_tun(&inner, 100);
        assert!(!dgs.is_empty(), "sender must emit obfuscated data datagram");
        let mut delivered = false;
        for dg in dgs {
            match pm_b.on_udp_for_shard(1, ep_a, &dg.bytes, 100) {
                ShardUdpOutcome::Local(DispatchOut::Tun(pkt)) => {
                    assert_eq!(pkt, inner);
                    delivered = true;
                }
                ShardUdpOutcome::Local(DispatchOut::TunBatch(batch)) => {
                    assert!(batch.iter().any(|p| p == &inner));
                    delivered = true;
                }
                ShardUdpOutcome::Local(DispatchOut::Both(tun, _)) => {
                    assert_eq!(tun, inner);
                    delivered = true;
                }
                ShardUdpOutcome::ForwardToShard0 => {
                    panic!("obfuscated data packet must be handled locally on worker shard");
                }
                ShardUdpOutcome::Local(_) => {}
            }
        }
        assert!(
            delivered,
            "worker shard must deliver obfuscated data locally"
        );

        // 3. Shard 0 always handles locally (never returns ForwardToShard0).
        assert!(matches!(
            pm_b.on_udp_for_shard(0, ep_a, &init_obf, 101),
            ShardUdpOutcome::Local(_)
        ));

        // 4. Short datagrams (< MIN_ENVELOPE) short-circuit without burning roam_budget (#481).
        let stranger: SocketAddr = "198.51.100.99:40000".parse().unwrap();
        let mut budget = 64u32;
        assert!(matches!(
            pm_b.read_envelope(stranger, &[0u8; 5], &mut budget),
            Reading::NoMatch
        ));
        assert_eq!(
            budget, 64,
            "sub-envelope datagram must not debit roam_budget"
        );

        // 5. Exact MIN_ENVELOPE (11-byte) valid envelope is still accepted (kills `<` -> `<=`).
        let min_junk = yip_obf::obfuscate(&net_key, yip_obf::JUNK_TYPE, &[], 0)
            .expect("obfuscate min envelope");
        assert_eq!(min_junk.len(), yip_obf::MIN_ENVELOPE);
        assert!(matches!(
            pm_b.read_envelope(stranger, &min_junk, &mut budget),
            Reading::Network {
                ptype: yip_obf::JUNK_TYPE,
                ..
            }
        ));

        // 6. Session-key EncryptedControl on worker shard -> ForwardToShard0.
        let sess_key = pm_b
            .obf_key_for_egress(None, ep_a, PacketType::EncryptedControl as u8)
            .expect("session obf_key");
        let ctrl_obf = yip_obf::obfuscate(
            &sess_key,
            PacketType::EncryptedControl as u8,
            &[0x11; 24],
            32,
        )
        .expect("obfuscate encrypted control");
        assert!(matches!(
            pm_b.on_udp_for_shard(1, ep_a, &ctrl_obf, 102),
            ShardUdpOutcome::ForwardToShard0
        ));

        // 7. Rendezvous server traffic on worker shard -> ForwardToShard0.
        let rdv_addr: SocketAddr = "203.0.113.50:4444".parse().unwrap();
        pm_b.rdv_server_addrs.push(rdv_addr);
        assert!(matches!(
            pm_b.on_udp_for_shard(1, rdv_addr, &[0x01, 0x02, 0x03], 103),
            ShardUdpOutcome::ForwardToShard0
        ));

        // 8. Unmatched/short datagram on worker shard -> Local(DispatchOut::None).
        assert!(matches!(
            pm_b.on_udp_for_shard(1, stranger, &[0u8; 5], 104),
            ShardUdpOutcome::Local(DispatchOut::None)
        ));

        // 9. Plaintext (obf_key = None) control -> ForwardToShard0; data -> Local.
        pm_b.obf_key = None;
        let plain_init = [PacketType::HandshakeInit as u8; 16];
        assert!(matches!(
            pm_b.on_udp_for_shard(1, ep_a, &plain_init, 105),
            ShardUdpOutcome::ForwardToShard0
        ));
        let plain_data = [PacketType::Data as u8; 16];
        assert!(matches!(
            pm_b.on_udp_for_shard(1, ep_a, &plain_data, 106),
            ShardUdpOutcome::Local(_)
        ));
    }

    #[test]
    fn relay_padding_cap_applies_only_to_reply_fragments() {
        let (mut pm, _, _, _) = established_relay_pm(100);
        pm.set_obf_psk(Some([7; 32]));
        pm.set_traffic_defense(TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            buckets: vec![OBF_MTU_BUDGET],
            ..Default::default()
        });
        for kind in [PacketType::HandshakeInit, PacketType::HandshakeResp] {
            let mut msg = vec![0; 200];
            msg[0] = u8::from(kind);
            let part = handshake_packets(&msg, 120).pop().unwrap();
            let mut out = vec![pm.relay_wrap(0, part).unwrap()];
            let wire = out[0].bytes.len() + yip_obf::MIN_ENVELOPE;
            pm.obf_egress(&mut out);
            let expected = if kind == PacketType::HandshakeResp {
                wire + super::super::handshake::REPLY_FRAGMENT_PAD_MAX
            } else {
                OBF_MTU_BUDGET
            };
            assert_eq!(out[0].bytes.len(), expected);
        }
    }

    #[test]
    fn obf_egress_wraps_only_reflect_to_nat_probe_addrs() {
        let (mut pm, _local, _peer_kp, _tag) = established_relay_pm(100);
        let psk = [0x33u8; 32];
        let key = yip_obf::derive_key(&psk);
        pm.set_obf_psk(Some(psk));
        let probe_addr: SocketAddr = "198.51.100.61:51821".parse().unwrap();
        let other_addr: SocketAddr = "198.51.100.62:51821".parse().unwrap();
        pm.set_nat_probe_addrs(vec![probe_addr]);

        let mut reflect = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::Reflect {
                txid: [5u8; 8],
                change: 0,
            },
            &mut reflect,
        );
        let mut not_found = Vec::new();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::NotFound { node: [1u8; 16] },
            &mut not_found,
        );

        let mut dgs = vec![
            EgressDatagram {
                fate: 0,
                dst: probe_addr,
                bytes: reflect.clone(),
                df_clear: true,
            },
            EgressDatagram {
                fate: 0,
                dst: probe_addr,
                bytes: not_found.clone(),
                df_clear: true,
            },
            EgressDatagram {
                fate: 0,
                dst: other_addr,
                bytes: reflect.clone(),
                df_clear: true,
            },
        ];
        pm.obf_egress_by(&mut dgs, |_| None);
        // 1. Reflect to probe_addr -> wrapped under RDV_TYPE
        let (ptype, body) = yip_obf::deobfuscate(&key, &dgs[0].bytes).expect("rdv obf");
        assert_eq!(ptype, yip_obf::RDV_TYPE);
        assert_eq!(body, reflect);
        // 2. Non-Reflect to probe_addr -> NOT wrapped as RDV_TYPE
        let (ptype1, _) = yip_obf::deobfuscate(&key, &dgs[1].bytes).expect("peer obf");
        assert_ne!(ptype1, yip_obf::RDV_TYPE);
        // 3. Reflect to non-probe_addr -> NOT wrapped as RDV_TYPE
        let (ptype2, _) = yip_obf::deobfuscate(&key, &dgs[2].bytes).expect("peer obf");
        assert_ne!(ptype2, yip_obf::RDV_TYPE);
    }
}
