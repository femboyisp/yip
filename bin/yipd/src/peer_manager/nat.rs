//! NAT classification and symmetric-NAT port prediction in the peer manager
//! (#568). The classifier itself is [`crate::nat::NatProber`]; this drives
//! it against the primary UDP relay, publishes what it found, and acts on
//! what peers publish.
//!
//! - **Behind a symmetric NAT** (any endpoint-dependent mapping) a mesh
//!   member signs the public addresses its probe run's new mappings got as
//!   [`yip_rendezvous::NatObservations`], a signed object of its own (never
//!   part of a record), and sends it to its UDP relays with every
//!   registration (an empty list withdraws it). It then looks its punching
//!   peers up again.
//! - **The relay**, on a lookup between two members of one network, sends
//!   the looker the target's observations and the target the looker's,
//!   each with the address it sees the other at. The receiver verifies the
//!   cert against its roots and the signature against the cert, and
//!   accepts only publishable addresses (any, from a private relay).
//! - **Behind a cone NAT that filters by port**, a node whose punching peer
//!   published observations with one port step, on the IP the relay sees
//!   the peer at, opens its own NAT toward up to [`crate::nat::PREDICT_PORTS`]
//!   of the peer's predicted ports ([`Prediction::targets_after`]): one
//!   small junk datagram each, [`crate::nat::PREDICT_INTERVAL_MS`] apart for
//!   all peers together, once per punch round per peer, only as many as the
//!   punch window has time for. The symmetric side keeps sending its
//!   handshake to the cone side's stable address; the datagram that matches
//!   its mapping lets that handshake in.
//! - **Looked up while idle** (the relay sends a looker's observations to
//!   the member it looks up): the node opens its NAT toward the looker
//!   with one junk datagram, looks it up, and leaves the handshake to it
//!   for [`ANSWER_WAIT_MS`], answering its Init, before starting its own;
//!   at most once per peer in [`HOLD_GAP_MS`], and never for a handshake in
//!   flight, a session or a rekey.
//! - **Both behind symmetric NATs** no punch toward a mapping gets through:
//!   unless the peer signed an endpoint of its own, or ours lets anything
//!   in, the peer goes to the relay at once instead of after the window.
//!
//! The prediction datagrams go to one IP address only, the peer's, which
//! the relay sees it at and the peer signed in its observations; they are
//! 17 to 48 bytes, at most 16 per round at 20 per second.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use yip_io::poll::EgressDatagram;
use yip_membership::Record;
use yip_rendezvous::{encode, Message, NatObservations};

use super::{PeerManager, PeerSessionState};
use crate::epoch::RekeyRetry;
use crate::nat::{Filtering, NatProber, Prediction, PREDICT_INTERVAL_MS, PREDICT_PORTS};
use crate::path::{PathStage, PUNCH_MS};

/// Largest number of prediction datagrams waiting to go.
const MAX_SPRAY_QUEUE: usize = 4 * PREDICT_PORTS;
/// Prediction datagrams sent in one tick at most, catching up on a slow
/// tick.
const SPRAY_PER_TICK: usize = 4;
// A full queue drains within one punch window.
const _: () = assert!((MAX_SPRAY_QUEUE as u64) * PREDICT_INTERVAL_MS < PUNCH_MS);
/// How long what a peer published is kept.
pub(super) const PEER_NAT_TTL_MS: u64 = 60_000;
/// After a member looks this node up, how long this node leaves the
/// handshake to it: its Init (sent at once and retried after a second)
/// reaches an idle node through the hole the junk datagram opened, and is
/// answered. Only then does this node start its own.
pub(super) const ANSWER_WAIT_MS: u64 = 1_500;
/// At most one hold per peer in this time, whatever the relay or the peer
/// sends: a member (or relay) that looks this node up every second cannot
/// keep it from starting its own handshake. Covers a punch window and the
/// hold before it.
pub(super) const HOLD_GAP_MS: u64 = 2 * PUNCH_MS;

/// After a reopen dropped this node's relayed handshake toward a peer with
/// the larger key, how long this node keeps not answering that peer's
/// relayed Init, as it did while its own handshake was in flight. The
/// peer may have answered the dropped Init already: answering its Init too
/// would leave the two on different sessions. Long enough for any Init
/// the peer sent before it answered to arrive.
const REOPEN_GLARE_MS: u64 = 3_000;

/// What we know of a peer's NAT (#568).
#[derive(Debug, Clone, Default)]
pub(super) struct PeerNat {
    /// The LAN hint exchange expires with the peer's NAT observation.
    pub(super) lan: super::lan::LanExchange,
    /// Where the relay sees the peer (from a lookup answer or its
    /// observations).
    pub(super) seen: Option<SocketAddr>,
    /// The endpoints its verified record signs, when we have one.
    pub(super) signed: Option<Vec<SocketAddr>>,
    /// Its verified NAT observations.
    pub(super) obs: Vec<SocketAddr>,
    pub(super) at_ms: u64,
}

/// A hold of our own handshake toward a peer that looked this node up.
#[derive(Debug, Clone, Copy)]
struct Hold {
    started_ms: u64,
    logged: bool,
}

/// The peer manager's NAT state.
pub(super) struct NatState {
    pub(super) prober: NatProber,
    pub(super) lan_enabled: bool,
    /// `nat_port_prediction`: open our NAT toward a peer's predicted ports.
    pub(super) prediction: bool,
    /// The relay's other addresses, which probe answers come from; worker
    /// shards forward datagrams from them to shard 0 when they are answers.
    pub(super) probe_addrs: Vec<SocketAddr>,
    /// Our observations, as sent with every registration.
    pub(super) published: Vec<SocketAddr>,
    /// Prediction datagrams waiting to go, oldest first, with their peer.
    spray: VecDeque<([u8; 32], SocketAddr)>,
    next_spray_ms: u64,
    /// When each peer's last prediction round started.
    sprayed: HashMap<[u8; 32], u64>,
    /// Per peer: what it published and where the relay sees it.
    pub(super) peers: HashMap<[u8; 32], PeerNat>,
    /// Per peer: the `seq` of its last accepted observations. Kept past
    /// `PEER_NAT_TTL_MS`, so an older set replayed later is still refused.
    obs_seq: HashMap<[u8; 32], u64>,
    /// Per peer that looked this node up: when its handshake was left to it
    /// (for `ANSWER_WAIT_MS`), and whether the end of that wait was logged.
    /// Kept `HOLD_GAP_MS`, so there is no new hold before then.
    holds: HashMap<[u8; 32], Hold>,
    /// Per peer: when a verified `NatObs` last moved it from the relay
    /// stage back to a direct attempt. At most once per `HOLD_GAP_MS`.
    reopened: HashMap<[u8; 32], u64>,
    /// Per peer: the `NatObs` sequence number of the last reopen. Only a
    /// newer one reopens again.
    reopen_seq: HashMap<[u8; 32], u64>,
    /// Per peer with the larger key whose relayed handshake a reopen
    /// dropped: until when its relayed Init still goes unanswered.
    reopen_glare: HashMap<[u8; 32], u64>,
    /// Per peer: the relayed handshake a reopen dropped, until its attempt
    /// would have ended. A peer that answered it holds that session.
    retired: HashMap<[u8; 32], Retired>,
    /// Relayed `Established` peers awaiting a direct-address lookup answer to
    /// launch a one-shot direct-upgrade rekey after our NAT classified as
    /// predictable symmetric.
    direct_upgrade_pending: std::collections::HashSet<[u8; 32]>,
    /// Logged once: a peer behind a symmetric NAT like ours.
    both_symmetric_logged: bool,
}

/// A relayed handshake a reopen dropped (see `NatState::retired`).
pub(super) struct Retired {
    hs: Box<super::HandshakingState>,
    until: u64,
    /// Times its Init was sent again after this node answered the peer's
    /// relayed Init, and when the next may go.
    resends: u8,
    next_resend_ms: u64,
}

/// How often a dropped relayed Init is sent again once this node answered
/// the peer's own relayed Init: a peer that answered the dropped one sends
/// its answer again (a repeated Init gets the cached answer).
const RETIRED_RESENDS: u8 = 3;

impl Default for NatState {
    fn default() -> Self {
        Self {
            prober: NatProber::new(),
            lan_enabled: true,
            prediction: true,
            probe_addrs: Vec::new(),
            published: Vec::new(),
            spray: VecDeque::new(),
            next_spray_ms: 0,
            sprayed: HashMap::new(),
            peers: HashMap::new(),
            obs_seq: HashMap::new(),
            holds: HashMap::new(),
            reopened: HashMap::new(),
            reopen_seq: HashMap::new(),
            reopen_glare: HashMap::new(),
            retired: HashMap::new(),
            direct_upgrade_pending: std::collections::HashSet::new(),
            both_symmetric_logged: false,
        }
    }
}

/// Whether a peer's or our own observed address may be published or acted
/// on: a publishable one, or any from a relay that is itself private.
pub(super) fn observation_ok(addr: SocketAddr, relay: Option<SocketAddr>) -> bool {
    addr.port() != 0
        && (crate::membership::publishable_ip(addr.ip())
            || relay.is_some_and(|r| !crate::membership::publishable_ip(r.ip())))
}

impl PeerManager {
    /// Turn NAT port prediction toward peers on or off
    /// (`nat_port_prediction`, default on).
    pub fn set_nat_port_prediction(&mut self, on: bool) {
        self.nat.prediction = on;
        if !on {
            self.nat.spray.clear();
        }
    }

    /// Set the relay addresses NAT probe answers come from (worker shards).
    pub fn set_nat_probe_addrs(&mut self, addrs: Vec<SocketAddr>) {
        self.nat.probe_addrs = addrs;
    }

    /// Whether `src` is one of the relay's other addresses (#568).
    pub(super) fn is_nat_probe_src(&self, src: SocketAddr) -> bool {
        !self.nat.probe_addrs.is_empty() && self.nat.probe_addrs.contains(&src)
    }

    /// Whether `dg`, from `src`, is a NAT probe answer from one of the
    /// relay's other addresses: a worker shard forwards those to shard 0
    /// and nothing else from them (they may be a peer's too).
    pub(super) fn is_nat_probe_answer(&self, src: SocketAddr, dg: &[u8]) -> bool {
        if !self.is_nat_probe_src(src) {
            return false;
        }
        let body = match self.obf_key {
            Some(key) => match yip_obf::deobfuscate(&key, dg) {
                Some((yip_obf::RDV_TYPE, body)) => body,
                _ => return false,
            },
            None => dg.to_vec(),
        };
        matches!(
            yip_rendezvous::decode(&body),
            Some(Message::Reflected { .. })
        )
    }

    /// The NAT classification, for `yipctl nat` and `yipctl status`.
    pub fn nat_status(&self) -> yip_proto::control::NatStatus {
        let up = !self.relays.is_empty() && self.relays.is_up(0);
        self.nat
            .prober
            .status(self.last_tick_ms, up, self.nat.prediction)
    }

    /// The path a peer's traffic takes, as `path` in `yipctl peers`.
    pub(super) fn path_label(p: &super::Peer) -> &'static str {
        if !matches!(p.state, PeerSessionState::Established(_)) {
            "pending"
        } else if p.relay || matches!(p.path_kind, Some(crate::path::PathKind::Relayed)) {
            "relay"
        } else if matches!(p.path_kind, Some(crate::path::PathKind::Punched)) {
            "punched"
        } else {
            "direct"
        }
    }

    /// Send relay slot `i` our signed NAT observations as they are now.
    fn send_nat_obs(&mut self, i: usize) {
        let seq = self.next_reg_seq();
        let Some(m) = self.membership.as_ref() else {
            return;
        };
        let obs = m.sign_nat_obs(seq, &self.nat.published);
        if let Some(dg) = self.relays.get(i).and_then(|r| r.nat_obs(obs)) {
            self.tick_egress.push(dg);
            self.lookups_in_window = self.lookups_in_window.saturating_add(1);
        }
    }

    /// The `seq` for the next thing we sign for a relay.
    pub(super) fn next_reg_seq(&mut self) -> u64 {
        self.reg_seq = self
            .reg_seq
            .max(super::now_wall_clock_ms())
            .saturating_add(1);
        self.reg_seq
    }

    /// Register with relay slot `i` now: in mesh mode (membership
    /// configured) request a stateless v0.3.0 registration challenge
    /// (`RegChallengeReq`); `on_rdv` answers `RegChallenge` with
    /// `RegisterSignedV2` followed by our signed NAT observations at the same
    /// `seq` (#568; an empty list when there are none, which withdraws them).
    /// Without membership the legacy `Register`.
    pub(super) fn register_with(&mut self, i: usize, now_ms: u64) {
        let node = self.local_node_id;
        let dg = if self.membership.is_some() {
            self.relays.get(i).and_then(|r| r.request_challenge())
        } else {
            self.relays.get(i).and_then(|r| r.register(node, None))
        };
        // A TLS relay has none to ask for here: its client registers.
        let asked = self.membership.is_some() && dg.is_some();
        self.tick_egress.extend(dg);
        if asked {
            self.relays.challenge_requested(i, now_ms);
        } else {
            self.relays.registered(i, now_ms);
        }
    }

    /// A datagram from one of the relay's other addresses: consumed only
    /// when it is the answer to one of our probes. Anything else (a peer
    /// may share that address) goes on to the normal receive path.
    pub(super) fn on_nat_datagram(&mut self, src: SocketAddr, body: &[u8]) -> bool {
        match yip_rendezvous::decode(body) {
            Some(m @ Message::Reflected { .. }) => self.nat.prober.on_reflected(src, &m),
            _ => false,
        }
    }

    /// The addresses the relay must not name as its other ones: our relays'
    /// and every address a peer is or may be reached at.
    fn nat_refused_addrs(&self) -> Vec<SocketAddr> {
        let mut v = self.rdv_server_addrs.clone();
        v.extend(self.relays.addrs());
        for p in &self.peers {
            v.extend(p.endpoint);
            v.extend(p.path.candidate());
        }
        for pn in self.nat.peers.values() {
            v.extend(pn.seen);
            v.extend(pn.signed.iter().flatten().copied());
        }
        v
    }

    /// Run the classifier and send what it sends; act on a finished run;
    /// send due prediction datagrams. Shard 0 only.
    pub(super) fn tick_nat(&mut self, now_ms: u64) {
        // A dropped relayed handshake is kept until its attempt runs out.
        self.nat.retired.retain(|_, r| now_ms < r.until);
        // A post-reopen window ends early once the peer has a session.
        if !self.nat.reopen_glare.is_empty() {
            let established: Vec<[u8; 32]> = self
                .nat
                .reopen_glare
                .iter()
                .filter(|&(pk, until)| {
                    now_ms >= *until
                        || self.index_of_pubkey(pk).is_none_or(|i| {
                            matches!(self.peers[i].state, PeerSessionState::Established(_))
                        })
                })
                .map(|(pk, _)| *pk)
                .collect();
            for pk in established {
                self.nat.reopen_glare.remove(&pk);
            }
        }
        // Only the shard with the relay clients (shard 0) probes: worker
        // shards hold the relay addresses only to forward to it.
        if self.relays.is_empty() || self.shard_id != 0 {
            return;
        }
        self.nat_retired_resends_due(now_ms);
        let server = if self.relay_only {
            None
        } else {
            self.rdv_server_addrs.first().copied()
        };
        if server != self.nat.prober.server() {
            self.nat.prober.set_server(server, now_ms);
            // What another relay showed says nothing about this one.
            self.set_probe_addrs(Vec::new());
            if !self.nat.published.is_empty() {
                self.nat.published.clear();
                for i in 0..self.relays.len() {
                    self.register_with(i, now_ms);
                }
            }
        }
        if server.is_some() {
            let listen = SocketAddr::new(self.listen_ip, self.listen_port);
            let is_local = move |a: SocketAddr| {
                a.port() == listen.port()
                    && (a.ip() == listen.ip()
                        || (listen.ip().is_unspecified()
                            && crate::relay_set::interface_ips().contains(&a.ip())))
            };
            // The probes share the per-second budget of messages to the
            // relay with lookups (its per-source limit). This runs before
            // the peers' lookups each tick, so a probe round (at most three)
            // goes first in a window with room for it, and waits otherwise.
            if now_ms.saturating_sub(self.lookup_window_start_ms) >= 1_000 {
                self.lookup_window_start_ms = now_ms;
                self.lookups_in_window = 0;
                self.server_retries_in_window = 0;
            }
            let mut out = Vec::new();
            if self.lookups_in_window + 3 <= super::SERVER_SEND_BUDGET_PER_SEC
                && self.nat.prober.wants_poll(now_ms)
            {
                let refused = self.nat_refused_addrs();
                let refuse = move |a: SocketAddr| refused.contains(&a);
                self.nat.prober.poll(now_ms, &is_local, &refuse, &mut out);
            }
            self.lookups_in_window += u32::try_from(out.len()).unwrap_or(u32::MAX);
            for (dst, msg) in out {
                let mut bytes = Vec::with_capacity(yip_rendezvous::REFLECT_LEN);
                encode(&msg, &mut bytes);
                self.tick_egress.push(EgressDatagram {
                    fate: 0,
                    dst,
                    bytes,
                    df_clear: true,
                });
            }
            let addrs = self.nat.prober.other_addrs();
            if addrs != self.nat.probe_addrs {
                self.set_probe_addrs(addrs);
            }
            if self.nat.prober.take_finished() {
                self.on_nat_classified(now_ms);
            }
        }
        self.nat
            .peers
            .retain(|_, pn| now_ms.saturating_sub(pn.at_ms) < PEER_NAT_TTL_MS);
        self.nat
            .holds
            .retain(|_, h| now_ms.saturating_sub(h.started_ms) < HOLD_GAP_MS);
        self.nat
            .reopened
            .retain(|_, t| now_ms.saturating_sub(*t) < HOLD_GAP_MS);
        if self.nat.obs_seq.len() > self.peers.len() {
            let known: std::collections::HashSet<[u8; 32]> =
                self.peers.iter().map(|p| p.pubkey).collect();
            self.nat.obs_seq.retain(|pk, _| known.contains(pk));
            self.nat.reopen_seq.retain(|pk, _| known.contains(pk));
        }
        self.drain_spray(now_ms);
    }

    /// Set the relay's other addresses here and on the worker shards.
    fn set_probe_addrs(&mut self, addrs: Vec<SocketAddr>) {
        if addrs == self.nat.probe_addrs {
            return;
        }
        self.nat.probe_addrs.clone_from(&addrs);
        if self.num_shards > 1 && self.shard_id == 0 {
            self.shard_msgs
                .push(crate::sharding::ShardMsg::NatProbeAddrs(addrs));
        }
    }

    fn on_nat_classified(&mut self, now_ms: u64) {
        let Some(r) = self.nat.prober.result().cloned() else {
            return;
        };
        eprintln!(
            "yipd: NAT: {} (mapping {}, filtering {}{}){}{}",
            r.nat_type.as_str(),
            r.mapping.as_str(),
            r.filtering.as_str(),
            if r.provisional { ", provisional" } else { "" },
            r.mapped
                .map(|m| format!(", public {m}"))
                .unwrap_or_default(),
            match (r.port_delta, r.predictable) {
                (Some(d), true) => format!(", ports step {d}: predictable"),
                (Some(d), false) => format!(", ports step {d}: not predictable"),
                _ => String::new(),
            }
        );
        // Any endpoint-dependent mapping publishes: a peer behind another
        // symmetric NAT needs to know to use the relay at once, and a
        // predictable one lets cone peers predict.
        let relay = self.nat.prober.server();
        let published: Vec<SocketAddr> = if self.membership.is_some() && r.mapping.is_dependent() {
            r.observations
                .iter()
                .copied()
                .filter(|a| observation_ok(*a, relay))
                .take(yip_rendezvous::MAX_NAT_OBS)
                .collect()
        } else {
            Vec::new()
        };
        if published == self.nat.published {
            return;
        }
        self.nat.published = published;
        // Peers must see the new observations before their punch window
        // closes: register again now (the observations follow), then look
        // the punching peers up, so the relay sends them ours.
        for i in 0..self.relays.len() {
            self.register_with(i, now_ms);
            // The registration waits for a challenge. The relays that have
            // one of ours take these now, before the lookups below.
            self.send_nat_obs(i);
        }
        if self.nat.published.is_empty() {
            return;
        }
        for idx in 0..self.peers.len() {
            if matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
                // A late-joining symmetric node can accept a crossing relayed
                // Init before its own NAT classification finishes; once we know
                // our mapping is predictable, re-lookup so the peer receives
                // our observations and send a non-disruptive direct upgrade
                // Init so our NAT opens and the peer can punch back.
                if r.predictable && self.peers[idx].relay && !self.relay_only {
                    self.peers[idx].last_lookup_ms = None;
                    if let Some(dgs) = self.maybe_lookup(idx, now_ms) {
                        self.tick_egress.extend(dgs);
                    }
                    let pk = self.peers[idx].pubkey;
                    if !self.nat_relay_at_once(idx) {
                        if let Some(target) = self.nat_direct_target(&pk) {
                            let dgs = self.start_direct_upgrade_rekey(
                                idx,
                                target,
                                RekeyRetry::Normal,
                                now_ms,
                            );
                            self.tick_egress.extend(dgs);
                        } else {
                            self.nat.direct_upgrade_pending.insert(pk);
                        }
                    }
                }
                continue;
            }
            if self.peers[idx].path.stage() != PathStage::Punching {
                continue;
            }
            // Only a predictable mapping is worth more of the window.
            if r.predictable {
                self.peers[idx].path.extend_punch(now_ms);
            }
            self.peers[idx].last_lookup_ms = None;
            if let Some(dgs) = self.maybe_lookup(idx, now_ms) {
                self.tick_egress.extend(dgs);
            }
        }
    }

    /// Best known usable direct address for peer `pk`: its relay-seen address,
    /// else its first usable signed endpoint (non-unspecified, non-zero port).
    fn nat_direct_target(&self, pk: &[u8; 32]) -> Option<SocketAddr> {
        self.nat.peers.get(pk).and_then(|pn| {
            pn.seen.or_else(|| {
                pn.signed.as_ref().and_then(|v| {
                    v.iter()
                        .copied()
                        .find(|ep| !ep.ip().is_unspecified() && ep.port() != 0)
                })
            })
        })
    }

    /// Launch a pending one-shot direct-upgrade rekey for relayed peer `idx`
    /// once its lookup answer supplies a direct address.
    pub(super) fn maybe_start_pending_direct_upgrade(
        &mut self,
        idx: usize,
        now_ms: u64,
    ) -> Vec<EgressDatagram> {
        let pk = self.peers[idx].pubkey;
        if !self.nat.direct_upgrade_pending.remove(&pk) || self.nat_relay_at_once(idx) {
            return Vec::new();
        }
        match self.nat_direct_target(&pk) {
            Some(target) => {
                self.start_direct_upgrade_rekey(idx, target, RekeyRetry::Normal, now_ms)
            }
            None => Vec::new(),
        }
    }

    /// Clear any pending direct-upgrade marker for peer `pk`.
    pub(super) fn nat_clear_direct_upgrade_pending(&mut self, pk: &[u8; 32]) {
        self.nat.direct_upgrade_pending.remove(pk);
    }

    /// Whether a handshake an Init from a new mapping moved (see
    /// `handle_handshake_init`) is in flight to peer `idx`: the relay's
    /// candidates do not move it back meanwhile.
    pub(super) fn nat_retarget_active(&self, idx: usize) -> bool {
        let p = &self.peers[idx];
        match (&p.state, p.retarget_to) {
            (PeerSessionState::Handshaking(h), Some((to, started))) => {
                h.target == to && h.started_ms == started
            }
            _ => false,
        }
    }

    /// Relay `relay` sees peer `idx` at `addr` (a lookup answer without a
    /// record). Kept only if it may be acted on (`observation_ok`).
    pub(super) fn nat_note_seen(
        &mut self,
        idx: usize,
        relay: SocketAddr,
        addr: SocketAddr,
        now_ms: u64,
    ) {
        let pk = self.peers[idx].pubkey;
        if !observation_ok(addr, Some(relay)) {
            if self.rdv_server_addrs.first() == Some(&relay) {
                if let Some(pn) = self.nat.peers.get_mut(&pk) {
                    pn.lan.observe(relay, None, now_ms);
                }
            }
            return;
        }
        let pn = self.nat.peers.entry(pk).or_default();
        pn.seen = Some(addr);
        if self.rdv_server_addrs.first() == Some(&relay) {
            pn.lan.observe(relay, Some(addr), now_ms);
        }
        pn.at_ms = now_ms;
    }

    /// Whether `src` is where the relay sees peer `idx`, or on an IP address
    /// it signed: where its Init may move our punch to (#568).
    pub(super) fn nat_src_plausible(&self, idx: usize, src: SocketAddr) -> bool {
        let Some(pn) = self.nat.peers.get(&self.peers[idx].pubkey) else {
            return false;
        };
        let ip = src.ip().to_canonical();
        pn.seen.is_some_and(|s| s.ip().to_canonical() == ip)
            || pn
                .signed
                .iter()
                .flatten()
                .any(|e| e.ip().to_canonical() == ip)
    }

    /// Peer `idx`'s verified registration `record` arrived from relay
    /// `relay` with its view of the peer, `seen` (#568).
    pub(super) fn nat_on_peer_record(
        &mut self,
        idx: usize,
        relay: SocketAddr,
        seen: SocketAddr,
        record: &Record,
        now_ms: u64,
    ) {
        let pk = self.peers[idx].pubkey;
        let pn = self.nat.peers.entry(pk).or_default();
        let seen = observation_ok(seen, Some(relay)).then_some(seen);
        if seen.is_some() {
            pn.seen = seen;
        }
        if self.rdv_server_addrs.first() == Some(&relay) {
            pn.lan.observe(relay, seen, now_ms);
        }
        pn.signed = Some(record.endpoints.clone());
        pn.at_ms = now_ms;
        self.nat_evaluate(idx, now_ms);
    }

    /// A member's signed NAT observations arrived from relay `relay`, with
    /// where the relay sees it (#568). Verified here: the cert against our
    /// roots and for a peer we know, the signature against the cert, and a
    /// `seq` no older than the last.
    ///
    /// The relay sends them to the member a lookup names, so they also say
    /// that the peer looked this node up and is about to send its Init. An
    /// idle node with no candidate of its own does not start a handshake
    /// of its own then (with the smaller key it would keep that one and
    /// drop the peer's, which may come from elsewhere than the relay saw).
    /// It opens its NAT toward the peer with one junk datagram, leaves the
    /// handshake to the peer for `ANSWER_WAIT_MS` so that it answers the
    /// Init, and looks the peer up to learn its signed endpoints. Returns
    /// what to send.
    pub(super) fn nat_on_peer_obs(
        &mut self,
        relay: SocketAddr,
        seen: SocketAddr,
        obs: &NatObservations,
        now_ms: u64,
    ) -> Option<Vec<EgressDatagram>> {
        let m = self.membership.as_ref()?;
        let idx = *self.by_node.get(&obs.node())?;
        let pk = self.peers[idx].pubkey;
        if obs.cert.member_pubkey != pk
            || !m.verify_cert(&obs.cert, &pk, super::now_secs())
            || !obs.sig_ok()
        {
            return None;
        }
        if self.nat.obs_seq.get(&pk).is_some_and(|s| obs.seq < *s) {
            return None;
        }
        self.nat.obs_seq.insert(pk, obs.seq);
        let seen = observation_ok(seen, Some(relay)).then_some(seen);
        let pn = self.nat.peers.entry(pk).or_default();
        pn.obs = obs
            .addrs
            .iter()
            .copied()
            .filter(|a| observation_ok(*a, Some(relay)))
            .collect();
        if seen.is_some() {
            pn.seen = seen;
        }
        if self.rdv_server_addrs.first() == Some(&relay) {
            pn.lan.observe(relay, seen, now_ms);
        }
        pn.at_ms = now_ms;
        if matches!(self.peers[idx].state, PeerSessionState::Established(_))
            || self.nat_retarget_active(idx)
        {
            return None;
        }
        // The peer is online and looked us up: a peer we gave up on for the
        // relay (it was not there yet) gets a direct attempt again, unless
        // no direct path can work (both behind symmetric NATs).
        if !self.nat_relay_at_once(idx) {
            self.nat_reopen(idx, obs.seq, now_ms);
        }
        // Idle with no candidate: not the looker (a lookup answer comes
        // before the observations and leaves one), so the one looked up.
        let looked_up = matches!(self.peers[idx].state, PeerSessionState::Idle)
            && self.peers[idx].path.candidate().is_none()
            && matches!(
                self.peers[idx].path.stage(),
                PathStage::Direct | PathStage::Punching
            );
        self.nat_evaluate(idx, now_ms);
        // Both behind symmetric NATs: the relay, at once, and nothing else.
        if !looked_up || self.peers[idx].path.stage() == PathStage::Relaying {
            return None;
        }
        // Behind a mapping that depends on the destination, the junk
        // datagram would open a mapping the looker does not know, and its
        // Init cannot reach us: no wait, our own handshake goes at once
        // (toward what the lookup brings).
        let ours_dependent = self
            .nat
            .prober
            .result()
            .is_some_and(|r| r.mapping.is_dependent());
        let held_lately = self
            .nat
            .holds
            .get(&pk)
            .is_some_and(|h| now_ms.saturating_sub(h.started_ms) < HOLD_GAP_MS);
        let mut out = Vec::new();
        if let (Some(seen), false, false) = (seen, ours_dependent, held_lately) {
            self.nat.holds.insert(
                pk,
                Hold {
                    started_ms: now_ms,
                    logged: false,
                },
            );
            // The wait does not use up the punch window.
            self.peers[idx]
                .path
                .defer_window(now_ms.saturating_add(ANSWER_WAIT_MS));
            eprintln!("yipd: NAT: a member looked this node up: opening ours toward it");
            out.extend(Self::junk_to(seen));
        }
        if let Some(dgs) = self.maybe_lookup(idx, now_ms) {
            out.extend(dgs);
        }
        (!out.is_empty()).then_some(out)
    }

    /// Peer `idx`, with no session, is on the relay stage (it was not
    /// online when we tried it), and a verified `NatObs` shows it online
    /// now: start over with a direct attempt. A relayed handshake in flight
    /// is dropped for it. At most once per `HOLD_GAP_MS` per peer, and only
    /// for observations newer (`seq`) than those of the last reopen, so
    /// the same observations sent again cannot keep a node punching.
    fn nat_reopen(&mut self, idx: usize, seq: u64, now_ms: u64) -> bool {
        let pk = self.peers[idx].pubkey;
        let no_session = match &self.peers[idx].state {
            PeerSessionState::Idle => true,
            PeerSessionState::Handshaking(h) => h.via_relay,
            PeerSessionState::Established(_) => false,
        };
        if !no_session
            || self.peers[idx].path.stage() != PathStage::Relaying
            || self
                .nat
                .reopened
                .get(&pk)
                .is_some_and(|t| now_ms.saturating_sub(*t) < HOLD_GAP_MS)
            || self.nat.reopen_seq.get(&pk).is_some_and(|s| seq <= *s)
        {
            return false;
        }
        self.nat.reopened.insert(pk, now_ms);
        self.nat.reopen_seq.insert(pk, seq);
        self.retire_relay_attempt(idx, now_ms);
        self.peers[idx].path.reset(now_ms);
        eprintln!("yipd: NAT: a peer on the relay came online: trying a direct path again");
        true
    }

    /// A static peer sent a fresh direct Init during our relay attempt
    /// (#603). Retry only the configured address, even if the packet came
    /// from somewhere else. One direct window per outstanding relay attempt
    /// lets a one-way path fall back to the relay.
    pub(super) fn retry_static_endpoint(&mut self, idx: usize, now_ms: u64) -> Option<SocketAddr> {
        if self.membership.is_some()
            || self.nat_has_retired(idx, now_ms)
            || !self.peers[idx].path.retry_direct(now_ms)
        {
            return None;
        }
        self.retire_relay_attempt(idx, now_ms);
        self.peers[idx].path.candidate()
    }

    /// The peer may already have answered this Init. Keep it until its
    /// original deadline, in case the direct attempt does not work.
    fn retire_relay_attempt(&mut self, idx: usize, now_ms: u64) {
        let pk = self.peers[idx].pubkey;
        if let PeerSessionState::Handshaking(h) =
            std::mem::replace(&mut self.peers[idx].state, PeerSessionState::Idle)
        {
            if self.local_pub < pk {
                self.nat.reopen_glare.insert(pk, now_ms + REOPEN_GLARE_MS);
            }
            let until = h.started_ms + super::HANDSHAKE_TOTAL_MS;
            self.nat.retired.insert(
                pk,
                Retired {
                    hs: h,
                    until,
                    resends: 0,
                    next_resend_ms: 0,
                },
            );
        }
        self.peers[idx].relay = false;
    }

    /// A relayed handshake to peer `idx` ran out of its window unanswered
    /// (#568). The relay may be down or unreachable while the peer can be
    /// reached directly: its next attempt starts with the direct and punch
    /// stages again (about 8 s) before the relay. Not for a peer known only
    /// through the relay (no address to try), a relay-only path, or two
    /// nodes behind symmetric NATs that go to the relay at once anyway.
    pub(super) fn retry_direct_after_relay(&mut self, idx: usize, now_ms: u64) {
        if self.nat_relay_at_once(idx) {
            return;
        }
        if self.peers[idx].path.retry_direct(now_ms) {
            self.peers[idx].relay = false;
        }
    }

    /// Peer `pk` is gone or lost its session: no post-reopen window for it.
    pub(super) fn nat_forget_reopen_glare(&mut self, pk: &[u8; 32]) {
        self.nat.reopen_glare.remove(pk);
        self.nat.retired.remove(pk);
        self.nat.direct_upgrade_pending.remove(pk);
    }

    /// The relayed handshake a reopen dropped toward peer `idx`, with the
    /// payload of `reply`, if its attempt has not run out and `reply` opens.
    /// Anyone can send one that does not: the handshake then stays.
    pub(super) fn nat_take_retired(
        &mut self,
        idx: usize,
        reply: &[u8],
        now_ms: u64,
    ) -> Option<(Box<super::HandshakingState>, Vec<u8>)> {
        let pk = self.peers[idx].pubkey;
        let r = self.nat.retired.get_mut(&pk)?;
        if now_ms >= r.until {
            self.nat.retired.remove(&pk);
            return None;
        }
        let payload = r.hs.hs.read_reply(reply, now_ms).ok()?;
        self.nat.retired.remove(&pk).map(|r| (r.hs, payload))
    }

    /// Whether a dropped relayed handshake toward peer `idx` is kept.
    pub(super) fn nat_has_retired(&self, idx: usize, now_ms: u64) -> bool {
        self.nat
            .retired
            .get(&self.peers[idx].pubkey)
            .is_some_and(|r| now_ms < r.until)
    }

    /// Forget the dropped relayed handshake toward peer `pk`: a later
    /// session settled the path (this node completed a handshake, a direct
    /// session came up, or a packet opened on the relayed one).
    pub(super) fn nat_forget_retired(&mut self, pk: &[u8; 32]) {
        self.nat.retired.remove(pk);
    }

    /// The dropped relayed Init toward peer `idx`, relay-wrapped (and
    /// fragmented as a relayed Init is), to send again after our answer to
    /// the peer's own relayed Init: counted against the relay server's
    /// retry budget like any relayed Init retry. Empty when none is kept,
    /// all repeats went, it is not due yet, or the budget is spent (the
    /// tick tries again).
    pub(super) fn nat_retired_resend(&mut self, idx: usize, now_ms: u64) -> Vec<EgressDatagram> {
        let due = self
            .nat
            .retired
            .get(&self.peers[idx].pubkey)
            .is_some_and(|r| {
                now_ms < r.until && r.resends < RETIRED_RESENDS && now_ms >= r.next_resend_ms
            });
        if !due || !self.take_server_budget(idx, now_ms, true) {
            return Vec::new();
        }
        let Some(r) = self.nat.retired.get_mut(&self.peers[idx].pubkey) else {
            return Vec::new();
        };
        r.resends += 1;
        r.next_resend_ms = now_ms.saturating_add(super::HANDSHAKE_RETRY_MS);
        // Sent again: its answer no longer times a round trip (#558).
        r.hs.last_sent_ms = now_ms;
        let init = r.hs.init_pkt.clone();
        let frag_len = super::handshake_frag_len_for(self.max_egress_len);
        super::handshake_packets(&init, frag_len, &mut self.junk_rng)
            .into_iter()
            .filter_map(|p| self.relay_wrap(idx, p))
            .collect()
    }

    /// Send due repeats of dropped relayed Inits (see `nat_retired_resend`):
    /// only toward a peer on a relayed session this node answered, and
    /// within the relay server budget.
    fn nat_retired_resends_due(&mut self, now_ms: u64) {
        let due: Vec<[u8; 32]> = self
            .nat
            .retired
            .iter()
            .filter(|(_, r)| r.resends < RETIRED_RESENDS && now_ms >= r.next_resend_ms)
            .map(|(pk, _)| *pk)
            .collect();
        for pk in due {
            let Some(i) = self.index_of_pubkey(&pk) else {
                continue;
            };
            // Only toward a peer on the relayed session this node answered
            // (completing a handshake of its own forgets the dropped one).
            if !self.peers[i].relay
                || !matches!(self.peers[i].state, PeerSessionState::Established(_))
            {
                continue;
            }
            let dgs = self.nat_retired_resend(i, now_ms);
            self.tick_egress.extend(dgs);
        }
    }

    /// Whether peer `idx`'s relayed Init goes unanswered: a reopen dropped
    /// our relayed handshake toward it less than `REOPEN_GLARE_MS` ago, and
    /// our key is the smaller (the glare rule, as if it were still in
    /// flight).
    pub(super) fn nat_reopen_glare(&self, idx: usize, now_ms: u64) -> bool {
        self.nat
            .reopen_glare
            .get(&self.peers[idx].pubkey)
            .is_some_and(|until| now_ms < *until)
    }

    /// Whether our handshake toward idle peer `idx` waits: it looked this
    /// node up less than `ANSWER_WAIT_MS` ago and its Init is on the way.
    /// Never for a peer with a handshake in flight or a session (a rekey is
    /// never held), and at most once per `HOLD_GAP_MS`.
    pub(super) fn nat_answer_wait(&self, idx: usize, now_ms: u64) -> bool {
        matches!(self.peers[idx].state, PeerSessionState::Idle)
            && self
                .nat
                .holds
                .get(&self.peers[idx].pubkey)
                .is_some_and(|h| now_ms.saturating_sub(h.started_ms) < ANSWER_WAIT_MS)
    }

    /// Our own handshake toward peer `idx` starts: if a hold for it ended
    /// without the peer's Init, say so once.
    pub(super) fn nat_note_own_start(&mut self, idx: usize) {
        if let Some(h) = self.nat.holds.get_mut(&self.peers[idx].pubkey) {
            if !h.logged {
                h.logged = true;
                eprintln!(
                    "yipd: NAT: no handshake came from the member that looked this node up: \
                     starting ours"
                );
            }
        }
    }

    /// Start a hold for peer `idx` at `now_ms` (tests).
    #[cfg(test)]
    pub(super) fn nat_hold_for_test(&mut self, idx: usize, now_ms: u64) {
        self.nat.holds.insert(
            self.peers[idx].pubkey,
            Hold {
                started_ms: now_ms,
                logged: false,
            },
        );
    }

    /// A junk datagram to `dst`: `[JUNK_TYPE]` and 16 to 47 random bytes
    /// (obfuscated like any junk when `obf_psk` is set), which a peer drops.
    /// Sent to open our NAT toward `dst`.
    fn junk_to(dst: SocketAddr) -> Option<EgressDatagram> {
        let mut rnd = [0u8; 48];
        getrandom::fill(&mut rnd).ok()?;
        let len = 16 + usize::from(rnd[0] % 32);
        let mut bytes = Vec::with_capacity(1 + len);
        bytes.push(yip_obf::JUNK_TYPE);
        bytes.extend_from_slice(&rnd[1..=len]);
        Some(EgressDatagram {
            fate: 0,
            dst,
            bytes,
            df_clear: true,
        })
    }

    /// Whether no direct path to peer `idx` can work: both behind
    /// symmetric NATs and the peer reachable no other way (see
    /// `nat_unreachable`). Needs the peer's observations.
    fn nat_relay_at_once(&self, idx: usize) -> bool {
        let Some(pn) = self.nat.peers.get(&self.peers[idx].pubkey) else {
            return false;
        };
        let Some(seen) = pn.seen else {
            return false;
        };
        !pn.obs.is_empty()
            && self
                .nat
                .prober
                .result()
                .is_some_and(|r| r.mapping.is_dependent())
            && self.nat_unreachable(idx, pn, seen)
    }

    /// With our mapping endpoint-dependent (as the peer's, which sent
    /// observations): no punch toward a mapping gets through. Unless the
    /// peer can be reached some other way: a public endpoint it signed (a
    /// forwarded port), one we were given, or our NAT letting anything in.
    /// Without its record we do not know (false: the usual punch window
    /// runs).
    fn nat_unreachable(&self, idx: usize, pn: &PeerNat, seen: SocketAddr) -> bool {
        let Some(signed) = &pn.signed else {
            return false;
        };
        let ours = self.nat.prober.result();
        // A private endpoint counts only when the relay sees the peer
        // at our own public address (one LAN behind one NAT).
        let same_nat = ours
            .and_then(|r| r.mapped)
            .is_some_and(|m| m.ip() == seen.ip());
        let dialable = signed.iter().any(|e| {
            e.port() != 0
                && !e.ip().is_unspecified()
                && (crate::membership::publishable_ip(e.ip()) || same_nat)
        });
        let reachable = dialable
            || self.peers[idx].configured_endpoint
            || ours.is_some_and(|r| r.trusted_filtering() == Filtering::EndpointIndependent);
        !reachable
    }

    /// Pick the traversal toward peer `idx` from what it published (#568):
    /// both ends symmetric, the relay now; the peer symmetric and
    /// predictable and ours a cone that filters by port, open our NAT toward
    /// its next ports.
    fn nat_evaluate(&mut self, idx: usize, now_ms: u64) {
        let pk = self.peers[idx].pubkey;
        let Some(pn) = self.nat.peers.get(&pk).cloned() else {
            return;
        };
        // No observations: the peer's mapping is not endpoint-dependent (or
        // it predates #568).
        if pn.obs.is_empty()
            || matches!(self.peers[idx].state, PeerSessionState::Established(_))
            || self.nat_retarget_active(idx)
        {
            return;
        }
        let Some(seen) = pn.seen else {
            return;
        };
        let ours = self.nat.prober.result().cloned();
        if ours.as_ref().is_some_and(|r| r.mapping.is_dependent()) {
            if self.nat_unreachable(idx, &pn, seen)
                && self.peers[idx].path.skip_to_relay(now_ms)
                && !self.nat.both_symmetric_logged
            {
                self.nat.both_symmetric_logged = true;
                eprintln!(
                    "yipd: NAT: this node and a peer are both behind symmetric NATs: \
                     using the relay at once"
                );
            }
            return;
        }
        if !self.nat.prediction || self.peers[idx].path.stage() != PathStage::Punching {
            return;
        }
        // Our NAT lets in any port of an address we sent to: the peer's
        // handshake gets through without prediction.
        if ours.as_ref().is_some_and(|r| {
            matches!(
                r.trusted_filtering(),
                Filtering::EndpointIndependent | Filtering::AddressDependent
            )
        }) {
            return;
        }
        let Some(pred) = Prediction::from_observations(&pn.obs, seen.ip()) else {
            return;
        };
        if self
            .nat
            .sprayed
            .get(&pk)
            .is_some_and(|t| now_ms.saturating_sub(*t) < PUNCH_MS)
        {
            return;
        }
        let mut targets = pred.targets_after(seen.port(), PREDICT_PORTS);
        self.peers[idx].path.extend_punch(now_ms);
        // Only as many as go out before the punch window closes, behind
        // those already waiting.
        let room =
            usize::try_from(self.peers[idx].path.punch_left_ms(now_ms) / PREDICT_INTERVAL_MS)
                .unwrap_or(usize::MAX)
                .saturating_sub(self.nat.spray.len())
                .min(MAX_SPRAY_QUEUE.saturating_sub(self.nat.spray.len()));
        targets.truncate(room);
        if targets.is_empty() {
            return;
        }
        self.nat.sprayed.insert(pk, now_ms);
        self.nat
            .sprayed
            .retain(|_, t| now_ms.saturating_sub(*t) < 2 * PUNCH_MS);
        if self.nat.spray.is_empty() {
            self.nat.next_spray_ms = now_ms;
        }
        let n = targets.len();
        self.nat.spray.extend(targets.into_iter().map(|t| (pk, t)));
        eprintln!(
            "yipd: NAT: peer behind a symmetric NAT (ports step {}): opening ours toward \
             {n} of its predicted ports",
            pred.delta
        );
    }

    /// Send the prediction datagrams due, junk datagrams (`junk_to`) the
    /// peer drops if one ever arrives. One every PREDICT_INTERVAL_MS,
    /// catching up on a slow tick. A peer no longer punching gets no more.
    fn drain_spray(&mut self, now_ms: u64) {
        let mut sent = 0;
        while sent < SPRAY_PER_TICK && now_ms >= self.nat.next_spray_ms {
            let Some((pk, dst)) = self.nat.spray.pop_front() else {
                return;
            };
            let punching = self.index_of_pubkey(&pk).is_some_and(|i| {
                !matches!(self.peers[i].state, PeerSessionState::Established(_))
                    && self.peers[i].path.stage() == PathStage::Punching
            });
            if !punching {
                continue;
            }
            self.nat.next_spray_ms = self.nat.next_spray_ms.saturating_add(PREDICT_INTERVAL_MS);
            let Some(d) = Self::junk_to(dst) else {
                return;
            };
            self.tick_egress.push(d);
            sent += 1;
        }
    }

    /// The prediction datagrams still waiting (tests).
    #[cfg(test)]
    pub(super) fn nat_spray_queue(&self) -> Vec<SocketAddr> {
        self.nat.spray.iter().map(|s| s.1).collect()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::testutil::*;
    use super::super::*;
    use super::{RekeyRetry, ANSWER_WAIT_MS, HOLD_GAP_MS, PEER_NAT_TTL_MS};
    use crate::handshake::PacketType;
    use crate::nat::{PREDICT_INTERVAL_MS, PREDICT_PORTS};
    use yip_crypto::generate_keypair;
    use yip_membership::node_id;
    use yip_rendezvous::{decode, Message, NatObservations, CHANGE_IP, CHANGE_PORT};

    /// The relay's other port and IP, as `--nat-alt-port` and
    /// `--nat-alt-ip` give them.
    const ALT_PORT: u16 = 51822;
    const ALT_IP: [u8; 4] = [203, 0, 113, 2];
    /// Where the simulated NAT maps this node.
    const PUBLIC_IP: [u8; 4] = [203, 0, 113, 200];

    fn peer(kp: &yip_crypto::Keypair) -> PeerConfig {
        PeerConfig {
            public_key: kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        }
    }

    fn udp_of(out: &DispatchOut<'_>) -> Vec<EgressDatagram> {
        match out {
            DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e.to_vec(),
            _ => Vec::new(),
        }
    }

    /// Whether `d` is a handshake Init to `dst`. Not a relay message: the
    /// relay's `Register` tag is the same byte as `HandshakeInit`.
    fn is_init_to(d: &EgressDatagram, dst: SocketAddr) -> bool {
        d.dst == dst && d.dst != mock_server() && d.bytes[0] == PacketType::HandshakeInit as u8
    }

    /// Tick `pm` at `now` (the path machine starts a handshake toward its
    /// candidate, as for any idle peer) and return its Init to `dst`.
    fn tick_init_to(pm: &mut PeerManager, now: u64, dst: SocketAddr) -> Option<Vec<u8>> {
        pm.tick(now)?
            .iter()
            .find(|d| is_init_to(d, dst))
            .map(|d| d.bytes.clone())
    }

    /// Answer the node's registration request as the relay at `from` does.
    fn answer_challenge(pm: &mut PeerManager, from: SocketAddr, now_ms: u64) {
        let challenge = Message::RegChallenge {
            relay_id: [7; 32],
            transport: yip_rendezvous::REG_TRANSPORT_UDP,
            nonce: [8; 16],
        };
        let _ = pm.on_udp(from, &rdv_bytes(&challenge), now_ms);
    }

    /// A NAT in front of the node: the public port for each destination,
    /// and whether it drops answers from where it never sent
    /// (port-restricted filtering).
    struct SimNat<'a> {
        port_for: &'a dyn Fn(SocketAddr) -> u16,
        port_filtering: bool,
        sent: Vec<SocketAddr>,
        /// The relay's other IP address, as its answers report it.
        other_ip: [u8; 4],
    }

    impl SimNat<'_> {
        /// Answer every NAT probe in `out` as a relay with another port and
        /// IP address would.
        fn answer(&mut self, pm: &mut PeerManager, out: &[EgressDatagram], now_ms: u64) {
            for d in out {
                let msg = decode(&d.bytes);
                if matches!(msg, Some(Message::RegChallengeReq)) {
                    answer_challenge(pm, d.dst, now_ms);
                }
                let Some(Message::Reflect { txid, change }) = msg else {
                    continue;
                };
                if !self.sent.contains(&d.dst) {
                    self.sent.push(d.dst);
                }
                let mut from = d.dst;
                let mut applied = 0;
                if change & CHANGE_PORT != 0 {
                    applied |= CHANGE_PORT;
                    from.set_port(if d.dst.port() == ALT_PORT {
                        mock_server().port()
                    } else {
                        ALT_PORT
                    });
                }
                if change & CHANGE_IP != 0 {
                    applied |= CHANGE_IP;
                    from.set_ip(self.other_ip.into());
                }
                if self.port_filtering && !self.sent.contains(&from) {
                    continue;
                }
                let reply = Message::Reflected {
                    txid,
                    applied,
                    observed: SocketAddr::from((PUBLIC_IP, (self.port_for)(d.dst))),
                    other_port: Some(ALT_PORT),
                    other_ip: Some(self.other_ip.into()),
                };
                let _ = pm.on_udp(from, &rdv_bytes(&reply), now_ms);
            }
        }
    }

    /// Tick `pm` until its NAT classification is done, answering its probes.
    fn classify(
        pm: &mut PeerManager,
        port_for: &dyn Fn(SocketAddr) -> u16,
        port_filtering: bool,
    ) -> u64 {
        let mut nat = SimNat {
            port_for,
            port_filtering,
            sent: Vec::new(),
            other_ip: ALT_IP,
        };
        for now in (0..20_000).step_by(50) {
            let out = pm.tick(now).map(<[_]>::to_vec).unwrap_or_default();
            nat.answer(pm, &out, now);
            if pm.nat_status().state == "done" {
                return now;
            }
        }
        panic!(
            "the NAT classification never finished: {:?}",
            pm.nat_status()
        );
    }

    /// A sequential symmetric NAT: a new port toward every server address,
    /// one up each time.
    fn symmetric(dst: SocketAddr) -> u16 {
        if dst == mock_server() {
            20_000
        } else if dst.ip() == mock_server().ip() {
            20_001
        } else if dst.port() == mock_server().port() {
            20_002
        } else {
            20_003
        }
    }

    #[test]
    fn the_node_probes_its_primary_relay_and_reports_what_it_found() {
        let local = generate_keypair();
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
        // No relay picked yet (the first tick picks the primary one).
        assert_eq!(pm.nat_status().state, "unavailable");
        let out = pm.tick(0).map(<[_]>::to_vec).unwrap_or_default();
        assert_eq!(pm.nat_status().state, "probing");
        let probes: Vec<_> = out
            .iter()
            .filter(|d| matches!(decode(&d.bytes), Some(Message::Reflect { .. })))
            .collect();
        assert_eq!(probes.len(), 1, "one base probe first");
        assert_eq!(probes[0].dst, mock_server());
        assert_eq!(probes[0].bytes.len(), yip_rendezvous::REFLECT_LEN);

        classify(&mut pm, &|_| 40_000, true);
        let st = pm.nat_status();
        assert_eq!(st.server, Some(mock_server()));
        assert_eq!(st.mapped, Some(SocketAddr::from((PUBLIC_IP, 40_000))));
        assert_eq!(st.mapping, "endpoint_independent");
        assert_eq!(st.filtering, "address_and_port_dependent");
        assert_eq!(st.nat_type, "port_restricted");
        assert!(!st.provisional);
        assert!(st
            .probes
            .iter()
            .any(|p| p.test == "change_port" && !p.answered));
        assert!(st.probes.iter().any(|p| p.test == "control" && p.answered));
        assert!(st.prediction_enabled);
    }

    /// The observations are a signed message of their own: the record
    /// carries only real endpoints (no marker, nothing undialable).
    #[test]
    fn a_symmetric_node_sends_its_mappings_as_signed_observations() {
        let ca = test_ca();
        let local = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, sent) = pm_with_mock_rdv_and_membership(&local, &[], membership);
        classify(&mut pm, &symmetric, true);
        let st = pm.nat_status();
        assert_eq!(st.nat_type, "symmetric", "{st:?}");
        assert!(st.predictable);
        let want: Vec<SocketAddr> = (20_001..=20_003)
            .map(|p| SocketAddr::from((PUBLIC_IP, p)))
            .collect();
        let sent = sent.borrow();
        let obs = sent
            .iter()
            .rev()
            .find_map(|m| match m {
                Message::NatObs { seen: None, obs } => Some(obs.clone()),
                _ => None,
            })
            .expect("observations after the classification");
        // They do not wait for the relay to answer the new registration.
        let first = sent
            .iter()
            .position(|m| matches!(m, Message::NatObs { obs, .. } if obs.addrs == want))
            .unwrap();
        assert!(
            matches!(sent[first - 1], Message::RegChallengeReq),
            "{:?}",
            sent[first - 1]
        );
        assert_eq!(obs.addrs, want);
        assert!(obs.sig_ok());
        assert_eq!(obs.cert.member_pubkey, local.public);
        let mut registrations = 0;
        for m in sent.iter() {
            if let Message::RegisterSignedV2 { record, .. } = m {
                registrations += 1;
                assert!(
                    record
                        .endpoints
                        .iter()
                        .all(|e| !e.ip().is_unspecified() && e.port() != 0 && !want.contains(e)),
                    "{:?}",
                    record.endpoints
                );
            }
        }
        assert!(registrations > 0);
    }

    /// A lookup before the first registration would find nobody, and tell
    /// nobody about us.
    #[test]
    fn a_lookup_waits_for_the_first_registration() {
        let ca = test_ca();
        let (local, other) = (generate_keypair(), generate_keypair());
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer(&other)], membership);
        // Traffic can be waiting before the first tick registers the node.
        assert!(pm.maybe_lookup(0, 0).is_none());
        let _ = pm.tick(0);
        // Later than the usual pace of lookups would hold one back.
        let now = LOOKUP_INTERVAL_MS;
        assert!(pm.relays.first_registration_pending());
        assert!(pm.maybe_lookup(0, now).is_none());
        answer_challenge(&mut pm, mock_server(), now);
        assert!(!pm.relays.first_registration_pending());
        assert!(pm.maybe_lookup(0, now + LOOKUP_INTERVAL_MS).is_some());
    }

    /// A new primary relay: the old relay's observations are withdrawn and
    /// its other addresses forgotten.
    #[test]
    fn a_relay_change_withdraws_the_observations() {
        let ca = test_ca();
        let local = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, sent) = pm_with_mock_rdv_and_membership(&local, &[], membership);
        let now = classify(&mut pm, &symmetric, true);
        assert!(!pm.nat.probe_addrs.is_empty());
        pm.set_rdv_server_addrs(vec!["198.51.100.250:51821".parse().unwrap()]);
        let out = pm.tick(now + 10).map(<[_]>::to_vec).unwrap_or_default();
        assert!(pm.nat.probe_addrs.is_empty());
        let asked = out
            .iter()
            .find(|d| matches!(decode(&d.bytes), Some(Message::RegChallengeReq)))
            .expect("the node registers again");
        answer_challenge(&mut pm, asked.dst, now + 20);
        let last = sent
            .borrow()
            .iter()
            .rev()
            .find_map(|m| match m {
                Message::NatObs { seen: None, obs } => Some(obs.addrs.clone()),
                _ => None,
            })
            .unwrap();
        assert!(last.is_empty(), "withdrawn: {last:?}");
    }

    /// A PeerInfo for `peer_kp`, seen by the relay at `seen`, with a signed
    /// record of `endpoints`.
    fn peer_info(
        ca: &ed25519_dalek::SigningKey,
        peer_kp: &yip_crypto::Keypair,
        seen: SocketAddr,
        endpoints: Vec<SocketAddr>,
    ) -> Vec<u8> {
        rdv_bytes(&Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: seen,
            record: Some(mk_record(ca, 55, peer_kp.public, endpoints, 1)),
        })
    }

    /// `peer_kp`'s signed NAT observations at `seq`.
    fn peer_obs_msg(
        ca: &ed25519_dalek::SigningKey,
        peer_kp: &yip_crypto::Keypair,
        addrs: &[SocketAddr],
        seq: u64,
    ) -> NatObservations {
        let key = ed25519_dalek::SigningKey::from_bytes(&[55; 32]);
        let cert = mk_cert(ca, peer_kp.public, key.verifying_key().to_bytes());
        NatObservations::sign(cert, seq, addrs, &[55; 32])
    }

    fn obs_bytes(seen: SocketAddr, obs: NatObservations) -> Vec<u8> {
        rdv_bytes(&Message::NatObs {
            seen: Some(seen),
            obs: Box::new(obs),
        })
    }

    /// A peer behind a sequential symmetric NAT: the relay saw it at :30000
    /// (its first flow), its mapping probes got :30002..=:30004, and its
    /// record signs `listen`.
    fn symmetric_peer() -> (SocketAddr, SocketAddr, Vec<SocketAddr>) {
        let listen: SocketAddr = "10.9.0.2:51820".parse().unwrap();
        let seen: SocketAddr = "198.51.100.40:30000".parse().unwrap();
        let obs = (30_002..=30_004)
            .map(|p| SocketAddr::new(seen.ip(), p))
            .collect();
        (listen, seen, obs)
    }

    #[test]
    fn a_cone_node_opens_its_nat_toward_a_symmetric_peers_next_ports() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) =
            pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let (listen, seen, obs) = symmetric_peer();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![listen]),
            0,
        );
        assert!(pm.nat_spray_queue().is_empty(), "no observations yet");
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o.clone()), 1);
        assert_eq!(pm.peers[0].path.candidate(), Some(listen));
        // First the port between the relay's mapping and the probes' (the
        // peer's flow toward us, opened before its probes), then the next.
        let want: Vec<SocketAddr> = std::iter::once(30_001)
            .chain(30_005..30_005 + PREDICT_PORTS as u16 - 1)
            .map(|p| SocketAddr::new(seen.ip(), p))
            .collect();
        assert_eq!(pm.nat_spray_queue(), want);

        // One datagram per PREDICT_INTERVAL_MS on average, in port order,
        // each a small junk datagram the peer drops.
        let mut sprayed = Vec::new();
        let mut now = 2;
        while now < 2_000 {
            let out = pm.tick(now).map(<[_]>::to_vec).unwrap_or_default();
            for d in out
                .iter()
                .filter(|d| d.dst.ip() == seen.ip() && d.dst != seen)
            {
                assert_eq!(d.bytes[0], yip_obf::JUNK_TYPE);
                assert!((17..=48).contains(&d.bytes.len()));
                sprayed.push((now, d.dst));
            }
            let count = sprayed.len() as u64;
            assert!(
                count <= now / PREDICT_INTERVAL_MS + 1,
                "too fast: {count} by {now}"
            );
            now += 10;
        }
        assert_eq!(sprayed.iter().map(|s| s.1).collect::<Vec<_>>(), want);

        // The same observations again within the punch window: nothing more.
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now);
        assert!(pm.nat_spray_queue().is_empty());
    }

    /// Late in a punch window that was already extended, only the
    /// datagrams that go out before it closes are queued.
    #[test]
    fn the_spray_fits_the_punch_window() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let (listen, seen, obs) = symmetric_peer();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![listen]),
            0,
        );
        assert!(pm.peers[0].path.extend_punch(0));
        let t = crate::path::PUNCH_MS - 500;
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), t);
        assert_eq!(
            pm.nat_spray_queue().len() as u64,
            500 / PREDICT_INTERVAL_MS,
            "only what drains in the 500 ms left"
        );
    }

    #[test]
    fn no_prediction_without_the_setting_or_on_an_unconfirmed_ip() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let (listen, seen, obs) = symmetric_peer();

        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        pm.set_nat_port_prediction(false);
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![listen]),
            0,
        );
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 0);
        assert!(pm.nat_spray_queue().is_empty());
        assert!(!pm.nat_status().prediction_enabled);

        // The relay sees the peer on another IP than its observations: no
        // spray.
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let elsewhere: SocketAddr = "198.51.100.41:30000".parse().unwrap();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, elsewhere, vec![listen]),
            0,
        );
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(elsewhere, o), 0);
        assert!(pm.nat_spray_queue().is_empty());
    }

    /// Observations that do not verify, belong to another member, are
    /// older than the last, or name private addresses are not acted on.
    #[test]
    fn unverified_or_stale_observations_are_ignored() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let other_kp = generate_keypair();
        let (listen, seen, obs) = symmetric_peer();
        let fresh = || {
            let membership = membership_trusting_ca_via_roots(&ca, local.public);
            let (mut pm, _) =
                pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
            let _ = pm.on_udp(
                mock_server(),
                &peer_info(&ca, &peer_kp, seen, vec![listen]),
                0,
            );
            pm
        };

        // A bad signature.
        let mut pm = fresh();
        let mut o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        o.addrs[0] = SocketAddr::new(seen.ip(), 31_000);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 1);
        assert!(pm.nat_spray_queue().is_empty(), "bad signature");

        // A cert from a CA we do not trust.
        let mut pm = fresh();
        let rogue = ed25519_dalek::SigningKey::from_bytes(&[77; 32]);
        let o = peer_obs_msg(&rogue, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 1);
        assert!(pm.nat_spray_queue().is_empty(), "untrusted cert");

        // Another member's: not ours to act on (and not a peer).
        let mut pm = fresh();
        let o = peer_obs_msg(&ca, &other_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 1);
        assert!(pm.nat_spray_queue().is_empty(), "another member");

        // Private addresses from a public relay.
        let mut pm = fresh();
        let private: Vec<SocketAddr> = (30_002..=30_004)
            .map(|p| SocketAddr::from(([10, 1, 2, 3], p)))
            .collect();
        let o = peer_obs_msg(&ca, &peer_kp, &private, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 1);
        assert!(pm.nat_spray_queue().is_empty(), "private addresses");

        // An older seq than the last does not replace it.
        let mut pm = fresh();
        let o = peer_obs_msg(&ca, &peer_kp, &[], 9);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 1);
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 8);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 2);
        assert!(pm.nat_spray_queue().is_empty(), "older seq");
    }

    #[test]
    fn two_symmetric_nats_go_to_the_relay_at_once() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let now = classify(&mut pm, &symmetric, true);
        assert_eq!(pm.nat_status().nat_type, "symmetric");
        let (_, seen, obs) = symmetric_peer();

        // The lookup answer: the peer signs only a LAN address, which is
        // not ours. A handshake starts toward it, which sets the
        // peer's endpoint to that punch target: not a way to reach it.
        let lan: SocketAddr = "10.9.0.2:51820".parse().unwrap();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![lan]),
            now,
        );
        assert!(tick_init_to(&mut pm, now + 1, lan).is_some());
        assert!(pm.peers[0].endpoint.is_some());

        // Nothing but the relay reaches the peer.
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now + 2);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Relaying);
        assert!(pm.nat_spray_queue().is_empty());
    }

    #[test]
    fn two_symmetric_nats_still_punch_toward_a_signed_endpoint() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let now = classify(&mut pm, &symmetric, true);
        let (_, seen, obs) = symmetric_peer();
        // A forwarded port on its public address.
        let fwd = SocketAddr::new(seen.ip(), 51_820);
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![fwd]),
            now,
        );
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now + 1);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
        assert_eq!(pm.peers[0].path.candidate(), Some(fwd));
    }

    /// The relay sends a member's observations to the member it looks up.
    /// An idle node opens its NAT toward the looker with one junk datagram,
    /// looks it up, and starts no handshake of its own for
    /// `ANSWER_WAIT_MS`, so that the looker's Init is answered.
    #[test]
    fn a_looked_up_node_opens_its_nat_and_waits_for_the_lookers_init() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        pm.relays.registered(0, 0);
        let seen: SocketAddr = "198.51.100.40:41000".parse().unwrap();
        let o = peer_obs_msg(&ca, &peer_kp, &[], 3);
        let out = udp_of(&pm.on_udp(mock_server(), &obs_bytes(seen, o.clone()), 0));
        let junk: Vec<_> = out.iter().filter(|d| d.dst == seen).collect();
        assert_eq!(junk.len(), 1, "{out:?}");
        assert_eq!(junk[0].bytes[0], yip_obf::JUNK_TYPE);
        assert!(
            rdv_msgs_to(&out, mock_server()).iter().any(
                |m| matches!(m, Message::Lookup { node } if *node == node_id(&peer_kp.public))
            ),
            "it looks the peer up: {out:?}"
        );
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));

        // Its lookup answer arrives: still no Init within the wait.
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![seen]),
            10,
        );
        for now in (20..ANSWER_WAIT_MS).step_by(50) {
            let out = pm.tick(now).map(<[_]>::to_vec).unwrap_or_default();
            assert!(
                !out.iter().any(|d| is_init_to(d, seen)),
                "an Init of its own at {now}"
            );
        }
        // The same observations again: no second junk datagram.
        let out = udp_of(&pm.on_udp(mock_server(), &obs_bytes(seen, o), 30));
        assert!(!out.iter().any(|d| d.dst == seen), "{out:?}");
        // Unanswered, it starts its own once the wait is over.
        let out = pm
            .tick(ANSWER_WAIT_MS + 10)
            .map(<[_]>::to_vec)
            .unwrap_or_default();
        assert!(out.iter().any(|d| is_init_to(d, seen)), "{out:?}");
    }

    /// Two mesh nodes that trust `ca`, `small` with the smaller key.
    pub(in crate::peer_manager) fn mesh_pair(
        ca: &ed25519_dalek::SigningKey,
        peer_ca: &ed25519_dalek::SigningKey,
    ) -> (
        PeerManager,
        PeerManager,
        yip_crypto::Keypair,
        yip_crypto::Keypair,
    ) {
        let a = generate_keypair();
        let b = generate_keypair();
        let (small, large) = if a.public < b.public { (a, b) } else { (b, a) };
        let (pm_s, _) = pm_with_mock_rdv_and_membership(
            &small,
            &[peer(&large)],
            membership_trusting_ca_via_roots(ca, small.public),
        );
        let (pm_l, _) = pm_with_mock_rdv_and_membership(
            &large,
            &[peer(&small)],
            membership_trusting_ca_via_roots(peer_ca, large.public),
        );
        (pm_s, pm_l, small, large)
    }

    /// The looked-up node has the smaller key, and the looker's Init comes
    /// from another address than the relay saw it at (a second address, or
    /// a new mapping). The looked-up node answers it: idle, it has no
    /// handshake of its own to prefer.
    #[test]
    fn a_looked_up_node_with_the_smaller_key_answers_an_init_from_elsewhere() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let l_other: SocketAddr = "198.51.100.51:40000".parse().unwrap();
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();

        // L looks S up and starts toward it.
        let _ = pm_l.on_udp(mock_server(), &peer_info(&ca, &small, s_addr, vec![]), 0);
        let l_init = tick_init_to(&mut pm_l, 1, s_addr).expect("the looker starts");
        // The relay gives S the looker's observations.
        let o = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(l_seen, o), 2);
        let _ = pm_s.tick(3);
        let resp = resp_bytes(&pm_s.on_udp(l_other, &l_init, 4));
        assert_eq!(resp.len(), 1, "the smaller key answers the looker's Init");
        let _ = pm_l.on_udp(s_addr, &resp[0], 5);
        let tag_s = established_tag(&pm_s, 0).expect("S established");
        let tag_l = established_tag(&pm_l, 0).expect("L established");
        assert_eq!(tag_s, tag_l);
    }

    /// The looked-up node behind a symmetric NAT gets the observations of a
    /// looker behind one too. Once its lookup brings the looker's record
    /// (no endpoint it can reach), it goes to the relay at once, with no
    /// direct handshake of its own.
    #[test]
    fn a_looked_up_symmetric_node_goes_to_the_relay_for_a_symmetric_looker() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let now = classify(&mut pm, &symmetric, true);
        let (lan, seen, obs) = symmetric_peer();
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now);
        // It looks the looker up (at once, or within a lookup interval when
        // it just did), and the answer comes back.
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![lan]),
            now + 1,
        );
        assert_eq!(pm.peers[0].path.stage(), PathStage::Relaying);
        let out = pm.tick(now + 2).map(<[_]>::to_vec).unwrap_or_default();
        assert!(has_relayed_handshake_init(Some(&out)), "{out:?}");
        assert!(!out
            .iter()
            .any(|d| is_init_to(d, seen) || is_init_to(d, lan)));
    }

    /// The relay's view of a peer is checked like any observation: a
    /// private one from a public relay is neither kept nor sent to.
    #[test]
    fn a_private_seen_address_from_a_public_relay_is_ignored() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let seen: SocketAddr = "10.1.2.3:41000".parse().unwrap();
        let o = peer_obs_msg(&ca, &peer_kp, &[], 3);
        let out = udp_of(&pm.on_udp(mock_server(), &obs_bytes(seen, o), 0));
        assert!(!out.iter().any(|d| d.dst == seen), "{out:?}");
        assert_eq!(pm.nat.peers[&peer_kp.public].seen, None);
    }

    /// An older seq is refused after what the peer published expired.
    #[test]
    fn an_older_seq_is_refused_after_the_observations_expire() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let (_, seen, obs) = symmetric_peer();
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 9);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 0);
        let later = PEER_NAT_TTL_MS + 1_000;
        let _ = pm.tick(later);
        assert!(!pm.nat.peers.contains_key(&peer_kp.public), "expired");
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 8);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), later + 1);
        assert!(
            !pm.nat.peers.contains_key(&peer_kp.public),
            "an older seq is not taken"
        );
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 10);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), later + 2);
        assert!(pm.nat.peers.contains_key(&peer_kp.public));
    }

    #[test]
    fn the_path_is_called_relay_never_derp() {
        let (pm, _, _, _) = established_relay_pm(u64::MAX);
        let routes = pm.routes();
        assert!(!routes.is_empty());
        for r in &routes {
            // `relay`, or `relay <address>` once the relay is known (#558).
            assert!(
                r.next_hop == "relay" || r.next_hop.starts_with("relay "),
                "{}",
                r.next_hop
            );
            assert!(!r.direct);
        }
        assert_eq!(pm.peer_stats()[0].path.as_deref(), Some("relay"));

        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let (pm, _) = pm_with_mock_rdv(&local, &[peer(&peer_kp)]);
        assert_eq!(pm.peer_stats()[0].path.as_deref(), Some("pending"));
        let topo = pm.topology("yip0");
        assert_eq!(topo.relay_peers, 0, "a peer with no session is not relayed");
    }

    /// A datagram from one of the relay's other addresses that is not the
    /// answer to a probe is handled as from anyone: naming a peer's address
    /// as the relay's other one does not cut that peer off. With and
    /// without `obf_psk`.
    #[test]
    fn a_peer_at_a_probe_address_is_not_swallowed() {
        for psk in [None, Some([6u8; 32])] {
            let a = generate_keypair();
            let b = generate_keypair();
            let (mut pm_a, _) = pm_with_mock_rdv(&a, &[peer(&b)]);
            let (mut pm_b, _) = pm_with_mock_rdv(&b, &[peer(&a)]);
            pm_a.set_obf_psk(psk);
            pm_b.set_obf_psk(psk);
            let a_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
            let b_addr: SocketAddr = "198.51.100.61:51820".parse().unwrap();
            let mut answer = rdv_bytes(&Message::PeerInfo {
                node: node_id(&a.public),
                reflexive: a_addr,
                record: None,
            });
            if let Some(psk) = psk {
                // From the relay, wrapped like all its traffic.
                let key = yip_obf::derive_key(&psk);
                answer = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &answer, 0).expect("obf");
            }
            let _ = pm_b.on_udp(mock_server(), &answer, 0);
            // The tick sends it, obfuscated (maybe in fragments, with
            // decoys, held back a few ms for jitter) when `obf_psk` is set.
            let sent: Vec<EgressDatagram> = (1..500)
                .step_by(10)
                .flat_map(|now| pm_b.tick(now).map(<[_]>::to_vec).unwrap_or_default())
                .filter(|d| d.dst == a_addr)
                .collect();
            assert!(!sent.is_empty(), "b punches (obf {})", psk.is_some());
            pm_a.set_nat_probe_addrs(vec![b_addr]);
            // The answer, obfuscated, may be held back for jitter too.
            let mut out = Vec::new();
            for d in &sent {
                out.extend(udp_of(&pm_a.on_udp(b_addr, &d.bytes, 2)));
            }
            for now in (3..500).step_by(10) {
                out.extend(pm_a.tick(now).map(<[_]>::to_vec).unwrap_or_default());
            }
            assert!(
                out.iter().any(|d| d.dst == b_addr),
                "the Init is answered (obf {})",
                psk.is_some()
            );
        }
    }

    /// A worker shard forwards from the relay's other addresses only the
    /// answers to probes, not a peer's data that comes from there too.
    /// With and without `obf_psk`.
    #[test]
    fn workers_forward_only_probe_answers_from_a_probe_address() {
        for psk in [None, Some([6u8; 32])] {
            let local = generate_keypair();
            let (mut pm, _) = pm_with_mock_rdv(&local, &[]);
            pm.set_obf_psk(psk);
            let at: SocketAddr = "198.51.100.61:51820".parse().unwrap();
            pm.set_nat_probe_addrs(vec![at]);
            let mut answer = rdv_bytes(&Message::Reflected {
                txid: [1; 8],
                applied: 0,
                observed: SocketAddr::from((PUBLIC_IP, 1)),
                other_port: None,
                other_ip: None,
            });
            let mut data = vec![PacketType::Data as u8];
            data.extend_from_slice(&[0u8; 40]);
            if let Some(psk) = psk {
                // Wrapped as relay traffic, like any rendezvous message; a
                // wrapped message that is not a probe answer is not one.
                let key = yip_obf::derive_key(&psk);
                answer = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &answer, 0).expect("obf");
                let other = rdv_bytes(&Message::NotFound { node: [9; 16] });
                data = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &other, 0).expect("obf");
            }
            assert!(
                pm.is_shard0_control_datagram(at, &answer),
                "obf {}",
                psk.is_some()
            );
            assert!(
                !pm.is_shard0_control_datagram(at, &data),
                "obf {}",
                psk.is_some()
            );
        }
    }

    /// The relay names a peer's endpoint as its other address: no probe
    /// goes there.
    #[test]
    fn a_peer_address_named_as_the_relays_other_one_is_not_probed() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let at = SocketAddr::new(ALT_IP.into(), mock_server().port());
        let mut cfg = peer(&peer_kp);
        cfg.endpoint = Some(at);
        let (mut pm, _) = pm_with_mock_rdv(&local, &[cfg]);
        let mut nat = SimNat {
            port_for: &|_| 40_000,
            port_filtering: true,
            sent: Vec::new(),
            other_ip: ALT_IP,
        };
        for now in (0..5_000).step_by(50) {
            let out = pm.tick(now).map(<[_]>::to_vec).unwrap_or_default();
            assert!(
                !out.iter().any(|d| d.dst.ip() == at.ip()
                    && matches!(decode(&d.bytes), Some(Message::Reflect { .. }))),
                "a probe to the peer's address"
            );
            nat.answer(&mut pm, &out, now);
        }
        let st = pm.nat_status();
        assert_eq!(st.state, "done");
        assert!(st.reason.unwrap().contains("peer or relay"));
    }

    /// The smaller key, punching toward where the relay saw its peer,
    /// receives the peer's Init from another address on the same IP (the
    /// new mapping a symmetric NAT made toward it): it sends its own Init
    /// there instead, and the two converge on one session. A replay of
    /// that Init, one from another IP, or a late lookup answer do not move
    /// the punch again.
    #[test]
    fn an_init_from_a_new_mapping_retargets_the_punch() {
        let a = generate_keypair();
        let b = generate_keypair();
        let (small, large) = if a.public < b.public { (a, b) } else { (b, a) };
        let (mut pm_s, _) = pm_with_mock_rdv(&small, &[peer(&large)]);
        let (mut pm_l, _) = pm_with_mock_rdv(&large, &[peer(&small)]);
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let l_new: SocketAddr = "198.51.100.50:30001".parse().unwrap();
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();

        // Each looks the other up and starts toward it.
        let answer = |node: &[u8; 32], reflexive| {
            rdv_bytes(&Message::PeerInfo {
                node: node_id(node),
                reflexive,
                record: None,
            })
        };
        let _ = pm_s.on_udp(mock_server(), &answer(&large.public, l_seen), 0);
        assert!(tick_init_to(&mut pm_s, 0, l_seen).is_some());
        let _ = pm_l.on_udp(mock_server(), &answer(&small.public, s_addr), 0);
        let l_init = tick_init_to(&mut pm_l, 0, s_addr).expect("the larger key punches too");

        // Too soon: S's own Init may still be answered where it went.
        assert!(udp_of(&pm_s.on_udp(l_new, &l_init, 10)).is_empty());
        // Another IP than the relay sees the peer at: not moved there.
        let stranger: SocketAddr = "192.0.2.77:30001".parse().unwrap();
        assert!(udp_of(&pm_s.on_udp(stranger, &l_init, 1_000)).is_empty());

        // L's retry reaches S from L's new mapping, not where S punches.
        let out = udp_of(&pm_s.on_udp(l_new, &l_init, 1_000));
        let s_init = out
            .iter()
            .find(|d| d.dst == l_new && d.bytes[0] == PacketType::HandshakeInit as u8)
            .expect("the punch moves to where the peer's Init came from")
            .bytes
            .clone();

        // A late lookup answer does not move it back, nor does the next
        // tick.
        let _ = pm_s.on_udp(mock_server(), &answer(&large.public, l_seen), 1_005);
        assert_eq!(pm_s.peers[0].path.candidate(), Some(l_new));
        let ticked = pm_s.tick(1_006).map(<[_]>::to_vec).unwrap_or_default();
        assert!(!ticked
            .iter()
            .any(|d| d.dst == l_seen && d.bytes[0] == PacketType::HandshakeInit as u8));
        // The same Init again, from yet another port, a retry later: it is
        // not newer, so the punch stays.
        let l_other: SocketAddr = "198.51.100.50:30007".parse().unwrap();
        assert!(udp_of(&pm_s.on_udp(l_other, &l_init, 2_100)).is_empty());

        let resp = resp_bytes(&pm_l.on_udp(s_addr, &s_init, 2_110));
        assert_eq!(resp.len(), 1, "the larger key answers the new Init");
        let _ = pm_s.on_udp(l_new, &resp[0], 2_120);
        let tag_s = established_tag(&pm_s, 0).expect("S established");
        let tag_l = established_tag(&pm_l, 0).expect("L established");
        assert_eq!(tag_s, tag_l);
    }

    /// A punch moved to a new mapping is a direct handshake, also when a
    /// relayed packet from the peer had marked it relayed: its retries go
    /// to the new mapping, not over the relay.
    #[test]
    fn a_moved_punch_retries_directly() {
        let a = generate_keypair();
        let b = generate_keypair();
        let (small, large) = if a.public < b.public { (a, b) } else { (b, a) };
        let (mut pm_s, _) = pm_with_mock_rdv(&small, &[peer(&large)]);
        let (mut pm_l, _) = pm_with_mock_rdv(&large, &[peer(&small)]);
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let l_new: SocketAddr = "198.51.100.50:30001".parse().unwrap();
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let answer = |node: &[u8; 32], reflexive| {
            rdv_bytes(&Message::PeerInfo {
                node: node_id(node),
                reflexive,
                record: None,
            })
        };
        let _ = pm_s.on_udp(mock_server(), &answer(&large.public, l_seen), 0);
        assert!(tick_init_to(&mut pm_s, 0, l_seen).is_some());
        let _ = pm_l.on_udp(mock_server(), &answer(&small.public, s_addr), 0);
        let l_init = tick_init_to(&mut pm_l, 0, s_addr).expect("the larger key punches too");
        pm_s.peers[0].relay = true;
        let out = udp_of(&pm_s.on_udp(l_new, &l_init, 1_000));
        assert!(out.iter().any(|d| is_init_to(d, l_new)), "the punch moved");
        assert!(!pm_s.peers[0].relay);
        // A relayed packet after the move does not mark it relayed again.
        let mut junk = vec![PacketType::Data as u8];
        junk.extend_from_slice(&[7; 40]);
        let _ = pm_s.on_udp(mock_server(), &relay_deliver(&large, junk), 1_500);
        assert!(!pm_s.peers[0].relay);
        let retry = pm_s.tick(2_100).map(<[_]>::to_vec).unwrap_or_default();
        assert!(
            retry.iter().any(|d| is_init_to(d, l_new)),
            "retried directly"
        );
        assert!(!retry.iter().any(|d| d.dst == mock_server()
            && matches!(decode(&d.bytes), Some(Message::RelaySend { .. }))));
    }

    /// The smaller key punches toward the endpoint the larger one signed
    /// (`l_signed`), and the larger one's Init arrives from a new port on
    /// that endpoint's IP address, not the one the relay sees it at. Returns
    /// whether the punch moved there.
    fn mesh_retarget(peer_ca: &ed25519_dalek::SigningKey) -> bool {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, peer_ca);
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let l_signed: SocketAddr = "198.51.100.70:51820".parse().unwrap();
        let l_new: SocketAddr = "198.51.100.70:30001".parse().unwrap();
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let _ = pm_s.on_udp(
            mock_server(),
            &peer_info(&ca, &large, l_seen, vec![l_signed]),
            0,
        );
        assert!(tick_init_to(&mut pm_s, 0, l_signed).is_some());
        let _ = pm_l.on_udp(
            mock_server(),
            &peer_info(peer_ca, &small, s_addr, vec![]),
            0,
        );
        let l_init = tick_init_to(&mut pm_l, 0, s_addr).expect("the larger key punches too");
        udp_of(&pm_s.on_udp(l_new, &l_init, 1_000))
            .iter()
            .any(|d| is_init_to(d, l_new))
    }

    /// An Init from the IP address of an endpoint the peer signed moves the
    /// punch, though the relay sees the peer elsewhere.
    #[test]
    fn an_init_from_a_signed_address_retargets_the_punch() {
        assert!(mesh_retarget(&test_ca()));
    }

    /// The same Init with a certificate our roots do not sign does not.
    #[test]
    fn an_init_with_a_bad_certificate_does_not_retarget_the_punch() {
        let rogue = ed25519_dalek::SigningKey::from_bytes(&[77; 32]);
        assert!(!mesh_retarget(&rogue));
    }

    /// A looked-up node is sent the looker's observations every 500 ms for
    /// 10 s (a relay or member doing it on purpose), and its lookups are
    /// answered. Its own Init still goes out once the first hold is over,
    /// through `step` (traffic or the tick). Returns when it went.
    fn first_own_init(step: &dyn Fn(&mut PeerManager, u64) -> Vec<EgressDatagram>) -> u64 {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let seen: SocketAddr = "198.51.100.40:41000".parse().unwrap();
        let mut seq = 1;
        for now in (0..10_000).step_by(50) {
            if now % 500 == 0 {
                seq += 1;
                let o = peer_obs_msg(&ca, &peer_kp, &[], seq);
                let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now);
            }
            if now % 1_000 == 50 {
                let _ = pm.on_udp(
                    mock_server(),
                    &peer_info(&ca, &peer_kp, seen, vec![seen]),
                    now,
                );
            }
            if step(&mut pm, now).iter().any(|d| is_init_to(d, seen)) {
                return now;
            }
        }
        panic!("no Init of its own in 10 s");
    }

    #[test]
    fn repeated_observations_hold_our_handshake_once_with_traffic_waiting() {
        let at = first_own_init(&|pm, now| {
            let dst = pm.peers[0].addr;
            pm.on_tun(&ipv6_pkt_to(dst), now).to_vec()
        });
        assert!(
            (ANSWER_WAIT_MS..=ANSWER_WAIT_MS + 100).contains(&at),
            "{at}"
        );
    }

    #[test]
    fn repeated_observations_hold_our_handshake_once_through_the_tick() {
        let at = first_own_init(&|pm, now| pm.tick(now).map(<[_]>::to_vec).unwrap_or_default());
        assert!(
            (ANSWER_WAIT_MS..=ANSWER_WAIT_MS + 100).contains(&at),
            "{at}"
        );
    }

    /// Within `HOLD_GAP_MS` of a hold, observations that arrive when the
    /// node is idle again with no candidate start no new one.
    #[test]
    fn a_hold_is_not_renewed_within_the_gap() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let seen: SocketAddr = "198.51.100.40:41000".parse().unwrap();
        let o = peer_obs_msg(&ca, &peer_kp, &[], 2);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 0);
        assert!(pm.nat_answer_wait(0, 1));
        assert!(!pm.nat_answer_wait(0, ANSWER_WAIT_MS));
        pm.peers[0].path.reset(2_000);
        let o = peer_obs_msg(&ca, &peer_kp, &[], 3);
        let out = udp_of(&pm.on_udp(mock_server(), &obs_bytes(seen, o), 2_000));
        assert!(!pm.nat_answer_wait(0, 2_001), "renewed");
        assert!(!out.iter().any(|d| d.dst == seen), "{out:?}");
        // After the gap, a new lookup holds again.
        let later = HOLD_GAP_MS + 1;
        pm.peers[0].path.reset(later);
        let o = peer_obs_msg(&ca, &peer_kp, &[], 4);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), later);
        assert!(pm.nat_answer_wait(0, later + 1));
    }

    /// A hold never delays a rekey: the rekey Init goes out at the same
    /// tick with and without one.
    #[test]
    fn a_hold_does_not_delay_a_rekey() {
        let first_rekey = |hold: bool| {
            let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
            if hold {
                pm.nat_hold_for_test(0, 0);
            }
            (0..2_000)
                .step_by(10)
                .find(|now| has_handshake_init(pm.tick(*now)))
        };
        let with = first_rekey(true);
        assert!(with.is_some(), "no rekey at all");
        assert_eq!(with, first_rekey(false));
    }

    /// The payload of every handshake message `out` sends through the relay.
    fn relayed(out: &[EgressDatagram], ty: PacketType) -> Vec<Vec<u8>> {
        out.iter()
            .filter(|d| d.dst == mock_server())
            .filter_map(|d| match decode(&d.bytes) {
                Some(Message::RelaySend { payload, .. })
                    if payload.first() == Some(&(ty as u8)) =>
                {
                    Some(payload)
                }
                _ => None,
            })
            .collect()
    }

    /// The Init of `pm`'s relayed handshake toward its peer, if one is in
    /// flight (read from its state: other relayed datagrams can start with
    /// the Init's type byte).
    fn relayed_init_in_flight(pm: &PeerManager) -> Option<Vec<u8>> {
        match &pm.peers[0].state {
            PeerSessionState::Handshaking(h) if h.via_relay => Some(h.init_pkt.clone()),
            _ => None,
        }
    }

    /// S (the smaller key) has been up for a while: its lookups of L found
    /// nothing, and it is on the relay stage with a relayed handshake in
    /// flight. Returns the time and that relayed Init.
    fn s_on_the_relay(pm_s: &mut PeerManager) -> (u64, Vec<u8>) {
        let mut now = 0;
        let mut init = None;
        while init.is_none() {
            let _ = pm_s.tick(now);
            if pm_s.peers[0].path.stage() == PathStage::Relaying {
                init = relayed_init_in_flight(pm_s);
            }
            now += 100;
            assert!(now < 20_000, "never gave up for the relay");
        }
        assert!(matches!(pm_s.peers[0].state, PeerSessionState::Handshaking(ref h) if h.via_relay));
        (now, init.unwrap())
    }

    /// Both key orders, including a reply to the old relayed attempt
    /// crossing the new direct attempt. Neither side has membership.
    #[test]
    fn configured_late_joiner_converges_directly_in_both_key_orders() {
        for (starts_small, crossed) in [(false, false), (true, false), (true, true)] {
            let mut a = generate_keypair();
            let mut b = generate_keypair();
            if (a.public < b.public) != starts_small {
                std::mem::swap(&mut a, &mut b);
            }
            let ep_a = "198.51.100.60:51820".parse().unwrap();
            let ep_b = "198.51.100.50:51820".parse().unwrap();
            let mut cfg_a = peer(&a);
            cfg_a.endpoint = Some(ep_a);
            let mut cfg_b = peer(&b);
            cfg_b.endpoint = Some(ep_b);
            let (mut first, _) = pm_with_mock_rdv(&a, &[cfg_b]);
            let (mut late, _) = pm_with_mock_rdv(&b, &[cfg_a]);
            let (now, old) = s_on_the_relay(&mut first);
            let init = tick_init_to(&mut late, 1, ep_a).unwrap();
            let reply = if crossed {
                let out = udp_of(&late.on_udp(mock_server(), &relay_deliver(&a, old), 2));
                Some(relayed(&out, PacketType::HandshakeResp).remove(0))
            } else {
                None
            };
            let direct = udp_of(&first.on_udp(ep_b, &init, now));
            assert!(direct.iter().all(|d| d.dst == ep_b));
            if starts_small {
                let retry = direct
                    .iter()
                    .find(|d| is_init_to(d, ep_b))
                    .expect("direct retry");
                assert!(first.nat_has_retired(0, now));
                if let Some(reply) = reply {
                    first.on_udp(mock_server(), &relay_deliver(&b, reply), now + 1);
                    assert!(established_tag(&first, 0).is_none());
                }
                let resp = resp_bytes(&late.on_udp(ep_a, &retry.bytes, 3));
                let confirm = udp_of(&first.on_udp(ep_b, &resp[0], now + 2));
                for d in confirm {
                    late.on_udp(ep_a, &d.bytes, 4);
                }
                assert!(!first.nat_has_retired(0, now + 2));
            } else {
                late.on_udp(ep_a, &direct[0].bytes, 3);
            }
            assert!(!first.peers[0].relay && !late.peers[0].relay);
            assert!(established_tag(&first, 0).is_some());
            assert_eq!(established_tag(&first, 0), established_tag(&late, 0));
        }
    }

    /// A one-way direct path cannot repeatedly preempt a working relay
    /// attempt. A delayed answer to the original Init still completes it.
    #[test]
    fn configured_late_joiner_falls_back_to_the_original_relay_session() {
        let ca = test_ca();
        let (_, _, a, b) = mesh_pair(&ca, &ca);
        let ep_a = "198.51.100.60:51820".parse().unwrap();
        let ep_b = "198.51.100.50:51820".parse().unwrap();
        let mut cfg_a = peer(&a);
        cfg_a.endpoint = Some(ep_a);
        let mut cfg_b = peer(&b);
        cfg_b.endpoint = Some(ep_b);
        let (mut first, _) = pm_with_mock_rdv(&a, &[cfg_b]);
        let (mut late, _) = pm_with_mock_rdv(&b, &[cfg_a]);
        let (now, old) = s_on_the_relay(&mut first);
        let init = tick_init_to(&mut late, 1, ep_a).unwrap();
        let out = udp_of(&late.on_udp(mock_server(), &relay_deliver(&a, old), 2));
        let response = relayed(&out, PacketType::HandshakeResp).remove(0);
        let other = "198.51.100.80:51820".parse().unwrap();
        let retry = udp_of(&first.on_udp(other, &init, now));
        assert!(retry.iter().any(|d| is_init_to(d, ep_b)));
        assert!(retry.iter().all(|d| d.dst == ep_b));
        // Lose every direct packet. After one bounded window the relay
        // is eligible again, even if direct Inits keep arriving.
        let deadline = now + crate::path::DIRECT_MS + crate::path::PUNCH_MS + 500;
        for t in (now..deadline).step_by(50) {
            first.tick(t);
            if relayed_init_in_flight(&first).is_some() {
                break;
            }
        }
        assert!(relayed_init_in_flight(&first).is_some());
        assert!(first.nat_has_retired(0, deadline));
        assert!(first.retry_static_endpoint(0, deadline).is_none());
        first.on_udp(mock_server(), &relay_deliver(&b, response), deadline);
        assert!(first.peers[0].relay && late.peers[0].relay);
        assert!(established_tag(&first, 0).is_some());
        assert_eq!(established_tag(&first, 0), established_tag(&late, 0));
    }

    #[test]
    fn configured_late_joiner_requires_a_static_endpoint_and_no_membership() {
        let ca = test_ca();
        let (mut pm, _, _, _) = mesh_pair(&ca, &ca);
        let (now, init) = s_on_the_relay(&mut pm);
        pm.peers[0]
            .path
            .on_direct_addr("198.51.100.5:443".parse().unwrap());
        assert_eq!(pm.retry_static_endpoint(0, now), None);
        pm.membership = None;
        pm.peers[0].path.clear_direct();
        assert_eq!(pm.retry_static_endpoint(0, now), None);
        assert_eq!(relayed_init_in_flight(&pm), Some(init));
    }

    /// A peer that comes online later than this node: this node gave up
    /// on it for the relay (and keeps a relayed handshake going). The
    /// peer's lookup brings its observations: this node, the smaller key,
    /// starts over with a direct attempt, waits for the peer's Init and
    /// answers it, so the tunnel is direct.
    #[test]
    fn a_peer_that_comes_online_later_gets_a_direct_path() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let (now, _) = s_on_the_relay(&mut pm_s);

        // L comes online (its own clock starts at 0) and looks S up: it
        // starts toward S, and the relay gives S its observations.
        let _ = pm_l.on_udp(mock_server(), &peer_info(&ca, &small, s_addr, vec![]), 0);
        let l_init = tick_init_to(&mut pm_l, 1, s_addr).expect("L starts");
        let o = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(l_seen, o.clone()), now + 1);
        assert_ne!(pm_s.peers[0].path.stage(), PathStage::Relaying);
        assert!(matches!(pm_s.peers[0].state, PeerSessionState::Idle));
        assert!(pm_s.nat_answer_wait(0, now + 2));

        let resp = resp_bytes(&pm_s.on_udp(l_seen, &l_init, now + 3));
        assert_eq!(resp.len(), 1, "S answers L's direct Init");
        let _ = pm_l.on_udp(s_addr, &resp[0], 5);
        assert_eq!(
            established_tag(&pm_s, 0).expect("S established"),
            established_tag(&pm_l, 0).expect("L established")
        );
        assert!(!pm_s.peers[0].relay, "a direct session");
    }

    /// Back on the relay stage within `HOLD_GAP_MS`, more observations do
    /// not start another direct attempt: a relay replaying them cannot
    /// keep a node punching.
    #[test]
    fn observations_reopen_the_punch_window_at_most_once_per_gap() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let seen: SocketAddr = "198.51.100.40:41000".parse().unwrap();
        let mut now = 0;
        let to_relay = |pm: &mut PeerManager, now: &mut u64| {
            while pm.peers[0].path.stage() != PathStage::Relaying {
                let _ = pm.tick(*now);
                *now += 100;
            }
        };
        to_relay(&mut pm, &mut now);
        let o = peer_obs_msg(&ca, &peer_kp, &[], 3);
        let reopened = now;
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now);
        assert_ne!(pm.peers[0].path.stage(), PathStage::Relaying, "reopened");
        to_relay(&mut pm, &mut now);
        assert!(now - reopened < HOLD_GAP_MS, "{now}");
        let o = peer_obs_msg(&ca, &peer_kp, &[], 4);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Relaying, "not again");
        // After the gap, newer observations may.
        let later = reopened + HOLD_GAP_MS + 100;
        let _ = pm.tick(later);
        let o5 = peer_obs_msg(&ca, &peer_kp, &[], 5);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o5.clone()), later + 1);
        assert_ne!(pm.peers[0].path.stage(), PathStage::Relaying);
        // After another gap, the same observations again do not; newer
        // ones do.
        let mut now = later + 2;
        to_relay(&mut pm, &mut now);
        let again = (later + 1 + HOLD_GAP_MS + 100).max(now);
        let _ = pm.tick(again);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o5), again + 1);
        assert_eq!(
            pm.peers[0].path.stage(),
            PathStage::Relaying,
            "the same observations"
        );
        let o = peer_obs_msg(&ca, &peer_kp, &[], 6);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), again + 2);
        assert_ne!(pm.peers[0].path.stage(), PathStage::Relaying);
    }

    /// The wait does not use up the punch window: when it ends, the whole
    /// window is left.
    #[test]
    fn the_wait_does_not_use_up_the_punch_window() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let seen: SocketAddr = "198.51.100.40:41000".parse().unwrap();
        let _ = pm.tick(0);
        let o = peer_obs_msg(&ca, &peer_kp, &[], 3);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), 100);
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![seen]),
            110,
        );
        assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
        assert_eq!(
            pm.peers[0].path.punch_left_ms(100 + ANSWER_WAIT_MS),
            crate::path::PUNCH_MS
        );
    }

    /// Behind a mapping that depends on the destination, a looked-up node
    /// does not wait (the looker's Init cannot reach it) and sends no junk
    /// datagram: it looks the looker up and starts its own handshake.
    #[test]
    fn a_node_behind_a_dependent_mapping_does_not_wait() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        // A port-preserving NAT toward the relay, a new port elsewhere: a
        // dependent mapping, not predictable enough to matter here.
        let now = classify(&mut pm, &symmetric, true);
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(pm.peers[0].path.candidate().is_none());
        assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
        let seen: SocketAddr = "198.51.100.40:41000".parse().unwrap();
        // A cone looker (no observations of its own), well after the last
        // lookup.
        let now = now + LOOKUP_INTERVAL_MS;
        let o = peer_obs_msg(&ca, &peer_kp, &[], 3);
        let out = udp_of(&pm.on_udp(mock_server(), &obs_bytes(seen, o), now));
        assert!(!pm.nat_answer_wait(0, now + 1));
        assert!(!out.iter().any(|d| d.dst == seen), "{out:?}");
        assert!(
            out.iter()
                .any(|d| matches!(decode(&d.bytes), Some(Message::Lookup { .. }))),
            "it looks the looker up: {out:?}"
        );
    }

    /// S's relayed Init, sent before L's observations reached it, still
    /// gets to L, which accepts it: L is on the relay, S no longer has that
    /// handshake. L answers S's own direct Init (after its wait) and stays
    /// on the relay until S, done, sends its first frame directly: then
    /// both are on one direct session.
    #[test]
    fn a_crossing_relayed_handshake_ends_on_the_direct_path() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let (now, s_relayed_init) = s_on_the_relay(&mut pm_s);

        // L comes online; S's relayed Init gets there first.
        let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, s_relayed_init), now));
        let l_resp = relayed(&out, PacketType::HandshakeResp);
        assert_eq!(l_resp.len(), 1, "L answers the relayed Init");
        assert!(pm_l.peers[0].relay);
        // L's lookup brings S its observations before L's answer.
        let o = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(l_seen, o), now + 1);
        assert!(matches!(pm_s.peers[0].state, PeerSessionState::Idle));
        let _ = pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_resp[0].clone()),
            now + 2,
        );
        assert!(
            established_tag(&pm_s, 0).is_none(),
            "the dropped handshake does not complete"
        );

        // S's lookup answer, then its own handshake once the wait is over.
        let _ = pm_s.on_udp(
            mock_server(),
            &peer_info(&ca, &large, l_seen, vec![l_seen]),
            now + 3,
        );
        let mut s_init = None;
        for t in (now + 4..now + 3_000).step_by(50) {
            if let Some(i) = tick_init_to(&mut pm_s, t, l_seen) {
                s_init = Some((t, i));
                break;
            }
        }
        let (t, s_init) = s_init.expect("S starts its own handshake after the wait");
        assert!(t >= now + 1 + ANSWER_WAIT_MS, "{t}");
        let resp = resp_bytes(&pm_l.on_udp(s_addr, &s_init, t + 1));
        assert_eq!(resp.len(), 1, "L answers on the direct path");
        assert!(pm_l.peers[0].relay, "L stays on the relay for now");
        let frames = udp_of(&pm_s.on_udp(l_seen, &resp[0], t + 2));
        assert!(!frames.is_empty(), "S sends a frame when it is done");
        let s_tag = established_tag(&pm_s, 0).expect("S established");
        assert_ne!(established_tag(&pm_l, 0), Some(s_tag));
        for f in &frames {
            let _ = pm_l.on_udp(s_addr, &f.bytes, t + 3);
        }
        assert_eq!(established_tag(&pm_l, 0), Some(s_tag));
        assert!(!pm_s.peers[0].relay && !pm_l.peers[0].relay);
        assert_eq!(pm_l.peers[0].endpoint, Some(s_addr));
        assert!(
            pm_l.take_mdns_evicted_peers().is_empty(),
            "the session was not ended"
        );
    }

    /// A relayed handshake whose Init is older than L's start: L refuses it
    /// (and every resend of it) until S rebuilds it with a new timestamp;
    /// the rebuilt Init, sent over the relay, is answered and both end on
    /// one relayed session.
    #[test]
    fn a_relayed_init_older_than_the_peers_start_is_rebuilt_and_gets_in() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (now, v1) = s_on_the_relay(&mut pm_s);
        std::thread::sleep(std::time::Duration::from_millis(2));
        // L starts now.
        pm_l.boot_floor_ts = crate::handshake::now_tai64n();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, v1.clone()), now));
        assert!(
            relayed(&out, PacketType::HandshakeResp).is_empty(),
            "too old"
        );
        let mut answered = None;
        for t in (now + 100..now + 8_000).step_by(100) {
            let out = pm_s.tick(t).map(<[_]>::to_vec).unwrap_or_default();
            for init in relayed(&out, PacketType::HandshakeInit) {
                let back =
                    udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, init.clone()), t));
                let resp = relayed(&back, PacketType::HandshakeResp);
                if init == v1 {
                    assert!(resp.is_empty(), "a resend of the old Init is refused");
                } else if let Some(r) = resp.first() {
                    answered = Some((t, r.clone()));
                }
            }
            if answered.is_some() {
                break;
            }
        }
        let (t, resp) = answered.expect("the rebuilt relayed Init is answered");
        assert!(t >= now + 3_000, "rebuilt at {t}, after a few resends");
        let _ = pm_s.on_udp(mock_server(), &relay_deliver(&large, resp), t + 1);
        assert!(established_tag(&pm_s, 0).is_some());
        assert_eq!(established_tag(&pm_s, 0), established_tag(&pm_l, 0));
        assert!(pm_s.peers[0].relay && pm_l.peers[0].relay);
    }

    /// As above, but L's answer to S's direct Init is lost and S rebuilds
    /// that Init (same ephemeral, new timestamp) before trying again: L
    /// answers the rebuilt one with the same answer, and S's first direct
    /// frame still moves L to the direct path.
    #[test]
    fn a_rebuilt_direct_init_to_a_relayed_session_still_moves_it() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let (now, s_relayed_init) = s_on_the_relay(&mut pm_s);
        let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, s_relayed_init), now));
        let l_resp = relayed(&out, PacketType::HandshakeResp);
        let o = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(l_seen, o), now + 1);
        let _ = pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_resp[0].clone()),
            now + 2,
        );
        let _ = pm_s.on_udp(
            mock_server(),
            &peer_info(&ca, &large, l_seen, vec![l_seen]),
            now + 3,
        );
        let mut s_init = None;
        for t in (now + 4..now + 3_000).step_by(50) {
            if let Some(i) = tick_init_to(&mut pm_s, t, l_seen) {
                s_init = Some((t, i));
                break;
            }
        }
        let (t, v1) = s_init.expect("S starts its own handshake after the wait");
        // L answers v1 on the direct path; the answer is lost.
        assert_eq!(resp_bytes(&pm_l.on_udp(s_addr, &v1, t + 1)).len(), 1);
        assert!(pm_l.peers[0].relay);
        // S rebuilds its Init.
        let eph = crate::handshake::init_ephemeral(&v1);
        let mut v2 = None;
        for u in (t + 50..t + 10_000).step_by(50) {
            if let Some(i) = tick_init_to(&mut pm_s, u, l_seen) {
                if i != v1 {
                    v2 = Some((u, i));
                    break;
                }
            }
        }
        let (u, v2) = v2.expect("S rebuilds its unanswered Init");
        assert_eq!(crate::handshake::init_ephemeral(&v2), eph, "same ephemeral");
        let resp = resp_bytes(&pm_l.on_udp(s_addr, &v2, u + 1));
        assert_eq!(resp.len(), 1, "L answers the rebuilt Init");
        assert!(pm_l.peers[0].relay, "L stays on the relay for now");
        let frames = udp_of(&pm_s.on_udp(l_seen, &resp[0], u + 2));
        assert!(!frames.is_empty(), "S sends a frame when it is done");
        let s_tag = established_tag(&pm_s, 0).expect("S established");
        for f in &frames {
            let _ = pm_l.on_udp(s_addr, &f.bytes, u + 3);
        }
        assert_eq!(established_tag(&pm_l, 0), Some(s_tag));
        assert!(!pm_s.peers[0].relay, "S is on the direct path");
        assert!(!pm_l.peers[0].relay, "L moved to the direct path");
        assert_eq!(pm_l.peers[0].endpoint, Some(s_addr));
    }

    /// The relayed handshake completes before L's observations reach S:
    /// the session runs over the relay, and the observations do not
    /// interrupt it (a direct retry during a relayed session is not done).
    #[test]
    fn observations_do_not_interrupt_a_relayed_session() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let (now, s_relayed_init) = s_on_the_relay(&mut pm_s);
        let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, s_relayed_init), now));
        let l_resp = relayed(&out, PacketType::HandshakeResp);
        let _ = pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_resp[0].clone()),
            now + 1,
        );
        let tag = established_tag(&pm_s, 0).expect("S established over the relay");
        assert_eq!(Some(tag), established_tag(&pm_l, 0));
        let o = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(l_seen, o), now + 2);
        let _ = pm_s.tick(now + 3);
        assert_eq!(established_tag(&pm_s, 0), Some(tag));
        assert!(pm_s.peers[0].relay);
    }

    /// A node on a relayed session does not move to the direct path for a
    /// copy of the Init that built the session, sent to it directly.
    #[test]
    fn a_repeated_init_does_not_move_a_relayed_session() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, _large) = mesh_pair(&ca, &ca);
        let (now, s_relayed_init) = s_on_the_relay(&mut pm_s);
        let _ = pm_l.on_udp(
            mock_server(),
            &relay_deliver(&small, s_relayed_init.clone()),
            now,
        );
        let tag = established_tag(&pm_l, 0).expect("L established over the relay");
        let attacker: SocketAddr = "203.0.113.9:4000".parse().unwrap();
        let out = resp_bytes(&pm_l.on_udp(attacker, &s_relayed_init, now + 1));
        assert!(out.is_empty());
        assert_eq!(established_tag(&pm_l, 0), Some(tag));
        assert!(pm_l.peers[0].relay);
    }

    // ── #568: moving a relayed session to the direct path ───────────────

    /// An Init from `from` to `to` stamped `ts`, with a certificate for
    /// `from` signed by `ca` and valid until `not_after`.
    fn crafted_init(
        from: &yip_crypto::Keypair,
        to: &[u8; 32],
        ts: [u8; crate::handshake::TAI64N_LEN],
        ca: &ed25519_dalek::SigningKey,
        not_after: Option<u64>,
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let sign = ed25519_dalek::SigningKey::from_bytes(&[77; 32]);
        let mut cert = mk_cert(ca, from.public, sign.verifying_key().to_bytes());
        if let Some(t) = not_after {
            cert.not_before = 0;
            cert.not_after = t;
            cert.ca_sig = ca
                .sign(&yip_membership::cert::cert_signing_body(&cert))
                .to_bytes();
        }
        let mut cb = Vec::new();
        cert.encode(&mut cb);
        let payload = init_payload_with_ts(ts, &cb);
        crate::handshake::HandshakeState::start_initiator(&from.private, to, &payload)
            .unwrap()
            .1
    }

    /// S and L on one session over the relay (S's relayed Init, L's
    /// relayed answer). Returns the time.
    pub(in crate::peer_manager) fn relayed_session(
        pm_s: &mut PeerManager,
        pm_l: &mut PeerManager,
        small: &yip_crypto::Keypair,
        large: &yip_crypto::Keypair,
    ) -> u64 {
        let (now, s_relayed_init) = s_on_the_relay(pm_s);
        let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(small, s_relayed_init), now));
        let l_resp = relayed(&out, PacketType::HandshakeResp);
        let _ = pm_s.on_udp(
            mock_server(),
            &relay_deliver(large, l_resp[0].clone()),
            now + 1,
        );
        assert!(established_tag(pm_s, 0).is_some());
        assert_eq!(established_tag(pm_s, 0), established_tag(pm_l, 0));
        assert!(pm_s.peers[0].relay && pm_l.peers[0].relay);
        now + 2
    }

    /// Neither an older Init (with a new ephemeral) nor an Init with a
    /// certificate from another CA or an expired one is answered on a
    /// relayed session; a fresh one with a valid certificate is, as a new
    /// epoch next to the relayed one, which stays.
    #[test]
    fn a_relayed_session_answers_a_new_init() {
        let ca = test_ca();
        let other_ca = ed25519_dalek::SigningKey::from_bytes(&[99; 32]);
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let now = relayed_session(&mut pm_s, &mut pm_l, &small, &large);
        let tag = established_tag(&pm_l, 0);
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let ts = crate::handshake::now_tai64n();
        for (what, init) in [
            (
                "older",
                crafted_init(&small, &large.public, older_ts(ts), &ca, None),
            ),
            (
                "other CA",
                crafted_init(&small, &large.public, newer_ts(ts), &other_ca, None),
            ),
            (
                "expired",
                crafted_init(&small, &large.public, newer_ts(ts), &ca, Some(1)),
            ),
        ] {
            let out = resp_bytes(&pm_l.on_udp(s_addr, &init, now));
            assert!(out.is_empty(), "{what}");
            assert_eq!(established_tag(&pm_l, 0), tag, "{what}");
            assert!(pm_l.peers[0].relay, "{what}");
        }
        let endpoint = pm_l.peers[0].endpoint;
        let init = crafted_init(&small, &large.public, newer_ts(ts), &ca, None);
        let out = resp_bytes(&pm_l.on_udp(s_addr, &init, now + 1));
        assert_eq!(out.len(), 1);
        assert_eq!(established_tag(&pm_l, 0), tag);
        assert_ne!(Some(next_conn_tag(&pm_l)), tag);
        assert!(pm_l.peers[0].relay);
        assert_eq!(pm_l.peers[0].endpoint, endpoint);
    }

    /// Packets of the relayed session still on their way when a direct
    /// handshake is answered arrive as before.
    #[test]
    fn packets_of_the_relayed_session_arrive_while_a_direct_handshake_is_open() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let now = relayed_session(&mut pm_s, &mut pm_l, &small, &large);
        // S sends over the relayed session.
        let out = pm_s
            .on_tun(&ipv6_pkt_to(yip_membership::node_addr(&large.public)), now)
            .to_vec();
        let in_flight: Vec<Vec<u8>> = out
            .iter()
            .filter_map(|d| match decode(&d.bytes) {
                Some(Message::RelaySend { payload, .. }) => Some(payload),
                _ => None,
            })
            .collect();
        assert!(!in_flight.is_empty(), "{out:?}");
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let ts = newer_ts(crate::handshake::now_tai64n());
        let init = crafted_init(&small, &large.public, ts, &ca, None);
        assert_eq!(resp_bytes(&pm_l.on_udp(s_addr, &init, now + 1)).len(), 1);
        let tag = established_tag(&pm_l, 0);
        let rx = pm_l.peers[0].rx_packets;
        for p in in_flight {
            let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, p), now + 2);
        }
        assert_eq!(established_tag(&pm_l, 0), tag);
        assert!(pm_l.peers[0].relay);
        assert!(pm_l.peers[0].rx_packets > rx);
    }

    /// The direct path carries S's Init to L but not L's answer back. L
    /// stays on the relay; S keeps retrying (the same handshake, answered
    /// again), and at the end of its punch window starts a relayed
    /// handshake, which L takes: both end on one session over the relay,
    /// within one punch window of the first direct Init.
    #[test]
    fn a_direct_path_that_works_one_way_falls_back_to_the_relay() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let l_seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let (now, s_relayed_init) = s_on_the_relay(&mut pm_s);
        let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, s_relayed_init), now);
        let o = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(l_seen, o), now + 1);
        let _ = pm_s.on_udp(
            mock_server(),
            &peer_info(&ca, &large, l_seen, vec![l_seen]),
            now + 2,
        );
        let mut moved_at = None;
        let mut t = now + 3;
        while t < now + 20_000 {
            let out = pm_s.tick(t).map(<[_]>::to_vec).unwrap_or_default();
            for d in &out {
                if is_init_to(d, l_seen) {
                    // L takes it; its answer is lost.
                    let _ = pm_l.on_udp(s_addr, &d.bytes, t);
                    moved_at.get_or_insert(t);
                }
            }
            if let Some(init) = relayed_init_in_flight(&pm_s) {
                let moved = moved_at.expect("L saw the direct Init first");
                assert!(pm_l.peers[0].relay, "L stays on the relay");
                let back = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, init), t));
                let resp = relayed(&back, PacketType::HandshakeResp);
                assert_eq!(resp.len(), 1, "L takes the relayed handshake");
                let _ = pm_s.on_udp(
                    mock_server(),
                    &relay_deliver(&large, resp[0].clone()),
                    t + 1,
                );
                // L took it as a new epoch of its session (#34): S's
                // traffic over the relay reaches L and makes it current.
                let s_tag = established_tag(&pm_s, 0).expect("S established");
                assert_eq!(next_conn_tag(&pm_l), s_tag);
                let out = pm_s
                    .on_tun(
                        &ipv6_pkt_to(yip_membership::node_addr(&large.public)),
                        t + 2,
                    )
                    .to_vec();
                let rx = pm_l.peers[0].rx_packets;
                for d in out.iter().filter(|d| d.dst == mock_server()) {
                    if let Some(Message::RelaySend { payload, .. }) = decode(&d.bytes) {
                        let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, payload), t + 3);
                    }
                }
                assert!(pm_l.peers[0].rx_packets > rx, "S's traffic reaches L");
                assert_eq!(established_tag(&pm_l, 0), Some(s_tag));
                assert!(pm_s.peers[0].relay && pm_l.peers[0].relay);
                assert!(
                    t - moved <= crate::path::PUNCH_MS + 1_000,
                    "on the relay {} ms after the direct Init",
                    t - moved
                );
                return;
            }
            t += 50;
        }
        panic!("S never went back to the relay");
    }

    /// Fresh handshakes alternating between the direct path and the relay
    /// each give a new `next` epoch; L stays on the relay (nothing used the
    /// direct one), and none of the earlier handshakes is taken again.
    #[test]
    fn repeated_handshakes_on_both_paths_follow_the_latest() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let now = relayed_session(&mut pm_s, &mut pm_l, &small, &large);
        let tag = established_tag(&pm_l, 0);
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let mut ts = crate::handshake::now_tai64n();
        let mut sent = Vec::new();
        let mut next = None;
        for round in 0..4u64 {
            ts = newer_ts(ts);
            // As if the pause between two rekeys had passed.
            pm_l.peers[0].last_rekey_init_ms = None;
            let init = crafted_init(&small, &large.public, ts, &ca, None);
            let direct = round % 2 == 0;
            let out = if direct {
                udp_of(&pm_l.on_udp(s_addr, &init, now + round))
            } else {
                udp_of(&pm_l.on_udp(
                    mock_server(),
                    &relay_deliver(&small, init.clone()),
                    now + round,
                ))
            };
            assert!(!out.is_empty(), "round {round}");
            assert_ne!(Some(next_conn_tag(&pm_l)), next, "round {round}");
            next = Some(next_conn_tag(&pm_l));
            assert!(pm_l.peers[0].relay, "round {round}");
            assert_eq!(established_tag(&pm_l, 0), tag, "round {round}");
            sent.push((direct, init));
        }
        for (direct, init) in sent.into_iter().take(3) {
            if direct {
                let _ = pm_l.on_udp(s_addr, &init, now + 10);
            } else {
                let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, init), now + 10);
            }
        }
        assert_eq!(
            Some(next_conn_tag(&pm_l)),
            next,
            "an earlier handshake was taken again"
        );
    }

    /// Both ways over the relay: what `from` sends to `to`'s node arrives
    /// at `to`.
    fn relay_traffic_arrives(
        from: &mut PeerManager,
        to: &mut PeerManager,
        from_kp: &yip_crypto::Keypair,
        to_kp: &yip_crypto::Keypair,
        now: u64,
    ) -> bool {
        let out = from
            .on_tun(&ipv6_pkt_to(yip_membership::node_addr(&to_kp.public)), now)
            .to_vec();
        let rx = to.peers[0].rx_packets;
        for d in &out {
            assert_eq!(d.dst, mock_server(), "sent past the relay: {d:?}");
            if let Some(Message::RelaySend { payload, .. }) = decode(&d.bytes) {
                let _ = to.on_udp(mock_server(), &relay_deliver(from_kp, payload), now);
            }
        }
        to.peers[0].rx_packets > rx
    }

    /// A fresh direct Init that never completes, from an address that is
    /// not the peer's, is answered, but changes nothing on the relayed
    /// session: traffic goes on both ways over the relay, the endpoint
    /// stays, and a retransmit of it is answered again without a new
    /// epoch.
    #[test]
    fn a_direct_handshake_that_never_completes_leaves_the_relayed_session_working() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let now = relayed_session(&mut pm_s, &mut pm_l, &small, &large);
        let tag = established_tag(&pm_l, 0);
        let endpoint = pm_l.peers[0].endpoint;
        let elsewhere: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        let init = crafted_init(
            &small,
            &large.public,
            newer_ts(crate::handshake::now_tai64n()),
            &ca,
            None,
        );
        assert_eq!(resp_bytes(&pm_l.on_udp(elsewhere, &init, now)).len(), 1);
        let next = next_conn_tag(&pm_l);
        for t in [now + 1, now + 1_000, now + 10_000] {
            let _ = pm_l.tick(t);
            let _ = pm_s.tick(t);
            assert!(relay_traffic_arrives(
                &mut pm_s, &mut pm_l, &small, &large, t
            ));
            assert!(relay_traffic_arrives(
                &mut pm_l, &mut pm_s, &large, &small, t
            ));
            assert_eq!(established_tag(&pm_l, 0), tag);
            assert!(pm_l.peers[0].relay);
            assert_eq!(pm_l.peers[0].endpoint, endpoint);
        }
        assert_eq!(
            resp_bytes(&pm_l.on_udp(elsewhere, &init, now + 10_001)).len(),
            1,
            "a retransmit is answered again"
        );
        assert_eq!(next_conn_tag(&pm_l), next, "with the same epoch");
        assert!(pm_l.take_mdns_evicted_peers().is_empty());
    }

    /// A rekey over the relay whose Init also reaches L directly, and
    /// first: L answers both, the rekey completes over the relay, the new
    /// epoch is current at both ends, and L stays on the relay with its
    /// endpoint unchanged.
    #[test]
    fn a_relayed_rekey_whose_init_also_arrives_directly_completes_on_the_relay() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let now = relayed_session(&mut pm_s, &mut pm_l, &small, &large);
        let endpoint = pm_l.peers[0].endpoint;
        assert!(relay_traffic_arrives(
            &mut pm_s, &mut pm_l, &small, &large, now
        ));
        assert!(relay_traffic_arrives(
            &mut pm_l, &mut pm_s, &large, &small, now
        ));
        pm_s.rekey_interval_ms = 1_000;
        let mut rekey_init = None;
        for t in (now + 1..now + 5_000).step_by(100) {
            let out = pm_s.tick(t).map(<[_]>::to_vec).unwrap_or_default();
            if let Some(p) = relayed(&out, PacketType::HandshakeInit).into_iter().next() {
                rekey_init = Some((t, p));
                break;
            }
        }
        let (t, init) = rekey_init.expect("S rekeys over the relay");
        let elsewhere: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        let _ = pm_l.on_udp(elsewhere, &init, t);
        let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, init), t + 1));
        let resp = relayed(&out, PacketType::HandshakeResp);
        assert_eq!(resp.len(), 1, "L answers over the relay");
        let out = udp_of(&pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, resp[0].clone()),
            t + 2,
        ));
        let s_tag = established_tag(&pm_s, 0).expect("S established");
        for d in &out {
            if let Some(Message::RelaySend { payload, .. }) = decode(&d.bytes) {
                let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, payload), t + 3);
            }
        }
        assert_eq!(
            established_tag(&pm_l, 0),
            Some(s_tag),
            "the rekey completed"
        );
        assert!(pm_l.peers[0].relay);
        assert_eq!(pm_l.peers[0].endpoint, endpoint);
        assert!(relay_traffic_arrives(
            &mut pm_l,
            &mut pm_s,
            &large,
            &small,
            t + 4
        ));
        assert!(relay_traffic_arrives(
            &mut pm_s,
            &mut pm_l,
            &small,
            &large,
            t + 4
        ));
    }

    /// Sharded: a worker learns the direct epoch of a peer on the relay
    /// and keeps the peer on the relay; it moves when shard 0 reports that
    /// epoch used directly.
    #[test]
    fn a_worker_moves_a_relayed_peer_only_when_the_direct_epoch_is_used_directly() {
        use crate::sharding::ShardMsg;
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        pm_l.set_num_shards(2);
        let now = relayed_session(&mut pm_s, &mut pm_l, &small, &large);
        let epochs = |pm_l: &mut PeerManager| -> Vec<Box<crate::sharding::SessionEpochMsg>> {
            pm_l.drain_shard_msgs()
                .filter_map(|m| match m {
                    ShardMsg::SessionEpoch(e) => Some(e),
                    _ => None,
                })
                .collect()
        };
        let first = epochs(&mut pm_l);
        let make_worker = || {
            let mut worker = PeerManager::new(
                large.private,
                large.public,
                &[peer(&small)],
                TunnelMode::L3Tun,
                None,
                None,
                false,
            );
            worker.set_shard_id(1);
            worker.set_num_shards(2);
            for e in &first {
                worker.install_shard_epoch(e, now);
            }
            worker
        };
        let mut direct = make_worker();
        assert!(direct.peers[0].relay);
        let endpoint = direct.peers[0].endpoint;
        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        let init = crafted_init(
            &small,
            &large.public,
            newer_ts(crate::handshake::now_tai64n()),
            &ca,
            None,
        );
        assert_eq!(resp_bytes(&pm_l.on_udp(s_addr, &init, now)).len(), 1);
        let next = next_conn_tag(&pm_l);
        let later = epochs(&mut pm_l);
        assert!(!later.is_empty());
        for e in &later {
            assert!(!e.relay && e.endpoint == Some(s_addr), "{e:?}");
            direct.install_shard_epoch(e, now);
        }
        assert!(direct.peers[0].relay, "not before it is used");
        assert_eq!(direct.peers[0].endpoint, endpoint);
        direct.confirm_shard_epoch(&small.public, next, true, now + 1);
        assert!(!direct.peers[0].relay, "used directly");
        assert_eq!(direct.peers[0].endpoint, Some(s_addr));
    }

    /// S and L on a relayed session, L with two shards: L as shard 0 and a
    /// worker that took every epoch shard 0 shared. Traffic went both ways.
    /// Returns the worker and the time.
    fn sharded_relayed_session(
        ca: &ed25519_dalek::SigningKey,
        pm_s: &mut PeerManager,
        pm_l: &mut PeerManager,
        small: &yip_crypto::Keypair,
        large: &yip_crypto::Keypair,
    ) -> (PeerManager, u64) {
        pm_l.set_num_shards(2);
        let now = relayed_session(pm_s, pm_l, small, large);
        let (mut worker, _) = pm_with_mock_rdv_and_membership(
            large,
            &[peer(small)],
            membership_trusting_ca_via_roots(ca, large.public),
        );
        worker.set_shard_id(1);
        worker.set_num_shards(2);
        to_worker(pm_l, &mut worker, now);
        assert!(worker.peers[0].relay);
        assert!(relay_traffic_arrives(pm_s, pm_l, small, large, now));
        assert!(relay_traffic_arrives(pm_l, pm_s, large, small, now));
        (worker, now)
    }

    /// Everything shard 0 queued for the other shards, applied to `worker`.
    fn to_worker(pm_l: &mut PeerManager, worker: &mut PeerManager, now: u64) {
        let msgs: Vec<_> = pm_l.drain_shard_msgs().collect();
        for m in &msgs {
            crate::sharding::apply_peer_msg(worker, m, now);
        }
    }

    /// S rekeys over the relay. `direct_copy_from`: its Init also reaches L
    /// directly from there, first. What L queues for its other shards goes
    /// to `worker`. `deliver_frames`: S's first frames on the new epoch
    /// reach L over the relay (else L has it as `next` only). Returns the
    /// time and S's new epoch.
    #[expect(
        clippy::too_many_arguments,
        reason = "both nodes, their keys, and the three ways the tests vary it"
    )]
    fn rekey_over_the_relay(
        pm_s: &mut PeerManager,
        pm_l: &mut PeerManager,
        small: &yip_crypto::Keypair,
        large: &yip_crypto::Keypair,
        now: u64,
        direct_copy_from: Option<SocketAddr>,
        worker: &mut PeerManager,
        deliver_frames: bool,
    ) -> (u64, u64) {
        pm_s.rekey_interval_ms = 1_000;
        let mut rekey_init = None;
        for t in (now + 1..now + 5_000).step_by(100) {
            let out = pm_s.tick(t).map(<[_]>::to_vec).unwrap_or_default();
            if let Some(p) = relayed(&out, PacketType::HandshakeInit).into_iter().next() {
                rekey_init = Some((t, p));
                break;
            }
        }
        pm_s.rekey_interval_ms = 3_600_000;
        let (t, init) = rekey_init.expect("S rekeys over the relay");
        if let Some(from) = direct_copy_from {
            let _ = pm_l.on_udp(from, &init, t);
        }
        {
            let w = worker;
            to_worker(pm_l, w, t);
            let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(small, init), t + 1));
            let resp = relayed(&out, PacketType::HandshakeResp);
            assert_eq!(resp.len(), 1, "L answers over the relay");
            let out =
                udp_of(&pm_s.on_udp(mock_server(), &relay_deliver(large, resp[0].clone()), t + 2));
            if deliver_frames {
                for d in &out {
                    if let Some(Message::RelaySend { payload, .. }) = decode(&d.bytes) {
                        let _ = pm_l.on_udp(mock_server(), &relay_deliver(small, payload), t + 3);
                    }
                }
                to_worker(pm_l, w, t + 3);
            }
        }
        let s_tag = established_tag(pm_s, 0).expect("S established");
        if deliver_frames {
            assert_eq!(established_tag(pm_l, 0), Some(s_tag), "the rekey completed");
        } else {
            assert_eq!(next_conn_tag(pm_l), s_tag);
        }
        (t + 4, s_tag)
    }

    /// A rekey the peer starts over the relay, with two shards: the other
    /// shards follow the epoch confirmed over the relay, and what a worker
    /// sends still reaches the peer after the old epoch's grace period,
    /// with no further rekey.
    #[test]
    fn the_other_shards_follow_an_epoch_confirmed_over_the_relay() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (mut worker, now) = sharded_relayed_session(&ca, &mut pm_s, &mut pm_l, &small, &large);
        let (t, s_tag) = rekey_over_the_relay(
            &mut pm_s,
            &mut pm_l,
            &small,
            &large,
            now,
            None,
            &mut worker,
            true,
        );
        assert_eq!(
            established_tag(&worker, 0),
            Some(s_tag),
            "the worker follows"
        );
        let later = t + 16_000;
        let _ = pm_s.tick(later);
        assert!(relay_traffic_arrives(
            &mut worker,
            &mut pm_s,
            &large,
            &small,
            later
        ));
        let out = pm_s.tick(later + 1).map(<[_]>::to_vec).unwrap_or_default();
        assert!(
            relayed(&out, PacketType::HandshakeInit).is_empty(),
            "no further rekey"
        );
        assert_eq!(established_tag(&pm_s, 0), Some(s_tag));
    }

    /// A rekey the peer starts over the relay, with two shards, whose first
    /// packet on the new epoch at L is a control frame (over the relay, or
    /// directly): shard 0 tells the other shards, once, and says which.
    fn a_control_frame_confirms_the_epoch_for_the_other_shards(direct: bool) {
        use crate::sharding::ShardMsg;
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (mut worker, now) = sharded_relayed_session(&ca, &mut pm_s, &mut pm_l, &small, &large);
        let (t, s_tag) = rekey_over_the_relay(
            &mut pm_s,
            &mut pm_l,
            &small,
            &large,
            now,
            None,
            &mut worker,
            false,
        );
        pm_l.drain_shard_msgs().for_each(drop);
        let frame = {
            let est = pm_s.peers[0]
                .state
                .as_established_mut()
                .expect("S established");
            super::super::gossip::seal_mdns_frame(est, &[], 1420).expect("sealed")
        };
        if direct {
            let _ = pm_l.process_encrypted_control(0, &frame, t, false);
        } else {
            let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, frame), t);
        }
        assert_eq!(
            established_tag(&pm_l, 0),
            Some(s_tag),
            "the frame confirmed it"
        );
        let confirmed: Vec<_> = pm_l
            .drain_shard_msgs()
            .filter(|m| matches!(m, ShardMsg::EpochConfirmed { .. }))
            .collect();
        assert!(
            matches!(
                &confirmed[..],
                [ShardMsg::EpochConfirmed { conn_tag, direct: d, .. }]
                    if *conn_tag == s_tag && *d == direct
            ),
            "{confirmed:?}"
        );
    }

    #[test]
    fn a_control_frame_over_the_relay_confirms_the_epoch_for_the_other_shards() {
        a_control_frame_confirms_the_epoch_for_the_other_shards(false);
    }

    #[test]
    fn a_direct_control_frame_confirms_the_epoch_for_the_other_shards() {
        a_control_frame_confirms_the_epoch_for_the_other_shards(true);
    }

    /// The same, with S's rekey Init also reaching L directly, and first:
    /// shard 0 shares that epoch as a direct one, and confirms it over the
    /// relay. The worker stays on the relay, with its endpoint, and the
    /// epoch sends to the relay, as on shard 0.
    #[test]
    fn a_worker_stays_on_the_relay_when_the_epoch_is_confirmed_over_it() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (mut worker, now) = sharded_relayed_session(&ca, &mut pm_s, &mut pm_l, &small, &large);
        let endpoint = worker.peers[0].endpoint;
        let elsewhere: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        let (t, s_tag) = rekey_over_the_relay(
            &mut pm_s,
            &mut pm_l,
            &small,
            &large,
            now,
            Some(elsewhere),
            &mut worker,
            true,
        );
        for (pm, who) in [(&pm_l, "shard 0"), (&worker, "worker")] {
            assert_eq!(established_tag(pm, 0), Some(s_tag), "{who}");
            assert!(pm.peers[0].relay, "{who}");
            let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
                panic!("{who}");
            };
            assert_eq!(epochs.current().peer_addr(), mock_server(), "{who}");
        }
        assert_eq!(worker.peers[0].endpoint, endpoint);
        assert!(relay_traffic_arrives(
            &mut worker,
            &mut pm_s,
            &large,
            &small,
            t
        ));
    }

    /// Hand what each of `pms`, the shards of one node, has for the others to
    /// them, until nobody has anything. Returns the `EpochConfirmed` seen.
    fn share_all(pms: [&mut PeerManager; 2], now: u64) -> Vec<(u64, bool)> {
        use crate::sharding::ShardMsg;
        let mut confirmed = Vec::new();
        for _ in 0..4 {
            for (from, to) in [(0, 1), (1, 0)] {
                let msgs: Vec<ShardMsg> = pms[from].drain_shard_msgs().collect();
                for m in &msgs {
                    match m {
                        ShardMsg::DataFrom { peer_pk, addr } => {
                            pms[to].data_from(peer_pk, *addr, now);
                        }
                        ShardMsg::SharedControl(c) => {
                            let _ = pms[to].on_shared_control(c, now);
                        }
                        m => crate::sharding::apply_peer_msg(pms[to], m, now),
                    }
                    if let ShardMsg::EpochConfirmed {
                        conn_tag, direct, ..
                    } = m
                    {
                        confirmed.push((*conn_tag, *direct));
                    }
                }
            }
        }
        confirmed
    }

    /// Where `pm` has peer 0 and where its session sends.
    fn sends_to(pm: &PeerManager) -> (Option<SocketAddr>, SocketAddr) {
        let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
            panic!("no session");
        };
        (pm.peers[0].endpoint, epochs.current().peer_addr())
    }

    /// S leaves the relay with a new direct session, and its address differs
    /// from the one its Init was seen at. L stays on the relay, on every
    /// shard and asking no address, until S uses the new session directly.
    /// Then L asks where S sends from, and with the answer every shard sends
    /// there. The switch is confirmed to the other shards once, whichever
    /// shard saw it.
    #[test]
    fn a_new_session_follows_the_peers_confirmed_address() {
        for first in [0, 1] {
            let ca = test_ca();
            let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
            let (mut worker, now) =
                sharded_relayed_session(&ca, &mut pm_s, &mut pm_l, &small, &large);
            let _ = share_all([&mut pm_l, &mut worker], now);
            let old = established_tag(&pm_l, 0);
            let before = [sends_to(&pm_l), sends_to(&worker)];
            let l_addr: SocketAddr = "198.51.100.50:30000".parse().unwrap();
            let init_from: SocketAddr = "203.0.113.77:40000".parse().unwrap();
            let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();

            // S starts over, directly.
            pm_s.revoke_session(0, now);
            pm_s.peers[0].relay = false;
            let init = pm_s.begin_handshake(0, l_addr, false, now + 1).unwrap();
            let mut resp = Vec::new();
            for d in init.iter().filter(|d| is_init_to(d, l_addr)) {
                resp.extend(resp_bytes(&pm_l.on_udp(init_from, &d.bytes, now + 2)));
            }
            assert_eq!(resp.len(), 1);
            assert!(share_all([&mut pm_l, &mut worker], now + 3).is_empty());
            for t in [now + 4, now + 200, now + 400] {
                for pm in [&mut pm_l, &mut worker] {
                    let sent = pm.tick(t).map(<[_]>::to_vec).unwrap_or_default();
                    assert!(
                        sent.iter().all(|d| d.dst != init_from && d.dst != s_addr),
                        "{sent:?}"
                    );
                }
                let _ = share_all([&mut pm_l, &mut worker], t);
            }
            for (pm, before) in [(&pm_l, before[0]), (&worker, before[1])] {
                assert!(pm.peers[0].relay, "on the relay until S is heard directly");
                assert_eq!(established_tag(pm, 0), old);
                assert_eq!(sends_to(pm), before);
            }

            // S's first packet on the new session reaches shard `first`.
            let _ = pm_s.on_udp(l_addr, &resp[0], now + 401);
            let new = established_tag(&pm_s, 0).expect("S has the new session");
            let to_l = ipv6_pkt_to(yip_membership::node_addr(&large.public));
            let data = pm_s.on_tun(&to_l, now + 402).to_vec();
            assert!(!data.is_empty());
            for d in &data {
                assert_eq!(d.dst, l_addr);
                let pm = if first == 0 { &mut pm_l } else { &mut worker };
                let _ = pm.on_udp(s_addr, &d.bytes, now + 403);
            }
            let confirmed = share_all([&mut pm_l, &mut worker], now + 404);
            assert_eq!(confirmed, [(new, true)], "first shard {first}");
            for pm in [&pm_l, &worker] {
                assert!(!pm.peers[0].relay);
                assert_eq!(established_tag(pm, 0), Some(new));
            }

            // L asks S's address, and moves with the answer.
            let ask = tick_to(&mut pm_l, s_addr, now + 510);
            assert!(!ask.is_empty(), "L asks where S sends from");
            let answer = deliver(&mut pm_s, l_addr, &ask, now + 520);
            deliver(&mut pm_l, s_addr, &answer, now + 530);
            assert!(share_all([&mut pm_l, &mut worker], now + 540).is_empty());
            let to_s = ipv6_pkt_to(yip_membership::node_addr(&small.public));
            for pm in [&mut pm_l, &mut worker] {
                assert_eq!(sends_to(pm), (Some(s_addr), s_addr), "first shard {first}");
                let sent = pm.on_tun(&to_s, now + 550).to_vec();
                assert!(!sent.is_empty() && sent.iter().all(|d| d.dst == s_addr));
                let rx = pm_s.peers[0].rx_packets;
                for d in &sent {
                    let _ = pm_s.on_udp(l_addr, &d.bytes, now + 560);
                }
                assert!(pm_s.peers[0].rx_packets > rx);
            }
        }
    }

    /// With several workers, shard 0's `PeerRoamed` can reach one before
    /// another worker's `EpochConfirmed` does: it still ends up where shard 0
    /// is. Until then it stays on the relay.
    #[test]
    fn a_worker_told_of_the_address_before_the_switch_goes_there() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (mut worker, now) = sharded_relayed_session(&ca, &mut pm_s, &mut pm_l, &small, &large);
        let before = sends_to(&worker);
        let ts = newer_ts(crate::handshake::now_tai64n());
        let init = crafted_init(&small, &large.public, ts, &ca, None);
        let init_from: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        let _ = pm_l.on_udp(init_from, &init, now);
        to_worker(&mut pm_l, &mut worker, now);
        let next = next_conn_tag(&worker);

        let s_addr: SocketAddr = "198.51.100.60:51820".parse().unwrap();
        worker.follow_roam(&small.public, s_addr);
        assert!(worker.peers[0].relay);
        assert_eq!(sends_to(&worker), before);
        worker.confirm_shard_epoch(&small.public, next, true, now + 1);
        assert!(!worker.peers[0].relay);
        assert_eq!(sends_to(&worker), (Some(s_addr), s_addr));
        assert!(!worker.peers[0].has_roamed(), "a confirmed address");
    }

    /// What a relayed handshake datagram carries: `HandshakeInit` or
    /// `HandshakeResp` (as a whole or a fragment of one), with the message
    /// it belongs to: fragments share their id; a whole one gets the next
    /// of `seq` (the same bytes sent again are another message).
    fn relayed_hs(p: &[u8], seq: &mut u32) -> Option<(u8, Vec<u8>)> {
        match *p.first()? {
            t if t == PacketType::HandshakeFrag as u8 && p.len() >= 6 => {
                Some((p[1], p[2..6].to_vec()))
            }
            t if t == PacketType::HandshakeInit as u8 || t == PacketType::HandshakeResp as u8 => {
                *seq += 1;
                Some((t, [&b"whole"[..], &seq.to_be_bytes()].concat()))
            }
            _ => None,
        }
    }

    std::thread_local! {
        /// [`race`]'s clock on the microsecond ping clock: its `t`.
        static RACE_US: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// The ping clock of the nodes in [`race`], so that a round trip it
    /// records is in the race's own time.
    fn race_clock() -> u64 {
        RACE_US.with(std::cell::Cell::get)
    }

    /// Knobs of [`race`].
    #[derive(Clone, Copy, Default)]
    struct RaceOpts {
        /// L's relayed Init reaches S this long after the reopen.
        l_init_delay_ms: u64,
        /// The first this many relayed answers from L to S are lost.
        lose_l_resps: usize,
        /// L restarted after S sent its relayed Init: that Init never
        /// reaches an L that answers it (this L never saw it).
        restart_l: bool,
        /// S's relayed Inits after its first reach L this much later.
        s_repeat_delay_ms: u64,
        /// S's relayed Inits go ahead of what S sent before them in the
        /// same batch (its answer to L's Init).
        s_repeat_first: bool,
        /// L's first relayed answer waits until S has a relayed handshake
        /// of its own in flight.
        hold_first_resp_until_s_relayed: bool,
    }

    /// The outcome of [`race`]: when the first packet from S reached L and
    /// from L reached S (ms after the reopen), and both nodes.
    struct RaceOut {
        s_to_l: Option<u64>,
        l_to_s: Option<u64>,
        pm_s: PeerManager,
        pm_l: PeerManager,
        /// L's first relayed answer to S, whole.
        first_resp: Vec<Vec<u8>>,
        now: u64,
        small: yip_crypto::Keypair,
        large: yip_crypto::Keypair,
    }

    /// Both on the relay with a relayed Init on its way each, and S (the
    /// smaller key) reopens just then, dropping its own (no direct path
    /// here). Traffic goes both ways every 500 ms. Once both directions
    /// flowed, 5 s more run, and traffic must still flow both ways on one
    /// session.
    fn race(o: RaceOpts) -> RaceOut {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        pm_s.ping_clock = race_clock;
        pm_l.ping_clock = race_clock;
        let (n1, s_init) = s_on_the_relay(&mut pm_s);
        let (n2, l_init) = s_on_the_relay(&mut pm_l);
        let now = n1.max(n2);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let ob = peer_obs_msg(&ca, &large, &[], 3);
        let _ = pm_s.on_udp(mock_server(), &obs_bytes(seen, ob), now);
        assert!(
            relayed_init_in_flight(&pm_s).is_none(),
            "the reopen dropped it"
        );
        assert!(pm_s.nat_reopen_glare(0, now));
        let mut to_l: Vec<(u64, Vec<u8>)> = Vec::new();
        if !o.restart_l {
            to_l.push((0, s_init));
        }
        let mut to_s: Vec<Vec<u8>> = Vec::new();
        let mut late_l_init = Some(l_init);
        let pass = |out: &[EgressDatagram]| -> Vec<Vec<u8>> {
            out.iter()
                .filter(|d| d.dst == mock_server())
                .filter_map(|d| match decode(&d.bytes) {
                    Some(Message::RelaySend { payload, .. }) => Some(payload),
                    _ => None,
                })
                .collect()
        };
        let (mut s_to_l, mut l_to_s) = (None, None);
        let mut lost_ids: Vec<Vec<u8>> = Vec::new();
        let mut resp_ids: Vec<Vec<u8>> = Vec::new();
        let mut first_resp: Vec<Vec<u8>> = Vec::new();
        let mut held: Vec<Vec<u8>> = Vec::new();
        let mut whole_seq = 0u32;
        let mut settle_until = None;
        let mut rx_at_settle = (0, 0);
        let mut t = now;
        for step in 0..4_000u64 {
            t = now + 1 + step * 10;
            RACE_US.with(|c| c.set(t * 1000));
            if step * 10 >= o.l_init_delay_ms {
                to_s.extend(late_l_init.take());
            }
            // S to L, the repeats held back by `s_repeat_delay_ms`.
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut to_l)
                .into_iter()
                .partition(|(at, _)| *at <= t);
            to_l = later;
            for (_, p) in due {
                let out = udp_of(&pm_l.on_udp(mock_server(), &relay_deliver(&small, p), t));
                for q in pass(&out) {
                    if let Some((k, id)) = relayed_hs(&q, &mut whole_seq) {
                        if k == PacketType::HandshakeResp as u8 {
                            if !resp_ids.contains(&id) {
                                resp_ids.push(id.clone());
                                if resp_ids.len() <= o.lose_l_resps {
                                    lost_ids.push(id.clone());
                                }
                            }
                            if resp_ids.first() == Some(&id) {
                                first_resp.push(q.clone());
                            }
                            if lost_ids.contains(&id) {
                                continue;
                            }
                            if o.hold_first_resp_until_s_relayed
                                && resp_ids.first() == Some(&id)
                                && relayed_init_in_flight(&pm_s).is_none()
                            {
                                held.push(q);
                                continue;
                            }
                        }
                    }
                    to_s.push(q);
                }
            }
            if !held.is_empty() && relayed_init_in_flight(&pm_s).is_some() {
                to_s.append(&mut held);
            }
            let mut from_s = Vec::new();
            for p in std::mem::take(&mut to_s) {
                let out = udp_of(&pm_s.on_udp(mock_server(), &relay_deliver(&large, p), t));
                from_s.extend(pass(&out));
            }
            if step % 50 == 10 {
                let pkt = ipv6_pkt_to(yip_membership::node_addr(&large.public));
                let out = pm_s.on_tun(&pkt, t).to_vec();
                from_s.extend(pass(&out));
                let pkt = ipv6_pkt_to(yip_membership::node_addr(&small.public));
                let out = pm_l.on_tun(&pkt, t).to_vec();
                for q in pass(&out) {
                    to_s.push(q);
                }
            }
            from_s.extend(pass(pm_s.tick(t).unwrap_or_default()));
            let mut firsts = Vec::new();
            let mut rest = Vec::new();
            for q in from_s {
                let is_init = relayed_hs(&q, &mut whole_seq)
                    .is_some_and(|(k, _)| k == PacketType::HandshakeInit as u8);
                if is_init {
                    let at = t + o.s_repeat_delay_ms;
                    if o.s_repeat_first {
                        firsts.push((at, q));
                    } else {
                        rest.push((at, q));
                    }
                } else {
                    rest.push((t, q));
                }
            }
            to_l.extend(firsts);
            to_l.extend(rest);
            to_s.extend(pass(pm_l.tick(t).unwrap_or_default()));
            if s_to_l.is_none() && pm_l.peers[0].rx_packets > 0 {
                s_to_l = Some(step * 10);
            }
            if l_to_s.is_none() && pm_s.peers[0].rx_packets > 0 {
                l_to_s = Some(step * 10);
            }
            if settle_until.is_none() && s_to_l.is_some() && l_to_s.is_some() {
                settle_until = Some(t + 5_000);
            }
            if settle_until.is_some_and(|u| t >= u - 1_000) && rx_at_settle == (0, 0) {
                rx_at_settle = (pm_l.peers[0].rx_packets, pm_s.peers[0].rx_packets);
            }
            if settle_until.is_some_and(|u| t >= u) {
                break;
            }
        }
        eprintln!(
            "race: S->L after {s_to_l:?} ms, L->S after {l_to_s:?} ms (L's Init {} ms late)",
            o.l_init_delay_ms
        );
        if s_to_l.is_some() && l_to_s.is_some() {
            assert_eq!(
                established_tag(&pm_s, 0),
                established_tag(&pm_l, 0),
                "one session"
            );
            assert!(
                pm_l.peers[0].rx_packets > rx_at_settle.0
                    && pm_s.peers[0].rx_packets > rx_at_settle.1,
                "traffic still flows both ways in the last second"
            );
        }
        RaceOut {
            s_to_l,
            l_to_s,
            pm_s,
            pm_l,
            first_resp,
            now: t,
            small,
            large,
        }
    }

    /// [`race`] with only L's delay set.
    fn reopen_race(l_init_delay_ms: u64) -> (Option<u64>, Option<u64>) {
        let r = race(RaceOpts {
            l_init_delay_ms,
            ..RaceOpts::default()
        });
        (r.s_to_l, r.l_to_s)
    }

    /// L answers S's dropped Init; S must not answer L's, or the two end
    /// up on different sessions and nothing gets through. S's own next
    /// handshake (direct, punch, then the relay: no direct path here)
    /// reaches L as a new epoch, and traffic flows both ways.
    #[test]
    fn a_reopen_while_both_inits_are_on_their_way_ends_in_one_session() {
        let (s_to_l, l_to_s) = reopen_race(0);
        assert!(s_to_l.is_some_and(|ms| ms <= 12_000), "{s_to_l:?}");
        assert!(l_to_s.is_some_and(|ms| ms <= 12_000), "{l_to_s:?}");
    }

    /// L's Init arrives after the window (a slow relay): S is still Idle
    /// (waiting to dial) and answers it, sending its dropped Init again
    /// with that answer; L sends its answer to that one again, and S
    /// takes that session instead of its own.
    /// The session S takes comes from an Init it sent again, so no round
    /// trip is timed from it (#558): not the seconds since it first went.
    #[test]
    fn a_reopen_race_with_a_slow_relay_ends_in_one_session() {
        let r = race(RaceOpts {
            l_init_delay_ms: super::REOPEN_GLARE_MS + 1_000,
            ..RaceOpts::default()
        });
        assert!(r.s_to_l.is_some_and(|ms| ms <= 12_000), "{:?}", r.s_to_l);
        assert!(r.l_to_s.is_some_and(|ms| ms <= 12_000), "{:?}", r.l_to_s);
        let rtt = r.pm_s.peers[0].rtt_us;
        assert!(rtt.is_none_or(|us| us < 1_000_000), "{rtt:?} us");
    }

    /// The window holds back only what the peer sent before it could have
    /// answered our dropped Init: a relayed Init (from a restarted peer,
    /// say) arriving after it is answered. Only the smaller key gets one,
    /// only when a handshake was dropped, and it goes with the peer's
    /// session, removal or session.
    #[test]
    fn the_window_after_a_reopen_holds_back_only_early_relayed_inits() {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (n1, _) = s_on_the_relay(&mut pm_s);
        let (n2, l_init) = s_on_the_relay(&mut pm_l);
        let now = n1.max(n2);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let _ = pm_s.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
            now,
        );
        let held = udp_of(&pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_init.clone()),
            now + 1_000,
        ));
        assert!(held.is_empty(), "inside the window: not answered");
        let after = now + super::REOPEN_GLARE_MS + 500;
        assert!(!pm_s.nat_reopen_glare(0, after));
        let answered = udp_of(&pm_s.on_udp(mock_server(), &relay_deliver(&large, l_init), after));
        assert!(!answered.is_empty(), "after it: answered");
        assert!(established_tag(&pm_s, 0).is_some());
        let _ = pm_s.tick(after + 1);
        assert!(pm_s.nat.reopen_glare.is_empty(), "gone with the session");

        // The larger key reopening gets no window.
        let (n3, _) = s_on_the_relay(&mut pm_l);
        let _ = pm_l.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &small, &[], 4)),
            n3,
        );
        assert_ne!(
            pm_l.peers[0].path.stage(),
            PathStage::Relaying,
            "L reopened"
        );
        assert!(!pm_l.nat_reopen_glare(0, n3 + 1));

        // A reopen from Idle (nothing dropped) gets none; one that dropped
        // a handshake goes with drop_session and with the peer's removal.
        let (mut pm_s, _, _, large) = mesh_pair(&ca, &ca);
        let (n, _) = s_on_the_relay(&mut pm_s);
        pm_s.peers[0].state = PeerSessionState::Idle;
        let _ = pm_s.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
            n,
        );
        assert_ne!(
            pm_s.peers[0].path.stage(),
            PathStage::Relaying,
            "reopened from Idle"
        );
        assert!(!pm_s.nat_reopen_glare(0, n + 1));
        for remove in [false, true] {
            let (mut pm_s, _, _, large) = mesh_pair(&ca, &ca);
            let (n, _) = s_on_the_relay(&mut pm_s);
            let _ = pm_s.on_udp(
                mock_server(),
                &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
                n,
            );
            assert!(pm_s.nat_reopen_glare(0, n + 1));
            assert!(pm_s.nat_has_retired(0, n + 1));
            if remove {
                let _ = pm_s.remove_peer(&large.public);
            } else {
                pm_s.drop_session(0, n + 1);
            }
            assert!(pm_s.nat.reopen_glare.is_empty(), "remove {remove}");
            assert!(pm_s.nat.retired.is_empty(), "remove {remove}");
        }
    }

    /// After the reopen S dials again by itself, with no traffic waiting:
    /// once the wait for the peer's Init is over, a direct Init leaves.
    #[test]
    fn a_reopen_dials_again_without_traffic() {
        let ca = test_ca();
        let (mut pm_s, _, _, large) = mesh_pair(&ca, &ca);
        let (now, _) = s_on_the_relay(&mut pm_s);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let _ = pm_s.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
            now,
        );
        assert!(pm_s.peers[0].pending_tun.is_empty());
        let mut dialed = None;
        for t in (now + 100..now + 10_000).step_by(100) {
            let out = pm_s.tick(t).map(<[_]>::to_vec).unwrap_or_default();
            if out.iter().any(|d| {
                d.dst != mock_server()
                    && d.bytes.first() == Some(&(PacketType::HandshakeInit as u8))
            }) {
                dialed = Some(t - now);
                break;
            }
        }
        eprintln!("dialed {dialed:?} ms after the reopen");
        assert!(
            dialed.is_some_and(|ms| ms <= ANSWER_WAIT_MS + 1_000),
            "{dialed:?}"
        );
    }

    /// The slow-relay race with L's first two answers lost (to the
    /// dropped Init, and to its first repeat): the next repeat gets one
    /// through, and the two end on one session.
    #[test]
    fn a_lost_answer_to_the_dropped_init_is_asked_for_again() {
        let r = race(RaceOpts {
            l_init_delay_ms: super::REOPEN_GLARE_MS + 1_000,
            lose_l_resps: 2,
            ..RaceOpts::default()
        });
        assert!(r.s_to_l.is_some_and(|ms| ms <= 12_000), "{:?}", r.s_to_l);
        assert!(r.l_to_s.is_some_and(|ms| ms <= 12_000), "{:?}", r.l_to_s);
    }

    /// L's answer to the dropped Init arrives while S's own relayed
    /// handshake (after its punch window) is in flight: S takes it, and
    /// the two end on one session.
    #[test]
    fn an_answer_to_the_dropped_init_during_a_relayed_handshake_is_used() {
        let r = race(RaceOpts {
            hold_first_resp_until_s_relayed: true,
            ..RaceOpts::default()
        });
        assert!(r.s_to_l.is_some_and(|ms| ms <= 12_000), "{:?}", r.s_to_l);
        assert!(r.l_to_s.is_some_and(|ms| ms <= 12_000), "{:?}", r.l_to_s);
    }

    /// Once the two are on one session, L's first answer arriving again
    /// changes nothing: same session, traffic both ways. With L's Init on
    /// time (S ends on a handshake of its own) and late (S ends on that
    /// answer).
    #[test]
    fn an_answer_to_an_earlier_attempt_repeated_later_changes_nothing() {
        for delay in [0, super::REOPEN_GLARE_MS + 1_000] {
            an_answer_repeated_later_changes_nothing(delay);
        }
    }

    fn an_answer_repeated_later_changes_nothing(l_init_delay_ms: u64) {
        let mut r = race(RaceOpts {
            l_init_delay_ms,
            ..RaceOpts::default()
        });
        assert!(r.s_to_l.is_some() && r.l_to_s.is_some());
        let ca_tag = established_tag(&r.pm_s, 0);
        let (small_kp, large_kp) = (r.small.clone(), r.large.clone());
        assert!(!r.first_resp.is_empty());
        for p in r.first_resp.clone() {
            let _ = r
                .pm_s
                .on_udp(mock_server(), &relay_deliver(&large_kp, p), r.now + 1);
        }
        assert_eq!(established_tag(&r.pm_s, 0), ca_tag, "S kept its session");
        assert!(relay_traffic_arrives(
            &mut r.pm_s,
            &mut r.pm_l,
            &small_kp,
            &large_kp,
            r.now + 2
        ));
        assert!(relay_traffic_arrives(
            &mut r.pm_l,
            &mut r.pm_s,
            &large_kp,
            &small_kp,
            r.now + 3
        ));
    }

    /// L restarted after S sent its relayed Init, so it never answered it,
    /// and has no timestamp of S's yet: it may take S's repeat of that
    /// Init for a new one. Whether the repeat reaches L before L completes
    /// the session S answered, just after, or after S was done with the
    /// dropped Init, the two end on one session.
    #[test]
    fn a_restarted_peer_ends_on_one_session_whenever_the_repeat_arrives() {
        for (name, o) in [
            (
                "before",
                RaceOpts {
                    restart_l: true,
                    s_repeat_first: true,
                    ..RaceOpts::default()
                },
            ),
            (
                "just after",
                RaceOpts {
                    restart_l: true,
                    ..RaceOpts::default()
                },
            ),
            (
                "after S was done with it",
                RaceOpts {
                    restart_l: true,
                    s_repeat_delay_ms: 3_000,
                    ..RaceOpts::default()
                },
            ),
        ] {
            let r = race(o);
            assert!(
                r.s_to_l.is_some_and(|ms| ms <= 12_000),
                "{name}: {:?}",
                r.s_to_l
            );
            assert!(
                r.l_to_s.is_some_and(|ms| ms <= 12_000),
                "{name}: {:?}",
                r.l_to_s
            );
            if o.s_repeat_delay_ms > 0 {
                assert!(r.pm_s.nat.retired.is_empty(), "{name}: done with it");
            }
        }
    }

    /// S answered the relayed Init of a restarted L (session Y) and a packet
    /// opened on Y: an answer to S's dropped Init from before L restarted,
    /// arriving now, changes nothing (nobody holds that session).
    #[test]
    fn an_answer_to_the_dropped_init_after_the_relayed_session_works_changes_nothing() {
        let ca = test_ca();
        let (mut pm_s, mut old_l, small, large) = mesh_pair(&ca, &ca);
        let (n1, s_init) = s_on_the_relay(&mut pm_s);
        let pass = |out: &[EgressDatagram]| -> Vec<Vec<u8>> {
            out.iter()
                .filter(|d| d.dst == mock_server())
                .filter_map(|d| match decode(&d.bytes) {
                    Some(Message::RelaySend { payload, .. }) => Some(payload),
                    _ => None,
                })
                .collect()
        };
        // The L before the restart answered S's relayed Init; the answer
        // is late.
        let old_resp = pass(&udp_of(&old_l.on_udp(
            mock_server(),
            &relay_deliver(&small, s_init),
            n1,
        )));
        assert!(!old_resp.is_empty());
        // L restarts and dials S over the relay; S reopens.
        let (mut pm_l, _) = pm_with_mock_rdv_and_membership(
            &large,
            &[peer(&small)],
            membership_trusting_ca_via_roots(&ca, large.public),
        );
        let (n2, l_init) = s_on_the_relay(&mut pm_l);
        let now = n1.max(n2);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let _ = pm_s.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
            now,
        );
        let t = now + super::REOPEN_GLARE_MS + 100;
        let answer = pass(&udp_of(&pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_init),
            t,
        )));
        let y = established_tag(&pm_s, 0).expect("S answered");
        for p in answer {
            let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, p), t + 1);
        }
        assert_eq!(established_tag(&pm_l, 0), Some(y), "L on Y");
        assert!(relay_traffic_arrives(
            &mut pm_l,
            &mut pm_s,
            &large,
            &small,
            t + 2
        ));
        for p in old_resp {
            let _ = pm_s.on_udp(mock_server(), &relay_deliver(&large, p), t + 3);
        }
        assert_eq!(established_tag(&pm_s, 0), Some(y), "S kept Y");
        assert!(relay_traffic_arrives(
            &mut pm_s,
            &mut pm_l,
            &small,
            &large,
            t + 4
        ));
    }

    /// The relayed payloads in `out`.
    fn relayed_payloads(out: &[EgressDatagram]) -> Vec<Vec<u8>> {
        out.iter()
            .filter(|d| d.dst == mock_server())
            .filter_map(|d| match decode(&d.bytes) {
                Some(Message::RelaySend { payload, .. }) => Some(payload),
                _ => None,
            })
            .collect()
    }

    /// Whether `payloads` carry a relayed `[HandshakeInit]` (or part).
    fn carries_init(payloads: &[Vec<u8>]) -> bool {
        let mut seq = 0;
        payloads.iter().any(|p| {
            relayed_hs(p, &mut seq).is_some_and(|(k, _)| k == PacketType::HandshakeInit as u8)
        })
    }

    /// S, L, their keys, S's answer, and its time (see
    /// [`answer_after_a_reopen`]).
    type Answered = (
        PeerManager,
        PeerManager,
        yip_crypto::Keypair,
        yip_crypto::Keypair,
        Vec<Vec<u8>>,
        u64,
    );

    /// S on the relay with a relayed Init dropped by a reopen, and a
    /// (restarted) L that never saw it, dialing S over the relay. Returns
    /// S, L, the keys, and S's output when it answers L's Init after the
    /// window, at the time returned.
    fn answer_after_a_reopen(exhaust_budget: bool) -> Answered {
        let ca = test_ca();
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (n1, _) = s_on_the_relay(&mut pm_s);
        let (n2, l_init) = s_on_the_relay(&mut pm_l);
        let now = n1.max(n2);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let _ = pm_s.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
            now,
        );
        let t = now + super::REOPEN_GLARE_MS + 100;
        if exhaust_budget {
            for _ in 0..=SERVER_SEND_BUDGET_PER_SEC {
                if !pm_s.take_server_budget(0, t, true) {
                    break;
                }
            }
            assert!(
                !pm_s.take_server_budget(0, t, true),
                "server retry budget must be exhausted"
            );
        }
        let out = relayed_payloads(&udp_of(&pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_init),
            t,
        )));
        (pm_s, pm_l, small, large, out, t)
    }

    /// The repeat of the dropped Init counts against the relay retry
    /// budget: with it spent, the answer leaves alone, and the repeat
    /// follows in a later second.
    #[test]
    fn the_repeat_of_the_dropped_init_waits_for_the_relay_budget() {
        let (mut pm_s, _, _, _, out, t) = answer_after_a_reopen(true);
        assert!(!out.is_empty(), "answered");
        assert!(!carries_init(&out), "no repeat with the budget spent");
        let later = relayed_payloads(&pm_s.tick(t + 1_000).map(<[_]>::to_vec).unwrap_or_default());
        assert!(carries_init(&later), "repeated in the next second");
        let (_, _, _, _, out, _) = answer_after_a_reopen(false);
        assert!(carries_init(&out), "with budget: repeated with the answer");
    }

    /// The restarted L completes the session S answered, then gets the
    /// repeat and holds its session as its next epoch; S takes L's answer
    /// to the repeat, nothing queued on either side. S's frame on the new
    /// session moves L to it, and traffic flows both ways. If that frame is
    /// lost, S's next packet does it.
    #[test]
    fn a_restarted_peer_moves_to_the_repeats_session_on_s_frame() {
        for lose_frame in [false, true] {
            let (mut pm_s, mut pm_l, small, large, out, t) = answer_after_a_reopen(false);
            assert!(carries_init(&out));
            let mut l_out = Vec::new();
            for p in out {
                l_out.extend(relayed_payloads(&udp_of(&pm_l.on_udp(
                    mock_server(),
                    &relay_deliver(&small, p),
                    t + 1,
                ))));
            }
            let y = established_tag(&pm_l, 0).expect("L completed Y");
            assert!(!l_out.is_empty(), "L answered the repeat");
            let mut s_out = Vec::new();
            for p in l_out {
                s_out.extend(relayed_payloads(&udp_of(&pm_s.on_udp(
                    mock_server(),
                    &relay_deliver(&large, p),
                    t + 2,
                ))));
            }
            let x = established_tag(&pm_s, 0).expect("S on a session");
            assert_ne!(x, y, "S took the repeat's session");
            assert!(!s_out.is_empty(), "S sent a frame on it");
            if lose_frame {
                assert_eq!(established_tag(&pm_l, 0), Some(y));
                assert!(relay_traffic_arrives(
                    &mut pm_s,
                    &mut pm_l,
                    &small,
                    &large,
                    t + 3
                ));
            } else {
                for p in s_out {
                    let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, p), t + 3);
                }
            }
            assert_eq!(established_tag(&pm_l, 0), Some(x), "lose {lose_frame}");
            assert!(relay_traffic_arrives(
                &mut pm_l,
                &mut pm_s,
                &large,
                &small,
                t + 4
            ));
            assert!(relay_traffic_arrives(
                &mut pm_s,
                &mut pm_l,
                &small,
                &large,
                t + 5
            ));
        }
    }

    /// An answer to S's dropped Init whose certificate S does not admit
    /// leaves the session S answered meanwhile in place.
    #[test]
    fn an_answer_with_a_bad_certificate_leaves_the_relayed_session() {
        let ca = test_ca();
        let rogue = ed25519_dalek::SigningKey::from_bytes(&[77; 32]);
        let (mut pm_s, mut pm_l, small, large) = mesh_pair(&ca, &ca);
        let (n1, s_init) = s_on_the_relay(&mut pm_s);
        // The L before the restart admits S, but shows a certificate from
        // a CA S does not trust.
        let ca_pub = ca.verifying_key().to_bytes();
        let own_sign = ed25519_dalek::SigningKey::from_bytes(&[202u8; 32]);
        let membership = crate::membership::Membership::new(
            vec![ca_pub],
            TEST_NET,
            mk_cert(&rogue, large.public, own_sign.verifying_key().to_bytes()),
            own_sign.to_bytes(),
            yip_membership::RootSet {
                pq_keys: Default::default(),
                roots: vec![(ca_pub, "10.0.0.99:51820".parse().unwrap())],
                version: 0,
                ca_sig: [0u8; 64],
            },
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let (mut old_l, _) = pm_with_mock_rdv_and_membership(&large, &[peer(&small)], membership);
        let old_resp = relayed_payloads(&udp_of(&old_l.on_udp(
            mock_server(),
            &relay_deliver(&small, s_init),
            n1,
        )));
        assert!(!old_resp.is_empty(), "the old L answered");
        let (n2, l_init) = s_on_the_relay(&mut pm_l);
        let now = n1.max(n2);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let _ = pm_s.on_udp(
            mock_server(),
            &obs_bytes(seen, peer_obs_msg(&ca, &large, &[], 3)),
            now,
        );
        let t = now + super::REOPEN_GLARE_MS + 100;
        let answer = relayed_payloads(&udp_of(&pm_s.on_udp(
            mock_server(),
            &relay_deliver(&large, l_init),
            t,
        )));
        let y = established_tag(&pm_s, 0).expect("S answered");
        assert!(pm_s.nat_has_retired(0, t));
        for p in old_resp {
            let _ = pm_s.on_udp(mock_server(), &relay_deliver(&large, p), t + 1);
        }
        assert_eq!(established_tag(&pm_s, 0), Some(y), "S kept Y");
        for p in answer {
            let _ = pm_l.on_udp(mock_server(), &relay_deliver(&small, p), t + 2);
        }
        assert_eq!(established_tag(&pm_l, 0), Some(y));
        assert!(relay_traffic_arrives(
            &mut pm_l,
            &mut pm_s,
            &large,
            &small,
            t + 3
        ));
    }

    /// A relayed packet from the peer during a direct handshake does not
    /// move that handshake's retries to the relay.
    #[test]
    fn a_relayed_packet_during_a_direct_handshake_leaves_its_retries_direct() {
        let a = generate_keypair();
        let b = generate_keypair();
        let (mut pm, _) = pm_with_mock_rdv(&a, &[peer(&b)]);
        let seen: SocketAddr = "198.51.100.50:30000".parse().unwrap();
        let _ = pm.on_udp(
            mock_server(),
            &rdv_bytes(&Message::PeerInfo {
                node: node_id(&b.public),
                reflexive: seen,
                record: None,
            }),
            0,
        );
        assert!(tick_init_to(&mut pm, 0, seen).is_some());
        let mut junk = vec![PacketType::Data as u8];
        junk.extend_from_slice(&[7; 40]);
        let _ = pm.on_udp(mock_server(), &relay_deliver(&b, junk), 500);
        assert!(!pm.peers[0].relay);
        let retry = pm.tick(1_100).map(<[_]>::to_vec).unwrap_or_default();
        assert!(
            retry.iter().any(|d| is_init_to(d, seen)),
            "retried directly"
        );
        assert!(!retry.iter().any(|d| d.dst == mock_server()
            && matches!(decode(&d.bytes), Some(Message::RelaySend { .. }))));
    }

    /// Both behind symmetric NATs, on the relay with a relayed handshake in
    /// flight: the peer's observations do not drop it for a direct try
    /// that cannot work.
    #[test]
    fn two_symmetric_nats_keep_the_relayed_handshake_when_the_peer_comes_online() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let now = classify(&mut pm, &symmetric, true);
        let (lan, seen, obs) = symmetric_peer();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![lan]),
            now,
        );
        let mut t = now;
        let init = loop {
            let _ = pm.tick(t);
            if pm.peers[0].path.stage() == PathStage::Relaying {
                if let Some(i) = relayed_init_in_flight(&pm) {
                    break i;
                }
            }
            t += 100;
            assert!(t < now + 60_000, "never went to the relay");
        };
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), t + 1);
        assert_eq!(relayed_init_in_flight(&pm), Some(init), "kept");
        assert!(pm.nat.retired.is_empty());
        assert_eq!(pm.peers[0].path.stage(), PathStage::Relaying);
    }

    /// Two nodes without membership that know each other's address, each
    /// with a relay configured; `a` starts first, `b` comes online at
    /// `b_start_ms`. The relay forwards relayed packets when `relay_works`,
    /// else drops everything (down, unreachable or a wrong obf key). Returns
    /// when both have one session, with the time, or `None` by `until_ms`;
    /// and how many datagrams `a` sent before `b` started.
    struct LatePair {
        connected_at: Option<u64>,
        a_relay: bool,
        b_relay: bool,
        a_sent_before_b: usize,
        a_direct_inits_before_b: Vec<u64>,
    }

    fn late_pair(a_smaller: bool, relay_works: bool, b_start_ms: u64, until_ms: u64) -> LatePair {
        let x = generate_keypair();
        let y = generate_keypair();
        let (small, large) = if x.public < y.public { (x, y) } else { (y, x) };
        let (ka, kb) = if a_smaller {
            (small, large)
        } else {
            (large, small)
        };
        let a_addr: SocketAddr = "198.51.100.11:443".parse().unwrap();
        let b_addr: SocketAddr = "198.51.100.12:443".parse().unwrap();
        let at = |kp: &yip_crypto::Keypair, ep: SocketAddr| PeerConfig {
            endpoint: Some(ep),
            ..peer(kp)
        };
        let (mut pa, _) = pm_with_mock_rdv(&ka, &[at(&kb, b_addr)]);
        let (mut pb, _) = pm_with_mock_rdv(&kb, &[at(&ka, a_addr)]);
        let (na, nb) = (node_id(&ka.public), node_id(&kb.public));
        // (to b?, from, bytes)
        let mut queue: VecDeque<(bool, SocketAddr, Vec<u8>)> = VecDeque::new();
        let mut out = LatePair {
            connected_at: None,
            a_relay: false,
            b_relay: false,
            a_sent_before_b: 0,
            a_direct_inits_before_b: Vec::new(),
        };
        let route =
            |from_a: bool, d: &EgressDatagram, q: &mut VecDeque<(bool, SocketAddr, Vec<u8>)>| {
                let (own, other, other_node) = if from_a {
                    (a_addr, b_addr, nb)
                } else {
                    (b_addr, a_addr, na)
                };
                if d.dst == other {
                    q.push_back((from_a, own, d.bytes.clone()));
                } else if d.dst == mock_server() && relay_works {
                    if let Some(Message::RelaySend { dst, payload, .. }) = decode(&d.bytes) {
                        if dst == other_node {
                            let src = if from_a { na } else { nb };
                            q.push_back((
                                from_a,
                                mock_server(),
                                rdv_bytes(&Message::RelayDeliver { src, payload }),
                            ));
                        }
                    }
                }
            };
        let mut t = 0;
        // b starts at `b_start_ms`: its path windows count from then.
        pb.peers[0].path.reset(b_start_ms);
        while t < until_ms {
            let b_up = t >= b_start_ms;
            let sent_a = pa.tick(t).map(<[_]>::to_vec).unwrap_or_default();
            if !b_up {
                out.a_sent_before_b += sent_a.len();
                for d in &sent_a {
                    if is_init_to(d, b_addr) {
                        out.a_direct_inits_before_b.push(t);
                    }
                }
            }
            for d in &sent_a {
                route(true, d, &mut queue);
            }
            if b_up {
                for d in pb.tick(t).map(<[_]>::to_vec).unwrap_or_default() {
                    route(false, &d, &mut queue);
                }
            }
            while let Some((to_b, from, bytes)) = queue.pop_front() {
                if to_b && !b_up {
                    continue; // b is offline
                }
                let (pm, from_a) = if to_b {
                    (&mut pb, false)
                } else {
                    (&mut pa, true)
                };
                let (_, _, udp) = own_dispatch(pm.on_udp(from, &bytes, t));
                for d in &udp {
                    route(from_a, d, &mut queue);
                }
            }
            if b_up
                && established_tag(&pa, 0).is_some()
                && established_tag(&pa, 0) == established_tag(&pb, 0)
            {
                out.connected_at = Some(t);
                out.a_relay = pa.peers[0].relay;
                out.b_relay = pb.peers[0].relay;
                return out;
            }
            t += 50;
        }
        out
    }

    /// The relay is down (or drops everything) and both nodes know each
    /// other's address. The smaller key, up first, had moved on to the
    /// relay and its peer's direct Inits arrive during its relayed
    /// handshake (which it keeps, #603). Once that runs out unanswered, its
    /// next attempt starts with the direct path again and the pair
    /// connects directly, about one attempt after the peer came online.
    /// With the larger key first, the peer's direct Init is answered at
    /// once.
    #[test]
    fn a_relay_that_never_forwards_does_not_keep_a_reachable_pair_apart() {
        let r = late_pair(true, false, 15_000, 300_000);
        let at = r.connected_at.expect("the pair connects without the relay");
        assert!(
            at <= 15_000 + super::super::HANDSHAKE_TOTAL_MS + 10_000,
            "connected at {at}"
        );
        assert!(!r.a_relay && !r.b_relay, "directly");
        let r = late_pair(false, false, 15_000, 300_000);
        let at = r.connected_at.expect("larger key first");
        assert!(at <= 15_000 + 2_000, "connected at {at}");
        assert!(!r.a_relay && !r.b_relay, "directly");
    }

    /// The relay works and the peer is offline for longer than one relayed
    /// attempt: after it runs out, the next attempt tries the peer's
    /// address again, then goes back to the relay; the peer that comes
    /// online later still gets a session. An offline peer costs about as
    /// many datagrams as before: one 90 s relayed attempt per ~98 s, plus
    /// a few direct Inits and a lookup.
    #[test]
    fn after_an_unanswered_relayed_attempt_the_address_is_tried_again() {
        let r = late_pair(true, true, 200_000, 400_000);
        // About one relayed Init a second plus registrations and lookups;
        // the direct retries add 8 Inits per ~98 s round.
        let per_s = r.a_sent_before_b as f64 / 200.0;
        eprintln!(
            "offline peer, relay up: {} datagrams in 200 s ({per_s:.2}/s), direct Inits at {:?}",
            r.a_sent_before_b, r.a_direct_inits_before_b
        );
        assert!(
            r.connected_at.is_some(),
            "the peer gets a session when it comes online"
        );
        let after_first = r
            .a_direct_inits_before_b
            .iter()
            .filter(|&&t| t > super::super::HANDSHAKE_TOTAL_MS)
            .count();
        assert!(
            after_first > 0,
            "the address is tried again: {:?}",
            r.a_direct_inits_before_b
        );
        assert!(per_s < 1.5, "{per_s:.2} datagrams/s for one offline peer");
    }

    /// Both behind symmetric NATs (which go to the relay at once), with an
    /// address for the peer: a relayed attempt that runs out does not send
    /// the next one through the direct and punch stages first.
    #[test]
    fn two_symmetric_nats_go_back_to_the_relay_after_an_unanswered_attempt() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let now = classify(&mut pm, &symmetric, true);
        let (lan, seen, obs) = symmetric_peer();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![lan]),
            now,
        );
        let o = peer_obs_msg(&ca, &peer_kp, &obs, 7);
        let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), now + 1);
        pm.peers[0].path.on_direct_addr(lan);
        let mut t = now + 2;
        let first = loop {
            let _ = pm.tick(t);
            if let PeerSessionState::Handshaking(h) = &pm.peers[0].state {
                if h.via_relay {
                    break h.started_ms;
                }
            }
            t += 100;
            assert!(t < now + 60_000, "never went to the relay");
        };
        // The relay keeps passing the peer's observations on its lookups
        // (one per registration refresh).
        let mut seq = 8;
        while t <= first + super::super::HANDSHAKE_TOTAL_MS + 2_000 {
            if t % 20_000 < 100 {
                let o = peer_obs_msg(&ca, &peer_kp, &obs, seq);
                let _ = pm.on_udp(mock_server(), &obs_bytes(seen, o), t);
                seq += 1;
            }
            let _ = pm.tick(t);
            t += 100;
        }
        assert_eq!(pm.peers[0].path.stage(), PathStage::Relaying);
        assert!(
            matches!(&pm.peers[0].state, PeerSessionState::Handshaking(h) if h.via_relay && h.started_ms > first),
            "the next attempt goes over the relay"
        );
    }

    /// A peer known only through the relay (no address to try) goes back
    /// to the relay after an unanswered relayed attempt, without a punch
    /// stage first.
    #[test]
    fn a_peer_without_an_address_stays_on_the_relay_after_an_unanswered_attempt() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let (mut pm, _) = pm_with_mock_rdv(&local, &[peer(&peer_kp)]);
        let mut t = 0;
        let first = loop {
            let _ = pm.tick(t);
            if let PeerSessionState::Handshaking(h) = &pm.peers[0].state {
                if h.via_relay {
                    break h.started_ms;
                }
            }
            t += 100;
            assert!(t < 60_000, "never went to the relay");
        };
        while t <= first + super::super::HANDSHAKE_TOTAL_MS + 1_000 {
            let _ = pm.tick(t);
            t += 100;
        }
        assert_eq!(pm.peers[0].path.stage(), PathStage::Relaying);
        assert!(
            matches!(&pm.peers[0].state, PeerSessionState::Handshaking(h) if h.via_relay && h.started_ms > first)
        );
    }

    /// A full worker queue: the relay's probe addresses are owed, not
    /// dropped, only the latest list of them, and it reaches the worker
    /// after the relay list.
    #[test]
    fn nat_probe_addrs_wait_in_the_worker_backlog_in_order() {
        use crate::sharding::{share_with_shards, ShardMsg};
        let local = generate_keypair();
        let (mut pm, _) = pm_with_mock_rdv(&local, &[]);
        let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
        let tx = [Some(tx)];
        share_with_shards(&mut pm, &tx);
        while rx.pop().is_some() {}
        while tx[0]
            .as_ref()
            .unwrap()
            .push(ShardMsg::SessionDropped([0; 32]))
            .is_ok()
        {}
        let relays = vec![mock_server()];
        let probes: Vec<SocketAddr> = vec!["198.51.100.1:51822".parse().unwrap()];
        pm.shard_msgs.push(ShardMsg::RelayAddrs(relays.clone()));
        pm.shard_msgs
            .push(ShardMsg::NatProbeAddrs(vec![mock_server()]));
        pm.shard_msgs.push(ShardMsg::NatProbeAddrs(probes.clone()));
        share_with_shards(&mut pm, &tx);
        while let Some(m) = rx.pop() {
            assert!(matches!(m, ShardMsg::SessionDropped(_)), "{m:?}");
        }
        share_with_shards(&mut pm, &tx);
        let got: Vec<_> = std::iter::from_fn(|| rx.pop()).collect();
        assert!(
            matches!(&got[..], [ShardMsg::RelayAddrs(r), ShardMsg::NatProbeAddrs(p)]
                if *r == relays && *p == probes),
            "{got:?}"
        );
    }

    #[test]
    fn nat_helpers_and_boundaries() {
        // Line 52: MAX_SPRAY_QUEUE == 4 * PREDICT_PORTS
        assert_eq!(super::MAX_SPRAY_QUEUE, 4 * PREDICT_PORTS);

        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer_cfg = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _) = pm_with_mock_rdv(&local, &[peer_cfg]);
        let a: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let b: SocketAddr = "198.51.100.11:51820".parse().unwrap();

        // Line 189: set_nat_port_prediction(true) keeps spray, (false) clears it
        pm.nat.spray.push_back((peer_kp.public, a));
        pm.set_nat_port_prediction(true);
        assert_eq!(pm.nat.spray.len(), 1);
        pm.set_nat_port_prediction(false);
        assert!(pm.nat.spray.is_empty());

        // Line 201: is_nat_probe_src
        assert!(!pm.is_nat_probe_src(a));
        pm.set_nat_probe_addrs(vec![a]);
        assert!(pm.is_nat_probe_src(a));
        assert!(!pm.is_nat_probe_src(b));

        // Line 226: nat_status checks !relays.is_empty() && relays.is_up(0)
        // Drive prober into `no_answer` so `server_up` is visible in `reason`.
        pm.nat.prober.set_server(Some(mock_server()), 0);
        let mut out = Vec::new();
        pm.nat.prober.poll(0, &|_| false, &|_| false, &mut out);
        pm.nat.prober.poll(60_000, &|_| false, &|_| false, &mut out);
        let st_up = pm.nat_status();
        assert_eq!(st_up.state, "no_answer");
        assert!(
            st_up
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("answers but not NAT probes")),
            "{:?}",
            st_up.reason
        );
        let mut pm_no_relay = test_peer_manager();
        pm_no_relay.nat.prober.set_server(Some(mock_server()), 0);
        pm_no_relay
            .nat
            .prober
            .poll(0, &|_| false, &|_| false, &mut out);
        pm_no_relay
            .nat
            .prober
            .poll(60_000, &|_| false, &|_| false, &mut out);
        assert!(pm_no_relay
            .nat_status()
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("does not answer")));

        // Line 236: path_label returns "relay" if either p.relay or PathKind::Relayed
        let (mut pm_r, _, _, _) = established_relay_pm(100);
        pm_r.peers[0].relay = true;
        pm_r.peers[0].path_kind = None;
        assert_eq!(PeerManager::path_label(&pm_r.peers[0]), "relay");
        pm_r.peers[0].relay = false;
        pm_r.peers[0].path_kind = Some(crate::path::PathKind::Relayed);
        assert_eq!(PeerManager::path_label(&pm_r.peers[0]), "relay");

        // Line 412: set_probe_addrs broadcasts only when num_shards > 1 && shard_id == 0
        pm.num_shards = 1;
        pm.shard_id = 0;
        pm.shard_msgs.clear();
        pm.set_probe_addrs(vec![b]);
        assert!(pm.shard_msgs.is_empty());
        pm.num_shards = 2;
        pm.shard_id = 1;
        pm.set_probe_addrs(vec![a]);
        assert!(pm.shard_msgs.is_empty());
        pm.shard_id = 0;
        pm.set_probe_addrs(vec![b]);
        assert_eq!(pm.shard_msgs.len(), 1);
    }

    #[test]
    fn tick_nat_ttl_boundaries_budget_and_obs_seq_prune() {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let peer_cfg = PeerConfig {
            public_key: peer_kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _) = pm_with_mock_rdv(&local, &[peer_cfg]);
        let ep: SocketAddr = "198.51.100.20:51820".parse().unwrap();

        // Line 303: retired removed at exact now_ms == until
        let _ = pm.begin_handshake(0, ep, true, 0);
        let hs = match std::mem::replace(&mut pm.peers[0].state, PeerSessionState::Idle) {
            PeerSessionState::Handshaking(h) => h,
            _ => panic!("expected Handshaking"),
        };
        pm.nat.retired.insert(
            peer_kp.public,
            super::Retired {
                hs,
                until: 5_000,
                resends: 0,
                next_resend_ms: 10_000,
            },
        );
        // Line 311-312: reopen_glare removed at exact now_ms == until (for Idle peer)
        pm.nat.reopen_glare.insert(peer_kp.public, 5_000);
        let other_pk = [0x99u8; 32];
        pm.nat.reopen_glare.insert(other_pk, 9_000); // unknown peer -> removed immediately
                                                     // Lines 390, 393, 396: exact TTL boundaries
        pm.nat.peers.insert(
            peer_kp.public,
            super::PeerNat {
                lan: Default::default(),
                seen: Some(ep),
                signed: None,
                obs: Vec::new(),
                at_ms: 5_000,
            },
        );
        pm.nat.holds.insert(
            peer_kp.public,
            super::Hold {
                started_ms: 5_000,
                logged: false,
            },
        );
        pm.nat.reopened.insert(peer_kp.public, 5_000);
        // Line 397: obs_seq.len() == peers.len() (1 == 1) does NOT prune yet
        pm.nat.obs_seq.insert([0x77u8; 32], 1);

        // Tick at 5_000: retired & reopen_glare expire; peer/hold/reopened stay
        pm.tick_nat(5_000);
        assert!(pm.nat.retired.is_empty());
        assert!(pm.nat.reopen_glare.is_empty());
        assert!(pm.nat.peers.contains_key(&peer_kp.public));
        assert!(pm.nat.holds.contains_key(&peer_kp.public));
        assert!(pm.nat.reopened.contains_key(&peer_kp.public));
        assert_eq!(pm.nat.obs_seq.len(), 1);

        // Add a second stale obs_seq so len() > peers.len() (2 > 1) -> prunes both
        pm.nat.obs_seq.insert([0x88u8; 32], 2);
        // Line 362: budget boundary `lookups_in_window + 3 <= SERVER_SEND_BUDGET_PER_SEC`
        pm.lookup_window_start_ms = 5_000 + super::PEER_NAT_TTL_MS;
        pm.lookups_in_window = super::super::SERVER_SEND_BUDGET_PER_SEC - 3;
        pm.tick_nat(5_000 + super::PEER_NAT_TTL_MS);
        assert!(pm.nat.peers.is_empty());
        assert!(pm.nat.holds.is_empty());
        assert!(pm.nat.reopened.is_empty());
        assert!(pm.nat.obs_seq.is_empty());
    }

    #[test]
    fn nat_retarget_active_and_on_nat_classified_guards() {
        let (mut pm, _local, _peer_kp, _tag) = established_relay_pm(100);
        let ep1: SocketAddr = "198.51.100.30:51820".parse().unwrap();
        let ep2: SocketAddr = "198.51.100.31:51820".parse().unwrap();
        pm.peers[0].state = PeerSessionState::Idle;
        let _ = pm.begin_handshake(0, ep1, false, 1_000);
        // Line 488: both target AND started_ms must match
        pm.peers[0].retarget_to = Some((ep1, 1_000));
        assert!(pm.nat_retarget_active(0));
        pm.peers[0].retarget_to = Some((ep1, 2_000));
        assert!(!pm.nat_retarget_active(0));
        pm.peers[0].retarget_to = Some((ep2, 1_000));
        assert!(!pm.nat_retarget_active(0));
    }

    #[test]
    fn nat_retired_glare_junk_spray_and_reopen_boundaries() {
        let (mut pm, _local, peer_kp, _tag) = established_relay_pm(100);
        let ep: SocketAddr = "198.51.100.40:51820".parse().unwrap();

        // junk_to length distribution: kills `%` -> `/` (which caps at 1 + 16 + 7 = 24)
        let mut saw_gt_24 = false;
        for _ in 0..200 {
            if PeerManager::junk_to(ep).unwrap().bytes.len() > 24 {
                saw_gt_24 = true;
                break;
            }
        }
        assert!(saw_gt_24, "junk_to should exceed 24 bytes within 200 draws");

        // nat_reopen_glare exact boundary (line 816: `<` vs `<=`)
        pm.nat.reopen_glare.insert(peer_kp.public, 5_000);
        assert!(pm.nat_reopen_glare(0, 4_999));
        assert!(!pm.nat_reopen_glare(0, 5_000));

        // nat_note_own_start marks hold.logged = true (lines 835-836)
        pm.nat_hold_for_test(0, 1_000);
        assert!(!pm.nat.holds.get(&peer_kp.public).unwrap().logged);
        pm.nat_note_own_start(0);
        assert!(pm.nat.holds.get(&peer_kp.public).unwrap().logged);

        // nat_take_retired / nat_has_retired / nat_retired_resend / nat_retired_resends_due
        pm.peers[0].state = PeerSessionState::Idle;
        let _ = pm.begin_handshake(0, ep, true, 0);
        let hs = match std::mem::replace(&mut pm.peers[0].state, PeerSessionState::Idle) {
            PeerSessionState::Handshaking(h) => h,
            _ => panic!("expected Handshaking"),
        };
        pm.nat.retired.insert(
            peer_kp.public,
            super::Retired {
                hs,
                until: 5_000,
                resends: 0,
                next_resend_ms: 1_000,
            },
        );
        assert!(pm.nat_has_retired(0, 4_999));
        assert!(!pm.nat_has_retired(0, 5_000));
        // Before next_resend_ms -> empty
        assert!(pm.nat_retired_resend(0, 999).is_empty());
        // At exact until -> empty
        assert!(pm.nat_retired_resend(0, 5_000).is_empty());
        // Valid resends increment resends 0 -> 1 -> ... -> RETIRED_RESENDS (kills `+=` -> `*=`)
        let mut t = 1_000;
        for expected in 1..=super::RETIRED_RESENDS {
            let dgs = pm.nat_retired_resend(0, t);
            assert!(!dgs.is_empty());
            assert_eq!(
                pm.nat.retired.get(&peer_kp.public).unwrap().resends,
                expected
            );
            t += super::super::HANDSHAKE_RETRY_MS;
        }
        // At RETIRED_RESENDS -> no more resends (kills `<` -> `<=` and `&&` -> `||`)
        assert!(pm.nat_retired_resend(0, t).is_empty());
        // nat_retired_resends_due respects resends < RETIRED_RESENDS and now >= next_resend_ms
        pm.tick_egress.clear();
        pm.nat_retired_resends_due(t + super::super::HANDSHAKE_RETRY_MS);
        assert!(pm.tick_egress.is_empty());
        // nat_take_retired at exact until -> None
        assert!(pm.nat_take_retired(0, &[], 5_000).is_none());

        // drain_spray: caps at SPRAY_PER_TICK (kills `<` -> `<=` and `+=` -> `*=`),
        // and skips Established peers even if stage == Punching (kills `&&` -> `||`)
        let (mut pm_s, _local, peer_kp_s, _tag) = established_relay_pm(100);
        pm_s.peers[0].path.reset(0);
        pm_s.peers[0].path.on_peer_candidate(ep, 100);
        assert_eq!(pm_s.peers[0].path.stage(), PathStage::Punching);
        pm_s.nat.next_spray_ms = 0;
        for p in 0..(super::SPRAY_PER_TICK + 2) {
            pm_s.nat.spray.push_back((
                peer_kp_s.public,
                SocketAddr::new(ep.ip(), ep.port() + p as u16),
            ));
        }
        // Established peer -> skipped, nothing sent
        pm_s.tick_egress.clear();
        pm_s.drain_spray(1_000);
        assert!(pm_s.tick_egress.is_empty());

        // Idle + Punching peer -> sends exactly SPRAY_PER_TICK
        pm_s.peers[0].state = PeerSessionState::Idle;
        pm_s.nat.next_spray_ms = 0;
        for p in 0..(super::SPRAY_PER_TICK + 2) {
            pm_s.nat.spray.push_back((
                peer_kp_s.public,
                SocketAddr::new(ep.ip(), ep.port() + p as u16),
            ));
        }
        pm_s.tick_egress.clear();
        pm_s.drain_spray(1_000);
        assert_eq!(pm_s.tick_egress.len(), super::SPRAY_PER_TICK);
        assert_eq!(pm_s.nat.spray.len(), 2);

        // nat_reopen exact HOLD_GAP_MS boundary and `started_ms + HANDSHAKE_TOTAL_MS` (kills `+` -> `*`)
        pm_s.peers[0].state = PeerSessionState::Idle;
        let _ = pm_s.begin_handshake(0, ep, true, 0);
        pm_s.peers[0].path.skip_to_relay(0);
        pm_s.nat.reopened.insert(peer_kp_s.public, 1_000);
        // At exact HOLD_GAP_MS later, reopen succeeds (kills `<` -> `<=` on line 672)
        assert!(pm_s.nat_reopen(0, 1, 1_000 + HOLD_GAP_MS));
        let retired = pm_s.nat.retired.get(&peer_kp_s.public).unwrap();
        assert_eq!(
            retired.until,
            super::super::HANDSHAKE_TOTAL_MS,
            "started_ms=0 + HANDSHAKE_TOTAL_MS must equal HANDSHAKE_TOTAL_MS"
        );

        // nat_relay_at_once and nat_unreachable guards (lines 887, 892, 918)
        let (mut pm_u, _local, peer_kp_u, _tag) = established_relay_pm(100);
        let pn_empty = super::PeerNat {
            lan: Default::default(),
            seen: Some(ep),
            signed: Some(Vec::new()),
            obs: Vec::new(),
            at_ms: 0,
        };
        pm_u.nat.peers.insert(peer_kp_u.public, pn_empty.clone());
        assert!(!pm_u.nat_relay_at_once(0));
        pm_u.peers[0].configured_endpoint = true;
        assert!(!pm_u.nat_unreachable(0, &pn_empty, ep));
        pm_u.peers[0].configured_endpoint = false;
        assert!(pm_u.nat_unreachable(0, &pn_empty, ep));
    }

    #[test]
    fn nat_classified_and_evaluate_and_spray_boundaries() {
        let ep: SocketAddr = "198.51.100.50:51820".parse().unwrap();
        let ip = ep.ip();

        // Line 441: on_nat_classified with membership=None & Dependent -> does not publish
        let (mut pm, _local, _peer_kp, _tag) = established_relay_pm(100);
        pm.membership = None;
        pm.nat.prober.set_result_for_test(crate::nat::NatResult {
            nat_type: crate::nat::NatType::Symmetric,
            mapping: crate::nat::Mapping::AddressAndPortDependent,
            filtering: crate::nat::Filtering::AddressAndPortDependent,
            mapped: Some(ep),
            observations: vec![
                SocketAddr::new(ip, 50_001),
                SocketAddr::new(ip, 50_002),
                SocketAddr::new(ip, 50_003),
            ],
            port_delta: Some(1),
            predictable: true,
            provisional: false,
            reason: None,
            at_ms: 0,
        });
        pm.on_nat_classified(1_000);
        assert!(pm.nat.published.is_empty());

        // Lines 935, 976, 996: nat_evaluate skips Established peers, re-sprays at exact PUNCH_MS,
        // and retains sprayed entries < 2 * PUNCH_MS while pruning at == 2 * PUNCH_MS.
        let (mut pm_e, _l, pk_e, _t) = established_relay_pm(100);
        pm_e.peers[0].path.reset(0);
        pm_e.peers[0].path.on_peer_candidate(ep, 100);
        pm_e.nat.peers.insert(
            pk_e.public,
            super::PeerNat {
                lan: Default::default(),
                seen: Some(SocketAddr::new(ip, 50_000)),
                signed: None,
                obs: vec![
                    SocketAddr::new(ip, 50_001),
                    SocketAddr::new(ip, 50_002),
                    SocketAddr::new(ip, 50_003),
                ],
                at_ms: 100,
            },
        );
        // Established peer -> nat_evaluate returns early (line 935)
        pm_e.nat_evaluate(0, 200);
        assert!(pm_e.nat.spray.is_empty());

        // Idle + Punching, sprayed at t=100; at exact t=100+PUNCH_MS re-sprays (line 976 `<` -> `<=`)
        let punch_ms = crate::path::PUNCH_MS;
        pm_e.peers[0].state = PeerSessionState::Idle;
        pm_e.peers[0].path.reset(0);
        pm_e.peers[0].path.on_peer_candidate(ep, 100 + punch_ms);
        pm_e.nat.sprayed.insert(pk_e.public, 100);
        pm_e.nat.spray.clear();
        pm_e.nat_evaluate(0, 100 + punch_ms);
        assert!(
            !pm_e.nat.spray.is_empty(),
            "exact PUNCH_MS boundary must re-spray (kills `<` -> `<=` at line 976)"
        );
        let stale_pk = [0x55u8; 32];
        let keep_pk = [0x66u8; 32];
        let now = 100 + 2 * punch_ms;
        pm_e.peers[0].path.reset(now);
        pm_e.peers[0].path.on_peer_candidate(ep, now);
        // stale_pk aged exactly 2 * PUNCH_MS -> pruned; keep_pk aged PUNCH_MS + 100 -> kept (kills `*` -> `+` and `<` -> `<=`)
        pm_e.nat.sprayed.insert(stale_pk, now - 2 * punch_ms);
        pm_e.nat.sprayed.insert(keep_pk, now - (punch_ms + 100));
        pm_e.nat_evaluate(0, now);
        assert!(!pm_e.nat.spray.is_empty());
        assert!(!pm_e.nat.sprayed.contains_key(&stale_pk));
        assert!(pm_e.nat.sprayed.contains_key(&keep_pk));
    }

    #[test]
    fn nat_status_tick_budget_hold_expiry_and_classified_peer_filter() {
        let ep: SocketAddr = "198.51.100.40:51820".parse().unwrap();
        let ip = ep.ip();

        // 1. Line 226 (`&&` -> `||` in `nat_status`): relay configured but NOT up
        //    while prober is in `no_answer` state -> reason must say server does not answer.
        let local = generate_keypair();
        let (mut pm, _) = pm_with_mock_rdv(&local, &[]);
        // Drive self-lookups with no answers so slot 0 is marked down.
        pm.relays.registered(0, 0);
        for step in 1..20u64 {
            let t = step * 30_000;
            let _ = pm.relays.due_self_lookups(t, 0);
        }
        assert!(!pm.relays.is_up(0));
        pm.nat.prober.set_server(Some(mock_server()), 0);
        // Drive prober past timeout so it enters `no_answer` with `misses > 0`.
        let mut sink = Vec::new();
        for t in (0..=15_000).step_by(250) {
            pm.nat.prober.poll(t, &|_| false, &|_| false, &mut sink);
        }
        let st = pm.nat_status();
        assert_eq!(st.state, "no_answer");
        assert_eq!(
            st.reason.as_deref(),
            Some("the rendezvous server does not answer")
        );

        // 2. Line 362 (`+` -> `*` in `tick_nat` budget check): with
        //    `lookups_in_window == SERVER_SEND_BUDGET_PER_SEC - 3`, `+ 3` still
        //    fits (`<= budget`), whereas `* 3` overflows and skips probing.
        let (mut pm_b, _) = pm_with_mock_rdv(&local, &[]);
        pm_b.lookup_window_start_ms = 500;
        pm_b.lookups_in_window = super::super::SERVER_SEND_BUDGET_PER_SEC - 3;
        pm_b.tick_nat(500);
        assert!(
            !pm_b.tick_egress.is_empty(),
            "probe must fire when lookups_in_window + 3 <= SERVER_SEND_BUDGET_PER_SEC"
        );

        // 3. Lines 393 & 396 (`<` -> `<=` in `tick_nat` holds & reopened expiry):
        //    at exact `now_ms == started_ms + HOLD_GAP_MS`, both entries are evicted.
        let pk_h = [0x71u8; 32];
        pm_b.nat.holds.insert(
            pk_h,
            super::Hold {
                started_ms: 1_000,
                logged: false,
            },
        );
        pm_b.nat.reopened.insert(pk_h, 1_000);
        pm_b.tick_nat(1_000 + HOLD_GAP_MS);
        assert!(!pm_b.nat.holds.contains_key(&pk_h));
        assert!(!pm_b.nat.reopened.contains_key(&pk_h));

        // 4. Line 466 (`||` -> `&&` and `!=` -> `==` in `on_nat_classified`):
        //    Established peer and non-Punching Idle peer must be skipped, while
        //    Punching Idle peer gets a lookup.
        let p_est = generate_keypair();
        let p_idle_relay = generate_keypair();
        let p_punch = generate_keypair();
        let (mut pm_c, _) = pm_with_mock_rdv(
            &local,
            &[
                PeerConfig::new(p_est.public, None),
                PeerConfig::new(p_idle_relay.public, None),
                PeerConfig::new(p_punch.public, None),
            ],
        );
        let ca = test_ca();
        let own_sign = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        pm_c.membership = Some(Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            empty_roots(),
            Vec::new(),
        ));
        // Peer 0: Established (but stage == Punching) -> must be skipped
        let dp0 = fake_established_dataplane(9100, ep);
        pm_c.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp0), 0)));
        pm_c.peers[0].path.reset(0);
        pm_c.peers[0].last_lookup_ms = Some(500);
        // Peer 1: Idle, stage == Relaying (!= Punching) -> must be skipped
        pm_c.peers[1].path.reset(0);
        let _ = pm_c.peers[1].path.advance(10_000);
        assert_ne!(pm_c.peers[1].path.stage(), PathStage::Punching);
        pm_c.peers[1].last_lookup_ms = Some(500);
        // Peer 2: Idle, stage == Punching -> MUST get looked up
        pm_c.peers[2].path.reset(0);
        assert_eq!(pm_c.peers[2].path.stage(), PathStage::Punching);
        pm_c.peers[2].last_lookup_ms = Some(500);

        pm_c.nat.prober.set_server(Some(mock_server()), 0);
        pm_c.nat.prober.set_result_for_test(crate::nat::NatResult {
            nat_type: crate::nat::NatType::Symmetric,
            mapping: crate::nat::Mapping::AddressAndPortDependent,
            filtering: crate::nat::Filtering::AddressAndPortDependent,
            mapped: Some(ep),
            observations: vec![
                SocketAddr::new(ip, 50_001),
                SocketAddr::new(ip, 50_002),
                SocketAddr::new(ip, 50_003),
            ],
            port_delta: Some(1),
            predictable: true,
            provisional: false,
            reason: None,
            at_ms: 0,
        });
        pm_c.tick_egress.clear();
        pm_c.relays.registered(0, 0);
        pm_c.on_nat_classified(1_000);
        assert_eq!(
            pm_c.peers[0].last_lookup_ms,
            Some(500),
            "Established peer must not be looked up"
        );
        assert_eq!(
            pm_c.peers[1].last_lookup_ms,
            Some(500),
            "non-Punching Idle peer must not be looked up"
        );
        assert_eq!(
            pm_c.peers[2].last_lookup_ms,
            Some(1_000),
            "Punching Idle peer must be looked up"
        );

        // 5. peer_manager/mod.rs:4950 (`np.conn_tag == next.conn_tag()` -> `true` in `record_next_epoch`):
        //    direct peer with a stale/mismatched `next_path` (relay=true, wrong conn_tag)
        //    must fall through to `_` arm and keep `relay = false`.
        let (mut pm_rn, _l_rn, _p_rn, _t_rn) = established_relay_pm(100);
        pm_rn.num_shards = 2;
        pm_rn.set_shard_id(0);
        pm_rn.peers[0].relay = false;
        pm_rn.peers[0].endpoint = Some(ep);
        let next_dp = fake_established_dataplane(7777, ep);
        if let PeerSessionState::Established(ref mut epochs) = pm_rn.peers[0].state {
            epochs.install_next(Box::new(next_dp), [0u8; 32], Vec::new(), None, 200);
        }
        pm_rn.peers[0].next_path = Some(super::super::NextPath {
            conn_tag: 8888, // mismatched with 7777
            relay: true,
            addr: ep,
        });
        let _ = pm_rn.drain_shard_msgs().count();
        pm_rn.record_next_epoch(0);
        let msgs: Vec<_> = pm_rn.drain_shard_msgs().collect();
        let epoch_msg = msgs
            .iter()
            .find_map(|m| match m {
                crate::sharding::ShardMsg::SessionEpoch(u) => Some(u),
                _ => None,
            })
            .expect("record_next_epoch must emit SessionEpoch");
        assert!(
            !epoch_msg.relay,
            "mismatched next_path conn_tag must not force relay=true"
        );

        // 6. peer_manager/routing.rs:950-951 (`is_data_of -> false` and guard `-> false`):
        //    real data datagram for Established peer returns true; Control datagram returns false.
        let (mut pm_a, mut pm_b, ep_b) = established_pair_for_roaming();
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 17; // UDP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&node_addr(&pm_a.local_pub).octets());
        pkt[24..40].copy_from_slice(&node_addr(&pm_b.local_pub).octets());
        let data_dg = pm_a.on_tun(&pkt, 100)[0].bytes.clone();
        assert!(
            pm_b.is_data_of(0, &data_dg),
            "is_data_of must return true for a peer's data datagram"
        );
        let mut ctrl_dg = data_dg.clone();
        ctrl_dg[0] = PacketType::Control as u8;
        assert!(
            !pm_b.is_data_of(0, &ctrl_dg),
            "is_data_of must return false for Control datagrams"
        );

        // 7. peer_manager/routing.rs:1114 (`delete !` on `let direct = !self.rdv_server_addrs.contains(&src)`):
        //    when `next` epoch is promoted by a direct packet (src != rdv_server_addrs),
        //    `direct` must be true so `follow_next_path` switches a relayed peer off the relay.
        pm_b.rdv_server_addrs = vec![mock_server()];
        pm_b.peers[0].relay = true;
        let (ini_dp, resp_dp) = {
            let k1 = generate_keypair();
            let k2 = generate_keypair();
            let (ek2, _) =
                yip_crypto::derive_pq_keypair(&k2.private, yip_crypto::PqKemAlgorithm::MlKem768);
            let mut p = vec![crate::handshake::INIT_FORM_PLAIN];
            p.extend_from_slice(&[0xffu8; 12]);
            let (ini_hs, init_pkt) = HandshakeState::start_initiator_with_kem_and_pq_ek(
                &k1.private,
                &k2.public,
                &p,
                yip_crypto::PqKemAlgorithm::MlKem768,
                Some(ek2.as_bytes()),
            )
            .unwrap();
            let (est_r, resp_pkt, _, _) =
                HandshakeState::start_responder(&k2.private, &init_pkt, &[]).unwrap();
            let (est_i, _) = ini_hs.read_response(&resp_pkt).unwrap();
            let cfg = crate::mode::TunnelMode::L3Tun;
            (
                crate::dataplane::DataPlane::new(est_i, 9900, cfg, ep_b, false, 1400),
                crate::dataplane::DataPlane::new(est_r, 9900, cfg, ep_b, false, 1400),
            )
        };
        let next_tag = resp_dp.conn_tag();
        if let PeerSessionState::Established(ref mut epochs) = pm_b.peers[0].state {
            epochs.install_next(Box::new(resp_dp), [0u8; 32], Vec::new(), None, 200);
        }
        pm_b.by_tag.insert(next_tag, 0);
        pm_b.peers[0].next_path = Some(super::super::NextPath {
            conn_tag: next_tag,
            relay: false,
            addr: ep_b,
        });
        let mut sender_dp = ini_dp;
        let mut dgs_next = Vec::new();
        sender_dp.on_tun(&pkt, 210, &mut dgs_next);
        let _ = pm_b.handle_data_or_control(ep_b, &dgs_next[0].bytes, 210);
        assert!(
            !pm_b.peers[0].relay,
            "direct data promoting next epoch must switch relayed peer to direct"
        );
    }

    #[test]
    fn shard6_nat_obs_retired_relay_at_once_rekey_and_crypto_workers() {
        let ep: SocketAddr = "198.51.100.70:51820".parse().unwrap();
        let ip = ep.ip();
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let own_sign = ed25519_dalek::SigningKey::from_bytes(&[0x51u8; 32]);
        let peer_sign = ed25519_dalek::SigningKey::from_bytes(&[0x52u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        let peer_cert = mk_cert(&ca, peer_kp.public, peer_sign.verifying_key().to_bytes());
        let own_mem = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            empty_roots(),
            Vec::new(),
        );
        let peer_mem = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            peer_cert,
            peer_sign.to_bytes(),
            empty_roots(),
            Vec::new(),
        );
        let (mut pm, _) = pm_with_mock_rdv(&local, &[PeerConfig::new(peer_kp.public, None)]);
        pm.membership = Some(own_mem);
        pm.peers[0].path.reset(0);
        let obs1 = peer_mem.sign_nat_obs(10, &[SocketAddr::new(ip, 50_001)]);

        // 1. nat.rs:577 (`<` -> `<=` on obs_seq): same seq == 10 must be accepted.
        pm.nat.obs_seq.insert(peer_kp.public, 10);
        let res_same = pm.nat_on_peer_obs(mock_server(), ep, &obs1, 1_000);
        assert!(res_same.is_some(), "same obs.seq must be accepted");

        // 2. nat.rs:630 (`<` -> `<=` on held_lately): at exact `started_ms + HOLD_GAP_MS`,
        //    `held_lately` is false so a new hold is inserted and Some is returned.
        pm.peers[0].path.reset(1_000);
        pm.nat.holds.insert(
            peer_kp.public,
            super::Hold {
                started_ms: 1_000,
                logged: false,
            },
        );
        let res_gap = pm.nat_on_peer_obs(mock_server(), ep, &obs1, 1_000 + HOLD_GAP_MS);
        assert!(
            res_gap.is_some(),
            "exact HOLD_GAP_MS must not be held_lately"
        );
        assert_eq!(
            pm.nat.holds[&peer_kp.public].started_ms,
            1_000 + HOLD_GAP_MS
        );

        // 3. nat.rs:608 & 614 (`&&` -> `||` on candidate.is_none() and `||` -> `&&` on !looked_up):
        //    Idle + candidate.is_some() + stage == Punching -> looked_up is false -> returns None.
        pm.nat.holds.clear();
        pm.peers[0].state = PeerSessionState::Idle;
        pm.peers[0].path.reset(2_000);
        pm.peers[0].path.on_peer_candidate(ep, 2_000);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
        assert!(pm.peers[0].path.candidate().is_some());
        assert!(
            pm.nat_on_peer_obs(mock_server(), ep, &obs1, 2_100)
                .is_none(),
            "peer with candidate must not be treated as looked_up"
        );

        // 4. nat.rs:607 (`&&` -> `||` on Idle): Handshaking + candidate.is_none() + Punching -> None.
        pm.peers[0].path.reset(3_000);
        assert!(pm.peers[0].path.candidate().is_none());
        let _ = pm.begin_handshake(0, ep, false, 3_000);
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Handshaking(_)
        ));
        assert!(
            pm.nat_on_peer_obs(mock_server(), ep, &obs1, 3_100)
                .is_none(),
            "Handshaking peer must not be treated as looked_up"
        );

        // 5. nat.rs:656 (`||` -> `&&` on Established || nat_retarget_active):
        //    Handshaking (not Established) with retarget_to active -> returns None before reopen/evaluate.
        //    Use a predictable symmetric observation so bypassing the early return would populate `nat.spray`.
        pm.peers[0].retarget_to = Some((ep, 3_000));
        pm.nat.holds.clear();
        pm.nat.spray.clear();
        let pred_obs = peer_mem.sign_nat_obs(
            11,
            &[
                SocketAddr::new(ip, 50_001),
                SocketAddr::new(ip, 50_002),
                SocketAddr::new(ip, 50_003),
            ],
        );
        assert!(pm.nat_retarget_active(0));
        assert!(pm
            .nat_on_peer_obs(mock_server(), ep, &pred_obs, 3_100)
            .is_none());
        assert!(
            pm.nat.spray.is_empty(),
            "nat_retarget_active must short-circuit before nat_evaluate starts a spray"
        );
        pm.peers[0].retarget_to = None;

        // 6. nat.rs:789 (`<` -> `<=` and `&&` -> `||` in nat_retired_resends_due):
        //    resends == RETIRED_RESENDS with now_ms >= next_resend_ms must NOT resend.
        let (mut pm_r, lr, pr, _tr) = established_relay_pm(100);
        let (mut pm_tmp, _) = pm_with_mock_rdv(&lr, &[PeerConfig::new(pr.public, None)]);
        let _ = pm_tmp.begin_handshake(0, mock_server(), true, 0).unwrap();
        let ret_hs = match std::mem::replace(&mut pm_tmp.peers[0].state, PeerSessionState::Idle) {
            PeerSessionState::Handshaking(h) => h,
            _ => panic!("expected Handshaking"),
        };
        pm_r.nat.retired.insert(
            pr.public,
            super::Retired {
                hs: ret_hs,
                until: 100_000,
                next_resend_ms: 500,
                resends: super::RETIRED_RESENDS,
            },
        );
        pm_r.tick_egress.clear();
        pm_r.nat_retired_resends_due(1_000);
        assert!(
            pm_r.tick_egress.is_empty(),
            "retired entry at RETIRED_RESENDS must not resend"
        );

        // 7. nat.rs:887 (`&&` -> `||` in nat_relay_at_once):
        //    !obs.is_empty() && ours_dependent && nat_unreachable == false (signed = None) -> false.
        pm_r.nat.prober.set_result_for_test(crate::nat::NatResult {
            nat_type: crate::nat::NatType::Symmetric,
            mapping: crate::nat::Mapping::AddressAndPortDependent,
            filtering: crate::nat::Filtering::AddressAndPortDependent,
            mapped: Some(ep),
            observations: vec![SocketAddr::new(ip, 50_001)],
            port_delta: None,
            predictable: false,
            provisional: false,
            reason: None,
            at_ms: 0,
        });
        pm_r.nat.peers.insert(
            pr.public,
            super::PeerNat {
                lan: Default::default(),
                seen: Some(ep),
                signed: None, // makes nat_unreachable return false
                obs: vec![SocketAddr::new(ip, 50_002)],
                at_ms: 0,
            },
        );
        assert!(
            !pm_r.nat_relay_at_once(0),
            "nat_relay_at_once must be false when nat_unreachable is false"
        );

        // 8. rekey.rs:601 (`delete !` on `if !via_relay` in rekey_init_core):
        //    direct rekey Init from a new address must call `heard_from` and start a roam challenge.
        let (mut pm_rk, rk_local, rk_peer, _t) = established_relay_pm(100);
        let ep_new: SocketAddr = "198.51.100.71:51820".parse().unwrap();
        pm_rk.peers[0].relay = false;
        pm_rk.peers[0].endpoint = Some(ep);
        let (rk_ek, _) =
            yip_crypto::derive_pq_keypair(&rk_local.private, yip_crypto::PqKemAlgorithm::MlKem768);
        let mut p_rk = vec![crate::handshake::INIT_FORM_PLAIN];
        p_rk.extend_from_slice(&[0xffu8, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1]);
        let (_, rk_init) = HandshakeState::start_initiator_with_kem_and_pq_ek(
            &rk_peer.private,
            &rk_local.public,
            &p_rk,
            yip_crypto::PqKemAlgorithm::MlKem768,
            Some(rk_ek.as_bytes()),
        )
        .unwrap();
        let _ = pm_rk.handle_handshake_init(ep_new, &rk_init, 500);
        assert!(
            pm_rk.peers[0].roam.pending(),
            "direct rekey Init from new address must trigger heard_from roam challenge"
        );

        // 9. relay.rs:902/905 (`>` -> `==` / `<` on `self.num_shards > 1` and `self.crypto_workers > 0`
        //    in finish_relayed_initiator): completing a relayed handshake with num_shards = 2 and
        //    crypto_workers = 2 must set both on the new DataPlane.
        let a = generate_keypair();
        let b = generate_keypair();
        let (mut pm_ini, _) = pm_with_mock_rdv(&a, &[PeerConfig::new(b.public, None)]);
        pm_ini.num_shards = 2;
        pm_ini.shard_id = 0;
        pm_ini.set_crypto_workers(2);
        let (b_ek, _) =
            yip_crypto::derive_pq_keypair(&b.private, yip_crypto::PqKemAlgorithm::MlKem768);
        pm_ini.peers[0].pq_public_key = Some(b_ek.as_bytes().to_vec());
        let dgs = pm_ini.begin_handshake(0, mock_server(), true, 100).unwrap();
        let init_payload = match yip_rendezvous::decode(&dgs[0].bytes).unwrap() {
            yip_rendezvous::Message::RelaySend { payload, .. } => payload,
            other => panic!("expected RelaySend, got {other:?}"),
        };
        let (_est_r, resp_pkt, _, _) =
            HandshakeState::start_responder(&b.private, &init_payload, &[]).unwrap();
        let relay_resp = rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
            src: node_id(&b.public),
            payload: resp_pkt,
        });
        let _ = pm_ini.on_rdv(mock_server(), &relay_resp, 200);
        match &pm_ini.peers[0].state {
            PeerSessionState::Established(epochs) => {
                assert_eq!(
                    epochs.current().shard_info(),
                    (0, 2),
                    "finish_relayed_initiator must apply num_shards > 1"
                );
                assert_eq!(
                    epochs.current().crypto_workers,
                    2,
                    "finish_relayed_initiator must apply crypto_workers > 0"
                );
            }
            _ => panic!("expected Established after relayed resp"),
        }
    }

    #[test]
    fn a_signed_private_endpoint_still_retries_after_a_lost_upgrade_init() {
        let (mut pm, _, peer, tag) = established_relay_pm(60_000);
        pm.set_lan_discovery(false);
        let dst: SocketAddr = "192.168.10.3:443".parse().unwrap();
        let pn = pm.nat.peers.entry(peer.public).or_default();
        pn.signed = Some(vec![dst]);
        pn.at_ms = 10;
        pm.nat.direct_upgrade_pending.insert(peer.public);
        let first = pm.maybe_start_pending_direct_upgrade(0, 10);
        assert!(first.iter().any(|d| d.dst == dst));

        // Drop the first Init. A private address in a signed record gets
        // the same retry as a public one, even with discovery disabled.
        let out = pm.tick(10 + HANDSHAKE_RETRY_MS).unwrap_or_default();
        assert!(out.iter().any(|d| d.dst == dst));
        assert!(pm.peers[0].relay);
        assert_eq!(established_tag(&pm, 0), Some(tag));
    }

    #[test]
    fn predictable_symmetric_relayed_peer_upgrades_to_direct_on_nat_classified() {
        let ep: SocketAddr = "198.51.100.80:51820".parse().unwrap();
        let ip = ep.ip();
        let ca = test_ca();
        let (mut pm, local, peer_kp, _tag) = established_relay_pm(100);
        let own_sign = ed25519_dalek::SigningKey::from_bytes(&[0x61u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        pm.membership = Some(Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            empty_roots(),
            Vec::new(),
        ));
        let (peer_ek, _) =
            yip_crypto::derive_pq_keypair(&peer_kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
        pm.peers[0].pq_public_key = Some(peer_ek.as_bytes().to_vec());
        pm.peers[0].last_lookup_ms = Some(500);
        pm.nat.prober.set_server(Some(mock_server()), 0);
        pm.nat.prober.set_result_for_test(crate::nat::NatResult {
            nat_type: crate::nat::NatType::Symmetric,
            mapping: crate::nat::Mapping::AddressAndPortDependent,
            filtering: crate::nat::Filtering::AddressAndPortDependent,
            mapped: Some(SocketAddr::new(ip, 50_000)),
            observations: vec![
                SocketAddr::new(ip, 50_001),
                SocketAddr::new(ip, 50_002),
                SocketAddr::new(ip, 50_003),
            ],
            port_delta: Some(1),
            predictable: true,
            provisional: false,
            reason: None,
            at_ms: 0,
        });

        // 1. Without a known direct address yet, `on_nat_classified` re-looks up
        //    the relayed peer and queues `direct_upgrade_pending`.
        pm.tick_egress.clear();
        pm.relays.registered(0, 0);
        pm.on_nat_classified(1_000);
        assert_eq!(pm.peers[0].last_lookup_ms, Some(1_000));
        assert!(pm.nat.direct_upgrade_pending.contains(&peer_kp.public));

        // 2. When `PeerCandidate` arrives with the peer's direct address,
        //    `on_rdv` returns `DispatchOut::Udp` directly (NOT stuck in `tick_egress`
        //    which `tick_dispatch` wipes!).
        let cand = peer_info(&ca, &peer_kp, ep, vec![]);
        let init_dgs: Vec<EgressDatagram> = match pm.on_rdv(mock_server(), &cand, 1_050) {
            DispatchOut::Udp(dgs) => dgs.iter().filter(|d| d.dst == ep).cloned().collect(),
            _ => panic!("expected DispatchOut::Udp from on_rdv"),
        };
        assert!(!pm.nat.direct_upgrade_pending.contains(&peer_kp.public));
        assert!(
            !init_dgs.is_empty(),
            "pending direct upgrade must emit Init directly to peer's address from on_rdv"
        );
        let init_pkt = match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => {
                let rk = epochs
                    .rekey
                    .as_ref()
                    .expect("direct upgrade rekey in flight");
                assert!(!rk.via_relay);
                assert_eq!(rk.target, ep);
                rk.init_pkt.clone()
            }
            _ => panic!("expected Established"),
        };

        // 2b. `follow_next_path(0, false, ..)` must NOT clobber direct-upgrade `rk.target`
        //     with the relay server address.
        let cur_tag = match &pm.peers[0].state {
            PeerSessionState::Established(epochs) => epochs.conn_tag(),
            _ => unreachable!(),
        };
        pm.peers[0].next_path = Some(super::super::NextPath {
            conn_tag: cur_tag,
            relay: false,
            addr: ep,
        });
        pm.follow_next_path(0, false, 1_060);
        if let PeerSessionState::Established(epochs) = &pm.peers[0].state {
            assert_eq!(
                epochs.rekey.as_ref().unwrap().target,
                ep,
                "follow_next_path(!direct) must preserve direct-upgrade rk.target"
            );
        }

        // 3. A relayed Resp MUST NOT complete a direct-upgrade rekey.
        let peer_sign = ed25519_dalek::SigningKey::from_bytes(&[0x62u8; 32]);
        let peer_cert = mk_cert(&ca, peer_kp.public, peer_sign.verifying_key().to_bytes());
        let mut peer_cert_bytes = Vec::new();
        peer_cert.encode(&mut peer_cert_bytes);
        let (_est_r, resp_pkt, _, _) =
            HandshakeState::start_responder(&peer_kp.private, &init_pkt, &peer_cert_bytes).unwrap();
        let relayed_resp = rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
            src: node_id(&peer_kp.public),
            payload: resp_pkt.clone(),
        });
        let _ = pm.on_rdv(mock_server(), &relayed_resp, 1_100);
        assert!(
            pm.peers[0].relay,
            "relayed Resp must not complete direct upgrade"
        );

        // 4. The direct Resp from `ep` completes the upgrade and moves the peer
        //    off the relay to `PathKind::Punched`.
        let out = pm.handle_handshake_resp(ep, &resp_pkt, 1_150);
        assert!(!matches!(out, DispatchOut::None));
        assert!(!pm.peers[0].relay, "direct Resp must move peer off relay");
        assert_eq!(pm.peers[0].endpoint, Some(ep));
        assert_eq!(pm.peers[0].path_kind, Some(crate::path::PathKind::Punched));

        // 5. `nat_direct_target` skips unspecified/port-0 signed endpoints, and
        //    `nat_forget_reopen_glare` clears `direct_upgrade_pending`.
        let other_pk = [0x99u8; 32];
        pm.nat.peers.insert(
            other_pk,
            super::PeerNat {
                lan: Default::default(),
                seen: None,
                signed: Some(vec![
                    "0.0.0.0:51820".parse().unwrap(),
                    "198.51.100.81:0".parse().unwrap(),
                    ep,
                ]),
                obs: Vec::new(),
                at_ms: 0,
            },
        );
        assert_eq!(pm.nat_direct_target(&other_pk), Some(ep));
        pm.nat.direct_upgrade_pending.insert(other_pk);
        pm.nat_forget_reopen_glare(&other_pk);
        assert!(!pm.nat.direct_upgrade_pending.contains(&other_pk));
    }

    #[test]
    fn direct_upgrade_guards_cookie_and_rdv_branches() {
        let ep: SocketAddr = "198.51.100.85:51820".parse().unwrap();
        let ep_signed: SocketAddr = "198.51.100.86:51820".parse().unwrap();
        let wrong_src: SocketAddr = "198.51.100.89:51820".parse().unwrap();
        let ip = ep.ip();
        let ca = test_ca();
        let (mut pm, local, peer_kp, _tag) = established_relay_pm(100);
        let own_sign = ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]);
        let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
        pm.membership = Some(Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            own_cert,
            own_sign.to_bytes(),
            empty_roots(),
            Vec::new(),
        ));
        let (peer_ek, _) =
            yip_crypto::derive_pq_keypair(&peer_kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
        pm.peers[0].pq_public_key = Some(peer_ek.as_bytes().to_vec());

        // 1. nat.rs:540 (`nat_clear_direct_upgrade_pending` -> `()`):
        pm.nat.direct_upgrade_pending.insert(peer_kp.public);
        pm.nat_clear_direct_upgrade_pending(&peer_kp.public);
        assert!(
            !pm.nat.direct_upgrade_pending.contains(&peer_kp.public),
            "nat_clear_direct_upgrade_pending must remove pending marker"
        );

        // 2. nat.rs:529 (`||` -> `&&` in maybe_start_pending_direct_upgrade):
        //    When pending is true AND nat_relay_at_once is true, must return empty.
        pm.nat.prober.set_result_for_test(crate::nat::NatResult {
            nat_type: crate::nat::NatType::Symmetric,
            mapping: crate::nat::Mapping::AddressAndPortDependent,
            filtering: crate::nat::Filtering::AddressAndPortDependent,
            mapped: Some("203.0.113.200:51000".parse().unwrap()),
            observations: vec![SocketAddr::new(ip, 51_001)],
            port_delta: None,
            predictable: false,
            provisional: false,
            reason: None,
            at_ms: 0,
        });
        pm.nat.peers.insert(
            peer_kp.public,
            super::PeerNat {
                lan: Default::default(),
                seen: Some(ep),
                signed: Some(vec!["10.0.0.5:51820".parse().unwrap()]),
                obs: vec![SocketAddr::new(ip, 51_002), SocketAddr::new(ip, 51_050)],
                at_ms: 0,
            },
        );
        assert!(pm.nat_relay_at_once(0));
        pm.nat.direct_upgrade_pending.insert(peer_kp.public);
        assert!(
            pm.maybe_start_pending_direct_upgrade(0, 200).is_empty(),
            "maybe_start_pending_direct_upgrade must bail when nat_relay_at_once is true"
        );
        // 2b. nat.rs:656 (`||` -> `&&` on Established || nat_retarget_active):
        //     `pm` is Established (so `nat_retarget_active(0)` is false) and `nat_relay_at_once(0)` is true.
        //     Receiving `nat_on_peer_obs` must return None BEFORE `nat_relay_at_once` flips `path` to Relaying.
        let peer_sign = ed25519_dalek::SigningKey::from_bytes(&[0x72u8; 32]);
        let peer_cert = mk_cert(&ca, peer_kp.public, peer_sign.verifying_key().to_bytes());
        let peer_mem = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            peer_cert,
            peer_sign.to_bytes(),
            empty_roots(),
            Vec::new(),
        );
        let obs_est = peer_mem.sign_nat_obs(
            1,
            &[SocketAddr::new(ip, 51_002), SocketAddr::new(ip, 51_050)],
        );
        pm.peers[0].path.reset(150);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
        assert!(pm
            .nat_on_peer_obs(mock_server(), ep, &obs_est, 205)
            .is_none());
        assert_eq!(
            pm.peers[0].path.stage(),
            PathStage::Punching,
            "Established peer must short-circuit nat_on_peer_obs before nat_relay_at_once flips path to Relaying"
        );
        // Clear symmetric-unpredictable state for subsequent checks.
        pm.nat.peers.clear();
        pm.nat.prober.set_result_for_test(crate::nat::NatResult {
            nat_type: crate::nat::NatType::Symmetric,
            mapping: crate::nat::Mapping::AddressAndPortDependent,
            filtering: crate::nat::Filtering::AddressAndPortDependent,
            mapped: Some("203.0.113.200:51000".parse().unwrap()),
            observations: vec![SocketAddr::new(ip, 51_001), SocketAddr::new(ip, 51_002)],
            port_delta: Some(1),
            predictable: true,
            provisional: false,
            reason: None,
            at_ms: 0,
        });

        // 3. relay.rs:299 (`first && est && relay` -> `||` on first or relay) & 305 (`(Some, Some)`):
        // 3a. `first == false` (answered_by already set to another slot) must NOT fire the branch.
        pm.peers[0].relay_track.answered_by = Some(99);
        pm.nat.direct_upgrade_pending.insert(peer_kp.public);
        let cand_none = rdv_bytes(&yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: ep,
            record: None,
        });
        assert!(matches!(
            pm.on_rdv(mock_server(), &cand_none, 300),
            DispatchOut::None
        ));
        assert!(
            pm.nat.direct_upgrade_pending.contains(&peer_kp.public),
            "second relay answer (first == false) must not trigger direct upgrade"
        );

        // 3b. `relay == false` (direct Established peer) must NOT fire the branch.
        pm.peers[0].relay_track.answered_by = None;
        pm.peers[0].relay = false;
        assert!(matches!(
            pm.on_rdv(mock_server(), &cand_none, 310),
            DispatchOut::None
        ));
        assert!(
            pm.nat.direct_upgrade_pending.contains(&peer_kp.public),
            "direct Established peer (relay == false) must not enter relayed-Established branch"
        );

        // 3c. `relay == true` with `record: Some(signed_rec)` must call `nat_on_peer_record`.
        pm.peers[0].relay = true;
        pm.peers[0].relay_track.answered_by = None;
        pm.nat.direct_upgrade_pending.clear();
        let cand_rec = peer_info(&ca, &peer_kp, ep, vec![ep_signed]);
        let _ = pm.on_rdv(mock_server(), &cand_rec, 320);
        assert_eq!(
            pm.nat
                .peers
                .get(&peer_kp.public)
                .and_then(|p| p.signed.clone()),
            Some(vec![ep_signed]),
            "relayed Established PeerInfo with verified record must record signed endpoints"
        );

        // 4. rekey.rs:258 & 266 (`start_direct_upgrade_rekey` guards):
        // 4a. Non-zero shard (num_shards = 2, shard_id = 1) -> empty.
        pm.num_shards = 2;
        pm.shard_id = 1;
        assert!(pm
            .start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 400)
            .is_empty());

        // 4b. relay_only = true on shard 0 -> empty.
        pm.shard_id = 0;
        pm.relay_only = true;
        assert!(pm
            .start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 410)
            .is_empty());
        pm.relay_only = false;

        // 4c. relay = false -> empty.
        pm.peers[0].relay = false;
        assert!(pm
            .start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 420)
            .is_empty());
        pm.peers[0].relay = true;

        // 4d. Happy path with num_shards = 2, shard_id = 0 -> non-empty (kills `&& -> ||` & `!= -> ==`).
        let dgs = pm.start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 430);
        assert!(
            !dgs.is_empty(),
            "shard 0 with num_shards = 2 must start direct upgrade rekey"
        );

        // 4d2. `num_shards = 1, shard_id = 1` -> non-empty (kills `> -> >=` on `num_shards > 1`).
        if let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state {
            epochs.rekey = None;
        }
        pm.num_shards = 1;
        pm.shard_id = 1;
        let dgs2 = pm.start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 435);
        assert!(
            !dgs2.is_empty(),
            "num_shards = 1 must not trigger multi-shard guard even if shard_id != 0"
        );
        pm.num_shards = 2;
        pm.shard_id = 0;

        // 4e. Already has rekey in flight (`has_rekey == true`) -> empty.
        assert!(
            pm.start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 440)
                .is_empty(),
            "start_direct_upgrade_rekey must bail when rekey is already in flight"
        );

        // 5. handshake.rs:504 (`!rk.via_relay && rk.target == src` -> `||`):
        //    A valid CookieReply from `wrong_src != ep` while `!rk.via_relay` must be ignored.
        let init_pkt = match &pm.peers[0].state {
            PeerSessionState::Established(e) => e.rekey.as_ref().unwrap().init_pkt.clone(),
            _ => unreachable!(),
        };
        let eph = super::super::handshake::in_flight_ephemeral(&init_pkt).unwrap();
        let cookie = [0x42u8; 24];
        let tag = yip_crypto::cookie::reply_tag(&peer_kp.public, &eph, &cookie);
        let reply = yip_wire::cookie::CookieReply { cookie, tag };
        let reply_buf = reply.encode();
        assert!(
            matches!(
                pm.handle_handshake_cookie(wrong_src, &reply_buf, 450),
                DispatchOut::None
            ),
            "CookieReply from wrong_src must be ignored even when !rk.via_relay"
        );

        // 4f. Idle peer (`!Established`, `has_rekey == false`) -> empty.
        pm.peers[0].state = PeerSessionState::Idle;
        assert!(
            pm.start_direct_upgrade_rekey(0, ep, RekeyRetry::Normal, 460)
                .is_empty(),
            "start_direct_upgrade_rekey must bail when peer is Idle"
        );
    }
}
