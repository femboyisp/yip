//! NAT classification and symmetric-NAT port prediction in the peer manager
//! (#568). The classifier itself is [`crate::nat::NatProber`]; this drives
//! it against the primary UDP relay, publishes what it found, and acts on
//! what peers publish:
//!
//! - **Behind a symmetric NAT** a node puts the public addresses of its
//!   probe run's new mappings in its signed *registration* record (after
//!   [`crate::nat::OBSERVATION_MARKER`]), registers again at once, and looks its
//!   punching peers up again so the relay sends them a punch hint.
//! - **Behind a cone NAT**, a node whose peer's verified registration record
//!   carries such observations, with one port step, on the IP the relay
//!   sees the peer at, opens its own NAT toward [`crate::nat::PREDICT_PORTS`]
//!   of the peer's predicted ports ([`Prediction::targets_after`]): one
//!   small junk datagram each, at most one every
//!   [`crate::nat::PREDICT_INTERVAL_MS`] for all peers together, once per
//!   punch round per peer, inside the punch window. The symmetric side
//!   keeps sending its handshake to the cone side's stable address; the
//!   datagram that matches its mapping lets that handshake in. Without
//!   membership there is no signed record, so nothing is predicted.
//! - **Both behind symmetric NATs** no punch toward a mapping gets
//!   through: unless the peer signed an endpoint of its own, the peer goes
//!   to the relay at once instead of after the punch window.
//!
//! The prediction datagrams go to one IP address only, the peer's, which
//! it signed and the relay confirms; they are 17 to 48 bytes, 16 per round
//! at 20 per second. That is a short burst toward consecutive ports, not a
//! scan: nothing is sent to an address no authenticated peer announced.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use yip_io::poll::EgressDatagram;
use yip_membership::Record;
use yip_rendezvous::{encode, Message};

use super::{PeerManager, PeerSessionState};
use crate::nat::{
    split_observations, Filtering, NatProber, Prediction, PREDICT_INTERVAL_MS, PREDICT_PORTS,
};
use crate::path::{PathKind, PathStage, PUNCH_MS};

/// Largest number of prediction datagrams waiting to go.
const MAX_SPRAY_QUEUE: usize = 4 * PREDICT_PORTS;
/// Most lookups a peer's punch hints cause per punch window.
const HINT_LOOKUPS_PER_ROUND: u32 = 3;
/// Most peers waiting for a hint lookup.
const MAX_HINT_PENDING: usize = 256;

/// The peer manager's NAT state.
pub(super) struct NatState {
    pub(super) prober: NatProber,
    /// `nat_port_prediction`: open our NAT toward a peer's predicted ports.
    pub(super) prediction: bool,
    /// The relay's other addresses, which probe answers come from; worker
    /// shards forward datagrams from them to shard 0.
    pub(super) probe_addrs: Vec<SocketAddr>,
    /// Observations in the registration record.
    published: Vec<SocketAddr>,
    /// Prediction datagrams waiting to go, oldest first.
    spray: VecDeque<SocketAddr>,
    next_spray_ms: u64,
    /// When each peer's last prediction round started.
    sprayed: HashMap<[u8; 32], u64>,
    /// Peers whose relay hinted us to punch: their record is fetched again
    /// (a lookup, at the usual one-per-second pace).
    hint_pending: Vec<[u8; 32]>,
    /// Per peer: when its hint lookups' window started, and how many.
    hint_lookups: HashMap<[u8; 32], (u64, u32)>,
    /// Logged once: a peer behind a symmetric NAT like ours.
    both_symmetric_logged: bool,
}

impl Default for NatState {
    fn default() -> Self {
        Self {
            prober: NatProber::new(),
            prediction: true,
            probe_addrs: Vec::new(),
            published: Vec::new(),
            spray: VecDeque::new(),
            next_spray_ms: 0,
            sprayed: HashMap::new(),
            hint_pending: Vec::new(),
            hint_lookups: HashMap::new(),
            both_symmetric_logged: false,
        }
    }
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
        } else if p.relay || matches!(p.path_kind, Some(PathKind::Relayed)) {
            "relay"
        } else if matches!(p.path_kind, Some(PathKind::Punched)) {
            "punched"
        } else {
            "direct"
        }
    }

    /// Register with relay slot `i` now: in mesh mode (membership
    /// configured) a fresh signed record at the next `reg_seq`, so the relay
    /// can verify it instead of trusting an unauthenticated counter (#37
    /// Task 5); our endpoints, then our NAT observations while behind a
    /// symmetric NAT (#568). Without membership the legacy `Register`.
    pub(super) fn register_with(&mut self, i: usize, now_ms: u64) {
        let wall_ms = super::now_wall_clock_ms();
        self.reg_seq = self.reg_seq.max(wall_ms).saturating_add(1);
        let seq = self.reg_seq;
        let signed: Option<Record> = self
            .membership
            .as_ref()
            .map(|m| m.sign_registration_with(seq, &self.nat.published));
        let node = self.local_node_id;
        if let Some(dg) = self.relays.get(i).and_then(|r| r.register(node, signed)) {
            self.tick_egress.push(dg);
        }
        self.relays.registered(i, now_ms);
    }

    /// A datagram from one of the relay's other addresses: a probe answer,
    /// or nothing.
    pub(super) fn on_nat_datagram(&mut self, src: SocketAddr, body: &[u8]) {
        if let Some(m @ Message::Reflected { .. }) = yip_rendezvous::decode(body) {
            self.nat.prober.on_reflected(src, &m);
        }
    }

    /// Run the classifier and send what it sends; act on a finished run;
    /// send due prediction datagrams. Shard 0 only.
    pub(super) fn tick_nat(&mut self, now_ms: u64) {
        // Only the shard with the relay clients (shard 0) probes: worker
        // shards hold the relay addresses only to forward to it.
        if self.relays.is_empty() || self.shard_id != 0 {
            return;
        }
        let server = if self.relay_only {
            None
        } else {
            self.rdv_server_addrs.first().copied()
        };
        self.nat.prober.set_server(server, now_ms);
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
            if self.lookups_in_window + 3 <= super::SERVER_SEND_BUDGET_PER_SEC {
                self.nat.prober.poll(now_ms, &is_local, &mut out);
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
                self.nat.probe_addrs.clone_from(&addrs);
                if self.num_shards > 1 && self.shard_id == 0 {
                    self.shard_msgs
                        .push(crate::sharding::ShardMsg::NatProbeAddrs(addrs));
                }
            }
            if self.nat.prober.take_finished() {
                self.on_nat_classified(now_ms);
            }
        }
        self.hint_lookups_due(now_ms);
        self.drain_spray(now_ms);
    }

    fn on_nat_classified(&mut self, now_ms: u64) {
        let Some(r) = self.nat.prober.result().cloned() else {
            return;
        };
        eprintln!(
            "yipd: NAT: {} (mapping {}, filtering {}){}{}",
            r.nat_type.as_str(),
            r.mapping.as_str(),
            r.filtering.as_str(),
            r.mapped
                .map(|m| format!(", public {m}"))
                .unwrap_or_default(),
            match (r.port_delta, r.predictable) {
                (Some(d), true) => format!(", ports step {d}: predictable"),
                (Some(d), false) => format!(", ports step {d}: not predictable"),
                _ => String::new(),
            }
        );
        let published = if self.membership.is_some() && r.mapping.is_dependent() {
            r.observations.clone()
        } else {
            Vec::new()
        };
        if published == self.nat.published {
            return;
        }
        self.nat.published = published;
        // Peers must see the new record before their punch window closes:
        // register again now, then (behind it on the same socket) look the
        // punching peers up so the relay hints them to fetch it.
        for i in 0..self.relays.len() {
            self.register_with(i, now_ms);
        }
        if self.nat.published.is_empty() {
            return;
        }
        for idx in 0..self.peers.len() {
            if matches!(self.peers[idx].state, PeerSessionState::Established(_))
                || self.peers[idx].path.stage() != PathStage::Punching
            {
                continue;
            }
            self.peers[idx].path.extend_punch(now_ms);
            self.peers[idx].last_lookup_ms = None;
            if let Some(dgs) = self.maybe_lookup(idx, now_ms) {
                self.tick_egress.extend(dgs);
            }
        }
    }

    /// A relay told us to punch toward `idx`, which it does when the peer
    /// looks us up: after a NAT classification, to have us fetch its new
    /// signed registration record, whose observations the hint cannot be
    /// trusted to carry. A peer with a candidate is not looked up again
    /// otherwise, so [`Self::hint_lookups_due`] does it.
    pub(super) fn nat_on_punch_hint(&mut self, idx: usize) {
        if self.membership.is_none() {
            return;
        }
        let pk = self.peers[idx].pubkey;
        if !self.nat.hint_pending.contains(&pk) && self.nat.hint_pending.len() < MAX_HINT_PENDING {
            self.nat.hint_pending.push(pk);
        }
    }

    /// Look up the peers that hinted us while punching, each when its lookup
    /// is due, at most [`HINT_LOOKUPS_PER_ROUND`] per punch window.
    fn hint_lookups_due(&mut self, now_ms: u64) {
        if self.nat.hint_pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.nat.hint_pending);
        for pk in pending {
            let Some(idx) = self.index_of_pubkey(&pk) else {
                continue;
            };
            if matches!(self.peers[idx].state, PeerSessionState::Established(_))
                || self.peers[idx].path.stage() != PathStage::Punching
            {
                continue;
            }
            let round = self.nat.hint_lookups.entry(pk).or_insert((now_ms, 0));
            if now_ms.saturating_sub(round.0) >= PUNCH_MS {
                *round = (now_ms, 0);
            }
            if round.1 >= HINT_LOOKUPS_PER_ROUND {
                continue;
            }
            match self.maybe_lookup(idx, now_ms) {
                Some(dgs) => {
                    self.tick_egress.extend(dgs);
                    if let Some(r) = self.nat.hint_lookups.get_mut(&pk) {
                        r.1 += 1;
                    }
                }
                // Not due yet, or paced: next tick.
                None => self.nat.hint_pending.push(pk),
            }
        }
        self.nat
            .hint_lookups
            .retain(|_, r| now_ms.saturating_sub(r.0) < 2 * PUNCH_MS);
    }

    /// Peer `idx`'s verified registration `record` arrived with the relay's
    /// view of it, `seen` (#568). Picks the traversal: both ends symmetric,
    /// the relay now; the peer symmetric and predictable and ours a cone that
    /// filters by port, open our NAT toward its next ports.
    pub(super) fn nat_on_peer_record(
        &mut self,
        idx: usize,
        seen: SocketAddr,
        record: &Record,
        now_ms: u64,
    ) {
        let Some(observations) = split_observations(&record.endpoints).1 else {
            return;
        };
        if matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
            return;
        }
        let ours = self.nat.prober.result();
        if ours.is_some_and(|r| r.mapping.is_dependent()) {
            // Both behind symmetric NATs: no punch toward a mapping gets
            // through. Unless the peer can be reached some other way: an
            // endpoint it signed (a LAN address, a forwarded port), one we
            // were given, or our NAT letting anything in.
            let dialable = real_endpoints(&record.endpoints)
                .iter()
                .any(|e| !e.ip().is_unspecified() && e.port() != 0);
            let reachable = dialable
                || self.peers[idx].configured_endpoint
                || self.peers[idx].endpoint.is_some()
                || ours.is_some_and(|r| r.filtering == Filtering::EndpointIndependent);
            if !reachable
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
        if ours.is_some_and(|r| {
            matches!(
                r.filtering,
                Filtering::EndpointIndependent | Filtering::AddressDependent
            )
        }) {
            return;
        }
        let Some(pred) = Prediction::from_observations(observations, seen.ip()) else {
            return;
        };
        let pk = self.peers[idx].pubkey;
        if self
            .nat
            .sprayed
            .get(&pk)
            .is_some_and(|t| now_ms.saturating_sub(*t) < PUNCH_MS)
        {
            return;
        }
        let targets = pred.targets_after(seen.port(), PREDICT_PORTS);
        if targets.is_empty() || self.nat.spray.len() + targets.len() > MAX_SPRAY_QUEUE {
            return;
        }
        self.nat.sprayed.insert(pk, now_ms);
        self.nat
            .sprayed
            .retain(|_, t| now_ms.saturating_sub(*t) < 2 * PUNCH_MS);
        self.nat.spray.extend(targets);
        self.peers[idx].path.extend_punch(now_ms);
        eprintln!(
            "yipd: NAT: peer behind a symmetric NAT (ports step {}): opening ours toward \
             {} of its predicted ports",
            pred.delta,
            self.nat.spray.len()
        );
    }

    /// Send the next prediction datagram if one is due: `[JUNK_TYPE]` and
    /// 16 to 47 random bytes (obfuscated like any junk when `obf_psk` is
    /// set), which the peer drops if it ever arrives.
    fn drain_spray(&mut self, now_ms: u64) {
        if self.nat.spray.is_empty() || now_ms < self.nat.next_spray_ms {
            return;
        }
        let Some(dst) = self.nat.spray.pop_front() else {
            return;
        };
        self.nat.next_spray_ms = now_ms.saturating_add(PREDICT_INTERVAL_MS);
        let mut rnd = [0u8; 48];
        if getrandom::fill(&mut rnd).is_err() {
            return;
        }
        let len = 16 + usize::from(rnd[0] % 32);
        let mut bytes = Vec::with_capacity(1 + len);
        bytes.push(yip_obf::JUNK_TYPE);
        bytes.extend_from_slice(&rnd[1..=len]);
        self.tick_egress.push(EgressDatagram {
            fate: 0,
            dst,
            bytes,
            df_clear: true,
        });
    }

    /// The prediction datagrams still waiting (tests).
    #[cfg(test)]
    pub(super) fn nat_spray_queue(&self) -> Vec<SocketAddr> {
        self.nat.spray.iter().copied().collect()
    }
}

/// A record's real endpoints: those before the NAT observations, if any.
pub(super) fn real_endpoints(endpoints: &[SocketAddr]) -> &[SocketAddr] {
    split_observations(endpoints).0
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::*;
    use crate::handshake::PacketType;
    use crate::nat::{OBSERVATION_MARKER, PREDICT_INTERVAL_MS, PREDICT_PORTS};
    use yip_crypto::generate_keypair;
    use yip_membership::node_id;
    use yip_rendezvous::{decode, Message, CHANGE_PORT};

    /// The relay's other port, as `--nat-alt-port` gives it.
    const ALT_PORT: u16 = 51822;
    /// Where the simulated NAT maps this node.
    const PUBLIC_IP: [u8; 4] = [203, 0, 113, 200];

    fn alt_server() -> SocketAddr {
        SocketAddr::new(mock_server().ip(), ALT_PORT)
    }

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

    /// Answer every NAT probe in `out` as a relay with another port would,
    /// behind a NAT that maps this node to `port_for(probe destination)` and,
    /// when `port_filtering`, drops answers from a port it did not send to.
    fn answer_probes(
        pm: &mut PeerManager,
        out: &[EgressDatagram],
        port_for: &dyn Fn(SocketAddr) -> u16,
        port_filtering: bool,
        now_ms: u64,
    ) {
        for d in out {
            let Some(Message::Reflect { txid, change }) = decode(&d.bytes) else {
                continue;
            };
            let applied = change & CHANGE_PORT;
            let from = if applied != 0 {
                if port_filtering {
                    continue;
                }
                if d.dst == mock_server() {
                    alt_server()
                } else {
                    mock_server()
                }
            } else {
                d.dst
            };
            let reply = Message::Reflected {
                txid,
                applied,
                observed: SocketAddr::from((PUBLIC_IP, port_for(d.dst))),
                other_port: Some(ALT_PORT),
                other_ip: None,
            };
            let _ = pm.on_udp(from, &rdv_bytes(&reply), now_ms);
        }
    }

    /// Tick `pm` until its NAT classification is done, answering its probes.
    fn classify(
        pm: &mut PeerManager,
        port_for: &dyn Fn(SocketAddr) -> u16,
        port_filtering: bool,
    ) -> u64 {
        for now in (0..20_000).step_by(50) {
            let out = pm.tick(now).map(<[_]>::to_vec).unwrap_or_default();
            answer_probes(pm, &out, port_for, port_filtering, now);
            if pm.nat_status().state == "done" {
                return now;
            }
        }
        panic!(
            "the NAT classification never finished: {:?}",
            pm.nat_status()
        );
    }

    /// A symmetric NAT: a new port toward every server address.
    fn symmetric(dst: SocketAddr) -> u16 {
        if dst == mock_server() {
            20_000
        } else {
            20_001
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
        assert!(st
            .probes
            .iter()
            .any(|p| p.test == "change_port" && !p.answered));
        assert!(st.probes.iter().any(|p| p.test == "control" && p.answered));
        assert!(st.prediction_enabled);
        assert!(!st.probes.is_empty());
    }

    #[test]
    fn a_symmetric_node_publishes_its_mappings_in_its_signed_registration() {
        let ca = test_ca();
        let local = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, sent) = pm_with_mock_rdv_and_membership(&local, &[], membership);
        classify(&mut pm, &symmetric, true);
        let st = pm.nat_status();
        assert_eq!(st.nat_type, "symmetric", "{st:?}");
        let last = sent
            .borrow()
            .iter()
            .rev()
            .find_map(|m| match m {
                Message::RegisterSigned { record } => Some(record.endpoints.clone()),
                _ => None,
            })
            .expect("a registration after the classification");
        let (real, observed) = crate::nat::split_observations(&last);
        assert!(!real.contains(&OBSERVATION_MARKER));
        let observed = observed.expect("the observations follow the marker");
        assert_eq!(observed, [SocketAddr::from((PUBLIC_IP, 20_001))]);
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

    /// A peer behind a sequential symmetric NAT: the relay saw it at :30000
    /// (its first flow), its mapping probes got :30002..=:30004, and its
    /// record signs `listen` too.
    fn symmetric_peer_endpoints() -> (SocketAddr, SocketAddr, Vec<SocketAddr>) {
        let listen: SocketAddr = "10.9.0.2:51820".parse().unwrap();
        let seen: SocketAddr = "198.51.100.40:30000".parse().unwrap();
        let mut eps = vec![listen, OBSERVATION_MARKER];
        eps.extend((30_002..=30_004).map(|p| SocketAddr::new(seen.ip(), p)));
        (listen, seen, eps)
    }

    #[test]
    fn a_cone_node_opens_its_nat_toward_a_symmetric_peers_next_ports() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _sent) =
            pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let (listen, seen, eps) = symmetric_peer_endpoints();
        let _ = pm.on_udp(mock_server(), &peer_info(&ca, &peer_kp, seen, eps), 0);

        assert_eq!(
            pm.peers[0].path.candidate(),
            Some(listen),
            "the observations are not dialled as endpoints"
        );
        // First the port between the relay's mapping and the probes' (the
        // peer's flow toward us, opened before its probes), then the next.
        let want: Vec<SocketAddr> = std::iter::once(30_001)
            .chain(30_005..30_005 + PREDICT_PORTS as u16 - 1)
            .map(|p| SocketAddr::new(seen.ip(), p))
            .collect();
        assert_eq!(pm.nat_spray_queue(), want);

        // One datagram per PREDICT_INTERVAL_MS, in port order, each a small
        // junk datagram the peer drops.
        let mut sprayed = Vec::new();
        let mut now = 1;
        while now < 2_000 {
            let out = pm.tick(now).map(<[_]>::to_vec).unwrap_or_default();
            let here: Vec<_> = out.iter().filter(|d| d.dst.ip() == seen.ip()).collect();
            assert!(here.len() <= 1, "at most one prediction datagram per tick");
            for d in here {
                assert_eq!(d.bytes[0], yip_obf::JUNK_TYPE);
                assert!((17..=48).contains(&d.bytes.len()));
                sprayed.push((now, d.dst));
            }
            now += 10;
        }
        assert_eq!(sprayed.iter().map(|s| s.1).collect::<Vec<_>>(), want);
        for w in sprayed.windows(2) {
            assert!(w[1].0 - w[0].0 >= PREDICT_INTERVAL_MS, "{sprayed:?}");
        }

        // A second answer within the punch window sends nothing more.
        let (_, seen2, eps2) = symmetric_peer_endpoints();
        let _ = pm.on_udp(mock_server(), &peer_info(&ca, &peer_kp, seen2, eps2), now);
        assert!(pm.nat_spray_queue().is_empty());
    }

    #[test]
    fn no_prediction_without_the_setting_or_on_an_unconfirmed_ip() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let (_, seen, eps) = symmetric_peer_endpoints();

        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        pm.set_nat_port_prediction(false);
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, eps.clone()),
            0,
        );
        assert!(pm.nat_spray_queue().is_empty());
        assert!(!pm.nat_status().prediction_enabled);

        // The relay sees the peer on another IP than it signed: no spray.
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, _) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let elsewhere: SocketAddr = "198.51.100.41:30000".parse().unwrap();
        let _ = pm.on_udp(mock_server(), &peer_info(&ca, &peer_kp, elsewhere, eps), 0);
        assert!(pm.nat_spray_queue().is_empty());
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

        // The peer signs no endpoint of its own: nothing but the relay
        // reaches it.
        let (_, seen, eps) = symmetric_peer_endpoints();
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, eps[1..].to_vec()),
            now,
        );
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
        let (listen, seen, eps) = symmetric_peer_endpoints();
        let _ = pm.on_udp(mock_server(), &peer_info(&ca, &peer_kp, seen, eps), now);
        assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
        assert_eq!(pm.peers[0].path.candidate(), Some(listen));
    }

    /// The peer classified its NAT after we first fetched its record: its
    /// look-up of us makes the relay hint us, and we fetch the record again.
    #[test]
    fn a_punch_hint_fetches_the_peers_new_record() {
        let ca = test_ca();
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let membership = membership_trusting_ca_via_roots(&ca, local.public);
        let (mut pm, sent) = pm_with_mock_rdv_and_membership(&local, &[peer(&peer_kp)], membership);
        let (listen, seen, eps) = symmetric_peer_endpoints();
        let node = node_id(&peer_kp.public);
        let hint = rdv_bytes(&Message::PunchHint {
            node,
            reflexive: seen,
        });
        let lookups = |sent: &std::cell::RefCell<Vec<Message>>| {
            sent.borrow()
                .iter()
                .filter(|m| matches!(m, Message::Lookup { node: n } if *n == node))
                .count()
        };

        let _ = pm.on_udp(mock_server(), &hint, 0);
        let _ = pm.on_udp(
            mock_server(),
            &peer_info(&ca, &peer_kp, seen, vec![listen]),
            10,
        );
        let _ = pm.tick(20);
        let before = lookups(&sent);

        // 1.3 s later the peer is classified and looks us up again.
        let _ = pm.on_udp(mock_server(), &hint, 1_300);
        for now in (1_300..2_500).step_by(50) {
            let _ = pm.tick(now);
        }
        assert_eq!(
            lookups(&sent),
            before + 1,
            "the hint fetches the record once"
        );
        let _ = pm.on_udp(mock_server(), &peer_info(&ca, &peer_kp, seen, eps), 2_500);
        assert_eq!(pm.nat_spray_queue().len(), PREDICT_PORTS);
    }

    #[test]
    fn the_path_is_called_relay_never_derp() {
        let (pm, _, _, _) = established_relay_pm(u64::MAX);
        let routes = pm.routes();
        assert!(!routes.is_empty());
        for r in &routes {
            assert_eq!(r.next_hop, "relay");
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

    /// The smaller key, punching toward where the relay saw its peer,
    /// receives the peer's Init from another address (the new mapping a
    /// symmetric NAT made toward it): it sends its own Init there instead,
    /// and the two converge on one session.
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

        let hint = |node: &[u8; 32], reflexive| {
            rdv_bytes(&Message::PunchHint {
                node: node_id(node),
                reflexive,
            })
        };
        let s_out = udp_of(&pm_s.on_udp(mock_server(), &hint(&large.public, l_seen), 0));
        assert!(s_out
            .iter()
            .any(|d| d.dst == l_seen && d.bytes[0] == PacketType::HandshakeInit as u8));
        let l_out = udp_of(&pm_l.on_udp(mock_server(), &hint(&small.public, s_addr), 0));
        let l_init = l_out
            .iter()
            .find(|d| d.bytes[0] == PacketType::HandshakeInit as u8)
            .expect("the larger key punches too")
            .bytes
            .clone();

        // Too soon: S's own Init may still be answered where it went.
        assert!(udp_of(&pm_s.on_udp(l_new, &l_init, 10)).is_empty());

        // L's retry reaches S from L's new mapping, not where S punches.
        let out = udp_of(&pm_s.on_udp(l_new, &l_init, 1_000));
        let s_init = out
            .iter()
            .find(|d| d.dst == l_new && d.bytes[0] == PacketType::HandshakeInit as u8)
            .expect("the punch moves to where the peer's Init came from")
            .bytes
            .clone();

        let resp = resp_bytes(&pm_l.on_udp(s_addr, &s_init, 1_010));
        assert_eq!(resp.len(), 1, "the larger key answers the new Init");
        let _ = pm_s.on_udp(l_new, &resp[0], 1_020);
        let tag_s = established_tag(&pm_s, 0).expect("S established");
        let tag_l = established_tag(&pm_l, 0).expect("L established");
        assert_eq!(tag_s, tag_l);
    }
}
