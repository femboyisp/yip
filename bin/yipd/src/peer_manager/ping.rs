//! `yipctl ping` and `yipctl trace` (#558): echo probes over a peer's
//! authenticated session.
//!
//! A probe is an encrypted control frame ([`INNER_TYPE_ECHO_REQUEST`])
//! sealed under the peer's session, so only that peer can open it and only
//! that peer's answer ([`INNER_TYPE_ECHO_REPLY`], carrying the same payload)
//! counts. Control frames go to shard 0, which also holds the control
//! socket, so a ping is started, sent, answered and timed there.
//!
//! The control call does not block the event loop: [`PeerManager::start_ping`]
//! keeps the request's responder, `tick` sends the probes one interval apart
//! and answers once every probe has a reply or has timed out. A trace is
//! a single probe answered as the one hop to the peer, direct or relayed.
use super::gossip::seal_control;
use super::*;
use crate::control::{ControlResponse, ErrorCode};
use crate::control_codec::{ECHO_PAYLOAD_LEN, INNER_TYPE_ECHO_REPLY, INNER_TYPE_ECHO_REQUEST};
use std::sync::mpsc::Sender;

/// Most probes one ping sends.
pub const PING_MAX_COUNT: u32 = 20;
/// Time between two probes of one ping (the minimum probe interval).
pub const PING_INTERVAL_MS: u64 = 200;
/// Longest a probe may wait for its reply.
pub const PING_MAX_TIMEOUT_MS: u64 = 10_000;
/// Pings in progress at once; one more is refused as busy.
pub const MAX_PINGS_IN_FLIGHT: usize = 4;
/// Echo requests one peer gets answered per second; more are dropped.
pub const ECHO_REPLIES_PER_SEC: u32 = 50;
/// How long a trace's probe waits for its reply.
pub const TRACE_TIMEOUT_MS: u64 = 2_000;

/// Shown when no probe was answered.
pub const NO_REPLY_HINT: &str = "no reply: the peer may be down or unreachable, \
or older than 0.3.0 (older peers do not answer echo probes)";

/// `count` and `timeout_ms` as a ping uses them.
pub fn clamp_ping(count: u32, timeout_ms: u64) -> (u32, u64) {
    (
        count.clamp(1, PING_MAX_COUNT),
        timeout_ms.clamp(1, PING_MAX_TIMEOUT_MS),
    )
}

/// The longest a ping of `count` probes, each waiting `timeout_ms`, takes
/// to answer (before the tick that notices it is done).
pub fn ping_budget_ms(count: u32, timeout_ms: u64) -> u64 {
    let (count, timeout) = clamp_ping(count, timeout_ms);
    u64::from(count - 1) * PING_INTERVAL_MS + timeout
}

/// Monotonic microseconds since the first call: the clock pings are timed
/// with ([`PeerManager::ping_clock`]).
pub(crate) fn mono_us() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = *START.get_or_init(std::time::Instant::now);
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn encode_echo(id: u64, seq: u16, nonce: u64) -> [u8; ECHO_PAYLOAD_LEN] {
    let mut b = [0u8; ECHO_PAYLOAD_LEN];
    b[..8].copy_from_slice(&id.to_be_bytes());
    b[8..10].copy_from_slice(&seq.to_be_bytes());
    b[10..].copy_from_slice(&nonce.to_be_bytes());
    b
}

fn decode_echo(payload: &[u8]) -> Option<(u64, u16, u64)> {
    if payload.len() != ECHO_PAYLOAD_LEN {
        return None;
    }
    let id = u64::from_be_bytes(payload[..8].try_into().ok()?);
    let seq = u16::from_be_bytes(payload[8..10].try_into().ok()?);
    let nonce = u64::from_be_bytes(payload[10..].try_into().ok()?);
    Some((id, seq, nonce))
}

/// A random u64 from the OS.
fn random_u64() -> Option<u64> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).ok()?;
    Some(u64::from_be_bytes(b))
}

/// Why a ping or trace was not started.
enum Refusal {
    NotFound,
    /// No session, so nothing was probed: the peer is idle, or its
    /// handshake has not finished.
    NoSession {
        handshaking: bool,
    },
    Busy,
    /// The target names one peer and the name table lists it under
    /// another node (#596): an error, not an unreachable peer.
    Ambiguous(String),
    Other(String),
}

impl Refusal {
    /// The reason, for an error or a trace's hint.
    fn reason(&self, target: &str) -> String {
        match self {
            Refusal::NotFound => format!("peer '{target}' not found in mesh routing table"),
            Refusal::NoSession { handshaking: true } => {
                format!("no session with peer '{target}' yet (handshake in progress): not probed")
            }
            Refusal::NoSession { handshaking: false } => {
                format!("no session with peer '{target}': not probed")
            }
            Refusal::Busy => format!(
                "{MAX_PINGS_IN_FLIGHT} pings or traces are already in progress; try again shortly"
            ),
            Refusal::Ambiguous(e) | Refusal::Other(e) => e.clone(),
        }
    }
}

/// The hop a trace reports, less its RTT.
struct TraceHop {
    node_id: String,
    endpoint: Option<String>,
    is_direct: bool,
    transport: String,
}

/// One ping (or trace) in progress.
pub(super) struct PingRun {
    /// The peer pinged; a reply counts only if it opens under its session.
    peer_pk: [u8; 32],
    /// The target as the caller named it.
    target: String,
    endpoint: Option<String>,
    /// Random id carried by every probe of this ping.
    id: u64,
    /// The random value each probe sent carried, by sequence number: a
    /// reply counts only with it.
    nonces: Vec<u64>,
    count: u32,
    timeout_us: u64,
    /// When each probe sent went out (`ping_clock`), by sequence number.
    sent_at: Vec<u64>,
    /// Each sent probe's round trip, `None` until answered in time.
    rtt_us: Vec<Option<u64>>,
    /// When the next probe is due.
    next_send_us: u64,
    /// No more probes go out, and why (the session closed, the peer was
    /// removed, no way to send to it).
    stopped: Option<&'static str>,
    /// The path each probe sent went out on ([`PeerManager::rtt_path_key`]):
    /// a reply, or a loss of every probe, says nothing about another path.
    paths: Vec<(bool, Option<SocketAddr>)>,
    /// Answer as a trace with this hop, not as a ping.
    trace: Option<TraceHop>,
    responder: Sender<ControlResponse>,
    /// The asking client, when known: once it has disconnected the run is
    /// dropped and its slot freed.
    client: Option<std::sync::Weak<()>>,
    /// Whether that client is gone; set by `watch_client`.
    watched: bool,
}

impl PingRun {
    fn done(&self, now_us: u64) -> bool {
        let all_sent = self.stopped.is_some() || self.sent_at.len() >= self.count as usize;
        all_sent
            && self
                .sent_at
                .iter()
                .zip(&self.rtt_us)
                .all(|(&sent, rtt)| rtt.is_some() || now_us.saturating_sub(sent) >= self.timeout_us)
    }

    fn response(&self) -> ControlResponse {
        let to_ms = |us: u64| us as f64 / 1000.0;
        let replies: Vec<Option<f64>> = self.rtt_us.iter().map(|r| r.map(to_ms)).collect();
        if let Some(hop) = &self.trace {
            let rtt = replies.first().copied().flatten();
            let hint = match (self.sent_at.is_empty(), rtt) {
                (true, _) => Some(format!(
                    "no probe sent: {}",
                    self.stopped.unwrap_or("no way to the peer")
                )),
                (false, None) => Some(NO_REPLY_HINT.to_string()),
                (false, Some(_)) => None,
            };
            return ControlResponse::TracePath {
                ok: true,
                target: self.target.clone(),
                reachable: rtt.is_some(),
                hops: vec![crate::control::HopTrace {
                    hop_index: 1,
                    node_id: hop.node_id.clone(),
                    endpoint: hop.endpoint.clone(),
                    rtt_ms: rtt,
                    is_direct: hop.is_direct,
                    transport: hop.transport.clone(),
                }],
                total_rtt_ms: rtt,
                hint,
            };
        }
        let samples: Vec<f64> = replies.iter().flatten().copied().collect();
        let sent = u32::try_from(self.sent_at.len()).unwrap_or(u32::MAX);
        let received = u32::try_from(samples.len()).unwrap_or(u32::MAX);
        let packet_loss_pct =
            (sent > 0).then(|| f64::from(sent - received) / f64::from(sent) * 100.0);
        let (min_rtt_ms, avg_rtt_ms, max_rtt_ms, stddev_rtt_ms) = if samples.is_empty() {
            (None, None, None, None)
        } else {
            let n = samples.len() as f64;
            let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
            let max = samples.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let avg = samples.iter().sum::<f64>() / n;
            let var = samples.iter().map(|s| (s - avg).powi(2)).sum::<f64>() / n;
            (Some(min), Some(avg), Some(max), Some(var.sqrt()))
        };
        let count = self.count;
        let hint = match (self.stopped, sent, received) {
            (Some(why), 0, _) => Some(format!("no probe sent: {why}")),
            (None, 0, _) => Some("no probe sent".to_string()),
            (Some(why), _, 0) => Some(format!(
                "{NO_REPLY_HINT}; then {why} after {sent} of {count} probes"
            )),
            (None, _, 0) => Some(NO_REPLY_HINT.to_string()),
            (Some(why), _, _) => Some(format!("{why} after {sent} of {count} probes")),
            (None, _, _) => None,
        };
        ControlResponse::PingPeer {
            ok: true,
            target: self.target.clone(),
            endpoint: self.endpoint.clone(),
            sent,
            received,
            packet_loss_pct,
            min_rtt_ms,
            avg_rtt_ms,
            max_rtt_ms,
            stddev_rtt_ms,
            samples,
            replies,
            hint,
        }
    }
}

impl PeerManager {
    /// Start pinging `target` with `count` probes, each waiting up to
    /// `timeout_ms` for its reply; `responder` gets the result from a
    /// later `tick`, or an error now (unknown peer, no session, busy).
    pub fn start_ping(
        &mut self,
        target: &str,
        count: u32,
        timeout_ms: u64,
        responder: Sender<ControlResponse>,
    ) {
        match self.new_ping(target, count, timeout_ms, false, &responder) {
            Ok(run) => self.pings.push(run),
            Err(Refusal::Busy) => Self::refuse_busy(&responder, target),
            Err(refusal) => {
                let _ = responder.send(ControlResponse::err(refusal.reason(target)));
            }
        }
    }

    /// Trace the path to `target`: one probe over its session, answered as
    /// the hop to the peer (direct, or through its relay) with the RTT it
    /// measured. Not reachable, with no hops and a hint saying nothing was
    /// probed, when there is no session.
    pub fn start_trace(&mut self, target: &str, responder: Sender<ControlResponse>) {
        match self.new_ping(target, 1, TRACE_TIMEOUT_MS, true, &responder) {
            Ok(run) => self.pings.push(run),
            Err(Refusal::Busy) => Self::refuse_busy(&responder, target),
            Err(Refusal::Ambiguous(e)) => {
                let _ = responder.send(ControlResponse::err(e));
            }
            Err(refusal) => {
                let _ = responder.send(ControlResponse::TracePath {
                    ok: true,
                    target: target.to_string(),
                    reachable: false,
                    hops: Vec::new(),
                    total_rtt_ms: None,
                    hint: Some(refusal.reason(target)),
                });
            }
        }
    }

    fn refuse_busy(responder: &Sender<ControlResponse>, target: &str) {
        let _ = responder.send(ControlResponse::err_with(
            ErrorCode::Busy,
            Refusal::Busy.reason(target),
        ));
    }

    fn new_ping(
        &self,
        target: &str,
        count: u32,
        timeout_ms: u64,
        trace: bool,
        responder: &Sender<ControlResponse>,
    ) -> Result<PingRun, Refusal> {
        if self.shard_id != 0 {
            return Err(Refusal::Other("pings are sent by shard 0".into()));
        }
        let idx = self
            .peer_index_for_command(target)
            .map_err(Refusal::Ambiguous)?
            .ok_or(Refusal::NotFound)?;
        let peer = &self.peers[idx];
        match peer.state {
            PeerSessionState::Established(_) => {}
            PeerSessionState::Handshaking(_) => {
                return Err(Refusal::NoSession { handshaking: true })
            }
            PeerSessionState::Idle => return Err(Refusal::NoSession { handshaking: false }),
        }
        if self.pings.len() >= MAX_PINGS_IN_FLIGHT {
            return Err(Refusal::Busy);
        }
        let (count, timeout_ms) = clamp_ping(count, timeout_ms);
        let id = random_u64().ok_or_else(|| Refusal::Other("OS RNG failed".into()))?;
        // Where the probes go: the peer's endpoint, or the relay.
        let endpoint = if peer.relay {
            self.relay_addr(idx).map(|a| format!("relay {a}"))
        } else {
            peer.endpoint.map(|e| e.to_string())
        };
        let trace = trace.then(|| TraceHop {
            node_id: peer.pubkey[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            endpoint: endpoint.clone(),
            is_direct: !peer.relay,
            transport: self.transport_of(peer),
        });
        Ok(PingRun {
            peer_pk: peer.pubkey,
            target: target.to_string(),
            endpoint,
            id,
            nonces: Vec::new(),
            count,
            timeout_us: timeout_ms.saturating_mul(1000),
            sent_at: Vec::new(),
            rtt_us: Vec::new(),
            next_send_us: 0,
            stopped: None,
            paths: Vec::new(),
            trace,
            responder: responder.clone(),
            client: None,
            watched: false,
        })
    }

    /// Tie the ping or trace just started, if one was, to the control
    /// client that asked: when it disconnects, the run is dropped.
    pub fn watch_client(&mut self, client: std::sync::Weak<()>) {
        if let Some(run) = self.pings.last_mut().filter(|r| !r.watched) {
            run.client = Some(client);
            run.watched = true;
        }
    }

    /// Send the probes that are due, into `tick_egress`, and answer every
    /// ping that is done. A run whose client has gone is dropped first.
    pub(super) fn tick_pings(&mut self) {
        if self.pings.is_empty() {
            return;
        }
        self.pings
            .retain(|r| r.client.as_ref().is_none_or(|c| c.strong_count() > 0));
        let now = (self.ping_clock)();
        for i in 0..self.pings.len() {
            let run = &self.pings[i];
            if run.stopped.is_some()
                || run.sent_at.len() >= run.count as usize
                || now < run.next_send_us
            {
                continue;
            }
            let Ok(seq) = u16::try_from(run.sent_at.len()) else {
                continue;
            };
            let Some(nonce) = random_u64() else {
                continue;
            };
            let payload = encode_echo(run.id, seq, nonce);
            let pk = run.peer_pk;
            let sent = match self.index_of_pubkey(&pk) {
                None => Err("the peer was removed"),
                Some(idx) if !matches!(self.peers[idx].state, PeerSessionState::Established(_)) => {
                    Err("the session closed")
                }
                Some(idx) => {
                    let path = self.rtt_path_key(idx);
                    match self.seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &payload, None) {
                        Some(d) => {
                            // For this peer: wrapped under its keys, even
                            // with another peer at the same address.
                            let start = self.tick_egress.len();
                            self.tick_egress.push(d);
                            self.claim_tick_egress(start, idx);
                            Ok(path)
                        }
                        None => Err("no way to send to the peer"),
                    }
                }
            };
            let run = &mut self.pings[i];
            match sent {
                Ok(path) => {
                    run.sent_at.push(now);
                    run.nonces.push(nonce);
                    run.paths.push(path);
                    run.rtt_us.push(None);
                    run.next_send_us = now.saturating_add(PING_INTERVAL_MS * 1000);
                }
                Err(why) => run.stopped = Some(why),
            }
        }
        let (finished, running): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pings)
            .into_iter()
            .partition(|run| run.done(now));
        self.pings = running;
        for run in finished {
            // Not one reply: the RTT measured before no longer holds,
            // if every probe went out on the path the peer is on now.
            if !run.sent_at.is_empty() && run.rtt_us.iter().all(Option::is_none) {
                if let Some(idx) = self.index_of_pubkey(&run.peer_pk) {
                    let path = self.rtt_path_key(idx);
                    if run.paths.iter().all(|p| *p == path) {
                        self.record_rtt(idx, None);
                    }
                }
            }
            let _ = run.responder.send(run.response());
        }
    }

    /// Seal `payload` as a control frame of `inner_type` to peer `idx`,
    /// direct or through its relay. `bucket` caps the padding below
    /// [`Self::control_bucket`]. `None` without a session or a way to it.
    fn seal_to_peer(
        &mut self,
        idx: usize,
        inner_type: u8,
        payload: &[u8],
        bucket: Option<usize>,
    ) -> Option<EgressDatagram> {
        let bucket = bucket.map_or(self.control_bucket(), |b| b.min(self.control_bucket()));
        let relay = self.peers[idx].relay;
        let endpoint = self.peers[idx].endpoint;
        let bytes = {
            let est = self.peers[idx].state.as_established_mut()?;
            seal_control(est, inner_type, payload, bucket)?
        };
        if relay {
            let mut d = self.relay_wrap(idx, bytes)?;
            d.df_clear = true;
            Some(d)
        } else {
            Some(EgressDatagram {
                fate: 0,
                dst: endpoint?,
                bytes,
                df_clear: true,
            })
        }
    }

    /// Answer an authenticated echo request from peer `idx` with the same
    /// payload, in a frame no longer than the request's `request_len`.
    /// At most [`ECHO_REPLIES_PER_SEC`] per peer per second.
    ///
    /// With obfuscation, the reply's wrapper padding is drawn here and could
    /// outgrow a short request on the wire. So only a request sealed to a
    /// full control bucket ([`OBF_MTU_BUDGET`], what every obfuscated probe
    /// is padded to) is answered. Its reply is then that long too, which
    /// leaves no room under the padding budget: neither the random pad nor
    /// a DAITA bucket adds a byte, so on a direct path the reply datagram is
    /// never larger than the request's. Through a relay, our `RelaySend`
    /// to the relay carries 16 bytes more relay header than the
    /// `RelayDeliver` we got (33 against 17); the relay strips it again.
    pub(super) fn on_echo_request(
        &mut self,
        idx: usize,
        payload: &[u8],
        request_len: usize,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        if self.shard_id != 0 || decode_echo(payload).is_none() {
            return DispatchOut::None;
        }
        if self.obf_key.is_some() && request_len < OBF_MTU_BUDGET {
            return DispatchOut::None;
        }
        let pk = self.peers[idx].pubkey;
        if self.echo_budget.len() > self.peers.len().saturating_add(64) {
            self.echo_budget
                .retain(|_, (start, _)| now_ms.saturating_sub(*start) < 1000);
        }
        let (start, answered) = self.echo_budget.entry(pk).or_insert((now_ms, 0));
        if now_ms.saturating_sub(*start) >= 1000 {
            *start = now_ms;
            *answered = 0;
        }
        if *answered >= ECHO_REPLIES_PER_SEC {
            return DispatchOut::None;
        }
        *answered += 1;
        let Some(d) = self.seal_to_peer(idx, INNER_TYPE_ECHO_REPLY, payload, Some(request_len))
        else {
            return DispatchOut::None;
        };
        self.egress.clear();
        self.egress_peer = Some(idx);
        self.egress.push(d);
        DispatchOut::Udp(&self.egress)
    }

    /// Record an authenticated echo reply from peer `idx`: it counts for
    /// the ping of that peer with its id, once per probe, and only if it
    /// came within the probe's timeout.
    pub(super) fn on_echo_reply(&mut self, idx: usize, payload: &[u8]) {
        let Some((id, seq, nonce)) = decode_echo(payload) else {
            return;
        };
        let pk = self.peers[idx].pubkey;
        let now = (self.ping_clock)();
        let Some(run) = self
            .pings
            .iter_mut()
            .find(|r| r.id == id && r.peer_pk == pk)
        else {
            return;
        };
        let seq = usize::from(seq);
        if run.nonces.get(seq) != Some(&nonce) {
            return;
        }
        let (Some(&sent), Some(slot)) = (run.sent_at.get(seq), run.rtt_us.get_mut(seq)) else {
            return;
        };
        let rtt = now.saturating_sub(sent);
        if slot.is_none() && rtt <= run.timeout_us {
            *slot = Some(rtt);
            let probe_path = run.paths.get(seq).copied();
            // The peer's RTT as `peers`, `routes` and `topology` show it,
            // if the peer is still on the path the probe took.
            if probe_path == Some(self.rtt_path_key(idx)) {
                self.record_rtt(idx, Some(rtt));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use std::cell::Cell;
    use std::sync::mpsc::{channel, Receiver};

    thread_local! {
        static FAKE_US: Cell<u64> = const { Cell::new(1_000_000) };
    }

    fn fake_clock() -> u64 {
        FAKE_US.with(Cell::get)
    }

    fn advance_ms(ms: u64) {
        FAKE_US.with(|c| c.set(c.get() + ms * 1000));
    }

    /// Every UDP datagram's bytes in `out`.
    fn udp_out(out: &DispatchOut<'_>) -> Vec<Vec<u8>> {
        match out {
            DispatchOut::Udp(e) | DispatchOut::Both(_, e) => {
                e.iter().map(|d| d.bytes.clone()).collect()
            }
            _ => Vec::new(),
        }
    }

    fn hex(pk: &[u8; 32]) -> String {
        pk.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A pair in session (A pings B), both on the fake clock.
    fn pair() -> (PeerManager, PeerManager, SocketAddr, SocketAddr, String) {
        let (mut a, mut b, ep_a, ep_b, _, kp_b) = established_pm_pair(u64::MAX / 4);
        a.ping_clock = fake_clock;
        b.ping_clock = fake_clock;
        (a, b, ep_a, ep_b, hex(&kp_b.public))
    }

    /// The control frames A's tick sends to `to`.
    fn probes(a: &mut PeerManager, to: SocketAddr) -> Vec<Vec<u8>> {
        a.tick(0)
            .unwrap_or(&[])
            .iter()
            .filter(|d| d.dst == to && d.bytes[0] == PacketType::EncryptedControl as u8)
            .map(|d| d.bytes.clone())
            .collect()
    }

    fn answer(b: &mut PeerManager, from: SocketAddr, probe: &[u8]) -> Vec<Vec<u8>> {
        udp_out(&b.on_udp(from, probe, 0))
    }

    fn result(rx: &Receiver<ControlResponse>) -> ControlResponse {
        rx.try_recv().expect("the ping must have answered")
    }

    /// Probes go out one interval apart, not before.
    #[test]
    fn probes_go_out_one_interval_apart() {
        let (mut a, _b, _, ep_b, target) = pair();
        let (tx, _rx) = channel();
        a.start_ping(&target, 3, 1000, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        advance_ms(PING_INTERVAL_MS - 1);
        assert!(probes(&mut a, ep_b).is_empty(), "not before the interval");
        advance_ms(1);
        assert_eq!(probes(&mut a, ep_b).len(), 1, "one interval on");
    }

    /// Each probe and each ping gets its own random number.
    #[test]
    fn probes_carry_fresh_random_numbers() {
        let draws: std::collections::BTreeSet<u64> =
            (0..4).map(|_| random_u64().expect("the OS RNG")).collect();
        assert_eq!(draws.len(), 4);
    }

    #[test]
    fn rtts_come_from_the_round_trips() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 3, 1000, tx);
        for delay_ms in [7, 13, 21] {
            let sent = probes(&mut a, ep_b);
            assert_eq!(sent.len(), 1, "one probe per interval");
            advance_ms(delay_ms);
            let reply = answer(&mut b, ep_a, &sent[0]);
            assert_eq!(reply.len(), 1, "B answers the probe");
            assert!(reply[0].len() <= sent[0].len(), "reply no larger");
            let _ = a.on_udp(ep_b, &reply[0], 0);
            assert!(rx.try_recv().is_err(), "not done before every probe");
            advance_ms(PING_INTERVAL_MS - delay_ms);
        }
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer {
                sent,
                received,
                packet_loss_pct,
                samples,
                replies,
                min_rtt_ms,
                avg_rtt_ms,
                max_rtt_ms,
                stddev_rtt_ms,
                hint,
                ..
            } => {
                assert_eq!((sent, received), (3, 3));
                // Mean 41/3; population deviation sqrt(296)/3.
                let close =
                    |got: Option<f64>, want: f64| (got.expect("measured") - want).abs() < 1e-9;
                assert!(close(avg_rtt_ms, 41.0 / 3.0), "{avg_rtt_ms:?}");
                assert!(
                    close(stddev_rtt_ms, 296f64.sqrt() / 3.0),
                    "{stddev_rtt_ms:?}"
                );
                assert_eq!(packet_loss_pct, Some(0.0));
                assert_eq!(samples, vec![7.0, 13.0, 21.0]);
                assert_eq!(replies, vec![Some(7.0), Some(13.0), Some(21.0)]);
                assert_eq!((min_rtt_ms, max_rtt_ms), (Some(7.0), Some(21.0)));
                assert_eq!(hint, None);
            }
            other => panic!("expected a ping result, got {other:?}"),
        }
    }

    #[test]
    fn silent_peer_times_out_with_full_loss() {
        let (mut a, _b, _ep_a, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 2, 300, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        advance_ms(PING_INTERVAL_MS);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        advance_ms(299);
        let _ = a.tick(0);
        assert!(rx.try_recv().is_err(), "the last probe has not timed out");
        advance_ms(1);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer {
                sent,
                received,
                packet_loss_pct,
                samples,
                replies,
                avg_rtt_ms,
                hint,
                ..
            } => {
                assert_eq!((sent, received), (2, 0));
                assert_eq!(packet_loss_pct, Some(100.0));
                assert!(samples.is_empty());
                assert_eq!(replies, vec![None, None]);
                assert_eq!(avg_rtt_ms, None);
                assert!(hint.unwrap().contains("older than 0.3.0"));
            }
            other => panic!("expected a ping result, got {other:?}"),
        }
        assert!(a.pings.is_empty());
    }

    #[test]
    fn late_and_repeated_replies_do_not_count() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 2, 50, tx);
        // First probe answered after its timeout.
        let first = probes(&mut a, ep_b);
        advance_ms(51);
        let late = answer(&mut b, ep_a, &first[0]);
        let _ = a.on_udp(ep_b, &late[0], 0);
        advance_ms(PING_INTERVAL_MS - 51);
        // Second answered in time; then the same frame again (the replay
        // window drops it), the same probe answered twice, and a wrong id.
        let second = probes(&mut a, ep_b);
        advance_ms(5);
        let reply = answer(&mut b, ep_a, &second[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        advance_ms(20);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let idx = a.index_of_pubkey(&b.local_pub).unwrap();
        let (id, n0, n1) = (a.pings[0].id, a.pings[0].nonces[0], a.pings[0].nonces[1]);
        a.on_echo_reply(idx, &encode_echo(id, 1, n1));
        a.on_echo_reply(idx, &encode_echo(id ^ 1, 0, n0));
        advance_ms(100);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer {
                sent,
                received,
                replies,
                ..
            } => {
                assert_eq!((sent, received), (2, 1));
                assert_eq!(replies, vec![None, Some(5.0)]);
            }
            other => panic!("expected a ping result, got {other:?}"),
        }
    }

    #[test]
    fn no_session_is_an_error_not_numbers() {
        let mut pm = test_peer_manager();
        let (tx, rx) = channel();
        pm.start_ping("", 3, 1000, tx);
        match result(&rx) {
            ControlResponse::Err { error, .. } => {
                assert!(
                    error.contains("no session") && error.contains("not probed"),
                    "{error}"
                );
                assert!(!error.contains("unreachable"), "never tried: {error}");
            }
            other => panic!("expected an error, got {other:?}"),
        }
        // Mid-handshake, the error says so.
        let (mut a, _b, _, _, target) = pair();
        a.drop_session(0, 0);
        let _ = a.on_tun(&dummy_tun_pkt(), 0);
        assert!(matches!(a.peers[0].state, PeerSessionState::Handshaking(_)));
        let (tx, rx) = channel();
        a.start_ping(&target, 3, 1000, tx);
        match result(&rx) {
            ControlResponse::Err { error, .. } => {
                assert!(error.contains("handshake in progress"), "{error}")
            }
            other => panic!("expected an error, got {other:?}"),
        }
        let (tx, rx) = channel();
        pm.start_ping("nonexistent", 3, 1000, tx);
        assert!(matches!(result(&rx), ControlResponse::Err { .. }));
        assert!(pm.pings.is_empty());
    }

    #[test]
    fn pings_in_flight_are_capped() {
        let (mut a, _b, _, _, target) = pair();
        let mut rxs = Vec::new();
        for _ in 0..MAX_PINGS_IN_FLIGHT {
            let (tx, rx) = channel();
            a.start_ping(&target, 1, 100, tx);
            rxs.push(rx);
        }
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 100, tx);
        assert!(matches!(
            result(&rx),
            ControlResponse::Err {
                code: ErrorCode::Busy,
                ..
            }
        ));
        assert!(rxs.iter().all(|r| r.try_recv().is_err()));
    }

    #[test]
    fn count_and_timeout_are_clamped() {
        assert_eq!(clamp_ping(0, 0), (1, 1));
        assert_eq!(
            clamp_ping(1000, u64::MAX),
            (PING_MAX_COUNT, PING_MAX_TIMEOUT_MS)
        );
        assert_eq!(
            ping_budget_ms(u32::MAX, u64::MAX),
            19 * PING_INTERVAL_MS + PING_MAX_TIMEOUT_MS
        );
        let (mut a, _b, _, ep_b, target) = pair();
        let (tx, _rx) = channel();
        a.start_ping(&target, 500, 100, tx);
        let mut sent = 0;
        for _ in 0..40 {
            sent += probes(&mut a, ep_b).len();
            advance_ms(PING_INTERVAL_MS);
        }
        assert_eq!(sent, PING_MAX_COUNT as usize);
    }

    #[test]
    fn reply_is_no_larger_than_a_small_request() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        a.max_egress_len = Some(400);
        let (tx, _rx) = channel();
        a.start_ping(&target, 1, 1000, tx);
        let probe = probes(&mut a, ep_b);
        assert_eq!(probe[0].len(), 400);
        let reply = answer(&mut b, ep_a, &probe[0]);
        assert_eq!(reply.len(), 1);
        assert!(reply[0].len() <= probe[0].len(), "{}", reply[0].len());
    }

    #[test]
    fn echo_replies_per_peer_are_rate_limited() {
        let (mut a, mut b, ep_a, _ep_b, _) = pair();
        let idx = a.index_of_pubkey(&b.local_pub).unwrap();
        let mut answered = 0;
        for seq in 0..u16::try_from(ECHO_REPLIES_PER_SEC + 10).unwrap() {
            let d = a
                .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(9, seq, 0), None)
                .unwrap();
            answered += udp_out(&b.on_udp(ep_a, &d.bytes, 500)).len();
        }
        assert_eq!(answered, ECHO_REPLIES_PER_SEC as usize);
        let d = a
            .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(9, 999, 0), None)
            .unwrap();
        assert_eq!(udp_out(&b.on_udp(ep_a, &d.bytes, 1500)).len(), 1);
    }

    /// An inner type the node does not handle (BERT's 0x05 before it lands,
    /// 0xFF, or mDNS with the reflector off) is dropped without an answer
    /// and leaves the session up: the next echo request is still answered.
    #[test]
    fn an_unknown_inner_type_is_ignored_and_the_session_stays() {
        let (mut a, mut b, ep_a, _ep_b, _) = pair();
        let idx = a.index_of_pubkey(&b.local_pub).unwrap();
        let a_in_b = b.index_of_pubkey(&a.local_pub).unwrap();
        assert!(!b.mdns_enabled);
        for t in [0x05, 0xFF, crate::control_codec::INNER_TYPE_MDNS] {
            let d = a.seal_to_peer(idx, t, &[0u8; 18], None).unwrap();
            assert!(
                udp_out(&b.on_udp(ep_a, &d.bytes, 500)).is_empty(),
                "type {t:#x}"
            );
            assert!(
                b.peers[a_in_b].state.as_established_mut().is_some(),
                "type {t:#x} ended the session"
            );
        }
        let d = a
            .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(9, 0, 0), None)
            .unwrap();
        assert_eq!(udp_out(&b.on_udp(ep_a, &d.bytes, 600)).len(), 1);
    }

    /// The per-peer echo budget is pruned of windows older than a second
    /// once it holds more than one entry per peer plus 64, not before.
    #[test]
    fn the_echo_budget_is_pruned() {
        let (mut a, mut b, ep_a, _ep_b, _) = pair();
        let idx = a.index_of_pubkey(&b.local_pub).unwrap();
        let limit = b.peers.len() + 64;
        let key = |i: usize| {
            let mut k = [0xEEu8; 32];
            k[..8].copy_from_slice(&(i as u64).to_le_bytes());
            k
        };
        let mut echo = |b: &mut PeerManager, seq: u16, now_ms: u64| {
            let d = a
                .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(9, seq, 0), None)
                .unwrap();
            udp_out(&b.on_udp(ep_a, &d.bytes, now_ms)).len()
        };
        // At the limit: nothing pruned.
        for i in 0..limit {
            b.echo_budget.insert(key(i), (0, 1));
        }
        assert_eq!(echo(&mut b, 0, 5_000), 1);
        assert_eq!(b.echo_budget.len(), limit + 1);
        // Past it: stale windows go (one exactly a second old too), a
        // window under a second old stays.
        b.echo_budget.insert(key(limit), (4_500, 1));
        b.echo_budget.insert(key(limit + 1), (4_000, 1));
        assert_eq!(echo(&mut b, 1, 5_000), 1);
        let mut left: Vec<_> = b.echo_budget.keys().copied().collect();
        left.sort_unstable();
        let mut want = vec![key(limit), b.peers[0].pubkey];
        want.sort_unstable();
        assert_eq!(left, want);
    }

    /// A reply or a full loss on a path the peer has since left neither
    /// records nor erases the RTT shown for its current path.
    #[test]
    fn a_probe_on_another_path_does_not_touch_the_rtt() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let other = (true, None);
        // A reply to a probe sent on another path: counted, not recorded
        // (the handshake's RTT, if any, stays).
        let before = a.peer_stats()[0].rtt_ms;
        assert_ne!(before, Some(9.0));
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 1000, tx);
        let probe = probes(&mut a, ep_b);
        a.pings[0].paths[0] = other;
        advance_ms(9);
        let reply = answer(&mut b, ep_a, &probe[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer { samples, .. } => assert_eq!(samples, vec![9.0]),
            other => panic!("expected a ping result, got {other:?}"),
        }
        assert_eq!(a.peer_stats()[0].rtt_ms, before, "not recorded");
        // Measured on the current path, then a full loss on another one.
        ping_once(&mut a, &mut b, ep_a, ep_b, &target, 12_000);
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 100, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        a.pings[0].paths[0] = other;
        advance_ms(100);
        let _ = a.tick(0);
        let _ = result(&rx);
        assert_eq!(a.peer_stats()[0].rtt_ms, Some(12.0), "not erased");
    }

    /// Several peers: one direct, one relayed, one without a session.
    /// The average is over the measured ones; each shows its real path.
    #[test]
    fn topology_and_peers_over_several_peers() {
        let kp = yip_crypto::generate_keypair();
        let cfgs = [
            peer_cfg(31, "10.0.0.31:1000"),
            peer_cfg(32, "10.0.0.32:1000"),
            peer_cfg(33, "10.0.0.33:1000"),
        ];
        let mut pm = PeerManager::new(
            kp.private,
            kp.public,
            &cfgs,
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        for (idx, tag) in [(0usize, 0x31u64), (1, 0x32)] {
            let ep = pm.peers[idx].endpoint.unwrap();
            let dp = fake_established_dataplane(tag, ep);
            pm.peers[idx].state = PeerSessionState::Established(Box::new(
                crate::epoch::EpochSet::new(Box::new(dp), 0),
            ));
            pm.by_tag.insert(tag, idx);
        }
        pm.peers[1].relay = true;
        pm.record_rtt(0, Some(10_000));
        pm.record_rtt(1, Some(30_000));
        let topo = pm.topology("yip0");
        assert_eq!((topo.direct_peers, topo.relay_peers), (1, 1));
        assert_eq!(topo.avg_rtt_ms, Some(20.0));
        let metrics: Vec<_> = topo.links.iter().map(|l| l.metric).collect();
        assert_eq!(metrics, vec![Some(10 + 10), Some(100 + 30 * 2), None]);
        let shown = |pm: &PeerManager| -> Vec<String> {
            pm.peer_stats().into_iter().map(|s| s.transport).collect()
        };
        assert_eq!(shown(&pm), ["Direct UDP", "Relay", "None"]);
        // A set-transport label does not hide the real path.
        for pk in [[31u8; 32], [32; 32], [33; 32]] {
            pm.set_peer_transport(&pk, "tls".into());
        }
        assert_eq!(
            shown(&pm),
            [
                "Direct UDP (set: tls)",
                "Relay (set: tls)",
                "None (set: tls)"
            ]
        );
        pm.set_carrier(Some("QUIC"));
        assert_eq!(shown(&pm)[0], "QUIC (set: tls)");
    }

    #[test]
    fn malformed_echo_payloads_are_dropped() {
        let (mut a, mut b, ep_a, _ep_b, _) = pair();
        let idx = a.index_of_pubkey(&b.local_pub).unwrap();
        for len in [0, ECHO_PAYLOAD_LEN - 1, ECHO_PAYLOAD_LEN + 1] {
            let d = a
                .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &vec![0; len], None)
                .unwrap();
            assert!(udp_out(&b.on_udp(ep_a, &d.bytes, 0)).is_empty());
        }
    }

    #[test]
    fn trace_reports_the_measured_hop() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_trace(&target, tx);
        let probe = probes(&mut a, ep_b);
        assert_eq!(probe.len(), 1);
        advance_ms(9);
        let reply = answer(&mut b, ep_a, &probe[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::TracePath {
                reachable,
                hops,
                total_rtt_ms,
                hint,
                ..
            } => {
                assert!(reachable);
                assert_eq!(hops.len(), 1, "no made-up relay hop");
                assert_eq!(hops[0].rtt_ms, Some(9.0));
                assert_eq!(hops[0].endpoint, Some(ep_b.to_string()));
                assert!(hops[0].is_direct);
                assert_eq!(total_rtt_ms, Some(9.0));
                assert_eq!(hint, None);
            }
            other => panic!("expected a trace, got {other:?}"),
        }
    }

    #[test]
    fn trace_to_a_silent_peer_is_unreachable() {
        let (mut a, _b, _, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_trace(&target, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        advance_ms(TRACE_TIMEOUT_MS);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::TracePath {
                reachable,
                hops,
                total_rtt_ms,
                hint,
                ..
            } => {
                assert!(!reachable);
                assert_eq!(hops[0].rtt_ms, None);
                assert_eq!(total_rtt_ms, None);
                assert!(hint.unwrap().contains("older than 0.3.0"));
            }
            other => panic!("expected a trace, got {other:?}"),
        }
    }

    #[test]
    fn trace_without_a_session_has_no_hops() {
        let mut pm = test_peer_manager();
        let (tx, rx) = channel();
        pm.start_trace("", tx);
        match result(&rx) {
            ControlResponse::TracePath {
                reachable,
                hops,
                total_rtt_ms,
                hint,
                ..
            } => {
                assert!(!reachable);
                assert!(hops.is_empty());
                assert_eq!(total_rtt_ms, None);
                assert!(hint.unwrap().contains("no session"));
            }
            other => panic!("expected a trace, got {other:?}"),
        }
    }

    /// Routes and topology show no RTT, metric or latency category until
    /// one is measured (main made up 10 ms), then the measured one.
    #[test]
    fn routes_and_topology_use_only_measured_rtts() {
        // Never measured (no handshake, no probe yet).
        let fresh = test_peer_manager();
        let route = &fresh.routes()[0];
        assert_eq!(route.metric, None);
        let topo = fresh.topology("yip0");
        assert_eq!(topo.avg_rtt_ms, None);
        assert_eq!(topo.links[0].rtt_ms, None);
        assert_eq!(topo.links[0].metric, None);
        assert_eq!(topo.links[0].latency_category, None);
        assert_eq!(topo.nodes[1].rtt_ms, None);

        // A probe's round trip is what they then show.
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        ping_once(&mut a, &mut b, ep_a, ep_b, &target, 30_000);
        assert_eq!(a.routes()[0].metric, Some(10 + 30));
        assert_eq!(a.routes()[0].margin, Some(80), "IPv4 endpoint, raw UDP");
        let topo = a.topology("yip0");
        assert_eq!(topo.avg_rtt_ms, Some(30.0));
        assert_eq!(topo.links[0].rtt_ms, Some(30.0));
        assert_eq!(topo.links[0].metric, Some(40));
        assert_eq!(
            topo.links[0].latency_category,
            Some(crate::control::LatencyCategory::Normal)
        );
    }

    /// One probe from A to B answered after `rtt_us`; the ping's result.
    fn ping_once(
        a: &mut PeerManager,
        b: &mut PeerManager,
        ep_a: SocketAddr,
        ep_b: SocketAddr,
        target: &str,
        rtt_us: u64,
    ) -> ControlResponse {
        let (tx, rx) = channel();
        a.start_ping(target, 1, 1000, tx);
        let probe = probes(a, ep_b);
        FAKE_US.with(|c| c.set(c.get() + rtt_us));
        let reply = answer(b, ep_a, &probe[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let _ = a.tick(0);
        result(&rx)
    }

    #[test]
    fn margin_follows_the_address_family_and_path() {
        let (mut pm, _b, _, _, _) = pair();
        assert_eq!(pm.routes()[0].margin, Some(80));
        pm.peers[0].endpoint = Some("[2001:db8::1]:1000".parse().unwrap());
        assert_eq!(pm.routes()[0].margin, Some(100));
        pm.peers[0].endpoint = Some("[::ffff:192.0.2.1]:1000".parse().unwrap());
        assert_eq!(pm.routes()[0].margin, Some(80));
        pm.peers[0].relay = true;
        assert_eq!(pm.routes()[0].margin, None, "relayed: not fixed");
        pm.peers[0].relay = false;
        pm.set_carrier(Some("TLS"));
        assert_eq!(pm.routes()[0].margin, None, "TLS: not fixed");
        assert_eq!(
            test_peer_manager().routes()[0].margin,
            None,
            "no session: no path"
        );
    }

    /// Under `transport=quic`/`tls` the transport shown is that carrier,
    /// not raw UDP (main showed "Direct UDP" and a raw-UDP margin).
    #[test]
    fn the_carrier_is_the_transport_shown() {
        for carrier in ["QUIC", "TLS"] {
            let (mut a, mut b, ep_a, ep_b, target) = pair();
            a.set_carrier(Some(carrier));
            assert_eq!(a.peer_stats()[0].transport, carrier);
            assert_eq!(a.routes()[0].margin, None);
            let (tx, rx) = channel();
            a.start_trace(&target, tx);
            let probe = probes(&mut a, ep_b);
            let reply = answer(&mut b, ep_a, &probe[0]);
            let _ = a.on_udp(ep_b, &reply[0], 0);
            let _ = a.tick(0);
            match result(&rx) {
                ControlResponse::TracePath { hops, .. } => {
                    assert_eq!(hops[0].transport, carrier)
                }
                other => panic!("expected a trace, got {other:?}"),
            }
        }
    }

    /// A peer with no endpoint configured that dials in, on a node with no
    /// rendezvous, is a direct raw-UDP session and shows as `Direct UDP`
    /// (it showed `Holepunched UDP`: its path stage is Failed, which maps
    /// to `PathKind::Punched`).
    #[test]
    fn a_peer_that_dials_in_shows_as_direct_udp() {
        let kp_a = yip_crypto::generate_keypair();
        let kp_b = yip_crypto::generate_keypair();
        let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let cfg = |kp: &yip_crypto::Keypair, endpoint| {
            let (ek, _) =
                yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
            PeerConfig {
                public_key: kp.public,
                endpoint,
                alias: None,
                kem: None,
                pq_public_key: Some(ek.as_bytes().to_vec()),
            }
        };
        let new = |kp: &yip_crypto::Keypair, peer: PeerConfig| {
            PeerManager::new(
                kp.private,
                kp.public,
                &[peer],
                TunnelMode::L3Tun,
                None,
                None,
                false,
            )
        };
        let mut a = new(&kp_a, cfg(&kp_b, Some(ep_b)));
        // B (the server) has no endpoint for A and no rendezvous.
        let mut b = new(&kp_b, cfg(&kp_a, None));
        for kp in [&kp_a, &kp_b] {
            peer_test_key_registry()
                .lock()
                .unwrap()
                .insert(kp.public, (kp.private, [0xAB; 32]));
        }
        let init = a.on_tun(&dummy_tun_pkt(), 0)[0].bytes.clone();
        let resp = resp_bytes(&b.on_udp(ep_a, &init, 0));
        assert_eq!(resp.len(), 1, "B answers the dial-in");
        let _ = a.on_udp(ep_b, &resp[0], 0);
        assert_eq!(b.peer_stats()[0].state, "established");
        assert_eq!(b.peer_stats()[0].transport, "Direct UDP");
        assert_eq!(a.peer_stats()[0].transport, "Direct UDP");
    }

    /// Only a peer with a session has a path; one without counts as
    /// neither direct nor relayed and shows as such (main counted it as
    /// relayed, and showed its endpoint as a direct next hop).
    #[test]
    fn a_peer_without_a_session_has_no_path() {
        let mut pm = test_peer_manager();
        for relay in [false, true] {
            pm.peers[0].relay = relay;
            let topo = pm.topology("yip0");
            assert_eq!((topo.direct_peers, topo.relay_peers), (0, 0));
            assert!(!topo.nodes[1].is_relay);
            assert!(!topo.links[0].direct && !topo.links[0].relayed);
            let route = &pm.routes()[0];
            assert!(!route.direct && !route.relayed, "{route:?}");
            assert_eq!(route.next_hop, "--");
        }
        let (mut a, _b, _, ep_b, _) = pair();
        let route = &a.routes()[0];
        assert!(route.direct && !route.relayed);
        assert_eq!(route.next_hop, ep_b.to_string());
        a.peers[0].relay = true;
        let topo = a.topology("yip0");
        assert_eq!((topo.direct_peers, topo.relay_peers), (0, 1));
        assert!(topo.nodes[1].is_relay);
        assert!(a.routes()[0].relayed);
    }

    /// The RTT shown is forgotten when it no longer describes the path:
    /// the session drops, the peer switches between direct and relayed or
    /// roams, or a ping gets no reply at all (main kept showing it).
    #[test]
    fn a_stale_rtt_is_forgotten() {
        let measured = |pm: &PeerManager| pm.peer_stats()[0].rtt_ms;
        type Change = fn(&mut PeerManager);
        let changes: [(&str, Change); 3] = [
            ("drop", |pm| pm.drop_session(0, 0)),
            ("relay", |pm| pm.peers[0].relay = true),
            ("roam", |pm| {
                pm.set_endpoint(0, Some("10.0.0.99:2000".parse().unwrap()))
            }),
        ];
        for (name, change) in changes {
            let (mut a, mut b, ep_a, ep_b, target) = pair();
            ping_once(&mut a, &mut b, ep_a, ep_b, &target, 12_000);
            assert_eq!(measured(&a), Some(12.0), "{name}");
            change(&mut a);
            assert_eq!(measured(&a), None, "{name}");
            assert_eq!(a.routes()[0].metric, None, "{name}");
            assert_eq!(a.topology("yip0").links[0].rtt_ms, None, "{name}");
        }
        // Away and back to the same path: the old figure does not return.
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        ping_once(&mut a, &mut b, ep_a, ep_b, &target, 12_000);
        a.peers[0].relay = true;
        let _ = a.tick(0);
        a.peers[0].relay = false;
        assert_eq!(measured(&a), None, "flap");
        // A ping with no reply at all.
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        ping_once(&mut a, &mut b, ep_a, ep_b, &target, 12_000);
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 100, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        advance_ms(100);
        let _ = a.tick(0);
        let _ = result(&rx);
        assert_eq!(measured(&a), None, "full loss");
    }

    /// A sub-millisecond round trip is kept, not rounded to 0.
    #[test]
    fn a_sub_millisecond_rtt_is_kept() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        match ping_once(&mut a, &mut b, ep_a, ep_b, &target, 420) {
            ControlResponse::PingPeer { samples, .. } => assert_eq!(samples, vec![0.42]),
            other => panic!("expected a ping result, got {other:?}"),
        }
        assert_eq!(a.peer_stats()[0].rtt_ms, Some(0.42));
        assert_eq!(a.topology("yip0").links[0].rtt_ms, Some(0.42));
    }

    /// The handshake's round trip counts only if its Init went out once:
    /// a reply to a resent Init may answer the first copy (main timed it
    /// from the last send).
    #[test]
    fn the_handshake_rtt_needs_an_init_sent_once() {
        for resent in [false, true] {
            let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX / 4);
            a.ping_clock = fake_clock;
            a.drop_session(0, 0);
            b.drop_session(0, 0);
            let init = a.on_tun(&dummy_tun_pkt(), 1_000)[0].bytes.clone();
            let mut now = 1_000;
            if resent {
                now += HANDSHAKE_RETRY_MS;
                advance_ms(HANDSHAKE_RETRY_MS);
                let retx = a.tick(now).map(|d| d.len()).unwrap_or(0);
                assert!(retx > 0, "the Init is resent");
            }
            // Timed on the microsecond clock: 7.25 ms, not 7.
            FAKE_US.with(|c| c.set(c.get() + 7_250));
            let resp = resp_bytes(&b.on_udp(ep_a, &init, now + 7));
            let _ = a.on_udp(ep_b, &resp[0], now + 7);
            assert!(established_tag(&a, 0).is_some());
            let want = (!resent).then_some(7.25);
            assert_eq!(a.peer_stats()[0].rtt_ms, want, "resent: {resent}");
        }
    }

    /// The same rule for a handshake through a relay (the relayed
    /// response path).
    #[test]
    fn the_relayed_handshake_rtt_needs_an_init_sent_once() {
        for resent in [false, true] {
            let local = yip_crypto::generate_keypair();
            let peer_kp = yip_crypto::generate_keypair();
            let peer = PeerConfig {
                public_key: peer_kp.public,
                endpoint: None,
                alias: None,
                kem: None,
                pq_public_key: None,
            };
            let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
            pm.ping_clock = fake_clock;
            let server = mock_server();
            let _ = pm
                .begin_handshake(0, server, true, 1_000)
                .expect("emits an Init");
            let PeerSessionState::Handshaking(h) = &mut pm.peers[0].state else {
                panic!("handshaking");
            };
            if resent {
                // As the retransmit arm leaves it.
                h.last_sent_ms = h.started_ms + HANDSHAKE_RETRY_MS;
            }
            let init_pkt = h.init_pkt.clone();
            FAKE_US.with(|c| c.set(c.get() + 9_500));
            let (_, resp, _, _) = crate::handshake::HandshakeState::start_responder(
                &peer_kp.private,
                &init_pkt,
                &crate::handshake::frame_resp_payload(&[], None),
            )
            .unwrap();
            let _ = pm.on_udp(server, &relay_deliver(&peer_kp, resp), 1_010);
            assert!(
                matches!(pm.peers[0].state, PeerSessionState::Established(_)),
                "relayed session up (resent: {resent})"
            );
            let want = (!resent).then_some(9.5);
            assert_eq!(pm.peer_stats()[0].rtt_ms, want, "resent: {resent}");
        }
    }

    /// The same rule for a rekey; a resent rekey Init leaves the RTT
    /// measured before.
    #[test]
    fn the_rekey_rtt_needs_an_init_sent_once() {
        for resent in [false, true] {
            let (mut a, mut b, ep_a, ep_b, target) = pair();
            ping_once(&mut a, &mut b, ep_a, ep_b, &target, 3_000);
            let mut now = 100;
            a.trigger_rekey(&target, now).expect("rekey");
            let mut flight: Vec<Vec<u8>> =
                a.drain_tick_egress().into_iter().map(|d| d.bytes).collect();
            if resent {
                now += HANDSHAKE_RETRY_MS;
                advance_ms(HANDSHAKE_RETRY_MS);
                flight = a
                    .tick(now)
                    .unwrap_or(&[])
                    .iter()
                    .map(|d| d.bytes.clone())
                    .collect();
                assert!(!flight.is_empty(), "the rekey Init is resent");
            }
            let tag = established_tag(&a, 0);
            advance_ms(5);
            let mut resp = Vec::new();
            for d in &flight {
                resp.extend(udp_out(&b.on_udp(ep_a, d, now + 5)));
            }
            for r in &resp {
                let _ = a.on_udp(ep_b, r, now + 5);
            }
            assert_ne!(established_tag(&a, 0), tag, "rekeyed (resent: {resent})");
            let want = if resent { 3.0 } else { 5.0 };
            assert_eq!(a.peer_stats()[0].rtt_ms, Some(want), "resent: {resent}");
        }
    }

    /// A ping and a trace through a relay: the probe and its reply go via
    /// the relay, and the hop says so with the relay's address.
    #[test]
    fn ping_and_trace_over_a_relay() {
        let (mut a, mut b, _ep_a, _ep_b, target) = pair();
        let server = mock_server();
        let (node_a, node_b) = (a.local_node_id, b.local_node_id);
        for pm in [&mut a, &mut b] {
            pm.add_relay(
                "relay".into(),
                Box::new(crate::rendezvous::ConfiguredServerRendezvous::new(server)),
            );
            pm.peers[0].relay = true;
            pm.set_endpoint(0, None);
        }
        // What the relay does: a `RelaySend` from `from` becomes a
        // `RelayDeliver` to the other side.
        let relay = |from: yip_membership::NodeId, d: &EgressDatagram| -> Vec<u8> {
            assert_eq!(d.dst, server, "sent to the relay");
            match yip_rendezvous::decode(&d.bytes) {
                Some(yip_rendezvous::Message::RelaySend { payload, .. }) => {
                    let mut buf = Vec::new();
                    yip_rendezvous::encode(
                        &yip_rendezvous::Message::RelayDeliver { src: from, payload },
                        &mut buf,
                    );
                    buf
                }
                other => panic!("expected a RelaySend, got {other:?}"),
            }
        };
        let route = &a.routes()[0];
        assert!(route.relayed && !route.direct);
        assert_eq!(route.next_hop, format!("relay {server}"));
        for trace in [false, true] {
            let (tx, rx) = channel();
            if trace {
                a.start_trace(&target, tx);
            } else {
                a.start_ping(&target, 1, 1000, tx);
            }
            // The probe; other relay traffic (registration, lookups) aside.
            let sent: Vec<EgressDatagram> = a
                .tick(0)
                .unwrap_or(&[])
                .iter()
                .filter(|d| {
                    matches!(
                        yip_rendezvous::decode(&d.bytes),
                        Some(yip_rendezvous::Message::RelaySend { dst, .. }) if dst == node_b
                    )
                })
                .cloned()
                .collect();
            // The probe and any other control frame of this tick: all of
            // them go through the relay both ways.
            assert!(!sent.is_empty(), "the probe goes to the relay");
            advance_ms(11);
            let mut answers = 0;
            for d in &sent {
                let delivered = relay(node_a, d);
                let replies: Vec<EgressDatagram> = match b.on_udp(server, &delivered, 0) {
                    DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e
                        .iter()
                        .filter(|d| {
                            matches!(
                                yip_rendezvous::decode(&d.bytes),
                                Some(yip_rendezvous::Message::RelaySend { dst, .. }) if dst == node_a
                            )
                        })
                        .cloned()
                        .collect(),
                    _ => Vec::new(),
                };
                for r in &replies {
                    answers += 1;
                    let back = relay(node_b, r);
                    let _ = a.on_udp(server, &back, 0);
                }
            }
            assert!(answers > 0, "B answers through the relay");
            let _ = a.tick(0);
            match result(&rx) {
                ControlResponse::PingPeer {
                    endpoint, samples, ..
                } => {
                    assert_eq!(samples, vec![11.0]);
                    assert_eq!(endpoint, Some(format!("relay {server}")));
                }
                ControlResponse::TracePath {
                    reachable, hops, ..
                } => {
                    assert!(reachable);
                    assert_eq!(hops.len(), 1);
                    assert!(!hops[0].is_direct);
                    assert_eq!(hops[0].transport, "relay");
                    assert_eq!(hops[0].endpoint, Some(format!("relay {server}")));
                    assert_eq!(hops[0].rtt_ms, Some(11.0));
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    /// A reply counts only from the peer pinged, and only with the random
    /// value of the probe it answers (so it cannot be sent early).
    #[test]
    fn a_reply_must_come_from_the_peer_and_answer_its_probe() {
        let (mut a, _b, _, ep_b, target) = pair();
        a.add_peer(peer_cfg(9, "10.0.0.9:9000")).unwrap();
        let other = a.peers.len() - 1;
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 100, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        let (id, nonce) = (a.pings[0].id, a.pings[0].nonces[0]);
        let idx = a.index_of_pubkey(&a.pings[0].peer_pk).unwrap();
        a.on_echo_reply(other, &encode_echo(id, 0, nonce));
        a.on_echo_reply(idx, &encode_echo(id, 0, nonce ^ 1));
        advance_ms(100);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer { received, .. } => assert_eq!(received, 0),
            other => panic!("expected a ping result, got {other:?}"),
        }
    }

    /// The session drops, or the peer is removed, partway through a ping:
    /// no more probes go out and the result says so. Dropped before the
    /// first probe, no loss figure is made up.
    #[test]
    fn a_session_closing_mid_ping_stops_it() {
        type End = fn(&mut PeerManager);
        let ends: [(&str, End); 2] = [
            ("drop", |pm| pm.drop_session(0, 0)),
            ("remove", |pm| {
                let pk = pm.peers[0].pubkey;
                pm.remove_peer(&pk).unwrap();
            }),
        ];
        for (name, end) in ends {
            let (mut a, mut b, ep_a, ep_b, target) = pair();
            let (tx, rx) = channel();
            a.start_ping(&target, 3, 1000, tx);
            let probe = probes(&mut a, ep_b);
            advance_ms(4);
            let reply = answer(&mut b, ep_a, &probe[0]);
            let _ = a.on_udp(ep_b, &reply[0], 0);
            end(&mut a);
            advance_ms(PING_INTERVAL_MS);
            assert!(
                a.tick(0).unwrap_or(&[]).is_empty(),
                "{name}: no more probes"
            );
            match result(&rx) {
                ControlResponse::PingPeer {
                    sent,
                    received,
                    packet_loss_pct,
                    hint,
                    ..
                } => {
                    assert_eq!((sent, received), (1, 1), "{name}");
                    assert_eq!(packet_loss_pct, Some(0.0), "{name}");
                    let want = if name == "drop" {
                        "the session closed after 1 of 3 probes"
                    } else {
                        "the peer was removed after 1 of 3 probes"
                    };
                    assert_eq!(hint.as_deref(), Some(want), "{name}");
                }
                other => panic!("{name}: expected a ping result, got {other:?}"),
            }
        }
        let (mut a, _b, _, _, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 3, 1000, tx);
        a.drop_session(0, 0);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer {
                sent,
                packet_loss_pct,
                hint,
                ..
            } => {
                assert_eq!(sent, 0);
                assert_eq!(packet_loss_pct, None, "nothing sent: no loss figure");
                assert_eq!(hint.as_deref(), Some("no probe sent: the session closed"));
            }
            other => panic!("expected a ping result, got {other:?}"),
        }
        // Unanswered probes, then the session closes: both are said.
        let (mut a, _b, _, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 3, 100, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1);
        a.drop_session(0, 0);
        advance_ms(PING_INTERVAL_MS);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer { hint, .. } => assert_eq!(
                hint,
                Some(format!(
                    "{NO_REPLY_HINT}; then the session closed after 1 of 3 probes"
                ))
            ),
            other => panic!("expected a ping result, got {other:?}"),
        }
    }

    /// A rekey partway through a ping: the probes after it go under the
    /// new session and their replies count.
    #[test]
    fn a_rekey_mid_ping_keeps_counting() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 2, 1000, tx);
        let probe = probes(&mut a, ep_b);
        advance_ms(4);
        let reply = answer(&mut b, ep_a, &probe[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let tag = established_tag(&a, 0);
        a.trigger_rekey(&target, 50).expect("rekey");
        for d in a.drain_tick_egress() {
            for r in udp_out(&b.on_udp(ep_a, &d.bytes, 51)) {
                let _ = a.on_udp(ep_b, &r, 52);
            }
        }
        assert_ne!(established_tag(&a, 0), tag, "rekeyed");
        advance_ms(PING_INTERVAL_MS - 4);
        let probe = probes(&mut a, ep_b);
        assert_eq!(probe.len(), 1);
        advance_ms(6);
        let reply = answer(&mut b, ep_a, &probe[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer { replies, .. } => {
                assert_eq!(replies, vec![Some(4.0), Some(6.0)])
            }
            other => panic!("expected a ping result, got {other:?}"),
        }
    }

    /// `count: 0` never yields a loss figure without a probe: it is raised
    /// to one probe, and a silent peer then shows 100% loss, not 0%.
    #[test]
    fn a_zero_count_ping_still_measures() {
        let (mut a, _b, _, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 0, 100, tx);
        assert_eq!(probes(&mut a, ep_b).len(), 1, "one probe, not none");
        advance_ms(PING_INTERVAL_MS);
        assert!(probes(&mut a, ep_b).is_empty(), "and only one");
        let _ = a.tick(0);
        match result(&rx) {
            ControlResponse::PingPeer {
                sent,
                received,
                packet_loss_pct,
                ..
            } => {
                assert_eq!((sent, received), (1, 0));
                assert_eq!(packet_loss_pct, Some(100.0));
            }
            other => panic!("expected a ping result, got {other:?}"),
        }
    }

    /// A client that disconnects mid-ping frees its slot.
    #[test]
    fn a_cancelled_ping_frees_its_slot() {
        let (mut a, _b, _, ep_b, target) = pair();
        let mut clients = Vec::new();
        for _ in 0..MAX_PINGS_IN_FLIGHT {
            let (tx, _rx) = channel();
            let alive = std::sync::Arc::new(());
            a.start_ping(&target, 5, 1000, tx);
            a.watch_client(std::sync::Arc::downgrade(&alive));
            clients.push(alive);
        }
        let _ = probes(&mut a, ep_b);
        assert_eq!(a.pings.len(), MAX_PINGS_IN_FLIGHT);
        clients.pop();
        let _ = a.tick(0);
        assert_eq!(a.pings.len(), MAX_PINGS_IN_FLIGHT - 1, "the slot is free");
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 1000, tx);
        assert!(rx.try_recv().is_err(), "not refused as busy");
        assert_eq!(a.pings.len(), MAX_PINGS_IN_FLIGHT);
    }

    /// A ping or trace asked over the control socket is tied to its client:
    /// once the client disconnects the run is dropped (its responder with it).
    #[test]
    fn a_control_request_ties_the_run_to_its_client() {
        for trace in [false, true] {
            let (mut a, _b, _, ep_b, target) = pair();
            let cmd = if trace {
                crate::control::ControlCmd::TracePath {
                    peer_node_id: target,
                }
            } else {
                crate::control::ControlCmd::PingPeer {
                    peer_node_id: target,
                    count: 5,
                    timeout_ms: 1000,
                }
            };
            let (tx, rx) = channel();
            let alive = std::sync::Arc::new(());
            a.handle_control_request(crate::control::ControlRequest {
                cmd,
                responder: tx,
                client: std::sync::Arc::downgrade(&alive),
            });
            let _ = probes(&mut a, ep_b);
            assert_eq!(a.pings.len(), 1);
            drop(alive);
            let _ = a.tick(0);
            assert!(a.pings.is_empty(), "dropped with its client");
            assert!(matches!(
                rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Disconnected)
            ));
        }
    }

    /// On a sharded node a worker shard hands a probe to shard 0, which
    /// answers it.
    #[test]
    fn a_probe_reaching_a_worker_shard_is_answered_by_shard_0() {
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let (tx, _rx) = channel();
        a.start_ping(&target, 1, 1000, tx);
        let probe = probes(&mut a, ep_b);
        assert!(matches!(
            b.on_udp_for_shard(1, ep_a, &probe[0], 0),
            ShardUdpOutcome::ForwardToShard0
        ));
        // Shard 0 gets the datagram as forwarded (`ShardMsg::PeerDatagram`).
        assert_eq!(answer(&mut b, ep_a, &probe[0]).len(), 1);
    }

    /// With obfuscation on both sides (and DAITA buckets on the responder),
    /// no reply is larger on the wire than its request, over many padding
    /// draws.
    #[test]
    fn obfuscated_reply_is_never_larger_on_the_wire() {
        for buckets in [None, Some(vec![256, 512, 1024, 1420])] {
            let (mut a, mut b, ep_a, _ep_b, _, kp_b) =
                established_pm_pair_with_obf(u64::MAX / 4, [7; 32]);
            a.ping_clock = fake_clock;
            b.ping_clock = fake_clock;
            if let Some(buckets) = &buckets {
                b.traffic_defense.preset = yip_obf::TrafficDefensePreset::Balanced;
                b.traffic_defense.buckets = buckets.clone();
            }
            let idx = a.index_of_pubkey(&kp_b.public).unwrap();
            let mut answered = 0;
            for i in 0..300u16 {
                // A probe as `tick_pings` sends it, through A's padding.
                let d = a
                    .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(5, i, 0), None)
                    .unwrap();
                let mut sent = vec![d];
                a.obf_egress(&mut sent);
                let request = &sent[0].bytes;
                for reply in udp_out(&b.on_udp(ep_a, request, u64::from(i) * 1000)) {
                    assert!(
                        reply.len() <= request.len(),
                        "draw {i} ({buckets:?}): reply {} > request {}",
                        reply.len(),
                        request.len()
                    );
                    answered += 1;
                }
            }
            assert_eq!(answered, 300, "{buckets:?}: every probe answered");
        }
    }

    /// Under obfuscation a request shorter than a full control bucket is
    /// not answered: its reply's padding could outgrow it.
    #[test]
    fn obfuscated_short_request_is_not_answered() {
        let (mut a, mut b, ep_a, _ep_b, _, kp_b) =
            established_pm_pair_with_obf(u64::MAX / 4, [7; 32]);
        let idx = a.index_of_pubkey(&kp_b.public).unwrap();
        let d = a
            .seal_to_peer(
                idx,
                INNER_TYPE_ECHO_REQUEST,
                &encode_echo(1, 0, 0),
                Some(400),
            )
            .unwrap();
        let mut wire = vec![d];
        a.obf_egress(&mut wire);
        assert!(udp_out(&b.on_udp(ep_a, &wire[0].bytes, 0)).is_empty());
        let d = a
            .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(1, 1, 0), None)
            .unwrap();
        let mut wire = vec![d];
        a.obf_egress(&mut wire);
        assert_eq!(udp_out(&b.on_udp(ep_a, &wire[0].bytes, 0)).len(), 1);
    }

    /// Through the control socket and `tick`, on the real clock: a peer in
    /// session that never answers shows full loss and no RTT. Uses only
    /// what main already had, so it fails there (main invented replies).
    #[test]
    fn down_peer_over_the_control_socket_reports_full_loss() {
        use std::io::{BufRead, BufReader, Write};
        let (mut a, _b, _, _, _, kp_b) = established_pm_pair(u64::MAX / 4);
        let path = format!("/tmp/yipd-ping-down-{}.sock", std::process::id());
        let handle = crate::control::ControlHandle::bind(&path).unwrap();
        a.set_control(Some(handle), "yip-test".into(), std::time::Instant::now());
        let stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(20)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        writeln!(
            writer,
            r#"{{"cmd":"ping_peer","peer_node_id":"{}","count":2,"timeout_ms":100}}"#,
            hex(&kp_b.public)
        )
        .unwrap();
        let mut line = String::new();
        for _ in 0..200 {
            let _ = a.tick(0);
            if reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                break;
            }
        }
        let _ = std::fs::remove_file(&path);
        let v: serde_json::Value = serde_json::from_str(line.trim()).expect(&line);
        assert_eq!(v["ok"], true, "{line}");
        assert_eq!(v["sent"], 2, "{line}");
        assert_eq!(v["received"], 0, "{line}");
        assert_eq!(v["packet_loss_pct"], 100.0, "{line}");
        assert!(v["avg_rtt_ms"].is_null(), "{line}");
        assert_eq!(v["samples"], serde_json::json!([]), "{line}");
    }
}
