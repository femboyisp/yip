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

fn encode_echo(id: u64, seq: u16) -> [u8; ECHO_PAYLOAD_LEN] {
    let mut b = [0u8; ECHO_PAYLOAD_LEN];
    b[..8].copy_from_slice(&id.to_be_bytes());
    b[8..].copy_from_slice(&seq.to_be_bytes());
    b
}

fn decode_echo(payload: &[u8]) -> Option<(u64, u16)> {
    if payload.len() != ECHO_PAYLOAD_LEN {
        return None;
    }
    let id = u64::from_be_bytes(payload[..8].try_into().ok()?);
    let seq = u16::from_be_bytes(payload[8..].try_into().ok()?);
    Some((id, seq))
}

/// Why a ping or trace was not started.
enum Refusal {
    NotFound,
    NoSession,
    Busy,
    Other(String),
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
    count: u32,
    timeout_us: u64,
    /// When each probe sent went out (`ping_clock`), by sequence number.
    sent_at: Vec<u64>,
    /// Each sent probe's round trip, `None` until answered in time.
    rtt_us: Vec<Option<u64>>,
    /// When the next probe is due.
    next_send_us: u64,
    /// No more probes go out: the session closed.
    stopped: bool,
    /// Answer as a trace with this hop, not as a ping.
    trace: Option<TraceHop>,
    responder: Sender<ControlResponse>,
}

impl PingRun {
    fn done(&self, now_us: u64) -> bool {
        let all_sent = self.stopped || self.sent_at.len() >= self.count as usize;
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
                (true, _) => Some("no probe sent: the session closed".to_string()),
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
        let packet_loss_pct = if sent == 0 {
            100.0
        } else {
            f64::from(sent - received) / f64::from(sent) * 100.0
        };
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
        let hint = if sent == 0 {
            Some("no probe sent: the session closed".to_string())
        } else if received == 0 {
            Some(NO_REPLY_HINT.to_string())
        } else if self.stopped && sent < self.count {
            Some(format!(
                "the session closed after {sent} of {} probes",
                self.count
            ))
        } else {
            None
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
            Err(refusal) => {
                let error = match refusal {
                    Refusal::NotFound => {
                        format!("peer '{target}' not found in mesh routing table")
                    }
                    Refusal::NoSession => format!("no session with peer '{target}': unreachable"),
                    Refusal::Busy => return Self::refuse_busy(&responder),
                    Refusal::Other(e) => e,
                };
                let _ = responder.send(ControlResponse::err(error));
            }
        }
    }

    /// Trace the path to `target`: one probe over its session, answered as
    /// the hop to the peer (direct, or through its relay) with the RTT it
    /// measured. Unreachable, with no hops, when there is no session.
    pub fn start_trace(&mut self, target: &str, responder: Sender<ControlResponse>) {
        match self.new_ping(target, 1, TRACE_TIMEOUT_MS, true, &responder) {
            Ok(run) => self.pings.push(run),
            Err(Refusal::Busy) => Self::refuse_busy(&responder),
            Err(refusal) => {
                let hint = match refusal {
                    Refusal::NotFound => format!("peer '{target}' not found in mesh routing table"),
                    Refusal::Other(e) => e,
                    _ => format!("no session with peer '{target}'"),
                };
                let _ = responder.send(ControlResponse::TracePath {
                    ok: true,
                    target: target.to_string(),
                    reachable: false,
                    hops: Vec::new(),
                    total_rtt_ms: None,
                    hint: Some(hint),
                });
            }
        }
    }

    fn refuse_busy(responder: &Sender<ControlResponse>) {
        let _ = responder.send(ControlResponse::err_with(
            ErrorCode::Busy,
            format!(
                "{MAX_PINGS_IN_FLIGHT} pings or traces are already in progress; try again shortly"
            ),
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
            .find_peer_index_by_id(target)
            .ok_or(Refusal::NotFound)?;
        let peer = &self.peers[idx];
        if !matches!(peer.state, PeerSessionState::Established(_)) {
            return Err(Refusal::NoSession);
        }
        if self.pings.len() >= MAX_PINGS_IN_FLIGHT {
            return Err(Refusal::Busy);
        }
        let (count, timeout_ms) = clamp_ping(count, timeout_ms);
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).map_err(|e| Refusal::Other(format!("OS RNG: {e}")))?;
        let endpoint = if peer.relay {
            None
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
            transport: if peer.relay {
                "relay".to_string()
            } else {
                peer.transport_name
                    .clone()
                    .unwrap_or_else(|| "udp".to_string())
            },
        });
        Ok(PingRun {
            peer_pk: peer.pubkey,
            target: target.to_string(),
            endpoint,
            id: u64::from_be_bytes(id),
            count,
            timeout_us: timeout_ms.saturating_mul(1000),
            sent_at: Vec::new(),
            rtt_us: Vec::new(),
            next_send_us: 0,
            stopped: false,
            trace,
            responder: responder.clone(),
        })
    }

    /// Send the probes that are due, into `tick_egress`, and answer every
    /// ping that is done.
    pub(super) fn tick_pings(&mut self) {
        if self.pings.is_empty() {
            return;
        }
        let now = (self.ping_clock)();
        for i in 0..self.pings.len() {
            let run = &self.pings[i];
            if run.stopped || run.sent_at.len() >= run.count as usize || now < run.next_send_us {
                continue;
            }
            let Ok(seq) = u16::try_from(run.sent_at.len()) else {
                continue;
            };
            let payload = encode_echo(run.id, seq);
            let pk = run.peer_pk;
            let sent = self
                .index_of_pubkey(&pk)
                .and_then(|idx| self.seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &payload, None))
                .map(|d| self.tick_egress.push(d))
                .is_some();
            let run = &mut self.pings[i];
            if sent {
                run.sent_at.push(now);
                run.rtt_us.push(None);
                run.next_send_us = now.saturating_add(PING_INTERVAL_MS * 1000);
            } else {
                run.stopped = true;
            }
        }
        let mut i = 0;
        while i < self.pings.len() {
            if self.pings[i].done(now) {
                let run = self.pings.swap_remove(i);
                let _ = run.responder.send(run.response());
            } else {
                i += 1;
            }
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
    /// a DAITA bucket adds a byte, so the reply is never larger on the wire.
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
        self.egress.push(d);
        DispatchOut::Udp(&self.egress)
    }

    /// Record an authenticated echo reply from peer `idx`: it counts for
    /// the ping of that peer with its id, once per probe, and only if it
    /// came within the probe's timeout.
    pub(super) fn on_echo_reply(&mut self, idx: usize, payload: &[u8]) {
        let Some((id, seq)) = decode_echo(payload) else {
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
        let (Some(&sent), Some(slot)) = (run.sent_at.get(seq), run.rtt_us.get_mut(seq)) else {
            return;
        };
        let rtt = now.saturating_sub(sent);
        if slot.is_none() && rtt <= run.timeout_us {
            *slot = Some(rtt);
            // The peer's RTT as `peers`, `routes` and `topology` show it.
            self.peers[idx].rtt_ms = u32::try_from(rtt.saturating_add(500) / 1000).ok();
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
                max_rtt_ms,
                hint,
                ..
            } => {
                assert_eq!((sent, received), (3, 3));
                assert_eq!(packet_loss_pct, 0.0);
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
                assert_eq!(packet_loss_pct, 100.0);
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
        let id = a.pings[0].id;
        a.on_echo_reply(idx, &encode_echo(id, 1));
        a.on_echo_reply(idx, &encode_echo(id ^ 1, 0));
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
            ControlResponse::Err { error, .. } => assert!(error.contains("no session"), "{error}"),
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
                .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(9, seq), None)
                .unwrap();
            answered += udp_out(&b.on_udp(ep_a, &d.bytes, 500)).len();
        }
        assert_eq!(answered, ECHO_REPLIES_PER_SEC as usize);
        let d = a
            .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(9, 999), None)
            .unwrap();
        assert_eq!(udp_out(&b.on_udp(ep_a, &d.bytes, 1500)).len(), 1);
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
        assert_eq!(route.margin, Some(80), "IPv4 endpoint, raw UDP");
        let topo = fresh.topology("yip0");
        assert_eq!(topo.avg_rtt_ms, None);
        assert_eq!(topo.links[0].rtt_ms, None);
        assert_eq!(topo.links[0].metric, None);
        assert_eq!(topo.links[0].latency_category, None);
        assert_eq!(topo.nodes[1].rtt_ms, None);

        // A probe's round trip is what they then show.
        let (mut a, mut b, ep_a, ep_b, target) = pair();
        let (tx, rx) = channel();
        a.start_ping(&target, 1, 1000, tx);
        let probe = probes(&mut a, ep_b);
        advance_ms(30);
        let reply = answer(&mut b, ep_a, &probe[0]);
        let _ = a.on_udp(ep_b, &reply[0], 0);
        let _ = a.tick(0);
        let _ = result(&rx);

        assert_eq!(a.routes()[0].metric, Some(10 + 30));
        let topo = a.topology("yip0");
        assert_eq!(topo.avg_rtt_ms, Some(30.0));
        assert_eq!(topo.links[0].rtt_ms, Some(30.0));
        assert_eq!(topo.links[0].metric, Some(40));
        assert_eq!(
            topo.links[0].latency_category,
            Some(crate::control::LatencyCategory::Normal)
        );
    }

    #[test]
    fn margin_follows_the_address_family_and_path() {
        let mut pm = test_peer_manager();
        assert_eq!(pm.routes()[0].margin, Some(80));
        pm.peers[0].endpoint = Some("[2001:db8::1]:1000".parse().unwrap());
        assert_eq!(pm.routes()[0].margin, Some(100));
        pm.peers[0].endpoint = Some("[::ffff:192.0.2.1]:1000".parse().unwrap());
        assert_eq!(pm.routes()[0].margin, Some(80));
        pm.peers[0].relay = true;
        assert_eq!(pm.routes()[0].margin, None, "relayed: not fixed");
        pm.peers[0].relay = false;
        pm.peers[0].endpoint = None;
        assert_eq!(pm.routes()[0].margin, None, "no path yet");
    }

    /// A peer with no path yet is neither direct nor relayed (main counted
    /// it as relayed).
    #[test]
    fn topology_does_not_count_pathless_peers_as_relayed() {
        let mut pm = test_peer_manager();
        pm.peers[0].endpoint = None;
        pm.peers[0].relay = false;
        pm.peers[0].path_kind = None;
        let topo = pm.topology("yip0");
        assert_eq!((topo.direct_peers, topo.relay_peers), (0, 0));
        assert!(!topo.nodes[1].is_relay);
        pm.peers[0].relay = true;
        let topo = pm.topology("yip0");
        assert_eq!((topo.direct_peers, topo.relay_peers), (0, 1));
        assert!(topo.nodes[1].is_relay);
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
                    .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(5, i), None)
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
            .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(1, 0), Some(400))
            .unwrap();
        let mut wire = vec![d];
        a.obf_egress(&mut wire);
        assert!(udp_out(&b.on_udp(ep_a, &wire[0].bytes, 0)).is_empty());
        let d = a
            .seal_to_peer(idx, INNER_TYPE_ECHO_REQUEST, &encode_echo(1, 1), None)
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
