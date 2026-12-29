//! Bit error rate testing of the underlay path to a peer (#557).
//!
//! Inside the tunnel every damaged packet is an erasure (the AEAD rejects
//! it), so bit errors can only be counted below it. `yipctl bert <peer>`
//! has this node send an ITU-T O.150 PRBS test stream to the peer on a
//! separate pair of ephemeral sockets whose payloads bypass the UDP
//! checksum ([`yip_io::bert_socket`]); the peer compares every payload bit
//! with the pattern and reports back over the authenticated control
//! channel ([`msg`]).
//!
//! # Not a traffic generator for anyone else
//!
//! - **Consent.** A node takes part as the receiver only with
//!   `bert_allow=true`; by default it refuses every request.
//! - **Limits.** Both ends clamp the rate and duration to their own
//!   `bert_max_rate_kbps` / `bert_max_duration_secs` (and to hard ceilings),
//!   one test runs at a time in each role, and a peer may start the next
//!   test only [`COOLDOWN_MS`] after its last one ended.
//! - **Binding.** Requests are taken only over the control channel of an
//!   established, directly reached session (never through a relay). The
//!   stream goes only to that session's committed endpoint address, at the
//!   port the peer's authenticated answer gave, and only after the peer has
//!   echoed, over the same channel, the random nonce of a probe it got
//!   there. The receiver never sends test traffic at all. Its control
//!   replies are small; besides one progress note a second, a test gets at
//!   most [`MAX_REPLIES`] of them, and refusals go out at most once per
//!   [`REFUSE_EVERY_MS`] per peer.
//! - **Time.** The sender stops when the peer's progress notes stop (for
//!   [`PROGRESS_TIMEOUT_MS`], so heavy loss of notes alone does not end a
//!   test) or [`NO_RX_NOTES`] of them in a row show nothing arriving, when
//!   the session changes, at the test's end (it drops a backlog rather than
//!   send above the rate), and on `bert_stop`; it answers a note for a test
//!   it has stopped with another `Abort`. The receiver stops if no probe
//!   comes, when the sender goes quiet, on `bert_stop`, when `bert_allow`
//!   is turned off, and by itself shortly after the longest the test can
//!   run.
//! - **Distrust.** Text from the peer is cleaned of control characters and
//!   capped; a report that cannot be true for the test is refused, the sent
//!   count and the sender's figures are this node's own, and the loss, BER
//!   and bounds are recomputed here. The rest (what arrived, and how
//!   damaged) only the peer can count.

pub mod msg;
pub mod packet;
pub mod prbs;
pub mod run;
pub mod stats;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::{channel, Receiver, Sender};

use yip_proto::bert::{BertParams, BertPhase, BertReport, BertStatus};

use msg::BertMsg;
use run::{Cmd, Event};

/// The hard ceiling on any test's rate, kbit/s.
pub const RATE_CEILING_KBPS: u32 = 200_000;
/// The hard ceiling on any test's duration, seconds.
pub const DURATION_CEILING_SECS: u32 = 3_600;
/// The most packets one test may have (bounds the receiver's memory).
pub const MAX_TEST_PACKETS: u64 = 20_000_000;
/// After a peer's test ends, how long before it may start another.
pub const COOLDOWN_MS: u64 = 5_000;

/// Initiator: resend `Request` this often, this many times.
const REQUEST_EVERY_MS: u64 = 1_000;
const REQUEST_TRIES: u32 = 3;
/// Initiator: give up probing this long after `Accept`.
const PROBE_TIMEOUT_MS: u64 = run::PROBE_WINDOW.as_millis() as u64 + 2_000;
/// Initiator: stop streaming when the peer's progress is this stale. The
/// notes come once a second: at 50% loss of them, 15 in a row go missing
/// about once in 30 000 windows.
pub const PROGRESS_TIMEOUT_MS: u64 = 15_000;
/// Initiator: resend `Finish` this often, this many times.
const FINISH_EVERY_MS: u64 = 1_000;
const FINISH_TRIES: u32 = 10;
/// Tests kept for `bert_status`.
const HISTORY: usize = 8;
/// Responder: keep a finished report this long for repeated `Finish`es.
const REPORT_KEEP_MS: u64 = 60_000;
/// Initiator: stop when this many progress notes in a row show no new
/// arrivals (lost notes do not count towards it).
pub const NO_RX_NOTES: u32 = 5;
/// Responder: the most replies to one test besides progress notes (repeated
/// accepts, probe notes, reports for repeated finishes).
pub const MAX_REPLIES: u32 = 64;
/// Responder: at most one refusal per peer this often.
pub const REFUSE_EVERY_MS: u64 = 500;
/// The longest reason or interface name taken from a peer.
const MAX_PEER_TEXT: usize = 200;
const MAX_IFACE_LEN: usize = 16;

/// This node's limits as a BERT receiver (config `bert_*`), which also cap
/// the tests it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BertPolicy {
    /// `bert_allow`: take part in tests peers start (default `false`).
    pub allow: bool,
    /// `bert_max_rate_kbps` (default 10 000).
    pub max_rate_kbps: u32,
    /// `bert_max_duration_secs` (default 60).
    pub max_duration_secs: u32,
}

impl Default for BertPolicy {
    fn default() -> Self {
        Self {
            allow: false,
            max_rate_kbps: 10_000,
            max_duration_secs: 60,
        }
    }
}

impl BertPolicy {
    /// `params` within this node's limits, or why they cannot be.
    pub fn clamp(&self, mut p: BertParams) -> Result<BertParams, String> {
        if !(packet::MIN_PAYLOAD_LEN..=packet::MAX_PAYLOAD_LEN).contains(&p.payload_len) {
            return Err(format!(
                "payload size {} is outside {}..={} bytes",
                p.payload_len,
                packet::MIN_PAYLOAD_LEN,
                packet::MAX_PAYLOAD_LEN
            ));
        }
        if p.rate_kbps == 0 || p.duration_ms == 0 {
            return Err("rate and duration must be above zero".into());
        }
        p.rate_kbps = p.rate_kbps.min(self.max_rate_kbps).min(RATE_CEILING_KBPS);
        let max_ms = u64::from(self.max_duration_secs.min(DURATION_CEILING_SECS)) * 1000;
        p.duration_ms = p.duration_ms.min(max_ms);
        // Below one packet a second the pacing, the progress reports and the
        // errored seconds stop making sense; refuse rather than exceed the
        // rate.
        let pps = stats::packets_per_sec(&p);
        if pps < 1.0 {
            return Err(format!(
                "{} kbit/s is less than one {}-byte packet a second; use at least {} kbit/s or smaller packets",
                p.rate_kbps,
                p.payload_len,
                (u32::from(p.payload_len) * 8).div_ceil(1000)
            ));
        }
        // Bound the packet count by shortening the test.
        let max_by_packets = (MAX_TEST_PACKETS as f64 / pps * 1000.0).floor() as u64;
        p.duration_ms = p.duration_ms.min(max_by_packets.max(1));
        Ok(p)
    }
}

fn hex_id(id: u64) -> String {
    format!("{id:016x}")
}

fn hex_key(pk: &[u8; 32]) -> String {
    pk.iter().map(|b| format!("{b:02x}")).collect()
}

/// Peer text made safe to keep and print: control characters (escape
/// sequences included) replaced, at most `max` characters.
pub fn clean_text(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// A peer's report for a test with `params` of which this node sent
/// `sent` packets, checked for what cannot be true, with `sent` as the
/// sent count and the loss, BER and bounds recomputed here.
pub fn check_report(
    params: &BertParams,
    sent: u64,
    mut r: BertReport,
) -> Result<BertReport, &'static str> {
    let max_packets = stats::packets_total(params);
    let (bits_per_packet, _) = run::tested_bits(params);
    let h = &r.errors_per_packet;
    let hist_sum = [h.one, h.two_to_seven, h.eight_to_63, h.sixty_four_plus]
        .iter()
        .try_fold(0u64, |a, &b| a.checked_add(b));
    let ok = r.params == *params
        && sent <= max_packets
        && r.packets_received <= sent
        && r.packets_errored <= r.packets_received
        && hist_sum == Some(r.packets_errored)
        && r.packets_received.checked_mul(bits_per_packet) == Some(r.bits_tested)
        && r.bit_errors <= r.bits_tested
        && r.bit_errors >= r.packets_errored
        && r.bursts <= r.bit_errors
        && r.max_burst_bits <= r.bit_errors
        && r.errored_seconds <= r.seconds
        && r.severely_errored_seconds <= r.errored_seconds
        && r.nic.len() <= run::MAX_NIC_ENTRIES;
    if !ok {
        return Err("the peer sent a report that cannot be true for this test");
    }
    r.packets_sent = Some(sent);
    r.packets_lost = sent
        .saturating_sub(r.packets_received)
        .saturating_sub(r.packets_header_errored);
    let (ber, lo, hi) = stats::ber_bounds(r.bit_errors, r.bits_tested);
    (r.ber, r.ber_lower_95, r.ber_upper_95) = (ber, lo, hi);
    for n in &mut r.nic {
        n.iface = clean_text(&n.iface, MAX_IFACE_LEN);
    }
    Ok(r)
}

fn random_id() -> Option<u64> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).ok()?;
    Some(u64::from_be_bytes(b))
}

/// A test this node started.
struct Outgoing {
    id: u64,
    peer: [u8; 32],
    /// The session's endpoint when the test began: the test stops if it
    /// changes.
    endpoint: SocketAddr,
    phase: BertPhase,
    params: BertParams,
    /// When the phase's current wait began, and how often its message went.
    since_ms: u64,
    tries: u32,
    sender: Option<Sender<Cmd>>,
    /// The first probe nonce. Random, so that only a peer that received a
    /// probe at the session's address can confirm one.
    nonce_base: u64,
    sent: u64,
    /// The sender's final figures, once it is done.
    end: Option<run::SendEnd>,
    last_progress_ms: u64,
    /// The peer's latest count of arrivals, and how many notes in a row
    /// have not raised it.
    received: u64,
    stale_notes: u32,
    abort_replies: u32,
    error: Option<String>,
    report: Option<BertReport>,
}

impl Outgoing {
    fn status(&self) -> BertStatus {
        BertStatus {
            id: hex_id(self.id),
            peer: hex_key(&self.peer),
            phase: self.phase,
            params: self.params,
            packets_sent: self.sent,
            error: self.error.clone(),
            report: self.report.clone(),
        }
    }

    fn live(&self) -> bool {
        !matches!(self.phase, BertPhase::Done | BertPhase::Failed)
    }
}

/// A test a peer started, this node receiving.
struct Incoming {
    id: u64,
    peer: [u8; 32],
    endpoint: SocketAddr,
    port: u16,
    params: BertParams,
    receiver: Option<Sender<Cmd>>,
    report: Option<BertReport>,
    done_ms: Option<u64>,
    /// Whether `Cmd::Finish` was already handed to the receiver thread.
    finish_sent: bool,
    /// Replies sent for this test besides progress notes.
    replies: u32,
}

impl Incoming {
    /// Count one more reply; false once the test has had its share.
    fn reply(&mut self) -> bool {
        self.replies += 1;
        self.replies <= MAX_REPLIES
    }
}

/// Every BERT on this node: owned by shard 0's `PeerManager`.
pub struct Bert {
    policy: BertPolicy,
    outgoing: Vec<Outgoing>,
    incoming: Option<Incoming>,
    /// When each peer's last incoming test ended.
    last_served: HashMap<[u8; 32], u64>,
    /// When each peer was last refused.
    last_refused: HashMap<[u8; 32], u64>,
    /// yipd's `listen` address: test sockets bind to its IP when specific.
    bind: Option<SocketAddr>,
    events_tx: Sender<Event>,
    events_rx: Receiver<Event>,
    outbox: Vec<([u8; 32], BertMsg)>,
}

impl Default for Bert {
    fn default() -> Self {
        let (events_tx, events_rx) = channel();
        Self {
            policy: BertPolicy::default(),
            outgoing: Vec::new(),
            incoming: None,
            last_served: HashMap::new(),
            last_refused: HashMap::new(),
            bind: None,
            events_tx,
            events_rx,
            outbox: Vec::new(),
        }
    }
}

impl Bert {
    pub fn policy(&self) -> BertPolicy {
        self.policy
    }

    /// New limits. Turning `bert_allow` off stops a test being received;
    /// the others keep the limits they were accepted under.
    pub fn set_policy(&mut self, policy: BertPolicy, now_ms: u64) {
        self.policy = policy;
        if !policy.allow && self.incoming.as_ref().is_some_and(|i| i.done_ms.is_none()) {
            self.abort_incoming("the peer turned bert_allow off", now_ms, true);
        }
    }

    /// yipd's `listen` address (test sockets bind to its IP when specific).
    pub fn set_bind(&mut self, listen: SocketAddr) {
        self.bind = Some(listen);
    }

    #[cfg(test)]
    pub(crate) fn bind_addr(&self) -> Option<SocketAddr> {
        self.bind
    }

    /// Stop test `id` (or the one running) on this node: as sender, or as
    /// receiver. The peer is told.
    pub fn stop(&mut self, id: Option<&str>, now_ms: u64) -> Result<String, String> {
        let want = match id {
            Some(s) => Some(
                u64::from_str_radix(s.trim(), 16)
                    .map_err(|_| format!("'{}' is not a test id", clean_text(s, 32)))?,
            ),
            None => None,
        };
        if let Some(i) = self
            .outgoing
            .iter()
            .rposition(|t| t.live() && want.is_none_or(|w| w == t.id))
        {
            let id = self.outgoing[i].id;
            self.fail(i, "stopped on this node (bert_stop)".into(), true);
            return Ok(format!("stopped test {} (sending)", hex_id(id)));
        }
        if let Some(id) = self
            .incoming
            .as_ref()
            .filter(|i| i.done_ms.is_none() && want.is_none_or(|w| w == i.id))
            .map(|i| i.id)
        {
            self.abort_incoming("the peer stopped the test (bert_stop)", now_ms, true);
            return Ok(format!("stopped test {} (receiving)", hex_id(id)));
        }
        Err("no bit error rate test is running".into())
    }

    /// Messages to seal and send, each to its peer.
    pub fn take_outbox(&mut self) -> Vec<([u8; 32], BertMsg)> {
        std::mem::take(&mut self.outbox)
    }

    fn send(&mut self, peer: [u8; 32], m: BertMsg) {
        self.outbox.push((peer, m));
    }

    /// Start a test to `peer`, reached directly at `endpoint`.
    pub fn start(
        &mut self,
        peer: [u8; 32],
        endpoint: SocketAddr,
        params: BertParams,
        now_ms: u64,
    ) -> Result<BertStatus, String> {
        if self.outgoing.iter().any(Outgoing::live) {
            return Err("a bit error rate test is already running from this node".into());
        }
        let params = self.policy.clamp(params)?;
        // Fail early where the sockets cannot exist.
        run::open_socket(endpoint.ip(), self.bind, params.transport)
            .map_err(|e| format!("cannot open a {} test socket: {e}", params.transport.name()))?;
        let id = random_id().ok_or("the OS random number generator failed")?;
        let t = Outgoing {
            id,
            peer,
            endpoint,
            phase: BertPhase::Negotiating,
            params,
            since_ms: now_ms,
            tries: 1,
            sender: None,
            nonce_base: 0,
            sent: 0,
            end: None,
            last_progress_ms: now_ms,
            received: 0,
            stale_notes: 0,
            abort_replies: 0,
            error: None,
            report: None,
        };
        let status = t.status();
        self.outgoing.push(t);
        if self.outgoing.len() > HISTORY {
            self.outgoing.remove(0);
        }
        self.send(peer, BertMsg::Request { id, params });
        Ok(status)
    }

    /// A test by id (16 hex digits), or the latest.
    pub fn status(&self, id: Option<&str>) -> Option<BertStatus> {
        match id {
            None => self.outgoing.last().map(Outgoing::status),
            Some(s) => {
                let id = u64::from_str_radix(s.trim(), 16).ok()?;
                self.outgoing
                    .iter()
                    .find(|t| t.id == id)
                    .map(Outgoing::status)
            }
        }
    }

    fn fail(&mut self, i: usize, reason: String, tell_peer: bool) {
        let t = &mut self.outgoing[i];
        if !t.live() {
            return;
        }
        if let Some(s) = t.sender.take() {
            let _ = s.send(Cmd::Abort);
        }
        t.phase = BertPhase::Failed;
        t.error = Some(reason.clone());
        let (peer, id) = (t.peer, t.id);
        if tell_peer {
            self.send(peer, BertMsg::Abort { id, reason });
        }
    }

    fn abort_incoming(&mut self, reason: &str, now_ms: u64, tell_peer: bool) {
        if let Some(inc) = self.incoming.take() {
            if let Some(r) = inc.receiver {
                let _ = r.send(Cmd::Abort);
            }
            if inc.done_ms.is_none() {
                self.last_served.insert(inc.peer, now_ms);
                if tell_peer {
                    self.send(
                        inc.peer,
                        BertMsg::Abort {
                            id: inc.id,
                            reason: reason.into(),
                        },
                    );
                }
            }
        }
    }

    /// A message from `peer`, over its authenticated control channel.
    /// `direct`: the session's committed endpoint, `None` for a relayed
    /// peer.
    pub fn on_msg(&mut self, peer: [u8; 32], direct: Option<SocketAddr>, m: BertMsg, now_ms: u64) {
        match m {
            BertMsg::Request { id, params } => self.on_request(peer, direct, id, params, now_ms),
            BertMsg::Finish {
                id,
                sent,
                elapsed_ms,
                send_errors,
            } => {
                if let Some(inc) = self
                    .incoming
                    .as_mut()
                    .filter(|i| i.id == id && i.peer == peer)
                {
                    if let Some(r) = inc.report.clone() {
                        if inc.reply() {
                            let report = Box::new(r);
                            self.send(peer, BertMsg::Report { id, report });
                        }
                    } else if !inc.finish_sent {
                        if let Some(rx) = &inc.receiver {
                            inc.finish_sent = true;
                            let _ = rx.send(Cmd::Finish {
                                sent,
                                elapsed_ms,
                                send_errors,
                            });
                        }
                    }
                }
            }
            BertMsg::Abort { id, reason } => {
                if self
                    .incoming
                    .as_ref()
                    .is_some_and(|i| i.id == id && i.peer == peer)
                {
                    self.abort_incoming("", now_ms, false);
                }
                if let Some(i) = self.find_out(peer, id) {
                    let reason = clean_text(&reason, MAX_PEER_TEXT);
                    self.fail(i, format!("the peer stopped the test: {reason}"), false);
                }
            }
            other => {
                let id = other.id();
                if let Some(i) = self.find_out(peer, id) {
                    self.on_answer(i, other, now_ms);
                }
            }
        }
    }

    /// The peer of incoming test `id`, if it is the current one.
    fn incoming_peer(&self, id: u64) -> Option<[u8; 32]> {
        self.incoming
            .as_ref()
            .filter(|i| i.id == id)
            .map(|i| i.peer)
    }

    fn find_out(&self, peer: [u8; 32], id: u64) -> Option<usize> {
        self.outgoing
            .iter()
            .position(|t| t.id == id && t.peer == peer)
    }

    fn on_request(
        &mut self,
        peer: [u8; 32],
        direct: Option<SocketAddr>,
        id: u64,
        params: BertParams,
        now_ms: u64,
    ) {
        // A repeated request gets the same answer, within the test's share.
        if let Some(inc) = self
            .incoming
            .as_mut()
            .filter(|i| i.id == id && i.peer == peer)
        {
            if inc.reply() {
                let m = BertMsg::Accept {
                    id,
                    port: inc.port,
                    params: inc.params,
                };
                self.send(peer, m);
            }
            return;
        }
        // At most one refusal per peer per REFUSE_EVERY_MS; the rest are
        // dropped (the initiator retries).
        if self
            .last_refused
            .get(&peer)
            .is_some_and(|&t| now_ms.saturating_sub(t) < REFUSE_EVERY_MS)
        {
            return;
        }
        self.last_refused.insert(peer, now_ms);
        let refuse = |reason: &str| BertMsg::Refuse {
            id,
            reason: reason.into(),
        };
        if !self.policy.allow {
            self.send(
                peer,
                refuse("the peer does not take part in bit error rate tests (bert_allow is off)"),
            );
            return;
        }
        let Some(endpoint) = direct else {
            self.send(
                peer,
                refuse("the peer reaches this node through a relay; a test needs a direct path"),
            );
            return;
        };
        if self.incoming.as_ref().is_some_and(|i| i.done_ms.is_none()) {
            self.send(peer, refuse("the peer is already receiving a test"));
            return;
        }
        if self
            .last_served
            .get(&peer)
            .is_some_and(|&t| now_ms.saturating_sub(t) < COOLDOWN_MS)
        {
            self.send(
                peer,
                refuse("too soon after the last test; try again in a few seconds"),
            );
            return;
        }
        let params = match self.policy.clamp(params) {
            Ok(p) => p,
            Err(e) => {
                self.send(peer, refuse(&e));
                return;
            }
        };
        let sock = match run::open_socket(endpoint.ip(), self.bind, params.transport) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!(
                    "the peer cannot open a {} test socket: {e}",
                    params.transport.name()
                );
                self.send(peer, refuse(&msg));
                return;
            }
        };
        let port = match sock.local_addr() {
            Ok(a) => a.port(),
            Err(e) => {
                self.send(peer, refuse(&format!("test socket: {e}")));
                return;
            }
        };
        // Drop a finished one still kept for its report.
        self.incoming = None;
        let (cmd_tx, cmd_rx) = channel();
        let events = self.events_tx.clone();
        let ip = endpoint.ip();
        let spawned = std::thread::Builder::new()
            .name("yipd-bert-rx".into())
            .spawn(move || run::receiver(sock, ip, id, params, cmd_rx, events));
        if let Err(e) = spawned {
            self.send(peer, refuse(&format!("cannot start the receiver: {e}")));
            return;
        }
        eprintln!(
            "yipd: bert: receiving test {} from {} ({} kbit/s for {} ms, {})",
            hex_id(id),
            hex_key(&peer),
            params.rate_kbps,
            params.duration_ms,
            params.pattern.name()
        );
        self.incoming = Some(Incoming {
            id,
            peer,
            endpoint,
            port,
            params,
            receiver: Some(cmd_tx),
            report: None,
            done_ms: None,
            finish_sent: false,
            replies: 1,
        });
        // A test that is accepted was not refused: let its end be refused
        // promptly if needed.
        self.last_refused.remove(&peer);
        self.send(peer, BertMsg::Accept { id, port, params });
    }

    fn on_answer(&mut self, i: usize, m: BertMsg, now_ms: u64) {
        let t = &mut self.outgoing[i];
        match m {
            BertMsg::Accept { id, port, params } => {
                if t.phase != BertPhase::Negotiating || t.sender.is_some() {
                    return;
                }
                // The peer may only lower what was asked, and must keep a valid
                // non-zero rate/duration (>= 1 packet/s) so the sender never
                // divides by zero.
                let asked = t.params;
                let ok = params.pattern == asked.pattern
                    && params.transport == asked.transport
                    && params.payload_len == asked.payload_len
                    && params.rate_kbps > 0
                    && params.rate_kbps <= asked.rate_kbps
                    && params.duration_ms > 0
                    && params.duration_ms <= asked.duration_ms
                    && stats::packets_per_sec(&params) >= 1.0
                    && port != 0;
                if !ok {
                    return self.fail(
                        i,
                        "the peer answered with parameters it may not set".into(),
                        true,
                    );
                }
                let Some(nonce_base) = random_id() else {
                    return self.fail(i, "the OS random number generator failed".into(), true);
                };
                t.params = params;
                t.nonce_base = nonce_base;
                let sock = match run::open_socket(t.endpoint.ip(), self.bind, params.transport) {
                    Ok(s) => s,
                    Err(e) => return self.fail(i, format!("test socket: {e}"), true),
                };
                // Only ever the session's own address (link-local scope kept).
                let target = run::target_for(t.endpoint, port);
                let (cmd_tx, cmd_rx) = channel();
                let events = self.events_tx.clone();
                let spawned = std::thread::Builder::new()
                    .name("yipd-bert-tx".into())
                    .spawn(move || {
                        run::sender(sock, target, id, nonce_base, params, cmd_rx, events)
                    });
                if let Err(e) = spawned {
                    return self.fail(i, format!("cannot start the sender: {e}"), true);
                }
                t.sender = Some(cmd_tx);
                t.since_ms = now_ms;
            }
            BertMsg::Refuse { reason, .. } => self.fail(
                i,
                format!("refused: {}", clean_text(&reason, MAX_PEER_TEXT)),
                false,
            ),
            BertMsg::ProbeSeen { nonce, .. } => {
                // A nonce we did not send: the peer never received a probe.
                let ours = nonce.wrapping_sub(t.nonce_base) < run::MAX_PROBES;
                if t.phase == BertPhase::Negotiating && ours {
                    if let Some(s) = &t.sender {
                        let _ = s.send(Cmd::Start);
                        t.phase = BertPhase::Running;
                        t.since_ms = now_ms;
                        t.last_progress_ms = now_ms;
                        t.stale_notes = 0;
                    }
                }
            }
            BertMsg::Progress { id, received } => {
                if t.phase == BertPhase::Failed {
                    // Our Abort was lost: the peer still holds its slot.
                    if t.abort_replies < MAX_REPLIES {
                        t.abort_replies += 1;
                        let (peer, reason) = (t.peer, t.error.clone().unwrap_or_default());
                        self.send(peer, BertMsg::Abort { id, reason });
                    }
                    return;
                }
                if t.phase != BertPhase::Running {
                    return;
                }
                t.last_progress_ms = now_ms;
                if received > t.received {
                    t.received = received;
                    t.stale_notes = 0;
                } else {
                    t.stale_notes += 1;
                    if t.stale_notes >= NO_RX_NOTES {
                        self.fail(
                            i,
                            format!(
                                "the peer has received none of the test packets in its last {NO_RX_NOTES} progress notes"
                            ),
                            true,
                        );
                    }
                }
            }
            BertMsg::Report { report, .. } => {
                // Only once our own count is final; a report sent earlier
                // comes again in answer to `Finish`.
                if t.phase == BertPhase::Collecting {
                    let (params, sent) = (t.params, t.end.map_or(t.sent, |e| e.sent));
                    match check_report(&params, sent, *report) {
                        Ok(mut r) => {
                            // The sender's own figures, not the peer's echo.
                            r.sender_elapsed_ms = t.end.map(|e| e.elapsed_ms);
                            r.packets_send_errors = t.end.map(|e| e.send_errors);
                            t.phase = BertPhase::Done;
                            t.report = Some(r);
                            t.sender = None;
                        }
                        Err(e) => self.fail(i, e.into(), true),
                    }
                }
            }
            BertMsg::Request { .. } | BertMsg::Finish { .. } | BertMsg::Abort { .. } => {}
        }
    }

    /// Drain thread events, resend and time out. `endpoint_of(peer)`: the
    /// peer's committed endpoint while its session is established and
    /// direct, else `None`.
    pub fn tick(&mut self, now_ms: u64, endpoint_of: impl Fn(&[u8; 32]) -> Option<SocketAddr>) {
        while let Ok(ev) = self.events_rx.try_recv() {
            self.on_event(ev, now_ms);
        }
        // Sessions that changed under a test end it.
        for i in 0..self.outgoing.len() {
            let t = &self.outgoing[i];
            if t.live() && endpoint_of(&t.peer) != Some(t.endpoint) {
                self.fail(
                    i,
                    "the session to the peer changed (dropped, roamed or relayed)".into(),
                    true,
                );
            }
        }
        let (changed, expired) = match &self.incoming {
            Some(inc) => (
                inc.done_ms.is_none() && endpoint_of(&inc.peer) != Some(inc.endpoint),
                inc.done_ms
                    .is_some_and(|d| now_ms.saturating_sub(d) >= REPORT_KEEP_MS),
            ),
            None => (false, false),
        };
        if changed {
            self.abort_incoming("the session changed", now_ms, true);
        } else if expired {
            self.incoming = None;
        }
        // Resends and timeouts.
        for i in 0..self.outgoing.len() {
            let t = &mut self.outgoing[i];
            let waited = now_ms.saturating_sub(t.since_ms);
            match t.phase {
                BertPhase::Negotiating if t.sender.is_none() => {
                    if waited >= REQUEST_EVERY_MS * u64::from(t.tries) {
                        if t.tries >= REQUEST_TRIES {
                            self.fail(
                                i,
                                "the peer did not answer (a yipd without bit error rate tests, or unreachable)".into(),
                                false,
                            );
                        } else {
                            t.tries += 1;
                            let (peer, id, params) = (t.peer, t.id, t.params);
                            self.send(peer, BertMsg::Request { id, params });
                        }
                    }
                }
                BertPhase::Negotiating => {
                    if waited >= PROBE_TIMEOUT_MS {
                        self.fail(i, "the peer never confirmed our probes".into(), true);
                    }
                }
                BertPhase::Running => {
                    if now_ms.saturating_sub(t.last_progress_ms) >= PROGRESS_TIMEOUT_MS {
                        self.fail(
                            i,
                            format!(
                                "no progress note from the peer for {} s",
                                PROGRESS_TIMEOUT_MS / 1000
                            ),
                            true,
                        );
                    }
                }
                BertPhase::Collecting => {
                    if waited >= FINISH_EVERY_MS * u64::from(t.tries) {
                        if t.tries >= FINISH_TRIES {
                            self.fail(i, "the peer's report never arrived".into(), true);
                        } else {
                            t.tries += 1;
                            let (peer, id, sent) = (t.peer, t.id, t.sent);
                            let end = t.end.unwrap_or_default();
                            self.send(
                                peer,
                                BertMsg::Finish {
                                    id,
                                    sent,
                                    elapsed_ms: Some(end.elapsed_ms),
                                    send_errors: Some(end.send_errors),
                                },
                            );
                        }
                    }
                }
                BertPhase::Done | BertPhase::Failed => {}
            }
        }
    }

    fn on_event(&mut self, ev: Event, now_ms: u64) {
        match ev {
            Event::ProbeSeen { id, nonce } => {
                if let Some(inc) = self.incoming.as_mut().filter(|i| i.id == id) {
                    if inc.reply() {
                        let peer = inc.peer;
                        self.send(peer, BertMsg::ProbeSeen { id, nonce });
                    }
                }
            }
            Event::Received { id, received } => {
                if let Some(peer) = self.incoming_peer(id) {
                    self.send(peer, BertMsg::Progress { id, received });
                }
            }
            Event::Report { id, report } => {
                let Some(inc) = self.incoming.as_mut().filter(|i| i.id == id) else {
                    return;
                };
                inc.report = Some((*report).clone());
                inc.receiver = None;
                inc.done_ms = Some(now_ms);
                let peer = inc.peer;
                self.last_served.insert(peer, now_ms);
                eprintln!(
                    "yipd: bert: test {} done: {} bits, {} errors, {} lost",
                    hex_id(id),
                    report.bits_tested,
                    report.bit_errors,
                    report.packets_lost
                );
                self.send(peer, BertMsg::Report { id, report });
            }
            Event::Sent { id, sent } => {
                if let Some(t) = self.outgoing.iter_mut().find(|t| t.id == id) {
                    t.sent = sent;
                }
            }
            Event::Done { id, end } => {
                let Some(i) = self.outgoing.iter().position(|t| t.id == id) else {
                    return;
                };
                let t = &mut self.outgoing[i];
                if t.phase != BertPhase::Running {
                    return;
                }
                t.sent = end.sent;
                t.end = Some(end);
                t.phase = BertPhase::Collecting;
                t.since_ms = now_ms;
                t.tries = 1;
                t.sender = None;
                let peer = t.peer;
                self.send(
                    peer,
                    BertMsg::Finish {
                        id,
                        sent: end.sent,
                        elapsed_ms: Some(end.elapsed_ms),
                        send_errors: Some(end.send_errors),
                    },
                );
            }
            Event::Failed { id, reason } => {
                if let Some(i) = self.outgoing.iter().position(|t| t.id == id) {
                    self.fail(i, reason, true);
                } else if self.incoming.as_ref().is_some_and(|i| i.id == id) {
                    self.abort_incoming(&reason, now_ms, true);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
