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
//!   confirmed, over the same channel, that it got a probe sent there. The
//!   receiver never sends test traffic at all, and its answers are small
//!   and one per request, so nothing in the exchange amplifies.
//! - **Time.** The sender stops when the peer's progress reports stop, when
//!   the session changes, and at the test's end; the receiver stops by itself
//!   shortly after the longest the test can run.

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
/// Initiator: stop streaming when the peer's progress is this stale.
const PROGRESS_TIMEOUT_MS: u64 = 5_000;
/// Initiator: resend `Finish` this often, this many times.
const FINISH_EVERY_MS: u64 = 1_000;
const FINISH_TRIES: u32 = 10;
/// Tests kept for `bert_status`.
const HISTORY: usize = 8;
/// Responder: keep a finished report this long for repeated `Finish`es.
const REPORT_KEEP_MS: u64 = 60_000;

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
        // Bound the packet count by shortening the test.
        let pps = stats::packets_per_sec(&p);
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
    last_progress_ms: u64,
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
}

/// Every BERT on this node: owned by shard 0's `PeerManager`.
pub struct Bert {
    policy: BertPolicy,
    outgoing: Vec<Outgoing>,
    incoming: Option<Incoming>,
    /// When each peer's last incoming test ended.
    last_served: HashMap<[u8; 32], u64>,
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

    pub fn set_policy(&mut self, policy: BertPolicy) {
        self.policy = policy;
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
        run::open_socket(endpoint.ip(), params.transport)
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
            last_progress_ms: now_ms,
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
            BertMsg::Finish { id, sent } => {
                if let Some(inc) = self
                    .incoming
                    .as_mut()
                    .filter(|i| i.id == id && i.peer == peer)
                {
                    if let Some(r) = &inc.report {
                        let report = Box::new(r.clone());
                        self.send(peer, BertMsg::Report { id, report });
                    } else if let Some(rx) = &inc.receiver {
                        let _ = rx.send(Cmd::Finish { sent });
                    }
                }
            }
            BertMsg::Abort { id, .. } => {
                if self
                    .incoming
                    .as_ref()
                    .is_some_and(|i| i.id == id && i.peer == peer)
                {
                    self.abort_incoming("", now_ms, false);
                }
                if let Some(i) = self.find_out(peer, id) {
                    self.fail(i, "the peer stopped the test".into(), false);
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
        // A repeated request gets the same answer.
        if let Some(inc) = self
            .incoming
            .as_ref()
            .filter(|i| i.id == id && i.peer == peer)
        {
            let m = BertMsg::Accept {
                id,
                port: inc.port,
                params: inc.params,
            };
            self.send(peer, m);
            return;
        }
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
        let sock = match run::open_socket(endpoint.ip(), params.transport) {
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
        });
        self.send(peer, BertMsg::Accept { id, port, params });
    }

    fn on_answer(&mut self, i: usize, m: BertMsg, now_ms: u64) {
        let t = &mut self.outgoing[i];
        match m {
            BertMsg::Accept { id, port, params } => {
                if t.phase != BertPhase::Negotiating || t.sender.is_some() {
                    return;
                }
                // The peer may only lower what was asked.
                let asked = t.params;
                let ok = params.pattern == asked.pattern
                    && params.transport == asked.transport
                    && params.payload_len == asked.payload_len
                    && params.rate_kbps <= asked.rate_kbps
                    && params.duration_ms <= asked.duration_ms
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
                let sock = match run::open_socket(t.endpoint.ip(), params.transport) {
                    Ok(s) => s,
                    Err(e) => return self.fail(i, format!("test socket: {e}"), true),
                };
                // Only ever the session's own address.
                let target = SocketAddr::new(run::canonical(t.endpoint.ip()), port);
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
            BertMsg::Refuse { reason, .. } => self.fail(i, format!("refused: {reason}"), false),
            BertMsg::ProbeSeen { nonce, .. } => {
                // A nonce we did not send: the peer never received a probe.
                let ours = nonce.wrapping_sub(t.nonce_base) < run::MAX_PROBES;
                if t.phase == BertPhase::Negotiating && ours {
                    if let Some(s) = &t.sender {
                        let _ = s.send(Cmd::Start);
                        t.phase = BertPhase::Running;
                        t.since_ms = now_ms;
                        t.last_progress_ms = now_ms;
                    }
                }
            }
            BertMsg::Progress { .. } => t.last_progress_ms = now_ms,
            BertMsg::Report { report, .. } => {
                if matches!(t.phase, BertPhase::Running | BertPhase::Collecting) {
                    t.phase = BertPhase::Done;
                    t.report = Some(*report);
                    t.sender = None;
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
                        self.fail(i, "the peer stopped reporting progress".into(), true);
                    }
                }
                BertPhase::Collecting => {
                    if waited >= FINISH_EVERY_MS * u64::from(t.tries) {
                        if t.tries >= FINISH_TRIES {
                            self.fail(i, "the peer's report never arrived".into(), true);
                        } else {
                            t.tries += 1;
                            let (peer, id, sent) = (t.peer, t.id, t.sent);
                            self.send(peer, BertMsg::Finish { id, sent });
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
                if let Some(peer) = self.incoming_peer(id) {
                    self.send(peer, BertMsg::ProbeSeen { id, nonce });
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
            Event::Done { id, sent } => {
                let Some(i) = self.outgoing.iter().position(|t| t.id == id) else {
                    return;
                };
                let t = &mut self.outgoing[i];
                if t.phase != BertPhase::Running {
                    return;
                }
                t.sent = sent;
                t.phase = BertPhase::Collecting;
                t.since_ms = now_ms;
                t.tries = 1;
                t.sender = None;
                let peer = t.peer;
                self.send(peer, BertMsg::Finish { id, sent });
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
