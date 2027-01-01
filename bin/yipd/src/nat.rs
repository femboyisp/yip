//! NAT behaviour discovery and symmetric-NAT port prediction (#568).
//!
//! [`NatProber`] classifies the NAT in front of this node's UDP socket the
//! way RFC 5780 does, against the rendezvous server: it sends
//! [`Message::Reflect`] probes and reads back the address each one was seen
//! from ([`Message::Reflected`]). The server answers from its main address,
//! and, when run with `--nat-alt-port` / `--nat-alt-ip`, from a second port
//! and a second IP address. RFC 4787 names what is measured:
//!
//! - **Mapping**: does the NAT keep one public address for every
//!   destination (endpoint-independent, a "cone"), or give each destination
//!   address, or each address and port, its own ("symmetric")? Probes to the
//!   other port, the other IP, and both, compared with the main address's
//!   answer.
//! - **Filtering**: what may send to that public address? The main address
//!   is asked to answer from the other IP (a reply through means
//!   endpoint-independent filtering, a full cone) and from the other port (a
//!   reply through means at most address-dependent filtering). Both are sent
//!   before anything goes to those addresses, so the NAT has no flow toward
//!   them yet; a reply that does not arrive counts as filtered only if the
//!   main address answered a probe in the same window.
//!
//! The probes run in three short phases, each probe sent at most
//! [`ATTEMPTS`] times [`RETRY_MS`] apart:
//!
//! 1. *base*: one probe to the main address; its answer says which other
//!    addresses the server has (an address of a peer or another relay, or a
//!    private one from a public server, is never probed);
//! 2. *filtering*: change-IP and change-port probes, plus a control probe;
//! 3. *mapping*: probes to the other port, the other IP and both, in that
//!    order and back to back, so a NAT that hands out ports in sequence
//!    shows its step ("delta") across three new mappings.
//!
//! What the answers can and cannot show:
//!
//! - A filtering answer that gets through may only show a flow toward that
//!   address still open from an earlier run (or an earlier process on the
//!   same port). An open filter is therefore *provisional* until a run with
//!   nothing sent to the other addresses for [`FILTER_QUIET_MS`] confirms
//!   it, and the peer manager acts on it only then
//!   ([`NatResult::trusted_filtering`]).
//! - A filtering answer that does not arrive counts as filtered only if the
//!   control probe was answered and the same address reached us after we
//!   sent to it (its mapping probe); otherwise it may have been lost, and
//!   the filtering is unknown.
//! - One mapping toward another port of the same address does not tell an
//!   endpoint-independent mapping from an address-dependent one: without an
//!   answer from the other IP address the mapping is unknown.
//!
//! A run takes about two seconds. Lost answers are retried after
//! [`SOON_MS`] (a lost control answer before anything goes to the other
//! addresses; lost mapping answers with a mapping-only run). A base probe
//! every [`RECHECK_MS`] starts a full run when the public address moved, and
//! the full run repeats every [`FULL_RECHECK_MS`] ([`FILTER_QUIET_MS`] after
//! a provisional result). An answer is taken only from the address it was
//! asked to come from, with the transaction id of its probe.
//!
//! The other half is prediction: a node behind a symmetric NAT publishes the
//! public addresses its last three new mappings got, in a signed message of
//! their own ([`yip_rendezvous::NatObservations`]), and a peer behind a
//! cone NAT that filters by port opens its own NAT toward the ports that
//! come next ([`Prediction`]).

use std::net::{IpAddr, SocketAddr};

use yip_proto::control::{NatProbeResult, NatStatus};
use yip_rendezvous::{Message, CHANGE_IP, CHANGE_PORT};

/// Gap between sends of an unanswered probe.
pub const RETRY_MS: u64 = 250;
/// Sends of one probe, at most.
pub const ATTEMPTS: u32 = 4;
/// How long a phase waits for its answers.
pub const PHASE_MS: u64 = RETRY_MS * ATTEMPTS as u64;
/// How often a classified node checks that its public address still holds.
pub const RECHECK_MS: u64 = 5 * 60_000;
/// How long nothing must have gone to the server's other addresses before a
/// filtering probe's answer from one of them shows an open filter rather
/// than a flow still open toward it (NAT UDP timeouts are 2 to 5 minutes).
pub const FILTER_QUIET_MS: u64 = 10 * 60_000;
/// How often the full classification repeats.
pub const FULL_RECHECK_MS: u64 = 30 * 60_000;
/// Wait before retrying a run that lost answers.
pub const SOON_MS: u64 = 30_000;
/// Soon retries in a row, at most.
pub const SOON_RETRIES: u32 = 3;
/// First wait before probing a server that did not answer again; doubled
/// per unanswered run up to [`NO_ANSWER_MAX_MS`].
pub const NO_ANSWER_RETRY_MS: u64 = 30_000;
/// Longest wait between runs against a server that does not answer.
pub const NO_ANSWER_MAX_MS: u64 = 10 * 60_000;

/// The largest port step between consecutive mappings that is predicted.
pub const MAX_PREDICT_DELTA: i32 = 64;
/// Ports a peer opens toward per prediction round: the next
/// `PREDICT_PORTS` steps after the last observed mapping.
pub const PREDICT_PORTS: usize = 16;
/// Gap between two prediction datagrams (20 per second, all peers together).
pub const PREDICT_INTERVAL_MS: u64 = 50;

/// RFC 4787 mapping behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    /// One public address for every destination.
    EndpointIndependent,
    /// A public address per destination IP address.
    AddressDependent,
    /// A public address per destination IP address and port.
    AddressAndPortDependent,
    /// Per destination; only the other IP address was probed, so which of
    /// the two is not known.
    Dependent,
    Unknown,
}

impl Mapping {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint_independent",
            Self::AddressDependent => "address_dependent",
            Self::AddressAndPortDependent => "address_and_port_dependent",
            Self::Dependent => "endpoint_dependent",
            Self::Unknown => "unknown",
        }
    }

    /// Whether each destination gets its own public address (symmetric).
    pub fn is_dependent(self) -> bool {
        matches!(
            self,
            Self::AddressDependent | Self::AddressAndPortDependent | Self::Dependent
        )
    }
}

/// RFC 4787 filtering behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filtering {
    /// Anyone may send to the public address.
    EndpointIndependent,
    /// Any port of an address the node has sent to.
    AddressDependent,
    /// Only the address and port the node has sent to.
    AddressAndPortDependent,
    /// Another port of the same address got through; the server has no
    /// other IP address, so whether any address would is not known.
    NotPortDependent,
    Unknown,
}

impl Filtering {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint_independent",
            Self::AddressDependent => "address_dependent",
            Self::AddressAndPortDependent => "address_and_port_dependent",
            Self::NotPortDependent => "not_port_dependent",
            Self::Unknown => "unknown",
        }
    }
}

/// The classic name for a mapping and filtering pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    /// The public address is the socket's own address.
    None,
    FullCone,
    AddressRestricted,
    PortRestricted,
    /// Endpoint-independent mapping, filtering not fully known.
    Cone,
    Symmetric,
    Unknown,
}

impl NatType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FullCone => "full_cone",
            Self::AddressRestricted => "address_restricted",
            Self::PortRestricted => "port_restricted",
            Self::Cone => "cone",
            Self::Symmetric => "symmetric",
            Self::Unknown => "unknown",
        }
    }
}

/// One probe's purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Test {
    /// To the main address: the public address, and the server's others.
    Base,
    /// Answer from the other IP address (filtering).
    ChangeIp,
    /// Answer from the other port (filtering).
    ChangePort,
    /// To the main address during the filtering phase: the path still works.
    Control,
    /// To the other port (mapping).
    MapOtherPort,
    /// To the other IP address (mapping).
    MapOtherIp,
    /// To the other IP address and port (mapping).
    MapOtherBoth,
}

impl Test {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::ChangeIp => "change_ip",
            Self::ChangePort => "change_port",
            Self::Control => "control",
            Self::MapOtherPort => "map_other_port",
            Self::MapOtherIp => "map_other_ip",
            Self::MapOtherBoth => "map_other_both",
        }
    }
}

#[derive(Debug, Clone)]
struct Probe {
    test: Test,
    txid: [u8; 8],
    dst: SocketAddr,
    change: u8,
    /// Where the answer must come from.
    reply_from: SocketAddr,
    sent: u32,
    next_ms: u64,
    mapped: Option<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Base,
    Filter,
    Mapping,
    /// A base probe checking the public address.
    Recheck,
    Done,
}

/// What a finished run found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatResult {
    pub nat_type: NatType,
    pub mapping: Mapping,
    pub filtering: Filtering,
    /// The public address the main server address saw.
    pub mapped: Option<SocketAddr>,
    /// The public addresses of the run's new mappings, in the order they
    /// were made.
    pub observations: Vec<SocketAddr>,
    /// The port step between the last two new mappings.
    pub port_delta: Option<i32>,
    /// Three new mappings with one step: the next ports can be predicted.
    pub predictable: bool,
    /// The filtering lets more in than a port-restricted cone, but flows
    /// toward the server's other addresses may still have been open (the
    /// first run after start, or one within [`FILTER_QUIET_MS`] of an
    /// earlier probe to them): not acted on until a later run confirms it.
    pub provisional: bool,
    /// Why parts of the result are unknown or provisional.
    pub reason: Option<String>,
    pub at_ms: u64,
}

impl NatResult {
    /// The filtering to act on: a provisional open filter counts as unknown.
    pub fn trusted_filtering(&self) -> Filtering {
        if self.provisional {
            Filtering::Unknown
        } else {
            self.filtering
        }
    }
}

/// Which probes a run sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunKind {
    /// Base, filtering and mapping.
    Full,
    /// Base and mapping again, keeping the last filtering probes: after
    /// mapping probes went unanswered.
    MappingOnly,
}

/// The NAT classifier: a pure state machine the peer manager drives with
/// the clock, feeds answers to, and sends probes for.
pub struct NatProber {
    server: Option<SocketAddr>,
    phase: Phase,
    phase_ms: u64,
    probes: Vec<Probe>,
    other_port: Option<u16>,
    other_ip: Option<IpAddr>,
    /// The relay named an address of a peer or relay (or an unusable one)
    /// as its other address this run.
    other_refused: bool,
    result: Option<NatResult>,
    /// When the next run (or recheck) starts, and what it is.
    next_run_ms: Option<u64>,
    next_kind: RunKind,
    kind: RunKind,
    /// When the next full run is due.
    next_full_ms: u64,
    /// When this server was first probed.
    since_ms: u64,
    /// When a probe last went to one of the server's other addresses.
    last_alt_send_ms: Option<u64>,
    /// Whether the kept filtering probes ran with no flow toward the other
    /// addresses possibly open.
    filter_clean: bool,
    /// Runs retried soon in a row (a lost answer).
    soon_retries: u32,
    /// Unanswered runs in a row against this server.
    misses: u32,
    finished: bool,
    /// A late reply arrived in `Phase::Done` for a previously unanswered
    /// probe: re-run classification on the next `poll`.
    reclassify: bool,
    txid: Box<dyn FnMut() -> [u8; 8] + Send>,
}

impl Default for NatProber {
    fn default() -> Self {
        Self::new()
    }
}

fn os_txid() -> [u8; 8] {
    let mut b = [0u8; 8];
    // A txid only matches an answer to its probe; without the OS RNG a
    // clock-derived one still does that.
    if getrandom::fill(&mut b).is_err() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        b = (t as u64).to_le_bytes();
    }
    b
}

/// Whether filtering `f` lets in more than a port-restricted cone.
fn permissive(f: Filtering) -> bool {
    matches!(
        f,
        Filtering::EndpointIndependent | Filtering::AddressDependent | Filtering::NotPortDependent
    )
}

impl NatProber {
    pub fn new() -> Self {
        Self::with_txids(Box::new(os_txid))
    }

    /// A prober drawing transaction ids from `txid` (tests).
    pub fn with_txids(txid: Box<dyn FnMut() -> [u8; 8] + Send>) -> Self {
        Self {
            server: None,
            phase: Phase::Idle,
            phase_ms: 0,
            probes: Vec::new(),
            other_port: None,
            other_ip: None,
            other_refused: false,
            result: None,
            next_run_ms: None,
            next_kind: RunKind::Full,
            kind: RunKind::Full,
            next_full_ms: 0,
            since_ms: 0,
            last_alt_send_ms: None,
            filter_clean: false,
            soon_retries: 0,
            misses: 0,
            finished: false,
            reclassify: false,
            txid,
        }
    }

    /// Probe `server` (the primary UDP relay), or nothing. A new server
    /// starts a new run at once and drops the old result.
    pub fn set_server(&mut self, server: Option<SocketAddr>, now_ms: u64) {
        if server == self.server {
            return;
        }
        *self = Self {
            server,
            next_run_ms: server.map(|_| now_ms),
            since_ms: now_ms,
            txid: std::mem::replace(&mut self.txid, Box::new(os_txid)),
            ..Self::new()
        };
    }

    pub fn server(&self) -> Option<SocketAddr> {
        self.server
    }

    pub fn result(&self) -> Option<&NatResult> {
        self.result.as_ref()
    }

    #[cfg(test)]
    pub fn set_result_for_test(&mut self, r: NatResult) {
        self.result = Some(r);
    }

    /// Whether [`poll`](Self::poll) has anything to do: a run or recheck
    /// in progress, or one due to start.
    pub fn wants_poll(&self, now_ms: u64) -> bool {
        self.server.is_some()
            && (self.reclassify
                || !matches!(self.phase, Phase::Idle | Phase::Done)
                || self.next_run_ms.is_some_and(|t| now_ms >= t))
    }

    /// Whether a run is in progress.
    pub fn probing(&self) -> bool {
        matches!(self.phase, Phase::Base | Phase::Filter | Phase::Mapping)
    }

    /// Whether a run finished (with a new result) since the last call.
    pub fn take_finished(&mut self) -> bool {
        std::mem::take(&mut self.finished)
    }

    /// The server's other addresses, which answers may come from (and
    /// probes go to): the other port, the other IP, and both.
    pub fn other_addrs(&self) -> Vec<SocketAddr> {
        let Some(s) = self.server else {
            return Vec::new();
        };
        let mut v = Vec::with_capacity(3);
        if let Some(p) = self.other_port {
            v.push(SocketAddr::new(s.ip(), p));
        }
        if let Some(ip) = self.other_ip {
            v.push(SocketAddr::new(ip, s.port()));
            if let Some(p) = self.other_port {
                v.push(SocketAddr::new(ip, p));
            }
        }
        v
    }

    fn probe(&mut self, test: Test, dst: SocketAddr, change: u8, reply_from: SocketAddr) {
        let txid = (self.txid)();
        self.probes.push(Probe {
            test,
            txid,
            dst,
            change,
            reply_from,
            sent: 0,
            next_ms: 0,
            mapped: None,
        });
    }

    fn enter(&mut self, phase: Phase, now_ms: u64) {
        self.phase = phase;
        self.phase_ms = now_ms;
    }

    fn start_run(&mut self, kind: RunKind, now_ms: u64) {
        let Some(s) = self.server else { return };
        // A mapping-only run keeps the filtering probes it does not repeat.
        let keep = |t: Test| {
            kind == RunKind::MappingOnly
                && matches!(t, Test::ChangeIp | Test::ChangePort | Test::Control)
        };
        self.probes.retain(|p| keep(p.test));
        self.kind = kind;
        self.other_port = None;
        self.other_ip = None;
        self.other_refused = false;
        self.reclassify = false;
        self.probe(Test::Base, s, 0, s);
        self.enter(Phase::Base, now_ms);
    }

    fn start_recheck(&mut self, now_ms: u64) {
        let Some(s) = self.server else { return };
        self.reclassify = false;
        self.probes.retain(|p| p.test != Test::Base);
        self.probe(Test::Base, s, 0, s);
        self.enter(Phase::Recheck, now_ms);
    }

    fn get(&self, test: Test) -> Option<&Probe> {
        self.probes.iter().find(|p| p.test == test)
    }

    fn answered(&self, test: Test) -> Option<SocketAddr> {
        self.get(test).and_then(|p| p.mapped)
    }

    fn phase_tests(&self) -> &'static [Test] {
        match self.phase {
            Phase::Base | Phase::Recheck => &[Test::Base],
            Phase::Filter => &[Test::ChangeIp, Test::ChangePort, Test::Control],
            Phase::Mapping => &[Test::MapOtherPort, Test::MapOtherIp, Test::MapOtherBoth],
            Phase::Idle | Phase::Done => &[],
        }
    }

    /// Advance the run: send due probes into `out` (destination and
    /// message) and move between phases. `is_local` says whether an address
    /// is this node's own socket address (no NAT in front of it); `refuse`
    /// whether an address the server names as its other one must not be
    /// probed (a peer's or another relay's).
    pub fn poll(
        &mut self,
        now_ms: u64,
        is_local: &dyn Fn(SocketAddr) -> bool,
        refuse: &dyn Fn(SocketAddr) -> bool,
        out: &mut Vec<(SocketAddr, Message)>,
    ) {
        let Some(server) = self.server else {
            return;
        };
        match self.phase {
            Phase::Idle | Phase::Done => {
                if self.phase == Phase::Done && self.reclassify {
                    self.reclassify = false;
                    self.finish(now_ms, is_local);
                    return;
                }
                if self.next_run_ms.is_some_and(|t| now_ms >= t) {
                    self.next_run_ms = None;
                    let kind = std::mem::replace(&mut self.next_kind, RunKind::Full);
                    if self.result.is_none()
                        || self.phase == Phase::Idle
                        || kind == RunKind::MappingOnly
                        || now_ms >= self.next_full_ms
                    {
                        self.start_run(kind, now_ms);
                    } else {
                        self.start_recheck(now_ms);
                    }
                } else {
                    return;
                }
            }
            _ => {}
        }
        let tests = self.phase_tests();
        let all_answered = self
            .probes
            .iter()
            .filter(|p| tests.contains(&p.test))
            .all(|p| p.mapped.is_some());
        let timed_out = now_ms.saturating_sub(self.phase_ms) >= PHASE_MS;
        if all_answered || timed_out {
            self.next_phase(now_ms, is_local, refuse);
            if matches!(self.phase, Phase::Done | Phase::Idle) {
                return;
            }
        }
        let tests = self.phase_tests();
        let mut alt_sent = false;
        for p in &mut self.probes {
            if !tests.contains(&p.test) || p.mapped.is_some() || p.sent >= ATTEMPTS {
                continue;
            }
            if now_ms < p.next_ms {
                continue;
            }
            p.sent += 1;
            p.next_ms = now_ms.saturating_add(RETRY_MS);
            alt_sent |= p.dst != server;
            out.push((
                p.dst,
                Message::Reflect {
                    txid: p.txid,
                    change: p.change,
                },
            ));
        }
        if alt_sent {
            self.last_alt_send_ms = Some(now_ms);
        }
    }

    /// Drop the server's other addresses that must not be probed: one of
    /// another family, a private one from a public server, or one `refuse`
    /// names (a peer's or another relay's address).
    fn check_other_addrs(&mut self, s: SocketAddr, refuse: &dyn Fn(SocketAddr) -> bool) {
        if let Some(p) = self.other_port {
            if refuse(SocketAddr::new(s.ip(), p)) {
                self.other_port = None;
                self.other_refused = true;
            }
        }
        if let Some(ip) = self.other_ip {
            let usable = ip.is_ipv4() == s.is_ipv4()
                && (crate::membership::publishable_ip(ip)
                    || !crate::membership::publishable_ip(s.ip()));
            let refused = refuse(SocketAddr::new(ip, s.port()))
                || self
                    .other_port
                    .is_some_and(|p| refuse(SocketAddr::new(ip, p)));
            if !usable || refused {
                self.other_ip = None;
                self.other_refused = true;
            }
        }
    }

    fn next_phase(
        &mut self,
        now_ms: u64,
        is_local: &dyn Fn(SocketAddr) -> bool,
        refuse: &dyn Fn(SocketAddr) -> bool,
    ) {
        let Some(s) = self.server else { return };
        match self.phase {
            Phase::Base => {
                if self.answered(Test::Base).is_none() {
                    self.no_answer(now_ms);
                    return;
                }
                self.misses = 0;
                self.check_other_addrs(s, refuse);
                if self.other_port.is_none() && self.other_ip.is_none() {
                    self.probes.retain(|p| p.test == Test::Base);
                    self.finish(now_ms, is_local);
                    return;
                }
                if self.kind == RunKind::MappingOnly {
                    self.enter_mapping(s, now_ms);
                    return;
                }
                // Filtering first: nothing has gone to the other addresses
                // in this run yet, so only the NAT's filter (and flows an
                // earlier run left open, see `filter_clean`) decides what
                // gets through.
                self.filter_clean = now_ms.saturating_sub(self.since_ms) >= FILTER_QUIET_MS
                    && self
                        .last_alt_send_ms
                        .is_none_or(|t| now_ms.saturating_sub(t) >= FILTER_QUIET_MS);
                if let Some(ip) = self.other_ip {
                    self.probe(Test::ChangeIp, s, CHANGE_IP, SocketAddr::new(ip, s.port()));
                }
                if let Some(p) = self.other_port {
                    self.probe(Test::ChangePort, s, CHANGE_PORT, SocketAddr::new(s.ip(), p));
                }
                self.probe(Test::Control, s, 0, s);
                self.enter(Phase::Filter, now_ms);
            }
            Phase::Filter => {
                if self.answered(Test::Control).is_none() && self.soon_retries < SOON_RETRIES {
                    // The path broke down meanwhile: what did not arrive
                    // says nothing. Retry soon, before anything goes to the
                    // other addresses.
                    self.soon_retries += 1;
                    self.phase = if self.result.is_some() {
                        Phase::Done
                    } else {
                        Phase::Idle
                    };
                    self.next_kind = RunKind::Full;
                    self.next_run_ms = Some(now_ms.saturating_add(SOON_MS));
                    return;
                }
                self.enter_mapping(s, now_ms);
            }
            Phase::Mapping => self.finish(now_ms, is_local),
            Phase::Recheck => {
                let moved = match (self.answered(Test::Base), &self.result) {
                    (Some(now), Some(r)) => r.mapped != Some(now),
                    // Unanswered: keep the result, check again later.
                    _ => false,
                };
                if moved {
                    self.start_run(RunKind::Full, now_ms);
                } else {
                    self.phase = Phase::Done;
                    self.schedule_recheck(now_ms);
                }
            }
            Phase::Idle | Phase::Done => {}
        }
    }

    fn enter_mapping(&mut self, s: SocketAddr, now_ms: u64) {
        if let Some(p) = self.other_port {
            let a = SocketAddr::new(s.ip(), p);
            self.probe(Test::MapOtherPort, a, 0, a);
        }
        if let Some(ip) = self.other_ip {
            let a = SocketAddr::new(ip, s.port());
            self.probe(Test::MapOtherIp, a, 0, a);
            if let Some(p) = self.other_port {
                let a = SocketAddr::new(ip, p);
                self.probe(Test::MapOtherBoth, a, 0, a);
            }
        }
        self.enter(Phase::Mapping, now_ms);
    }

    fn schedule_recheck(&mut self, now_ms: u64) {
        self.next_kind = RunKind::Full;
        self.next_run_ms = Some(now_ms.saturating_add(RECHECK_MS).min(self.next_full_ms));
    }

    fn no_answer(&mut self, now_ms: u64) {
        self.misses = self.misses.saturating_add(1);
        let wait = NO_ANSWER_RETRY_MS
            .saturating_mul(1u64 << self.misses.saturating_sub(1).min(8))
            .min(NO_ANSWER_MAX_MS);
        self.phase = if self.result.is_some() {
            Phase::Done
        } else {
            Phase::Idle
        };
        self.next_kind = RunKind::Full;
        self.next_run_ms = Some(now_ms.saturating_add(wait));
    }

    fn finish(&mut self, now_ms: u64, is_local: &dyn Fn(SocketAddr) -> bool) {
        let (r, incomplete) = self.classify(now_ms, is_local);
        let provisional = r.provisional;
        self.result = Some(r);
        self.finished = true;
        self.phase = Phase::Done;
        if incomplete && self.soon_retries < SOON_RETRIES {
            self.soon_retries += 1;
            self.next_kind = RunKind::MappingOnly;
            self.next_run_ms = Some(now_ms.saturating_add(SOON_MS));
            if provisional {
                self.next_full_ms = now_ms.saturating_add(FILTER_QUIET_MS);
            }
            return;
        }
        self.soon_retries = 0;
        // An open filter is confirmed by a full run once flows toward the
        // other addresses have expired; otherwise the full run repeats
        // every FULL_RECHECK_MS.
        self.next_full_ms = now_ms.saturating_add(if provisional {
            FILTER_QUIET_MS
        } else {
            FULL_RECHECK_MS
        });
        self.schedule_recheck(now_ms);
    }

    /// The result of the probes held, and whether a mapping probe went
    /// unanswered (worth a retry).
    fn classify(&self, now_ms: u64, is_local: &dyn Fn(SocketAddr) -> bool) -> (NatResult, bool) {
        let mut reasons: Vec<&str> = Vec::new();
        let base = self.answered(Test::Base);
        let tested = |t: Test| self.get(t).is_some();
        let map_tests = [Test::MapOtherPort, Test::MapOtherIp, Test::MapOtherBoth];
        let fresh: Vec<SocketAddr> = map_tests.iter().filter_map(|t| self.answered(*t)).collect();
        let incomplete = map_tests
            .iter()
            .any(|t| tested(*t) && self.answered(*t).is_none());
        if self.other_refused {
            reasons.push(
                "the server named an address of a peer or relay, or an unusable one, as its \
                 other address: not probed",
            );
        }

        let mapping = match base {
            None => Mapping::Unknown,
            Some(m1) => {
                let diff = |t: Test| self.answered(t).map(|o| o != m1);
                let (p, i, b) = (
                    diff(Test::MapOtherPort),
                    diff(Test::MapOtherIp),
                    diff(Test::MapOtherBoth),
                );
                if p == Some(true) {
                    Mapping::AddressAndPortDependent
                } else if i == Some(true) || b == Some(true) {
                    if p == Some(false) {
                        Mapping::AddressDependent
                    } else {
                        Mapping::Dependent
                    }
                } else if i == Some(false) || b == Some(false) {
                    // Another IP address got the same mapping: so does every
                    // destination.
                    Mapping::EndpointIndependent
                } else {
                    if self.other_port.is_none() && self.other_ip.is_none() {
                        reasons.push(
                            "the rendezvous server has no other address \
                             (yip-rendezvous --nat-alt-port / --nat-alt-ip)",
                        );
                    } else if self.other_ip.is_none() {
                        reasons.push(
                            "the server has no other IP address: one mapping toward another \
                             port of the same address does not show whether other addresses \
                             get it too",
                        );
                    } else {
                        reasons
                            .push("the mapping probes to the other IP address were not answered");
                    }
                    Mapping::Unknown
                }
            }
        };
        if incomplete && mapping != Mapping::Unknown {
            reasons.push("some mapping probes were not answered: checked again soon");
        }

        // An answer that did not arrive counts as filtered only if the main
        // address answered meanwhile and the same address reached us once we
        // had sent to it (its mapping probe): otherwise it may have been lost.
        let control = self.answered(Test::Control).is_some();
        let got = |t: Test| tested(t).then(|| self.answered(t).is_some());
        let confirmed = |map: Test| control && self.answered(map).is_some();
        let (ci, cp) = (got(Test::ChangeIp), got(Test::ChangePort));
        let ip_filtered = ci == Some(false) && confirmed(Test::MapOtherIp);
        let port_filtered = cp == Some(false) && confirmed(Test::MapOtherPort);
        let filtering = match (ci, cp) {
            (Some(true), _) => Filtering::EndpointIndependent,
            (_, Some(true)) if ip_filtered => Filtering::AddressDependent,
            (_, Some(true)) => {
                if ci.is_none() {
                    reasons.push("the server has no other IP address to tell a full cone apart");
                } else {
                    reasons.push("the answer from the other IP address did not arrive: maybe lost");
                }
                Filtering::NotPortDependent
            }
            (_, Some(false)) if port_filtered => Filtering::AddressAndPortDependent,
            (None, None) => Filtering::Unknown,
            _ => {
                if !control {
                    reasons.push("the server stopped answering during the filtering probes");
                } else if cp.is_none() {
                    reasons.push("the server has no other port to tell port filtering apart");
                } else {
                    reasons.push(
                        "an answer from another server address did not arrive, and that \
                         address was not confirmed to reach this node: maybe lost",
                    );
                }
                Filtering::Unknown
            }
        };
        let provisional = permissive(filtering) && !self.filter_clean;
        if provisional {
            reasons.push(
                "open filtering is provisional: flows toward the server's other addresses may \
                 still have been open; confirmed by a later run",
            );
        }

        let nat_type = match (base, mapping) {
            (Some(m), _) if is_local(m) => NatType::None,
            (_, Mapping::EndpointIndependent) => match filtering {
                Filtering::EndpointIndependent => NatType::FullCone,
                Filtering::AddressDependent => NatType::AddressRestricted,
                Filtering::AddressAndPortDependent => NatType::PortRestricted,
                Filtering::NotPortDependent | Filtering::Unknown => NatType::Cone,
            },
            (_, m) if m.is_dependent() => NatType::Symmetric,
            _ => NatType::Unknown,
        };

        let (port_delta, predictable) = if mapping.is_dependent() && fresh.len() >= 2 {
            let steps: Vec<i32> = fresh
                .windows(2)
                .map(|w| i32::from(w[1].port()) - i32::from(w[0].port()))
                .collect();
            if let Some(&d) = steps.last() {
                let one_ip = fresh.iter().all(|a| a.ip() == fresh[0].ip());
                let ok = fresh.len() >= 3
                    && one_ip
                    && steps.iter().all(|s| *s == d)
                    && d != 0
                    && d.abs() <= MAX_PREDICT_DELTA;
                (Some(d), ok)
            } else {
                (None, false)
            }
        } else {
            (None, false)
        };
        if mapping.is_dependent() && !predictable {
            reasons.push("the new mappings' ports do not follow one step: not predicted");
        }

        let r = NatResult {
            nat_type,
            mapping,
            filtering,
            mapped: base,
            observations: if mapping.is_dependent() {
                fresh
            } else {
                Vec::new()
            },
            port_delta,
            predictable,
            provisional,
            reason: (!reasons.is_empty()).then(|| reasons.join("; ")),
            at_ms: now_ms,
        };
        (r, incomplete)
    }

    /// Take an answer from `src`. Returns whether it answered a probe of
    /// ours: the transaction id must be one, and `src` the address that
    /// probe asked the answer to come from.
    pub fn on_reflected(&mut self, src: SocketAddr, msg: &Message) -> bool {
        let Message::Reflected {
            txid,
            applied,
            observed,
            other_port,
            other_ip,
        } = msg
        else {
            return false;
        };
        let src = SocketAddr::new(src.ip().to_canonical(), src.port());
        let Some(p) = self.probes.iter_mut().find(|p| p.txid == *txid) else {
            return false;
        };
        if src != p.reply_from || *applied != p.change {
            return false;
        }
        let observed = SocketAddr::new(observed.ip().to_canonical(), observed.port());
        let was_unanswered = p.mapped.is_none();
        p.mapped = Some(observed);
        if self.phase == Phase::Done && was_unanswered {
            self.reclassify = true;
        }
        if p.test == Test::Base && self.phase == Phase::Base {
            self.other_port =
                other_port.filter(|port| Some(*port) != self.server.map(|s| s.port()));
            self.other_ip = other_ip.filter(|ip| Some(*ip) != self.server.map(|s| s.ip()));
        }
        true
    }

    /// The status for `yipctl nat` / `yipctl status`. `server_up`: the relay
    /// answers its other messages (so silence means it predates #568).
    pub fn status(&self, now_ms: u64, server_up: bool, prediction: bool) -> NatStatus {
        let state = if self.server.is_none() {
            "unavailable"
        } else if self.probing() && self.result.is_none() {
            "probing"
        } else if self.result.is_some() {
            "done"
        } else if self.misses > 0 {
            "no_answer"
        } else {
            "not_started"
        };
        let mut st = NatStatus {
            state: state.to_string(),
            nat_type: NatType::Unknown.as_str().to_string(),
            mapping: Mapping::Unknown.as_str().to_string(),
            filtering: Filtering::Unknown.as_str().to_string(),
            server: self.server,
            prediction_enabled: prediction,
            ..NatStatus::default()
        };
        if let Some(r) = &self.result {
            st.nat_type = r.nat_type.as_str().to_string();
            st.mapping = r.mapping.as_str().to_string();
            st.filtering = r.filtering.as_str().to_string();
            st.mapped = r.mapped;
            st.port_delta = r.port_delta;
            st.predictable = r.predictable;
            st.provisional = r.provisional;
            st.reason.clone_from(&r.reason);
            st.age_ms = Some(now_ms.saturating_sub(r.at_ms));
        } else if state == "no_answer" {
            st.reason = Some(if server_up {
                "the rendezvous server answers but not NAT probes (yip-rendezvous before #568)"
                    .to_string()
            } else {
                "the rendezvous server does not answer".to_string()
            });
        } else if state == "unavailable" {
            st.reason = Some("no UDP rendezvous server configured".to_string());
        }
        st.probes = self
            .probes
            .iter()
            .map(|p| NatProbeResult {
                test: p.test.as_str().to_string(),
                to: p.dst,
                reply_from: p.reply_from,
                sent: p.sent,
                answered: p.mapped.is_some(),
                mapped: p.mapped,
            })
            .collect();
        st
    }
}

/// Where a peer behind a symmetric NAT will probably appear next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prediction {
    pub ip: IpAddr,
    /// The first and last observed mappings' ports.
    pub first_port: u16,
    pub last_port: u16,
    pub delta: i32,
}

/// Most ports predicted between the relay's mapping of a peer and its first
/// observation: flows the peer opened before its mapping probes, such as its
/// first handshake toward us (see [`Prediction::targets_after`]).
pub const MAX_GAP_PORTS: usize = 4;

impl Prediction {
    /// From a peer's published observations, if they are three or more new
    /// mappings on `observed_ip` (where the relay saw the peer) with one
    /// step. Anything else is not predicted.
    pub fn from_observations(observations: &[SocketAddr], observed_ip: IpAddr) -> Option<Self> {
        if observations.len() < 3 {
            return None;
        }
        let ip = observations[0].ip().to_canonical();
        if ip != observed_ip.to_canonical()
            || observations.iter().any(|o| o.ip().to_canonical() != ip)
        {
            return None;
        }
        let steps: Vec<i32> = observations
            .windows(2)
            .map(|w| i32::from(w[1].port()) - i32::from(w[0].port()))
            .collect();
        let delta = steps[0];
        if delta == 0 || delta.abs() > MAX_PREDICT_DELTA || steps.iter().any(|s| *s != delta) {
            return None;
        }
        Some(Self {
            ip,
            first_port: observations[0].port(),
            last_port: observations[observations.len() - 1].port(),
            delta,
        })
    }

    /// `n` addresses where the peer's flow toward us probably is. A peer
    /// opens that flow when it learns our address, often before its mapping
    /// probes run: then its port lies between `seen_port` (the relay's
    /// mapping of it, made first) and the first observation. Those ports
    /// come first (at most [`MAX_GAP_PORTS`]), then the ones after the last
    /// observation.
    pub fn targets_after(&self, seen_port: u16, n: usize) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(n);
        let (seen, first) = (i64::from(seen_port), i64::from(self.first_port));
        let d = i64::from(self.delta);
        if (first - seen) * d > 0 {
            let mut p = seen + d;
            while (first - p) * d > 0 && out.len() < MAX_GAP_PORTS.min(n) {
                if let Some(port) = u16::try_from(p).ok().filter(|p| *p >= 1024) {
                    out.push(SocketAddr::new(self.ip, port));
                }
                p += d;
            }
        }
        let rest = n - out.len();
        out.extend(self.targets(rest));
        out
    }

    /// The next `n` addresses in the sequence, stopping at the port range's
    /// ends (ports below 1024 are never predicted).
    pub fn targets(&self, n: usize) -> Vec<SocketAddr> {
        (1..=n)
            .map_while(|k| {
                let port = i64::from(self.last_port) + i64::from(self.delta) * k as i64;
                u16::try_from(port)
                    .ok()
                    .filter(|p| *p >= 1024)
                    .map(|p| SocketAddr::new(self.ip, p))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    const SERVER: &str = "198.51.100.1:51821";
    const ALT_PORT: u16 = 51822;
    const ALT_IP: &str = "198.51.100.2";

    fn prober() -> NatProber {
        let mut n = 0u64;
        let mut p = NatProber::with_txids(Box::new(move || {
            n += 1;
            n.to_be_bytes()
        }));
        p.set_server(Some(a(SERVER)), 0);
        p
    }

    fn not_local(_: SocketAddr) -> bool {
        false
    }

    fn never(_: SocketAddr) -> bool {
        false
    }

    /// Whether a NAT lets in an answer from an address, given where it sent.
    type Filter = Box<dyn Fn(SocketAddr, &[SocketAddr]) -> bool>;

    /// A simulated NAT in front of the prober, and the server behind it.
    struct Net {
        /// Public address the NAT gives the flow to `dst`.
        map: Box<dyn Fn(SocketAddr) -> SocketAddr>,
        /// Whether the NAT lets in an answer from `from`, given the
        /// destinations sent to so far.
        filter: Filter,
        alt_port: Option<u16>,
        alt_ip: Option<IpAddr>,
        sent_to: Vec<SocketAddr>,
        /// Drop every answer from the main address after this many.
        main_answers: Option<usize>,
    }

    impl Net {
        fn new(
            map: impl Fn(SocketAddr) -> SocketAddr + 'static,
            filter: impl Fn(SocketAddr, &[SocketAddr]) -> bool + 'static,
        ) -> Self {
            Self {
                map: Box::new(map),
                filter: Box::new(filter),
                alt_port: Some(ALT_PORT),
                alt_ip: Some(ALT_IP.parse().unwrap()),
                sent_to: Vec::new(),
                main_answers: None,
            }
        }

        /// Run the prober to its result, at 10 ms ticks.
        fn run(&mut self, p: &mut NatProber) -> NatResult {
            self.run_from(p, 0, 10_000, &never).expect("no result").1
        }

        /// Run the prober from `start` until its next result or `end`, at
        /// 10 ms ticks: when the result came, and the result.
        fn run_from(
            &mut self,
            p: &mut NatProber,
            start: u64,
            end: u64,
            refuse: &dyn Fn(SocketAddr) -> bool,
        ) -> Option<(u64, NatResult)> {
            let mut now = start;
            while now < end {
                let mut out = Vec::new();
                p.poll(now, &not_local, refuse, &mut out);
                for (dst, m) in out {
                    self.deliver(p, dst, &m);
                }
                if p.take_finished() {
                    return Some((now, p.result().cloned().unwrap()));
                }
                now += 10;
            }
            None
        }

        fn deliver(&mut self, p: &mut NatProber, dst: SocketAddr, m: &Message) {
            let Message::Reflect { txid, change } = m else {
                panic!("not a probe")
            };
            if !self.sent_to.contains(&dst) {
                self.sent_to.push(dst);
            }
            let server = a(SERVER);
            let mut applied = 0;
            let mut from = dst;
            if change & CHANGE_PORT != 0 && self.alt_port.is_some() && dst.port() != ALT_PORT {
                applied |= CHANGE_PORT;
                from.set_port(ALT_PORT);
            }
            if change & CHANGE_IP != 0 && self.alt_ip.is_some_and(|ip| ip != dst.ip()) {
                applied |= CHANGE_IP;
                from.set_ip(self.alt_ip.unwrap());
            }
            if dst == server {
                if let Some(n) = &mut self.main_answers {
                    if *n == 0 {
                        return;
                    }
                    *n -= 1;
                }
            }
            if !(self.filter)(from, &self.sent_to) {
                return;
            }
            let reply = Message::Reflected {
                txid: *txid,
                applied,
                observed: (self.map)(dst),
                other_port: self.alt_port,
                other_ip: self.alt_ip,
            };
            assert!(p.on_reflected(from, &reply));
        }
    }

    const PUBLIC: &str = "203.0.113.5:443";

    fn eim(_: SocketAddr) -> SocketAddr {
        a(PUBLIC)
    }
    fn eif(_: SocketAddr, _: &[SocketAddr]) -> bool {
        true
    }
    fn adf(from: SocketAddr, sent: &[SocketAddr]) -> bool {
        sent.iter().any(|s| s.ip() == from.ip())
    }
    fn apdf(from: SocketAddr, sent: &[SocketAddr]) -> bool {
        sent.contains(&from)
    }

    /// A NAT that hands out ports in sequence, one per destination.
    fn sequential() -> impl Fn(SocketAddr) -> SocketAddr {
        let order = std::cell::RefCell::new(Vec::<SocketAddr>::new());
        move |dst| {
            let mut o = order.borrow_mut();
            let i = o.iter().position(|d| *d == dst).unwrap_or_else(|| {
                o.push(dst);
                o.len() - 1
            });
            SocketAddr::new(a(PUBLIC).ip(), 20_000 + u16::try_from(i).unwrap())
        }
    }

    #[test]
    fn full_cone() {
        let r = Net::new(eim, eif).run(&mut prober());
        assert_eq!(r.nat_type, NatType::FullCone);
        assert_eq!(r.mapping, Mapping::EndpointIndependent);
        assert_eq!(r.filtering, Filtering::EndpointIndependent);
        assert_eq!(r.mapped, Some(a(PUBLIC)));
        assert!(r.observations.is_empty());
        // The first run after start cannot rule out open flows.
        assert!(r.provisional);
    }

    #[test]
    fn address_restricted() {
        let r = Net::new(eim, adf).run(&mut prober());
        assert_eq!(r.nat_type, NatType::AddressRestricted);
        assert_eq!(r.filtering, Filtering::AddressDependent);
    }

    #[test]
    fn port_restricted() {
        let r = Net::new(eim, apdf).run(&mut prober());
        assert_eq!(r.nat_type, NatType::PortRestricted);
        assert_eq!(r.filtering, Filtering::AddressAndPortDependent);
        assert_eq!(r.mapping, Mapping::EndpointIndependent);
    }

    #[test]
    fn sequential_symmetric_is_predictable() {
        let r = Net::new(sequential(), apdf).run(&mut prober());
        assert_eq!(r.nat_type, NatType::Symmetric);
        assert_eq!(r.mapping, Mapping::AddressAndPortDependent);
        assert_eq!(r.filtering, Filtering::AddressAndPortDependent);
        assert_eq!(r.port_delta, Some(1));
        assert!(r.predictable);
        let ports: Vec<u16> = r.observations.iter().map(|o| o.port()).collect();
        assert_eq!(ports, [20_001, 20_002, 20_003]);
        let pred = Prediction::from_observations(&r.observations, a(PUBLIC).ip()).unwrap();
        assert_eq!(
            pred.targets(2),
            [a("203.0.113.5:20004"), a("203.0.113.5:20005")]
        );
    }

    #[test]
    fn random_symmetric_is_not_predicted() {
        let ports = [40_000u16, 1_234, 55_555, 9_999];
        let r = Net::new(
            move |dst| {
                let i = [SERVER, "198.51.100.1:51822", "198.51.100.2:51821"]
                    .iter()
                    .position(|s| a(s) == dst)
                    .unwrap_or(3);
                SocketAddr::new(a(PUBLIC).ip(), ports[i])
            },
            apdf,
        )
        .run(&mut prober());
        assert_eq!(r.nat_type, NatType::Symmetric);
        assert!(!r.predictable);
        assert!(r.reason.unwrap().contains("not predicted"));
    }

    #[test]
    fn address_dependent_mapping() {
        // Same public address for another port, another for another IP.
        let r = Net::new(
            |dst: SocketAddr| {
                if dst.ip() == a(SERVER).ip() {
                    a(PUBLIC)
                } else {
                    a("203.0.113.5:30000")
                }
            },
            apdf,
        )
        .run(&mut prober());
        assert_eq!(r.mapping, Mapping::AddressDependent);
        assert_eq!(r.nat_type, NatType::Symmetric);
    }

    #[test]
    fn no_nat() {
        let mut p = prober();
        let mut net = Net::new(eim, eif);
        let mut now = 0;
        let local = |x: SocketAddr| x == a(PUBLIC);
        loop {
            let mut out = Vec::new();
            p.poll(now, &local, &never, &mut out);
            for (dst, m) in out {
                net.deliver(&mut p, dst, &m);
            }
            if p.take_finished() {
                break;
            }
            now += 10;
        }
        assert_eq!(p.result().unwrap().nat_type, NatType::None);
    }

    /// One server IP, two ports: full cone and address-restricted look
    /// alike, and the result says so rather than guessing. Nor does one
    /// mapping toward another port show the mapping toward other addresses.
    #[test]
    fn without_another_ip_neither_mapping_nor_full_cone_is_claimed() {
        let mut net = Net::new(eim, adf);
        net.alt_ip = None;
        let r = net.run(&mut prober());
        assert_eq!(r.mapping, Mapping::Unknown);
        assert_eq!(r.filtering, Filtering::NotPortDependent);
        assert_eq!(r.nat_type, NatType::Unknown);
        assert!(r.reason.unwrap().contains("no other IP"));
        // Port filtering is still told apart with one IP.
        let mut net = Net::new(eim, apdf);
        net.alt_ip = None;
        let r = net.run(&mut prober());
        assert_eq!(r.filtering, Filtering::AddressAndPortDependent);
        assert_eq!(r.mapping, Mapping::Unknown);
    }

    /// The other IP address never answers (a firewall in front of it): the
    /// same mapping toward the other port is no proof of a cone.
    #[test]
    fn a_silent_other_ip_leaves_the_mapping_unknown() {
        let alt_ip: IpAddr = ALT_IP.parse().unwrap();
        let r = Net::new(eim, move |from: SocketAddr, sent: &[SocketAddr]| {
            from.ip() != alt_ip && sent.contains(&from)
        })
        .run(&mut prober());
        assert_eq!(r.mapping, Mapping::Unknown);
        assert_eq!(r.nat_type, NatType::Unknown);
        assert!(r
            .reason
            .unwrap()
            .contains("other IP address were not answered"));
    }

    #[test]
    fn a_server_without_other_addresses_gives_only_the_public_address() {
        let mut net = Net::new(eim, eif);
        net.alt_ip = None;
        net.alt_port = None;
        let r = net.run(&mut prober());
        assert_eq!(r.nat_type, NatType::Unknown);
        assert_eq!(r.mapped, Some(a(PUBLIC)));
        assert!(r.reason.unwrap().contains("--nat-alt-port"));
    }

    /// The change probes must go out before any probe to the other
    /// addresses, or a port-restricted NAT would let their answers in.
    #[test]
    fn filtering_probes_precede_any_send_to_the_other_addresses() {
        let mut p = prober();
        let mut net = Net::new(eim, apdf);
        let mut first_other = None;
        let mut change_sent = 0;
        let mut now = 0;
        while !p.take_finished() {
            let mut out = Vec::new();
            p.poll(now, &not_local, &never, &mut out);
            for (dst, m) in out {
                if matches!(m, Message::Reflect { change, .. } if change != 0) {
                    assert!(
                        first_other.is_none(),
                        "a change probe after a mapping probe"
                    );
                    change_sent += 1;
                }
                if dst != a(SERVER) && first_other.is_none() {
                    first_other = Some(now);
                }
                net.deliver(&mut p, dst, &m);
            }
            now += 10;
        }
        assert!(change_sent >= 2);
        assert!(first_other.is_some());
    }

    /// A lost answer is not filtering: when the control probe goes
    /// unanswered nothing goes to the other addresses, and the run is
    /// retried soon.
    #[test]
    fn a_silent_server_during_filtering_retries_before_any_mapping_probe() {
        let mut p = prober();
        let mut net = Net::new(eim, apdf);
        net.main_answers = Some(1); // the base probe only
        assert!(net.run_from(&mut p, 0, 3_000, &never).is_none());
        assert!(
            net.sent_to.iter().all(|d| *d == a(SERVER)),
            "no mapping probe after a lost control answer: {:?}",
            net.sent_to
        );
        net.main_answers = None;
        let (at, r) = net
            .run_from(&mut p, 3_000, 3_000 + SOON_MS + 5_000, &never)
            .expect("retried soon");
        assert!(at >= SOON_MS);
        assert_eq!(r.nat_type, NatType::PortRestricted);
    }

    /// An answer from the other port that never arrives, from a port that
    /// never answered anything (its mapping probe neither): lost, not
    /// filtered.
    #[test]
    fn an_unconfirmed_missing_answer_is_unknown_filtering() {
        let r = Net::new(eim, |from: SocketAddr, sent: &[SocketAddr]| {
            from.port() != ALT_PORT && sent.contains(&from)
        })
        .run(&mut prober());
        assert_eq!(r.filtering, Filtering::Unknown, "{r:?}");
        assert_ne!(r.nat_type, NatType::PortRestricted);
        assert!(r.reason.unwrap().contains("maybe lost"));
    }

    /// Flows toward the server's other addresses left open by an earlier
    /// process on this port make a port-restricted NAT answer like a full
    /// cone: the first result is provisional, not acted on, and a full run
    /// once those flows have expired gives the real filtering.
    #[test]
    fn an_open_filter_is_provisional_until_a_quiet_run_confirms_it() {
        let mut p = prober();
        let mut net = Net::new(eim, apdf);
        net.sent_to = vec![
            a("198.51.100.1:51822"),
            a("198.51.100.2:51821"),
            a("198.51.100.2:51822"),
        ];
        let (at, r) = net.run_from(&mut p, 0, 10_000, &never).unwrap();
        assert_eq!(r.nat_type, NatType::FullCone);
        assert!(r.provisional);
        assert_eq!(r.trusted_filtering(), Filtering::Unknown);
        assert!(r.reason.as_deref().unwrap().contains("provisional"));
        assert!(p.status(at, true, true).provisional);

        // The flows expire; nothing goes to the other addresses before the
        // quiet period is over (rechecks go to the main address only).
        net.sent_to.clear();
        let (at2, r2) = net
            .run_from(&mut p, at + 10, at + FILTER_QUIET_MS + 10_000, &never)
            .expect("a full run after the quiet period");
        assert!(at2 >= at + FILTER_QUIET_MS);
        assert_eq!(r2.nat_type, NatType::PortRestricted);
        assert!(!r2.provisional);
        assert_eq!(r2.trusted_filtering(), Filtering::AddressAndPortDependent);
    }

    /// A full cone found with nothing sent to the other addresses for the
    /// quiet period is trusted.
    #[test]
    fn a_quiet_full_run_trusts_an_open_filter() {
        let mut p = prober();
        let mut net = Net::new(eim, eif);
        let (at, r) = net.run_from(&mut p, 0, 10_000, &never).unwrap();
        assert!(r.provisional);
        let (_, r2) = net
            .run_from(&mut p, at + 10, at + FILTER_QUIET_MS + 10_000, &never)
            .unwrap();
        assert_eq!(r2.nat_type, NatType::FullCone);
        assert!(!r2.provisional);
        assert_eq!(r2.trusted_filtering(), Filtering::EndpointIndependent);
    }

    /// The server names a peer's address (or a private one) as its other
    /// address: nothing goes there, and the result says why.
    #[test]
    fn a_peer_or_private_address_named_as_the_other_one_is_never_probed() {
        let peer = a("198.51.100.2:51821");
        let mut p = prober();
        let mut net = Net::new(eim, apdf);
        let refuse = move |x: SocketAddr| x == peer;
        let (_, r) = net.run_from(&mut p, 0, 10_000, &refuse).unwrap();
        assert!(
            !net.sent_to.iter().any(|d| d.ip() == peer.ip()),
            "{:?}",
            net.sent_to
        );
        assert!(r.reason.unwrap().contains("peer or relay"));

        let mut net = Net::new(eim, apdf);
        net.alt_ip = Some("10.0.0.2".parse().unwrap());
        let mut p = prober();
        let (_, r) = net.run_from(&mut p, 0, 10_000, &never).unwrap();
        assert!(!net.sent_to.iter().any(|d| d.ip().to_string() == "10.0.0.2"));
        assert!(r.reason.unwrap().contains("peer or relay"));
    }

    #[test]
    fn answers_from_the_wrong_address_or_with_a_foreign_txid_are_ignored() {
        let mut p = prober();
        let mut out = Vec::new();
        p.poll(0, &not_local, &never, &mut out);
        let Message::Reflect { txid, .. } = out[0].1 else {
            panic!()
        };
        let reply = |txid| Message::Reflected {
            txid,
            applied: 0,
            observed: a(PUBLIC),
            other_port: None,
            other_ip: None,
        };
        assert!(!p.on_reflected(a("198.51.100.66:51821"), &reply(txid)));
        assert!(!p.on_reflected(a(SERVER), &reply([0xee; 8])));
        assert!(!p.on_reflected(a(SERVER), &Message::NotFound { node: [0; 16] }));
        assert!(p.on_reflected(a(SERVER), &reply(txid)));
    }

    #[test]
    fn probes_are_retried_then_the_server_is_left_alone_for_a_while() {
        let mut p = prober();
        let mut sent = 0;
        let mut now = 0;
        while now <= PHASE_MS + 10 {
            let mut out = Vec::new();
            p.poll(now, &not_local, &never, &mut out);
            sent += out.len();
            now += 10;
        }
        assert_eq!(sent, ATTEMPTS as usize);
        let st = p.status(now, true, true);
        assert_eq!(st.state, "no_answer");
        assert!(st.reason.unwrap().contains("before #568"));
        let mut out = Vec::new();
        p.poll(now + NO_ANSWER_RETRY_MS - 100, &not_local, &never, &mut out);
        assert!(out.is_empty());
        p.poll(now + NO_ANSWER_RETRY_MS + 10, &not_local, &never, &mut out);
        assert_eq!(out.len(), 1, "probed again after the back-off");
    }

    #[test]
    fn a_moved_public_address_starts_a_new_run() {
        let mut p = prober();
        let r = Net::new(eim, apdf).run(&mut p);
        assert_eq!(r.nat_type, NatType::PortRestricted);
        let t = r.at_ms + RECHECK_MS;
        let mut out = Vec::new();
        p.poll(t, &not_local, &never, &mut out);
        assert_eq!(out.len(), 1, "one recheck probe");
        let Message::Reflect { txid, .. } = out[0].1 else {
            panic!()
        };
        // Same address: nothing changes until the next recheck.
        assert!(p.on_reflected(
            a(SERVER),
            &Message::Reflected {
                txid,
                applied: 0,
                observed: a(PUBLIC),
                other_port: Some(ALT_PORT),
                other_ip: Some(ALT_IP.parse().unwrap()),
            }
        ));
        out.clear();
        p.poll(t + 10, &not_local, &never, &mut out);
        assert!(out.is_empty() && !p.probing());
        // Moved: a full run.
        let t = t + 10 + RECHECK_MS;
        p.poll(t, &not_local, &never, &mut out);
        let Message::Reflect { txid, .. } = out[0].1 else {
            panic!()
        };
        assert!(p.on_reflected(
            a(SERVER),
            &Message::Reflected {
                txid,
                applied: 0,
                observed: a("203.0.113.5:2000"),
                other_port: Some(ALT_PORT),
                other_ip: Some(ALT_IP.parse().unwrap()),
            }
        ));
        out.clear();
        p.poll(t + 10, &not_local, &never, &mut out);
        assert!(p.probing(), "a new run");
    }

    #[test]
    fn status_before_and_after() {
        let p = NatProber::new();
        assert_eq!(p.status(0, false, true).state, "unavailable");
        let mut p = prober();
        assert_eq!(p.status(0, true, true).state, "not_started");
        let _ = Net::new(eim, apdf).run(&mut p);
        let st = p.status(5_000, true, false);
        assert_eq!(st.state, "done");
        assert_eq!(st.nat_type, "port_restricted");
        assert_eq!(st.mapping, "endpoint_independent");
        assert_eq!(st.filtering, "address_and_port_dependent");
        assert_eq!(st.mapped, Some(a(PUBLIC)));
        assert!(!st.prediction_enabled);
        let tests: Vec<&str> = st.probes.iter().map(|p| p.test.as_str()).collect();
        assert_eq!(
            tests,
            [
                "base",
                "change_ip",
                "change_port",
                "control",
                "map_other_port",
                "map_other_ip",
                "map_other_both"
            ]
        );
        let change_port = &st.probes[2];
        assert!(!change_port.answered, "the port-restricted NAT dropped it");
        assert_eq!(change_port.reply_from, a("198.51.100.1:51822"));
    }

    #[test]
    fn prediction_needs_three_steps_alike_on_the_relay_seen_ip() {
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let obs = |ports: &[u16]| -> Vec<SocketAddr> {
            ports.iter().map(|p| SocketAddr::new(ip, *p)).collect()
        };
        let p = Prediction::from_observations(&obs(&[20_001, 20_003, 20_005]), ip).unwrap();
        assert_eq!(p.delta, 2);
        assert_eq!(p.targets(1), [SocketAddr::new(ip, 20_007)]);
        let down = Prediction::from_observations(&obs(&[30_000, 29_999, 29_998]), ip).unwrap();
        assert_eq!(down.targets(1), [SocketAddr::new(ip, 29_997)]);
        assert!(Prediction::from_observations(&obs(&[20_001, 20_002]), ip).is_none());
        assert!(Prediction::from_observations(&obs(&[20_001, 20_002, 20_004]), ip).is_none());
        assert!(Prediction::from_observations(&obs(&[20_001, 20_001, 20_001]), ip).is_none());
        assert!(Prediction::from_observations(&obs(&[1_000, 2_000, 3_000]), ip).is_none());
        // Signed for another IP than the relay sees the peer at: no spray.
        let other: IpAddr = "198.51.100.99".parse().unwrap();
        assert!(Prediction::from_observations(&obs(&[20_001, 20_002, 20_003]), other).is_none());
        // Never past the port range, never below 1024.
        // The relay saw the peer at 20_000 and it was mapped 20_002.. by its
        // probes: its flow toward us is probably at 20_001.
        let p = Prediction::from_observations(&obs(&[20_002, 20_003, 20_004]), ip).unwrap();
        let ports = |v: Vec<SocketAddr>| v.iter().map(|a| a.port()).collect::<Vec<_>>();
        assert_eq!(
            ports(p.targets_after(20_000, 4)),
            [20_001, 20_005, 20_006, 20_007]
        );
        // No gap, or the relay's mapping is not behind the observations.
        assert_eq!(ports(p.targets_after(20_001, 2)), [20_005, 20_006]);
        assert_eq!(ports(p.targets_after(20_010, 2)), [20_005, 20_006]);
        // A wide gap gives at most MAX_GAP_PORTS of it.
        let wide = Prediction::from_observations(&obs(&[20_100, 20_101, 20_102]), ip).unwrap();
        let t = ports(wide.targets_after(20_000, PREDICT_PORTS));
        assert_eq!(t.len(), PREDICT_PORTS);
        assert_eq!(t[..MAX_GAP_PORTS], [20_001, 20_002, 20_003, 20_004]);
        assert_eq!(t[MAX_GAP_PORTS], 20_103);
        // Downward steps.
        let down = Prediction::from_observations(&obs(&[29_998, 29_997, 29_996]), ip).unwrap();
        assert_eq!(ports(down.targets_after(30_000, 2)), [29_999, 29_995]);

        let top = Prediction::from_observations(&obs(&[65_533, 65_534, 65_535]), ip).unwrap();
        assert!(top.targets(PREDICT_PORTS).is_empty());
        let low = Prediction::from_observations(&obs(&[1_027, 1_026, 1_025]), ip).unwrap();
        assert_eq!(low.targets(PREDICT_PORTS), [SocketAddr::new(ip, 1_024)]);
    }

    #[test]
    fn late_mapping_reply_after_phase_timeout_reclassifies() {
        let s: SocketAddr = "198.51.100.1:51821".parse().unwrap();
        let alt_ip: IpAddr = "198.51.100.2".parse().unwrap();
        let alt_port: u16 = 51822;
        let mapped: SocketAddr = "198.51.100.11:443".parse().unwrap();
        let mut seq = 0u64;
        let mut p = NatProber::with_txids(Box::new(move || {
            seq += 1;
            seq.to_be_bytes()
        }));
        p.set_server(Some(s), 0);
        let no = |_: SocketAddr| false;
        let mut out = Vec::new();
        // Base
        p.poll(0, &no, &no, &mut out);
        let base_txid = match out[0].1 {
            Message::Reflect { txid, .. } => txid,
            _ => panic!("expected Reflect"),
        };
        assert!(p.on_reflected(
            s,
            &Message::Reflected {
                txid: base_txid,
                applied: 0,
                observed: mapped,
                other_port: Some(alt_port),
                other_ip: Some(alt_ip),
            }
        ));
        // Enter Filter and answer all filter probes
        out.clear();
        p.poll(10, &no, &no, &mut out);
        for (dst, msg) in &out {
            if let Message::Reflect { txid, change } = *msg {
                let from = match change {
                    CHANGE_IP => SocketAddr::new(alt_ip, s.port()),
                    CHANGE_PORT => SocketAddr::new(s.ip(), alt_port),
                    _ => *dst,
                };
                assert!(p.on_reflected(
                    from,
                    &Message::Reflected {
                        txid,
                        applied: change,
                        observed: mapped,
                        other_port: None,
                        other_ip: None,
                    }
                ));
            }
        }
        // Enter Mapping, save map_other_ip probe, let PHASE_MS expire unanswered
        out.clear();
        p.poll(20, &no, &no, &mut out);
        let map_other_ip_dst = SocketAddr::new(alt_ip, s.port());
        let map_other_ip_txid = out
            .iter()
            .find_map(|(dst, m)| match m {
                Message::Reflect { txid, .. } if *dst == map_other_ip_dst => Some(*txid),
                _ => None,
            })
            .expect("map_other_ip probe");
        out.clear();
        p.poll(20 + PHASE_MS, &no, &no, &mut out);
        assert_eq!(p.result().unwrap().mapping, Mapping::Unknown);
        assert!(p.take_finished());

        // Late reply arrives in Phase::Done: prober must reclassify on next poll
        assert!(p.on_reflected(
            map_other_ip_dst,
            &Message::Reflected {
                txid: map_other_ip_txid,
                applied: 0,
                observed: mapped,
                other_port: None,
                other_ip: None,
            }
        ));
        assert!(p.wants_poll(20 + PHASE_MS + 50));
        p.poll(20 + PHASE_MS + 50, &no, &no, &mut out);
        assert_eq!(p.result().unwrap().mapping, Mapping::EndpointIndependent);
        assert!(p.take_finished());
    }

    #[test]
    fn prediction_and_status_and_classify_boundaries() {
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        // Prediction::from_observations accepts exact MAX_PREDICT_DELTA (kills `>` -> `>=`)
        let step = u16::try_from(MAX_PREDICT_DELTA).unwrap();
        let obs = [
            SocketAddr::new(ip, 10_000),
            SocketAddr::new(ip, 10_000 + step),
            SocketAddr::new(ip, 10_000 + 2 * step),
        ];
        let pred = Prediction::from_observations(&obs, ip).expect("exact MAX_PREDICT_DELTA ok");
        assert_eq!(pred.delta, MAX_PREDICT_DELTA);

        // targets_after: seen == first -> no gap ports (kills `>` -> `>=`),
        // and negative delta with first < seen (kills `*` -> `/`)
        let targets_no_gap = pred.targets_after(10_000, 3);
        assert_eq!(targets_no_gap[0].port(), 10_000 + 3 * step);
        let obs_neg = [
            SocketAddr::new(ip, 20_000),
            SocketAddr::new(ip, 19_998),
            SocketAddr::new(ip, 19_996),
        ];
        let pred_neg = Prediction::from_observations(&obs_neg, ip).unwrap();
        let targets_neg = pred_neg.targets_after(20_006, 4);
        assert_eq!(targets_neg[0].port(), 20_004);
        assert_eq!(targets_neg[1].port(), 20_002);

        // NatProber::status defaults when server is None (kills field deletions & `==` -> `!=`)
        let p = NatProber::new();
        let st = p.status(0, false, true);
        assert_eq!(st.state, "unavailable");
        assert_eq!(st.nat_type, "unknown");
        assert_eq!(st.mapping, "unknown");
        assert_eq!(st.filtering, "unknown");
        assert!(
            st.reason
                .as_deref()
                .is_some_and(|r| r.contains("no UDP rendezvous")),
            "{:?}",
            st.reason
        );

        // finish: soon_retries increments up to SOON_RETRIES then resets to 0
        let mut p = NatProber::new();
        let s: SocketAddr = "198.51.100.1:4444".parse().unwrap();
        p.set_server(Some(s), 0);
        p.other_port = Some(4445);
        p.probes.push(Probe {
            test: Test::Base,
            dst: s,
            reply_from: s,
            change: 0,
            txid: [1; 8],
            sent: 1,
            next_ms: 0,
            mapped: Some(SocketAddr::new(ip, 40_000)),
        });
        p.probes.push(Probe {
            test: Test::MapOtherPort,
            dst: SocketAddr::new(s.ip(), 4445),
            reply_from: SocketAddr::new(s.ip(), 4445),
            change: 0,
            txid: [2; 8],
            sent: 1,
            next_ms: 0,
            mapped: None,
        });
        let no = |_: SocketAddr| false;
        for expected in 1..=SOON_RETRIES {
            p.finish(100 * u64::from(expected), &no);
            assert_eq!(p.soon_retries, expected);
            assert_eq!(p.next_kind, RunKind::MappingOnly);
        }
        // Next finish hits soon_retries == SOON_RETRIES -> resets to 0
        p.finish(999, &no);
        assert_eq!(p.soon_retries, 0);

        // classify: (None, None) filtering produces no reason when mapping is known & complete
        p.probes[1].mapped = Some(SocketAddr::new(ip, 40_002));
        let (r, incomplete) = p.classify(1_000, &no);
        assert!(!incomplete);
        assert_eq!(r.mapping, Mapping::AddressAndPortDependent);
        assert_eq!(r.filtering, Filtering::Unknown);
        assert!(
            !r.reason.as_deref().unwrap_or("").contains("filtering"),
            "unexpected filtering reason: {:?}",
            r.reason
        );
        // Also check port_delta with 2 fresh samples (kills `-` -> `/`)
        p.probes.push(Probe {
            test: Test::MapOtherIp,
            dst: SocketAddr::new("198.51.100.2".parse().unwrap(), 4444),
            reply_from: SocketAddr::new("198.51.100.2".parse().unwrap(), 4444),
            change: 0,
            txid: [3; 8],
            sent: 1,
            next_ms: 0,
            mapped: Some(SocketAddr::new(ip, 40_005)),
        });
        let (r2, _) = p.classify(1_000, &no);
        assert_eq!(r2.port_delta, Some(3));
        assert!(!r2.predictable, "only 2 fresh samples is not predictable");

        // on_reflected in Phase::Done must not overwrite other_port/other_ip on late Base
        p.phase = Phase::Done;
        p.other_port = Some(4445);
        assert!(p.on_reflected(
            s,
            &Message::Reflected {
                txid: [1; 8],
                applied: 0,
                observed: SocketAddr::new(ip, 40_000),
                other_port: Some(9999),
                other_ip: Some("198.51.100.9".parse().unwrap()),
            }
        ));
        assert_eq!(p.other_port, Some(4445));
    }

    #[test]
    fn prober_constants_set_server_wants_poll_poll_and_filter_retries() {
        // Lines 76, 80, 91
        assert_eq!(RECHECK_MS, 5 * 60_000);
        assert_eq!(FILTER_QUIET_MS, 10 * 60_000);
        assert_eq!(NO_ANSWER_MAX_MS, 10 * 60_000);

        let s: SocketAddr = "198.51.100.1:4444".parse().unwrap();
        let alt: SocketAddr = "198.51.100.1:4445".parse().unwrap();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let no = |_: SocketAddr| false;

        // Lines 395, 396, 402: set_server keeps custom txid, sets since_ms and server()
        let fixed_txid = [0xABu8; 8];
        let mut p = NatProber::with_txids(Box::new(move || fixed_txid));
        p.set_server(Some(s), 123_456);
        assert_eq!(p.server(), Some(s));
        assert_eq!(p.since_ms, 123_456);
        let mut out = Vec::new();
        p.poll(123_456, &no, &no, &mut out);
        assert!(matches!(
            out.as_slice(),
            [(dst, Message::Reflect { txid, .. })] if *dst == s && *txid == fixed_txid
        ));

        // Lines 412, 413: wants_poll returns false when server is None or not due
        let mut p_none = NatProber::new();
        p_none.next_run_ms = Some(0);
        assert!(!p_none.wants_poll(10));
        let mut p_wait = NatProber::new();
        p_wait.set_server(Some(s), 100);
        p_wait.phase = Phase::Done;
        p_wait.next_run_ms = Some(500);
        assert!(!p_wait.wants_poll(200));

        // Lines 526, 527: Phase::Done + MappingOnly starts MappingOnly run
        let mut p_map = NatProber::new();
        p_map.set_server(Some(s), 0);
        p_map.other_port = Some(4445);
        p_map.phase = Phase::Done;
        p_map.result = Some(NatResult {
            nat_type: NatType::Unknown,
            mapping: Mapping::Unknown,
            filtering: Filtering::Unknown,
            mapped: Some(SocketAddr::new(ip, 40_000)),
            observations: Vec::new(),
            port_delta: None,
            predictable: false,
            provisional: false,
            reason: None,
            at_ms: 0,
        });
        p_map.next_kind = RunKind::MappingOnly;
        p_map.next_run_ms = Some(100);
        p_map.next_full_ms = 999_999;
        out.clear();
        p_map.poll(100, &no, &no, &mut out);
        assert_eq!(p_map.kind, RunKind::MappingOnly);
        assert_eq!(p_map.phase, Phase::Base);

        // Lines 556, 562, 564: poll skips answered/exhausted probes, increments sent, sets last_alt_send_ms
        let mut p_alt = NatProber::new();
        p_alt.set_server(Some(s), 0);
        p_alt.phase = Phase::Mapping;
        p_alt.phase_ms = 0;
        p_alt.probes.push(Probe {
            test: Test::MapOtherPort,
            dst: alt,
            reply_from: alt,
            change: 0,
            txid: [1; 8],
            sent: 0,
            next_ms: 0,
            mapped: None,
        });
        p_alt.probes.push(Probe {
            test: Test::MapOtherIp,
            dst: s,
            reply_from: s,
            change: 0,
            txid: [2; 8],
            sent: ATTEMPTS,
            next_ms: 0,
            mapped: None,
        });
        p_alt.probes.push(Probe {
            test: Test::MapOtherBoth,
            dst: s,
            reply_from: s,
            change: 0,
            txid: [3; 8],
            sent: 1,
            next_ms: 0,
            mapped: Some(SocketAddr::new(ip, 40_000)),
        });
        out.clear();
        p_alt.poll(10, &no, &no, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(p_alt.probes[0].sent, 1);
        assert_eq!(p_alt.last_alt_send_ms, Some(10));
        out.clear();
        p_alt.poll(10 + RETRY_MS, &no, &no, &mut out);
        assert_eq!(p_alt.probes[0].sent, 2);

        // Lines 645, 649: Phase::Filter unanswered Control retries SOON_RETRIES times, then enters Mapping
        let mut p_filt = NatProber::new();
        p_filt.set_server(Some(s), 0);
        p_filt.other_port = Some(4445);
        for expected in 1..=SOON_RETRIES {
            p_filt.phase = Phase::Filter;
            p_filt.probes.clear();
            p_filt.probes.push(Probe {
                test: Test::Control,
                dst: s,
                reply_from: s,
                change: 0,
                txid: [9; 8],
                sent: 1,
                next_ms: 0,
                mapped: None,
            });
            p_filt.next_phase(100 * u64::from(expected), &no, &no);
            assert_eq!(p_filt.soon_retries, expected);
            assert_eq!(p_filt.phase, Phase::Idle);
        }
        // At soon_retries == SOON_RETRIES, enters Mapping instead of retrying soon
        p_filt.phase = Phase::Filter;
        p_filt.next_phase(999, &no, &no);
        assert_eq!(p_filt.phase, Phase::Mapping);
    }

    #[test]
    fn classify_covers_remaining_branches_and_predictability_guards() {
        let s: SocketAddr = "198.51.100.1:4444".parse().unwrap();
        let alt_ip: IpAddr = "198.51.100.2".parse().unwrap();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let ip2: IpAddr = "203.0.113.6".parse().unwrap();
        let no = |_: SocketAddr| false;
        let mk = |test: Test, mapped: Option<SocketAddr>| Probe {
            test,
            dst: s,
            reply_from: s,
            change: 0,
            txid: [1; 8],
            sent: 1,
            next_ms: 0,
            mapped,
        };

        // Line 770: only MapOtherBoth differs -> Mapping::Dependent
        let mut p = NatProber::new();
        p.set_server(Some(s), 0);
        p.other_port = Some(4445);
        p.other_ip = Some(alt_ip);
        p.probes = vec![
            mk(Test::Base, Some(SocketAddr::new(ip, 40_000))),
            mk(Test::MapOtherBoth, Some(SocketAddr::new(ip, 40_001))),
        ];
        assert_eq!(p.classify(100, &no).0.mapping, Mapping::Dependent);

        // Line 776: only MapOtherBoth matches -> Mapping::EndpointIndependent
        p.probes[1].mapped = Some(SocketAddr::new(ip, 40_000));
        assert_eq!(p.classify(100, &no).0.mapping, Mapping::EndpointIndependent);

        // Line 781: other_port=Some, other_ip=None -> "no other IP address"
        let mut p_no_ip = NatProber::new();
        p_no_ip.set_server(Some(s), 0);
        p_no_ip.other_port = Some(4445);
        p_no_ip.other_ip = None;
        p_no_ip.probes = vec![mk(Test::Base, Some(SocketAddr::new(ip, 40_000)))];
        let r = p_no_ip.classify(100, &no).0;
        assert_eq!(r.mapping, Mapping::Unknown);
        assert!(r
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("no other IP address"));

        // Line 800: incomplete && mapping != Unknown -> "checked again soon";
        // incomplete && mapping == Unknown -> does NOT say "checked again soon"
        let mut p_inc = NatProber::new();
        p_inc.set_server(Some(s), 0);
        p_inc.other_port = Some(4445);
        p_inc.other_ip = Some(alt_ip);
        p_inc.probes = vec![
            mk(Test::Base, Some(SocketAddr::new(ip, 40_000))),
            mk(Test::MapOtherPort, Some(SocketAddr::new(ip, 40_001))),
            mk(Test::MapOtherIp, None),
        ];
        let (r_known, inc1) = p_inc.classify(100, &no);
        assert!(inc1);
        assert!(r_known
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("checked again soon"));
        p_inc.probes[1].mapped = None;
        let (r_unk, inc2) = p_inc.classify(100, &no);
        assert!(inc2);
        assert_eq!(r_unk.mapping, Mapping::Unknown);
        assert!(!r_unk
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("checked again soon"));

        // Line 811: control unanswered + ChangePort unanswered + MapOtherPort answered -> Unknown filtering
        let mut p_flt = NatProber::new();
        p_flt.set_server(Some(s), 0);
        p_flt.probes = vec![
            mk(Test::Base, Some(SocketAddr::new(ip, 40_000))),
            mk(Test::Control, None),
            mk(Test::ChangePort, None),
            mk(Test::MapOtherPort, Some(SocketAddr::new(ip, 40_000))),
        ];
        assert_eq!(p_flt.classify(100, &no).0.filtering, Filtering::Unknown);

        // Line 860: EndpointIndependent with 2+ fresh samples -> port_delta is None
        let mut p_ei = NatProber::new();
        p_ei.set_server(Some(s), 0);
        p_ei.probes = vec![
            mk(Test::Base, Some(SocketAddr::new(ip, 40_000))),
            mk(Test::MapOtherPort, Some(SocketAddr::new(ip, 40_000))),
            mk(Test::MapOtherIp, Some(SocketAddr::new(ip, 40_000))),
        ];
        assert_eq!(p_ei.classify(100, &no).0.port_delta, None);

        // Lines 870, 871, 876: 3 fresh samples failing one_ip / equal steps / d != 0 / d.abs() <= MAX_PREDICT_DELTA
        for (ports, ips, label) in [
            ([40_001, 40_002, 40_003], [ip, ip2, ip], "mixed ip"),
            ([40_001, 40_002, 40_005], [ip, ip, ip], "uneven steps"),
            ([40_001, 40_001, 40_001], [ip, ip, ip], "zero delta"),
            (
                [40_001, 40_101, 40_201],
                [ip, ip, ip],
                "delta > MAX_PREDICT_DELTA",
            ),
        ] {
            let mut p_sym = NatProber::new();
            p_sym.set_server(Some(s), 0);
            p_sym.probes = vec![
                mk(Test::Base, Some(SocketAddr::new(ip, 40_000))),
                mk(Test::MapOtherPort, Some(SocketAddr::new(ips[0], ports[0]))),
                mk(Test::MapOtherIp, Some(SocketAddr::new(ips[1], ports[1]))),
                mk(Test::MapOtherBoth, Some(SocketAddr::new(ips[2], ports[2]))),
            ];
            let res = p_sym.classify(100, &no).0;
            assert!(!res.predictable, "{label} must not be predictable");
        }

        // Line 543: Phase::Done with result=None and next_full_ms in the future still starts a full run (|| -> &&).
        let mut p_done_no_res = NatProber::new();
        p_done_no_res.set_server(Some(s), 0);
        p_done_no_res.phase = Phase::Done;
        p_done_no_res.result = None;
        p_done_no_res.next_run_ms = Some(1_000);
        p_done_no_res.next_full_ms = 999_999;
        let mut out = Vec::new();
        p_done_no_res.poll(1_000, &no, &no, &mut out);
        assert_eq!(p_done_no_res.phase, Phase::Base);
        assert!(!out.is_empty());

        // Line 828 (`&&` -> `||` on `ip_filtered`): ci == Some(false), cp == Some(true),
        // MapOtherIp answered, but Control NOT answered -> confirmed(MapOtherIp) is false,
        // so filtering must be NotPortDependent (not AddressDependent).
        let mut p_ipf = NatProber::new();
        p_ipf.set_server(Some(s), 0);
        p_ipf.probes = vec![
            Probe {
                test: Test::Base,
                dst: s,
                txid: [1; 8],
                change: 0,
                sent: 1,
                next_ms: 0,
                mapped: Some(a("198.51.100.10:40000")),
                reply_from: s,
            },
            Probe {
                test: Test::ChangeIp,
                dst: s,
                txid: [2; 8],
                change: 0,
                sent: 4,
                next_ms: 0,
                mapped: None,
                reply_from: a("203.0.113.2:51821"),
            },
            Probe {
                test: Test::ChangePort,
                dst: s,
                txid: [3; 8],
                change: 0,
                sent: 1,
                next_ms: 0,
                mapped: Some(a("198.51.100.10:40000")),
                reply_from: a("203.0.113.1:51822"),
            },
            Probe {
                test: Test::MapOtherIp,
                dst: a("203.0.113.2:51821"),
                txid: [4; 8],
                change: 0,
                sent: 1,
                next_ms: 0,
                mapped: Some(a("198.51.100.10:40000")),
                reply_from: a("203.0.113.2:51821"),
            },
            Probe {
                test: Test::MapOtherPort,
                dst: a("203.0.113.1:51822"),
                txid: [5; 8],
                change: 0,
                sent: 1,
                next_ms: 0,
                mapped: Some(a("198.51.100.10:40000")),
                reply_from: a("203.0.113.1:51822"),
            },
        ];
        let (res_ipf, _) = p_ipf.classify(1_000, &no);
        assert_eq!(res_ipf.filtering, Filtering::NotPortDependent);
        // Line 893 (`&&` -> `||` on `mapping.is_dependent() && !predictable`):
        // EndpointIndependent mapping must NOT include the "not predicted" reason.
        assert!(
            res_ipf
                .reason
                .as_deref()
                .is_none_or(|r| !r.contains("not predicted")),
            "independent mapping must not emit not-predicted reason: {:?}",
            res_ipf.reason
        );

        // Line 1067 (`*` -> `/` in `Prediction::targets_after` while guard):
        // delta = 2, seen = 50000, first = 50003 -> p = 50002 has (first - p) = 1,
        // so 1 * 2 > 0 includes 50002 whereas 1 / 2 == 0 drops it.
        let pred = Prediction::from_observations(
            &[
                a("198.51.100.10:50003"),
                a("198.51.100.10:50005"),
                a("198.51.100.10:50007"),
            ],
            a("198.51.100.10:50000").ip(),
        )
        .expect("predictable");
        let t = pred.targets_after(50_000, 4);
        assert_eq!(t[0], a("198.51.100.10:50002"));
    }
}
