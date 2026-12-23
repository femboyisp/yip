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
//!    addresses the server has;
//! 2. *filtering*: change-IP and change-port probes, plus a control probe;
//! 3. *mapping*: probes to the other port, the other IP and both, in that
//!    order and back to back, so a NAT that hands out ports in sequence
//!    shows its step ("delta") across three new mappings.
//!
//! A run takes about a second. It is repeated when the server changes, and
//! a base probe every [`RECHECK_MS`] starts a new run when the public
//! address moved. An answer is taken only from the address it was asked to
//! come from, with the transaction id of its probe.
//!
//! The other half is prediction: a node behind a symmetric NAT publishes the
//! public addresses its last three new mappings got (in its signed
//! registration record, after [`OBSERVATION_MARKER`]), and a peer behind a
//! cone NAT that filters by port opens its own NAT toward the ports that
//! come next ([`Prediction`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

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

/// Separates a record's real endpoints from the NAT observations after it.
/// An unspecified address with port 0 is never dialled (#527 drops such
/// endpoints), so older members ignore it and what follows is only probed.
pub const OBSERVATION_MARKER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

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
    /// Why parts of the result are unknown.
    pub reason: Option<String>,
    pub at_ms: u64,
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
    result: Option<NatResult>,
    /// When the next run (or recheck) starts.
    next_run_ms: Option<u64>,
    /// Unanswered runs in a row against this server.
    misses: u32,
    finished: bool,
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
            result: None,
            next_run_ms: None,
            misses: 0,
            finished: false,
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

    fn start_run(&mut self, now_ms: u64) {
        let Some(s) = self.server else { return };
        self.probes.clear();
        self.other_port = None;
        self.other_ip = None;
        self.probe(Test::Base, s, 0, s);
        self.enter(Phase::Base, now_ms);
    }

    fn start_recheck(&mut self, now_ms: u64) {
        let Some(s) = self.server else { return };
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
    /// is this node's own socket address (no NAT in front of it).
    pub fn poll(
        &mut self,
        now_ms: u64,
        is_local: &dyn Fn(SocketAddr) -> bool,
        out: &mut Vec<(SocketAddr, Message)>,
    ) {
        if self.server.is_none() {
            return;
        }
        match self.phase {
            Phase::Idle | Phase::Done => {
                if self.next_run_ms.is_some_and(|t| now_ms >= t) {
                    self.next_run_ms = None;
                    if self.result.is_some() && self.phase == Phase::Done {
                        self.start_recheck(now_ms);
                    } else {
                        self.start_run(now_ms);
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
            self.next_phase(now_ms, is_local);
            if matches!(self.phase, Phase::Done | Phase::Idle) {
                return;
            }
        }
        let tests = self.phase_tests();
        for p in &mut self.probes {
            if !tests.contains(&p.test) || p.mapped.is_some() || p.sent >= ATTEMPTS {
                continue;
            }
            if now_ms < p.next_ms {
                continue;
            }
            p.sent += 1;
            p.next_ms = now_ms.saturating_add(RETRY_MS);
            out.push((
                p.dst,
                Message::Reflect {
                    txid: p.txid,
                    change: p.change,
                },
            ));
        }
    }

    fn next_phase(&mut self, now_ms: u64, is_local: &dyn Fn(SocketAddr) -> bool) {
        let Some(s) = self.server else { return };
        match self.phase {
            Phase::Base => {
                if self.answered(Test::Base).is_none() {
                    self.no_answer(now_ms);
                    return;
                }
                self.misses = 0;
                if self.other_port.is_none() && self.other_ip.is_none() {
                    self.finish(now_ms, is_local);
                    return;
                }
                // Filtering first: nothing has gone to the other addresses
                // yet, so only the NAT's filter decides what gets through.
                if let Some(ip) = self.other_ip.filter(|ip| ip.is_ipv4() == s.is_ipv4()) {
                    self.probe(Test::ChangeIp, s, CHANGE_IP, SocketAddr::new(ip, s.port()));
                }
                if let Some(p) = self.other_port {
                    self.probe(Test::ChangePort, s, CHANGE_PORT, SocketAddr::new(s.ip(), p));
                }
                self.probe(Test::Control, s, 0, s);
                self.enter(Phase::Filter, now_ms);
            }
            Phase::Filter => {
                let ip = self.other_ip.filter(|ip| ip.is_ipv4() == s.is_ipv4());
                if let Some(p) = self.other_port {
                    let a = SocketAddr::new(s.ip(), p);
                    self.probe(Test::MapOtherPort, a, 0, a);
                }
                if let Some(ip) = ip {
                    let a = SocketAddr::new(ip, s.port());
                    self.probe(Test::MapOtherIp, a, 0, a);
                    if let Some(p) = self.other_port {
                        let a = SocketAddr::new(ip, p);
                        self.probe(Test::MapOtherBoth, a, 0, a);
                    }
                }
                self.enter(Phase::Mapping, now_ms);
            }
            Phase::Mapping => self.finish(now_ms, is_local),
            Phase::Recheck => {
                let moved = match (self.answered(Test::Base), &self.result) {
                    (Some(now), Some(r)) => r.mapped != Some(now),
                    // Unanswered: keep the result, check again later.
                    _ => false,
                };
                if moved {
                    self.start_run(now_ms);
                } else {
                    self.phase = Phase::Done;
                    self.next_run_ms = Some(now_ms.saturating_add(RECHECK_MS));
                }
            }
            Phase::Idle | Phase::Done => {}
        }
    }

    fn no_answer(&mut self, now_ms: u64) {
        self.misses = self.misses.saturating_add(1);
        let wait = NO_ANSWER_RETRY_MS
            .saturating_mul(1u64 << self.misses.saturating_sub(1).min(8))
            .min(NO_ANSWER_MAX_MS);
        self.phase = Phase::Idle;
        self.next_run_ms = Some(now_ms.saturating_add(wait));
    }

    fn finish(&mut self, now_ms: u64, is_local: &dyn Fn(SocketAddr) -> bool) {
        let r = self.classify(now_ms, is_local);
        self.result = Some(r);
        self.finished = true;
        self.phase = Phase::Done;
        self.next_run_ms = Some(now_ms.saturating_add(RECHECK_MS));
    }

    fn classify(&self, now_ms: u64, is_local: &dyn Fn(SocketAddr) -> bool) -> NatResult {
        let mut reasons: Vec<&str> = Vec::new();
        let base = self.answered(Test::Base);
        let tested = |t: Test| self.get(t).is_some();
        let fresh: Vec<SocketAddr> = [Test::MapOtherPort, Test::MapOtherIp, Test::MapOtherBoth]
            .iter()
            .filter_map(|t| self.answered(*t))
            .collect();

        let mapping = match base {
            None => Mapping::Unknown,
            Some(m1) => {
                let port = self.answered(Test::MapOtherPort).map(|o| o != m1);
                let ip = self
                    .answered(Test::MapOtherIp)
                    .or(self.answered(Test::MapOtherBoth))
                    .map(|o| o != m1);
                match (port, ip) {
                    (Some(true), _) => Mapping::AddressAndPortDependent,
                    (Some(false), Some(true)) => Mapping::AddressDependent,
                    (None, Some(true)) => Mapping::Dependent,
                    (Some(false), _) | (None, Some(false)) => Mapping::EndpointIndependent,
                    (None, None) => {
                        if self.other_port.is_none() && self.other_ip.is_none() {
                            reasons.push(
                                "the rendezvous server has no other address \
                                 (yip-rendezvous --nat-alt-port / --nat-alt-ip)",
                            );
                        } else {
                            reasons.push("no mapping probe was answered");
                        }
                        Mapping::Unknown
                    }
                }
            }
        };

        // A filtered answer counts only if the path worked meanwhile.
        let control = self.answered(Test::Control).is_some();
        let got = |t: Test| tested(t).then(|| self.answered(t).is_some());
        let (ci, cp) = (got(Test::ChangeIp), got(Test::ChangePort));
        let filtering = match (ci, cp) {
            (Some(true), _) => Filtering::EndpointIndependent,
            (Some(false), Some(true)) if control => Filtering::AddressDependent,
            (None, Some(true)) | (Some(false), Some(true)) => Filtering::NotPortDependent,
            (_, Some(false)) if control => Filtering::AddressAndPortDependent,
            (None, None) => Filtering::Unknown,
            _ => {
                if !control {
                    reasons.push("the server stopped answering during the filtering probes");
                } else {
                    reasons.push("the server has no other port to tell port filtering apart");
                }
                Filtering::Unknown
            }
        };
        if ci.is_none() && cp == Some(true) {
            reasons.push("the server has no other IP address to tell a full cone apart");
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
            let d = *steps.last().expect("two or more samples");
            let one_ip = fresh.iter().all(|a| a.ip() == fresh[0].ip());
            let ok = fresh.len() >= 3
                && one_ip
                && steps.iter().all(|s| *s == d)
                && d != 0
                && d.abs() <= MAX_PREDICT_DELTA;
            (Some(d), ok)
        } else {
            (None, false)
        };
        if mapping.is_dependent() && !predictable {
            reasons.push("the new mappings' ports do not follow one step: not predicted");
        }

        NatResult {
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
            reason: (!reasons.is_empty()).then(|| reasons.join("; ")),
            at_ms: now_ms,
        }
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
        p.mapped = Some(observed);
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

/// The endpoints a record publishes, split into real endpoints and the NAT
/// observations after [`OBSERVATION_MARKER`] (`None`: no marker, the
/// publisher is not behind a symmetric NAT, or predates #568).
pub fn split_observations(endpoints: &[SocketAddr]) -> (&[SocketAddr], Option<&[SocketAddr]>) {
    match endpoints.iter().position(|e| *e == OBSERVATION_MARKER) {
        Some(i) => (&endpoints[..i], Some(&endpoints[i + 1..])),
        None => (endpoints, None),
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
            let mut now = 0;
            while now < 10_000 {
                let mut out = Vec::new();
                p.poll(now, &not_local, &mut out);
                for (dst, m) in out {
                    self.deliver(p, dst, &m);
                }
                if p.take_finished() {
                    return p.result().cloned().unwrap();
                }
                now += 10;
            }
            panic!("no result");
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
            p.poll(now, &local, &mut out);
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
    /// alike, and the result says so rather than guessing.
    #[test]
    fn without_another_ip_a_cone_that_lets_other_ports_in_is_just_cone() {
        let mut net = Net::new(eim, adf);
        net.alt_ip = None;
        let r = net.run(&mut prober());
        assert_eq!(r.mapping, Mapping::EndpointIndependent);
        assert_eq!(r.filtering, Filtering::NotPortDependent);
        assert_eq!(r.nat_type, NatType::Cone);
        assert!(r.reason.unwrap().contains("no other IP"));
        // Port filtering is still told apart with one IP.
        let mut net = Net::new(eim, apdf);
        net.alt_ip = None;
        assert_eq!(net.run(&mut prober()).nat_type, NatType::PortRestricted);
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
            p.poll(now, &not_local, &mut out);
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

    /// A lost answer is not filtering when the server went quiet too.
    #[test]
    fn a_silent_server_during_filtering_is_unknown_not_filtered() {
        let mut net = Net::new(eim, apdf);
        net.main_answers = Some(1); // the base probe only
        let r = net.run(&mut prober());
        assert_eq!(r.filtering, Filtering::Unknown);
        assert!(r.reason.unwrap().contains("stopped answering"));
    }

    #[test]
    fn answers_from_the_wrong_address_or_with_a_foreign_txid_are_ignored() {
        let mut p = prober();
        let mut out = Vec::new();
        p.poll(0, &not_local, &mut out);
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
            p.poll(now, &not_local, &mut out);
            sent += out.len();
            now += 10;
        }
        assert_eq!(sent, ATTEMPTS as usize);
        let st = p.status(now, true, true);
        assert_eq!(st.state, "no_answer");
        assert!(st.reason.unwrap().contains("before #568"));
        let mut out = Vec::new();
        p.poll(now + NO_ANSWER_RETRY_MS - 100, &not_local, &mut out);
        assert!(out.is_empty());
        p.poll(now + NO_ANSWER_RETRY_MS + 10, &not_local, &mut out);
        assert_eq!(out.len(), 1, "probed again after the back-off");
    }

    #[test]
    fn a_moved_public_address_starts_a_new_run() {
        let mut p = prober();
        let r = Net::new(eim, apdf).run(&mut p);
        assert_eq!(r.nat_type, NatType::PortRestricted);
        let t = r.at_ms + RECHECK_MS;
        let mut out = Vec::new();
        p.poll(t, &not_local, &mut out);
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
        p.poll(t + 10, &not_local, &mut out);
        assert!(out.is_empty() && !p.probing());
        // Moved: a full run.
        let t = t + 10 + RECHECK_MS;
        p.poll(t, &not_local, &mut out);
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
        p.poll(t + 10, &not_local, &mut out);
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
    fn observations_follow_the_marker() {
        let eps = [
            a("192.0.2.1:443"),
            OBSERVATION_MARKER,
            a("203.0.113.5:20001"),
            a("203.0.113.5:20002"),
        ];
        let (real, obs) = split_observations(&eps);
        assert_eq!(real, [a("192.0.2.1:443")]);
        assert_eq!(obs.unwrap().len(), 2);
        assert_eq!(split_observations(&eps[..1]).1, None);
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
}
