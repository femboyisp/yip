//! `RelaySet`: the one or two rendezvous relays a node registers with, each
//! on its own jittered refresh timer, and their liveness (#386).
//!
//! Relays send no registration ack, so liveness comes from a self-`Lookup`:
//! after every registration (and every [`ACTIVE_PROBE_MS`] while a relay
//! carries relayed traffic for this node) the node looks itself up at that
//! relay, and an answer for its own node id means the relay is alive and holds
//! the registration. [`SELF_LOOKUP_MISSES_DOWN`] misses in a row mark it down;
//! its next answer brings it back up.
//!
//! A node with a single relay keeps the self-lookup after each registration
//! and its retries (they feed the relay's status on the control socket) but
//! runs no [`ACTIVE_PROBE_MS`] carrying probes: with no other relay there is
//! nothing to fail over to.
//!
//! Pure and clock-injected: no sockets. Callers pass `now_ms`, send the
//! datagrams the `due_*` calls name, and report back (`registered`,
//! `on_self_answer`, `on_self_not_found`).
use std::net::{IpAddr, SocketAddr};

use crate::peer_manager::REG_REFRESH_MS;
use crate::rendezvous::Rendezvous;

/// Registration refresh jitter: [`REG_REFRESH_MS`] ± this percentage,
/// uniform (16–24 s), always on.
pub const REG_JITTER_PCT: u64 = 20;
/// How long a self-lookup waits for its answer before it counts as a miss
/// (and, while the relay is still up, is retried): jittered uniformly between
/// [`SELF_LOOKUP_TIMEOUT_MIN_MS`] and this.
pub const SELF_LOOKUP_TIMEOUT_MS: u64 = 2_000;
/// The shortest self-lookup timeout (retry spacing) the jitter draws.
pub const SELF_LOOKUP_TIMEOUT_MIN_MS: u64 = 1_500;
/// Misses in a row that mark a relay down.
pub const SELF_LOOKUP_MISSES_DOWN: u32 = 3;
/// Self-lookup cadence for a relay that carries relayed traffic for us:
/// jittered uniformly between [`ACTIVE_PROBE_MIN_MS`] and this.
pub const ACTIVE_PROBE_MS: u64 = 5_000;
/// The shortest carrying-probe spacing the jitter draws.
pub const ACTIVE_PROBE_MIN_MS: u64 = 4_000;
/// Least time between two early re-registrations of one relay
/// ([`RelaySet::on_self_not_found`]): the shortest jittered refresh.
pub const EARLY_REG_MIN_GAP_MS: u64 = REG_REFRESH_MS - REG_REFRESH_MS * REG_JITTER_PCT / 100;
/// The most relays a node uses (primary and secondary).
pub const MAX_RELAYS: usize = 2;

/// The longest controller relay id shown as is; a longer, empty or
/// control-character id is shown as the relay's address instead.
pub const MAX_RELAY_ID_LEN: usize = 64;

/// A controller relay list (#386) as `(id, address)` per relay, or why it is
/// refused: one or two distinct UDP `ip:port` entries (a `host:port` here is
/// one that did not resolve), none unspecified, port 0, multicast,
/// broadcast, or this node itself ([`is_own_addr`] of `own`, the node's
/// listen address, and `local_ips`, the host's interface addresses). The id is the controller's relay id (#455), or the
/// address (as [`crate::tunnel::relay_id`] forms it) when that id is unfit
/// for status (see [`MAX_RELAY_ID_LEN`]).
pub fn check_relay_list(
    list: &[yip_proto::ctrl::RelayEndpoint],
    own: Option<SocketAddr>,
    local_ips: &[IpAddr],
) -> Result<Vec<(String, SocketAddr)>, String> {
    if list.is_empty() || list.len() > MAX_RELAYS {
        return Err(format!(
            "{} entries (1 to {MAX_RELAYS} allowed)",
            list.len()
        ));
    }
    let mut out: Vec<(String, SocketAddr)> = Vec::with_capacity(list.len());
    for e in list {
        let bad = |why: &str| format!("relay {} ({}) {why}", e.id, e.uri);
        let addr = match crate::config::parse_rendezvous(&e.uri) {
            Ok(crate::config::Rendezvous::Udp(addr)) => addr,
            Ok(crate::config::Rendezvous::HostUdp { .. }) => return Err(bad("did not resolve")),
            Ok(_) => return Err(bad("is not a UDP relay")),
            Err(err) => return Err(bad(&format!("does not parse: {err}"))),
        };
        let ip = addr.ip();
        let broadcast = matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
        if ip.is_unspecified() || ip.is_multicast() || broadcast || addr.port() == 0 {
            return Err(bad("is not a unicast address"));
        }
        if own.is_some_and(|own| is_own_addr(addr, own, local_ips)) {
            return Err(bad("is this node"));
        }
        if out.iter().any(|(_, a)| *a == addr) {
            return Err(bad("is listed twice"));
        }
        let fit = !e.id.is_empty()
            && e.id.len() <= MAX_RELAY_ID_LEN
            && !e.id.chars().any(char::is_control);
        let id = if fit {
            e.id.clone()
        } else {
            crate::tunnel::relay_id(&crate::config::Rendezvous::Udp(addr))
        };
        out.push((id, addr));
    }
    Ok(out)
}

/// Whether `addr` is this node, listening at `listen` (#455, #467): the
/// same port, at the listen IP or at loopback, or (a wildcard listen) at
/// any of `local_ips`, the host's interface addresses. `0.0.0.0` listens on
/// IPv4 only, so it matches only their IPv4 addresses; `[::]` matches all.
/// That assumes the `[::]` socket is dual-stack: yipd does not set
/// `IPV6_V6ONLY`, so it follows `net.ipv6.bindv6only` (0, dual-stack, by
/// default). On a host where it is 1 an IPv4 address is wrongly taken as
/// this node, which errs toward refusing a relay, the safe side.
/// IPv4-mapped IPv6 addresses count as the IPv4 address they map. Only
/// addresses on the host's interfaces count: a NAT or 1:1 public address
/// in front of the node is not known here. Port 0 (not yet known) matches
/// nothing.
fn is_own_addr(addr: SocketAddr, listen: SocketAddr, local_ips: &[IpAddr]) -> bool {
    let ip = addr.ip().to_canonical();
    let listen_ip = listen.ip().to_canonical();
    let on_iface = || {
        listen_ip.is_unspecified()
            && (listen.is_ipv6() || ip.is_ipv4())
            && local_ips.iter().any(|l| l.to_canonical() == ip)
    };
    listen.port() != 0
        && addr.port() == listen.port()
        && (ip.is_loopback() || ip == listen_ip || on_iface())
}

/// The host's interface addresses for [`check_relay_list`] (#467): none if
/// they cannot be listed, leaving loopback and the listen address.
pub fn interface_ips() -> Vec<IpAddr> {
    yip_io::local_interface_addrs().unwrap_or_default()
}

/// The interface addresses `own` needs checked against (#467): `list()`
/// when it is a wildcard address, else none (its own IP is checked).
pub fn own_ips(own: Option<SocketAddr>, list: fn() -> Vec<IpAddr>) -> Vec<IpAddr> {
    if own.is_some_and(|o| o.ip().to_canonical().is_unspecified()) {
        list()
    } else {
        Vec::new()
    }
}

/// One relay's state, for the control socket's status.
pub use yip_proto::control::RelayStatus;

struct Slot {
    id: String,
    rdv: Box<dyn Rendezvous>,
    /// When the next registration is due; `None` = never registered (due now).
    next_reg_ms: Option<u64>,
    /// A self-lookup scheduled (by a registration) for this time.
    lookup_due_ms: Option<u64>,
    /// When the unanswered self-lookup in flight times out (jittered
    /// 1.5–2 s after it was sent).
    outstanding_until_ms: Option<u64>,
    /// When the next carrying probe round may start (jittered 4–5 s after
    /// the last round began); `None` = at once.
    next_round_ms: Option<u64>,
    misses: u32,
    up: bool,
    last_answer_ms: Option<u64>,
    /// When a self-lookup `NotFound` last made the registration due early.
    early_reg_ms: Option<u64>,
    /// We asked for a registration challenge and have none yet: when to ask
    /// again.
    challenge_until_ms: Option<u64>,
    /// Whether a registration ever went out.
    registered: bool,
}

impl Slot {
    fn new(id: String, rdv: Box<dyn Rendezvous>) -> Self {
        Self {
            id,
            rdv,
            next_reg_ms: None,
            lookup_due_ms: None,
            outstanding_until_ms: None,
            next_round_ms: None,
            misses: 0,
            up: true,
            last_answer_ms: None,
            early_reg_ms: None,
            challenge_until_ms: None,
            registered: false,
        }
    }

    /// Whether a self-lookup goes out at `now`; updates misses and the
    /// in-flight state. `draw` feeds the timeout and probe jitter.
    fn self_lookup_due(&mut self, now: u64, carrying: bool, draw: &mut dyn FnMut() -> u64) -> bool {
        if let Some(until) = self.outstanding_until_ms {
            if now < until {
                return false;
            }
            self.misses = self.misses.saturating_add(1);
            self.outstanding_until_ms = None;
            if self.misses >= SELF_LOOKUP_MISSES_DOWN {
                self.up = false;
            }
            if self.up {
                // Retry.
                self.outstanding_until_ms = Some(now.saturating_add(lookup_timeout_ms(draw())));
                return true;
            }
            // Down: no retries; wait for the normal schedule.
        }
        let scheduled = self.lookup_due_ms.is_some_and(|t| now >= t);
        let active = carrying && self.next_round_ms.is_none_or(|t| now >= t);
        if scheduled || active {
            self.lookup_due_ms = None;
            self.next_round_ms = Some(now.saturating_add(probe_interval_ms(draw())));
            self.outstanding_until_ms = Some(now.saturating_add(lookup_timeout_ms(draw())));
            return true;
        }
        false
    }
}

/// The node's relays (at most [`MAX_RELAYS`]), index 0 the primary.
pub struct RelaySet {
    slots: Vec<Slot>,
    rng: Box<dyn FnMut() -> u64>,
}

/// A refresh interval: [`REG_REFRESH_MS`] ± [`REG_JITTER_PCT`] %, uniform
/// over the whole-millisecond window, from one RNG draw.
fn jittered_refresh_ms(draw: u64) -> u64 {
    let spread = REG_REFRESH_MS * REG_JITTER_PCT / 100;
    let span = spread * 2 + 1;
    REG_REFRESH_MS - spread + draw % span
}

/// A value in `lo..=hi`, uniform over whole milliseconds, from one draw.
fn uniform_ms(lo: u64, hi: u64, draw: u64) -> u64 {
    lo + draw % (hi - lo + 1)
}

/// A self-lookup timeout: 1.5–2 s.
fn lookup_timeout_ms(draw: u64) -> u64 {
    uniform_ms(SELF_LOOKUP_TIMEOUT_MIN_MS, SELF_LOOKUP_TIMEOUT_MS, draw)
}

/// A carrying-probe spacing: 4–5 s.
fn probe_interval_ms(draw: u64) -> u64 {
    uniform_ms(ACTIVE_PROBE_MIN_MS, ACTIVE_PROBE_MS, draw)
}

/// The OS RNG (as `peer_manager::jitter_ms` uses); a failure falls back to
/// no jitter rather than panicking.
fn os_rng() -> u64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        return REG_REFRESH_MS * REG_JITTER_PCT / 100;
    }
    u64::from_le_bytes(b)
}

impl RelaySet {
    /// `slots`: `(id, rendezvous)` per relay, primary first; the id is the
    /// relay id or the config URI. Entries past [`MAX_RELAYS`] are ignored.
    pub fn new(slots: Vec<(String, Box<dyn Rendezvous>)>) -> Self {
        Self::with_rng(slots, Box::new(os_rng))
    }

    /// [`RelaySet::new`] with the RNG that jitters refreshes injected.
    pub fn with_rng(
        slots: Vec<(String, Box<dyn Rendezvous>)>,
        rng: Box<dyn FnMut() -> u64>,
    ) -> Self {
        debug_assert!(slots.len() <= MAX_RELAYS, "at most {MAX_RELAYS} relays");
        Self {
            slots: slots
                .into_iter()
                .take(MAX_RELAYS)
                .map(|(id, rdv)| Slot::new(id, rdv))
                .collect(),
            rng,
        }
    }

    /// A registration-refresh interval (16–24 s) from this set's RNG, for
    /// timers that follow the refresh cadence outside the set (peers'
    /// re-lookups).
    pub fn refresh_interval_ms(&mut self) -> u64 {
        jittered_refresh_ms((self.rng)())
    }

    /// Swap the RNG that jitters this set's timers (tests pin draws).
    #[cfg(test)]
    pub fn set_rng(&mut self, rng: Box<dyn FnMut() -> u64>) {
        self.rng = rng;
    }

    /// Add a relay after the existing ones (the configured secondary); due a
    /// registration at once. Ignored past [`MAX_RELAYS`].
    pub fn push(&mut self, id: String, rdv: Box<dyn Rendezvous>) {
        debug_assert!(self.slots.len() < MAX_RELAYS, "at most {MAX_RELAYS} relays");
        if self.slots.len() < MAX_RELAYS {
            self.slots.push(Slot::new(id, rdv));
        }
    }

    /// Rename slot `i` (e.g. to its config value); its state is kept.
    pub fn set_id(&mut self, i: usize, id: String) {
        if let Some(s) = self.slots.get_mut(i) {
            s.id = id;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.slots.iter().map(|s| s.rdv.server_addr()).collect()
    }

    /// The slot whose relay is at `src`.
    pub fn slot_of(&self, src: SocketAddr) -> Option<usize> {
        self.slots.iter().position(|s| s.rdv.server_addr() == src)
    }

    pub fn get(&mut self, i: usize) -> Option<&mut Box<dyn Rendezvous>> {
        self.slots.get_mut(i).map(|s| &mut s.rdv)
    }

    /// Slots due a registration: never registered, or their refresh timer
    /// elapsed. The caller sends `register` to each, then calls
    /// [`RelaySet::registered`]; or asks for a challenge, then calls
    /// [`RelaySet::challenge_requested`]. Such a request is due again when no
    /// challenge came in time, which counts as a miss, until the relay is
    /// down.
    pub fn due_registrations(&mut self, now_ms: u64) -> Vec<usize> {
        for s in &mut self.slots {
            if s.challenge_until_ms.is_none_or(|t| now_ms < t) {
                continue;
            }
            s.challenge_until_ms = None;
            // A self-lookup in flight counts its own miss.
            if s.outstanding_until_ms.is_none() {
                s.misses = s.misses.saturating_add(1);
                if s.misses >= SELF_LOOKUP_MISSES_DOWN {
                    s.up = false;
                }
            }
            if s.up {
                s.next_reg_ms = None;
            }
        }
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.next_reg_ms.is_none_or(|t| now_ms >= t))
            .map(|(i, _)| i)
            .collect()
    }

    /// Slot `i` was just sent a registration: schedule its next refresh
    /// (jittered 16–24 s) and a self-lookup due now.
    pub fn registered(&mut self, i: usize, now_ms: u64) {
        let draw = (self.rng)();
        if let Some(s) = self.slots.get_mut(i) {
            s.next_reg_ms = Some(now_ms.saturating_add(jittered_refresh_ms(draw)));
            s.lookup_due_ms = Some(now_ms);
            s.registered = true;
        }
    }

    /// Slot `i` was just asked for a registration challenge. The self-lookup
    /// waits until the registration goes out ([`RelaySet::take_challenge`]).
    pub fn challenge_requested(&mut self, i: usize, now_ms: u64) {
        let (refresh, wait) = ((self.rng)(), (self.rng)());
        if let Some(s) = self.slots.get_mut(i) {
            s.next_reg_ms = Some(now_ms.saturating_add(jittered_refresh_ms(refresh)));
            s.challenge_until_ms = Some(now_ms.saturating_add(lookup_timeout_ms(wait)));
        }
    }

    /// Slot `i` sent a challenge at `now_ms`: whether we asked for one and
    /// have not answered it. If so the caller registers with it now.
    pub fn take_challenge(&mut self, i: usize, now_ms: u64) -> bool {
        let Some(s) = self.slots.get_mut(i) else {
            return false;
        };
        if s.challenge_until_ms.take().is_none() {
            return false;
        }
        s.lookup_due_ms = Some(now_ms);
        s.registered = true;
        true
    }

    /// Whether the node's first registration is still to come at every relay,
    /// not begun or waiting for a challenge: a lookup would find nothing yet,
    /// and the next one is a second away.
    pub fn first_registration_pending(&self) -> bool {
        !self.slots.is_empty()
            && self.slots.iter().all(|s| {
                !s.registered && (s.next_reg_ms.is_none() || s.challenge_until_ms.is_some())
            })
    }

    /// Slots to send a self-lookup to now, each at most once: one scheduled
    /// by a registration; a retry of one unanswered for
    /// 1.5–2 s (each timeout counts a miss; a down slot is not retried); and
    /// every 4–5 s for slots in the `carrying` bit mask (bit `i` = slot `i`)
    /// — only with more than one relay: a single relay has no failover
    /// target, so carrying probes would buy nothing.
    pub fn due_self_lookups(&mut self, now_ms: u64, carrying: u8) -> Vec<usize> {
        let carrying = if self.slots.len() > 1 { carrying } else { 0 };
        let rng = &mut self.rng;
        self.slots
            .iter_mut()
            .enumerate()
            .filter_map(|(i, s)| {
                let carrying = i < 8 && carrying & (1u8 << i) != 0;
                s.self_lookup_due(now_ms, carrying, rng).then_some(i)
            })
            .collect()
    }

    /// Slot `i` answered a self-lookup: it is up and its misses reset.
    /// Acts only while a self-lookup to it is in flight (and consumes it),
    /// like [`RelaySet::on_self_not_found`], so an unsolicited or replayed
    /// answer cannot hold a dead relay up. Returns whether it acted.
    pub fn on_self_answer(&mut self, i: usize, now_ms: u64) -> bool {
        let Some(s) = self.slots.get_mut(i) else {
            return false;
        };
        if s.outstanding_until_ms.is_none() {
            return false;
        }
        s.up = true;
        s.misses = 0;
        s.outstanding_until_ms = None;
        s.last_answer_ms = Some(now_ms);
        true
    }

    /// Slot `i` answered our self-lookup `NotFound` at `now_ms`: it is
    /// reachable but does not hold our registration (it restarted, or just
    /// took our network). Make its registration due at once rather than at
    /// the next 16-24 s refresh, at most once per [`EARLY_REG_MIN_GAP_MS`]
    /// (the shortest refresh). Acts only while a self-lookup to it is in
    /// flight (and consumes it), so an unsolicited or repeated `NotFound`
    /// cannot drive registrations. Otherwise the `NotFound` is ignored: the
    /// lookup times out as a miss, so a relay that never holds our
    /// registration goes down like a silent one. Returns whether it acted.
    pub fn on_self_not_found(&mut self, i: usize, now_ms: u64) -> bool {
        let Some(s) = self.slots.get_mut(i) else {
            return false;
        };
        let recent = s
            .early_reg_ms
            .is_some_and(|t| now_ms < t.saturating_add(EARLY_REG_MIN_GAP_MS));
        if recent || s.outstanding_until_ms.is_none() {
            return false;
        }
        s.outstanding_until_ms = None;
        s.next_reg_ms = None;
        s.early_reg_ms = Some(now_ms);
        true
    }

    /// Whether slot `i` is up (a slot starts up; it is down after
    /// [`SELF_LOOKUP_MISSES_DOWN`] misses in a row). `false` out of range.
    pub fn is_up(&self, i: usize) -> bool {
        self.slots.get(i).is_some_and(|s| s.up)
    }

    /// The relay to send relayed data through for a peer whose "found" set
    /// is `found` (bit `i` = slot `i` answered): the lowest-index up slot in
    /// it, else the lowest-index slot in it. Found nowhere (no bit names a
    /// slot): the lowest-index up slot, else slot 0. `None` only when the set
    /// is empty.
    pub fn pick(&self, found: u8) -> Option<usize> {
        let in_found = |i: &usize| *i < 8 && found & (1u8 << i) != 0;
        let mut candidates = (0..self.slots.len()).filter(in_found);
        let first = candidates.clone().next();
        if first.is_none() {
            return (0..self.slots.len())
                .find(|&i| self.is_up(i))
                .or((!self.slots.is_empty()).then_some(0));
        }
        candidates.find(|&i| self.is_up(i)).or(first)
    }

    /// Swap in a new relay list. A slot whose address is unchanged is the
    /// same relay: it keeps its timers and liveness and takes its new id; a
    /// new one is due a registration at once. A different relay put at a
    /// reused `ip:port` therefore inherits the old one's state (and peers
    /// their found bits for it) until its first `NotFound` (a self-lookup's
    /// makes it register at once) or until those bits age out after
    /// `REG_TTL_MS`.
    pub fn replace(&mut self, next: Vec<(String, Box<dyn Rendezvous>)>) {
        debug_assert!(next.len() <= MAX_RELAYS, "at most {MAX_RELAYS} relays");
        let mut old = std::mem::take(&mut self.slots);
        self.slots = next
            .into_iter()
            .take(MAX_RELAYS)
            .map(|(id, rdv)| {
                let addr = rdv.server_addr();
                match old.iter().position(|s| s.rdv.server_addr() == addr) {
                    Some(k) => {
                        let mut kept = old.swap_remove(k);
                        kept.id = id;
                        kept.rdv = rdv;
                        kept
                    }
                    None => Slot::new(id, rdv),
                }
            })
            .collect();
    }

    pub fn status(&self, now_ms: u64) -> Vec<RelayStatus> {
        self.slots
            .iter()
            .map(|s| RelayStatus {
                id: s.id.clone(),
                addr: s.rdv.server_addr(),
                up: s.up,
                last_answer_ms_ago: s.last_answer_ms.map(|t| now_ms.saturating_sub(t)),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rendezvous::RdvEvent;
    use yip_io::poll::EgressDatagram;
    use yip_membership::Record;
    use yip_rendezvous::NodeId;

    struct FakeRdv(SocketAddr);

    impl FakeRdv {
        fn dg(&self) -> EgressDatagram {
            EgressDatagram {
                fate: 0,
                dst: self.0,
                bytes: Vec::new(),
                df_clear: false,
            }
        }
    }

    impl Rendezvous for FakeRdv {
        fn register(&mut self, _node: NodeId, _signed: Option<Record>) -> Option<EgressDatagram> {
            Some(self.dg())
        }
        fn request_challenge(&mut self) -> Option<EgressDatagram> {
            Some(self.dg())
        }
        fn register_v2(
            &mut self,
            _record: Record,
            _relay_id: [u8; 32],
            _transport: u8,
            _nonce: [u8; 16],
            _reg_sig: [u8; 64],
        ) -> Option<EgressDatagram> {
            Some(self.dg())
        }
        fn lookup(&mut self, _node: NodeId) -> EgressDatagram {
            self.dg()
        }
        fn relay(&mut self, _src: NodeId, _dst: NodeId, _payload: &[u8]) -> EgressDatagram {
            self.dg()
        }
        fn parse(&self, _dg: &[u8]) -> RdvEvent {
            RdvEvent::Ignored
        }
        fn server_addr(&self) -> SocketAddr {
            self.0
        }
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    fn slot(id: &str, port: u16) -> (String, Box<dyn Rendezvous>) {
        (id.to_string(), Box::new(FakeRdv(addr(port))))
    }

    /// An RNG whose draws give the longest timeout (2 s) and probe spacing
    /// (5 s): `501_500 % 501 == 500`, `501_500 % 1001 == 1000`.
    const SLOWEST: u64 = 501_500;

    fn slowest(slots: Vec<(String, Box<dyn Rendezvous>)>) -> RelaySet {
        RelaySet::with_rng(slots, Box::new(|| SLOWEST))
    }

    fn two() -> RelaySet {
        slowest(vec![slot("a", 1000), slot("b", 2000)])
    }

    /// Registers every due slot at `now`, as the caller would.
    fn register_due(set: &mut RelaySet, now: u64) -> Vec<usize> {
        let due = set.due_registrations(now);
        for &i in &due {
            set.registered(i, now);
        }
        due
    }

    /// The first time at or after `from` that slot `i` is due a registration.
    fn next_registration(set: &mut RelaySet, i: usize, from: u64) -> u64 {
        (from..from + 60_000)
            .find(|&t| set.due_registrations(t).contains(&i))
            .expect("a refresh within 60 s")
    }

    /// Without a challenge the node asks again, and gives the relay up after
    /// three tries; it looks itself up once its registration is out.
    #[test]
    fn a_lost_challenge_is_asked_for_again() {
        let mut set = RelaySet::with_rng(vec![slot("a", 1000)], Box::new(|| 500));
        assert!(set.first_registration_pending(), "not begun");
        assert_eq!(set.due_registrations(0), vec![0]);
        set.challenge_requested(0, 0);
        assert!(set.first_registration_pending());
        assert!(set.due_self_lookups(0, 0).is_empty(), "not registered yet");
        assert!(set.due_registrations(1_499).is_empty());
        assert_eq!(set.due_registrations(2_000), vec![0], "asked again");
        set.challenge_requested(0, 2_000);
        assert!(set.take_challenge(0, 2_100));
        assert!(!set.take_challenge(0, 2_100), "each request once");
        assert!(!set.first_registration_pending());
        assert_eq!(set.due_self_lookups(2_100, 0), vec![0]);
        assert!(set.on_self_answer(0, 2_200));

        let mut set = RelaySet::with_rng(vec![slot("a", 1000)], Box::new(|| 500));
        for t in [0, 2_000, 4_000] {
            assert!(set.is_up(0));
            assert_eq!(set.due_registrations(t), vec![0]);
            set.challenge_requested(0, t);
        }
        assert!(set.due_registrations(6_000).is_empty());
        assert!(!set.is_up(0));
        assert!(!set.first_registration_pending(), "lookups go on without");
        // The normal refresh asks again.
        assert_eq!(set.due_registrations(4_000 + 24_000), vec![0]);
    }

    /// A challenge nobody asked for is not answered.
    #[test]
    fn an_unsolicited_challenge_is_ignored() {
        let mut set = RelaySet::with_rng(vec![slot("a", 1000)], Box::new(|| 500));
        assert!(!set.take_challenge(0, 0));
        assert!(!set.take_challenge(7, 0));
        set.registered(0, 0);
        assert!(!set.take_challenge(0, 10));
    }

    #[test]
    fn refresh_is_jittered_between_16_and_24_seconds() {
        assert_eq!(REG_JITTER_PCT, 20);
        // A seeded xorshift, so the 1,000 draws are reproducible.
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let rng = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut set = RelaySet::with_rng(vec![slot("a", 1000)], Box::new(rng));
        let mut now = 0;
        assert_eq!(
            set.due_registrations(now),
            vec![0],
            "never registered: due at once"
        );
        let (mut lo, mut hi) = (u64::MAX, 0);
        for _ in 0..1_000 {
            set.registered(0, now);
            let next = next_registration(&mut set, 0, now);
            let gap = next - now;
            assert!(
                (16_000..=24_000).contains(&gap),
                "refresh gap {gap} ms out of 16-24 s"
            );
            lo = lo.min(gap);
            hi = hi.max(gap);
            now = next;
        }
        assert!(
            lo < 17_000 && hi > 23_000,
            "jitter spans the band: {lo}..{hi}"
        );

        // The window's edges, from the extreme RNG values.
        for (v, want) in [(0u64, 16_000u64), (8_000, 24_000)] {
            let mut set = RelaySet::with_rng(vec![slot("a", 1000)], Box::new(move || v));
            set.registered(0, 0);
            assert_eq!(next_registration(&mut set, 0, 0), want);
        }
    }

    #[test]
    fn three_missed_self_lookups_mark_down_and_an_answer_brings_up() {
        let mut set = two();
        assert!(set.is_up(0) && set.is_up(1), "a slot starts up");
        assert_eq!(register_due(&mut set, 0), vec![0, 1]);
        assert_eq!(
            set.due_self_lookups(0, 0),
            vec![0, 1],
            "self-lookup right after registering"
        );
        assert!(set.due_self_lookups(0, 0).is_empty(), "each slot once");
        // Slot 1 answers; slot 0 stays silent.
        set.on_self_answer(1, 100);
        assert!(
            set.due_self_lookups(1_999, 0).is_empty(),
            "no retry before 2 s"
        );
        assert_eq!(set.due_self_lookups(2_000, 0), vec![0], "retry 1 (miss 1)");
        assert!(set.is_up(0));
        assert_eq!(set.due_self_lookups(4_000, 0), vec![0], "retry 2 (miss 2)");
        assert!(set.is_up(0));
        assert!(
            set.due_self_lookups(6_000, 0).is_empty(),
            "miss 3: no further retry"
        );
        assert!(!set.is_up(0), "three misses in a row: down");
        assert!(set.is_up(1));
        assert!(
            set.due_self_lookups(9_000, 0).is_empty(),
            "down and idle: wait for the schedule"
        );

        // Still probed on its normal schedule: the next registration.
        let t = next_registration(&mut set, 0, 6_000);
        set.registered(0, t);
        assert_eq!(set.due_self_lookups(t, 0), vec![0]);
        set.on_self_answer(0, t + 50);
        assert!(set.is_up(0), "up again at its next answer");

        // Misses reset on an answer: two misses, an answer, then two more is still up.
        set.registered(1, t);
        assert_eq!(set.due_self_lookups(t, 0), vec![1]);
        assert_eq!(set.due_self_lookups(t + 2_000, 0), vec![1]);
        assert_eq!(set.due_self_lookups(t + 4_000, 0), vec![1]);
        set.on_self_answer(1, t + 4_100);
        set.registered(1, t + 5_000);
        assert_eq!(set.due_self_lookups(t + 5_000, 0), vec![1]);
        assert_eq!(set.due_self_lookups(t + 7_000, 0), vec![1]);
        assert_eq!(set.due_self_lookups(t + 9_000, 0), vec![1]);
        assert!(set.is_up(1), "two misses after an answer: still up");

        // A single relay gets no carrying probes: nothing to fail over to.
        let mut set = slowest(vec![slot("a", 1000)]);
        register_due(&mut set, 0);
        assert_eq!(set.due_self_lookups(0, 1), vec![0]);
        set.on_self_answer(0, 10);
        assert!(
            (10..15_000).all(|t| set.due_self_lookups(t, 1).is_empty()),
            "no 5 s probes with one relay"
        );

        // A down slot carrying traffic is probed every 5 s and comes back on an answer.
        let mut set = two();
        register_due(&mut set, 0);
        assert_eq!(set.due_self_lookups(0, 1), vec![0, 1]);
        set.on_self_answer(1, 0);
        assert_eq!(set.due_self_lookups(2_000, 1), vec![0]);
        assert_eq!(set.due_self_lookups(4_000, 1), vec![0]);
        // Miss 3 marks it down; 5 s since the round began, so the regular
        // carrying probe goes out in the same call (no retry of its own).
        assert_eq!(set.due_self_lookups(6_000, 1), vec![0]);
        assert!(!set.is_up(0));
        // That probe times out: a miss, no retry; the next comes 5 s later.
        assert!(set.due_self_lookups(8_000, 1).is_empty());
        assert!(set.due_self_lookups(10_999, 1).is_empty());
        let probe = (11_000..20_000)
            .find(|&t| !set.due_self_lookups(t, 1).is_empty())
            .expect("a down carrying slot is still probed");
        assert_eq!(probe, 11_000, "probed every 5 s while down");
        set.on_self_answer(0, probe + 10);
        assert!(set.is_up(0));
    }

    /// Drives two slots on a 100 ms tick: registers when due, sends due
    /// self-lookups, and answers them (slot 1 always; slot 0 until it dies
    /// right after its first answer at or after `fail_after_first_answer_at`).
    /// Returns when slot 0 died and the first tick at which it reads down.
    fn time_to_down(carrying: u8, fail_after_first_answer_at: u64, slow: bool) -> (u64, u64) {
        let slots = vec![slot("a", 1000), slot("b", 2000)];
        let mut set = if slow {
            slowest(slots)
        } else {
            RelaySet::new(slots)
        };
        let mut fail_at = None;
        let mut t = 0;
        while t < 200_000 {
            register_due(&mut set, t);
            let sent = set.due_self_lookups(t, carrying);
            if sent.contains(&1) {
                set.on_self_answer(1, t);
            }
            if sent.contains(&0) && fail_at.is_none() {
                // The relay answers at once.
                set.on_self_answer(0, t);
                if t >= fail_after_first_answer_at {
                    // It dies right after this answer.
                    fail_at = Some(t);
                }
            }
            if let Some(f) = fail_at {
                if !set.is_up(0) {
                    return (f, t);
                }
            }
            t += 100;
        }
        panic!("never detected the failure");
    }

    /// A self-lookup that starts while a challenge is awaited hides that
    /// wait's miss, but only the one.
    #[test]
    fn a_relay_that_never_answers_is_down_within_8s() {
        for relaying_from in (0..=2_000).step_by(50) {
            let mut set = slowest(vec![slot("a", 1000), slot("b", 2000)]);
            let down = (0..20_000).step_by(50).find(|&t| {
                for i in set.due_registrations(t) {
                    if i == 0 {
                        set.challenge_requested(0, t);
                    } else {
                        set.registered(i, t);
                    }
                }
                let carrying = u8::from(t >= relaying_from);
                if set.due_self_lookups(t, carrying).contains(&1) {
                    set.on_self_answer(1, t);
                }
                !set.is_up(0)
            });
            assert!(
                down.is_some_and(|t| t <= 8_000),
                "relaying from {relaying_from}: down at {down:?}"
            );
        }
    }

    #[test]
    fn a_down_relay_is_detected_within_30s_idle_and_11s_carrying() {
        // Sweep where in the cycle the relay dies.
        // Both with random jitter and with the slowest timeouts and probes.
        for slow in [false, true] {
            for start in (0..60_000).step_by(1_700) {
                let (f, d) = time_to_down(0, start, slow);
                assert!(d - f <= 30_000, "idle: detected after {} ms", d - f);
                let (f, d) = time_to_down(1, start, slow);
                assert!(d - f <= 11_000, "carrying: detected after {} ms", d - f);
            }
        }
    }

    #[test]
    fn pick_prefers_the_primary_then_any_up_relay_in_found() {
        assert_eq!(RelaySet::new(Vec::new()).pick(0b00), None, "no relays");
        let mut set = two();
        assert_eq!(set.pick(0b00), Some(0), "found nowhere: the lowest up slot");
        assert_eq!(set.pick(0b11), Some(0), "both up: the primary");
        assert_eq!(set.pick(0b10), Some(1));
        assert_eq!(set.pick(0b01), Some(0));
        assert_eq!(set.pick(0b100), Some(0), "bits beyond the set are ignored");
        // Take the primary down.
        register_due(&mut set, 0);
        set.due_self_lookups(0, 0);
        set.on_self_answer(1, 10);
        for t in [2_000, 4_000, 6_000] {
            set.due_self_lookups(t, 0);
        }
        assert!(!set.is_up(0) && set.is_up(1));
        assert_eq!(
            set.pick(0b11),
            Some(1),
            "the primary is down: the other up relay"
        );
        assert_eq!(
            set.pick(0b01),
            Some(0),
            "no up relay in found: still the one that found it"
        );
        assert_eq!(set.pick(0), Some(1), "found nowhere: the lowest up slot");
        // Both down: lowest index in found.
        set.registered(1, 7_000);
        for t in [7_000, 9_000, 11_000, 13_000] {
            set.due_self_lookups(t, 0);
        }
        assert!(!set.is_up(1));
        assert_eq!(set.pick(0b11), Some(0));
        assert_eq!(set.pick(0b10), Some(1));
        assert_eq!(set.pick(0), Some(0), "found nowhere, none up: slot 0");
    }

    #[test]
    fn replace_keeps_state_of_unchanged_relays_and_registers_new_ones_at_once() {
        let mut set = two();
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
        assert_eq!(set.addrs(), vec![addr(1000), addr(2000)]);
        assert_eq!(set.slot_of(addr(2000)), Some(1));
        assert_eq!(set.slot_of(addr(9)), None);
        register_due(&mut set, 0);
        set.due_self_lookups(0, 0);
        set.on_self_answer(1, 10);
        for t in [2_000, 4_000, 6_000] {
            set.due_self_lookups(t, 0);
        }
        assert!(!set.is_up(0) && set.is_up(1));

        // "b" stays (now the primary), "a" goes, "c" arrives.
        set.replace(vec![slot("b", 2000), slot("c", 3000)]);
        assert_eq!(set.addrs(), vec![addr(2000), addr(3000)]);
        assert!(set.is_up(0) && set.is_up(1));
        assert_eq!(
            set.due_registrations(6_500),
            vec![1],
            "only the new relay is due at once"
        );
        let st = set.status(6_510);
        assert_eq!(st[0].id, "b");
        assert_eq!(st[0].addr, addr(2000));
        assert_eq!(
            st[0].last_answer_ms_ago,
            Some(6_500),
            "b kept its last answer"
        );
        assert_eq!(st[1].id, "c");
        assert_eq!(st[1].last_answer_ms_ago, None);
        assert!(st[1].up);

        // A down relay kept across a replace stays down.
        set.replace(vec![slot("a", 1000)]);
        assert_eq!(
            set.due_registrations(6_600),
            vec![0],
            "a re-added relay is new"
        );
        let mut set = two();
        register_due(&mut set, 0);
        set.due_self_lookups(0, 0);
        for t in [2_000, 4_000, 6_000] {
            set.due_self_lookups(t, 0);
        }
        set.replace(vec![slot("a", 1000)]);
        assert!(!set.is_up(0), "kept state includes down");
        assert!(
            set.due_registrations(6_600).is_empty(),
            "kept refresh timer"
        );
        let json = serde_json::to_string(&set.status(6_600)).expect("serialize");
        assert!(json.contains("\"up\":false"), "{json}");
        assert!(set.get(0).is_some() && set.get(1).is_none());
    }

    #[test]
    fn only_an_answer_to_a_self_lookup_in_flight_counts() {
        let mut set = two();
        register_due(&mut set, 0);
        set.due_self_lookups(0, 0);
        for t in [2_000, 4_000, 6_000] {
            set.due_self_lookups(t, 0);
        }
        assert!(!set.is_up(0), "three misses: down");
        // An unsolicited answer (none in flight) is ignored: it neither
        // brings the slot up nor counts as its last answer.
        assert!(!set.on_self_answer(0, 6_100));
        assert!(!set.is_up(0));
        assert_eq!(set.status(6_100)[0].last_answer_ms_ago, None);
        // The next lookup's answer does, once.
        let at = next_registration(&mut set, 0, 6_100);
        set.registered(0, at);
        assert!(set.due_self_lookups(at, 0).contains(&0));
        assert!(set.on_self_answer(0, at + 10));
        assert!(set.is_up(0));
        assert!(!set.on_self_answer(0, at + 20), "consumed");
    }

    #[test]
    fn early_registrations_are_spaced_by_the_shortest_refresh() {
        assert_eq!(EARLY_REG_MIN_GAP_MS, 16_000);
        let mut set = two();
        register_due(&mut set, 0);
        set.due_self_lookups(0, 0);
        assert!(set.on_self_not_found(0, 100));
        // Another lookup in flight just before the gap ends, and at it.
        let t = 100 + EARLY_REG_MIN_GAP_MS;
        set.registered(0, t - 10);
        assert!(set.due_self_lookups(t - 10, 0).contains(&0));
        assert!(!set.on_self_not_found(0, t - 1), "inside the gap");
        assert!(set.on_self_not_found(0, t), "exactly the gap later");
    }

    #[test]
    fn os_rng_draws_differ() {
        assert_ne!(os_rng(), os_rng());
    }

    #[test]
    fn refresh_intervals_come_from_the_injected_rng() {
        let draws = std::cell::Cell::new(0u64);
        let seq = [0u64, 8_000, 8_001, 4_000];
        let mut set = RelaySet::with_rng(
            vec![slot("a", 1000)],
            Box::new(move || {
                let v = seq[usize::try_from(draws.get()).unwrap() % seq.len()];
                draws.set(draws.get() + 1);
                v
            }),
        );
        assert_eq!(set.refresh_interval_ms(), 16_000, "draw 0: the shortest");
        assert_eq!(set.refresh_interval_ms(), 24_000, "draw 8000: the longest");
        assert_eq!(set.refresh_interval_ms(), 16_000, "draw 8001 wraps");
        assert_eq!(set.refresh_interval_ms(), 20_000, "one draw per call");
    }

    #[test]
    fn a_relay_at_our_own_listen_address_is_this_node() {
        let e = |uri: &str| yip_proto::ctrl::RelayEndpoint {
            id: uri.into(),
            uri: uri.into(),
        };
        let own = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        let is_us = |uri: &str, listen: Option<SocketAddr>| match check_relay_list(
            &[e(uri)],
            listen,
            &[],
        ) {
            Ok(_) => false,
            Err(why) => {
                assert!(why.contains("is this node"), "{why}");
                true
            }
        };
        // The explicit listen address, either family.
        assert!(is_us("192.0.2.1:5000", own("192.0.2.1:5000")));
        assert!(is_us("[2001:db8::1]:5000", own("[2001:db8::1]:5000")));
        assert!(
            !is_us("192.0.2.1:5000", own("192.0.2.2:5000")),
            "another host"
        );
        assert!(
            !is_us("192.0.2.1:5001", own("192.0.2.1:5000")),
            "another port"
        );
        // Loopback at our port, whatever we bound.
        assert!(is_us("127.0.0.1:5000", own("0.0.0.0:5000")));
        assert!(is_us("[::1]:5000", own("[::]:5000")));
        assert!(is_us("127.0.0.1:5000", own("192.0.2.1:5000")));
        assert!(!is_us("127.0.0.1:6000", own("0.0.0.0:5000")));
        // A wildcard bind with no interface list matches no other address.
        assert!(!is_us("192.0.2.1:5000", own("0.0.0.0:5000")));
        // Port 0 or no address: our address is unknown.
        assert!(!is_us("127.0.0.1:5000", own("127.0.0.1:0")));
        assert!(!is_us("127.0.0.1:5000", None));
    }

    #[test]
    fn a_wildcard_bind_is_every_interface_address_at_its_port() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let ifaces = [ip("127.0.0.1"), ip("192.0.2.7"), ip("2001:db8::7")];
        let us = |relay: &str, listen: &str| is_own_addr(addr_of(relay), addr_of(listen), &ifaces);
        // Dual-stack `[::]`: every interface address, in either form.
        assert!(us("192.0.2.7:443", "[::]:443"));
        assert!(us("[::ffff:192.0.2.7]:443", "[::]:443"), "IPv4-mapped");
        assert!(us("[2001:db8::7]:443", "[::]:443"));
        assert!(!us("192.0.2.8:443", "[::]:443"), "not ours");
        assert!(!us("192.0.2.7:444", "[::]:443"), "another port");
        // `0.0.0.0` listens on IPv4 only: an IPv6 interface address at our
        // port is another socket.
        assert!(us("192.0.2.7:443", "0.0.0.0:443"));
        assert!(us("[::ffff:192.0.2.7]:443", "0.0.0.0:443"), "IPv4-mapped");
        assert!(!us("[2001:db8::7]:443", "0.0.0.0:443"));
        // An explicit bind is that address alone.
        assert!(!us("192.0.2.7:443", "192.0.2.9:443"));
        assert!(!us("[2001:db8::7]:443", "[2001:db8::9]:443"));
        // An IPv4-mapped listen or loopback is the same address.
        assert!(us("192.0.2.9:443", "[::ffff:192.0.2.9]:443"));
        assert!(us("[::ffff:192.0.2.9]:443", "192.0.2.9:443"));
        assert!(
            us("[::ffff:127.0.0.1]:443", "192.0.2.9:443"),
            "mapped loopback"
        );
        // Port 0: our address is unknown.
        assert!(!is_own_addr(
            addr_of("192.0.2.7:0"),
            addr_of("[::]:0"),
            &ifaces
        ));
        // Through `check_relay_list`.
        let e = |uri: &str| yip_proto::ctrl::RelayEndpoint {
            id: uri.into(),
            uri: uri.into(),
        };
        let why = check_relay_list(&[e("192.0.2.7:443")], Some(addr_of("[::]:443")), &ifaces)
            .unwrap_err();
        assert!(why.contains("is this node"), "{why}");
        assert!(
            check_relay_list(&[e("192.0.2.8:443")], Some(addr_of("[::]:443")), &ifaces).is_ok()
        );
    }

    #[test]
    fn only_a_wildcard_bind_reads_the_interface_list() {
        fn one() -> Vec<IpAddr> {
            vec![IpAddr::from([192, 0, 2, 7])]
        }
        let own = |s: &str| Some(addr_of(s));
        assert_eq!(own_ips(own("0.0.0.0:443"), one), one());
        assert_eq!(own_ips(own("[::]:443"), one), one());
        assert_eq!(own_ips(own("[::ffff:0.0.0.0]:443"), one), one());
        assert!(own_ips(own("192.0.2.9:443"), one).is_empty());
        assert!(own_ips(own("[2001:db8::9]:443"), one).is_empty());
        assert!(own_ips(None, one).is_empty());
    }

    #[test]
    fn the_interface_list_is_the_hosts() {
        // Whatever the host has (yip-io tests the list itself): a host
        // with any address gets a non-empty list.
        let host = yip_io::local_interface_addrs().unwrap_or_default();
        assert_eq!(interface_ips().is_empty(), host.is_empty());
    }

    #[test]
    fn carrying_probes_go_to_the_slots_in_the_carrying_mask() {
        let mut set = two();
        register_due(&mut set, 0);
        for i in set.due_self_lookups(0, 0) {
            assert!(set.on_self_answer(i, 10));
        }
        // Slot 1 carries; slot 0 waits for its next refresh (over 16 s).
        let mut probed = [0usize; 2];
        for t in (100..=15_000).step_by(100) {
            for i in set.due_self_lookups(t, 0b10) {
                probed[i] += 1;
                set.on_self_answer(i, t + 1);
            }
        }
        assert_eq!(probed, [0, 3], "every 5 s on slot 1 only");
    }

    #[test]
    fn push_adds_a_secondary_due_at_once() {
        let mut set = RelaySet::new(vec![slot("a", 1000)]);
        register_due(&mut set, 0);
        set.push("b".to_string(), Box::new(FakeRdv(addr(2000))));
        assert_eq!(set.addrs(), vec![addr(1000), addr(2000)]);
        assert_eq!(set.due_registrations(1), vec![1]);
    }

    #[test]
    fn a_relay_list_keeps_the_controllers_ids() {
        let e = |id: &str, uri: &str| yip_proto::ctrl::RelayEndpoint {
            id: id.into(),
            uri: uri.into(),
        };
        let got = check_relay_list(
            &[e("r-a", "192.0.2.1:5000"), e("r-b", "192.0.2.2:5000")],
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                ("r-a".to_string(), addr_of("192.0.2.1:5000")),
                ("r-b".to_string(), addr_of("192.0.2.2:5000")),
            ]
        );
        // An id unfit for status (empty, too long, control characters) is
        // replaced by the address.
        for bad in [
            String::new(),
            "x".repeat(MAX_RELAY_ID_LEN + 1),
            "a\nb".into(),
        ] {
            let got = check_relay_list(&[e(&bad, "192.0.2.1:5000")], None, &[]).unwrap();
            assert_eq!(got[0].0, "192.0.2.1:5000", "{bad:?}");
        }
        let longest = "x".repeat(MAX_RELAY_ID_LEN);
        let got = check_relay_list(&[e(&longest, "192.0.2.1:5000")], None, &[]).unwrap();
        assert_eq!(got[0].0, longest);
    }

    fn addr_of(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn replace_keeps_a_relay_at_the_same_address_under_its_new_id() {
        let mut set = RelaySet::new(vec![slot("a", 1000)]);
        register_due(&mut set, 0);
        set.replace(vec![slot("r-a", 1000)]);
        assert!(
            set.due_registrations(1_000).is_empty(),
            "same relay: refresh timer kept"
        );
        assert_eq!(set.status(1_000)[0].id, "r-a");
    }

    #[test]
    fn replace_treats_a_relay_at_a_new_address_as_new() {
        let mut set = RelaySet::new(vec![slot("a", 1000)]);
        register_due(&mut set, 0);
        assert!(set.due_registrations(1_000).is_empty());
        set.replace(vec![slot("a", 1001)]);
        assert_eq!(
            set.due_registrations(1_000),
            vec![0],
            "no registration at the new address yet"
        );
    }
}
