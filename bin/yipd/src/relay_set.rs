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
//! Pure and clock-injected: no sockets. Callers pass `now_ms`, send the
//! datagrams the `due_*` calls name, and report back (`registered`,
//! `on_self_answer`).
use std::net::SocketAddr;

use serde::Serialize;

use crate::peer_manager::REG_REFRESH_MS;
use crate::rendezvous::Rendezvous;

/// Registration refresh jitter: [`REG_REFRESH_MS`] ± this percentage,
/// uniform (16–24 s), always on.
pub const REG_JITTER_PCT: u64 = 20;
/// How long a self-lookup waits for its answer before it counts as a miss
/// (and, while the relay is still up, is retried).
pub const SELF_LOOKUP_TIMEOUT_MS: u64 = 2_000;
/// Misses in a row that mark a relay down.
pub const SELF_LOOKUP_MISSES_DOWN: u32 = 3;
/// Self-lookup cadence for a relay that carries relayed traffic for us.
pub const ACTIVE_PROBE_MS: u64 = 5_000;
/// The most relays a node uses (primary and secondary).
pub const MAX_RELAYS: usize = 2;

/// One relay's state, for the control socket's status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelayStatus {
    pub id: String,
    pub addr: SocketAddr,
    pub up: bool,
    pub last_answer_ms_ago: Option<u64>,
}

struct Slot {
    id: String,
    rdv: Box<dyn Rendezvous>,
    /// When the next registration is due; `None` = never registered (due now).
    next_reg_ms: Option<u64>,
    /// A self-lookup scheduled (by a registration) for this time.
    lookup_due_ms: Option<u64>,
    /// When the unanswered self-lookup in flight was sent.
    outstanding_ms: Option<u64>,
    /// When the last probe round (not a retry) started; paces the
    /// [`ACTIVE_PROBE_MS`] probes.
    last_round_ms: Option<u64>,
    misses: u32,
    up: bool,
    last_answer_ms: Option<u64>,
}

impl Slot {
    fn new(id: String, rdv: Box<dyn Rendezvous>) -> Self {
        Self {
            id,
            rdv,
            next_reg_ms: None,
            lookup_due_ms: None,
            outstanding_ms: None,
            last_round_ms: None,
            misses: 0,
            up: true,
            last_answer_ms: None,
        }
    }

    /// Whether a self-lookup goes out at `now`; updates misses and the
    /// in-flight state.
    fn self_lookup_due(&mut self, now: u64, carrying: bool) -> bool {
        if let Some(sent) = self.outstanding_ms {
            if now < sent.saturating_add(SELF_LOOKUP_TIMEOUT_MS) {
                return false;
            }
            self.misses = self.misses.saturating_add(1);
            self.outstanding_ms = None;
            if self.misses >= SELF_LOOKUP_MISSES_DOWN {
                self.up = false;
            }
            if self.up {
                // Retry.
                self.outstanding_ms = Some(now);
                return true;
            }
            // Down: no retries; wait for the normal schedule.
        }
        let scheduled = self.lookup_due_ms.is_some_and(|t| now >= t);
        let active = carrying
            && self
                .last_round_ms
                .is_none_or(|t| now >= t.saturating_add(ACTIVE_PROBE_MS));
        if scheduled || active {
            self.lookup_due_ms = None;
            self.last_round_ms = Some(now);
            self.outstanding_ms = Some(now);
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

    /// Add a relay after the existing ones (the configured secondary); due a
    /// registration at once. Ignored past [`MAX_RELAYS`].
    pub fn push(&mut self, id: String, rdv: Box<dyn Rendezvous>) {
        debug_assert!(self.slots.len() < MAX_RELAYS, "at most {MAX_RELAYS} relays");
        if self.slots.len() < MAX_RELAYS {
            self.slots.push(Slot::new(id, rdv));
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
    /// [`RelaySet::registered`].
    pub fn due_registrations(&mut self, now_ms: u64) -> Vec<usize> {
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
        }
    }

    /// Slots to send a self-lookup to now, each at most once: one scheduled
    /// by a registration; a retry of one unanswered for
    /// [`SELF_LOOKUP_TIMEOUT_MS`] (each timeout counts a miss; a down slot is
    /// not retried); and every [`ACTIVE_PROBE_MS`] for slots in the
    /// `carrying` bit mask (bit `i` = slot `i`).
    pub fn due_self_lookups(&mut self, now_ms: u64, carrying: u8) -> Vec<usize> {
        self.slots
            .iter_mut()
            .enumerate()
            .filter_map(|(i, s)| {
                let carrying = i < 8 && carrying & (1u8 << i) != 0;
                s.self_lookup_due(now_ms, carrying).then_some(i)
            })
            .collect()
    }

    /// Slot `i` answered a self-lookup: it is up and its misses reset.
    pub fn on_self_answer(&mut self, i: usize, now_ms: u64) {
        if let Some(s) = self.slots.get_mut(i) {
            s.up = true;
            s.misses = 0;
            s.outstanding_ms = None;
            s.last_answer_ms = Some(now_ms);
        }
    }

    /// Whether slot `i` is up (a slot starts up; it is down after
    /// [`SELF_LOOKUP_MISSES_DOWN`] misses in a row). `false` out of range.
    pub fn is_up(&self, i: usize) -> bool {
        self.slots.get(i).is_some_and(|s| s.up)
    }

    /// The relay to send relayed data through for a peer whose "found" set
    /// is `found` (bit `i` = slot `i` answered): the lowest-index up slot in
    /// it, else the lowest-index slot in it, else `None`.
    pub fn pick(&self, found: u8) -> Option<usize> {
        let in_found = |i: &usize| *i < 8 && found & (1u8 << i) != 0;
        let mut candidates = (0..self.slots.len()).filter(in_found);
        let first = candidates.clone().next();
        candidates.find(|&i| self.is_up(i)).or(first)
    }

    /// Swap in a new relay list. A slot whose id (and address) is unchanged
    /// keeps its timers and liveness; a new one is due a registration at once.
    pub fn replace(&mut self, next: Vec<(String, Box<dyn Rendezvous>)>) {
        debug_assert!(next.len() <= MAX_RELAYS, "at most {MAX_RELAYS} relays");
        let mut old = std::mem::take(&mut self.slots);
        self.slots = next
            .into_iter()
            .take(MAX_RELAYS)
            .map(|(id, rdv)| {
                let addr = rdv.server_addr();
                match old
                    .iter()
                    .position(|s| s.id == id && s.rdv.server_addr() == addr)
                {
                    Some(k) => {
                        let mut kept = old.swap_remove(k);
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
            }
        }
    }

    impl Rendezvous for FakeRdv {
        fn register(&mut self, _node: NodeId, _signed: Option<Record>) -> Option<EgressDatagram> {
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

    fn two() -> RelaySet {
        RelaySet::new(vec![slot("a", 1000), slot("b", 2000)])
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

        // A down slot carrying traffic is probed every 5 s and comes back on an answer.
        let mut set = RelaySet::new(vec![slot("a", 1000)]);
        register_due(&mut set, 0);
        assert_eq!(set.due_self_lookups(0, 1), vec![0]);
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

    /// Drives one slot on a 100 ms tick: registers when due, sends due
    /// self-lookups, and answers them while `alive(t)`. Returns the first tick
    /// at which the slot reads down.
    fn time_to_down(carrying: u8, fail_after_first_answer_at: u64) -> (u64, u64) {
        let mut set = RelaySet::new(vec![slot("a", 1000)]);
        let mut fail_at = None;
        let mut t = 0;
        while t < 200_000 {
            register_due(&mut set, t);
            let sent = set.due_self_lookups(t, carrying);
            if !sent.is_empty() && fail_at.is_none() {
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

    #[test]
    fn a_down_relay_is_detected_within_30s_idle_and_11s_carrying() {
        // Sweep where in the cycle the relay dies.
        for start in (0..60_000).step_by(1_700) {
            let (f, d) = time_to_down(0, start);
            assert!(d - f <= 30_000, "idle: detected after {} ms", d - f);
            let (f, d) = time_to_down(1, start);
            assert!(d - f <= 11_000, "carrying: detected after {} ms", d - f);
        }
    }

    #[test]
    fn pick_prefers_the_primary_then_any_up_relay_in_found() {
        let mut set = two();
        assert_eq!(set.pick(0b00), None);
        assert_eq!(set.pick(0b11), Some(0), "both up: the primary");
        assert_eq!(set.pick(0b10), Some(1));
        assert_eq!(set.pick(0b01), Some(0));
        assert_eq!(set.pick(0b100), None, "bits beyond the set are ignored");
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
        // Both down: lowest index in found.
        set.registered(1, 7_000);
        for t in [7_000, 9_000, 11_000, 13_000] {
            set.due_self_lookups(t, 0);
        }
        assert!(!set.is_up(1));
        assert_eq!(set.pick(0b11), Some(0));
        assert_eq!(set.pick(0b10), Some(1));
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
    fn push_adds_a_secondary_due_at_once() {
        let mut set = RelaySet::new(vec![slot("a", 1000)]);
        register_due(&mut set, 0);
        set.push("b".to_string(), Box::new(FakeRdv(addr(2000))));
        assert_eq!(set.addrs(), vec![addr(1000), addr(2000)]);
        assert_eq!(set.due_registrations(1), vec![1]);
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
