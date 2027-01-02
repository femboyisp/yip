//! Per-peer connection path state machine: escalate Direct -> Punch -> Relay,
//! each with a bounded window, feeding candidate addresses to the caller's
//! handshake machinery. A candidate is ONLY ever a probe target — the caller
//! commits a path (via `committed`) only once a Noise handshake completes over
//! it (the anti-hijack invariant lives in the caller; this SM never sends).
use std::net::SocketAddr;

/// Direct-stage window before escalating to punch.
pub const DIRECT_MS: u64 = 3_000;
/// Punch-stage window before escalating to relay.
pub const PUNCH_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Direct,
    Punched,
    Relayed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathStage {
    Direct,
    Punching,
    Relaying,
    Failed,
}

/// What the caller should do this tick for a not-yet-established peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAction {
    /// Nothing to do (committed, or waiting within a window).
    Idle,
    /// Send a `Lookup` for this peer (entering/among the punch stage).
    NeedLookup,
    /// Probe this candidate with a handshake Init.
    Probe(SocketAddr),
    /// Send the handshake/data via the relay.
    Relay,
    /// No path available (no direct endpoint and no rendezvous).
    Failed,
}

pub struct PathState {
    stage: PathStage,
    has_rendezvous: bool,
    direct: Option<SocketAddr>,
    candidate: Option<SocketAddr>, // reflexive addr for the punch stage
    stage_started_ms: u64,
    committed: bool,
    looked_up: bool,
    relay_only: bool,
    /// Never leave Direct (#565): a QUIC/TLS peer is reached only at its
    /// endpoint, so raw punch and relay traffic never carry it.
    direct_only: bool,
    /// The punch window was extended this round (#568: a peer opens its
    /// NAT toward predicted ports).
    extended: bool,
}

impl PathState {
    pub fn new(has_direct: bool, has_rendezvous: bool, now_ms: u64) -> Self {
        let stage = if has_direct {
            PathStage::Direct
        } else if has_rendezvous {
            PathStage::Punching
        } else {
            PathStage::Failed
        };
        Self {
            stage,
            has_rendezvous,
            direct: None,
            candidate: None,
            stage_started_ms: now_ms,
            committed: false,
            looked_up: false,
            relay_only: false,
            direct_only: false,
            extended: false,
        }
    }

    /// Pin this path to Direct (`true`), or let it escalate again (#565).
    pub fn set_direct_only(&mut self, on: bool, now_ms: u64) {
        self.direct_only = on;
        if on {
            self.candidate = None;
            self.enter(PathStage::Direct, now_ms);
        }
    }

    /// Whether this path is pinned to Direct ([`PathState::set_direct_only`]).
    pub fn is_direct_only(&self) -> bool {
        self.direct_only
    }

    /// A path that goes straight to Relay and never attempts Direct/UDP-punch —
    /// used by the `rendezvous=tls://` client (3c.4), where UDP (hence Direct
    /// and hole-punch) is blocked, so relaying from the first packet is correct
    /// and avoids the ~8 s of failing Direct/Punch windows.
    pub fn relay_only(now_ms: u64) -> Self {
        let mut s = Self::new(false, true, now_ms);
        s.enter(PathStage::Relaying, now_ms);
        s.relay_only = true;
        s
    }

    pub fn stage(&self) -> PathStage {
        self.stage
    }

    /// Whether this path may use a rendezvous (punch, then relay).
    #[cfg(test)]
    pub(crate) fn has_rendezvous(&self) -> bool {
        self.has_rendezvous
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "candidate getter surfaced for later milestones and used by yipd's peer_manager obf-rendezvous tests (bin, non-test build); PeerManager itself routes via endpoint"
        )
    )]
    pub fn candidate(&self) -> Option<SocketAddr> {
        match self.stage {
            PathStage::Direct => self.direct,
            PathStage::Punching => self.candidate,
            _ => None,
        }
    }

    pub fn on_direct_addr(&mut self, addr: SocketAddr) {
        self.direct = Some(addr);
    }

    pub fn clear_direct(&mut self) {
        self.direct = None;
    }

    pub fn on_peer_candidate(&mut self, addr: SocketAddr, now_ms: u64) {
        if self.direct_only {
            return;
        }
        // A reflexive addr arrived (from a lookup answer, a signed endpoint or
        // a handshake from a new mapping): enter/refresh the punch stage
        // targeting it.
        self.candidate = Some(addr);
        if self.stage == PathStage::Direct || self.stage == PathStage::Punching {
            if self.stage != PathStage::Punching {
                // Not before a wait for a peer's handshake ends (#568).
                self.stage_started_ms = self.stage_started_ms.max(now_ms);
            }
            self.stage = PathStage::Punching;
        }
    }

    fn enter(&mut self, stage: PathStage, now_ms: u64) {
        self.stage = stage;
        self.stage_started_ms = now_ms;
    }

    pub fn advance(&mut self, now_ms: u64) -> PathAction {
        if self.relay_only {
            return PathAction::Relay;
        }
        if self.committed {
            return PathAction::Idle;
        }
        let elapsed = now_ms.saturating_sub(self.stage_started_ms);
        if self.direct_only {
            // Keep probing the endpoint, one Direct window after another.
            let Some(addr) = self.direct else {
                return PathAction::Failed;
            };
            if elapsed >= DIRECT_MS {
                self.enter(PathStage::Direct, now_ms);
            }
            return PathAction::Probe(addr);
        }
        match self.stage {
            PathStage::Direct => {
                if let Some(addr) = self.direct {
                    if elapsed < DIRECT_MS {
                        return PathAction::Probe(addr);
                    }
                }
                // Direct window elapsed (or never had an endpoint): escalate.
                if self.has_rendezvous {
                    self.enter(PathStage::Punching, now_ms);
                    self.punch_action(now_ms)
                } else {
                    self.enter(PathStage::Failed, now_ms);
                    PathAction::Failed
                }
            }
            PathStage::Punching => {
                if elapsed >= PUNCH_MS {
                    self.enter(PathStage::Relaying, now_ms);
                    return PathAction::Relay;
                }
                self.punch_action(now_ms)
            }
            PathStage::Relaying => PathAction::Relay,
            PathStage::Failed => PathAction::Failed,
        }
    }

    fn punch_action(&mut self, _now_ms: u64) -> PathAction {
        match self.candidate {
            Some(addr) => PathAction::Probe(addr),
            None => {
                if !self.looked_up {
                    self.looked_up = true;
                }
                PathAction::NeedLookup
            }
        }
    }

    /// Restart the punch window once per round, when NAT port prediction
    /// starts toward this peer late in it (#568). Only in the punch stage,
    /// and never twice in a round, so it cannot hold off the relay.
    pub fn extend_punch(&mut self, now_ms: u64) -> bool {
        if self.stage != PathStage::Punching || self.committed || self.extended {
            return false;
        }
        self.extended = true;
        self.stage_started_ms = now_ms;
        true
    }

    /// How long the punch stage has left (#568): 0 outside it.
    pub fn punch_left_ms(&self, now_ms: u64) -> u64 {
        if self.stage != PathStage::Punching || self.committed {
            return 0;
        }
        PUNCH_MS.saturating_sub(now_ms.saturating_sub(self.stage_started_ms))
    }

    /// Start the current direct or punch window at `until_ms` instead of
    /// now (#568): while this node waits for the handshake of a peer that
    /// looked it up, the wait does not use up the window.
    pub fn defer_window(&mut self, until_ms: u64) {
        if !self.committed && matches!(self.stage, PathStage::Direct | PathStage::Punching) {
            self.stage_started_ms = self.stage_started_ms.max(until_ms);
        }
    }

    /// Give up punching for the relay now (#568: both ends behind
    /// symmetric NATs, which no punch gets through). Only from the direct or
    /// punch stage, with a rendezvous.
    pub fn skip_to_relay(&mut self, now_ms: u64) -> bool {
        if self.direct_only
            || self.committed
            || !self.has_rendezvous
            || !matches!(self.stage, PathStage::Direct | PathStage::Punching)
        {
            return false;
        }
        self.enter(PathStage::Relaying, now_ms);
        true
    }

    /// Start again from the direct stage after a relayed attempt ran out
    /// unanswered (#568): a relay that is down or unreachable must not keep
    /// a peer with a known address on the relay for good. Only from the
    /// relay stage, with a direct address, and never for a relay-only path
    /// (UDP blocked, see [`Self::relay_only`]). Returns whether it reset.
    pub fn retry_direct(&mut self, now_ms: u64) -> bool {
        if self.relay_only
            || self.committed
            || self.stage != PathStage::Relaying
            || self.direct.is_none()
        {
            return false;
        }
        self.reset(now_ms);
        true
    }

    pub fn committed(&mut self, _kind: PathKind) {
        self.committed = true;
    }

    pub fn reset(&mut self, now_ms: u64) {
        self.committed = false;
        self.candidate = None;
        self.looked_up = false;
        self.extended = false;
        self.stage = if self.direct_only || self.direct.is_some() {
            PathStage::Direct
        } else if self.has_rendezvous {
            PathStage::Punching
        } else {
            PathStage::Failed
        };
        self.stage_started_ms = now_ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn direct_only_rolls_the_probe_window_without_punching() {
        let mut p = PathState::new(true, true, 0);
        let addr = a("127.0.0.1:81");
        p.on_direct_addr(addr);
        p.set_direct_only(true, 5);
        assert_eq!(p.advance(4 + DIRECT_MS), PathAction::Probe(addr));
        assert_eq!(p.stage_started_ms, 5);
        assert_eq!(p.advance(5 + DIRECT_MS), PathAction::Probe(addr));
        assert_eq!(p.stage_started_ms, 5 + DIRECT_MS);
        assert_eq!(p.stage(), PathStage::Direct);
        p.clear_direct();
        assert_eq!(p.advance(6 + DIRECT_MS), PathAction::Failed);
    }

    #[test]
    fn direct_first_when_endpoint_known() {
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        assert!(matches!(p.advance(0), PathAction::Probe(x) if x == a("10.0.0.2:51820")));
        assert_eq!(p.stage(), PathStage::Direct);
    }

    #[test]
    fn escalates_direct_to_punch_after_window() {
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        let _ = p.advance(0);
        // After the direct window with no commit, ask for a lookup (enter punch).
        assert!(matches!(p.advance(DIRECT_MS + 1), PathAction::NeedLookup));
        assert_eq!(p.stage(), PathStage::Punching);
    }

    #[test]
    fn punch_probes_learned_candidate_then_relays_after_window() {
        let mut p = PathState::new(false, true, 0); // no direct endpoint
        assert!(matches!(p.advance(0), PathAction::NeedLookup));
        p.on_peer_candidate(a("198.51.100.7:41000"), 10);
        assert!(matches!(p.advance(10), PathAction::Probe(x) if x == a("198.51.100.7:41000")));
        // Punch window elapses without commit -> escalate to relay.
        assert!(matches!(p.advance(10 + PUNCH_MS + 1), PathAction::Relay));
        assert_eq!(p.stage(), PathStage::Relaying);
    }

    #[test]
    fn no_rendezvous_and_no_direct_is_failed() {
        let mut p = PathState::new(false, false, 0);
        assert!(matches!(p.advance(0), PathAction::Failed));
        assert_eq!(p.stage(), PathStage::Failed);
    }

    #[test]
    fn commit_pins_path_and_stops_escalating() {
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        let _ = p.advance(0);
        p.committed(PathKind::Direct);
        // Even past the direct window, a committed path does not escalate.
        assert!(matches!(p.advance(DIRECT_MS + 100), PathAction::Idle));
    }

    #[test]
    fn reset_reenters_from_direct() {
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        p.committed(PathKind::Direct);
        p.reset(1000);
        assert!(matches!(p.advance(1000), PathAction::Probe(x) if x == a("10.0.0.2:51820")));
        assert_eq!(p.stage(), PathStage::Direct);
    }

    #[test]
    fn relay_only_starts_and_stays_in_relay() {
        let mut p = PathState::relay_only(0);
        assert_eq!(
            p.stage(),
            PathStage::Relaying,
            "relay-only starts in Relaying"
        );
        for t in [1_000, 5_000, 30_000, 120_000] {
            assert_eq!(
                p.advance(t),
                PathAction::Relay,
                "relay-only stays Relay (t={t})"
            );
            assert_eq!(p.stage(), PathStage::Relaying);
        }
    }

    #[test]
    fn the_punch_window_is_extended_once_per_round() {
        let mut p = PathState::new(false, true, 0);
        p.on_peer_candidate(a("198.51.100.7:41000"), 0);
        assert_eq!(p.punch_left_ms(1_000), PUNCH_MS - 1_000);
        assert!(p.extend_punch(4_000));
        assert_eq!(p.punch_left_ms(4_000), PUNCH_MS);
        assert!(!p.extend_punch(8_000), "once per round");
        assert!(matches!(
            p.advance(4_000 + PUNCH_MS - 1),
            PathAction::Probe(_)
        ));
        assert!(matches!(p.advance(4_000 + PUNCH_MS), PathAction::Relay));
        assert!(!p.extend_punch(10_000), "not from the relay stage");
        assert_eq!(p.punch_left_ms(10_000), 0);
        p.reset(20_000);
        p.on_peer_candidate(a("198.51.100.7:41000"), 20_000);
        assert!(p.extend_punch(21_000), "a new round may extend again");
    }

    #[test]
    fn skip_to_relay_only_before_a_path_is_committed() {
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        p.set_direct_only(true, 0);
        assert!(!p.skip_to_relay(9));
        assert_eq!(p.stage(), PathStage::Direct);
        p.set_direct_only(false, 9);
        assert!(p.skip_to_relay(10));
        assert_eq!(p.stage(), PathStage::Relaying);
        assert!(matches!(p.advance(11), PathAction::Relay));
        let mut p = PathState::new(false, false, 0);
        assert!(!p.skip_to_relay(0), "no rendezvous, no relay");
        let mut p = PathState::new(false, true, 0);
        p.committed(PathKind::Punched);
        assert!(!p.skip_to_relay(0));
    }

    #[test]
    fn candidate_during_direct_restamps_punch_window() {
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));

        // At early time 1000 (still within DIRECT_MS=3000), a reflexive candidate arrives.
        let reflexive = a("198.51.100.7:41000");
        p.on_peer_candidate(reflexive, 1000);

        // Transition to Punching happens immediately.
        assert_eq!(p.stage(), PathStage::Punching);

        // At the candidate-arrival time, it probes the reflexive addr.
        assert!(matches!(p.advance(1000), PathAction::Probe(x) if x == reflexive));

        // The load-bearing assertion: PUNCH_MS window is measured from candidate arrival (1000),
        // not from new()'s time (0).
        // At now_ms = 1000 + PUNCH_MS - 1 = 5999, elapsed from 1000 is 4999 < PUNCH_MS.
        // Still within the punch window, so it should probe and stay Punching.
        assert!(matches!(p.advance(5999), PathAction::Probe(x) if x == reflexive));
        assert_eq!(p.stage(), PathStage::Punching);

        // At now_ms = 1000 + PUNCH_MS + 1 = 6001, elapsed from 1000 is 5001 >= PUNCH_MS.
        // Window elapsed, escalate to Relaying.
        assert!(matches!(p.advance(6001), PathAction::Relay));
        assert_eq!(p.stage(), PathStage::Relaying);

        // If the bug existed and the window was measured from new()'s time 0:
        // At 5999, elapsed from 0 would be 5999 >= PUNCH_MS (5000), causing premature escalation.
        // This test would fail on the assertion at 5999 expecting Punching.
    }

    #[test]
    fn path_state_guards_on_extend_defer_skip_and_retry() {
        // extend_punch: committed in Punching -> false (kills `||` -> `&&`)
        let mut p = PathState::new(false, true, 0);
        p.on_peer_candidate(a("198.51.100.7:41000"), 100);
        assert_eq!(p.stage(), PathStage::Punching);
        p.committed(PathKind::Punched);
        assert!(!p.extend_punch(200));

        // defer_window: committed in Direct -> no-op; uncommitted in Relaying -> no-op
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        p.committed(PathKind::Direct);
        p.defer_window(9_000);
        assert_eq!(p.stage_started_ms, 0);
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        p.skip_to_relay(10);
        p.defer_window(9_000);
        assert_eq!(p.stage_started_ms, 10);

        // skip_to_relay: committed in Direct with rendezvous -> false;
        // uncommitted in Relaying with rendezvous -> false (kills line 225 `||` -> `&&`).
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        p.committed(PathKind::Direct);
        assert!(!p.skip_to_relay(10));
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        assert!(p.skip_to_relay(10));
        assert!(!p.skip_to_relay(20));
        let mut p = PathState::new(true, false, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        assert!(!p.skip_to_relay(10));

        // retry_direct: relay_only -> false; committed in Relaying -> false
        let mut p = PathState::new(true, true, 0);
        p.on_direct_addr(a("10.0.0.2:51820"));
        p.skip_to_relay(10);
        p.relay_only = true;
        assert!(!p.retry_direct(20));
        p.relay_only = false;
        p.committed(PathKind::Relayed);
        assert!(!p.retry_direct(20));
    }
}
