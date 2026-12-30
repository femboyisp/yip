//! A mesh member's own public (reflexive) address, learned from its peers
//! (#527).
//!
//! In a handshake response a peer reports the source address it saw us at
//! (inside the encrypted Noise payload, see
//! [`crate::handshake::frame_resp_payload`]). Behind NAT that is the NAT's
//! public address, which no interface on this host shows. One report is not
//! trusted: a single peer could name any address and so redirect new members'
//! traffic to it. An address is agreed only when [`AGREEMENT`] distinct
//! authenticated peers report the same one, and only then does the node add
//! it to its signed record.
//!
//! The tracker is pure: the caller passes each authenticated report, the
//! clock and which peers still hold a session, and publishes what
//! [`ReflexiveTracker::update`] returns.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

/// Distinct peers that must report the same address before it is published.
pub const AGREEMENT: usize = 2;

/// Most peers whose report is kept; past it, the oldest report is dropped.
pub const MAX_OBSERVERS: usize = 64;

/// How long a report outlives its peer's last direct session when that
/// session was not dropped (it went over the relay instead).
pub const STALE_MS: u64 = 10 * 60_000;

/// How long a report keeps counting after its peer's session was dropped,
/// so that a session that drops and comes back does not unpublish and
/// republish the address (with two roots, each drop would).
pub const DROP_GRACE_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    addr: SocketAddr,
    /// When the peer reported `addr`.
    at_ms: u64,
    /// When the peer last held a direct session with us.
    live_ms: u64,
    /// When the peer's session was dropped, if it was and has not come back.
    dropped_ms: Option<u64>,
}

/// Reports of our own address, one per peer, and the agreed result.
#[derive(Debug, Default)]
pub struct ReflexiveTracker {
    obs: HashMap<[u8; 32], Observation>,
    agreed: Vec<SocketAddr>,
    /// The mesh's roots other than this node. With any, an address is
    /// agreed only if at least one root reports it.
    roots: HashSet<[u8; 32]>,
}

impl ReflexiveTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `peer`, an authenticated session peer, saw us at `addr`.
    /// Replaces that peer's earlier report. An address that is not
    /// publishable ([`crate::membership::publishable_ip`]) is refused and the
    /// peer's earlier report is kept. Returns whether the report was taken.
    pub fn observe(&mut self, peer: [u8; 32], addr: SocketAddr, now_ms: u64) -> bool {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if addr.port() == 0 || !crate::membership::publishable_ip(addr.ip()) {
            return false;
        }
        if !self.obs.contains_key(&peer) && self.obs.len() >= MAX_OBSERVERS {
            // Make room at the cost of the report that matters least: a
            // dropped peer's before a live one's, a member's before a
            // root's (whose report agreement needs), then the oldest.
            if let Some(victim) = self
                .obs
                .iter()
                .min_by_key(|(p, o)| (self.roots.contains(*p), o.dropped_ms.is_none(), o.at_ms))
                .map(|(p, _)| *p)
            {
                self.obs.remove(&victim);
            }
        }
        self.obs.insert(
            peer,
            Observation {
                addr,
                at_ms: now_ms,
                live_ms: now_ms,
                dropped_ms: None,
            },
        );
        true
    }

    /// Drop `peer`'s report now.
    pub fn forget(&mut self, peer: &[u8; 32]) {
        self.obs.remove(peer);
    }

    /// `peer`'s session was dropped: its report stops counting
    /// [`DROP_GRACE_MS`] later, at the first [`expire`](Self::expire) after
    /// that, unless the session comes back first.
    pub fn session_dropped(&mut self, peer: &[u8; 32], now_ms: u64) {
        if let Some(o) = self.obs.get_mut(peer) {
            o.dropped_ms = Some(now_ms);
        }
    }

    /// Keep the reports of peers that still hold a direct session (`live`).
    /// Drop a dropped peer's report [`DROP_GRACE_MS`] after the drop, and
    /// any other's [`STALE_MS`] after its peer was last seen live.
    pub fn expire(&mut self, now_ms: u64, live: impl Fn(&[u8; 32]) -> bool) {
        self.obs.retain(|peer, o| {
            if live(peer) {
                o.live_ms = o.live_ms.max(now_ms);
                o.dropped_ms = None;
                true
            } else if let Some(dropped) = o.dropped_ms {
                now_ms.saturating_sub(dropped) <= DROP_GRACE_MS
            } else {
                now_ms.saturating_sub(o.live_ms) <= STALE_MS
            }
        });
    }

    /// Set the mesh's roots, other than this node: while there is any, an
    /// address is agreed only when at least one of them reports it, so
    /// members alone (colluding or not) cannot make an address agreed.
    pub fn set_roots(&mut self, roots: impl IntoIterator<Item = [u8; 32]>) {
        self.roots = roots.into_iter().collect();
    }

    /// Peers whose report is held.
    pub fn observers(&self) -> usize {
        self.obs.len()
    }

    /// Whether `peer`'s report is held.
    pub fn has_report(&self, peer: &[u8; 32]) -> bool {
        self.obs.contains_key(peer)
    }

    /// The agreed addresses: per address family, the one the most peers
    /// report, if at least [`AGREEMENT`] do (and, when there is a root, a
    /// root among them). A tie keeps the address agreed before, else the one
    /// reported most recently.
    pub fn agreed(&self) -> &[SocketAddr] {
        &self.agreed
    }

    /// Recompute [`agreed`](Self::agreed); `Some` with the new list when it
    /// changed.
    pub fn update(&mut self) -> Option<Vec<SocketAddr>> {
        // Per address: distinct peers reporting it, the latest report, and
        // whether a root reports it.
        let mut tally: HashMap<SocketAddr, (usize, u64, bool)> = HashMap::new();
        for (peer, o) in &self.obs {
            let e = tally.entry(o.addr).or_insert((0, 0, false));
            e.0 += 1;
            e.1 = e.1.max(o.at_ms);
            e.2 |= self.roots.contains(peer);
        }
        let need_root = !self.roots.is_empty();
        let mut next = Vec::with_capacity(2);
        for v4 in [true, false] {
            let best = tally
                .iter()
                .filter(|(addr, (n, _, root))| {
                    addr.is_ipv4() == v4 && *n >= AGREEMENT && (*root || !need_root)
                })
                .max_by_key(|(addr, (n, at, _))| (*n, self.agreed.contains(addr), *at, **addr));
            if let Some((addr, _)) = best {
                next.push(*addr);
            }
        }
        if next == self.agreed {
            return None;
        }
        self.agreed.clone_from(&next);
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    const NAT: &str = "198.51.100.10:443";
    const LIE: &str = "203.0.113.66:443";

    #[test]
    fn one_peer_is_not_enough() {
        let mut t = ReflexiveTracker::new();
        assert!(t.observe(peer(1), a(NAT), 0));
        assert_eq!(t.update(), None);
        assert!(t.agreed().is_empty());
    }

    #[test]
    fn two_distinct_peers_agree() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 5);
        assert_eq!(t.update(), Some(vec![a(NAT)]));
        assert_eq!(t.agreed(), [a(NAT)]);
        assert_eq!(t.update(), None, "no change, nothing to re-sign");
    }

    #[test]
    fn the_same_peer_reporting_twice_counts_once() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(1), a(NAT), 1);
        assert_eq!(t.observers(), 1);
        assert_eq!(t.update(), None);
    }

    #[test]
    fn a_single_lying_peer_cannot_redirect() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.update();
        t.observe(peer(3), a(LIE), 10);
        assert_eq!(t.update(), None);
        assert_eq!(t.agreed(), [a(NAT)]);
        // Alone, the liar never gets its address agreed either.
        let mut t = ReflexiveTracker::new();
        t.observe(peer(3), a(LIE), 0);
        t.observe(peer(1), a(NAT), 0);
        assert_eq!(t.update(), None);
    }

    #[test]
    fn a_newer_report_replaces_the_peers_old_one() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.update();
        // The NAT rebinds: both peers see the new address on their next
        // handshake.
        let moved = "198.51.100.10:2000";
        t.observe(peer(1), a(moved), 100);
        assert_eq!(t.update(), Some(vec![]), "1 vs 1: nothing agreed");
        t.observe(peer(2), a(moved), 200);
        assert_eq!(t.update(), Some(vec![a(moved)]));
        assert_eq!(t.observers(), 2);
    }

    #[test]
    fn a_tie_keeps_the_agreed_address_else_the_latest() {
        let mut t = ReflexiveTracker::new();
        let other = "198.51.100.20:443";
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.update();
        t.observe(peer(3), a(other), 50);
        t.observe(peer(4), a(other), 60);
        assert_eq!(t.update(), None, "2 vs 2 keeps the agreed one");
        assert_eq!(t.agreed(), [a(NAT)]);
        // From scratch, the latest report breaks the tie.
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 10);
        t.observe(peer(3), a(other), 5);
        t.observe(peer(4), a(other), 20);
        assert_eq!(t.update(), Some(vec![a(other)]));
        // More reports win over the agreed one.
        t.observe(peer(5), a(NAT), 30);
        assert_eq!(t.update(), Some(vec![a(NAT)]));
    }

    #[test]
    fn one_address_per_family() {
        let mut t = ReflexiveTracker::new();
        let v6 = "[2001:db8::10]:443";
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.observe(peer(3), a(v6), 0);
        t.observe(peer(4), a(v6), 0);
        assert_eq!(t.update(), Some(vec![a(NAT), a(v6)]));
    }

    #[test]
    fn private_and_unusable_addresses_are_refused() {
        let mut t = ReflexiveTracker::new();
        for bad in [
            "10.0.0.5:443",
            "192.168.1.2:443",
            "172.16.0.1:443",
            "100.64.0.1:443",
            "127.0.0.1:443",
            "169.254.1.1:443",
            "0.0.0.0:443",
            "255.255.255.255:443",
            "224.0.0.1:443",
            "198.51.100.10:0",
            "[fd00::1]:443",
            "[fe80::1]:443",
            "[::1]:443",
            "[::]:443",
            "[ff02::1]:443",
            "[::ffff:10.0.0.5]:443",
        ] {
            assert!(!t.observe(peer(1), a(bad), 0), "{bad}");
            assert!(!t.observe(peer(2), a(bad), 0), "{bad}");
        }
        assert_eq!(t.observers(), 0);
        assert_eq!(t.update(), None);
        // A refused report leaves the peer's earlier one in place.
        t.observe(peer(1), a(NAT), 0);
        assert!(!t.observe(peer(1), a("10.0.0.5:443"), 1));
        t.observe(peer(2), a(NAT), 0);
        assert_eq!(t.update(), Some(vec![a(NAT)]));
    }

    #[test]
    fn a_v4_mapped_report_counts_as_ipv4() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a("[::ffff:198.51.100.10]:443"), 0);
        t.observe(peer(2), a(NAT), 0);
        assert_eq!(t.update(), Some(vec![a(NAT)]));
    }

    #[test]
    fn reports_outlive_their_session_by_stale_ms() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.update();
        // Both sessions live: kept however old.
        t.expire(10 * STALE_MS, |_| true);
        assert_eq!(t.observers(), 2);
        // Peer 2's session is gone after `end`, the last time it was seen
        // live; its report lasts STALE_MS from then.
        let end = 10 * STALE_MS;
        t.expire(end + STALE_MS, |p| *p == peer(1));
        assert_eq!(t.observers(), 2, "exactly STALE_MS is still fresh");
        assert_eq!(t.update(), None);
        t.expire(end + STALE_MS + 1, |p| *p == peer(1));
        assert_eq!(t.observers(), 1);
        assert_eq!(t.update(), Some(vec![]), "agreement lost: unpublish");
    }

    /// A live-then-relayed peer's report counts for ten minutes, not one:
    /// pinned in wall-clock terms so the window itself cannot drift.
    #[test]
    fn a_report_lasts_ten_minutes_after_its_peer_was_live() {
        const TEN_MIN_MS: u64 = 10 * 60 * 1_000;
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 1_000);
        t.expire(1_000 + TEN_MIN_MS - 1, |_| false);
        assert_eq!(t.observers(), 1, "still counted just under ten minutes");
        t.expire(1_000 + TEN_MIN_MS, |_| false);
        assert_eq!(t.observers(), 1, "exactly ten minutes is still fresh");
        t.expire(1_001 + TEN_MIN_MS, |_| false);
        assert_eq!(t.observers(), 0, "gone past ten minutes");
    }

    #[test]
    fn expiry_without_a_session_counts_from_the_report() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 1_000);
        t.expire(1_000 + STALE_MS, |_| false);
        assert_eq!(t.observers(), 1);
        t.expire(1_001 + STALE_MS, |_| false);
        assert_eq!(t.observers(), 0);
    }

    #[test]
    fn forget_drops_a_peers_report() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.update();
        assert!(t.has_report(&peer(2)));
        t.forget(&peer(2));
        assert!(!t.has_report(&peer(2)));
        t.forget(&peer(9));
        assert_eq!(t.observers(), 1);
        assert_eq!(t.update(), Some(vec![]));
    }

    #[test]
    fn memory_is_capped_by_dropping_the_oldest_report() {
        let mut t = ReflexiveTracker::new();
        for i in 0..MAX_OBSERVERS {
            let n = u8::try_from(i).unwrap();
            t.observe(peer(n), a(NAT), 100 + u64::from(n));
        }
        assert_eq!(t.observers(), MAX_OBSERVERS);
        // A known peer's new report does not evict anyone.
        t.observe(peer(5), a(NAT), 1_000);
        assert_eq!(t.observers(), MAX_OBSERVERS);
        // A new peer evicts the oldest report (peer 0, at 100).
        t.observe(peer(200), a(NAT), 2_000);
        assert_eq!(t.observers(), MAX_OBSERVERS);
        assert!(!t.obs.contains_key(&peer(0)));
        assert!(t.obs.contains_key(&peer(1)));
        assert!(t.obs.contains_key(&peer(200)));
    }

    #[test]
    fn a_sweep_does_not_make_a_report_newer() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.observe(peer(2), a(NAT), 0);
        t.observe(peer(3), a(LIE), 10);
        t.observe(peer(4), a(LIE), 10);
        // Peers 1 and 2 still hold a session: that keeps their reports,
        // but they were still made at 0, so the tie goes to the newer one.
        t.expire(20, |p| *p == peer(1) || *p == peer(2));
        assert_eq!(t.update(), Some(vec![a(LIE)]));
    }

    #[test]
    fn a_dropped_peers_report_counts_for_a_grace_period() {
        let mut t = ReflexiveTracker::new();
        t.observe(peer(1), a(NAT), 0);
        t.session_dropped(&peer(1), 100);
        t.expire(100 + DROP_GRACE_MS, |_| false);
        assert!(t.has_report(&peer(1)));
        t.expire(101 + DROP_GRACE_MS, |_| false);
        assert!(!t.has_report(&peer(1)));
        // A session that comes back cancels the drop.
        t.observe(peer(2), a(NAT), 0);
        t.session_dropped(&peer(2), 100);
        t.expire(150, |_| true);
        t.expire(STALE_MS, |_| false);
        assert!(
            t.has_report(&peer(2)),
            "kept until STALE_MS after it was live"
        );
        // A peer that was never dropped goes STALE_MS after it was last live.
        t.expire(151 + STALE_MS, |_| false);
        assert!(!t.has_report(&peer(2)));
        // Dropping an unknown peer is a no-op.
        t.session_dropped(&peer(9), 0);
        assert_eq!(t.observers(), 0);
    }

    /// At the cap, a dropped member's report goes first, then a live
    /// member's, and a root's last, oldest first within each.
    #[test]
    fn the_cap_evicts_dropped_then_member_reports_before_a_roots() {
        let mut t = ReflexiveTracker::new();
        t.set_roots([peer(0)]);
        // The root reports first, so it is the oldest.
        t.observe(peer(0), a(NAT), 0);
        for i in 1..MAX_OBSERVERS {
            t.observe(
                peer(u8::try_from(i).unwrap()),
                a(NAT),
                u64::try_from(i).unwrap(),
            );
        }
        t.session_dropped(&peer(40), 100);
        t.observe(peer(200), a(NAT), 200);
        assert!(
            !t.has_report(&peer(40)),
            "the dropped member's, not older live ones"
        );
        assert!(t.has_report(&peer(1)));
        t.observe(peer(201), a(NAT), 201);
        assert!(!t.has_report(&peer(1)), "then the oldest member's");
        assert!(t.has_report(&peer(0)), "not the root's, older still");
        assert_eq!(t.observers(), MAX_OBSERVERS);
    }

    #[test]
    fn with_any_root_one_must_report_the_address() {
        let mut t = ReflexiveTracker::new();
        t.set_roots([peer(1), peer(2)]);
        t.observe(peer(3), a(NAT), 0);
        t.observe(peer(4), a(NAT), 0);
        assert_eq!(t.update(), None, "members alone");
        t.observe(peer(1), a(NAT), 1);
        assert_eq!(t.update(), Some(vec![a(NAT)]), "a root agrees");
        // One root: two members still cannot agree on an address alone
        // (two colluding members cannot plant one), but the root and one
        // member can.
        let mut t = ReflexiveTracker::new();
        t.set_roots([peer(1)]);
        t.observe(peer(3), a(LIE), 0);
        t.observe(peer(4), a(LIE), 0);
        assert_eq!(t.update(), None, "two members, one root");
        t.observe(peer(1), a(NAT), 1);
        t.observe(peer(3), a(NAT), 2);
        assert_eq!(t.update(), Some(vec![a(NAT)]), "the root and a member");
        // No roots: any two peers agree.
        let mut t = ReflexiveTracker::new();
        t.set_roots([]);
        t.observe(peer(3), a(NAT), 0);
        t.observe(peer(4), a(NAT), 0);
        assert_eq!(t.update(), Some(vec![a(NAT)]));
    }
}
