//! Whose datagram is it, when its source address does not say?
//!
//! Without `obf_psk`, the answer is to try the sessions one by one, and anyone
//! can send a datagram that fits none. So the work is budgeted per second, and
//! each group of source addresses has its own share: a flood from some
//! addresses leaves the other groups to peers that really moved. (A few hundred
//! addresses are enough to be in every group.) A peer found once at
//! an address is tried first there from then on, whatever is left.

use super::*;
use std::hash::{BuildHasher as _, RandomState};
use std::net::IpAddr;

/// Groups the source addresses are divided into, by a secret hash.
const SHARES: usize = 64;
/// What one group may spend per second in any case. One unit is about one
/// header check (a SipHash or two).
const SHARE_PER_SEC: u32 = 32_000;
/// What it may spend for each peer, if that is more: a search takes a unit or
/// more for each, so many peers would leave a group only a few. A search begun
/// is finished, so one search more at most.
const SHARE_PER_PEER: u32 = 32;
/// What all groups together may spend per second beyond [`SHARE_PER_SEC`]
/// each. With that, 4,000,000 is the most for everything.
const EXTRA_PER_SEC: u32 = 4_000_000 - SHARES as u32 * SHARE_PER_SEC;
/// Addresses remembered at which a peer was found, at least.
const MIN_FOUND: usize = 1_024;
/// The same for each peer, if that is more. Its egress pool
/// (`YIP_EGRESS_POOL`) makes several.
const FOUND_PER_PEER: usize = 16;

pub(super) struct Trials {
    since_ms: u64,
    spent: [u32; SHARES],
    /// What the groups spent beyond [`SHARE_PER_SEC`] each.
    extra: u32,
    hasher: RandomState,
    found: HashMap<SocketAddr, usize>,
    /// The keys of `found`, in no order.
    found_at: Vec<SocketAddr>,
    evicted: u64,
}

impl Default for Trials {
    fn default() -> Self {
        Self {
            since_ms: 0,
            spent: [0; SHARES],
            extra: 0,
            hasher: RandomState::new(),
            found: HashMap::new(),
            found_at: Vec::new(),
            evicted: 0,
        }
    }
}

impl Trials {
    /// The share `ip` draws on. One IPv6 host has a /64 to send from.
    pub(super) fn share_of(&self, ip: IpAddr) -> usize {
        let ip = ip.to_canonical();
        let hash = match ip {
            IpAddr::V4(v4) => self.hasher.hash_one(v4),
            IpAddr::V6(v6) => self.hasher.hash_one(&v6.octets()[..8]),
        };
        usize::try_from(hash % SHARES as u64).unwrap_or(0)
    }

    /// The share to charge a search of `peers` peers, at `cost` each, for the
    /// sender at `src` to. `None` if that share is used up for this second, or
    /// if the search needs more than is sure to it and all groups together
    /// have used up the rest.
    pub(super) fn begin(
        &mut self,
        src: SocketAddr,
        peers: usize,
        cost: u32,
        now_ms: u64,
    ) -> Option<usize> {
        if now_ms.saturating_sub(self.since_ms) >= 1_000 {
            self.since_ms = now_ms;
            self.spent = [0; SHARES];
            self.extra = 0;
        }
        let share = self.share_of(src.ip());
        let peers = u32::try_from(peers).unwrap_or(u32::MAX);
        let limit = SHARE_PER_SEC.max(SHARE_PER_PEER.saturating_mul(peers));
        let spent = self.spent[share];
        let search = peers.saturating_mul(cost);
        let sure = spent.saturating_add(search) <= SHARE_PER_SEC;
        let room = self.extra.saturating_add(search) <= EXTRA_PER_SEC;
        (spent < limit && (sure || room)).then_some(share)
    }

    pub(super) fn charge(&mut self, share: usize, cost: u32) {
        let before = self.spent[share];
        let after = before.saturating_add(cost);
        self.spent[share] = after;
        let extra = after.saturating_sub(SHARE_PER_SEC) - before.saturating_sub(SHARE_PER_SEC);
        self.extra = self.extra.saturating_add(extra);
    }

    /// Peer `idx` of `peers` was found at `src`, by a packet that opened. With
    /// no room left, one address is forgotten, picked at random: the oldest
    /// one would always be the next to be needed when addresses take turns.
    pub(super) fn found(&mut self, src: SocketAddr, idx: usize, peers: usize) {
        if self.found.insert(src, idx).is_some() {
            return;
        }
        if self.found_at.len() < MIN_FOUND.max(FOUND_PER_PEER.saturating_mul(peers)) {
            self.found_at.push(src);
            return;
        }
        self.evicted = self.evicted.wrapping_add(1);
        let pick = self.hasher.hash_one(self.evicted) % self.found_at.len() as u64;
        let slot = &mut self.found_at[usize::try_from(pick).unwrap_or(0)];
        self.found.remove(&std::mem::replace(slot, src));
    }

    /// The peer last found at `src`. Only a hint: peers move in the table.
    pub(super) fn last_at(&self, src: SocketAddr) -> Option<usize> {
        self.found.get(&src).copied()
    }

    #[cfg(test)]
    pub(super) fn spent_by(&self, ip: IpAddr) -> u32 {
        self.spent[self.share_of(ip)]
    }
}

/// What trying one session on `dg` costs. Data is told by its header; a
/// control packet has to be opened.
pub(super) fn cost(dg: &[u8]) -> u32 {
    match dg.first() {
        Some(&t) if t == PacketType::Control as u8 => {
            10 + u32::try_from(dg.len()).unwrap_or(u32::MAX) / 64
        }
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spent_share_leaves_the_others_and_comes_back() {
        let mut t = Trials::default();
        let at = |i: u8| SocketAddr::from(([198, 51, 100, i], 1));
        let flood = at(1);
        let share = t.begin(flood, 1_000, 1, 5).unwrap();
        t.charge(share, SHARE_PER_SEC - 1);
        assert_eq!(t.begin(flood, 1_000, 1, 6), Some(share), "not quite spent");
        t.charge(share, 1);
        assert_eq!(t.begin(flood, 1_000, 1, 999), None);
        assert!(
            t.begin(flood, 1_001, 1, 999).is_some(),
            "more peers, more room"
        );
        let others = (2..=200)
            .filter(|&i| t.begin(at(i), 2, 1, 7).is_some())
            .count();
        assert!(others > 150, "{others} of 199");
        assert!(t.begin(flood, 2, 1, 1_000).is_some());
    }

    #[test]
    fn one_ipv6_network_has_one_share() {
        let t = Trials::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            t.share_of(ip("2001:db8:1:2::1")),
            t.share_of(ip("2001:db8:1:2:ffff::9"))
        );
        assert_eq!(
            t.share_of(ip("::ffff:198.51.100.1")),
            t.share_of(ip("198.51.100.1"))
        );
        let nets: std::collections::HashSet<_> = (0..100)
            .map(|n| t.share_of(ip(&format!("2001:db8:{n}::1"))))
            .collect();
        assert!(nets.len() > 1);
    }

    #[test]
    fn opening_costs_more_than_a_header_check() {
        let dg = |t: PacketType, len| {
            let mut dg = vec![0; len];
            dg[0] = t as u8;
            dg
        };
        assert_eq!(cost(&dg(PacketType::Data, 1_200)), 1);
        assert_eq!(cost(&dg(PacketType::SteeredData, 1_200)), 1);
        assert_eq!(cost(&dg(PacketType::Control, 60)), 10);
        assert_eq!(cost(&dg(PacketType::Control, 1_200)), 28);
    }

    /// However many peers there are, a group has room for 32 searches a second.
    #[test]
    fn many_peers_leave_room_for_several_searches() {
        let src: SocketAddr = "198.51.100.1:1".parse().unwrap();
        for peers in [1_000, 5_000] {
            let mut t = Trials::default();
            let searches = (0..100)
                .take_while(|_| match t.begin(src, peers, 1, 5) {
                    Some(share) => {
                        t.charge(share, u32::try_from(peers).unwrap());
                        true
                    }
                    None => false,
                })
                .count();
            assert_eq!(searches, 32, "{peers} peers");
        }
    }

    /// An address in group `share`.
    fn addr_in(t: &Trials, share: usize) -> SocketAddr {
        (0..=u16::MAX)
            .map(|n| {
                let [a, b] = n.to_be_bytes();
                SocketAddr::from(([198, 18, a, b], 1))
            })
            .find(|a| t.share_of(a.ip()) == share)
            .unwrap()
    }

    /// All that searches of `peers` peers at `cost` each spend in the second of
    /// `now_ms` when the groups in `flooded` ask for as many as they can.
    fn flood(t: &mut Trials, flooded: usize, peers: u32, cost: u32, now_ms: u64) -> u32 {
        let addrs: Vec<_> = (0..flooded).map(|share| addr_in(t, share)).collect();
        // Many small rounds, so that they compete for the rest.
        for _ in 0..200 {
            for src in &addrs {
                if let Some(share) = t.begin(*src, peers.try_into().unwrap(), cost, now_ms) {
                    for _ in 0..peers {
                        t.charge(share, cost);
                    }
                }
            }
        }
        t.spent.iter().sum()
    }

    /// However many peers there are and whatever is sent, everything together
    /// stays within one limit, which a single group comes nowhere near.
    #[test]
    fn a_flood_of_all_groups_stays_under_the_total() {
        for (peers, cost) in [
            (1_000, 1),
            (5_000, 1),
            (5_000, 10),
            (5_000, 31),
            (20_000, 31),
        ] {
            let mut t = Trials::default();
            let all = flood(&mut t, SHARES, peers, cost, 5);
            assert!(all <= 4_000_000, "{peers} peers, {cost} each: {all}");
            assert!(all >= 1_300_000, "{peers} peers, {cost} each: {all}");
            assert!(flood(&mut t, SHARES, peers, cost, 1_005) > all / 2, "anew");
        }
        let mut t = Trials::default();
        assert_eq!(flood(&mut t, 1, 5_000, 1, 5), 160_000);
    }

    /// With all other groups flooded, a quiet one can still search.
    #[test]
    fn a_quiet_group_can_search_while_the_others_are_flooded() {
        let mut t = Trials::default();
        flood(&mut t, SHARES - 1, 5_000, 1, 5);
        assert!(t.extra > EXTRA_PER_SEC - 5_000, "nothing is left over");
        let quiet = addr_in(&t, SHARES - 1);
        let mut searches = 0;
        while let Some(share) = t.begin(quiet, 5_000, 1, 6) {
            t.charge(share, 5_000);
            searches += 1;
        }
        assert_eq!(searches, 6);
        // With fewer peers, for a small control packet as well.
        let mut t = Trials::default();
        flood(&mut t, SHARES - 1, 3_000, 1, 5);
        let quiet = addr_in(&t, SHARES - 1);
        assert!(t.begin(quiet, 3_000, 10, 6).is_some());
    }

    fn at(n: usize) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 7], u16::try_from(n).unwrap()))
    }

    #[test]
    fn found_addresses_are_bounded() {
        let mut t = Trials::default();
        t.found(at(0), 5, 2);
        t.found(at(1), 6, 2);
        t.found(at(1), 7, 2);
        assert_eq!(
            [0, 1, 2].map(|n| t.last_at(at(n))),
            [Some(5), Some(7), None]
        );
        for (peers, max) in [(2, 1_024), (64, 1_024), (100, 1_600)] {
            for n in 0..5_000 {
                t.found(at(n), 3, peers);
            }
            assert_eq!((t.found.len(), t.found_at.len()), (max, max));
            assert!(t.found_at.iter().all(|a| t.found.contains_key(a)));
            assert_eq!(t.last_at(at(4_999)), Some(3));
        }
    }

    /// A few more addresses than there is room for, taking turns: most are
    /// still known when their turn comes.
    #[test]
    fn a_full_table_forgets_little() {
        let mut t = Trials::default();
        let mut known = 0;
        for round in 0..20 {
            for n in 0..1_100 {
                known += usize::from(round >= 10 && t.last_at(at(n)).is_some());
                t.found(at(n), n, 2);
            }
        }
        assert!(known > 11_000 / 2, "{known} of 11000");
    }
}
