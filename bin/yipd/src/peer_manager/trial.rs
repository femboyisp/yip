//! Whose datagram is it, when its source address does not say?
//!
//! Without `obf_psk`, the answer is to try the sessions one by one, and anyone
//! can send a datagram that fits none. So the work is budgeted per second, and
//! each group of source addresses has its own share: a flood from some
//! addresses leaves the rest to peers that really moved. A peer found once at
//! an address is tried first there from then on, whatever is left.

use super::*;
use std::hash::{BuildHasher as _, RandomState};
use std::net::IpAddr;

/// Groups the source addresses are divided into, by a secret hash.
const SHARES: usize = 64;
/// What one group may spend per second. One unit is about one header check
/// (a SipHash or two). A search begun is finished, so one search more at most.
const SHARE_PER_SEC: u32 = 32_000;
/// Addresses remembered at which a peer was found.
const MAX_FOUND: usize = 1_024;

pub(super) struct Trials {
    since_ms: u64,
    spent: [u32; SHARES],
    hasher: RandomState,
    found: HashMap<SocketAddr, usize>,
}

impl Default for Trials {
    fn default() -> Self {
        Self {
            since_ms: 0,
            spent: [0; SHARES],
            hasher: RandomState::new(),
            found: HashMap::new(),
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

    /// The share to charge a search for the sender at `src` to, or `None` if
    /// it is used up for this second.
    pub(super) fn begin(&mut self, src: SocketAddr, now_ms: u64) -> Option<usize> {
        if now_ms.saturating_sub(self.since_ms) >= 1_000 {
            self.since_ms = now_ms;
            self.spent = [0; SHARES];
        }
        let share = self.share_of(src.ip());
        (self.spent[share] < SHARE_PER_SEC).then_some(share)
    }

    pub(super) fn charge(&mut self, share: usize, cost: u32) {
        self.spent[share] = self.spent[share].saturating_add(cost);
    }

    /// Peer `idx` was found at `src`, by a packet that opened.
    pub(super) fn found(&mut self, src: SocketAddr, idx: usize) {
        if self.found.len() >= MAX_FOUND {
            self.found.clear();
        }
        self.found.insert(src, idx);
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
        let share = t.begin(flood, 5).unwrap();
        t.charge(share, SHARE_PER_SEC - 1);
        assert_eq!(t.begin(flood, 6), Some(share), "not quite spent");
        t.charge(share, 1);
        assert_eq!(t.begin(flood, 999), None);
        let others = (2..=200).filter(|&i| t.begin(at(i), 7).is_some()).count();
        assert!(others > 150, "{others} of 199");
        assert!(t.begin(flood, 1_000).is_some());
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

    #[test]
    fn found_addresses_are_bounded() {
        let mut t = Trials::default();
        let two = [1, 2].map(|p| SocketAddr::from(([198, 51, 100, 9], p)));
        t.found(two[0], 5);
        t.found(two[1], 6);
        assert_eq!(two.map(|a| t.last_at(a)), [Some(5), Some(6)]);
        for p in 0..5_000 {
            t.found(SocketAddr::from(([198, 51, 100, 7], p)), 3);
        }
        assert!(t.found.len() <= MAX_FOUND);
        assert_eq!(
            t.last_at(SocketAddr::from(([198, 51, 100, 7], 4_999))),
            Some(3)
        );
    }
}
