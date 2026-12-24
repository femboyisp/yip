//! #566: a per-source limit on Inits that echo a valid cookie.
//!
//! A valid cookie gets an Init past the load gate, and so costs the
//! responder a full handshake (two X25519 operations and an ML-KEM
//! decapsulation). Without a limit, one real address could resend the same
//! cookie for its whole lifetime. This table lets each source address and
//! port spend [`BURST`] such Inits at once, refilled one per [`REFILL_MS`].
//!
//! The key is the address AND the port, so peers behind one NAT address,
//! which reach us from different ports, never share a budget: a host there
//! that floods cannot lock the others out. The table is fixed in size and
//! indexed by a keyed hash, so a sender cannot aim at someone else's slot.
//! Two sources that land in one slot evict each other, which hands the
//! newcomer a full budget and never takes one away. What is left: a sender
//! with many ports gets a budget per port, and ports of its own that land
//! in one slot evict each other and so refill each other's budget. Cycling
//! enough ports, it can resend the cookies it holds for their whole
//! lifetime: its rate of full handshakes is then bounded by its bandwidth,
//! not by this table.

use std::net::SocketAddr;

/// Slots in the table (24 bytes each).
pub(crate) const SLOTS: usize = 4096;
/// Cookie-bearing Inits one source may send at once.
pub(crate) const BURST: u32 = 4;
/// Time to earn one more.
pub(crate) const REFILL_MS: u64 = 250;

#[derive(Clone, Copy, Default)]
struct Slot {
    /// Which source holds the slot (`0`: none).
    tag: u64,
    tokens: u32,
    last_ms: u64,
}

pub(super) struct CookieSourceLimit {
    key: [u8; 32],
    slots: Box<[Slot]>,
}

impl CookieSourceLimit {
    pub(super) fn new() -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS RNG for the cookie source limit");
        Self {
            key,
            slots: vec![Slot::default(); SLOTS].into_boxed_slice(),
        }
    }

    /// Spend one of `src`'s Inits at `now_ms`; `false` if it has none left.
    pub(super) fn allow(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        let ip = match src.ip().to_canonical() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            std::net::IpAddr::V6(v6) => v6,
        };
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&ip.octets());
        h.update(&src.port().to_be_bytes());
        let out = h.finalize();
        let bytes = out.as_bytes();
        let at = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        let tag = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")) | 1;
        let i = usize::try_from(at % SLOTS as u64).expect("slot index fits usize");
        let slot = &mut self.slots[i];
        if slot.tag != tag {
            *slot = Slot {
                tag,
                tokens: BURST,
                last_ms: now_ms,
            };
        } else {
            let earned = now_ms.saturating_sub(slot.last_ms) / REFILL_MS;
            if earned > 0 {
                let earned = u32::try_from(earned).unwrap_or(u32::MAX);
                slot.tokens = slot.tokens.saturating_add(earned).min(BURST);
                slot.last_ms = now_ms;
            }
        }
        if slot.tokens == 0 {
            return false;
        }
        slot.tokens -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_gets_its_burst_then_one_per_refill() {
        let mut l = CookieSourceLimit::new();
        let a: SocketAddr = "198.51.100.1:4000".parse().unwrap();
        for _ in 0..BURST {
            assert!(l.allow(a, 0));
        }
        assert!(!l.allow(a, 0), "the burst is spent");
        assert!(!l.allow(a, REFILL_MS - 1));
        assert!(l.allow(a, REFILL_MS), "one more after a refill");
        assert!(!l.allow(a, REFILL_MS));
        // A long pause earns no more than a burst.
        for _ in 0..BURST {
            assert!(l.allow(a, 1_000_000));
        }
        assert!(!l.allow(a, 1_000_000));
    }

    #[test]
    fn a_flooding_host_behind_a_nat_does_not_lock_out_its_neighbours() {
        let mut l = CookieSourceLimit::new();
        let flooder: SocketAddr = "203.0.113.9:5000".parse().unwrap();
        for _ in 0..10_000 {
            let _ = l.allow(flooder, 0);
        }
        // Every other port on the same address still has its budget,
        // collisions included (they only ever reset a slot to full).
        let mut refused = 0;
        for port in 1..2_000u16 {
            let honest = SocketAddr::new(flooder.ip(), port);
            if !l.allow(honest, 0) {
                refused += 1;
            }
        }
        assert_eq!(refused, 0);
    }
}
