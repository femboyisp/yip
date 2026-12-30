//! #566: fixed-size, keyed-hash rate tables in front of the handshake.
//!
//! [`CookieSourceLimit`]: a valid cookie gets an Init past the load gate,
//! and so costs the responder a full handshake (two X25519 operations and
//! an ML-KEM decapsulation). Without a limit, one real address could resend
//! the same cookie for its whole lifetime. This table lets each source
//! address and port spend [`BURST`] such Inits at once, refilled one per
//! [`REFILL_MS`].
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
//!
//! [`InitRepeatLimit`]: the same table keyed by an Init's ephemeral key,
//! for Inits without a cookie valid for their source. A real initiator
//! sends one ephemeral a handful of times (its first Init, a retransmit a
//! second, at most three rebuilds for a cookie, `MAX_COOKIE_REBUILDS`); an
//! observer replaying a captured Init sends it as often as it likes. Past
//! [`REPEAT_BURST`] sightings, refilled one per [`REPEAT_REFILL_MS`], an
//! Init is "over budget": it is not counted toward the load threshold, so
//! replaying one capture cannot push the node over it.
//!
//! The ephemeral key is not authenticated, so anyone who saw an Init can
//! spend its budget, the real initiator's retransmits included. An
//! over-budget Init is therefore not dropped outright ([`OverBudgetLimit`]):
//! - each source address and port gets [`OVER_BUDGET_BURST`] of them, then
//!   one per [`OVER_BUDGET_REFILL_MS`], so a replayer on one address does
//!   not use up what the initiator's own address gets;
//! - under load it gets a cookie (no larger than the Init), and the
//!   initiator's retry with it is judged by its cookie, not this table;
//! - not under load, up to [`OVER_BUDGET_GLOBAL_BURST`] a second, refilled
//!   one per [`OVER_BUDGET_GLOBAL_REFILL_MS`], are handled like any Init
//!   (a stale replay is then refused by the timestamp gate as usual);
//! - past that global cap it is answered as a stale Init would be: a
//!   cookie without `obf_psk`, nothing with it.
//!
//! What is left: replaying many different captures multiplies the
//! budget, and past about [`SLOTS`] captures they evict each other and the
//! limit stops binding. Under `obf_psk`, a sender cycling many source
//! ports can use up the global cap; an initiator whose ephemeral is being
//! replayed then gets through only once the replays stop or it draws a
//! fresh ephemeral: up to 90 s per attempt (`HANDSHAKE_TOTAL_MS`), and an
//! observer fast enough to beat each new Init can repeat it. With a relay
//! configured, the initiator moves there with a fresh key. Under load,
//! over-budget replays get cookies: 2 at once per source address and port,
//! then 1 a second, so the total grows with the number of source ports.
//! Someone spoofing the initiator's own address and port can spend that
//! address's budget.

use std::net::SocketAddr;

/// Slots in each table (24 bytes each).
pub(crate) const SLOTS: usize = 4096;
/// Cookie-bearing Inits one source may send at once.
pub(crate) const BURST: u32 = 4;
/// Time to earn one more.
pub(crate) const REFILL_MS: u64 = 250;
/// Times one ephemeral key may be seen at once.
pub(crate) const REPEAT_BURST: u32 = 8;
/// Time for one ephemeral to earn one more sighting.
pub(crate) const REPEAT_REFILL_MS: u64 = 250;
/// Over-budget Inits one source address and port may send at once.
pub(crate) const OVER_BUDGET_BURST: u32 = 2;
/// Time for a source to earn one more.
pub(crate) const OVER_BUDGET_REFILL_MS: u64 = 1_000;
/// Over-budget Inits handled like any Init, not under load, at once.
pub(crate) const OVER_BUDGET_GLOBAL_BURST: u32 = 16;
/// Time to earn one more (16 a second).
pub(crate) const OVER_BUDGET_GLOBAL_REFILL_MS: u64 = 62;

#[derive(Clone, Copy, Default)]
struct Slot {
    /// Which key holds the slot (`0`: none).
    tag: u64,
    tokens: u32,
    last_ms: u64,
}

/// A token bucket per key, in a fixed table indexed by a keyed hash.
struct RateTable {
    key: [u8; 32],
    slots: Box<[Slot]>,
    burst: u32,
    refill_ms: u64,
}

impl RateTable {
    fn new(burst: u32, refill_ms: u64) -> Self {
        let mut key = [0u8; 32];
        #[expect(clippy::expect_used, reason = "OS RNG failure is unrecoverable")]
        getrandom::fill(&mut key).expect("OS RNG for a handshake rate table");
        Self {
            key,
            slots: vec![Slot::default(); SLOTS].into_boxed_slice(),
            burst,
            refill_ms,
        }
    }

    /// Spend one of `id`'s tokens at `now_ms`; `false` if it has none left.
    fn allow(&mut self, id: &[u8], now_ms: u64) -> bool {
        let out = blake3::keyed_hash(&self.key, id);
        let bytes = out.as_bytes();
        let at = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let tag = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]) | 1;
        let i = usize::try_from(at % (SLOTS as u64)).unwrap_or(0);
        let (burst, refill_ms) = (self.burst, self.refill_ms);
        let slot = &mut self.slots[i];
        if slot.tag != tag {
            *slot = Slot {
                tag,
                tokens: burst,
                last_ms: now_ms,
            };
        } else {
            let earned = now_ms.saturating_sub(slot.last_ms) / refill_ms;
            if earned > 0 {
                let earned = u32::try_from(earned).unwrap_or(u32::MAX);
                slot.tokens = slot.tokens.saturating_add(earned).min(burst);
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

/// Per-source budget for Inits that echo a valid cookie (see the module
/// docs).
pub(super) struct CookieSourceLimit(RateTable);

impl CookieSourceLimit {
    pub(super) fn new() -> Self {
        Self(RateTable::new(BURST, REFILL_MS))
    }

    /// Spend one of `src`'s Inits at `now_ms`; `false` if it has none left.
    pub(super) fn allow(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        self.0.allow(&source_id(src), now_ms)
    }
}

/// `src`'s canonical address and port, as a table key.
fn source_id(src: SocketAddr) -> [u8; 18] {
    let ip = match src.ip().to_canonical() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => v6,
    };
    let mut id = [0u8; 18];
    id[..16].copy_from_slice(&ip.octets());
    id[16..].copy_from_slice(&src.port().to_be_bytes());
    id
}

/// A single token bucket.
struct Bucket {
    tokens: u32,
    last_ms: u64,
    burst: u32,
    refill_ms: u64,
}

impl Bucket {
    fn allow(&mut self, now_ms: u64) -> bool {
        let earned = now_ms.saturating_sub(self.last_ms) / self.refill_ms;
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(self.burst);
            self.last_ms = now_ms;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// What may be done with an Init over its ephemeral's budget (see the
/// module docs): a per-source budget, then a global one for handling it
/// like any Init when not under load.
pub(super) struct OverBudgetLimit {
    sources: RateTable,
    global: Bucket,
}

impl OverBudgetLimit {
    pub(super) fn new() -> Self {
        Self {
            sources: RateTable::new(OVER_BUDGET_BURST, OVER_BUDGET_REFILL_MS),
            global: Bucket {
                tokens: OVER_BUDGET_GLOBAL_BURST,
                last_ms: 0,
                burst: OVER_BUDGET_GLOBAL_BURST,
                refill_ms: OVER_BUDGET_GLOBAL_REFILL_MS,
            },
        }
    }

    /// Spend one of `src`'s over-budget Inits; `false`: drop it.
    pub(super) fn source(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        self.sources.allow(&source_id(src), now_ms)
    }

    /// Spend one of the global allowance for handling an over-budget Init
    /// like any other; `false`: answer it as a stale Init instead.
    pub(super) fn handle(&mut self, now_ms: u64) -> bool {
        self.global.allow(now_ms)
    }

    /// What is left of the global allowance, without spending any.
    #[cfg(test)]
    pub(super) fn global_left(&self) -> u32 {
        self.global.tokens
    }
}

/// Per-ephemeral budget for Inits arriving directly (see the module docs).
pub(super) struct InitRepeatLimit(RateTable);

impl InitRepeatLimit {
    pub(super) fn new() -> Self {
        Self(RateTable::new(REPEAT_BURST, REPEAT_REFILL_MS))
    }

    /// A table that never refuses, for tests that resend one Init many
    /// times to measure something else.
    #[cfg(test)]
    pub(super) fn unlimited() -> Self {
        Self(RateTable::new(u32::MAX, 1))
    }

    /// Count one sighting of the ephemeral `eph` at `now_ms`; `false` once
    /// it has been seen more often than its budget allows.
    pub(super) fn allow(&mut self, eph: &[u8; 32], now_ms: u64) -> bool {
        self.0.allow(eph, now_ms)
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

    #[test]
    fn a_replayed_ephemeral_gets_its_burst_and_fresh_ones_are_never_refused() {
        let mut l = InitRepeatLimit::new();
        let replayed = [7u8; 32];
        for _ in 0..REPEAT_BURST {
            assert!(l.allow(&replayed, 0));
        }
        assert!(!l.allow(&replayed, 0), "the burst is spent");
        assert!(
            l.allow(&replayed, REPEAT_REFILL_MS),
            "one more after a refill"
        );
        // However often one capture is replayed, new ephemerals go through.
        for _ in 0..10_000 {
            let _ = l.allow(&replayed, REPEAT_REFILL_MS);
        }
        for n in 0..5_000u32 {
            let mut eph = [0u8; 32];
            eph[..4].copy_from_slice(&n.to_le_bytes());
            eph[31] = 1;
            assert!(l.allow(&eph, REPEAT_REFILL_MS), "fresh ephemeral {n}");
        }
    }

    #[test]
    fn a_real_initiators_retransmits_are_never_refused() {
        // One Init a second for the whole 90 s handshake budget, plus two
        // cookie rebuilds at once.
        let mut l = InitRepeatLimit::new();
        let eph = [9u8; 32];
        assert!(l.allow(&eph, 0));
        assert!(l.allow(&eph, 1));
        assert!(l.allow(&eph, 2));
        for s in 1..=90u64 {
            assert!(l.allow(&eph, s * 1_000), "retransmit at {s} s");
        }
    }

    #[test]
    fn over_budget_inits_are_limited_per_source_and_globally() {
        let mut l = OverBudgetLimit::new();
        let replayer: SocketAddr = "203.0.113.9:5000".parse().unwrap();
        let initiator: SocketAddr = "198.51.100.1:4000".parse().unwrap();
        for _ in 0..OVER_BUDGET_BURST {
            assert!(l.source(replayer, 0));
        }
        assert!(!l.source(replayer, 0), "the replayer's budget is spent");
        assert!(l.source(initiator, 0), "another address keeps its own");
        assert!(l.source(replayer, OVER_BUDGET_REFILL_MS));
        for _ in 0..OVER_BUDGET_GLOBAL_BURST {
            assert!(l.handle(0));
        }
        assert!(!l.handle(0), "the global allowance is spent");
        assert!(l.handle(OVER_BUDGET_GLOBAL_REFILL_MS));
    }

    /// The global allowance earns one Init per interval: not before, and a
    /// refused try in between does not put the next one off.
    #[test]
    fn the_global_allowance_earns_one_per_interval_however_often_it_is_asked() {
        let mut l = OverBudgetLimit::new();
        for _ in 0..OVER_BUDGET_GLOBAL_BURST {
            assert!(l.handle(0));
        }
        let t = OVER_BUDGET_GLOBAL_REFILL_MS;
        assert!(!l.handle(1));
        assert!(!l.handle(t / 2), "refused, half an interval in");
        assert!(!l.handle(t - 1));
        assert!(l.handle(t), "one interval after the last one earned");
        assert!(!l.handle(t));
        assert_eq!(l.global_left(), 0);
    }
}
