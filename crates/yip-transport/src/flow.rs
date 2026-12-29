//! Stateful per-5-tuple flow table backing the classifier's heuristic layer.
//! Tracks each flow's EWMA packet size and rate to infer a [`FlowClass`] for
//! flows that carry no DSCP marking. Bounded by max-entries LRU + TTL eviction.

use crate::classify::FlowKey;
use crate::FlowClass;
use rustc_hash::FxHashMap;
use std::collections::VecDeque;

const MIN_PACKETS: u32 = 4;
const SMALL_BYTES: f32 = 256.0;
const LARGE_BYTES: f32 = 1000.0;
const EWMA_ALPHA: f32 = 0.25;
/// Minimum packet rate (packets per second) required to classify a small flow as Realtime.
const MIN_RATE_PPS: u64 = 20;

struct FlowStat {
    ewma_size: f32,
    packets: u32,
    first_ms: u64,
    last_ms: u64,
    order_ms: u64,
}

/// A bounded per-flow table feeding the classifier heuristic.
pub struct FlowTable {
    map: FxHashMap<FlowKey, FlowStat>,
    order: VecDeque<FlowKey>,
    // This front record is fresh and already in order at this timestamp.
    // Further observations in the same millisecond cannot change that.
    fresh_front_ms: Option<u64>,
    max: usize,
    ttl_ms: u64,
}

impl FlowTable {
    /// Create a table holding at most `max` flows, evicting entries idle for `ttl_ms`.
    pub fn new(max: usize, ttl_ms: u64) -> Self {
        Self {
            map: FxHashMap::default(),
            order: VecDeque::new(),
            fresh_front_ms: None,
            max: max.max(1),
            ttl_ms,
        }
    }

    /// Number of tracked flows.
    /// Packets seen on `key` so far, in either direction (0 if unknown).
    pub fn packets(&self, key: &FlowKey) -> u32 {
        self.map.get(key).map_or(0, |s| s.packets)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Record one observed packet of `size` bytes on `key` at `now_ms`.
    pub fn observe(&mut self, key: &FlowKey, size: usize, now_ms: u64) {
        self.record(key, size, now_ms, |_| ());
    }

    /// Outbound classification needs both the post-update count and the
    /// heuristic. Read them while the flow record is already in hand.
    pub(crate) fn observe_and_classify(
        &mut self,
        key: &FlowKey,
        size: usize,
        now_ms: u64,
    ) -> (u32, Option<FlowClass>) {
        self.record(key, size, now_ms, |stat| {
            (stat.packets, Self::classify_stat(key, stat))
        })
    }

    fn record<R>(
        &mut self,
        key: &FlowKey,
        size: usize,
        now_ms: u64,
        read: impl FnOnce(&FlowStat) -> R,
    ) -> R {
        self.evict_expired(now_ms);
        // f32::from has no usize impl; this is a documented size->float widening.
        let size_f = u16::try_from(size)
            .map(f32::from)
            .unwrap_or(f32::from(u16::MAX));
        match self.map.get_mut(key) {
            Some(stat) => {
                if key.proto == 6
                    && size_f > LARGE_BYTES
                    && stat.packets <= 3
                    && stat.ewma_size < 150.0
                {
                    // Fast initialization: previous packets were small TCP handshake
                    // segments (SYN/SYN-ACK). Jump straight to full data segment size
                    // so TCP slow start is immediately classified as Bulk.
                    stat.ewma_size = size_f;
                } else {
                    stat.ewma_size = EWMA_ALPHA * size_f + (1.0 - EWMA_ALPHA) * stat.ewma_size;
                }
                stat.packets = stat.packets.saturating_add(1);
                stat.last_ms = now_ms;
                read(stat)
            }
            None => {
                if self.map.len() >= self.max {
                    if let Some(old) = self.order.pop_front() {
                        self.fresh_front_ms = None;
                        self.map.remove(&old);
                    }
                }
                let stat = FlowStat {
                    ewma_size: size_f,
                    packets: 1,
                    first_ms: now_ms,
                    last_ms: now_ms,
                    order_ms: now_ms,
                };
                let result = read(&stat);
                self.map.insert(key.clone(), stat);
                self.order.push_back(key.clone());
                result
            }
        }
    }

    /// Heuristic class for a tracked flow, or None when there is too little history
    /// or the flow does not fit a class.
    ///
    /// **Realtime** requires small packets (`ewma_size < SMALL_BYTES`) *and* a high
    /// packet rate (≥ `MIN_RATE_PPS` packets/sec). A slow trickle of small packets
    /// (e.g. heartbeats) is left unclassified rather than mis-classified as interactive.
    ///
    /// **Bulk** is rate-independent: large average packet size indicates a bulk transfer
    /// regardless of how fast packets arrive. Only TCP flows (`proto == 6`) are assigned
    /// `FlowClass::Bulk` (which enables reactive ARQ); large UDP flows remain unclassified
    /// here so they fall through to `FlowClass::Default` without destructive ARQ amplification.
    pub fn classify(&self, key: &FlowKey) -> Option<FlowClass> {
        Self::classify_stat(key, self.map.get(key)?)
    }

    fn classify_stat(key: &FlowKey, stat: &FlowStat) -> Option<FlowClass> {
        if stat.ewma_size > LARGE_BYTES {
            if key.proto == 6 {
                return Some(FlowClass::Bulk);
            }
            return None;
        }
        if stat.packets < MIN_PACKETS {
            return None;
        }
        if stat.ewma_size < SMALL_BYTES {
            // Rate check — integer-only arithmetic to avoid `as` casts.
            // duration_ms == 0 means all packets arrived in the same millisecond;
            // treat that as instantaneously high rate → Realtime.
            let duration_ms = stat.last_ms.saturating_sub(stat.first_ms);
            let is_frequent =
                duration_ms == 0 || u64::from(stat.packets) * 1000 >= MIN_RATE_PPS * duration_ms;
            if is_frequent {
                return Some(FlowClass::Realtime);
            }
        }
        None
    }

    fn evict_expired(&mut self, now_ms: u64) {
        if self.fresh_front_ms == Some(now_ms) {
            return;
        }
        self.fresh_front_ms = None;
        let limit = self.order.len();
        for _ in 0..limit {
            let Some(front) = self.order.front() else {
                break;
            };
            let stat = self
                .map
                .get_mut(front)
                .expect("entry in order must exist in map");
            if now_ms.saturating_sub(stat.last_ms) > self.ttl_ms {
                let k = self.order.pop_front().expect("front exists");
                self.map.remove(&k);
            } else if stat.last_ms > stat.order_ms {
                stat.order_ms = stat.last_ms;
                let k = self.order.pop_front().expect("front exists");
                self.order.push_back(k);
            } else {
                if stat.last_ms == now_ms {
                    self.fresh_front_ms = Some(now_ms);
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::FlowKey;
    use crate::FlowClass;

    fn key(port: u16) -> FlowKey {
        FlowKey {
            src: [1; 16],
            dst: [2; 16],
            src_port: 1000,
            dst_port: port,
            proto: 17,
        }
    }

    #[test]
    fn small_frequent_flow_classifies_realtime() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(5000);
        // 8 small packets, 5ms apart
        for i in 0..8 {
            t.observe(&k, 80, i * 5);
        }
        assert_eq!(t.classify(&k), Some(FlowClass::Realtime));
    }

    #[test]
    fn large_tcp_flow_classifies_bulk() {
        let mut t = FlowTable::new(1024, 10_000);
        let mut k = key(6000);
        k.proto = 6; // TCP
        for i in 0..8 {
            t.observe(&k, 1400, i * 2);
        }
        assert_eq!(t.classify(&k), Some(FlowClass::Bulk));
    }

    #[test]
    fn large_udp_flow_does_not_classify_bulk() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(6001); // proto 17 (UDP)
        for i in 0..8 {
            t.observe(&k, 1400, i * 2);
        }
        assert_eq!(t.classify(&k), None);
    }

    #[test]
    fn exact_large_bytes_boundary_does_not_classify_bulk() {
        let mut t = FlowTable::new(1024, 10_000);
        let mut k = key(6002);
        k.proto = 6; // TCP
        for i in 0..8 {
            t.observe(&k, 1000, i * 2);
        }
        assert_eq!(t.classify(&k), None);
    }

    #[test]
    fn cold_flow_is_unclassified() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(7000);
        t.observe(&k, 80, 0); // only 1 packet < MIN_PACKETS
        assert_eq!(t.classify(&k), None);
    }

    #[test]
    fn large_tcp_packet_classifies_as_bulk_on_first_packet() {
        let mut t = FlowTable::new(1024, 10_000);
        let mut k = key(6003);
        k.proto = 6; // TCP
        t.observe(&k, 1400, 0); // 1st packet > LARGE_BYTES
        assert_eq!(t.classify(&k), Some(FlowClass::Bulk));
    }

    #[test]
    fn tcp_handshake_fast_initialization_exact_boundaries() {
        let mut t = FlowTable::new(1024, 10_000);

        // 1. TCP handshake fast init happy path: SYN (60B) -> Data (1400B)
        let mut k1 = key(6010);
        k1.proto = 6;
        t.observe(&k1, 60, 0);
        t.observe(&k1, 1400, 10);
        let s1 = t.map.get(&k1).expect("k1 present");
        assert_eq!(
            s1.ewma_size, 1400.0,
            "fast init jumps directly to data size"
        );
        assert_eq!(t.classify(&k1), Some(FlowClass::Bulk));

        // 2. Kills mutant `&&` -> `||`: multi-packet small TCP flow must NOT fast-init
        let mut k2 = key(6011);
        k2.proto = 6;
        t.observe(&k2, 100, 0);
        t.observe(&k2, 200, 10); // 200 is not > LARGE_BYTES
        let s2 = t.map.get(&k2).expect("k2 present");
        let expected_ewma_2 = EWMA_ALPHA * 200.0 + (1.0 - EWMA_ALPHA) * 100.0; // 125.0
        assert!(
            (s2.ewma_size - expected_ewma_2).abs() < 1e-4,
            "small TCP flow must follow normal EWMA, got {}",
            s2.ewma_size
        );

        // 3. Kills mutant `&&` -> `||`: UDP flow (proto 17) must NOT fast-init even if large
        let mut k3 = key(6012);
        k3.proto = 17; // UDP
        t.observe(&k3, 60, 0);
        t.observe(&k3, 1400, 10);
        let s3 = t.map.get(&k3).expect("k3 present");
        let expected_ewma_3 = EWMA_ALPHA * 1400.0 + (1.0 - EWMA_ALPHA) * 60.0; // 395.0
        assert!(
            (s3.ewma_size - expected_ewma_3).abs() < 1e-4,
            "UDP flow must follow normal EWMA, got {}",
            s3.ewma_size
        );

        // 4. Kills mutant `>` -> `>=`: exact LARGE_BYTES boundary (1000B) must NOT fast-init
        let mut k4 = key(6013);
        k4.proto = 6;
        t.observe(&k4, 60, 0);
        t.observe(&k4, 1000, 10); // exact boundary 1000.0
        let s4 = t.map.get(&k4).expect("k4 present");
        let expected_ewma_4 = EWMA_ALPHA * 1000.0 + (1.0 - EWMA_ALPHA) * 60.0; // 295.0
        assert!(
            (s4.ewma_size - expected_ewma_4).abs() < 1e-4,
            "1000B packet must not fast-init, got {}",
            s4.ewma_size
        );

        // 5. Kills mutant `<` -> `<=`: exact 150.0B ewma boundary must NOT fast-init
        let mut k5 = key(6014);
        k5.proto = 6;
        t.observe(&k5, 150, 0); // initial ewma = 150.0
        t.observe(&k5, 1400, 10);
        let s5 = t.map.get(&k5).expect("k5 present");
        let expected_ewma_5 = EWMA_ALPHA * 1400.0 + (1.0 - EWMA_ALPHA) * 150.0; // 462.5
        assert!(
            (s5.ewma_size - expected_ewma_5).abs() < 1e-4,
            "150B initial EWMA must not fast-init, got {}",
            s5.ewma_size
        );

        // 6. Packet count boundary: 5th packet (stat.packets == 4 > 3) must NOT fast-init
        let mut k6 = key(6015);
        k6.proto = 6;
        for i in 0..4 {
            t.observe(&k6, 60, i * 10);
        }
        t.observe(&k6, 1400, 40); // 5th packet
        let s6 = t.map.get(&k6).expect("k6 present");
        let expected_ewma_6 = EWMA_ALPHA * 1400.0 + (1.0 - EWMA_ALPHA) * 60.0; // 395.0
        assert!(
            (s6.ewma_size - expected_ewma_6).abs() < 1e-4,
            "packet 5 must not fast-init, got {}",
            s6.ewma_size
        );
    }

    #[test]
    fn table_evicts_to_stay_bounded() {
        let mut t = FlowTable::new(2, 10_000); // cap 2
        for p in 0..5u16 {
            t.observe(&key(8000 + p), 100, u64::from(p));
        }
        assert!(t.len() <= 2, "table never exceeds max");
    }

    #[test]
    fn small_but_slow_flow_is_not_realtime() {
        // 8 small (80-byte) packets spaced 1000 ms apart → ~1 pps, well below MIN_RATE_PPS (20).
        // The stateless size-only heuristic would return Realtime; the rate-aware one must not.
        let mut t = FlowTable::new(1024, 100_000);
        let k = key(9000);
        for i in 0..8u64 {
            t.observe(&k, 80, i * 1000);
        }
        // 8 packets over 7000 ms = ~1.14 pps < 20 pps → must be None, not Realtime.
        assert_eq!(
            t.classify(&k),
            None,
            "slow small-packet flow must not be classified as Realtime"
        );
    }

    /// `len()` must report the exact count, not a constant. Kills the
    /// `replace FlowTable::len -> usize with 0/1` mutants (line 44).
    #[test]
    fn len_reports_exact_flow_count() {
        let mut t = FlowTable::new(1024, 10_000);
        assert_eq!(t.len(), 0);
        t.observe(&key(1), 100, 0);
        t.observe(&key(2), 100, 0);
        t.observe(&key(3), 100, 0);
        assert_eq!(
            t.len(),
            3,
            "len must reflect the exact number of tracked flows"
        );
    }

    /// `is_empty()` must reflect actual emptiness in both directions. Kills the
    /// `replace FlowTable::is_empty -> bool with true/false` mutants (line 49).
    #[test]
    fn is_empty_reflects_actual_state() {
        let mut t = FlowTable::new(1024, 10_000);
        assert!(t.is_empty(), "freshly-created table must be empty");
        t.observe(&key(1), 100, 0);
        assert!(
            !t.is_empty(),
            "table with one tracked flow must not be empty"
        );
    }

    /// Pins the EWMA update formula (`alpha * size + (1-alpha) * old`) exactly.
    /// Kills the `replace * with + in FlowTable::observe` mutant (line 61):
    /// either multiplication turned into addition changes the numeric result.
    #[test]
    fn ewma_formula_is_precise() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(1);
        t.observe(&k, 100, 0); // first sample: ewma_size := 100.0 exactly
        t.observe(&k, 200, 1); // ewma = 0.25*200 + 0.75*100 = 125.0
        let stat = t.map.get(&k).expect("flow present");
        assert!(
            (stat.ewma_size - 125.0).abs() < 1e-3,
            "expected ewma_size == 125.0, got {}",
            stat.ewma_size
        );
    }

    /// At exact capacity, inserting one more distinct flow must evict exactly
    /// one entry, keeping `len()` pinned at `max` (not drifting below it).
    /// Kills the `replace >= with < in FlowTable::observe` mutant (line 66):
    /// that mutant evicts on every insert except when truly at capacity,
    /// causing `len()` to collapse to 1 instead of staying at `max`.
    #[test]
    fn eviction_keeps_len_pinned_at_capacity() {
        let mut t = FlowTable::new(2, 10_000);
        for p in 0..5u16 {
            t.observe(&key(8000 + p), 100, u64::from(p));
        }
        assert_eq!(
            t.len(),
            2,
            "table must settle at exactly `max` entries after repeated inserts past capacity"
        );
    }

    /// `stat.packets < MIN_PACKETS` boundary: exactly `MIN_PACKETS` (4) small,
    /// frequent packets must already be classified (not held back one more
    /// packet). Kills the `replace < with <= in FlowTable::classify` mutant
    /// (line 96).
    #[test]
    fn exactly_min_packets_is_classified() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(1);
        for i in 0..4u64 {
            t.observe(&k, 80, i * 5); // small, 5ms apart -> frequent
        }
        assert_eq!(
            t.classify(&k),
            Some(FlowClass::Realtime),
            "exactly MIN_PACKETS (4) packets must already be classified, not held back"
        );
    }

    /// `ewma_size > LARGE_BYTES` boundary: exactly `LARGE_BYTES` (1000.0) must
    /// NOT be classified as Bulk (needs to exceed, not just reach). Kills the
    /// `replace > with >= in FlowTable::classify` mutant (line 99).
    #[test]
    fn ewma_exactly_large_bytes_is_not_bulk() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(1);
        for i in 0..4u64 {
            t.observe(&k, 1000, i); // constant size -> ewma stays exactly 1000.0
        }
        assert_eq!(
            t.classify(&k),
            None,
            "ewma_size exactly at LARGE_BYTES (1000.0) must not classify as Bulk"
        );
    }

    /// `ewma_size < SMALL_BYTES` boundary: exactly `SMALL_BYTES` (256.0) must
    /// NOT take the small-packet Realtime path. Kills the `replace < with <=
    /// in FlowTable::classify` mutant (line 102).
    #[test]
    fn ewma_exactly_small_bytes_is_not_realtime() {
        let mut t = FlowTable::new(1024, 10_000);
        let k = key(1);
        for i in 0..4u64 {
            t.observe(&k, 256, i); // constant size -> ewma stays exactly 256.0, frequent
        }
        assert_eq!(
            t.classify(&k),
            None,
            "ewma_size exactly at SMALL_BYTES (256.0) must not classify as Realtime"
        );
    }

    /// Pins the rate-check formula `packets * 1000 >= MIN_RATE_PPS *
    /// duration_ms` exactly, distinguishing it from a `+`-mutated variant on
    /// either operand. Kills `replace * with + in FlowTable::classify` (line 108).
    #[test]
    fn rate_formula_is_precise_not_additive() {
        let mut t = FlowTable::new(1024, 10_000);
        // packets=5, duration_ms=1000: original 5*1000=5000 >= 20*1000=20000 is
        // FALSE (not frequent -> None). A `packets + 1000` mutant would compute
        // 5+1000=1005 >= 20000 (still false, doesn't distinguish this operand),
        // but a `MIN_RATE_PPS + duration_ms` mutant computes 5000 >= 20+1000=1020
        // (TRUE), flipping the result to Some(Realtime).
        let k1 = key(1);
        for i in 0..5u64 {
            t.observe(&k1, 80, if i == 4 { 1000 } else { 0 });
        }
        assert_eq!(
            t.classify(&k1),
            None,
            "packets=5 over 1000ms must be below the rate threshold (not frequent)"
        );

        // packets=5, duration_ms=200: original 5*1000=5000 >= 20*200=4000 is
        // TRUE (frequent -> Realtime). A `packets + 1000` mutant computes
        // 5+1000=1005 >= 20*200=4000 (FALSE), flipping the result to None.
        let k2 = key(2);
        for i in 0..5u64 {
            t.observe(&k2, 80, if i == 4 { 200 } else { 0 });
        }
        assert_eq!(
            t.classify(&k2),
            Some(FlowClass::Realtime),
            "packets=5 over 200ms must be above the rate threshold (frequent)"
        );
    }

    /// `evict_expired` must actually remove stale entries. Kills the
    /// `replace FlowTable::evict_expired with ()` mutant (line 117): a no-op
    /// body would leave expired flows in the table forever.
    #[test]
    fn evict_expired_actually_evicts_stale_entries() {
        let mut t = FlowTable::new(1024, 100); // ttl_ms = 100
        t.observe(&key(1), 80, 0);
        // Observe a distinct key far past the TTL of the first; evict_expired
        // (called at the top of `observe`) must drop the stale entry first.
        t.observe(&key(2), 80, 100_000);
        assert_eq!(
            t.len(),
            1,
            "stale entry must be evicted by TTL, leaving only the fresh one"
        );
    }

    /// At the exact TTL boundary (`age == ttl_ms`), an entry must NOT be
    /// evicted (only `age > ttl_ms` expires it). Kills the `replace > with
    /// ==/>= in FlowTable::evict_expired` mutants (line 121): either mutant
    /// would wrongly evict-and-reinsert the same key at the exact boundary,
    /// observably resetting its packet count back to 1.
    #[test]
    fn evict_expired_boundary_not_evicted_at_exact_ttl() {
        let mut t = FlowTable::new(1024, 100); // ttl_ms = 100
        let k = key(1);
        t.observe(&k, 80, 0); // packets = 1
        t.observe(&k, 80, 100); // age == ttl_ms exactly; must update in place
        let stat = t
            .map
            .get(&k)
            .expect("must still be present at exact ttl boundary");
        assert_eq!(
            stat.packets, 2,
            "second observe at the exact TTL boundary must update the same \
             entry (packets=2), not wrongly evict-and-reinsert (packets=1)"
        );
    }

    #[test]
    fn evict_expired_active_flow_does_not_block_stale_entries() {
        let mut t = FlowTable::new(1024, 50);
        let k1 = key(1);
        let k2 = key(2);
        t.observe(&k1, 100, 0);
        t.observe(&k2, 100, 1);
        // Keep flow 1 active so it never expires:
        t.observe(&k1, 100, 30);
        t.observe(&k1, 100, 60);
        t.observe(&k1, 100, 100);
        t.evict_expired(100);
        assert_eq!(
            t.len(),
            1,
            "stale flow 2 must be evicted even though flow 1 is active at head"
        );
        assert!(t.map.contains_key(&k1));
        assert!(!t.map.contains_key(&k2));
    }

    #[test]
    fn evict_expired_lru_preserves_most_recently_used() {
        let mut t = FlowTable::new(2, 100_000);
        let k1 = key(1);
        let k2 = key(2);
        let k3 = key(3);
        t.observe(&k1, 100, 0);
        t.observe(&k2, 100, 10);
        // Touch k1 at t=20, so k1 is more recent than k2 (k2 last used at t=10).
        t.observe(&k1, 100, 20);
        // Insert k3 at t=30. With max=2, least-recently-used k2 must be evicted; k1 and k3 retained.
        t.observe(&k3, 100, 30);
        assert_eq!(t.len(), 2);
        assert!(
            t.map.contains_key(&k1),
            "recently-used flow k1 must be retained"
        );
        assert!(
            t.map.contains_key(&k3),
            "newly-inserted flow k3 must be retained"
        );
        assert!(
            !t.map.contains_key(&k2),
            "least-recently-used flow k2 must be evicted"
        );
    }

    #[test]
    fn order_stays_bounded_under_churn() {
        let max = 64usize;
        let mut t = FlowTable::new(max, 1_000_000);
        let persistent = key(1);
        // Drive 5000 distinct keys through the table, re-observing the persistent key
        // each iteration to keep it live.
        for i in 0..5000u16 {
            // New distinct key each time (dst_port varies; port 1 is reserved for persistent).
            let churn_key = key(2 + i);
            t.observe(&churn_key, 100, u64::from(i));
            // Keep the persistent flow alive.
            t.observe(&persistent, 100, u64::from(i));
            assert!(
                t.len() <= max,
                "map.len() = {} exceeded max = {} at step {}",
                t.len(),
                max,
                i
            );
            assert!(
                t.order.len() <= max,
                "order.len() = {} exceeded max = {} at step {}",
                t.order.len(),
                max,
                i
            );
        }
    }

    #[test]
    fn combined_observation_reads_current_count_and_class_across_eviction() {
        let mut combined = FlowTable::new(3, 100);
        let mut separate = FlowTable::new(3, 100);
        let mut tcp = key(443);
        tcp.proto = 6;
        let udp = key(444);
        let other = key(445);
        let new = key(446);
        for (k, size, t) in [
            (&tcp, 60, 0),
            (&tcp, 1200, 1),
            (&udp, 80, 2),
            (&other, 80, 3),
            (&udp, 80, 4),
            (&udp, 80, 5),
            (&udp, 80, 6),
            (&new, 80, 7),
            (&tcp, 1500, 8),
            (&udp, 80, 106),
            (&udp, 1200, 207),
            (&other, 1400, 208),
        ] {
            separate.observe(k, size, t);
            assert_eq!(
                combined.observe_and_classify(k, size, t),
                (separate.packets(k), separate.classify(k))
            );
            assert_eq!(combined.order, separate.order);
            assert_eq!(combined.len(), separate.len());
        }
    }

    #[test]
    fn only_a_current_front_can_skip_the_next_expiry_check() {
        let mut table = FlowTable::new(2, 10);
        table.observe(&key(1), 100, 1);
        table.observe(&key(2), 100, 2);
        assert_eq!(table.fresh_front_ms, None);
        table.observe(&key(1), 100, 2);
        table.observe(&key(2), 100, 2);
        assert_eq!(table.fresh_front_ms, Some(2));
        table.observe(&key(3), 100, 2);
        assert_eq!(table.fresh_front_ms, None);
        table.observe(&key(3), 100, 13);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn same_tick_observations_match_a_full_expiry_check() {
        let mut fast = FlowTable::new(3, 10);
        let mut reference = FlowTable::new(3, 10);
        for t in [0, 1, 2, 12, 23, 22, 23, 24, u64::MAX] {
            for port in [1, 2, 1, 2, 3, 1, 3, 1, 4, 5, 1, 2, 3] {
                let k = key(port);
                reference.fresh_front_ms = None;
                reference.observe(&k, 1200, t);
                fast.observe(&k, 1200, t);
                assert_eq!(fast.order, reference.order);
                for p in 1..=5 {
                    assert_eq!(fast.packets(&key(p)), reference.packets(&key(p)));
                }
            }
        }
    }
}
