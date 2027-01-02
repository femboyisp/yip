//! Bounded sender retransmit buffer.
//!
//! Holds at most `max` ciphertext objects keyed by send-counter, evicting the
//! oldest timely Default entry before touching ordinary ARQ history. A
//! separate FIFO makes that priority independent of cross-class send order.

use crate::counter_map::CounterMap;
use crate::FlowClass;
use std::collections::VecDeque;
use zeroize::Zeroize;

// A subset of shared capacity, up to 100 ms of 80k packets/s.
// The default class deadline and the buffer TTL both apply.
const MAX_TIMELY: usize = 8192;

fn timely_ttl_ms() -> u64 {
    u64::try_from(FlowClass::Default.params().deadline.as_millis()).unwrap_or(u64::MAX)
}

struct Entry {
    ciphertext: Vec<u8>,
    class: FlowClass,
    object_id: u16,
    inserted_ms: u64,
    last_retx_ms: Option<u64>,
    default_retries: Option<u8>,
    is_plaintext: bool,
    /// Symbol size the object was cut at when sent; 0 if not recorded.
    symbol_size: u16,
}

impl Entry {
    fn new(
        payload: Vec<u8>,
        class: FlowClass,
        object_id: u16,
        now_ms: u64,
        is_plaintext: bool,
    ) -> Self {
        Self {
            ciphertext: payload,
            class,
            object_id,
            inserted_ms: now_ms,
            last_retx_ms: None,
            default_retries: None,
            is_plaintext,
            symbol_size: 0,
        }
    }

    fn recycle(mut self) -> Vec<u8> {
        if self.is_plaintext {
            self.ciphertext.zeroize();
        }
        std::mem::take(&mut self.ciphertext)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        if self.is_plaintext {
            self.ciphertext.zeroize();
        }
    }
}

/// Bounded LRU+TTL buffer of sent ciphertext (or deferred-seal plaintext)
/// objects, keyed by send-counter.
///
/// Used by the ARQ sender: after [`Self::put`]ting an object, a later NACK can
/// retrieve it via [`Self::get`] and retransmit it with the *same* `object_id` so
/// the receiver's existing FEC decoder is topped up rather than a new one
/// being started.
pub struct RetxBuffer {
    map: CounterMap<Entry>,
    order: VecDeque<u64>,
    // Allocates only when a negotiated high-rate Default stream is active.
    timely: VecDeque<u64>,
    max: usize,
    ttl_ms: u64,
    plaintext_count: usize,
    arq_count: usize,
}

impl RetxBuffer {
    /// Create a buffer holding at most `max` entries, expiring any entry whose
    /// age exceeds `ttl_ms` milliseconds.
    pub fn new(max: usize, ttl_ms: u64) -> Self {
        Self {
            map: CounterMap::default(),
            order: VecDeque::new(),
            timely: VecDeque::new(),
            max: max.max(1),
            ttl_ms,
            plaintext_count: 0,
            arq_count: 0,
        }
    }

    /// Whether any currently retained entry holds unsealed plaintext.
    pub fn has_plaintext(&self) -> bool {
        self.plaintext_count > 0
    }

    /// Number of entries currently in the buffer.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Only entries eligible for ordinary ARQ reserve retry credit.
    /// The same FIFO can also contain deferred copies of other classes.
    #[must_use]
    pub fn has_arq_history(&self) -> bool {
        self.arq_count != 0
    }

    /// Store a sent object.  If the buffer is already at capacity the oldest
    /// entry is evicted to make room.
    ///
    /// Counters are expected to be unique and strictly increasing. If a duplicate
    /// counter is inserted, the stored fields (ciphertext, class, object_id, timestamp)
    /// are updated in place without adding a phantom entry to the order deque.
    pub fn put(
        &mut self,
        counter: u64,
        ciphertext: Vec<u8>,
        class: FlowClass,
        object_id: u16,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        self.put_inner(
            counter,
            Entry::new(ciphertext, class, object_id, now_ms, false),
        )
    }

    /// Store a sent object whose payload is still plaintext (for deferred
    /// sealing on ARQ retransmit). Evicted or replaced plaintext buffers are
    /// zeroed before being returned or dropped.
    pub fn put_plaintext(
        &mut self,
        counter: u64,
        plaintext: Vec<u8>,
        class: FlowClass,
        object_id: u16,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        self.put_inner(
            counter,
            Entry::new(plaintext, class, object_id, now_ms, true),
        )
    }

    /// Retain one negotiated high-rate Default source in spare slots only.
    /// A full ordinary history rejects this source, returning its buffer
    /// (wiped for deferred-seal plaintext) for reuse.
    pub fn put_sliding_default(
        &mut self,
        counter: u64,
        payload: Vec<u8>,
        object_id: u16,
        now_ms: u64,
        is_plaintext: bool,
    ) -> Option<Vec<u8>> {
        let mut entry = Entry::new(payload, FlowClass::Default, object_id, now_ms, is_plaintext);
        entry.default_retries = Some(3);
        self.put_inner(counter, entry)
    }

    fn remove(&mut self, counter: u64) -> Option<Vec<u8>> {
        let old = self.map.remove(&counter)?;
        self.arq_count -= usize::from(old.class.params().arq);
        if old.is_plaintext {
            self.plaintext_count -= 1;
        }
        Some(old.recycle())
    }

    #[expect(
        clippy::expect_used,
        reason = "a full buffer with no timely entry has an ordered one"
    )]
    fn put_inner(&mut self, counter: u64, entry: Entry) -> Option<Vec<u8>> {
        let timely = entry.default_retries.is_some();
        // Counters are unique in production. On duplicate inserts keep a
        // single FIFO slot and never replace ordinary history with a retry.
        if let Some(existing) = self.map.get_mut(&counter) {
            if existing.default_retries.is_none() {
                if timely {
                    return Some(entry.recycle());
                }
            } else {
                self.timely.retain(|&c| c != counter);
                if timely {
                    self.timely.push_back(counter);
                } else {
                    self.order.push_back(counter);
                }
            }
            self.plaintext_count -= usize::from(existing.is_plaintext);
            self.plaintext_count += usize::from(entry.is_plaintext);
            self.arq_count -= usize::from(existing.class.params().arq);
            self.arq_count += usize::from(entry.class.params().arq);
            return Some(std::mem::replace(existing, entry).recycle());
        }

        let mut recycled = self.evict_expired(entry.inserted_ms);
        if self.map.len() >= self.max || (timely && self.timely.len() >= MAX_TIMELY) {
            let victim = match self.timely.pop_front() {
                Some(old) => old,
                None if timely => return Some(entry.recycle()),
                None => self.order.pop_front().expect("full retransmit buffer"),
            };
            recycled = self.remove(victim).or(recycled);
        }

        self.plaintext_count += usize::from(entry.is_plaintext);
        self.arq_count += usize::from(entry.class.params().arq);
        self.map.insert(counter, entry);
        if timely {
            self.timely.push_back(counter);
        } else {
            self.order.push_back(counter);
        }
        recycled
    }

    /// Retrieve a stored object by send-counter.
    ///
    /// Returns `None` if:
    /// - the entry does not exist, or
    /// - the entry is older than `ttl_ms` (measured from `now_ms`).
    pub fn get(&self, counter: u64, now_ms: u64) -> Option<(&[u8], FlowClass, u16)> {
        let (bytes, class, oid, _) = self.get_with_kind(counter, now_ms)?;
        Some((bytes, class, oid))
    }

    /// Retrieve a stored object by send-counter along with whether it holds
    /// unsealed plaintext (`true`) or already-sealed ciphertext (`false`).
    pub fn get_with_kind(
        &self,
        counter: u64,
        now_ms: u64,
    ) -> Option<(&[u8], FlowClass, u16, bool)> {
        let entry = self.map.get(&counter)?;
        let age = now_ms.saturating_sub(entry.inserted_ms);
        if age > self.ttl_ms || (entry.default_retries.is_some() && age > timely_ttl_ms()) {
            return None;
        }
        Some((
            &entry.ciphertext,
            entry.class,
            entry.object_id,
            entry.is_plaintext,
        ))
    }

    /// Whether `counter` was retransmitted less than `min_gap_ms` ago, so a
    /// repeated NACK for it must predate that repair's arrival.
    /// Record the symbol size `counter`'s object was cut at when sent. A
    /// repair must be cut the same way: the receiver may already hold some of
    /// the object's symbols, and symbols of another size fit no layout (#538).
    pub fn set_symbol_size(&mut self, counter: u64, symbol_size: u16) {
        if let Some(entry) = self.map.get_mut(&counter) {
            entry.symbol_size = symbol_size;
        }
    }

    /// The symbol size recorded for `counter` with [`Self::set_symbol_size`].
    pub fn symbol_size(&self, counter: u64) -> Option<u16> {
        self.map
            .get(&counter)
            .map(|e| e.symbol_size)
            .filter(|&s| s > 0)
    }

    /// Reserve a full smoothed round trip for arrival within the class
    /// deadline and respect the original entry's expiry.
    #[must_use]
    pub fn default_retry_timely(&self, counter: u64, now_ms: u64, rtt_ms: u64) -> bool {
        self.default_retry_in_window(counter, now_ms, 0, rtt_ms)
    }

    /// Check a probe or retry against the original send time. Packets
    /// received in the opposite direction cannot restart this timer.
    #[must_use]
    pub fn default_retry_in_window(
        &self,
        counter: u64,
        now_ms: u64,
        min_age_ms: u64,
        needed_ms: u64,
    ) -> bool {
        self.map.get(&counter).is_some_and(|entry| {
            let Some(age) = now_ms.checked_sub(entry.inserted_ms) else {
                return false;
            };
            entry.default_retries.is_some_and(|n| n > 0)
                && age >= min_age_ms
                && age <= self.ttl_ms
                && u128::from(age.saturating_add(needed_ms))
                    <= FlowClass::Default.params().deadline.as_millis()
        })
    }

    pub fn recently_retransmitted(&self, counter: u64, now_ms: u64, min_gap_ms: u64) -> bool {
        self.map
            .get(&counter)
            .and_then(|e| e.last_retx_ms)
            .is_some_and(|at| now_ms.saturating_sub(at) < min_gap_ms)
    }

    /// Whether `counter` has been retransmitted at all.
    pub fn was_retransmitted(&self, counter: u64) -> bool {
        self.map
            .get(&counter)
            .is_some_and(|e| e.last_retx_ms.is_some())
    }

    /// Note that `counter` was retransmitted at `now_ms`.
    pub fn mark_retransmitted(&mut self, counter: u64, now_ms: u64) {
        if let Some(e) = self.map.get_mut(&counter) {
            e.last_retx_ms = Some(now_ms);
            if let Some(left) = &mut e.default_retries {
                *left = left.saturating_sub(1);
            }
        }
    }

    fn evict_timely(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        let mut recycled = None;
        let ttl = self.ttl_ms.min(timely_ttl_ms());
        while let Some(&counter) = self.timely.front() {
            if self
                .map
                .get(&counter)
                .is_some_and(|e| now_ms.saturating_sub(e.inserted_ms) <= ttl)
            {
                break;
            }
            self.timely.pop_front();
            recycled = self.remove(counter).or(recycled);
        }
        recycled
    }

    /// Reclaim expired Default retry memory even if no more packets arrive.
    pub fn sweep_sliding_default(&mut self, now_ms: u64) {
        if self.timely.capacity() == 0 {
            return;
        }
        self.evict_timely(now_ms);
        if self.timely.is_empty() {
            self.timely = VecDeque::new();
            self.map.shrink_to_fit();
        }
    }

    /// Discard timely retries when their epoch is retired. Ordinary ARQ
    /// entries still belong to that epoch and can answer feedback as before.
    pub fn clear_sliding_default(&mut self) {
        while let Some(counter) = self.timely.pop_front() {
            self.remove(counter);
        }
        self.sweep_sliding_default(0);
    }

    /// Expire each FIFO independently so a fresh ordinary object cannot
    /// hold expired Default sources in the buffer.
    fn evict_expired(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        let mut recycled = self.evict_timely(now_ms);
        while let Some(&counter) = self.order.front() {
            if self
                .map
                .get(&counter)
                .is_some_and(|e| now_ms.saturating_sub(e.inserted_ms) <= self.ttl_ms)
            {
                break;
            }
            self.order.pop_front();
            recycled = self.remove(counter).or(recycled);
        }
        recycled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FlowClass;

    #[test]
    fn retx_put_get_roundtrip() {
        let mut b = RetxBuffer::new(1024, 2000);
        b.put(7, vec![1, 2, 3], FlowClass::Bulk, 99, 0);
        let (ct, class, oid) = b.get(7, 100).expect("present");
        assert_eq!(ct, &[1, 2, 3]);
        assert_eq!(class, FlowClass::Bulk);
        assert_eq!(oid, 99);
        assert!(!b.has_plaintext());
    }

    #[test]
    fn retx_tracks_plaintext_per_entry_and_zeroizes_on_evict() {
        let mut b = RetxBuffer::new(2, 2000);
        assert!(!b.has_plaintext());
        b.put_plaintext(1, vec![0xaa, 0xbb], FlowClass::Default, 10, 0);
        b.put(2, vec![0xcc, 0xdd], FlowClass::Default, 11, 0);
        assert!(b.has_plaintext());
        assert_eq!(
            b.get_with_kind(1, 0),
            Some((&[0xaa, 0xbb][..], FlowClass::Default, 10, true))
        );
        assert_eq!(
            b.get_with_kind(2, 0),
            Some((&[0xcc, 0xdd][..], FlowClass::Default, 11, false))
        );
        // Evicting counter 1 returns a zeroized+cleared buffer (retaining capacity) and clears has_plaintext.
        let recycled = b
            .put(3, vec![0xee], FlowClass::Default, 12, 0)
            .expect("evicted");
        assert!(recycled.is_empty());
        assert!(recycled.capacity() >= 2);
        assert!(!b.has_plaintext());
    }

    #[test]
    fn retx_evicts_past_ttl() {
        let mut b = RetxBuffer::new(1024, 2000);
        b.put(7, vec![1], FlowClass::Bulk, 0, 0);
        assert!(b.get(7, 3000).is_none(), "expired past ttl");
    }

    #[test]
    fn retransmit_spacing_is_tracked_per_counter() {
        let mut b = RetxBuffer::new(16, 2000);
        b.put(7, vec![1], FlowClass::Bulk, 1, 0);
        assert!(!b.recently_retransmitted(7, 100, 50));
        assert!(!b.was_retransmitted(7));
        b.mark_retransmitted(7, 100);
        assert!(b.was_retransmitted(7));
        assert!(b.recently_retransmitted(7, 149, 50));
        assert!(!b.recently_retransmitted(7, 150, 50));
        b.mark_retransmitted(8, 150); // unknown counter: no effect
        assert!(!b.recently_retransmitted(8, 150, 50));
        b.put(7, vec![2], FlowClass::Bulk, 2, 160);
        assert!(!b.recently_retransmitted(7, 160, 50), "new object");
    }

    #[test]
    fn retx_is_bounded_under_churn() {
        let mut b = RetxBuffer::new(16, 1_000_000);
        for c in 0..10_000u64 {
            b.put(c, vec![0u8; 4], FlowClass::Bulk, 0, c);
        }
        assert!(b.len() <= 16);
    }

    /// `len()`/`is_empty()` must reflect the exact state, not a constant.
    /// Kills the `replace RetxBuffer::len -> usize with 1` (line 44) and
    /// `replace RetxBuffer::is_empty -> bool with true/false` (line 49)
    /// mutants: an empty buffer and a 3-entry buffer are both distinguishable
    /// from "always 1"/"always true"/"always false".
    #[test]
    fn len_and_is_empty_reflect_exact_state() {
        let mut b = RetxBuffer::new(1024, 1_000_000);
        assert_eq!(b.len(), 0);
        assert!(b.is_empty());
        b.put(1, vec![1], FlowClass::Bulk, 0, 0);
        b.put(2, vec![2], FlowClass::Bulk, 0, 0);
        b.put(3, vec![3], FlowClass::Bulk, 0, 0);
        assert_eq!(
            b.len(),
            3,
            "len must reflect the exact number of distinct entries"
        );
        assert!(!b.is_empty(), "non-empty buffer must not report is_empty");
    }

    /// At exact capacity, each additional distinct `put` must evict exactly
    /// one entry, keeping `len()` pinned at `max`. Kills the `replace >= with
    /// < in RetxBuffer::put` mutant (line 79): that mutant evicts on every
    /// put except when truly at capacity, collapsing `len()` to 1.
    #[test]
    fn put_eviction_keeps_len_pinned_at_capacity() {
        let mut b = RetxBuffer::new(2, 1_000_000);
        for c in 0..5u64 {
            b.put(c, vec![0u8], FlowClass::Bulk, 0, c);
        }
        assert_eq!(
            b.len(),
            2,
            "buffer must settle at exactly `max` entries after repeated puts past capacity"
        );
    }

    /// `get` at exactly `age == ttl_ms` must still succeed (only `age >
    /// ttl_ms` expires). Kills the `replace > with >= in RetxBuffer::get`
    /// mutant (line 104).
    #[test]
    fn get_accepts_exact_ttl_boundary_age() {
        let mut b = RetxBuffer::new(1024, 100); // ttl_ms = 100
        b.put(1, vec![9], FlowClass::Bulk, 0, 0);
        assert!(
            b.get(1, 100).is_some(),
            "age exactly == ttl_ms must still be considered valid, not expired"
        );
        assert!(b.get(1, 101).is_none(), "age > ttl_ms must be expired");
    }

    /// A stale entry (age exactly == ttl_ms) must NOT be evicted (only age >
    /// ttl_ms expires). Kills the `replace > with ==/>= in
    /// RetxBuffer::evict_expired` mutants (line 116): both wrongly treat the
    /// exact boundary as expired.
    #[test]
    fn evict_expired_boundary_not_evicted_at_exact_ttl() {
        let mut b = RetxBuffer::new(1024, 100); // ttl_ms = 100
        b.put(1, vec![1], FlowClass::Bulk, 0, 0);
        // triggers evict_expired(100) for entry 1, whose age is exactly 100
        b.put(2, vec![2], FlowClass::Bulk, 0, 100);
        assert_eq!(
            b.len(),
            2,
            "age exactly == ttl_ms must NOT be evicted (only age > ttl_ms expires)"
        );
    }

    /// A far-stale entry must actually be evicted. Kills the `replace
    /// RetxBuffer::evict_expired with ()` mutant (line 112 — a no-op body
    /// would never evict anything) and the `replace > with < in
    /// RetxBuffer::evict_expired` mutant (line 116 — that mutant treats
    /// "clearly expired" as "not expired").
    #[test]
    fn evict_expired_actually_removes_far_stale_entries() {
        let mut b = RetxBuffer::new(1024, 100); // ttl_ms = 100
        b.put(1, vec![1], FlowClass::Bulk, 0, 0);
        b.put(2, vec![2], FlowClass::Bulk, 0, 100_000); // way past ttl
        assert_eq!(
            b.len(),
            1,
            "far-stale entry must be evicted by TTL, leaving only the fresh one"
        );
    }

    #[test]
    fn retx_duplicate_put_no_phantom_entry() {
        let mut b = RetxBuffer::new(10, 2_000_000);
        // Put the same counter twice with different ciphertext/class/object_id.
        b.put(42, vec![1], FlowClass::Bulk, 11, 0);
        assert_eq!(b.len(), 1, "first put: len == 1");
        let (ct, cls, oid) = b.get(42, 100).expect("present");
        assert_eq!(ct, &[1]);
        assert_eq!(cls, FlowClass::Bulk);
        assert_eq!(oid, 11);

        b.put(42, vec![2, 2, 2], FlowClass::Default, 22, 100);
        assert_eq!(b.len(), 1, "duplicate put: len still == 1 (no phantom)");
        let (ct, cls, oid) = b.get(42, 200).expect("present");
        assert_eq!(ct, &[2, 2, 2], "ciphertext updated");
        assert_eq!(cls, FlowClass::Default, "class updated");
        assert_eq!(oid, 22, "object_id updated");

        // Fill the buffer with duplicates of one counter; len should stay 1.
        for _ in 0..100 {
            b.put(42, vec![99], FlowClass::Realtime, 33, 200);
        }
        assert_eq!(b.len(), 1, "after 100 duplicate puts: len == 1");
    }

    #[test]
    fn only_live_arq_records_reserve_retry_credit() {
        let mut b = RetxBuffer::new(3, 100);
        b.put(1, vec![0], FlowClass::Realtime, 1, 0);
        b.put_sliding_default(2, vec![0], 2, 0, false);
        assert!(!b.has_arq_history());
        b.put_plaintext(2, vec![0], FlowClass::Bulk, 2, 1);
        assert!(b.has_arq_history());
        b.put(2, vec![0], FlowClass::Ack, 2, 2);
        assert!(!b.has_arq_history());
        b.put(3, vec![0], FlowClass::Bulk, 3, 3);
        b.put(4, vec![0], FlowClass::Bulk, 4, 4);
        assert_eq!(b.arq_count, 2);
        b.put_sliding_default(3, vec![0], 3, 5, true);
        assert_eq!(b.arq_count, 2);
        b.put(5, vec![0], FlowClass::Default, 5, 104);
        assert_eq!(b.arq_count, 1);
        b.put(6, vec![0], FlowClass::Realtime, 6, 105);
        assert!(!b.has_arq_history());
    }

    #[test]
    fn duplicate_put_updates_plaintext_count_accurately() {
        let mut b = RetxBuffer::new(10, 2_000_000);
        // Overwriting a ciphertext entry with a plaintext entry must increment plaintext_count
        // from 0 to 1 (kills += -> *= and += -> -= in put_inner).
        b.put(7, vec![1, 2], FlowClass::Default, 1, 0);
        assert!(!b.has_plaintext());
        b.put_plaintext(7, vec![3, 4], FlowClass::Default, 1, 10);
        assert!(b.has_plaintext());
        // Overwriting a plaintext entry with another plaintext entry keeps plaintext_count == 1.
        b.put_plaintext(7, vec![5, 6], FlowClass::Default, 1, 20);
        assert!(b.has_plaintext());
        // Overwriting back to ciphertext drops plaintext_count to 0.
        b.put(7, vec![7, 8], FlowClass::Default, 1, 30);
        assert!(!b.has_plaintext());
    }

    /// The symbol size an object was sent at is kept with it; none recorded
    /// (or 0) reads as none.
    #[test]
    fn retx_keeps_the_symbol_size_an_object_was_sent_at() {
        let mut b = RetxBuffer::new(16, 2000);
        b.put(7, vec![1, 2, 3], FlowClass::Bulk, 99, 0);
        b.put(8, vec![4], FlowClass::Bulk, 100, 0);
        assert_eq!(b.symbol_size(7), None);
        b.set_symbol_size(7, 1120);
        b.set_symbol_size(8, 0);
        b.set_symbol_size(9, 1448);
        assert_eq!(b.symbol_size(7), Some(1120));
        assert_eq!(b.symbol_size(8), None);
        assert_eq!(b.symbol_size(9), None, "no entry");
    }

    #[test]
    fn sliding_default_uses_only_spare_history_and_never_reorders_bulk() {
        let mut b = RetxBuffer::new(4, 2_000);
        for c in 1..=2 {
            b.put(c, vec![1], FlowClass::Bulk, 1, 1);
        }
        b.put_sliding_default(3, vec![3; 40], 1, 2, true);
        b.put_sliding_default(4, vec![4], 1, 3, false);
        let reused = b.put_sliding_default(5, vec![5], 1, 4, false).unwrap();
        assert!(reused.is_empty() && reused.capacity() >= 40);
        assert!(b.get(3, 4).is_none());
        assert!(!b.has_plaintext());
        for c in 6..=7 {
            b.put(c, vec![1], FlowClass::Bulk, 1, c);
            assert!(b.get(c - 2, c).is_none());
        }
        for c in [8, 1] {
            let refused = b.put_sliding_default(c, vec![9; 40], 1, 8, true).unwrap();
            assert!(refused.is_empty() && refused.capacity() >= 40);
        }
        assert_eq!(b.order, [1, 2, 6, 7]);
        assert!(b.timely.is_empty());
        assert_eq!(b.len(), 4);
        assert!(!b.has_plaintext());
        assert_eq!(b.get(1, 8).unwrap().1, FlowClass::Bulk);
        b.put(9, vec![1], FlowClass::Bulk, 1, 9);
        assert_eq!(b.order, [2, 6, 7, 9]);
        assert!(b.get(1, 9).is_none());
    }

    #[test]
    fn sliding_default_is_bounded_and_releases_idle_payloads_and_capacity() {
        let mut b = RetxBuffer::new(32_768, 2_000);
        let count = u64::try_from(MAX_TIMELY).unwrap() + 1;
        for c in 1..=count {
            b.put_sliding_default(c, vec![1], 1, 100, true);
        }
        assert_eq!(b.len(), MAX_TIMELY);
        assert!(b.get(1, 100).is_none());
        assert!(!b.default_retry_timely(2, 99, 1));
        assert!(b.default_retry_timely(2, 100, 1));
        assert!(!b.default_retry_in_window(2, 109, 10, 25));
        assert!(b.default_retry_in_window(2, 110, 10, 25));
        assert!(b.default_retry_in_window(2, 175, 10, 25));
        assert!(!b.default_retry_in_window(2, 176, 10, 25));
        assert!(b.default_retry_timely(2, 190, 10));
        assert!(!b.default_retry_timely(2, 191, 10));
        for t in [110, 120, 130] {
            assert!(b.default_retry_timely(2, t, 1));
            b.mark_retransmitted(2, t);
        }
        assert!(!b.default_retry_timely(2, 140, 1));
        b.sweep_sliding_default(200);
        assert!(b.get(2, 200).is_some());
        assert!(b.get(2, 201).is_none());
        b.sweep_sliding_default(201);
        assert!(b.is_empty() && !b.has_plaintext());
        assert_eq!(b.timely.capacity(), 0);
        assert_eq!(b.map.capacity(), 0);
    }

    #[test]
    fn sliding_default_limit_still_admits_ordinary_sends_without_eviction() {
        let mut b = RetxBuffer::new(MAX_TIMELY + 1, 2_000);
        let count = u64::try_from(MAX_TIMELY).unwrap();
        for c in 1..=count {
            b.put_sliding_default(c, vec![1, 2], 1, 100, false);
        }
        assert!(b.put(count + 1, vec![9], FlowClass::Bulk, 2, 100).is_none());
        assert_eq!(b.len(), MAX_TIMELY + 1);
        assert_eq!(b.evict_timely(201), Some(vec![1, 2]));
        assert_eq!(b.len(), 1);
        assert_eq!(b.get(count + 1, 201).unwrap().0, [9]);
    }

    #[test]
    fn sliding_default_duplicate_replacement_and_rollback_preserve_ordinary_history() {
        let mut b = RetxBuffer::new(3, 20);
        b.put_sliding_default(4, vec![2], 1, 9, true);
        assert!(b
            .put_sliding_default(4, vec![3], 2, 10, false)
            .unwrap()
            .is_empty());
        assert_eq!(b.timely, [4]);
        assert_eq!(
            b.put_plaintext(4, vec![4], FlowClass::Bulk, 3, 11),
            Some(vec![3])
        );
        assert!(b.timely.is_empty() && b.has_plaintext());
        assert!(!b.default_retry_timely(4, 12, 1));
        b.put_sliding_default(5, vec![7], 4, 12, true);
        assert!(b.default_retry_timely(5, 32, 1));
        assert!(!b.default_retry_timely(5, 33, 1));
        b.clear_sliding_default();
        assert_eq!(b.timely.capacity(), 0);
        assert_eq!(b.len(), 1);
        assert_eq!(b.get(4, 16).unwrap().1, FlowClass::Bulk);
        assert_eq!(b.plaintext_count, 1);
    }
}
