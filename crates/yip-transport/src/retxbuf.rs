//! Bounded sender retransmit buffer.
//!
//! Holds at most `max` ciphertext objects keyed by send-counter, evicting the
//! oldest entry (by insertion order) when the cap is reached.  Entries older
//! than `ttl_ms` are considered expired and are not returned by `get`.

use crate::counter_map::CounterMap;
use crate::FlowClass;
use std::collections::VecDeque;
use zeroize::Zeroize;

struct Entry {
    ciphertext: Vec<u8>,
    class: FlowClass,
    object_id: u16,
    inserted_ms: u64,
    last_retx_ms: Option<u64>,
    is_plaintext: bool,
    /// Symbol size the object was cut at when sent; 0 if not recorded.
    symbol_size: u16,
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
    max: usize,
    ttl_ms: u64,
    plaintext_count: usize,
}

impl RetxBuffer {
    /// Create a buffer holding at most `max` entries, expiring any entry whose
    /// age exceeds `ttl_ms` milliseconds.
    pub fn new(max: usize, ttl_ms: u64) -> Self {
        Self {
            map: CounterMap::default(),
            order: VecDeque::new(),
            max: max.max(1),
            ttl_ms,
            plaintext_count: 0,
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
        self.put_inner(counter, ciphertext, class, object_id, now_ms, false)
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
        self.put_inner(counter, plaintext, class, object_id, now_ms, true)
    }

    fn put_inner(
        &mut self,
        counter: u64,
        payload: Vec<u8>,
        class: FlowClass,
        object_id: u16,
        now_ms: u64,
        is_plaintext: bool,
    ) -> Option<Vec<u8>> {
        // Defensive: if this counter already exists, update it in place without
        // pushing to the order deque again (which would create a phantom entry).
        if let Some(existing) = self.map.get_mut(&counter) {
            let mut old = std::mem::replace(&mut existing.ciphertext, payload);
            if existing.is_plaintext {
                old.zeroize();
                self.plaintext_count = self.plaintext_count.saturating_sub(1);
            }
            if is_plaintext {
                self.plaintext_count += 1;
            }
            existing.class = class;
            existing.object_id = object_id;
            existing.inserted_ms = now_ms;
            existing.last_retx_ms = None;
            existing.is_plaintext = is_plaintext;
            existing.symbol_size = 0;
            return Some(old);
        }

        // Evict any entries that have passed their TTL before checking capacity.
        let mut recycled = self.evict_expired(now_ms);

        if self.map.len() >= self.max {
            if let Some(old) = self.order.pop_front() {
                if let Some(mut entry) = self.map.remove(&old) {
                    if entry.is_plaintext {
                        entry.ciphertext.zeroize();
                        entry.is_plaintext = false;
                        self.plaintext_count = self.plaintext_count.saturating_sub(1);
                    }
                    if recycled.is_none() {
                        recycled = Some(std::mem::take(&mut entry.ciphertext));
                    }
                }
            }
        }

        if is_plaintext {
            self.plaintext_count += 1;
        }
        self.map.insert(
            counter,
            Entry {
                ciphertext: payload,
                class,
                object_id,
                inserted_ms: now_ms,
                last_retx_ms: None,
                is_plaintext,
                symbol_size: 0,
            },
        );
        self.order.push_back(counter);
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
        if now_ms.saturating_sub(entry.inserted_ms) > self.ttl_ms {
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
        }
    }

    /// Evict all entries whose age exceeds `ttl_ms`.
    fn evict_expired(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        let mut evicted = None;
        while let Some(front) = self.order.front() {
            let expired = self
                .map
                .get(front)
                .is_none_or(|e| now_ms.saturating_sub(e.inserted_ms) > self.ttl_ms);
            if expired {
                let Some(k) = self.order.pop_front() else {
                    break;
                };
                if let Some(mut entry) = self.map.remove(&k) {
                    if entry.is_plaintext {
                        entry.ciphertext.zeroize();
                        entry.is_plaintext = false;
                        self.plaintext_count = self.plaintext_count.saturating_sub(1);
                    }
                    if evicted.is_none() {
                        evicted = Some(std::mem::take(&mut entry.ciphertext));
                    }
                }
            } else {
                break;
            }
        }
        evicted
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
}
