//! Hash maps keyed by `u64` values the tunnel picks itself: packet counters and
//! connection tags.
//!
//! The standard library's SipHash defends maps whose keys an attacker chooses.
//! No one outside picks these keys (counters only grow, tags come from the
//! handshake), and hashing them with SipHash cost about a tenth of a busy
//! sender's time. One multiplication spreads sequential counters over buckets
//! and over the high bits the table uses to tell entries apart.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// 2^64 divided by the golden ratio, odd: multiplying by it is a bijection
/// that spreads nearby keys apart.
const SPREAD: u64 = 0x9E37_79B9_7F4A_7C15;

/// Hasher for a single `u64` key.
#[derive(Default, Clone, Copy, Debug)]
pub struct CounterHasher(u64);

impl Hasher for CounterHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write_u64(&mut self, key: u64) {
        self.0 = (self.0 ^ key).wrapping_mul(SPREAD);
    }

    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }
}

/// `HashMap` keyed by a tunnel-chosen `u64`.
pub type CounterMap<V> = HashMap<u64, V, BuildHasherDefault<CounterHasher>>;

/// An empty [`CounterMap`] with room for `capacity` entries.
pub fn counter_map_with_capacity<V>(capacity: usize) -> CounterMap<V> {
    HashMap::with_capacity_and_hasher(capacity, BuildHasherDefault::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::hash::BuildHasher;

    fn hash(key: u64) -> u64 {
        BuildHasherDefault::<CounterHasher>::default().hash_one(key)
    }

    #[test]
    fn sequential_counters_differ_in_low_and_high_bits() {
        let low: HashSet<u64> = (0..4096u64).map(|k| hash(k) & 0xfff).collect();
        let high: HashSet<u64> = (0..4096u64).map(|k| hash(k) >> 57).collect();
        assert!(low.len() > 2500, "bucket bits: {}", low.len());
        assert_eq!(high.len(), 128, "every tag value is used");
    }

    #[test]
    fn distinct_keys_hash_apart_and_the_map_works() {
        assert_ne!(hash(1), hash(2));
        assert_ne!(hash(0), hash(u64::MAX));
        let mut m: CounterMap<u64> = counter_map_with_capacity(8);
        for k in 0..1000u64 {
            m.insert(k * 3, k);
        }
        assert!((0..1000u64).all(|k| m.get(&(k * 3)) == Some(&k)));
        assert_eq!(m.get(&1), None);
    }

    #[test]
    fn byte_writes_fold_every_word() {
        let mut a = CounterHasher::default();
        a.write(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut b = CounterHasher::default();
        b.write(&[1, 2, 3, 4, 5, 6, 7, 8, 10]);
        assert_ne!(a.finish(), b.finish());
        let mut c = CounterHasher::default();
        c.write(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_ne!(a.finish(), c.finish());
    }

    /// A second word is mixed with the state, not merged into it: one that
    /// equals the state must not hash like a zero.
    #[test]
    fn a_second_word_changes_the_state() {
        let mut first = CounterHasher::default();
        first.write_u64(7);
        let state = first.finish();
        let mut zero = first;
        zero.write_u64(0);
        let mut same = first;
        same.write_u64(state);
        assert_ne!(zero.finish(), same.finish());
    }

    #[test]
    fn capacity_is_reserved() {
        assert!(counter_map_with_capacity::<u8>(1000).capacity() >= 1000);
    }
}
