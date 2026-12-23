//! RLNC-v1 in the data plane (#570): the recent one-symbol objects each end
//! keeps, so a sender can code a repair over them and a receiver can take the
//! ones it holds out of a repair.
//!
//! Both ends keep a [`SourceRing`] only while RLNC is in use with the peer
//! and repairs are flowing (see [`SourceRing::mark_active`]): on a clean link
//! the controller sends no copies, so no repairs, and neither end copies a
//! packet it will never code.
//!
//! An entry holds the object's ciphertext, or, where the data plane only has
//! the plaintext (the pipeline's ordered thread on either side), the
//! plaintext to be sealed again under the same key and counter when a repair
//! needs it: AEAD is deterministic, so the reseal is the ciphertext that went
//! on the wire. The first reseal replaces the plaintext.

use std::collections::{HashMap, VecDeque};

use zeroize::Zeroize;

/// Objects kept, at most. A copy waits up to `copy_line::MAX_DEPTH` (128)
/// objects behind its packet, and its repair covers up to
/// `rlnc_window::MAX_WINDOW` from there.
pub(crate) const RING_CAP: usize = 192;

/// How long a ring keeps taking objects after the last sign that repairs
/// flow: a copy owed (sender) or a repair or a loss report (receiver).
pub(crate) const ACTIVE_MS: u64 = 3_000;

/// Spare buffers kept for reuse.
const POOL_CAP: usize = 32;

/// One kept object.
#[derive(Debug)]
pub(crate) struct Entry {
    /// The key phase of its counter.
    pub phase: bool,
    /// Its flow class index (`wire_glue::class_to_flags`).
    pub class: u8,
    /// Its ciphertext, or its plaintext when `!sealed`.
    pub bytes: Vec<u8>,
    /// Whether `bytes` is the ciphertext.
    pub sealed: bool,
    /// The key step it was received under, for a receiver's reseal.
    pub step: u64,
}

impl Entry {
    /// Its ciphertext length.
    pub fn ct_len(&self) -> usize {
        if self.sealed {
            self.bytes.len()
        } else {
            self.bytes.len() + 16
        }
    }
}

/// Recent one-symbol objects by plain counter, oldest dropped first.
#[derive(Debug, Default)]
pub(crate) struct SourceRing {
    map: HashMap<u64, Entry>,
    order: VecDeque<u64>,
    pool: Vec<Vec<u8>>,
    active_until_ms: u64,
}

impl SourceRing {
    /// Repairs flow: take objects for the next [`ACTIVE_MS`].
    pub fn mark_active(&mut self, now_ms: u64) {
        self.active_until_ms = now_ms.saturating_add(ACTIVE_MS);
    }

    /// Whether objects are being kept.
    pub fn is_active(&self, now_ms: u64) -> bool {
        now_ms < self.active_until_ms
    }

    /// Keep an object, dropping the oldest past [`RING_CAP`].
    pub fn keep(
        &mut self,
        counter: u64,
        phase: bool,
        class: u8,
        bytes: &[u8],
        sealed: bool,
        step: u64,
    ) {
        if self.map.contains_key(&counter) {
            return;
        }
        while self.order.len() >= RING_CAP {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(e) = self.map.remove(&old) {
                self.recycle(e.bytes, e.sealed);
            }
        }
        let mut buf = self.pool.pop().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(bytes);
        self.map.insert(
            counter,
            Entry {
                phase,
                class,
                bytes: buf,
                sealed,
                step,
            },
        );
        self.order.push_back(counter);
    }

    /// The object kept for `counter`.
    pub fn get(&self, counter: u64) -> Option<&Entry> {
        self.map.get(&counter)
    }

    /// The object kept for `counter`, to reseal it.
    pub fn get_mut(&mut self, counter: u64) -> Option<&mut Entry> {
        self.map.get_mut(&counter)
    }

    /// Forget `counter`'s object (a reseal that cannot be done).
    pub fn forget(&mut self, counter: u64) {
        if let Some(e) = self.map.remove(&counter) {
            self.recycle(e.bytes, e.sealed);
        }
    }

    /// Objects kept.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Once inactive, let everything go, plaintext wiped.
    pub fn sweep(&mut self, now_ms: u64) {
        if self.is_active(now_ms) || self.map.is_empty() {
            return;
        }
        self.order.clear();
        let entries: Vec<Entry> = self.map.drain().map(|(_, e)| e).collect();
        for e in entries {
            self.recycle(e.bytes, e.sealed);
        }
        self.pool.truncate(POOL_CAP / 4);
    }

    fn recycle(&mut self, mut buf: Vec<u8>, sealed: bool) {
        if !sealed {
            buf.zeroize();
        }
        if self.pool.len() < POOL_CAP {
            buf.clear();
            self.pool.push(buf);
        }
    }
}

impl Drop for SourceRing {
    fn drop(&mut self) {
        for e in self.map.values_mut() {
            if !e.sealed {
                e.bytes.zeroize();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_at_most_ring_cap_and_drops_the_oldest() {
        let mut r = SourceRing::default();
        for c in 0..(RING_CAP as u64 + 10) {
            r.keep(c, false, 1, &[c as u8; 8], true, 0);
        }
        assert_eq!(r.len(), RING_CAP);
        assert!(r.get(9).is_none());
        assert_eq!(r.get(10).unwrap().bytes, vec![10u8; 8]);
        // A second keep of the same counter changes nothing.
        r.keep(10, true, 2, &[0; 3], true, 0);
        assert_eq!(r.get(10).unwrap().bytes, vec![10u8; 8]);
    }

    #[test]
    fn an_inactive_ring_lets_go() {
        let mut r = SourceRing::default();
        r.mark_active(100);
        assert!(r.is_active(100 + ACTIVE_MS - 1));
        r.keep(1, false, 1, &[1; 4], false, 0);
        assert_eq!(r.get(1).unwrap().ct_len(), 20);
        r.sweep(100 + ACTIVE_MS - 1);
        assert_eq!(r.len(), 1);
        r.sweep(100 + ACTIVE_MS);
        assert_eq!(r.len(), 0);
    }
}
