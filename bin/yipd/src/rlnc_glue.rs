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

use std::collections::VecDeque;

use yip_transport::counter_map::CounterMap;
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

/// AEAD tag bytes a seal adds.
pub(crate) const TAG_LEN: usize = 16;

/// Phase bit of a wire counter.
const PHASE_BIT: u64 = 1 << 63;

/// The ciphertext length of an object held as `len` bytes: those bytes, or
/// their seal when they are plaintext (`!sealed`).
pub(crate) fn ct_len(len: usize, sealed: bool) -> usize {
    if sealed {
        len
    } else {
        len + TAG_LEN
    }
}

/// Whether an object of `ct_len` ciphertext bytes can be coded at a
/// `symbol_size`: it fits one symbol and [`MAX_CODED_LEN`].
///
/// [`MAX_CODED_LEN`]: yip_transport::rlnc_window::MAX_CODED_LEN
pub(crate) fn fits_one_symbol(ct_len: usize, symbol_size: u16) -> bool {
    ct_len <= usize::from(symbol_size).min(yip_transport::rlnc_window::MAX_CODED_LEN)
}

/// Whether a window of `members` is worth an RLNC repair: one member is a
/// copy, which stays an RS-v1 copy.
pub(crate) fn worth_coding(members: usize) -> bool {
    members >= 2
}

/// The seed after `seed`, within its 12 bits.
pub(crate) fn next_seed(seed: u16) -> u16 {
    seed.wrapping_add(1) & yip_transport::rlnc_window::SEED_MASK
}

/// `counter` with its key `phase` in the top bit: the wire counter, and the
/// AEAD nonce.
pub(crate) fn with_phase(counter: u64, phase: bool) -> u64 {
    if phase {
        counter | PHASE_BIT
    } else {
        counter
    }
}

/// Whether a received symbol is an object's own one symbol, its ciphertext:
/// symbol index 0 and as long as the object. A copy is coded.
pub(crate) fn is_source_symbol(payload_id: [u8; 4], data_len: usize, object_size: u32) -> bool {
    payload_id[1..3] == [0, 0] && usize::try_from(object_size).is_ok_and(|s| s == data_len)
}

/// Whether a repair whose newest member is `newest` is recent enough to
/// wake the receive ring: within [`RING_CAP`] objects (of `stride` counters)
/// of `latest`, the newest counter received. A repair captured and replayed
/// later is not.
#[expect(clippy::expect_used, reason = "the ring capacity is a small constant")]
pub(crate) fn repair_is_recent(newest: u64, latest: u64, stride: u64) -> bool {
    newest.saturating_add(u64::try_from(RING_CAP).expect("ring capacity fits u64") * stride)
        >= latest
}

/// Whether `phase` is the phase of receive key `step`: plaintext opened
/// under it can be sealed again with the current key.
pub(crate) fn is_current_phase(phase: bool, step: u64) -> bool {
    phase == (step & 1 == 1)
}

/// Whether an RS repair symbol of `data_len` bytes for an object of
/// `object_size` bytes is a copy of a one-symbol object: only then is the
/// symbol as long as the object.
pub(crate) fn keep_rs_copy(
    negotiated: bool,
    repair: bool,
    data_len: usize,
    object_size: u32,
) -> bool {
    negotiated && repair && usize::try_from(object_size).is_ok_and(|s| s > 0 && data_len >= s)
}

/// Whether a copy of a packet the peer reports lost answers the report:
/// one is `pending` on the copy line and goes out as a plain copy, being a
/// `retransmit` copy or one of a packet that cannot be coded (`may_code`:
/// RLNC in use and the packet kept and owed a copy of its own). An RLNC
/// repair would not promise the packet.
pub(crate) fn pending_copy_answers_nack(pending: bool, retransmit: bool, may_code: bool) -> bool {
    pending && (retransmit || !may_code)
}

/// A copy of `bytes` with room for the AEAD tag already reserved, so
/// sealing it in place never reallocates (which would free a buffer still
/// holding plaintext).
pub(crate) fn copy_with_tag_room(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + TAG_LEN);
    v.extend_from_slice(bytes);
    v
}

/// Make room in `buf` for the AEAD tag: if it must grow, move its bytes to
/// a new buffer and wipe the old one, so no freed memory keeps them.
pub(crate) fn reserve_tag_zeroizing(buf: &mut Vec<u8>) {
    if buf.capacity() < buf.len() + TAG_LEN {
        let grown = copy_with_tag_room(buf);
        buf.zeroize();
        *buf = grown;
    }
}

/// Whether a loss report with `missing` entries wakes the receive ring: the
/// peer will send repairs for those losses, if RLNC is `negotiated`.
pub(crate) fn report_wakes_ring(missing: usize, negotiated: bool) -> bool {
    missing > 0 && negotiated
}

/// Whether repairs to a peer may go out as RLNC: both sides said so, the
/// sender's `stride` fits a repair header, and the peer hands each repair to
/// the shard holding its members: it has one shard (by its `caps_shards` and
/// the `peer_shards` it counts with), or it steers by counter (`steered`,
/// asked only when it has several).
pub(crate) fn send_allowed(
    offered: bool,
    peer_rlnc: bool,
    stride: u64,
    caps_shards: Option<u8>,
    peer_shards: Option<u8>,
    steered: impl FnOnce() -> bool,
) -> bool {
    if !offered || !peer_rlnc || stride > yip_transport::rlnc_window::MAX_STRIDE {
        return false;
    }
    let one_shard = caps_shards.is_none_or(|c| c <= 1) && peer_shards.is_none_or(|c| c <= 1);
    one_shard || steered()
}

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
    /// Original (object id, symbol size) for a scheduled Default copy.
    /// Its source may have no slot in the optional retry history.
    pub copy_layout: Option<(u16, u16)>,
}

impl Entry {
    /// Its ciphertext length.
    pub fn ct_len(&self) -> usize {
        ct_len(self.bytes.len(), self.sealed)
    }
}

/// Recent one-symbol objects by plain counter, oldest dropped first.
#[derive(Debug, Default)]
pub(crate) struct SourceRing {
    // Only sent or authenticated source counters enter the ring. A repair
    // can probe the same window several times, always by the full counter.
    map: CounterMap<Entry>,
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

    /// Keep an object, dropping the oldest past [`RING_CAP`]: the new
    /// entry, or `None` if one was already kept for `counter`.
    pub fn keep(
        &mut self,
        counter: u64,
        phase: bool,
        class: u8,
        bytes: &[u8],
        sealed: bool,
        step: u64,
    ) -> Option<&mut Entry> {
        if self.map.contains_key(&counter) {
            return None;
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
        self.order.push_back(counter);
        Some(self.map.entry(counter).or_insert(Entry {
            phase,
            class,
            bytes: buf,
            sealed,
            step,
            copy_layout: None,
        }))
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
            // A later keep of the same counter gets a fresh position.
            self.order.retain(|&c| c != counter);
            self.recycle(e.bytes, e.sealed);
        }
    }

    /// Objects kept.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Spare buffers held for reuse.
    #[cfg(test)]
    fn pool_len(&self) -> usize {
        self.pool.len()
    }

    /// Once inactive, let everything go, plaintext wiped.
    pub fn sweep(&mut self, now_ms: u64) {
        // After forgetting the last counter the empty ring can still own
        // pooled buffers. Only a ring that has never allocated can skip this.
        if self.is_active(now_ms) || self.order.capacity() == 0 {
            return;
        }
        // Drop wipes any remaining plaintext. Returning both the hash table
        // and pooled buffers keeps idle peers from retaining a full window.
        *self = Self::default();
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
        for c in 0..(u64::try_from(RING_CAP).expect("ring capacity fits u64") + 10) {
            r.keep(c, false, 1, &[u8::try_from(c).unwrap(); 8], true, 0);
        }
        assert_eq!(r.len(), RING_CAP);
        assert!(r.get(9).is_none());
        assert_eq!(r.get(10).unwrap().bytes, vec![10u8; 8]);
        // A second keep of the same counter changes nothing.
        r.keep(10, true, 2, &[0; 3], true, 0);
        assert_eq!(r.get(10).unwrap().bytes, vec![10u8; 8]);
    }

    #[test]
    fn strided_sources_retain_their_full_counter_and_phase() {
        use yip_transport::rlnc_window::MAX_STRIDE;
        let mut ring = SourceRing::default();
        let first = (1_u64 << 52) + 3;
        let cap = u64::try_from(RING_CAP).unwrap();
        for offset in 0..=cap {
            let counter = first + offset * MAX_STRIDE;
            let phase = offset >= cap / 2;
            ring.keep(counter, phase, 1, &counter.to_le_bytes(), true, 0);
        }
        assert_eq!(ring.len(), RING_CAP);
        assert!(ring.get(first).is_none());
        for offset in 1..=cap {
            let counter = first + offset * MAX_STRIDE;
            let entry = ring.get(counter).unwrap();
            assert_eq!(entry.bytes, counter.to_le_bytes());
            assert_eq!(entry.phase, offset >= cap / 2);
            assert!(ring.get(counter - 1).is_none());
            assert!(ring.get(counter - (1_u64 << 52)).is_none());
        }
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

    #[test]
    fn forget_lets_one_object_go_and_pools_its_buffer() {
        let mut r = SourceRing::default();
        r.keep(1, false, 1, &[1; 8], true, 0);
        r.keep(2, false, 1, &[2; 8], true, 0);
        r.forget(1);
        assert!(r.get(1).is_none());
        assert!(r.get(2).is_some());
        assert_eq!(r.len(), 1);
        assert_eq!(r.pool_len(), 1);
    }

    #[test]
    fn forgetting_a_counter_releases_its_place_in_the_eviction_order() {
        let mut r = SourceRing::default();
        let cap = u64::try_from(RING_CAP).unwrap();
        r.keep(0, false, 1, &[1], false, 0);
        r.keep(1, false, 1, &[2], true, 0);
        r.forget(0);
        r.keep(0, true, 1, &[3], true, 1);
        for c in 2..cap {
            r.keep(c, true, 1, &[4], true, 1);
        }
        assert_eq!(r.len(), RING_CAP);
        assert_eq!(r.get(0).unwrap().bytes, [3]);
        assert!(r.get(1).is_some());
        r.keep(cap, true, 1, &[5], true, 1);
        assert!(r.get(1).is_none());
        assert_eq!(r.get(0).unwrap().bytes, [3]);
        assert_eq!(r.len(), RING_CAP);
    }

    #[test]
    fn the_pool_is_bounded_and_released_at_idle() {
        let mut r = SourceRing::default();
        for c in 0..40u64 {
            r.keep(c, false, 1, &[3; 8], c % 2 == 0, 0);
        }
        for c in 0..40u64 {
            r.forget(c);
        }
        assert_eq!(r.pool_len(), POOL_CAP);
        // Buffers come back out of the pool.
        for c in 0..20u64 {
            r.keep(c, false, 1, &[4; 8], true, 0);
        }
        assert_eq!(r.pool_len(), POOL_CAP - 20);
        r.sweep(0);
        assert_eq!(r.len(), 0);
        assert_eq!(r.pool_len(), 0);
        assert_eq!(r.map.capacity(), 0);
        assert_eq!(r.order.capacity(), 0);
        r.keep(1, false, 1, &[3; 8], true, 0);
        r.forget(1);
        assert_eq!(r.pool_len(), 1);
        r.sweep(0);
        assert_eq!(r.pool_len(), 0, "last object already forgotten");
    }

    #[test]
    fn decisions_hold_at_their_edges() {
        use yip_transport::rlnc_window::{MAX_CODED_LEN, MAX_STRIDE};
        assert_eq!((ct_len(100, true), ct_len(100, false)), (100, 116));
        assert!(fits_one_symbol(1436, 1436) && !fits_one_symbol(1437, 1436));
        assert!(fits_one_symbol(MAX_CODED_LEN, 4000));
        assert!(!fits_one_symbol(MAX_CODED_LEN + 1, 4000));
        assert!(!worth_coding(1) && worth_coding(2));
        assert!(is_current_phase(false, 4) && is_current_phase(true, 5));
        let c = copy_with_tag_room(&[1, 2, 3]);
        assert_eq!(
            (c.as_slice(), c.capacity() >= 3 + TAG_LEN),
            (&[1u8, 2, 3][..], true)
        );
        let mut tight = Vec::with_capacity(3);
        tight.extend_from_slice(&[4, 5, 6]);
        reserve_tag_zeroizing(&mut tight);
        assert_eq!(tight, [4, 5, 6]);
        assert!(tight.capacity() >= 3 + TAG_LEN);
        let roomy_ptr = c.as_ptr();
        let mut roomy = c;
        reserve_tag_zeroizing(&mut roomy);
        assert_eq!(roomy.as_ptr(), roomy_ptr, "room already there: kept");
        assert_eq!(roomy, [1, 2, 3]);
        assert!(pending_copy_answers_nack(true, false, false));
        assert!(pending_copy_answers_nack(true, true, true));
        assert!(!pending_copy_answers_nack(true, false, true));
        assert!(!pending_copy_answers_nack(false, true, false));
        assert!(keep_rs_copy(true, true, 300, 300));
        assert!(keep_rs_copy(true, true, 301, 300));
        assert!(!keep_rs_copy(true, true, 299, 300));
        assert!(!keep_rs_copy(true, true, 0, 0));
        assert!(!keep_rs_copy(false, true, 300, 300));
        assert!(!keep_rs_copy(true, false, 300, 300));
        let span = u64::try_from(RING_CAP).expect("ring capacity fits u64") * 2;
        assert!(repair_is_recent(1_000, 1_000 + span, 2));
        assert!(!repair_is_recent(1_000, 1_000 + span + 1, 2));
        assert!(repair_is_recent(u64::MAX - 1, u64::MAX, 2));
        assert!(!is_current_phase(true, 4) && !is_current_phase(false, 5));
        assert_eq!((next_seed(0), next_seed(5), next_seed(0x0fff)), (1, 6, 0));
        assert_eq!(with_phase(5, false), 5);
        assert_eq!(with_phase(5, true), 5 | (1 << 63));
        assert!(is_source_symbol([1, 0, 0, 0], 300, 300));
        assert!(!is_source_symbol([1, 0, 1, 0], 300, 300), "a copy");
        assert!(!is_source_symbol([1, 0, 0, 0], 299, 300), "a piece");
        assert!(report_wakes_ring(1, true));
        assert!(!report_wakes_ring(0, true) && !report_wakes_ring(3, false));

        let ok = |stride, caps, peer, steered: bool| {
            send_allowed(true, true, stride, caps, peer, || steered)
        };
        assert!(ok(MAX_STRIDE, None, None, false));
        assert!(!ok(MAX_STRIDE + 1, None, None, true));
        assert!(ok(1, Some(1), Some(1), false));
        assert!(!ok(1, Some(2), None, false) && ok(1, Some(2), None, true));
        assert!(!ok(1, None, Some(2), false) && ok(1, None, Some(2), true));
        assert!(!send_allowed(false, true, 1, None, None, || true));
        assert!(!send_allowed(true, false, 1, None, None, || true));
    }
}
