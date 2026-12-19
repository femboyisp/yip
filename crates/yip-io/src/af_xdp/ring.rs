//! Single-producer / single-consumer rings shared with the kernel (#531).
//!
//! An AF_XDP socket has four rings, each a power-of-two array of descriptors
//! plus a producer and a consumer index that both sides read. Userspace
//! produces into the fill and TX rings and consumes from the RX and completion
//! rings; the kernel does the opposite. The indices are free-running `u32`s:
//! a slot is `index & mask`, and `producer - consumer` (wrapping) is the number
//! of filled entries.
//!
//! Ordering, as in libbpf's `xsk.h`: before reading entries, acquire-load the
//! other side's index; after writing (or finishing reading) entries,
//! release-store our own. The other side's index is cached and only re-read
//! when the cached view says the ring is full (producer) or empty (consumer).
//!
//! The rings are built over raw pointers so the same code runs over a
//! kernel mapping ([`MappedRegion`]) in production and over heap memory in the
//! unit tests, where Miri checks the pointer and atomic accesses.

use std::io;
use std::sync::atomic::{AtomicU32, Ordering};

/// Free entries in a producer ring of `size` slots, given our producer index
/// and the last consumer index we saw. Wrapping arithmetic: the indices are
/// free-running and may have wrapped past `u32::MAX`.
#[inline]
pub(crate) fn prod_free(size: u32, prod: u32, cons: u32) -> u32 {
    size.wrapping_sub(prod.wrapping_sub(cons))
}

/// Filled entries in a consumer ring, given the last producer index we saw
/// and our consumer index.
#[inline]
pub(crate) fn cons_avail(prod: u32, cons: u32) -> u32 {
    prod.wrapping_sub(cons)
}

/// The slot index `idx` lands on in a ring of `mask + 1` slots.
#[inline]
pub(crate) fn slot(idx: u32, mask: u32) -> usize {
    (idx & mask) as usize
}

/// A memory mapping of one ring, unmapped on drop.
pub(crate) struct MappedRegion {
    base: *mut libc::c_void,
    len: usize,
}

impl MappedRegion {
    /// Map `len` bytes of `fd` at page offset `pgoff` (one of the
    /// `XDP_PGOFF_*` / `XDP_UMEM_PGOFF_*` constants).
    pub(crate) fn map(fd: libc::c_int, len: usize, pgoff: libc::off_t) -> io::Result<Self> {
        // SAFETY: a fresh shared mapping chosen by the kernel (null hint);
        // nothing else in this process refers to the range. `fd` is an AF_XDP
        // socket whose ring of this size was configured with setsockopt, and
        // the result is checked against MAP_FAILED before use.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                pgoff,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { base, len })
    }

    /// Pointer `off` bytes into the mapping. `off + size_of::<T>()` must not
    /// exceed the mapping; checked by the caller ([`ring_layout_fits`]).
    pub(crate) fn at<T>(&self, off: u64) -> *mut T {
        // Offsets come from XDP_MMAP_OFFSETS and are far below usize::MAX.
        self.base
            .cast::<u8>()
            .wrapping_add(off as usize)
            .cast::<T>()
    }
}

impl Drop for MappedRegion {
    fn drop(&mut self) {
        // SAFETY: `base`/`len` are exactly what `mmap` returned in `map`, and
        // the region is unmapped once, here. The ring pointing into it is
        // dropped with it (they live in the same `XskQueue` and the ring is
        // declared first, so it is gone before this runs).
        unsafe {
            libc::munmap(self.base, self.len);
        }
    }
}

/// Whether a ring of `entries` descriptors of `desc_size` bytes, laid out at
/// the kernel-supplied offsets, fits a mapping of `map_len` bytes. The kernel
/// computes `map_len` the same way; this guards the pointer arithmetic in
/// [`MappedRegion::at`] against a mismatch.
pub(crate) fn ring_layout_fits(
    map_len: usize,
    producer: u64,
    consumer: u64,
    flags: u64,
    desc: u64,
    entries: u32,
    desc_size: usize,
) -> bool {
    let idx_ok = |off: u64| {
        usize::try_from(off)
            .ok()
            .and_then(|o| o.checked_add(4))
            .is_some_and(|end| end <= map_len)
    };
    let desc_ok = usize::try_from(desc)
        .ok()
        .and_then(|d| (entries as usize).checked_mul(desc_size)?.checked_add(d))
        .is_some_and(|end| end <= map_len);
    idx_ok(producer) && idx_ok(consumer) && idx_ok(flags) && desc_ok
}

/// The pointers that make up one ring.
struct RingPtrs<T> {
    producer: *const AtomicU32,
    consumer: *const AtomicU32,
    descs: *mut T,
    size: u32,
    mask: u32,
}

impl<T: Copy> RingPtrs<T> {
    /// # Safety
    /// `producer` and `consumer` must point to aligned `u32`s, and
    /// `descs` to `size` aligned `T`s, all valid for reads and writes for
    /// the life of the ring and accessed by this process only through it (the
    /// kernel, or a test standing in for it, is the other side). `size` must
    /// be a power of two.
    unsafe fn new(producer: *mut u32, consumer: *mut u32, descs: *mut T, size: u32) -> Self {
        debug_assert!(size.is_power_of_two());
        Self {
            producer: producer.cast::<AtomicU32>().cast_const(),
            consumer: consumer.cast::<AtomicU32>().cast_const(),
            descs,
            size,
            mask: size - 1,
        }
    }

    #[inline]
    fn producer(&self) -> &AtomicU32 {
        // SAFETY: valid, aligned and live for `self`'s lifetime (`new`'s
        // contract); `AtomicU32` has the same layout as `u32`, and the other
        // side only touches it atomically.
        unsafe { &*self.producer }
    }

    #[inline]
    fn consumer(&self) -> &AtomicU32 {
        // SAFETY: as for `producer`.
        unsafe { &*self.consumer }
    }

    /// Write `v` to slot `idx`.
    ///
    /// The caller owns the slot: it lies in the free region between our
    /// producer index and the consumer index we acquired.
    #[inline]
    fn write(&self, idx: u32, v: T) {
        let s = slot(idx, self.mask);
        // SAFETY: `s < size` (masked), so the pointer is in bounds of the
        // `size`-entry array (`new`'s contract). The slot is ours until we
        // release-store the producer index past it, so the other side is not
        // reading it.
        unsafe { self.descs.add(s).write(v) }
    }

    /// Read slot `idx`.
    ///
    /// The caller has acquired a producer index past `idx`, so the other
    /// side wrote it and will not touch it until we release the consumer
    /// index past it.
    #[inline]
    fn read(&self, idx: u32) -> T {
        let s = slot(idx, self.mask);
        // SAFETY: `s < size` (masked), in bounds per `new`'s contract; the
        // slot was published by the producer's release store, which our
        // acquire load of the producer index synchronises with.
        unsafe { self.descs.add(s).read() }
    }
}

/// A ring this process produces into (fill, TX).
pub(crate) struct ProdRing<T> {
    p: RingPtrs<T>,
    cached_prod: u32,
    cached_cons: u32,
}

impl<T: Copy> ProdRing<T> {
    /// # Safety
    /// See [`RingPtrs::new`]. Our producer index is read once here to pick up
    /// where the ring stands (zero on a fresh socket).
    pub(crate) unsafe fn new(
        producer: *mut u32,
        consumer: *mut u32,
        descs: *mut T,
        size: u32,
    ) -> Self {
        // SAFETY: forwarded contract.
        let p = unsafe { RingPtrs::new(producer, consumer, descs, size) };
        let cached_prod = p.producer().load(Ordering::Relaxed);
        let cached_cons = p.consumer().load(Ordering::Acquire);
        Self {
            p,
            cached_prod,
            cached_cons,
        }
    }

    /// Slots free right now, re-reading the consumer index if the cached view
    /// has fewer than `want`.
    pub(crate) fn free(&mut self, want: u32) -> u32 {
        let f = prod_free(self.p.size, self.cached_prod, self.cached_cons);
        if f >= want {
            return f;
        }
        self.cached_cons = self.p.consumer().load(Ordering::Acquire);
        prod_free(self.p.size, self.cached_prod, self.cached_cons)
    }

    /// Produce as many of `items` as fit, publishing them with one release
    /// store. Returns how many were produced.
    pub(crate) fn push_batch(&mut self, items: &[T]) -> usize {
        let want = u32::try_from(items.len()).unwrap_or(u32::MAX);
        let n = self.free(want).min(want);
        for (i, item) in items.iter().take(n as usize).enumerate() {
            // `i < n <= size`, so it fits u32.
            self.p.write(self.cached_prod.wrapping_add(i as u32), *item);
        }
        self.cached_prod = self.cached_prod.wrapping_add(n);
        self.p.producer().store(self.cached_prod, Ordering::Release);
        n as usize
    }

    /// Entries produced but not yet consumed by the other side.
    pub(crate) fn outstanding(&mut self) -> u32 {
        self.cached_cons = self.p.consumer().load(Ordering::Acquire);
        self.cached_prod.wrapping_sub(self.cached_cons)
    }
}

/// A ring this process consumes from (RX, completion).
pub(crate) struct ConsRing<T> {
    p: RingPtrs<T>,
    cached_prod: u32,
    cached_cons: u32,
}

impl<T: Copy> ConsRing<T> {
    /// # Safety
    /// See [`RingPtrs::new`].
    pub(crate) unsafe fn new(
        producer: *mut u32,
        consumer: *mut u32,
        descs: *mut T,
        size: u32,
    ) -> Self {
        // SAFETY: forwarded contract.
        let p = unsafe { RingPtrs::new(producer, consumer, descs, size) };
        let cached_cons = p.consumer().load(Ordering::Relaxed);
        let cached_prod = p.producer().load(Ordering::Acquire);
        Self {
            p,
            cached_prod,
            cached_cons,
        }
    }

    /// Consume up to `out.len()` entries into `out`, releasing their slots
    /// with one release store. Returns how many were consumed.
    pub(crate) fn pop_batch(&mut self, out: &mut [T]) -> usize {
        let want = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let mut avail = cons_avail(self.cached_prod, self.cached_cons);
        if avail < want {
            self.cached_prod = self.p.producer().load(Ordering::Acquire);
            avail = cons_avail(self.cached_prod, self.cached_cons);
        }
        let n = avail.min(want);
        if n == 0 {
            return 0;
        }
        for (i, o) in out.iter_mut().take(n as usize).enumerate() {
            *o = self.p.read(self.cached_cons.wrapping_add(i as u32));
        }
        self.cached_cons = self.cached_cons.wrapping_add(n);
        self.p.consumer().store(self.cached_cons, Ordering::Release);
        n as usize
    }

    /// Whether entries are waiting, re-reading the producer index.
    pub(crate) fn has_entries(&mut self) -> bool {
        if cons_avail(self.cached_prod, self.cached_cons) == 0 {
            self.cached_prod = self.p.producer().load(Ordering::Acquire);
        }
        cons_avail(self.cached_prod, self.cached_cons) != 0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Heap memory standing in for a kernel ring mapping, plus the kernel's
    /// side of the protocol. Both sides go through the same raw pointers.
    pub(crate) struct FakeRing<T> {
        idx: Box<[AtomicU32; 2]>, // producer, consumer
        _descs: Vec<T>,
        descs_ptr: *mut T,
        size: u32,
    }

    impl<T: Copy> FakeRing<T> {
        pub(crate) fn new(size: u32, start: u32, zero: T) -> Self {
            let mut descs = vec![zero; size as usize];
            let descs_ptr = descs.as_mut_ptr();
            Self {
                idx: Box::new([AtomicU32::new(start), AtomicU32::new(start)]),
                _descs: descs,
                descs_ptr,
                size,
            }
        }

        fn ptrs(&self) -> (*mut u32, *mut u32) {
            (self.idx[0].as_ptr(), self.idx[1].as_ptr())
        }

        pub(crate) fn prod_ring(&self) -> ProdRing<T> {
            let (p, c) = self.ptrs();
            // SAFETY: the pointers are into `self`, which the tests keep alive
            // longer than the ring; `size` is a power of two.
            unsafe { ProdRing::new(p, c, self.descs_ptr, self.size) }
        }

        pub(crate) fn cons_ring(&self) -> ConsRing<T> {
            let (p, c) = self.ptrs();
            // SAFETY: as in `prod_ring`.
            unsafe { ConsRing::new(p, c, self.descs_ptr, self.size) }
        }

        /// Kernel side of a ring userspace produces into: take up to `max`.
        pub(crate) fn kernel_consume(&self, max: u32) -> Vec<T> {
            let prod = self.idx[0].load(Ordering::Acquire);
            let cons = self.idx[1].load(Ordering::Relaxed);
            let n = cons_avail(prod, cons).min(max);
            let out = (0..n)
                .map(|i| {
                    let s = slot(cons.wrapping_add(i), self.size - 1);
                    // SAFETY: masked slot index, in bounds of `descs`.
                    unsafe { self.descs_ptr.add(s).read() }
                })
                .collect();
            self.idx[1].store(cons.wrapping_add(n), Ordering::Release);
            out
        }

        /// Kernel side of a ring userspace consumes from: add `items`.
        pub(crate) fn kernel_produce(&self, items: &[T]) -> usize {
            let prod = self.idx[0].load(Ordering::Relaxed);
            let cons = self.idx[1].load(Ordering::Acquire);
            let n = prod_free(self.size, prod, cons).min(items.len() as u32);
            for (i, it) in items.iter().take(n as usize).enumerate() {
                let s = slot(prod.wrapping_add(i as u32), self.size - 1);
                // SAFETY: masked slot index, in bounds of `descs`.
                unsafe { self.descs_ptr.add(s).write(*it) }
            }
            self.idx[0].store(prod.wrapping_add(n), Ordering::Release);
            n as usize
        }
    }

    pub(crate) const ZERO_DESC: libc::xdp_desc = libc::xdp_desc {
        addr: 0,
        len: 0,
        options: 0,
    };

    #[test]
    fn index_math_wraps() {
        assert_eq!(prod_free(8, 0, 0), 8);
        assert_eq!(prod_free(8, 8, 0), 0);
        assert_eq!(prod_free(8, 5, 2), 5);
        // Producer wrapped past u32::MAX, consumer not yet.
        assert_eq!(prod_free(8, 2, u32::MAX - 1), 4);
        assert_eq!(cons_avail(2, u32::MAX - 1), 4);
        assert_eq!(cons_avail(7, 7), 0);
        assert_eq!(slot(u32::MAX, 7), 7);
        assert_eq!(slot(8, 7), 0);
    }

    #[test]
    fn producer_fills_then_waits_for_the_consumer() {
        let fake = FakeRing::<u64>::new(4, 0, 0);
        let mut ring = fake.prod_ring();
        assert_eq!(ring.push_batch(&[1, 2, 3]), 3);
        // One slot left: only one of two goes in.
        assert_eq!(ring.push_batch(&[4, 5]), 1);
        assert_eq!(ring.push_batch(&[6]), 0);
        assert_eq!(ring.outstanding(), 4);
        assert_eq!(fake.kernel_consume(2), vec![1, 2]);
        assert_eq!(ring.push_batch(&[6, 7, 8]), 2);
        assert_eq!(fake.kernel_consume(10), vec![3, 4, 6, 7]);
        assert_eq!(ring.outstanding(), 0);
    }

    #[test]
    fn consumer_sees_only_published_entries() {
        let fake = FakeRing::<u64>::new(8, 0, 0);
        let mut ring = fake.cons_ring();
        let mut out = [0u64; 8];
        assert!(!ring.has_entries());
        assert_eq!(ring.pop_batch(&mut out), 0);
        fake.kernel_produce(&[10, 11, 12]);
        assert!(ring.has_entries());
        assert_eq!(ring.pop_batch(&mut out[..2]), 2);
        assert_eq!(&out[..2], &[10, 11]);
        assert_eq!(ring.pop_batch(&mut out), 1);
        assert_eq!(out[0], 12);
        // Our consumer index was released: the kernel can refill all 8.
        assert_eq!(fake.kernel_produce(&[1; 8]), 8);
        assert_eq!(fake.kernel_produce(&[1]), 0);
    }

    #[test]
    fn rings_work_across_index_wraparound() {
        // Start both indices just below u32::MAX, as after ~4 billion packets.
        let start = u32::MAX - 2;
        let fill = FakeRing::<u64>::new(4, start, 0);
        let mut prod = fill.prod_ring();
        let rx = FakeRing::<libc::xdp_desc>::new(4, start, ZERO_DESC);
        let mut cons = rx.cons_ring();
        let mut got = Vec::new();
        for round in 0..10u64 {
            assert_eq!(prod.push_batch(&[round, round + 100]), 2);
            let taken = fill.kernel_consume(4);
            assert_eq!(taken, vec![round, round + 100]);
            let descs: Vec<libc::xdp_desc> = taken
                .iter()
                .map(|&a| libc::xdp_desc {
                    addr: a,
                    len: 60,
                    options: 0,
                })
                .collect();
            assert_eq!(rx.kernel_produce(&descs), 2);
            let mut out = [ZERO_DESC; 4];
            let n = cons.pop_batch(&mut out);
            got.extend(out[..n].iter().map(|d| d.addr));
        }
        let want: Vec<u64> = (0..10u64).flat_map(|r| [r, r + 100]).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn concurrent_producer_and_consumer_hand_over_every_entry() {
        // A real thread stands in for the kernel, so Miri's data-race
        // detector checks the acquire/release pairing.
        let fake = std::sync::Arc::new(FakeRing::<u64>::new(16, 0, 0));
        let total: u64 = if cfg!(miri) { 200 } else { 100_000 };
        let consumer = {
            let fake = std::sync::Arc::clone(&fake);
            std::thread::spawn(move || {
                let mut seen = 0u64;
                while seen < total {
                    for v in fake.kernel_consume(8) {
                        assert_eq!(v, seen);
                        seen += 1;
                    }
                    std::thread::yield_now();
                }
            })
        };
        let mut ring = fake.prod_ring();
        let mut next = 0u64;
        while next < total {
            let batch: Vec<u64> = (next..(next + 5).min(total)).collect();
            next += ring.push_batch(&batch) as u64;
            std::thread::yield_now();
        }
        consumer.join().unwrap();
    }

    #[test]
    fn layout_check_rejects_rings_past_the_mapping() {
        assert!(ring_layout_fits(64 + 16 * 8, 0, 4, 8, 64, 8, 16));
        assert!(!ring_layout_fits(64 + 16 * 8 - 1, 0, 4, 8, 64, 8, 16));
        assert!(!ring_layout_fits(64, 62, 4, 8, 0, 0, 16));
        assert!(!ring_layout_fits(64, 0, 4, 8, u64::MAX, 1, 16));
    }

    // SAFETY: FakeRing's raw pointer aliases its own Vec; the producer and the
    // stand-in kernel only touch disjoint slots, ordered by the indices.
    unsafe impl<T: Send> Send for FakeRing<T> {}
    // SAFETY: as above.
    unsafe impl<T: Send> Sync for FakeRing<T> {}
}
