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

/// Ring and UMEM mappings are read and written by both sides. The flags
/// share no bits, so `+` is `|` here (written as `+` because `|` and `^`
/// would be indistinguishable to mutation testing).
const RING_PROT: libc::c_int = libc::PROT_READ + libc::PROT_WRITE;
/// Shared with the kernel, and faulted in up front so the data path never
/// takes a page fault on a ring. Disjoint bits, as above.
const RING_MAP_FLAGS: libc::c_int = libc::MAP_SHARED + libc::MAP_POPULATE;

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
                RING_PROT,
                RING_MAP_FLAGS,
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

/// Whether a ring of `entries` descriptors of `desc_size` bytes (aligned to
/// `desc_align`), laid out at the kernel-supplied offsets, fits a mapping of
/// `map_len` bytes, with the index words 4-byte aligned and the descriptors
/// aligned. The kernel computes `map_len` and the offsets the same way; this
/// backs the pointer arithmetic in [`MappedRegion::at`] and the alignment
/// the rings' SAFETY comments rely on. (The mapping itself starts on a page.)
pub(crate) fn ring_layout_fits(
    map_len: usize,
    producer: u64,
    consumer: u64,
    flags: u64,
    desc: u64,
    entries: u32,
    (desc_size, desc_align): (usize, usize),
) -> bool {
    let idx_ok = |off: u64| {
        usize::try_from(off).ok().is_some_and(|o| {
            o % std::mem::align_of::<u32>() == 0
                && o.checked_add(4).is_some_and(|end| end <= map_len)
        })
    };
    let desc_ok = usize::try_from(desc).ok().is_some_and(|d| {
        d % desc_align == 0
            && (entries as usize)
                .checked_mul(desc_size)
                .and_then(|n| n.checked_add(d))
                .is_some_and(|end| end <= map_len)
    });
    idx_ok(producer) && idx_ok(consumer) && idx_ok(flags) && desc_ok
}

/// `XDP_RING_NEED_WAKEUP` (`linux/if_xdp.h`): set in a ring's flags word
/// when the kernel will not look at the ring again until it is woken (a
/// `sendto` for TX, a `recvfrom`/`poll` for fill). Only on sockets bound
/// with `XDP_USE_NEED_WAKEUP`.
pub(crate) const XDP_RING_NEED_WAKEUP: u32 = 1;

/// The pointers that make up one ring.
struct RingPtrs<T> {
    producer: *const AtomicU32,
    consumer: *const AtomicU32,
    flags: *const AtomicU32,
    descs: *mut T,
    size: u32,
    mask: u32,
}

impl<T: Copy> RingPtrs<T> {
    /// # Safety
    /// `producer`, `consumer` and `flags` must point to aligned `u32`s,
    /// and `descs` to `size` aligned `T`s, all valid for reads and writes for
    /// the life of the ring and accessed by this process only through it (the
    /// kernel, or a test standing in for it, is the other side). `size` must
    /// be a power of two.
    unsafe fn new(
        producer: *mut u32,
        consumer: *mut u32,
        flags: *mut u32,
        descs: *mut T,
        size: u32,
    ) -> Self {
        debug_assert!(size.is_power_of_two());
        Self {
            producer: producer.cast::<AtomicU32>().cast_const(),
            consumer: consumer.cast::<AtomicU32>().cast_const(),
            flags: flags.cast::<AtomicU32>().cast_const(),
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

    /// Whether the kernel asks to be woken for this ring. The full fence
    /// orders our last index store before the flag load, as libbpf's
    /// `xsk_ring_prod__needs_wakeup` callers rely on: the kernel sets the
    /// flag and then re-checks the ring, so one of the two sides sees the
    /// other.
    #[inline]
    fn needs_wakeup(&self) -> bool {
        std::sync::atomic::fence(Ordering::SeqCst);
        // SAFETY: as for `producer`; the kernel writes the flags word too,
        // and only atomically.
        let f = unsafe { &*self.flags }.load(Ordering::Relaxed);
        f & XDP_RING_NEED_WAKEUP != 0
    }

    /// Write `v` to slot `idx`.
    ///
    /// The caller owns the slot: it lies in the free region between our
    /// producer index and the consumer index we acquired.
    #[inline]
    fn write(&self, idx: u32, v: T) {
        let s = slot(idx, self.mask);
        // SAFETY: `s < size` (masked), so the pointer is in bounds of the
        // `size`-entry array (`new`'s contract).
        let p = unsafe { self.descs.add(s) };
        // SAFETY: `p` is in bounds (above). The slot is ours until we
        // release-store the producer index past it, so the other side is not
        // reading it.
        unsafe { p.write(v) }
    }

    /// Read slot `idx`.
    ///
    /// The caller has acquired a producer index past `idx`, so the other
    /// side wrote it and will not touch it until we release the consumer
    /// index past it.
    #[inline]
    fn read(&self, idx: u32) -> T {
        let s = slot(idx, self.mask);
        // SAFETY: `s < size` (masked), in bounds per `new`'s contract.
        let p = unsafe { self.descs.add(s) };
        // SAFETY: `p` is in bounds (above); the slot was published by the
        // producer's release store, which our acquire load of the producer
        // index synchronises with.
        unsafe { p.read() }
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
        flags: *mut u32,
        descs: *mut T,
        size: u32,
    ) -> Self {
        // SAFETY: forwarded contract.
        let p = unsafe { RingPtrs::new(producer, consumer, flags, descs, size) };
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

    /// The consumer index the other side has published.
    pub(crate) fn consumed(&mut self) -> u32 {
        self.cached_cons = self.p.consumer().load(Ordering::Acquire);
        self.cached_cons
    }

    /// The entry at `idx`, which the other side has consumed already (`idx`
    /// is before [`Self::consumed`] and not yet produced over again): the
    /// slot still holds what we wrote there.
    pub(crate) fn consumed_entry(&self, idx: u32) -> T {
        // The other side only reads a producer ring's slots, and we write
        // one again only after producing past it, so it is not written now.
        self.p.read(idx)
    }

    /// Whether the kernel has set `XDP_RING_NEED_WAKEUP` on this ring.
    pub(crate) fn needs_wakeup(&self) -> bool {
        self.p.needs_wakeup()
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
        flags: *mut u32,
        descs: *mut T,
        size: u32,
    ) -> Self {
        // SAFETY: forwarded contract.
        let p = unsafe { RingPtrs::new(producer, consumer, flags, descs, size) };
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
        idx: Box<[AtomicU32; 3]>, // producer, consumer, flags
        _descs: Vec<T>,
        descs_ptr: *mut T,
        size: u32,
    }

    impl<T: Copy> FakeRing<T> {
        pub(crate) fn new(size: u32, start: u32, zero: T) -> Self {
            let mut descs = vec![zero; size as usize];
            let descs_ptr = descs.as_mut_ptr();
            Self {
                idx: Box::new([
                    AtomicU32::new(start),
                    AtomicU32::new(start),
                    AtomicU32::new(0),
                ]),
                _descs: descs,
                descs_ptr,
                size,
            }
        }

        fn ptrs(&self) -> (*mut u32, *mut u32, *mut u32) {
            (
                self.idx[0].as_ptr(),
                self.idx[1].as_ptr(),
                self.idx[2].as_ptr(),
            )
        }

        /// The kernel's side of the flags word.
        pub(crate) fn set_flags(&self, f: u32) {
            self.idx[2].store(f, Ordering::Release);
        }

        pub(crate) fn prod_ring(&self) -> ProdRing<T> {
            let (p, c, f) = self.ptrs();
            // SAFETY: the pointers are into `self`, which the tests keep alive
            // longer than the ring; `size` is a power of two.
            unsafe { ProdRing::new(p, c, f, self.descs_ptr, self.size) }
        }

        pub(crate) fn cons_ring(&self) -> ConsRing<T> {
            let (p, c, f) = self.ptrs();
            // SAFETY: as in `prod_ring`.
            unsafe { ConsRing::new(p, c, f, self.descs_ptr, self.size) }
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
                    let p = unsafe { self.descs_ptr.add(s) };
                    // SAFETY: `p` is an in-bounds slot the kernel side owns here.
                    unsafe { p.read() }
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
                let p = unsafe { self.descs_ptr.add(s) };
                // SAFETY: `p` is an in-bounds slot the kernel side owns here.
                unsafe { p.write(*it) }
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
    fn need_wakeup_reads_only_its_flag_bit() {
        let fake = FakeRing::<u64>::new(4, 0, 0);
        let ring = fake.prod_ring();
        assert!(!ring.needs_wakeup());
        fake.set_flags(XDP_RING_NEED_WAKEUP);
        assert!(ring.needs_wakeup());
        // Other bits are not the wakeup flag.
        fake.set_flags(2);
        assert!(!ring.needs_wakeup());
        fake.set_flags(3);
        assert!(ring.needs_wakeup());
    }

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

    /// How long either side of the concurrent test may go without progress
    /// before it fails (instead of spinning forever on a broken ring).
    fn stall_limit() -> std::time::Duration {
        std::time::Duration::from_secs(if cfg!(miri) { 600 } else { 10 })
    }

    #[test]
    fn concurrent_producer_and_consumer_hand_over_every_entry() {
        use std::time::Instant;
        // A real thread stands in for the kernel, so Miri's data-race
        // detector checks the acquire/release pairing.
        let fake = std::sync::Arc::new(FakeRing::<u64>::new(16, 0, 0));
        let total: u64 = if cfg!(miri) { 200 } else { 100_000 };
        let consumer = {
            let fake = std::sync::Arc::clone(&fake);
            std::thread::spawn(move || {
                let mut seen = 0u64;
                let mut progress = Instant::now();
                while seen < total {
                    let got = fake.kernel_consume(8);
                    if got.is_empty() {
                        assert!(
                            progress.elapsed() < stall_limit(),
                            "consumer stalled at {seen} of {total}"
                        );
                    } else {
                        progress = Instant::now();
                    }
                    for v in got {
                        assert_eq!(v, seen);
                        seen += 1;
                    }
                    std::thread::yield_now();
                }
            })
        };
        let mut ring = fake.prod_ring();
        let mut next = 0u64;
        let mut progress = Instant::now();
        while next < total {
            let batch: Vec<u64> = (next..(next + 5).min(total)).collect();
            let n = ring.push_batch(&batch) as u64;
            if n == 0 {
                assert!(
                    !consumer.is_finished(),
                    "consumer exited with {next} of {total} produced"
                );
                assert!(
                    progress.elapsed() < stall_limit(),
                    "producer stalled at {next} of {total}"
                );
            } else {
                progress = Instant::now();
            }
            next += n;
            std::thread::yield_now();
        }
        consumer.join().unwrap();
        assert_eq!(ring.outstanding(), 0);
    }

    #[test]
    fn index_math_covers_full_empty_and_wrapped_rings() {
        for start in [0u32, 5, u32::MAX - 3, u32::MAX] {
            for used in 0..=8u32 {
                let prod = start.wrapping_add(used);
                assert_eq!(prod_free(8, prod, start), 8 - used, "{start} {used}");
                assert_eq!(cons_avail(prod, start), used, "{start} {used}");
            }
        }
        assert_eq!(prod_free(1, 0, 0), 1);
        assert_eq!(prod_free(1, 1, 0), 0);
        assert_eq!(prod_free(4096, 0, u32::MAX - 99), 4096 - 100);
        assert_eq!(cons_avail(0, u32::MAX), 1);
        assert_eq!(cons_avail(u32::MAX, 0), u32::MAX);
        // `slot` is the low bits of the free-running index.
        assert_eq!(slot(0, 7), 0);
        assert_eq!(slot(5, 7), 5);
        assert_eq!(slot(13, 7), 5);
        assert_eq!(slot(2, 3), 2);
        assert_eq!(slot(0x1234_5678, 0xff), 0x78);
        assert_eq!(slot(u32::MAX, 0xff), 0xff);
        assert_eq!(slot(u32::MAX - 1, 3), 2);
        assert_eq!(slot(9, 0), 0);
        for idx in 0..64u32 {
            assert_eq!(slot(idx, 15), (idx % 16) as usize);
        }
    }

    /// The raw descriptor array of a fake ring, slot by slot.
    fn raw_slots<T: Copy>(fake: &FakeRing<T>) -> Vec<T> {
        (0..fake.size as usize)
            .map(|s| {
                // SAFETY: `s < size`, in bounds of `descs`.
                let p = unsafe { fake.descs_ptr.add(s) };
                // SAFETY: `p` is in bounds; no ring is writing concurrently.
                unsafe { p.read() }
            })
            .collect()
    }

    #[test]
    fn push_batch_fills_partially_and_lands_on_masked_slots() {
        // Indices start two below the wrap, so a batch of 4 lands on slots
        // 2, 3, 0, 1.
        let fake = FakeRing::<u64>::new(4, u32::MAX - 1, 0);
        let mut ring = fake.prod_ring();
        assert_eq!(ring.push_batch(&[10, 11, 12, 13, 14, 15]), 4);
        assert_eq!(raw_slots(&fake), vec![12, 13, 10, 11]);
        assert_eq!(fake.idx[0].load(Ordering::Relaxed), 2);
        assert_eq!(ring.outstanding(), 4);
        assert_eq!(ring.push_batch(&[16]), 0);
        assert_eq!(ring.push_batch(&[]), 0);
        assert_eq!(fake.kernel_consume(3), vec![10, 11, 12]);
        assert_eq!(ring.push_batch(&[20, 21, 22, 23]), 3);
        assert_eq!(raw_slots(&fake), vec![22, 13, 20, 21]);
        assert_eq!(fake.kernel_consume(8), vec![13, 20, 21, 22]);
    }

    #[test]
    fn pop_batch_fills_partially_and_reads_masked_slots() {
        let fake = FakeRing::<u64>::new(4, u32::MAX - 1, 0);
        let mut ring = fake.cons_ring();
        assert_eq!(fake.kernel_produce(&[1, 2, 3]), 3);
        assert_eq!(raw_slots(&fake), vec![3, 0, 1, 2]);
        let mut out = [0u64; 8];
        assert_eq!(ring.pop_batch(&mut out), 3);
        assert_eq!(&out[..3], &[1, 2, 3]);
        assert_eq!(fake.idx[1].load(Ordering::Relaxed), 1);
        assert_eq!(fake.kernel_produce(&[4, 5, 6, 7, 8]), 4);
        assert_eq!(ring.pop_batch(&mut out[..0]), 0);
        assert_eq!(ring.pop_batch(&mut out[..2]), 2);
        assert_eq!(&out[..2], &[4, 5]);
        assert_eq!(ring.pop_batch(&mut out), 2);
        assert_eq!(&out[..2], &[6, 7]);
        assert!(!ring.has_entries());
    }

    #[test]
    fn producer_rereads_the_consumer_index_only_when_short() {
        let fake = FakeRing::<u64>::new(4, 0, 0);
        let mut ring = fake.prod_ring();
        assert_eq!(ring.push_batch(&[1, 2]), 2);
        assert_eq!(fake.kernel_consume(2), vec![1, 2]);
        // The cached view has exactly the 2 wanted: no re-read.
        assert_eq!(ring.free(2), 2);
        assert_eq!(ring.cached_cons, 0);
        // Wanting 3 re-reads and sees the kernel's progress.
        assert_eq!(ring.free(3), 4);
        assert_eq!(ring.cached_cons, 2);
    }

    #[test]
    fn consumer_rereads_the_producer_index_only_when_short() {
        let fake = FakeRing::<u64>::new(8, 0, 0);
        let mut ring = fake.cons_ring();
        fake.kernel_produce(&[1, 2]);
        let mut out = [0u64; 8];
        assert_eq!(ring.pop_batch(&mut out[..1]), 1);
        assert_eq!(ring.cached_prod, 2);
        fake.kernel_produce(&[3, 4, 5]);
        // The cached view has exactly the 1 wanted: no re-read.
        assert_eq!(ring.pop_batch(&mut out[..1]), 1);
        assert_eq!(out[0], 2);
        assert_eq!(ring.cached_prod, 2);
        // Wanting more re-reads.
        assert_eq!(ring.pop_batch(&mut out), 3);
        assert_eq!(&out[..3], &[3, 4, 5]);
        assert_eq!(ring.cached_prod, 5);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot mmap a file descriptor")]
    fn mapped_region_is_shared_read_write_and_unmapped_on_drop() {
        const NAME: &std::ffi::CStr = c"yip-af-xdp-ring-mapped-region-test";
        let in_maps = || {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .contains(NAME.to_str().unwrap())
        };
        // The permission column of our mapping's line: read, write, shared.
        let perms = || {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .find(|l| l.contains(NAME.to_str().unwrap()))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_owned))
        };
        // SAFETY: a valid NUL-terminated name; the fd is ours and closed below.
        let fd = unsafe { libc::memfd_create(NAME.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create: {}", io::Error::last_os_error());
        let len = 2 * 4096;
        // SAFETY: `fd` is the memfd just created.
        assert_eq!(unsafe { libc::ftruncate(fd, len as libc::off_t) }, 0);

        let region = MappedRegion::map(fd, len, 0).expect("map a memfd");
        assert!(in_maps());
        assert_eq!(perms().as_deref(), Some("rw-s"));
        let base = region.at::<u8>(0);
        assert!(!base.is_null());
        let p = region.at::<u32>(4096 + 8);
        assert_eq!(p as usize - base as usize, 4096 + 8);

        // Written through the mapping, read back through the fd: the mapping
        // is writable and shared.
        // SAFETY: in bounds of the 8 KiB mapping and 4-byte aligned.
        unsafe { p.write(0xdead_beef) };
        let mut b = [0u8; 4];
        // SAFETY: `b` is 4 writable bytes; `fd` is open.
        let r = unsafe { libc::pread(fd, b.as_mut_ptr().cast(), 4, 4096 + 8) };
        assert_eq!(r, 4);
        assert_eq!(u32::from_ne_bytes(b), 0xdead_beef);
        // Written through the fd, read through the mapping: readable.
        let w = 0x0102_0304u32.to_ne_bytes();
        // SAFETY: `w` is 4 readable bytes; `fd` is open.
        let r = unsafe { libc::pwrite(fd, w.as_ptr().cast(), 4, 16) };
        assert_eq!(r, 4);
        // SAFETY: in bounds and aligned, as above.
        assert_eq!(unsafe { region.at::<u32>(16).read() }, 0x0102_0304);

        drop(region);
        assert!(!in_maps(), "the region is unmapped on drop");
        // SAFETY: closing the memfd we own.
        unsafe { libc::close(fd) };

        // A failed mmap is an error, not a mapping of MAP_FAILED.
        let err = MappedRegion::map(-1, len, 0)
            .err()
            .expect("mmap of fd -1 fails");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn layout_check_rejects_rings_past_the_mapping() {
        assert!(ring_layout_fits(64 + 16 * 8, 0, 4, 8, 64, 8, (16, 8)));
        assert!(!ring_layout_fits(64 + 16 * 8 - 1, 0, 4, 8, 64, 8, (16, 8)));
        assert!(!ring_layout_fits(64, 64, 4, 8, 0, 0, (16, 8)));
        assert!(ring_layout_fits(64, 60, 4, 8, 0, 0, (16, 8)));
        assert!(ring_layout_fits(64, 56, 4, 8, 0, 0, (16, 8)));
        assert!(!ring_layout_fits(64, 0, 4, 8, u64::MAX, 1, (16, 8)));
    }

    #[test]
    fn layout_check_rejects_misaligned_offsets() {
        let ok = |p, c, f, d| ring_layout_fits(4096, p, c, f, d, 8, (16, 8));
        assert!(ok(0, 64, 128, 192));
        // Index words must be 4-byte aligned.
        assert!(!ok(2, 64, 128, 192));
        assert!(!ok(0, 65, 128, 192));
        assert!(!ok(0, 64, 129, 192));
        // Descriptors must be aligned to their type.
        assert!(!ok(0, 64, 128, 196));
        assert!(!ok(0, 64, 128, 193));
        assert!(ok(0, 64, 128, 200));
        // A 4-byte descriptor alignment takes 196.
        assert!(ring_layout_fits(4096, 0, 64, 128, 196, 8, (16, 4)));
    }

    // SAFETY: FakeRing's raw pointer aliases its own Vec; the producer and the
    // stand-in kernel only touch disjoint slots, ordered by the indices.
    unsafe impl<T: Send> Send for FakeRing<T> {}
    // SAFETY: as above.
    unsafe impl<T: Send> Sync for FakeRing<T> {}
}
