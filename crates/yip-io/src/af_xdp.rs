//! AF_XDP (XSK) kernel-bypass driver and UMEM shared memory pool.
//!
//! Provides zero-copy memory buffers (`UmemPool`) and ring buffer descriptors
//! (`FillRing`, `CompletionRing`) for kernel-bypass packet I/O.
//!
//! Low-level libc XSK/XDP structures and unsafe memory mappings are quarantined
//! within this module, with explicit `// SAFETY:` justifications on all unsafe blocks.
//!
//! The working data path (#531) is [`XskQueue`] (one bound socket with its four
//! rings mapped from the kernel, and its own UMEM) and [`XdpPath`] (a shard's
//! queues, frame parsing and building, and next-hop resolution). The
//! `Vec`-backed [`FillRing`], [`CompletionRing`], [`RxRing`] and [`TxRing`]
//! below are not shared with the kernel; they model ring bookkeeping for tests
//! and benchmarks only.

mod chain;
pub mod frame;
mod monitor;
pub mod nexthop;
mod path;
pub(crate) mod ring;

pub use path::{
    open_xdp_data_path, open_xdp_data_path_counting, open_xdp_data_path_with, socket_is_v6only,
    NextHopEvent, TxRingNote, TxStallCause, XdpCounters, XdpDataPath, XdpMonitor, XdpPath,
    XskQueue, XskQueueConfig, FREE_UNPUBLISHED, PROGRAM_ATTACHED, PROGRAM_GONE, PROGRAM_UNKNOWN,
    STARTUP_BIND_DEADLINE, XSK_FRAME_HEADROOM,
};

use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;

/// Default UMEM chunk size in bytes (2 KiB aligns with MTU 1500 + wire overhead).
pub const UMEM_CHUNK_SIZE: usize = 2048;

/// Default ring size in descriptors (must be a power of two).
pub const UMEM_RING_SIZE: u32 = 2048;

/// Configuration parameters for allocating an AF_XDP [`UmemPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UmemPoolConfig {
    /// Number of chunk buffers in the pool.
    pub num_chunks: usize,
    /// Size of each chunk in bytes (typically 2048 or 4096).
    pub chunk_size: usize,
    /// Pre-fault all memory pages during allocation via `MAP_POPULATE`.
    ///
    /// When `true` (the default), eliminates page fault jitter during packet I/O
    /// at the expense of higher startup latency and immediate RSS allocation.
    /// When `false`, pages are faulted lazily on-demand, reducing startup time
    /// and memory footprint on resource-constrained hosts.
    pub pre_fault: bool,
    /// Pin pages in physical RAM via `libc::mlock` to prevent swapping.
    ///
    /// Requires `CAP_IPC_LOCK` or sufficient `RLIMIT_MEMLOCK`. If `true` and `mlock`
    /// fails, an error is returned.
    pub lock_memory: bool,
}

impl Default for UmemPoolConfig {
    fn default() -> Self {
        Self {
            num_chunks: 4096,
            chunk_size: 2048,
            pre_fault: true,
            lock_memory: false,
        }
    }
}

/// Pre-allocated page-aligned shared memory pool for AF_XDP kernel-bypass I/O.
pub struct UmemPool {
    area: *mut libc::c_void,
    size: usize,
    chunk_size: usize,
    free_chunks: Vec<u64>,
}

impl UmemPool {
    /// Allocates an anonymous, page-aligned shared memory region for `num_chunks` chunks
    /// of size `chunk_size` with default pre-faulting (`MAP_POPULATE`) enabled.
    pub fn new(num_chunks: usize, chunk_size: usize) -> io::Result<Self> {
        Self::with_config(UmemPoolConfig {
            num_chunks,
            chunk_size,
            pre_fault: true,
            lock_memory: false,
        })
    }

    /// Allocates a new `UmemPool` with lazy on-demand page allocation (`MAP_POPULATE` disabled),
    /// minimizing startup latency and initial RSS footprint.
    pub fn new_lazy(num_chunks: usize, chunk_size: usize) -> io::Result<Self> {
        Self::with_config(UmemPoolConfig {
            num_chunks,
            chunk_size,
            pre_fault: false,
            lock_memory: false,
        })
    }

    /// Allocates a new `UmemPool` according to the provided [`UmemPoolConfig`].
    pub fn with_config(config: UmemPoolConfig) -> io::Result<Self> {
        if config.num_chunks == 0 || config.chunk_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "num_chunks and chunk_size must be positive",
            ));
        }

        let size = config
            .num_chunks
            .checked_mul(config.chunk_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UMEM size overflow"))?;

        let mut flags = libc::MAP_ANONYMOUS | libc::MAP_SHARED;
        if config.pre_fault {
            flags |= libc::MAP_POPULATE;
        }

        // SAFETY: We request an anonymous, shared, page-aligned memory mapping of `size` bytes.
        // The address is NULL so the kernel selects the starting address.
        // We verify that the returned pointer is not `MAP_FAILED` before proceeding.
        let area = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        };

        if area == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        if config.lock_memory {
            // SAFETY: `area` points to `size` bytes of freshly mapped valid memory.
            let lock_ret = unsafe { libc::mlock(area, size) };
            if lock_ret != 0 {
                let err = io::Error::last_os_error();
                // SAFETY: On mlock failure, unmap the allocated area before returning error.
                unsafe {
                    libc::munmap(area, size);
                }
                return Err(err);
            }
        }

        // Populates free_chunks so popping yields 0, chunk_size, 2*chunk_size, ...
        let free_chunks: Vec<u64> = (0..config.num_chunks)
            .rev()
            .map(|i| (i * config.chunk_size) as u64)
            .collect();

        Ok(Self {
            area,
            size,
            chunk_size: config.chunk_size,
            free_chunks,
        })
    }

    /// Allocates a chunk address from the free pool, returning `None` if exhausted.
    pub fn alloc_chunk(&mut self) -> Option<u64> {
        self.free_chunks.pop()
    }

    /// Returns a chunk address to the free pool.
    pub fn free_chunk(&mut self, addr: u64) {
        debug_assert!(
            (addr as usize) < self.size && addr.is_multiple_of(self.chunk_size as u64),
            "corrupt chunk address returned to free pool: addr={addr}, size={}, chunk_size={}",
            self.size,
            self.chunk_size
        );
        self.free_chunks.push(addr);
    }

    /// Returns a bounds-checked immutable slice into the chunk starting at `addr`.
    pub fn chunk_slice(&self, addr: u64, len: usize) -> &[u8] {
        assert!(
            (addr as usize)
                .checked_add(len)
                .is_some_and(|end| end <= self.size),
            "UMEM slice out of bounds: addr={addr}, len={len}, total size={}",
            self.size
        );
        let offset = (addr as usize) % self.chunk_size;
        assert!(
            offset
                .checked_add(len)
                .is_some_and(|end| end <= self.chunk_size),
            "UMEM slice len={len} with intra-chunk offset={offset} exceeds chunk_size={}",
            self.chunk_size
        );

        // SAFETY: `self.area` is valid mapped memory of `self.size` bytes. We verified that
        // `addr + len <= self.size`, so `self.area.add(addr as usize)` points to at least `len`
        // contiguous initialized bytes within the mapped region. The lifetime is tied to `&self`,
        // ensuring the memory remains mapped during the slice's lifetime.
        let ptr = unsafe { (self.area as *const u8).add(addr as usize) };
        // SAFETY: `ptr` points at `len` initialized bytes inside the mapping (see above), and
        // the returned slice borrows `&self`, so the mapping outlives it.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }

    /// Returns a bounds-checked mutable slice into the chunk starting at `addr`.
    pub fn chunk_slice_mut(&mut self, addr: u64, len: usize) -> &mut [u8] {
        assert!(
            (addr as usize)
                .checked_add(len)
                .is_some_and(|end| end <= self.size),
            "UMEM slice out of bounds: addr={addr}, len={len}, total size={}",
            self.size
        );
        let offset = (addr as usize) % self.chunk_size;
        assert!(
            offset
                .checked_add(len)
                .is_some_and(|end| end <= self.chunk_size),
            "UMEM slice len={len} with intra-chunk offset={offset} exceeds chunk_size={}",
            self.chunk_size
        );

        // SAFETY: `self.area` is valid mapped memory of `self.size` bytes. We verified that
        // `addr + len <= self.size`, so `self.area.add(addr as usize)` points to at least `len`
        // contiguous initialized bytes within the mapped region. The exclusive lifetime `&mut self`
        // guarantees that no other references to this memory exist during the returned slice's lifetime.
        let ptr = unsafe { (self.area as *mut u8).add(addr as usize) };
        // SAFETY: `ptr` points at `len` initialized bytes inside the mapping (see above), and
        // the returned slice borrows `&mut self`, so it is the only reference to them.
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }
    }

    /// Raw pointer to the mapped UMEM memory area.
    pub fn area_ptr(&self) -> *mut libc::c_void {
        self.area
    }

    /// Total size in bytes of the mapped UMEM memory area.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Chunk size in bytes.
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Number of free chunks currently available in the pool.
    pub fn free_chunk_count(&self) -> usize {
        self.free_chunks.len()
    }

    /// Returns `true` if `addr` is an aligned chunk address within this pool's bounds.
    #[inline]
    pub fn is_valid_chunk_addr(&self, addr: u64) -> bool {
        (addr as usize) < self.size && addr.is_multiple_of(self.chunk_size as u64)
    }

    /// Unsafe direct access to a mutable raw pointer for a chunk.
    ///
    /// # Safety
    /// Caller must ensure that no other thread or reference is concurrently accessing
    /// the memory range `[addr, addr + len)`.
    pub(crate) unsafe fn chunk_ptr_mut(&self, addr: u64, len: usize) -> *mut u8 {
        assert!(
            (addr as usize)
                .checked_add(len)
                .is_some_and(|end| end <= self.size),
            "UMEM slice out of bounds: addr={addr}, len={len}, total size={}",
            self.size
        );
        let offset = (addr as usize) % self.chunk_size;
        assert!(
            offset
                .checked_add(len)
                .is_some_and(|end| end <= self.chunk_size),
            "UMEM slice len={len} with intra-chunk offset={offset} exceeds chunk_size={}",
            self.chunk_size
        );

        // SAFETY: The caller guarantees exclusive access to this slice. `self.area` is valid
        // mapped memory of `self.size` bytes, and we verified that `addr + len <= self.size`.
        unsafe { (self.area as *mut u8).add(addr as usize) }
    }

    /// Partitions an `Arc<UmemPool>` into `num_slabs` disjoint, per-core chunk slabs.
    ///
    /// Each slab receives an equal partition of chunks (`total_chunks / num_slabs`).
    /// Slabs operate completely independently without shared locks or cross-core
    /// cache line contention.
    pub fn create_slabs(self: &Arc<Self>, num_slabs: usize) -> io::Result<Vec<UmemSlab>> {
        if num_slabs == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "num_slabs must be positive",
            ));
        }

        let total_chunks = self.size / self.chunk_size;
        let chunks_per_slab = total_chunks / num_slabs;
        if chunks_per_slab == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not enough chunks ({total_chunks}) for requested slabs ({num_slabs})"),
            ));
        }

        let mut slabs = Vec::with_capacity(num_slabs);
        for slab_id in 0..num_slabs {
            let base_addr = (slab_id * chunks_per_slab * self.chunk_size) as u64;
            // Pre-allocate free chunks so popping yields base_addr, base_addr + chunk_size, ...
            let free_chunks: Vec<u64> = (0..chunks_per_slab)
                .rev()
                .map(|i| base_addr + (i * self.chunk_size) as u64)
                .collect();

            slabs.push(UmemSlab {
                pool: Arc::clone(self),
                slab_id,
                base_addr,
                num_chunks: chunks_per_slab,
                chunk_size: self.chunk_size,
                free_chunks,
            });
        }

        Ok(slabs)
    }

    /// Allocates a new `UmemPool` with default configuration and partitions it into `num_slabs` disjoint slabs.
    pub fn new_slabs(
        num_chunks: usize,
        chunk_size: usize,
        num_slabs: usize,
    ) -> io::Result<(Arc<Self>, Vec<UmemSlab>)> {
        Self::new_slabs_with_config(
            UmemPoolConfig {
                num_chunks,
                chunk_size,
                pre_fault: true,
                lock_memory: false,
            },
            num_slabs,
        )
    }

    /// Allocates a new `UmemPool` using the specified [`UmemPoolConfig`] and partitions it into `num_slabs` disjoint slabs.
    pub fn new_slabs_with_config(
        config: UmemPoolConfig,
        num_slabs: usize,
    ) -> io::Result<(Arc<Self>, Vec<UmemSlab>)> {
        let pool = Arc::new(Self::with_config(config)?);
        let slabs = pool.create_slabs(num_slabs)?;
        Ok((pool, slabs))
    }
}

/// Dedicated per-core / per-queue UMEM chunk slab for lock-free AF_XDP multi-worker scaling.
///
/// Each `UmemSlab` manages an isolated, non-overlapping range of UMEM chunk addresses
/// allocated from a parent `UmemPool`. Worker threads allocate and recycle chunks
/// locally from their dedicated slab without cross-core coordination, atomic locks,
/// or MESI cache-line invalidation.
pub struct UmemSlab {
    pool: Arc<UmemPool>,
    slab_id: usize,
    base_addr: u64,
    num_chunks: usize,
    chunk_size: usize,
    free_chunks: Vec<u64>,
}

impl UmemSlab {
    /// Slab identifier (e.g. core ID or queue ID).
    #[inline]
    pub fn slab_id(&self) -> usize {
        self.slab_id
    }

    /// Base memory address offset of this slab within the parent UMEM area.
    #[inline]
    pub fn base_addr(&self) -> u64 {
        self.base_addr
    }

    /// Upper non-inclusive address boundary of this slab within the parent UMEM area.
    #[inline]
    pub fn end_addr(&self) -> u64 {
        self.base_addr + (self.num_chunks * self.chunk_size) as u64
    }

    /// Total number of chunks assigned to this slab.
    #[inline]
    pub fn num_chunks(&self) -> usize {
        self.num_chunks
    }

    /// Total number of chunks assigned to this slab (alias for `num_chunks`).
    #[inline]
    pub fn total_chunks(&self) -> usize {
        self.num_chunks
    }

    /// Number of free chunks currently available in this slab.
    #[inline]
    pub fn free_chunk_count(&self) -> usize {
        self.free_chunks.len()
    }

    /// Chunk size in bytes.
    #[inline]
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Reference to the parent `UmemPool`.
    #[inline]
    pub fn pool(&self) -> &Arc<UmemPool> {
        &self.pool
    }

    /// Returns `true` if `addr` is an aligned chunk address belonging to this slab.
    #[inline]
    pub fn contains_addr(&self, addr: u64) -> bool {
        addr >= self.base_addr
            && addr < self.end_addr()
            && (addr - self.base_addr).is_multiple_of(self.chunk_size as u64)
    }

    /// Returns `true` if `addr..addr+len` lies completely within this slab's memory range.
    #[inline]
    pub fn contains_addr_range(&self, addr: u64, len: usize) -> bool {
        addr >= self.base_addr
            && (addr as usize)
                .checked_add(len)
                .is_some_and(|end| end as u64 <= self.end_addr())
    }

    /// Allocates a chunk address from this slab, returning `None` if exhausted.
    #[inline]
    pub fn alloc_chunk(&mut self) -> Option<u64> {
        self.free_chunks.pop()
    }

    /// Returns a chunk address to this slab's free pool.
    #[inline]
    pub fn free_chunk(&mut self, addr: u64) {
        debug_assert!(
            self.contains_addr(addr),
            "corrupt chunk address returned to slab {}: addr={addr}, base={}, end={}, chunk_size={}",
            self.slab_id,
            self.base_addr,
            self.end_addr(),
            self.chunk_size
        );
        self.free_chunks.push(addr);
    }

    /// Allocates up to `out.len()` chunk addresses into `out`. Returns count allocated.
    pub fn alloc_batch(&mut self, out: &mut [u64]) -> usize {
        let count = out.len().min(self.free_chunks.len());
        if count == 0 {
            return 0;
        }
        let start = self.free_chunks.len() - count;
        for (i, slot) in out.iter_mut().take(count).enumerate() {
            *slot = self.free_chunks[start + count - 1 - i];
        }
        self.free_chunks.truncate(start);
        count
    }

    /// Frees a slice of chunk addresses back to this slab.
    pub fn free_batch(&mut self, addrs: &[u64]) {
        for &addr in addrs {
            debug_assert!(
                self.contains_addr(addr),
                "corrupt chunk address in batch for slab {}: addr={addr}",
                self.slab_id
            );
        }
        self.free_chunks.extend_from_slice(addrs);
    }

    /// Pre-populates a `FillRing` with chunks from this slab up to `max_count`.
    ///
    /// Allocates in batches of 64 chunks to maximize memory pipeline throughput.
    /// Returns the total number of chunks enqueued into the fill ring.
    pub fn populate_fill_ring(&mut self, fill_ring: &mut FillRing, max_count: usize) -> usize {
        let mut total = 0;
        let mut buf = [0u64; 64];
        while total < max_count && !self.free_chunks.is_empty() && !fill_ring.is_full() {
            let to_alloc = (max_count - total).min(buf.len());
            let allocated = self.alloc_batch(&mut buf[..to_alloc]);
            if allocated == 0 {
                break;
            }
            let produced = fill_ring.produce_batch(&buf[..allocated]);
            total += produced;
            if produced < allocated {
                self.free_batch(&buf[produced..allocated]);
                break;
            }
        }
        total
    }

    /// Recycles completed chunk descriptors from `CompletionRing` directly back into `FillRing`.
    ///
    /// Consumes up to `max_batch` descriptors from `comp_ring` and attempts to produce them
    /// directly into `fill_ring`. Any surplus chunks that do not fit into `fill_ring` are
    /// returned to this slab's free pool without heap allocations.
    ///
    /// Returns the total number of completed descriptors consumed from `comp_ring`.
    pub fn recycle_from_rings(
        &mut self,
        comp_ring: &mut CompletionRing,
        fill_ring: &mut FillRing,
        max_batch: usize,
    ) -> usize {
        let mut buf = [0u64; 64];
        let batch_size = max_batch.min(buf.len());
        let consumed = comp_ring.consume_batch(&mut buf[..batch_size]);
        if consumed == 0 {
            return 0;
        }

        let produced = fill_ring.produce_batch(&buf[..consumed]);
        if produced < consumed {
            self.free_batch(&buf[produced..consumed]);
        }

        consumed
    }

    /// Returns a bounds-checked immutable slice into the chunk starting at `addr`.
    pub fn chunk_slice(&self, addr: u64, len: usize) -> &[u8] {
        assert!(
            self.contains_addr_range(addr, len),
            "UMEM slab {}: addr={addr}, len={len} out of slab bounds [{}..{})",
            self.slab_id,
            self.base_addr,
            self.end_addr()
        );
        self.pool.chunk_slice(addr, len)
    }

    /// Returns a bounds-checked mutable slice into the chunk starting at `addr`.
    pub fn chunk_slice_mut(&mut self, addr: u64, len: usize) -> &mut [u8] {
        assert!(
            self.contains_addr_range(addr, len),
            "UMEM slab {}: addr={addr}, len={len} out of slab bounds [{}..{})",
            self.slab_id,
            self.base_addr,
            self.end_addr()
        );

        // SAFETY: Each `UmemSlab` owns an isolated, non-overlapping range of the UMEM memory area.
        // We verified that `addr..addr+len` lies strictly within this slab's exclusive address range.
        // The `&mut self` borrow guarantees that no other code is currently accessing this slab's memory.
        let ptr = unsafe { self.pool.chunk_ptr_mut(addr, len) };
        // SAFETY: `ptr` is valid for `len` bytes inside this slab's range (see above), and
        // `&mut self` makes the returned slice the only reference to them.
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }
    }
}

impl Drop for UmemPool {
    fn drop(&mut self) {
        if !self.area.is_null() && self.area != libc::MAP_FAILED {
            // SAFETY: `self.area` was mapped by `mmap` with size `self.size` in `new()`,
            // and has not been unmapped yet.
            unsafe {
                libc::munmap(self.area, self.size);
            }
        }
    }
}

// SAFETY: `UmemPool` exclusively owns the mapped memory region `self.area` of `self.size`
// bytes. Transferring ownership of `UmemPool` across threads transfers ownership of the
// entire memory pool safely without aliasing.
unsafe impl Send for UmemPool {}

// SAFETY: All methods taking `&self` only provide immutable, bounds-checked access to the
// mapped memory region and immutable fields. Any mutable access requires `&mut self`
// (such as `chunk_slice_mut`, `alloc_chunk`, `free_chunk`), which Rust's borrow checker
// guarantees to be exclusive.
unsafe impl Sync for UmemPool {}

/// Ring buffer for UMEM fill descriptors (chunk addresses pushed by userspace for the kernel/NIC to fill).
#[derive(Debug, Clone)]
pub struct FillRing {
    entries: Vec<u64>,
    capacity: u32,
    head: u32,
    tail: u32,
}

impl FillRing {
    /// Creates a new fill ring with `capacity` descriptors. `capacity` must be a power of two.
    pub fn new(capacity: u32) -> Self {
        assert!(
            capacity > 0 && capacity.is_power_of_two(),
            "FillRing capacity must be a power of two, got {capacity}"
        );
        Self {
            entries: vec![0u64; capacity as usize],
            capacity,
            head: 0,
            tail: 0,
        }
    }

    /// Maximum number of descriptors the ring can hold.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Number of descriptors currently queued in the ring.
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` if the ring has no queued descriptors.
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns `true` if the ring is at maximum capacity.
    pub fn is_full(&self) -> bool {
        self.len() >= self.capacity as usize
    }

    /// Enqueues a chunk address for the kernel/NIC to fill. Returns `false` if full.
    pub fn produce(&mut self, addr: u64) -> bool {
        if self.is_full() {
            return false;
        }
        let idx = (self.tail as usize) & ((self.capacity - 1) as usize);
        self.entries[idx] = addr;
        self.tail = self.tail.wrapping_add(1);
        true
    }

    /// Enqueues a batch of chunk addresses into the ring. Returns count enqueued.
    pub fn produce_batch(&mut self, addrs: &[u64]) -> usize {
        let available = (self.capacity as usize).saturating_sub(self.len());
        let to_produce = addrs.len().min(available);
        if to_produce == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.tail as usize) & mask;
        let first_len = to_produce.min(self.entries.len() - start);
        self.entries[start..start + first_len].copy_from_slice(&addrs[..first_len]);

        if first_len < to_produce {
            let second_len = to_produce - first_len;
            self.entries[..second_len].copy_from_slice(&addrs[first_len..to_produce]);
        }

        self.tail = self.tail.wrapping_add(to_produce as u32);
        to_produce
    }

    /// Dequeues a chunk address from the ring.
    pub fn consume(&mut self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        let idx = (self.head as usize) & ((self.capacity - 1) as usize);
        let addr = self.entries[idx];
        self.head = self.head.wrapping_add(1);
        Some(addr)
    }

    /// Dequeues up to `out.len()` chunk addresses into `out`. Returns count dequeued.
    pub fn consume_batch(&mut self, out: &mut [u64]) -> usize {
        let available = self.len();
        let to_consume = out.len().min(available);
        if to_consume == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.head as usize) & mask;
        let first_len = to_consume.min(self.entries.len() - start);
        out[..first_len].copy_from_slice(&self.entries[start..start + first_len]);

        if first_len < to_consume {
            let second_len = to_consume - first_len;
            out[first_len..to_consume].copy_from_slice(&self.entries[..second_len]);
        }

        self.head = self.head.wrapping_add(to_consume as u32);
        to_consume
    }
}

/// Ring buffer for UMEM completion descriptors (chunk addresses pushed by kernel/NIC after TX completion).
#[derive(Debug, Clone)]
pub struct CompletionRing {
    entries: Vec<u64>,
    capacity: u32,
    head: u32,
    tail: u32,
}

impl CompletionRing {
    /// Creates a new completion ring with `capacity` descriptors. `capacity` must be a power of two.
    pub fn new(capacity: u32) -> Self {
        assert!(
            capacity > 0 && capacity.is_power_of_two(),
            "CompletionRing capacity must be a power of two, got {capacity}"
        );
        Self {
            entries: vec![0u64; capacity as usize],
            capacity,
            head: 0,
            tail: 0,
        }
    }

    /// Maximum number of descriptors the ring can hold.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Number of descriptors currently queued in the ring.
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` if the ring has no queued descriptors.
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns `true` if the ring is at maximum capacity.
    pub fn is_full(&self) -> bool {
        self.len() >= self.capacity as usize
    }

    /// Enqueues a chunk address into the completion ring. Returns `false` if full.
    pub fn produce(&mut self, addr: u64) -> bool {
        if self.is_full() {
            return false;
        }
        let idx = (self.tail as usize) & ((self.capacity - 1) as usize);
        self.entries[idx] = addr;
        self.tail = self.tail.wrapping_add(1);
        true
    }

    /// Enqueues a batch of chunk addresses into the ring. Returns count enqueued.
    pub fn produce_batch(&mut self, addrs: &[u64]) -> usize {
        let available = (self.capacity as usize).saturating_sub(self.len());
        let to_produce = addrs.len().min(available);
        if to_produce == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.tail as usize) & mask;
        let first_len = to_produce.min(self.entries.len() - start);
        self.entries[start..start + first_len].copy_from_slice(&addrs[..first_len]);

        if first_len < to_produce {
            let second_len = to_produce - first_len;
            self.entries[..second_len].copy_from_slice(&addrs[first_len..to_produce]);
        }

        self.tail = self.tail.wrapping_add(to_produce as u32);
        to_produce
    }

    /// Dequeues a completed chunk address from the ring.
    pub fn consume(&mut self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        let idx = (self.head as usize) & ((self.capacity - 1) as usize);
        let addr = self.entries[idx];
        self.head = self.head.wrapping_add(1);
        Some(addr)
    }

    /// Dequeues up to `out.len()` chunk addresses into `out`. Returns count dequeued.
    pub fn consume_batch(&mut self, out: &mut [u64]) -> usize {
        let available = self.len();
        let to_consume = out.len().min(available);
        if to_consume == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.head as usize) & mask;
        let first_len = to_consume.min(self.entries.len() - start);
        out[..first_len].copy_from_slice(&self.entries[start..start + first_len]);

        if first_len < to_consume {
            let second_len = to_consume - first_len;
            out[first_len..to_consume].copy_from_slice(&self.entries[..second_len]);
        }

        self.head = self.head.wrapping_add(to_consume as u32);
        to_consume
    }
}

/// Flag for copy-mode bind in AF_XDP (`XDP_COPY`).
pub const XDP_COPY: u16 = 1 << 1;

/// Flag for zero-copy mode bind in AF_XDP (`XDP_ZEROCOPY`).
pub const XDP_ZERO_COPY: u16 = 1 << 2;

/// Alias for `XDP_ZERO_COPY` matching kernel naming `XDP_ZEROCOPY`.
pub const XDP_ZEROCOPY: u16 = XDP_ZERO_COPY;

/// Bind flag (`XDP_USE_NEED_WAKEUP`, Linux 5.4+): the kernel sets
/// `XDP_RING_NEED_WAKEUP` in the fill and TX rings' flags when it must be
/// woken, so userspace can skip the syscall otherwise.
pub const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;

/// Bind flag (`XDP_USE_SG`, Linux 6.6+): multi-buffer frames, one frame over
/// several descriptors chained with `XDP_PKT_CONTD` (#542).
pub const XDP_USE_SG: u16 = 1 << 4;

/// Optional features to ask for at bind, each dropped again if the kernel
/// or driver refuses it (#542).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BindOpts {
    /// Try `XDP_USE_SG` first.
    pub sg: bool,
    /// Bind with `XDP_USE_NEED_WAKEUP`.
    pub need_wakeup: bool,
}

/// What a bind with `flags` that succeeded gives: the mode, and whether it
/// is multi-buffer and need-wakeup.
pub(crate) fn bind_outcome(flags: u16) -> (XskBindMode, bool, bool) {
    let mode = if flags & XDP_ZERO_COPY != 0 {
        XskBindMode::ZeroCopy
    } else {
        XskBindMode::Copy
    };
    (
        mode,
        flags & XDP_USE_SG != 0,
        flags & XDP_USE_NEED_WAKEUP != 0,
    )
}

/// Keep a refused bind's error for the report: only the plain (no
/// multi-buffer) attempt of each mode counts, as `XDP_USE_SG` alone being
/// refused says nothing about the mode.
pub(crate) fn note_bind_error(
    flags: u16,
    err: io::Error,
    zero_copy: &mut Option<io::Error>,
    copy: &mut Option<io::Error>,
) {
    if flags & XDP_USE_SG != 0 {
        return;
    }
    if flags & XDP_ZERO_COPY != 0 {
        *zero_copy = Some(err);
    } else {
        *copy = Some(err);
    }
}

/// Why zero-copy is not in use on a socket bound in `mode`, when a
/// zero-copy bind was tried and refused with `zero_copy`.
pub(crate) fn zero_copy_refusal(
    mode: XskBindMode,
    zero_copy: Option<&io::Error>,
) -> Option<String> {
    match mode {
        XskBindMode::ZeroCopy => None,
        _ => zero_copy.map(ToString::to_string),
    }
}

/// The `sxdp_flags` to try, in order, for a bind: zero-copy before copy
/// (as `try_zero_copy`/`try_copy` allow), each with `XDP_USE_SG` first when
/// `opts.sg`, every one with `XDP_USE_NEED_WAKEUP` when `opts.need_wakeup`.
pub(crate) fn bind_attempts(try_zero_copy: bool, try_copy: bool, opts: BindOpts) -> Vec<u16> {
    let wake = if opts.need_wakeup {
        XDP_USE_NEED_WAKEUP
    } else {
        0
    };
    let mut v = Vec::with_capacity(4);
    for (base, on) in [(XDP_ZERO_COPY, try_zero_copy), (XDP_COPY, try_copy)] {
        if !on {
            continue;
        }
        if opts.sg {
            v.push(base + XDP_USE_SG + wake);
        }
        v.push(base + wake);
    }
    v
}

/// An error with what was being done in front, its cause kept as the
/// source so [`os_errno`] still finds the errno.
#[derive(Debug)]
struct Context {
    what: String,
    source: io::Error,
}

impl std::fmt::Display for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.what, self.source)
    }
}

impl std::error::Error for Context {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// `e` with `what` in front ("queue 3: ..."), of the same kind, its errno
/// still reachable through [`os_errno`].
pub fn with_context(what: impl Into<String>, e: io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        Context {
            what: what.into(),
            source: e,
        },
    )
}

/// The OS errno of `e`, or of the error [`with_context`] wrapped in it.
pub fn os_errno(e: &io::Error) -> Option<i32> {
    e.raw_os_error().or_else(|| {
        e.get_ref()
            .and_then(|i| i.downcast_ref::<Context>())
            .and_then(|c| os_errno(&c.source))
    })
}

/// Whether `e` is `EBUSY`: an AF_XDP queue still held, as by a socket closed
/// moments ago (the kernel frees its queue asynchronously), and not a
/// refused mode.
pub fn is_busy(e: &io::Error) -> bool {
    os_errno(e) == Some(libc::EBUSY)
}

/// How a busy (`EBUSY`) AF_XDP bind is retried ([`retry_busy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusyRetry {
    /// Calls in all, the first included (at least one is made).
    pub tries: u32,
    /// Wait between calls.
    pub pause: std::time::Duration,
    /// No call starts after this (a pause that would end past it is not
    /// taken), whatever `tries` is left.
    pub deadline: Option<std::time::Instant>,
}

impl BusyRetry {
    /// Startup: about a second per queue.
    pub const STARTUP: Self = Self {
        tries: 10,
        pause: std::time::Duration::from_millis(100),
        deadline: None,
    };

    /// The same with one call only: for zero-copy on later queues once one
    /// queue had to fall back to copy because zero-copy stayed busy.
    pub fn once(&self) -> Self {
        Self { tries: 1, ..*self }
    }
}

/// The longest single sleep in [`retry_busy`]: `stop` is checked at least
/// this often.
const BUSY_SLICE: std::time::Duration = std::time::Duration::from_millis(10);

/// Call `f` until it returns anything but `EBUSY`, as `r` allows: at least
/// once, and again only while tries are left, `stop()` is false and the
/// next call would start before `r.deadline`. Sleeps `r.pause` in slices of
/// at most 10 ms, checking `stop()` between them; a stop returns
/// `ErrorKind::Interrupted` ("yipd is stopping"). Out of tries or time, the
/// last `EBUSY` is returned, errno kept. Shared by every AF_XDP bind that
/// can meet a queue still being freed: startup, and switching modes at run
/// time.
pub fn retry_busy<T>(
    r: &BusyRetry,
    stop: &dyn Fn() -> bool,
    mut f: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let stopping = || io::Error::new(io::ErrorKind::Interrupted, "yipd is stopping");
    let mut left = r.tries.max(1);
    loop {
        let e = match f() {
            Err(e) if is_busy(&e) => e,
            res => return res,
        };
        left -= 1;
        let now = std::time::Instant::now();
        if left == 0 || r.deadline.is_some_and(|d| now + r.pause >= d) {
            return Err(e);
        }
        if stop() {
            return Err(stopping());
        }
        let wake = now + r.pause;
        loop {
            let now = std::time::Instant::now();
            if now >= wake {
                break;
            }
            std::thread::sleep((wake - now).min(BUSY_SLICE));
            if stop() {
                return Err(stopping());
            }
        }
    }
}

/// How a run of bind attempts ended ([`try_binds`]).
#[derive(Debug)]
pub(crate) enum BindTry {
    /// Bound with these flags.
    Bound(u16),
    /// `EBUSY`: the queue is still held (the kernel frees a closed socket's
    /// queue asynchronously). Not a refusal of the mode, so no weaker
    /// attempt follows; the caller retries the whole bind.
    Busy(io::Error),
    /// Every attempt was refused; the errors are in the notes.
    Refused,
}

/// Try `attempts` in order with `bind` (an `Err` carries the attempt's OS
/// error), noting refusals ([`note_bind_error`]) and stopping at the first
/// success or at `EBUSY`.
pub(crate) fn try_binds(
    attempts: &[u16],
    bind: &mut dyn FnMut(u16) -> io::Result<()>,
    zero_copy: &mut Option<io::Error>,
    copy: &mut Option<io::Error>,
) -> BindTry {
    for &flags in attempts {
        match bind(flags) {
            Ok(()) => return BindTry::Bound(flags),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => return BindTry::Busy(e),
            Err(e) => note_bind_error(flags, e, zero_copy, copy),
        }
    }
    BindTry::Refused
}

/// Linux internal errno for unsupported operation (`ENOTSUPP`).
pub const ENOTSUPP: i32 = 524;

/// Socket option for querying AF_XDP socket drop and queue telemetry (`SOL_XDP`, `XDP_STATISTICS`).
pub const XDP_STATISTICS: libc::c_int = 7;

/// Low-level kernel `struct xdp_statistics` layout.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct KernelXdpStatistics {
    rx_dropped: u64,
    rx_invalid_descs: u64,
    tx_invalid_descs: u64,
    rx_ring_full: u64,
    rx_fill_ring_empty_descs: u64,
    tx_ring_empty_descs: u64,
}

/// AF_XDP socket drop and queue telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpStatistics {
    /// Packets dropped for reasons other than RX ring being full.
    pub rx_dropped: u64,
    /// Descriptors with invalid chunk address or length received in RX ring.
    pub rx_invalid_descs: u64,
    /// Descriptors with invalid chunk address or length submitted to TX ring.
    pub tx_invalid_descs: u64,
    /// Packets dropped because the RX ring was full.
    pub rx_ring_full: u64,
    /// Packets dropped because the UMEM fill ring was empty when an incoming packet arrived.
    pub rx_fill_ring_empty_descs: u64,
    /// Packets dropped because the TX ring was empty.
    pub tx_ring_empty_descs: u64,
}

/// The operational mode for AF_XDP binding, with automatic fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XskBindMode {
    /// Hardware/driver zero-copy mode directly to NIC ring.
    ZeroCopy,
    /// Kernel copy mode (skb copy into UMEM, used in cloud VMs).
    Copy,
    /// Graceful portable fallback using standard recvmmsg/sendmmsg socket I/O.
    FallbackRecvmmsg,
}

impl std::fmt::Display for XskBindMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCopy => write!(f, "zero-copy"),
            Self::Copy => write!(f, "copy"),
            Self::FallbackRecvmmsg => write!(f, "fallback-recvmmsg"),
        }
    }
}

/// Descriptor for AF_XDP packets in RX and TX rings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XskDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u32,
}

impl XskDesc {
    /// Creates a new `XskDesc` with the specified address, length, and flags.
    pub const fn new(addr: u64, len: u32, flags: u32) -> Self {
        Self { addr, len, flags }
    }
}

/// Circular descriptor ring for AF_XDP RX packets.
#[derive(Debug, Clone)]
pub struct RxRing {
    entries: Vec<XskDesc>,
    capacity: u32,
    head: u32,
    tail: u32,
}

impl RxRing {
    /// Creates a new RX ring with `capacity` descriptors. `capacity` must be a power of two.
    pub fn new(capacity: u32) -> Self {
        assert!(
            capacity > 0 && capacity.is_power_of_two(),
            "RxRing capacity must be a power of two, got {capacity}"
        );
        Self {
            entries: vec![XskDesc::default(); capacity as usize],
            capacity,
            head: 0,
            tail: 0,
        }
    }

    /// Maximum number of descriptors the ring can hold.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Number of descriptors currently queued in the ring.
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` if the ring has no queued descriptors.
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns `true` if the ring is at maximum capacity.
    pub fn is_full(&self) -> bool {
        self.len() >= self.capacity as usize
    }

    /// Enqueues a descriptor into the RX ring. Returns `false` if full.
    pub fn produce(&mut self, desc: XskDesc) -> bool {
        if self.is_full() {
            return false;
        }
        let idx = (self.tail as usize) & ((self.capacity - 1) as usize);
        self.entries[idx] = desc;
        self.tail = self.tail.wrapping_add(1);
        true
    }

    /// Enqueues a batch of descriptors into the RX ring. Returns count enqueued.
    pub fn produce_batch(&mut self, descs: &[XskDesc]) -> usize {
        let available = (self.capacity as usize).saturating_sub(self.len());
        let to_produce = descs.len().min(available);
        if to_produce == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.tail as usize) & mask;
        let first_len = to_produce.min(self.entries.len() - start);
        self.entries[start..start + first_len].copy_from_slice(&descs[..first_len]);

        if first_len < to_produce {
            let second_len = to_produce - first_len;
            self.entries[..second_len].copy_from_slice(&descs[first_len..to_produce]);
        }

        self.tail = self.tail.wrapping_add(to_produce as u32);
        to_produce
    }

    /// Dequeues a descriptor from the RX ring.
    pub fn consume(&mut self) -> Option<XskDesc> {
        if self.is_empty() {
            return None;
        }
        let idx = (self.head as usize) & ((self.capacity - 1) as usize);
        let desc = self.entries[idx];
        self.head = self.head.wrapping_add(1);
        Some(desc)
    }

    /// Dequeues up to `out.len()` descriptors into `out`. Returns count dequeued.
    pub fn consume_batch(&mut self, out: &mut [XskDesc]) -> usize {
        let available = self.len();
        let to_consume = out.len().min(available);
        if to_consume == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.head as usize) & mask;
        let first_len = to_consume.min(self.entries.len() - start);
        out[..first_len].copy_from_slice(&self.entries[start..start + first_len]);

        if first_len < to_consume {
            let second_len = to_consume - first_len;
            out[first_len..to_consume].copy_from_slice(&self.entries[..second_len]);
        }

        self.head = self.head.wrapping_add(to_consume as u32);
        to_consume
    }
}

/// Circular descriptor ring for AF_XDP TX packets.
#[derive(Debug, Clone)]
pub struct TxRing {
    entries: Vec<XskDesc>,
    capacity: u32,
    head: u32,
    tail: u32,
}

impl TxRing {
    /// Creates a new TX ring with `capacity` descriptors. `capacity` must be a power of two.
    pub fn new(capacity: u32) -> Self {
        assert!(
            capacity > 0 && capacity.is_power_of_two(),
            "TxRing capacity must be a power of two, got {capacity}"
        );
        Self {
            entries: vec![XskDesc::default(); capacity as usize],
            capacity,
            head: 0,
            tail: 0,
        }
    }

    /// Maximum number of descriptors the ring can hold.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Number of descriptors currently queued in the ring.
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// Returns `true` if the ring has no queued descriptors.
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns `true` if the ring is at maximum capacity.
    pub fn is_full(&self) -> bool {
        self.len() >= self.capacity as usize
    }

    /// Enqueues a descriptor into the TX ring. Returns `false` if full.
    pub fn produce(&mut self, desc: XskDesc) -> bool {
        if self.is_full() {
            return false;
        }
        let idx = (self.tail as usize) & ((self.capacity - 1) as usize);
        self.entries[idx] = desc;
        self.tail = self.tail.wrapping_add(1);
        true
    }

    /// Enqueues a batch of descriptors into the TX ring. Returns count enqueued.
    pub fn produce_batch(&mut self, descs: &[XskDesc]) -> usize {
        let available = (self.capacity as usize).saturating_sub(self.len());
        let to_produce = descs.len().min(available);
        if to_produce == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.tail as usize) & mask;
        let first_len = to_produce.min(self.entries.len() - start);
        self.entries[start..start + first_len].copy_from_slice(&descs[..first_len]);

        if first_len < to_produce {
            let second_len = to_produce - first_len;
            self.entries[..second_len].copy_from_slice(&descs[first_len..to_produce]);
        }

        self.tail = self.tail.wrapping_add(to_produce as u32);
        to_produce
    }

    /// Dequeues a descriptor from the TX ring.
    pub fn consume(&mut self) -> Option<XskDesc> {
        if self.is_empty() {
            return None;
        }
        let idx = (self.head as usize) & ((self.capacity - 1) as usize);
        let desc = self.entries[idx];
        self.head = self.head.wrapping_add(1);
        Some(desc)
    }

    /// Dequeues up to `out.len()` descriptors into `out`. Returns count dequeued.
    pub fn consume_batch(&mut self, out: &mut [XskDesc]) -> usize {
        let available = self.len();
        let to_consume = out.len().min(available);
        if to_consume == 0 {
            return 0;
        }

        let mask = (self.capacity - 1) as usize;
        let start = (self.head as usize) & mask;
        let first_len = to_consume.min(self.entries.len() - start);
        out[..first_len].copy_from_slice(&self.entries[start..start + first_len]);

        if first_len < to_consume {
            let second_len = to_consume - first_len;
            out[first_len..to_consume].copy_from_slice(&self.entries[..second_len]);
        }

        self.head = self.head.wrapping_add(to_consume as u32);
        to_consume
    }
}

/// RAII helper ensuring raw file descriptors are closed if initialization fails early.
struct AutoCloseFd(RawFd);

impl AutoCloseFd {
    fn into_raw(mut self) -> RawFd {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

impl Drop for AutoCloseFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an open file descriptor owned by `AutoCloseFd`.
            // Closing it releases OS resources upon early return or failure.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// `socket(2)` reports failure with a negative descriptor; 0 is a valid fd.
fn socket_failed(fd: RawFd) -> bool {
    fd < 0
}

/// The `socket(2)` type of an AF_XDP socket: raw, not inherited across exec.
fn xsk_socket_type() -> libc::c_int {
    // Disjoint bits: `+` is `|` here.
    libc::SOCK_RAW + libc::SOCK_CLOEXEC
}

#[cfg(test)]
mod xsk_socket_type_tests {
    use super::xsk_socket_type;

    #[test]
    fn xsk_socket_is_raw_and_close_on_exec() {
        assert_eq!(xsk_socket_type(), libc::SOCK_RAW | libc::SOCK_CLOEXEC);
    }
}

/// `setsockopt(2)` and `bind(2)` return 0 on success and -1 on failure.
fn sockopt_failed(ret: libc::c_int) -> bool {
    ret != 0
}

/// Whether `bind(2)` returned success (0; failure is -1 with errno set).
fn bind_succeeded(ret: libc::c_int) -> bool {
    ret == 0
}

/// `if_nametoindex(3)` returns 0 when no interface has that name.
fn no_such_interface(ifindex: u32) -> bool {
    ifindex == 0
}

/// Parsed driver and emulation flags for AF_XDP mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XskModeFlags {
    pub try_zero_copy: bool,
    pub try_copy: bool,
}

/// Parses an optional mode string into operational flags.
pub fn parse_xsk_mode_flags(mode: Option<&str>) -> XskModeFlags {
    let normalized = mode.map(|m| m.trim().to_ascii_lowercase());
    let try_zero_copy = !matches!(normalized.as_deref(), Some("generic"));
    let try_copy = !matches!(normalized.as_deref(), Some("native") | Some("offload"));
    XskModeFlags {
        try_zero_copy,
        try_copy,
    }
}

/// AF_XDP socket with three-tier opportunistic fallback engine.
pub struct XskSocket {
    fd: RawFd,
    mode: XskBindMode,
    /// Bound with `XDP_USE_SG` (#542).
    sg: bool,
    /// Bound with `XDP_USE_NEED_WAKEUP`.
    need_wakeup: bool,
    /// Why a zero-copy bind that was tried was refused, when the socket
    /// ended up in copy mode (#540).
    zero_copy_refused: Option<String>,
    rx_ring: RxRing,
    tx_ring: TxRing,
    fill_ring: FillRing,
    comp_ring: CompletionRing,
    filter: Option<crate::bpf::XdpRedirectFilter>,
}

impl XskSocket {
    /// Attempts opportunistic binding of an AF_XDP socket.
    ///
    /// Fallback order:
    /// 1. Zero-Copy mode (`XskBindMode::ZeroCopy`)
    /// 2. Copy mode (`XskBindMode::Copy`)
    /// 3. Portable recvmmsg fallback (`XskBindMode::FallbackRecvmmsg`)
    ///
    /// If running unprivileged or kernel lacks AF_XDP, cleanly returns `FallbackRecvmmsg`.
    pub fn bind_opportunistic(ifname: &str, queue_id: u32, umem: &UmemPool) -> io::Result<Self> {
        Self::bind_with_mode(ifname, queue_id, umem, None)
    }

    /// Attempts binding of an AF_XDP socket with an explicit operational mode.
    ///
    /// - `"generic"`: enforces `XDP_COPY` mode directly without attempting hardware zero-copy.
    /// - `"native"` or `"offload"`: enforces `XDP_ZERO_COPY` mode directly without falling back to copy.
    /// - `"auto"` or `None`: opportunistic fallback from `XDP_ZERO_COPY` to `XDP_COPY` to `FallbackRecvmmsg`.
    pub fn bind_with_mode(
        ifname: &str,
        queue_id: u32,
        umem: &UmemPool,
        mode: Option<&str>,
    ) -> io::Result<Self> {
        Ok(Self::try_bind_with_mode(ifname, queue_id, umem, mode)
            .unwrap_or_else(|_| Self::fallback()))
    }

    /// Like [`Self::bind_with_mode`], but returns the step that failed and its
    /// OS error instead of a silent `FallbackRecvmmsg` socket, so a caller can
    /// say why AF_XDP is not in use (#529).
    pub fn try_bind_with_mode(
        ifname: &str,
        queue_id: u32,
        umem: &UmemPool,
        mode: Option<&str>,
    ) -> io::Result<Self> {
        Self::bind_inner(
            ifname,
            queue_id,
            umem,
            mode,
            UMEM_RING_SIZE,
            BindOpts::default(),
            &mut |_| Ok(()),
        )
    }

    /// Bind with all four rings of `ring_size` entries, calling `before_bind` with the socket
    /// fd once the rings are sized and before `bind(2)`: the kernel only lets the rings be
    /// mapped (`mmap` on the socket) before the socket is bound (#531). `opts` adds
    /// multi-buffer and need-wakeup, each tried first and dropped if refused
    /// ([`bind_attempts`]).
    pub(crate) fn bind_inner(
        ifname: &str,
        queue_id: u32,
        umem: &UmemPool,
        mode: Option<&str>,
        ring_size: u32,
        opts: BindOpts,
        before_bind: &mut dyn FnMut(RawFd) -> io::Result<()>,
    ) -> io::Result<Self> {
        // Each caller reads errno with `io::Error::last_os_error()` straight
        // after the failing call, before anything that allocates (a
        // `format!`) can overwrite it, and only then names the step.
        fn step(what: &str, err: io::Error) -> io::Error {
            io::Error::new(err.kind(), format!("{what}: {err}"))
        }

        // SAFETY: Calling `socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0)` requests a raw AF_XDP socket
        // from the kernel (not inherited across exec).
        // It requires no initialized pointers or preconditions.
        let fd = unsafe { libc::socket(libc::AF_XDP, xsk_socket_type(), 0) };
        if socket_failed(fd) {
            let err = io::Error::last_os_error();
            return Err(step("socket(AF_XDP)", err));
        }

        let sock_guard = AutoCloseFd(fd);

        // 1. Configure UMEM registration
        let mr = libc::xdp_umem_reg {
            addr: umem.area_ptr() as u64,
            len: umem.size() as u64,
            chunk_size: umem.chunk_size() as u32,
            headroom: 0,
            flags: 0,
            tx_metadata_len: 0,
        };

        // SAFETY: `fd` is a valid open AF_XDP socket. `mr` is a stack-local `xdp_umem_reg`
        // initialized with valid UMEM memory bounds and chunk parameters. The memory region
        // is guaranteed valid by `umem`. Size passed matches `sizeof(xdp_umem_reg)`.
        let ret_umem = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_UMEM_REG,
                std::ptr::addr_of!(mr).cast::<libc::c_void>(),
                std::mem::size_of::<libc::xdp_umem_reg>() as libc::socklen_t,
            )
        };
        if sockopt_failed(ret_umem) {
            let err = io::Error::last_os_error();
            return Err(step("setsockopt(XDP_UMEM_REG)", err));
        }

        // 2. Configure Fill Ring
        // SAFETY: `fd` is an open AF_XDP socket. `ring_size` is a valid stack-local u32.
        // Size passed matches `sizeof(u32)`.
        let ret_fill = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_UMEM_FILL_RING,
                std::ptr::addr_of!(ring_size).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if sockopt_failed(ret_fill) {
            let err = io::Error::last_os_error();
            return Err(step("setsockopt(XDP_UMEM_FILL_RING)", err));
        }

        // 3. Configure Completion Ring
        // SAFETY: `fd` is an open AF_XDP socket. `ring_size` is a valid stack-local u32.
        // Size passed matches `sizeof(u32)`.
        let ret_comp = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_UMEM_COMPLETION_RING,
                std::ptr::addr_of!(ring_size).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if sockopt_failed(ret_comp) {
            let err = io::Error::last_os_error();
            return Err(step("setsockopt(XDP_UMEM_COMPLETION_RING)", err));
        }

        // 4. Configure RX Ring
        // SAFETY: `fd` is an open AF_XDP socket. `ring_size` is a valid stack-local u32.
        // Size passed matches `sizeof(u32)`.
        let ret_rx = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_RX_RING,
                std::ptr::addr_of!(ring_size).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if sockopt_failed(ret_rx) {
            let err = io::Error::last_os_error();
            return Err(step("setsockopt(XDP_RX_RING)", err));
        }

        // 5. Configure TX Ring
        // SAFETY: `fd` is an open AF_XDP socket. `ring_size` is a valid stack-local u32.
        // Size passed matches `sizeof(u32)`.
        let ret_tx = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_XDP,
                libc::XDP_TX_RING,
                std::ptr::addr_of!(ring_size).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if sockopt_failed(ret_tx) {
            let err = io::Error::last_os_error();
            return Err(step("setsockopt(XDP_TX_RING)", err));
        }

        // 6. Resolve network interface index
        let c_ifname = match CString::new(ifname) {
            Ok(c) => c,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("interface name {ifname:?} contains a NUL byte"),
                ))
            }
        };

        // SAFETY: `c_ifname` is a valid null-terminated C string.
        let ifindex = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) };
        if no_such_interface(ifindex) {
            let err = io::Error::last_os_error();
            return Err(step(&format!("interface {ifname:?}"), err));
        }

        let mode_flags = parse_xsk_mode_flags(mode);
        let try_zero_copy = mode_flags.try_zero_copy;
        let try_copy = mode_flags.try_copy;

        let mut sxdp: libc::sockaddr_xdp = unsafe {
            // SAFETY: zeroing a C struct with POD fields is safe.
            std::mem::zeroed()
        };
        sxdp.sxdp_family = libc::AF_XDP as u16;
        sxdp.sxdp_ifindex = ifindex;
        sxdp.sxdp_queue_id = queue_id;
        sxdp.sxdp_shared_umem_fd = 0;

        before_bind(fd)?;

        // The plain (no multi-buffer) zero-copy bind's error, kept so a
        // failed copy-mode fallback can report both.
        let mut zero_copy_err: Option<io::Error> = None;
        let mut copy_err: Option<io::Error> = None;

        // 7. Bind: zero-copy, then copy, each with multi-buffer first. EBUSY
        // (the queue not yet freed) is returned as is, with its errno, for
        // the caller to retry: falling to a weaker attempt would silently
        // lose zero-copy or multi-buffer on a queue that is only busy.
        let attempts = bind_attempts(try_zero_copy, try_copy, opts);
        let mut bind = |flags: u16| {
            sxdp.sxdp_flags = flags;
            // SAFETY: `fd` is an open AF_XDP socket. `sxdp` is a valid stack-local sockaddr_xdp.
            // Size passed matches `sizeof(sockaddr_xdp)`. A refused bind leaves the socket
            // unbound, so the next attempt starts from the same state.
            let rc = unsafe {
                libc::bind(
                    fd,
                    std::ptr::addr_of!(sxdp).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_xdp>() as libc::socklen_t,
                )
            };
            if bind_succeeded(rc) {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        match try_binds(&attempts, &mut bind, &mut zero_copy_err, &mut copy_err) {
            BindTry::Bound(flags) => {
                // `sg` follows this attempt's flags only. The kernel can be
                // more permissive: `xp_assign_dev` sets the UMEM's SG flag
                // before it refuses a multi-buffer zero-copy bind and never
                // clears it, so a plain bind after that leaves the kernel
                // socket multi-buffer while we record single-buffer. That is
                // harmless: single-buffer is the stricter side (one TX
                // segment per frame, and the filter redirects only frames
                // that fit one chunk), and recording multi-buffer instead
                // would be wrong when the refusal came before that flag.
                let (mode, sg, need_wakeup) = bind_outcome(flags);
                let fd = sock_guard.into_raw();
                return Ok(Self {
                    fd,
                    mode,
                    sg,
                    need_wakeup,
                    zero_copy_refused: zero_copy_refusal(mode, zero_copy_err.as_ref()),
                    rx_ring: RxRing::new(UMEM_RING_SIZE),
                    tx_ring: TxRing::new(UMEM_RING_SIZE),
                    fill_ring: FillRing::new(UMEM_RING_SIZE),
                    comp_ring: CompletionRing::new(UMEM_RING_SIZE),
                    filter: None,
                });
            }
            BindTry::Busy(e) => return Err(e),
            BindTry::Refused => {}
        }

        if let Some(copy_err) = copy_err {
            let what = format!("bind(AF_XDP, {ifname} queue {queue_id}, copy)");
            return Err(match zero_copy_err {
                Some(zc) => io::Error::new(
                    copy_err.kind(),
                    format!("{what}: {copy_err} (zero-copy bind failed first: {zc})"),
                ),
                None => step(&what, copy_err),
            });
        }

        // Only zero-copy was asked for, and it failed.
        match zero_copy_err {
            Some(zc) => Err(step(
                &format!("bind(AF_XDP, {ifname} queue {queue_id}, zero-copy)"),
                zc,
            )),
            // `parse_xsk_mode_flags` always selects at least one mode; if it
            // ever selects none, say which flags it returned.
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "bind(AF_XDP, {ifname} queue {queue_id}): no bind mode selected for \
                     xdp_mode {mode:?} (try_zero_copy={try_zero_copy}, try_copy={try_copy})"
                ),
            )),
        }
    }

    /// Creates a fallback socket instance in `FallbackRecvmmsg` mode without an active AF_XDP socket.
    pub fn fallback() -> Self {
        Self {
            fd: -1,
            mode: XskBindMode::FallbackRecvmmsg,
            sg: false,
            need_wakeup: false,
            zero_copy_refused: None,
            rx_ring: RxRing::new(UMEM_RING_SIZE),
            tx_ring: TxRing::new(UMEM_RING_SIZE),
            fill_ring: FillRing::new(UMEM_RING_SIZE),
            comp_ring: CompletionRing::new(UMEM_RING_SIZE),
            filter: None,
        }
    }

    /// The active bind mode of this socket (ZeroCopy, Copy, or FallbackRecvmmsg).
    pub fn mode(&self) -> XskBindMode {
        self.mode
    }

    /// Whether the socket was bound with `XDP_USE_SG` (multi-buffer frames).
    pub fn multi_buffer(&self) -> bool {
        self.sg
    }

    /// Whether the socket was bound with `XDP_USE_NEED_WAKEUP`.
    pub fn need_wakeup(&self) -> bool {
        self.need_wakeup
    }

    /// The error a zero-copy bind was refused with, when the socket fell
    /// back to copy mode. A driver with zero-copy support still refuses it
    /// when, for one, the MTU does not fit one UMEM frame; where that limit
    /// lies depends on the driver (ENA refused zero-copy at MTU 9001).
    pub fn zero_copy_refused(&self) -> Option<&str> {
        self.zero_copy_refused.as_deref()
    }

    /// The raw file descriptor of the underlying AF_XDP socket, or -1 in fallback mode.
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Queries low-level AF_XDP socket statistics from the kernel via `SOL_XDP` `XDP_STATISTICS`.
    ///
    /// If the socket is running in fallback mode (`fd < 0`), returns zeroed statistics.
    pub fn statistics(&self) -> io::Result<XdpStatistics> {
        if self.fd < 0 {
            return Ok(XdpStatistics::default());
        }

        let mut kstats = KernelXdpStatistics::default();
        let mut optlen = std::mem::size_of::<KernelXdpStatistics>() as libc::socklen_t;

        // SAFETY: `self.fd` is an open AF_XDP socket descriptor. `kstats` is a stack-local
        // POD struct, and `optlen` specifies the exact capacity of the struct.
        let ret = unsafe {
            libc::getsockopt(
                self.fd,
                libc::SOL_XDP,
                XDP_STATISTICS,
                std::ptr::addr_of_mut!(kstats).cast::<libc::c_void>(),
                std::ptr::addr_of_mut!(optlen),
            )
        };

        if ret != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(XdpStatistics {
            rx_dropped: kstats.rx_dropped,
            rx_invalid_descs: kstats.rx_invalid_descs,
            tx_invalid_descs: kstats.tx_invalid_descs,
            rx_ring_full: kstats.rx_ring_full,
            rx_fill_ring_empty_descs: kstats.rx_fill_ring_empty_descs,
            tx_ring_empty_descs: kstats.tx_ring_empty_descs,
        })
    }

    /// Mutable reference to the socket's RX ring buffer.
    pub fn rx_ring_mut(&mut self) -> &mut RxRing {
        &mut self.rx_ring
    }

    /// Mutable reference to the socket's TX ring buffer.
    pub fn tx_ring_mut(&mut self) -> &mut TxRing {
        &mut self.tx_ring
    }

    /// Immutable reference to the socket's RX ring buffer.
    pub fn rx_ring(&self) -> &RxRing {
        &self.rx_ring
    }

    /// Immutable reference to the socket's TX ring buffer.
    pub fn tx_ring(&self) -> &TxRing {
        &self.tx_ring
    }

    /// Mutable reference to the socket's fill ring buffer.
    pub fn fill_ring_mut(&mut self) -> &mut FillRing {
        &mut self.fill_ring
    }

    /// Immutable reference to the socket's fill ring buffer.
    pub fn fill_ring(&self) -> &FillRing {
        &self.fill_ring
    }

    /// Mutable reference to the socket's completion ring buffer.
    pub fn comp_ring_mut(&mut self) -> &mut CompletionRing {
        &mut self.comp_ring
    }

    /// Immutable reference to the socket's completion ring buffer.
    pub fn comp_ring(&self) -> &CompletionRing {
        &self.comp_ring
    }

    /// Reference to the attached eBPF redirect filter, if active.
    pub fn filter(&self) -> Option<&crate::bpf::XdpRedirectFilter> {
        self.filter.as_ref()
    }

    /// Mutable reference to the attached eBPF redirect filter, if active.
    pub fn filter_mut(&mut self) -> Option<&mut crate::bpf::XdpRedirectFilter> {
        self.filter.as_mut()
    }

    /// Opportunistically attaches an eBPF XDP redirect filter steering incoming UDP traffic
    /// for `listen_port` on `ifname` into this socket's RX ring.
    pub fn attach_bpf_filter(
        &mut self,
        ifname: &str,
        listen_port: u16,
        queue_id: u32,
    ) -> crate::bpf::BpfFilterStatus {
        self.attach_bpf_filter_with_flags(ifname, listen_port, queue_id, 0)
    }

    /// Opportunistically attaches an eBPF XDP redirect filter steering incoming UDP traffic
    /// for `listen_port` on `ifname` into this socket's RX ring with explicit flags.
    pub fn attach_bpf_filter_with_flags(
        &mut self,
        ifname: &str,
        listen_port: u16,
        queue_id: u32,
        flags: u32,
    ) -> crate::bpf::BpfFilterStatus {
        if self.fd < 0 {
            return crate::bpf::BpfFilterStatus::Unsupported;
        }
        match crate::bpf::XdpRedirectFilter::load_and_attach_with_flags(
            ifname,
            listen_port,
            queue_id,
            self.fd,
            flags,
        ) {
            Ok(f) => {
                let prog_fd = f.prog_fd();
                self.filter = Some(f);
                crate::bpf::BpfFilterStatus::Attached(prog_fd)
            }
            Err(status) => status,
        }
    }

    /// Opportunistically attaches a multi-queue eBPF XDP redirect filter steering incoming UDP traffic
    /// for `listen_port` on `ifname` across multiple RX queues into core-pinned AF_XDP rings.
    pub fn attach_bpf_filter_multi_queue(
        &mut self,
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
    ) -> crate::bpf::BpfFilterStatus {
        self.attach_bpf_filter_multi_queue_with_flags(ifname, listen_port, queue_fds, 0)
    }

    /// Opportunistically attaches a multi-queue eBPF XDP redirect filter steering incoming UDP traffic
    /// for `listen_port` on `ifname` across multiple RX queues into core-pinned AF_XDP rings with flags.
    pub fn attach_bpf_filter_multi_queue_with_flags(
        &mut self,
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
    ) -> crate::bpf::BpfFilterStatus {
        if self.fd < 0 {
            return crate::bpf::BpfFilterStatus::Unsupported;
        }
        match crate::bpf::XdpRedirectFilter::load_multi_queue_with_flags(
            ifname,
            listen_port,
            queue_fds,
            flags,
        ) {
            Ok(f) => {
                let prog_fd = f.prog_fd();
                self.filter = Some(f);
                crate::bpf::BpfFilterStatus::Attached(prog_fd)
            }
            Err(status) => status,
        }
    }

    /// Sets or updates the socket file descriptor for a specific queue ID in the attached BPF filter.
    pub fn set_bpf_filter_queue_socket(&mut self, queue_id: u32, xsk_fd: RawFd) -> io::Result<()> {
        match self.filter.as_mut() {
            Some(filter) => filter.set_socket_for_queue(queue_id, xsk_fd),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no BPF filter attached to socket",
            )),
        }
    }

    /// Binds multiple AF_XDP sockets across `queue_ids` for the given interface and UMEM pool.
    ///
    /// Returns a list of `(queue_id, XskSocket)` pairs. If binding fails for a queue,
    /// a socket in fallback mode is returned for that queue.
    pub fn bind_multi_queue(
        ifname: &str,
        queue_ids: &[u32],
        umem: &UmemPool,
    ) -> io::Result<Vec<(u32, Self)>> {
        Self::bind_multi_queue_with_mode(ifname, queue_ids, umem, None)
    }

    /// Binds multiple AF_XDP sockets across `queue_ids` for the given interface and UMEM pool with mode.
    pub fn bind_multi_queue_with_mode(
        ifname: &str,
        queue_ids: &[u32],
        umem: &UmemPool,
        mode: Option<&str>,
    ) -> io::Result<Vec<(u32, Self)>> {
        let mut sockets = Vec::with_capacity(queue_ids.len());
        for &qid in queue_ids {
            let sock = Self::bind_with_mode(ifname, qid, umem, mode)?;
            sockets.push((qid, sock));
        }
        Ok(sockets)
    }
}

impl Drop for XskSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an open AF_XDP socket descriptor exclusively owned by
            // this `XskSocket`. Closing it releases the kernel socket resources.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `stop` for [`retry_busy`] that never says stop, and fails the test
    /// when asked far more often than any retry here needs, so a pause that
    /// never ends does not hang it.
    pub(super) fn never_stop() -> impl Fn() -> bool {
        let asked = std::cell::Cell::new(0u32);
        move || {
            asked.set(asked.get() + 1);
            assert!(asked.get() <= 1_000, "retry_busy never ends its pause");
            false
        }
    }

    #[test]
    fn busy_binds_are_retried_a_bounded_number_of_times() {
        use std::time::{Duration, Instant};
        let r = |tries| BusyRetry {
            tries,
            pause: Duration::ZERO,
            deadline: None,
        };
        let go = never_stop();
        let e = |n| io::Error::from_raw_os_error(n);
        let mut calls = 0;
        let res: io::Result<()> = retry_busy(&r(3), &go, || {
            calls += 1;
            Err(e(libc::EBUSY))
        });
        assert!(is_busy(&res.unwrap_err()), "the last EBUSY, errno kept");
        assert_eq!(calls, 3, "gives up after `tries`");
        let mut calls = 0;
        let res = retry_busy(&r(5), &go, || {
            calls += 1;
            if calls < 3 {
                Err(e(libc::EBUSY))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(res.unwrap(), 3);
        let mut calls = 0;
        let res: io::Result<()> = retry_busy(&r(5), &go, || {
            calls += 1;
            Err(e(libc::EINVAL))
        });
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::EINVAL));
        assert_eq!(calls, 1, "anything but EBUSY is final");
        let mut calls = 0;
        let _ = retry_busy(&r(0), &go, || -> io::Result<()> {
            calls += 1;
            Err(e(libc::EBUSY))
        });
        assert_eq!(calls, 1, "at least once");
        assert_eq!(r(7).once().tries, 1);
        assert_eq!(BusyRetry::STARTUP.once().pause, BusyRetry::STARTUP.pause);
        // A stop ends it at once, as Interrupted.
        let mut calls = 0;
        let res: io::Result<()> = retry_busy(&r(9), &|| true, || {
            calls += 1;
            Err(e(libc::EBUSY))
        });
        let err = res.unwrap_err();
        assert_eq!((err.kind(), calls), (io::ErrorKind::Interrupted, 1));
        assert_eq!(err.to_string(), "yipd is stopping");
        // A stop during a pause: checked every slice, not after the pause.
        let stop_at = Instant::now() + Duration::from_millis(30);
        let t0 = Instant::now();
        let res: io::Result<()> = retry_busy(
            &BusyRetry {
                tries: 3,
                pause: Duration::from_secs(5),
                deadline: None,
            },
            &|| Instant::now() >= stop_at,
            || Err(e(libc::EBUSY)),
        );
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        // The deadline: no pause that would end past it.
        let mut calls = 0;
        let res: io::Result<()> = retry_busy(
            &BusyRetry {
                tries: 3,
                pause: Duration::from_millis(50),
                deadline: Some(Instant::now() + Duration::from_millis(20)),
            },
            &go,
            || {
                calls += 1;
                Err(e(libc::EBUSY))
            },
        );
        assert!(is_busy(&res.unwrap_err()));
        assert_eq!(calls, 1);
        // A deadline far off leaves the tries to `tries`.
        let mut calls = 0;
        let _ = retry_busy(
            &BusyRetry {
                tries: 3,
                pause: Duration::ZERO,
                deadline: Some(Instant::now() + Duration::from_secs(10)),
            },
            &go,
            || -> io::Result<()> {
                calls += 1;
                Err(e(libc::EBUSY))
            },
        );
        assert_eq!(calls, 3);
        // The pause is slept in full between tries.
        let t0 = Instant::now();
        let _ = retry_busy(
            &BusyRetry {
                tries: 2,
                pause: Duration::from_millis(30),
                deadline: None,
            },
            &go,
            || -> io::Result<()> { Err(e(libc::EBUSY)) },
        );
        assert!(
            t0.elapsed() >= Duration::from_millis(30),
            "{:?}",
            t0.elapsed()
        );
        // The errno survives added context, twice over.
        let w = with_context("queue 2", with_context("bind", e(libc::EBUSY)));
        assert_eq!(w.to_string(), format!("queue 2: bind: {}", e(libc::EBUSY)));
        assert_eq!(w.kind(), e(libc::EBUSY).kind());
        assert!(is_busy(&w));
        // Each layer names the next as its source, down to the OS error.
        let source = |e: &io::Error| -> Option<String> {
            std::error::Error::source(e).map(ToString::to_string)
        };
        assert_eq!(source(&w), Some(format!("bind: {}", e(libc::EBUSY))));
        assert_eq!(
            source(&with_context("bind", e(libc::EBUSY))),
            Some(e(libc::EBUSY).to_string())
        );
        assert_eq!(os_errno(&io::Error::other("no errno")), None);
        assert!(!is_busy(&with_context("q", e(libc::EINVAL))));
    }

    #[test]
    fn a_busy_queue_stops_the_bind_attempts_instead_of_weakening_them() {
        let e = |n| io::Error::from_raw_os_error(n);
        let attempts = [1u16, 2, 3, 4];
        // EBUSY on the first (strongest) attempt: no weaker one follows,
        // nothing is noted as a refusal, and the errno is kept.
        let mut tried = Vec::new();
        let (mut z, mut k) = (None, None);
        let r = try_binds(
            &attempts,
            &mut |f| {
                tried.push(f);
                Err(e(libc::EBUSY))
            },
            &mut z,
            &mut k,
        );
        assert!(matches!(&r, BindTry::Busy(b) if b.raw_os_error() == Some(libc::EBUSY)));
        assert_eq!(tried, vec![1]);
        assert!(z.is_none() && k.is_none());
        // A refusal falls through to the next attempt; EBUSY there stops.
        let mut tried = Vec::new();
        let r = try_binds(
            &attempts,
            &mut |f| {
                tried.push(f);
                Err(e(if f == 1 {
                    libc::EOPNOTSUPP
                } else {
                    libc::EBUSY
                }))
            },
            &mut z,
            &mut k,
        );
        assert!(matches!(r, BindTry::Busy(_)));
        assert_eq!(tried, vec![1, 2]);
        // The first success wins; every refusal before it is tried.
        let mut tried = Vec::new();
        let r = try_binds(
            &attempts,
            &mut |f| {
                tried.push(f);
                if f == 3 {
                    Ok(())
                } else {
                    Err(e(libc::EINVAL))
                }
            },
            &mut z,
            &mut k,
        );
        assert!(matches!(r, BindTry::Bound(3)));
        assert_eq!(tried, vec![1, 2, 3]);
        // All refused.
        let r = try_binds(&attempts, &mut |_| Err(e(libc::EINVAL)), &mut z, &mut k);
        assert!(matches!(r, BindTry::Refused));
        assert!(matches!(
            try_binds(&[], &mut |_| Ok(()), &mut z, &mut k),
            BindTry::Refused
        ));
    }

    #[test]
    fn bind_attempts_go_zero_copy_then_copy_each_with_multi_buffer_first() {
        let (zc, c, sg, nw) = (XDP_ZERO_COPY, XDP_COPY, XDP_USE_SG, XDP_USE_NEED_WAKEUP);
        let both = BindOpts {
            sg: true,
            need_wakeup: true,
        };
        assert_eq!(
            bind_attempts(true, true, both),
            vec![zc + sg + nw, zc + nw, c + sg + nw, c + nw]
        );
        assert_eq!(bind_attempts(false, true, both), vec![c + sg + nw, c + nw]);
        assert_eq!(
            bind_attempts(true, false, both),
            vec![zc + sg + nw, zc + nw]
        );
        assert_eq!(bind_attempts(true, true, BindOpts::default()), vec![zc, c]);
        let sg_only = BindOpts {
            sg: true,
            need_wakeup: false,
        };
        assert_eq!(bind_attempts(false, true, sg_only), vec![c + sg, c]);
        let nw_only = BindOpts {
            sg: false,
            need_wakeup: true,
        };
        assert_eq!(bind_attempts(true, false, nw_only), vec![zc + nw]);
        assert!(bind_attempts(false, false, both).is_empty());
        assert_eq!((XDP_USE_NEED_WAKEUP, XDP_USE_SG), (8, 16));
    }

    #[test]
    fn a_bind_reports_what_its_flags_asked_for_and_why_zero_copy_was_not_used() {
        let (zc, c, sg, nw) = (XDP_ZERO_COPY, XDP_COPY, XDP_USE_SG, XDP_USE_NEED_WAKEUP);
        assert_eq!(
            bind_outcome(zc + sg + nw),
            (XskBindMode::ZeroCopy, true, true)
        );
        assert_eq!(bind_outcome(zc), (XskBindMode::ZeroCopy, false, false));
        assert_eq!(bind_outcome(c + nw), (XskBindMode::Copy, false, true));
        assert_eq!(bind_outcome(c + sg), (XskBindMode::Copy, true, false));

        let e = |n| io::Error::from_raw_os_error(n);
        let (mut z, mut k) = (None, None);
        // A refused multi-buffer attempt is not kept.
        note_bind_error(zc + sg + nw, e(libc::EOPNOTSUPP), &mut z, &mut k);
        note_bind_error(c + sg + nw, e(libc::EOPNOTSUPP), &mut z, &mut k);
        assert!(z.is_none() && k.is_none());
        note_bind_error(zc + nw, e(libc::EINVAL), &mut z, &mut k);
        assert_eq!(
            z.as_ref().and_then(io::Error::raw_os_error),
            Some(libc::EINVAL)
        );
        assert!(k.is_none());
        note_bind_error(c, e(libc::EBUSY), &mut z, &mut k);
        assert_eq!(
            k.as_ref().and_then(io::Error::raw_os_error),
            Some(libc::EBUSY)
        );
        assert_eq!(
            z.as_ref().and_then(io::Error::raw_os_error),
            Some(libc::EINVAL)
        );

        let refused = e(libc::EINVAL);
        assert_eq!(
            zero_copy_refusal(XskBindMode::ZeroCopy, Some(&refused)),
            None
        );
        assert_eq!(
            zero_copy_refusal(XskBindMode::Copy, Some(&refused)),
            Some(refused.to_string())
        );
        assert_eq!(zero_copy_refusal(XskBindMode::Copy, None), None);
    }

    #[test]
    fn a_fallback_socket_has_no_bind_features() {
        let mut s = XskSocket::fallback();
        assert!(!s.multi_buffer());
        assert!(!s.need_wakeup());
        assert_eq!(s.zero_copy_refused(), None);
        // The accessors report what the bind recorded.
        s.sg = true;
        s.need_wakeup = true;
        s.zero_copy_refused = Some("Invalid argument (os error 22)".to_string());
        assert!(s.multi_buffer());
        assert!(s.need_wakeup());
        assert_eq!(
            s.zero_copy_refused(),
            Some("Invalid argument (os error 22)")
        );
    }

    // `try_bind_with_mode` only gets past `socket(AF_XDP)` as root, so these
    // pin its return-code checks without privileges (#529).

    #[test]
    fn socket_fd_zero_is_a_valid_descriptor() {
        assert!(socket_failed(-1));
        assert!(!socket_failed(0));
        assert!(!socket_failed(3));
    }

    #[test]
    fn bind_succeeds_only_on_zero() {
        assert!(bind_succeeded(0));
        assert!(!bind_succeeded(-1));
        assert!(!bind_succeeded(1));
    }

    #[test]
    fn sockopt_succeeds_only_on_zero() {
        assert!(!sockopt_failed(0));
        assert!(sockopt_failed(-1));
        assert!(sockopt_failed(1));
    }

    #[test]
    fn ifindex_zero_means_no_such_interface() {
        assert!(no_such_interface(0));
        assert!(!no_such_interface(1));
    }
}
