//! Lock-free Single-Producer Single-Consumer (SPSC) bounded ring buffer.
//!
//! Provides zero-lock inter-shard datagram routing with cache-line padded
//! atomic head and tail pointers to prevent false sharing across CPU cores.

use crossbeam_utils::CachePadded;
use std::cell::Cell;
use std::marker::PhantomData;
use std::mem::MaybeUninit;

#[cfg(loom)]
mod sync {
    pub(super) use loom::cell::UnsafeCell;
    pub(super) use loom::sync::atomic::{AtomicUsize, Ordering};
    pub(super) use loom::sync::Arc;
}

#[cfg(not(loom))]
mod sync {
    pub(super) use std::cell::UnsafeCell;
    pub(super) use std::sync::atomic::{AtomicUsize, Ordering};
    pub(super) use std::sync::Arc;
}

use self::sync::{AtomicUsize, Ordering};

struct RingBuffer<T, const CAP: usize> {
    /// Producer sequence counter (write index).
    head: CachePadded<AtomicUsize>,
    /// Consumer sequence counter (read index).
    tail: CachePadded<AtomicUsize>,
    /// Heap-allocated array of slot storage.
    slots: Box<[sync::UnsafeCell<MaybeUninit<T>>]>,
}

impl<T, const CAP: usize> RingBuffer<T, CAP> {
    #[inline]
    unsafe fn write_slot(&self, idx: usize, item: T) {
        #[cfg(loom)]
        self.slots[idx].with_mut(|slot| {
            // SAFETY: Caller guarantees that slot `idx` is unoccupied and exclusive
            // to this producer.
            unsafe {
                (*slot).write(item);
            }
        });
        #[cfg(not(loom))]
        // SAFETY: Caller guarantees that slot `idx` is unoccupied and exclusive
        // to this producer.
        unsafe {
            let slot = self.slots[idx].get();
            (*slot).write(item);
        }
    }

    #[inline]
    unsafe fn read_slot(&self, idx: usize) -> T {
        #[cfg(loom)]
        {
            self.slots[idx].with(|slot| {
                // SAFETY: Caller guarantees that slot `idx` contains an initialized element
                // published by the producer, and exclusive to this consumer.
                unsafe { (*slot).assume_init_read() }
            })
        }
        #[cfg(not(loom))]
        {
            // SAFETY: Caller guarantees that slot `idx` contains an initialized element
            // published by the producer, and exclusive to this consumer.
            let slot = unsafe { &*self.slots[idx].get() };
            // SAFETY: as above, the slot holds an initialized element that only this
            // consumer reads, once.
            unsafe { slot.assume_init_read() }
        }
    }

    #[inline]
    unsafe fn drop_slot(&mut self, idx: usize) {
        #[cfg(loom)]
        self.slots[idx].with_mut(|slot| {
            // SAFETY: Caller has exclusive &mut self access during Drop and guarantees
            // slot `idx` contains an initialized element that has not been read.
            unsafe {
                (*slot).assume_init_drop();
            }
        });
        #[cfg(not(loom))]
        // SAFETY: Caller has exclusive &mut self access during Drop and guarantees
        // slot `idx` contains an initialized element that has not been read.
        unsafe {
            self.slots[idx].get_mut().assume_init_drop();
        }
    }
}

// SAFETY: `RingBuffer` is an SPSC queue where slot access is synchronized
// by atomic Acquire/Release operations on `head` and `tail`.
// Items transferred across threads require `T: Send`.
unsafe impl<T: Send, const CAP: usize> Send for RingBuffer<T, CAP> {}

// SAFETY: `RingBuffer` allows simultaneous access by the single producer
// and single consumer threads without data races.
unsafe impl<T: Send, const CAP: usize> Sync for RingBuffer<T, CAP> {}

/// Number of items currently in an SPSC ring given wrapping `head` and `tail`.
#[inline]
const fn ring_len(head: usize, tail: usize) -> usize {
    head.wrapping_sub(tail)
}

/// Slot index in `[0, CAP)` for a wrapping sequence counter (`CAP` power of two).
#[inline]
const fn slot_index<const CAP: usize>(seq: usize) -> usize {
    seq & (CAP - 1)
}

impl<T, const CAP: usize> Drop for RingBuffer<T, CAP> {
    fn drop(&mut self) {
        if std::mem::needs_drop::<T>() {
            let head = self.head.load(Ordering::Relaxed);
            let tail = self.tail.load(Ordering::Relaxed);
            let count = ring_len(head, tail);
            for i in 0..count {
                let idx = slot_index::<CAP>(tail.wrapping_add(i));
                // SAFETY:
                // These items were pushed but never popped or dropped.
                // We have exclusive &mut self access during Drop.
                unsafe {
                    self.drop_slot(idx);
                }
            }
        }
    }
}

/// Producer half of the lock-free SPSC ring buffer.
pub struct SpscProducer<T, const CAP: usize> {
    inner: sync::Arc<RingBuffer<T, CAP>>,
    cached_tail: Cell<usize>,
    _not_sync: PhantomData<Cell<()>>,
}

/// Consumer half of the lock-free SPSC ring buffer.
pub struct SpscConsumer<T, const CAP: usize> {
    inner: sync::Arc<RingBuffer<T, CAP>>,
    cached_head: Cell<usize>,
    _not_sync: PhantomData<Cell<()>>,
}

impl<T, const CAP: usize> std::fmt::Debug for SpscProducer<T, CAP> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpscProducer")
            .field("capacity", &CAP)
            .finish()
    }
}

impl<T, const CAP: usize> std::fmt::Debug for SpscConsumer<T, CAP> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpscConsumer")
            .field("capacity", &CAP)
            .finish()
    }
}

/// Create a connected lock-free Single-Producer Single-Consumer (SPSC) ring buffer pair.
///
/// # Panics
/// Panics if `CAP` is not greater than zero or is not a power of two.
pub fn spsc_pair<T, const CAP: usize>() -> (SpscProducer<T, CAP>, SpscConsumer<T, CAP>) {
    assert!(CAP > 0, "capacity must be greater than zero");
    assert!(CAP.is_power_of_two(), "capacity must be a power of two");

    let slots = (0..CAP)
        .map(|_| sync::UnsafeCell::new(MaybeUninit::uninit()))
        .collect::<Vec<_>>()
        .into_boxed_slice();

    let inner = sync::Arc::new(RingBuffer {
        head: CachePadded::new(AtomicUsize::new(0)),
        tail: CachePadded::new(AtomicUsize::new(0)),
        slots,
    });

    let producer = SpscProducer {
        inner: sync::Arc::clone(&inner),
        cached_tail: Cell::new(0),
        _not_sync: PhantomData,
    };

    let consumer = SpscConsumer {
        inner,
        cached_head: Cell::new(0),
        _not_sync: PhantomData,
    };

    (producer, consumer)
}

/// Convenience alias for [`spsc_pair`].
pub fn spsc_channel<T, const CAP: usize>() -> (SpscProducer<T, CAP>, SpscConsumer<T, CAP>) {
    spsc_pair()
}

impl<T, const CAP: usize> SpscProducer<T, CAP> {
    /// Attempts to push an item into the ring buffer.
    ///
    /// Returns `Ok(())` on success, or `Err(item)` if the buffer is full.
    pub fn push(&self, item: T) -> Result<(), T> {
        let head = self.inner.head.load(Ordering::Relaxed);
        let mut tail = self.cached_tail.get();
        if ring_len(head, tail) >= CAP {
            tail = self.inner.tail.load(Ordering::Acquire);
            self.cached_tail.set(tail);
            if ring_len(head, tail) >= CAP {
                return Err(item);
            }
        }

        let idx = slot_index::<CAP>(head);
        // SAFETY:
        // 1. We confirmed that `head.wrapping_sub(tail) < CAP`, so slot `idx` is unoccupied.
        // 2. The previous occupant of slot `idx` (if any) was read by the consumer before
        //    the consumer stored its `tail` update with Release ordering, which synchronizes
        //    with our Acquire load of `tail`.
        // 3. Only this producer writes to slot `idx` and advances `head`.
        unsafe {
            self.inner.write_slot(idx, item);
        }

        self.inner
            .head
            .store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Returns the capacity of the ring buffer.
    pub fn capacity(&self) -> usize {
        CAP
    }
}

impl<T, const CAP: usize> SpscConsumer<T, CAP> {
    /// Attempts to pop an item from the ring buffer.
    ///
    /// Returns `Some(item)` if an element is available, or `None` if the buffer is empty.
    pub fn pop(&self) -> Option<T> {
        let tail = self.inner.tail.load(Ordering::Relaxed);
        let mut head = self.cached_head.get();
        if head == tail {
            head = self.inner.head.load(Ordering::Acquire);
            self.cached_head.set(head);
            if head == tail {
                return None;
            }
        }

        let idx = slot_index::<CAP>(tail);
        // SAFETY:
        // 1. `head != tail`, so there is at least one published element at sequence `tail`.
        // 2. The producer wrote to slot `idx` before advancing `head` with Release ordering,
        //    which synchronizes with our Acquire load of `head`.
        // 3. Only this consumer reads slot `idx` and advances `tail`.
        let item = unsafe { self.inner.read_slot(idx) };

        self.inner
            .tail
            .store(tail.wrapping_add(1), Ordering::Release);
        Some(item)
    }

    /// Drains up to `max` items from the ring buffer into the provided `out` vector.
    ///
    /// Returns the number of items drained.
    pub fn drain_batch(&self, out: &mut Vec<T>, max: usize) -> usize {
        if max == 0 {
            return 0;
        }

        let tail = self.inner.tail.load(Ordering::Relaxed);
        let mut head = self.cached_head.get();
        if ring_len(head, tail) < max {
            head = self.inner.head.load(Ordering::Acquire);
            self.cached_head.set(head);
        }

        let available = ring_len(head, tail);
        let to_drain = available.min(max);
        if to_drain == 0 {
            return 0;
        }

        out.reserve(to_drain);
        for i in 0..to_drain {
            let idx = slot_index::<CAP>(tail.wrapping_add(i));
            // SAFETY:
            // Slot `idx` was written by the producer before `head` was published with Release,
            // which synchronizes with our Acquire load. It has not yet been popped.
            let item = unsafe { self.inner.read_slot(idx) };
            out.push(item);
        }

        self.inner
            .tail
            .store(tail.wrapping_add(to_drain), Ordering::Release);
        to_drain
    }

    /// Returns `true` if the ring buffer contains no items.
    pub fn is_empty(&self) -> bool {
        let tail = self.inner.tail.load(Ordering::Relaxed);
        let head = self.inner.head.load(Ordering::Acquire);
        self.cached_head.set(head);
        head == tail
    }
}

impl<T, const CAP: usize> Drop for SpscConsumer<T, CAP> {
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}

#[cfg(kani)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
pub mod kani_proofs {
    use super::{ring_len, slot_index};

    #[kani::proof]
    #[kani::unwind(10)]
    pub fn verify_spsc_ring_index_arithmetic() {
        const CAP: usize = 8;
        let head: usize = kani::any();
        let tail: usize = kani::any();
        let count = ring_len(head, tail);
        kani::assume(count <= CAP);

        kani::cover!(head < tail, "head wrapped past usize::MAX");
        kani::cover!(count == 0, "empty ring");
        kani::cover!(count == CAP, "full ring");
        kani::cover!(count > 0 && count < CAP, "partially filled ring");

        let push_idx = slot_index::<CAP>(head);
        let pop_idx = slot_index::<CAP>(tail);
        assert!(push_idx < CAP);
        assert!(pop_idx < CAP);

        if count < CAP {
            // The push slot must not collide with any currently occupied slot.
            for i in 0..count {
                let occupied = slot_index::<CAP>(tail.wrapping_add(i));
                assert!(occupied < CAP);
                assert_ne!(push_idx, occupied);
            }
            let next_head = head.wrapping_add(1);
            assert_eq!(ring_len(next_head, tail), count + 1);
        }

        if count > 0 {
            let next_tail = tail.wrapping_add(1);
            assert_eq!(ring_len(head, next_tail), count - 1);
        }
    }
}
