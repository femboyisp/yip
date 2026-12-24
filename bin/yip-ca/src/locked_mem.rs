//! A fixed-capacity slab of `T` in memory of its own: an anonymous mapping
//! that is locked into RAM (`mlock`), left out of core dumps
//! (`MADV_DONTDUMP` on Linux, `MADV_NOCORE` on FreeBSD/DragonFly,
//! `MAP_CONCEAL` on OpenBSD) and zeroed when a slot is emptied and when the
//! slab is dropped.
//!
//! The FROST nonce vault keeps its secret nonces here instead of in heap
//! nodes, which share pages with everything else and cannot be locked on
//! their own. What this does not cover: the copies of a nonce on the stack
//! while it is generated, moved into its slot, and read back out to sign
//! (frost's `ZeroizeOnDrop` wipes the value where it is finally dropped,
//! not the stack slots a move left behind), and a snapshot of a VM's whole
//! RAM, which locked pages are part of.
#![expect(
    unsafe_code,
    reason = "mmap/mlock/madvise and in-place slot reads and writes in a private mapping"
)]

use std::io;
use std::mem::{align_of, size_of, MaybeUninit};
use std::ptr::NonNull;

/// Why a locked slab could not be set up.
#[derive(Debug)]
pub enum LockError {
    /// The anonymous mapping itself failed.
    Map(io::Error),
    /// The pages could not be locked into RAM or left out of core dumps.
    Lock {
        /// What failed (`mlock` or the dump exclusion).
        what: &'static str,
        /// Bytes the slab needs locked.
        bytes: usize,
        /// The OS error.
        err: io::Error,
    },
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Map(e) => write!(f, "could not map memory for the nonce vault: {e}"),
            LockError::Lock { what, bytes, err } => write!(
                f,
                "could not lock the nonce vault's {bytes} bytes in memory ({what}: {err}); \
                 raise RLIMIT_MEMLOCK (systemd: LimitMEMLOCK=, shell: ulimit -l) or grant \
                 CAP_IPC_LOCK, or pass `--allow-unlocked-memory true` to run with nonces that \
                 may be swapped out or written to a core dump"
            ),
        }
    }
}

impl std::error::Error for LockError {}

/// Locks `len` bytes at `ptr` and excludes them from core dumps.
pub(crate) type LockFn = fn(*mut u8, usize) -> Result<(), (&'static str, io::Error)>;

/// The platform's locking: `mlock` and, where there is one, the madvise that
/// keeps the pages out of a core dump. On a platform with no such madvise
/// (and no `MAP_CONCEAL`), the dump exclusion is reported as failed.
pub(crate) fn os_lock(ptr: *mut u8, len: usize) -> Result<(), (&'static str, io::Error)> {
    // SAFETY: `ptr..ptr+len` is a live private mapping owned by the caller.
    let rc = unsafe { libc::mlock(ptr.cast(), len) };
    if rc != 0 {
        return Err(("mlock", io::Error::last_os_error()));
    }
    exclude_from_dumps(ptr, len)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn exclude_from_dumps(ptr: *mut u8, len: usize) -> Result<(), (&'static str, io::Error)> {
    // SAFETY: `ptr..ptr+len` is a live private mapping owned by the caller.
    let rc = unsafe { libc::madvise(ptr.cast(), len, libc::MADV_DONTDUMP) };
    if rc != 0 {
        return Err(("madvise(MADV_DONTDUMP)", io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
fn exclude_from_dumps(ptr: *mut u8, len: usize) -> Result<(), (&'static str, io::Error)> {
    // SAFETY: `ptr..ptr+len` is a live private mapping owned by the caller.
    let rc = unsafe { libc::madvise(ptr.cast(), len, libc::MADV_NOCORE) };
    if rc != 0 {
        return Err(("madvise(MADV_NOCORE)", io::Error::last_os_error()));
    }
    Ok(())
}

/// OpenBSD excludes the mapping at `mmap` time (`MAP_CONCEAL`).
#[cfg(target_os = "openbsd")]
fn exclude_from_dumps(_ptr: *mut u8, _len: usize) -> Result<(), (&'static str, io::Error)> {
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd"
)))]
fn exclude_from_dumps(_ptr: *mut u8, _len: usize) -> Result<(), (&'static str, io::Error)> {
    Err((
        "core-dump exclusion",
        io::Error::new(
            io::ErrorKind::Unsupported,
            "this platform has no way to keep pages out of a core dump",
        ),
    ))
}

#[cfg(target_os = "openbsd")]
const MAP_FLAGS: libc::c_int = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_CONCEAL;
#[cfg(not(target_os = "openbsd"))]
const MAP_FLAGS: libc::c_int = libc::MAP_PRIVATE | libc::MAP_ANON;

/// `capacity` slots of `T` in a private, page-aligned anonymous mapping.
pub(crate) struct LockedSlab<T> {
    base: NonNull<MaybeUninit<T>>,
    capacity: usize,
    map_len: usize,
    /// What failed to lock, when the slab was let run unlocked.
    unlock_reason: Option<String>,
    /// Whether `mlock` succeeded, so `Drop` unlocks only what it locked.
    mlocked: bool,
    occupied: Vec<bool>,
}

// SAFETY: the slab owns its mapping exclusively; moving it to another thread
// moves the `T`s with it, so it is `Send` when `T` is.
unsafe impl<T: Send> Send for LockedSlab<T> {}

impl<T> LockedSlab<T> {
    /// Maps room for `capacity` values and locks it with `lock`. If locking
    /// fails, the slab is refused unless `allow_unlocked`, in which case it
    /// is kept unlocked (`is_locked() == false`) and the caller warns.
    pub(crate) fn new(
        capacity: usize,
        allow_unlocked: bool,
        lock: LockFn,
    ) -> Result<Self, LockError> {
        assert!(capacity > 0, "a locked slab needs at least one slot");
        assert!(
            align_of::<T>() <= 4096,
            "slot alignment must not exceed the page alignment of the mapping"
        );
        let bytes = size_of::<T>()
            .checked_mul(capacity)
            .expect("slab size overflows usize")
            .max(1);
        let page = page_size();
        let map_len = bytes.div_ceil(page) * page;
        // SAFETY: a fresh anonymous private mapping; no existing memory is
        // touched, and the result is checked against MAP_FAILED below.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                MAP_FLAGS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(LockError::Map(io::Error::last_os_error()));
        }
        let base = NonNull::new(raw.cast::<MaybeUninit<T>>())
            .ok_or_else(|| LockError::Map(io::Error::other("mmap returned null")))?;
        let mut slab = Self {
            base,
            capacity,
            map_len,
            unlock_reason: None,
            mlocked: false,
            occupied: vec![false; capacity],
        };
        match lock(raw.cast(), map_len) {
            Ok(()) => slab.mlocked = true,
            Err((what, err)) if !allow_unlocked => {
                return Err(LockError::Lock {
                    what,
                    bytes: map_len,
                    err,
                });
            }
            Err((what, err)) => {
                // `mlock` comes first: if the dump exclusion failed, the
                // pages are locked and must be unlocked on drop.
                slab.mlocked = what != "mlock";
                slab.unlock_reason = Some(format!("{what}: {err}"));
            }
        }
        Ok(slab)
    }

    /// Whether the pages are locked and kept out of core dumps.
    pub(crate) fn is_locked(&self) -> bool {
        self.unlock_reason.is_none()
    }

    /// What failed (the call and the OS error) when the slab runs unlocked.
    pub(crate) fn unlock_reason(&self) -> Option<&str> {
        self.unlock_reason.as_deref()
    }

    /// Bytes mapped (and, when locked, locked).
    pub(crate) fn mapped_len(&self) -> usize {
        self.map_len
    }

    /// Stores `value` in a free slot, returning its index, or hands `value`
    /// back when every slot is taken.
    pub(crate) fn insert(&mut self, value: T) -> Result<usize, T> {
        let Some(idx) = self.occupied.iter().position(|o| !o) else {
            return Err(value);
        };
        let slot = self.slot_ptr(idx);
        // SAFETY: `idx < capacity`, so `slot` is inside the mapping, aligned
        // for `T` (the mapping is page-aligned and `size_of` is a multiple of
        // `align_of`), and unoccupied, so nothing is overwritten.
        unsafe { slot.write(MaybeUninit::new(value)) };
        self.occupied[idx] = true;
        Ok(idx)
    }

    /// Moves the value out of slot `idx` and zeroes the slot's bytes.
    pub(crate) fn take(&mut self, idx: usize) -> Option<T> {
        if !self.occupied.get(idx).copied().unwrap_or(false) {
            return None;
        }
        let slot = self.slot_ptr(idx);
        // SAFETY: the slot is occupied, so it holds an initialised `T`; it is
        // marked empty right after, so it is never read again.
        let value = unsafe { slot.cast::<T>().read() };
        self.occupied[idx] = false;
        self.wipe_slot(idx);
        Some(value)
    }

    /// Number of occupied slots.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.occupied.iter().filter(|o| **o).count()
    }

    fn slot_ptr(&self, idx: usize) -> *mut MaybeUninit<T> {
        debug_assert!(idx < self.capacity);
        // SAFETY: `idx < capacity`, so the offset stays inside the mapping.
        unsafe { self.base.as_ptr().add(idx) }
    }

    fn wipe_slot(&mut self, idx: usize) {
        let slot = self.slot_ptr(idx).cast::<u8>();
        // SAFETY: the slot is `size_of::<T>()` bytes inside the mapping.
        let bytes = unsafe { std::slice::from_raw_parts_mut(slot, size_of::<T>()) };
        zeroize::Zeroize::zeroize(bytes);
    }

    /// Drops every stored value and zeroes the whole mapping.
    pub(crate) fn wipe_all(&mut self) {
        for idx in 0..self.capacity {
            if self.occupied[idx] {
                let slot = self.slot_ptr(idx);
                // SAFETY: the slot is occupied (initialised) and is marked
                // empty right after, so it is dropped exactly once.
                unsafe { std::ptr::drop_in_place(slot.cast::<T>()) };
                self.occupied[idx] = false;
            }
        }
        let base = self.base.as_ptr().cast::<u8>();
        // SAFETY: the whole mapping is `map_len` bytes owned by this slab,
        // and no value lives in it any more.
        let bytes = unsafe { std::slice::from_raw_parts_mut(base, self.map_len) };
        zeroize::Zeroize::zeroize(bytes);
    }

    /// The raw bytes of the mapping, to check what is left in it.
    #[cfg(test)]
    pub(crate) fn raw_bytes(&self) -> &[u8] {
        let base = self.base.as_ptr().cast::<u8>();
        // SAFETY: the mapping is `map_len` readable bytes owned by this slab.
        unsafe { std::slice::from_raw_parts(base, self.map_len) }
    }

    /// Byte range of slot `idx` within [`Self::raw_bytes`].
    #[cfg(test)]
    pub(crate) fn slot_range(idx: usize) -> std::ops::Range<usize> {
        idx * size_of::<T>()..(idx + 1) * size_of::<T>()
    }
}

impl<T> Drop for LockedSlab<T> {
    fn drop(&mut self) {
        self.wipe_all();
        let base = self.base.as_ptr().cast::<libc::c_void>();
        if self.mlocked {
            // SAFETY: unlocks exactly the range this slab locked.
            unsafe { libc::munlock(base, self.map_len) };
        }
        // SAFETY: unmaps exactly the mapping this slab created; nothing
        // refers to it after drop.
        unsafe { libc::munmap(base, self.map_len) };
    }
}

fn page_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(p).ok().filter(|p| *p > 0).unwrap_or(4096)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuse(_: *mut u8, _: usize) -> Result<(), (&'static str, io::Error)> {
        Err(("mlock", io::Error::from_raw_os_error(libc::ENOMEM)))
    }

    fn accept(_: *mut u8, _: usize) -> Result<(), (&'static str, io::Error)> {
        Ok(())
    }

    #[test]
    fn lock_failure_is_refused_and_names_rlimit_memlock() {
        let err = LockedSlab::<[u8; 64]>::new(4, false, refuse)
            .err()
            .expect("a slab that cannot be locked must be refused");
        let msg = err.to_string();
        assert!(msg.contains("RLIMIT_MEMLOCK"), "{msg}");
        assert!(msg.contains("`--allow-unlocked-memory true`"), "{msg}");
        assert!(matches!(err, LockError::Lock { what: "mlock", .. }));
    }

    #[test]
    fn lock_failure_is_tolerated_only_when_allowed() {
        let slab = LockedSlab::<[u8; 64]>::new(4, true, refuse).unwrap();
        assert!(!slab.is_locked());
        // The warning can say which call failed, and why.
        let reason = slab.unlock_reason().expect("an unlocked slab says why");
        assert!(reason.starts_with("mlock: "), "{reason}");
        assert!(
            reason.contains(&io::Error::from_raw_os_error(libc::ENOMEM).to_string()),
            "{reason}"
        );
        let slab = LockedSlab::<[u8; 64]>::new(4, false, accept).unwrap();
        assert!(slab.is_locked());
        assert_eq!(slab.unlock_reason(), None);
    }

    #[test]
    fn take_zeroes_the_slot_and_wipe_all_zeroes_everything() {
        let mut slab = LockedSlab::<[u8; 64]>::new(4, true, accept).unwrap();
        let a = slab.insert([0xAA; 64]).unwrap();
        let b = slab.insert([0xBB; 64]).unwrap();
        assert!(slab.raw_bytes()[LockedSlab::<[u8; 64]>::slot_range(a)]
            .iter()
            .all(|x| *x == 0xAA));
        assert_eq!(slab.take(a), Some([0xAA; 64]));
        assert!(slab.raw_bytes()[LockedSlab::<[u8; 64]>::slot_range(a)]
            .iter()
            .all(|x| *x == 0));
        assert_eq!(slab.take(a), None, "a slot is taken once");
        assert!(slab.raw_bytes()[LockedSlab::<[u8; 64]>::slot_range(b)]
            .iter()
            .all(|x| *x == 0xBB));
        slab.wipe_all();
        assert!(slab.raw_bytes().iter().all(|x| *x == 0));
        assert_eq!(slab.len(), 0);
    }

    #[test]
    fn a_full_slab_hands_the_value_back() {
        let mut slab = LockedSlab::<u64>::new(2, true, accept).unwrap();
        slab.insert(1).unwrap();
        slab.insert(2).unwrap();
        assert_eq!(slab.insert(3), Err(3));
        assert_eq!(slab.len(), 2);
    }

    #[test]
    fn the_real_lock_either_locks_or_reports_why() {
        // Under a tight RLIMIT_MEMLOCK the OS lock may fail; either way the
        // outcome is reported, never silently ignored.
        match LockedSlab::<[u8; 64]>::new(4, false, os_lock) {
            Ok(slab) => assert!(slab.is_locked()),
            Err(e) => assert!(e.to_string().contains("RLIMIT_MEMLOCK"), "{e}"),
        }
    }
}
