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
    #[cfg(unix)]
    {
        // SAFETY: `ptr..ptr+len` is a live private mapping owned by the caller.
        let rc = unsafe { libc::mlock(ptr.cast(), len) };
        if rc != 0 {
            return Err(("mlock", io::Error::last_os_error()));
        }
        exclude_from_dumps(ptr, len)
    }
    #[cfg(not(unix))]
    {
        let _ = (ptr, len);
        Err((
            "mlock",
            io::Error::new(
                io::ErrorKind::Unsupported,
                "locked memory is only supported on Unix",
            ),
        ))
    }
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

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd"
    ))
))]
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
#[cfg(all(unix, not(target_os = "openbsd")))]
const MAP_FLAGS: libc::c_int = libc::MAP_PRIVATE | libc::MAP_ANON;

#[cfg(unix)]
fn map_slab(map_len: usize) -> Result<*mut u8, LockError> {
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
    Ok(raw.cast())
}

#[cfg(not(unix))]
fn map_slab(map_len: usize) -> Result<*mut u8, LockError> {
    let layout = std::alloc::Layout::from_size_align(map_len, 4096)
        .map_err(|e| LockError::Map(io::Error::other(e.to_string())))?;
    // SAFETY: `layout.size() > 0` because `map_len` is a non-zero multiple of 4096.
    let raw = unsafe { std::alloc::alloc_zeroed(layout) };
    if raw.is_null() {
        return Err(LockError::Map(io::Error::other("allocation failed")));
    }
    Ok(raw)
}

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
        #[expect(
            clippy::expect_used,
            reason = "capacity is bounded well below usize::MAX / size_of::<T>()"
        )]
        let bytes = size_of::<T>()
            .checked_mul(capacity)
            .expect("slab size overflows usize")
            .max(1);
        let page = page_size();
        let map_len = bytes.div_ceil(page) * page;
        let raw = map_slab(map_len)?;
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
        #[cfg(unix)]
        {
            let base = self.base.as_ptr().cast::<libc::c_void>();
            if self.mlocked {
                // SAFETY: unlocks exactly the range this slab locked.
                unsafe { libc::munlock(base, self.map_len) };
            }
            // SAFETY: unmaps exactly the mapping this slab created; nothing
            // refers to it after drop.
            unsafe { libc::munmap(base, self.map_len) };
        }
        #[cfg(not(unix))]
        {
            if let Ok(layout) = std::alloc::Layout::from_size_align(self.map_len, 4096) {
                // SAFETY: matches the `alloc_zeroed(layout)` performed in `map_slab`.
                unsafe { std::alloc::dealloc(self.base.as_ptr().cast::<u8>(), layout) };
            }
        }
    }
}

fn page_size() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: sysconf has no preconditions.
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(p).ok().filter(|p| *p > 0).unwrap_or(4096)
    }
    #[cfg(not(unix))]
    {
        4096
    }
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

    #[test]
    fn the_mapping_is_whole_pages_and_holds_every_slot() {
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        for (bytes, pages) in [(1, 1), (page - 1, 1), (page, 1), (page + 1, 2)] {
            let slab = LockedSlab::<u8>::new(bytes, true, accept).unwrap();
            assert_eq!(slab.mapped_len(), pages * page, "{bytes} bytes");
        }
    }

    /// What the kernel says about the slab's pages (`/proc/self/smaps`).
    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::cell::Cell;
        use std::io::Write as _;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
        use std::os::unix::fs::FileExt as _;

        /// smaps `VmFlags`: locked into RAM.
        const LOCKED: &str = "lo";
        /// smaps `VmFlags`: left out of core dumps.
        const NOT_DUMPED: &str = "dd";

        /// Says what was not checked, past the test harness's capture, so it
        /// shows in the log of a passing run too.
        fn skipped(what: &str) {
            let _ = writeln!(io::stderr(), "SKIP {what}");
        }

        /// `(start, end, VmFlags)` of every mapping of this process, in
        /// address order. `None` where the kernel does not tell.
        fn mappings() -> Option<Vec<(usize, usize, String)>> {
            let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
            let mut out = Vec::new();
            let mut range = None;
            for line in smaps.lines() {
                let first = line.split(' ').next().unwrap_or_default();
                if let Some((start, end)) = first.split_once('-') {
                    if let (Ok(start), Ok(end)) = (
                        usize::from_str_radix(start, 16),
                        usize::from_str_radix(end, 16),
                    ) {
                        range = Some((start, end));
                    }
                } else if let Some(flags) = line.strip_prefix("VmFlags:") {
                    let (start, end) = range.take()?;
                    out.push((start, end, flags.to_string()));
                }
            }
            (!out.is_empty()).then_some(out)
        }

        /// Whether all of `start..start + len` is mapped with `flag`.
        /// Neighbouring mappings with the same flags may be merged into one,
        /// so the range is looked for inside the mappings, not as one.
        fn has_flag((start, len): (usize, usize), flag: &str) -> Option<bool> {
            let mut at = start;
            for (from, to, flags) in mappings()? {
                if from <= at && at < to && flags.split_whitespace().any(|f| f == flag) {
                    at = to;
                }
            }
            Some(at >= start + len)
        }

        fn range_of<T>(slab: &LockedSlab<T>) -> (usize, usize) {
            let bytes = slab.raw_bytes();
            (bytes.as_ptr().addr(), bytes.len())
        }

        #[test]
        fn the_os_lock_pins_the_pages_and_keeps_them_out_of_core_dumps() {
            type Slab = LockedSlab<[u8; 64]>;
            // A slab nothing locked has neither flag, so the flags below are
            // the lock's doing.
            let plain = Slab::new(100, false, accept).unwrap();
            let Some(locked) = has_flag(range_of(&plain), LOCKED) else {
                skipped("the nonce memory's lock: no VmFlags in /proc/self/smaps");
                return;
            };
            assert!(!locked);
            assert_eq!(has_flag(range_of(&plain), NOT_DUMPED), Some(false));

            match Slab::new(100, false, os_lock) {
                Ok(slab) => {
                    assert!(slab.is_locked());
                    assert_eq!(has_flag(range_of(&slab), LOCKED), Some(true));
                    assert_eq!(has_flag(range_of(&slab), NOT_DUMPED), Some(true));
                }
                // No permission to lock this much: the slab is refused with
                // what to do about it, or, if allowed, says it is unlocked.
                Err(e) => {
                    let msg = e.to_string();
                    assert!(msg.contains("RLIMIT_MEMLOCK"), "{msg}");
                    let LockError::Lock { what, bytes, err } = e else {
                        panic!("{msg}");
                    };
                    assert_eq!((what, bytes), ("mlock", plain.mapped_len()));
                    assert!(
                        matches!(
                            err.raw_os_error(),
                            Some(libc::EPERM | libc::ENOMEM | libc::EAGAIN)
                        ),
                        "{err}"
                    );
                    let slab = Slab::new(100, true, os_lock).unwrap();
                    assert!(!slab.is_locked());
                    assert_eq!(has_flag(range_of(&slab), LOCKED), Some(false));
                    skipped(&format!(
                        "the nonce memory is locked into RAM: this machine refuses \
                         mlock ({err}); checked the refusal instead"
                    ));
                }
            }
        }

        #[test]
        fn the_dump_exclusion_needs_no_permission() {
            let slab = LockedSlab::<[u8; 64]>::new(100, false, exclude_from_dumps).unwrap();
            match has_flag(range_of(&slab), NOT_DUMPED) {
                Some(excluded) => assert!(excluded),
                None => skipped("the dump exclusion: no VmFlags in /proc/self/smaps"),
            }
        }

        #[test]
        fn a_range_that_is_not_mapped_is_an_error_naming_the_call() {
            // Below vm.mmap_min_addr, so nothing is mapped there.
            let nowhere = std::ptr::without_provenance_mut(page_size());
            let (what, _) = os_lock(nowhere, page_size()).unwrap_err();
            assert_eq!(what, "mlock");
            let (what, err) = exclude_from_dumps(nowhere, page_size()).unwrap_err();
            assert_eq!(what, "madvise(MADV_DONTDUMP)");
            assert_eq!(err.raw_os_error(), Some(libc::ENOMEM));
        }

        #[test]
        fn dropping_the_slab_unmaps_it() {
            // Other tests map memory at the same time, maybe where this slab
            // was. None of them maps 1 MiB kept out of core dumps.
            let slab = LockedSlab::<[u8; 4096]>::new(256, false, exclude_from_dumps).unwrap();
            let range = range_of(&slab);
            let Some(mapped) = has_flag(range, NOT_DUMPED) else {
                skipped("the unmapping on drop: no VmFlags in /proc/self/smaps");
                return;
            };
            assert!(mapped);
            drop(slab);
            assert_eq!(has_flag(range, NOT_DUMPED), Some(false));
        }

        thread_local! {
            /// The memory file [`back_with_file`] puts under a slab.
            static BACKING: Cell<RawFd> = const { Cell::new(-1) };
        }

        /// A lock function that replaces the slab's pages with those of the
        /// `BACKING` file, whose content can still be read once the slab has
        /// unmapped them.
        fn back_with_file(ptr: *mut u8, len: usize) -> Result<(), (&'static str, io::Error)> {
            // SAFETY: `ptr..ptr+len` is the slab's own fresh mapping, which
            // holds no value yet; it is replaced by one of the same size and
            // protection.
            let got = unsafe {
                libc::mmap(
                    ptr.cast(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    BACKING.get(),
                    0,
                )
            };
            assert_eq!(got, ptr.cast(), "{}", io::Error::last_os_error());
            Ok(())
        }

        #[test]
        fn dropping_the_slab_wipes_its_content_first() {
            // SAFETY: the name is a NUL-terminated string.
            let fd = unsafe { libc::memfd_create(c"slab".as_ptr(), libc::MFD_CLOEXEC) };
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            // SAFETY: `fd` was just opened and nothing else owns it.
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            file.set_len(u64::try_from(page_size()).unwrap()).unwrap();
            BACKING.set(file.as_raw_fd());

            let mut slab = LockedSlab::<[u8; 64]>::new(4, false, back_with_file).unwrap();
            let mut content = vec![0u8; slab.mapped_len()];
            for _ in 0..3 {
                slab.insert([0xAA; 64]).unwrap();
            }
            file.read_exact_at(&mut content, 0).unwrap();
            assert_eq!(content.iter().filter(|b| **b == 0xAA).count(), 3 * 64);

            drop(slab);
            file.read_exact_at(&mut content, 0).unwrap();
            assert!(content.iter().all(|b| *b == 0));
        }
    }
}
