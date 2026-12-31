//! `epoll` over `kqueue` for FreeBSD and OpenBSD (see `epoll_sys`).
//!
//! Only built off Linux, so the Linux mutation tests skip this file
//! (`.cargo/mutants.toml`); `epoll_sys`'s tests run it in the BSD VM jobs.

use libc::c_int;

/// Readable. The only event a filter here reports.
pub(crate) const EPOLLIN: c_int = 0x001;
/// Close on exec: every kqueue here is.
pub(crate) const EPOLL_CLOEXEC: c_int = 0o2_000_000;
/// Register an fd.
pub(crate) const EPOLL_CTL_ADD: c_int = 1;
/// Unregister an fd.
pub(crate) const EPOLL_CTL_DEL: c_int = 2;

/// `struct epoll_event`: what is ready, and the caller's token.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EpollEvent {
    pub events: u32,
    pub u64: u64,
}

/// Events one wait takes on the stack; more (a caller sized for many
/// registered fds, as `Epoll::wait` is) go on the heap, so no ready fd is
/// crowded out of a wait.
const ON_STACK: usize = 64;

fn zeroed_kevent() -> libc::kevent {
    // SAFETY: `kevent` is integers and a pointer: all-zero is valid.
    unsafe { std::mem::zeroed() }
}

/// `kqueue()`, close-on-exec. `-1` and `errno` on failure.
///
/// # Safety
///
/// None beyond `epoll_create1`'s: kept `unsafe` to match it.
pub(crate) unsafe fn epoll_create1(_flags: c_int) -> c_int {
    // SAFETY: kqueue(2) takes no arguments.
    let fd = unsafe { libc::kqueue() };
    if fd >= 0 {
        // SAFETY: `fd` is the kqueue just made.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    fd
}

/// Add (`EPOLL_CTL_ADD`, with `(*event).u64` as the token) or remove
/// (`EPOLL_CTL_DEL`) the read filter on `fd`.
///
/// # Safety
///
/// For `EPOLL_CTL_ADD`, `event` must point to a live [`EpollEvent`],
/// whose `events` must be `EPOLLIN` (anything else is `EINVAL`).
pub(crate) unsafe fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int {
    let Ok(ident) = libc::uintptr_t::try_from(fd) else {
        // SAFETY: errno is this thread's.
        unsafe { *errno() = libc::EBADF };
        return -1;
    };
    let mut kev = zeroed_kevent();
    kev.ident = ident;
    kev.filter = libc::EVFILT_READ;
    if op == EPOLL_CTL_ADD {
        kev.flags = libc::EV_ADD;
        // SAFETY: the caller passes a live event for an add.
        let EpollEvent { events, u64: token } = unsafe { *event };
        if events != EPOLLIN as u32 {
            // Only readability is watched here.
            // SAFETY: errno is this thread's.
            unsafe { *errno() = libc::EINVAL };
            return -1;
        }
        kev.udata = usize::try_from(token).unwrap_or(usize::MAX) as *mut libc::c_void;
    } else if op == EPOLL_CTL_DEL {
        kev.flags = libc::EV_DELETE;
    } else {
        // SAFETY: errno is this thread's.
        unsafe { *errno() = libc::EINVAL };
        return -1;
    }
    // SAFETY: one change from a live local; no event list.
    let rc = unsafe {
        libc::kevent(
            epfd,
            &raw const kev,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        -1
    } else {
        0
    }
}

/// Wait up to `timeout` ms (`-1`: forever) for readable fds; write up to
/// `maxevents` events to `events` and return how many, or `-1` and
/// `errno` (`EINTR` included).
///
/// Every event comes back as `EPOLLIN`, also one kqueue flags `EV_EOF` (the
/// peer closed) or `EV_ERROR`: the caller's read then returns the end of
/// file or the error, as it would after `EPOLLHUP`/`EPOLLERR` on Linux.
///
/// # Safety
///
/// `events` must be valid for writes of `maxevents` [`EpollEvent`]s.
pub(crate) unsafe fn epoll_wait(
    epfd: c_int,
    events: *mut EpollEvent,
    maxevents: c_int,
    timeout: c_int,
) -> c_int {
    let want = usize::try_from(maxevents).unwrap_or(0);
    let mut stack = [zeroed_kevent(); ON_STACK];
    let mut heap = Vec::new();
    let kevs: &mut [libc::kevent] = if want <= ON_STACK {
        &mut stack[..want]
    } else {
        heap.resize(want, zeroed_kevent());
        &mut heap[..]
    };
    let ts = libc::timespec {
        tv_sec: libc::time_t::from(timeout / 1000),
        tv_nsec: libc::c_long::from(timeout % 1000) * 1_000_000,
    };
    let tsp: *const libc::timespec = if timeout < 0 {
        std::ptr::null()
    } else {
        &raw const ts
    };
    // SAFETY: `kevs` holds `want` entries; no change list; `tsp` is null
    // or points at the live `ts`.
    let n = unsafe {
        libc::kevent(
            epfd,
            std::ptr::null(),
            0,
            kevs.as_mut_ptr(),
            maxevents.max(0),
            tsp,
        )
    };
    let Ok(got) = usize::try_from(n) else {
        return n;
    };
    for (i, kev) in kevs[..got].iter().enumerate() {
        // SAFETY: `i < got <= want <= maxevents`, within the caller's
        // buffer.
        let slot = unsafe { events.add(i) };
        // SAFETY: `slot` is in the caller's buffer, valid for writes.
        unsafe {
            slot.write(EpollEvent {
                events: EPOLLIN as u32,
                u64: kev.udata as usize as u64,
            });
        }
    }
    n
}

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
fn errno() -> *mut c_int {
    // SAFETY: this thread's errno location.
    unsafe { libc::__error() }
}

#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
fn errno() -> *mut c_int {
    // SAFETY: this thread's errno location.
    unsafe { libc::__errno() }
}
