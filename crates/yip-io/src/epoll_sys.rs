//! The `epoll` calls the event loops make, on every system they run on.
//!
//! Linux: `libc`'s own. FreeBSD and OpenBSD: the same calls over `kqueue`,
//! level-triggered `EVFILT_READ` filters carrying the caller's token as
//! `udata`, which is all the loops ask of `epoll` (`EPOLLIN`, no `EPOLLET`).
//! A kqueue fd is closed with `close(2)` like an epoll fd.

#[cfg(target_os = "linux")]
pub(crate) use libc::{
    epoll_create1, epoll_ctl, epoll_event as EpollEvent, epoll_wait, EPOLLIN, EPOLL_CLOEXEC,
    EPOLL_CTL_ADD, EPOLL_CTL_DEL,
};

#[cfg(not(target_os = "linux"))]
pub(crate) use kqueue::*;

#[cfg(not(target_os = "linux"))]
mod kqueue {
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

    /// Most events one wait reports. The loops watch a few fds, and a fd
    /// left out stays readable for the next wait (level-triggered).
    const MAX_EVENTS: usize = 64;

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
    pub(crate) unsafe fn epoll_ctl(
        epfd: c_int,
        op: c_int,
        fd: c_int,
        event: *mut EpollEvent,
    ) -> c_int {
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
        } else {
            kev.flags = libc::EV_DELETE;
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
    /// # Safety
    ///
    /// `events` must be valid for writes of `maxevents` [`EpollEvent`]s.
    pub(crate) unsafe fn epoll_wait(
        epfd: c_int,
        events: *mut EpollEvent,
        maxevents: c_int,
        timeout: c_int,
    ) -> c_int {
        let want = usize::try_from(maxevents).unwrap_or(0).min(MAX_EVENTS);
        let mut kevs = [zeroed_kevent(); MAX_EVENTS];
        let ts = libc::timespec {
            tv_sec: libc::time_t::from(timeout / 1000),
            tv_nsec: libc::c_long::from(timeout % 1000) * 1_000_000,
        };
        let tsp: *const libc::timespec = if timeout < 0 {
            std::ptr::null()
        } else {
            &raw const ts
        };
        // SAFETY: `kevs` holds `want` entries (want <= MAX_EVENTS); no
        // change list; `tsp` is null or points at the live `ts`.
        let n = unsafe {
            libc::kevent(
                epfd,
                std::ptr::null(),
                0,
                kevs.as_mut_ptr(),
                c_int::try_from(want).expect("at most MAX_EVENTS"),
                tsp,
            )
        };
        let Ok(got) = usize::try_from(n) else {
            return n;
        };
        for (i, kev) in kevs[..got].iter().enumerate() {
            // SAFETY: `i < got <= want <= maxevents`, within the caller's
            // buffer.
            unsafe {
                events.add(i).write(EpollEvent {
                    events: EPOLLIN as u32,
                    u64: kev.udata as usize as u64,
                });
            }
        }
        n
    }

    #[cfg(target_os = "freebsd")]
    fn errno() -> *mut c_int {
        // SAFETY: this thread's errno location.
        unsafe { libc::__error() }
    }

    #[cfg(not(target_os = "freebsd"))]
    fn errno() -> *mut c_int {
        // SAFETY: this thread's errno location.
        unsafe { libc::__errno() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipe() -> (libc::c_int, libc::c_int) {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for both ends.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    }

    /// A readable fd is reported with its token, until it is drained or
    /// removed; an idle wait times out with nothing.
    #[test]
    fn readiness_carries_the_token() {
        // SAFETY: plain calls on fds this test owns; `ev`/`out` are live.
        unsafe {
            let ep = epoll_create1(EPOLL_CLOEXEC);
            assert!(ep >= 0);
            let (rd, wr) = pipe();
            let mut ev = EpollEvent {
                events: EPOLLIN as u32,
                u64: 4242,
            };
            assert_eq!(epoll_ctl(ep, EPOLL_CTL_ADD, rd, &raw mut ev), 0);
            let mut out = [EpollEvent { events: 0, u64: 0 }; 4];
            assert_eq!(epoll_wait(ep, out.as_mut_ptr(), 4, 0), 0);
            assert_eq!(libc::write(wr, [1u8].as_ptr().cast(), 1), 1);
            assert_eq!(epoll_wait(ep, out.as_mut_ptr(), 4, 1000), 1);
            let got = out[0];
            assert_eq!({ got.u64 }, 4242);
            assert_ne!({ got.events } & EPOLLIN as u32, 0);
            // Level-triggered: still readable.
            assert_eq!(epoll_wait(ep, out.as_mut_ptr(), 4, 0), 1);
            assert_eq!(epoll_ctl(ep, EPOLL_CTL_DEL, rd, std::ptr::null_mut()), 0);
            assert_eq!(epoll_wait(ep, out.as_mut_ptr(), 4, 0), 0);
            libc::close(rd);
            libc::close(wr);
            libc::close(ep);
        }
    }
}
