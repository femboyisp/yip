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
#[path = "epoll_kqueue.rs"]
mod kqueue;
#[cfg(not(target_os = "linux"))]
pub(crate) use kqueue::*;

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
