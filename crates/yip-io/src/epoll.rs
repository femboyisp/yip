//! A minimal, safe `epoll` primitive for the QUIC-mimicry driver (3c.1).
//!
//! `yipd` is `#![forbid(unsafe_code)]`, but the QUIC pump (`bin/yipd/src/quic.rs`)
//! needs the same "wait on UDP + TUN with a caller-chosen timeout" capability
//! that [`crate::poll::run_poll`] has — except `quinn-proto`'s decoupled I/O
//! and dynamic timers want the loop *outside* yip-io, with the driver choosing
//! `min(Connection::poll_timeout(), 10ms)` per iteration. This module exposes
//! exactly that as a small safe wrapper ([`Epoll`]) so all the `epoll`/`fcntl`
//! `unsafe` stays here, in the one crate permitted to hold it.
//!
//! This is intentionally *not* an event loop — it only blocks until one of the
//! two fds is readable (or the timeout fires) and reports which. The driver
//! owns the recv/send/timer logic.

use std::io;
use std::os::fd::RawFd;

/// Which of the two watched fds became readable in the last [`Epoll::wait`].
///
/// Both may be set (both fds ready), or neither (the `wait` timed out — the
/// driver should still run its timer/tick work).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ready {
    /// The UDP socket has at least one datagram to read.
    pub udp: bool,
    /// The TUN/TAP device has at least one frame to read.
    pub tun: bool,
    /// Some other fd registered with [`Epoll::add`] (an AF_XDP socket, #531)
    /// is readable.
    pub other: bool,
}

/// An `epoll` instance watching a UDP socket fd and a TUN/TAP fd for `EPOLLIN`.
///
/// Owns the epoll fd and closes it on drop. The two watched fds are *not*
/// owned (they belong to the caller's `UdpSocket`/`TunTap`) and are only
/// referenced to identify readiness in [`Epoll::wait`].
pub struct Epoll {
    epoll_fd: RawFd,
    udp_fd: RawFd,
    tun_fd: RawFd,
    /// Fds registered with [`Epoll::add`], so [`Epoll::wait`] can take an
    /// event for each of them in one call.
    registered: std::sync::atomic::AtomicUsize,
}

/// Set a file descriptor to non-blocking mode via `fcntl(O_NONBLOCK)`.
///
/// Exposed so a `forbid(unsafe_code)` driver (yipd's QUIC pump) can make its
/// socket/device non-blocking without an `unsafe` block of its own.
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a valid open file descriptor supplied by the caller.
    // `fcntl(F_SETFL, O_NONBLOCK)` is a pure flag-set on the open-file
    // description; it cannot invalidate memory or cause UB.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Read from a raw fd into `buf`, returning the number of bytes read.
///
/// A thin safe wrapper over `read(2)` so a `forbid(unsafe_code)` driver can
/// pull frames off a non-socket fd (e.g. a TUN/TAP device, which is not a
/// `UdpSocket` and so has no std read method available through this crate's
/// callers). A would-block condition surfaces as `io::ErrorKind::WouldBlock`.
/// A BSD TUN device's address-family header is stripped (see `tun_fd`).
pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = crate::tun_fd::read(fd, buf);
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(n).expect("non-negative read return fits usize"))
}

/// Write `buf` to a raw fd, returning the number of bytes written.
///
/// The safe counterpart of [`read_fd`] for a non-socket fd (e.g. writing a
/// decoded inner frame to a TUN/TAP device). A BSD TUN device gets its
/// address-family header (see `tun_fd`).
pub fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let n = crate::tun_fd::write(fd, buf);
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(n).expect("non-negative write return fits usize"))
}

impl Epoll {
    /// Create a new, empty `epoll` instance with `EPOLL_CLOEXEC`.
    pub fn create() -> io::Result<Self> {
        // SAFETY: `epoll_create1` creates a new epoll instance. `EPOLL_CLOEXEC`
        // is the only flag passed; the return value is checked below.
        let epoll_fd = unsafe { crate::epoll_sys::epoll_create1(crate::epoll_sys::EPOLL_CLOEXEC) };
        if epoll_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            epoll_fd,
            udp_fd: -1,
            tun_fd: -1,
            registered: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Register one fd for `EPOLLIN` with the given `token` user-data.
    ///
    /// Sets `fd` to non-blocking mode as a side effect.
    pub fn add(&self, fd: RawFd, token: u64) -> io::Result<()> {
        set_nonblocking(fd)?;
        self.ctl_add(fd, token)
    }

    /// Register `fd` again after [`Self::disarm`] (the shard loop does this
    /// each time it stops spinning): no `fcntl` (it is non-blocking since its
    /// first [`Self::add`]), and an fd that is still registered is fine.
    pub fn rearm(&self, fd: RawFd, token: u64) -> io::Result<()> {
        match self.ctl_add(fd, token) {
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            r => r,
        }
    }

    /// [`Self::remove`], where an fd that is not registered is fine.
    pub fn disarm(&self, fd: RawFd) -> io::Result<()> {
        match self.remove(fd) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            r => r,
        }
    }

    fn ctl_add(&self, fd: RawFd, token: u64) -> io::Result<()> {
        let mut ev = crate::epoll_sys::EpollEvent {
            events: crate::epoll_sys::EPOLLIN as u32,
            u64: token,
        };
        // SAFETY: `self.epoll_fd` is a valid epoll fd we created and own;
        // `fd` is a valid fd supplied by the caller; `ev` is a correctly
        // initialised `epoll_event` living on this stack frame for the duration
        // of the call.
        let rc = unsafe {
            crate::epoll_sys::epoll_ctl(
                self.epoll_fd,
                crate::epoll_sys::EPOLL_CTL_ADD,
                fd,
                &raw mut ev,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        self.registered
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Unregister an fd from the epoll instance (`EPOLL_CTL_DEL`).
    pub fn remove(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: `self.epoll_fd` is a valid epoll fd we created and own.
        // For `EPOLL_CTL_DEL`, Linux ignores the event pointer; passing null is safe.
        let rc = unsafe {
            crate::epoll_sys::epoll_ctl(
                self.epoll_fd,
                crate::epoll_sys::EPOLL_CTL_DEL,
                fd,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // `add` counted it; the count only sizes `wait`'s buffer, so a
        // racing add/remove pair can at worst size it one off.
        if self.registered.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            self.registered
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    /// Block until at least one registered fd is readable, or `timeout_ms`
    /// milliseconds elapse (`-1` blocks indefinitely).
    ///
    /// Clears `out` and appends all ready tokens. On timeout or `EINTR`, `out`
    /// is left empty and `Ok(())` is returned.
    pub fn wait_tokens(&self, timeout_ms: i32, out: &mut Vec<u64>) -> io::Result<()> {
        out.clear();
        let mut events = [crate::epoll_sys::EpollEvent { events: 0, u64: 0 }; 64];
        // SAFETY: `self.epoll_fd` is a valid epoll fd. `events` is a valid,
        // stack-allocated array whose length we pass as `maxevents`. The kernel
        // writes at most `maxevents` initialised entries, which we read below.
        let nfds = unsafe {
            crate::epoll_sys::epoll_wait(
                self.epoll_fd,
                events.as_mut_ptr(),
                libc::c_int::try_from(events.len()).expect("event array len fits c_int"),
                timeout_ms,
            )
        };
        if nfds < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                return Ok(());
            }
            return Err(e);
        }

        for ev in &events[..usize::try_from(nfds).expect("non-negative nfds fits usize")] {
            out.push(ev.u64);
        }
        Ok(())
    }

    /// Create an `epoll` instance registered for `EPOLLIN` on both `udp_fd`
    /// and `tun_fd`. Both fds are set non-blocking as a side effect (the
    /// driver drains them edge-safely with `MSG_DONTWAIT`/non-blocking reads).
    pub fn new(udp_fd: RawFd, tun_fd: RawFd) -> io::Result<Self> {
        let mut this = Self::create()?;
        this.udp_fd = udp_fd;
        this.tun_fd = tun_fd;
        this.add(udp_fd, udp_fd as u64)?;
        this.add(tun_fd, tun_fd as u64)?;
        Ok(this)
    }

    /// Block until one of the watched fds is readable, or `timeout_ms`
    /// milliseconds elapse (`-1` blocks indefinitely). Returns which fds are
    /// ready; an `EINTR` is reported as "nothing ready" so the caller retries
    /// its loop (running its timers) rather than erroring out.
    pub fn wait(&self, timeout_ms: i32) -> io::Result<Ready> {
        // The UDP and TUN fds, plus any added with `add` (AF_XDP sockets, one
        // per RX queue the shard owns): room for an event from each, so a
        // shard with many queues cannot crowd UDP or TUN out of a wait.
        const ON_STACK: usize = 64;
        let n = self
            .registered
            .load(std::sync::atomic::Ordering::Relaxed)
            .max(2);
        let mut stack = [crate::epoll_sys::EpollEvent { events: 0, u64: 0 }; ON_STACK];
        let mut heap = Vec::new();
        let events: &mut [crate::epoll_sys::EpollEvent] = if n <= ON_STACK {
            &mut stack[..]
        } else {
            heap.resize(n, crate::epoll_sys::EpollEvent { events: 0, u64: 0 });
            &mut heap[..]
        };
        // SAFETY: `self.epoll_fd` is a valid epoll fd. `events` is a valid,
        // initialised array (on the stack or the heap) whose length we pass as
        // `maxevents`. The kernel writes at most `maxevents` initialised
        // entries, which we read below.
        let nfds = unsafe {
            crate::epoll_sys::epoll_wait(
                self.epoll_fd,
                events.as_mut_ptr(),
                libc::c_int::try_from(events.len()).expect("event array len fits c_int"),
                timeout_ms,
            )
        };
        if nfds < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                return Ok(Ready::default());
            }
            return Err(e);
        }

        let mut ready = Ready::default();
        for ev in &events[..usize::try_from(nfds).expect("non-negative nfds fits usize")] {
            let fd = ev.u64 as RawFd;
            if fd == self.udp_fd {
                ready.udp = true;
            } else if fd == self.tun_fd {
                ready.tun = true;
            } else {
                ready.other = true;
            }
        }
        Ok(ready)
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        // SAFETY: `self.epoll_fd` is a valid fd we created in `new` and have not
        // closed elsewhere; closing it exactly once here is correct.
        unsafe { libc::close(self.epoll_fd) };
    }
}

/// Whether the other end of the connected socket `fd` has closed it
/// completely (`POLLHUP` or `POLLERR`), without reading from it. A peer
/// that only shut down its write side (it still reads) does not count: for
/// a Unix stream socket that is `POLLRDHUP`, not `POLLHUP`. yipd's control
/// socket uses it to notice a client that went away mid-ping (#558).
pub fn peer_hung_up(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the duration of the call; a zero timeout
    // never blocks.
    let r = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    r > 0 && pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0
}

/// An eventfd one thread writes to wake another that sleeps in
/// [`Epoll::wait`] with [`EventWake::fd`] added: yipd's worker shards wake
/// shard 0 when they forward it a control frame, so an echo probe is
/// answered and timed at once, not at shard 0's next poll timeout (#558).
///
/// Wakes coalesce: after one [`EventWake::wake`], further ones cost no
/// syscall until the waiter calls [`EventWake::drain`].
pub struct EventWake {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::OwnedFd,
    #[cfg(not(target_os = "linux"))]
    read_fd: std::os::fd::OwnedFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: std::os::fd::OwnedFd,
    pending: std::sync::atomic::AtomicBool,
}

#[cfg(not(target_os = "linux"))]
fn open_bsd_wake_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array; return value is checked.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned two newly owned file descriptors.
    let read_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe2` succeeded and returned two newly owned file descriptors.
    let write_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

impl EventWake {
    /// A fresh, non-blocking wake fd with nothing pending.
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            // SAFETY: plain eventfd(2) call with no pointers; the result is checked.
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: eventfd(2) just returned this fd and nothing else owns it.
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            Ok(Self {
                fd,
                pending: std::sync::atomic::AtomicBool::new(false),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (read_fd, write_fd) = open_bsd_wake_pipe()?;
            Ok(Self {
                read_fd,
                write_fd,
                pending: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }

    /// The fd to add to the waiter's [`Epoll`]; readable once woken.
    pub fn fd(&self) -> RawFd {
        use std::os::fd::AsRawFd;
        #[cfg(target_os = "linux")]
        {
            self.fd.as_raw_fd()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.read_fd.as_raw_fd()
        }
    }

    /// Make [`EventWake::fd`] readable, unless a wake is already pending.
    /// Call it after publishing the work (e.g. pushing to a ring).
    pub fn wake(&self) {
        use std::os::fd::AsRawFd;
        if self.pending.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let one: u64 = 1;
            // SAFETY: writes 8 bytes from a live u64 to our own open eventfd.
            // A failed write (EAGAIN at counter saturation) already means "woken".
            let _ = unsafe { libc::write(self.fd.as_raw_fd(), std::ptr::from_ref(&one).cast(), 8) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let one: u8 = 1;
            // SAFETY: writes 1 byte from a live u8 to our own open nonblocking pipe.
            // EAGAIN (pipe full) already means "woken".
            let _ = unsafe {
                libc::write(
                    self.write_fd.as_raw_fd(),
                    std::ptr::from_ref(&one).cast(),
                    1,
                )
            };
        }
    }

    /// Consume a wake, before looking for the work: the fd is no longer
    /// readable and the next [`EventWake::wake`] writes again. Work
    /// published by a wake that found one still pending is published
    /// before this returns, so the waiter's look afterwards sees it.
    pub fn drain(&self) {
        use std::os::fd::AsRawFd;
        #[cfg(target_os = "linux")]
        {
            let mut buf: u64 = 0;
            // SAFETY: reads 8 bytes into a live u64 from our own nonblocking
            // eventfd; EAGAIN (nothing to drain) is fine.
            let _ =
                unsafe { libc::read(self.fd.as_raw_fd(), std::ptr::from_mut(&mut buf).cast(), 8) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut buf = [0u8; 64];
            // SAFETY: drains bytes into a live stack buffer from our own
            // nonblocking pipe until EAGAIN (<= 0).
            while unsafe {
                libc::read(self.read_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
            } > 0
            {}
        }
        // Cleared after the read: a wake between the two found `pending`
        // set and skipped its write, and its work is already published.
        // A swap (a read-modify-write) synchronizes with that wake's swap,
        // so the work it published is visible here.
        self.pending
            .swap(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    #[test]
    fn wait_reports_each_fd_independently() {
        // Two loopback UDP sockets stand in for the "udp" and "tun" fds — both
        // are epoll-able (a regular file like /dev/null is not: epoll_ctl EPERM).
        let udp_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_tx.connect(udp_rx.local_addr().unwrap()).unwrap();

        let tun_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tun_tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tun_tx.connect(tun_rx.local_addr().unwrap()).unwrap();

        let ep = Epoll::new(udp_rx.as_raw_fd(), tun_rx.as_raw_fd()).unwrap();

        // Nothing sent yet ⇒ a short wait times out with neither fd ready.
        assert_eq!(ep.wait(10).unwrap(), Ready::default());

        // Only the "udp" fd is fed ⇒ only `udp` is reported.
        udp_tx.send(b"ping").unwrap();
        let after_udp = ep.wait(200).unwrap();
        assert!(after_udp.udp, "udp must be ready after a datagram arrives");
        assert!(
            !after_udp.tun,
            "tun must not be reported when only udp was fed"
        );
        udp_rx.recv(&mut [0u8; 8]).unwrap(); // drain so the next wait is clean

        // Only the "tun" fd is fed ⇒ only `tun` is reported.
        tun_tx.send(b"frame").unwrap();
        let after_tun = ep.wait(200).unwrap();
        assert!(after_tun.tun, "tun must be ready after a frame arrives");
        assert!(
            !after_tun.udp,
            "udp must not be reported when only tun was fed"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "real sockets and epoll")]
    fn many_ready_extra_fds_do_not_hide_udp_or_tun() {
        // 80 readable "AF_XDP" fds, more than the old 16-event array and the
        // 64 on the stack: the UDP and TUN fds must still be reported in the
        // same wait.
        let udp_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tun_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ep = Epoll::new(udp_rx.as_raw_fd(), tun_rx.as_raw_fd()).unwrap();
        let extra: Vec<UdpSocket> = (0..80)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for (i, s) in extra.iter().enumerate() {
            ep.add(s.as_raw_fd(), 1000 + i as u64).unwrap();
            tx.send_to(b"x", s.local_addr().unwrap()).unwrap();
        }
        tx.send_to(b"u", udp_rx.local_addr().unwrap()).unwrap();
        tx.send_to(b"t", tun_rx.local_addr().unwrap()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let r = ep.wait(200).unwrap();
        assert!(r.udp && r.tun && r.other, "{r:?}");
    }

    #[test]
    fn wait_times_out_with_nothing_ready() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ep = Epoll::new(a.as_raw_fd(), b.as_raw_fd()).unwrap();
        assert_eq!(
            ep.wait(5).unwrap(),
            Ready::default(),
            "idle fds must report nothing ready"
        );
    }

    #[test]
    fn test_read_write_fd_and_error_paths() {
        let sock1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock1.connect(sock2.local_addr().unwrap()).unwrap();

        let written = write_fd(sock1.as_raw_fd(), b"hello").unwrap();
        assert_eq!(written, 5);

        let mut buf = [0u8; 16];
        let read = read_fd(sock2.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(read, 5);
        assert_eq!(&buf[..5], b"hello");

        // Error paths
        assert!(set_nonblocking(-1).is_err());
        assert!(read_fd(-1, &mut buf).is_err());
        assert!(write_fd(-1, b"fail").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rearm_and_disarm_tolerate_the_state_they_leave() {
        let epoll = Epoll::create().expect("create epoll");
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid 2-element array passed to pipe(2).
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        }
        let (rx, tx) = (fds[0], fds[1]);
        epoll.add(rx, 5).unwrap();
        // Already registered: rearm is fine, a plain add is not.
        epoll.rearm(rx, 5).unwrap();
        assert_eq!(
            epoll.ctl_add(rx, 5).unwrap_err().raw_os_error(),
            Some(libc::EEXIST)
        );
        epoll.disarm(rx).unwrap();
        // Not registered: disarm is fine, a plain remove is not.
        epoll.disarm(rx).unwrap();
        assert_eq!(
            epoll.remove(rx).unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
        // Re-armed, it reports readiness again.
        epoll.rearm(rx, 5).unwrap();
        // SAFETY: `tx` is the pipe's open write end; a 1-byte stack buffer.
        assert_eq!(unsafe { libc::write(tx, [1u8].as_ptr().cast(), 1) }, 1);
        let mut ready = Vec::new();
        epoll.wait_tokens(0, &mut ready).unwrap();
        assert_eq!(ready, vec![5]);
        // Other errors still surface.
        assert!(epoll.rearm(-1, 5).is_err());
        assert!(epoll.disarm(-1).is_err());
        // SAFETY: `rx` is the pipe's read end made above, closed once.
        unsafe { libc::close(rx) };
        // SAFETY: `tx` is the pipe's write end made above, closed once.
        unsafe { libc::close(tx) };
    }

    #[test]
    fn epoll_dynamic_add_remove_and_wait_tokens() {
        let epoll = Epoll::create().expect("create epoll");
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid 2-element array passed as a mutable pointer to pipe(2).
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        }
        let (rx, tx) = (fds[0], fds[1]);

        epoll.add(rx, 42).expect("add rx fd");

        let mut ready = Vec::new();
        epoll.wait_tokens(0, &mut ready).expect("wait");
        assert!(ready.is_empty());

        // Write byte to pipe
        // SAFETY: `tx` is a valid open pipe write end; 1-byte array buffer is valid and readable.
        let written = unsafe { libc::write(tx, [1u8].as_ptr().cast(), 1) };
        assert_eq!(written, 1);

        epoll.wait_tokens(50, &mut ready).expect("wait");
        assert_eq!(ready, vec![42]);

        epoll.remove(rx).expect("remove rx fd");
        ready.clear();
        epoll.wait_tokens(0, &mut ready).expect("wait");
        assert!(ready.is_empty());

        // SAFETY: `rx` and `tx` are valid open pipe fds created by pipe(2) above.
        unsafe { libc::close(rx) };
        // SAFETY: `tx` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tx) };
    }

    #[test]
    fn remove_counts_down_and_never_below_zero() {
        use std::sync::atomic::Ordering::Relaxed;
        let epoll = Epoll::create().expect("create epoll");
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid 2-element array passed to pipe(2).
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        }
        let (rx, tx) = (fds[0], fds[1]);
        epoll.add(rx, 7).expect("add");
        assert_eq!(epoll.registered.load(Relaxed), 1);
        epoll.remove(rx).expect("remove");
        assert_eq!(epoll.registered.load(Relaxed), 0);
        // Registered but not counted (a racing add/remove pair): the
        // count stays at zero instead of wrapping.
        epoll.add(rx, 7).expect("add again");
        epoll.registered.store(0, Relaxed);
        epoll.remove(rx).expect("remove again");
        assert_eq!(epoll.registered.load(Relaxed), 0);
        // A failed remove leaves the count alone.
        epoll.registered.store(3, Relaxed);
        assert!(epoll.remove(rx).is_err(), "rx is no longer registered");
        assert_eq!(epoll.registered.load(Relaxed), 3);
        // SAFETY: `rx` and `tx` are pipe fds created above.
        unsafe { libc::close(rx) };
        // SAFETY: `tx` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tx) };
    }

    #[test]
    fn event_wake_wakes_epoll_once_until_drained() {
        let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let (c, d) = std::os::unix::net::UnixDatagram::pair().unwrap();
        use std::os::fd::AsRawFd;
        let ep = Epoll::new(a.as_raw_fd(), c.as_raw_fd()).unwrap();
        let w = EventWake::new().unwrap();
        ep.add(w.fd(), w.fd() as u64).unwrap();
        assert_eq!(ep.wait(0).unwrap(), Ready::default(), "nothing yet");
        w.wake();
        w.wake();
        assert!(ep.wait(1000).unwrap().other, "woken");
        w.drain();
        assert_eq!(ep.wait(0).unwrap(), Ready::default(), "drained");
        w.wake();
        assert!(ep.wait(1000).unwrap().other, "woken again after a drain");
        drop((b, d));
    }

    #[test]
    fn peer_hung_up_on_close_but_not_on_write_shutdown() {
        // A fd that was never opened: poll reports POLLNVAL, not a hang-up.
        assert!(!peer_hung_up(i32::MAX));
        use std::os::fd::AsRawFd;
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(!peer_hung_up(a.as_raw_fd()), "connected");
        b.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(!peer_hung_up(a.as_raw_fd()), "half-closed: still reading");
        drop(b);
        assert!(peer_hung_up(a.as_raw_fd()), "closed");
    }
}
