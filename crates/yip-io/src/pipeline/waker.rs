//! eventfd-based wakeup that only costs a syscall when the waiter is parked.
//! OpenBSD has no eventfd: a non-blocking pipe stands in for it there.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::Arc;

pub struct Waker {
    /// Polled and drained by the waiter.
    fd: RawFd,
    /// Written by `wake`: `fd` itself for an eventfd, a pipe's other end.
    wfd: RawFd,
    parked: AtomicBool,
}

#[cfg(target_os = "openbsd")]
#[path = "waker_pipe.rs"]
mod pipe;
#[cfg(target_os = "openbsd")]
use pipe::{drain, wake_fds};

/// A non-blocking, close-on-exec eventfd, as `(read, write)` (one fd).
#[cfg(not(target_os = "openbsd"))]
fn wake_fds() -> io::Result<(RawFd, RawFd)> {
    // SAFETY: plain eventfd(2) call with no pointers.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fd, fd))
}

impl Waker {
    pub fn new() -> io::Result<Arc<Self>> {
        let (fd, wfd) = wake_fds()?;
        Ok(Arc::new(Self {
            fd,
            wfd,
            parked: AtomicBool::new(false),
        }))
    }

    /// Wake the waiter; writes the eventfd only if it is parked.
    pub fn wake(&self) {
        // Order the producer's ring push before the `parked` read (pairs with `wait`).
        fence(Ordering::SeqCst);
        if self.parked.swap(false, Ordering::SeqCst) {
            let one: u64 = 1;
            // SAFETY: writes 8 bytes from a live u64 to our own open eventfd
            // (or pipe). A failed write (EAGAIN at counter saturation, or a
            // full pipe) already means "woken".
            let _ = unsafe { libc::write(self.wfd, std::ptr::from_ref(&one).cast(), 8) };
        }
    }

    #[cfg(test)]
    fn is_parked(&self) -> bool {
        self.parked.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn counter(&self) -> u64 {
        let mut buf: u64 = 0;
        // SAFETY: reads 8 bytes into a live u64 from our own nonblocking eventfd.
        let r = unsafe { libc::read(self.fd, std::ptr::from_mut(&mut buf).cast(), 8) };
        if r == 8 {
            buf
        } else {
            0
        }
    }

    /// Park until woken, `ready()` is true, or `timeout_ms` elapses.
    pub fn wait(&self, timeout_ms: i32, ready: impl Fn() -> bool) -> io::Result<()> {
        // Short adaptive spin (~3-5 us) before entering the kernel poll(2)
        // syscall avoids eventfd write + scheduler wakeup overhead when the
        // upstream stage is only microseconds away from pushing a batch.
        const SPIN_ITERS: u32 = 256;
        for _ in 0..SPIN_ITERS {
            if ready() {
                return Ok(());
            }
            std::hint::spin_loop();
        }
        self.parked.store(true, Ordering::SeqCst);
        // Order the `parked` store before the readiness re-check (pairs with `wake`).
        fence(Ordering::SeqCst);
        if !ready() {
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the duration of the call.
            let r = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    self.parked.store(false, Ordering::SeqCst);
                    return Err(e);
                }
            }
        }
        self.parked.store(false, Ordering::SeqCst);
        drain(self.fd);
        Ok(())
    }
}

/// Empty the eventfd: one read.
#[cfg(not(target_os = "openbsd"))]
fn drain(fd: RawFd) {
    let mut buf: u64 = 0;
    // SAFETY: reads 8 bytes into a live u64 from our own nonblocking
    // eventfd; EAGAIN (nothing to drain) is fine.
    let _ = unsafe { libc::read(fd, std::ptr::from_mut(&mut buf).cast(), 8) };
}

impl Drop for Waker {
    fn drop(&mut self) {
        // SAFETY: we own fd and close it exactly once.
        unsafe { libc::close(self.fd) };
        // A pipe's write end is a second fd; an eventfd's is `fd` itself.
        // SAFETY: we own wfd and close it exactly once.
        #[cfg(target_os = "openbsd")]
        unsafe {
            libc::close(self.wfd)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn waker_wakes_a_parked_waiter_and_times_out_otherwise() {
        let w = Waker::new().unwrap();
        let t = Instant::now();
        w.wait(20, || false).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(15));
        let w2 = w.clone();
        // The waking thread fires only once the waiter is parked, so there is
        // no dependence on scheduling delays.
        let h = std::thread::spawn(move || {
            while !w2.is_parked() {
                std::thread::yield_now();
            }
            w2.wake();
        });
        let t = Instant::now();
        w.wait(10_000, || false).unwrap();
        assert!(t.elapsed() < Duration::from_secs(5));
        h.join().unwrap();
    }

    #[test]
    fn wait_returns_at_once_when_ready() {
        let w = Waker::new().unwrap();
        let t = Instant::now();
        w.wait(10_000, || true).unwrap();
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(!w.is_parked());
    }

    #[test]
    fn wake_without_a_parked_waiter_does_not_write() {
        let w = Waker::new().unwrap();
        w.wake();
        assert_eq!(w.counter(), 0);
        // A wait afterwards is not woken spuriously.
        let t = Instant::now();
        w.wait(20, || false).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn drained_counter_does_not_cause_an_instant_second_return() {
        let w = Waker::new().unwrap();
        let w2 = w.clone();
        let h = std::thread::spawn(move || {
            while !w2.is_parked() {
                std::thread::yield_now();
            }
            w2.wake();
        });
        w.wait(10_000, || false).unwrap();
        h.join().unwrap();
        let t = Instant::now();
        w.wait(30, || false).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(25));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drop_closes_fd() {
        // Tests run on parallel threads, so another test may reuse the fd
        // number as soon as `Drop` closes it. Identify this eventfd by its
        // kernel-unique `eventfd-id` instead of by number: after the drop the
        // fd number must be closed or belong to something else.
        fn eventfd_id(fd: i32) -> Option<String> {
            std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
                .ok()?
                .lines()
                .find_map(|l| l.strip_prefix("eventfd-id:").map(|v| v.trim().to_string()))
        }
        let w = Waker::new().unwrap();
        let fd = w.fd;
        let id = eventfd_id(fd).expect("a live waker is an eventfd with an id");
        drop(w);
        assert_ne!(
            eventfd_id(fd),
            Some(id),
            "the waker's eventfd is still open"
        );
    }

    /// Both ends are non-blocking (a wait never hangs on a drained fd) and
    /// close on exec.
    #[test]
    fn wake_fds_are_non_blocking_and_close_on_exec() {
        let (r, w) = wake_fds().unwrap();
        for fd in [r, w] {
            // SAFETY: fcntl reads the flags of an fd just opened.
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            // SAFETY: as above, the fd flags.
            let fdfl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(fl & libc::O_NONBLOCK != 0, "fd {fd} blocks");
            assert!(fdfl & libc::FD_CLOEXEC != 0, "fd {fd} is inherited");
        }
        for fd in if r == w { vec![r] } else { vec![r, w] } {
            // SAFETY: closing the fds opened above, once each.
            unsafe { libc::close(fd) };
        }
    }
}
