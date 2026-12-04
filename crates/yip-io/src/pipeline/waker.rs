//! eventfd-based wakeup that only costs a syscall when the waiter is parked.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub struct Waker {
    fd: RawFd,
    parked: AtomicBool,
}

impl Waker {
    pub fn new() -> io::Result<Arc<Self>> {
        // SAFETY: plain eventfd(2) call with no pointers.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self {
            fd,
            parked: AtomicBool::new(false),
        }))
    }

    /// Wake the waiter; writes the eventfd only if it is parked.
    pub fn wake(&self) {
        if self.parked.swap(false, Ordering::SeqCst) {
            let one: u64 = 1;
            // SAFETY: writes 8 bytes from a live u64 to our own open eventfd.
            // A failed write (EAGAIN at counter saturation) already means "woken".
            let _ = unsafe { libc::write(self.fd, std::ptr::from_ref(&one).cast(), 8) };
        }
    }

    /// Park until woken, `ready()` is true, or `timeout_ms` elapses.
    pub fn wait(&self, timeout_ms: i32, ready: impl Fn() -> bool) -> io::Result<()> {
        self.parked.store(true, Ordering::SeqCst);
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
        let mut buf: u64 = 0;
        // SAFETY: reads 8 bytes into a live u64 from our own nonblocking
        // eventfd; EAGAIN (nothing to drain) is fine.
        let _ = unsafe { libc::read(self.fd, std::ptr::from_mut(&mut buf).cast(), 8) };
        Ok(())
    }
}

impl Drop for Waker {
    fn drop(&mut self) {
        // SAFETY: we own fd and close it exactly once.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn waker_wakes_a_parked_waiter_and_times_out_otherwise() {
        let w = Waker::new().unwrap();
        let t = std::time::Instant::now();
        w.wait(20, || false).unwrap();
        assert!(t.elapsed() >= std::time::Duration::from_millis(15));
        let w2 = w.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(5));
            w2.wake();
        });
        let t = std::time::Instant::now();
        w.wait(1_000, || false).unwrap();
        assert!(t.elapsed() < std::time::Duration::from_millis(500));
        h.join().unwrap();
    }
}
