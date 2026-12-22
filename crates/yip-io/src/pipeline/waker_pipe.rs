//! OpenBSD has no eventfd: the waker uses a non-blocking pipe there.
//!
//! Only built on OpenBSD, so the Linux mutation tests skip this file
//! (`.cargo/mutants.toml`).

use std::io;
use std::os::fd::RawFd;

/// A non-blocking, close-on-exec pipe, as `(read, write)`.
pub(super) fn wake_fds() -> io::Result<(RawFd, RawFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two fds pipe2(2) writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

/// Empty the pipe: read until it would block.
pub(super) fn drain(fd: RawFd) {
    let mut buf = [0u8; 64];
    // SAFETY: reads at most 64 bytes into a live buffer from our own
    // nonblocking pipe; EAGAIN (nothing left) ends the loop.
    while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
}
