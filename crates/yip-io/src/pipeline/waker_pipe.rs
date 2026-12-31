//! OpenBSD has no eventfd: the waker uses a non-blocking pipe there.
//!
//! Only built on OpenBSD, so the Linux mutation tests skip this file
//! (`.cargo/mutants.toml`).

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// A non-blocking, close-on-exec pipe, as `(read, write)`.
pub(super) fn wake_fds() -> io::Result<(OwnedFd, Option<OwnedFd>)> {
    let fds = crate::pipe_nonblock_cloexec()?;
    // SAFETY: `pipe_nonblock_cloexec` just returned these two fds and nothing else owns them.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: as above, the write end.
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((r, Some(w)))
}

/// Empty the pipe: read until it would block.
pub(super) fn drain(fd: RawFd) {
    let mut buf = [0u8; 64];
    // SAFETY: reads at most 64 bytes into a live buffer from our own
    // nonblocking pipe; EAGAIN (nothing left) ends the loop.
    while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
}
