//! `read(2)` and `write(2)` on a fd that may be a TUN device, with the
//! syscalls' return convention (`-1` and `errno` on failure).
//!
//! Linux TUN fds carry bare IP packets (`IFF_NO_PI`), so these are the plain
//! syscalls. On FreeBSD and OpenBSD a TUN fd's packets carry a 4-byte
//! address-family header; `yip-device` registers each such fd for as long as
//! it is open, and for those these add the header on write and strip it on
//! read. Any other fd (a pipe, a socket) is read and written as is.

use std::os::fd::RawFd;

/// Read one packet from `fd` into `buf`.
#[inline]
pub(crate) fn read(fd: RawFd, buf: &mut [u8]) -> libc::ssize_t {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    if yip_device::af_frame::is_framed(fd) {
        return yip_device::af_frame::read(fd, buf);
    }
    // SAFETY: `buf` is a live, exclusively borrowed buffer of `buf.len()`
    // bytes; `read` writes at most that many.
    unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) }
}

/// Write the packet `buf` to `fd`.
#[inline]
pub(crate) fn write(fd: RawFd, buf: &[u8]) -> libc::ssize_t {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    if yip_device::af_frame::is_framed(fd) {
        return yip_device::af_frame::write(fd, buf);
    }
    // SAFETY: `buf` is a live buffer of `buf.len()` bytes; `write` only
    // reads it.
    unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) }
}
