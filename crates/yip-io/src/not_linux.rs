//! What stands in for the Linux-only pieces off Linux: io_uring, UDP GSO
//! (`UDP_SEGMENT`), thread pinning and `SO_REUSEPORT` steering. Each says
//! "not here" in the way its caller already handles (see `lib.rs`).
//!
//! Only built off Linux, so the Linux mutation tests skip this file
//! (`.cargo/mutants.toml`); the BSD VM jobs run it.

use std::io;
use std::net::UdpSocket;

use crate::{DataPlaneIo, PlainIo};

/// io_uring is Linux-only. Elsewhere the probe says no, and a caller that
/// asks for the ring anyway gets the portable poll loop.
pub mod uring {
    use std::io;
    use std::os::fd::RawFd;

    use crate::poll::Dispatch;

    /// The portable poll loop: there is no io_uring here.
    pub fn run_uring<D: Dispatch>(udp_fd: RawFd, tun_fd: RawFd, d: &mut D) -> io::Result<()> {
        crate::poll::run_poll(udp_fd, tun_fd, false, false, d)
    }

    /// There is no io_uring here.
    pub fn uring_available() -> bool {
        false
    }
}

/// See `udp_segment_opt` in `lib.rs`: there is no UDP GSO here.
#[inline]
pub(crate) fn udp_segment_opt() -> io::Result<(libc::c_int, libc::c_int)> {
    Err(io::Error::from_raw_os_error(libc::EINVAL))
}

/// Pinning is a Linux tuning: elsewhere the thread runs where the scheduler
/// puts it, and the call reports so.
pub fn pin_current_thread(_core: usize) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "thread pinning is only supported on Linux",
    ))
}

/// Nothing to undo where threads are never pinned.
pub fn unpin_current_thread() -> io::Result<()> {
    Ok(())
}

/// The portable plain-socket backend: there is no io_uring here.
pub fn select_backend(socket: UdpSocket) -> Box<dyn DataPlaneIo> {
    Box::new(PlainIo::new(socket))
}

/// Steering takes `SO_ATTACH_REUSEPORT_CBPF`, which only Linux has: elsewhere
/// the kernel keeps choosing.
pub fn steer_by_counter(_sock: &UdpSocket, _steered: u8, count: u32) -> io::Result<()> {
    if count == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_REUSEPORT steering is only supported on Linux",
    ))
}

/// The BSDs refuse a socket buffer larger than `kern.ipc.maxsockbuf` with
/// `ENOBUFS`, where Linux clamps it. Ask for `size`, then half as much each
/// time the kernel says no, down to 64 KiB.
pub(crate) fn set_socket_buffers(fd: std::os::fd::RawFd, size: i32) -> io::Result<()> {
    const FLOOR: i32 = 64 << 10;
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        let mut want = size;
        loop {
            match crate::set_single_buffer_opt(fd, None, opt, want) {
                Ok(()) => break,
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) && want > FLOOR => {
                    want = (want / 2).max(FLOOR);
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}
