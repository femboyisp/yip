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
                    want = match usable_max() {
                        Some(max) if max < want => max.max(FLOOR),
                        _ => (want / 2).max(FLOOR),
                    };
                }
                Err(e) => return Err(e),
            }
        }
        if want < size {
            warn_cut_once(size, want);
        }
    }
    Ok(())
}

/// The largest socket buffer FreeBSD grants: `kern.ipc.maxsockbuf` less
/// the mbuf overhead it reserves (`sb_max_adj = maxsockbuf * MCLBYTES /
/// (MSIZE + MCLBYTES)`, about 89%).
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
fn usable_max() -> Option<i32> {
    // A `u_long`: 8 bytes, or 4 written into the zeroed low half on a
    // little-endian 32-bit kernel.
    let mut max: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: the name is NUL-terminated; `max` and `len` are live locals
    // large enough for the `u_long` this sysctl returns; no new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.ipc.maxsockbuf".as_ptr(),
            std::ptr::from_mut(&mut max).cast::<libc::c_void>(),
            &raw mut len,
            #[cfg(target_os = "macos")]
            std::ptr::null_mut(),
            #[cfg(not(target_os = "macos"))]
            std::ptr::null(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    usable_of(max)
}

/// FreeBSD's `sb_max_adj` for a `kern.ipc.maxsockbuf` of `max` bytes.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
fn usable_of(max: u64) -> Option<i32> {
    const MCLBYTES: u64 = 2048;
    const MSIZE: u64 = 256;
    i32::try_from(max.checked_mul(MCLBYTES)? / (MSIZE + MCLBYTES)).ok()
}

#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
fn usable_max() -> Option<i32> {
    None
}

/// What to tell the operator when a socket buffer came out at `got` bytes,
/// or `None` when that is the platform's fixed ceiling and nothing raises it.
fn cut_advice(got: i32) -> Option<&'static str> {
    if cfg!(any(target_os = "freebsd", target_os = "macos")) {
        Some(
            "raise kern.ipc.maxsockbuf: about 89% of it is usable, so \
             `sysctl kern.ipc.maxsockbuf=8388608` allows 4 MiB",
        )
    } else if cfg!(target_os = "openbsd") {
        // `sb_max` is a fixed 2 MiB (SB_MAX, no sysctl): halving the 4 MiB
        // default lands on it every time, which is not worth a warning.
        (got < OPENBSD_SB_MAX).then_some("the kernel is short of mbuf memory (netstat -m)")
    } else {
        Some("the kernel's socket buffer limit is below it")
    }
}

/// OpenBSD's `SB_MAX`, the largest socket buffer it grants.
const OPENBSD_SB_MAX: i32 = 2 << 20;

/// Say once, per process, that a socket buffer came out smaller than asked
/// and what raises the limit: under load a full receive buffer drops
/// datagrams (`netstat -s -p udp`: "dropped due to full socket buffers").
fn warn_cut_once(asked: i32, got: i32) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some(how) = cut_advice(got) else { return };
    if WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    eprintln!(
        "warning: UDP socket buffers cut from {} KiB to {} KiB, so bursts \
         may be dropped under load: {how}",
        asked / 1024,
        got / 1024
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_buffer_names_what_raises_the_limit() {
        if cfg!(any(target_os = "freebsd", target_os = "macos")) {
            assert!(cut_advice(1 << 20).unwrap().contains("kern.ipc.maxsockbuf"));
            assert!(usable_max().unwrap() > 0);
        } else if cfg!(target_os = "openbsd") {
            assert_eq!(cut_advice(OPENBSD_SB_MAX), None);
            assert!(cut_advice(OPENBSD_SB_MAX / 2).is_some());
        } else {
            assert!(cut_advice(1 << 20).is_some());
        }
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn freebsd_grants_about_89_percent_of_maxsockbuf() {
        // The 2 MiB default grants 1820 KiB, so a 2 MiB request fails.
        assert_eq!(usable_of(2 << 20), Some(1_864_135));
        assert_eq!(usable_of(8 << 20), Some(7_456_540));
        assert_eq!(usable_of(u64::MAX), None);
    }

    #[test]
    fn a_huge_request_is_cut_to_what_the_kernel_grants() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&sock);
        set_socket_buffers(fd, 1 << 30).unwrap();
        let mut got: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is open; `got` and `len` are live locals of the
        // sizes getsockopt expects for SO_RCVBUF.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                std::ptr::from_mut(&mut got).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        assert!((64 << 10..1 << 30).contains(&got), "got {got}");
        if let Some(max) = usable_max() {
            assert!(got <= max, "got {got}, usable {max}");
        }
    }
}
