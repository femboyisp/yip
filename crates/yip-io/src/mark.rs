//! The firewall mark on yipd's underlay sockets (#573).
//!
//! While an exit route is up, everything without this mark is routed into the
//! tunnel. What yipd itself sends to peers, relays, the controller and the CA
//! must carry it, or it would go into the tunnel it is carrying.

use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, Ordering};

/// The mark. It avoids the bits other software tests: Tailscale's
/// `0x40000`/`0x80000` under `0xff0000`, kube-proxy's `0x4000`/`0x8000`,
/// Cilium's `0x0f00`, and wg-quick's usual `51820`.
pub const UNDERLAY_MARK: u32 = 0x0079_0069;

/// The OS error of the last socket that could not be marked; 0: none.
static FAILED: AtomicI32 = AtomicI32::new(0);

/// Mark `sock` as yipd's own underlay traffic. Call it before `connect`: a
/// connected socket has already chosen its route. Accepted TCP sockets
/// inherit the listener's mark.
///
/// It needs `CAP_NET_ADMIN` (or `CAP_NET_RAW` since Linux 5.17). Without
/// either, yipd works as long as no exit route is up, so a failure is not
/// returned: [`mark_failure`] reports it, and exit routes are refused.
///
/// A no-op on other platforms.
#[cfg(unix)]
pub fn mark_underlay(sock: &impl AsRawFd) {
    #[cfg(target_os = "linux")]
    if let Err(e) = set_mark(sock.as_raw_fd(), UNDERLAY_MARK) {
        FAILED.store(e.raw_os_error().unwrap_or(libc::EIO), Ordering::Relaxed);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sock;
}

/// No-op on non-Unix platforms.
#[cfg(not(unix))]
pub fn mark_underlay<T>(_sock: &T) {}

/// Why some underlay socket of this process is unmarked, if one is.
pub fn mark_failure() -> Option<io::Error> {
    match FAILED.load(Ordering::Relaxed) {
        0 => None,
        e => Some(io::Error::from_raw_os_error(e)),
    }
}

#[cfg(target_os = "linux")]
fn set_mark(fd: std::os::fd::RawFd, mark: u32) -> io::Result<()> {
    // SAFETY: `mark` is a live `u32`, the option's type, and its size is
    // passed as the length. A bad `fd` is an error return, not undefined.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            std::ptr::from_ref(&mark).cast::<libc::c_void>(),
            4,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The mark on `sock` (0: none).
#[cfg(target_os = "linux")]
pub fn mark_of(sock: &impl AsRawFd) -> io::Result<u32> {
    let mut mark: u32 = 0;
    let mut len: libc::socklen_t = 4;
    // SAFETY: `mark` and `len` are live and writable, and `len` holds the
    // size of `mark`.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            std::ptr::from_mut(&mut mark).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(mark)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// With the capability the socket carries the mark; without it the
    /// failure is remembered.
    #[test]
    fn a_socket_is_marked_or_the_failure_is_remembered() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(mark_of(&s).unwrap(), 0);
        let allowed = set_mark(s.as_raw_fd(), 0).is_ok();
        mark_underlay(&s);
        if allowed {
            assert_eq!(mark_of(&s).unwrap(), UNDERLAY_MARK);
        } else {
            assert_eq!(mark_of(&s).unwrap(), 0);
            let e = mark_failure().expect("remembered");
            assert_eq!(e.raw_os_error(), Some(libc::EPERM));
        }
        assert!(set_mark(-1, 1).is_err());
        assert!(mark_of(&-1).is_err());
    }

    #[test]
    fn the_mark_avoids_bits_other_software_tests() {
        let m = UNDERLAY_MARK;
        assert!(
            ![0x4_0000, 0x8_0000].contains(&(m & 0xff_0000)),
            "Tailscale"
        );
        assert_eq!(m & 0xc000, 0, "kube-proxy");
        assert_eq!(m & 0x0f00, 0, "Cilium");
        assert_ne!(m, 51820, "wg-quick");
    }
}
