//! What the local host says about datagram size, for the MTU black-hole check
//! (#536, #538): which destinations had a datagram refused as too large
//! (`EMSGSIZE`), and the MTU of the interface a destination is reached by.
//!
//! On a socket that does not fragment ([`crate::set_no_fragment`], the
//! `PROBE` modes) the kernel refuses exactly the datagrams larger than the
//! egress interface's MTU; ICMP plays no part, so neither signal can be forged
//! from the path (RFC 8899 §4.4 lets such a local signal cut the size at once).
//!
//! Also the IPv4 destinations sent to with DF clear: those behind a path
//! narrower than yip's smallest datagram, which only router fragmentation
//! carries (#538). Every other datagram keeps DF set.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

/// Destinations remembered at once; the oldest is forgotten past this.
const MAX_DESTINATIONS: usize = 256;

/// Bumped on every refusal, for a cheap "anything new?" check.
static SEQ: AtomicU64 = AtomicU64::new(0);
/// Each destination's latest refusal, as a value of [`SEQ`].
static BY_DESTINATION: Mutex<Vec<(SocketAddr, u64)>> = Mutex::new(Vec::new());

/// Record that a datagram to `dst` was refused as too large (`EMSGSIZE`).
/// Called by the send paths; dropping the datagram is up to them.
pub fn note_too_big(dst: SocketAddr) {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let Ok(mut by_dst) = BY_DESTINATION.lock() else {
        return;
    };
    if let Some(entry) = by_dst.iter_mut().find(|(d, _)| *d == dst) {
        entry.1 = seq;
        return;
    }
    if by_dst.len() >= MAX_DESTINATIONS {
        by_dst.remove(0);
    }
    by_dst.push((dst, seq));
}

/// A value that changes whenever any datagram is refused as too large.
pub fn too_big_seq() -> u64 {
    SEQ.load(Ordering::Relaxed)
}

/// A value that changes whenever a datagram to `dst` is refused as too
/// large; 0 if none has been (or it was forgotten).
pub fn too_big_seq_toward(dst: SocketAddr) -> u64 {
    BY_DESTINATION
        .lock()
        .ok()
        .and_then(|by_dst| by_dst.iter().find(|(d, _)| *d == dst).map(|e| e.1))
        .unwrap_or(0)
}

/// A destination sent to with DF clear: counted holds, and a time until
/// which it is DF-clear without one ([`df_clear_briefly`]).
struct DfClear {
    dst: SocketAddr,
    holds: u32,
    until: Option<std::time::Instant>,
}

impl DfClear {
    fn live(&self, now: std::time::Instant) -> bool {
        self.holds > 0 || self.until.is_some_and(|t| t > now)
    }
}

/// How long [`df_clear_briefly`] lasts: a handshake's flight and retries.
const DF_CLEAR_BRIEFLY: std::time::Duration = std::time::Duration::from_secs(3);

/// Destinations sent to with DF clear.
static DF_CLEAR: Mutex<Vec<DfClear>> = Mutex::new(Vec::new());
/// How many destinations [`DF_CLEAR`] holds, for a lock-free fast path.
static DF_CLEAR_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Send to `dst` with DF clear until a matching [`release_df_clear`]. Holds
/// are counted: a session and the one a rekey hands over to may both hold.
/// Only IPv4 destinations (IPv4-mapped included) make sense here: IPv6
/// routers never fragment.
pub fn hold_df_clear(dst: SocketAddr) {
    let Ok(mut held) = DF_CLEAR.lock() else {
        return;
    };
    if let Some(entry) = held.iter_mut().find(|e| e.dst == dst) {
        entry.holds = entry.holds.saturating_add(1);
        return;
    }
    held.push(DfClear {
        dst,
        holds: 1,
        until: None,
    });
    DF_CLEAR_COUNT.store(held.len(), Ordering::Release);
}

/// Send to `dst` with DF clear for the next few seconds: for handshake
/// flights, which are fixed in size (no probes among them) and larger than
/// a path narrower than yip's floor carries without fragmentation. Each call
/// extends the time.
pub fn df_clear_briefly(dst: SocketAddr) {
    let Ok(mut held) = DF_CLEAR.lock() else {
        return;
    };
    let until = Some(std::time::Instant::now() + DF_CLEAR_BRIEFLY);
    if let Some(entry) = held.iter_mut().find(|e| e.dst == dst) {
        entry.until = until;
        return;
    }
    held.push(DfClear {
        dst,
        holds: 0,
        until,
    });
    DF_CLEAR_COUNT.store(held.len(), Ordering::Release);
}

/// Drop one hold taken with [`hold_df_clear`].
pub fn release_df_clear(dst: SocketAddr) {
    let Ok(mut held) = DF_CLEAR.lock() else {
        return;
    };
    if let Some(entry) = held.iter_mut().find(|e| e.dst == dst) {
        entry.holds = entry.holds.saturating_sub(1);
    }
    let now = std::time::Instant::now();
    held.retain(|e| e.live(now));
    DF_CLEAR_COUNT.store(held.len(), Ordering::Release);
}

/// Whether any destination is sent to with DF clear (one atomic load).
pub fn any_df_clear() -> bool {
    DF_CLEAR_COUNT.load(Ordering::Acquire) > 0
}

/// Whether `dst` is sent to with DF clear.
pub fn is_df_clear(dst: SocketAddr) -> bool {
    if !any_df_clear() {
        return false;
    }
    let Ok(mut held) = DF_CLEAR.lock() else {
        return false;
    };
    let now = std::time::Instant::now();
    if held.iter().any(|e| !e.live(now)) {
        held.retain(|e| e.live(now));
        DF_CLEAR_COUNT.store(held.len(), Ordering::Release);
    }
    held.iter().any(|e| e.dst == dst)
}

/// Send `bytes` to `dst` on `fd` with DF clear, so routers may fragment it:
/// the socket's `IP_MTU_DISCOVER` is set to `IP_PMTUDISC_DONT` for this one
/// send and back to `IP_PMTUDISC_PROBE` after (the send paths' threads own
/// their sockets). Errors are those of `sendto`; a full send buffer drops
/// the datagram, as elsewhere.
///
/// # Errors
///
/// A failed `sendto` other than a full buffer, or `Unsupported` off Linux.
pub fn send_df_clear(fd: std::os::fd::RawFd, bytes: &[u8], dst: SocketAddr) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let set = |value: libc::c_int| {
            // SAFETY: `fd` is an open socket; `value` is a live `c_int` whose
            // size is passed as the option length.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    std::ptr::from_ref(&value).cast::<libc::c_void>(),
                    libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                        .expect("c_int size fits socklen_t"),
                )
            }
        };
        let (storage, len) = crate::std_to_sockaddr(dst);
        set(libc::IP_PMTUDISC_DONT);
        // SAFETY: `bytes` and `storage` are live for the call; `len` is the
        // length of the address in `storage`.
        let rc = unsafe {
            libc::sendto(
                fd,
                bytes.as_ptr().cast::<libc::c_void>(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
                std::ptr::from_ref(&storage).cast::<libc::sockaddr>(),
                len,
            )
        };
        let err = (rc < 0).then(io::Error::last_os_error);
        set(libc::IP_PMTUDISC_PROBE);
        match err {
            Some(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EAGAIN | libc::ENOBUFS | libc::EMSGSIZE)
                ) =>
            {
                Ok(())
            }
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, bytes, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DF-clear sends are only supported on Linux",
        ))
    }
}

/// The MTU of the local interface that traffic to `dst` leaves by: the
/// largest IP packet a socket that does not fragment may send there.
///
/// Found as the interface holding the source address the kernel picks for
/// `dst` (a connected UDP socket's local address; nothing is sent).
///
/// # Errors
///
/// No route to `dst`, no interface with that source address, a failed
/// `ioctl`, or [`io::ErrorKind::Unsupported`] off Linux.
pub fn interface_mtu_toward(dst: SocketAddr) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        linux::interface_mtu_toward(dst)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dst;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface MTU lookup is only supported on Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CStr;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;

    pub(super) fn interface_mtu_toward(dst: SocketAddr) -> io::Result<u32> {
        let dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
        let any: IpAddr = if dst.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let sock = UdpSocket::bind(SocketAddr::new(any, 0))?;
        sock.connect(dst)?;
        let src = sock.local_addr()?.ip();
        let name = interface_with(src)?;
        // SAFETY: an all-zero `ifreq` is valid (a C struct of plain integers
        // and arrays, and a union of them).
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        let bytes = name.to_bytes();
        if bytes.len() >= req.ifr_name.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "interface name too long",
            ));
        }
        for (d, s) in req.ifr_name.iter_mut().zip(bytes) {
            *d = libc::c_char::from_ne_bytes([*s]);
        }
        // SAFETY: `sock` is an open socket; `req` is a live, NUL-terminated
        // `ifreq` that `SIOCGIFMTU` reads the name from and writes the MTU to.
        let rc = unsafe {
            libc::ioctl(
                sock.as_raw_fd(),
                libc::SIOCGIFMTU,
                std::ptr::from_mut(&mut req),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `SIOCGIFMTU` succeeded, so the kernel filled `ifru_mtu`.
        let mtu = unsafe { req.ifr_ifru.ifru_mtu };
        u32::try_from(mtu).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative MTU"))
    }

    /// The name of the interface that has address `ip`.
    fn interface_with(ip: IpAddr) -> io::Result<std::ffi::CString> {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `head` is a valid out-pointer; on success it holds a list
        // that is freed below.
        if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found = None;
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: `cur` is a non-null node of the list, not freed until
            // after the loop; the reference does not outlive this pass.
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            if crate::ifaddrs::sockaddr_ip(ifa.ifa_addr) == Some(ip) && !ifa.ifa_name.is_null() {
                // SAFETY: a non-null `ifa_name` is a NUL-terminated string
                // that lives as long as the list; it is copied out here.
                found = Some(unsafe { CStr::from_ptr(ifa.ifa_name) }.to_owned());
                break;
            }
        }
        if !head.is_null() {
            // SAFETY: `head` is the list `getifaddrs` returned, freed once,
            // here; nothing borrowed from it is used after this.
            unsafe { libc::freeifaddrs(head) };
        }
        found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no interface has the address"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_tracked_per_destination() {
        let a: SocketAddr = "192.0.2.10:4000".parse().unwrap();
        let b: SocketAddr = "192.0.2.11:4000".parse().unwrap();
        let before = too_big_seq();
        let a0 = too_big_seq_toward(a);
        note_too_big(a);
        assert_ne!(too_big_seq(), before);
        let a1 = too_big_seq_toward(a);
        assert_ne!(a1, a0);
        let b0 = too_big_seq_toward(b);
        note_too_big(a);
        assert_eq!(
            too_big_seq_toward(b),
            b0,
            "another destination is unchanged"
        );
        assert_ne!(too_big_seq_toward(a), a1);
    }

    #[test]
    fn df_clear_holds_are_counted() {
        let d: SocketAddr = "192.0.2.77:4000".parse().unwrap();
        assert!(!is_df_clear(d));
        hold_df_clear(d);
        hold_df_clear(d);
        assert!(is_df_clear(d) && any_df_clear());
        release_df_clear(d);
        assert!(is_df_clear(d), "one hold left");
        release_df_clear(d);
        assert!(!is_df_clear(d));
        df_clear_briefly(d);
        assert!(is_df_clear(d), "for a while");
    }

    /// A DF-clear send leaves the socket not fragmenting afterwards.
    #[cfg(target_os = "linux")]
    #[test]
    fn df_clear_send_restores_the_socket() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        crate::set_no_fragment(&tx).unwrap();
        use std::os::fd::AsRawFd;
        send_df_clear(tx.as_raw_fd(), b"hi", rx.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(rx.recv(&mut buf).unwrap(), 2);
        assert!(crate::is_no_fragment(&tx).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_mtu_is_found() {
        let mtu = interface_mtu_toward("127.0.0.1:9".parse().unwrap()).expect("lo MTU");
        assert!(mtu >= 1280, "lo MTU {mtu}");
    }
}
