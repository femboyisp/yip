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
//! carries (#538). Their sessions stamp their datagrams DF-clear; every other
//! datagram keeps DF set.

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

/// Destinations sent to with DF clear, each with its count of holds.
static DF_CLEAR: Mutex<Vec<(SocketAddr, u32)>> = Mutex::new(Vec::new());
/// How many destinations [`DF_CLEAR`] holds, for a lock-free fast path.
static DF_CLEAR_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Bumped, under the [`DF_CLEAR`] lock, whenever a destination joins or
/// leaves it: what lets [`DfClearCache`] skip the lock (#538 follow-up).
static DF_CLEAR_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Times [`is_df_clear`] took the lock, for tests that it is not per datagram.
#[cfg(test)]
pub(crate) static DF_CLEAR_LOOKUPS: AtomicU64 = AtomicU64::new(0);

/// Have the sessions toward `dst` stamp their datagrams DF-clear
/// ([`crate::poll::EgressDatagram::df_clear`]) until a matching
/// [`release_df_clear`]; each finds out through a [`DfClearCache`]. Holds
/// are counted: a session and the one a rekey hands over to may both hold,
/// and the shards' sessions to one peer all see one shard's hold. Only IPv4
/// destinations (IPv4-mapped included) make sense here: IPv6 routers never
/// fragment. The send paths look only at the datagram's flag, never at this
/// set.
pub fn hold_df_clear(dst: SocketAddr) {
    let Ok(mut held) = DF_CLEAR.lock() else {
        return;
    };
    if let Some(entry) = held.iter_mut().find(|e| e.0 == dst) {
        entry.1 = entry.1.saturating_add(1);
        return;
    }
    held.push((dst, 1));
    DF_CLEAR_COUNT.store(held.len(), Ordering::Release);
    DF_CLEAR_GENERATION.fetch_add(1, Ordering::Release);
}

/// Drop one hold taken with [`hold_df_clear`].
pub fn release_df_clear(dst: SocketAddr) {
    let Ok(mut held) = DF_CLEAR.lock() else {
        return;
    };
    if let Some(entry) = held.iter_mut().find(|e| e.0 == dst) {
        entry.1 = entry.1.saturating_sub(1);
    }
    let before = held.len();
    held.retain(|e| e.1 > 0);
    if held.len() != before {
        DF_CLEAR_COUNT.store(held.len(), Ordering::Release);
        DF_CLEAR_GENERATION.fetch_add(1, Ordering::Release);
    }
}

/// Held by tests that hold DF-clear destinations, which are process-wide.
#[cfg(test)]
pub(crate) static DF_CLEAR_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Whether any destination is held DF-clear (one atomic load).
pub fn any_df_clear() -> bool {
    DF_CLEAR_COUNT.load(Ordering::Acquire) != 0
}

/// Whether `dst` is held DF-clear. Takes a process-wide lock once any
/// destination is held: not for each datagram; see [`DfClearCache`].
pub fn is_df_clear(dst: SocketAddr) -> bool {
    if !any_df_clear() {
        return false;
    }
    #[cfg(test)]
    DF_CLEAR_LOOKUPS.fetch_add(1, Ordering::Relaxed);
    DF_CLEAR
        .lock()
        .is_ok_and(|held| held.iter().any(|e| e.0 == dst))
}

/// Whether one destination is held DF-clear, as last looked up: asking again
/// costs one atomic load until the held set changes or the destination does,
/// so a session may ask for every batch it builds. Each session (each shard's,
/// each epoch's) keeps its own.
#[derive(Debug, Clone, Copy)]
pub struct DfClearCache {
    /// The [`DF_CLEAR_GENERATION`] and destination `held` was looked up for.
    generation: u64,
    dst: Option<SocketAddr>,
    held: bool,
}

impl Default for DfClearCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DfClearCache {
    /// A cache that has looked nothing up yet.
    pub const fn new() -> Self {
        Self {
            generation: 0,
            dst: None,
            held: false,
        }
    }

    /// Whether `dst` is held DF-clear ([`hold_df_clear`]).
    pub fn is_held(&mut self, dst: SocketAddr) -> bool {
        // Read before the set: a change after this read bumps the
        // generation again, so the next call looks once more.
        let generation = DF_CLEAR_GENERATION.load(Ordering::Acquire);
        if self.dst != Some(dst) || self.generation != generation {
            self.held = is_df_clear(dst);
            self.generation = generation;
            self.dst = Some(dst);
        }
        self.held
    }
}

/// Send `bytes` to `dst` on `fd` with DF clear, so the kernel and routers
/// may fragment it: the socket's path-MTU mode is set to `PMTUDISC_DONT`
/// for this one send and back to `PMTUDISC_PROBE` after. The IPv6 option for
/// an IPv6 destination, the IPv4 one otherwise (IPv4-mapped included).
/// Errors are those of `sendto`; a full send buffer drops the datagram, as
/// elsewhere.
///
/// The mode is the socket's, not the datagram's: any other send on `fd` that
/// runs between the two `setsockopt`s goes with DF clear too, so a datagram
/// meant to be refused or dropped at its size is fragmented instead, and a
/// PLPMTUD or black-hole probe can pass where it should fail. The caller must
/// therefore have no other send on `fd` in progress: the poll and AF_XDP
/// paths send synchronously from the one thread that owns the socket, and
/// the io_uring driver calls this only while none of its UDP sends is queued
/// or in flight (a send that met a full buffer is retried from task work,
/// which can run on return from these very syscalls, and under
/// `YIP_URING_SQPOLL` a kernel thread submits on its own). That driver waits
/// 10 ms for its ring at most: under sustained sends to other peers, or a
/// send buffer kept full, the ring may never drain, so past that the window
/// remains, and a ring send can still go out with DF clear.
///
/// Why not something narrower: Linux has no per-message DF for IPv4 (no
/// `IP_MTU_DISCOVER` control message), and `IPV6_DONTFRAG` as one does not
/// lift what a `PMTUDISC_PROBE` socket refuses. A second
/// socket for DF-clear sends would need the same source port, so it would
/// join the data sockets' `SO_REUSEPORT` group and receive its share of
/// inbound datagrams, which nothing reads (the group's steering program
/// leaves all but data to the kernel's hash); connecting it would pin its
/// source address. A raw socket needs `CAP_NET_RAW` and sees every UDP
/// datagram.
///
/// # Errors
///
/// A failed `sendto`. The caller drops the datagram
/// ([`crate::send_error::note_dropped`]).
///
/// On FreeBSD and OpenBSD the DF option [`crate::set_no_fragment`] set
/// (`IP_DONTFRAG`, `IPV6_DONTFRAG`) is cleared for this one send and set
/// again after; where the socket has none set, it is a plain `sendto`.
pub fn send_df_clear(fd: std::os::fd::RawFd, bytes: &[u8], dst: SocketAddr) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (level, name, dont, probe) = df_option(dst);
        let set = |value: libc::c_int| {
            // SAFETY: `fd` is an open socket; `value` is a live `c_int` whose
            // size is passed as the option length.
            unsafe {
                libc::setsockopt(
                    fd,
                    level,
                    name,
                    std::ptr::from_ref(&value).cast::<libc::c_void>(),
                    libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                        .expect("c_int size fits socklen_t"),
                )
            }
        };
        let (storage, len) = crate::std_to_sockaddr(dst);
        set(dont);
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
        let err = (rc == -1).then(io::Error::last_os_error);
        set(probe);
        err.map_or(Ok(()), Err)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let v6 = matches!(dst, SocketAddr::V6(a) if a.ip().to_ipv4_mapped().is_none());
        // Only an option that is set now is cleared, and set again after.
        let df = crate::dontfrag_option(v6)
            .filter(|&(level, name)| crate::get_int_opt(fd, level, name).is_ok_and(|v| v != 0));
        if let Some((level, name)) = df {
            crate::set_int_opt(fd, level, name, 0)?;
        }
        let (storage, len) = crate::std_to_sockaddr(dst);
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
        let err = (rc == -1).then(io::Error::last_os_error);
        if let Some((level, name)) = df {
            crate::set_int_opt(fd, level, name, 1)?;
        }
        err.map_or(Ok(()), Err)
    }
}

/// The socket option that sets DF toward `dst`: `(level, name, DONT, PROBE)`.
#[cfg(target_os = "linux")]
fn df_option(dst: SocketAddr) -> (libc::c_int, libc::c_int, libc::c_int, libc::c_int) {
    match dst {
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_none() => (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DONT,
            libc::IPV6_PMTUDISC_PROBE,
        ),
        _ => (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
            libc::IP_PMTUDISC_PROBE,
        ),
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
        // The path yipd's own datagrams take, not the one into the tunnel.
        crate::mark_underlay(&sock);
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
                libc::SIOCGIFMTU as crate::IoctlReq,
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
    pub(super) fn interface_with(ip: IpAddr) -> io::Result<std::ffi::CString> {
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
        // SAFETY: `head` is the list `getifaddrs` returned (null for none,
        // which `freeifaddrs` takes as it takes `free(NULL)`), freed once,
        // here; nothing borrowed from it is used after this.
        unsafe { libc::freeifaddrs(head) };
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
        let _serial = DF_CLEAR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let d: SocketAddr = "192.0.2.77:4000".parse().unwrap();
        let e: SocketAddr = "192.0.2.78:4000".parse().unwrap();
        assert!(!any_df_clear());
        assert!(!is_df_clear(d));
        hold_df_clear(d);
        hold_df_clear(d);
        assert!(is_df_clear(d) && any_df_clear());
        assert!(!is_df_clear(e), "only the held destination");
        // Holds are per destination.
        hold_df_clear(e);
        release_df_clear(d);
        assert!(is_df_clear(e) && is_df_clear(d), "d still held once");
        release_df_clear(e);
        assert!(!is_df_clear(e));
        hold_df_clear(d);
        release_df_clear(d);
        assert!(is_df_clear(d), "one hold left");
        release_df_clear(d);
        assert!(!is_df_clear(d));
        assert!(!any_df_clear());
    }

    /// A cache takes the lock only when the held set or the destination
    /// changes, not for each ask, and sees holds and releases made elsewhere
    /// (another shard's session).
    #[test]
    fn df_clear_cache_looks_up_only_on_a_change() {
        let _serial = DF_CLEAR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let d: SocketAddr = "192.0.2.80:4000".parse().unwrap();
        let other: SocketAddr = "192.0.2.81:4000".parse().unwrap();
        let mut cache = DfClearCache::new();
        let lookups = || DF_CLEAR_LOOKUPS.load(Ordering::Relaxed);
        assert!(!cache.is_held(d));
        // Nothing held: no lock at all.
        let before = lookups();
        for _ in 0..1000 {
            assert!(!cache.is_held(d));
        }
        assert_eq!(lookups(), before);
        hold_df_clear(other);
        assert!(!cache.is_held(d), "another destination");
        hold_df_clear(d);
        let before = lookups();
        assert!(cache.is_held(d), "a hold is seen");
        assert_eq!(lookups(), before + 1, "looked up once");
        for _ in 0..1000 {
            assert!(cache.is_held(d));
        }
        assert_eq!(lookups(), before + 1, "and not again");
        // A second hold changes no membership; its release leaves one.
        hold_df_clear(d);
        release_df_clear(d);
        assert!(cache.is_held(d));
        assert_eq!(lookups(), before + 1);
        // A new destination is looked up.
        assert!(cache.is_held(other));
        assert!(cache.is_held(d));
        release_df_clear(d);
        assert!(!cache.is_held(d), "a release is seen");
        release_df_clear(other);
        assert!(!cache.is_held(other));
        assert!(!any_df_clear());
    }

    /// A DF-clear send arrives, and leaves the socket not fragmenting
    /// afterwards (as before it: OpenBSD has no IPv4 DF to set).
    #[test]
    fn df_clear_send_restores_the_socket() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // A send that never happens fails the test instead of hanging it.
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let df = crate::set_no_fragment(&tx).is_ok();
        assert_eq!(df, !cfg!(target_os = "openbsd"));
        use std::os::fd::AsRawFd;
        send_df_clear(tx.as_raw_fd(), b"hi", rx.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(rx.recv(&mut buf).unwrap(), 2);
        assert_eq!(crate::is_no_fragment(&tx).unwrap(), df);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_mtu_is_found() {
        let mtu = interface_mtu_toward("127.0.0.1:9".parse().unwrap()).expect("lo MTU");
        assert!(mtu >= 1280, "lo MTU {mtu}");
    }

    /// Every IPv4 address `ip` lists maps back to its own interface, not
    /// just the first one listed.
    #[cfg(target_os = "linux")]
    #[test]
    fn each_address_maps_to_its_interface() {
        let Ok(out) = std::process::Command::new("ip")
            .args(["-o", "-4", "addr", "show"])
            .output()
        else {
            return; // no iproute2 here
        };
        let pairs: Vec<(String, std::net::IpAddr)> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let ip = f.get(3)?.split('/').next()?.parse().ok()?;
                Some(((*f.get(1)?).to_string(), ip))
            })
            .collect();
        for (name, ip) in &pairs {
            if pairs.iter().filter(|(_, other)| other == ip).count() > 1 {
                continue;
            }
            let found = linux::interface_with(*ip).expect("listed address");
            assert_eq!(found.to_str().unwrap(), name.as_str(), "{ip}");
        }
        assert!(linux::interface_with("192.0.2.254".parse().unwrap()).is_err());
    }

    /// The DF option a send toggles: IPv6's for an IPv6 destination, IPv4's
    /// otherwise, an IPv4-mapped one included.
    #[cfg(target_os = "linux")]
    #[test]
    fn df_option_follows_the_destination_family() {
        let v4 = df_option("192.0.2.1:443".parse().unwrap());
        let mapped = df_option("[::ffff:192.0.2.1]:443".parse().unwrap());
        let v6 = df_option("[2001:db8::1]:443".parse().unwrap());
        let ip = (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
            libc::IP_PMTUDISC_PROBE,
        );
        assert_eq!(v4, ip);
        assert_eq!(mapped, ip);
        assert_eq!(
            v6,
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DONT,
                libc::IPV6_PMTUDISC_PROBE,
            )
        );
    }

    /// A DF-clear send to an IPv6 destination leaves the socket's IPv6 side
    /// not fragmenting afterwards.
    #[test]
    fn df_clear_send_restores_an_ipv6_socket() {
        let (Ok(rx), Ok(tx)) = (
            std::net::UdpSocket::bind("[::1]:0"),
            std::net::UdpSocket::bind("[::1]:0"),
        ) else {
            return; // no IPv6 here
        };
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        crate::set_no_fragment(&tx).unwrap();
        use std::os::fd::AsRawFd;
        send_df_clear(tx.as_raw_fd(), b"hi6", rx.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(rx.recv(&mut buf).unwrap(), 3);
        assert!(crate::is_no_fragment(&tx).unwrap());
        // A send that fails outright is an error.
        let err = send_df_clear(-1, b"x", rx.local_addr().unwrap()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        // So is one too large for any datagram.
        let big = vec![0u8; 70_000];
        let err = send_df_clear(tx.as_raw_fd(), &big, rx.local_addr().unwrap()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE));
        assert!(crate::is_no_fragment(&tx).unwrap());
    }
}
