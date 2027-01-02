//! Replying from the address a datagram arrived on (Linux).
//!
//! A UDP socket bound to the wildcard address on a host with several
//! addresses sends from whichever address the kernel picks for the route
//! back, not the one the peer sent to. A peer behind NAT then drops the reply:
//! its NAT holds a mapping for the address it sent to, not for this one
//! (#394). With `IP_PKTINFO` / `IPV6_RECVPKTINFO` the kernel reports, for each
//! datagram, the address it was sent to, and a send can name its source.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;

use crate::{sockaddr_to_std, std_to_sockaddr};

/// Have the kernel report each datagram's destination address on `sock`, an
/// `AF_INET6` socket if `ipv6` (dual-stack sockets included), else `AF_INET`.
pub fn enable(sock: &impl AsRawFd, ipv6: bool) -> io::Result<()> {
    if ipv6 {
        set_flag(sock, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    } else {
        set_flag(sock, libc::IPPROTO_IP, libc::IP_PKTINFO)
    }
}

/// Turn on the boolean socket option `level`/`name`.
#[expect(
    clippy::expect_used,
    reason = "size_of::<c_int>() is 4 and fits socklen_t"
)]
fn set_flag(sock: &impl AsRawFd, level: libc::c_int, name: libc::c_int) -> io::Result<()> {
    let on: libc::c_int = 1;
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .expect("size_of::<c_int>() fits socklen_t");
    // SAFETY: `on` is a live `c_int` and `len` is its size; setsockopt only
    // reads that many bytes from it.
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(&on).cast::<libc::c_void>(),
            len,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Control-message space: room for a pktinfo cmsg and whatever else the
/// socket has asked for, aligned for `cmsghdr`.
#[repr(C, align(8))]
struct Control([u8; 256]);

/// Receive one datagram into `buf`: its length, its sender, and the local
/// address it was sent to, if [`enable`] was called and the kernel said.
/// Blocks or not as `sock` does.
#[expect(
    clippy::expect_used,
    reason = "size_of::<sockaddr_storage>() is a small constant fitting socklen_t"
)]
pub fn recv(
    sock: &impl AsRawFd,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    // SAFETY: sockaddr_storage is plain-old-data; all-zero is a valid value.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut control = Control([0; 256]);
    // SAFETY: msghdr is plain-old-data; zeroed is a valid initial state, fully
    // populated below before the syscall.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = std::ptr::from_mut(&mut storage).cast::<libc::c_void>();
    msg.msg_namelen = libc::socklen_t::try_from(std::mem::size_of_val(&storage))
        .expect("size_of::<sockaddr_storage>() fits socklen_t");
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = control.0.len() as crate::CmsgLen;

    // SAFETY: `msg` points at `storage`, `iov` (over `buf`) and `control`, all
    // live for the call; recvmsg writes at most their stated lengths.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut msg, 0) };
    let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let src = sockaddr_to_std(&storage, msg.msg_namelen)?;

    let mut local = None;
    // The kernel filled `control` with `msg_controllen` bytes of well-formed
    // cmsgs; CMSG_FIRSTHDR/NXTHDR stay within them, and each payload is read
    // unaligned only after its level and type say what it is.
    // SAFETY: `msg.msg_control`/`msg_controllen` describe `control`, so this is
    // null or a header inside it.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is non-null and points at a kernel-written header inside `control`.
        let hdr = unsafe { &*cmsg };
        match (hdr.cmsg_level, hdr.cmsg_type) {
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                // SAFETY: `cmsg` is a valid header inside `control`; CMSG_DATA only offsets it.
                let data = unsafe { libc::CMSG_DATA(cmsg) };
                // SAFETY: an IP_PKTINFO cmsg carries an `in_pktinfo` payload inside
                // `control`; read unaligned.
                let info = unsafe { std::ptr::read_unaligned(data.cast::<libc::in_pktinfo>()) };
                // ipi_spec_dst is the local address; ipi_addr the
                // header's destination, a broadcast one included.
                local = Some(IpAddr::from(info.ipi_spec_dst.s_addr.to_ne_bytes()));
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                // SAFETY: `cmsg` is a valid header inside `control`; CMSG_DATA only offsets it.
                let data = unsafe { libc::CMSG_DATA(cmsg) };
                // SAFETY: an IPV6_PKTINFO cmsg carries an `in6_pktinfo` payload inside
                // `control`; read unaligned.
                let info = unsafe { std::ptr::read_unaligned(data.cast::<libc::in6_pktinfo>()) };
                local = Some(IpAddr::from(info.ipi6_addr.s6_addr));
            }
            _ => {}
        }
        // SAFETY: `cmsg` is a valid header inside `msg`'s control buffer; NXTHDR
        // returns null or the next header inside it.
        cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
    }
    let local = local.filter(|ip| can_be_source(*ip));
    Ok((len, src, local))
}

/// Whether `ip` could be a datagram's source: a unicast address, not a
/// broadcast, multicast or unspecified one.
fn can_be_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
    }
}

/// Send `payload` to `dst` from the local address `src`, or from the one the
/// kernel picks if `None`. On an `AF_INET6` socket an IPv4 `src` is sent as
/// its IPv4-mapped form, which the kernel accepts for an IPv4-mapped `dst`;
/// an IPv6 `src` for an IPv4 `dst` is refused. Blocks or not as `sock` does.
#[expect(
    clippy::expect_used,
    reason = "in_pktinfo/in6_pktinfo sizes and CMSG_SPACE/CMSG_LEN are small constants fitting u32/usize"
)]
pub fn send(
    sock: &impl AsRawFd,
    payload: &[u8],
    dst: SocketAddr,
    src: Option<IpAddr>,
) -> io::Result<usize> {
    let (mut storage, addr_len) = std_to_sockaddr(dst);
    let mut iov = libc::iovec {
        // sendmsg only reads through iov_base.
        iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    let mut control = Control([0; 256]);
    // SAFETY: msghdr is plain-old-data; zeroed is a valid initial state, fully
    // populated below before the syscall.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = std::ptr::from_mut(&mut storage).cast::<libc::c_void>();
    msg.msg_namelen = addr_len;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;

    // The cmsg follows the socket's family, which is `dst`'s.
    let pktinfo = match (dst, src) {
        (_, None) => None,
        (SocketAddr::V4(_), Some(IpAddr::V4(ip))) => Some(Pktinfo::V4(libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        })),
        (SocketAddr::V4(_), Some(IpAddr::V6(_))) => {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        (SocketAddr::V6(_), Some(ip)) => {
            let ip = match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            Some(Pktinfo::V6(libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: ip.octets(),
                },
                ipi6_ifindex: 0,
            }))
        }
    };
    if let Some(pktinfo) = pktinfo {
        let (level, kind, size) = match pktinfo {
            Pktinfo::V4(_) => (
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                std::mem::size_of::<libc::in_pktinfo>(),
            ),
            Pktinfo::V6(_) => (
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                std::mem::size_of::<libc::in6_pktinfo>(),
            ),
        };
        let size = u32::try_from(size).expect("pktinfo size fits u32");
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space = unsafe { libc::CMSG_SPACE(size) };
        // SAFETY: CMSG_LEN is a pure size computation.
        let cmsg_len = unsafe { libc::CMSG_LEN(size) };
        let space = usize::try_from(space).expect("cmsg space fits usize");
        // Slicing panics, rather than overflowing, if the space did not fit.
        let room = &mut control.0[..space];
        msg.msg_control = room.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = room.len() as crate::CmsgLen;
        // `room` is 8-aligned (`Control`) and exactly CMSG_SPACE(size) bytes:
        // one cmsg header and its pktinfo payload, written unaligned.
        // SAFETY: `msg.msg_control`/`msg_controllen` describe `room`, which has room
        // for one header, so this is a non-null header pointer inside it.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        // SAFETY: `cmsg` is non-null, aligned and inside `room`, and nothing else
        // references that header while `hdr` is live.
        let hdr = unsafe { &mut *cmsg };
        hdr.cmsg_level = level;
        hdr.cmsg_type = kind;
        hdr.cmsg_len = usize::try_from(cmsg_len).expect("cmsg len fits usize") as crate::CmsgLen;
        // SAFETY: `cmsg` is a valid header inside `room`; CMSG_DATA only offsets it.
        let data = unsafe { libc::CMSG_DATA(cmsg) };
        match pktinfo {
            Pktinfo::V4(info) => {
                // SAFETY: `room` holds CMSG_SPACE(size_of::<in_pktinfo>()) bytes, so the
                // payload at `data` is in bounds; written unaligned.
                unsafe { std::ptr::write_unaligned(data.cast::<libc::in_pktinfo>(), info) };
            }
            Pktinfo::V6(info) => {
                // SAFETY: `room` holds CMSG_SPACE(size_of::<in6_pktinfo>()) bytes, so the
                // payload at `data` is in bounds; written unaligned.
                unsafe { std::ptr::write_unaligned(data.cast::<libc::in6_pktinfo>(), info) };
            }
        }
    }

    // SAFETY: `msg` is fully initialised; its name/iov/control point into
    // this frame's storage, valid until sendmsg returns. MSG_NOSIGNAL
    // suppresses SIGPIPE.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// The pktinfo a send carries, by the socket's family.
#[derive(Clone, Copy)]
enum Pktinfo {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
    use std::time::Duration;

    const FAR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    fn bound(addr: &str) -> UdpSocket {
        let s = UdpSocket::bind(addr).expect("bind");
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        s
    }

    /// IPv6 sockets may be missing on the test host.
    fn bound6(addr: &str) -> Option<UdpSocket> {
        let s = UdpSocket::bind(addr).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        Some(s)
    }

    /// A wildcard IPv4 server learns which of its addresses a datagram was sent
    /// to, and replying from it is what the client sees; left to the kernel,
    /// the reply to a 127.0.0.1 client comes from 127.0.0.1 instead.
    #[test]
    fn a_wildcard_ipv4_socket_replies_from_the_address_it_was_sent_to() {
        let server = bound("0.0.0.0:0");
        enable(&server, false).expect("enable");
        let port = server.local_addr().expect("addr").port();
        let client = bound("127.0.0.1:0");
        let far = SocketAddr::from((FAR, port));
        client.send_to(b"hi", far).expect("send");

        let mut buf = [0u8; 64];
        let (n, from, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!(&buf[..n], b"hi");
        assert_eq!(from, client.local_addr().expect("addr"));
        assert_eq!(local, Some(IpAddr::V4(FAR)));

        assert_eq!(send(&server, b"pinned", from, local).expect("send"), 6);
        let (n, seen) = client.recv_from(&mut buf).expect("reply");
        assert_eq!((&buf[..n], seen), (&b"pinned"[..], far));

        send(&server, b"kernel", from, None).expect("send");
        let (_, seen) = client.recv_from(&mut buf).expect("reply");
        assert_eq!(
            seen.ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "left to the kernel"
        );
    }

    /// A dual-stack IPv6 wildcard server does the same for an IPv4 client,
    /// whose addresses it sees in IPv4-mapped form; an IPv4 source works too.
    #[test]
    fn a_dual_stack_socket_replies_to_ipv4_from_the_address_it_was_sent_to() {
        let Some(server) = bound6("[::]:0") else {
            return;
        };
        enable(&server, true).expect("enable");
        let port = server.local_addr().expect("addr").port();
        let client = bound("127.0.0.1:0");
        client.send_to(b"hi", (FAR, port)).expect("send");

        let mut buf = [0u8; 64];
        let (_, from, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!(local, Some(IpAddr::V6(FAR.to_ipv6_mapped())));

        for src in [local, Some(IpAddr::V4(FAR))] {
            send(&server, b"pinned", from, src).expect("send");
            let (_, seen) = client.recv_from(&mut buf).expect("reply");
            assert_eq!(seen, SocketAddr::from((FAR, port)), "{src:?}");
        }
    }

    /// IPv6 to IPv6: the local address is reported and used as the source.
    #[test]
    fn an_ipv6_socket_reports_and_uses_its_ipv6_address() {
        let (Some(server), Some(client)) = (bound6("[::]:0"), bound6("[::1]:0")) else {
            return;
        };
        enable(&server, true).expect("enable");
        let port = server.local_addr().expect("addr").port();
        client
            .send_to(b"hi", (Ipv6Addr::LOCALHOST, port))
            .expect("send");
        let mut buf = [0u8; 64];
        let (_, from, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!(local, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        send(&server, b"pinned", from, local).expect("send");
        let (_, seen) = client.recv_from(&mut buf).expect("reply");
        assert_eq!(seen.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    /// Other control messages around the pktinfo one are skipped: the traffic
    /// class / TOS cmsg the kernel adds after it is not read as an address.
    #[test]
    fn other_control_messages_are_not_read_as_the_address() {
        let server = bound("0.0.0.0:0");
        enable(&server, false).expect("enable");
        set_flag(&server, libc::IPPROTO_IP, libc::IP_RECVTOS).expect("tos");
        let port = server.local_addr().expect("addr").port();
        let client = bound("127.0.0.1:0");
        client.send_to(b"hi", (FAR, port)).expect("send");
        let mut buf = [0u8; 64];
        let (_, _, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!(local, Some(IpAddr::V4(FAR)));

        let (Some(server), Some(client)) = (bound6("[::]:0"), bound6("[::1]:0")) else {
            return;
        };
        enable(&server, true).expect("enable");
        set_flag(&server, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS).expect("tclass");
        let port = server.local_addr().expect("addr").port();
        client
            .send_to(b"hi", (Ipv6Addr::LOCALHOST, port))
            .expect("send");
        let (_, _, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!(local, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    /// Empty datagrams are datagrams: sent and received with length 0.
    #[test]
    fn empty_datagrams_go_both_ways() {
        let server = bound("0.0.0.0:0");
        enable(&server, false).expect("enable");
        let port = server.local_addr().expect("addr").port();
        let client = bound("127.0.0.1:0");
        let to = SocketAddr::from((FAR, port));
        assert_eq!(send(&client, b"", to, None).expect("send"), 0);
        let mut buf = [0u8; 64];
        let (n, from, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!((n, local), (0, Some(IpAddr::V4(FAR))));
        assert_eq!(send(&server, b"", from, local).expect("send"), 0);
        let (n, seen) = client.recv_from(&mut buf).expect("reply");
        assert_eq!((n, seen), (0, to));
    }

    /// Failures are errors: nothing to receive on a non-blocking socket, a
    /// send to port 0, and an IPv6 source for an IPv4 destination.
    #[test]
    fn failures_are_errors() {
        let sock = bound("127.0.0.1:0");
        sock.set_nonblocking(true).expect("nonblocking");
        let mut buf = [0u8; 64];
        let err = recv(&sock, &mut buf).expect_err("nothing to receive");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        let nowhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        assert!(send(&sock, b"x", nowhere, None).is_err());
        let to = sock.local_addr().expect("addr");
        let err = send(&sock, b"x", to, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
            .expect_err("family mismatch");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Only unicast addresses are reported as a local address to reply from.
    #[test]
    fn only_unicast_addresses_can_be_a_source() {
        for ok in ["192.0.2.1", "127.0.0.2", "::1", "2001:db8::1", "fe80::1"] {
            assert!(can_be_source(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
            assert!(!can_be_source(bad.parse().unwrap()), "{bad}");
        }
    }

    /// Without `enable`, no local address is reported.
    #[test]
    fn without_enable_no_local_address_is_reported() {
        let server = bound("127.0.0.1:0");
        let client = bound("127.0.0.1:0");
        client
            .send_to(b"hi", server.local_addr().expect("addr"))
            .expect("send");
        let mut buf = [0u8; 64];
        let (n, _, local) = recv(&server, &mut buf).expect("recv");
        assert_eq!((n, local), (2, None));
    }
}
