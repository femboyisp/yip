//! Plausible-port bind helpers (anti-DPI 3d, R8/#45): auto-selected ports try
//! 443 and fall back to 8443 (with a warning) when binding a privileged port is
//! denied. Explicit operator ports never fall back.
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use crate::config::FALLBACK_LISTEN_PORT;

fn fallback_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip(), FALLBACK_LISTEN_PORT)
}

fn warn_fallback(kind: &str, addr: SocketAddr) {
    eprintln!(
        "yipd: cannot bind {kind} {addr} (needs CAP_NET_BIND_SERVICE); using {} — grant it \
         with 'setcap cap_net_bind_service+ep <yipd>' or run privileged (anti-DPI R8)",
        FALLBACK_LISTEN_PORT
    );
}

/// Keep the kernel from fragmenting a data socket's datagrams, so PLPMTUD
/// probes that do not fit the path are lost rather than split (#536). A
/// socket it cannot be set on still works, with the old behaviour.
fn no_fragment(sock: &UdpSocket) {
    if let Err(e) = yip_io::set_no_fragment(sock) {
        if cfg!(target_os = "linux") {
            eprintln!("yipd: cannot turn off IP fragmentation on the UDP socket ({e}); path MTU probes may pass by being fragmented");
        } else {
            eprintln!("yipd: cannot turn off IP fragmentation on the UDP socket ({e})");
        }
    }
}

/// Bind a UDP socket to `addr`. On FreeBSD a wildcard IPv6 address
/// (`listen=[::]`) is dual-stack, as on Linux: FreeBSD makes IPv6 sockets
/// IPv6-only by default (`net.inet6.ip6.v6only`), so `IPV6_V6ONLY` is
/// cleared before the bind. OpenBSD cannot clear it: there `[::]` takes
/// IPv6 only (docs).
fn bind_one(addr: SocketAddr) -> io::Result<UdpSocket> {
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_only_v6(false)?;
        sock.bind(&addr.into())?;
        return Ok(sock.into());
    }
    UdpSocket::bind(addr)
}

pub(crate) fn bind_udp(addr: SocketAddr, port_auto: bool) -> io::Result<UdpSocket> {
    let sock = match bind_one(addr) {
        Ok(s) => s,
        Err(e) if port_auto && e.kind() == io::ErrorKind::PermissionDenied => {
            warn_fallback("udp", addr);
            bind_one(fallback_addr(addr))?
        }
        Err(e) => return Err(e),
    };
    yip_io::mark_underlay(&sock);
    no_fragment(&sock);
    Ok(sock)
}

/// A TCP socket for `addr`, marked as underlay traffic ([`yip_io::mark_underlay`])
/// and not yet connected: the mark decides the route `connect` takes. Every
/// TCP connection yipd makes starts here.
pub(crate) fn tcp_socket(addr: SocketAddr) -> io::Result<socket2::Socket> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        None,
    )?;
    yip_io::mark_underlay(&sock);
    Ok(sock)
}

/// Connect to `addr` on a [`tcp_socket`].
pub(crate) fn dial(addr: SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
    let sock = tcp_socket(addr)?;
    match timeout {
        Some(t) => sock.connect_timeout(&addr.into(), t)?,
        None => sock.connect(&addr.into())?,
    }
    Ok(sock.into())
}

/// [`dial`] on a tokio runtime: the first of `addrs` that answers.
pub(crate) async fn dial_async(addrs: &[SocketAddr]) -> io::Result<tokio::net::TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
    for &addr in addrs {
        // A family this host does not have is no reason to leave out the rest.
        let sock = match tcp_socket(addr).and_then(|s| s.set_nonblocking(true).map(|()| s)) {
            Ok(s) => s,
            Err(e) => {
                last = e;
                continue;
            }
        };
        match tokio::net::TcpSocket::from_std_stream(sock.into())
            .connect(addr)
            .await
        {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn create_reuseport_socket(addr: SocketAddr) -> io::Result<socket2::Socket> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
    yip_io::mark_underlay(&sock);
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

pub(crate) fn bind_udp_reuseport(
    addr: SocketAddr,
    port_auto: bool,
    count: usize,
) -> io::Result<Vec<UdpSocket>> {
    if count == 0 {
        return Ok(Vec::new());
    }

    let mut sockets = Vec::with_capacity(count);
    let mut bound_addr = addr;

    let sock0 = create_reuseport_socket(bound_addr)?;
    let sock0 = match sock0.bind(&bound_addr.into()) {
        Ok(()) => sock0,
        Err(e) if port_auto && e.kind() == io::ErrorKind::PermissionDenied => {
            warn_fallback("udp", bound_addr);
            bound_addr = fallback_addr(bound_addr);
            let fb_sock = create_reuseport_socket(bound_addr)?;
            fb_sock.bind(&bound_addr.into())?;
            fb_sock
        }
        Err(e) => return Err(e),
    };
    let std_sock0: UdpSocket = sock0.into();
    yip_io::set_socket_buffers(&std_sock0, yip_io::DEFAULT_SOCKET_BUFFER_BYTES)?;
    no_fragment(&std_sock0);
    if bound_addr.port() == 0 {
        bound_addr = SocketAddr::new(bound_addr.ip(), std_sock0.local_addr()?.port());
    }
    sockets.push(std_sock0);

    for _ in 1..count {
        let sock = create_reuseport_socket(bound_addr)?;
        sock.bind(&bound_addr.into())?;
        let std_sock: UdpSocket = sock.into();
        yip_io::set_socket_buffers(&std_sock, yip_io::DEFAULT_SOCKET_BUFFER_BYTES)?;
        no_fragment(&std_sock);
        sockets.push(std_sock);
    }

    Ok(sockets)
}

pub(crate) fn bind_udp_egress_pool(
    addr: SocketAddr,
    pool_size: usize,
) -> io::Result<Vec<UdpSocket>> {
    let mut sockets = Vec::with_capacity(pool_size);
    let base_port = addr.port();
    let is_ipv6 = addr.is_ipv6();
    for i in 0..pool_size {
        let port = if base_port == 0 {
            0
        } else {
            let offset = u16::try_from(i).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "pool_size exceeds u16")
            })?;
            base_port.checked_add(offset).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "base_port + offset exceeds 65535",
                )
            })?
        };
        let bind_target = if is_ipv6 {
            SocketAddr::from(([0u8; 16], port))
        } else {
            SocketAddr::from(([0u8; 4], port))
        };
        let sock = UdpSocket::bind(bind_target)?;
        yip_io::mark_underlay(&sock);
        sock.set_nonblocking(true)?;
        let _ = yip_io::set_socket_buffers(&sock, yip_io::DEFAULT_SOCKET_BUFFER_BYTES);
        no_fragment(&sock);
        sockets.push(sock);
    }
    Ok(sockets)
}

/// FreeBSD: `listen=[::]` takes IPv4 too.
#[cfg(all(test, target_os = "freebsd"))]
mod dual_stack_tests {
    use super::*;

    #[test]
    fn a_wildcard_ipv6_socket_is_dual_stack() {
        let Ok(sock) = bind_udp(SocketAddr::from(([0u16; 8], 0)), false) else {
            return; // no IPv6 here
        };
        assert!(!socket2::SockRef::from(&sock).only_v6().unwrap());
        let port = sock.local_addr().unwrap().port();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(b"v4", ("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(sock.recv(&mut buf).unwrap(), 2);
    }
}

#[cfg(test)]
mod no_fragment_tests {
    use super::*;

    /// The daemon's data sockets do not fragment (#536), where the system
    /// can say so: OpenBSD has no IPv4 option, and says false (yipd then
    /// pins its symbol size).
    #[test]
    fn data_sockets_do_not_fragment() {
        let want = !cfg!(target_os = "openbsd");
        let lo = SocketAddr::from(([127, 0, 0, 1], 0));
        assert_eq!(
            yip_io::is_no_fragment(&bind_udp(lo, false).unwrap()).unwrap(),
            want
        );
        for s in bind_udp_reuseport(lo, false, 2).unwrap() {
            assert_eq!(yip_io::is_no_fragment(&s).unwrap(), want);
        }
        for s in bind_udp_egress_pool(lo, 1).unwrap() {
            assert_eq!(yip_io::is_no_fragment(&s).unwrap(), want);
        }
        #[cfg(target_os = "linux")]
        if let Ok(v6) = bind_udp(SocketAddr::from(([0u16; 8], 0)), false) {
            assert!(yip_io::is_no_fragment(&v6).unwrap());
        }
    }
}

pub(crate) fn bind_tcp(addr: SocketAddr, port_auto: bool) -> io::Result<TcpListener> {
    let listener = match TcpListener::bind(addr) {
        Ok(s) => s,
        Err(e) if port_auto && e.kind() == io::ErrorKind::PermissionDenied => {
            warn_fallback("tcp", addr);
            TcpListener::bind(fallback_addr(addr))?
        }
        Err(e) => return Err(e),
    };
    // Accepted connections inherit it.
    yip_io::mark_underlay(&listener);
    Ok(listener)
}

#[cfg(all(test, target_os = "linux"))]
mod mark_tests {
    use super::*;

    /// Every socket yipd sends underlay traffic on carries the mark, accepted
    /// connections included (#573). Setting it needs a capability; without
    /// one the sockets work unmarked and the failure is on record.
    #[test]
    fn every_underlay_socket_is_marked() {
        let lo = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = bind_tcp(lo, false).unwrap();
        let to = listener.local_addr().unwrap();
        let dialled = dial(to, None).unwrap();
        let accepted = listener.accept().unwrap().0;
        let timed = dial(to, Some(Duration::from_secs(5))).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // The first address refuses; the second answers.
        let closed = {
            let l = TcpListener::bind(lo).unwrap();
            l.local_addr().unwrap()
        };
        let asynchronous = rt.block_on(dial_async(&[closed, to])).unwrap();
        assert!(rt.block_on(dial_async(&[closed])).is_err());
        assert!(rt.block_on(dial_async(&[])).is_err());

        let mut marks = vec![
            yip_io::mark_of(&listener).unwrap(),
            yip_io::mark_of(&dialled).unwrap(),
            yip_io::mark_of(&accepted).unwrap(),
            yip_io::mark_of(&timed).unwrap(),
            yip_io::mark_of(&asynchronous).unwrap(),
            yip_io::mark_of(&bind_udp(lo, false).unwrap()).unwrap(),
        ];
        let bert = yip_io::bert_socket::open(lo, yip_io::bert_socket::Checksum::Zero).unwrap();
        marks.push(yip_io::mark_of(&bert).unwrap());
        for s in bind_udp_reuseport(lo, false, 2)
            .unwrap()
            .iter()
            .chain(&bind_udp_egress_pool(lo, 2).unwrap())
        {
            marks.push(yip_io::mark_of(s).unwrap());
        }
        // Whether this process may set marks. `mark_failure` cannot say: it is
        // the whole process's, and other tests make a marking fail.
        let probe = UdpSocket::bind(lo).unwrap();
        yip_io::mark_underlay(&probe);
        let want = yip_io::mark_of(&probe).unwrap();
        assert!([0, yip_io::UNDERLAY_MARK].contains(&want));
        assert_eq!(marks, vec![want; 11]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn bind_udp_explicit_high_port_binds_directly() {
        // An explicit, unprivileged port binds with no fallback.
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0); // 0 = OS-assigned, always bindable
        let sock = bind_udp(addr, false).unwrap();
        assert!(sock.local_addr().is_ok());
    }

    #[test]
    fn bind_tcp_auto_falls_back_when_privileged_port_denied() {
        // As a non-root test process, binding 443 yields PermissionDenied and,
        // with port_auto, falls back to 8443. If the test runs AS root (CI sudo),
        // 443 binds directly — accept either a 443 or 8443 result, but never an error.
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
        match bind_tcp(addr, true) {
            Ok(l) => {
                let p = l.local_addr().unwrap().port();
                assert!(p == 443 || p == FALLBACK_LISTEN_PORT);
            }
            Err(e) => panic!("auto bind must not error (443 or 8443): {e}"),
        }
    }

    #[test]
    fn bind_tcp_explicit_privileged_port_never_falls_back() {
        // The headline safety invariant: an EXPLICITLY-configured port is never
        // silently substituted. As a non-root process, binding a privileged
        // port with port_auto=false must surface PermissionDenied — it must NOT
        // fall back to 8443 (that guard is gated on port_auto). If the test runs
        // AS root (CI sudo), it binds directly on the configured port. Either
        // outcome is fine; a listener on the 8443 fallback port is NOT.
        //
        // Uses 1023 (privileged, no standard service) rather than 443 so it
        // never races the auto-fallback test above for the same port under the
        // root/sudo path, where both could otherwise contend on 443 in parallel.
        const EXPLICIT_PRIV_PORT: u16 = 1023;
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), EXPLICIT_PRIV_PORT);
        match bind_tcp(addr, false) {
            Ok(l) => assert_eq!(
                l.local_addr().unwrap().port(),
                EXPLICIT_PRIV_PORT,
                "an explicit port must bind as-configured, never fall back to {FALLBACK_LISTEN_PORT}"
            ),
            Err(e) => assert_eq!(
                e.kind(),
                io::ErrorKind::PermissionDenied,
                "explicit privileged bind must surface PermissionDenied, not fall back"
            ),
        }
    }

    #[test]
    fn bind_udp_auto_propagates_addr_in_use_without_falling_back() {
        // Fallback fires ONLY on PermissionDenied. AddrInUse must propagate even
        // when port_auto=true — never be swallowed into an 8443 fallback, which
        // would mask a real port conflict and silently move the listener. We
        // hold an OS-assigned (always unprivileged) port, then try to re-bind it.
        let held = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        let taken = held.local_addr().unwrap();
        match bind_udp(taken, true) {
            Ok(s) => panic!(
                "AddrInUse must not fall back; got a socket on {}",
                s.local_addr().unwrap()
            ),
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::AddrInUse),
        }
    }

    #[test]
    fn bind_udp_reuseport_zero_count_returns_empty() {
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socks = bind_udp_reuseport(addr, false, 0).unwrap();
        assert!(socks.is_empty());
    }

    #[test]
    fn bind_udp_reuseport_single_socket() {
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socks = bind_udp_reuseport(addr, false, 1).unwrap();
        assert_eq!(socks.len(), 1);
        assert!(socks[0].local_addr().is_ok());
    }

    #[test]
    fn bind_udp_reuseport_multiple_sockets_same_port() {
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socks = bind_udp_reuseport(addr, false, 3).expect("bind reuseport sockets");
        assert_eq!(socks.len(), 3);
        let port0 = socks[0].local_addr().unwrap().port();
        assert_ne!(port0, 0);
        for sock in &socks[1..] {
            assert_eq!(sock.local_addr().unwrap().port(), port0);
        }
    }

    // Spreading datagrams over a SO_REUSEPORT group is Linux's (FreeBSD
    // needs SO_REUSEPORT_LB); the BSDs run one shard, one socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn bind_udp_reuseport_sockets_send_and_receive_independently() {
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        let socks = bind_udp_reuseport(addr, false, 2).expect("bind 2 reuseport sockets");
        let target_port = socks[0].local_addr().unwrap().port();
        let target_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), target_port);

        // 1. Verify each socket can send independently to a client.
        let client = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        let client_addr = client.local_addr().unwrap();

        socks[0].send_to(b"from-sock-0", client_addr).unwrap();
        let mut buf = [0u8; 64];
        let (len, from) = client.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"from-sock-0");
        assert_eq!(from.port(), target_port);

        socks[1].send_to(b"from-sock-1", client_addr).unwrap();
        let (len, from) = client.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"from-sock-1");
        assert_eq!(from.port(), target_port);

        // 2. Verify each socket can receive independently.
        // Linux SO_REUSEPORT hashes (src_ip, src_port, dst_ip, dst_port) to pick
        // the receiving socket. With multiple distinct client sockets, datagrams
        // will route to both socket 0 and socket 1.
        let mut sock0_received = false;
        let mut sock1_received = false;

        for i in 0..100 {
            if sock0_received && sock1_received {
                break;
            }
            let sender = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
            sender
                .send_to(format!("probe {i}").as_bytes(), target_addr)
                .unwrap();

            std::thread::sleep(std::time::Duration::from_millis(1));
            let mut recv_buf = [0u8; 64];
            while let Ok((n, _)) = socks[0].recv_from(&mut recv_buf) {
                if n > 0 {
                    sock0_received = true;
                }
            }
            while let Ok((n, _)) = socks[1].recv_from(&mut recv_buf) {
                if n > 0 {
                    sock1_received = true;
                }
            }
        }

        assert!(sock0_received, "socket 0 should have received packets");
        assert!(sock1_received, "socket 1 should have received packets");
    }

    #[test]
    fn bind_udp_reuseport_auto_falls_back_when_privileged_port_denied() {
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
        match bind_udp_reuseport(addr, true, 2) {
            Ok(socks) => {
                assert_eq!(socks.len(), 2);
                let p0 = socks[0].local_addr().unwrap().port();
                let p1 = socks[1].local_addr().unwrap().port();
                assert_eq!(p0, p1);
                assert!(p0 == 443 || p0 == FALLBACK_LISTEN_PORT);
            }
            Err(e) => panic!("auto reuseport bind must not error (443 or 8443): {e}"),
        }
    }

    #[test]
    fn bind_udp_reuseport_explicit_privileged_port_never_falls_back() {
        const EXPLICIT_PRIV_PORT: u16 = 1023;
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), EXPLICIT_PRIV_PORT);
        match bind_udp_reuseport(addr, false, 2) {
            Ok(socks) => {
                assert_eq!(socks.len(), 2);
                let p0 = socks[0].local_addr().unwrap().port();
                let p1 = socks[1].local_addr().unwrap().port();
                assert_eq!(p0, p1);
                assert_eq!(
                    p0,
                    EXPLICIT_PRIV_PORT,
                    "an explicit port must bind as-configured, never fall back to {FALLBACK_LISTEN_PORT}"
                );
            }
            Err(e) => assert_eq!(
                e.kind(),
                io::ErrorKind::PermissionDenied,
                "explicit privileged bind must surface PermissionDenied, not fall back"
            ),
        }
    }

    #[test]
    fn test_bind_udp_egress_pool_zero_port() {
        let addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let pool = bind_udp_egress_pool(addr, 8).expect("bind pool");
        assert_eq!(pool.len(), 8);
        for s in &pool {
            assert!(s.local_addr().unwrap().port() > 0);
            assert!(s.local_addr().unwrap().is_ipv4());
        }
    }

    #[test]
    fn test_bind_udp_egress_pool_ipv6() {
        let addr = SocketAddr::from(([0u8; 16], 0));
        let pool = bind_udp_egress_pool(addr, 4).expect("bind ipv6 pool");
        assert_eq!(pool.len(), 4);
        for s in &pool {
            assert!(s.local_addr().unwrap().port() > 0);
            assert!(s.local_addr().unwrap().is_ipv6());
        }
    }

    #[test]
    fn test_bind_udp_egress_pool_empty() {
        let addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let pool = bind_udp_egress_pool(addr, 0).expect("empty pool");
        assert!(pool.is_empty());
    }

    #[test]
    fn test_bind_udp_egress_pool_overflow() {
        let addr = SocketAddr::from(([0, 0, 0, 0], 65530));
        let res = bind_udp_egress_pool(addr, 10);
        assert!(res.is_err());
    }
}
