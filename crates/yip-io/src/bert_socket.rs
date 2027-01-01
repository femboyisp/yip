//! Test sockets for yipd's bit error rate test (#557): UDP sockets whose
//! datagrams reach userspace with a damaged payload instead of being dropped
//! by the UDP checksum check.
//!
//! | OS            | zero-checksum IPv4 (send / receive) | zero-checksum IPv6 (RFC 6936)          | UDP-Lite (RFC 3828) |
//! |---------------|-------------------------------------|----------------------------------------|---------------------|
//! | Linux         | `SO_NO_CHECK` / always accepted     | `UDP_NO_CHECK6_TX` / `UDP_NO_CHECK6_RX` | yes (deprecated)    |
//! | FreeBSD       | no send option / accepted           | no                                     | yes                 |
//! | macOS         | `UDP_NOCKSUM` / accepted            | no                                     | no                  |
//! | OpenBSD/NetBSD| no send option / accepted           | no                                     | no                  |
//! | Windows       | `UDP_NOCHECKSUM` / accepted         | no                                     | no                  |
//!
//! A zero UDP checksum on IPv4 means "no checksum" (RFC 768), so every
//! receiver accepts it; only sending one needs an option. IPv6 forbids it
//! except where both ends opt in (RFC 6936), which only Linux offers.
//!
//! Only Linux is implemented. On other systems [`open`] fails with
//! [`io::ErrorKind::Unsupported`].

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// How the socket gets damaged payloads past the checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    /// UDP with the checksum off (sent as zero, not checked on receive).
    Zero,
    /// UDP-Lite with checksum coverage of the first `coverage` bytes (UDP
    /// header included), on both send and receive.
    Lite { coverage: u16 },
}

/// A UDP (or UDP-Lite) socket bound to `bind`, set up for `mode`.
pub fn open(bind: SocketAddr, mode: Checksum) -> io::Result<UdpSocket> {
    imp::open(bind, mode)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Checksum;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;

    const IPPROTO_UDPLITE: libc::c_int = 136;
    const SOL_UDPLITE: libc::c_int = 136;
    const UDPLITE_SEND_CSCOV: libc::c_int = 10;
    const UDPLITE_RECV_CSCOV: libc::c_int = 11;
    const UDP_NO_CHECK6_TX: libc::c_int = 101;
    const UDP_NO_CHECK6_RX: libc::c_int = 102;

    pub(super) fn set_int(
        sock: &Socket,
        level: libc::c_int,
        name: libc::c_int,
        v: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: `sock` owns an open socket; `v` is a live `c_int` and the
        // length passed is its size.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                name,
                std::ptr::from_ref(&v).cast::<libc::c_void>(),
                #[expect(
                    clippy::expect_used,
                    reason = "size_of::<c_int>() is 4 and fits socklen_t"
                )]
                libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                    .expect("c_int size fits socklen_t"),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn open(bind: SocketAddr, mode: Checksum) -> io::Result<UdpSocket> {
        let domain = Domain::for_address(bind);
        let v6 = bind.is_ipv6();
        let sock = match mode {
            Checksum::Zero => {
                let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
                if v6 {
                    set_int(&s, libc::IPPROTO_UDP, UDP_NO_CHECK6_TX, 1)?;
                    set_int(&s, libc::IPPROTO_UDP, UDP_NO_CHECK6_RX, 1)?;
                } else {
                    set_int(&s, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1)?;
                }
                s
            }
            Checksum::Lite { coverage } => {
                let s = Socket::new(domain, Type::DGRAM, Some(Protocol::from(IPPROTO_UDPLITE)))
                    .map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!("UDP-Lite socket: {e} (is udplite built into this kernel?)"),
                        )
                    })?;
                let cov = libc::c_int::from(coverage);
                set_int(&s, SOL_UDPLITE, UDPLITE_SEND_CSCOV, cov)?;
                // Drop packets whose sender covered less than the headers.
                set_int(&s, SOL_UDPLITE, UDPLITE_RECV_CSCOV, cov)?;
                s
            }
        };
        if v6 {
            sock.set_only_v6(true)?;
        }
        crate::mark_underlay(&sock);
        sock.bind(&bind.into())?;
        Ok(sock.into())
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::Checksum;
    use std::io;
    use std::net::{SocketAddr, UdpSocket};

    pub(super) fn open(_bind: SocketAddr, _mode: Checksum) -> io::Result<UdpSocket> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bit error rate tests need Linux in this release (zero-checksum UDP or UDP-Lite sockets)",
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pair(mode: Checksum, any: &str) -> Option<(UdpSocket, UdpSocket)> {
        let addr: SocketAddr = any.parse().ok()?;
        let a = match open(addr, mode) {
            Ok(s) => s,
            // UDP-Lite may be compiled out, or IPv6 off, in a CI kernel.
            Err(e) => {
                eprintln!("SKIP {mode:?} on {any}: {e}");
                return None;
            }
        };
        let b = open(addr, mode).ok()?;
        a.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        b.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        Some((a, b))
    }

    /// Each mode carries a datagram over loopback.
    #[test]
    fn test_sockets_carry_datagrams() {
        let mut tested_v4_zero = false;
        for (mode, any) in [
            (Checksum::Zero, "127.0.0.1:0"),
            (Checksum::Zero, "[::1]:0"),
            (Checksum::Lite { coverage: 56 }, "127.0.0.1:0"),
            (Checksum::Lite { coverage: 56 }, "[::1]:0"),
        ] {
            let Some((a, b)) = pair(mode, any) else {
                continue;
            };
            if matches!(mode, Checksum::Zero) && any == "127.0.0.1:0" {
                tested_v4_zero = true;
            }
            let msg = [0xa5u8; 100];
            a.send_to(&msg, b.local_addr().unwrap()).unwrap();
            let mut buf = [0u8; 200];
            let (n, from) = b.recv_from(&mut buf).unwrap();
            assert_eq!(
                (&buf[..n], from),
                (&msg[..], a.local_addr().unwrap()),
                "{mode:?} {any}"
            );
        }
        assert!(tested_v4_zero, "IPv4 zero-checksum loopback must succeed");
    }

    #[test]
    fn test_set_int_rejects_invalid_option_and_accepts_so_no_check() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        assert!(imp::set_int(&s, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).is_ok());
        assert!(imp::set_int(&s, libc::SOL_SOCKET, -1, 1).is_err());
    }
}
