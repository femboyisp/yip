//! Choosing which socket of an `SO_REUSEPORT` group receives a datagram.
//!
//! The kernel picks by address and port, so everything a peer sends from one
//! port reaches one socket, and only one worker shard is ever busy.

use std::io;
use std::net::UdpSocket;

/// Offset of the 64-bit big-endian packet counter in a data datagram: after the
/// type byte and the masked frame header.
pub const COUNTER_OFFSET: usize = 1 + 15;

/// Have datagrams of type `steered` sent to the group that `sock` belongs to go
/// to the socket numbered (in binding order) by their counter modulo `count`,
/// and all others to the one the kernel would choose.
#[cfg(target_os = "linux")]
pub fn steer_by_counter(sock: &UdpSocket, steered: u8, count: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    use libc::{
        BPF_A, BPF_ABS, BPF_ALU, BPF_B, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_MOD, BPF_RET, BPF_W,
    };
    if count == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let op = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: u16::try_from(code).expect("opcodes fit u16"),
        jt: 0,
        jf,
        k,
    };
    // The low half is enough: no epoch lasts 2^32 packets. Loading past the end
    // of a short datagram makes the program return 0.
    let low = u32::try_from(COUNTER_OFFSET + 4).expect("small constant");
    let mut program = [
        op(BPF_LD | BPF_B | BPF_ABS, 0, 0),
        op(BPF_JMP | BPF_JEQ | BPF_K, 3, u32::from(steered)),
        op(BPF_LD | BPF_W | BPF_ABS, 0, low),
        op(BPF_ALU | BPF_MOD | BPF_K, 0, count),
        op(BPF_RET | BPF_A, 0, 0),
        // Not a socket in the group: the kernel chooses.
        op(BPF_RET | BPF_K, 0, u32::MAX),
    ];
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len()).expect("short program"),
        filter: program.as_mut_ptr(),
    };
    let len = libc::socklen_t::try_from(size_of::<libc::sock_fprog>()).expect("small struct");
    // SAFETY: `fprog` points at `program`; both outlive the call, which copies them.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            std::ptr::from_ref(&fprog).cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Steering takes `SO_ATTACH_REUSEPORT_CBPF`, which only Linux has: elsewhere
/// the kernel keeps choosing.
#[cfg(not(target_os = "linux"))]
pub fn steer_by_counter(_sock: &UdpSocket, _steered: u8, count: u32) -> io::Result<()> {
    if count == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_REUSEPORT steering is only supported on Linux",
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::time::Duration;

    fn group(count: u32) -> Vec<UdpSocket> {
        let mut socks: Vec<UdpSocket> = Vec::new();
        for _ in 0..count {
            let s =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
            s.set_reuse_port(true).unwrap();
            let addr: std::net::SocketAddr = socks
                .first()
                .map_or("127.0.0.1:0".parse().unwrap(), |s| s.local_addr().unwrap());
            s.bind(&addr.into()).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            socks.push(s.into());
        }
        socks
    }

    /// Which sockets of `socks` hold a datagram.
    fn receivers(socks: &[UdpSocket]) -> Vec<usize> {
        let mut buf = [0u8; 64];
        (0..socks.len())
            .filter(|&i| socks[i].recv(&mut buf).is_ok())
            .collect()
    }

    fn datagram(kind: u8, counter: u64) -> Vec<u8> {
        let mut dg = vec![0xA5; 40];
        dg[0] = kind;
        dg[COUNTER_OFFSET..COUNTER_OFFSET + 8].copy_from_slice(&counter.to_be_bytes());
        dg
    }

    #[test]
    fn steered_datagrams_go_to_the_socket_their_counter_names() {
        for count in [2u32, 3, 4] {
            let socks = group(count);
            steer_by_counter(&socks[0], 9, count).unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            tx.connect(socks[0].local_addr().unwrap()).unwrap();
            for counter in [0u64, 1, 2, 3, 4, 5, 1000, 1001, 1002, 1003] {
                tx.send(&datagram(9, counter)).unwrap();
                let want = usize::try_from(counter % u64::from(count)).unwrap();
                assert_eq!(receivers(&socks), [want], "counter {counter} of {count}");
            }
        }
    }

    #[test]
    fn other_datagrams_stay_on_one_socket() {
        let socks = group(4);
        steer_by_counter(&socks[0], 9, 4).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(socks[0].local_addr().unwrap()).unwrap();
        let mut seen = Vec::new();
        for kind in [0u8, 2, 3, 8, 10] {
            for counter in 0..4 {
                tx.send(&datagram(kind, counter)).unwrap();
                seen.extend(receivers(&socks));
            }
        }
        assert_eq!(seen.len(), 20);
        assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
    }

    #[test]
    fn short_steered_datagrams_are_still_delivered() {
        let socks = group(4);
        steer_by_counter(&socks[0], 9, 4).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(socks[0].local_addr().unwrap()).unwrap();
        tx.send(&[9]).unwrap();
        assert_eq!(receivers(&socks).len(), 1);
    }

    #[test]
    fn an_empty_group_is_refused() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(steer_by_counter(&sock, 9, 0).is_err());
    }
}
