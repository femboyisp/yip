//! The AF_XDP ring data path end to end over a veth pair (#531).
//!
//! Needs root (it makes network namespaces and attaches an XDP program), so it
//! is `#[ignore]`d; run it with
//! `sudo -E cargo test -p yip-io --test xsk_ring_test -- --ignored`.
//!
//! The test thread moves into a fresh network namespace (`unshare`), so the
//! host's interfaces are never touched. Its veth end, `xa` (10.99.31.1),
//! carries the AF_XDP sockets; the other end, `xb` (10.99.31.2), sits in a
//! named namespace with an ordinary kernel UDP socket. It checks:
//! - a datagram the kernel socket sends reaches the AF_XDP RX ring, with the
//!   right source and payload, and not the host-side kernel socket;
//! - once the next hop is resolved, a datagram sent through the TX ring
//!   reaches the peer's kernel socket (so the kernel accepted the software
//!   checksums), from the listen port and the route's source address;
//! - before then, it goes out on the kernel socket instead.

// AF_XDP and eBPF are Linux-only.
#![cfg(target_os = "linux")]

use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use yip_io::af_xdp::{open_xdp_data_path, NextHopEvent, XskQueueConfig};
use yip_io::batch::ReceivedDatagram;
use yip_io::bpf::XDP_FLAGS_SKB_MODE;
use yip_io::poll::{EgressDatagram, GsoScratch};
use yip_io::MAX_WIRE_DATAGRAM;

const PEER_NS: &str = "x531ring";

fn ip(args: &[&str]) {
    let st = Command::new("ip").args(args).status().expect("run ip");
    assert!(st.success(), "ip {args:?} failed");
}

struct PeerNs;
impl Drop for PeerNs {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", PEER_NS]).status();
    }
}

/// A UDP socket bound inside the named namespace `ns`.
fn socket_in_ns(ns: &str, addr: &str) -> UdpSocket {
    let path = format!("/run/netns/{ns}");
    let addr = addr.to_string();
    std::thread::spawn(move || {
        let f = std::fs::File::open(&path).expect("open netns");
        // SAFETY: `f` is an open namespace file; setns only changes this
        // short-lived thread's network namespace.
        let rc = unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(rc, 0, "setns: {}", std::io::Error::last_os_error());
        UdpSocket::bind(addr).expect("bind in peer netns")
    })
    .join()
    .expect("netns thread")
}

#[test]
#[ignore = "needs root: creates network namespaces and attaches XDP"]
fn veth_round_trip_through_the_rings() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: needs root");
        return;
    }
    // SAFETY: unshare(CLONE_NEWNET) moves only this test thread into a new,
    // empty network namespace; nothing else in the process is affected.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());

    let _ = Command::new("ip")
        .args(["netns", "del", PEER_NS])
        .stderr(std::process::Stdio::null())
        .status();
    ip(&["netns", "add", PEER_NS]);
    let _guard = PeerNs;
    ip(&["link", "set", "lo", "up"]);
    ip(&[
        "link", "add", "xa", "type", "veth", "peer", "name", "xb", "netns", PEER_NS,
    ]);
    ip(&["addr", "add", "10.99.31.1/24", "dev", "xa"]);
    ip(&["link", "set", "xa", "up"]);
    ip(&["-n", PEER_NS, "addr", "add", "10.99.31.2/24", "dev", "xb"]);
    ip(&["-n", PEER_NS, "link", "set", "xb", "up"]);
    ip(&["-n", PEER_NS, "link", "set", "lo", "up"]);

    let listen: SocketAddr = "10.99.31.1:6531".parse().unwrap();
    let peer_addr: SocketAddr = "10.99.31.2:7531".parse().unwrap();
    let kernel = UdpSocket::bind(listen).unwrap();
    kernel.set_nonblocking(true).unwrap();
    let peer = socket_in_ns(PEER_NS, "10.99.31.2:7531");
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let mut dp = open_xdp_data_path(
        "xa",
        1,
        Some("generic"),
        XDP_FLAGS_SKB_MODE,
        // Bound to the wildcard, as yipd usually is: the source must come
        // from the route.
        "0.0.0.0:6531".parse().unwrap(),
        false,
        XskQueueConfig {
            ring_size: 64,
            chunk_size: 4096,
        },
    )
    .expect("AF_XDP data path on xa");
    assert_eq!(dp.queues, 1, "a veth has one RX queue");
    let path = &mut dp.paths[0];
    assert!(path.has_queues());

    // RX: the peer's kernel socket sends; the frame lands on the XSK ring.
    peer.send_to(b"to-xsk", listen).unwrap();
    let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; 8];
    let mut out = vec![ReceivedDatagram::empty(); 8];
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut n = 0;
    while n == 0 && Instant::now() < deadline {
        n = path.recv_into(&mut bufs, &mut out);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(n, 1, "one datagram on the RX ring");
    assert_eq!(out[0].src, peer_addr);
    assert_eq!(&bufs[0][..out[0].len], b"to-xsk");
    let mut kbuf = [0u8; 64];
    assert!(
        kernel.recv_from(&mut kbuf).is_err(),
        "the redirect must take the datagram from the kernel socket"
    );

    // TX before the next hop is known: the kernel socket sends it (and in
    // doing so makes the kernel resolve the neighbour).
    let mut gso = GsoScratch::new();
    let dg = |bytes: &[u8]| EgressDatagram {
        fate: 0,
        dst: peer_addr,
        bytes: bytes.to_vec(),
        df_clear: false,
    };
    let mut tx = vec![dg(b"first")];
    path.send(&mut tx, kernel.as_raw_fd(), &mut gso).unwrap();
    assert!(tx.is_empty());
    let mut pbuf = [0u8; 2048];
    let (len, from) = peer.recv_from(&mut pbuf).expect("first datagram");
    assert_eq!(&pbuf[..len], b"first");
    assert_eq!(from, listen);
    let c = std::sync::Arc::clone(path.counters());
    assert_eq!(c.tx_kernel.load(Ordering::Relaxed), 1);
    assert_eq!(c.tx_packets.load(Ordering::Relaxed), 0);

    // Once the netlink thread has the neighbour: AF_XDP sends.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut sent_xsk = false;
    let mut i = 0u32;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(300));
        let before = c.tx_packets.load(Ordering::Relaxed);
        let msg = format!("xsk-{i}");
        i += 1;
        let mut tx = vec![dg(msg.as_bytes())];
        path.send(&mut tx, kernel.as_raw_fd(), &mut gso).unwrap();
        let (len, from) = peer.recv_from(&mut pbuf).expect("datagram at the peer");
        assert_eq!(&pbuf[..len], msg.as_bytes());
        assert_eq!(
            from, listen,
            "source is the route's address and the listen port"
        );
        if c.tx_packets.load(Ordering::Relaxed) > before {
            sent_xsk = true;
            break;
        }
    }
    assert!(sent_xsk, "a datagram went out through the TX ring");
    let events: Vec<NextHopEvent> = path.drain_events().collect();
    assert!(
        events.iter().any(|e| matches!(
            e,
            NextHopEvent::Resolved { dst, via: None, src, .. }
                if *dst == peer_addr.ip() && *src == listen.ip()
        )),
        "resolution is reported: {events:?}"
    );

    // A burst bigger than the 64-entry TX ring: every datagram arrives (the
    // excess goes on the kernel socket or waits for completions), none lost.
    let burst: Vec<EgressDatagram> = (0..200u32)
        .map(|k| dg(format!("burst-{k}").as_bytes()))
        .collect();
    let mut tx = burst;
    path.send(&mut tx, kernel.as_raw_fd(), &mut gso).unwrap();
    let mut got = 0;
    while peer.recv_from(&mut pbuf).is_ok() {
        got += 1;
        if got == 200 {
            break;
        }
    }
    assert_eq!(got, 200, "every datagram of the burst arrives");
    path.service();
    assert!(!path.tx_pending(), "the TX ring drained");
    path.publish_kernel_stats();
    let k = c.kernel_totals();
    assert_eq!(k.rx_invalid_descs, 0);
    assert_eq!(k.tx_invalid_descs, 0);
    drop(dp);
}
