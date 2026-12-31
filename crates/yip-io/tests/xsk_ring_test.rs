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

const JUMBO_NS: &str = "x542ring";

struct JumboNs;
impl Drop for JumboNs {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", JUMBO_NS]).status();
    }
}

/// Multi-buffer (#542) on a veth pair at MTU 9000 with 2048-byte chunks, in
/// generic and then native mode:
/// - native XDP attaches at that MTU (the program is frags-aware; without
///   that the kernel refuses with `ERANGE`), and the sockets bind with
///   `XDP_USE_SG`;
/// - a datagram longer than one chunk's receive space arrives over chained
///   RX descriptors and is delivered whole;
/// - a frame longer than a TX chunk goes out over two descriptors and
///   reaches the peer intact, as do frames that fit one.
#[test]
#[ignore = "needs root: creates network namespaces and attaches XDP"]
fn jumbo_veth_carries_chained_frames_both_ways() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: needs root");
        return;
    }
    // SAFETY: as in `veth_round_trip_through_the_rings`: only this thread
    // moves into a new network namespace.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
    let _ = Command::new("ip")
        .args(["netns", "del", JUMBO_NS])
        .stderr(std::process::Stdio::null())
        .status();
    ip(&["netns", "add", JUMBO_NS]);
    let _guard = JumboNs;
    ip(&["link", "set", "lo", "up"]);
    ip(&["-n", JUMBO_NS, "link", "set", "lo", "up"]);
    let listen: SocketAddr = "10.99.42.1:6542".parse().unwrap();
    let peer_addr: SocketAddr = "10.99.42.2:7542".parse().unwrap();
    let cfg = XskQueueConfig {
        ring_size: 64,
        chunk_size: 2048,
    };
    // 1792 bytes fit one RX chunk after the kernel's 256 of headroom; this
    // frame (1950 + 42) does not.
    let big_rx: Vec<u8> = (0..1950u32).map(|i| (i % 251) as u8).collect();
    // A frame longer than a 2048-byte TX chunk (2030 + 42), and one that
    // fits exactly (2006 + 42).
    let big_tx: Vec<u8> = (0..2030u32).map(|i| (i % 241) as u8).collect();
    let fits_tx: Vec<u8> = (0..2006u32).map(|i| (i % 239) as u8).collect();

    for (mode, flags) in [
        ("generic", yip_io::bpf::XDP_FLAGS_SKB_MODE),
        ("native", yip_io::bpf::XDP_FLAGS_DRV_MODE),
    ] {
        // A fresh pair per mode: the previous sockets' queue is released
        // only once the kernel frees their XSK map, after they are dropped.
        ip(&[
            "link", "add", "ja", "mtu", "9000", "type", "veth", "peer", "name", "jb", "mtu",
            "9000", "netns", JUMBO_NS,
        ]);
        ip(&["addr", "add", "10.99.42.1/24", "dev", "ja"]);
        ip(&["link", "set", "ja", "up"]);
        ip(&["-n", JUMBO_NS, "addr", "add", "10.99.42.2/24", "dev", "jb"]);
        ip(&["-n", JUMBO_NS, "link", "set", "jb", "up"]);
        let kernel = UdpSocket::bind(listen).unwrap();
        kernel.set_nonblocking(true).unwrap();
        let peer = socket_in_ns(JUMBO_NS, "10.99.42.2:7542");
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut dp = open_xdp_data_path(
            "ja",
            1,
            Some(mode),
            flags,
            "0.0.0.0:6542".parse().unwrap(),
            false,
            cfg,
        )
        .unwrap_or_else(|e| panic!("{mode}: AF_XDP data path on a 9000-byte veth: {e}"));
        assert!(dp.multi_buffer, "{mode}: bound with XDP_USE_SG");
        // The frags-aware program in native mode, where this MTU needs it;
        // the single-buffer one in generic mode, which attaches at any MTU.
        assert_eq!(dp.filter.frags(), mode == "native", "{mode}: program");
        assert_eq!(dp.filter.attached_flags(), flags, "{mode}: attach mode");
        let path = &mut dp.paths[0];
        let c = std::sync::Arc::clone(path.counters());

        // RX over a chain.
        peer.send_to(&big_rx, listen).unwrap();
        let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; 8];
        let mut out = vec![ReceivedDatagram::empty(); 8];
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut n = 0;
        while n == 0 && Instant::now() < deadline {
            n = path.recv_into(&mut bufs, &mut out);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(n, 1, "{mode}: the large datagram arrived on the ring");
        assert_eq!(out[0].src, peer_addr);
        assert!(bufs[0][..out[0].len] == big_rx[..], "{mode}: reassembled");
        assert_eq!(c.rx_multi_buffer.load(Ordering::Relaxed), 1, "{mode}");
        assert_eq!(c.rx_malformed.load(Ordering::Relaxed), 0, "{mode}");

        // TX: until the next hop resolves, the kernel socket sends; then the
        // ring, split over two descriptors for the longer frame.
        let mut gso = GsoScratch::new();
        let dg = |bytes: &[u8]| EgressDatagram {
            fate: 0,
            dst: peer_addr,
            bytes: bytes.to_vec(),
            df_clear: false,
        };
        let mut pbuf = vec![0u8; 9000];
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut via_ring = false;
        while Instant::now() < deadline {
            let before = c.tx_packets.load(Ordering::Relaxed);
            let mut tx = vec![dg(&big_tx), dg(&fits_tx)];
            path.send(&mut tx, kernel.as_raw_fd(), &mut gso).unwrap();
            // Either may arrive first: they can leave by different paths.
            let mut got: Vec<Vec<u8>> = (0..2)
                .map(|_| {
                    let (len, from) = peer.recv_from(&mut pbuf).expect("datagram at the peer");
                    assert_eq!(from, listen);
                    pbuf[..len].to_vec()
                })
                .collect();
            got.sort_by_key(Vec::len);
            assert!(
                got[0] == fits_tx && got[1] == big_tx,
                "{mode}: both datagrams intact (lengths {} and {})",
                got[0].len(),
                got[1].len()
            );
            path.service();
            if c.tx_packets.load(Ordering::Relaxed) >= before + 2 {
                via_ring = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(via_ring, "{mode}: both frames went out through the TX ring");
        assert!(
            c.tx_multi_buffer.load(Ordering::Relaxed) >= 1,
            "{mode}: the long frame was split"
        );
        path.publish_kernel_stats();
        let k = c.kernel_totals();
        assert_eq!(k.rx_invalid_descs, 0, "{mode}");
        assert_eq!(k.tx_invalid_descs, 0, "{mode}");
        assert_eq!(k.rx_dropped, 0, "{mode}");
        drop(dp);
        ip(&["link", "del", "ja"]);
    }
}
