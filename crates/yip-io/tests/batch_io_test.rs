use std::net::UdpSocket;
use yip_io::batch::{BatchUdpSocket, BATCH_SIZE};

#[test]
fn test_recvmmsg_and_sendmmsg_burst() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    let mut to_send = Vec::new();
    let payload = b"vectorized batch test packet";
    for _ in 0..16 {
        to_send.push((&payload[..], addr2));
    }

    let sent = b1.sendmmsg_batch(&to_send).expect("sendmmsg");
    assert_eq!(sent, 16);

    std::thread::sleep(std::time::Duration::from_millis(10));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];

    let recvd = b2.recvmmsg_batch(&mut buffers, &mut out).expect("recvmmsg");
    assert_eq!(recvd, 16);
    for i in 0..16 {
        assert_eq!(&buffers[i][..out[i].len], payload);
    }
}

#[test]
fn test_full_batch_size_burst() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    // Send exactly BATCH_SIZE packets with distinct payloads
    let mut payloads = Vec::with_capacity(BATCH_SIZE);
    let mut to_send = Vec::with_capacity(BATCH_SIZE);
    for i in 0..BATCH_SIZE {
        payloads.push(format!("payload-packet-index-{i}").into_bytes());
    }
    for p in &payloads {
        to_send.push((p.as_slice(), addr2));
    }

    let sent = b1.sendmmsg_batch(&to_send).expect("sendmmsg batch 32");
    assert_eq!(sent, BATCH_SIZE);

    std::thread::sleep(std::time::Duration::from_millis(15));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];

    let recvd = b2
        .recvmmsg_batch(&mut buffers, &mut out)
        .expect("recvmmsg batch 32");
    assert_eq!(recvd, BATCH_SIZE);

    for i in 0..BATCH_SIZE {
        assert_eq!(out[i].len, payloads[i].len());
        assert_eq!(&buffers[i][..out[i].len], payloads[i].as_slice());
        assert_eq!(out[i].src, addr1);
    }
}

#[test]
fn test_empty_and_overflow_batches() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    // Empty send
    let sent = b1.sendmmsg_batch(&[]).expect("empty sendmmsg");
    assert_eq!(sent, 0);

    // Empty recv on non-blocking socket
    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];
    let recvd = b2
        .recvmmsg_batch(&mut buffers, &mut out)
        .expect("empty recvmmsg");
    assert_eq!(recvd, 0);

    // Overflow send: 40 packets provided, sendmmsg_batch should send BATCH_SIZE (32)
    let payload = b"overflow test";
    let to_send: Vec<(&[u8], std::net::SocketAddr)> =
        (0..40).map(|_| (&payload[..], addr2)).collect();
    let sent = b1.sendmmsg_batch(&to_send).expect("overflow sendmmsg");
    assert_eq!(sent, BATCH_SIZE);
}

#[test]
fn test_ipv6_batch_roundtrip() {
    let Ok(s1) = UdpSocket::bind("[::1]:0") else {
        // Skip test if IPv6 loopback is not available
        return;
    };
    let Ok(s2) = UdpSocket::bind("[::1]:0") else {
        return;
    };
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    let payload = b"ipv6 batch test";
    let to_send: Vec<(&[u8], std::net::SocketAddr)> =
        (0..8).map(|_| (&payload[..], addr2)).collect();

    let sent = b1.sendmmsg_batch(&to_send).expect("sendmmsg ipv6");
    assert_eq!(sent, 8);

    std::thread::sleep(std::time::Duration::from_millis(10));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];

    let recvd = b2
        .recvmmsg_batch(&mut buffers, &mut out)
        .expect("recvmmsg ipv6");
    assert_eq!(recvd, 8);
    for i in 0..8 {
        assert_eq!(&buffers[i][..out[i].len], payload);
        assert_eq!(out[i].src, addr1);
    }
}

#[test]
fn test_udp_gso_segment_and_superpacket() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    let addr2 = s2.local_addr().unwrap();

    // Probe set_udp_gso_segment
    let _ = yip_io::batch::set_udp_gso_segment(&s1, 1420);

    // Test send_gso_superpacket
    let payload = vec![0x5a; 2840];
    let res = yip_io::batch::send_gso_superpacket(&s1, &payload, 1420, addr2);
    let _ = res;
}

#[test]
fn test_batch_size_64_burst() {
    use yip_io::batch::BATCH_SIZE_64;

    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    let mut payloads = Vec::with_capacity(BATCH_SIZE_64);
    let mut to_send = Vec::with_capacity(BATCH_SIZE_64);
    for i in 0..BATCH_SIZE_64 {
        payloads.push(format!("payload-64-burst-{i}").into_bytes());
    }
    for p in &payloads {
        to_send.push((p.as_slice(), addr2));
    }

    let sent = b1
        .sendmmsg_burst::<BATCH_SIZE_64>(&to_send)
        .expect("sendmmsg 64");
    assert_eq!(sent, BATCH_SIZE_64);

    std::thread::sleep(std::time::Duration::from_millis(25));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE_64];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE_64];

    let mut total_recvd = 0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while total_recvd < BATCH_SIZE_64 {
        assert!(
            std::time::Instant::now() < deadline,
            "received only {total_recvd} of {BATCH_SIZE_64}"
        );
        let recvd = b2
            .recvmmsg_batch(&mut buffers, &mut out)
            .expect("recvmmsg 64");
        if recvd == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "received {total_recvd} of {} datagrams in 5 s",
                BATCH_SIZE_64
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        for i in 0..recvd {
            let idx = total_recvd + i;
            assert_eq!(out[i].len, payloads[idx].len());
            assert_eq!(&buffers[i][..out[i].len], payloads[idx].as_slice());
            assert_eq!(out[i].src, addr1);
        }
        total_recvd += recvd;
    }
    assert_eq!(total_recvd, BATCH_SIZE_64);
}

#[test]
fn test_batch_size_128_burst() {
    use yip_io::batch::BATCH_SIZE_128;

    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    let mut payloads = Vec::with_capacity(BATCH_SIZE_128);
    let mut to_send = Vec::with_capacity(BATCH_SIZE_128);
    for i in 0..BATCH_SIZE_128 {
        payloads.push(format!("payload-128-burst-{i}").into_bytes());
    }
    for p in &payloads {
        to_send.push((p.as_slice(), addr2));
    }

    let sent = b1
        .sendmmsg_burst::<BATCH_SIZE_128>(&to_send)
        .expect("sendmmsg 128");
    assert_eq!(sent, BATCH_SIZE_128);

    std::thread::sleep(std::time::Duration::from_millis(30));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE_128];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE_128];

    let mut total_recvd = 0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while total_recvd < BATCH_SIZE_128 {
        assert!(
            std::time::Instant::now() < deadline,
            "received only {total_recvd} of {BATCH_SIZE_128}"
        );
        let recvd = b2
            .recvmmsg_batch(&mut buffers, &mut out)
            .expect("recvmmsg 128");
        if recvd == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "received {total_recvd} of {} datagrams in 5 s",
                BATCH_SIZE_128
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        for i in 0..recvd {
            let idx = total_recvd + i;
            assert_eq!(out[i].len, payloads[idx].len());
            assert_eq!(&buffers[i][..out[i].len], payloads[idx].as_slice());
            assert_eq!(out[i].src, addr1);
        }
        total_recvd += recvd;
    }
    assert_eq!(total_recvd, BATCH_SIZE_128);
}

#[test]
fn test_sendmmsg_datagrams_roundtrip() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    let dgs: Vec<yip_io::poll::EgressDatagram> = (0..16)
        .map(|i| yip_io::poll::EgressDatagram {
            fate: 0,
            dst: addr2,
            bytes: format!("egress-datagram-payload-{i}").into_bytes(),
            df_clear: false,
        })
        .collect();

    let sent = b1.sendmmsg_datagrams(&dgs).expect("sendmmsg_datagrams");
    assert_eq!(sent, 16);

    std::thread::sleep(std::time::Duration::from_millis(20));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];

    let recvd = b2.recvmmsg_batch(&mut buffers, &mut out).expect("recvmmsg");
    assert_eq!(recvd, 16);
    for i in 0..16 {
        assert_eq!(out[i].len, dgs[i].bytes.len());
        assert_eq!(&buffers[i][..out[i].len], dgs[i].bytes.as_slice());
        assert_eq!(out[i].src, addr1);
    }
}

#[test]
fn test_dual_stack_ipv4_and_ipv6_sendmmsg_bursts() {
    let s_v4_tx = UdpSocket::bind("127.0.0.1:0").expect("bind v4 tx");
    let s_v4_rx = UdpSocket::bind("127.0.0.1:0").expect("bind v4 rx");
    s_v4_tx.set_nonblocking(true).unwrap();
    s_v4_rx.set_nonblocking(true).unwrap();

    let s_v6_tx = match UdpSocket::bind("[::1]:0") {
        Ok(s) => s,
        Err(_) => {
            eprintln!("IPv6 loopback unavailable, skipping IPv6 portion of dual-stack test");
            return;
        }
    };
    let s_v6_rx = UdpSocket::bind("[::1]:0").expect("bind v6 rx");
    s_v6_tx.set_nonblocking(true).unwrap();
    s_v6_rx.set_nonblocking(true).unwrap();

    let addr4_rx = s_v4_rx.local_addr().unwrap();
    let addr6_rx = s_v6_rx.local_addr().unwrap();

    let mut b_v4_tx = BatchUdpSocket::new(&s_v4_tx);
    let mut b_v4_rx = BatchUdpSocket::new(&s_v4_rx);
    let mut b_v6_tx = BatchUdpSocket::new(&s_v6_tx);
    let mut b_v6_rx = BatchUdpSocket::new(&s_v6_rx);

    // 16 IPv4 datagrams
    let dgs_v4: Vec<yip_io::poll::EgressDatagram> = (0..16)
        .map(|i| yip_io::poll::EgressDatagram {
            fate: 0,
            dst: addr4_rx,
            bytes: format!("dual-stack-v4-payload-{i}").into_bytes(),
            df_clear: false,
        })
        .collect();

    // 16 IPv6 datagrams
    let dgs_v6: Vec<yip_io::poll::EgressDatagram> = (0..16)
        .map(|i| yip_io::poll::EgressDatagram {
            fate: 0,
            dst: addr6_rx,
            bytes: format!("dual-stack-v6-payload-{i}").into_bytes(),
            df_clear: false,
        })
        .collect();

    let sent_v4 = b_v4_tx.sendmmsg_datagrams(&dgs_v4).expect("sendmmsg v4");
    let sent_v6 = b_v6_tx.sendmmsg_datagrams(&dgs_v6).expect("sendmmsg v6");
    assert_eq!(sent_v4, 16);
    assert_eq!(sent_v6, 16);

    std::thread::sleep(std::time::Duration::from_millis(20));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];

    let recvd_v4 = b_v4_rx
        .recvmmsg_batch(&mut buffers, &mut out)
        .expect("recvmmsg v4");
    assert_eq!(recvd_v4, 16);
    for i in 0..16 {
        assert_eq!(&buffers[i][..out[i].len], dgs_v4[i].bytes.as_slice());
    }

    let recvd_v6 = b_v6_rx
        .recvmmsg_batch(&mut buffers, &mut out)
        .expect("recvmmsg v6");
    assert_eq!(recvd_v6, 16);
    for i in 0..16 {
        assert_eq!(&buffers[i][..out[i].len], dgs_v6[i].bytes.as_slice());
    }
}

#[test]
fn test_sendmmsg_datagrams_full_batch_saturation_and_fate() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    s1.set_nonblocking(true).unwrap();
    s2.set_nonblocking(true).unwrap();

    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let mut b1 = BatchUdpSocket::new(&s1);
    let mut b2 = BatchUdpSocket::new(&s2);

    let dgs: Vec<yip_io::poll::EgressDatagram> = (0..BATCH_SIZE)
        .map(|i| {
            let len = 64 + (i * 32);
            let mut bytes = vec![i as u8; len];
            bytes[0..4].copy_from_slice(&(i as u32).to_be_bytes());
            yip_io::poll::EgressDatagram {
                fate: i as u16,
                dst: addr2,
                bytes,
                df_clear: false,
            }
        })
        .collect();

    let sent = b1.sendmmsg_datagrams(&dgs).expect("sendmmsg full 32");
    assert_eq!(sent, BATCH_SIZE);

    std::thread::sleep(std::time::Duration::from_millis(20));

    let mut buffers = [[0u8; yip_io::MAX_WIRE_DATAGRAM]; BATCH_SIZE];
    let mut out = [const { yip_io::batch::ReceivedDatagram::empty() }; BATCH_SIZE];

    let recvd = b2
        .recvmmsg_batch(&mut buffers, &mut out)
        .expect("recvmmsg full 32");
    assert_eq!(recvd, BATCH_SIZE);
    for i in 0..BATCH_SIZE {
        assert_eq!(out[i].len, dgs[i].bytes.len());
        assert_eq!(&buffers[i][..out[i].len], dgs[i].bytes.as_slice());
        assert_eq!(out[i].src, addr1);
    }
}
