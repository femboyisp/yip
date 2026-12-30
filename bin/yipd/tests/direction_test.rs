//! Each direction of a session has wire keys of its own: a datagram a data
//! plane sent is nothing to it when it comes back. And only a datagram that
//! opens says where the peer is.
use std::alloc::System;
use std::net::SocketAddr;
use yip_crypto::{generate_keypair, Handshake, Session};
use yip_io::poll::DispatchOut;
use yip_verify::alloc::{get_thread_bytes_allocated, AllocationScopeGuard};
use yip_verify::TrackingAllocator;
use yipd::config::PeerConfig;
use yipd::control_codec::{derive_control_keys, ControlCodec};
use yipd::dataplane::{conn_tag_from_keys, DataPlane, Outcome};
use yipd::handshake::Established;
use yipd::mode::TunnelMode;
use yipd::peer_manager::PeerManager;
use yipd::wire_glue::derive_wire_keys;

#[global_allocator]
static ALLOC: TrackingAllocator<System> = TrackingAllocator(System);

/// The initiator's data plane and the responder's, their send counters
/// starting at `starts`.
fn pair(starts: (u64, u64)) -> (DataPlane, DataPlane) {
    let resp = generate_keypair();
    let init = generate_keypair();
    let mut i = Handshake::initiator(&init.private, &resp.public).unwrap();
    let mut r = Handshake::responder(&resp.private).unwrap();
    let m1 = i.write_message(&[]).unwrap();
    r.read_message(&m1).unwrap();
    let m2 = r.write_message(&[]).unwrap();
    i.read_message(&m2).unwrap();
    let (auth_key, hp_key) = derive_wire_keys(&i.channel_binding());
    let (init_ctrl, resp_ctrl) = derive_control_keys(&auth_key);
    let plane = |(send, recv): ([u8; 32], [u8; 32]), ctrl_codec, start, port| {
        let established = Established {
            session: Session::from_raw_keys(&send, &recv, start, 1).unwrap(),
            auth_key,
            hp_key,
            raw_send_key: send,
            raw_recv_key: recv,
            ctrl_codec,
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], port));
        let tag = conn_tag_from_keys(&auth_key, &hp_key);
        DataPlane::new(established, tag, TunnelMode::L3Tun, peer, false, 1200)
    };
    (
        plane(
            i.raw_split_keys(),
            ControlCodec::new(init_ctrl, resp_ctrl),
            starts.0,
            10_002,
        ),
        plane(
            r.raw_split_keys(),
            ControlCodec::new(resp_ctrl, init_ctrl),
            starts.1,
            10_001,
        ),
    )
}

/// An IPv4 UDP packet marked with `n`.
fn packet(n: u8) -> Vec<u8> {
    let mut p = vec![n; 100];
    p[..20].copy_from_slice(&[
        0x45, 0, 0, 100, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    p[20..28].copy_from_slice(&[0x30, 0x39, 0x30, 0x3a, 0, 80, 0, 0]);
    p
}

fn send(from: &mut DataPlane, inner: &[u8], now_ms: u64) -> Vec<Vec<u8>> {
    from.on_tun_packet(inner, now_ms)
        .iter()
        .map(|d| d.bytes.clone())
        .collect()
}

/// Hand `dgs` to `to` and return the inner packets it delivers.
fn receive(to: &mut DataPlane, dgs: &[Vec<u8>], now_ms: u64) -> Vec<Vec<u8>> {
    let mut got = Vec::new();
    for dg in dgs {
        match to.on_udp_datagram(dg, now_ms) {
            Outcome::TunWrite(p) | Outcome::TunWriteThenSend(p, _) => got.push(p.to_vec()),
            Outcome::TunWriteBatch(b) | Outcome::TunWriteBatchThenSend(b, _) => {
                got.extend(b.iter().cloned());
            }
            Outcome::None | Outcome::Send(_) => {}
        }
    }
    got
}

/// `node` gets its own datagrams back before the peer's with the same
/// counters arrive; every one of the peer's is still delivered.
fn own_datagrams_do_not_displace_the_peers(mut node: DataPlane, mut peer: DataPlane) {
    let sent: Vec<_> = (0..8)
        .flat_map(|n| send(&mut node, &packet(n), 10))
        .collect();
    assert!(receive(&mut node, &sent, 11).is_empty());
    let theirs: Vec<_> = (100..108).map(packet).collect();
    let wire: Vec<_> = theirs.iter().flat_map(|p| send(&mut peer, p, 12)).collect();
    assert_eq!(receive(&mut node, &wire, 13), theirs);
}

#[test]
fn an_initiators_own_datagrams_do_not_displace_its_peers() {
    let (i, r) = pair((0, 0));
    own_datagrams_do_not_displace_the_peers(i, r);
}

#[test]
fn a_responders_own_datagrams_do_not_displace_its_peers() {
    let (i, r) = pair((0, 0));
    own_datagrams_do_not_displace_the_peers(r, i);
}

/// A returned datagram's counter may be far ahead of the peer's: it costs
/// nothing. The gap is a million counters, to bound what a failure takes.
#[test]
fn an_own_datagram_far_ahead_of_the_peer_costs_nothing() {
    let (mut i, mut r) = pair((0, 1_000_000));
    // The peer's counters have begun.
    let first = send(&mut i, &packet(1), 10);
    assert_eq!(receive(&mut r, &first, 10).len(), 1);

    let own = send(&mut r, &packet(2), 11);
    let started = std::time::Instant::now();
    let guard = AllocationScopeGuard::enter();
    let _ = r.on_udp_datagram(&own[0], 12);
    drop(guard);
    let bytes = get_thread_bytes_allocated();
    assert!(bytes < 64 * 1024, "{bytes} bytes for one datagram");
    assert!(started.elapsed().as_secs() < 30);
}

/// Datagrams go both ways, whichever counters each side is at.
#[test]
fn both_directions_open() {
    let (mut i, mut r) = pair((0, 5_000));
    for n in 0..4 {
        let dgs = send(&mut i, &packet(n), 20);
        assert_eq!(receive(&mut r, &dgs, 20), vec![packet(n)]);
        let dgs = send(&mut r, &packet(n + 50), 20);
        assert_eq!(receive(&mut i, &dgs, 20), vec![packet(n + 50)]);
    }
}

/// A `Control` frame is sealed under its direction's data key: one that
/// comes back does not open and leaves the peer's to be taken.
#[test]
fn an_own_control_frame_does_not_open() {
    let (mut i, mut r) = pair((0, 0));
    let frame = yip_transport::ControlFrame::MtuProbeAck {
        probe_id: 1,
        accepted_symbol_size: 1200,
    }
    .encode();
    let seal = |dp: &mut DataPlane| {
        let sealed = dp.session_mut().seal(&frame).unwrap();
        let mut dg = vec![yipd::handshake::PacketType::Control as u8];
        dg.extend_from_slice(&sealed.counter.to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);
        (sealed.counter, dg)
    };
    let (own_counter, own) = seal(&mut r);
    let _ = r.on_udp_datagram(&own, 10);
    assert!(r.session_mut().check_replay(own_counter), "not taken");
    let (counter, theirs) = seal(&mut i);
    assert_eq!(counter, own_counter);
    let _ = r.on_udp_datagram(&theirs, 11);
    assert!(!r.session_mut().check_replay(counter), "the peer's is");
}

/// An established pair of peer managers, `a`'s and `b`'s addresses, and `b`
/// having heard from `a`.
fn managers() -> (PeerManager, PeerManager, SocketAddr, SocketAddr) {
    let (kp_a, kp_b) = (generate_keypair(), generate_keypair());
    let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let manager = |own: &yip_crypto::Keypair, peer: &yip_crypto::Keypair, ep| {
        let kem = yip_crypto::PqKemAlgorithm::MlKem768;
        let (ek, _) = yip_crypto::derive_pq_keypair(&peer.private, kem);
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: Some(ep),
            alias: None,
            kem: None,
            pq_public_key: Some(ek.as_bytes().to_vec()),
        };
        PeerManager::new(
            own.private,
            own.public,
            &[cfg],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        )
    };
    let mut a = manager(&kp_a, &kp_b, ep_b);
    let mut b = manager(&kp_b, &kp_a, ep_a);
    let init = a.on_tun(&packet(1), 0)[0].bytes.clone();
    let resp = match b.on_udp(ep_a, &init, 0) {
        DispatchOut::Udp(dgs) => dgs[0].bytes.clone(),
        _ => panic!("the Init is answered"),
    };
    let _ = a.on_udp(ep_b, &resp, 0);
    for n in 2..4 {
        let dgs = a.on_tun(&packet(n), 1).to_vec();
        for dg in dgs {
            let _ = b.on_udp(ep_a, &dg.bytes, 1);
        }
    }
    (a, b, ep_a, ep_b)
}

/// An IPv4 TCP segment with data.
fn segment(n: u8) -> Vec<u8> {
    let mut p = packet(n);
    p[9] = 6;
    p[32] = 0x50;
    p[33] = 0x18;
    p
}

/// A node's own datagrams, sent back to it from an address that is not the
/// peer's, do not point the peer there, however often they come.
#[test]
fn own_datagrams_do_not_move_the_peers_endpoint() {
    let (_a, mut b, ep_a, _) = managers();
    let elsewhere: SocketAddr = "203.0.113.77:7".parse().unwrap();
    let own: Vec<_> = (0..8)
        .flat_map(|n| b.on_tun(&segment(n), 100).to_vec())
        .collect();
    assert!(own.iter().all(|d| d.dst == ep_a));
    for now_ms in [200, 400, 600] {
        for dg in own.iter().rev() {
            let _ = b.on_udp(elsewhere, &dg.bytes, now_ms);
        }
    }
    assert_eq!(b.on_tun(&segment(9), 700)[0].dst, ep_a);
}

/// Nor do the peer's own datagrams, copied from another address, unless one
/// opens: a part of an object that never completes proves nothing new.
#[test]
fn a_copied_part_of_an_object_does_not_move_the_peers_endpoint() {
    let (mut a, mut b, ep_a, _) = managers();
    let elsewhere: SocketAddr = "203.0.113.77:7".parse().unwrap();
    // More than one symbol, of which only the first arrives, after a gap.
    let mut big = segment(5);
    big.resize(1_380, 5);
    big[2..4].copy_from_slice(&1_380u16.to_be_bytes());
    let _lost = a.on_tun(&segment(4), 100).to_vec();
    let part = a.on_tun(&big, 100)[0].bytes.clone();
    let _ = b.on_udp(ep_a, &part, 110);
    for now_ms in [200, 400, 600] {
        let _ = b.on_udp(elsewhere, &part, now_ms);
    }
    assert_eq!(b.on_tun(&segment(9), 700)[0].dst, ep_a);
}
