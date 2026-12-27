//! Cached `[HandshakeResp]` lifetime, confirmation clearing, and source binding.

use super::testutil::*;
use super::*;
use yip_crypto::generate_keypair;

fn make_pair() -> (PeerManager, PeerManager, SocketAddr, SocketAddr) {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    let addr_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let pm_a = PeerManager::new(
        kp_a.private,
        kp_a.public,
        &[PeerConfig {
            public_key: kp_b.public,
            endpoint: Some(addr_b),
            alias: None,
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let pm_b = PeerManager::new(
        kp_b.private,
        kp_b.public,
        &[PeerConfig {
            public_key: kp_a.public,
            endpoint: Some(addr_a),
            alias: None,
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    (pm_a, pm_b, addr_a, addr_b)
}

fn initiate_and_answer(
    pm_a: &mut PeerManager,
    pm_b: &mut PeerManager,
    addr_a: SocketAddr,
    t0: u64,
) -> (Vec<u8>, Vec<u8>) {
    let init_dgs = pm_a.on_tun(&dummy_tun_pkt(), t0).to_vec();
    assert_eq!(init_dgs.len(), 1);
    let init_pkt = init_dgs[0].bytes.clone();

    let resp_dgs = match pm_b.on_udp(addr_a, &init_pkt, t0) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("responder should emit HandshakeResp"),
    };
    assert_eq!(resp_dgs.len(), 1);
    (init_pkt, resp_dgs[0].bytes.clone())
}

#[test]
fn a_repeat_from_another_ip_gets_no_answer() {
    let (mut pm_a, mut pm_b, addr_a, _addr_b) = make_pair();
    let (init_pkt, _resp_pkt) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);

    let elsewhere: SocketAddr = "198.51.100.99:44444".parse().unwrap();
    let out = pm_b.on_udp(elsewhere, &init_pkt, 2_000);
    assert!(
        matches!(out, DispatchOut::None),
        "a repeated Init from another address gets no answer"
    );
}

#[test]
fn cached_resp_cleared_after_authenticated_data_confirms_session() {
    let (mut pm_a, mut pm_b, addr_a, addr_b) = make_pair();
    let (init_pkt, resp_pkt) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);

    // Complete handshake on A so A emits authenticated data (its buffered TUN packet).
    let data_dgs = match pm_a.on_udp(addr_b, &resp_pkt, 1_050) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("initiator should drain pending TUN packet on HandshakeResp"),
    };
    assert!(!data_dgs.is_empty());

    // Deliver authenticated data to B -> session is confirmed.
    for dg in &data_dgs {
        let _ = pm_b.on_udp(addr_a, &dg.bytes, 1_100);
    }

    // A repeat of the Init gets no answer any more, from the same address either.
    let out = pm_b.on_udp(addr_a, &init_pkt, 2_000);
    assert!(
        matches!(out, DispatchOut::None),
        "cached HandshakeResp must be cleared once authenticated traffic confirms the session"
    );
}

#[test]
fn cached_resp_expires_after_handshake_total_ms() {
    let (mut pm_a, mut pm_b, addr_a, _addr_b) = make_pair();
    let (init_pkt, _resp_pkt) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);

    // Past HANDSHAKE_TOTAL_MS (90s), even the same IP gets silence.
    let out = pm_b.on_udp(addr_a, &init_pkt, 1_000 + HANDSHAKE_TOTAL_MS + 1);
    assert!(
        matches!(out, DispatchOut::None),
        "cached HandshakeResp must expire after HANDSHAKE_TOTAL_MS"
    );
}

#[test]
fn cached_resp_legitimate_retry_same_ip_within_window_succeeds() {
    let (mut pm_a, mut pm_b, addr_a, _addr_b) = make_pair();
    let (init_pkt, resp_pkt) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);

    // Before confirmation and within HANDSHAKE_TOTAL_MS, same IP gets the cached reply.
    let retry_dgs = match pm_b.on_udp(addr_a, &init_pkt, 1_000 + HANDSHAKE_TOTAL_MS) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("legitimate retry from same IP within window must resend cached resp"),
    };
    assert_eq!(retry_dgs.len(), 1);
    assert_eq!(retry_dgs[0].dst, addr_a);
    assert_eq!(retry_dgs[0].bytes, resp_pkt);
}

#[test]
fn rekey_cached_resp_respects_source_ip_and_immutable_expiry() {
    let (mut pm_a, mut pm_b, addr_a, addr_b) = make_pair();
    let (_init_pkt, resp_pkt) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);
    let data_dgs = match pm_a.on_udp(addr_b, &resp_pkt, 1_050) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("expected drained data"),
    };
    for dg in &data_dgs {
        let _ = pm_b.on_udp(addr_a, &dg.bytes, 1_100);
    }

    // Trigger a rekey on A at t = 10_000.
    let rekey_t = 10_000;
    pm_a.peers[0]
        .state
        .as_established_mut()
        .unwrap()
        .trigger_rekey();
    let rekey_init = pm_a.tick(rekey_t).expect("rekey Init expected").to_vec();
    let rekey_init_pkt = rekey_init
        .iter()
        .find(|d| d.bytes.first() == Some(&(PacketType::HandshakeInit as u8)))
        .expect("expected HandshakeInit in tick output")
        .bytes
        .clone();

    // B installs `next` and answers at t = 10_000.
    let rekey_resp = match pm_b.on_udp(addr_a, &rekey_init_pkt, rekey_t) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("responder should answer rekey Init"),
    };
    assert_eq!(rekey_resp.len(), 1);

    // A repeat from another address gets no answer.
    let elsewhere: SocketAddr = "198.51.100.77:55555".parse().unwrap();
    assert!(
        matches!(
            pm_b.on_udp(elsewhere, &rekey_init_pkt, rekey_t + 5_000),
            DispatchOut::None
        ),
        "a repeated rekey Init from another address gets no answer"
    );

    // Same IP within HANDSHAKE_TOTAL_MS gets cached resp.
    assert!(
        matches!(
            pm_b.on_udp(addr_a, &rekey_init_pkt, rekey_t + 50_000),
            DispatchOut::Udp(_)
        ),
        "legitimate rekey Init retry from same IP within window must succeed"
    );

    // Past rekey_t + HANDSHAKE_TOTAL_MS, the intermediate retry at +50_000 must NOT
    // have extended the expiry window!
    assert!(
        matches!(
            pm_b.on_udp(addr_a, &rekey_init_pkt, rekey_t + HANDSHAKE_TOTAL_MS + 1),
            DispatchOut::None
        ),
        "rekey cached resp must expire at first_created_ms + HANDSHAKE_TOTAL_MS even after retries"
    );
}

#[test]
fn cached_resp_canonicalizes_ipv4_mapped_ipv6_source() {
    let (mut pm_a, mut pm_b, addr_a, _addr_b) = make_pair();
    let (init_pkt, resp_pkt) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);

    let mapped_a: SocketAddr = "[::ffff:10.0.0.1]:51820".parse().unwrap();
    let retry_dgs = match pm_b.on_udp(mapped_a, &init_pkt, 2_000) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => {
            panic!("IPv4-mapped IPv6 retry from same canonical address must match cached_resp_src")
        }
    };
    assert_eq!(retry_dgs.len(), 1);
    assert_eq!(retry_dgs[0].bytes, resp_pkt);
}

/// A part of a packet proves nothing about who sent it: the cached answer
/// stays until something opens, from the peer's address, another or the relay,
/// and a part that came directly is not the peer's activity.
#[test]
fn a_part_of_a_packet_does_not_confirm_the_session() {
    let elsewhere: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    for from in [
        Some("10.0.0.1:51820".parse().unwrap()),
        Some(elsewhere),
        None,
    ] {
        let (mut pm_a, mut pm_b, addr_a, addr_b) = make_pair();
        let (_, resp) = initiate_and_answer(&mut pm_a, &mut pm_b, addr_a, 1_000);
        let whole = match pm_a.on_udp(addr_b, &resp, 1_050) {
            DispatchOut::Udp(dgs) => dgs[0].bytes.clone(),
            _ => panic!("the packet that was waiting"),
        };
        let mut big = vec![1u8; 2_000];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&2_000u16.to_be_bytes());
        big[9] = 6;
        let part = pm_a.on_tun(&big, 1_100).to_vec()[0].bytes.clone();
        let mut give = |dg: &[u8], now_ms: u64| {
            let _ = match from {
                Some(src) => pm_b.on_udp(src, dg, now_ms),
                None => pm_b.relayed_data(0, dg, now_ms),
            };
            let peer = &pm_b.peers[0];
            (peer.cached_resp.is_some(), peer.last_activity_ms)
        };
        // Again later, when loss feedback is due.
        for now_ms in (1_100..5_000).step_by(500) {
            let (kept, active_ms) = give(&part, now_ms);
            assert!(kept, "from {from:?}, at {now_ms} ms");
            assert!(
                from.is_none() || active_ms < 1_100,
                "from {from:?}, at {now_ms} ms"
            );
        }
        assert_eq!(give(&whole, 5_000), (false, 5_000), "from {from:?}");
    }
}
