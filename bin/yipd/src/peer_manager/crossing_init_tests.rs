//! Inits that cross, and the address a rekey starts with.

use super::testutil::*;
use super::*;
use yip_crypto::generate_keypair;

/// Generate a keypair pair `(kp_a, kp_b)` with `kp_a.public < kp_b.public` so A
/// deterministically wins glare tie-breaks.
fn ordered_keypairs() -> (yip_crypto::Keypair, yip_crypto::Keypair) {
    let k1 = generate_keypair();
    let k2 = generate_keypair();
    if k1.public < k2.public {
        (k1, k2)
    } else {
        (k2, k1)
    }
}

#[test]
fn a_repeat_of_an_init_that_lost_the_tie_opens_nothing() {
    let (kp_a, kp_b) = ordered_keypairs();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    let addr_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let elsewhere: SocketAddr = "198.51.100.66:44444".parse().unwrap();

    let mut pm_a = PeerManager::new(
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
    let mut pm_b = PeerManager::new(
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

    pm_a.set_handshake_cookie_on_stale(Some(false));

    // Simultaneous open: both A and B emit Init.
    let init_a = pm_a.on_tun(&dummy_tun_pkt(), 1_000).to_vec()[0]
        .bytes
        .clone();
    let init_b = pm_b.on_tun(&dummy_tun_pkt(), 1_000).to_vec()[0]
        .bytes
        .clone();

    // A (smaller key) drops B's competing Init during glare.
    assert!(matches!(
        pm_a.on_udp(addr_b, &init_b, 1_010),
        DispatchOut::None
    ));

    // B (larger key) adopts responder role and answers A's Init.
    let resp_b = match pm_b.on_udp(addr_a, &init_a, 1_010) {
        DispatchOut::Udp(dgs) => dgs
            .iter()
            .find(|d| d.bytes.first() == Some(&(PacketType::HandshakeResp as u8)))
            .expect("B should emit HandshakeResp")
            .bytes
            .clone(),
        _ => panic!("B should answer A's Init"),
    };

    // A completes on B's Resp and is now Established.
    let _ = pm_a.on_udp(addr_b, &resp_b, 1_020);
    assert!(matches!(
        pm_a.peers[0].state,
        PeerSessionState::Established(_)
    ));
    assert_eq!(pm_a.peers[0].endpoint, Some(addr_b));

    // B's old losing Init again, while A is Established.
    let out_est = pm_a.on_udp(elsewhere, &init_b, 2_000);
    assert!(
        matches!(out_est, DispatchOut::None),
        "a losing Init again, while Established, opens nothing"
    );
    assert_eq!(pm_a.peers[0].endpoint, Some(addr_b));

    // And once A is Idle.
    pm_a.drop_session(0, 3_000);
    assert!(matches!(pm_a.peers[0].state, PeerSessionState::Idle));
    let out_idle = pm_a.on_udp(elsewhere, &init_b, 3_010);
    assert!(
        matches!(out_idle, DispatchOut::None),
        "a losing Init again, once Idle, opens nothing"
    );
    assert_eq!(
        pm_a.peers[0].endpoint,
        Some(addr_b),
        "the peer's address stays"
    );
}

#[test]
fn a_rekey_keeps_the_peers_address_until_a_packet_opens() {
    let (kp_a, kp_b) = ordered_keypairs();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    let addr_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let elsewhere: SocketAddr = "198.51.100.77:55555".parse().unwrap();

    let mut pm_a = PeerManager::new(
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
    let mut pm_b = PeerManager::new(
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

    // Establish A -> B.
    let init_a = pm_a.on_tun(&dummy_tun_pkt(), 1_000).to_vec()[0]
        .bytes
        .clone();
    let resp_b = match pm_b.on_udp(addr_a, &init_a, 1_000) {
        DispatchOut::Udp(dgs) => dgs[0].bytes.clone(),
        _ => panic!("expected resp"),
    };
    let data = match pm_a.on_udp(addr_b, &resp_b, 1_050) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("expected data"),
    };
    for dg in &data {
        let _ = pm_b.on_udp(addr_a, &dg.bytes, 1_100);
    }

    // A initiates a fresh rekey.
    pm_a.peers[0]
        .state
        .as_established_mut()
        .unwrap()
        .trigger_rekey();
    let rekey_init = pm_a
        .tick(10_000)
        .expect("expected rekey tick")
        .iter()
        .find(|d| d.bytes.first() == Some(&(PacketType::HandshakeInit as u8)))
        .expect("expected HandshakeInit")
        .bytes
        .clone();

    // Deliver A's fresh rekey Init to B from another address.
    let _ = pm_b.on_udp(elsewhere, &rekey_init, 10_010);

    // B's `next` epoch must inherit the established peer's endpoint (`addr_a`),
    // not take the one this came from.
    let PeerSessionState::Established(epochs) = &mut pm_b.peers[0].state else {
        panic!("B should remain Established");
    };
    let next_dp = epochs.next_mut().expect("next epoch should be installed");
    let out_dst = next_dp.on_tun_packet(&dummy_tun_pkt(), 10_020)[0].dst;
    assert_eq!(
        out_dst, addr_a,
        "next.dp.peer_addr must inherit existing endpoint until an authenticated packet opens"
    );
}

fn tai64n_secs(secs: u64) -> [u8; 12] {
    let mut ts = [0u8; 12];
    ts[..8].copy_from_slice(&(0x4000_0000_0000_0000u64 + secs).to_be_bytes());
    ts
}

#[test]
fn crossing_inits_from_before_the_start_stay_refused() {
    let (kp_a, kp_b) = ordered_keypairs();
    let addr_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();

    let mut pm_a = PeerManager::new(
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
    pm_a.boot_floor_ts = tai64n_secs(1_000);
    assert_eq!(pm_a.peers[0].last_accepted_init_ts, None);

    // A starts dialing (Handshaking, smaller pubkey wins glare tie-break).
    let _ = pm_a.on_tun(&dummy_tun_pkt(), 1_000);
    assert!(matches!(
        pm_a.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));

    // Two Inits from before the start (ts1 = 500, ts2 = 600, both <= boot_floor_ts = 1000).
    let ts1 = tai64n_secs(500);
    let ts2 = tai64n_secs(600);
    let (_, init1) = HandshakeState::start_initiator(&kp_b.private, &kp_a.public, &ts1).unwrap();
    let (_, init2) = HandshakeState::start_initiator(&kp_b.private, &kp_a.public, &ts2).unwrap();

    // Deliver ts1 during glare: must be dropped and must NOT lower the freshness floor below boot_floor_ts.
    assert!(matches!(
        pm_a.on_udp(addr_b, &init1, 1_010),
        DispatchOut::None
    ));
    assert_eq!(
        pm_a.peers[0].last_accepted_init_ts, None,
        "pre-boot Init during glare must not populate last_accepted_init_ts"
    );

    // Even after A returns to Idle, ts2 (still <= boot_floor_ts) must be rejected.
    pm_a.drop_session(0, 2_000);
    assert!(
        matches!(pm_a.on_udp(addr_b, &init2, 2_010), DispatchOut::None),
        "second pre-boot Init ts2 <= boot_floor_ts must still be rejected"
    );
    assert!(matches!(pm_a.peers[0].state, PeerSessionState::Idle));
}

#[test]
fn crossing_relayed_inits_from_before_the_start_stay_refused() {
    let (kp_a, kp_b) = ordered_keypairs();
    let addr_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let peer_b = PeerConfig {
        public_key: kp_b.public,
        endpoint: Some(addr_b),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm_a, _sent) = pm_with_mock_rdv(&kp_a, &[peer_b]);
    pm_a.boot_floor_ts = tai64n_secs(1_000);
    assert_eq!(pm_a.peers[0].last_accepted_init_ts, None);

    // A starts dialing (Handshaking, smaller pubkey wins glare tie-break).
    let _ = pm_a.on_tun(&dummy_tun_pkt(), 1_000);
    assert!(matches!(
        pm_a.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));

    let ts1 = tai64n_secs(500);
    let ts2 = tai64n_secs(600);
    let (_, init1) = HandshakeState::start_initiator(&kp_b.private, &kp_a.public, &ts1).unwrap();
    let (_, init2) = HandshakeState::start_initiator(&kp_b.private, &kp_a.public, &ts2).unwrap();

    let relayed1 = rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node_id(&kp_b.public),
        payload: init1,
    });
    assert!(matches!(
        pm_a.on_udp(mock_server(), &relayed1, 1_010),
        DispatchOut::None
    ));
    assert_eq!(
        pm_a.peers[0].last_accepted_init_ts, None,
        "pre-boot relayed Init during glare must not populate last_accepted_init_ts"
    );

    pm_a.drop_session(0, 2_000);
    let relayed2 = rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node_id(&kp_b.public),
        payload: init2,
    });
    assert!(
        matches!(
            pm_a.on_udp(mock_server(), &relayed2, 2_010),
            DispatchOut::None
        ),
        "second pre-boot relayed Init ts2 <= boot_floor_ts must still be rejected"
    );
    assert!(matches!(pm_a.peers[0].state, PeerSessionState::Idle));
}

#[test]
fn glare_dial_timeout_to_idle_accepts_retransmitted_peer_init() {
    let (kp_a, kp_b) = ordered_keypairs();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    let addr_b: SocketAddr = "10.0.0.2:51820".parse().unwrap();

    let mut pm_a = PeerManager::new(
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
    let mut pm_b = PeerManager::new(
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

    // Simultaneous open: both A and B emit Init.
    let _init_a = pm_a.on_tun(&dummy_tun_pkt(), 1_000).to_vec()[0]
        .bytes
        .clone();
    let init_b = pm_b.on_tun(&dummy_tun_pkt(), 1_000).to_vec()[0]
        .bytes
        .clone();

    // A (smaller key) drops B's competing Init during glare.
    assert!(matches!(
        pm_a.on_udp(addr_b, &init_b, 1_010),
        DispatchOut::None
    ));

    // A's own Init is lost; A's dial times out after HANDSHAKE_TOTAL_MS and reverts to Idle.
    let _ = pm_a.tick(1_000 + HANDSHAKE_TOTAL_MS + 2_000);
    assert!(
        matches!(pm_a.peers[0].state, PeerSessionState::Idle),
        "A's dial should time out back to Idle"
    );

    // B retransmits the exact same Init (same init_ts): A must accept it immediately.
    let out = pm_a.on_udp(addr_b, &init_b, 1_000 + HANDSHAKE_TOTAL_MS + 2_500);
    assert!(
        matches!(out, DispatchOut::Udp(_)),
        "after A's dial times out without establishing, B's retransmitted Init must be accepted"
    );
    assert!(
        matches!(pm_a.peers[0].state, PeerSessionState::Established(_)),
        "A should establish on B's retransmitted Init"
    );
}

/// Only an Init this node would have taken counts among those that lost.
#[test]
fn an_old_init_that_lost_the_tie_is_not_remembered() {
    let (mut pm, _, _) = established_pair_for_roaming();
    pm.peers[0].last_accepted_init_ts = Some([5; 12]);
    pm.note_ignored_init(0, &[4; 12], &[]);
    assert_eq!(pm.peers[0].glare_init_ts, None);
    pm.note_ignored_init(0, &[6; 12], &[]);
    assert_eq!(pm.peers[0].glare_init_ts, Some([6; 12]));
}
