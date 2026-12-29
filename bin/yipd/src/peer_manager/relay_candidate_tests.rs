//! Validation and rate-limiting of relay-supplied `PeerCandidate` and `PunchTo`.

use super::testutil::*;
use super::*;
use yip_crypto::generate_keypair;

#[test]
fn relay_rejects_invalid_candidate_and_punch_addresses() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);

    let bad_addrs: &[&str] = &[
        "0.0.0.0:0",
        "0.0.0.0:51820",
        "0.1.2.3:51820",
        "198.51.100.1:0",
        "127.0.0.1:51820",
        "169.254.169.254:80",
        "224.0.0.1:5353",
        "255.255.255.255:9",
        "[::]:51820",
        "[::1]:51820",
        "[fe80::1]:51820",
        "[ff02::1]:5353",
        "[::ffff:0.1.2.3]:51820",
        "[::ffff:127.0.0.1]:51820",
        "[::ffff:169.254.169.254]:80",
    ];

    for (i, addr_str) in bad_addrs.iter().enumerate() {
        let addr: SocketAddr = addr_str.parse().unwrap();
        let now_ms = (i as u64 + 1) * 10_000;

        let info = rdv_bytes(&yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: addr,
            record: None,
        });
        assert!(
            matches!(pm.on_udp(mock_server(), &info, now_ms), DispatchOut::None),
            "PeerCandidate with {addr} must return DispatchOut::None"
        );
        assert_eq!(
            pm.peers[0].path.candidate(),
            None,
            "PeerCandidate with {addr} must not register a candidate"
        );

        let punch = rdv_bytes(&yip_rendezvous::Message::PunchHint {
            node: node_id(&peer_kp.public),
            reflexive: addr,
        });
        assert!(
            matches!(
                pm.on_udp(mock_server(), &punch, now_ms + 1),
                DispatchOut::None
            ),
            "PunchTo with {addr} must return DispatchOut::None"
        );
        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Idle),
            "PunchTo with {addr} must leave peer Idle"
        );
    }
}

#[test]
fn mesh_mode_peer_candidate_without_record_is_rejected() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

    let candidate: SocketAddr = "198.51.100.42:51820".parse().unwrap();
    let info = rdv_bytes(&yip_rendezvous::Message::PeerInfo {
        node: node_id(&peer_kp.public),
        reflexive: candidate,
        record: None,
    });
    assert!(matches!(
        pm.on_udp(mock_server(), &info, 1_000),
        DispatchOut::None
    ));
    assert_eq!(
        pm.peers[0].path.candidate(),
        None,
        "mesh mode PeerCandidate with record: None must not register a candidate"
    );
}

#[test]
fn mesh_mode_peer_candidate_without_record_accepted_for_verified_member() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut membership = membership_trusting_ca_via_roots(&ca, local.public);
    let peer_rec = mk_record(&ca, 11, peer_kp.public, vec![], 1);
    assert!(membership.ingest_record(peer_rec, now_secs()));
    let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

    let candidate: SocketAddr = "198.51.100.43:51820".parse().unwrap();
    let info = rdv_bytes(&yip_rendezvous::Message::PeerInfo {
        node: node_id(&peer_kp.public),
        reflexive: candidate,
        record: None,
    });
    assert!(matches!(
        pm.on_udp(mock_server(), &info, 1_000),
        DispatchOut::None
    ));
    assert_eq!(
        pm.peers[0].path.candidate(),
        Some(candidate),
        "mesh mode PeerCandidate with record: None must be accepted when member already has a verified record"
    );
}

#[test]
fn rapid_punch_to_is_rate_limited_and_emits_no_junk_burst() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
    pm.obf_key = Some([0xAB; 16]);

    let target1: SocketAddr = "198.51.100.10:51820".parse().unwrap();
    let target2: SocketAddr = "198.51.100.11:51820".parse().unwrap();
    let punch1 = rdv_bytes(&yip_rendezvous::Message::PunchHint {
        node: node_id(&peer_kp.public),
        reflexive: target1,
    });
    let punch2 = rdv_bytes(&yip_rendezvous::Message::PunchHint {
        node: node_id(&peer_kp.public),
        reflexive: target2,
    });

    // Only the fragmented Init goes out. Even with obfuscation enabled,
    // unsolicited PunchTo must not emit a junk burst.
    let first_dgs = match pm.on_rdv(mock_server(), &punch1, 10_000) {
        DispatchOut::Udp(dgs) => dgs.to_vec(),
        _ => panic!("first valid PunchTo should initiate handshake"),
    };
    assert!(first_dgs.iter().all(|d| {
        d.dst == target1 && d.bytes.first() == Some(&yip_wire::fragment::PACKET_TYPE_HANDSHAKE_FRAG)
    }));
    assert_eq!(
        single_handshake(&first_dgs)[0],
        u8::from(PacketType::HandshakeInit)
    );

    // While that dial is under way, a newer address is where it goes next.
    assert!(matches!(
        pm.on_rdv(mock_server(), &punch2, 10_050),
        DispatchOut::None
    ));
    assert_eq!(pm.peers[0].path.candidate(), Some(target2));

    // Even if peer reverts to Idle immediately, a second PunchTo within the
    // cooldown window must be rate-limited and must not mutate `path` candidates.
    pm.drop_session(0, 10_100);
    let second_out = pm.on_rdv(mock_server(), &punch2, 10_200);
    assert!(
        matches!(second_out, DispatchOut::None),
        "rapid repeated PunchTo within cooldown must be rate-limited"
    );
    assert_eq!(
        pm.peers[0].path.candidate(),
        None,
        "rate-limited PunchTo must not inject a candidate into path"
    );
}

#[test]
fn addresses_a_relay_may_name() {
    let ok = |a: &str| super::relay::is_valid_relay_candidate_addr(a.parse().unwrap());
    for a in [
        "198.51.100.1:51820",
        "10.0.0.1:1",
        "[2001:db8::1]:51820",
        "[fd00::1]:51820",
        // Next to the link-local range, not in it.
        "[fec0::1]:51820",
        "[::ffff:198.51.100.1]:51820",
    ] {
        assert!(ok(a), "{a}");
    }
    for a in [
        "198.51.100.1:0",
        "[2001:db8::1]:0",
        "[::]:51820",
        "[::1]:51820",
        "[fe80::1]:51820",
        "[febf::1]:51820",
        "[ff02::1]:51820",
        "[::ffff:127.0.0.1]:51820",
    ] {
        assert!(!ok(a), "{a}");
    }
}
