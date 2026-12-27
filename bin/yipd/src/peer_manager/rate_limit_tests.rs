//! Per-peer rekey cooldown, gossip rate-limiting, duplicate/stale record short-circuit,
//! and PullRequest deduplication.

use super::testutil::*;
use super::*;
use std::sync::Arc;
use yip_crypto::generate_keypair;

fn make_established_pair_with_membership() -> (
    PeerManager,
    yip_crypto::Keypair,
    yip_crypto::Keypair,
    ed25519_dalek::SigningKey,
    SocketAddr,
) {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer_addr: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let peer_cfg = PeerConfig {
        public_key: peer_kp.public,
        endpoint: Some(peer_addr),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[peer_cfg],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );

    // Peer initiates with valid CA-signed cert so `pm` becomes Established.
    let peer_rec = mk_record(&ca, 10, peer_kp.public, vec![peer_addr], 1);
    let mut peer_cert_bytes = Vec::new();
    peer_rec.cert.encode(&mut peer_cert_bytes);
    let (_, init_pkt) = HandshakeState::start_initiator(
        &peer_kp.private,
        &local.public,
        &crate::handshake::frame_init_payload(&peer_cert_bytes),
    )
    .unwrap();
    let out = pm.on_udp(peer_addr, &init_pkt, 1_000);
    assert!(matches!(out, DispatchOut::Udp(_)));
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Established(_)
    ));

    (pm, local, peer_kp, ca, peer_addr)
}

#[test]
fn rekeys_in_quick_succession_are_dropped() {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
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

    // Cold-start establish at t = 1_000.
    let (_, init0) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    assert!(matches!(
        pm_b.on_udp(addr_a, &init0, 1_000),
        DispatchOut::Udp(_)
    ));

    // First fresh rekey Init at t = 10_000 succeeds and installs `next`.
    let ts1 = [0x40, 0, 0, 0, 0x70, 0, 0, 1, 0, 0, 0, 1];
    let payload1 = init_payload_with_ts(ts1, &[]);
    let (_, rekey1) =
        HandshakeState::start_initiator(&kp_a.private, &kp_b.public, &payload1).unwrap();
    assert!(
        matches!(pm_b.on_udp(addr_a, &rekey1, 10_000), DispatchOut::Udp(_)),
        "first fresh rekey Init should succeed"
    );
    let next_tag_after_first = pm_b.peers[0]
        .state
        .as_established_mut()
        .unwrap()
        .next_mut()
        .unwrap()
        .conn_tag();

    // Second fresh rekey Init only 100 ms later (within cooldown) must be dropped
    // without replacing `next`.
    let ts2 = [0x40, 0, 0, 0, 0x70, 0, 0, 2, 0, 0, 0, 1];
    let payload2 = init_payload_with_ts(ts2, &[]);
    let (_, rekey2) =
        HandshakeState::start_initiator(&kp_a.private, &kp_b.public, &payload2).unwrap();
    assert!(
        matches!(pm_b.on_udp(addr_a, &rekey2, 10_100), DispatchOut::None),
        "rapid fresh rekey Init within cooldown must be dropped"
    );
    assert_eq!(
        pm_b.peers[0]
            .state
            .as_established_mut()
            .unwrap()
            .next_mut()
            .unwrap()
            .conn_tag(),
        next_tag_after_first,
        "dropped rekey Init must not replace next epoch"
    );
}

#[test]
fn a_restart_right_after_connecting_reconnects_at_once() {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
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

    // Cold-start establish at t = 1_000.
    let (_, init0) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    assert!(matches!(
        pm_b.on_udp(addr_a, &init0, 1_000),
        DispatchOut::Udp(_)
    ));

    // Peer legitimately restarts only 1 s after connecting (well inside 5 s cooldown):
    // must reconnect immediately without a 5 s stall.
    let ts1 = [0x40, 0, 0, 0, 0x70, 0, 0, 1, 0, 0, 0, 1];
    let (_, restart1) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &init_payload_with_ts(ts1, &[]),
    )
    .unwrap();
    assert!(
        matches!(pm_b.on_udp(addr_a, &restart1, 2_000), DispatchOut::Udp(_)),
        "legitimate immediate restart 1 s after establish must succeed"
    );

    // Rapid repeated rekey 100 ms later must still be dropped.
    let ts2 = [0x40, 0, 0, 0, 0x70, 0, 0, 2, 0, 0, 0, 1];
    let (_, again2) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &init_payload_with_ts(ts2, &[]),
    )
    .unwrap();
    assert!(
        matches!(pm_b.on_udp(addr_a, &again2, 2_100), DispatchOut::None),
        "rapid repeated rekey Init within 5 s cooldown must be dropped"
    );

    // After the 5 s cooldown expires, a fresh rekey succeeds again.
    let ts3 = [0x40, 0, 0, 0, 0x70, 0, 0, 3, 0, 0, 0, 1];
    let (_, rekey3) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &init_payload_with_ts(ts3, &[]),
    )
    .unwrap();
    assert!(
        matches!(pm_b.on_udp(addr_a, &rekey3, 7_000), DispatchOut::Udp(_)),
        "fresh rekey Init after 5 s cooldown must succeed"
    );
}

#[test]
fn duplicate_or_stale_gossip_records_do_not_rebuild_name_table() {
    let (mut pm, _local, _peer_kp, ca, peer_addr) = make_established_pair_with_membership();
    let other_kp = generate_keypair();
    let rec_seq2 = mk_record(&ca, 20, other_kp.public, vec![], 2);

    // Seed directory with seq=2.
    assert!(pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec_seq2.clone(), now_secs()));
    pm.rebuild_name_table();
    let table_before = pm.name_table();

    // Corrupt signature on a stale/duplicate record (seq=2) and send via gossip.
    let mut bad_dup = rec_seq2;
    bad_dup.sig[0] ^= 0xFF;
    let mut dg = vec![PacketType::Gossip as u8];
    GossipMsg::Records(vec![bad_dup]).encode(&mut dg);

    let out = pm.on_udp(peer_addr, &dg, 2_000);
    assert!(matches!(out, DispatchOut::None));
    let table_after = pm.name_table();
    assert!(
        Arc::ptr_eq(&table_before, &table_after),
        "duplicate/stale gossip Records must not trigger rebuild_name_table"
    );
}

#[test]
fn gossip_burst_past_token_bucket_is_rate_limited() {
    let (mut pm, _local, _peer_kp, ca, peer_addr) = make_established_pair_with_membership();
    let other_kp = generate_keypair();
    let other_rec = mk_record(&ca, 21, other_kp.public, vec![], 1);
    let other_nid = other_rec.node_id;
    assert!(pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(other_rec, now_secs()));

    let mut dg = vec![PacketType::Gossip as u8];
    GossipMsg::PullRequest(vec![other_nid]).encode(&mut dg);

    // All at one moment, so nothing is refilled in between.
    let replies = (0..2 * GOSSIP_PEER_BURST)
        .filter(|_| matches!(pm.on_udp(peer_addr, &dg, 5_000), DispatchOut::Udp(_)))
        .count();
    assert_eq!(u32::try_from(replies), Ok(GOSSIP_PEER_BURST));
}

#[test]
fn pull_request_with_duplicate_ids_returns_each_record_once() {
    let ca = test_ca();
    let local = generate_keypair();
    let other = generate_keypair();
    let mut m = membership_trusting_ca_via_roots(&ca, local.public);
    let rec = mk_record(&ca, 30, other.public, vec![], 1);
    let nid = rec.node_id;
    assert!(m.ingest_record(rec, now_secs()));

    let replies = m.on_gossip(GossipMsg::PullRequest(vec![nid, nid, nid, nid]), now_secs());
    let total_records: usize = replies
        .iter()
        .map(|msg| match msg {
            GossipMsg::Records(rs) => rs.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(
        total_records, 1,
        "PullRequest with duplicate node IDs must return each record at most once"
    );
}

#[test]
fn rate_limited_relayed_rekey_init_does_not_flip_relay_flag() {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let addr_a: SocketAddr = "10.0.0.1:51820".parse().unwrap();
    let peer_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: Some(addr_a),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm_b, _sent) = pm_with_mock_rdv(&kp_b, &[peer_a]);

    // Cold-start direct establish at t = 1_000 (relay == false, last_accepted_init_ts set).
    let (_, init0) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    assert!(matches!(
        pm_b.on_udp(addr_a, &init0, 1_000),
        DispatchOut::Udp(_)
    ));
    assert!(!pm_b.peers[0].relay);

    // First fresh direct rekey Init at t = 10_000 succeeds and starts the cooldown window.
    let ts1 = [0x40, 0, 0, 0, 0x70, 0, 0, 1, 0, 0, 0, 1];
    let (_, rekey1) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &init_payload_with_ts(ts1, &[]),
    )
    .unwrap();
    assert!(matches!(
        pm_b.on_udp(addr_a, &rekey1, 10_000),
        DispatchOut::Udp(_)
    ));
    assert!(!pm_b.peers[0].relay);

    // Second fresh rekey Init 100 ms later arriving via relay must be dropped by
    // the cooldown gate BEFORE flipping `peers[0].relay = true`.
    let ts2 = [0x40, 0, 0, 0, 0x70, 0, 0, 2, 0, 0, 0, 1];
    let (_, rekey2) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &init_payload_with_ts(ts2, &[]),
    )
    .unwrap();
    let relayed = rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node_id(&kp_a.public),
        payload: rekey2,
    });
    assert!(
        matches!(
            pm_b.on_rdv(mock_server(), &relayed, 10_100),
            DispatchOut::None
        ),
        "rate-limited relayed rekey Init within cooldown must be dropped"
    );
    assert!(
        !pm_b.peers[0].relay,
        "rate-limited relayed rekey Init must not flip peers[0].relay to true"
    );
}

/// One gossip token comes back every 125 ms, and never more than a burst.
#[test]
fn gossip_tokens_come_back_one_at_a_time() {
    let mut pm = PeerManager::new(
        [1; 32],
        [2; 32],
        &[peer_cfg(3, "10.0.0.2:51820")],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let peer = &mut pm.peers[0];
    let mut taken = |now_ms: u64| (0..100).take_while(|_| peer.allow_gossip(now_ms)).count();
    assert_eq!(taken(5_000), 40);
    assert_eq!(taken(5_124), 0);
    assert_eq!(taken(5_125), 1);
    assert_eq!(taken(6_125), 8);
    assert_eq!(taken(60_000), 40);
}

/// However late they are drained, one confirmed and one unconfirmed epoch
/// wait for each peer, on every shard.
#[test]
fn a_newer_epoch_takes_the_place_of_the_older_one() {
    let epoch = |peer: u8, confirmed: bool, n: u8| {
        Box::new(crate::sharding::SessionEpochMsg {
            peer_pk: [peer; 32],
            send_key: [n; 32],
            recv_key: [1; 32],
            auth_key: [1; 16],
            hp_key: [1; 16],
            endpoint: None,
            confirmed_endpoint: None,
            confirmed,
            replay: yip_crypto::SharedReplay::for_peer_shards(2),
            relay: false,
            cert_routes_v4: Vec::new(),
            cert_routes_v4_withheld: false,
        })
    };
    for shard in [0, 1] {
        let mut pm = make_test_peer_manager();
        pm.set_shard_id(shard);
        pm.set_num_shards(2);
        for (peer, confirmed, n) in [(8, true, 1), (8, false, 2), (9, true, 3), (8, true, 4)] {
            pm.share_epoch(epoch(peer, confirmed, n));
        }
        let mut left: Vec<u8> = pm
            .drain_new_epochs()
            .iter()
            .map(|m| m.send_key[0])
            .collect();
        left.extend(pm.drain_shard_msgs().filter_map(|m| match m {
            crate::sharding::ShardMsg::SessionEpoch(m) => Some(m.send_key[0]),
            _ => None,
        }));
        assert_eq!(left, [2, 3, 4], "shard {shard}");
    }
}
