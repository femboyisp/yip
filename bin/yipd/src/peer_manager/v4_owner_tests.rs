//! A member's own IPv4 address wins over a wider certificate or controller
//! prefix that covers it, in both directions.

use super::testutil::*;
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use yip_crypto::generate_keypair;

fn signed_v4_record(
    ca: &SigningKey,
    pk: [u8; 32],
    seed: u8,
    node_v4: Option<Ipv4Addr>,
    advertised: &[(Ipv4Addr, u8)],
    seq: u64,
) -> yip_membership::Record {
    let sign = SigningKey::from_bytes(&[seed; 32]);
    let mut cert = mk_cert(ca, pk, sign.verifying_key().to_bytes());
    if let Some(v4) = node_v4 {
        cert.set_node_ipv4(v4, 24);
    }
    if !advertised.is_empty() {
        cert.set_advertised_routes_v4(advertised);
    }
    cert.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&cert))
        .to_bytes();
    let mut r = yip_membership::Record {
        node_id: yip_membership::node_id(&pk),
        cert,
        endpoints: vec![],
        seq,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    let body = yip_membership::record::record_signing_body(&r);
    r.sig = sign.sign(&body).to_bytes();
    r
}

/// Minimal 20-byte IPv4 header with `src` and `dst` for `verify_ingress_ipv4`.
fn ipv4_pkt(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt
}

#[test]
fn an_offline_members_ipv4_stays_its_own_under_a_wider_cert_prefix() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_a = generate_keypair();
    let peer_b = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.10:51820".parse().unwrap();

    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[PeerConfig {
            public_key: peer_a.public,
            endpoint: Some(ep_a),
            alias: None,
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );

    let subnet_a = (Ipv4Addr::new(10, 100, 0, 0), 24);
    let ip_b = Ipv4Addr::new(10, 100, 0, 5);
    let unowned_ip = Ipv4Addr::new(10, 100, 0, 99);

    // Peer B owns 10.100.0.5/32 in the membership directory, but is offline (no session).
    let rec_b = signed_v4_record(&ca, peer_b.public, 2, Some(ip_b), &[], 1);
    assert!(pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec_b, now_secs()));
    pm.reconcile_v4_owners();

    // Peer A advertises 10.100.0.0/24 in its cert.
    let rec_a = signed_v4_record(&ca, peer_a.public, 1, None, &[subnet_a], 1);
    pm.install_cert_routes(peer_a.public, &rec_a.cert);

    // (a) Lookup for Peer B's offline IP must return None (NOT Peer A!), and
    // packets from Peer A with Peer B's IPv4 are refused.
    assert_eq!(
        pm.route_table_v4.lookup(ip_b),
        None,
        "an offline member's /32 stays its own"
    );
    assert!(
        !pm.verify_ingress_ipv4(0, &ipv4_pkt(ip_b, Ipv4Addr::new(10, 100, 0, 1))),
        "Peer A with /24 cert route must not pass verify_ingress_ipv4 for Peer B's /32"
    );

    // (c) Unowned address inside 10.100.0.0/24 still routes to Peer A.
    assert_eq!(
        pm.route_table_v4.lookup(unowned_ip),
        Some(peer_a.public),
        "unowned address in 10.100.0.0/24 must still route to Peer A"
    );
}

#[test]
fn connected_member_ipv4_beats_controller_broader_prefix() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_a = generate_keypair();
    let peer_b = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.10:51820".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.11:51820".parse().unwrap();

    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[
            PeerConfig {
                public_key: peer_a.public,
                endpoint: Some(ep_a),
                alias: None,
                kem: None,
                pq_public_key: None,
            },
            PeerConfig {
                public_key: peer_b.public,
                endpoint: Some(ep_b),
                alias: None,
                kem: None,
                pq_public_key: None,
            },
        ],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );

    let subnet_a = (Ipv4Addr::new(10, 100, 0, 0), 24);
    let ip_b = Ipv4Addr::new(10, 100, 0, 5);
    let unowned_ip = Ipv4Addr::new(10, 100, 0, 99);

    // Peer B owns 10.100.0.5/32 in directory and connects (installs its /32 cert route).
    let rec_b = signed_v4_record(&ca, peer_b.public, 2, Some(ip_b), &[], 1);
    assert!(pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec_b.clone(), now_secs()));
    pm.reconcile_v4_owners();
    pm.install_cert_routes(peer_b.public, &rec_b.cert);

    // Peer A also has a controller 10.100.0.0/24 route.
    pm.ctrl_peers.insert(peer_a.public);
    pm.ctrl_routes_v4.insert(peer_a.public, vec![subnet_a]);
    pm.refresh_allowed_ips();

    // (b) Once Peer B is connected, lookup(10.100.0.5) returns Some(peer_b)
    // even though Peer A holds a controller 10.100.0.0/24 route.
    assert_eq!(
        pm.route_table_v4.lookup(ip_b),
        Some(peer_b.public),
        "connected mesh member's /32 must beat controller's broader /24 route"
    );

    // (c) Unowned address inside 10.100.0.0/24 still routes to Peer A.
    assert_eq!(
        pm.route_table_v4.lookup(unowned_ip),
        Some(peer_a.public),
        "unowned address in 10.100.0.0/24 must still route to Peer A"
    );
}

#[test]
fn worker_shards_know_the_ipv4_owners_too() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_a = generate_keypair();
    let peer_b = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.10:51820".parse().unwrap();

    let peer_a_cfg = PeerConfig {
        public_key: peer_a.public,
        endpoint: Some(ep_a),
        alias: None,
        kem: None,
        pq_public_key: None,
    };

    // Shard 0 holds the membership directory.
    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let mut shard0 = PeerManager::new(
        local.private,
        local.public,
        std::slice::from_ref(&peer_a_cfg),
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    shard0.set_shard_id(0);
    shard0.set_num_shards(2);

    // Worker shard 1 has no membership directory (`membership = None`).
    let mut worker1 = PeerManager::new(
        local.private,
        local.public,
        std::slice::from_ref(&peer_a_cfg),
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    worker1.set_shard_id(1);
    worker1.set_num_shards(2);

    let subnet_a = (Ipv4Addr::new(10, 100, 0, 0), 24);
    let ip_b = Ipv4Addr::new(10, 100, 0, 5);
    let unowned_ip = Ipv4Addr::new(10, 100, 0, 99);

    // Worker 1 has Peer A's broader /24 cert route installed.
    worker1.set_shard_cert_routes(peer_a.public, vec![subnet_a], false);

    // Peer B owns 10.100.0.5/32 in shard 0's directory (offline, no session).
    let rec_b = signed_v4_record(&ca, peer_b.public, 2, Some(ip_b), &[], 1);
    assert!(shard0
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec_b, now_secs()));
    shard0.reconcile_v4_owners();

    // Shard 0 must have emitted `ShardMsg::CtrlYieldV4`; deliver to worker 1.
    let msgs: Vec<_> = shard0.drain_shard_msgs().collect();
    let saw_owners = msgs
        .iter()
        .any(|m| matches!(m, crate::sharding::ShardMsg::CtrlYieldV4(_)));
    assert!(
        saw_owners,
        "shard 0 must emit ShardMsg::CtrlYieldV4 on reconcile_v4_owners"
    );
    for msg in &msgs {
        crate::sharding::apply_peer_msg(&mut worker1, msg, 1_000);
    }

    // Worker 1 goes by the same owners.
    assert_eq!(
        worker1.route_table_v4.lookup(ip_b),
        None,
        "a worker keeps Peer B's /32 apart from Peer A's /24"
    );
    assert!(
        !worker1.verify_ingress_ipv4(0, &ipv4_pkt(ip_b, Ipv4Addr::new(10, 100, 0, 1))),
        "a worker refuses Peer B's /32 from Peer A"
    );
    assert_eq!(
        worker1.route_table_v4.lookup(unowned_ip),
        Some(peer_a.public),
        "worker shard must still route unowned addresses in 10.100.0.0/24 to Peer A"
    );
}

/// The IPv4 owners go to the worker shards once there are any.
#[test]
fn the_ipv4_owners_wait_for_worker_shards() {
    let ca = test_ca();
    let local = generate_keypair();
    let owner = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership_trusting_ca_via_roots(&ca, local.public)),
        false,
    );
    let ip = Ipv4Addr::new(10, 100, 0, 5);
    let rec = signed_v4_record(&ca, owner.public, 2, Some(ip), &[], 1);
    let m = pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(rec, now_secs()));
    pm.reconcile_v4_owners();
    let mut sent = |shards: usize| {
        let _ = pm.drain_shard_msgs().count();
        pm.set_num_shards(shards);
        pm.drain_shard_msgs()
            .filter(|m| matches!(m, crate::sharding::ShardMsg::CtrlYieldV4(_)))
            .count()
    };
    assert_eq!((sent(1), sent(2)), (0, 1));
}
