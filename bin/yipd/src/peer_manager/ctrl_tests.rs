//! What a node takes from `yip-ctrl` (#370): vetting, static peers, routes.

use super::testutil::*;
use super::*;
use crate::ctrl_routes::tests::FakeIp;
use crate::ctrl_routes::Route;
use crate::ctrl_verify::testkit::unsigned;
use ed25519_dalek::{Signer as _, SigningKey};
use yip_crypto::generate_keypair;
use yip_membership::cert::cert_signing_body;
use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

fn hex(b: &[u8]) -> String {
    crate::config::hex_encode(b)
}

fn ctrl_peer(pk: [u8; 32], ipv4: Option<&str>, routes_v4: &[&str]) -> CtrlPeer {
    CtrlPeer {
        node_id: hex(&pk[..8]),
        name: None,
        public_key: hex(&pk),
        sign_pubkey: hex(&[0; 32]),
        pq_public_key: None,
        cert_hex: None,
        endpoint: Some("192.0.2.10:443".into()),
        ipv4: ipv4.map(Into::into),
        ipv6: format!("{}/128", node_addr(&pk)),
        routes_v4: routes_v4.iter().map(|s| s.to_string()).collect(),
        routes_v6: Vec::new(),
        online: true,
    }
}

fn delta(full: bool, upsert: Vec<CtrlPeer>, remove: Vec<String>) -> NetmapDelta {
    NetmapDelta {
        rev: 1,
        revocations: Vec::new(),
        full_snapshot: full,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: upsert,
        remove_peers: remove,
        keepalive: false,
        relays: None,
        dns: None,
        ingress: None,
    }
}

fn v4(s: &str) -> (Ipv4Addr, u8) {
    crate::config::parse_ipv4_cidr(s).unwrap()
}

fn plain_pm() -> PeerManager {
    let mut pm = test_peer_manager();
    pm.set_local_ipv4(Some(v4("10.55.0.1/24")));
    pm
}

#[test]
fn grants_reach_workers_and_filter_each_packet_in_a_batch() {
    let mut owner = plain_pm();
    owner.set_num_shards(2);
    let mut worker = plain_pm();
    worker.set_num_shards(2);
    worker.set_shard_id(1);
    let key = generate_keypair().public;
    let mut update = delta(
        true,
        vec![ctrl_peer(key, Some("10.55.0.2/24"), &[])],
        vec![],
    );
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[9] = 17;
    packet[12..20].copy_from_slice(&[10, 55, 0, 2, 10, 55, 0, 1]);
    packet[23] = 53;
    packet[25] = 8;
    let mut denied = packet.clone();
    denied[23] = 54;
    let mut drops = 0;
    for rules in [
        Some(vec![yip_proto::policy::IngressRule {
            source: key,
            destination: "10.55.0.1/32".parse().unwrap(),
            service: "udp:53".parse().unwrap(),
        }]),
        None,
        Some(vec![]),
    ] {
        let allow = rules.as_ref().is_none_or(|r| !r.is_empty());
        drops += if allow { 2 } else { 4 };
        update.ingress = rules;
        owner.apply_netmap_delta(&update);
        for msg in owner.drain_shard_msgs() {
            crate::sharding::apply_peer_msg(&mut worker, &msg, 0);
        }
        for pm in [&mut owner, &mut worker] {
            let idx = pm.peers.iter().position(|peer| peer.pubkey == key).unwrap();
            // The static peer in the fixture cannot claim the new peer's address.
            assert!(!pm.verify_ingress_ip(0, &packet));
            assert_eq!(pm.verify_ingress_ip(idx, &packet), allow);
            assert!(!pm.verify_ingress_ip(idx, &denied));
            let kept = pm.filter_ingress_batch(idx, vec![packet.clone(), denied.clone()]);
            assert_eq!(kept.len(), usize::from(allow));
            let metrics = pm.metrics.render_prometheus(&[]);
            assert!(metrics.contains(&format!("yip_ingress_denied_total {drops}\n")));
        }
    }
}

#[test]
fn a_rejected_or_missing_netmap_does_not_fail_open() {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[3] = 20;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 55, 0, 2]);
    packet[16..20].copy_from_slice(&[10, 55, 0, 1]);
    let unmanaged = plain_pm();
    assert!(
        unmanaged.verify_ingress_ip(0, &packet),
        "a node with no controller still delivers after the source check"
    );

    let dir = crate::ctrl_state::test_dir("ingress-closed");
    let missing = dir.join("missing.netmap");
    let junk = dir.join("junk.netmap");
    std::fs::write(&junk, b"not a sealed map").unwrap();
    for path in [&missing, &junk] {
        let mut pm = plain_pm();
        pm.set_ctrl_sync(Some(offline_client(Some(sealed_file(path)))));
        assert!(pm.ingress_closed);
        assert_eq!(pm.poll_ctrl_sync(), 0, "{}", path.display());
        assert!(pm.ingress_closed);
        assert!(!pm.verify_ingress_ip(0, &packet));
        let mut keepalive = delta(false, vec![], vec![]);
        keepalive.keepalive = true;
        pm.apply_netmap_delta(&keepalive);
        pm.apply_netmap_delta(&delta(false, vec![], vec![]));
        assert!(pm.ingress_closed, "a partial update is not a verified map");
        assert!(!pm.verify_ingress_ip(0, &packet));
    }

    // A verified saved map with no grants is enough to lift the hold.
    let good = dir.join("good.netmap");
    let mut cache = crate::ctrl_state::NetmapCache::default();
    cache.record("prev", unsigned(delta(true, vec![], vec![])));
    let file = sealed_file(&good);
    cache.save(&file.path, &file.seal).unwrap();
    let mut restored = plain_pm();
    restored.set_ctrl_sync(Some(offline_client(Some(file))));
    assert_eq!(restored.poll_ctrl_sync(), 1);
    assert!(!restored.ingress_closed);
    assert!(restored.verify_ingress_ip(0, &packet));

    // The same snapshot opens a worker that never attached the client.
    let mut owner = plain_pm();
    owner.set_num_shards(2);
    let mut worker = plain_pm();
    worker.set_num_shards(2);
    worker.set_shard_id(1);
    worker.close_ingress_until_policy();
    owner.close_ingress_until_policy();
    assert!(!worker.verify_ingress_ip(0, &packet));
    owner.apply_netmap_delta(&delta(true, vec![], vec![]));
    assert!(!owner.ingress_closed);
    assert!(owner.verify_ingress_ip(0, &packet));
    for msg in owner.drain_shard_msgs() {
        crate::sharding::apply_peer_msg(&mut worker, &msg, 0);
    }
    assert!(!worker.ingress_closed);
    assert!(worker.verify_ingress_ip(0, &packet));

    // An explicit deny stays denied. A later snapshot that omits the list
    // does not publish an allow.
    let mut blocked = plain_pm();
    blocked.close_ingress_until_policy();
    let mut deny = delta(true, vec![], vec![]);
    deny.ingress = Some(vec![]);
    blocked.apply_netmap_delta(&deny);
    assert!(!blocked.ingress_closed);
    assert!(!blocked.verify_ingress_ip(0, &packet));
    blocked.apply_netmap_delta(&delta(true, vec![], vec![]));
    assert!(!blocked.verify_ingress_ip(0, &packet));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_partial_update_does_not_open_a_closed_worker() {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[3] = 20;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 55, 0, 2]);
    packet[16..20].copy_from_slice(&[10, 55, 0, 1]);
    let mut owner = plain_pm();
    owner.set_num_shards(2);
    let mut worker = plain_pm();
    worker.set_num_shards(2);
    worker.set_shard_id(1);
    owner.close_ingress_until_policy();
    worker.close_ingress_until_policy();
    // Not a full snapshot and it names no grants. Shard 0 forwards
    // `full_snapshot: false`, so only `policy_known` can open the worker.
    owner.apply_netmap_delta(&delta(false, vec![], vec![]));
    assert!(owner.ingress_closed);
    for msg in owner.drain_shard_msgs() {
        crate::sharding::apply_peer_msg(&mut worker, &msg, 0);
    }
    assert!(
        worker.ingress_closed,
        "a partial update is not a verified map"
    );
    assert!(!worker.verify_ingress_ip(0, &packet));
}

#[test]
fn a_controller_peer_gets_its_lease_as_a_host_route() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    let vetted = pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/24"), &[])],
        vec![],
    ));
    assert!(pm.is_ctrl_peer(&b));
    assert_eq!(pm.peer_routes_v4(&b), vec![v4("10.55.0.2/32")]);
    assert_eq!(vetted.upsert_peers[0].routes_v4, vec!["10.55.0.2/32"]);
    assert_eq!(vetted.upsert_peers[0].ipv4, None);
    assert!(pm
        .ctrl_desired_routes()
        .contains(&Route::v4("10.55.0.2".parse().unwrap(), 32)));
    assert!(pm
        .ctrl_desired_routes()
        .contains(&Route::v6(node_addr(&b), 128)));
}

#[test]
fn a_default_route_or_one_over_this_node_is_not_installed() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(
            b,
            Some("10.55.0.2/32"),
            &["0.0.0.0/0", "10.55.0.0/24", "192.168.9.0/24"],
        )],
        vec![],
    ));
    // 192.168.9.0/24 is outside the mesh pool: refused until accepted.
    assert_eq!(pm.peer_routes_v4(&b), vec![v4("10.55.0.2/32")]);
    assert!(!pm
        .ctrl_desired_routes()
        .contains(&Route::v4(Ipv4Addr::UNSPECIFIED, 0)));
    pm.set_ctrl_accept_routes(vec![v4("192.168.0.0/16")], vec![]);
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(
            b,
            Some("10.55.0.2/32"),
            &["0.0.0.0/0", "10.55.0.0/24", "192.168.9.0/24"],
        )],
        vec![],
    ));
    assert_eq!(
        pm.peer_routes_v4(&b),
        vec![v4("10.55.0.2/32"), v4("192.168.9.0/24")]
    );

    // With control_allow_exit it is.
    pm.set_ctrl_allow_exit(true);
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["0.0.0.0/0"])],
        vec![],
    ));
    assert!(pm
        .ctrl_desired_routes()
        .contains(&Route::v4(Ipv4Addr::UNSPECIFIED, 0)));
    // The exit peer still owns 0.0.0.0/0 for the data plane.
    assert!(pm.peer_routes_v4(&b).contains(&v4("0.0.0.0/0")));
}

#[test]
fn a_peer_cannot_take_another_peers_address() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    let c = generate_keypair().public;
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &[])],
        vec![],
    ));
    // An incremental delta: c claims b's address and a /31 over it.
    pm.apply_netmap_delta(&delta(
        false,
        vec![ctrl_peer(
            c,
            Some("10.55.0.2/32"),
            &["10.55.0.2/31", "10.55.0.3/32"],
        )],
        vec![],
    ));
    assert_eq!(pm.peer_routes_v4(&b), vec![v4("10.55.0.2/32")]);
    assert_eq!(pm.peer_routes_v4(&c), vec![v4("10.55.0.3/32")]);

    // Within one snapshot the first claim wins.
    pm.apply_netmap_delta(&delta(
        true,
        vec![
            ctrl_peer(c, Some("10.55.0.7/32"), &[]),
            ctrl_peer(b, Some("10.55.0.7/32"), &[]),
        ],
        vec![],
    ));
    assert_eq!(pm.peer_routes_v4(&c), vec![v4("10.55.0.7/32")]);
    assert!(pm.peer_routes_v4(&b).is_empty());
}

#[test]
fn static_peers_and_allowed_ips_survive_the_controller() {
    let static_kp = generate_keypair();
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[PeerConfig {
            public_key: static_kp.public,
            endpoint: Some("198.51.100.1:443".parse().unwrap()),
            alias: Some("static".into()),
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_local_ipv4(Some(v4("10.55.0.1/24")));
    let mut allowed = HashMap::new();
    allowed.insert(static_kp.public, vec![v4("172.16.0.0/16")]);
    pm.set_peer_allowed_ips(allowed);

    let b = generate_keypair().public;
    // The snapshot omits the static peer, claims its prefix for b, and
    // tries to repoint the static peer.
    let mut hijack = ctrl_peer(static_kp.public, Some("10.55.0.9/32"), &[]);
    hijack.endpoint = Some("203.0.113.66:443".into());
    pm.apply_netmap_delta(&delta(
        true,
        vec![
            ctrl_peer(b, Some("10.55.0.2/32"), &["172.16.5.0/24"]),
            hijack,
        ],
        vec![],
    ));
    let idx = pm
        .index_of_pubkey(&static_kp.public)
        .expect("static peer kept");
    assert_eq!(
        pm.peers[idx].endpoint,
        Some("198.51.100.1:443".parse().unwrap())
    );
    assert!(!pm.is_ctrl_peer(&static_kp.public));
    assert_eq!(
        pm.peer_routes_v4(&static_kp.public),
        vec![v4("172.16.0.0/16")]
    );
    assert_eq!(pm.peer_routes_v4(&b), vec![v4("10.55.0.2/32")]);

    // Removing the static peer by name, or an empty snapshot, leaves it.
    pm.apply_netmap_delta(&delta(false, vec![], vec![hex(&static_kp.public)]));
    pm.apply_netmap_delta(&delta(true, vec![], vec![]));
    assert!(pm.index_of_pubkey(&static_kp.public).is_some());
    assert!(
        pm.index_of_pubkey(&b).is_none(),
        "b is gone with the snapshot"
    );
    assert_eq!(
        pm.peer_routes_v4(&static_kp.public),
        vec![v4("172.16.0.0/16")]
    );
    // Static routes stay wanted, so the route thread never deletes them.
    assert!(pm
        .ctrl_desired_routes()
        .contains(&Route::v4("172.16.0.0".parse().unwrap(), 16)));
}

#[test]
fn a_removed_peer_loses_its_kernel_routes() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    // Only the configured peer's own address.
    pm.apply_netmap_delta(&delta(true, vec![], vec![]));
    let before = pm.ctrl_desired_routes().clone();
    assert_eq!(before.len(), 1);
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &[])],
        vec![],
    ));
    assert_eq!(pm.ctrl_desired_routes().len(), 3, "its two addresses");
    pm.apply_netmap_delta(&delta(false, vec![], vec![hex(&b)]));
    assert_eq!(*pm.ctrl_desired_routes(), before);
    // What stays is the configured peers' own /128s.
    assert!(!pm
        .ctrl_desired_routes()
        .contains(&Route::v4("10.55.0.2".parse().unwrap(), 32)));
    assert!(!pm
        .ctrl_desired_routes()
        .contains(&Route::v6(node_addr(&b), 128)));
    assert!(!pm.is_ctrl_peer(&b));
}

fn signed_cert(ca: &SigningKey, member: [u8; 32], ipv4: Option<&str>, routes: &[&str]) -> String {
    let mut c = mk_cert(ca, member, [9; 32]);
    if let Some(ip) = ipv4 {
        let (a, p) = v4(ip);
        c.set_node_ipv4(a, p);
    }
    let r: Vec<_> = routes.iter().map(|s| v4(s)).collect();
    c.set_advertised_routes_v4(&r);
    c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
    let mut out = Vec::new();
    c.encode(&mut out);
    hex(&out)
}

fn ca_pm(ca: &SigningKey) -> PeerManager {
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership_for(ca, local.public)),
        false,
    );
    pm.set_local_ipv4(Some(v4("10.55.0.1/24")));
    pm
}

#[test]
fn ctrl_sync_gets_the_saved_certificate_then_only_verified_renewals() {
    let ca = test_ca();
    let mut pm = ca_pm(&ca);
    let now = now_secs();
    let mut current = pm.membership().unwrap().own_cert().clone();
    current.not_before = now - 300;
    current.not_after = now + 100;
    current.ca_sig = ca.sign(&cert_signing_body(&current)).to_bytes();
    pm.membership
        .as_mut()
        .unwrap()
        .update_own_cert(current.clone());
    pm.set_ctrl_sync(Some(offline_client(None)));
    let queued = |pm: &PeerManager| {
        pm.ctrl_sync
            .as_ref()
            .unwrap()
            .certificate_for_test()
            .unwrap()
    };
    assert_eq!(queued(&pm), current);

    let mut renewal = current.clone();
    renewal.not_before = now - 30;
    renewal.not_after = now + 400;
    assert!(pm.install_renewed_cert(renewal.clone()).is_err());
    assert_eq!(queued(&pm), current);
    renewal.ca_sig = ca.sign(&cert_signing_body(&renewal)).to_bytes();
    pm.install_renewed_cert(renewal.clone()).unwrap();
    assert_eq!(queued(&pm), renewal);
}

#[test]
fn delegated_cutoff_stops_the_established_session_before_vetting_upserts() {
    use yip_membership::revocation::{Delegation, Revocation};

    let ca = SigningKey::from_bytes(&[42; 32]);
    let delegate = SigningKey::from_bytes(&[43; 32]);
    let now = now_secs();
    let mut grant = Delegation {
        network: TEST_NET,
        delegate: delegate.verifying_key().to_bytes(),
        valid_from: now - 10,
        valid_until: now + 600,
        signature: [0; 64],
    };
    grant.signature = ca.sign(&grant.signing_bytes()).to_bytes();
    let local = generate_keypair().public;
    let member = generate_keypair().public;
    let (mut pm, _, _) = pm_with_established_peer(local, member, 1000);
    pm.membership = Some(membership_for(&ca, local));
    let cert = mk_cert(&ca, member, [9; 32]);
    pm.install_cert_routes(member, &cert);
    let mut peer = ctrl_peer(member, None, &[]);
    peer.cert_hex = Some(signed_cert(&ca, member, None, &[]));
    let mut update = delta(false, vec![peer], vec![]);
    update.revocations.push("invalid".into());
    pm.apply_netmap_delta(&update);
    assert!(established_tag(&pm, 0).is_some());
    let notice = Revocation::issue(grant, &delegate, member, [9; 32], now, now).unwrap();
    update.revocations = vec![hex(&notice.encode())];
    let mut cache = crate::ctrl_state::NetmapCache::default();
    cache.merge(&update);
    cache.merge(&delta(false, vec![], vec![]));
    let mut replay = cache.as_snapshot();
    assert_eq!(replay.revocations, update.revocations);
    replay.full_snapshot = false;
    let vetted = pm.apply_netmap_delta(&replay);
    assert!(vetted.upsert_peers.is_empty());
    assert!(established_tag(&pm, 0).is_none());
    assert!(!pm.membership().unwrap().verify_cert(&cert, &member, now));
    assert_eq!(vetted.revocations, update.revocations);
}

#[test]
fn in_a_ca_mesh_a_peer_needs_a_certificate_that_verifies() {
    let ca = SigningKey::from_bytes(&[42; 32]);
    let rogue = SigningKey::from_bytes(&[43; 32]);
    let mut pm = ca_pm(&ca);
    let no_cert = generate_keypair().public;
    let bad_cert = generate_keypair().public;
    let wrong_key = generate_keypair().public;
    let good = generate_keypair().public;

    let mut p_bad = ctrl_peer(bad_cert, Some("10.55.0.3/32"), &[]);
    p_bad.cert_hex = Some(signed_cert(&rogue, bad_cert, Some("10.55.0.3/32"), &[]));
    let mut p_wrong = ctrl_peer(wrong_key, Some("10.55.0.4/32"), &[]);
    // A real certificate, but for another node.
    p_wrong.cert_hex = Some(signed_cert(&ca, good, Some("10.55.0.4/32"), &[]));
    let mut p_good = ctrl_peer(
        good,
        Some("10.55.0.5/32"),
        &["192.168.7.0/24", "192.168.8.0/24"],
    );
    p_good.cert_hex = Some(signed_cert(
        &ca,
        good,
        Some("10.55.0.5/24"),
        &["192.168.7.0/24"],
    ));

    pm.apply_netmap_delta(&delta(
        true,
        vec![
            ctrl_peer(no_cert, Some("10.55.0.2/32"), &[]),
            p_bad,
            p_wrong,
            p_good.clone(),
        ],
        vec![],
    ));
    assert!(pm.index_of_pubkey(&no_cert).is_none());
    assert!(pm.index_of_pubkey(&bad_cert).is_none());
    assert!(pm.index_of_pubkey(&wrong_key).is_none());
    assert!(pm.is_ctrl_peer(&good));
    // Only what the certificate grants: its address and 192.168.7.0/24.
    assert_eq!(
        pm.peer_routes_v4(&good),
        vec![v4("10.55.0.5/32"), v4("192.168.7.0/24")]
    );

    // If a later delta carries the peer without its certificate, it goes.
    let mut stripped = p_good;
    stripped.cert_hex = None;
    let vetted = pm.apply_netmap_delta(&delta(false, vec![stripped], vec![]));
    assert_eq!(vetted.remove_peers, vec![hex(&good)]);
    assert!(pm.index_of_pubkey(&good).is_none());
}

#[test]
fn worker_shards_apply_what_shard_0_vetted() {
    let ca = SigningKey::from_bytes(&[42; 32]);
    let mut shard0 = ca_pm(&ca);
    let good = generate_keypair().public;
    let mut p = ctrl_peer(good, Some("10.55.0.5/32"), &["192.168.8.0/24"]);
    p.cert_hex = Some(signed_cert(&ca, good, Some("10.55.0.5/32"), &[]));
    let rogue = generate_keypair().public;
    let vetted = shard0.apply_netmap_delta(&delta(
        true,
        vec![p, ctrl_peer(rogue, Some("10.55.0.6/32"), &[])],
        vec![],
    ));

    // A worker shard has no membership; it applies the vetted delta as is.
    let mut worker = test_peer_manager();
    worker.apply_vetted_netmap_delta(&vetted);
    assert!(worker.index_of_pubkey(&rogue).is_none());
    assert_eq!(worker.peer_routes_v4(&good), vec![v4("10.55.0.5/32")]);
}

#[test]
fn a_default_route_split_into_halves_is_refused() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    let vetted = pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(
            b,
            Some("10.55.0.2/32"),
            &["0.0.0.0/1", "128.0.0.0/1", "64.0.0.0/2"],
        )],
        vec![],
    ));
    assert_eq!(pm.peer_routes_v4(&b), vec![v4("10.55.0.2/32")]);
    assert_eq!(vetted.upsert_peers[0].routes_v4, vec!["10.55.0.2/32"]);
    assert!(!pm
        .ctrl_desired_routes()
        .iter()
        .any(|r| *r == Route::v4("128.0.0.0".parse().unwrap(), 1)));
}

fn v6(s: &str) -> (Ipv6Addr, u8) {
    crate::config::parse_ipv6_cidr(s).unwrap()
}

/// The saved map at `path`, sealed as `offline_client`'s node ("m"/"n").
fn sealed_file(path: &std::path::Path) -> crate::ctrl_state::NetmapFile {
    crate::ctrl_state::NetmapFile {
        path: path.to_path_buf(),
        seal: crate::ctrl_state::NetmapSeal::new(&[7; 32], "m", "n"),
    }
}

fn offline_client(
    cache: Option<crate::ctrl_state::NetmapFile>,
) -> crate::ctrl_client::CtrlSyncClient {
    offline_client_pinned(cache, None)
}

/// [`offline_client`] for a node that pinned the controller key `pin`.
fn offline_client_pinned(
    cache: Option<crate::ctrl_state::NetmapFile>,
    pin: Option<[u8; 32]>,
) -> crate::ctrl_client::CtrlSyncClient {
    offline_client_with(cache, pin, false)
}

/// [`offline_client_pinned`] with `control_require_signed_map` as `require`.
fn offline_client_with(
    cache: Option<crate::ctrl_state::NetmapFile>,
    pin: Option<[u8; 32]>,
    require: bool,
) -> crate::ctrl_client::CtrlSyncClient {
    crate::ctrl_client::CtrlSyncClient::start(
        "http://127.0.0.1:1",
        &crate::ctrl_client::CtrlOptions::default(),
        "m".into(),
        "n".into(),
        SigningKey::from_bytes(&[7; 32]),
        crate::ctrl_client::Advertise::default(),
        cache,
        crate::ctrl_client::NetmapPin {
            key: pin,
            state: None,
            require,
        },
    )
    .unwrap()
}

#[test]
fn the_route_thread_starts_once_on_shard_0_with_a_device() {
    let ip = FakeIp::default();
    let start = |pm: &mut PeerManager, dev: &str| {
        pm.start_route_sync_on(Box::new(ip.clone()), dev, LISTEN, true);
        pm.ctrl_route_sync.is_some()
    };
    let mut pm = plain_pm();
    assert!(!start(&mut pm, ""), "no device");
    let mut worker = plain_pm();
    worker.set_shard_id(1);
    assert!(
        !start(&mut worker, "yip0"),
        "workers leave routes to shard 0"
    );
    assert!(ip.0.lock().unwrap().changes.is_empty());
    // No controller is needed: static routes go the same way.
    assert!(start(&mut pm, "yip0"));
    assert!(ip.has("fd00::/8"));
}

const LISTEN: crate::ctrl_routes::exit::Listen = crate::ctrl_routes::exit::Listen {
    tcp: false,
    port: 51820,
};

fn wait_for(what: &dyn Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !what() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Routes wanted before the thread runs reach the kernel when it starts
/// (they used to be recorded as sent), and so do later ones.
#[test]
fn every_source_of_routes_reaches_the_kernel() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    let snapshot = |routes: &[&str]| {
        delta(
            true,
            vec![ctrl_peer(b, Some("10.55.0.2/32"), routes)],
            vec![],
        )
    };
    pm.apply_netmap_delta(&snapshot(&[]));
    pm.set_peer_allowed_ips([([9; 32], vec![v4("172.16.0.0/16")])].into());
    pm.set_peer_allowed_ips_v6([([9; 32], vec![v6("fd12::/48")])].into());
    let ip = FakeIp::default();
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, false);
    for r in ["10.55.0.2/32", "172.16.0.0/16", "fd12::/48"] {
        assert!(ip.has(r), "{r}");
    }
    assert!(!ip.has("fd00::/8"));
    pm.apply_netmap_delta(&snapshot(&["10.55.0.128/25"]));
    wait_for(&|| ip.has("10.55.0.128/25"));
}

/// No single peer's routes are a full tunnel, all of them together are.
#[test]
fn a_full_tunnel_split_across_peers_is_withheld() {
    let mut pm = plain_pm();
    let ip = FakeIp::default();
    let peers = |n: u8| -> HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>> {
        (1..=n)
            .map(|a| ([a; 32], vec![(Ipv4Addr::new(a, 0, 0, 0), 8)]))
            .collect()
    };
    let recount = |pm: &mut PeerManager, n: usize| {
        // A reload ends in the same recount as this.
        pm.apply_netmap_delta(&delta(true, vec![], vec![]));
        wait_for(&|| pm.routes_not_installed().len() == n);
    };
    pm.set_peer_allowed_ips(peers(1));
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, true);
    assert!(ip.has("1.0.0.0/8") && pm.routes_not_installed().is_empty());
    pm.set_peer_allowed_ips(peers(3));
    pm.set_peer_allowed_ips_v6([([9; 32], vec![v6("fc00::/7")])].into());
    // Private IPv6 does not count.
    recount(&mut pm, 3);
    wait_for(&|| ip.has("fc00::/7") && !ip.has("1.0.0.0/8"));
    pm.set_peer_allowed_ips(peers(1));
    recount(&mut pm, 0);
    wait_for(&|| ip.has("1.0.0.0/8"));
}

/// The controller could otherwise take a subnet out of the tunnel, and into
/// the clear, by offering enough others beside it.
#[test]
fn an_offer_from_the_controller_keeps_no_configured_route_out() {
    let mut pm = plain_pm();
    pm.set_ctrl_allow_exit(true);
    pm.set_peer_allowed_ips([([9; 32], vec![v4("11.0.0.0/8"), v4("192.0.2.0/24")])].into());
    let ip = FakeIp::default();
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, false);
    let b = generate_keypair().public;
    let offer = ["128.0.0.0/2", "12.0.0.0/8", "198.51.100.0/24"];
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &offer)],
        vec![],
    ));
    wait_for(&|| ip.has("10.55.0.2/32") && pm.routes_not_installed().len() == 3);
    assert!(ip.has("11.0.0.0/8") && ip.has("192.0.2.0/24"));
    let out: Vec<String> = pm
        .routes_not_installed()
        .into_iter()
        .map(|r| r.route)
        .collect();
    assert_eq!(out, ["198.51.100.0/24", "12.0.0.0/8", "128.0.0.0/2"]);
}

/// Without the mesh prefix route, only its own `/128` leads to a peer.
#[test]
fn a_peer_added_by_hand_has_its_route_until_it_is_removed() {
    let mut pm = plain_pm();
    let ip = FakeIp::default();
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, false);
    let b = generate_keypair().public;
    let start = std::time::Instant::now();
    let run = |pm: &mut PeerManager, cmd| {
        crate::control::dispatch_cmd(pm, cmd, "yip0", start);
    };
    let add = |transport: Option<&str>| crate::control::ControlCmd::AddPeer {
        public_key: hex(&b),
        endpoint: None,
        transport: transport.map(Into::into),
        alias: None,
        pq_public_key: None,
    };
    let route = node_addr(&b).to_string() + "/128";
    // A per-peer transport is refused before anything is added (#560): no
    // peer, so no route.
    match crate::control::dispatch_cmd(&mut pm, add(Some("poll")), "yip0", start) {
        crate::control::ControlResponse::Err { .. } => {}
        other => panic!("expected the transport refused, got {other:?}"),
    }
    assert!(pm.index_of_pubkey(&b).is_none());
    run(&mut pm, add(None));
    wait_for(&|| ip.has(&route));
    // As after a reload.
    pm.sync_kernel_routes();
    assert!(pm
        .ctrl_desired_routes()
        .contains(&Route::v6(node_addr(&b), 128)));
    let remove = crate::control::ControlCmd::RemovePeer {
        public_key: hex(&b),
    };
    run(&mut pm, remove);
    wait_for(&|| !ip.has(&route));
}

/// With the mesh prefix routed, configured peers and the controller's keep a
/// route of their own, which wins over any shorter one of the host.
#[test]
fn known_peers_have_their_own_route_beside_the_mesh_prefix() {
    let mut pm = plain_pm();
    pm.start_route_sync_on(Box::new(FakeIp::default()), "yip0", LISTEN, true);
    let [ctrl, found] = [(); 2].map(|()| generate_keypair().public);
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(ctrl, Some("10.55.0.2/32"), &[])],
        vec![],
    ));
    pm.add_peer(PeerConfig {
        public_key: found,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    })
    .unwrap();
    pm.sync_kernel_routes();
    let has = |a| pm.ctrl_desired_routes().contains(&Route::v6(a, 128));
    assert!(pm.peers[0].is_static && has(pm.peers[0].addr));
    assert!(has(node_addr(&ctrl)));
    assert!(!has(node_addr(&found)), "the prefix route leads there");
}

/// On a device that does not exist: `ip` changes nothing.
#[test]
fn the_route_thread_starts_with_the_real_ip_too() {
    let mut pm = plain_pm();
    pm.start_route_sync("yipd-no-dev", LISTEN, false);
    assert!(pm.ctrl_route_sync.is_some());
    assert!(!pm.routes_not_installed().is_empty());
}

/// An older version's default route on a persistent device: status must not
/// leave it out.
#[test]
fn status_knows_a_default_route_left_on_the_device() {
    let mut pm = plain_pm();
    pm.set_peer_allowed_ips([([9; 32], vec![v4("0.0.0.0/0")])].into());
    pm.set_peer_allowed_ips_v6([([9; 32], vec![v6("::/0")])].into());
    let ip = FakeIp::default();
    ip.0.lock().unwrap().main = vec![("default".into(), "dev yip0 scope link".into())];
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, false);
    let warnings = pm.route_warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].starts_with("0.0.0.0/0 on yip0, not installed by this yipd"));
    assert_eq!(pm.routes_not_installed().len(), 2);
}

/// Vetting drops the half that holds this node's own address. The other one is
/// still half the internet, and stays out as well.
#[test]
fn the_half_that_vetting_leaves_of_a_full_tunnel_is_withheld() {
    let mut pm = plain_pm();
    pm.set_local_ipv4(Some(v4("10.55.0.1/16")));
    pm.set_ctrl_allow_exit(true);
    let b = generate_keypair().public;
    let halves = ["0.0.0.0/1", "128.0.0.0/1"];
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &halves)],
        vec![],
    ));
    let ip = FakeIp::default();
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, false);
    let kept = pm.peer_routes_v4(&b);
    assert!(!kept.contains(&v4(halves[0])) && kept.contains(&v4(halves[1])));
    assert!(ip.has("10.55.0.2/32"));
    assert!(!ip.has(halves[0]) && !ip.has(halves[1]));
    let out = pm.routes_not_installed();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].route, halves[1]);
    assert!(out[0].reason.contains("cannot be complete"), "{out:?}");
    // The next map has all of it.
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["0.0.0.0/0"])],
        vec![],
    ));
    assert!(pm.ctrl_cut.is_empty());
}

/// From the config, from the controller, and gone again, on a host where it
/// can go in.
#[test]
fn an_exit_goes_in_from_every_source() {
    let mut pm = plain_pm();
    pm.set_local_ipv4(Some(v4("10.55.0.1/16")));
    pm.set_ctrl_allow_exit(true);
    let ip = FakeIp::ready();
    pm.set_peer_allowed_ips([([9; 32], vec![v4("0.0.0.0/0")])].into());
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, true);
    assert_eq!(ip.ways(["8.8.8.8", "2001:db8::1"]), ["yip0", "eth0"]);
    let exits = pm.exits();
    assert_eq!((&*exits[0].state, &*exits[1].state), ("active", "unused"));
    assert!(pm.routes_not_installed().is_empty());

    pm.set_peer_allowed_ips(HashMap::new());
    pm.sync_kernel_routes();
    wait_for(&|| ip.ways(["8.8.8.8"]) == ["eth0"]);
    let b = generate_keypair().public;
    let offer = |routes: &[&str]| {
        let p = ctrl_peer(b, Some("10.55.0.2/32"), routes);
        delta(true, vec![p], vec![])
    };
    pm.apply_netmap_delta(&offer(&["0.0.0.0/0"]));
    wait_for(&|| ip.ways(["8.8.8.8", "10.55.0.2"]) == ["yip0", "yip0"]);
    assert!(pm
        .overlay_routes()
        .contains(&Route::v4([10, 55, 0, 2].into(), 32)));
    pm.set_exit_options(Vec::new(), true);
    pm.apply_netmap_delta(&offer(&[]));
    wait_for(&|| {
        ip.ways(["8.8.8.8", "2001:db8::1", "10.55.0.2"]) == ["blocked", "blocked", "yip0"]
    });
    drop(pm);
    assert_eq!(ip.ways(["8.8.8.8", "2001:db8::1"]), ["eth0", "eth0"]);
}

/// Static, reloaded or offered by the controller: where an exit cannot be (the
/// device is down here), none of it reaches the main table. The mesh stays up,
/// and the peer may still send from any address.
#[test]
fn an_exit_that_cannot_be_stays_out_of_the_main_table() {
    let mut pm = plain_pm();
    pm.set_ctrl_allow_exit(true);
    let b = generate_keypair().public;
    let halves = vec![v4("0.0.0.0/1"), v4("128.0.0.0/1"), v4("192.168.7.0/24")];
    pm.set_peer_allowed_ips([([9; 32], halves)].into());
    pm.set_peer_allowed_ips_v6([([9; 32], vec![v6("::/0")])].into());
    let ip = FakeIp::default();
    pm.start_route_sync_on(Box::new(ip.clone()), "yip0", LISTEN, false);
    let left_out = |pm: &PeerManager| -> Vec<String> {
        let l = pm.routes_not_installed();
        l.into_iter().map(|r| r.route).collect()
    };
    assert_eq!(left_out(&pm), ["0.0.0.0/1", "128.0.0.0/1", "::/0"]);
    assert!(ip.has("192.168.7.0/24"), "named beside it");
    assert!(pm.peer_routes_v4(&[9; 32]).contains(&v4("128.0.0.0/1")));

    // A configured /1 would keep the controller off the addresses in it.
    pm.set_peer_allowed_ips(HashMap::new());
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["0.0.0.0/0"])],
        vec![],
    ));
    wait_for(&|| ip.has("10.55.0.2/32") && left_out(&pm) == ["0.0.0.0/0", "::/0"]);
    assert!(pm.peer_routes_v4(&b).contains(&v4("0.0.0.0/0")));

    // Half of one, and the peer's own address beside it.
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["128.0.0.0/1"])],
        vec![],
    ));
    assert!(pm
        .ctrl_desired_routes()
        .contains(&Route::v4("10.55.0.2".parse().unwrap(), 32)));
    let k = ip.0.lock().unwrap();
    assert!(k
        .changes
        .iter()
        .all(|c| !c.contains("/0 ") && !c.contains("/1 ")));
}

/// A member this node only discovered through the mesh (gossip, not its
/// config) is not "configured locally": the controller's entry for it
/// takes it over, with the routes its certificate grants and the
/// controller's endpoint. A peer from the config file stays untouched.
#[test]
fn the_controller_takes_over_a_peer_only_discovered_through_the_mesh() {
    let ca = SigningKey::from_bytes(&[42; 32]);
    let mut pm = ca_pm(&ca);
    let found = generate_keypair().public;
    let seen: SocketAddr = "198.51.100.30:443".parse().unwrap();
    pm.admit_member(found, vec![seen], 0);
    let i = pm.index_of_pubkey(&found).unwrap();
    assert!(!pm.peers[i].is_static && !pm.peers[i].configured_endpoint);

    let mut p = ctrl_peer(found, Some("10.55.0.6/32"), &["192.168.9.0/24"]);
    p.cert_hex = Some(signed_cert(
        &ca,
        found,
        Some("10.55.0.6/24"),
        &["192.168.9.0/24"],
    ));
    let vetted = pm.apply_netmap_delta(&delta(true, vec![p], vec![]));
    assert_eq!(vetted.upsert_peers.len(), 1, "not dropped as local");
    assert!(pm.is_ctrl_peer(&found));
    assert_eq!(
        pm.peer_routes_v4(&found),
        vec![v4("10.55.0.6/32"), v4("192.168.9.0/24")]
    );
    let i = pm.index_of_pubkey(&found).unwrap();
    assert_eq!(pm.peers[i].endpoint, Some(sa("192.0.2.10:443")));
    assert!(pm.peers[i].configured_endpoint);
    assert!(!pm.dial_candidates.contains_key(&found));

    // A peer added at runtime with an endpoint (`yipctl add-peer`) is the
    // operator's too, though not in the config file.
    let ca2 = SigningKey::from_bytes(&[42; 32]);
    let mut pm2 = ca_pm(&ca2);
    let added = generate_keypair().public;
    pm2.add_peer(PeerConfig {
        public_key: added,
        endpoint: Some(sa("198.51.100.31:443")),
        alias: None,
        kem: None,
        pq_public_key: None,
    })
    .unwrap();
    let mut pa = ctrl_peer(added, Some("10.55.0.8/32"), &[]);
    pa.cert_hex = Some(signed_cert(&ca2, added, Some("10.55.0.8/24"), &[]));
    let vetted = pm2.apply_netmap_delta(&delta(true, vec![pa], vec![]));
    assert!(vetted.upsert_peers.is_empty());
    assert!(!pm2.is_ctrl_peer(&added));

    // A peer from the config file is still the operator's.
    let s = generate_keypair().public;
    let mut pm = static_pm(s);
    let vetted = pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(s, Some("10.55.0.7/32"), &[])],
        vec![],
    ));
    assert!(vetted.upsert_peers.is_empty());
    assert!(!pm.is_ctrl_peer(&s));
}

#[test]
fn shard_0_forwards_what_it_vetted_and_workers_do_not() {
    let dir = crate::ctrl_state::test_dir("pm-poll");
    let cache_path = dir.join("n.netmap");
    let b = generate_keypair().public;
    let mut cache = crate::ctrl_state::NetmapCache::default();
    cache.record(
        "x",
        unsigned(delta(
            true,
            vec![ctrl_peer(b, Some("10.55.0.2/32"), &[])],
            vec![],
        )),
    );
    let file = sealed_file(&cache_path);
    cache.save(&file.path, &file.seal).unwrap();

    for (shards, shard, forwards) in [(2, 0, true), (2, 1, false), (1, 0, false)] {
        let mut pm = plain_pm();
        pm.set_num_shards(shards);
        pm.set_shard_id(shard);
        pm.set_ctrl_sync(Some(offline_client(Some(sealed_file(&cache_path)))));
        assert_eq!(pm.poll_ctrl_sync(), 1);
        assert!(pm.is_ctrl_peer(&b));
        let sent = pm
            .shard_msgs
            .iter()
            .any(|m| matches!(m, crate::sharding::ShardMsg::NetmapDelta(_)));
        assert_eq!(sent, forwards, "shard {shard} of {shards}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_incremental_delta_can_move_a_prefix_only_from_a_peer_it_removes_or_updates() {
    let mut pm = plain_pm();
    pm.set_ctrl_accept_routes(vec![], vec![v6("fd12::/48")]);
    let x = generate_keypair().public;
    let y = generate_keypair().public;
    let mut px = ctrl_peer(x, Some("10.55.0.2/32"), &["10.55.0.64/26"]);
    px.routes_v6 = vec!["fd12::/64".into()];
    pm.apply_netmap_delta(&delta(true, vec![px.clone()], vec![]));
    assert_eq!(
        pm.peer_routes_v4(&x),
        vec![v4("10.55.0.2/32"), v4("10.55.0.64/26")]
    );
    assert!(pm.peer_routes_v6(&x).contains(&v6("fd12::/64")));

    // X re-sent with the same prefixes keeps them (its own are not "held").
    pm.apply_netmap_delta(&delta(false, vec![px.clone()], vec![]));
    assert_eq!(
        pm.peer_routes_v4(&x),
        vec![v4("10.55.0.2/32"), v4("10.55.0.64/26")]
    );
    assert!(pm.peer_routes_v6(&x).contains(&v6("fd12::/64")));

    // Y cannot take them while X holds them ...
    let mut py = ctrl_peer(y, Some("10.55.0.3/32"), &["10.55.0.64/26"]);
    py.routes_v6 = vec!["fd12::/64".into()];
    pm.apply_netmap_delta(&delta(false, vec![py.clone()], vec![]));
    assert_eq!(pm.peer_routes_v4(&y), vec![v4("10.55.0.3/32")]);
    assert!(!pm.peer_routes_v6(&y).contains(&v6("fd12::/64")));

    // ... but can in the delta that removes X.
    pm.apply_netmap_delta(&delta(false, vec![py], vec![hex(&x)]));
    assert_eq!(
        pm.peer_routes_v4(&y),
        vec![v4("10.55.0.3/32"), v4("10.55.0.64/26")]
    );
    assert!(pm.peer_routes_v6(&y).contains(&v6("fd12::/64")));
}

#[test]
fn the_node_itself_and_repeated_entries_are_skipped() {
    let mut pm = plain_pm();
    let me = pm.local_pub;
    let b = generate_keypair().public;
    let first = ctrl_peer(b, Some("10.55.0.2/32"), &["10.55.0.128/26"]);
    let again = ctrl_peer(b, Some("10.55.0.2/32"), &["10.55.0.192/26"]);
    let vetted = pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(me, Some("10.55.0.9/32"), &[]), first, again],
        vec![],
    ));
    assert!(!pm.is_ctrl_peer(&me));
    assert!(pm.index_of_pubkey(&me).is_none(), "never a peer of itself");
    assert_eq!(vetted.upsert_peers.len(), 1);
    assert_eq!(
        pm.peer_routes_v4(&b),
        vec![v4("10.55.0.2/32"), v4("10.55.0.128/26")]
    );
}

#[test]
fn a_peers_stated_ipv6_counts_only_when_it_is_not_its_own_address() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    let own = node_addr(&b);
    let vetted = pm.apply_netmap_delta(&delta(true, vec![ctrl_peer(b, None, &[])], vec![]));
    assert!(
        !vetted.upsert_peers[0]
            .routes_v6
            .contains(&format!("{own}/128")),
        "{:?}",
        vetted.upsert_peers[0].routes_v6
    );
    let mut other = ctrl_peer(b, None, &[]);
    other.ipv6 = "fd99::5/128".into();
    let vetted = pm.apply_netmap_delta(&delta(true, vec![other], vec![]));
    assert_eq!(
        vetted.upsert_peers[0].routes_v6,
        vec!["fd99::5/128".to_string()]
    );
    assert!(pm.peer_routes_v6(&b).contains(&v6("fd99::5/128")));
    let mut wide = ctrl_peer(b, None, &[]);
    wide.ipv6 = format!("{own}/64");
    let vetted = pm.apply_netmap_delta(&delta(true, vec![wide], vec![]));
    assert!(
        vetted.upsert_peers[0].routes_v6.is_empty(),
        "a /64 is refused"
    );
}

fn static_pm(static_pk: [u8; 32]) -> PeerManager {
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[PeerConfig {
            public_key: static_pk,
            endpoint: Some("198.51.100.1:443".parse().unwrap()),
            alias: Some("static".into()),
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_local_ipv4(Some(v4("10.55.0.1/24")));
    pm
}

#[test]
fn removals_name_only_controller_peers_once() {
    let s = generate_keypair().public;
    let mut pm = static_pm(s);
    let b = generate_keypair().public;
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &[])],
        vec![],
    ));
    let vetted = pm.apply_netmap_delta(&delta(false, vec![], vec![hex(&s), hex(&b), hex(&b)]));
    assert_eq!(vetted.remove_peers, vec![hex(&b)]);
    assert!(pm.index_of_pubkey(&s).is_some(), "the static peer stays");
    assert!(!pm.is_ctrl_peer(&b));
}

#[test]
fn a_vetted_delta_never_touches_a_static_peer_and_follows_endpoint_moves() {
    let s = generate_keypair().public;
    let mut pm = static_pm(s);
    let idx = pm.index_of_pubkey(&s).unwrap();
    let before = pm.peers[idx].endpoint;
    // Worker shards apply what shard 0 vetted; even so, a static peer is not
    // a controller peer to repoint.
    let mut hijack = ctrl_peer(s, None, &[]);
    hijack.endpoint = Some("203.0.113.66:443".into());
    pm.apply_vetted_netmap_delta(&delta(false, vec![hijack], vec![]));
    assert_eq!(pm.peers[pm.index_of_pubkey(&s).unwrap()].endpoint, before);

    let b = generate_keypair().public;
    let mut pb = ctrl_peer(b, None, &[]);
    pm.apply_vetted_netmap_delta(&delta(false, vec![pb.clone()], vec![]));
    let ib = pm.index_of_pubkey(&b).unwrap();
    assert_eq!(
        pm.peers[ib].endpoint,
        Some("192.0.2.10:443".parse().unwrap())
    );
    pb.endpoint = Some("192.0.2.11:443".into());
    pm.apply_vetted_netmap_delta(&delta(false, vec![pb], vec![]));
    let ib = pm.index_of_pubkey(&b).unwrap();
    assert_eq!(
        pm.peers[ib].endpoint,
        Some("192.0.2.11:443".parse().unwrap())
    );
}

// ── #371: restarting from the sealed map while yip-ctrl is down ────────

/// What `node` sends for `out`: a TUN write (if any) and its datagrams.
fn split_out(out: DispatchOut<'_>) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
    let dgs = |d: &[yip_io::poll::EgressDatagram]| d.iter().map(|d| d.bytes.clone()).collect();
    match out {
        DispatchOut::Tun(t) => (Some(t.to_vec()), Vec::new()),
        DispatchOut::Udp(d) => (None, dgs(d)),
        DispatchOut::Both(t, d) => (Some(t.to_vec()), dgs(d)),
        DispatchOut::TunBatch(ts) => (ts.first().cloned(), Vec::new()),
        DispatchOut::TunBatchThenUdp(ts, d) => (ts.first().cloned(), dgs(d)),
        _ => (None, Vec::new()),
    }
}

/// A node as the controller lists it: endpoint, lease, PQ key.
fn listed(kp: &yip_crypto::Keypair, ep: SocketAddr, lease: &str) -> CtrlPeer {
    let (ek, _) = yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let mut p = ctrl_peer(kp.public, Some(lease), &[]);
    p.endpoint = Some(ep.to_string());
    p.pq_public_key = Some(hex(ek.as_bytes()));
    p
}

/// A node restarted with no static peers, its sync client unable to reach
/// the controller, and `file` as its saved map.
/// The controller key the restarted nodes pinned (#464).
fn ctrl_key() -> SigningKey {
    crate::ctrl_verify::testkit::key(0x4e)
}

fn restarted(
    kp: &yip_crypto::Keypair,
    lease: &str,
    file: crate::ctrl_state::NetmapFile,
) -> PeerManager {
    let mut pm = PeerManager::new(
        kp.private,
        kp.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_local_ipv4(Some(v4(lease)));
    pm.set_ctrl_sync(Some(offline_client_pinned(
        Some(file),
        Some(ctrl_key().verifying_key().to_bytes()),
    )));
    pm
}

#[test]
fn two_nodes_restart_from_their_sealed_maps_and_reconnect_while_the_controller_is_down() {
    use crate::ctrl_state::{NetmapCache, NetmapFile, NetmapSeal};
    let dir = crate::ctrl_state::test_dir("sealed-restart");
    let (kp_a, kp_b) = (generate_keypair(), generate_keypair());
    let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    for kp in [&kp_a, &kp_b] {
        peer_test_key_registry()
            .lock()
            .unwrap()
            .insert(kp.public, (kp.private, [0xAB; 32]));
    }
    let file = |kp: &yip_crypto::Keypair, node: &str| NetmapFile {
        path: dir.join(format!("{node}.netmap")),
        seal: NetmapSeal::new(&kp.private, "mesh", node),
    };

    // Before the restart each node saved the map the controller sent it,
    // signed by the controller's key (#464).
    let snapshot = |other: CtrlPeer, by: &SigningKey| {
        crate::ctrl_verify::testkit::signed(
            by,
            ("m", "n", "s"),
            0,
            0,
            NetmapDelta {
                rev: 12,
                ..delta(true, vec![other], vec![])
            },
        )
    };
    for (kp, node, other) in [
        (&kp_a, "a", listed(&kp_b, ep_b, "10.55.0.2/32")),
        (&kp_b, "b", listed(&kp_a, ep_a, "10.55.0.1/32")),
    ] {
        let mut m = NetmapCache::default();
        m.record("s", snapshot(other, &ctrl_key()));
        let f = file(kp, node);
        m.save(&f.path, &f.seal).unwrap();
    }

    // A map A sealed itself, but signed by another key, is not used.
    let forged = NetmapFile {
        path: dir.join("forged.netmap"),
        seal: NetmapSeal::new(&kp_a.private, "mesh", "a"),
    };
    let mut m = NetmapCache::default();
    let other_key = crate::ctrl_verify::testkit::key(0x4f);
    m.record(
        "s",
        snapshot(listed(&kp_b, ep_b, "10.55.0.2/32"), &other_key),
    );
    m.save(&forged.path, &forged.seal).unwrap();
    let mut fooled = restarted(&kp_a, "10.55.0.1/24", forged);
    assert_eq!(fooled.poll_ctrl_sync(), 0);
    assert!(!fooled.is_ctrl_peer(&kp_b.public));

    // A map sealed by another node is not used: no peer, no tunnel.
    let stolen = NetmapFile {
        path: dir.join("b.netmap"),
        seal: NetmapSeal::new(&kp_a.private, "mesh", "a"),
    };
    let mut thief = restarted(&kp_a, "10.55.0.1/24", stolen);
    assert_eq!(thief.poll_ctrl_sync(), 0);
    assert!(!thief.is_ctrl_peer(&kp_a.public) && !thief.is_ctrl_peer(&kp_b.public));

    // Nor is A's own map with one byte flipped.
    let tampered = dir.join("a-tampered.netmap");
    let mut bytes = std::fs::read(dir.join("a.netmap")).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    std::fs::write(&tampered, &bytes).unwrap();
    let a_seal = NetmapSeal::new(&kp_a.private, "mesh", "a");
    let trust = crate::ctrl_verify::NetmapTrust {
        mesh_id: "m".into(),
        node_id: "n".into(),
        pin: Some(ctrl_key().verifying_key()),
        require_signed: false,
    };
    assert_eq!(
        NetmapCache::read(&tampered, &a_seal, &trust),
        Err(crate::ctrl_state::NetmapReject::AuthFailed)
    );
    let mut edited = restarted(
        &kp_a,
        "10.55.0.1/24",
        NetmapFile {
            path: tampered,
            seal: a_seal,
        },
    );
    assert_eq!(edited.poll_ctrl_sync(), 0);
    assert!(!edited.is_ctrl_peer(&kp_b.public));

    // Both restart; yip-ctrl is unreachable (127.0.0.1:1).
    let mut a = restarted(&kp_a, "10.55.0.1/24", file(&kp_a, "a"));
    let mut b = restarted(&kp_b, "10.55.0.2/24", file(&kp_b, "b"));
    assert_eq!(a.poll_ctrl_sync(), 1, "a's saved map");
    assert_eq!(b.poll_ctrl_sync(), 1, "b's saved map");
    assert!(a.is_ctrl_peer(&kp_b.public) && b.is_ctrl_peer(&kp_a.public));

    // Deterministic time: A has a packet for B at t=0; datagrams cross the
    // wire every 10 ms. The tunnel is back once B hands that packet to its
    // TUN, and that must happen within 5 s (the loop runs to 10 s so a
    // slower reconnect is measured, not cut off).
    let pkt = ipv6_pkt_to(node_addr(&kp_b.public));
    let mut to_b: Vec<Vec<u8>> = a.on_tun(&pkt, 0).iter().map(|d| d.bytes.clone()).collect();
    let mut to_a: Vec<Vec<u8>> = Vec::new();
    let mut delivered_at = None;
    let mut t = 0u64;
    while t <= 10_000 && delivered_at.is_none() {
        for dg in std::mem::take(&mut to_b) {
            let (tun, out) = split_out(b.on_udp(ep_a, &dg, t));
            to_a.extend(out);
            if tun.as_deref() == Some(&pkt[..]) {
                delivered_at = Some(t);
            }
        }
        for dg in std::mem::take(&mut to_a) {
            let (_, out) = split_out(a.on_udp(ep_b, &dg, t));
            to_b.extend(out);
        }
        if established_tag(&a, 0).is_some() && delivered_at.is_none() {
            to_b.extend(a.on_tun(&pkt, t).iter().map(|d| d.bytes.clone()));
        }
        t += 10;
        to_b.extend(
            a.tick(t)
                .map(|o| o.iter().map(|d| d.bytes.clone()).collect::<Vec<_>>())
                .unwrap_or_default(),
        );
        to_a.extend(
            b.tick(t)
                .map(|o| o.iter().map(|d| d.bytes.clone()).collect::<Vec<_>>())
                .unwrap_or_default(),
        );
    }
    let at = delivered_at.expect("the tunnel is back within 10 s");
    assert!(at <= 5_000, "the tunnel took {at} ms, over 5 s");
    assert!(established_tag(&a, 0).is_some());
    assert_eq!(established_tag(&a, 0), established_tag(&b, 0));
    for pm in [&a, &b] {
        let c = pm.ctrl_sync.as_ref().unwrap();
        assert_eq!(c.last_rev(), 12, "everything came from the saved map");
    }
    let _ = std::fs::remove_dir_all(dir);
}

// ── #386: the controller's relay list ──────────────────────────────────

fn ep(id: &str, uri: &str) -> yip_proto::ctrl::RelayEndpoint {
    yip_proto::ctrl::RelayEndpoint {
        id: id.into(),
        uri: uri.into(),
    }
}

fn relays_delta(list: Vec<yip_proto::ctrl::RelayEndpoint>) -> NetmapDelta {
    let mut d = delta(false, vec![], vec![]);
    d.relays = Some(list);
    d
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The relays `out` registered with.
fn registered_at(out: &[EgressDatagram]) -> Vec<SocketAddr> {
    let mut at: Vec<SocketAddr> = out
        .iter()
        .filter(|d| {
            matches!(
                yip_rendezvous::decode(&d.bytes),
                Some(
                    yip_rendezvous::Message::Register { .. }
                        | yip_rendezvous::Message::RegisterSigned { .. }
                        | yip_rendezvous::Message::RegChallengeReq
                        | yip_rendezvous::Message::RegisterSignedV2 { .. }
                )
            )
        })
        .map(|d| d.dst)
        .collect();
    at.dedup();
    at
}

fn tick_out(pm: &mut PeerManager, now_ms: u64) -> Vec<EgressDatagram> {
    pm.tick(now_ms).map(<[_]>::to_vec).unwrap_or_default()
}

#[test]
fn controller_relay_list_replaces_config() {
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_ca_keys_configured(true);
    let _ = tick_out(&mut pm, 100);
    let vetted = pm.apply_netmap_delta(&relays_delta(vec![
        ep("r-b", "198.51.100.20:7000"),
        ep("r-a", &mock_server().to_string()),
    ]));
    assert_eq!(
        vetted.relays.as_ref().map(Vec::len),
        Some(2),
        "workers get the list too"
    );
    assert_eq!(
        pm.relays.addrs(),
        vec![sa("198.51.100.20:7000"), mock_server()]
    );
    // The new relay registers at once; the configured one, kept (same
    // address), keeps its refresh timer, under the controller's id.
    let out = tick_out(&mut pm, 200);
    assert_eq!(registered_at(&out), vec![sa("198.51.100.20:7000")]);
    let ids: Vec<String> = pm.relay_status().into_iter().map(|s| s.id).collect();
    assert_eq!(
        ids,
        vec!["r-b", "r-a"],
        "status names the controller's relays"
    );

    // A later list without the configured relay drops it.
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert_eq!(pm.relays.addrs(), vec![sa("198.51.100.20:7000")]);
    let out = tick_out(&mut pm, 60_000);
    assert!(!registered_at(&out).contains(&mock_server()));
}

#[test]
fn workers_follow_the_controllers_relays() {
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_ca_keys_configured(true);
    pm.set_num_shards(2);
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    let msgs: Vec<_> = pm.drain_shard_msgs().collect();
    let addrs = msgs.iter().find_map(|m| match m {
        crate::sharding::ShardMsg::RelayAddrs(a) => Some(a.clone()),
        _ => None,
    });
    assert_eq!(addrs, Some(vec![sa("198.51.100.20:7000")]));

    // A worker takes the new addresses: their datagrams go to shard 0.
    let mut worker = test_peer_manager();
    worker.set_num_shards(2);
    worker.set_shard_id(1);
    worker.set_rdv_server_addrs(vec![mock_server()]);
    for m in &msgs {
        if let crate::sharding::ShardMsg::RelayAddrs(a) = m {
            worker.set_rdv_server_addrs(a.clone());
        }
    }
    assert!(worker.is_shard0_control_datagram(sa("198.51.100.20:7000"), b"x"));

    // The same list again changes nothing and tells the workers nothing.
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert!(!pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::RelayAddrs(_))));
}

#[test]
fn cached_list_is_used_after_restart() {
    let dir = crate::ctrl_state::test_dir("pm-relays");
    let cache_path = dir.join("n.netmap");
    let mut cache = crate::ctrl_state::NetmapCache::default();
    let mut snapshot = relays_delta(vec![ep("r-b", "198.51.100.20:7000")]);
    snapshot.full_snapshot = true;
    cache.record("x", unsigned(snapshot));
    let file = sealed_file(&cache_path);
    cache.save(&file.path, &file.seal).unwrap();

    // A restart with the controller unreachable: the cached list (no peers
    // in it) replaces `rendezvous=` before the first registration.
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_ca_keys_configured(true);
    pm.set_ctrl_sync(Some(offline_client(Some(sealed_file(&cache_path)))));
    let out = tick_out(&mut pm, 100);
    assert_eq!(registered_at(&out), vec![sa("198.51.100.20:7000")]);
    assert_eq!(pm.relays.addrs(), vec![sa("198.51.100.20:7000")]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn invalid_lists_are_ignored() {
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_ca_keys_configured(true);
    pm.set_listen_port(51820);
    for bad in [
        vec![],
        vec![
            ep("a", "198.51.100.1:7000"),
            ep("b", "198.51.100.2:7000"),
            ep("c", "198.51.100.3:7000"),
        ],
        vec![ep("a", "tls://relay.example:443")],
        vec![ep("a", "198.51.100.1:7000"), ep("b", "reality://x:443")],
        // The sync thread resolves names; one left here did not resolve.
        vec![ep("a", "relay.invalid:7000")],
        vec![ep("a", "not an address")],
        vec![ep("a", "198.51.100.1:7000"), ep("b", "198.51.100.1:7000")],
        vec![ep("a", "0.0.0.0:7000")],
        vec![ep("a", "[::]:7000")],
        vec![ep("a", "198.51.100.1:0")],
        vec![ep("a", "224.0.0.1:7000")],
        vec![ep("a", "[ff02::1]:7000")],
        vec![ep("a", "255.255.255.255:7000")],
        // This node itself.
        vec![ep("a", "127.0.0.1:51820")],
    ] {
        pm.apply_netmap_delta(&relays_delta(bad.clone()));
        assert_eq!(pm.relays.addrs(), vec![mock_server()], "{bad:?}");
        // Warned once per distinct list.
        assert_eq!(pm.relay_list_refused.as_ref(), Some(&bad));
    }
}

#[test]
fn relay_only_node_ignores_controller_list() {
    let local = generate_keypair();
    let sent = SentLog::default();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        Some(Box::new(MockRdv {
            server: mock_server(),
            sent,
        })),
        None,
        true,
    );
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert_eq!(pm.relays.addrs(), vec![mock_server()]);
    assert!(pm.relay_list_relay_only_logged);
    assert!(!pm.relay_list_no_ca_logged);
}

#[test]
fn control_node_without_rendezvous_starts_punching_when_relays_arrive() {
    let mut pm = plain_pm();
    assert!(pm.relays.is_empty());
    let b = generate_keypair().public;
    let c = generate_keypair().public;
    let mut pb = ctrl_peer(b, Some("10.55.0.2/32"), &[]);
    pb.endpoint = None;
    let pc = ctrl_peer(c, Some("10.55.0.3/32"), &[]);
    pm.apply_netmap_delta(&delta(true, vec![pb, pc], vec![]));
    pm.set_ca_keys_configured(true);
    let ib = pm.index_of_pubkey(&b).unwrap();
    let ic = pm.index_of_pubkey(&c).unwrap();
    assert_eq!(pm.peers[ib].path.stage(), crate::path::PathStage::Failed);

    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert_eq!(pm.relays.addrs(), vec![sa("198.51.100.20:7000")]);
    assert_eq!(pm.peers[ib].path.stage(), crate::path::PathStage::Punching);
    assert_eq!(pm.peers[ic].path.stage(), crate::path::PathStage::Direct);
    assert_eq!(pm.peers[ic].path.candidate(), Some(sa("192.0.2.10:443")));

    // Traffic for the endpoint-less peer now looks it up at the relay.
    pm.relays.registered(0, 1_000);
    let dgs = pm.on_tun(&ipv6_pkt_to(node_addr(&b)), 1_000).to_vec();
    assert!(rdv_msgs_to(&dgs, sa("198.51.100.20:7000"))
        .iter()
        .any(|m| matches!(m, yip_rendezvous::Message::Lookup { .. })));
}

#[test]
fn status_says_whether_the_controller_map_is_verified() {
    let status =
        |pm: &mut PeerManager| match pm.handle_control_cmd(crate::control::ControlCmd::Status) {
            crate::control::ControlResponse::Status { netmap_key, .. } => netmap_key,
            other => panic!("expected Status, got {other:?}"),
        };
    let mut pm = plain_pm();
    assert_eq!(status(&mut pm), None, "no controller");
    let pin = ctrl_key().verifying_key().to_bytes();
    pm.set_ctrl_sync(Some(offline_client_pinned(None, Some(pin))));
    assert_eq!(status(&mut pm), Some(crate::config::hex_encode(&pin)));
    pm.set_ctrl_sync(Some(offline_client(None)));
    assert_eq!(status(&mut pm).as_deref(), Some("unverified"));
    // Unpinned under control_require_signed_map: the map is refused.
    pm.set_ctrl_sync(Some(offline_client_with(None, None, true)));
    assert_eq!(status(&mut pm).as_deref(), Some("refused"));
    // Pinned, the switch changes nothing.
    pm.set_ctrl_sync(Some(offline_client_with(None, Some(pin), true)));
    assert_eq!(status(&mut pm), Some(crate::config::hex_encode(&pin)));
}

#[test]
fn status_lists_each_relay() {
    let local = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[]);
    let out = tick_out(&mut pm, 1_000);
    answer_self_lookups(&mut pm, &out, &[mock_server()], 1_000);
    let _ = tick_out(&mut pm, 1_500);
    let resp = pm.handle_control_cmd(crate::control::ControlCmd::Status);
    let crate::control::ControlResponse::Status { relays, .. } = &resp else {
        panic!("expected Status, got {resp:?}");
    };
    assert_eq!(relays.len(), 2);
    assert_eq!(relays[0].addr, mock_server());
    assert!(relays[0].up);
    assert_eq!(relays[0].last_answer_ms_ago, Some(500));
    assert_eq!(relays[1].id, "secondary");
    assert_eq!(relays[1].last_answer_ms_ago, None);
    let json = serde_json::to_value(&resp).unwrap();
    let r0 = &json["relays"][0];
    assert_eq!(r0["addr"], mock_server().to_string());
    assert_eq!(r0["up"], true);
    assert_eq!(r0["last_answer_ms_ago"], 500);
    assert!(r0["id"].is_string());
    let text = crate::control::format_cli_status(&resp).unwrap();
    assert!(
        text.contains(&format!(
            "Relays:     {} (up), secondary (up)",
            relays[0].id
        )),
        "{text}"
    );
}

#[test]
fn a_node_without_ca_keys_ignores_controller_lists() {
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_ca_keys_configured(false);
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert_eq!(pm.relays.addrs(), vec![mock_server()]);
    assert!(pm.relay_list_no_ca_logged);
    assert!(!pm.relay_list_relay_only_logged);
    // With CA keys the same list is taken.
    pm.set_ca_keys_configured(true);
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert_eq!(pm.relays.addrs(), vec![sa("198.51.100.20:7000")]);
}

#[test]
fn a_ca_mesh_node_without_membership_takes_controller_lists() {
    // A `--control` node in a CA mesh has CA keys but no roots, hence no
    // membership; the controller's relays still apply.
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_has_membership(false);
    pm.set_ca_keys_configured(true);
    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    assert_eq!(pm.relays.addrs(), vec![sa("198.51.100.20:7000")]);
}

#[test]
fn a_worker_that_missed_the_relay_addresses_converges_within_one_refresh() {
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    pm.set_ca_keys_configured(true);
    pm.set_num_shards(2);
    let mut worker = test_peer_manager();
    worker.set_num_shards(2);
    worker.set_shard_id(1);
    worker.set_rdv_server_addrs(vec![mock_server()]);

    pm.apply_netmap_delta(&relays_delta(vec![ep("r-b", "198.51.100.20:7000")]));
    let _ = tick_out(&mut pm, 100);
    // The worker's queue was full: everything so far is lost.
    pm.drain_shard_msgs().for_each(drop);
    assert!(!worker.is_shard0_control_datagram(sa("198.51.100.20:7000"), b"x"));

    // The next registration refresh (16-24 s) sends the list again.
    let _ = tick_out(&mut pm, 100 + 24_001);
    for m in pm.drain_shard_msgs() {
        if let crate::sharding::ShardMsg::RelayAddrs(a) = m {
            worker.set_rdv_server_addrs(a);
        }
    }
    assert!(worker.is_shard0_control_datagram(sa("198.51.100.20:7000"), b"x"));
}

#[test]
fn a_configured_host_relay_keeps_its_state_when_the_controller_names_its_address() {
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer_cfg(1, "192.0.2.1:51820")]);
    pm.set_ca_keys_configured(true);
    pm.set_primary_relay_id("relay.example:51821".into());
    let out = tick_out(&mut pm, 1_000);
    answer_self_lookups(&mut pm, &out, &[mock_server()], 1_000);
    pm.peers[0].relay_track.found = 1;

    pm.apply_netmap_delta(&relays_delta(vec![ep("r-a", &mock_server().to_string())]));
    let _ = tick_out(&mut pm, 1_500);
    let st = pm.relay_status();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].id, "r-a", "named by the controller now");
    assert_eq!(st[0].last_answer_ms_ago, Some(500));
    assert_eq!(pm.peers[0].relay_track.found, 1);
    // Not re-registered: its refresh timer was kept.
    assert!(!registered_at(&tick_out(&mut pm, 2_000)).contains(&mock_server()));
}

/// A delta listing more peers than a worker drains in one loop pass (512)
/// reaches the worker as one message, with every peer's checked routes in
/// it: after one pass the worker routes all of them, and its route table
/// was rebuilt once for the delta, not once per peer.
#[test]
fn a_large_delta_reaches_a_worker_whole_and_rebuilds_once() {
    use crate::sharding::ShardMsg;
    let mut shard0 = plain_pm();
    shard0.set_local_ipv4(Some(v4("10.55.0.1/16")));
    shard0.set_num_shards(2);
    let mut worker = plain_pm();
    worker.set_local_ipv4(Some(v4("10.55.0.1/16")));
    worker.set_shard_id(1);
    worker.set_num_shards(2);
    let peers: Vec<([u8; 32], Ipv4Addr)> = (0..600u32)
        .map(|i| {
            let ip = Ipv4Addr::new(10, 55, 1 + (i / 250) as u8, 1 + (i % 250) as u8);
            (generate_keypair().public, ip)
        })
        .collect();
    let listing = peers
        .iter()
        .map(|(pk, ip)| ctrl_peer(*pk, Some(&format!("{ip}/16")), &[]))
        .collect();
    shard0.apply_netmap_delta(&delta(true, listing, vec![]));
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 8192>();
    crate::sharding::share_with_shards(&mut shard0, &[None, Some(tx)]);
    let before = worker.route_rebuilds;
    let mut batch = Vec::new();
    let n = rx.drain_batch(&mut batch, 512);
    assert_eq!(n, 1, "one message for the whole delta");
    for msg in &batch {
        crate::sharding::apply_peer_msg(&mut worker, msg, 0);
    }
    for (pk, ip) in &peers {
        assert_eq!(worker.route_table_v4.lookup(*ip), Some(*pk));
    }
    assert_eq!(worker.route_rebuilds - before, 1);
}

/// Deltas are forwarded only to worker shards that exist.
#[test]
fn delta_forwarding_follows_the_shard_count() {
    let mut pm = plain_pm();
    let b = generate_keypair().public;
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/24"), &[])],
        vec![],
    ));
    assert!(pm.is_ctrl_peer(&b));
    assert_eq!(pm.drain_shard_msgs().count(), 0);
}

/// A peer gets its own `/128` for any one of four reasons (static, the
/// controller's, the operator's, or no `fd00::/8` route), and not without one.
#[test]
fn each_reason_alone_gives_a_peer_its_own_128() {
    let pk = [1u8; 32];
    let mesh_v6 = Route::v6(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
        crate::addr::MESH_PREFIX_LEN,
    );
    // (is_static, controller's, operator's, mesh prefix route)
    let cases = [
        ((true, false, false, true), true),
        ((false, true, false, true), true),
        ((false, false, true, true), true),
        ((false, false, false, false), true),
        ((false, false, false, true), false),
    ];
    for ((is_static, ctrl, operator, prefix), wanted) in cases {
        let mut pm = test_peer_manager();
        let i = pm.index_of_pubkey(&pk).unwrap();
        pm.peers[i].is_static = is_static;
        if ctrl {
            pm.ctrl_peers.insert(pk);
        }
        if operator {
            pm.operator_peers.insert(pk);
        }
        pm.mesh_prefix_route = prefix;
        pm.sync_kernel_routes();
        let own = Route::v6(pm.peers[i].addr, 128);
        let mut want = std::collections::BTreeSet::new();
        if prefix {
            want.insert(mesh_v6);
        }
        if wanted {
            want.insert(own);
        }
        assert_eq!(
            *pm.ctrl_desired_routes(),
            want,
            "static {is_static}, controller {ctrl}, operator {operator}, prefix {prefix}"
        );
    }
}

#[test]
fn vet_netmap_delta_filters_invalid_looping_and_oversized_split_dns_rules() {
    use yip_dns::split::{MAX_SPLIT_DNS_RULES, MAX_SPLIT_DNS_UPSTREAMS};
    use yip_proto::ctrl::{CtrlDnsConfig, CtrlSplitDnsRule};

    let pm = plain_pm();
    let self_v6 = node_addr(&pm.local_pub);

    let mut rules = vec![
        // Valid rule with mixed-case domain, trailing dot, and mix of good + bad upstreams.
        CtrlSplitDnsRule {
            domain: "Corp.Example.".into(),
            upstreams: vec![
                self_v6.to_string(),
                format!("[{self_v6}]:5353"),
                "127.0.0.53".into(),
                "127.0.0.54:53".into(),
                "0.0.0.0".into(),
                "::".into(),
                "::ffff:0.0.0.0".into(),
                "224.0.0.251".into(),
                "ff02::fb".into(),
                "10.0.0.1:0".into(),
                "10.0.0.1".into(),
                "10.0.0.2:5353".into(),
                "10.0.0.2:5353".into(), // duplicate
                "10.0.0.3".into(),
                "10.0.0.4".into(),
                "10.0.0.5".into(), // exceeds MAX_SPLIT_DNS_UPSTREAMS (4)
            ],
        },
        // Duplicate domain (case-insensitive) -> skipped.
        CtrlSplitDnsRule {
            domain: "corp.example".into(),
            upstreams: vec!["10.9.9.9".into()],
        },
        // Invalid domains -> skipped.
        CtrlSplitDnsRule {
            domain: "singlelabel".into(),
            upstreams: vec!["10.0.0.1".into()],
        },
        CtrlSplitDnsRule {
            domain: "bad..example".into(),
            upstreams: vec!["10.0.0.1".into()],
        },
        // All-looping upstreams -> rule dropped.
        CtrlSplitDnsRule {
            domain: "loop.example".into(),
            upstreams: vec![
                self_v6.to_string(),
                "127.0.0.53".into(),
                "127.0.0.54".into(),
            ],
        },
    ];
    // Add 70 more valid rules to verify MAX_SPLIT_DNS_RULES (64) cap.
    for i in 0..70 {
        rules.push(CtrlSplitDnsRule {
            domain: format!("r{i}.example"),
            upstreams: vec!["10.1.0.53".into()],
        });
    }

    let mut d = delta(true, vec![], vec![]);
    d.dns = Some(CtrlDnsConfig {
        mesh_name: Some("Acme".into()),
        split_dns: rules,
    });

    let vetted = pm.vet_netmap_delta(&d);
    let dns = vetted.dns.as_ref().expect("vetted dns present");
    assert_eq!(dns.mesh_name.as_deref(), Some("acme"));
    assert_eq!(dns.split_dns.len(), MAX_SPLIT_DNS_RULES);
    assert_eq!(dns.split_dns[0].domain, "corp.example");
    assert_eq!(dns.split_dns[0].upstreams.len(), MAX_SPLIT_DNS_UPSTREAMS);
    assert_eq!(
        dns.split_dns[0].upstreams,
        vec![
            "10.0.0.1:53".to_string(),
            "10.0.0.2:5353".to_string(),
            "10.0.0.3:53".to_string(),
            "10.0.0.4:53".to_string(),
        ]
    );
    assert!(!dns.split_dns.iter().any(|r| r.domain == "loop.example"));

    // Invalid mesh_name is dropped to None.
    let mut bad_name = delta(true, vec![], vec![]);
    bad_name.dns = Some(CtrlDnsConfig {
        mesh_name: Some("localhost".into()),
        split_dns: vec![],
    });
    let vetted_bad = pm.vet_netmap_delta(&bad_name);
    assert_eq!(vetted_bad.dns.as_ref().unwrap().mesh_name, None);
}

#[test]
fn apply_vetted_netmap_delta_stores_ctrl_split_dns_and_respects_local_network_name() {
    use yip_dns::split::RuleOrigin;
    use yip_proto::ctrl::{CtrlDnsConfig, CtrlSplitDnsRule};

    let mut pm = plain_pm();
    assert_eq!(pm.network_name(), crate::config::DEFAULT_NETWORK_NAME);
    assert!(pm.ctrl_split_dns().is_empty());

    let mut d = delta(true, vec![], vec![]);
    d.dns = Some(CtrlDnsConfig {
        mesh_name: Some("acme".into()),
        split_dns: vec![CtrlSplitDnsRule {
            domain: "corp.example".into(),
            upstreams: vec!["10.0.0.53:53".into()],
        }],
    });
    let vetted = pm.vet_netmap_delta(&d);
    pm.apply_vetted_netmap_delta(&vetted);

    assert_eq!(pm.ctrl_mesh_name(), Some("acme"));
    assert_eq!(pm.network_name(), "acme");
    assert_eq!(pm.ctrl_split_dns().len(), 1);
    assert_eq!(pm.ctrl_split_dns()[0].domain, "corp.example");
    assert_eq!(pm.ctrl_split_dns()[0].origin, RuleOrigin::Controller);
    assert_eq!(
        pm.ctrl_split_dns()[0].upstreams,
        vec!["10.0.0.53:53".parse::<SocketAddr>().unwrap()]
    );

    // Local `network_name` override takes precedence over controller `mesh_name`.
    pm.set_naming_config(None, Some("localnet".into()), "internal".into());
    assert_eq!(pm.network_name(), "localnet");
    assert_eq!(pm.ctrl_mesh_name(), Some("acme"));

    // Keepalive delta leaves stored controller split-DNS intact.
    let mut ka = delta(false, vec![], vec![]);
    ka.keepalive = true;
    ka.dns = Some(CtrlDnsConfig {
        mesh_name: None,
        split_dns: vec![],
    });
    let vetted_ka = pm.vet_netmap_delta(&ka);
    assert_eq!(vetted_ka.dns, None);
    pm.apply_vetted_netmap_delta(&vetted_ka);
    assert_eq!(pm.ctrl_split_dns().len(), 1);
}

#[test]
fn the_controller_chooses_nameservers_only_for_accepted_domains() {
    use yip_proto::ctrl::{CtrlDnsConfig, CtrlSplitDnsRule};

    let mut pm = plain_pm();
    let mut d = delta(true, vec![], vec![]);
    let rule = |domain: &str| CtrlSplitDnsRule {
        domain: domain.into(),
        upstreams: vec!["10.0.0.53:53".into()],
    };
    d.dns = Some(CtrlDnsConfig {
        mesh_name: None,
        split_dns: vec![
            rule("bank.example"),
            rule("corp.example"),
            rule("db.corp.example"),
            rule("notcorp.example"),
        ],
    });
    let vetted = pm.vet_netmap_delta(&d);
    pm.apply_vetted_netmap_delta(&vetted);
    let accepted = |pm: &mut PeerManager| -> Vec<String> {
        let rules = pm.accepted_ctrl_split_dns();
        rules.into_iter().map(|r| r.domain).collect()
    };
    assert!(accepted(&mut pm).is_empty(), "none by default");
    assert_eq!(pm.refused_split_dns.len(), 4);
    pm.set_ctrl_accept_split_dns(vec!["corp.example".into()]);
    assert_eq!(accepted(&mut pm), ["corp.example", "db.corp.example"]);
    assert_eq!(pm.refused_split_dns, ["bank.example", "notcorp.example"]);
}
