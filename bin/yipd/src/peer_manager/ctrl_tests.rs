//! What a node takes from `yip-ctrl` (#370): vetting, static peers, routes.

use super::testutil::*;
use super::*;
use crate::ctrl_routes::Route;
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
        full_snapshot: full,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: upsert,
        remove_peers: remove,
        keepalive: false,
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

    // With control_allow_exit the default route is kept, as two /1 halves
    // (never replacing the host's default), with the peer's endpoint pinned
    // outside them.
    pm.set_ctrl_allow_exit(true);
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["0.0.0.0/0"])],
        vec![],
    ));
    let k = pm.ctrl_desired_routes();
    assert!(!k.contains(&Route::v4(Ipv4Addr::UNSPECIFIED, 0)));
    assert!(k.contains(&Route::v4(Ipv4Addr::UNSPECIFIED, 1)));
    assert!(k.contains(&Route::v4("128.0.0.0".parse().unwrap(), 1)));
    assert!(
        k.contains(&Route::Bypass("192.0.2.10".parse().unwrap())),
        "{k:?}"
    );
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
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &[])],
        vec![],
    ));
    assert!(!pm.ctrl_desired_routes().is_empty());
    pm.apply_netmap_delta(&delta(false, vec![], vec![hex(&b)]));
    assert!(pm.ctrl_desired_routes().is_empty());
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
    crate::ctrl_client::CtrlSyncClient::start(
        "http://127.0.0.1:1",
        &crate::ctrl_client::CtrlOptions::default(),
        "m".into(),
        "n".into(),
        SigningKey::from_bytes(&[7; 32]),
        crate::ctrl_client::Advertise::default(),
        cache,
    )
    .unwrap()
}

#[test]
fn the_route_thread_starts_only_on_shard_0_with_a_device_and_a_client() {
    let mut pm = plain_pm();
    pm.set_ctrl_sync(Some(offline_client(None)));
    assert!(pm.ctrl_route_sync.is_none(), "no device named");

    let mut pm = plain_pm();
    pm.set_ctrl_route_device(Some(String::new()));
    pm.set_ctrl_sync(Some(offline_client(None)));
    assert!(pm.ctrl_route_sync.is_none(), "an empty device is none");

    let mut pm = plain_pm();
    pm.set_ctrl_route_device(Some("yipd-test-nodev".into()));
    pm.set_ctrl_sync(None);
    assert!(pm.ctrl_route_sync.is_none(), "no client");
    pm.set_ctrl_sync(Some(offline_client(None)));
    assert!(pm.ctrl_route_sync.is_some());

    let mut worker = plain_pm();
    worker.set_shard_id(1);
    worker.set_ctrl_route_device(Some("yipd-test-nodev".into()));
    worker.set_ctrl_sync(Some(offline_client(None)));
    assert!(
        worker.ctrl_route_sync.is_none(),
        "workers leave routes to shard 0"
    );
}

#[test]
fn shard_0_forwards_what_it_vetted_and_workers_do_not() {
    let dir = crate::ctrl_state::test_dir("pm-poll");
    let cache_path = dir.join("n.netmap");
    let b = generate_keypair().public;
    let mut cache = crate::ctrl_state::NetmapCache::default();
    cache.merge(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &[])],
        vec![],
    ));
    let file = sealed_file(&cache_path);
    cache.save(&file.path, &file.seal).unwrap();

    for (shard, forwards) in [(0, true), (1, false)] {
        let mut pm = plain_pm();
        pm.set_shard_id(shard);
        pm.set_ctrl_sync(Some(offline_client(Some(sealed_file(&cache_path)))));
        assert_eq!(pm.poll_ctrl_sync(), 1);
        assert!(pm.is_ctrl_peer(&b));
        let sent = pm
            .shard_msgs
            .iter()
            .any(|m| matches!(m, crate::sharding::ShardMsg::NetmapDelta(_)));
        assert_eq!(sent, forwards, "shard {shard}");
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

#[test]
fn an_exit_route_pins_the_controller_once_it_is_resolved() {
    let mut pm = plain_pm();
    pm.set_ctrl_allow_exit(true);
    let b = generate_keypair().public;
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["0.0.0.0/0"])],
        vec![],
    ));
    let ctrl: std::net::IpAddr = "192.0.2.99".parse().unwrap();
    assert!(!pm.ctrl_desired_routes().contains(&Route::Bypass(ctrl)));
    let opts = crate::ctrl_client::CtrlOptions {
        insecure: true,
        ..Default::default()
    };
    let client = crate::ctrl_client::CtrlSyncClient::start(
        "http://192.0.2.99:9",
        &opts,
        "m".into(),
        "n".into(),
        SigningKey::from_bytes(&[7; 32]),
        crate::ctrl_client::Advertise::default(),
        None,
    )
    .unwrap();
    pm.set_ctrl_sync(Some(client));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !pm.ctrl_desired_routes().contains(&Route::Bypass(ctrl)) {
        assert!(
            std::time::Instant::now() < deadline,
            "{:?}",
            pm.ctrl_desired_routes()
        );
        pm.poll_ctrl_sync();
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn a_roaming_exit_peer_is_re_pinned_at_its_new_address() {
    let mut pm = plain_pm();
    pm.set_ctrl_allow_exit(true);
    pm.set_ctrl_sync(Some(offline_client(None)));
    let b = generate_keypair().public;
    pm.apply_netmap_delta(&delta(
        true,
        vec![ctrl_peer(b, Some("10.55.0.2/32"), &["0.0.0.0/0"])],
        vec![],
    ));
    let old: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let new: std::net::IpAddr = "203.0.113.5".parse().unwrap();
    assert!(pm.ctrl_desired_routes().contains(&Route::Bypass(old)));
    let idx = pm.index_of_pubkey(&b).unwrap();
    // Same address, new port: nothing to re-pin.
    pm.set_endpoint(idx, Some("192.0.2.10:999".parse().unwrap()));
    assert!(!pm.ctrl_underlay_dirty);
    pm.set_endpoint(idx, Some(std::net::SocketAddr::new(new, 443)));
    pm.poll_ctrl_sync();
    assert!(pm.ctrl_desired_routes().contains(&Route::Bypass(new)));
    assert!(!pm.ctrl_desired_routes().contains(&Route::Bypass(old)));
    assert!(!pm.ctrl_underlay_dirty);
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
    pm.set_ctrl_sync(Some(offline_client(Some(file))));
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

    // Before the restart each node saved the map the controller sent it.
    for (kp, node, other) in [
        (&kp_a, "a", listed(&kp_b, ep_b, "10.55.0.2/32")),
        (&kp_b, "b", listed(&kp_a, ep_a, "10.55.0.1/32")),
    ] {
        let mut m = NetmapCache::default();
        m.merge(&NetmapDelta {
            rev: 12,
            ..delta(true, vec![other], vec![])
        });
        let f = file(kp, node);
        m.save(&f.path, &f.seal).unwrap();
    }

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
    assert_eq!(
        NetmapCache::read(&tampered, &a_seal),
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
