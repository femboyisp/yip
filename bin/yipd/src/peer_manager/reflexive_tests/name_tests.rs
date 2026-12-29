//! Whose name a peer gets, and when the name table follows: the
//! controller's names and the operator's, mesh IPv4 owners, renames.

use super::*;
use yip_membership::names::ResolvedName as NameEntry;
use yip_membership::NameSource;

fn entry(pm: &PeerManager, pk: &[u8; 32]) -> NameEntry {
    pm.name_table()
        .by_node(&yip_membership::node_id(pk))
        .expect("in the name table")
        .clone()
}

fn one(seed: u8) -> Node {
    let ep = format!("203.0.113.{seed}:443");
    node(seed, &ep, vec![ep.parse().unwrap()], &[])
}

fn drop_msg(pk: &[u8; 32]) -> yip_proto::ctrl::NetmapDelta {
    ctrl_delta(false, vec![], vec![crate::config::hex_encode(pk)])
}

/// The controller's name for a peer never counts as the operator's: not for
/// a peer it added, not for one it took over, and not after it let go.
#[test]
fn a_controller_name_is_never_a_local_alias() {
    let (mut a, added, found) = (one(130), one(131), one(132));
    a.pm.admit_member(found.kp.public, vec![found.ep], 0);
    let mut second = ctrl_listing(&found);
    second.name = Some("also-ctrl".into());
    ctrl_send(
        &mut a,
        ctrl_delta(false, vec![ctrl_listing(&added), second], vec![]),
    );
    for (n, name) in [(&added, "from-ctrl"), (&found, "also-ctrl")] {
        let e = entry(&a.pm, &n.kp.public);
        assert_eq!(
            (e.name.as_str(), e.source),
            (name, NameSource::ControllerName)
        );
        let i = a.pm.index_of_pubkey(&n.kp.public).unwrap();
        assert_eq!(a.pm.peers[i].alias, None);
        assert_eq!(a.pm.find_peer_by_alias(name), Some(i), "still found by it");
    }

    ctrl_send(&mut a, drop_msg(&found.kp.public));
    assert!(!a.pm.is_ctrl_peer(&found.kp.public));
    let e = entry(&a.pm, &found.kp.public);
    assert_eq!(e.source, NameSource::Fallback);
    assert_eq!(a.pm.find_peer_by_alias("also-ctrl"), None);

    // The operator takes the other one over: the controller's name goes.
    a.pm.mark_operator_peer(added.kp.public);
    assert_eq!(entry(&a.pm, &added.kp.public).source, NameSource::Fallback);
}

/// The operator's alias outranks the controller's name while the controller
/// holds the peer, and is still there afterwards.
#[test]
fn an_operator_alias_survives_the_controller() {
    let (mut a, m) = (one(133), one(134));
    let pk = m.kp.public;
    a.pm.admit_member(pk, vec![m.ep], 0);
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    a.pm.peers[i].alias = Some("mine".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&m)], vec![]));
    assert!(a.pm.is_ctrl_peer(&pk));
    for _ in 0..2 {
        let e = entry(&a.pm, &pk);
        assert_eq!(
            (e.name.as_str(), e.source),
            ("mine", NameSource::LocalAlias)
        );
        assert_eq!(a.pm.find_peer_by_alias("mine"), a.pm.index_of_pubkey(&pk));
        ctrl_send(&mut a, drop_msg(&pk));
        assert!(!a.pm.is_ctrl_peer(&pk));
    }
}

/// A name from a certificate the controller handed over goes when the
/// controller lets go of the peer, and when the certificate runs out.
#[test]
fn a_controller_certs_name_goes_with_the_controller_or_the_cert() {
    let mut a = one(135);
    let m = node_with_cert(
        136,
        "203.0.113.136:443",
        vec!["203.0.113.136:443".parse().unwrap()],
        &[],
        false,
        |_, c| c.set_device_name("gateway").unwrap(),
    );
    let pk = m.kp.public;
    a.pm.admit_member(pk, vec![m.ep], 0);
    let listed = || ctrl_delta(false, vec![ctrl_listing(&m)], vec![]);
    ctrl_send(&mut a, listed());
    let e = entry(&a.pm, &pk);
    assert_eq!(
        (e.name.as_str(), e.source),
        ("gateway", NameSource::ControllerCert)
    );
    ctrl_send(&mut a, drop_msg(&pk));
    assert!(a.pm.ctrl_cert_names.is_empty());
    assert_eq!(entry(&a.pm, &pk).source, NameSource::Fallback);

    ctrl_send(&mut a, listed());
    a.pm.ctrl_cert_names.get_mut(&pk).unwrap().not_after = 1;
    let _ = a.pm.tick(a.pm.rekey_interval_ms);
    assert_eq!(entry(&a.pm, &pk).source, NameSource::ControllerName);
}

/// A controller cannot put terminal escapes or text-direction tricks into
/// what `yipctl` prints, or names of any length.
#[test]
fn a_controller_name_is_fit_to_print() {
    let (mut a, m) = (one(137), one(138));
    let mut l = ctrl_listing(&m);
    l.name = Some("\u{1b}[2J\u{202e}web\u{200b}\n\u{feff}".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![l], vec![]));
    let shown = |a: &Node| {
        let peers = a.pm.list_peers();
        let p = peers.iter().find(|p| p.public_key == m.kp.public).unwrap();
        assert_eq!(p.alias, None, "not the operator's");
        p.controller_name.clone()
    };
    assert_eq!(shown(&a).as_deref(), Some("[2Jweb"));
    assert_eq!(
        clean_ctrl_name("a\u{180e}b\u{fff9}c\u{fffa}d\u{fffb}e\u{e0000}f\u{e0041}g\u{e007f}h")
            .as_deref(),
        Some("abcdefgh")
    );
    assert_eq!(clean_ctrl_name(&"x".repeat(500)).unwrap().len(), 64);
    assert_eq!(clean_ctrl_name(" \u{7}\t\u{2066} "), None);
    assert_eq!(
        clean_ctrl_name(" caf\u{e9} 1 ").as_deref(),
        Some("caf\u{e9} 1")
    );
}

/// This node's own name does not carry an address the directory gives to
/// another member, or that two members contest.
#[test]
fn our_own_name_has_no_ipv4_another_member_owns() {
    let (mut a, _) = claimed_v4_dir(200);
    let own = a.kp.public;
    a.pm.set_local_ipv4(Some((CLAIMED_V4, 24)));
    assert_eq!(entry(&a.pm, &own).ipv4, None);
    assert_eq!(entry(&a.pm, &RIVAL_PK).ipv4, Some(CLAIMED_V4));
    let free = Ipv4Addr::new(10, 99, 0, 200);
    a.pm.set_local_ipv4(Some((free, 24)));
    assert_eq!(entry(&a.pm, &own).ipv4, Some(free));

    let (mut a, _) = claimed_v4_dir(150);
    a.pm.set_local_ipv4(Some((CLAIMED_V4, 24)));
    assert_eq!(entry(&a.pm, &a.kp.public).ipv4, None, "contested");
}

/// Two peers configured with the same address: only the one it routes to
/// is named with it.
#[test]
fn a_peers_name_has_only_an_ipv4_that_routes_to_it() {
    let mut a = one(139);
    let (x, y) = (generate_keypair().public, generate_keypair().public);
    for pk in [x, y] {
        a.pm.admit_member(pk, vec![], 0);
    }
    let v4 = Ipv4Addr::new(10, 99, 0, 77);
    a.pm.set_peer_allowed_ips([(x, vec![(v4, 32)]), (y, vec![(v4, 32)])].into());
    a.pm.refresh_names();
    let to = a.pm.route_table_v4.lookup(v4).unwrap();
    let other = if to == x { y } else { x };
    assert_eq!(entry(&a.pm, &to).ipv4, Some(v4));
    assert_eq!(entry(&a.pm, &other).ipv4, None);
}

/// The owner of an address leaves by its certificate running out, seen only
/// by the gossip tick's sweep: the names follow at that tick.
#[test]
fn names_follow_an_owner_that_expires_on_the_gossip_tick() {
    let mut a = one(140);
    let old = v4_record([30; 32], 90, CLAIMED_V4, 100);
    let mut newer = v4_record([31; 32], 91, CLAIMED_V4, 200);
    newer.cert.not_after = 5_000;
    newer.cert.ca_sig = test_ca()
        .sign(&yip_membership::cert::cert_signing_body(&newer.cert))
        .to_bytes();
    newer.sig = record_sign(&record_signing_body(&newer), &[91; 32]);
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(old, 1_000));
    assert!(dir.ingest_record(newer, 1_000));
    a.pm.refresh_names();
    assert_eq!(entry(&a.pm, &[30; 32]).ipv4, None);
    assert_eq!(entry(&a.pm, &[31; 32]).ipv4, Some(CLAIMED_V4));

    assert!(10_000 < a.pm.rekey_interval_ms, "not the certificate sweep");
    let _ = a.pm.tick(10_000);
    assert_eq!(entry(&a.pm, &[30; 32]).ipv4, Some(CLAIMED_V4));
    assert!(a
        .pm
        .name_table()
        .by_node(&yip_membership::node_id(&[31; 32]))
        .is_none());
}

/// A handshake installs the peer's certificate routes: its name gets the
/// address at once, with no gossip.
#[test]
fn names_follow_the_routes_a_handshake_installs() {
    let mut r = node_with_cert(
        141,
        "203.0.113.141:443",
        vec!["203.0.113.141:443".parse().unwrap()],
        &[],
        false,
        |_, c| c.set_node_ipv4(CLAIMED_V4, 24),
    );
    let mut a = node(142, "192.168.1.2:443", Vec::new(), &[(&r, ())]);
    assert_eq!(entry(&a.pm, &r.kp.public).ipv4, None);
    assert!(dial(&mut a, &mut r, "192.0.2.50:443", 0));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(r.kp.public));
    assert_eq!(entry(&a.pm, &r.kp.public).ipv4, Some(CLAIMED_V4));
}

fn gossip_dg(msg: &GossipMsg) -> Vec<u8> {
    let mut dg = vec![PacketType::Gossip as u8];
    msg.encode(&mut dg);
    dg
}

/// A newer owner arrives by relayed gossip: the old one loses the address
/// in the name table in the same step, not one message later.
#[test]
fn names_follow_an_owner_change_in_relayed_gossip() {
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    assert_eq!(entry(&a.pm, &m.kp.public).ipv4, Some(CLAIMED_V4));
    let i = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    let newer = v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 200, 2);
    let _ =
        a.pm.relayed_gossip(i, &gossip_dg(&GossipMsg::Records(vec![newer])), 1);
    assert_eq!(entry(&a.pm, &m.kp.public).ipv4, None);
    assert_eq!(entry(&a.pm, &RIVAL_PK).ipv4, Some(CLAIMED_V4));
}

/// Gossip that changes no name, owner or route builds no new table: any
/// member can send it as fast as it likes.
#[test]
fn gossip_that_changes_nothing_builds_no_name_table() {
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    let i = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    a.pm.reconcile_v4_owners();
    a.pm.rebuild_name_table();
    let before = a.pm.name_table();
    let known = v4_record(RIVAL_PK, 43, CLAIMED_V4, 100);
    let mut moved = known.clone();
    moved.seq = 7;
    moved.endpoints = vec!["198.51.100.9:443".parse().unwrap()];
    moved.sig = record_sign(&record_signing_body(&moved), &[43; 32]);
    for msg in [
        GossipMsg::Digest(vec![(yip_membership::node_id(&RIVAL_PK), 1)]),
        GossipMsg::Records(vec![known]),
        GossipMsg::Records(vec![moved]),
    ] {
        let _ = a.pm.relayed_gossip(i, &gossip_dg(&msg), 1);
        let _ = a.pm.on_gossip(m.ep, &gossip_dg(&msg), 1);
        assert!(std::sync::Arc::ptr_eq(&before, &a.pm.name_table()));
    }
    let dir = a.pm.membership.as_ref().unwrap();
    assert_eq!(dir.record_for(&RIVAL_PK).unwrap().seq, 7, "it was read");

    // The table of a mesh this small follows a real change at once.
    let newer = v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 200, 8);
    let _ =
        a.pm.relayed_gossip(i, &gossip_dg(&GossipMsg::Records(vec![newer])), 1);
    assert!(!std::sync::Arc::ptr_eq(&before, &a.pm.name_table()));
}

/// Admits enough members for a large name table, built at `now_ms`.
fn crowd(pm: &mut PeerManager, now_ms: u64) {
    pm.names_hold = true;
    for n in 0..=NAME_REBUILD_INLINE_MAX {
        let mut pk = [0xEE; 32];
        pk[..8].copy_from_slice(&(n as u64).to_be_bytes());
        pm.admit_member(pk, vec![], 0);
    }
    pm.names_hold = false;
    pm.last_tick_ms = now_ms;
    pm.rebuild_name_table();
    assert!(pm.name_table().len() > NAME_REBUILD_INLINE_MAX);
}

/// A large table is rebuilt at most once a second; the last change is not
/// lost but applied by a later tick.
#[test]
fn a_large_name_table_is_rebuilt_at_most_once_a_second() {
    let mut a = one(143);
    let last = generate_keypair().public;
    a.pm.admit_member(last, vec![], 0);
    crowd(&mut a.pm, 5_000);

    let v4 = Ipv4Addr::new(10, 99, 0, 78);
    a.pm.route_table_v4
        .set_static_routes([(last, vec![(v4, 32)])].into());
    a.pm.last_tick_ms = 5_000 + NAME_REBUILD_MIN_MS - 1;
    a.pm.refresh_names();
    assert_eq!(entry(&a.pm, &last).ipv4, None, "put off");
    let _ = a.pm.tick(5_000 + NAME_REBUILD_MIN_MS);
    assert_eq!(entry(&a.pm, &last).ipv4, Some(v4));
}

/// With two shards, a rename reaches a peer at once: shard 0, which takes
/// the command, holds every session, the workers only copies.
#[test]
fn a_rename_on_a_sharded_node_reaches_its_peers_at_once() {
    let (mut a, mut m, worker) = shard0_and_worker(100);
    let i = worker.index_of_pubkey(&m.kp.public).unwrap();
    assert!(
        established_tag(&worker, i).is_some(),
        "the worker has it too"
    );
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::Rename {
            name: "front-desk".into(),
        },
    );
    assert!(out.contains("front-desk"), "{out}");
    let sent = a.pm.tick(20).map(<[_]>::to_vec).unwrap_or_default();
    for d in sent.iter().filter(|d| d.dst == m.ep) {
        let _ = m.pm.on_udp(a.ep, &d.bytes, 21);
    }
    let e = entry(&m.pm, &a.kp.public);
    assert_eq!(
        (e.name.as_str(), e.source),
        ("front-desk", NameSource::GossipHint)
    );
}

/// The shards share one metrics registry: a worker, which knows only its
/// peers' names, leaves the collision count to shard 0.
#[test]
fn only_shard_0_reports_name_collisions() {
    let registry = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    registry.set_naming_collisions(9);
    let mut worker = one(144).pm;
    worker.set_num_shards(2);
    worker.set_shard_id(1);
    worker.set_metrics(registry.clone());
    worker.rebuild_name_table();
    assert_eq!(registry.naming_collisions(), 9);
    worker.set_shard_id(0);
    worker.rebuild_name_table();
    assert_eq!(registry.naming_collisions(), 0);
}

/// `publish_hostname=false` in a reload withdraws the name the node had,
/// from its peers too.
#[test]
fn a_reload_with_publish_hostname_off_withdraws_the_name() {
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    let own = a.kp.public;
    let deliver = |a: &mut Node, m: &mut Node, dgs: Vec<EgressDatagram>| {
        // Wherever they go: the reload moves m's endpoint.
        for d in dgs {
            let _ = m.pm.on_udp(a.ep, &d.bytes, 2);
        }
    };
    let (_, dgs) = a.pm.rename_local("alices-laptop", 1).unwrap();
    let dgs = dgs.into_iter().map(|(_, d)| d).collect();
    deliver(&mut a, &mut m, dgs);
    assert_eq!(entry(&m.pm, &own).name, "alices-laptop");

    a.pm.last_tick_ms = 60_000;
    let path = write_conf(&a, &m.kp.public, true, "names-publish");
    let conf = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("publish_hostname=false\n{conf}")).unwrap();
    let res = a.pm.reload_config(Some(path.to_str().unwrap()));
    let _ = std::fs::remove_file(&path);
    res.expect("reloads");
    let fallback = yip_membership::names::fallback_device_name(&yip_membership::node_id(&own));
    assert_eq!(entry(&a.pm, &own).name, fallback);
    let dgs = a.pm.drain_tick_egress();
    deliver(&mut a, &mut m, dgs);
    assert_eq!(entry(&m.pm, &own).name, fallback);
}

/// A worker shard has no directory: its names follow the routes shard 0
/// sends it, by its next tick.
#[test]
fn a_workers_names_follow_the_routes_shard_0_sends() {
    let (_, m, mut worker) = shard0_and_worker(100);
    let pk = m.kp.public;
    let _ = worker.tick(20);
    assert_eq!(entry(&worker, &pk).ipv4, Some(CLAIMED_V4));
    worker.set_shard_cert_routes(pk, Vec::new(), true);
    let _ = worker.tick(30);
    assert_eq!(entry(&worker, &pk).ipv4, None);
}

/// A controller that names one peer with another's key does not redirect
/// what the operator does to that key.
#[test]
fn a_controller_name_does_not_stand_in_for_a_key() {
    let (mut a, x, y) = (one(145), one(146), one(147));
    let y_hex = crate::config::hex_encode(&y.kp.public);
    let mut named = ctrl_listing(&x);
    named.name = Some(y_hex.clone());
    let mut other = ctrl_listing(&y);
    other.name = None;
    ctrl_send(&mut a, ctrl_delta(false, vec![named, other], vec![]));
    assert_eq!(
        a.pm.find_peer_index_by_id(&y_hex),
        a.pm.index_of_pubkey(&y.kp.public)
    );
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::RemovePeer { public_key: y_hex },
    );
    assert!(out.contains("peer removed"), "{out}");
    assert!(a.pm.index_of_pubkey(&x.kp.public).is_some());
    assert!(a.pm.index_of_pubkey(&y.kp.public).is_none());
}

fn peer_id(pk: &[u8; 32]) -> String {
    crate::config::hex_encode(pk)
}

/// `rec` changed by `edit`, its certificate and itself signed again.
fn resigned(
    mut rec: yip_membership::Record,
    seed: u8,
    edit: impl FnOnce(&mut yip_membership::Record),
) -> yip_membership::Record {
    edit(&mut rec);
    rec.cert.ca_sig = test_ca()
        .sign(&yip_membership::cert::cert_signing_body(&rec.cert))
        .to_bytes();
    rec.sig = record_sign(&record_signing_body(&rec), &[seed; 32]);
    rec
}

/// A member gossips the name the controller gave another peer, and the
/// name table gives it to the member. No command takes that name for the
/// controller's peer, and the listing does not call it an alias.
#[test]
fn a_controller_name_another_node_holds_reaches_no_peer() {
    use yip_proto::control::ControlCmd;
    let (mut a, x) = (one(148), one(149));
    let mut l = ctrl_listing(&x);
    l.name = Some("db".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![l], vec![]));
    let i = a.pm.index_of_pubkey(&x.kp.public);
    assert_eq!(a.pm.find_peer_by_alias("db"), i, "listed as db");
    assert_eq!(a.pm.find_peer_by_alias("DB "), i);

    let rec = resigned(v4_record([32; 32], 92, CLAIMED_V4, 100), 92, |r| {
        r.set_device_name("db").unwrap();
    });
    assert!(a.pm.membership.as_mut().unwrap().ingest_record(rec, 1_000));
    a.pm.refresh_names();
    assert_eq!(entry(&a.pm, &[32; 32]).name, "db");
    assert_eq!(entry(&a.pm, &x.kp.public).name, "db-2");

    let stats = a.pm.list_peers();
    let shown = stats.iter().find(|p| p.public_key == x.kp.public).unwrap();
    assert_eq!(shown.alias, None);
    assert_eq!(shown.controller_name.as_deref(), Some("db"));
    let json = serde_json::to_string(shown).unwrap();
    assert!(json.contains(r#""controller_name":"db""#), "{json}");
    assert!(!json.contains(r#""alias""#), "{json}");

    let target = || "db".to_string();
    for (c, refusal) in [
        (
            ControlCmd::RemovePeer {
                public_key: target(),
            },
            "unknown peer alias",
        ),
        (
            ControlCmd::SetTransport {
                public_key: target(),
                transport: "tls".into(),
            },
            // The name reaches no peer; for a known one the command is
            // refused anyway (#560).
            "unknown peer",
        ),
        (
            ControlCmd::PingPeer {
                peer_node_id: target(),
                count: 1,
                timeout_ms: 10,
            },
            "not found",
        ),
        (
            ControlCmd::TracePath {
                peer_node_id: target(),
            },
            "reachable: false",
        ),
        (ControlCmd::TriggerRekey { peer: target() }, "not found"),
        (
            ControlCmd::GetCryptoStatus {
                peer: Some(target()),
            },
            "not found",
        ),
    ] {
        let out = cmd(&mut a, c);
        assert!(out.contains(refusal), "{out}");
    }
    assert_eq!(a.pm.index_of_pubkey(&x.kp.public), i, "still there");
}

/// Two peers the controller calls the same: the name reaches neither, and
/// the suffixed name the table gives one of them is nobody's.
#[test]
fn a_controller_name_two_peers_share_reaches_neither() {
    let (mut a, x, y) = (one(150), one(151), one(152));
    ctrl_send(
        &mut a,
        ctrl_delta(false, vec![ctrl_listing(&x), ctrl_listing(&y)], vec![]),
    );
    for name in ["from-ctrl", "from-ctrl-2"] {
        assert!(a.pm.name_table().by_name(name).is_some());
        assert_eq!(a.pm.find_peer_by_ctrl_name(name), None, "{name}");
        assert_eq!(a.pm.find_peer_index_by_id(name), None, "{name}");
    }
    ctrl_send(&mut a, drop_msg(&y.kp.public));
    assert_eq!(
        a.pm.find_peer_by_ctrl_name("from-ctrl"),
        a.pm.index_of_pubkey(&x.kp.public)
    );
}

/// An alias that spells out another peer's key does not take that key's
/// place, whether or not the key's peer is here.
#[test]
fn a_full_key_goes_before_an_alias() {
    let mut a = one(153);
    let (x, y) = ([33; 32], [34; 32]);
    a.pm.admit_member(x, vec![], 0);
    a.pm.peers[0].alias = Some(peer_id(&y));
    assert_eq!(a.pm.find_peer_index_by_id(&peer_id(&y)), None);
    a.pm.admit_member(y, vec![], 0);
    let to = |id: &str| a.pm.find_peer_index_by_id(id);
    assert_eq!(to(&peer_id(&y)), a.pm.index_of_pubkey(&y));
    assert_eq!(to(&peer_id(&y).to_uppercase()), a.pm.index_of_pubkey(&y));
    assert_eq!(to(&peer_id(&x)[..6]), a.pm.index_of_pubkey(&x), "a prefix");
}

/// Our own name, without a mesh: not another node's `node-<hex>`.
#[test]
fn a_rename_without_membership_refuses_another_nodes_fallback_name() {
    let mut pm = test_peer_manager();
    let own = yip_membership::names::fallback_device_name(&pm.local_node_id);
    let other = yip_membership::names::fallback_device_name(&[0xAB; 16]);
    let err = pm.rename_local(&other, 60_000).unwrap_err();
    assert!(err.contains("invalid device name"), "{err}");
    assert_ne!(pm.local_device_name.as_deref(), Some(other.as_str()));
    assert_eq!(pm.rename_local(&own, 60_000).unwrap().0, own);
}

/// A worker's rename (a reload renames on every shard) reports its peers
/// as its own, not in place of shard 0's.
#[test]
fn a_workers_rename_leaves_shard_0s_statistics() {
    let registry = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    let (mut a, m) = (one(154), [35; 32]);
    a.pm.admit_member(m, vec![], 0);
    registry.update_shard_peer_stats(0, a.pm.list_peers());
    let mut worker = test_peer_manager();
    worker.set_shard_id(1);
    worker.set_num_shards(2);
    worker.set_metrics(registry.clone());
    worker.rename_local("front-desk", 60_000).unwrap();
    assert!(registry
        .get_cached_peer_stats()
        .iter()
        .any(|p| p.public_key == m));
}

/// A rename's gossip fits the transport: over QUIC a frame padded to the
/// raw path's size would not go out.
#[test]
fn a_rename_fits_a_quic_datagram() {
    const LIMIT: usize = 1162;
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    a.pm.set_max_egress_len(LIMIT);
    let (_, out) = a.pm.rename_local("front-desk", 20).unwrap();
    let out: Vec<EgressDatagram> = out.into_iter().map(|(_, d)| d).collect();
    assert!(!out.is_empty());
    for d in &out {
        assert!(d.bytes.len() <= LIMIT, "{} bytes", d.bytes.len());
        let _ = m.pm.on_udp(a.ep, &d.bytes, 21);
    }
    assert_eq!(entry(&m.pm, &a.kp.public).name, "front-desk");
}

/// An aliased member has the address the directory gives it before any
/// handshake, as it would without the alias; not one that routes to
/// somebody else.
#[test]
fn an_aliased_member_keeps_its_ipv4() {
    let (mut a, _) = claimed_v4_dir(200);
    a.pm.admit_member(RIVAL_PK, vec![], 0);
    let i = a.pm.index_of_pubkey(&RIVAL_PK).unwrap();
    a.pm.peers[i].alias = Some("printer".into());
    a.pm.rebuild_name_table();
    let e = entry(&a.pm, &RIVAL_PK);
    assert_eq!(
        (e.name.as_str(), e.source, e.ipv4),
        ("printer", NameSource::LocalAlias, Some(CLAIMED_V4))
    );
    a.pm.set_peer_allowed_ips([([36; 32], vec![(CLAIMED_V4, 32)])].into());
    a.pm.refresh_names();
    assert_eq!(entry(&a.pm, &RIVAL_PK).ipv4, None);
}

/// The controller still hands out a certificate the member has replaced:
/// once the directory holds the newer one, the old one's name is gone.
#[test]
fn a_replaced_certificates_name_does_not_come_back_from_the_controller() {
    let mut a = one(155);
    let ep: SocketAddr = "203.0.113.156:443".parse().unwrap();
    let m = node_with_cert(156, "203.0.113.156:443", vec![ep], &[], false, |_, c| {
        c.not_before = 100;
        c.set_device_name("gateway").unwrap();
    });
    let pk = m.kp.public;
    a.pm.admit_member(pk, vec![m.ep], 0);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&m)], vec![]));
    let nameless = |not_before, seq| {
        resigned(own_record(&m), 156, |r| {
            r.cert.not_before = not_before;
            r.cert
                .tags
                .retain(|(t, _)| *t != yip_membership::cert::TAG_DEVICE_NAME);
            r.tags.clear();
            r.seq = seq;
        })
    };
    for (not_before, seq, want) in [
        (99, 1_000, ("gateway", NameSource::ControllerCert)),
        (101, 1_001, ("from-ctrl", NameSource::ControllerName)),
    ] {
        let rec = nameless(not_before, u64::MAX - 2_000 + seq);
        let dir = a.pm.membership.as_mut().unwrap();
        assert!(dir.ingest_record(rec, 1_000));
        a.pm.refresh_names();
        let e = entry(&a.pm, &pk);
        assert_eq!((e.name.as_str(), e.source), want);
    }
}

/// Members and operator peers join a large mesh at one rebuild a second,
/// not one each.
#[test]
fn joining_peers_do_not_each_rebuild_a_large_name_table() {
    let mut a = one(157);
    crowd(&mut a.pm, 5_000);
    let before = a.pm.name_table();
    let (member, added) = ([37; 32], [38; 32]);
    a.pm.admit_member(member, vec![], 5_000);
    a.pm.add_peer(PeerConfig {
        public_key: added,
        endpoint: None,
        alias: Some("printer".into()),
        kem: None,
        pq_public_key: None,
    })
    .unwrap();
    assert!(std::sync::Arc::ptr_eq(&before, &a.pm.name_table()));
    assert!(
        a.pm.find_peer_by_alias("printer").is_some(),
        "found already"
    );
    let _ = a.pm.tick(5_000 + NAME_REBUILD_MIN_MS);
    assert_eq!(entry(&a.pm, &added).name, "printer");
    assert_eq!(entry(&a.pm, &member).source, NameSource::Fallback);
}

/// A certificate that runs out while another change waits for the next
/// rebuild: the tick keeps both waiting, it does not cancel them out.
#[test]
fn an_expired_certs_name_waits_with_other_changes() {
    let mut a = one(158);
    let ep: SocketAddr = "203.0.113.159:443".parse().unwrap();
    let m = node_with_cert(159, "203.0.113.159:443", vec![ep], &[], false, |_, c| {
        c.set_device_name("gateway").unwrap();
    });
    let pk = m.kp.public;
    a.pm.admit_member(pk, vec![m.ep], 0);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&m)], vec![]));
    let now = a.pm.rekey_interval_ms;
    crowd(&mut a.pm, now);
    a.pm.names_dirty = true;
    a.pm.ctrl_cert_names.get_mut(&pk).unwrap().not_after = 1;
    let _ = a.pm.tick(now);
    assert!(a.pm.ctrl_cert_names.is_empty(), "the sweep ran");
    assert!(a.pm.names_dirty);
    let _ = a.pm.tick(now + NAME_REBUILD_MIN_MS);
    assert_eq!(entry(&a.pm, &pk).source, NameSource::ControllerName);
}

/// Letting go of a controller's peer takes its name out of the table in
/// the same step: on a worker told by shard 0, and on shard 0 when the
/// peer turns out to be a root.
#[test]
fn a_released_peer_loses_the_controllers_name_at_once() {
    let (mut a, x) = (one(160), one(161));
    let pk = x.kp.public;
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[&x]);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert_eq!(entry(&worker, &pk).source, NameSource::ControllerName);
    worker.apply_ctrl_peer_released(&pk, None, &Some("mine".into()), &None);
    let e = entry(&worker, &pk);
    assert_eq!(
        (e.name.as_str(), e.source),
        ("mine", NameSource::LocalAlias)
    );

    let (mut a, r1, _r2) = mesh();
    let pk = r1.kp.public;
    adopt_by_hand(&mut a.pm, pk, r1.ep);
    a.pm.rebuild_name_table();
    assert_eq!(entry(&a.pm, &pk).source, NameSource::ControllerName);
    a.pm.release_ctrl_roots();
    assert_eq!(entry(&a.pm, &pk).source, NameSource::Fallback);
}

/// A member goes by a name that is also another peer's key prefix or number:
/// the diagnostic commands name both and act on
/// neither. The operator's alias still decides.
#[test]
fn a_target_that_is_also_another_peers_name_is_ambiguous() {
    use yip_proto::control::ControlCmd;
    let member = [0x5E; 32];
    let peer = [0xAB; 32];
    let mut a = one(162);
    a.pm.admit_member(peer, vec!["198.51.100.7:443".parse().unwrap()], 0);
    let i = a.pm.index_of_pubkey(&peer).unwrap();
    for (seq, target) in [(1, "abab".to_string()), (2, (i + 1).to_string())] {
        assert_eq!(a.pm.peer_index_for_command(&target), Ok(Some(i)));
        let rec = v4_record_seq(member, 93, CLAIMED_V4, 100, seq);
        let rec = resigned(rec, 93, |r| r.set_device_name(&target).unwrap());
        assert!(a.pm.membership.as_mut().unwrap().ingest_record(rec, 1_000));
        a.pm.refresh_names();
        for c in [
            ControlCmd::PingPeer {
                peer_node_id: target.clone(),
                count: 1,
                timeout_ms: 10,
            },
            ControlCmd::TracePath {
                peer_node_id: target.clone(),
            },
            ControlCmd::TriggerRekey {
                peer: target.clone(),
            },
            ControlCmd::GetCryptoStatus {
                peer: Some(target.clone()),
            },
        ] {
            let out = cmd(&mut a, c);
            assert!(out.contains("ambiguous"), "{out}");
            for pk in [peer, member] {
                assert!(out.contains(&node_addr(&pk).to_string()), "{out}");
            }
        }
        assert_eq!(
            a.pm.peer_index_for_command(&peer_id(&peer)),
            Ok(Some(i)),
            "a full key"
        );
        a.pm.peers[i].alias = Some(target.clone());
        assert_eq!(a.pm.peer_index_for_command(&target), Ok(Some(i)));
        a.pm.peers[i].alias = None;
    }
    assert_eq!(a.pm.peer_index_for_command("nobody"), Ok(None));
}

/// What the DNS server answers from the manager's current snapshot:
/// addresses, or the names a PTR query gets.
fn dns(pm: &PeerManager, name: &str, qtype: yip_dns::wire::QType) -> Vec<String> {
    use yip_dns::wire::RData;
    let handle = pm.dns_handle().expect("DNS runs");
    let snap = handle.snapshot();
    let labels: Vec<String> = name.split('.').map(str::to_ascii_lowercase).collect();
    let mut qname_raw = Vec::new();
    for l in &labels {
        qname_raw.push(u8::try_from(l.len()).unwrap());
        qname_raw.extend_from_slice(l.as_bytes());
    }
    qname_raw.push(0);
    let query = yip_dns::wire::DnsQuery {
        id: 1,
        rd: true,
        opcode: 0,
        qname_raw,
        qname_labels_lower: labels,
        qtype: qtype.to_u16(),
        qclass: 1,
        edns: None,
    };
    let action = yip_dns::resolver::resolve_query(
        &query,
        &snap.names,
        &snap.mesh_domain,
        snap.mesh_ipv4_cidr,
        &snap.split,
        false,
        None,
    );
    let yip_dns::resolver::DnsAction::Respond(resp) = action else {
        panic!("{name} is a mesh query");
    };
    resp.answers
        .iter()
        .map(|rr| match &rr.rdata {
            RData::A(ip) => ip.to_string(),
            RData::Aaaa(ip) => ip.to_string(),
            RData::Ptr(to) => to.clone(),
            other => panic!("unexpected answer {other:?}"),
        })
        .collect()
}

fn reverse(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        std::net::IpAddr::V6(ip) => {
            let hex = crate::config::hex_encode(&ip.octets());
            let nibbles: Vec<String> = hex.chars().rev().map(String::from).collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

/// An operator's alias always wins, in DNS too: `nas` stays the peer the
/// operator calls that, forward and reverse, when another member renames
/// itself `nas`, when its certificate, older than any, says `nas`, and
/// when the alias is the later of the two.
#[test]
fn dns_answers_an_operators_alias_whoever_else_claims_the_name() {
    use yip_dns::wire::QType;
    for alias_first in [true, false] {
        let (mut a, mut m) = claimed_v4_pair(100);
        assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
        let cfg = crate::config::Config::parse(&format!(
            "local_private={}\nlocal_public={}\npeer_public={}\n\
             peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:0\ndevice=yip0\n\
             dns=on\ndns_listen=127.0.0.1:0\ndns_mode=none\n",
            peer_id(&a.kp.private),
            peer_id(&a.kp.public),
            peer_id(&[39; 32]),
        ))
        .expect("valid config");
        crate::tunnel::start_dns_if_enabled(&mut a.pm, &cfg);
        let domain = a.pm.dns_handle().unwrap().snapshot().mesh_domain.clone();

        let (nas, member) = ([40; 32], m.kp.public);
        let nas_v4 = Ipv4Addr::new(10, 99, 0, 40);
        let give_alias = |a: &mut Node| {
            a.pm.add_peer(PeerConfig {
                public_key: nas,
                endpoint: None,
                alias: Some("nas".into()),
                kem: None,
                pq_public_key: None,
            })
            .unwrap();
            a.pm.set_peer_allowed_ips([(nas, vec![(nas_v4, 32)])].into());
            a.pm.refresh_names();
        };
        let check = |a: &Node, who: &str, member_name: &str| {
            let fqdn = format!("nas.{domain}");
            let own = |name: &str| vec![format!("{name}.{domain}.")];
            for name in [fqdn.as_str(), "nas"] {
                let v6 = dns(&a.pm, name, QType::Aaaa);
                assert_eq!(v6, [node_addr(&nas).to_string()], "{who}");
                assert_eq!(dns(&a.pm, name, QType::A), [nas_v4.to_string()], "{who}");
            }
            for ip in [nas_v4.into(), node_addr(&nas).into()] {
                assert_eq!(dns(&a.pm, &reverse(ip), QType::Ptr), own("nas"), "{who}");
            }
            for ip in [CLAIMED_V4.into(), node_addr(&member).into()] {
                let got = dns(&a.pm, &reverse(ip), QType::Ptr);
                assert_eq!(got, own(member_name), "{who}");
            }
        };

        if alias_first {
            give_alias(&mut a);
        }
        // The member renames itself at runtime, by its own signed gossip.
        let (_, dgs) = m.pm.rename_local("nas", 20).unwrap();
        assert!(!dgs.is_empty());
        for (_, d) in dgs {
            let _ = a.pm.on_udp(m.ep, &d.bytes, 21);
        }
        if !alias_first {
            // Until the operator names a peer nas, the name is free.
            assert_eq!(entry(&a.pm, &m.kp.public).name, "nas");
            give_alias(&mut a);
        }
        check(&a, "renamed itself", "nas-2");

        // Its next certificate pins the name and is the oldest of all.
        let rec = resigned(own_record(&m), 42, |r| {
            r.cert.set_device_name("nas").unwrap();
            r.cert.set_first_issued(1);
            r.seq += 1;
        });
        let dir = a.pm.membership.as_mut().unwrap();
        assert!(dir.ingest_record(rec, 1_000));
        a.pm.refresh_names();
        assert_eq!(entry(&a.pm, &m.kp.public).source, NameSource::CaPinned);
        check(&a, "pinned", "nas-2");
        a.pm.dns_handle().unwrap().shutdown();
    }
}

/// A reload that adds, changes, moves away or removes an alias changes what
/// DNS answers, forward and reverse. The controller calls another peer
/// `nas`, by its label or by a certificate: that peer has the name only
/// while no alias takes it.
#[test]
fn dns_follows_an_alias_through_reloads_and_past_the_controller() {
    use yip_dns::wire::QType;
    const X: [u8; 32] = [0x78; 32];
    for by_cert in [false, true] {
        let mut a = one(170);
        let c = node_with_cert(
            171,
            "203.0.113.171:443",
            vec!["203.0.113.171:443".parse().unwrap()],
            &[],
            false,
            |_, cert| {
                if by_cert {
                    cert.set_device_name("nas").unwrap();
                }
            },
        );
        let mut listing = ctrl_listing(&c);
        listing.name = Some(if by_cert { "label" } else { "nas" }.into());
        ctrl_send(&mut a, ctrl_delta(false, vec![listing], vec![]));

        let path = write_conf(&a, &X, false, &format!("names-dns-reload-{by_cert}"));
        let base = std::fs::read_to_string(&path).unwrap();
        let conf = |top: &str, peers: &str| {
            format!("dns=on\ndns_listen=127.0.0.1:0\ndns_mode=none\n{top}{base}{peers}")
        };
        let x_as = |alias: &str| {
            format!(
                "[peer]\npublic_key={}\nendpoint=198.51.100.71:443\n{alias}",
                peer_id(&X)
            )
        };
        let cfg = crate::config::Config::parse(&conf("", "")).expect("valid config");
        crate::tunnel::start_dns_if_enabled(&mut a.pm, &cfg);
        let domain = a.pm.dns_handle().unwrap().snapshot().mesh_domain.clone();
        let reload = |a: &mut Node, top: &str, peers: &str| {
            std::fs::write(&path, conf(top, peers)).unwrap();
            a.pm.reload_config(Some(path.to_str().unwrap()))
                .expect("reloads");
        };
        // `name` is `pk`'s, forward and reverse.
        let is = |a: &Node, name: &str, pk: &[u8; 32]| {
            let fqdn = format!("{name}.{domain}");
            let ip = node_addr(pk);
            assert_eq!(dns(&a.pm, &fqdn, QType::Aaaa), [ip.to_string()], "{name}");
            let ptr = dns(&a.pm, &reverse(ip.into()), QType::Ptr);
            assert_eq!(ptr, [format!("{fqdn}.")]);
        };
        let nobody = |a: &Node, name: &str| {
            let got = dns(&a.pm, &format!("{name}.{domain}"), QType::Aaaa);
            assert!(got.is_empty(), "{name}: {got:?}");
        };
        let ctrl = c.kp.public;
        let fallback = yip_membership::names::fallback_device_name(&yip_membership::node_id(&X));
        is(&a, "nas", &ctrl);

        // Added with a new peer.
        reload(&mut a, "", &x_as("alias=nas\n"));
        is(&a, "nas", &X);
        is(&a, "nas-2", &ctrl);
        // Changed.
        reload(&mut a, "", &x_as("alias=box\n"));
        is(&a, "box", &X);
        is(&a, "nas", &ctrl);
        nobody(&a, "nas-2");
        // Removed, the peer stays.
        reload(&mut a, "", &x_as(""));
        is(&a, &fallback, &X);
        nobody(&a, "box");
        is(&a, "nas", &ctrl);
        // Added to a peer already there; the controller repeats itself.
        reload(&mut a, "", &x_as("alias=nas\n"));
        let mut again = ctrl_listing(&c);
        again.name = Some(if by_cert { "label" } else { "nas" }.into());
        ctrl_send(&mut a, ctrl_delta(false, vec![again], vec![]));
        is(&a, "nas", &X);
        is(&a, "nas-2", &ctrl);

        // Our own name and a split-DNS rule in the same reload as an alias.
        a.pm.last_tick_ms = 60_000;
        reload(
            &mut a,
            "device_name=desk\nsplit_dns=corp.example:10.0.0.53\n",
            &x_as("alias=store\n"),
        );
        is(&a, "store", &X);
        is(&a, "nas", &ctrl);
        is(&a, "desk", &a.kp.public);
        let snap = a.pm.dns_handle().unwrap().snapshot();
        assert!(snap.split.match_domain("host.corp.example").is_some());

        // Gone with its peer.
        reload(&mut a, "", "");
        nobody(&a, "store");
        assert!(a.pm.index_of_pubkey(&X).is_none());
        let _ = std::fs::remove_file(&path);
        a.pm.dns_handle().unwrap().shutdown();
    }
}

/// What an alias becomes in DNS, and that one that becomes nothing is
/// reported once, and again only when it changes.
#[test]
fn an_alias_without_a_dns_name_is_reported_once() {
    let mut a = one(172);
    let x = one(173).kp.public;
    a.pm.admit_member(x, vec![], 0);
    let i = a.pm.index_of_pubkey(&x).unwrap();
    let mut set = |alias: Option<&str>| {
        a.pm.peers[i].alias = alias.map(Into::into);
        a.pm.rebuild_name_table();
        let new = a.pm.new_aliases_without_name();
        a.pm.rebuild_name_table();
        assert!(a.pm.new_aliases_without_name().is_empty(), "only once");
        (entry(&a.pm, &x).name, new)
    };
    for (alias, name) in [("My NAS", "my-nas"), ("web.corp", "web")] {
        assert_eq!(set(Some(alias)), (name.into(), vec![]));
    }
    let fallback = yip_membership::names::fallback_device_name(&yip_membership::node_id(&x));
    for alias in ["test", "Local", "_x", "\u{540d}"] {
        let reported = vec![(x, alias.to_string())];
        assert_eq!(set(Some(alias)), (fallback.clone(), reported), "{alias}");
    }
    assert_eq!(set(None), (fallback.clone(), vec![]));
    assert_eq!(set(Some("test")).1.len(), 1, "set again after it was gone");
}

/// One reload is enough to move an alias to another peer, known or new, or
/// to swap two, whichever peer the config lists first.
#[test]
fn a_reload_moves_and_swaps_aliases_in_either_order() {
    const X: [u8; 32] = [0x78; 32];
    const Y: [u8; 32] = [0x79; 32];
    // The aliases of X and Y before and after; no Y: not in the config yet.
    let cases = [
        ("move", Some("nas"), Some(None), None, Some("nas")),
        (
            "move and rename",
            Some("nas"),
            Some(None),
            Some("box"),
            Some("nas"),
        ),
        (
            "swap",
            Some("nas"),
            Some(Some("box")),
            Some("box"),
            Some("nas"),
        ),
        (
            "other case",
            Some("nas"),
            Some(None),
            Some("box"),
            Some("NAS"),
        ),
        ("to a new peer", Some("nas"), None, None, Some("nas")),
    ];
    let mut wrong = Vec::new();
    for (what, x0, y0, x1, y1) in cases {
        for x_first in [true, false] {
            let mut a = one(174);
            let path = write_conf(&a, &X, false, "names-alias-move");
            let base = std::fs::read_to_string(&path).unwrap();
            let mut reload = |x: Option<&str>, y: Option<Option<&str>>| {
                let peer = |pk: &[u8; 32], alias: Option<&str>| {
                    let alias = alias.map(|n| format!("alias={n}\n")).unwrap_or_default();
                    format!("[peer]\npublic_key={}\n{alias}", peer_id(pk))
                };
                let (x, y) = (peer(&X, x), y.map(|y| peer(&Y, y)).unwrap_or_default());
                let peers = if x_first { x + &y } else { y + &x };
                std::fs::write(&path, format!("{base}{peers}")).unwrap();
                a.pm.reload_config(Some(path.to_str().unwrap()))
                    .expect("reloads");
                [X, Y].map(|pk| {
                    let i = a.pm.index_of_pubkey(&pk)?;
                    Some(a.pm.peers[i].alias.clone())
                })
            };
            let state = |x: Option<&str>, y: Option<Option<&str>>| {
                [Some(x), y].map(|p| p.map(|alias| alias.map(str::to_owned)))
            };
            assert_eq!(reload(x0, y0), state(x0, y0), "{what}: before");
            let got = reload(x1, Some(y1));
            if got != state(x1, Some(y1)) {
                wrong.push(format!("{what}, X first {x_first}: {got:?}"));
            } else {
                assert_eq!(entry(&a.pm, &Y).name, y1.unwrap().to_ascii_lowercase());
            }
            let _ = std::fs::remove_file(&path);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An alias held by a peer that is not in the config is refused, as before:
/// the peer keeps its old alias, unless the same reload gives that away.
#[test]
fn a_refused_alias_leaves_the_old_one_unless_it_moved() {
    const X: [u8; 32] = [0x78; 32];
    const Y: [u8; 32] = [0x79; 32];
    let mut a = one(175);
    let found = one(176).kp.public;
    a.pm.admit_member(found, vec![], 0);
    let i = a.pm.index_of_pubkey(&found).unwrap();
    a.pm.peers[i].alias = Some("nas".into());
    let path = write_conf(&a, &X, false, "names-alias-refused");
    let base = std::fs::read_to_string(&path).unwrap();
    let mut reload = |x: &str, y: &str| {
        let peers = format!(
            "[peer]\npublic_key={}\nalias={x}\n[peer]\npublic_key={}\nalias={y}\n",
            peer_id(&X),
            peer_id(&Y)
        );
        std::fs::write(&path, format!("{base}{peers}")).unwrap();
        a.pm.reload_config(Some(path.to_str().unwrap()))
            .expect("reloads");
        [X, Y, found].map(|pk| {
            let i = a.pm.index_of_pubkey(&pk).unwrap();
            a.pm.peers[i].alias.clone().unwrap_or_default()
        })
    };
    assert_eq!(reload("box", "db"), ["box", "db", "nas"]);
    assert_eq!(reload("nas", "db"), ["box", "db", "nas"]);
    assert_eq!(reload("nas", "box"), ["", "box", "nas"]);
    let _ = std::fs::remove_file(&path);
}

/// A target that is a peer's key prefix and also that same peer's own name
/// is that peer, not ambiguous.
#[test]
fn a_target_that_is_the_peers_own_name_is_that_peer() {
    let peer = [0xAB; 32];
    let mut a = one(162);
    a.pm.admit_member(peer, vec!["198.51.100.7:443".parse().unwrap()], 0);
    let i = a.pm.index_of_pubkey(&peer).unwrap();
    let rec = resigned(v4_record_seq(peer, 94, CLAIMED_V4, 100, 1), 94, |r| {
        r.set_device_name("abab").unwrap();
    });
    assert!(a.pm.membership.as_mut().unwrap().ingest_record(rec, 1_000));
    a.pm.refresh_names();
    assert_eq!(
        a.pm.name_table().by_name("abab").map(|e| e.node_id),
        Some(a.pm.peers[i].node),
        "the peer's own name"
    );
    assert_eq!(a.pm.peer_index_for_command("abab"), Ok(Some(i)));
}

/// A controller certificate's name counts while the directory has no newer
/// certificate for the member: one issued at the same time is not newer.
#[test]
fn a_controller_certs_name_stays_against_a_directory_cert_of_the_same_age() {
    let mut a = one(173);
    let m = node_with_cert(
        174,
        "203.0.113.174:443",
        vec!["203.0.113.174:443".parse().unwrap()],
        &[],
        false,
        |_, c| c.set_device_name("gateway").unwrap(),
    );
    let pk = m.kp.public;
    a.pm.admit_member(pk, vec![m.ep], 0);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&m)], vec![]));
    let rec = v4_record_seq(pk, 174, CLAIMED_V4, 100, 1);
    let issued = rec.cert.not_before;
    assert!(a.pm.membership.as_mut().unwrap().ingest_record(rec, 1_000));
    a.pm.ctrl_cert_names.get_mut(&pk).unwrap().not_before = issued;
    a.pm.rebuild_name_table();
    assert_eq!(entry(&a.pm, &pk).source, NameSource::ControllerCert);
    a.pm.ctrl_cert_names.get_mut(&pk).unwrap().not_before = issued - 1;
    a.pm.rebuild_name_table();
    assert_ne!(
        entry(&a.pm, &pk).source,
        NameSource::ControllerCert,
        "an older one is replaced"
    );
}

/// A rename counts once in the shared statistics: on shard 0, and not
/// again on a worker.
#[test]
fn a_rename_is_counted_by_shard_0_only() {
    let registry = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    let mut shard0 = test_peer_manager();
    shard0.set_num_shards(2);
    shard0.set_metrics(registry.clone());
    shard0.rename_local("front-desk", 60_000).unwrap();
    assert_eq!(registry.name_renames(), 1);
    let mut worker = test_peer_manager();
    worker.set_shard_id(1);
    worker.set_num_shards(2);
    worker.set_metrics(registry.clone());
    worker.rename_local("front-desk", 60_000).unwrap();
    assert_eq!(registry.name_renames(), 1);
}

/// A reload that changes only the case of a peer's alias applies it: the
/// alias is that peer's own, not another's.
#[test]
fn a_reload_that_changes_an_aliases_case_applies_it() {
    const X: [u8; 32] = [0x79; 32];
    let mut a = one(175);
    let path = write_conf(&a, &X, false, "alias-case");
    let base = std::fs::read_to_string(&path).unwrap();
    let reload = |a: &mut Node, alias: &str| {
        let peer = format!(
            "[peer]\npublic_key={}\nendpoint=198.51.100.71:443\nalias={alias}\n",
            peer_id(&X)
        );
        std::fs::write(&path, format!("{base}{peer}")).unwrap();
        a.pm.reload_config(Some(path.to_str().unwrap()))
            .expect("reloads");
    };
    reload(&mut a, "Laptop");
    let i = a.pm.index_of_pubkey(&X).unwrap();
    assert_eq!(a.pm.peers[i].alias.as_deref(), Some("Laptop"));
    reload(&mut a, "laptop");
    assert_eq!(a.pm.peers[i].alias.as_deref(), Some("laptop"));
}
