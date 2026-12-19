//! #527: a mesh member learns its public (NAT) address from what its peers
//! report in their handshake responses, and publishes it once two agree.

use super::testutil::*;
use super::*;
use ed25519_dalek::SigningKey;
use yip_crypto::{generate_keypair, Keypair};
use yip_membership::RootSet;

/// What member A looks like from outside its NAT.
const A_NAT: &str = "198.51.100.10:443";

struct Node {
    pm: PeerManager,
    kp: Keypair,
    ep: SocketAddr,
}

fn node(seed: u8, ep: &str, own_eps: Vec<SocketAddr>, roots: &[(&Node, ())]) -> Node {
    let kp = generate_keypair();
    let ep: SocketAddr = ep.parse().unwrap();
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&[seed; 32]);
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp.public, (kp.private, [seed; 32]));
    let cert = mk_cert(&ca, kp.public, sign.verifying_key().to_bytes());
    let roots = RootSet {
        pq_keys: Default::default(),
        roots: roots.iter().map(|(n, ())| (n.kp.public, n.ep)).collect(),
        version: 0,
        ca_sig: [0u8; 64],
    };
    let m = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        cert,
        sign.to_bytes(),
        roots,
        own_eps,
    );
    let pm = PeerManager::new(
        kp.private,
        kp.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(m),
        false,
    );
    Node { pm, kp, ep }
}

/// Two public roots and member A behind NAT, which publishes nothing of its
/// own and knows the roots from its root set.
fn mesh() -> (Node, Node, Node) {
    let r1 = node(
        11,
        "203.0.113.1:443",
        vec!["203.0.113.1:443".parse().unwrap()],
        &[],
    );
    let r2 = node(
        12,
        "203.0.113.2:443",
        vec!["203.0.113.2:443".parse().unwrap()],
        &[],
    );
    let a = node(13, "192.168.1.2:443", Vec::new(), &[(&r1, ()), (&r2, ())]);
    (a, r1, r2)
}

/// `a` handshakes to `b`, whose Init arrives from `seen_as`. Returns
/// whether `a` established.
fn dial(a: &mut Node, b: &mut Node, seen_as: &str, now_ms: u64) -> bool {
    let idx = a.pm.index_of_pubkey(&b.kp.public).expect("b is a's peer");
    let dgs = a.pm.begin_handshake(idx, b.ep, false, now_ms).unwrap();
    let seen_as: SocketAddr = seen_as.parse().unwrap();
    let mut resp = Vec::new();
    for d in dgs {
        resp = resp_bytes(&b.pm.on_udp(seen_as, &d.bytes, now_ms));
    }
    let resp = resp.first().expect("b answers").clone();
    let _ = a.pm.on_udp(b.ep, &resp, now_ms);
    let i = a.pm.index_of_pubkey(&b.kp.public).unwrap();
    matches!(a.pm.peers[i].state, PeerSessionState::Established(_))
}

fn own_endpoints(n: &Node) -> (Vec<SocketAddr>, u64) {
    let m = n.pm.membership.as_ref().unwrap();
    let rec = m.record_for(&n.kp.public).unwrap();
    (rec.endpoints.clone(), rec.seq)
}

fn nat() -> SocketAddr {
    A_NAT.parse().unwrap()
}

#[test]
fn the_responder_reports_where_a_direct_init_came_from() {
    let (mut a, mut r1, _) = mesh();
    let idx = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    let dgs = a.pm.begin_handshake(idx, r1.ep, false, 0).unwrap();
    let PeerSessionState::Handshaking(hs) =
        std::mem::replace(&mut a.pm.peers[idx].state, PeerSessionState::Idle)
    else {
        panic!("a is handshaking");
    };
    let resp = resp_bytes(&r1.pm.on_udp(nat(), &dgs.last().unwrap().bytes, 0));
    let (_, payload) = hs.hs.read_response(&resp[0]).unwrap();
    let (cert, observed) = crate::handshake::parse_resp_payload(&payload);
    assert_eq!(observed, Some(nat()));
    assert_eq!(cert, r1.pm.membership.as_ref().unwrap().own_cert_bytes());
}

#[test]
fn two_peers_agreeing_publish_the_address_in_a_re_signed_record() {
    let (mut a, mut r1, mut r2) = mesh();
    let (eps, seq0) = own_endpoints(&a);
    assert!(eps.is_empty());
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert_eq!(
        own_endpoints(&a),
        (vec![], seq0),
        "one report is not enough"
    );
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    assert_eq!(own_endpoints(&a), (vec![nat()], seq0 + 1));
    // The root's directory learns it through gossip: its digest pull sees
    // the higher seq.
    let digest = a.pm.membership.as_mut().unwrap().tick_digest(0, false);
    let pull = r1
        .pm
        .membership
        .as_mut()
        .unwrap()
        .on_gossip(digest[0].clone(), now_secs());
    assert!(!pull.is_empty(), "r1 pulls a's newer record");
}

#[test]
fn one_lying_peer_publishes_nothing() {
    let (mut a, mut r1, mut r2) = mesh();
    let (_, seq0) = own_endpoints(&a);
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    // r2 claims a's address is somewhere else.
    assert!(dial(&mut a, &mut r2, "203.0.113.66:443", 10));
    assert_eq!(own_endpoints(&a), (vec![], seq0));
}

#[test]
fn a_private_observed_address_is_never_published() {
    let (mut a, mut r1, mut r2) = mesh();
    let (_, seq0) = own_endpoints(&a);
    // Same LAN: both roots see a's private address.
    assert!(dial(&mut a, &mut r1, "192.168.1.2:443", 0));
    assert!(dial(&mut a, &mut r2, "192.168.1.2:443", 10));
    assert_eq!(own_endpoints(&a), (vec![], seq0));
}

#[test]
fn advertise_overrides_the_learned_address() {
    let (mut a, mut r1, mut r2) = mesh();
    a.pm.membership.as_mut().unwrap().set_endpoints_fixed(true);
    let before = own_endpoints(&a);
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    assert_eq!(own_endpoints(&a), before);
}

#[test]
fn a_dropped_session_takes_its_report_with_it() {
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    let (_, seq) = own_endpoints(&a);
    let i = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    a.pm.drop_session(i, 20);
    assert_eq!(own_endpoints(&a), (vec![], seq + 1), "unpublished");
}

#[test]
fn a_report_outlives_a_session_that_ended_without_a_drop_by_stale_ms() {
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 0));
    // r2's session goes over the relay: its report is no longer refreshed.
    let i = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    a.pm.peers[i].relay = true;
    let stale = crate::reflexive::STALE_MS;
    a.pm.tick_reflexive(true, stale);
    assert_eq!(own_endpoints(&a).0, vec![nat()], "exactly STALE_MS old");
    a.pm.tick_reflexive(true, stale + 4_999);
    assert_eq!(own_endpoints(&a).0, vec![nat()], "the sweep is spaced");
    a.pm.tick_reflexive(true, stale + 5_000);
    assert_eq!(own_endpoints(&a).0, vec![], "expired");
    // r1's session is live: its report stays however old.
    assert_eq!(a.pm.reflexive.observers(), 1);
    assert!(a.pm.reflexive.has_report(&r1.kp.public));
}

#[test]
fn a_node_behind_nat_dials_a_second_root_to_learn_its_address() {
    let (mut a, mut r1, r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000);
    let r2_idx = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    assert!(
        matches!(a.pm.peers[r2_idx].state, PeerSessionState::Handshaking(_)),
        "a dials r2"
    );
    assert!(a.pm.tick_egress.iter().any(|d| d.dst == r2.ep));
    // Spaced: no new dial within super::gossip::LEARN_DIAL_MS, even with r2 idle again.
    a.pm.peers[r2_idx].state = PeerSessionState::Idle;
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000 + super::gossip::LEARN_DIAL_MS - 1);
    assert!(a.pm.tick_egress.is_empty());
    a.pm.tick_reflexive(true, 1_000 + super::gossip::LEARN_DIAL_MS);
    assert!(a.pm.tick_egress.iter().any(|d| d.dst == r2.ep));
}

#[test]
fn a_lying_root_does_not_stop_the_node_from_asking_another() {
    // Two reports that disagree are not an agreement: the node keeps
    // dialling roots that have not reported yet.
    let r1 = node(
        21,
        "203.0.113.1:443",
        vec!["203.0.113.1:443".parse().unwrap()],
        &[],
    );
    let r2 = node(
        22,
        "203.0.113.2:443",
        vec!["203.0.113.2:443".parse().unwrap()],
        &[],
    );
    let r3 = node(
        23,
        "203.0.113.3:443",
        vec!["203.0.113.3:443".parse().unwrap()],
        &[],
    );
    let mut a = node(
        24,
        "192.168.1.2:443",
        Vec::new(),
        &[(&r1, ()), (&r2, ()), (&r3, ())],
    );
    let (mut r1, mut r2, mut r3) = (r1, r2, r3);
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, "203.0.113.66:443", 0));
    assert_eq!(a.pm.reflexive.observers(), 2);
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000);
    assert!(
        a.pm.tick_egress.iter().any(|d| d.dst == r3.ep),
        "a asks r3, the one root that has not reported"
    );
    // r3 answers honestly: now two agree.
    let i = a.pm.index_of_pubkey(&r3.kp.public).unwrap();
    a.pm.peers[i].state = PeerSessionState::Idle;
    assert!(dial(&mut a, &mut r3, A_NAT, 2_000));
    assert_eq!(own_endpoints(&a).0, vec![nat()]);
}

#[test]
fn a_node_that_publishes_an_address_does_not_dial_to_learn() {
    let (mut a, mut r1, r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    a.pm.membership.as_mut().unwrap().set_endpoints_fixed(true);
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000);
    let i = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    assert!(matches!(a.pm.peers[i].state, PeerSessionState::Idle));
    assert!(a.pm.tick_egress.is_empty());
    // Nor without any session yet: the bootstrap dial covers that.
    let (mut b, _, _) = mesh();
    b.pm.tick_reflexive(false, 1_000);
    assert!(b.pm.tick_egress.is_empty());
}

#[test]
fn a_member_admitted_before_it_published_is_dialled_at_its_new_address() {
    let (mut a, _, _) = mesh();
    let b = generate_keypair();
    a.pm.admit_member(b.public, Vec::new(), 0);
    let i = a.pm.index_of_pubkey(&b.public).unwrap();
    let pkt = ipv6_pkt_to(a.pm.peers[i].addr);
    assert!(
        a.pm.on_tun(&pkt, 0).is_empty(),
        "no endpoint: nothing to dial"
    );
    // B's record now carries its learned NAT address.
    let b_nat: SocketAddr = "198.51.100.20:443".parse().unwrap();
    let rec = mk_record(&test_ca(), 77, b.public, vec![b_nat], 5);
    assert!(a
        .pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec, now_secs()));
    let out = a.pm.on_tun(&pkt, 1).to_vec();
    assert!(
        out.iter().any(|d| d.dst == b_nat),
        "a dials b's published address"
    );
    assert_eq!(a.pm.peers[i].endpoint, Some(b_nat));
    assert!(
        !a.pm.dial_candidates.contains_key(&b.public),
        "one endpoint: nothing to move through on retries"
    );
}

#[test]
fn only_shard_0_counts_reports() {
    let (mut a, r1, _) = mesh();
    let i = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    a.pm.set_shard_id(1);
    a.pm.learn_reflexive(i, Some(nat()), 0);
    assert_eq!(a.pm.reflexive.observers(), 0, "a worker shard ignores it");
    a.pm.set_shard_id(0);
    a.pm.learn_reflexive(i, Some(nat()), 0);
    assert_eq!(a.pm.reflexive.observers(), 1);
}

#[test]
fn an_empty_tracker_does_not_restart_the_sweep_spacing() {
    let (mut a, _, _) = mesh();
    a.pm.tick_reflexive(false, 60_000);
    assert_eq!(
        a.pm.reflexive_swept_ms, 0,
        "nothing to sweep: the next report is swept on the old spacing"
    );
}

/// `a` rekeys its session with `b` (spliced in as `drive_rekey_schedule`
/// would) and `b` answers out of band, presenting `cert` and reporting it
/// saw `a` at `observed`. Returns whether `a` moved to the new epoch.
fn rekey(
    a: &mut Node,
    b: &Node,
    cert: &[u8],
    observed: Option<&str>,
    via_relay: bool,
    now_ms: u64,
) -> bool {
    let idx = a.pm.index_of_pubkey(&b.kp.public).unwrap();
    let old = established_tag(&a.pm, idx).expect("a is in session with b");
    let (hs, init_pkt) = HandshakeState::start_initiator(
        &a.kp.private,
        &b.kp.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let PeerSessionState::Established(epochs) = &mut a.pm.peers[idx].state else {
        panic!("a is in session with b");
    };
    epochs.rekey = Some(crate::epoch::RekeyInFlight {
        hs,
        init_pkt: init_pkt.clone(),
        started_ms: now_ms,
        last_sent_ms: now_ms,
        retry_ms: 1_000,
        target: b.ep,
    });
    let observed = observed.map(|s| s.parse().unwrap());
    let payload = crate::handshake::frame_resp_payload(cert, observed);
    let (_, resp, _, _) =
        HandshakeState::start_responder(&b.kp.private, &init_pkt, &payload).unwrap();
    let _ = a.pm.rekey_resp_core(idx, &resp, now_ms, via_relay);
    established_tag(&a.pm, idx) != Some(old)
}

fn cert_of(n: &Node) -> Vec<u8> {
    n.pm.membership.as_ref().unwrap().own_cert_bytes()
}

#[test]
fn a_direct_rekey_refreshes_the_peers_report_and_a_relayed_one_does_not() {
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, "203.0.113.66:443", 0));
    assert_eq!(own_endpoints(&a).0, vec![], "no agreement yet");
    let r2_cert = cert_of(&r2);
    assert!(rekey(&mut a, &r2, &r2_cert, Some(A_NAT), true, 10));
    assert_eq!(
        own_endpoints(&a).0,
        vec![],
        "over the relay r2 saw the relay, not a"
    );
    assert!(rekey(&mut a, &r2, &r2_cert, Some(A_NAT), false, 20));
    assert_eq!(own_endpoints(&a).0, vec![nat()], "now r1 and r2 agree");
}

#[test]
fn a_rekey_admits_a_root_without_a_cert_but_not_a_member() {
    let (mut a, mut r1, _) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(rekey(&mut a, &r1, &[], None, false, 10), "roots are exempt");

    let mut b = node(
        14,
        "203.0.113.4:443",
        vec!["203.0.113.4:443".parse().unwrap()],
        &[],
    );
    a.pm.admit_member(b.kp.public, vec![b.ep], 0);
    assert!(dial(&mut a, &mut b, A_NAT, 0));
    assert!(
        !rekey(&mut a, &b, &[], None, false, 10),
        "a member must present a valid cert"
    );
    let b_cert = cert_of(&b);
    assert!(rekey(&mut a, &b, &b_cert, None, false, 20));
}

#[test]
fn a_relayed_handshake_admits_a_member_only_with_a_cert() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer = generate_keypair();
    let peer_sign = SigningKey::from_bytes(&[15u8; 32]);
    let mut peer_cert = Vec::new();
    mk_cert(&ca, peer.public, peer_sign.verifying_key().to_bytes()).encode(&mut peer_cert);
    for (cert, admitted) in [(Vec::new(), false), (peer_cert, true)] {
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) =
            pm_with_mock_rdv_and_membership(&local, &[cfg], membership_for(&ca, local.public));
        let idx = pm.index_of_pubkey(&peer.public).unwrap();
        let dgs = pm.begin_handshake(idx, mock_server(), true, 0).unwrap();
        let init = dgs
            .iter()
            .find_map(|d| match yip_rendezvous::decode(&d.bytes) {
                Some(yip_rendezvous::Message::RelaySend { payload, .. })
                    if payload.first() == Some(&(PacketType::HandshakeInit as u8)) =>
                {
                    Some(payload)
                }
                _ => None,
            })
            .expect("a relayed Init");
        let payload = crate::handshake::frame_resp_payload(&cert, Some(nat()));
        let (_, resp, _, _) =
            HandshakeState::start_responder(&peer.private, &init, &payload).unwrap();
        let _ = pm.on_udp(mock_server(), &relay_deliver(&peer, resp), 0);
        assert_eq!(
            matches!(pm.peers[idx].state, PeerSessionState::Established(_)),
            admitted,
            "cert presented: {admitted}"
        );
        assert_eq!(
            pm.reflexive.observers(),
            0,
            "an address reported over the relay is not counted"
        );
    }
}

#[test]
fn the_learn_dial_skips_a_root_that_reported_or_is_not_idle() {
    // r1 reported, then its session ended without a drop: it is Idle but
    // already counted, so a asks r2.
    let (mut a, mut r1, r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    let i1 = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    a.pm.peers[i1].state = PeerSessionState::Idle;
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000);
    assert!(a.pm.tick_egress.iter().all(|d| d.dst != r1.ep), "not r1");
    assert!(a.pm.tick_egress.iter().any(|d| d.dst == r2.ep), "r2");

    // r1 is in session but its report is gone: a live session is not
    // re-dialled, a asks r2.
    let (mut a, mut r1, r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    let i1 = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    let tag = established_tag(&a.pm, i1);
    a.pm.reflexive.forget(&r1.kp.public);
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000);
    assert_eq!(established_tag(&a.pm, i1), tag, "r1's session untouched");
    assert!(a.pm.tick_egress.iter().all(|d| d.dst != r1.ep), "not r1");
    assert!(a.pm.tick_egress.iter().any(|d| d.dst == r2.ep), "r2");
}

/// Admit member `b` with `endpoint`, ingest a record for it carrying
/// `published`, and refresh its endpoints from the directory.
fn refreshed(
    a: &mut Node,
    endpoint: Option<SocketAddr>,
    published: Vec<SocketAddr>,
) -> (usize, [u8; 32]) {
    let b = generate_keypair();
    a.pm.admit_member(b.public, endpoint.into_iter().collect(), 0);
    let i = a.pm.index_of_pubkey(&b.public).unwrap();
    let rec = mk_record(&test_ca(), 78, b.public, published, 5);
    assert!(a
        .pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec, now_secs()));
    a.pm.refresh_member_endpoints(i);
    (i, b.public)
}

#[test]
fn refresh_member_endpoints_fills_only_a_missing_endpoint() {
    let known: SocketAddr = "203.0.113.30:443".parse().unwrap();
    let newer: SocketAddr = "198.51.100.30:443".parse().unwrap();
    let (mut a, _, _) = mesh();
    let (i, _) = refreshed(&mut a, Some(known), vec![newer]);
    assert_eq!(
        a.pm.peers[i].endpoint,
        Some(known),
        "a known endpoint stays"
    );

    let (mut a, _, _) = mesh();
    let (i, _) = refreshed(&mut a, None, vec!["0.0.0.0:443".parse().unwrap()]);
    assert_eq!(
        a.pm.peers[i].endpoint, None,
        "an unspecified address is not dialled"
    );

    let (mut a, _, _) = mesh();
    let (i, _) = refreshed(&mut a, None, vec!["198.51.100.31:0".parse().unwrap()]);
    assert_eq!(a.pm.peers[i].endpoint, None, "port 0 is not dialled");

    let other: SocketAddr = "203.0.113.31:443".parse().unwrap();
    let (mut a, _, _) = mesh();
    let (i, pk) = refreshed(&mut a, None, vec![newer, other]);
    assert!(a.pm.peers[i].endpoint.is_some());
    assert_eq!(
        a.pm.dial_candidates.get(&pk).map(Vec::len),
        Some(2),
        "both endpoints are tried in turn"
    );
}
