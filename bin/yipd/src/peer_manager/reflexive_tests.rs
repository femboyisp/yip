//! #527: a mesh member learns its public (NAT) address from what its peers
//! report in their handshake responses, and publishes it once two agree.

use super::testutil::*;
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use yip_crypto::{generate_keypair, Keypair};
use yip_membership::record::{record_signing_body, sign as record_sign};
use yip_membership::RootSet;

mod name_tests;

/// What member A looks like from outside its NAT.
const A_NAT: &str = "198.51.100.10:443";

struct Node {
    pm: PeerManager,
    kp: Keypair,
    ep: SocketAddr,
}

fn node(seed: u8, ep: &str, own_eps: Vec<SocketAddr>, roots: &[(&Node, ())]) -> Node {
    node_with_pq_cert(seed, ep, own_eps, roots, false)
}

/// Like [`node`]; with `pq_cert`, its cert carries its ML-KEM encapsulation
/// key, as `yip-ca` issues it for a member with a `pq_public` key.
fn node_with_pq_cert(
    seed: u8,
    ep: &str,
    own_eps: Vec<SocketAddr>,
    roots: &[(&Node, ())],
    pq_cert: bool,
) -> Node {
    node_with_cert(seed, ep, own_eps, roots, false, |kp, cert| {
        if pq_cert {
            let (ek, _) =
                yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::default());
            cert.tags.push((
                yip_membership::cert::TAG_PQ_ENCAPS_KEY,
                ek.as_bytes().to_vec(),
            ));
        }
    })
}

/// Like [`node`], with its cert changed by `edit` (and signed again); with
/// `self_root`, the node is in its own root set too.
fn node_with_cert(
    seed: u8,
    ep: &str,
    own_eps: Vec<SocketAddr>,
    roots: &[(&Node, ())],
    self_root: bool,
    edit: impl FnOnce(&Keypair, &mut Cert),
) -> Node {
    let kp = generate_keypair();
    let ep: SocketAddr = ep.parse().unwrap();
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&[seed; 32]);
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp.public, (kp.private, [seed; 32]));
    let mut cert = mk_cert(&ca, kp.public, sign.verifying_key().to_bytes());
    edit(&kp, &mut cert);
    cert.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&cert))
        .to_bytes();
    let mut roots: Vec<_> = roots.iter().map(|(n, ())| (n.kp.public, n.ep)).collect();
    if self_root {
        roots.push((kp.public, ep));
    }
    let roots = RootSet {
        pq_keys: Default::default(),
        roots,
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
    // A frozen clock: each re-sign is exactly one seq up.
    crate::membership::TEST_SEQ_FLOOR.with(|c| c.set(Some(0)));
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
fn a_dropped_session_takes_its_report_with_it_after_a_grace_period() {
    // A frozen clock: each re-sign is exactly one seq up.
    crate::membership::TEST_SEQ_FLOOR.with(|c| c.set(Some(0)));
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    let (_, seq) = own_endpoints(&a);
    let i = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    a.pm.drop_session(i, 20);
    let grace = crate::reflexive::DROP_GRACE_MS;
    a.pm.tick_reflexive(false, 20 + grace);
    assert_eq!(
        own_endpoints(&a),
        (vec![nat()], seq),
        "a session that drops and comes back does not flap the record"
    );
    a.pm.tick_reflexive(false, 20 + grace + 5_000);
    assert_eq!(own_endpoints(&a), (vec![], seq + 1), "unpublished");
}

#[test]
fn a_dropped_session_that_comes_back_keeps_its_report() {
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    let i = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    a.pm.drop_session(i, 20);
    assert!(dial(&mut a, &mut r2, A_NAT, 30));
    a.pm.tick_reflexive(false, 30 + crate::reflexive::DROP_GRACE_MS + 5_000);
    assert_eq!(own_endpoints(&a).0, vec![nat()]);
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
        sent_us: 0,
        retry_ms: 1_000,
        target: b.ep,
        via_relay: false,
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
fn refresh_member_endpoints_follows_the_record() {
    let known: SocketAddr = "203.0.113.30:443".parse().unwrap();
    let newer: SocketAddr = "198.51.100.30:443".parse().unwrap();
    let (mut a, _, _) = mesh();
    let (i, _) = refreshed(&mut a, Some(known), vec![known]);
    assert_eq!(a.pm.peers[i].endpoint, Some(known), "the same record");
    let (mut a, _, _) = mesh();
    let (i, _) = refreshed(&mut a, Some(known), vec![newer]);
    assert_eq!(a.pm.peers[i].endpoint, Some(newer), "a republished record");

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

/// #527 review: a member admitted at X whose record is republished with Y
/// (it learned a new NAT address) is next dialled at Y.
#[test]
fn a_member_whose_record_moves_is_dialled_at_its_new_address() {
    let (mut a, _, _) = mesh();
    let b = generate_keypair();
    let x: SocketAddr = "198.51.100.40:443".parse().unwrap();
    let y: SocketAddr = "198.51.100.41:443".parse().unwrap();
    let rec = mk_record(&test_ca(), 79, b.public, vec![x], 5);
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(rec, now_secs()));
    a.pm.admit_member(b.public, vec![x], 0);
    let i = a.pm.index_of_pubkey(&b.public).unwrap();
    let pkt = ipv6_pkt_to(a.pm.peers[i].addr);
    assert!(a.pm.on_tun(&pkt, 0).iter().any(|d| d.dst == x));
    // The first handshake gets no answer and is given up; b's record moves.
    a.pm.peers[i].state = PeerSessionState::Idle;
    let rec = mk_record(&test_ca(), 79, b.public, vec![y], 6);
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(rec, now_secs()));
    let out = a.pm.on_tun(&pkt, 1).to_vec();
    assert!(out.iter().any(|d| d.dst == y), "dialled at the new address");
    assert_eq!(a.pm.peers[i].endpoint, Some(y));
}

/// #527 review: admission records the endpoints it dialled, so a record that
/// has not moved since is not re-applied over the peer's current endpoint.
#[test]
fn an_unchanged_record_is_not_reapplied_after_admission() {
    let (mut a, _, _) = mesh();
    let b = generate_keypair();
    let x: SocketAddr = "198.51.100.44:443".parse().unwrap();
    let w: SocketAddr = "198.51.100.45:443".parse().unwrap();
    let rec = mk_record(&test_ca(), 81, b.public, vec![x], 5);
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(rec, now_secs()));
    a.pm.admit_member(b.public, vec![x], 0);
    assert_eq!(a.pm.dir_endpoints.get(&b.public), Some(&vec![x]));
    let j = a.pm.index_of_pubkey(&b.public).unwrap();
    a.pm.set_endpoint(j, Some(w));
    a.pm.refresh_member_endpoints(j);
    assert_eq!(a.pm.peers[j].endpoint, Some(w), "record did not move");
    // A member admitted with no usable endpoint records nothing.
    let c = generate_keypair();
    a.pm.admit_member(c.public, Vec::new(), 0);
    assert!(!a.pm.dir_endpoints.contains_key(&c.public));
}

#[test]
fn the_directory_never_moves_a_configured_peer_a_root_or_a_live_session() {
    let y: SocketAddr = "198.51.100.42:443".parse().unwrap();
    // A root: its endpoint comes from the signed root set.
    let (mut a, mut r1, _) = mesh();
    let rec = mk_record(&test_ca(), 11, r1.kp.public, vec![y], 50);
    a.pm.membership
        .as_mut()
        .unwrap()
        .ingest_record(rec, now_secs());
    let i = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    a.pm.refresh_member_endpoints(i);
    assert_eq!(a.pm.peers[i].endpoint, Some(r1.ep), "root");
    // A live session.
    let b = generate_keypair();
    let x: SocketAddr = "198.51.100.43:443".parse().unwrap();
    a.pm.admit_member(b.public, vec![x], 0);
    let j = a.pm.index_of_pubkey(&b.public).unwrap();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    // Move r1's live session onto b's entry: b is now in session.
    let r = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    a.pm.peers[j].state = std::mem::replace(&mut a.pm.peers[r].state, PeerSessionState::Idle);
    let rec = mk_record(&test_ca(), 80, b.public, vec![y], 5);
    a.pm.membership
        .as_mut()
        .unwrap()
        .ingest_record(rec, now_secs());
    a.pm.refresh_member_endpoints(j);
    assert_eq!(a.pm.peers[j].endpoint, Some(x), "live session");
    // A configured peer.
    a.pm.peers[j].state = PeerSessionState::Idle;
    a.pm.peers[j].is_static = true;
    a.pm.refresh_member_endpoints(j);
    assert_eq!(a.pm.peers[j].endpoint, Some(x), "configured peer");
    a.pm.peers[j].is_static = false;
    a.pm.refresh_member_endpoints(j);
    assert_eq!(a.pm.peers[j].endpoint, Some(y), "an idle member moves");
}

#[test]
fn learn_address_false_counts_no_report_and_dials_no_root() {
    let (mut a, mut r1, r2) = mesh();
    a.pm.set_learn_address(false);
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert_eq!(a.pm.reflexive.observers(), 0);
    a.pm.tick_egress.clear();
    a.pm.tick_reflexive(true, 1_000);
    assert!(a.pm.tick_egress.iter().all(|d| d.dst != r2.ep));
}

/// Turning learning off (what a reload with `learn_address=false` does)
/// withdraws an address already published, not just future reports.
#[test]
fn turning_learning_off_unpublishes_the_learned_address() {
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 0));
    let (eps, seq) = own_endpoints(&a);
    assert_eq!(eps, vec![nat()]);
    a.pm.set_learn_address(false);
    let (eps, after) = own_endpoints(&a);
    assert!(eps.is_empty(), "withdrawn");
    assert!(after > seq, "in a re-signed record");
    assert_eq!(a.pm.reflexive.observers(), 0);
    assert!(a.pm.reflexive.agreed().is_empty());
}

#[test]
fn learn_address_is_configurable_and_on_by_default() {
    let base = "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
                local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
                peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
                peer_endpoint=127.0.0.1:51820\n\
                listen=127.0.0.1:51821\ndevice=yip0\n";
    let cfg = crate::config::Config::parse(base).unwrap();
    assert!(cfg.learn_address);
    let cfg = crate::config::Config::parse(&format!("{base}learn_address=false\n")).unwrap();
    assert!(!cfg.learn_address);
    let mut pm = test_peer_manager();
    crate::tunnel::configure_manager(&mut pm, &cfg, true).unwrap();
    assert!(!pm.learn_address);
}

/// With a root in the mesh, members alone cannot make an address agreed:
/// one reporter must be a root. A root and an admitted member do.
#[test]
fn an_admitted_members_report_counts_next_to_a_roots() {
    let (mut a, mut r1, _) = mesh();
    let mut b = node(
        16,
        "203.0.113.6:443",
        vec!["203.0.113.6:443".parse().unwrap()],
        &[],
    );
    let mut c = node(
        17,
        "203.0.113.7:443",
        vec!["203.0.113.7:443".parse().unwrap()],
        &[],
    );
    a.pm.admit_member(b.kp.public, vec![b.ep], 0);
    a.pm.admit_member(c.kp.public, vec![c.ep], 0);
    assert!(dial(&mut a, &mut b, A_NAT, 0));
    assert!(dial(&mut a, &mut c, A_NAT, 0));
    assert_eq!(
        a.pm.reflexive.observers(),
        2,
        "both members' reports are held"
    );
    assert_eq!(own_endpoints(&a).0, vec![], "but no root reported it");
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert_eq!(own_endpoints(&a).0, vec![nat()]);
}

/// With one root, two members agreeing still publish nothing (two
/// colluding members cannot plant an address); the root and one member do.
#[test]
fn with_one_root_two_members_alone_publish_nothing() {
    let mut r1 = node(
        11,
        "203.0.113.1:443",
        vec!["203.0.113.1:443".parse().unwrap()],
        &[],
    );
    let mut a = node(13, "192.168.1.2:443", Vec::new(), &[(&r1, ())]);
    let mut b = node(
        16,
        "203.0.113.6:443",
        vec!["203.0.113.6:443".parse().unwrap()],
        &[],
    );
    let mut c = node(
        17,
        "203.0.113.7:443",
        vec!["203.0.113.7:443".parse().unwrap()],
        &[],
    );
    a.pm.admit_member(b.kp.public, vec![b.ep], 0);
    a.pm.admit_member(c.kp.public, vec![c.ep], 0);
    assert!(dial(&mut a, &mut b, A_NAT, 0));
    assert!(dial(&mut a, &mut c, A_NAT, 0));
    assert_eq!(a.pm.reflexive.observers(), 2);
    assert_eq!(own_endpoints(&a).0, vec![], "two members, one root");
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert_eq!(own_endpoints(&a).0, vec![nat()], "the root agrees");
}

/// A node in its own root set never hears its own report: the mesh's only
/// root, behind NAT, still learns its address from two members.
#[test]
fn the_only_root_learns_its_address_from_members() {
    let mut r = node_with_cert(18, "192.168.1.3:443", Vec::new(), &[], true, |_, _| {});
    let mut b = node(
        19,
        "203.0.113.9:443",
        vec!["203.0.113.9:443".parse().unwrap()],
        &[],
    );
    let mut c = node(
        20,
        "203.0.113.10:443",
        vec!["203.0.113.10:443".parse().unwrap()],
        &[],
    );
    assert_eq!(r.pm.membership.as_ref().unwrap().roots().len(), 1);
    r.pm.admit_member(b.kp.public, vec![b.ep], 0);
    r.pm.admit_member(c.kp.public, vec![c.ep], 0);
    assert!(dial(&mut r, &mut b, A_NAT, 0));
    assert!(dial(&mut r, &mut c, A_NAT, 0));
    assert_eq!(own_endpoints(&r).0, vec![nat()]);
}

#[test]
fn a_member_that_fails_the_cert_check_contributes_nothing() {
    let (mut a, _, _) = mesh();
    let b = generate_keypair();
    a.pm.admit_member(b.public, vec!["203.0.113.8:443".parse().unwrap()], 0);
    let i = a.pm.index_of_pubkey(&b.public).unwrap();
    let dgs =
        a.pm.begin_handshake(i, a.pm.peers[i].endpoint.unwrap(), false, 0)
            .unwrap();
    // b answers with a cert from a CA a does not trust, and a report.
    let untrusted = SigningKey::from_bytes(&[99u8; 32]);
    let mut cert = Vec::new();
    mk_cert(&untrusted, b.public, [5u8; 32]).encode(&mut cert);
    let payload = crate::handshake::frame_resp_payload(&cert, Some(nat()));
    let (_, resp, _, _) =
        HandshakeState::start_responder(&b.private, &dgs.last().unwrap().bytes, &payload).unwrap();
    let _ = a.pm.on_udp("203.0.113.8:443".parse().unwrap(), &resp, 0);
    assert!(matches!(a.pm.peers[i].state, PeerSessionState::Idle));
    assert_eq!(a.pm.reflexive.observers(), 0);
}

/// An obfuscated handshake from a NATed member to a root whose cert carries
/// its PQ key, the Init arriving from `seen_as`. Returns both nodes and the
/// root's msg2 as sent (under the network key), with its type and body
/// length.
fn obf_msg2_from_pq_root(seen_as: &str) -> (Node, Node, Vec<u8>, u8, usize) {
    obf_msg2_from_root(seen_as, 0)
}

/// Like [`obf_msg2_from_pq_root`], the root's cert also advertising
/// `routes` IPv4 subnets (each makes it larger).
fn obf_msg2_from_root(seen_as: &str, routes: u8) -> (Node, Node, Vec<u8>, u8, usize) {
    let mut r1 = node_with_cert(
        18,
        "203.0.113.1:443",
        vec!["203.0.113.1:443".parse().unwrap()],
        &[],
        false,
        |kp, cert| {
            let (ek, _) =
                yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::default());
            cert.tags.push((
                yip_membership::cert::TAG_PQ_ENCAPS_KEY,
                ek.as_bytes().to_vec(),
            ));
            if routes > 0 {
                let subnets: Vec<_> = (0..routes)
                    .map(|i| (Ipv4Addr::new(10, 60, i, 0), 24))
                    .collect();
                cert.set_advertised_routes_v4(&subnets);
            }
        },
    );
    let mut a = node(19, "192.168.1.2:443", Vec::new(), &[(&r1, ())]);
    let psk = [0x42u8; 32];
    a.pm.set_obf_psk(Some(psk));
    r1.pm.set_obf_psk(Some(psk));
    let idx = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    let mut dgs = a.pm.begin_handshake(idx, r1.ep, false, 0).unwrap();
    a.pm.obf_egress(&mut dgs);
    let seen_as: SocketAddr = seen_as.parse().unwrap();
    let mut sent = Vec::new();
    for d in dgs {
        if let DispatchOut::Udp(e) | DispatchOut::Both(_, e) = r1.pm.on_udp(seen_as, &d.bytes, 0) {
            sent.extend(e.iter().map(|d| d.bytes.clone()));
        }
    }
    let key = yip_obf::derive_key(&psk);
    let (wire, ptype, body_len) = sent
        .into_iter()
        .find_map(|w| {
            let (ptype, body_len, _) = yip_obf::peek_strict(&key, &w)?;
            (ptype == PacketType::HandshakeResp as u8).then_some((w, ptype, body_len))
        })
        .expect("r1 answers with a msg2 under the network key");
    (a, r1, wire, ptype, body_len)
}

/// #527 review: the observed-address field must not push an obfuscated
/// msg2 past `OBF_MTU_BUDGET`, where it gets no padding and the network
/// key's wrapping can no longer be told apart (#472). With a PQ cert, an
/// IPv6 field would (1430 bytes); the root leaves it out.
#[test]
fn an_obfuscated_msg2_keeps_room_for_padding_with_an_ipv6_initiator() {
    let (_, r1, wire, ptype, body_len) = obf_msg2_from_pq_root("[2001:db8:1::10]:443");
    assert!(wire.len() <= OBF_MTU_BUDGET, "{} bytes", wire.len());
    assert!(r1.pm.obf_report_dropped_logged, "the drop is logged");
    assert!(
        obf_pad_max(ptype, body_len + 1) > 0,
        "room for padding: a {body_len}-byte msg2"
    );
}

/// A cert too large for an obfuscated msg2 to be padded anyway (a PQ key
/// and advertised routes): the address field costs no padding there, so it
/// stays, and the initiator still learns its address.
#[test]
fn an_obfuscated_msg2_past_the_budget_anyway_keeps_the_report() {
    let (mut a, r1, wire, ptype, body_len) = obf_msg2_from_root("[2606:4700::10]:443", 3);
    assert!(wire.len() > OBF_MTU_BUDGET, "{} bytes", wire.len());
    assert_eq!(obf_pad_max(ptype, body_len + 1), 0, "no padding either way");
    assert!(!r1.pm.obf_report_dropped_logged, "nothing dropped");
    let _ = a.pm.on_udp(r1.ep, &wire, 0);
    let i = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    assert!(matches!(
        a.pm.peers[i].state,
        PeerSessionState::Established(_)
    ));
    assert!(
        a.pm.reflexive.has_report(&r1.kp.public),
        "r1 reported a's address"
    );
}

/// The smaller IPv4 field still fits next to a PQ cert: the root reports it.
#[test]
fn an_obfuscated_msg2_still_reports_an_ipv4_address_that_fits() {
    let (mut a, r1, wire, ptype, body_len) = obf_msg2_from_pq_root(A_NAT);
    assert!(obf_pad_max(ptype, body_len + 1) > 0);
    let _ = a.pm.on_udp(r1.ep, &wire, 0);
    let i = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    assert!(matches!(
        a.pm.peers[i].state,
        PeerSessionState::Established(_)
    ));
    assert!(
        a.pm.reflexive.has_report(&r1.kp.public),
        "r1 reported a's address"
    );
}

/// #527 review: a peer added at runtime with an endpoint (`yipctl
/// add-peer`, a controller peer) keeps it when its directory record moves.
#[test]
fn the_directory_never_moves_a_runtime_added_peers_endpoint() {
    let y: SocketAddr = "198.51.100.44:443".parse().unwrap();
    let x: SocketAddr = "198.51.100.45:443".parse().unwrap();
    for ctrl in [false, true] {
        let (mut a, _, _) = mesh();
        let b = generate_keypair();
        a.pm.add_peer(PeerConfig {
            public_key: b.public,
            endpoint: (!ctrl).then_some(x),
            alias: None,
            kem: None,
            pq_public_key: None,
        })
        .unwrap();
        let i = a.pm.index_of_pubkey(&b.public).unwrap();
        if ctrl {
            // The controller set its endpoint after adding it.
            a.pm.ctrl_peers.insert(b.public);
            a.pm.set_endpoint(i, Some(x));
        }
        let rec = mk_record(&test_ca(), 81, b.public, vec![y], 5);
        assert!(a
            .pm
            .membership
            .as_mut()
            .unwrap()
            .ingest_record(rec, now_secs()));
        a.pm.refresh_member_endpoints(i);
        assert_eq!(a.pm.peers[i].endpoint, Some(x), "ctrl peer: {ctrl}");
    }
    // Added without an endpoint and not the controller's: the directory
    // supplies one.
    let (mut a, _, _) = mesh();
    let b = generate_keypair();
    a.pm.add_peer(PeerConfig {
        public_key: b.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    })
    .unwrap();
    let i = a.pm.index_of_pubkey(&b.public).unwrap();
    let rec = mk_record(&test_ca(), 82, b.public, vec![y], 5);
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(rec, now_secs()));
    a.pm.refresh_member_endpoints(i);
    assert_eq!(a.pm.peers[i].endpoint, Some(y));
}

/// A revoked or removed peer's report stops counting at once, with no
/// grace period.
#[test]
fn a_revoked_or_removed_peers_report_stops_counting_at_once() {
    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    let i = a.pm.index_of_pubkey(&r2.kp.public).unwrap();
    a.pm.revoke_session(i, 20);
    assert!(!a.pm.reflexive.has_report(&r2.kp.public));
    assert_eq!(own_endpoints(&a).0, vec![], "unpublished at once");

    let (mut a, mut r1, mut r2) = mesh();
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut r2, A_NAT, 10));
    a.pm.remove_peer(&r2.kp.public).unwrap();
    assert!(!a.pm.reflexive.has_report(&r2.kp.public));
    assert_eq!(own_endpoints(&a).0, vec![], "unpublished at once");
}

/// A member whose rekey Init carries a cert that no longer verifies
/// (expired) is revoked: its report goes at once.
#[test]
fn a_member_revoked_on_rekey_takes_its_report_at_once() {
    let (mut a, mut r1, _) = mesh();
    let mut b = node(
        20,
        "203.0.113.9:443",
        vec!["203.0.113.9:443".parse().unwrap()],
        &[],
    );
    a.pm.admit_member(b.kp.public, vec![b.ep], 0);
    assert!(dial(&mut a, &mut r1, A_NAT, 0));
    assert!(dial(&mut a, &mut b, A_NAT, 0));
    assert!(a.pm.reflexive.has_report(&b.kp.public));
    let i = a.pm.index_of_pubkey(&b.kp.public).unwrap();
    let init = rekey_init_with_payload(&a.pm, i, &expired_cert_bytes(&a.pm, i));
    let _ = a.pm.on_udp(b.ep, &init, 200_000);
    assert!(matches!(a.pm.peers[i].state, PeerSessionState::Idle));
    assert!(!a.pm.reflexive.has_report(&b.kp.public));
}

#[test]
fn resp_pkt_len_is_the_length_start_responder_produces() {
    let r = generate_keypair();
    let i = generate_keypair();
    let (_, init) = HandshakeState::start_initiator(
        &i.private,
        &r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    for n in [0usize, 9, 1349] {
        let payload = vec![7u8; n];
        let (_, resp, _, _) = HandshakeState::start_responder(&r.private, &init, &payload).unwrap();
        assert_eq!(resp.len(), crate::handshake::resp_pkt_len(n));
    }
}

/// Without obfuscation there is no padding to keep: a PQ cert and an IPv6
/// address still carry the report.
#[test]
fn a_plain_msg2_reports_an_ipv6_address_next_to_a_pq_cert() {
    let mut r1 = node_with_pq_cert(
        21,
        "203.0.113.1:443",
        vec!["203.0.113.1:443".parse().unwrap()],
        &[],
        true,
    );
    let mut a = node(22, "192.168.1.2:443", Vec::new(), &[(&r1, ())]);
    let idx = a.pm.index_of_pubkey(&r1.kp.public).unwrap();
    let dgs = a.pm.begin_handshake(idx, r1.ep, false, 0).unwrap();
    let seen_as: SocketAddr = "[2606:4700::10]:443".parse().unwrap();
    let mut resp = Vec::new();
    for d in dgs {
        resp.extend(resp_bytes(&r1.pm.on_udp(seen_as, &d.bytes, 0)));
    }
    let wire = resp.first().expect("r1 answers");
    assert!(obf_pad_max(wire[0], wire.len()) == 0, "past the obf budget");
    let _ = a.pm.on_udp(r1.ep, wire, 0);
    assert!(a.pm.reflexive.has_report(&r1.kp.public));
}

// ── Mesh IPv4 ownership (security): the newest cert owns an address ─────

/// A record for `pk`, signed with `[seed; 32]`, whose cert (issued at
/// `not_before`) claims mesh IPv4 `v4`.
fn v4_record(pk: [u8; 32], seed: u8, v4: Ipv4Addr, not_before: u64) -> yip_membership::Record {
    v4_record_seq(pk, seed, v4, not_before, 1)
}

fn v4_record_seq(
    pk: [u8; 32],
    seed: u8,
    v4: Ipv4Addr,
    not_before: u64,
    seq: u64,
) -> yip_membership::Record {
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&[seed; 32]);
    let mut cert = mk_cert(&ca, pk, sign.verifying_key().to_bytes());
    cert.not_before = not_before;
    cert.set_node_ipv4(v4, 24);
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
    let body = record_signing_body(&r);
    r.sig = record_sign(&body, &sign.to_bytes());
    r
}

/// The old holder of a reassigned IPv4 still has a valid cert. A handshake
/// with it installs its advertised routes but not that address, and an
/// address route it got before the newer cert arrived is withdrawn once
/// the newer cert is in the directory.
#[test]
fn a_superseded_cert_does_not_route_its_old_mesh_ipv4() {
    let (mut a, _, _) = mesh();
    let v4 = Ipv4Addr::new(10, 99, 0, 7);
    let subnet = (Ipv4Addr::new(10, 50, 0, 0), 24);
    let old_pk = [30u8; 32];
    let new_pk = [31u8; 32];
    let mut old = v4_record(old_pk, 90, v4, 100);
    old.cert.set_advertised_routes_v4(&[subnet]);
    let ca = test_ca();
    old.cert.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&old.cert))
        .to_bytes();
    let body = record_signing_body(&old);
    old.sig = record_sign(&body, &[90u8; 32]);
    let old_cert = old.cert.clone();

    // Only the old holder is known: its handshake routes the address.
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(old, now_secs()));
    a.pm.install_cert_routes(old_pk, &old_cert);
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(v4), Some(old_pk));

    // The newer cert arrives: the old holder's address route goes.
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(v4_record(new_pk, 91, v4, 200), now_secs()));
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(v4), None);
    assert_eq!(
        a.pm.route_table_v4.cert_routes_for(&old_pk),
        vec![subnet],
        "its own subnet stays"
    );

    // A fresh handshake with the superseded cert does not bring it back.
    a.pm.install_cert_routes(old_pk, &old_cert);
    assert_eq!(a.pm.route_table_v4.lookup(v4), None);
    assert_eq!(a.pm.route_table_v4.cert_routes_for(&old_pk), vec![subnet]);
    // Nor does a sibling shard's copy of its routes.
    assert_eq!(
        a.pm.owned_v4_routes(&old_pk, vec![(v4, 32), subnet]),
        vec![subnet]
    );
    assert_eq!(
        a.pm.owned_v4_routes(&new_pk, vec![(v4, 32)]),
        vec![(v4, 32)]
    );
}

/// The new holder already has a session when its cert reaches the
/// directory: it gets the address route, taken from the old holder.
#[test]
fn the_new_owner_of_a_mesh_ipv4_gets_its_route_when_its_cert_arrives() {
    let (mut a, mut r1, _) = mesh();
    assert!(dial(&mut a, &mut r1, "203.0.113.1:443", 0));
    let v4 = Ipv4Addr::new(10, 99, 0, 7);
    let old_pk = [30u8; 32];
    let old = v4_record(old_pk, 90, v4, 100);
    let old_cert = old.cert.clone();
    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(old, now_secs()));
    a.pm.install_cert_routes(old_pk, &old_cert);
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(v4), Some(old_pk));

    let m = a.pm.membership.as_mut().unwrap();
    assert!(m.ingest_record(v4_record_seq(r1.kp.public, 11, v4, 200, 100), now_secs()));
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(v4), Some(r1.kp.public));
    assert!(a.pm.route_table_v4.cert_routes_for(&old_pk).is_empty());
    // Nothing changed since: a second pass is a no-op.
    a.pm.reconcile_v4_owners();
    assert_eq!(
        a.pm.route_table_v4.cert_routes_for(&r1.kp.public),
        vec![(v4, 32)]
    );
}

// ── Every handshake path filters a superseded cert's mesh IPv4 ──────────

const CLAIMED_V4: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 9);

/// Observer `a` (with a mock relay) and member `m`, whose cert (issued at
/// 150) claims [`CLAIMED_V4`]. `a`'s directory holds `m`'s record and a
/// rival record claiming the same address, issued at `rival_not_before`:
/// before 150 `m` owns the address, after it `m`'s cert is superseded.
fn claimed_v4_pair(rival_not_before: u64) -> (Node, Node) {
    let (mut a, m) = claimed_v4_dir(rival_not_before);
    a.pm.admit_member(m.kp.public, vec![m.ep], 0);
    (a, m)
}

/// The rival's key in [`claimed_v4_pair`].
const RIVAL_PK: [u8; 32] = [43u8; 32];

/// [`claimed_v4_pair`] before `a` admits `m`.
fn claimed_v4_dir(rival_not_before: u64) -> (Node, Node) {
    let mut a = node(
        41,
        "203.0.113.41:443",
        vec!["203.0.113.41:443".parse().unwrap()],
        &[],
    );
    a.pm.add_relay(
        mock_server().to_string(),
        Box::new(MockRdv {
            server: mock_server(),
            sent: Default::default(),
        }),
    );
    let m = node_with_cert(
        42,
        "203.0.113.42:443",
        vec!["203.0.113.42:443".parse().unwrap()],
        &[],
        false,
        |_, cert| {
            cert.not_before = 150;
            cert.set_node_ipv4(CLAIMED_V4, 24);
        },
    );
    let m_record = own_record(&m);
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(m_record, now_secs()));
    assert!(dir.ingest_record(
        v4_record(RIVAL_PK, 43, CLAIMED_V4, rival_not_before),
        now_secs()
    ));
    (a, m)
}

fn own_record(n: &Node) -> yip_membership::Record {
    let m = n.pm.membership.as_ref().unwrap();
    m.record_for(&n.kp.public).unwrap().clone()
}

/// Whether `a` routes [`CLAIMED_V4`] to `m`.
fn routes_claimed_v4(a: &Node, m: &Node) -> bool {
    a.pm.route_table_v4.lookup(CLAIMED_V4) == Some(m.kp.public)
}

/// `a` and `m` establish directly, `a`'s routes to `m` are cleared (so
/// only the rekey can bring them back), and `a` rekeys. Returns whether
/// the rekey routed [`CLAIMED_V4`] to `m`.
fn rekey_routes_claimed_v4(rival_not_before: u64) -> bool {
    let (mut a, mut m) = claimed_v4_pair(rival_not_before);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    a.pm.route_table_v4.remove_peer(&m.kp.public);
    assert!(!routes_claimed_v4(&a, &m));
    let hex: String = m.kp.public.iter().map(|b| format!("{b:02x}")).collect();
    a.pm.tick_egress.clear();
    a.pm.trigger_rekey(&hex, 1_000).expect("a rekeys");
    let init = std::mem::take(&mut a.pm.tick_egress);
    assert!(!init.is_empty());
    let mut resp = Vec::new();
    for d in init {
        resp = resp_bytes(&m.pm.on_udp(a.ep, &d.bytes, 1_000));
    }
    let resp = resp.first().expect("m answers the rekey").clone();
    let _ = a.pm.on_udp(m.ep, &resp, 1_000);
    let i = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    let PeerSessionState::Established(ref epochs) = a.pm.peers[i].state else {
        panic!("a stays established");
    };
    assert!(epochs.rekey.is_none(), "the rekey completed");
    routes_claimed_v4(&a, &m)
}

#[test]
fn a_rekey_routes_a_mesh_ipv4_only_for_its_owner() {
    assert!(rekey_routes_claimed_v4(100), "m owns the address");
    assert!(!rekey_routes_claimed_v4(200), "m's cert is superseded");
}

/// `m` reaches `a` only through the relay: `a` answers `m`'s relayed Init
/// as the responder. Returns whether that routed [`CLAIMED_V4`] to `m`.
fn relayed_init_routes_claimed_v4(rival_not_before: u64) -> bool {
    let (mut a, mut m) = claimed_v4_pair(rival_not_before);
    m.pm.admit_member(a.kp.public, vec![a.ep], 0);
    let i = m.pm.index_of_pubkey(&a.kp.public).unwrap();
    let init = m.pm.begin_handshake(i, a.ep, false, 0).unwrap();
    let mut out = None;
    for d in init {
        out = Some(has_relayed_handshake_resp(&a.pm.on_udp(
            mock_server(),
            &relay_deliver(&m.kp, d.bytes),
            0,
        )));
    }
    assert_eq!(out, Some(true), "a answers through the relay");
    let j = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    assert!(established_tag(&a.pm, j).is_some());
    assert!(a.pm.peers[j].relay);
    routes_claimed_v4(&a, &m)
}

#[test]
fn a_relayed_init_routes_a_mesh_ipv4_only_for_its_owner() {
    assert!(relayed_init_routes_claimed_v4(100), "m owns the address");
    assert!(
        !relayed_init_routes_claimed_v4(200),
        "m's cert is superseded"
    );
}

/// `a` dials `m`, whose response comes back through the relay: `a`
/// completes as the initiator. Returns whether that routed
/// [`CLAIMED_V4`] to `m`.
fn relayed_resp_routes_claimed_v4(rival_not_before: u64) -> bool {
    let (mut a, mut m) = claimed_v4_pair(rival_not_before);
    let i = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    let init = a.pm.begin_handshake(i, m.ep, false, 0).unwrap();
    let mut resp = Vec::new();
    for d in init {
        resp = resp_bytes(&m.pm.on_udp(a.ep, &d.bytes, 0));
    }
    let resp = resp.first().expect("m answers").clone();
    let _ = a.pm.on_udp(mock_server(), &relay_deliver(&m.kp, resp), 0);
    assert!(established_tag(&a.pm, i).is_some());
    assert!(a.pm.peers[i].relay);
    routes_claimed_v4(&a, &m)
}

#[test]
fn a_relayed_resp_routes_a_mesh_ipv4_only_for_its_owner() {
    assert!(relayed_resp_routes_claimed_v4(100), "m owns the address");
    assert!(
        !relayed_resp_routes_claimed_v4(200),
        "m's cert is superseded"
    );
}

/// Shard 0 (`a`, with the directory) and a worker shard, which has none:
/// it takes `m`'s routes from shard 0's epoch message, and later route
/// changes from shard 0's `CertRoutesV4`.
fn shard0_and_worker(rival_not_before: u64) -> (Node, Node, PeerManager) {
    let (mut a, mut m) = claimed_v4_pair(rival_not_before);
    a.pm.set_num_shards(2);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    let mut worker = PeerManager::new(
        a.kp.private,
        a.kp.public,
        &[PeerConfig {
            public_key: m.kp.public,
            endpoint: Some(m.ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    worker.set_shard_id(1);
    worker.set_num_shards(2);
    // A sharded shard 0 queues its epochs in the ordered stream.
    let epochs: Vec<_> =
        a.pm.drain_shard_msgs()
            .filter_map(|m| match m {
                crate::sharding::ShardMsg::SessionEpoch(e) => Some(e),
                _ => None,
            })
            .collect();
    assert!(!epochs.is_empty());
    for e in &epochs {
        worker.install_shard_epoch(e, 10);
    }
    (a, m, worker)
}

/// Deliver shard 0's queued messages to the worker, as the loop does.
fn to_worker(a: &mut Node, worker: &mut PeerManager) {
    let msgs: Vec<_> = a.pm.drain_shard_msgs().collect();
    for msg in msgs {
        if let crate::sharding::ShardMsg::CertRoutesV4 {
            peer_pk,
            routes,
            withheld,
        } = msg
        {
            worker.set_shard_cert_routes(peer_pk, routes, withheld);
        }
    }
}

#[test]
fn a_worker_shard_routes_a_mesh_ipv4_only_while_shard_0_does() {
    // Superseded from the start: shard 0 never routed the address to `m`,
    // so neither does the worker.
    let (a, m, worker) = shard0_and_worker(200);
    assert_ne!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
    assert_ne!(worker.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));

    // `m` owns it, then a newer lease reaches shard 0's directory: shard 0
    // withdraws the route and tells the worker, which withdraws it too.
    let (mut a, m, mut worker) = shard0_and_worker(100);
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
    let dir = a.pm.membership.as_mut().unwrap();
    let newer = v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 300, 2);
    assert!(dir.ingest_record(newer, now_secs()));
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
    to_worker(&mut a, &mut worker);
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), None);
    // A single-shard node has no workers to tell.
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 300, 2), now_secs()));
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    assert!(!a
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::CertRoutesV4 { .. })));
}

/// Shard 0 withdraws `m`'s address while the worker's queue is full: the
/// withdrawal is owed, in order, and reaches the worker once its queue
/// drains, though shard 0's directory does not change again; a newer set
/// for the same peer replaces it rather than following it.
#[test]
fn a_cert_routes_withdrawal_on_a_full_worker_queue_is_owed() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let (mut a, m, mut worker) = shard0_and_worker(100);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [Some(tx)];
    share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    while tx[0]
        .as_ref()
        .unwrap()
        .push(ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}

    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 300, 2), now_secs()));
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    share_with_shards(&mut a.pm, &tx);
    // Something else owed in between, which the newer set must not take.
    a.pm.shard_msgs.push(ShardMsg::EpochConfirmed {
        peer_pk: m.kp.public,
        conn_tag: 9,
        direct: true,
    });
    // A second set for the same peer while the first is owed.
    a.pm.shard_msgs.push(ShardMsg::CertRoutesV4 {
        peer_pk: m.kp.public,
        routes: Vec::new(),
        withheld: true,
    });
    share_with_shards(&mut a.pm, &tx);
    while let Some(msg) = rx.pop() {
        assert!(matches!(msg, ShardMsg::SessionDropped(_)), "{msg:?}");
    }
    assert_eq!(
        worker.route_table_v4.lookup(CLAIMED_V4),
        Some(m.kp.public),
        "the worker has not heard yet"
    );

    share_with_shards(&mut a.pm, &tx);
    let got: Vec<_> = std::iter::from_fn(|| rx.pop()).collect();
    let sets = got
        .iter()
        .filter(|m| matches!(m, ShardMsg::CertRoutesV4 { .. }))
        .count();
    assert_eq!(sets, 1, "{got:?}");
    let confirm = got
        .iter()
        .position(|m| matches!(m, ShardMsg::EpochConfirmed { conn_tag: 9, .. }))
        .expect("the confirmation is still owed");
    let set = got
        .iter()
        .position(|m| matches!(m, ShardMsg::CertRoutesV4 { .. }))
        .unwrap();
    assert!(confirm < set, "the newer set goes last: {got:?}");
    for msg in &got {
        crate::sharding::apply_peer_msg(&mut worker, msg, 0);
    }
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), None);
    share_with_shards(&mut a.pm, &tx);
    assert!(rx.pop().is_none(), "once delivered, not sent again");
}

/// An IPv4 packet from `a` to `dst`.
fn ipv4_pkt_to(dst: Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[3] = 28;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 99, 0, 1]);
    p[16..20].copy_from_slice(&dst.octets());
    p
}

/// `a` sends to [`CLAIMED_V4`] before it knows any peer: the directory
/// resolves the address and installs its `/32` ahead of the handshake.
/// Returns the peer it routes to.
fn pre_handshake_route(rival_not_before: u64) -> (Option<[u8; 32]>, [u8; 32]) {
    let (mut a, m) = claimed_v4_dir(rival_not_before);
    assert!(a.pm.peers.is_empty());
    let _ = a.pm.on_tun(&ipv4_pkt_to(CLAIMED_V4), 0);
    (a.pm.route_table_v4.lookup(CLAIMED_V4), m.kp.public)
}

#[test]
fn the_pre_handshake_route_goes_to_the_owner_not_a_superseded_holder() {
    let (routed, m) = pre_handshake_route(100);
    assert_eq!(routed, Some(m), "m owns the address");
    let (routed, m) = pre_handshake_route(200);
    assert_ne!(routed, Some(m), "m's cert is superseded");
    assert_eq!(routed, Some(RIVAL_PK), "the newer cert's holder gets it");
}

/// The owner of a mesh IPv4 lets its cert expire. In a converged mesh no
/// record arrives to sweep it out, only digests: the gossip tick evicts it
/// on its own, the address goes to the remaining claimant, and the expired
/// holder's route is withdrawn. Nothing else is ingested.
#[test]
fn an_expired_owner_loses_its_mesh_ipv4_on_the_gossip_tick() {
    let wall = now_secs();
    let mut a = node(
        44,
        "203.0.113.44:443",
        vec!["203.0.113.44:443".parse().unwrap()],
        &[],
    );
    let mut n = node_with_cert(
        45,
        "203.0.113.45:443",
        vec!["203.0.113.45:443".parse().unwrap()],
        &[],
        false,
        |_, cert| {
            cert.not_before = 150;
            cert.not_after = wall + 100;
            cert.set_node_ipv4(CLAIMED_V4, 24);
        },
    );
    let n_record = own_record(&n);
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(n_record, wall));
    assert!(dir.ingest_record(v4_record(RIVAL_PK, 43, CLAIMED_V4, 100), wall));
    a.pm.admit_member(n.kp.public, vec![n.ep], 0);
    assert!(dial(&mut a, &mut n, "203.0.113.44:443", 0));
    assert!(routes_claimed_v4(&a, &n));
    let _ = a.pm.tick(1_000);
    assert!(routes_claimed_v4(&a, &n), "still valid: unchanged");

    let expired = wall + 100 + crate::membership::clock_skew_secs() + 1;
    TEST_WALL_SECS.with(|c| c.set(Some(expired)));
    let _ = a.pm.tick(1_000_000);
    let m = a.pm.membership.as_ref().unwrap();
    assert!(m.record_for(&n.kp.public).is_none(), "evicted");
    assert_eq!(
        m.v4_claim(&CLAIMED_V4),
        crate::membership::V4Claim::Owner(RIVAL_PK)
    );
    assert!(!routes_claimed_v4(&a, &n), "its route is withdrawn");
}

/// A peer discovered through the mesh is then put in the config file with
/// an endpoint: after the reload it is a static peer, dialled at that
/// endpoint only; its directory candidates no longer rotate the retries,
/// and a later reload without it removes it.
#[test]
fn a_reload_that_configures_a_discovered_peer_pins_its_endpoint() {
    let (mut a, _, _) = mesh();
    let b = generate_keypair();
    let y1: SocketAddr = "198.51.100.50:443".parse().unwrap();
    let y2: SocketAddr = "198.51.100.51:443".parse().unwrap();
    let x: SocketAddr = "198.51.100.60:443".parse().unwrap();
    a.pm.admit_member(b.public, vec![y1, y2], 0);
    assert!(a.pm.dial_candidates.contains_key(&b.public));

    let dir = std::env::temp_dir().join(format!("yipd-reload-pin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("yipd.conf");
    let hex = |b: &[u8]| crate::config::hex_encode(b);
    // Another configured peer, so the config stays valid without b.
    let base = format!(
        "local_private={}\nlocal_public={}\nlisten=127.0.0.1:{}\ndevice=yip0\n\
         [peer]\npublic_key={}\nendpoint=198.51.100.70:443\n",
        hex(&a.kp.private),
        hex(&a.kp.public),
        a.pm.listen_port,
        hex(&[0x77; 32])
    );
    let with_b = format!(
        "{base}[peer]\npublic_key={}\nendpoint={x}\n",
        hex(&b.public)
    );
    std::fs::write(&conf, &with_b).unwrap();
    // The controller held b: the config file takes it from the controller.
    adopt_by_hand(&mut a.pm, b.public, "192.0.2.10:443".parse().unwrap());
    let report = a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    assert_eq!(report.preserved_peers, 1, "b, already known");
    assert!(!a.pm.is_ctrl_peer(&b.public));
    assert!(!a.pm.ctrl_routes_v4.contains_key(&b.public));
    assert!(
        a.pm.ctrl_desired_routes()
            .contains(&crate::ctrl_routes::Route::v6(node_addr(&b.public), 128)),
        "a static peer keeps its /128"
    );
    let i = a.pm.index_of_pubkey(&b.public).unwrap();
    assert!(a.pm.peers[i].is_static);
    assert!(a.pm.peers[i].configured_endpoint);
    assert_eq!(a.pm.peers[i].endpoint, Some(x));
    assert!(!a.pm.dial_candidates.contains_key(&b.public));
    assert!(!a.pm.dir_endpoints.contains_key(&b.public));

    // Even with candidates left over, a retry keeps the configured one.
    a.pm.dial_candidates.insert(b.public, vec![y1, y2]);
    let _ = a.pm.begin_handshake(i, x, false, 0).unwrap();
    let mut targets = Vec::new();
    for n in 1..4 {
        if let Some(out) = a.pm.tick(n * (HANDSHAKE_RETRY_MS + 1)) {
            targets.extend(out.iter().map(|d| d.dst));
        }
        if let PeerSessionState::Handshaking(ref h) = a.pm.peers[i].state {
            targets.push(h.target);
        }
    }
    assert!(!targets.is_empty());
    assert!(targets.iter().all(|t| *t != y1 && *t != y2), "{targets:?}");
    assert_eq!(a.pm.peers[i].endpoint, Some(x));

    std::fs::write(&conf, &base).unwrap();
    a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    assert!(
        a.pm.index_of_pubkey(&b.public).is_none(),
        "removed with the config"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The controller's listing of `n`: its real cert, and an endpoint of the
/// controller's own.
fn ctrl_listing(n: &Node) -> yip_proto::ctrl::CtrlPeer {
    let mut cert = Vec::new();
    own_record(n).cert.encode(&mut cert);
    yip_proto::ctrl::CtrlPeer {
        node_id: crate::config::hex_encode(&n.kp.public[..8]),
        name: Some("from-ctrl".into()),
        public_key: crate::config::hex_encode(&n.kp.public),
        sign_pubkey: crate::config::hex_encode(&[0; 32]),
        pq_public_key: None,
        cert_hex: Some(crate::config::hex_encode(&cert)),
        endpoint: Some("192.0.2.10:443".into()),
        ipv4: None,
        ipv6: format!("{}/128", node_addr(&n.kp.public)),
        routes_v4: Vec::new(),
        routes_v6: Vec::new(),
        online: true,
    }
}

fn ctrl_delta(
    full: bool,
    upsert: Vec<yip_proto::ctrl::CtrlPeer>,
    remove: Vec<String>,
) -> yip_proto::ctrl::NetmapDelta {
    yip_proto::ctrl::NetmapDelta {
        rev: 1,
        full_snapshot: full,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: upsert,
        remove_peers: remove,
        keepalive: false,
        relays: None,
        dns: None,
    }
}

/// `a`'s view of peer `b`: (endpoint, established).
fn peer_view(a: &Node, b: &Node) -> Option<(Option<SocketAddr>, bool)> {
    let i = a.pm.index_of_pubkey(&b.kp.public)?;
    let p = &a.pm.peers[i];
    Some((
        p.endpoint,
        matches!(p.state, PeerSessionState::Established(_)),
    ))
}

/// The controller lists `b`, then removes it, then sends a snapshot without
/// it. Returns what `a` saw of `b` after the listing and at the end.
fn listed_then_dropped(a: &mut Node, b: &Node) -> [Option<(Option<SocketAddr>, bool)>; 2] {
    let _ =
        a.pm.apply_netmap_delta(&ctrl_delta(false, vec![ctrl_listing(b)], vec![]));
    let listed = peer_view(a, b);
    let hex = crate::config::hex_encode(&b.kp.public);
    let _ =
        a.pm.apply_netmap_delta(&ctrl_delta(false, vec![], vec![hex]));
    let _ = a.pm.apply_netmap_delta(&ctrl_delta(true, vec![], vec![]));
    [listed, peer_view(a, b)]
}

/// A root of the signed root set is never the controller's: listing it
/// changes nothing, and dropping it does not end its session.
#[test]
fn the_controller_neither_takes_over_nor_removes_a_root() {
    let (mut a, mut r1, _r2) = mesh();
    assert!(dial(&mut a, &mut r1, "192.0.2.50:443", 0));
    let before = peer_view(&a, &r1);
    assert_eq!(before, Some((Some(r1.ep), true)));
    let [listed, after] = listed_then_dropped(&mut a, &r1);
    assert!(!a.pm.is_ctrl_peer(&r1.kp.public));
    assert_eq!(listed, before, "not taken over");
    assert_eq!(after, before, "kept, with its session and address");
}

/// A peer added through the control socket without an endpoint is the
/// operator's: the controller neither takes it over nor removes it.
#[test]
fn the_controller_leaves_an_endpointless_operator_peer_alone() {
    let mut a = node(
        46,
        "203.0.113.46:443",
        vec!["203.0.113.46:443".parse().unwrap()],
        &[],
    );
    let mut b = node(
        47,
        "203.0.113.47:443",
        vec!["203.0.113.47:443".parse().unwrap()],
        &[],
    );
    let resp = crate::control::dispatch_cmd(
        &mut a.pm,
        yip_proto::control::ControlCmd::AddPeer {
            public_key: crate::config::hex_encode(&b.kp.public),
            endpoint: None,
            transport: None,
            alias: Some("mine".into()),
            pq_public_key: None,
        },
        "yip0",
        std::time::Instant::now(),
    );
    assert!(format!("{resp:?}").contains("peer added"), "{resp:?}");
    assert!(dial(&mut a, &mut b, "203.0.113.46:443", 0));
    let before = peer_view(&a, &b);
    let [listed, after] = listed_then_dropped(&mut a, &b);
    assert!(!a.pm.is_ctrl_peer(&b.kp.public));
    assert_eq!(listed, before, "not taken over");
    assert_eq!(after, before, "kept, with its session and address");
    let i = a.pm.index_of_pubkey(&b.kp.public).unwrap();
    assert_eq!(a.pm.peers[i].alias.as_deref(), Some("mine"));

    // Removed by the operator, it is no longer theirs: a mesh member the
    // controller may then take over.
    a.pm.remove_peer(&b.kp.public).unwrap();
    assert!(!a.pm.operator_peers.contains(&b.kp.public));
}

/// A peer only discovered through the mesh is taken over (the controller's
/// endpoint, with the session moving to it), and when the controller drops
/// it the peer and its session stay: only the controller's state goes.
#[test]
fn a_peer_the_controller_took_over_keeps_its_session_when_dropped() {
    let mut a = node(
        48,
        "203.0.113.48:443",
        vec!["203.0.113.48:443".parse().unwrap()],
        &[],
    );
    let mut d = node(
        49,
        "203.0.113.49:443",
        vec!["203.0.113.49:443".parse().unwrap()],
        &[],
    );
    a.pm.admit_member(d.kp.public, vec![d.ep], 0);
    assert!(dial(&mut a, &mut d, "203.0.113.48:443", 0));
    let ctrl_ep: SocketAddr = "192.0.2.10:443".parse().unwrap();
    let [listed, after] = listed_then_dropped(&mut a, &d);
    assert_eq!(listed, Some((Some(ctrl_ep), true)), "taken over");
    let i = a.pm.index_of_pubkey(&d.kp.public).unwrap();
    let PeerSessionState::Established(ref mut epochs) = a.pm.peers[i].state else {
        panic!("d's session ended");
    };
    let dg = epochs
        .current_mut()
        .on_tun_packet(&[0x60, 0, 0, 0, 0, 0, 0, 64], 1)
        .to_vec();
    assert_eq!(dg[0].dst, ctrl_ep, "the session sends to it");
    assert_eq!(after, listed, "kept, with its session");
    assert!(!a.pm.is_ctrl_peer(&d.kp.public));
    assert!(
        !a.pm.peers[i].configured_endpoint,
        "discovery moves it again"
    );
}

/// Make `pk` a peer the controller took over from discovery by hand (root
/// sets are fixed per run, so a root can only be one this way): pointed at
/// `ep`, called `from-ctrl`, with a route.
fn adopt_by_hand(pm: &mut PeerManager, pk: [u8; 32], ep: SocketAddr) {
    let i = pm.index_of_pubkey(&pk).unwrap();
    pm.ctrl_peers.insert(pk);
    pm.ctrl_adopted.insert(
        pk,
        CtrlAdoption {
            pq_public_key: pm.peers[i].pq_public_key.clone(),
            ..CtrlAdoption::default()
        },
    );
    pm.point_at_configured_endpoint(i, ep);
    pm.peers[i].configured_endpoint = true;
    pm.set_ctrl_name_pq(i, Some(&"from-ctrl".to_string()), None);
    pm.ctrl_routes_v4
        .insert(pk, vec![("192.168.77.0".parse().unwrap(), 24)]);
}

/// A controller peer that is a root (adopted while the root set did not
/// name it; root sets are fixed per run today, so the state is set up by
/// hand) is released at the next controller delta, on every shard: its
/// controller routes go, its session stays, it goes back to the root set's
/// endpoint and keeps the operator's alias, and dropping it later from the controller
/// leaves it be.
#[test]
fn a_controller_peer_that_is_a_root_is_released() {
    let (mut a, mut r1, _r2) = mesh();
    a.pm.set_num_shards(2);
    assert!(dial(&mut a, &mut r1, "192.0.2.50:443", 0));
    let before = peer_view(&a, &r1);
    assert_eq!(before, Some((Some(r1.ep), true)));
    let pk = r1.kp.public;
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    a.pm.peers[i].alias = Some("r1".into());
    let ctrl_ep: SocketAddr = "192.0.2.10:443".parse().unwrap();
    adopt_by_hand(&mut a.pm, pk, ctrl_ep);
    assert_eq!(peer_view(&a, &r1), Some((Some(ctrl_ep), true)));
    a.pm.drain_shard_msgs().for_each(drop);

    let _ =
        a.pm.apply_netmap_delta(&ctrl_delta(false, vec![ctrl_listing(&r1)], vec![]));
    assert!(!a.pm.is_ctrl_peer(&pk));
    assert!(!a.pm.ctrl_routes_v4.contains_key(&pk));
    assert_eq!(
        peer_view(&a, &r1),
        before,
        "kept, with its session, back at the root set's address"
    );
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    assert_eq!(a.pm.peers[i].alias.as_deref(), Some("r1"));
    assert!(!a.pm.peers[i].configured_endpoint);
    assert!(a.pm.drain_shard_msgs().any(|m| matches!(
        m,
        crate::sharding::ShardMsg::CtrlPeerReleased { peer_pk, endpoint, .. }
            if peer_pk == pk && endpoint == Some(r1.ep)
    )));

    let [_, after] = listed_then_dropped(&mut a, &r1);
    assert_eq!(after, before);

    // A single-shard node has no workers to tell.
    let (mut solo, r1, _r2) = mesh();
    solo.pm.ctrl_peers.insert(r1.kp.public);
    solo.pm.drain_shard_msgs().for_each(drop);
    let _ = solo
        .pm
        .apply_netmap_delta(&ctrl_delta(false, vec![], vec![]));
    assert!(!solo.pm.is_ctrl_peer(&r1.kp.public));
    assert!(!solo
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::CtrlPeerReleased { .. })));
}

/// A generation bump that leaves every owner's routes as they are sends
/// the workers nothing.
#[test]
fn an_ownership_change_that_moves_no_route_queues_no_cert_routes() {
    let (mut a, m, _worker) = shard0_and_worker(100);
    a.pm.reconcile_v4_owners();
    a.pm.drain_shard_msgs().for_each(drop);
    let routes = a.pm.route_table_v4.cert_routes_for(&m.kp.public);
    // Another address changes owner: the generation moves, m's routes do not.
    let dir = a.pm.membership.as_mut().unwrap();
    let generation = dir.v4_generation();
    let elsewhere: Ipv4Addr = "10.99.0.200".parse().unwrap();
    assert!(dir.ingest_record(v4_record_seq(RIVAL_PK, 43, elsewhere, 300, 2), now_secs()));
    assert_ne!(
        a.pm.membership.as_ref().unwrap().v4_generation(),
        generation
    );
    a.pm.reconcile_v4_owners();
    assert_eq!(a.pm.route_table_v4.cert_routes_for(&m.kp.public), routes);
    assert!(!a
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::CertRoutesV4 { .. })));
}

/// Shard 0's queues, indexed by shard: none to itself, one to the worker.
type ShardTx = [Option<yip_io::spsc::SpscProducer<crate::sharding::ShardMsg, 64>>; 2];
type ShardRx = yip_io::spsc::SpscConsumer<crate::sharding::ShardMsg, 64>;

/// A worker shard of `a` that knows `members` as mesh peers, and the queue
/// shard 0 feeds it through.
fn ctrl_worker(a: &mut Node, members: &[&Node]) -> (PeerManager, ShardTx, ShardRx) {
    a.pm.set_num_shards(2);
    let mut worker = PeerManager::new(
        a.kp.private,
        a.kp.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    worker.set_shard_id(1);
    worker.set_num_shards(2);
    for n in members {
        worker.admit_member(n.kp.public, vec![n.ep], 0);
    }
    let (tx, rx) = yip_io::spsc::spsc_channel::<crate::sharding::ShardMsg, 64>();
    (worker, [None, Some(tx)], rx)
}

/// Shard 0 applies a controller delta (which queues what the workers get),
/// as `poll_ctrl_sync` does.
fn ctrl_send(a: &mut Node, delta: yip_proto::ctrl::NetmapDelta) {
    let _ = a.pm.apply_netmap_delta(&delta);
}

/// What the event loops do: shard 0 sends its queued messages to the
/// worker, which applies them, through the functions the loops call.
fn deliver<const CAP: usize>(
    a: &mut Node,
    worker: &mut PeerManager,
    tx: &[Option<yip_io::spsc::SpscProducer<crate::sharding::ShardMsg, CAP>>],
    rx: &yip_io::spsc::SpscConsumer<crate::sharding::ShardMsg, CAP>,
) {
    crate::sharding::share_with_shards(&mut a.pm, tx);
    while let Some(msg) = rx.pop() {
        crate::sharding::apply_peer_msg(worker, &msg, 0);
    }
}

/// What a shard holds of a peer: (controller's, endpoint, alias, PQ key,
/// controller routes).
type CtrlView = (
    bool,
    Option<SocketAddr>,
    Option<String>,
    Option<Vec<u8>>,
    bool,
);

fn ctrl_view(pm: &PeerManager, pk: &[u8; 32]) -> Option<CtrlView> {
    let i = pm.index_of_pubkey(pk)?;
    let p = &pm.peers[i];
    Some((
        pm.is_ctrl_peer(pk),
        p.endpoint,
        p.alias.clone(),
        p.pq_public_key.clone(),
        pm.ctrl_routes_v4.contains_key(pk) || pm.ctrl_routes_v6.contains_key(pk),
    ))
}

fn cmd(a: &mut Node, c: yip_proto::control::ControlCmd) -> String {
    use yip_proto::control::ControlCmd;
    // Ping and trace are answered by the event loop's probes (#558): a
    // refusal comes at once.
    let (tx, rx) = std::sync::mpsc::channel();
    match c {
        ControlCmd::PingPeer {
            peer_node_id,
            count,
            timeout_ms,
        } => a.pm.start_ping(&peer_node_id, count, timeout_ms, tx),
        ControlCmd::TracePath { peer_node_id } => a.pm.start_trace(&peer_node_id, tx),
        c => {
            return format!(
                "{:?}",
                crate::control::dispatch_cmd(&mut a.pm, c, "yip0", std::time::Instant::now())
            )
        }
    }
    format!("{:?}", rx.try_recv().expect("refused at once"))
}

/// The operator removes a peer the controller added and adds it again: it
/// is the operator's now. A later controller update neither moves nor
/// renames it, dropping it from the controller does not remove it, and the
/// worker shard ends up the same.
#[test]
fn an_operator_re_add_of_a_controller_peer_stays_the_operators() {
    let mut a = node(
        50,
        "203.0.113.50:443",
        vec!["203.0.113.50:443".parse().unwrap()],
        &[],
    );
    let x = node(
        51,
        "203.0.113.51:443",
        vec!["203.0.113.51:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let hex = crate::config::hex_encode(&pk);
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.is_ctrl_peer(&pk));
    assert!(worker.is_ctrl_peer(&pk));

    let op_ep: SocketAddr = "198.51.100.80:443".parse().unwrap();
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::RemovePeer {
            public_key: hex.clone(),
        },
    );
    assert!(out.contains("peer removed"), "{out}");
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::AddPeer {
            public_key: hex.clone(),
            endpoint: Some(op_ep.to_string()),
            transport: None,
            alias: Some("mine".into()),
            pq_public_key: None,
        },
    );
    assert!(out.contains("peer added"), "{out}");
    deliver(&mut a, &mut worker, &tx, &rx);
    // The worker learns the peer again from the mesh.
    worker.admit_member(pk, vec![op_ep], 0);
    let mine = Some((false, Some(op_ep), Some("mine".to_string()), None, false));
    assert_eq!(ctrl_view(&a.pm, &pk), mine);
    let host = crate::ctrl_routes::Route::v6(node_addr(&pk), 128);
    assert!(
        a.pm.ctrl_desired_routes().contains(&host),
        "the operator's peer keeps its /128"
    );

    let mut moved = ctrl_listing(&x);
    moved.endpoint = Some("192.0.2.99:443".into());
    moved.name = Some("ctrl-again".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![moved], vec![]));
    assert_eq!(ctrl_view(&a.pm, &pk), mine, "not taken back");
    ctrl_send(&mut a, ctrl_delta(false, vec![], vec![hex]));
    ctrl_send(&mut a, ctrl_delta(true, vec![], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert_eq!(ctrl_view(&a.pm, &pk), mine, "not removed");
    assert!(a.pm.ctrl_desired_routes().contains(&host));
    let w = ctrl_view(&worker, &pk).expect("the worker keeps it");
    assert_eq!((w.0, w.1, w.4), (false, Some(op_ep), false));
}

/// Removing a controller peer takes its controller routes with it at once,
/// in the route table and the kernel routes, on every shard.
#[test]
fn removing_a_controller_peer_drops_its_routes() {
    use crate::ctrl_routes::Route;
    let mut a = node(
        54,
        "203.0.113.54:443",
        vec!["203.0.113.54:443".parse().unwrap()],
        &[],
    );
    let x = node(
        55,
        "203.0.113.55:443",
        vec!["203.0.113.55:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    let net: Ipv4Addr = "192.168.78.0".parse().unwrap();
    let inside: Ipv4Addr = "192.168.78.1".parse().unwrap();
    for pm in [&mut a.pm, &mut worker] {
        pm.ctrl_routes_v4.insert(pk, vec![(net, 24)]);
        // On the worker, as shard 0 checked them.
        pm.ctrl_v4_checked.insert(pk, vec![(net, 24)]);
        pm.refresh_allowed_ips();
        pm.sync_kernel_routes();
        assert_eq!(pm.route_table_v4.lookup(inside), Some(pk));
    }
    // Only shard 0 installs kernel routes.
    assert!(worker.ctrl_desired_routes().is_empty());
    assert!(a.pm.ctrl_desired_routes().contains(&Route::v4(net, 24)));
    assert!(a
        .pm
        .ctrl_desired_routes()
        .contains(&Route::v6(node_addr(&pk), 128)));

    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::RemovePeer {
            public_key: crate::config::hex_encode(&pk),
        },
    );
    assert!(out.contains("peer removed"), "{out}");
    deliver(&mut a, &mut worker, &tx, &rx);
    for pm in [&a.pm, &worker] {
        assert!(pm.index_of_pubkey(&pk).is_none());
        assert!(!pm.is_ctrl_peer(&pk));
        assert!(!pm.ctrl_routes_v4.contains_key(&pk));
        assert_eq!(pm.route_table_v4.lookup(inside), None);
    }
    assert!(!a.pm.ctrl_desired_routes().contains(&Route::v4(net, 24)));
    assert!(!a
        .pm
        .ctrl_desired_routes()
        .contains(&Route::v6(node_addr(&pk), 128)));
}

/// A peer the controller took over keeps the operator's alias throughout,
/// and gets back the PQ key it had when the controller drops it, on shard 0
/// and the worker alike; one the operator renamed meanwhile keeps the new
/// name.
#[test]
fn a_peer_handed_back_keeps_its_alias_and_gets_its_pq_key_back() {
    let mut a = node(
        56,
        "203.0.113.56:443",
        vec!["203.0.113.56:443".parse().unwrap()],
        &[],
    );
    let d = node_with_pq_cert(
        57,
        "203.0.113.57:443",
        vec!["203.0.113.57:443".parse().unwrap()],
        &[],
        true,
    );
    let pk = d.kp.public;
    let hex = crate::config::hex_encode(&pk);
    a.pm.admit_member(pk, vec![d.ep], 0);
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[&d]);
    let own_pq = vec![7u8; 32];
    for pm in [&mut a.pm, &mut worker] {
        let i = pm.index_of_pubkey(&pk).unwrap();
        pm.peers[i].alias = Some("mine".into());
        pm.peers[i].pq_public_key = Some(own_pq.clone());
    }
    let before = ctrl_view(&a.pm, &pk);
    assert_eq!(ctrl_view(&worker, &pk), before);

    let (cert_pq, _) =
        yip_crypto::derive_pq_keypair(&d.kp.private, yip_crypto::PqKemAlgorithm::default());
    let cert_pq = cert_pq.as_bytes().to_vec();
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&d)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    let ctrl_ep: SocketAddr = "192.0.2.10:443".parse().unwrap();
    let taken = Some((
        true,
        Some(ctrl_ep),
        Some("mine".to_string()),
        Some(cert_pq),
        false,
    ));
    assert_eq!(ctrl_view(&a.pm, &pk), taken);
    assert_eq!(ctrl_view(&worker, &pk), taken);

    ctrl_send(&mut a, ctrl_delta(false, vec![], vec![hex.clone()]));
    deliver(&mut a, &mut worker, &tx, &rx);
    let released = before.clone().map(|v| (v.0, Some(ctrl_ep), v.2, v.3, v.4));
    assert_eq!(ctrl_view(&a.pm, &pk), released);
    assert_eq!(ctrl_view(&worker, &pk), released);

    // Renamed by someone else while the controller held it: kept.
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&d)], vec![]));
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    a.pm.peers[i].alias = Some("renamed".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![], vec![hex]));
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    assert_eq!(a.pm.peers[i].alias.as_deref(), Some("renamed"));
    assert_eq!(a.pm.peers[i].pq_public_key, Some(own_pq));
}

/// In a CA mesh the controller cannot hand out a PQ key the peer's
/// certificate does not carry.
#[test]
fn the_controller_cannot_give_a_pq_key_the_cert_does_not_carry() {
    let a = node(
        58,
        "203.0.113.58:443",
        vec!["203.0.113.58:443".parse().unwrap()],
        &[],
    );
    let x = node(
        59,
        "203.0.113.59:443",
        vec!["203.0.113.59:443".parse().unwrap()],
        &[],
    );
    let mut l = ctrl_listing(&x);
    l.pq_public_key = Some(crate::config::hex_encode(&[9u8; 32]));
    let vetted =
        a.pm.vet_netmap_delta(&ctrl_delta(false, vec![l.clone()], vec![]));
    assert_eq!(vetted.upsert_peers.len(), 1);
    assert_eq!(vetted.upsert_peers[0].pq_public_key, None);
    let mut a = a;
    let _ = a.pm.apply_netmap_delta(&ctrl_delta(false, vec![l], vec![]));
    let i = a.pm.index_of_pubkey(&x.kp.public).unwrap();
    assert_eq!(a.pm.peers[i].pq_public_key, None);
    assert!(a.pm.ctrl_pq_ignored.contains(&x.kp.public), "logged");

    // Not for a peer listed without a key, nor for one whose certificate
    // carries the key it is listed with.
    let y = node(
        76,
        "203.0.113.76:443",
        vec!["203.0.113.76:443".parse().unwrap()],
        &[],
    );
    let z = node_with_pq_cert(
        77,
        "203.0.113.77:443",
        vec!["203.0.113.77:443".parse().unwrap()],
        &[],
        true,
    );
    let mut lz = ctrl_listing(&z);
    lz.pq_public_key = Some(crate::config::hex_encode(&[9u8; 32]));
    let _ =
        a.pm.apply_netmap_delta(&ctrl_delta(false, vec![ctrl_listing(&y), lz], vec![]));
    assert!(!a.pm.ctrl_pq_ignored.contains(&y.kp.public));
    assert!(!a.pm.ctrl_pq_ignored.contains(&z.kp.public));
}

/// Only a sharded shard 0 tells workers that a peer is the operator's now
/// (with the operator's alias and PQ key): a single-shard node has no
/// workers, and a worker follows shard 0 rather than telling anyone.
#[test]
fn only_a_sharded_shard_0_tells_workers_a_peer_is_the_operators() {
    use crate::sharding::ShardMsg;
    let claim = |shards: usize, shard: usize| {
        let mut a = node(
            78,
            "203.0.113.78:443",
            vec!["203.0.113.78:443".parse().unwrap()],
            &[],
        );
        a.pm.set_num_shards(shards);
        a.pm.set_shard_id(shard);
        let pk = generate_keypair().public;
        a.pm.admit_member(pk, vec!["198.51.100.91:443".parse().unwrap()], 0);
        let i = a.pm.index_of_pubkey(&pk).unwrap();
        a.pm.peers[i].alias = Some("mine".into());
        a.pm.peers[i].pq_public_key = Some(vec![3; 32]);
        a.pm.drain_shard_msgs().for_each(drop);
        a.pm.mark_operator_peer(pk);
        // Only shard 0 installs kernel routes.
        assert_eq!(
            a.pm.ctrl_desired_routes()
                .contains(&crate::ctrl_routes::Route::v6(node_addr(&pk), 128)),
            shard == 0,
            "the operator's peer has its /128 on shard 0"
        );
        a.pm.drain_shard_msgs()
            .filter_map(|m| match m {
                ShardMsg::CtrlPeerReleased {
                    peer_pk,
                    endpoint,
                    alias,
                    pq_public_key,
                } => Some((peer_pk == pk, endpoint, alias, pq_public_key)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(claim(1, 0), vec![]);
    assert_eq!(
        claim(2, 0),
        vec![(true, None, Some("mine".to_string()), Some(vec![3; 32]))]
    );
    assert_eq!(claim(4, 0).len(), 1);
    assert_eq!(claim(2, 1), vec![]);
}

/// A sharded shard 0 puts its epochs in the ordered stream to the
/// workers; `run_sharded` with one shard (`driver=xdp`) has no workers and
/// discards them.
#[test]
fn only_a_sharded_shard_0_streams_its_epochs() {
    let (mut a, mut r1, _r2) = mesh();
    assert!(dial(&mut a, &mut r1, "192.0.2.50:443", 0));
    assert!(!a
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::SessionEpoch(_))));
    let no_workers: [Option<yip_io::spsc::SpscProducer<crate::sharding::ShardMsg, 4>>; 1] = [None];
    crate::sharding::share_with_shards(&mut a.pm, &no_workers);
    assert!(
        a.pm.drain_new_epochs().is_empty(),
        "drained with no workers"
    );

    let (mut a, mut r1, _r2) = mesh();
    a.pm.set_num_shards(2);
    assert!(dial(&mut a, &mut r1, "192.0.2.50:443", 0));
    assert!(a.pm.drain_new_epochs().is_empty());
    assert!(a
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::SessionEpoch(_))));
}

/// Removing a controller peer that has no controller routes still drops
/// its /128 from the kernel routes at once.
#[test]
fn removing_a_routeless_controller_peer_drops_its_host_route() {
    let mut a = node(
        79,
        "203.0.113.79:443",
        vec!["203.0.113.79:443".parse().unwrap()],
        &[],
    );
    let x = node(
        80,
        "203.0.113.80:443",
        vec!["203.0.113.80:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let host = crate::ctrl_routes::Route::v6(node_addr(&pk), 128);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    assert!(a.pm.is_ctrl_peer(&pk) && !a.pm.ctrl_routes_v4.contains_key(&pk));
    assert!(a.pm.ctrl_desired_routes().contains(&host));
    a.pm.remove_peer(&pk).unwrap();
    assert!(!a.pm.ctrl_desired_routes().contains(&host));
}

/// In a CA mesh a listing without a PQ key means the certificate has none
/// (a renewal dropped it): the old key goes, on shard 0 and on a worker
/// (which knows the mesh is CA-backed from the config's CA keys).
#[test]
fn a_certificate_that_drops_its_pq_key_clears_it() {
    let mut a = node(
        60,
        "203.0.113.60:443",
        vec!["203.0.113.60:443".parse().unwrap()],
        &[],
    );
    let x = node(
        61,
        "203.0.113.61:443",
        vec!["203.0.113.61:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let (mut worker, _, _) = ctrl_worker(&mut a, &[&x]);
    a.pm.admit_member(pk, vec![x.ep], 0);
    worker.set_ca_keys_configured(true);
    for pm in [&mut a.pm, &mut worker] {
        let i = pm.index_of_pubkey(&pk).unwrap();
        pm.ctrl_peers.insert(pk);
        pm.peers[i].pq_public_key = Some(vec![5; 32]);
        pm.set_ctrl_name_pq(i, None, None);
        assert_eq!(pm.peers[i].pq_public_key, None);
    }
    // Without CA keys, no key listed changes nothing.
    let mut plain = PeerManager::new(
        a.kp.private,
        a.kp.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    plain.admit_member(pk, vec![x.ep], 0);
    let i = plain.index_of_pubkey(&pk).unwrap();
    plain.peers[i].pq_public_key = Some(vec![5; 32]);
    plain.set_ctrl_name_pq(i, None, None);
    assert_eq!(plain.peers[i].pq_public_key, Some(vec![5; 32]));
}

/// A controller listing and the operator's `peer rm` land in the same
/// tick, then `add-peer`: the worker gets them in that order and ends up
/// not holding the operator's peer as the controller's.
#[test]
fn a_same_tick_listing_and_removal_reach_the_worker_in_order() {
    let mut a = node(
        62,
        "203.0.113.62:443",
        vec!["203.0.113.62:443".parse().unwrap()],
        &[],
    );
    let x = node(
        63,
        "203.0.113.63:443",
        vec!["203.0.113.63:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let hex = crate::config::hex_encode(&pk);
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::RemovePeer {
            public_key: hex.clone(),
        },
    );
    assert!(out.contains("peer removed"), "{out}");
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::AddPeer {
            public_key: hex,
            endpoint: Some("198.51.100.81:443".into()),
            transport: None,
            alias: None,
            pq_public_key: None,
        },
    );
    assert!(out.contains("peer added"), "{out}");
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(!worker.is_ctrl_peer(&pk));
    assert!(
        worker.index_of_pubkey(&pk).is_none(),
        "removed after the add"
    );
}

/// A `PeerRemoval` a full worker queue refuses is sent again: the worker
/// does not keep the removed controller peer.
#[test]
fn a_removal_refused_by_a_full_worker_queue_is_sent_again() {
    use crate::sharding::ShardMsg;
    let mut a = node(
        64,
        "203.0.113.64:443",
        vec!["203.0.113.64:443".parse().unwrap()],
        &[],
    );
    let x = node(
        65,
        "203.0.113.65:443",
        vec!["203.0.113.65:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let (mut worker, _, _) = ctrl_worker(&mut a, &[]);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(worker.is_ctrl_peer(&pk));

    while tx[1]
        .as_ref()
        .unwrap()
        .push(ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}
    let out = cmd(
        &mut a,
        yip_proto::control::ControlCmd::RemovePeer {
            public_key: crate::config::hex_encode(&pk),
        },
    );
    assert!(out.contains("peer removed"), "{out}");
    crate::sharding::share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    assert!(worker.index_of_pubkey(&pk).is_some(), "not heard yet");
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(worker.index_of_pubkey(&pk).is_none());
    assert!(!worker.is_ctrl_peer(&pk));
}

/// Shard 0 knew `x` from discovery (no session yet) and the worker did
/// not: the controller's listing makes it adopted on shard 0 and added on
/// the worker. Shard 0 decides: when the controller drops it, the worker
/// keeps it and the session it got since.
#[test]
fn the_worker_follows_shard_0_on_a_peer_shard_0_discovered() {
    let mut a = node(
        66,
        "203.0.113.66:443",
        vec!["203.0.113.66:443".parse().unwrap()],
        &[],
    );
    let mut x = node(
        67,
        "203.0.113.67:443",
        vec!["203.0.113.67:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    a.pm.admit_member(pk, vec![x.ep], 0);
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    a.pm.peers[i].alias = Some("mine".into());
    a.pm.peers[i].pq_public_key = Some(vec![7; 32]);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.ctrl_adopted.contains_key(&pk));
    assert!(worker.is_ctrl_peer(&pk) && !worker.ctrl_adopted.contains_key(&pk));

    assert!(dial(&mut a, &mut x, "203.0.113.66:443", 0));
    deliver(&mut a, &mut worker, &tx, &rx);
    let established = |pm: &PeerManager| {
        pm.index_of_pubkey(&pk)
            .is_some_and(|i| matches!(pm.peers[i].state, PeerSessionState::Established(_)))
    };
    assert!(established(&worker));

    ctrl_send(
        &mut a,
        ctrl_delta(false, vec![], vec![crate::config::hex_encode(&pk)]),
    );
    ctrl_send(&mut a, ctrl_delta(true, vec![], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(established(&a.pm));
    assert!(established(&worker), "the worker keeps it and its session");
    assert!(!worker.is_ctrl_peer(&pk));
    // Shard 0 restored what it had; the worker, which added the peer,
    // takes the same from the release.
    for pm in [&a.pm, &worker] {
        let i = pm.index_of_pubkey(&pk).unwrap();
        assert_eq!(pm.peers[i].alias.as_deref(), Some("mine"));
        assert_eq!(pm.peers[i].pq_public_key, Some(vec![7; 32]));
    }
}

/// A config file for `a` listing a placeholder peer and, with `with`, `p`.
fn write_conf(a: &Node, p: &[u8; 32], with: bool, tag: &str) -> std::path::PathBuf {
    write_conf_on(a, p, with, tag, "yip0", None)
}

/// [`write_conf`] for device `device`, `p` with `allowed_ips` if given.
fn write_conf_on(
    a: &Node,
    p: &[u8; 32],
    with: bool,
    tag: &str,
    device: &str,
    allowed: Option<&str>,
) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("yipd-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("yipd.conf");
    let hex = |b: &[u8]| crate::config::hex_encode(b);
    let mut text = format!(
        "local_private={}\nlocal_public={}\nlisten=127.0.0.1:{}\ndevice={device}\n\
         [peer]\npublic_key={}\nendpoint=198.51.100.70:443\n",
        hex(&a.kp.private),
        hex(&a.kp.public),
        a.pm.listen_port,
        hex(&[0x77; 32])
    );
    if with {
        text += &format!(
            "[peer]\npublic_key={}\nendpoint=198.51.100.71:443\n",
            hex(p)
        );
        if let Some(allowed) = allowed {
            text += &format!("allowed_ips={allowed}\n");
        }
    }
    std::fs::write(&conf, text).unwrap();
    conf
}

/// The operator removes a static peer and a reload adds it back, both
/// before shard 0 next sends: the worker applies them in that order and
/// keeps the peer.
#[test]
fn a_removal_then_a_reload_in_one_send_keeps_the_peer_on_the_worker() {
    let mut a = node(
        68,
        "203.0.113.68:443",
        vec!["203.0.113.68:443".parse().unwrap()],
        &[],
    );
    let p = generate_keypair().public;
    let conf = write_conf(&a, &p, true, "rm-reload");
    let path = conf.to_str().unwrap().to_string();
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    a.pm.reload_config(Some(&path)).unwrap();
    worker.reload_config(Some(&path)).unwrap();
    a.pm.drain_shard_msgs().for_each(drop);
    assert!(worker.index_of_pubkey(&p).is_some());

    a.pm.remove_peer(&p).unwrap();
    a.pm.reload_config(Some(&path)).unwrap();
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.index_of_pubkey(&p).is_some());
    assert!(
        worker.index_of_pubkey(&p).is_some(),
        "the reload came after the removal"
    );
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// A session epoch queued while a removal of its peer is still owed to a
/// full worker waits behind it: the worker removes the old peer, then
/// installs the new session.
#[test]
fn an_epoch_behind_a_held_removal_lands_after_it() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let mut a = node(
        70,
        "203.0.113.70:443",
        vec!["203.0.113.70:443".parse().unwrap()],
        &[],
    );
    let mut x = node(
        71,
        "203.0.113.71:443",
        vec!["203.0.113.71:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    let (mut worker, _, _) = ctrl_worker(&mut a, &[&x]);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    while tx[1]
        .as_ref()
        .unwrap()
        .push(ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}
    a.pm.admit_member(pk, vec![x.ep], 0);
    a.pm.remove_peer(&pk).unwrap();
    share_with_shards(&mut a.pm, &tx);
    a.pm.admit_member(pk, vec![x.ep], 0);
    assert!(dial(&mut a, &mut x, "203.0.113.70:443", 0));
    share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    let mut got = Vec::new();
    for _ in 0..3 {
        share_with_shards(&mut a.pm, &tx);
        while let Some(msg) = rx.pop() {
            crate::sharding::apply_peer_msg(&mut worker, &msg, 0);
            got.push(msg);
        }
    }
    let at = |f: fn(&ShardMsg) -> bool| got.iter().position(f).expect("sent");
    assert!(
        at(|m| matches!(m, ShardMsg::PeerRemoval(_)))
            < at(|m| matches!(m, ShardMsg::SessionEpoch(_))),
        "{got:?}"
    );
    let i = worker.index_of_pubkey(&pk).expect("the new session's peer");
    assert!(matches!(
        worker.peers[i].state,
        PeerSessionState::Established(_)
    ));
}

/// With two workers and one queue full, the other worker gets each message
/// once and at once; the full one gets them once, in order, when it drains.
#[test]
fn one_full_worker_holds_back_only_itself() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let mut a = node(
        72,
        "203.0.113.72:443",
        vec!["203.0.113.72:443".parse().unwrap()],
        &[],
    );
    let x = node(
        73,
        "203.0.113.73:443",
        vec!["203.0.113.73:443".parse().unwrap()],
        &[],
    );
    let y = node(
        74,
        "203.0.113.74:443",
        vec!["203.0.113.74:443".parse().unwrap()],
        &[],
    );
    let pk = x.kp.public;
    // The peers each forwarded delta lists, in the order a worker got them.
    let listed = |msg: &ShardMsg, seq: &mut Vec<String>| {
        if let ShardMsg::NetmapDelta(d) = msg {
            seq.extend(d.delta.upsert_peers.iter().map(|p| p.public_key.clone()));
        }
    };
    let (mut seq1, mut seq2) = (Vec::new(), Vec::new());
    let (mut w1, _, _) = ctrl_worker(&mut a, &[]);
    let (mut w2, _, _) = ctrl_worker(&mut a, &[]);
    a.pm.set_num_shards(3);
    let (tx1, rx1) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let (tx2, rx2) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx1), Some(tx2)];
    while tx[1]
        .as_ref()
        .unwrap()
        .push(ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    // Its own name and endpoint: shard 0 refuses a taken alias.
    let mut listing_y = ctrl_listing(&y);
    listing_y.name = Some("from-ctrl-y".into());
    listing_y.endpoint = Some("192.0.2.11:443".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![listing_y], vec![]));
    let mut deltas2 = 0;
    for _ in 0..3 {
        share_with_shards(&mut a.pm, &tx);
        while let Some(msg) = rx2.pop() {
            deltas2 += usize::from(matches!(msg, ShardMsg::NetmapDelta(_)));
            listed(&msg, &mut seq2);
            crate::sharding::apply_peer_msg(&mut w2, &msg, 0);
        }
    }
    assert_eq!(deltas2, 2, "the healthy worker gets each once");
    assert!(w2.is_ctrl_peer(&pk));
    assert!(!w1.is_ctrl_peer(&pk));

    while rx1.pop().is_some() {}
    let mut deltas1 = 0;
    for _ in 0..3 {
        share_with_shards(&mut a.pm, &tx);
        while let Some(msg) = rx1.pop() {
            deltas1 += usize::from(matches!(msg, ShardMsg::NetmapDelta(_)));
            listed(&msg, &mut seq1);
            crate::sharding::apply_peer_msg(&mut w1, &msg, 0);
        }
    }
    assert_eq!(deltas1, 2);
    assert!(w1.is_ctrl_peer(&pk));
    let order = vec![
        crate::config::hex_encode(&x.kp.public),
        crate::config::hex_encode(&y.kp.public),
    ];
    assert_eq!(seq2, order);
    assert_eq!(seq1, order, "the full worker gets them in the same order");
    assert!(rx2.pop().is_none(), "nothing again for the healthy worker");
}

/// The controller's name for a peer is not an alias: one the operator
/// already gave another peer does not keep the peer out, on any shard, and
/// the operator's peer keeps the name.
#[test]
fn a_controller_name_equal_to_an_alias_does_not_keep_the_peer_out() {
    let mut a = node(
        74,
        "203.0.113.74:443",
        vec!["203.0.113.74:443".parse().unwrap()],
        &[],
    );
    let x = node(
        75,
        "203.0.113.75:443",
        vec!["203.0.113.75:443".parse().unwrap()],
        &[],
    );
    let y = generate_keypair().public;
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    a.pm.admit_member(y, vec!["198.51.100.90:443".parse().unwrap()], 0);
    let i = a.pm.index_of_pubkey(&y).unwrap();
    a.pm.peers[i].alias = Some("from-ctrl".into());
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.is_ctrl_peer(&x.kp.public));
    assert!(worker.is_ctrl_peer(&x.kp.public));
    let table = a.pm.name_table();
    let name = |pk: &[u8; 32]| table.by_node(&yip_membership::node_id(pk)).unwrap();
    assert_eq!(name(&y).name, "from-ctrl");
    assert_eq!(name(&x.kp.public).name, "from-ctrl-2");
    assert!(name(&x.kp.public).name_collision);
    assert_eq!(
        a.pm.find_peer_by_alias("from-ctrl"),
        a.pm.index_of_pubkey(&y),
        "the operator's name decides"
    );
}

/// A `CtrlPeerReleased` that meets a full worker queue is not lost, and
/// nothing queued after it overtakes it: it and the delta behind it go
/// out, in order, once the queue drains.
#[test]
fn a_ctrl_release_lost_on_a_full_worker_queue_is_sent_again_in_order() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let (mut a, mut r1, _r2) = mesh();
    let pk = r1.kp.public;
    let (mut worker, _, _) = ctrl_worker(&mut a, &[&r1]);
    assert!(dial(&mut a, &mut r1, "192.0.2.50:443", 0));
    let ctrl_ep: SocketAddr = "192.0.2.10:443".parse().unwrap();
    for pm in [&mut a.pm, &mut worker] {
        let i = pm.index_of_pubkey(&pk).unwrap();
        pm.peers[i].alias = Some("r1".into());
        adopt_by_hand(pm, pk, ctrl_ep);
    }
    a.pm.drain_shard_msgs().for_each(drop);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    while tx[1]
        .as_ref()
        .unwrap()
        .push(ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}

    // The release and the delta behind it meet a full queue.
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&r1)], vec![]));
    share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    assert!(worker.is_ctrl_peer(&pk), "not heard yet");
    for _ in 0..3 {
        deliver(&mut a, &mut worker, &tx, &rx);
    }
    assert_eq!(
        ctrl_view(&worker, &pk),
        Some((false, Some(r1.ep), Some("r1".to_string()), None, false))
    );
}

/// Drain the worker's queue into it, the way its loop does.
fn drain_into<const CAP: usize>(
    worker: &mut PeerManager,
    rx: &yip_io::spsc::SpscConsumer<crate::sharding::ShardMsg, CAP>,
) -> Vec<crate::sharding::ShardMsg> {
    let mut got = Vec::new();
    while let Some(msg) = rx.pop() {
        crate::sharding::apply_peer_msg(worker, &msg, 0);
        got.push(msg);
    }
    got
}

/// Fill a worker's queue with harmless filler.
fn fill<const CAP: usize>(
    tx: &[Option<yip_io::spsc::SpscProducer<crate::sharding::ShardMsg, CAP>>],
) {
    while tx[1]
        .as_ref()
        .unwrap()
        .push(crate::sharding::ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}
}

/// A session teardown that meets a full worker queue still reaches the
/// worker: it stops using the dropped session once its queue drains.
#[test]
fn a_session_teardown_reaches_a_full_worker() {
    use crate::sharding::ShardMsg;
    let (mut a, m, mut worker) = shard0_and_worker(100);
    let pk = m.kp.public;
    let established = |pm: &PeerManager| {
        pm.index_of_pubkey(&pk)
            .is_some_and(|i| matches!(pm.peers[i].state, PeerSessionState::Established(_)))
    };
    assert!(established(&worker));
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    crate::sharding::share_with_shards(&mut a.pm, &tx);
    drain_into(&mut worker, &rx);
    fill(&tx);
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    a.pm.drop_session(i, 10);
    crate::sharding::share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    assert!(established(&worker), "not heard yet");
    crate::sharding::share_with_shards(&mut a.pm, &tx);
    drain_into(&mut worker, &rx);
    assert!(!established(&worker));
}

/// Datagrams and control frames queued while a worker is owed messages are
/// dropped, not kept: a flood during a hold leaves only the peer-table
/// messages to deliver, and a roam only its latest address.
#[test]
fn a_flood_during_a_hold_keeps_only_peer_table_messages() {
    use crate::sharding::{ShardMsg, SharedControlMsg};
    let mut a = node(
        81,
        "203.0.113.81:443",
        vec!["203.0.113.81:443".parse().unwrap()],
        &[],
    );
    let x = node(
        82,
        "203.0.113.82:443",
        vec!["203.0.113.82:443".parse().unwrap()],
        &[],
    );
    let (mut worker, _, _) = ctrl_worker(&mut a, &[]);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    fill(&tx);
    ctrl_send(&mut a, ctrl_delta(false, vec![ctrl_listing(&x)], vec![]));
    for n in 0..10_000u64 {
        a.pm.shard_msgs
            .push(ShardMsg::SharedControl(SharedControlMsg {
                peer_pk: x.kp.public,
                conn_tag: 1,
                counter: n,
                payload: vec![0; 64],
                src: "198.51.100.1:443".parse().unwrap(),
            }));
        a.pm.shard_msgs.push(ShardMsg::PeerRoamed {
            peer_pk: x.kp.public,
            addr: SocketAddr::new("198.51.100.2".parse().unwrap(), 1000 + (n % 1000) as u16),
        });
    }
    crate::sharding::share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    let mut got = Vec::new();
    for _ in 0..4 {
        crate::sharding::share_with_shards(&mut a.pm, &tx);
        got.extend(drain_into(&mut worker, &rx));
    }
    assert!(worker.is_ctrl_peer(&x.kp.public));
    assert!(
        !got.iter().any(|m| matches!(m, ShardMsg::SharedControl(_))),
        "control frames from the hold were dropped"
    );
    let roams: Vec<_> = got
        .iter()
        .filter_map(|m| match m {
            ShardMsg::PeerRoamed { addr, .. } => Some(*addr),
            _ => None,
        })
        .collect();
    assert_eq!(
        roams,
        vec![SocketAddr::new("198.51.100.2".parse().unwrap(), 1999)],
        "only the latest roam"
    );
}

/// From `COMPACT_FROM` owed messages on, they are compacted: epochs,
/// confirmations and roams of a peer a later teardown or removal ends go
/// (a dropped epoch's cert routes stay unless the peer is removed), only a
/// peer's newest few epochs and confirmations stay, and removals,
/// teardowns and reloads are never dropped. The hold still starts at the
/// cap.
#[test]
fn the_backlog_cap_compacts_and_never_drops_removals() {
    use crate::sharding::{owe, ShardMsg, COMPACT_FROM, MAX_WORKER_BACKLOG};
    let p = [1u8; 32];
    let q = [2u8; 32];
    let epoch = |pk: [u8; 32], n: u8| {
        ShardMsg::SessionEpoch(Box::new(crate::sharding::SessionEpochMsg {
            peer_pk: pk,
            send_key: [n; 32],
            recv_key: [n; 32],
            auth_key: [n; 16],
            hp_key: [n; 16],
            endpoint: None,
            confirmed_endpoint: None,
            confirmed: true,
            replay: yip_crypto::SharedReplay::for_peer_shards(2),
            relay: false,
            cert_routes_v4: Vec::new(),
            cert_routes_v4_withheld: false,
        }))
    };
    let roam = |pk: [u8; 32]| ShardMsg::PeerRoamed {
        peer_pk: pk,
        addr: "198.51.100.3:443".parse().unwrap(),
    };

    // Below `COMPACT_FROM` nothing is compacted.
    let mut owed = std::collections::VecDeque::new();
    let small = vec![
        epoch(p, 1),
        roam(p),
        ShardMsg::EpochConfirmed {
            peer_pk: p,
            conn_tag: 1,
            direct: true,
        },
        ShardMsg::SessionDropped(p),
    ];
    for m in small.clone() {
        assert!(!owe(&mut owed, m));
    }
    assert_eq!(owed.iter().cloned().collect::<Vec<_>>(), small);

    // At it, whatever a later teardown or removal ends goes.
    let r = [3u8; 32];
    let q_later = epoch(q, 3);
    let mut owed = std::collections::VecDeque::new();
    owe(&mut owed, epoch(p, 1));
    owe(&mut owed, roam(p));
    owe(&mut owed, epoch(q, 2));
    owe(&mut owed, roam(q));
    owe(&mut owed, epoch(r, 4));
    for n in 0..(COMPACT_FROM as u64 - 10) {
        owe(
            &mut owed,
            ShardMsg::EpochConfirmed {
                peer_pk: p,
                conn_tag: n,
                direct: true,
            },
        );
    }
    owe(
        &mut owed,
        ShardMsg::EpochConfirmed {
            peer_pk: q,
            conn_tag: 7,
            direct: true,
        },
    );
    owe(&mut owed, ShardMsg::SessionDropped(p));
    owe(&mut owed, ShardMsg::RemovePeer(q));
    owe(&mut owed, q_later.clone());
    owe(&mut owed, ShardMsg::PeerRemoval(r));
    assert_eq!(
        owed.iter().cloned().collect::<Vec<_>>(),
        vec![
            // p's epoch went, its (empty) cert routes did not.
            ShardMsg::CertRoutesV4 {
                peer_pk: p,
                routes: Vec::new(),
                withheld: false,
            },
            ShardMsg::SessionDropped(p),
            ShardMsg::RemovePeer(q),
            q_later,
            ShardMsg::PeerRemoval(r)
        ]
    );

    // A peer's newest three epochs stay, older ones go, long before the
    // cap.
    let mut owed = std::collections::VecDeque::new();
    for n in 0..COMPACT_FROM {
        owe(&mut owed, epoch(p, (n % 250) as u8));
    }
    let kept: Vec<u8> = owed
        .iter()
        .map(|m| match m {
            ShardMsg::SessionEpoch(e) => e.send_key[0],
            other => panic!("{other:?}"),
        })
        .collect();
    let last: Vec<u8> = (COMPACT_FROM - 3..COMPACT_FROM)
        .map(|n| (n % 250) as u8)
        .collect();
    assert_eq!(kept, last);

    // One peer rekeying without end never holds more than
    // `COMPACT_FROM`: it cannot fill a worker's backlog on its own.
    let mut owed = std::collections::VecDeque::new();
    let mut held = false;
    let mut most = 0;
    for n in 0..MAX_WORKER_BACKLOG as u64 {
        held |= owe(
            &mut owed,
            ShardMsg::EpochConfirmed {
                peer_pk: p,
                conn_tag: n,
                direct: true,
            },
        );
        most = most.max(owed.len());
    }
    assert!(!held);
    assert!(most <= COMPACT_FROM, "{most}");
    assert_eq!(
        owed.back(),
        Some(&ShardMsg::EpochConfirmed {
            peer_pk: p,
            conn_tag: MAX_WORKER_BACKLOG as u64 - 1,
            direct: true,
        })
    );

    // Nothing to compact: all kept, past the cap, and the hold starts at
    // the cap, not before.
    let mut owed = std::collections::VecDeque::new();
    for n in 0..=MAX_WORKER_BACKLOG {
        let held = owe(&mut owed, ShardMsg::PeerRemoval([(n % 251) as u8; 32]));
        assert_eq!(held, n + 1 == MAX_WORKER_BACKLOG, "at {}", n + 1);
    }
    assert_eq!(owed.len(), MAX_WORKER_BACKLOG + 1);
}

/// An epoch dropped at compaction leaves its cert routes owed, unless a
/// later set for the peer is owed too: then only that one goes.
#[test]
fn a_dropped_epoch_leaves_its_cert_routes_unless_replaced() {
    use crate::sharding::{owe, ShardMsg, COMPACT_FROM};
    let p = [1u8; 32];
    let routes = vec![(CLAIMED_V4, 32)];
    let epoch = ShardMsg::SessionEpoch(Box::new(crate::sharding::SessionEpochMsg {
        peer_pk: p,
        send_key: [1; 32],
        recv_key: [1; 32],
        auth_key: [1; 16],
        hp_key: [1; 16],
        endpoint: None,
        confirmed_endpoint: None,
        confirmed: true,
        replay: yip_crypto::SharedReplay::for_peer_shards(2),
        relay: false,
        cert_routes_v4: routes.clone(),
        cert_routes_v4_withheld: true,
    }));
    let fill = |owed: &mut std::collections::VecDeque<ShardMsg>| {
        while owed.len() < COMPACT_FROM - 1 {
            owe(owed, ShardMsg::PeerRemoval([9; 32]));
        }
        owe(owed, ShardMsg::SessionDropped(p));
    };
    let mut owed = std::collections::VecDeque::new();
    owe(&mut owed, epoch.clone());
    fill(&mut owed);
    assert_eq!(
        owed.front(),
        Some(&ShardMsg::CertRoutesV4 {
            peer_pk: p,
            routes: routes.clone(),
            withheld: true,
        })
    );

    let newer = ShardMsg::CertRoutesV4 {
        peer_pk: p,
        routes: Vec::new(),
        withheld: false,
    };
    let mut owed = std::collections::VecDeque::new();
    owe(&mut owed, epoch);
    owe(&mut owed, newer.clone());
    fill(&mut owed);
    let sets: Vec<_> = owed
        .iter()
        .filter(|m| matches!(m, ShardMsg::CertRoutesV4 { .. }))
        .collect();
    assert_eq!(sets, vec![&newer]);
}

/// Workers apply the config shard 0 read, whatever their device name: a
/// `device=yip1` reload reaches them.
#[test]
fn a_reload_of_a_yip1_device_reaches_the_workers() {
    let mut a = node(
        83,
        "203.0.113.83:443",
        vec!["203.0.113.83:443".parse().unwrap()],
        &[],
    );
    let p = generate_keypair().public;
    a.pm.device_name = "yip1".into();
    let conf = write_conf_on(&a, &p, true, "yip1", "yip1", None);
    let path = conf.to_str().unwrap().to_string();
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    a.pm.reload_config(Some(&path)).unwrap();
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.index_of_pubkey(&p).is_some());
    assert!(worker.index_of_pubkey(&p).is_some(), "the worker took it");
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// `peer rm` of a peer with static allowed_ips takes them with it: a later
/// rebuild of the route table does not bring them back.
#[test]
fn a_removed_peers_static_allowed_ips_stay_gone() {
    let mut a = node(
        84,
        "203.0.113.84:443",
        vec!["203.0.113.84:443".parse().unwrap()],
        &[],
    );
    let p = generate_keypair().public;
    let conf = write_conf_on(
        &a,
        &p,
        true,
        "rm-allowed",
        "yip0",
        Some("172.20.0.0/16,fd20::/64"),
    );
    a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    let inside: Ipv4Addr = "172.20.1.1".parse().unwrap();
    let inside6: Ipv6Addr = "fd20::1".parse().unwrap();
    assert_eq!(a.pm.route_table_v4.lookup(inside), Some(p));
    assert_eq!(a.pm.route_table_v6.lookup(inside6), Some(p));
    let host = crate::ctrl_routes::Route::v6(node_addr(&p), 128);
    let net = crate::ctrl_routes::Route::v4("172.20.0.0".parse().unwrap(), 16);
    assert!(a.pm.ctrl_desired_routes().contains(&host));
    assert!(a.pm.ctrl_desired_routes().contains(&net));
    a.pm.drain_shard_msgs().for_each(drop);
    a.pm.remove_peer(&p).unwrap();
    a.pm.refresh_allowed_ips();
    assert_eq!(a.pm.route_table_v4.lookup(inside), None);
    assert_eq!(a.pm.route_table_v6.lookup(inside6), None);
    // Its kernel routes go at once, and a node with one shard queues no
    // removal for workers it does not have.
    assert!(!a.pm.ctrl_desired_routes().contains(&host));
    assert!(!a.pm.ctrl_desired_routes().contains(&net));
    assert!(!a
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::PeerRemoval(_))));
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// A controller listing does not override the directory's owner of a mesh
/// IPv4: once a newer lease for the address is in the directory, the old
/// holder listed with its `/32` gets no route to it, on shard 0 or the
/// worker.
#[test]
fn a_controller_listing_does_not_override_the_lease_owner() {
    let (mut a, m) = claimed_v4_dir(100);
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    let mut listing = ctrl_listing(&m);
    listing.routes_v4 = vec![format!("{CLAIMED_V4}/32")];
    ctrl_send(&mut a, ctrl_delta(false, vec![listing], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.is_ctrl_peer(&m.kp.public));
    assert_eq!(
        a.pm.route_table_v4.lookup(CLAIMED_V4),
        Some(m.kp.public),
        "m owns it while the rival's lease is older"
    );
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));

    // A newer lease for the rival moves the owner.
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 300, 2), now_secs()));
    a.pm.reconcile_v4_owners();
    deliver(&mut a, &mut worker, &tx, &rx);
    assert_ne!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
    assert_ne!(worker.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
    // Its only route withheld, the sole peer is not handed all IPv4.
    worker.set_has_membership(true);
    assert_eq!(sole_peer_gets_all_ipv4(&a.pm), (false, false));
    assert_eq!(sole_peer_gets_all_ipv4(&worker), (false, false));
}

/// With more than two shards too, an owner change sends the old holder's
/// checked routes, without the address it lost, to the workers.
#[test]
fn an_owner_change_reaches_the_workers_of_a_three_shard_node() {
    let (mut a, m) = claimed_v4_dir(100);
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    let mut listing = ctrl_listing(&m);
    listing.routes_v4 = vec![format!("{CLAIMED_V4}/32")];
    ctrl_send(&mut a, ctrl_delta(false, vec![listing], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    a.pm.drain_shard_msgs().for_each(drop);
    a.pm.set_num_shards(3);
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 300, 2), now_secs()));
    a.pm.reconcile_v4_owners();
    let sent: Vec<_> = a
        .pm
        .drain_shard_msgs()
        .filter_map(|msg| match msg {
            crate::sharding::ShardMsg::CtrlRoutesV4 { peer_pk, routes } => Some((peer_pk, routes)),
            _ => None,
        })
        .collect();
    assert_eq!(sent, vec![(m.kp.public, Vec::new())]);
}

/// A controller peer's name carries the address its cert claims only
/// while that address routes to it: when the directory gives the address
/// to another member, the name has none. (The peer has no directory
/// record of its own here, so its name comes from the controller's copy
/// of its cert.)
#[test]
fn a_controller_peers_name_loses_an_address_it_does_not_own() {
    let (mut a, _) = claimed_v4_dir(300);
    let m = node_with_cert(
        44,
        "203.0.113.44:443",
        vec!["203.0.113.44:443".parse().unwrap()],
        &[],
        false,
        |_, cert| {
            cert.not_before = 160;
            cert.set_node_ipv4(CLAIMED_V4, 24);
            cert.set_device_name("m-box").unwrap();
        },
    );
    let mut listing = ctrl_listing(&m);
    listing.routes_v4 = vec![format!("{CLAIMED_V4}/32")];
    ctrl_send(&mut a, ctrl_delta(false, vec![listing], vec![]));
    assert!(a.pm.is_ctrl_peer(&m.kp.public));
    assert!(!routes_claimed_v4(&a, &m), "the rival owns it");
    let nid = yip_membership::node_id(&m.kp.public);
    let table = a.pm.name_table();
    let named = table.by_node(&nid).expect("named");
    assert_eq!(named.source, yip_membership::NameSource::ControllerCert);
    assert_eq!(named.name, "m-box");
    assert_eq!(named.ipv4, None, "{named:?}");
}

/// Shard 0 holds every worker's traffic hold and obeys none; a worker
/// obeys its own.
#[test]
fn shard_0_sets_the_holds_and_each_worker_obeys_its_own() {
    use crate::sharding::{wire_traffic_holds, TrafficHold};
    use std::sync::atomic::Ordering;
    let holds: Vec<TrafficHold> = (0..3).map(|_| TrafficHold::default()).collect();
    let mut s0 = node(
        86,
        "203.0.113.86:443",
        vec!["203.0.113.86:443".parse().unwrap()],
        &[],
    );
    wire_traffic_holds(&mut s0.pm, 0, &holds);
    assert_eq!(s0.pm.worker_holds.len(), 3);
    assert!(s0.pm.worker_holds[0].is_none());
    for (h, want) in s0.pm.worker_holds.iter().zip(&holds).skip(1) {
        let h = h.as_ref().expect("a worker's hold");
        assert!(std::sync::Arc::ptr_eq(h, want));
    }
    holds[0].store(true, Ordering::Release);
    assert!(!s0.pm.traffic_held());

    let mut w = node(
        87,
        "203.0.113.87:443",
        vec!["203.0.113.87:443".parse().unwrap()],
        &[],
    );
    wire_traffic_holds(&mut w.pm, 2, &holds);
    assert!(w.pm.worker_holds.is_empty());
    assert!(!w.pm.traffic_held());
    holds[1].store(true, Ordering::Release);
    assert!(!w.pm.traffic_held(), "another worker's hold");
    holds[2].store(true, Ordering::Release);
    assert!(w.pm.traffic_held());
}

/// Epoch confirmations and relay lists meet a full worker queue and still
/// arrive. (A relay choice comes after the list naming it:
/// `a_relay_via_lost_on_a_full_worker_queue_is_announced_again`.)
#[test]
fn confirmations_and_relay_lists_reach_a_full_worker_in_order() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let (mut a, m, mut worker) = shard0_and_worker(100);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    fill(&tx);
    let relay: SocketAddr = "198.51.100.9:3478".parse().unwrap();
    a.pm.shard_msgs.push(ShardMsg::RelayAddrs(vec![relay]));
    a.pm.shard_msgs.push(ShardMsg::EpochConfirmed {
        peer_pk: m.kp.public,
        conn_tag: 7,
        direct: true,
    });
    share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    let mut got = Vec::new();
    for _ in 0..4 {
        share_with_shards(&mut a.pm, &tx);
        got.extend(drain_into(&mut worker, &rx));
    }
    let at = |f: &dyn Fn(&ShardMsg) -> bool| got.iter().position(f);
    at(&|m| matches!(m, ShardMsg::RelayAddrs(_))).expect("relay list delivered");
    assert!(
        at(&|m| matches!(m, ShardMsg::EpochConfirmed { conn_tag: 7, .. })).is_some(),
        "{got:?}"
    );
    assert!(worker.rdv_server_addrs.contains(&relay));
}

/// A worker still owed a full backlog after compacting passes no traffic
/// until it has caught up.
#[test]
fn a_worker_too_far_behind_passes_no_traffic_until_it_catches_up() {
    use crate::sharding::{owe, share_with_shards, ShardMsg, TrafficHold, MAX_WORKER_BACKLOG};
    // Below the cap nothing is compacted, so owing the backlog below
    // takes one pass, not one per message.
    let mut probe = std::collections::VecDeque::new();
    let confirm = ShardMsg::EpochConfirmed {
        peer_pk: [9; 32],
        conn_tag: 1,
        direct: true,
    };
    assert!(!owe(&mut probe, confirm.clone()));
    assert!(!owe(&mut probe, ShardMsg::SessionDropped([9; 32])));
    assert_eq!(
        probe.into_iter().collect::<Vec<_>>(),
        vec![confirm, ShardMsg::SessionDropped([9; 32])]
    );
    let (mut a, m, mut worker) = shard0_and_worker(100);
    let hold = TrafficHold::default();
    a.pm.worker_holds = vec![None, Some(hold.clone())];
    worker.set_traffic_hold(hold);
    let pkt = ipv6_pkt_to(node_addr(&m.kp.public));
    assert!(!worker.on_tun(&pkt, 20).is_empty(), "sends while in step");

    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 8192>();
    let tx = [None, Some(tx)];
    fill(&tx);
    for n in 0..MAX_WORKER_BACKLOG {
        a.pm.shard_msgs
            .push(ShardMsg::PeerRemoval([(n % 200 + 50) as u8; 32]));
    }
    share_with_shards(&mut a.pm, &tx);
    assert!(worker.on_tun(&pkt, 21).is_empty(), "held");

    while !a.pm.worker_backlog[1].is_empty() {
        while rx.pop().is_some() {}
        share_with_shards(&mut a.pm, &tx);
    }
    share_with_shards(&mut a.pm, &tx);
    assert!(
        !worker.on_tun(&pkt, 22).is_empty(),
        "released once caught up"
    );
}

/// A one-shard node queues no reload for workers it does not have.
#[test]
fn a_one_shard_reload_queues_nothing() {
    let mut a = node(
        85,
        "203.0.113.85:443",
        vec!["203.0.113.85:443".parse().unwrap()],
        &[],
    );
    let p = generate_keypair().public;
    let conf = write_conf(&a, &p, true, "one-shard");
    a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    assert!(a.pm.index_of_pubkey(&p).is_some());
    assert!(!a
        .pm
        .drain_shard_msgs()
        .any(|m| matches!(m, crate::sharding::ShardMsg::ConfigReload(_))));
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// A reload compares equal only to itself, and its debug form names the
/// path but not the private key.
#[test]
fn a_shard_reload_is_its_own_and_hides_the_key() {
    let a = node(
        86,
        "203.0.113.86:443",
        vec!["203.0.113.86:443".parse().unwrap()],
        &[],
    );
    let p = generate_keypair().public;
    let conf = write_conf(&a, &p, false, "debug");
    let text = std::fs::read_to_string(&conf).unwrap();
    let config = crate::config::Config::parse_with_cert(&text, None, &mut |_| {}).unwrap();
    let one = crate::sharding::ShardReload {
        path: conf.clone(),
        config: config.clone(),
    };
    let two = crate::sharding::ShardReload {
        path: conf.clone(),
        config,
    };
    assert!(one == one);
    assert!(one != two);
    let shown = format!("{one:?}");
    assert!(shown.contains("yipd.conf"), "{shown}");
    assert!(
        !shown.contains(&crate::config::hex_encode(&a.kp.private)),
        "{shown}"
    );
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// An IPv4 packet from `src` to `dst`.
fn ipv4_pkt(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut p = ipv4_pkt_to(dst);
    p[12..16].copy_from_slice(&src.octets());
    p
}

/// Whether `pm`, with one peer, gives that peer IPv4 in either direction:
/// sends it a packet for an address nobody routes, or takes any source
/// from it.
fn sole_peer_gets_all_ipv4(pm: &PeerManager) -> (bool, bool) {
    assert_eq!(pm.peers.len(), 1);
    let other: Ipv4Addr = "198.51.100.200".parse().unwrap();
    (
        pm.route_tun_index(&ipv4_pkt_to(other)) == Some(0),
        pm.verify_ingress_ipv4(0, &ipv4_pkt(CLAIMED_V4, other)),
    )
}

/// A sole peer whose mesh IPv4 the directory gives to another member is
/// not handed all IPv4 because it has no route left: not on shard 0, not
/// on a worker, whether it was superseded before its session or after.
#[test]
fn a_superseded_sole_peer_gets_no_ipv4() {
    // Superseded before the handshake.
    let (a, _m, mut worker) = shard0_and_worker(200);
    worker.set_has_membership(true);
    assert_eq!(sole_peer_gets_all_ipv4(&a.pm), (false, false));
    assert_eq!(sole_peer_gets_all_ipv4(&worker), (false, false));

    // Superseded after it: shard 0 tells the worker with the routes.
    let (mut a, m, mut worker) = shard0_and_worker(100);
    worker.set_has_membership(true);
    assert_eq!(
        worker.route_tun_index(&ipv4_pkt_to(CLAIMED_V4)),
        Some(0),
        "m owns it"
    );
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(v4_record_seq(RIVAL_PK, 43, CLAIMED_V4, 300, 2), now_secs()));
    a.pm.reconcile_v4_owners();
    to_worker(&mut a, &mut worker);
    assert!(!routes_claimed_v4(&a, &m));
    assert_eq!(sole_peer_gets_all_ipv4(&a.pm), (false, false));
    assert_eq!(sole_peer_gets_all_ipv4(&worker), (false, false));
}

/// Two nodes without membership or allowed_ips: the one peer gets all
/// IPv4, both ways, as before.
#[test]
fn a_plain_two_node_peer_still_gets_all_ipv4() {
    let pm = PeerManager::new(
        [9u8; 32],
        [10u8; 32],
        &[PeerConfig {
            public_key: generate_keypair().public,
            endpoint: Some("192.0.2.77:443".parse().unwrap()),
            alias: None,
            kem: None,
            pq_public_key: None,
        }],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert_eq!(sole_peer_gets_all_ipv4(&pm), (true, true));
}

/// Only a sharded shard 0 queues removals and reloads for workers: a
/// worker that removes a peer or reloads queues neither.
#[test]
fn a_worker_queues_no_removal_or_reload() {
    let mut a = node(
        87,
        "203.0.113.87:443",
        vec!["203.0.113.87:443".parse().unwrap()],
        &[],
    );
    let x = node(
        88,
        "203.0.113.88:443",
        vec!["203.0.113.88:443".parse().unwrap()],
        &[],
    );
    let (mut worker, _, _) = ctrl_worker(&mut a, &[&x]);
    worker.remove_peer(&x.kp.public).unwrap();
    let p = generate_keypair().public;
    let conf = write_conf(&a, &p, true, "worker-reload");
    worker.reload_config(Some(conf.to_str().unwrap())).unwrap();
    assert!(worker.index_of_pubkey(&p).is_some());
    assert!(!worker.drain_shard_msgs().any(|m| matches!(
        m,
        crate::sharding::ShardMsg::PeerRemoval(_) | crate::sharding::ShardMsg::ConfigReload(_)
    )));
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// A reload that makes a controller peer static gives it back the PQ key
/// it had before the controller took it over, if the controller's is
/// still the one it has.
#[test]
fn a_reload_gives_a_controller_peer_its_own_pq_key_back() {
    let (mut a, r1, _r2) = mesh();
    let pk = r1.kp.public;
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    a.pm.peers[i].pq_public_key = Some(vec![7; 32]);
    adopt_by_hand(&mut a.pm, pk, "192.0.2.10:443".parse().unwrap());
    assert_eq!(a.pm.peers[i].pq_public_key, None, "the controller's");
    let conf = write_conf(&a, &pk, true, "pq-back");
    a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    let i = a.pm.index_of_pubkey(&pk).unwrap();
    assert!(!a.pm.is_ctrl_peer(&pk));
    assert_eq!(a.pm.peers[i].pq_public_key, Some(vec![7; 32]));
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// A sole member whose certificate claims no IPv4 still gets all IPv4:
/// nothing claims or withholds an address for it.
#[test]
fn a_sole_member_without_ipv4_claims_still_gets_all_ipv4() {
    let mut a = node(
        89,
        "203.0.113.89:443",
        vec!["203.0.113.89:443".parse().unwrap()],
        &[],
    );
    let mut b = node(
        90,
        "203.0.113.90:443",
        vec!["203.0.113.90:443".parse().unwrap()],
        &[],
    );
    a.pm.admit_member(b.kp.public, vec![b.ep], 0);
    assert!(dial(&mut a, &mut b, "203.0.113.89:443", 0));
    assert!(!a.pm.route_table_v4.has_any_routes());
    let other: Ipv4Addr = "198.51.100.200".parse().unwrap();
    assert_eq!(a.pm.peers.len(), 1);
    assert_eq!(a.pm.route_tun_index(&ipv4_pkt_to(other)), Some(0));
    assert!(a.pm.verify_ingress_ipv4(0, &ipv4_pkt(other, other)));
}

/// At the cap a peer's older teardowns go when a later teardown or
/// removal of it is owed: the backlog stays bounded.
#[test]
fn the_backlog_cap_keeps_a_peers_last_teardown() {
    use crate::sharding::{owe, ShardMsg, COMPACT_FROM};
    let p = [1u8; 32];
    let q = [2u8; 32];
    let mut owed = std::collections::VecDeque::new();
    for _ in 0..(COMPACT_FROM - 3) {
        owe(&mut owed, ShardMsg::SessionDropped(p));
    }
    owe(&mut owed, ShardMsg::SessionDropped(q));
    owe(&mut owed, ShardMsg::PeerRemoval(q));
    owe(&mut owed, ShardMsg::SessionDropped(p));
    assert_eq!(
        owed.iter().cloned().collect::<Vec<_>>(),
        vec![ShardMsg::PeerRemoval(q), ShardMsg::SessionDropped(p)]
    );
}

/// A controller prefix shorter than a mesh IPv4's lease does not take the
/// address from its owner: the owner's `/32` wins, while the rest of the
/// prefix goes to the listed peer.
#[test]
fn a_shorter_controller_prefix_does_not_capture_a_lease() {
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    assert!(routes_claimed_v4(&a, &m), "m owns it");
    let x = node(
        44,
        "203.0.113.44:443",
        vec!["203.0.113.44:443".parse().unwrap()],
        &[],
    );
    a.pm.ctrl_peers.insert(x.kp.public);
    a.pm.ctrl_routes_v4.insert(
        x.kp.public,
        vec![
            ("10.99.0.0".parse().unwrap(), 24),
            ("10.98.0.0".parse().unwrap(), 24),
        ],
    );
    // Another peer's cert route as long as the controller's: the
    // controller's still wins there.
    a.pm.install_owned_v4_routes([47; 32], vec![("10.98.0.0".parse().unwrap(), 24)]);
    a.pm.refresh_allowed_ips();
    assert!(routes_claimed_v4(&a, &m), "the lease stays with m");
    assert_eq!(
        a.pm.route_table_v4.lookup("10.99.0.77".parse().unwrap()),
        Some(x.kp.public)
    );
    assert_eq!(
        a.pm.route_table_v4.lookup("10.98.0.1".parse().unwrap()),
        Some(x.kp.public)
    );
}

fn v4_record_until(
    pk: [u8; 32],
    seed: u8,
    v4: Ipv4Addr,
    not_before: u64,
    not_after: u64,
) -> yip_membership::Record {
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&[seed; 32]);
    let mut cert = mk_cert(&ca, pk, sign.verifying_key().to_bytes());
    cert.not_before = not_before;
    cert.not_after = not_after;
    cert.set_node_ipv4(v4, 24);
    cert.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&cert))
        .to_bytes();
    let mut r = yip_membership::Record {
        node_id: yip_membership::node_id(&pk),
        cert,
        endpoints: vec![],
        seq: 1,
        sig: [0u8; 64],
        tags: Vec::new(),
    };
    let body = record_signing_body(&r);
    r.sig = record_sign(&body, &sign.to_bytes());
    r
}

/// A peer the ownership check withheld an address from, with no record of
/// its own in the directory, gets the address back once the owner's
/// record goes: it is no longer held as withheld.
#[test]
fn a_withheld_peer_without_a_record_gets_its_address_back() {
    let mut a = node(
        45,
        "203.0.113.45:443",
        vec!["203.0.113.45:443".parse().unwrap()],
        &[],
    );
    let mut m = node_with_cert(
        46,
        "203.0.113.46:443",
        vec!["203.0.113.46:443".parse().unwrap()],
        &[],
        false,
        |_, cert| {
            cert.not_before = 150;
            cert.set_node_ipv4(CLAIMED_V4, 24);
        },
    );
    let now = now_secs();
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(
        v4_record_until(RIVAL_PK, 43, CLAIMED_V4, 200, now + 600),
        now
    ));
    a.pm.admit_member(m.kp.public, vec![m.ep], 0);
    assert!(dial(&mut a, &mut m, "203.0.113.45:443", 0));
    assert!(a
        .pm
        .membership
        .as_ref()
        .unwrap()
        .record_for(&m.kp.public)
        .is_none());
    assert!(!routes_claimed_v4(&a, &m), "the rival owns it");
    assert!(a.pm.route_table_v4.cert_withheld(&m.kp.public));

    a.pm.membership.as_mut().unwrap().sweep(now + 400 * 86_400);
    a.pm.reconcile_v4_owners();
    assert!(routes_claimed_v4(&a, &m), "free again: m's");
    assert!(!a.pm.route_table_v4.cert_withheld(&m.kp.public));
}

/// `m`, with a session and no record of its own, offered two mesh IPv4s:
/// [`CLAIMED_V4`], held by a rival until `now + 600`, and [`OTHER_V4`],
/// held by another until long after.
const OTHER_V4: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 10);

fn withheld_twice() -> (Node, Node, u64) {
    let mut a = node(
        45,
        "203.0.113.45:443",
        vec!["203.0.113.45:443".parse().unwrap()],
        &[],
    );
    let mut m = node_with_cert(
        46,
        "203.0.113.46:443",
        vec!["203.0.113.46:443".parse().unwrap()],
        &[],
        false,
        |_, cert| {
            cert.not_before = 150;
            cert.set_node_ipv4(CLAIMED_V4, 24);
        },
    );
    let now = now_secs();
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(
        v4_record_until(RIVAL_PK, 43, CLAIMED_V4, 200, now + 600),
        now
    ));
    assert!(dir.ingest_record(
        v4_record_until([48; 32], 49, OTHER_V4, 200, now + 800 * 86_400),
        now
    ));
    a.pm.admit_member(m.kp.public, vec![m.ep], 0);
    assert!(dial(&mut a, &mut m, "203.0.113.45:443", 0));
    a.pm.install_owned_v4_routes(m.kp.public, vec![(CLAIMED_V4, 32), (OTHER_V4, 32)]);
    assert!(a.pm.route_table_v4.cert_routes_for(&m.kp.public).is_empty());
    assert!(a.pm.route_table_v4.cert_withheld(&m.kp.public));
    (a, m, now)
}

/// The rival's cert in [`withheld_twice`] has expired: [`CLAIMED_V4`] is
/// free.
fn free_claimed(a: &mut Node, now: u64) {
    a.pm.membership.as_mut().unwrap().sweep(now + 400 * 86_400);
}

/// A withheld peer gets back whichever of its addresses is free, and
/// stays withheld while another is not.
#[test]
fn a_withheld_peer_gets_back_the_addresses_that_are_free() {
    let (mut a, m, now) = withheld_twice();
    free_claimed(&mut a, now);
    a.pm.reconcile_v4_owners();
    assert_eq!(
        a.pm.route_table_v4.cert_routes_for(&m.kp.public),
        vec![(CLAIMED_V4, 32)]
    );
    assert!(a.pm.route_table_v4.cert_withheld(&m.kp.public));
    assert_ne!(a.pm.route_table_v4.lookup(OTHER_V4), Some(m.kp.public));
}

/// Without a session, or with an expired certificate, a withheld peer
/// gets nothing back, though its address is free.
#[test]
fn a_withheld_peer_without_a_session_or_valid_cert_gets_nothing_back() {
    let (mut a, m, now) = withheld_twice();
    // Offering only the address that frees up.
    a.pm.install_owned_v4_routes(m.kp.public, vec![(CLAIMED_V4, 32)]);
    let i = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    a.pm.peers[i].admitted_cert_not_after = Some(1);
    free_claimed(&mut a, now);
    a.pm.reconcile_v4_owners();
    assert!(a.pm.route_table_v4.cert_routes_for(&m.kp.public).is_empty());
    assert!(a.pm.route_table_v4.cert_withheld(&m.kp.public));

    // Never a peer: offered routes alone give it nothing.
    let (mut a, _, now) = withheld_twice();
    let stranger = [77u8; 32];
    a.pm.install_owned_v4_routes(stranger, vec![(CLAIMED_V4, 32)]);
    assert!(a.pm.route_table_v4.cert_withheld(&stranger));
    free_claimed(&mut a, now);
    a.pm.reconcile_v4_owners();
    assert!(a.pm.route_table_v4.cert_routes_for(&stranger).is_empty());
}

/// Shard 0 `a` and a worker; member `c` owns [`CLAIMED_V4`] in `a`'s
/// directory but has no session, and another member owns
/// [`LEAVING_V4`] until `now + 600`; controller peer `b` is listed with
/// `10.99.0.0/24`, which covers both.
fn owner_under_ctrl_prefix() -> (Node, Node, Node, PeerManager) {
    let (mut a, c) = claimed_v4_dir(100);
    let now = now_secs();
    assert!(a.pm.membership.as_mut().unwrap().ingest_record(
        v4_record_until([50; 32], 51, LEAVING_V4, 200, now + 600),
        now
    ));
    let (mut worker, tx, rx) = ctrl_worker(&mut a, &[]);
    // As on a mesh node's worker (it holds no directory itself).
    worker.set_has_membership(true);
    let b = node_with_cert(
        47,
        "203.0.113.47:443",
        vec!["203.0.113.47:443".parse().unwrap()],
        &[],
        false,
        |_, cert| {
            cert.set_advertised_routes_v4(&[("10.99.0.0".parse().unwrap(), 24)]);
        },
    );
    let mut listing = ctrl_listing(&b);
    listing.routes_v4 = vec!["10.99.0.0/24".into()];
    ctrl_send(&mut a, ctrl_delta(false, vec![listing], vec![]));
    deliver(&mut a, &mut worker, &tx, &rx);
    assert!(a.pm.is_ctrl_peer(&b.kp.public));
    let elsewhere: Ipv4Addr = "10.99.0.77".parse().unwrap();
    assert_eq!(a.pm.route_table_v4.lookup(elsewhere), Some(b.kp.public));
    assert_eq!(worker.route_table_v4.lookup(elsewhere), Some(b.kp.public));
    (a, b, c, worker)
}

/// A flow to a member's mesh IPv4 under another peer's controller prefix,
/// while the member has no session and only a worker sees the flow: the
/// worker does not send it to the controller's peer but hands it on (the
/// shard loop passes a packet whose target has no session to shard 0),
/// and shard 0 dials the member, not the controller's peer. Nothing was
/// admitted before the traffic.
#[test]
fn a_worker_flow_to_an_owner_under_a_controller_prefix_makes_shard_0_dial_it() {
    let (mut a, b, c, worker) = owner_under_ctrl_prefix();
    assert!(
        a.pm.index_of_pubkey(&c.kp.public).is_none(),
        "not admitted yet"
    );
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), None);
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    let pkt = ipv4_pkt_to(CLAIMED_V4);
    assert!(worker.route_tun_index(&pkt).is_none());
    assert!(!worker.is_tun_target_established(&pkt));

    let _ = a.pm.on_tun(&pkt, 10);
    let ci = a.pm.index_of_pubkey(&c.kp.public).expect("c admitted");
    assert!(
        !a.pm.peers[ci].pending_tun.is_empty(),
        "the packet waits for c"
    );
    let bi = a.pm.index_of_pubkey(&b.kp.public).unwrap();
    assert!(a.pm.peers[bi].pending_tun.is_empty(), "nothing for b");
    assert!(!matches!(
        a.pm.peers[bi].state,
        PeerSessionState::Handshaking(_)
    ));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(c.kp.public));
}

/// A member's address under [`owner_under_ctrl_prefix`]'s controller
/// prefix whose certificate expires.
const LEAVING_V4: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 11);

/// Once the owner's certificate expires and its record leaves the
/// directory, the address is the controller route's again, on shard 0 and
/// the worker.
#[test]
fn an_owner_that_leaves_the_directory_gives_the_address_back_to_the_controller_route() {
    let (mut a, b, _c, mut worker) = owner_under_ctrl_prefix();
    assert_eq!(a.pm.route_table_v4.lookup(LEAVING_V4), None);
    assert_eq!(worker.route_table_v4.lookup(LEAVING_V4), None);
    let (tx, rx) = yip_io::spsc::spsc_channel::<crate::sharding::ShardMsg, 64>();
    let tx = [None, Some(tx)];
    a.pm.membership
        .as_mut()
        .unwrap()
        .sweep(now_secs() + 400 * 86_400);
    a.pm.reconcile_v4_owners();
    deliver(&mut a, &mut worker, &tx, &rx);
    assert_eq!(a.pm.route_table_v4.lookup(LEAVING_V4), Some(b.kp.public));
    assert_eq!(worker.route_table_v4.lookup(LEAVING_V4), Some(b.kp.public));
    // c still owns its address.
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), None);
}

/// `a` with member `c` (admitted, no session) owning [`CLAIMED_V4`] (or
/// contesting it, with `rival_not_before == 150`), and controller peer
/// `b` listed with `ctrl` and holding `cert` as its cert routes.
fn ctrl_peer_with_routes(
    rival_not_before: u64,
    ctrl: (Ipv4Addr, u8),
    cert: Vec<(Ipv4Addr, u8)>,
) -> (Node, Node, [u8; 32]) {
    let (mut a, c) = claimed_v4_pair(rival_not_before);
    let b = [47u8; 32];
    a.pm.admit_member(b, vec!["203.0.113.47:443".parse().unwrap()], 0);
    a.pm.ctrl_peers.insert(b);
    a.pm.ctrl_routes_v4.insert(b, vec![ctrl]);
    a.pm.install_owned_v4_routes(b, cert);
    a.pm.refresh_allowed_ips();
    (a, c, b)
}

/// An IPv4 packet from `src` to `dst`.
fn ipv4_pkt_from(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut p = ipv4_pkt_to(dst);
    p[12..16].copy_from_slice(&src.octets());
    p
}

/// A controller default route for `b`, whose certificate also grants it
/// `10.99.0.0/16`: `c`'s address under it goes to nobody while `c` has no
/// session (so `b` may not send from it either), and to `c` once it has
/// one. A config reload keeps it so.
#[test]
fn a_controller_peers_longer_cert_route_does_not_take_an_owners_address() {
    let (mut a, mut c, b) = ctrl_peer_with_routes(
        100,
        ("0.0.0.0".parse().unwrap(), 0),
        vec![("10.99.0.0".parse().unwrap(), 16)],
    );
    let elsewhere: Ipv4Addr = "10.99.3.3".parse().unwrap();
    assert_eq!(a.pm.route_table_v4.lookup(elsewhere), Some(b));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    let bi = a.pm.index_of_pubkey(&b).unwrap();
    let spoofed = ipv4_pkt_from(CLAIMED_V4, "10.99.0.1".parse().unwrap());
    assert!(!a.pm.verify_ingress_ipv4(bi, &spoofed));

    let p = generate_keypair().public;
    let conf = write_conf_on(&a, &p, true, "yield-reload", "yip0", None);
    a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    assert!(a
        .pm
        .route_table_v4
        .ctrl_yield()
        .contains(&(CLAIMED_V4, Some(c.kp.public))));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());

    assert!(dial(&mut a, &mut c, "203.0.113.41:443", 0));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(c.kp.public));
    let bi = a.pm.index_of_pubkey(&b).unwrap();
    let ci = a.pm.index_of_pubkey(&c.kp.public).unwrap();
    assert!(!a.pm.verify_ingress_ipv4(bi, &spoofed));
    assert!(a.pm.verify_ingress_ipv4(ci, &spoofed));
}

/// Under a controller default route, a member with a session and an
/// operator alias keeps its mesh IPv4 in the name table: `db` has an
/// address record and the reverse lookup finds it, as the packets go there.
#[test]
fn an_aliased_owner_under_a_controller_default_route_keeps_its_ipv4_name() {
    let (mut a, mut c, _b) = ctrl_peer_with_routes(100, ("0.0.0.0".parse().unwrap(), 0), vec![]);
    assert!(dial(&mut a, &mut c, "203.0.113.41:443", 0));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(c.kp.public));
    let ci = a.pm.index_of_pubkey(&c.kp.public).unwrap();
    a.pm.peers[ci].alias = Some("db".into());
    a.pm.rebuild_name_table();
    let names = a.pm.name_table();
    let db = names.by_name("db").expect("db is named");
    assert_eq!(db.ipv4, Some(CLAIMED_V4));
    assert_eq!(names.by_ipv4(&CLAIMED_V4), Some("db"));
}

/// A single shard keeps its owner set to itself: nothing is queued for
/// workers it does not have.
#[test]
fn a_single_shard_queues_no_owner_set_for_workers() {
    let (a, _c, _b) = ctrl_peer_with_routes(100, ("10.99.0.0".parse().unwrap(), 24), vec![]);
    assert_eq!(a.pm.num_shards, 1);
    assert!(
        !a.pm.route_table_v4.ctrl_yield().is_empty(),
        "an owner set was made"
    );
    assert!(!a
        .pm
        .shard_msgs
        .iter()
        .any(|m| matches!(m, crate::sharding::ShardMsg::CtrlYieldV4(_))));
}

/// A contested mesh IPv4 (two certificates tie) under a controller route
/// goes to nobody, not to the controller's peer.
#[test]
fn a_contested_address_under_a_controller_route_goes_nowhere() {
    let (a, _c, b) = ctrl_peer_with_routes(150, ("10.99.0.0".parse().unwrap(), 24), vec![]);
    assert_eq!(
        a.pm.membership.as_ref().unwrap().v4_claim(&CLAIMED_V4),
        crate::membership::V4Claim::Contested
    );
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    assert_eq!(
        a.pm.route_table_v4.lookup("10.99.0.77".parse().unwrap()),
        Some(b)
    );
}

/// Removing an operator peer whose route covered an owner's address under
/// a controller prefix leaves that address the owner's, not the
/// controller's peer's, on shard 0 and the worker.
#[test]
fn removing_an_operator_route_over_an_owners_address_keeps_it_the_owners() {
    let (mut a, _b, c, mut worker) = owner_under_ctrl_prefix();
    let (tx, rx) = yip_io::spsc::spsc_channel::<crate::sharding::ShardMsg, 64>();
    let tx = [None, Some(tx)];
    let p = generate_keypair().public;
    let conf = write_conf_on(&a, &p, true, "yield-rm", "yip0", Some("10.99.0.0/25"));
    a.pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    deliver(&mut a, &mut worker, &tx, &rx);
    assert_eq!(
        a.pm.route_table_v4.lookup(CLAIMED_V4),
        Some(p),
        "the operator's"
    );
    a.pm.remove_peer(&p).unwrap();
    deliver(&mut a, &mut worker, &tx, &rx);
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), None);
    assert_eq!(worker.route_table_v4.lookup(CLAIMED_V4), None);
    let _ = c;
    let _ = std::fs::remove_dir_all(conf.parent().unwrap());
}

/// Owners sets meeting a full worker queue: only the newest is owed.
#[test]
fn only_the_newest_owner_set_is_owed_to_a_full_worker() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let (mut a, _m, mut worker) = shard0_and_worker(100);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    fill(&tx);
    let older = std::sync::Arc::new(vec![(CLAIMED_V4, Some([5u8; 32]))]);
    let newer = std::sync::Arc::new(vec![(CLAIMED_V4, Some([6u8; 32]))]);
    a.pm.shard_msgs.push(ShardMsg::CtrlYieldV4(older));
    share_with_shards(&mut a.pm, &tx);
    a.pm.shard_msgs
        .push(ShardMsg::CtrlYieldV4(std::sync::Arc::clone(&newer)));
    share_with_shards(&mut a.pm, &tx);
    while rx.pop().is_some() {}
    let mut got = Vec::new();
    for _ in 0..4 {
        share_with_shards(&mut a.pm, &tx);
        got.extend(drain_into(&mut worker, &rx));
    }
    let sets: Vec<_> = got
        .iter()
        .filter(|m| matches!(m, ShardMsg::CtrlYieldV4(_)))
        .collect();
    assert_eq!(
        sets,
        vec![&ShardMsg::CtrlYieldV4(std::sync::Arc::clone(&newer))]
    );
    assert_eq!(worker.route_table_v4.ctrl_yield(), &newer);
}

/// An owner that gets its own `/32` back while another of its addresses
/// stays withheld keeps its withheld mark.
#[test]
fn an_owner_with_a_second_withheld_address_stays_marked() {
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    let now = now_secs();
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(
        v4_record_until([48; 32], 49, OTHER_V4, 200, now + 800 * 86_400),
        now
    ));
    a.pm.install_owned_v4_routes(m.kp.public, vec![(CLAIMED_V4, 32), (OTHER_V4, 32)]);
    assert!(a.pm.route_table_v4.cert_withheld(&m.kp.public));
    // Any owner change runs the reconcile again.
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(
        v4_record_until([52; 32], 53, "10.99.0.12".parse().unwrap(), 200, now + 600),
        now
    ));
    a.pm.reconcile_v4_owners();
    assert_eq!(
        a.pm.route_table_v4.cert_routes_for(&m.kp.public),
        vec![(CLAIMED_V4, 32)]
    );
    assert!(a.pm.route_table_v4.cert_withheld(&m.kp.public));
}

/// The controller route's own peer `b` owns an address under its `/24`:
/// a third member's longer cert route (`/28`) does not take it, even while
/// `b` has no session.
#[test]
fn a_third_members_longer_cert_route_does_not_take_the_controller_peers_address() {
    let (mut a, _c, b) = ctrl_peer_with_routes(100, ("10.99.0.0".parse().unwrap(), 24), vec![]);
    let b_v4: Ipv4Addr = "10.99.0.20".parse().unwrap();
    let d = [55u8; 32];
    a.pm.admit_member(d, vec!["203.0.113.55:443".parse().unwrap()], 0);
    a.pm.install_owned_v4_routes(d, vec![("10.99.0.16".parse().unwrap(), 28)]);
    let dir = a.pm.membership.as_mut().unwrap();
    assert!(dir.ingest_record(v4_record(b, 48, b_v4, 200), now_secs()));
    a.pm.reconcile_v4_owners();
    assert!(a.pm.route_table_v4.ctrl_yield().contains(&(b_v4, Some(b))));
    assert_eq!(a.pm.route_table_v4.lookup(b_v4), Some(b));
    // Elsewhere in its /28, `d`'s longer route still wins.
    assert_eq!(
        a.pm.route_table_v4.lookup("10.99.0.21".parse().unwrap()),
        Some(d)
    );
}

/// Gossip received through a relay checks address owners again at once:
/// a holder superseded by a newer certificate loses its `/32`.
#[test]
fn relayed_gossip_rechecks_address_owners() {
    let (mut a, mut m) = claimed_v4_pair(100);
    assert!(dial(&mut a, &mut m, "203.0.113.41:443", 0));
    assert_eq!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
    let mut dg = vec![PacketType::Gossip as u8];
    yip_membership::gossip::GossipMsg::Records(vec![v4_record([61; 32], 62, CLAIMED_V4, 200)])
        .encode(&mut dg);
    let mi = a.pm.index_of_pubkey(&m.kp.public).unwrap();
    let _ = a.pm.relayed_gossip(mi, &dg, 0);
    assert_eq!(
        a.pm.membership.as_ref().unwrap().v4_claim(&CLAIMED_V4),
        crate::membership::V4Claim::Owner([61; 32])
    );
    assert_ne!(a.pm.route_table_v4.lookup(CLAIMED_V4), Some(m.kp.public));
}

/// Owner sets owed to a full worker, around a route message: a newer
/// non-empty set takes the older one's place (ahead of the route message),
/// a set with none older owed queues behind it, and an empty set always
/// goes last.
#[test]
fn owed_owner_sets_keep_their_place_against_route_messages() {
    use crate::sharding::{share_with_shards, ShardMsg};
    let (mut a, _m, mut worker) = shard0_and_worker(100);
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [None, Some(tx)];
    let set = |b: u8| ShardMsg::CtrlYieldV4(std::sync::Arc::new(vec![(CLAIMED_V4, Some([b; 32]))]));
    let routes = ShardMsg::CtrlRoutesV4 {
        peer_pk: [47; 32],
        routes: vec![("10.99.0.0".parse().unwrap(), 24)],
    };
    let mut run = |msgs: Vec<ShardMsg>| {
        // Drain whatever earlier steps queued, then fill the queue.
        for _ in 0..4 {
            share_with_shards(&mut a.pm, &tx);
            drain_into(&mut worker, &rx);
        }
        fill(&tx);
        for m in msgs {
            a.pm.shard_msgs.push(m);
            share_with_shards(&mut a.pm, &tx);
        }
        while rx.pop().is_some() {}
        let mut got = Vec::new();
        for _ in 0..4 {
            share_with_shards(&mut a.pm, &tx);
            got.extend(drain_into(&mut worker, &rx));
        }
        got.retain(|m| matches!(m, ShardMsg::CtrlYieldV4(_) | ShardMsg::CtrlRoutesV4 { .. }));
        got
    };
    assert_eq!(
        run(vec![set(5), routes.clone(), set(6)]),
        vec![set(6), routes.clone()]
    );
    assert_eq!(
        run(vec![routes.clone(), set(7)]),
        vec![routes.clone(), set(7)]
    );
    let empty = ShardMsg::CtrlYieldV4(std::sync::Arc::new(Vec::new()));
    assert_eq!(
        run(vec![set(8), routes.clone(), empty.clone()]),
        vec![routes, empty]
    );
}

#[test]
fn a_controller_or_directory_cannot_move_a_raw_peer_onto_a_carrier() {
    use crate::config::TransportMode;
    let (mut a, _, _) = mesh();
    a.pm.enable_test_carriers();
    let carrier = peer_cfg(92, "192.0.2.10:443");
    a.pm.add_peer_with_transport(carrier, Some(TransportMode::Quic))
        .unwrap();

    let b = node(93, "192.0.2.93:443", vec![], &[]);
    let listing = ctrl_listing(&b);
    a.pm.apply_vetted_netmap_delta(&ctrl_delta(false, vec![listing.clone()], vec![]));
    assert!(a.pm.index_of_pubkey(&b.kp.public).is_none());

    a.pm.admit_member(b.kp.public, vec![b.ep], 0);
    let idx = a.pm.index_of_pubkey(&b.kp.public).unwrap();
    let conflict = "[::ffff:192.0.2.10]:443".parse().unwrap();
    let rec = mk_record(&test_ca(), 93, b.kp.public, vec![conflict], 5);
    assert!(a
        .pm
        .membership
        .as_mut()
        .unwrap()
        .ingest_record(rec, now_secs()));
    a.pm.refresh_member_endpoints(idx);
    assert_eq!(a.pm.peers[idx].endpoint, Some(b.ep));

    let mut usable = listing.clone();
    usable.endpoint = Some(b.ep.to_string());
    a.pm.apply_vetted_netmap_delta(&ctrl_delta(false, vec![usable], vec![]));
    assert!(a.pm.is_ctrl_peer(&b.kp.public));
    a.pm.apply_vetted_netmap_delta(&ctrl_delta(false, vec![listing], vec![]));
    assert_eq!(a.pm.peers[idx].endpoint, Some(b.ep));
}
