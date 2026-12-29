//! A datagram that only looks like the reply to our Init leaves the dial, or
//! the rekey, waiting for the peer's own.

use super::testutil::*;
use super::*;
use yip_crypto::generate_keypair;

/// Shaped like a reply, sealed by nobody.
fn made_up() -> Vec<u8> {
    let mut dg = vec![0x5a; 64];
    dg[0] = PacketType::HandshakeResp as u8;
    dg
}

/// The peer's own reply to `init`.
fn answer(peer: &yip_crypto::Keypair, init: &[u8]) -> Vec<u8> {
    HandshakeState::start_responder(&peer.private, init, &[])
        .unwrap()
        .1
}

fn peer_ep() -> SocketAddr {
    "10.0.0.2:51820".parse().unwrap()
}

/// A node with a dial to its one peer in flight, that peer's keys, and the
/// Init that went out.
fn dialing(via_relay: bool) -> (PeerManager, yip_crypto::Keypair, Vec<u8>) {
    let (local, peer) = (generate_keypair(), generate_keypair());
    let kem = yip_crypto::PqKemAlgorithm::MlKem768;
    let (ek, _) = yip_crypto::derive_pq_keypair(&peer.private, kem);
    let cfg = PeerConfig {
        public_key: peer.public,
        endpoint: (!via_relay).then(peer_ep),
        alias: None,
        kem: None,
        pq_public_key: Some(ek.as_bytes().to_vec()),
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[cfg]);
    pm.peers[0].relay = via_relay;
    let target = if via_relay { mock_server() } else { peer_ep() };
    pm.begin_handshake(0, target, via_relay, 0).unwrap();
    let PeerSessionState::Handshaking(dial) = &pm.peers[0].state else {
        panic!("the dial is in flight");
    };
    let init = dial.init_pkt.clone();
    (pm, peer, init)
}

/// Hand `dg` to the node: from the relay, or from the peer's address.
fn deliver(pm: &mut PeerManager, dg: &[u8], via_relay: bool, now_ms: u64) {
    if via_relay {
        let wrapped = wrap_relay_deliver(pm, dg);
        let _ = pm.on_udp(mock_server(), &wrapped, now_ms);
    } else {
        let _ = pm.on_udp(peer_ep(), dg, now_ms);
    }
}

fn dial_survives(dial_relayed: bool, junk_relayed: bool) {
    let (mut pm, peer, init) = dialing(dial_relayed);
    for now_ms in 10..13 {
        deliver(&mut pm, &made_up(), junk_relayed, now_ms);
    }
    deliver(&mut pm, &answer(&peer, &init), dial_relayed, 20);
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Established(_)),
        "the peer's reply no longer completes the dial"
    );
    assert_eq!(pm.peers[0].relay, dial_relayed);
}

#[test]
fn a_made_up_relayed_reply_leaves_a_relayed_dial_waiting() {
    dial_survives(true, true);
}

#[test]
fn a_made_up_relayed_reply_leaves_a_direct_dial_waiting() {
    dial_survives(false, true);
}

#[test]
fn a_made_up_direct_reply_leaves_a_direct_dial_waiting() {
    dial_survives(false, false);
}

/// Without a made-up reply, both dials complete: the cases above fail for
/// what they name.
#[test]
fn the_peers_own_reply_completes_either_dial() {
    for via_relay in [true, false] {
        let (mut pm, peer, init) = dialing(via_relay);
        deliver(&mut pm, &answer(&peer, &init), via_relay, 20);
        assert!(matches!(
            pm.peers[0].state,
            PeerSessionState::Established(_)
        ));
    }
}

/// Put a rekey towards `peer` in flight, and return its Init.
fn start_rekey(
    pm: &mut PeerManager,
    local: &yip_crypto::Keypair,
    peer: &yip_crypto::Keypair,
    target: SocketAddr,
    via_relay: bool,
) -> Vec<u8> {
    let (hs, init) = HandshakeState::start_initiator(
        &local.private,
        &peer.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
        panic!("the session is set up");
    };
    epochs.rekey = Some(crate::epoch::RekeyInFlight {
        hs,
        init_pkt: init.clone(),
        started_ms: 100,
        last_sent_ms: 100,
        sent_us: 100_000,
        retry_ms: 1000,
        target,
        retry_policy: crate::epoch::RekeyRetry::Normal,
        via_relay,
    });
    init
}

#[test]
fn a_made_up_direct_reply_leaves_a_rekey_waiting() {
    let (mut pm, _pm_b, _ep_a, ep_b, kp_a, kp_b) = established_pm_pair(100_000);
    let init = start_rekey(&mut pm, &kp_a, &kp_b, ep_b, false);
    let old = established_tag(&pm, 0);
    let _ = pm.on_udp(ep_b, &made_up(), 110);
    assert_eq!(established_tag(&pm, 0), old);
    let _ = pm.on_udp(ep_b, &answer(&kp_b, &init), 120);
    assert_ne!(established_tag(&pm, 0), old, "the rekey was given up");
}

#[test]
fn a_made_up_relayed_reply_leaves_a_rekey_waiting() {
    let (mut pm, local, peer, old) = established_relay_pm(100_000);
    let init = start_rekey(&mut pm, &local, &peer, mock_server(), true);
    deliver(&mut pm, &made_up(), true, 110);
    assert_eq!(established_tag(&pm, 0), Some(old));
    deliver(&mut pm, &answer(&peer, &init), true, 120);
    assert_ne!(established_tag(&pm, 0), Some(old), "the rekey was given up");
}

/// Replies that do not open cost a dial only so much work per second, and do
/// not end it.
#[test]
fn replies_that_do_not_open_are_read_at_a_limited_rate() {
    let (mut pm, peer, init) = dialing(false);
    let reply = answer(&peer, &init);
    for _ in 0..64 {
        deliver(&mut pm, &made_up(), false, 10);
    }
    deliver(&mut pm, &reply, false, 11);
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Handshaking(_)),
        "nothing more is read in that second"
    );
    deliver(&mut pm, &reply, false, 1_100);
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Established(_)
    ));
}

/// Only the first refused reply of a handshake is worth a log line.
#[test]
fn only_the_first_refused_reply_is_reported() {
    let (mut pm, _, _) = dialing(false);
    let first = |pm: &PeerManager| match &pm.peers[0].state {
        PeerSessionState::Handshaking(dial) => dial.hs.first_refusal(),
        _ => panic!("the dial is in flight"),
    };
    assert!(!first(&pm));
    deliver(&mut pm, &made_up(), false, 10);
    assert!(first(&pm));
    deliver(&mut pm, &made_up(), false, 5_000);
    assert!(!first(&pm));
}

/// A reply is one only with its type: the peer's own under another type is
/// refused, and still completes the dial under its own.
#[test]
fn a_reply_with_another_type_is_refused() {
    let (mut pm, peer, init) = dialing(false);
    let reply = answer(&peer, &init);
    let PeerSessionState::Handshaking(dial) = &mut pm.peers[0].state else {
        panic!("the dial is in flight");
    };
    let mut other = reply.clone();
    other[0] = PacketType::Data as u8;
    assert!(dial.hs.read_reply(&other, 10).is_err());
    assert!(dial.hs.read_reply(&[], 10).is_err());
    assert!(dial.hs.read_reply(&reply, 10).is_ok());
}
