//! What puts a peer without a session on the relay path.

use super::testutil::*;
use super::*;
use yip_crypto::generate_keypair;

/// A node with a relay and one peer it dials directly, that dial in flight.
fn dialing(kp_l: &yip_crypto::Keypair, kp_p: &yip_crypto::Keypair) -> PeerManager {
    let peer = PeerConfig {
        public_key: kp_p.public,
        endpoint: Some("10.0.0.2:51820".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(kp_l, &[peer]);
    let _ = pm.on_tun(&[0u8; 40], 0);
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    pm
}

/// Where the next retry of the dial goes.
fn retries(pm: &mut PeerManager) -> Vec<SocketAddr> {
    let out = pm.tick(HANDSHAKE_RETRY_MS * 2).unwrap_or_default();
    out.iter()
        .filter(|d| {
            d.dst != mock_server()
                || matches!(
                    yip_rendezvous::decode(&d.bytes),
                    Some(yip_rendezvous::Message::RelaySend { .. })
                )
        })
        .map(|d| d.dst)
        .collect()
}

/// Bytes that claim to come from a peer through the relay prove nothing, so
/// they must not move the dial in flight off the peer's own address.
#[test]
fn a_made_up_relayed_datagram_does_not_move_the_dial() {
    let (kp_l, kp_p) = (generate_keypair(), generate_keypair());
    let endpoint: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let mut pm = dialing(&kp_l, &kp_p);
    let made_up = wrap_relay_deliver(&pm, &[PacketType::Data as u8; 60]);
    let _ = pm.on_udp(mock_server(), &made_up, 10);

    let to = retries(&mut pm);
    assert!(!to.is_empty(), "the dial was not retried");
    assert!(
        to.iter().all(|&d| d == endpoint),
        "a made-up datagram sent the retry to {to:?}"
    );
}

/// The same for a peer with no dial in flight yet.
#[test]
fn a_made_up_relayed_datagram_does_not_mark_an_idle_peer() {
    let (kp_l, kp_p) = (generate_keypair(), generate_keypair());
    let peer = PeerConfig {
        public_key: kp_p.public,
        endpoint: Some("10.0.0.2:51820".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&kp_l, &[peer]);
    let made_up = wrap_relay_deliver(&pm, &[PacketType::Data as u8; 60]);
    let _ = pm.on_udp(mock_server(), &made_up, 0);
    assert!(!pm.peers[0].relay);
}

/// Nor does the peer's own Init through the relay, if it loses the tie: a
/// direct attempt stays direct until its time is up (#568).
#[test]
fn a_peers_relayed_init_does_not_move_the_dial() {
    let (mut kp_l, mut kp_p) = (generate_keypair(), generate_keypair());
    if kp_l.public > kp_p.public {
        std::mem::swap(&mut kp_l, &mut kp_p);
    }
    let mut pm = dialing(&kp_l, &kp_p);
    let (_hs, init) = HandshakeState::start_initiator(
        &kp_p.private,
        &kp_l.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let relayed = wrap_relay_deliver(&pm, &init);
    let _ = pm.on_udp(mock_server(), &relayed, 10);

    let to = retries(&mut pm);
    assert!(!to.is_empty(), "the dial was not retried");
    let endpoint: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    assert!(to.iter().all(|&d| d == endpoint), "went to {to:?}");
}
