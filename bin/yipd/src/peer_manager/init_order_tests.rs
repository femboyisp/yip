//! The order in which an Init from an established member is judged: whether
//! it is a repeat or old first, its certificate second, on both paths.
use super::testutil::*;
use super::*;
use ed25519_dalek::{Signer, SigningKey};

/// Its certificate's subnet, after renewal and before.
const NEW_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 60, 0, 0), 24);
const OLD_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 50, 0, 0), 24);

struct Fixture {
    pm: PeerManager,
    peer: yip_crypto::Keypair,
    /// The label of the Init that set the session up, and its bytes.
    ts: [u8; crate::handshake::TAI64N_LEN],
    init: Vec<u8>,
    /// When the member's current certificate ends.
    not_after: u64,
    relayed: bool,
}

/// A certificate for `peer` ending at `not_after` that advertises `net`.
fn cert(peer: &yip_crypto::Keypair, not_after: u64, net: (Ipv4Addr, u8)) -> Vec<u8> {
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&[6u8; 32]);
    let mut c = mk_cert(&ca, peer.public, sign.verifying_key().to_bytes());
    c.not_after = not_after;
    c.set_advertised_routes_v4(&[net]);
    c.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&c))
        .to_bytes();
    let mut bytes = Vec::new();
    c.encode(&mut bytes);
    bytes
}

fn peer_ep() -> SocketAddr {
    "10.0.0.2:2000".parse().unwrap()
}

fn elsewhere() -> SocketAddr {
    "203.0.113.77:7".parse().unwrap()
}

impl Fixture {
    /// A mesh node whose peer has just set up a session over the relay or
    /// directly, with a certificate for [`NEW_NET`] good for a day.
    fn new(relayed: bool) -> Self {
        // The node's key is the smaller, so its own Init wins a tie.
        let (local, peer) = loop {
            let (a, b) = (
                yip_crypto::generate_keypair(),
                yip_crypto::generate_keypair(),
            );
            if a.public < b.public {
                break (a, b);
            }
        };
        peer_test_key_registry()
            .lock()
            .unwrap()
            .insert(peer.public, (peer.private, [6u8; 32]));
        let cfg = PeerConfig {
            public_key: peer.public,
            endpoint: (!relayed).then(peer_ep),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let membership = membership_for(&test_ca(), local.public);
        let (pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[cfg], membership);
        let mut f = Self {
            pm,
            peer,
            ts: crate::handshake::now_tai64n(),
            init: Vec::new(),
            not_after: now_secs() + 86_400,
            relayed,
        };
        f.init = f.make_init(f.ts, &f.valid_cert());
        let init = f.init.clone();
        assert!(f.deliver(&init, peer_ep(), 0), "the session is set up");
        assert_eq!(f.pm.peers[0].relay, relayed);
        f.assert_untouched();
        f
    }

    fn make_init(&self, ts: [u8; crate::handshake::TAI64N_LEN], cert: &[u8]) -> Vec<u8> {
        HandshakeState::start_initiator(
            &self.peer.private,
            &self.pm.local_pub,
            &init_payload_with_ts(ts, cert),
        )
        .unwrap()
        .1
    }

    /// Hand `init` to the node, over the fixture's path, and say whether it
    /// answered with a response.
    fn deliver(&mut self, init: &[u8], src: SocketAddr, now_ms: u64) -> bool {
        self.deliver_over(self.relayed, init, src, now_ms)
    }

    fn deliver_over(&mut self, relayed: bool, init: &[u8], src: SocketAddr, now_ms: u64) -> bool {
        if relayed {
            let dg = relay_deliver(&self.peer, init.to_vec());
            has_relayed_handshake_resp(&self.pm.on_udp(mock_server(), &dg, now_ms))
        } else {
            !resp_bytes(&self.pm.on_udp(src, init, now_ms)).is_empty()
        }
    }

    fn valid_cert(&self) -> Vec<u8> {
        cert(&self.peer, self.not_after, NEW_NET)
    }

    fn established(&self) -> bool {
        matches!(self.pm.peers[0].state, PeerSessionState::Established(_))
    }

    /// The session, its label and what its certificate installed are those
    /// of the Init that set it up.
    fn assert_untouched(&self) {
        assert!(self.established(), "the session lives");
        assert_eq!(self.pm.peers[0].last_accepted_init_ts, Some(self.ts));
        assert_eq!(
            self.pm.peers[0].admitted_cert_not_after,
            Some(self.not_after),
            "the certificate's end is the current certificate's"
        );
        assert_eq!(
            self.pm.route_table_v4.cert_routes_for(&self.peer.public),
            vec![NEW_NET],
            "the routes are the current certificate's"
        );
    }

    /// From now on the node trusts another CA, so no certificate of the
    /// peer's verifies any more.
    fn distrust_peer(&mut self) {
        let other = SigningKey::from_bytes(&[43u8; 32]);
        self.pm.membership = Some(membership_for(&other, self.pm.local_pub));
    }
}

fn an_old_init_with_an_expired_cert(relayed: bool) {
    let mut f = Fixture::new(relayed);
    let init = f.make_init(older_ts(f.ts), &cert(&f.peer, 1, OLD_NET));
    assert!(!f.deliver(&init, elsewhere(), 1_000));
    f.assert_untouched();
}

#[test]
fn an_old_direct_init_with_an_expired_cert_changes_nothing() {
    an_old_init_with_an_expired_cert(false);
}

#[test]
fn an_old_relayed_init_with_an_expired_cert_changes_nothing() {
    an_old_init_with_an_expired_cert(true);
}

/// The same Init over the relay, to a peer reached directly.
#[test]
fn an_old_relayed_init_does_not_touch_a_direct_session() {
    let mut f = Fixture::new(false);
    let init = f.make_init(older_ts(f.ts), &cert(&f.peer, 1, OLD_NET));
    assert!(!f.deliver_over(true, &init, elsewhere(), 1_000));
    f.assert_untouched();
    assert!(!f.pm.peers[0].relay);
}

fn an_old_init_with_an_older_valid_cert(relayed: bool) {
    let mut f = Fixture::new(relayed);
    let init = f.make_init(older_ts(f.ts), &cert(&f.peer, now_secs() + 60, OLD_NET));
    assert!(!f.deliver(&init, elsewhere(), 1_000));
    f.assert_untouched();
}

#[test]
fn an_old_direct_init_with_an_older_valid_cert_changes_nothing() {
    an_old_init_with_an_older_valid_cert(false);
}

#[test]
fn an_old_relayed_init_with_an_older_valid_cert_changes_nothing() {
    an_old_init_with_an_older_valid_cert(true);
}

/// A fresh Init installs its certificate along with the new epoch.
#[test]
fn a_fresh_direct_init_installs_its_cert() {
    let mut f = Fixture::new(false);
    f.ts = newer_ts(f.ts);
    f.not_after += 60;
    let init = f.make_init(f.ts, &f.valid_cert());
    assert!(f.deliver(&init, peer_ep(), 1_000));
    f.assert_untouched();
}

fn a_fresh_init_with_an_expired_cert(relayed: bool) {
    let mut f = Fixture::new(relayed);
    let init = f.make_init(newer_ts(f.ts), &cert(&f.peer, 1, OLD_NET));
    assert!(!f.deliver(&init, peer_ep(), 1_000));
    assert!(!f.established(), "the session ends");
    assert!(f.pm.by_tag.is_empty());
    assert_eq!(
        f.pm.peers[0].last_accepted_init_ts,
        Some(f.ts),
        "a refused Init's label is not an accepted one"
    );
    // The label of the refused Init is still good for one that verifies.
    let init = f.make_init(newer_ts(f.ts), &f.valid_cert());
    assert!(f.deliver(&init, peer_ep(), 2_000));
    assert!(f.established());
}

#[test]
fn a_fresh_direct_init_with_an_expired_cert_ends_the_session() {
    a_fresh_init_with_an_expired_cert(false);
}

#[test]
fn a_fresh_relayed_init_with_an_expired_cert_ends_the_session() {
    a_fresh_init_with_an_expired_cert(true);
}

/// A repeat is answered from the cache without another look at its
/// certificate: both the Init that set the session up and one that rekeyed.
fn a_repeat_is_answered(relayed: bool) {
    let mut f = Fixture::new(relayed);
    let first = f.init.clone();
    let ts = newer_ts(f.ts);
    let rekey = f.make_init(ts, &f.valid_cert());
    assert!(f.deliver(&rekey, peer_ep(), 1_000));
    let next = next_conn_tag(&f.pm);
    f.distrust_peer();
    assert!(f.deliver(&rekey, peer_ep(), 2_000), "the rekey's repeat");
    assert!(f.deliver(&first, peer_ep(), 2_000), "the first's repeat");
    assert!(f.established());
    assert_eq!(next_conn_tag(&f.pm), next, "no new epoch");
    assert_eq!(f.pm.peers[0].last_accepted_init_ts, Some(ts));
}

#[test]
fn a_repeated_direct_init_gets_its_cached_answer() {
    a_repeat_is_answered(false);
}

#[test]
fn a_repeated_relayed_init_gets_its_cached_answer() {
    a_repeat_is_answered(true);
}

impl Fixture {
    /// The node starts a handshake of its own.
    fn begin(&mut self, now_ms: u64) -> Vec<u8> {
        let target = if self.relayed {
            mock_server()
        } else {
            peer_ep()
        };
        let dgs = self
            .pm
            .begin_handshake(0, target, self.relayed, now_ms)
            .expect("an Init goes out");
        if self.relayed {
            let [init]: [Vec<u8>; 1] = relayed_handshakes(&dgs)
                .try_into()
                .expect("one relayed Init");
            init
        } else {
            single_handshake(&dgs)
        }
    }

    /// The peer answers that handshake with its current certificate.
    fn answer(&mut self, init: &[u8], now_ms: u64) {
        let payload = crate::handshake::frame_resp_payload(&self.valid_cert(), None);
        let (_, resp, _, _) = HandshakeState::start_responder_with_kem(
            &self.peer.private,
            init,
            &payload,
            yip_crypto::PqKemAlgorithm::MlKem768,
        )
        .unwrap();
        if self.relayed {
            let dg = relay_deliver(&self.peer, resp);
            let _ = self.pm.on_udp(mock_server(), &dg, now_ms);
        } else {
            let _ = self.pm.on_udp(peer_ep(), &resp, now_ms);
        }
        self.assert_untouched();
    }
}

/// An Init refused for its certificate while there was no session cannot
/// end one this node set up since: no Init of the peer's was accepted in
/// between, so only the refused label tells it from a fresh one.
fn a_refused_init_ends_nothing_later(relayed: bool) {
    let mut f = Fixture::new(relayed);
    f.pm.drop_session(0, 1_000);
    let refused = f.make_init(newer_ts(f.ts), &cert(&f.peer, 1, OLD_NET));
    assert!(!f.deliver(&refused, peer_ep(), 1_000));
    assert!(!f.established());
    let init = f.begin(2_000);
    f.answer(&init, 2_100);

    assert!(!f.deliver(&refused, elsewhere(), 3_000));
    f.assert_untouched();
}

#[test]
fn a_refused_direct_init_does_not_end_a_later_session() {
    a_refused_init_ends_nothing_later(false);
}

#[test]
fn a_refused_relayed_init_does_not_end_a_later_session() {
    a_refused_init_ends_nothing_later(true);
}

/// Nor can one that lost the tie against this node's own Init, once its
/// certificate has ended.
fn an_init_that_lost_the_tie_ends_nothing_later(relayed: bool) {
    let mut f = Fixture::new(relayed);
    f.pm.drop_session(0, 1_000);
    let init = f.begin(2_000);
    let lost_ts = newer_ts(f.ts);
    let lost = f.make_init(lost_ts, &f.valid_cert());
    assert!(!f.deliver(&lost, peer_ep(), 2_050));
    // The valid losing-tie Init advances `last_accepted_init_ts` so it cannot
    // be replayed once the session is established or returns to Idle.
    f.ts = lost_ts;
    f.answer(&init, 2_100);

    f.distrust_peer();
    assert!(!f.deliver(&lost, elsewhere(), 3_000));
    f.assert_untouched();
}

#[test]
fn a_direct_init_that_lost_the_tie_does_not_end_the_session() {
    an_init_that_lost_the_tie_ends_nothing_later(false);
}

#[test]
fn a_relayed_init_that_lost_the_tie_does_not_end_the_session() {
    an_init_that_lost_the_tie_ends_nothing_later(true);
}

/// An unknown member's Init from before this node started leaves no peer
/// entry behind, whatever its certificate.
#[test]
fn an_old_init_admits_no_new_peer() {
    let mut f = Fixture::new(false);
    let old = f.make_init(older_ts(f.pm.boot_floor_ts), &f.valid_cert());
    f.pm.remove_peer(&f.peer.public).unwrap();
    assert!(!f.deliver(&old, elsewhere(), 1_000));
    assert!(f.pm.peers.is_empty());
    let fresh = f.make_init(newer_ts(f.ts), &f.valid_cert());
    assert!(f.deliver(&fresh, peer_ep(), 2_000));
    assert!(f.established());
}
