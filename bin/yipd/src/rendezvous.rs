//! The `yipd` side of the rendezvous protocol: a `Rendezvous` trait (so a 2c
//! DHT backend can replace the configured-server one) and the
//! `ConfiguredServerRendezvous` impl that produces `EgressDatagram`s aimed at a
//! configured server and parses server datagrams into `RdvEvent`s the path
//! state machine reacts to.
use std::net::SocketAddr;

use yip_io::poll::EgressDatagram;
use yip_membership::Record;
use yip_rendezvous::{decode, encode, Message, NodeId};

/// A parsed inbound rendezvous datagram, normalized for the path SM.
///
/// Not yet consumed outside tests — Task 6 wires this into `PeerManager`'s
/// path state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdvEvent {
    /// The server told us where a peer is (answer to our `lookup`). `record`
    /// is the peer's signed directory record when the server has one on file
    /// (mesh mode) — `parse` cannot verify it (no roots), so it is surfaced
    /// as-is for `PeerManager` to verify against `Membership::verify_record`
    /// before acting on the candidate (#37 Task 5). Boxed: `Record` (a `Cert`
    /// plus endpoints/sig) is far larger than the other variants, and
    /// clippy's `large_enum_variant` flags an unboxed `Option<Record>` here.
    PeerCandidate {
        node: NodeId,
        addr: SocketAddr,
        record: Option<Box<Record>>,
    },
    /// The server asked us to punch toward a peer that looked us up.
    PunchTo { node: NodeId, addr: SocketAddr },
    /// A relayed tunnel datagram from `src`; `payload` is fed to the peer path.
    Relayed { src: NodeId, payload: Vec<u8> },
    /// The looked-up peer is not registered.
    NotFound { node: NodeId },
    /// The answer to a NAT probe (#568): a [`Message::Reflected`], for
    /// [`crate::nat::NatProber::on_reflected`].
    Reflected(Box<Message>),
    /// A member's signed NAT observations (#568), with where the server
    /// sees it. Verified by `PeerManager`, not here.
    NatObs {
        seen: SocketAddr,
        obs: Box<yip_rendezvous::NatObservations>,
    },
    /// Stateless registration challenge from the relay (v0.3.0): reply with
    /// `RegisterSignedV2`.
    RegChallenge {
        relay_id: [u8; 32],
        transport: u8,
        nonce: [u8; 16],
    },
    /// Not a message we act on.
    Ignored,
}

/// Abstraction over "how do I find/reach a peer by node id". 2b ships the
/// configured-server impl; 2c adds a DHT impl without touching `PeerManager`.
///
/// Not yet consumed outside tests — Task 6 wires a `Rendezvous` impl into
/// `PeerManager`.
pub trait Rendezvous {
    /// Emit an unsigned registration datagram, or `None` if registration is
    /// handled elsewhere (the 3c.4 relay thread sends registration itself).
    fn register(&mut self, node: NodeId, signed: Option<Record>) -> Option<EgressDatagram>;
    /// Emit a `RegChallengeReq` datagram to start a v0.3.0 signed registration,
    /// or `None` for TLS relay-dial (where the relay thread owns registration).
    fn request_challenge(&mut self) -> Option<EgressDatagram>;
    /// Emit a v0.3.0 relay- and transport-bound `RegisterSignedV2` datagram.
    fn register_v2(
        &mut self,
        record: Record,
        relay_id: [u8; 32],
        transport: u8,
        nonce: [u8; 16],
        reg_sig: [u8; 64],
    ) -> Option<EgressDatagram>;
    fn lookup(&mut self, node: NodeId) -> EgressDatagram;
    fn relay(&mut self, src: NodeId, dst: NodeId, payload: &[u8]) -> EgressDatagram;
    fn parse(&self, dg: &[u8]) -> RdvEvent;
    fn server_addr(&self) -> SocketAddr;
    /// Send this node's signed NAT observations (#568) to the server. UDP
    /// servers only: `None` elsewhere.
    fn nat_obs(&mut self, _obs: yip_rendezvous::NatObservations) -> Option<EgressDatagram> {
        None
    }
}

/// Talks to a single configured rendezvous+relay server.
///
/// Not yet constructed outside tests — Task 6 builds one from
/// `Config::rendezvous` and drives it from `PeerManager`.
pub struct ConfiguredServerRendezvous {
    server: SocketAddr,
}

impl ConfiguredServerRendezvous {
    pub fn new(server: SocketAddr) -> Self {
        Self { server }
    }

    fn to_server(&self, msg: &Message) -> EgressDatagram {
        let mut bytes = Vec::new();
        encode(msg, &mut bytes);
        EgressDatagram {
            fate: 0,
            dst: self.server,
            bytes,
            // A signed registration can be larger than a 1500-byte link
            // takes, and yip cannot cut it: leave it to IP fragmentation, as
            // for every message to the server but relayed data (#538).
            df_clear: !matches!(msg, Message::RelaySend { .. }),
        }
    }
}

impl Rendezvous for ConfiguredServerRendezvous {
    fn register(&mut self, node: NodeId, signed: Option<Record>) -> Option<EgressDatagram> {
        match signed {
            Some(record) => Some(self.to_server(&Message::RegisterSigned { record })),
            // counter bumped per-registration in 3c.4; 0 is accepted as first-seen
            None => Some(self.to_server(&Message::Register { node, counter: 0 })),
        }
    }
    fn request_challenge(&mut self) -> Option<EgressDatagram> {
        Some(self.to_server(&Message::RegChallengeReq))
    }
    fn register_v2(
        &mut self,
        record: Record,
        relay_id: [u8; 32],
        transport: u8,
        nonce: [u8; 16],
        reg_sig: [u8; 64],
    ) -> Option<EgressDatagram> {
        Some(self.to_server(&Message::RegisterSignedV2 {
            record: Box::new(record),
            relay_id,
            transport,
            nonce,
            reg_sig,
        }))
    }
    fn lookup(&mut self, node: NodeId) -> EgressDatagram {
        self.to_server(&Message::Lookup { node })
    }
    fn nat_obs(&mut self, obs: yip_rendezvous::NatObservations) -> Option<EgressDatagram> {
        Some(self.to_server(&Message::NatObs {
            seen: None,
            obs: Box::new(obs),
        }))
    }
    fn relay(&mut self, src: NodeId, dst: NodeId, payload: &[u8]) -> EgressDatagram {
        self.to_server(&Message::RelaySend {
            src,
            dst,
            payload: payload.to_vec(),
        })
    }
    fn parse(&self, dg: &[u8]) -> RdvEvent {
        match decode(dg) {
            Some(Message::PeerInfo {
                node,
                reflexive,
                record,
            }) => RdvEvent::PeerCandidate {
                node,
                addr: reflexive,
                record: record.map(Box::new),
            },
            Some(Message::PunchHint { node, reflexive }) => RdvEvent::PunchTo {
                node,
                addr: reflexive,
            },
            Some(Message::RelayDeliver { src, payload }) => RdvEvent::Relayed { src, payload },
            Some(Message::NotFound { node }) => RdvEvent::NotFound { node },
            Some(m @ Message::Reflected { .. }) => RdvEvent::Reflected(Box::new(m)),
            Some(Message::NatObs {
                seen: Some(seen),
                obs,
            }) => RdvEvent::NatObs { seen, obs },
            Some(Message::RegChallenge {
                relay_id,
                transport,
                nonce,
            }) => RdvEvent::RegChallenge {
                relay_id,
                transport,
                nonce,
            },
            _ => RdvEvent::Ignored,
        }
    }
    fn server_addr(&self) -> SocketAddr {
        self.server
    }
}

/// The 3c.4 relay-dial client's `Rendezvous` view: `Register` is owned by the
/// relay thread (so `register` is `None`), and `relay`/`parse` behave exactly
/// like the UDP impl but addressed at the relay's routing-key `SocketAddr`.
pub struct TlsRelayRendezvous {
    relay_addr: SocketAddr,
}

impl TlsRelayRendezvous {
    pub fn new(relay_addr: SocketAddr) -> Self {
        Self { relay_addr }
    }
    fn to_server(&self, msg: &Message) -> EgressDatagram {
        let mut bytes = Vec::new();
        encode(msg, &mut bytes);
        EgressDatagram {
            fate: 0,
            dst: self.relay_addr,
            bytes,
            df_clear: false,
        }
    }
}

impl Rendezvous for TlsRelayRendezvous {
    fn register(&mut self, _node: NodeId, _signed: Option<Record>) -> Option<EgressDatagram> {
        None // the relay thread owns Register (first-on-connect + keepalive)
    }
    fn request_challenge(&mut self) -> Option<EgressDatagram> {
        None
    }
    fn register_v2(
        &mut self,
        _record: Record,
        _relay_id: [u8; 32],
        _transport: u8,
        _nonce: [u8; 16],
        _reg_sig: [u8; 64],
    ) -> Option<EgressDatagram> {
        None
    }
    fn lookup(&mut self, _node: NodeId) -> EgressDatagram {
        // Never called on the straight-to-relay path (no hole-punch). Kept a
        // harmless server-addressed no-op rather than `unreachable!` so a stray
        // call can never panic the data plane.
        self.to_server(&Message::Lookup { node: [0u8; 16] })
    }
    fn relay(&mut self, src: NodeId, dst: NodeId, payload: &[u8]) -> EgressDatagram {
        self.to_server(&Message::RelaySend {
            src,
            dst,
            payload: payload.to_vec(),
        })
    }
    fn parse(&self, dg: &[u8]) -> RdvEvent {
        ConfiguredServerRendezvous::new(self.relay_addr).parse(dg)
    }
    fn server_addr(&self) -> SocketAddr {
        self.relay_addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yip_rendezvous::{encode, node_id, Message};

    fn server() -> SocketAddr {
        "203.0.113.1:51821".parse().unwrap()
    }

    #[test]
    fn register_targets_server_with_our_node_id() {
        let mut r = ConfiguredServerRendezvous::new(server());
        let me = node_id(&[1u8; 32]);
        let dg = r.register(me, None).expect("UDP register is always Some");
        assert_eq!(dg.dst, server());
        assert_eq!(
            yip_rendezvous::decode(&dg.bytes),
            Some(Message::Register {
                node: me,
                counter: 0
            })
        );
    }

    /// Decode an `EgressDatagram`'s bytes as a rendezvous `Message` (test
    /// helper mirroring `register`/`relay`'s wire framing).
    fn decode_to_server(dg: &EgressDatagram) -> Option<Message> {
        yip_rendezvous::decode(&dg.bytes)
    }

    /// Build a decode-valid `Record` whose `node_id` is exactly `node` (a
    /// test fixture, not a correctly-derived-from-pubkey record — `register`
    /// passes `signed` through unverified, so only the wire round-trip
    /// matters here). Mirrors `yip-rendezvous/src/proto.rs`'s own
    /// `sample_record` fixture, with deterministic (non-OsRng) keys since
    /// `yipd`'s dev-deps don't pull in `rand_core`.
    fn sample_record_with_node(node: NodeId) -> Record {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::cert_signing_body;
        use yip_membership::record::{record_signing_body, sign};
        use yip_membership::Cert;

        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let member_pubkey = [1u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[2u8; 32]);
        let member_sign_pubkey = member_sign_key.verifying_key().to_bytes();
        let network_id = [7u8; 16];

        let mut cert = Cert {
            version: 1,
            member_pubkey,
            member_sign_pubkey,
            network_id,
            not_before: 100,
            not_after: 200,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();

        let mut record = Record {
            node_id: node,
            cert,
            endpoints: vec!["192.0.2.1:8080".parse().unwrap()],
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = record_signing_body(&record);
        record.sig = sign(&body, &member_sign_key.to_bytes());
        record
    }

    #[test]
    fn register_emits_signed_when_record_present() {
        let mut r = ConfiguredServerRendezvous::new(server());
        let me = [3u8; 16];
        let rec = sample_record_with_node(me);
        let dg = r.register(me, Some(rec.clone())).expect("Some");
        let msg = decode_to_server(&dg);
        assert!(matches!(msg, Some(Message::RegisterSigned { record }) if record.node_id == me));
    }

    #[test]
    fn register_falls_back_to_unsigned_without_record() {
        let mut r = ConfiguredServerRendezvous::new(server());
        let me = [3u8; 16];
        let dg = r.register(me, None).expect("Some");
        assert!(
            matches!(decode_to_server(&dg), Some(Message::Register { node, .. }) if node == me)
        );
    }

    #[test]
    fn lookup_targets_server_with_queried_node_id() {
        let mut r = ConfiguredServerRendezvous::new(server());
        let peer = node_id(&[2u8; 32]);
        let dg = r.lookup(peer);
        assert_eq!(dg.dst, server());
        assert_eq!(
            yip_rendezvous::decode(&dg.bytes),
            Some(Message::Lookup { node: peer })
        );
    }

    /// Messages to the server go with DF clear, so a signed registration
    /// larger than the link still leaves (#538); relayed data does not.
    #[test]
    fn only_relayed_data_keeps_df_set() {
        let mut r = ConfiguredServerRendezvous::new(server());
        let me = node_id(&[1u8; 32]);
        assert!(r.register(me, None).expect("register").df_clear);
        assert!(r.lookup(node_id(&[2u8; 32])).df_clear);
        assert!(!r.relay(me, node_id(&[2u8; 32]), &[1]).df_clear);
    }

    #[test]
    fn server_addr_returns_configured_server() {
        let r = ConfiguredServerRendezvous::new(server());
        assert_eq!(r.server_addr(), server());
    }

    #[test]
    fn relay_wraps_payload_for_dst() {
        let mut r = ConfiguredServerRendezvous::new(server());
        let me = node_id(&[1u8; 32]);
        let peer = node_id(&[2u8; 32]);
        let dg = r.relay(me, peer, &[4, 5, 6]);
        assert_eq!(dg.dst, server());
        assert_eq!(
            yip_rendezvous::decode(&dg.bytes),
            Some(Message::RelaySend {
                src: me,
                dst: peer,
                payload: vec![4, 5, 6]
            })
        );
    }

    #[test]
    fn parse_maps_server_messages_to_events() {
        let r = ConfiguredServerRendezvous::new(server());
        let n = node_id(&[2u8; 32]);
        let a: SocketAddr = "198.51.100.7:41000".parse().unwrap();
        let mut buf = Vec::new();
        encode(
            &Message::PeerInfo {
                node: n,
                reflexive: a,
                record: None,
            },
            &mut buf,
        );
        assert!(
            matches!(r.parse(&buf), RdvEvent::PeerCandidate { node, addr, record } if node == n && addr == a && record.is_none())
        );
        buf.clear();
        encode(
            &Message::PunchHint {
                node: n,
                reflexive: a,
            },
            &mut buf,
        );
        assert!(
            matches!(r.parse(&buf), RdvEvent::PunchTo { node, addr } if node == n && addr == a)
        );
        buf.clear();
        encode(
            &Message::RelayDeliver {
                src: n,
                payload: vec![1, 2],
            },
            &mut buf,
        );
        assert!(
            matches!(r.parse(&buf), RdvEvent::Relayed { src, payload } if src == n && payload == vec![1, 2])
        );
        assert!(matches!(r.parse(&[0xFF]), RdvEvent::Ignored));
        buf.clear();
        let reflected = Message::Reflected {
            txid: [1; 8],
            applied: 0,
            observed: a,
            other_port: None,
            other_ip: None,
        };
        encode(&reflected, &mut buf);
        assert_eq!(r.parse(&buf), RdvEvent::Reflected(Box::new(reflected)));
    }

    /// #568: a member's NAT observations from the server parse with where it
    /// sees the member; ours go only to a UDP server.
    #[test]
    fn nat_observations_parse_and_go_to_udp_servers_only() {
        let cert = yip_membership::Cert {
            version: 1,
            member_pubkey: [7; 32],
            member_sign_pubkey: [8; 32],
            network_id: [9; 16],
            not_before: 0,
            not_after: 1,
            tags: vec![],
            ca_sig: [0; 64],
        };
        let obs = yip_rendezvous::NatObservations::sign(
            cert,
            3,
            &["198.51.100.7:20001".parse().unwrap()],
            &[8; 32],
        );
        let seen: SocketAddr = "198.51.100.7:20000".parse().unwrap();
        let mut r = ConfiguredServerRendezvous::new(server());
        let mut buf = Vec::new();
        encode(
            &Message::NatObs {
                seen: Some(seen),
                obs: Box::new(obs.clone()),
            },
            &mut buf,
        );
        assert_eq!(
            r.parse(&buf),
            RdvEvent::NatObs {
                seen,
                obs: Box::new(obs.clone())
            }
        );
        // Client-to-server form: not something a server sends.
        buf.clear();
        encode(
            &Message::NatObs {
                seen: None,
                obs: Box::new(obs.clone()),
            },
            &mut buf,
        );
        assert_eq!(r.parse(&buf), RdvEvent::Ignored);

        let dg = r.nat_obs(obs.clone()).expect("UDP servers get them");
        assert_eq!(dg.dst, server());
        assert!(matches!(
            yip_rendezvous::decode(&dg.bytes),
            Some(Message::NatObs { seen: None, .. })
        ));
        let mut tls = TlsRelayRendezvous::new("203.0.113.9:443".parse().unwrap());
        assert!(tls.nat_obs(obs).is_none());
    }

    #[test]
    fn tls_relay_register_is_none_but_relay_works() {
        let addr: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let mut r = TlsRelayRendezvous::new(addr);
        let n = node_id(&[7u8; 32]);
        assert!(
            r.register(n, None).is_none(),
            "thread owns Register on the TLS path"
        );
        let dg = r.relay(node_id(&[1u8; 32]), n, b"payload");
        assert_eq!(dg.dst, addr, "relay egress is addressed to the relay");
    }
}
