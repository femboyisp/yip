//! Shared test helpers for the peer_manager submodules.
#![cfg(test)]

use super::*;
use crate::wire_glue::derive_wire_keys;
use yip_crypto::{generate_keypair, Handshake};

use ed25519_dalek::{Signer as _, SigningKey};
use yip_membership::cert::cert_signing_body;
use yip_membership::record::{record_signing_body, sign as record_sign};
use yip_membership::{Record, RootSet};

pub(super) const TEST_NET: [u8; 16] = [7u8; 16];

pub(crate) fn peer_cfg(tag_byte: u8, endpoint: &str) -> PeerConfig {
    let dummy_priv = [tag_byte; 32];
    let (ek, _) = yip_crypto::derive_pq_keypair(&dummy_priv, yip_crypto::PqKemAlgorithm::MlKem768);
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert([tag_byte; 32], (dummy_priv, [0u8; 32]));
    yip_crypto::register_test_peer_key([tag_byte; 32], dummy_priv);
    PeerConfig {
        public_key: [tag_byte; 32],
        endpoint: Some(endpoint.parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: Some(ek.as_bytes().to_vec()),
    }
}

pub fn test_peer_manager() -> PeerManager {
    let kp = generate_keypair();
    let peer = peer_cfg(1, "10.0.0.1:1000");
    PeerManager::new(
        kp.private,
        kp.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    )
}

pub fn make_test_peer_manager() -> PeerManager {
    test_peer_manager()
}

/// What a handshake leaves its initiator with, the responder gone.
pub(super) fn fake_established() -> Established {
    let resp_kp = generate_keypair();
    let init_kp = generate_keypair();
    let mut res = Handshake::responder(&resp_kp.private).unwrap();
    let resp_ek = res.local_pq_ek().unwrap();
    let mut ini = Handshake::initiator_with_remote_pq_ek(
        &init_kp.private,
        &resp_kp.public,
        resp_ek.as_bytes(),
    )
    .unwrap();
    let m1 = ini.write_message(&[]).unwrap();
    let _ = res.read_message(&m1).unwrap();
    let m2 = res.write_message(&[]).unwrap();
    let _ = ini.read_message(&m2).unwrap();
    let cb = ini.channel_binding();
    let (auth_key, hp_key) = derive_wire_keys(&cb);
    let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
    Established {
        session: ini.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: ini_send_k,
        raw_recv_key: ini_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    }
}

/// Build a real `DataPlane` (via an in-process Noise handshake) with a
/// specific `conn_tag`, standing in for "a peer that has already
/// completed its handshake" — the "test seam" for demux tests: rather
/// than a special production API, the test module (being a child of
/// `peer_manager`) can just construct a `DataPlane` directly and splice
/// it into a `PeerManager`'s private `peers`/`by_tag` fields.
pub(super) fn fake_established_dataplane(conn_tag: u64, peer_addr: SocketAddr) -> DataPlane {
    let established = fake_established();
    let mut dp = DataPlane::new(
        established,
        conn_tag,
        TunnelMode::L3Tun,
        peer_addr,
        false,
        1200,
    );
    dp.settle_capabilities();
    dp
}

pub(super) fn fake_established_dataplane_with_obf(
    conn_tag: u64,
    peer_addr: SocketAddr,
    obf_on: bool,
) -> DataPlane {
    fake_established_dataplane_with_hp_key(conn_tag, peer_addr, obf_on, None)
}

/// [`fake_established_dataplane_with_obf`] with the header-protection key set
/// to `hp_key`, so the session obfuscation key derived from it is the same on
/// every run.
pub(super) fn fake_established_dataplane_with_hp_key(
    conn_tag: u64,
    peer_addr: SocketAddr,
    obf_on: bool,
    hp_key: Option<[u8; 16]>,
) -> DataPlane {
    let resp_kp = generate_keypair();
    let init_kp = generate_keypair();
    let mut ini = Handshake::initiator(&init_kp.private, &resp_kp.public).unwrap();
    let mut res = Handshake::responder(&resp_kp.private).unwrap();
    let m1 = ini.write_message(&[]).unwrap();
    let _ = res.read_message(&m1).unwrap();
    let m2 = res.write_message(&[]).unwrap();
    let _ = ini.read_message(&m2).unwrap();
    let cb = ini.channel_binding();
    let (auth_key, derived_hp_key) = derive_wire_keys(&cb);
    let hp_key = hp_key.unwrap_or(derived_hp_key);
    let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
    let established = Established {
        session: ini.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: ini_send_k,
        raw_recv_key: ini_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };
    let mut dp = DataPlane::new(
        established,
        conn_tag,
        TunnelMode::L3Tun,
        peer_addr,
        obf_on,
        1200,
    );
    dp.settle_capabilities();
    dp
}

pub(super) fn established_tag(pm: &PeerManager, idx: usize) -> Option<u64> {
    match &pm.peers[idx].state {
        PeerSessionState::Established(epochs) => Some(epochs.current().conn_tag()),
        _ => None,
    }
}

/// Join plaintext fragments using the same decoder as the receiving peer.
/// Some tests pass a full tick, which can include rendezvous envelopes
/// sharing a tag with handshake fragments.
pub(super) fn handshake_messages<'a>(packets: impl IntoIterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
    let mut join = yip_wire::fragment::HandshakeReassembler::new();
    packets
        .into_iter()
        .filter_map(|packet| join.process_datagram(packet).ok().flatten())
        .filter(|msg| is_handshake_type(msg[0]))
        .collect()
}

/// Extract an Init from a tick, skipping unrelated traffic.
pub(super) fn init_to(dgs: &[EgressDatagram], to: SocketAddr) -> Option<Vec<u8>> {
    handshake_messages(
        dgs.iter()
            .filter(|d| d.dst == to)
            .map(|d| d.bytes.as_slice()),
    )
    .into_iter()
    .find(|msg| msg[0] == u8::from(PacketType::HandshakeInit))
}

/// Require exactly one complete handshake message in plaintext egress.
pub(super) fn single_handshake(dgs: &[EgressDatagram]) -> Vec<u8> {
    let first = &dgs.first().expect("expected handshake egress").bytes;
    let count = if first.first() == Some(&yip_wire::fragment::PACKET_TYPE_HANDSHAKE_FRAG) {
        let header =
            yip_wire::fragment::HandshakeFragment::decode(first).expect("valid first fragment");
        usize::from(header.total_frags)
    } else {
        1
    };
    assert_eq!(dgs.len(), count, "unexpected extra or missing packets");
    let [msg]: [Vec<u8>; 1] = handshake_messages(dgs.iter().map(|d| d.bytes.as_slice()))
        .try_into()
        .expect("expected one handshake message");
    msg
}

/// Read the inner messages after stripping each fragment's relay envelope.
pub(super) fn relayed_handshakes<'a>(
    dgs: impl IntoIterator<Item = &'a EgressDatagram>,
) -> Vec<Vec<u8>> {
    let payloads: Vec<_> = dgs
        .into_iter()
        .filter_map(|d| match yip_rendezvous::decode(&d.bytes) {
            Some(yip_rendezvous::Message::RelaySend { payload, .. }) => Some(payload),
            _ => None,
        })
        .collect();
    handshake_messages(payloads.iter().map(Vec::as_slice))
}

/// Copy out every `[HandshakeResp]` datagram's bytes from a `DispatchOut`
/// (decoupling from the borrow so the caller can keep driving the manager).
pub(super) fn resp_bytes(out: &DispatchOut<'_>) -> Vec<Vec<u8>> {
    let egress: &[EgressDatagram] = match out {
        DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e,
        _ => &[],
    };
    handshake_messages(egress.iter().map(|d| d.bytes.as_slice()))
        .into_iter()
        .filter(|msg| msg[0] == u8::from(PacketType::HandshakeResp))
        .collect()
}

/// A minimal IPv4 packet, enough to drive `on_tun` (single-peer fallback
/// routes it to the sole peer regardless of contents).
pub(crate) fn dummy_tun_pkt() -> Vec<u8> {
    vec![0x45u8; 40]
}

// ── #34: handshake anti-replay test helpers ─────────────────────────────

/// Build a plain msg1 app payload `[form || ts || cert]` with an EXPLICIT, caller-chosen
/// `ts` label — the test-only counterpart of `handshake::frame_init_payload`
/// (which always stamps `now_tai64n()`), needed to hand-craft stale/fresh
/// Inits deterministically.
pub(super) fn init_payload_with_ts(ts: [u8; crate::handshake::TAI64N_LEN], cert: &[u8]) -> Vec<u8> {
    let mut out = vec![crate::handshake::INIT_FORM_PLAIN];
    out.extend_from_slice(&ts);
    out.extend_from_slice(cert);
    out
}

/// The cookie-echoing counterpart of [`init_payload_with_ts`] (#566):
/// `[form || ts || cookie || cert]`.
pub(super) fn init_payload_with_ts_and_cookie(
    ts: [u8; crate::handshake::TAI64N_LEN],
    cookie: &[u8],
    cert: &[u8],
) -> Vec<u8> {
    let mut out = vec![crate::handshake::INIT_FORM_COOKIE];
    out.extend_from_slice(&ts);
    out.extend_from_slice(cookie);
    out.extend_from_slice(cert);
    out
}

/// One second OLDER than `ts` (TAI64N is big-endian seconds ++ nanos, so
/// decrementing the leading 8-byte seconds field yields a label that
/// compares strictly less, lexicographically, regardless of the nanos
/// suffix).
pub(super) fn older_ts(
    ts: [u8; crate::handshake::TAI64N_LEN],
) -> [u8; crate::handshake::TAI64N_LEN] {
    let secs = u64::from_be_bytes(ts[..8].try_into().unwrap());
    let mut out = ts;
    out[..8].copy_from_slice(&(secs - 1).to_be_bytes());
    out
}

/// One second NEWER than `ts` — see `older_ts`.
pub(super) fn newer_ts(
    ts: [u8; crate::handshake::TAI64N_LEN],
) -> [u8; crate::handshake::TAI64N_LEN] {
    let secs = u64::from_be_bytes(ts[..8].try_into().unwrap());
    let mut out = ts;
    out[..8].copy_from_slice(&(secs + 1).to_be_bytes());
    out
}

// ── 9a Task 3: mid-session rekey scheduling ─────────────────────────────

/// Build a `PeerManager` with a single already-`Established` peer (via
/// `fake_established_dataplane`, spliced in like
/// `routes_inner_dst_to_owning_peer_and_demuxes_by_tag` does), its
/// `EpochSet.current_created_ms` pinned to `0`, and `rekey_interval_ms`
/// overridden to `interval_ms` (bypassing the real
/// `YIP_REKEY_INTERVAL_MS`/120s cadence so tests don't need a multi-minute
/// wait). `local_pub`/peer `public_key` are chosen by the caller so the
/// glare-winner tiebreak (`local_pub < peer.pubkey`) lands as intended.
pub(super) fn pm_with_established_peer(
    local_pub: [u8; 32],
    peer_pubkey: [u8; 32],
    interval_ms: u64,
) -> (PeerManager, u64, SocketAddr) {
    let ep: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let cfg = PeerConfig {
        public_key: peer_pubkey,
        endpoint: Some(ep),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        [7u8; 32],
        local_pub,
        &[cfg],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.rekey_interval_ms = interval_ms;
    const FAKE_TAG: u64 = 0x1234_5678_9abc_def0;
    // The session has carried data, so the rekey schedule applies to it.
    let mut dp = fake_established_dataplane(FAKE_TAG, ep);
    dp.note_data();
    // As `PeerManager::new_dataplane` does for every session.
    dp.share_copy_hint(pm.copy_hint.clone());
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
    pm.by_tag.insert(FAKE_TAG, 0);
    (pm, FAKE_TAG, ep)
}

/// `true` iff `out` (a `tick` return) carries a `[HandshakeInit]` datagram.
pub(super) fn has_handshake_init(out: Option<&[EgressDatagram]>) -> bool {
    handshake_messages(out.into_iter().flatten().map(|d| d.bytes.as_slice()))
        .iter()
        .any(|msg| msg[0] == u8::from(PacketType::HandshakeInit))
}

/// `true` iff `out` carries a rekey `[HandshakeInit]` relay-wrapped in a
/// `yip_rendezvous::Message::RelaySend` — i.e. what `relay_wrap` produces
/// for a relay-reached peer. Decoding the rendezvous envelope (rather
/// than checking the outer byte, as `has_handshake_init` does) matters
/// here: `RelaySend`'s own wire tag is 5, but a coincidental Register
/// refresh (tag 0, sent once per `tick_dispatch` when a `Rendezvous` is
/// freshly configured) would otherwise be misread as a raw
/// `[HandshakeInit]` (also discriminant 0) by `has_handshake_init`.
pub(super) fn has_relayed_handshake_init(out: Option<&[EgressDatagram]>) -> bool {
    relayed_handshakes(out.unwrap_or_default())
        .iter()
        .any(|msg| msg[0] == u8::from(PacketType::HandshakeInit))
}

// ── 9a Task 4: rekey handshake completion wiring ────────────────────────

/// Build two real `PeerManager`s and drive them through a cold-start
/// handshake (A initiates) so both land `Established` on the SAME
/// session, with `rekey_interval_ms` set to `interval_ms` on both.
/// Returns `(pm_a, pm_b, ep_a, ep_b, kp_a, kp_b)`.
pub(crate) fn established_pm_pair(
    interval_ms: u64,
) -> (
    PeerManager,
    PeerManager,
    SocketAddr,
    SocketAddr,
    yip_crypto::Keypair,
    yip_crypto::Keypair,
) {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let (ek_a, _) =
        yip_crypto::derive_pq_keypair(&kp_a.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let (ek_b, _) =
        yip_crypto::derive_pq_keypair(&kp_b.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let cfg_b = PeerConfig {
        public_key: kp_b.public,
        endpoint: Some(ep_b),
        alias: None,
        kem: None,
        pq_public_key: Some(ek_b.as_bytes().to_vec()),
    };
    let cfg_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: Some(ep_a),
        alias: None,
        kem: None,
        pq_public_key: Some(ek_a.as_bytes().to_vec()),
    };
    let mut pm_a = PeerManager::new(
        kp_a.private,
        kp_a.public,
        &[cfg_b],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let mut pm_b = PeerManager::new(
        kp_b.private,
        kp_b.public,
        &[cfg_a],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm_a.rekey_interval_ms = interval_ms;
    pm_b.rekey_interval_ms = interval_ms;

    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp_b.public, (kp_b.private, [0xBB; 32]));
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp_a.public, (kp_a.private, [0xAA; 32]));

    let init = pm_a.on_tun(&dummy_tun_pkt(), 0);
    let mut resp = Vec::new();
    for dg in init {
        resp.extend(resp_bytes(&pm_b.on_udp(ep_a, &dg.bytes, 0)));
    }
    assert_eq!(resp.len(), 1, "cold-start init must produce one resp");
    pm_a.on_udp(ep_b, &resp[0], 0);
    assert!(established_tag(&pm_a, 0).is_some());
    assert_eq!(established_tag(&pm_a, 0), established_tag(&pm_b, 0));

    (pm_a, pm_b, ep_a, ep_b, kp_a, kp_b)
}

pub(super) fn established_pm_pair_with_obf(
    interval_ms: u64,
    psk: [u8; 32],
) -> (
    PeerManager,
    PeerManager,
    SocketAddr,
    SocketAddr,
    yip_crypto::Keypair,
    yip_crypto::Keypair,
) {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let (ek_a, _) =
        yip_crypto::derive_pq_keypair(&kp_a.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let (ek_b, _) =
        yip_crypto::derive_pq_keypair(&kp_b.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let cfg_b = PeerConfig {
        public_key: kp_b.public,
        endpoint: Some(ep_b),
        alias: None,
        kem: None,
        pq_public_key: Some(ek_b.as_bytes().to_vec()),
    };
    let cfg_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: Some(ep_a),
        alias: None,
        kem: None,
        pq_public_key: Some(ek_a.as_bytes().to_vec()),
    };
    let mut pm_a = PeerManager::new(
        kp_a.private,
        kp_a.public,
        &[cfg_b],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let mut pm_b = PeerManager::new(
        kp_b.private,
        kp_b.public,
        &[cfg_a],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm_a.rekey_interval_ms = interval_ms;
    pm_b.rekey_interval_ms = interval_ms;
    pm_a.set_obf_psk(Some(psk));
    pm_b.set_obf_psk(Some(psk));

    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp_b.public, (kp_b.private, [0xBB; 32]));
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp_a.public, (kp_a.private, [0xAA; 32]));

    let dgs = pm_a.on_tun(&dummy_tun_pkt(), 0);
    // Deliver the masked junk burst and every fragment in wire order.
    let mut responses = Vec::new();
    for dg in dgs {
        let (_, _, reply) = own_dispatch(pm_b.on_udp(ep_a, &dg.bytes, 0));
        responses.extend(reply);
    }
    assert_eq!(responses.len(), 1, "cold-start init must produce one resp");
    pm_a.on_udp(ep_b, &responses[0].bytes, 0);
    assert!(established_tag(&pm_a, 0).is_some());
    assert_eq!(established_tag(&pm_a, 0), established_tag(&pm_b, 0));

    (pm_a, pm_b, ep_a, ep_b, kp_a, kp_b)
}

/// Build a two-`PeerManager` Established pair via `established_pm_pair`
/// (a large `rekey_interval_ms` so `on_tun`'s drive-rekey-schedule never
/// fires), returning `(pm_i, pm_r, old_ep)`: `pm_i` is the initiator
/// (sends data), `pm_r` is the responder whose `peers[0].endpoint` is
/// under test, and `old_ep` is `pm_r`'s currently-learned address for
/// `pm_i` (`established_pm_pair`'s `ep_a`).
pub(super) fn established_pair_for_roaming() -> (PeerManager, PeerManager, SocketAddr) {
    let (pm_i, pm_r, ep_i, _ep_r, _kp_i, _kp_r) = established_pm_pair(1_000_000);
    assert_eq!(pm_r.peers[0].endpoint, Some(ep_i));
    (pm_i, pm_r, ep_i)
}

/// `pm`'s Established peer 0's `next` epoch's `conn_tag`, panicking if
/// there is no `next` installed. Test helper for the retransmit-dedup
/// regressions below.
pub(super) fn next_conn_tag(pm: &PeerManager) -> u64 {
    match &pm.peers[0].state {
        PeerSessionState::Established(epochs) => epochs
            .next
            .as_ref()
            .expect("next must be installed")
            .dp
            .conn_tag(),
        _ => panic!("peer must be Established"),
    }
}

// ── rendezvous wiring (mock Rendezvous) ───────────────────────────────

/// A mock `Rendezvous` that records the messages it is asked to send (so a
/// test can assert on them) and parses injected server datagrams the same
/// way `ConfiguredServerRendezvous` does. `parse` reuses the real decoder,
/// so a test injects an event by `encode`-ing a `Message` and feeding it to
/// `on_udp(server, ..)`.
pub(super) struct MockRdv {
    pub(super) server: SocketAddr,
    pub(super) sent: std::rc::Rc<std::cell::RefCell<Vec<yip_rendezvous::Message>>>,
}

impl MockRdv {
    fn to_server(&self, msg: yip_rendezvous::Message) -> EgressDatagram {
        self.sent.borrow_mut().push(msg.clone());
        let mut bytes = Vec::new();
        yip_rendezvous::encode(&msg, &mut bytes);
        EgressDatagram {
            fate: 0,
            dst: self.server,
            bytes,
            df_clear: false,
        }
    }
}

impl Rendezvous for MockRdv {
    fn register(
        &mut self,
        node: NodeId,
        signed: Option<yip_membership::Record>,
    ) -> Option<EgressDatagram> {
        match signed {
            Some(record) => {
                Some(self.to_server(yip_rendezvous::Message::RegisterSigned { record }))
            }
            // counter bumped per-registration in 3c.4; 0 is accepted as first-seen
            None => Some(self.to_server(yip_rendezvous::Message::Register { node, counter: 0 })),
        }
    }
    fn request_challenge(&mut self) -> Option<EgressDatagram> {
        Some(self.to_server(yip_rendezvous::Message::RegChallengeReq))
    }
    fn register_v2(
        &mut self,
        record: yip_membership::Record,
        relay_id: [u8; 32],
        transport: u8,
        nonce: [u8; 16],
        reg_sig: [u8; 64],
    ) -> Option<EgressDatagram> {
        Some(self.to_server(yip_rendezvous::Message::RegisterSignedV2 {
            record: Box::new(record),
            relay_id,
            transport,
            nonce,
            reg_sig,
        }))
    }
    fn lookup(&mut self, node: NodeId) -> EgressDatagram {
        self.to_server(yip_rendezvous::Message::Lookup { node })
    }
    fn nat_obs(&mut self, obs: yip_rendezvous::NatObservations) -> Option<EgressDatagram> {
        Some(self.to_server(yip_rendezvous::Message::NatObs {
            seen: None,
            obs: Box::new(obs),
        }))
    }
    fn relay(&mut self, src: NodeId, dst: NodeId, payload: &[u8]) -> EgressDatagram {
        self.to_server(yip_rendezvous::Message::RelaySend {
            src,
            dst,
            payload: payload.to_vec(),
        })
    }
    fn parse(&self, dg: &[u8]) -> RdvEvent {
        match yip_rendezvous::decode(dg) {
            Some(yip_rendezvous::Message::PeerInfo {
                node,
                reflexive,
                record,
            }) => RdvEvent::PeerCandidate {
                node,
                addr: reflexive,
                record: record.map(Box::new),
            },
            Some(yip_rendezvous::Message::PunchHint { node, reflexive }) => RdvEvent::PunchTo {
                node,
                addr: reflexive,
            },
            Some(yip_rendezvous::Message::RelayDeliver { src, payload }) => {
                RdvEvent::Relayed { src, payload }
            }
            Some(yip_rendezvous::Message::NotFound { node }) => RdvEvent::NotFound { node },
            Some(m @ yip_rendezvous::Message::Reflected { .. }) => RdvEvent::Reflected(Box::new(m)),
            Some(yip_rendezvous::Message::NatObs {
                seen: Some(seen),
                obs,
            }) => RdvEvent::NatObs { seen, obs },
            Some(yip_rendezvous::Message::RegChallenge {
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

pub(super) fn mock_server() -> SocketAddr {
    "203.0.113.1:51821".parse().unwrap()
}

/// Build a `PeerManager` with a `MockRdv` rendezvous, returning the manager
/// and a shared handle to the messages the mock is asked to send.
pub(super) fn pm_with_mock_rdv(
    local: &yip_crypto::Keypair,
    peers: &[PeerConfig],
) -> (
    PeerManager,
    std::rc::Rc<std::cell::RefCell<Vec<yip_rendezvous::Message>>>,
) {
    let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let rdv: Box<dyn Rendezvous> = Box::new(MockRdv {
        server: mock_server(),
        sent: sent.clone(),
    });
    let pm = PeerManager::new(
        local.private,
        local.public,
        peers,
        TunnelMode::L3Tun,
        Some(rdv),
        None,
        false,
    );
    (pm, sent)
}

/// Like `pm_with_mock_rdv`, but with `membership` configured (mesh
/// mode) — used by the `PeerCandidate`-record-verification tests (#37
/// Task 5), which need the `MockRdv` to decode a real `PeerInfo.record`
/// AND a `Membership` to verify it against.
pub(super) fn pm_with_mock_rdv_and_membership(
    local: &yip_crypto::Keypair,
    peers: &[PeerConfig],
    membership: Membership,
) -> (
    PeerManager,
    std::rc::Rc<std::cell::RefCell<Vec<yip_rendezvous::Message>>>,
) {
    let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let rdv: Box<dyn Rendezvous> = Box::new(MockRdv {
        server: mock_server(),
        sent: sent.clone(),
    });
    let pm = PeerManager::new(
        local.private,
        local.public,
        peers,
        TunnelMode::L3Tun,
        Some(rdv),
        Some(membership),
        false,
    );
    (pm, sent)
}

/// Build a mesh (`membership: Some`) `Membership` for `local_pub` trusting
/// `ca`, whose `roots` names `ca`'s own pubkey — the convention
/// `Membership::verify_record` relies on (it treats `roots.roots`'
/// pubkeys as the trusted CA set, mirroring `bin/yip-rendezvous`'s own
/// rooted-server convention). Shared by the two `PeerCandidate`-record
/// verification tests below (#37 Task 5).
pub(super) fn membership_trusting_ca_via_roots(ca: &SigningKey, local_pub: [u8; 32]) -> Membership {
    let ca_pub = ca.verifying_key().to_bytes();
    let own_sign = SigningKey::from_bytes(&[201u8; 32]);
    let own_cert = mk_cert(ca, local_pub, own_sign.verifying_key().to_bytes());
    let roots = RootSet {
        pq_keys: Default::default(),
        roots: vec![(ca_pub, "10.0.0.99:51820".parse().unwrap())],
        version: 0,
        ca_sig: [0u8; 64],
    };
    Membership::new(
        vec![ca_pub],
        TEST_NET,
        own_cert,
        own_sign.to_bytes(),
        roots,
        vec!["10.0.0.1:51820".parse().unwrap()],
    )
}

/// `true` iff `out` carries a `[HandshakeResp]` relay-wrapped in a
/// `yip_rendezvous::Message::RelaySend` — the relay-path counterpart of
/// `has_relayed_handshake_init`, used to assert a responder replayed its
/// cached resp over the relay (#36 Task 1, Step 6).
pub(super) fn has_relayed_handshake_resp(out: &DispatchOut<'_>) -> bool {
    let egress: &[EgressDatagram] = match out {
        DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e,
        _ => &[],
    };
    relayed_handshakes(egress)
        .iter()
        .any(|msg| msg[0] == u8::from(PacketType::HandshakeResp))
}

/// Wrap `payload` as a `RelayDeliver` sourced from `pm`'s sole configured
/// peer (its `node`) — the relay-deliver counterpart of `relay_deliver`
/// for a test that already has a single-peer `PeerManager` in hand rather
/// than a raw `Keypair`. Used to redeliver an Init as if freshly
/// forwarded by the rendezvous server (#36 Task 1, Step 6).
pub(super) fn wrap_relay_deliver(pm: &PeerManager, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::RelayDeliver {
            src: pm.peers[0].node,
            payload: payload.to_vec(),
        },
        &mut buf,
    );
    buf
}

/// Build a responder `PeerManager` that has genuinely `Established` as
/// responder for a fresh initiator A, via a REAL (relayed) cold-start
/// Noise handshake — real `cached_resp`/`cached_resp_init_eph`, keyed to
/// A's actual ephemeral, and `relay == true` (required by
/// `relayed_handshake_init`'s `Established(_) if self.peers[idx].relay`
/// gate, #91 final review, for a *subsequent* relayed Init on this peer
/// to be admitted at all). This is exactly the state #36's fix depends on
/// downstream: a responder holding a `cached_resp` for A's ephemeral that
/// a re-targeted (but ephemeral-preserving) retry can complete against.
///
/// `local_seed`/`peer_seed` are accepted for a readable, distinguishable
/// call shape at each call site; X25519 keys must be real key-exchange
/// material for the handshake to actually succeed (there is no
/// seeded-keygen primitive in `yip_crypto`), so both keypairs are freshly
/// generated with `generate_keypair()` and the seeds are not fed into the
/// crypto.
pub(super) fn responder_established_for_initiator(
    _local_seed: [u8; 32],
    _peer_seed: [u8; 32],
    now_ms: u64,
) -> (PeerManager, Vec<u8>) {
    let kp_r = generate_keypair();
    let kp_a = generate_keypair();
    let cfg_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm_r, _sent) = pm_with_mock_rdv(&kp_r, &[cfg_a]);

    let (_hs, a_init_pkt) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let buf = relay_deliver(&kp_a, a_init_pkt.clone());
    let out = pm_r.on_udp(mock_server(), &buf, now_ms);
    assert!(
        has_relayed_handshake_resp(&out),
        "cold-start relayed init must produce one relay-wrapped resp"
    );
    assert!(
        established_tag(&pm_r, 0).is_some(),
        "responder must be Established"
    );
    assert!(pm_r.peers[0].relay, "responder must be relay-reached for A");

    (pm_r, a_init_pkt)
}

/// #36 Task 1b: build a responder `PeerManager` that adopted the
/// responder role over a DIRECT (non-relayed) path — real
/// `cached_resp`/`cached_resp_init_eph`, keyed to initiator A's actual
/// ephemeral, and `relay == false` — via a genuine cold-start Noise
/// handshake delivered straight to `on_udp` from a direct endpoint
/// address (mirroring `duplicate_init_after_established_does_not_tear_down_session`'s
/// direct completion, but with a `MockRdv` rendezvous so relay egress
/// works afterward). This is the peer state the headline #36 scenario
/// leaves B in: A escalated punch->relay after this handshake completed,
/// so B is Established-and-direct while A now only reaches it via relay.
pub(super) fn responder_established_direct_for_initiator(
    now_ms: u64,
) -> (PeerManager, yip_crypto::Keypair, Vec<u8>) {
    let kp_r = generate_keypair();
    let kp_a = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.9:9000".parse().unwrap();
    let cfg_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: Some(ep_a),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm_r, _sent) = pm_with_mock_rdv(&kp_r, &[cfg_a]);

    let (_hs, a_init_pkt) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let resp1 = resp_bytes(&pm_r.on_udp(ep_a, &a_init_pkt, now_ms));
    assert_eq!(
        resp1.len(),
        1,
        "cold-start direct init must produce one HandshakeResp"
    );
    assert!(
        established_tag(&pm_r, 0).is_some(),
        "responder must be Established"
    );
    assert!(
        !pm_r.peers[0].relay,
        "responder must be direct (not relay) for A"
    );

    (pm_r, kp_a, a_init_pkt)
}

// ── #91 Task 2: relay-path rekey completion ─────────────────────────────

/// Build a `PeerManager` (with a `MockRdv` rendezvous, so `relay_wrap`
/// succeeds) whose sole peer is already `Established` AND relay-reached
/// (`relay = true`, `path_kind = Relayed`) — mirroring the state
/// `relayed_handshake_init`'s own Idle branch commits at cold start,
/// without needing a second full `PeerManager` on the "peer" side. The
/// `current` epoch is a `fake_established_dataplane` (crypto-agnostic
/// stand-in, exactly like `anti_hijack_established_peer_ignores_*`'s
/// splice): rekey completion never reads `current`'s own key material,
/// only its `conn_tag`/existence, so the fake is sufficient here — the
/// GENUINE crypto in each test below is the fresh rekey Init/Resp itself.
pub(super) fn established_relay_pm(
    rekey_interval_ms: u64,
) -> (
    PeerManager,
    yip_crypto::Keypair,
    yip_crypto::Keypair,
    u64, // old (current) conn_tag
) {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
    pm.rekey_interval_ms = rekey_interval_ms;

    const OLD_TAG: u64 = 0xAAAA_BBBB_CCCC_DDDD;
    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(OLD_TAG, mock_server())),
        0,
    )));
    pm.by_tag.insert(OLD_TAG, 0);
    pm.peers[0].relay = true;
    pm.peers[0].path_kind = Some(PathKind::Relayed);

    (pm, local, peer_kp, OLD_TAG)
}

pub(crate) fn established_direct_pm(
    rekey_interval_ms: u64,
    endpoint: SocketAddr,
) -> (PeerManager, yip_crypto::Keypair, yip_crypto::Keypair, u64) {
    let (mut pm, local, peer_kp, tag) = established_relay_pm(rekey_interval_ms);
    pm.peers[0].relay = false;
    pm.peers[0].endpoint = Some(endpoint);
    pm.peers[0].path_kind = Some(PathKind::Direct);
    (pm, local, peer_kp, tag)
}

/// Wrap `payload` (raw handshake bytes) as a `RelayDeliver` datagram from
/// `src_kp`, as the server would forward it — the input side of the
/// relay tests below, mirroring `anti_hijack_established_peer_ignores_relayed_handshake_init`.
pub(super) fn relay_deliver(src_kp: &yip_crypto::Keypair, payload: Vec<u8>) -> Vec<u8> {
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::RelayDeliver {
            src: node_id(&src_kp.public),
            payload,
        },
        &mut buf,
    );
    buf
}

// ── membership wiring (mock Membership via an in-test CA + certs) ──────
//
// A `Membership` built from an in-test Ed25519 CA and certs whose validity
// window straddles the real wall clock (cert checks in `PeerManager` use
// `now_secs()`, not the loop's `now_ms`), so `verify_cert` accepts them
// when the daemon runs today.

pub(crate) fn test_ca() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

/// A CA-signed cert covering `member_pubkey`, valid essentially forever so
/// the real wall clock (`now_secs()`) always falls inside the window.
pub(super) fn mk_cert(ca: &SigningKey, member_pubkey: [u8; 32], member_sign_pub: [u8; 32]) -> Cert {
    let mut c = Cert {
        version: 1,
        member_pubkey,
        member_sign_pubkey: member_sign_pub,
        network_id: TEST_NET,
        not_before: 0,
        not_after: u64::MAX,
        tags: vec![],
        ca_sig: [0u8; 64],
    };
    c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
    c
}

pub(super) fn empty_roots() -> RootSet {
    RootSet {
        pq_keys: Default::default(),
        roots: vec![],
        version: 0,
        ca_sig: [0u8; 64],
    }
}

/// A `Membership` for a node whose own data-plane key is `own_pub`, trusting
/// `ca`, on `TEST_NET`, with no roots.
pub(crate) fn membership_for(ca: &SigningKey, own_pub: [u8; 32]) -> Membership {
    let ca_pub = ca.verifying_key().to_bytes();
    let own_sign = SigningKey::from_bytes(&[200u8; 32]);
    let own_cert = mk_cert(ca, own_pub, own_sign.verifying_key().to_bytes());
    Membership::new(
        vec![ca_pub],
        TEST_NET,
        own_cert,
        own_sign.to_bytes(),
        empty_roots(),
        vec!["10.0.0.1:51820".parse().unwrap()],
    )
}

/// A member-signed directory `Record` for `member_pub` at `endpoints`,
/// signed by `sign_key` (whose public key is embedded in the cert), CA
/// `ca`. When `ca` is untrusted by the verifier, the record is forged.
pub(super) fn mk_record(
    ca: &SigningKey,
    sign_seed: u8,
    member_pub: [u8; 32],
    endpoints: Vec<SocketAddr>,
    seq: u64,
) -> Record {
    let sign_key = SigningKey::from_bytes(&[sign_seed; 32]);
    let cert = mk_cert(ca, member_pub, sign_key.verifying_key().to_bytes());
    let mut r = Record {
        node_id: yip_membership::node_id(&member_pub),
        cert,
        endpoints,
        seq,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    let body = record_signing_body(&r);
    r.sig = record_sign(&body, &sign_key.to_bytes());
    r
}

/// A minimal 40-byte IPv6 packet addressed to mesh address `dst`.
pub(super) fn ipv6_pkt_to(dst: Ipv6Addr) -> Vec<u8> {
    let mut inner = vec![0u8; 40];
    inner[0] = 0x60;
    inner[24..40].copy_from_slice(&dst.octets());
    inner
}

// ── #41(a): re-verify the cert on a mid-session rekey Init ─────────────
//
// A registry mapping a peer's data-plane pubkey to its private key +
// Ed25519 signing-key seed, populated by `pm_mesh_established_peer` and
// read by `rekey_init_with_payload`/`valid_cert_bytes` so those helpers
// can mint further datagrams "from" that peer without threading its
// keys through every call site (the verbatim test bodies only pass
// `&pm`). Keyed (not thread-local) so it's safe under parallel test
// execution.
pub(super) type PeerTestKeyRegistry =
    std::sync::Mutex<std::collections::HashMap<[u8; 32], ([u8; 32], [u8; 32])>>;

pub(super) fn peer_test_key_registry() -> &'static PeerTestKeyRegistry {
    static REG: std::sync::OnceLock<PeerTestKeyRegistry> = std::sync::OnceLock::new();
    REG.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Build a mesh (`membership: Some`) `PeerManager` with a single peer
/// already `Established` over a direct (non-relay) cold-start handshake,
/// for exercising the #41(a) rekey cert-reverification guard.
/// `local_sign_seed`/`peer_sign_seed` seed the local/peer Ed25519
/// signing keys embedded in their CA-signed certs (mirrors
/// `membership_for`'s `[200u8; 32]` pattern); `interval_ms` becomes
/// `pm.rekey_interval_ms` (kept as a parameter for parity with the other
/// #41 rekey fixtures, though #34's freshness gate — not `current`'s age
/// — is what actually admits the rekey Inits these tests craft below,
/// via real `now_tai64n()` timestamps that are always fresher than the
/// cold-start's). The peer's data-plane keypair is generated fresh and
/// stashed in the registry above (keyed by its pubkey).
pub(super) fn pm_mesh_established_peer(
    local_sign_seed: [u8; 32],
    peer_sign_seed: [u8; 32],
    interval_ms: u64,
) -> (PeerManager, u64) {
    let ca = test_ca();
    let local = generate_keypair();
    let peer = generate_keypair();
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(local.public, (local.private, local_sign_seed));
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(peer.public, (peer.private, peer_sign_seed));
    let peer_ep: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let (ek_peer, _) =
        yip_crypto::derive_pq_keypair(&peer.private, yip_crypto::PqKemAlgorithm::MlKem768);

    let local_sign = SigningKey::from_bytes(&local_sign_seed);
    let local_cert = mk_cert(&ca, local.public, local_sign.verifying_key().to_bytes());
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        local_cert,
        local_sign.to_bytes(),
        empty_roots(),
        vec!["10.0.0.1:51820".parse().unwrap()],
    );

    let cfg_peer = PeerConfig {
        public_key: peer.public,
        endpoint: Some(peer_ep),
        alias: None,
        kem: None,
        pq_public_key: Some(ek_peer.as_bytes().to_vec()),
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[cfg_peer],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    pm.rekey_interval_ms = interval_ms;

    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(peer.public, (peer.private, peer_sign_seed));

    // Cold-start: the peer completes a direct handshake with `pm`. Even
    // though admission is by preconfigured static-key match (`cfg_peer`
    // above), Task 2b's re-admission gate now also requires a
    // currently-valid cert on THIS leg (mirroring the real initiator's
    // `begin_handshake`, which always attaches `own_cert_bytes()` when
    // membership is enabled) — so mint one here, exactly like a
    // legitimate, non-revoked member would present.
    let (_hs, init_pkt) = HandshakeState::start_initiator(
        &peer.private,
        &local.public,
        &crate::handshake::frame_member_init_payload(
            pm.peers[0].kem,
            &valid_cert_bytes(&pm, 0),
            None,
        ),
    )
    .unwrap();
    let out = pm.on_udp(peer_ep, &init_pkt, 0);
    assert!(
        matches!(out, DispatchOut::Udp(_)),
        "cold-start init must produce a resp and establish the session"
    );

    let tag = established_tag(&pm, 0).expect("pm established with the peer");
    (pm, tag)
}

/// The endpoint `pm` learned/was configured with for peer `idx`.
pub(super) fn peer_src(pm: &PeerManager, idx: usize) -> SocketAddr {
    pm.peers[idx]
        .endpoint
        .expect("peer has a learned/configured endpoint")
}

/// A `[HandshakeInit] ++ msg1` datagram "from" `pm.peers[idx]` (using its
/// private key stashed by `pm_mesh_established_peer`), carrying `payload`
/// as the msg1 app CERT payload — the slot `responder_cert_ok` reads the
/// cert from on a rekey Init. Match the timestamp, length and padding
/// used by a real initiator (`drive_rekey_schedule`).
pub(super) fn rekey_init_with_payload(pm: &PeerManager, idx: usize, payload: &[u8]) -> Vec<u8> {
    let peer_pub = pm.peers[idx].pubkey;
    let (peer_priv, _sign_seed) = *peer_test_key_registry()
        .lock()
        .unwrap()
        .get(&peer_pub)
        .expect("peer keypair registered by pm_mesh_established_peer");
    let framed = crate::handshake::frame_member_init_payload(pm.peers[idx].kem, payload, None);
    let (_hs, init_pkt) =
        HandshakeState::start_initiator(&peer_priv, &pm.local_pub, &framed).unwrap();
    init_pkt
}

/// A freshly-minted, currently-valid CA-signed cert (encoded) covering
/// `pm.peers[idx]`'s static key — what a non-revoked member would present
/// on a rekey Init.
pub(super) fn valid_cert_bytes(pm: &PeerManager, idx: usize) -> Vec<u8> {
    let peer_pub = pm.peers[idx].pubkey;
    let (_priv, sign_seed) = *peer_test_key_registry()
        .lock()
        .unwrap()
        .get(&peer_pub)
        .expect("peer keypair registered by pm_mesh_established_peer");
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&sign_seed);
    let cert = mk_cert(&ca, peer_pub, sign.verifying_key().to_bytes());
    let mut bytes = Vec::new();
    cert.encode(&mut bytes);
    bytes
}

/// A CA-signed but EXPIRED cert (encoded) covering `pm.peers[idx]`'s
/// static key — what a revoked/non-renewed member would present when
/// re-establishing after its session was dropped (#41/Task 2b).
/// `not_after: 1` is far enough in the past (wall-clock seconds since the
/// UNIX epoch) that it is expired even past `CLOCK_SKEW_SECS`.
pub(super) fn expired_cert_bytes(pm: &PeerManager, idx: usize) -> Vec<u8> {
    let peer_pub = pm.peers[idx].pubkey;
    let (_priv, sign_seed) = *peer_test_key_registry()
        .lock()
        .unwrap()
        .get(&peer_pub)
        .expect("peer keypair registered by pm_mesh_established_peer");
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&sign_seed);
    let mut cert = Cert {
        version: 1,
        member_pubkey: peer_pub,
        member_sign_pubkey: sign.verifying_key().to_bytes(),
        network_id: TEST_NET,
        not_before: 0,
        not_after: 1,
        tags: vec![],
        ca_sig: [0u8; 64],
    };
    cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
    let mut bytes = Vec::new();
    cert.encode(&mut bytes);
    bytes
}

// ── #386: two relays ────────────────────────────────────────────────────

/// The secondary relay's address in the two-relay tests.
pub(super) fn mock_server2() -> SocketAddr {
    "203.0.113.2:51821".parse().unwrap()
}

/// The messages a `MockRdv` was asked to send.
pub(super) type SentLog = std::rc::Rc<std::cell::RefCell<Vec<yip_rendezvous::Message>>>;

/// `pm_with_mock_rdv` plus a second `MockRdv` relay at [`mock_server2`].
/// Returns the manager and each relay's sent log (primary, secondary).
pub(super) fn pm_with_two_mock_rdvs(
    local: &yip_crypto::Keypair,
    peers: &[PeerConfig],
) -> (PeerManager, SentLog, SentLog) {
    let (mut pm, sent_a) = pm_with_mock_rdv(local, peers);
    let sent_b = add_mock_secondary(&mut pm);
    (pm, sent_a, sent_b)
}

/// Add a `MockRdv` secondary relay at [`mock_server2`] to `pm`.
pub(super) fn add_mock_secondary(pm: &mut PeerManager) -> SentLog {
    let sent = SentLog::default();
    pm.add_relay(
        "secondary".to_string(),
        Box::new(MockRdv {
            server: mock_server2(),
            sent: sent.clone(),
        }),
    );
    sent
}

/// A rendezvous `Message` as the server would put it on the wire.
pub(super) fn rdv_bytes(msg: &yip_rendezvous::Message) -> Vec<u8> {
    let mut buf = Vec::new();
    yip_rendezvous::encode(msg, &mut buf);
    buf
}

/// The rendezvous messages in `out` sent to `dst`.
pub(super) fn rdv_msgs_to(out: &[EgressDatagram], dst: SocketAddr) -> Vec<yip_rendezvous::Message> {
    out.iter()
        .filter(|d| d.dst == dst)
        .filter_map(|d| yip_rendezvous::decode(&d.bytes))
        .collect()
}

/// Answer every self-`Lookup` in `out` that went to a relay in `alive`,
/// as that relay would (a `PeerInfo` for our own node id).
pub(super) fn answer_self_lookups(
    pm: &mut PeerManager,
    out: &[EgressDatagram],
    alive: &[SocketAddr],
    now_ms: u64,
) {
    let me = pm.local_node_id;
    for d in out {
        if !alive.contains(&d.dst) {
            continue;
        }
        if let Some(yip_rendezvous::Message::Lookup { node }) = yip_rendezvous::decode(&d.bytes) {
            if node == me {
                let answer = rdv_bytes(&yip_rendezvous::Message::PeerInfo {
                    node: me,
                    reflexive: "198.51.100.1:40000".parse().unwrap(),
                    record: None,
                });
                let _ = pm.on_udp(d.dst, &answer, now_ms);
            }
        }
    }
}

/// Answer every `Lookup` for `node` in `out` that went to a relay in
/// `holders` with a `PeerInfo` (reflexive port `port`), and every one that
/// went to a relay in `not_holders` with a `NotFound`, as those relays would.
pub(super) fn answer_peer_lookups(
    pm: &mut PeerManager,
    out: &[EgressDatagram],
    node: NodeId,
    holders: &[SocketAddr],
    not_holders: &[SocketAddr],
    now_ms: u64,
) {
    for d in out {
        let Some(yip_rendezvous::Message::Lookup { node: n }) = yip_rendezvous::decode(&d.bytes)
        else {
            continue;
        };
        if n != node {
            continue;
        }
        let answer = if holders.contains(&d.dst) {
            yip_rendezvous::Message::PeerInfo {
                node,
                reflexive: "198.51.100.7:40007".parse().unwrap(),
                record: None,
            }
        } else if not_holders.contains(&d.dst) {
            yip_rendezvous::Message::NotFound { node }
        } else {
            continue;
        };
        let _ = pm.on_udp(d.dst, &rdv_bytes(&answer), now_ms);
    }
}

thread_local! {
    /// Replaces the wall clock (`now_secs`) on this test thread: certs
    /// expire without waiting for them.
    pub(crate) static TEST_WALL_SECS: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// #566: a stale-timestamp Init is answered by at most one cookie reply to
/// where it came from, never by a handshake response. Panics with `why`
/// otherwise. (Plaintext types only: callers run without obfuscation.)
pub(super) fn assert_cookie_reply_only(out: &DispatchOut<'_>, src: SocketAddr, why: &str) {
    let egress: &[EgressDatagram] = match out {
        DispatchOut::None => &[],
        DispatchOut::Udp(e) => e,
        _ => panic!("{why}"),
    };
    assert!(egress.len() <= 1, "{why}");
    for d in egress {
        assert_eq!(
            d.bytes.first(),
            Some(&(PacketType::HandshakeCookie as u8)),
            "{why}"
        );
        assert_eq!(d.dst, src, "{why}");
    }
}

/// Everything `pm` sends its peer 0 a little after passing it a packet: a
/// control packet at least.
pub(super) fn control_from(pm: &mut PeerManager, now_ms: u64) -> Vec<Vec<u8>> {
    pm.on_tun(&dummy_tun_pkt(), now_ms);
    let sent = pm.tick(now_ms + 50).expect("feedback from an active peer");
    sent.iter().map(|d| d.bytes.clone()).collect()
}

/// What `pm` sends to `dst` on its tick at `now_ms`.
pub(super) fn tick_to(pm: &mut PeerManager, dst: SocketAddr, now_ms: u64) -> Vec<Vec<u8>> {
    let sent = pm.tick(now_ms).unwrap_or_default().iter();
    sent.filter(|d| d.dst == dst)
        .map(|d| d.bytes.clone())
        .collect()
}

/// Hand `dgs` from `src` to `pm`; what it sends in reply.
pub(super) fn deliver(
    pm: &mut PeerManager,
    src: SocketAddr,
    dgs: &[Vec<u8>],
    now_ms: u64,
) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    for dg in dgs {
        let (_, _, udp) = own_dispatch(pm.on_udp(src, dg, now_ms));
        replies.extend(udp.into_iter().map(|d| d.bytes));
    }
    replies
}

/// `mover` now sends to `other` (at `other_addr`) from `new`: carry its
/// control packets, `other`'s challenge and the answer. Takes 100 ms.
pub(super) fn roam(
    mover: &mut PeerManager,
    other: &mut PeerManager,
    other_addr: SocketAddr,
    new: SocketAddr,
    now_ms: u64,
) {
    let control = control_from(mover, now_ms);
    deliver(other, new, &control, now_ms + 60);
    let challenge = tick_to(other, new, now_ms + 70);
    assert!(!challenge.is_empty(), "the new address is challenged");
    let answer = deliver(mover, other_addr, &challenge, now_ms + 80);
    deliver(other, new, &answer, now_ms + 90);
}
