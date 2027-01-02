use super::obf::is_session_type;
use super::testutil::*;
use super::*;
use crate::handshake::Established;
use crate::sharding::ShardMsg;
use crate::wire_glue::derive_wire_keys;
use yip_crypto::{generate_keypair, Handshake};

#[test]
fn a_per_peer_transport_is_refused_and_the_peer_not_added() {
    // #560: the transport only ever changed a label in `peers`; nothing
    // switched the peer's wire transport. Refuse it instead.
    let mut pm = test_peer_manager();
    let cfg = peer_cfg(42, "10.0.0.42:51820");
    assert_eq!(
        pm.add_peer_with_transport(cfg.clone(), Some("tls".into())),
        Err(PER_PEER_TRANSPORT_UNSUPPORTED)
    );
    assert!(pm
        .peer_stats()
        .iter()
        .all(|s| s.public_key != cfg.public_key));

    pm.add_peer_with_transport(cfg.clone(), None).unwrap();
    let stats = pm.peer_stats();
    let found = stats
        .iter()
        .find(|s| s.public_key == cfg.public_key)
        .unwrap();
    // No session: no path (#558), and no label set: per-peer transports
    // are refused (#560).
    assert_eq!(found.transport, "None");
    assert_eq!(
        found.cert_status, "static key",
        "no membership directory: no certificate to show"
    );
}

#[test]
fn by_addr_maps_each_peers_node_addr() {
    let peer_a = peer_cfg(1, "10.0.0.1:1000");
    let peer_b = peer_cfg(2, "10.0.0.2:2000");
    let pm = PeerManager::new(
        [9u8; 32],
        [8u8; 32],
        &[peer_a.clone(), peer_b.clone()],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    let addr_a = node_addr(&peer_a.public_key);
    let addr_b = node_addr(&peer_b.public_key);
    assert_eq!(pm.by_addr.get(&addr_a), Some(&0));
    assert_eq!(pm.by_addr.get(&addr_b), Some(&1));
    assert_eq!(pm.peers[0].addr, addr_a);
    assert_eq!(pm.peers[1].addr, addr_b);
}

#[test]
fn local_addr_matches_node_addr_of_local_pub() {
    let local_pub = [42u8; 32];
    let pm = PeerManager::new(
        [1u8; 32],
        local_pub,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert_eq!(pm.local_addr(), node_addr(&local_pub));
}

// ── 3c.1 Task 2: parameterized symbol_size ──────────────────────────────

/// `PeerManager::new` defaults `data_symbol_size` to `1200` — the pre-3c.1
/// hardcode, byte-identical for raw/obf mode — and `set_data_symbol_size`
/// overrides it (wired to `DataPlane::new` at every establish site; QUIC
/// mode plumbing lands in 3c.1 Tasks 4/5).
#[test]
fn data_symbol_size_defaults_to_1200_and_is_settable() {
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert_eq!(pm.data_symbol_size, DEFAULT_DATA_SYMBOL_SIZE);
    assert_eq!(pm.data_symbol_size, 1200);
    pm.set_data_symbol_size(1350);
    assert_eq!(pm.data_symbol_size, 1350);
}

/// The `conn_tag` of a peer's Established session, or `None` if it is not
/// (yet) Established. Used by the handshake state-machine tests below.

#[test]
fn stale_replayed_init_is_rejected_and_endpoint_unchanged() {
    // #34: an Established peer that already accepted an Init at ts T1
    // must reject a NEW-ephemeral Init carrying an OLDER ts T0 < T1 —
    // even from a SPOOFED source address — as a silent drop: `current`
    // untouched, the learned `endpoint` untouched, `last_accepted_init_ts`
    // untouched.
    let kp_r = generate_keypair();
    let kp_i = generate_keypair();
    let ep_i: SocketAddr = "10.0.0.30:3000".parse().unwrap();
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: Some(ep_i),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm_r = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm_r.rekey_interval_ms = 100;

    let t1 = crate::handshake::now_tai64n();
    let (_hs1, init_pkt_1) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &init_payload_with_ts(t1, &[]),
    )
    .unwrap();
    let resp1 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt_1, 0));
    assert_eq!(resp1.len(), 1, "first fresh Init must establish");
    let tag1 = established_tag(&pm_r, 0).unwrap();
    assert_eq!(pm_r.peers[0].endpoint, Some(ep_i));
    assert_eq!(pm_r.peers[0].last_accepted_init_ts, Some(t1));

    // A NEW-ephemeral Init (distinct from init_pkt_1) carrying an OLDER
    // ts, arriving from a spoofed source, routes through the Established
    // (rekey) arm — `rekey_init_core`'s freshness gate must drop it.
    let t0 = older_ts(t1);
    let (_hs2, init_pkt_2) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &init_payload_with_ts(t0, &[]),
    )
    .unwrap();
    let spoofed: SocketAddr = "203.0.113.66:6".parse().unwrap();
    let out = pm_r.on_udp(spoofed, &init_pkt_2, 100);
    assert_cookie_reply_only(
        &out,
        spoofed,
        "a stale-ts new-ephemeral Init gets at most a cookie (#566)",
    );
    assert_eq!(
        established_tag(&pm_r, 0),
        Some(tag1),
        "current must be untouched by a rejected Init"
    );
    assert_eq!(
        pm_r.peers[0].endpoint,
        Some(ep_i),
        "endpoint must not change on a rejected Init"
    );
    assert_eq!(
        pm_r.peers[0].last_accepted_init_ts,
        Some(t1),
        "last_accepted_init_ts must not change on a rejected Init"
    );
}

#[test]
fn retransmit_still_replays_cached_resp_regardless_of_ts() {
    // #34: a retransmit of the SAME Init (identical ephemeral == identical
    // ts) is recognized by the pre-existing `cached_resp_init_eph` dedup
    // — checked BEFORE the ts freshness gate — so it still replays
    // `cached_resp` verbatim and never rejects or mutates `endpoint`/
    // `last_accepted_init_ts`, even though its ts is NOT strictly newer
    // than itself (retransmit != rebuild).
    let kp_r = generate_keypair();
    let kp_i = generate_keypair();
    let ep_i: SocketAddr = "10.0.0.33:3300".parse().unwrap();
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: Some(ep_i),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm_r = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    let t1 = crate::handshake::now_tai64n();
    let (_hs1, init_pkt) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &init_payload_with_ts(t1, &[]),
    )
    .unwrap();
    let resp1 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt, 0));
    assert_eq!(resp1.len(), 1);
    let tag1 = established_tag(&pm_r, 0).unwrap();

    // Retransmit: EXACT same bytes (same ephemeral, same ts), delivered
    // much later.
    let resp2 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt, 500));
    assert_eq!(
        resp2, resp1,
        "a retransmit must resend the cached Resp verbatim"
    );
    assert_eq!(
        established_tag(&pm_r, 0),
        Some(tag1),
        "current must be untouched by a retransmit"
    );
    assert_eq!(pm_r.peers[0].endpoint, Some(ep_i));
    assert_eq!(
        pm_r.peers[0].last_accepted_init_ts,
        Some(t1),
        "last_accepted_init_ts must not change on a retransmit"
    );
}

#[test]
fn duplicate_init_after_established_does_not_tear_down_session() {
    // Regression: a duplicated/retransmitted HandshakeInit arriving after
    // the responder has already established MUST NOT rebuild the session
    // (a fresh Noise ephemeral would strand the peer on the old keys).
    // The responder re-sends its cached HandshakeResp verbatim instead.
    let kp_r = generate_keypair();
    let kp_i = generate_keypair();
    let ep_i: SocketAddr = "10.0.0.7:7000".parse().unwrap();
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: Some(ep_i),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm_r = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    // The initiator's HandshakeInit (built out-of-band, as if received).
    let (_hs, init_pkt) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();

    // First delivery establishes the responder session; capture its reply.
    let resp1 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt, 0));
    assert_eq!(resp1.len(), 1, "first init must produce one HandshakeResp");
    let tag1 = established_tag(&pm_r, 0).expect("responder must be Established");

    // A duplicate of the SAME init: session must be untouched and the
    // reply must be the exact cached bytes (not a freshly-built one).
    let resp2 = resp_bytes(&pm_r.on_udp(ep_i, &init_pkt, 0));
    let tag2 = established_tag(&pm_r, 0).expect("responder must stay Established");
    assert_eq!(tag1, tag2, "duplicate init must not rekey the live session");
    assert_eq!(
        resp2, resp1,
        "duplicate init must re-send the cached HandshakeResp verbatim"
    );
}

#[test]
fn initiator_retransmits_same_init_within_total_window_then_gives_up() {
    // Regression for the loss-induced wedge: the initiator must keep
    // retransmitting the init (holding one ephemeral) well past the old
    // 5-retry cap, so a responder's cached reply stays valid and ordinary
    // handshake-packet loss is overcome by retransmission — never resetting
    // to a fresh ephemeral mid-attempt. The Init is rebuilt with a new
    // timestamp at 4 and 12 s (#568) with the same ephemeral; between
    // rebuilds each retransmit repeats it byte for byte. Only after the
    // whole HANDSHAKE_TOTAL_MS window does it give up.
    let kp_local = generate_keypair();
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some("10.0.0.9:9000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        kp_local.private,
        kp_local.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    // Kick off a lazy handshake with an outbound TUN packet.
    let init_bytes = single_handshake(pm.on_tun(&dummy_tun_pkt(), 0));
    assert_eq!(init_bytes[0], PacketType::HandshakeInit as u8);
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));

    // Drive tick ~20 retry intervals — 4x the old MAX_RETRIES=5 cap. Each
    // interval must retransmit the current init and keep it Handshaking.
    let eph = crate::handshake::init_ephemeral(&init_bytes).expect("ephemeral");
    let mut current = init_bytes.clone();
    let mut t = 0u64;
    for _ in 0..20 {
        t += HANDSHAKE_RETRY_MS;
        let retry = single_handshake(pm.tick(t).expect("a retransmit each retry interval"));
        assert_eq!(
            crate::handshake::init_ephemeral(&retry),
            Some(eph),
            "every retransmit keeps the attempt's ephemeral"
        );
        if t == 4_000 || t == 12_000 {
            assert_ne!(retry, current, "rebuilt with a new timestamp at {t} ms");
            current = retry;
        } else {
            assert_eq!(retry, current, "retransmit at {t} ms repeats the init");
        }
        assert!(
            matches!(pm.peers[0].state, PeerSessionState::Handshaking(_)),
            "peer keeps handshaking within the total window (past the old 5-retry cap)"
        );
    }

    // Once the whole window elapses, the attempt is abandoned.
    let out = pm
        .tick(HANDSHAKE_TOTAL_MS + HANDSHAKE_RETRY_MS)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert!(
        out.is_empty(),
        "no further init once the total window elapsed"
    );
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Idle),
        "peer reverts to Idle after the total window"
    );
    assert!(
        pm.peers[0].pending_tun.is_empty(),
        "pending buffer cleared on give-up"
    );
}

#[test]
fn handshaking_retransmit_chunks_large_init_datagram() {
    let kp_local = generate_keypair();
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some("10.0.0.9:9000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        kp_local.private,
        kp_local.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let _ = pm.on_tun(&dummy_tun_pkt(), 0);
    let large_pkt = vec![PacketType::HandshakeInit as u8; 2500];
    if let PeerSessionState::Handshaking(ref mut h) = pm.peers[0].state {
        h.init_pkt = large_pkt.clone();
    } else {
        panic!("expected Handshaking state");
    }

    let out = pm
        .tick(HANDSHAKE_RETRY_MS)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert!(out.len() > 1, "large init must be chunked on retransmit");
    for dg in &out {
        assert_eq!(dg.bytes[0], PacketType::HandshakeFrag as u8);
        assert!(dg.bytes.len() <= 1400);
    }
}

/// #533: over QUIC (`set_max_egress_len(1162)`), a handshake Init carrying a
/// membership cert with a post-quantum key (ML-KEM-768 encaps key, 1184 B)
/// exceeds 3.5 KB. Every packet of it, first send and retransmit, must fit
/// the DATAGRAM budget, and the fragments must reassemble into the Init.
/// Before, `PeerManager` cut it into 1400-byte fragments, which QUIC refused
/// as too large on every attempt.
#[test]
fn cert_bearing_init_is_split_to_the_transport_limit() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use yip_membership::cert::cert_signing_body;
    const LIMIT: usize = 1162;
    let ca = test_ca();
    let local = generate_keypair();
    let sign = SigningKey::from_bytes(&[233u8; 32]);
    let mut cert = mk_cert(&ca, local.public, sign.verifying_key().to_bytes());
    cert.tags
        .push((yip_membership::TAG_PQ_ENCAPS_KEY, vec![0x42; 1184]));
    cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
    let mut encoded = Vec::new();
    cert.encode(&mut encoded);
    let kem = yip_crypto::PqKemAlgorithm::MlKem768;
    let init_len = 1
        + kem.flight_1_base_len()
        + crate::handshake::frame_member_init_payload(kem, &encoded, None).len()
        + yip_wire::cookie::MAC1_LEN;
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        cert,
        sign.to_bytes(),
        empty_roots(),
        vec!["10.0.0.1:51820".parse().unwrap()],
    );
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some("10.0.0.9:9000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    pm.set_max_egress_len(LIMIT);

    let check = |out: &[EgressDatagram]| {
        let packets: Vec<_> = out.iter().map(|dg| dg.bytes.clone()).collect();
        assert_flight_fits(&packets, init_len, LIMIT, "membership Init");
    };
    let first = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    check(&first);
    let retx = pm
        .tick(HANDSHAKE_RETRY_MS + 1)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    check(&retx);
}

/// The handshake packets (`HandshakeInit` / `HandshakeFrag`) among `dgs`.
fn handshake_flight(dgs: &[EgressDatagram]) -> Vec<Vec<u8>> {
    dgs.iter()
        .filter(|d| {
            d.bytes.first() == Some(&(PacketType::HandshakeInit as u8))
                || d.bytes.first() == Some(&(PacketType::HandshakeFrag as u8))
        })
        .map(|d| d.bytes.clone())
        .collect()
}

/// A handshake Init of `init_len` bytes sent under egress limit `limit`:
/// whole if it fits (`init_len <= limit`), else in `HandshakeFrag` packets
/// of at most `limit` bytes that reassemble into it.
fn assert_flight_fits(pkts: &[Vec<u8>], init_len: usize, limit: usize, what: &str) {
    if init_len <= limit {
        assert_eq!(
            pkts.len(),
            1,
            "{what}: {init_len} B at limit {limit} goes whole"
        );
        assert_eq!(pkts[0][0], PacketType::HandshakeInit as u8, "{what}");
        assert_eq!(pkts[0].len(), init_len, "{what}");
        return;
    }
    assert_eq!(
        pkts.len(),
        (init_len - 1).div_ceil(limit - yip_wire::fragment::FRAGMENT_HEADER_LEN),
        "{what}: {init_len} B at limit {limit}"
    );
    let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();
    let mut init = None;
    for p in pkts {
        assert_eq!(p[0], PacketType::HandshakeFrag as u8, "{what}");
        assert!(p.len() <= limit, "{what}: a {}-byte fragment", p.len());
        if let Some(full) = reassembler.process_datagram(p).expect("valid fragment") {
            assert!(init.is_none(), "{what}: multiple messages");
            init = Some(full);
        }
    }
    let init = init.unwrap_or_else(|| panic!("{what}: the fragments reassemble"));
    assert_eq!(init[0], PacketType::HandshakeInit as u8, "{what}");
    assert_eq!(init.len(), init_len, "{what}");
}

#[test]
fn handshake_packets_split_only_above_frag_len() {
    let mut pkt = vec![42; 1000];
    pkt[0] = PacketType::HandshakeInit as u8;
    for limit in [pkt.len() - 1, pkt.len(), pkt.len() + 1] {
        let out = handshake_packets(&pkt, limit);
        assert_flight_fits(&out, pkt.len(), limit, "boundary");
        assert_eq!(
            handshake_messages(out.iter().map(Vec::as_slice)).as_slice(),
            std::slice::from_ref(&pkt)
        );
    }
}

/// A retry can fill in a missing first or second half. Neither another
/// version of the same round nor a changed layout can complete it.
#[test]
fn only_verbatim_retries_complete_a_partial_init() {
    let a = generate_keypair();
    let b = generate_keypair();
    let (mut hs, init) = HandshakeState::start_initiator(
        &a.private,
        &b.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let rebuilt = hs.refresh_init(&[]).unwrap();
    assert_eq!(
        crate::handshake::init_ephemeral(&init),
        crate::handshake::init_ephemeral(&rebuilt)
    );

    let initial = handshake_packets(&init, 1400);
    let retry = handshake_packets(&init, 1400);
    let changed = handshake_packets(&rebuilt, 1400);
    let smaller = handshake_packets(&init, 1300);
    assert_eq!(initial.len(), 2);
    assert_eq!(initial, retry);
    assert_eq!(smaller.len(), 2);
    // The timed refresh also reserves space for a member response.
    assert_eq!(changed.len(), 3);
    for other in [&changed, &smaller] {
        assert_ne!(initial[0][2..6], other[0][2..6]);
    }

    for first in [0, 1] {
        let mut r = yip_wire::HandshakeReassembler::new();
        let last = 1 - first;
        assert_eq!(r.process_datagram(&initial[first]).unwrap(), None);
        assert_eq!(r.process_datagram(&changed[last]).unwrap(), None);
        assert_eq!(r.process_datagram(&smaller[last]).unwrap(), None);
        assert_eq!(
            r.process_datagram(&retry[last]).unwrap(),
            Some(init.clone())
        );
        assert_eq!(r.process_datagram(&changed[first]).unwrap(), None);
        assert_eq!(
            r.process_datagram(&changed[2]).unwrap(),
            Some(rebuilt.clone())
        );
        assert_eq!(
            r.process_datagram(&smaller[first]).unwrap(),
            Some(init.clone())
        );
    }
}

/// The v3 Init needs at least two packets. Exercise the exact boundary
/// between two and three fragments, including both fragment headers.
fn two_fragment_limit(init_len: usize) -> usize {
    (init_len - 1).div_ceil(2) + yip_wire::fragment::FRAGMENT_HEADER_LEN
}

/// #533: both first send and retry must honor the egress limit.
#[test]
fn cold_start_init_is_split_only_above_the_egress_limit() {
    let kp_local = generate_keypair();
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some("10.0.0.9:9000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mk = |limit: Option<usize>| {
        let mut pm = PeerManager::new(
            kp_local.private,
            kp_local.public,
            std::slice::from_ref(&peer),
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        if let Some(limit) = limit {
            pm.set_max_egress_len(limit);
        }
        pm
    };
    let init_len = {
        let mut pm = mk(None);
        single_handshake(pm.on_tun(&dummy_tun_pkt(), 0)).len()
    };
    let split = two_fragment_limit(init_len);
    for limit in [split - 1, split, split + 1, 1400] {
        let mut pm = mk(Some(limit));
        let first = handshake_flight(pm.on_tun(&dummy_tun_pkt(), 0));
        assert_flight_fits(&first, init_len, limit, "first send");
        let retx = pm
            .tick(HANDSHAKE_RETRY_MS + 1)
            .map(handshake_flight)
            .unwrap_or_default();
        assert_flight_fits(&retx, init_len, limit, "retransmit");
    }
}

/// #533: the same boundary for a rekey Init, at each place one is sent:
/// `trigger_rekey`, the schedule's first send, and its retransmit.
#[test]
fn rekey_init_is_split_only_above_the_egress_limit() {
    let peer_pub = [2u8; 32];
    let peer_hex: String = peer_pub.iter().map(|b| format!("{b:02x}")).collect();
    const T: u64 = 5_000;
    let mk = |limit: Option<usize>| {
        let (mut pm, _, _) = pm_with_established_peer([1u8; 32], peer_pub, u64::MAX);
        if let Some(limit) = limit {
            pm.set_max_egress_len(limit);
        }
        pm
    };
    // `trigger_rekey`, then the in-flight round's retransmit.
    let triggered = |limit| {
        let mut pm = mk(limit);
        pm.trigger_rekey(&peer_hex, T).expect("rekey");
        let first = handshake_flight(&pm.drain_tick_egress());
        let retx = pm
            .tick(T + HANDSHAKE_RETRY_MS)
            .map(handshake_flight)
            .unwrap_or_default();
        (first, retx)
    };
    // The schedule's own first send (a forced rekey).
    let scheduled = |limit| {
        let mut pm = mk(limit);
        let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
            panic!("established");
        };
        epochs.force_rekey = true;
        pm.tick(T).map(handshake_flight).unwrap_or_default()
    };

    let init_len = {
        let (first, retx) = triggered(None);
        let first = handshake_messages(first.iter().map(Vec::as_slice));
        assert_eq!(first.len(), 1);
        assert_eq!(
            handshake_messages(retx.iter().map(Vec::as_slice)),
            first,
            "the retransmit resends the Init"
        );
        let scheduled = scheduled(None);
        assert_eq!(
            handshake_messages(scheduled.iter().map(Vec::as_slice)).len(),
            1
        );
        first[0].len()
    };
    let split = two_fragment_limit(init_len);
    for limit in [split - 1, split, split + 1, 1400] {
        let (first, retx) = triggered(Some(limit));
        assert_flight_fits(&first, init_len, limit, "trigger_rekey");
        assert_flight_fits(&retx, init_len, limit, "rekey retransmit");
        assert_flight_fits(&scheduled(Some(limit)), init_len, limit, "scheduled rekey");
    }
}

/// #533: QUIC pins the session symbol size; `DataPlane`s built after the
/// call get the size and keep it.
#[test]
fn pin_data_symbol_size_sets_and_pins_the_size() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    assert!(!pm.data_symbol_pinned);
    pm.pin_data_symbol_size(1120);
    assert_eq!(pm.data_symbol_size, 1120);
    assert!(pm.data_symbol_pinned);
}

#[test]
fn pending_tun_is_capped_while_handshaking() {
    let kp_local = generate_keypair();
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some("10.0.0.9:9000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        kp_local.private,
        kp_local.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    // Stream far more packets than the cap while the peer is Handshaking.
    for _ in 0..(MAX_PENDING_TUN + 50) {
        let _ = pm.on_tun(&dummy_tun_pkt(), 0);
    }
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    assert!(
        pm.peers[0].pending_tun.len() <= MAX_PENDING_TUN,
        "pending buffer must stay capped at MAX_PENDING_TUN"
    );
}

/// (a) A rendezvous-only peer (endpoint `None`) with a rendezvous
/// configured emits a `Lookup` when TUN traffic first needs it.
#[test]
fn rendezvous_only_peer_emits_lookup_on_tun_traffic() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, sent) = pm_with_mock_rdv(&local, &[peer]);
    pm.relays.registered(0, 0);

    let out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert_eq!(out.len(), 1, "one lookup datagram is emitted");
    assert_eq!(out[0].dst, mock_server(), "lookup targets the server");
    assert_eq!(
        yip_rendezvous::decode(&out[0].bytes),
        Some(yip_rendezvous::Message::Lookup {
            node: node_id(&peer_kp.public),
        }),
        "the datagram is a Lookup for the peer's node id"
    );
    assert!(
        sent.borrow()
            .iter()
            .any(|m| matches!(m, yip_rendezvous::Message::Lookup { .. })),
        "the mock recorded a Lookup"
    );
    // Still Idle (searching), packet buffered.
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    assert_eq!(pm.peers[0].pending_tun.len(), 1);
}

/// (b) Feeding a `PeerCandidate` and then ticking produces a handshake
/// `Init` whose `dst` is the candidate address.
#[test]
fn peer_candidate_then_tick_probes_candidate_with_init() {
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

    // Inject a PeerInfo (→ PeerCandidate) from the server for this peer.
    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut buf,
    );
    // Arrives from the server address → routed to on_rdv → sets candidate.
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));
    assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);

    // Tick drives the path SM: probe the candidate with a fresh Init.
    // (Filter by dst — a `Register` control datagram to the server shares
    // the leading byte 0 with `HandshakeInit`, but goes to the server.)
    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        init_to(&out, candidate).is_some(),
        "the candidate receives a complete Init"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
}

/// #37 Task 5: a `PeerCandidate` carrying a record that VERIFIES against
/// our membership roots is accepted — the candidate is set and a
/// subsequent tick probes it with a handshake `Init`, exactly like the
/// no-record (`peer_candidate_then_tick_probes_candidate_with_init`)
/// case above.
#[test]
fn peer_candidate_with_valid_signed_record_is_accepted_and_probed() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    let valid_rec = mk_record(&ca, 55, peer_kp.public, vec![candidate], 1);
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: Some(valid_rec),
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));
    assert_eq!(
        pm.peers[0].path.candidate(),
        Some(candidate),
        "a validly-signed record must set the candidate"
    );

    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        init_to(&out, candidate).is_some(),
        "the candidate receives a complete Init"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
}

/// #37 Task 5: a `PeerCandidate` carrying a record that FAILS
/// `verify_record` (signed by a CA outside our membership roots — a
/// forged/foreign record) must be DROPPED: no candidate is set and no
/// probe is ever sent toward it, even after a tick. This is the
/// discriminating half of the pair — it genuinely rejects, it doesn't
/// just happen to also pass.
#[test]
fn peer_candidate_with_invalid_record_is_dropped_no_probe() {
    let ca = test_ca();
    let foreign_ca = SigningKey::from_bytes(&[177u8; 32]); // NOT in this membership's roots
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    // Signed under `foreign_ca`, not the trusted `ca` — a forged record
    // claiming to be `peer_kp`'s.
    let forged = mk_record(&foreign_ca, 55, peer_kp.public, vec![candidate], 1);
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: Some(forged),
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));
    assert_eq!(
        pm.peers[0].path.candidate(),
        None,
        "an unverifiable record must NOT set the candidate"
    );

    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        !out.iter().any(|d| d.dst == candidate),
        "no probe may be sent toward a candidate carrying an unverifiable record"
    );
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Idle),
        "the peer must stay Idle: the forged candidate was never acted on"
    );
}

#[test]
fn peer_candidate_with_valid_record_for_wrong_node_is_dropped() {
    // A record can be a GENUINE, trusted-CA member record and still be the
    // wrong one: the server answered Lookup(peer) with a valid record that
    // belongs to some OTHER member. `verify_record` passes it (it's real),
    // so the node_id binding is what must drop it.
    let ca = test_ca();
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let other_kp = generate_keypair(); // a different, validly-certed member
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let membership = membership_trusting_ca_via_roots(&ca, local.public);
    let (mut pm, _sent) = pm_with_mock_rdv_and_membership(&local, &[peer], membership);

    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    // Validly signed by the TRUSTED ca — but for `other_kp`, not `peer_kp`.
    let wrong_id = mk_record(&ca, 55, other_kp.public, vec![candidate], 1);
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: Some(wrong_id),
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));
    assert_eq!(
        pm.peers[0].path.candidate(),
        None,
        "a valid record binding a DIFFERENT identity must NOT set the candidate",
    );
    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        !out.iter().any(|d| d.dst == candidate),
        "no probe toward a candidate whose record binds a different identity",
    );
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
}

/// (c) With NO rendezvous configured, a peer with a direct endpoint behaves
/// exactly as 2a: the first TUN packet emits an `Init` to the configured
/// endpoint (no server-addr demux, no path-SM escalation).
#[test]
fn no_rendezvous_direct_endpoint_is_pure_2a() {
    let local = generate_keypair();
    let endpoint: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some(endpoint),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    let out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert!(out.iter().all(|d| d.dst == endpoint));
    assert_eq!(
        single_handshake(&out)[0],
        u8::from(PacketType::HandshakeInit)
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    // No relay flag, no path commitment yet.
    assert!(!pm.peers[0].relay);
    assert_eq!(pm.peers[0].path_kind, None);
}

fn relayed_init_to_server(out: &[EgressDatagram]) -> Vec<u8> {
    relayed_handshakes(out.iter().filter(|d| d.dst == mock_server()))
        .into_iter()
        .find(|msg| msg[0] == u8::from(PacketType::HandshakeInit))
        .expect("the server receives a complete relayed Init")
}

/// (e) Escalation regression (the Critical fix): a rendezvous-only peer
/// driven to `Handshaking` on a punch candidate must escalate to the relay
/// at ~`PUNCH_MS` — NOT keep retransmitting the doomed punch `Init` for the
/// full `HANDSHAKE_TOTAL_MS` (90s). Pre-fix `tick` advanced the path SM only
/// for `Idle` peers, so a `Handshaking` peer froze; this test asserts a
/// relay-wrapped `Init` (a `RelaySend` to the server) is emitted just past
/// the punch window, and FAILS against the pre-fix code.
#[test]
fn punch_handshake_escalates_to_relay_at_punch_window_not_90s() {
    use crate::path::PUNCH_MS;
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None, // rendezvous-only: starts in the Punching stage
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);

    // Learn a reflexive candidate for the peer (arrives from the server).
    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));

    // Tick once inside the punch window: the SM probes the candidate, so the
    // peer transitions to Handshaking on a punch probe (dst = candidate).
    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        init_to(&out, candidate).is_some(),
        "punch Init is probed toward the candidate"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    assert!(!pm.peers[0].relay);

    // Tick just past the punch window (measured from the candidate/stage
    // start at 0). Pre-fix: the Handshaking peer only retransmits to the
    // candidate — NO server-addressed relay datagram appears until 90s.
    // Post-fix: it escalates to the relay now.
    let out = pm.tick(PUNCH_MS + 2).map(<[_]>::to_vec).unwrap_or_default();
    let _ = relayed_init_to_server(&out);
    // The escalation flipped the peer onto the relay, still handshaking.
    assert!(pm.peers[0].relay, "peer is now relay-reached");
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
}

/// (e') #116 regression: the punch->relay retarget must draw a FRESH
/// ephemeral even when `relay` was ALREADY set (by an inbound relayed packet
/// from the peer, `on_relayed`) before our own escalation timer fired. The
/// pre-fix escalation arm was gated on `!peers[i].relay`, so if that race
/// went the other way the arm was skipped and the retransmit arm re-wrapped
/// the SAME punch ephemeral over the relay — preserving it, reproducing the
/// pre-#36-inversion behavior the freshness gate (#34) exists to close. This
/// is the intermittent `DISTINCT_INIT_EPHEMERALS=1` failure of
/// run-netns-pathswitch-rehandshake.sh. Fails against the pre-fix code.
#[test]
fn punch_relay_retarget_draws_fresh_ephemeral_even_if_relay_flag_preset() {
    use crate::path::PUNCH_MS;
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None, // rendezvous-only: starts in the Punching stage
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);

    // Learn a reflexive candidate and tick into Handshaking on the punch
    // probe (dst = candidate), holding punch ephemeral E1.
    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));
    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    let punch_init = init_to(&out, candidate).expect("punch Init is probed toward the candidate");
    let e1 = crate::handshake::init_ephemeral(&punch_init).expect("E1 ephemeral");
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));

    // RACE: a relayed packet from the peer arrives BEFORE our punch->relay
    // escalation timer fires, flipping `relay = true` while we still hold the
    // punch ephemeral E1 (models `on_relayed`'s non-Established relay-adopt).
    pm.peers[0].relay = true;

    // Escalate just past the punch window. The relay-wrapped Init MUST carry
    // a fresh ephemeral E2 != E1, not a re-wrapped retransmit of E1.
    let out = pm.tick(PUNCH_MS + 2).map(<[_]>::to_vec).unwrap_or_default();
    let relay_init = relayed_init_to_server(&out);
    let e2 = crate::handshake::init_ephemeral(&relay_init).expect("E2 ephemeral");
    assert_ne!(
        e1, e2,
        "punch->relay retarget must draw a FRESH ephemeral even when the relay \
         flag was preset by an inbound relayed packet — a preserved punch \
         ephemeral reopens the #34 downgrade (issue #116)"
    );

    // No churn: now that the in-flight Init IS a relay Init (via_relay), the
    // NEXT tick past the retry interval must RETRANSMIT E2 (same ephemeral),
    // not draw yet another fresh E3 — the escalation arm must not re-fire on a
    // handshake already on the relay.
    let out = pm
        .tick(PUNCH_MS + 2 + HANDSHAKE_RETRY_MS + 1)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    let relay_retx = relayed_init_to_server(&out);
    let e3 = crate::handshake::init_ephemeral(&relay_retx).expect("retransmit ephemeral");
    assert_eq!(
        e2, e3,
        "a relay Init already in flight must be RETRANSMITTED (same ephemeral), \
         not re-escalated into a fresh ephemeral every tick"
    );
}

/// (g) Fix-pass-2 regression: escalating an in-flight punch handshake to
/// relay MUST clear the stale `endpoint` left pointing at the abandoned
/// punch candidate `C`. Pre-fix, `endpoint` stayed `Some(C)` after
/// escalation, so a late direct `[HandshakeResp]` arriving from `C` (very
/// plausible on a lossy/high-latency link — a punch reply just past the
/// `PUNCH_MS` window) matched this peer in `handle_handshake_resp`
/// (`p.endpoint == Some(src) && Handshaking`) and was fed into the *new*
/// relay ephemeral's `read_response`, which fails cryptographically and
/// silently discards the fresh relay attempt (peer reverts to `Idle`).
/// Post-fix, `endpoint` is cleared on escalation so the stray reply
/// matches no peer and is dropped harmlessly, leaving the relay
/// handshake intact.
#[test]
fn late_punch_reply_after_relay_escalation_does_not_poison_relay() {
    use crate::path::PUNCH_MS;
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None, // rendezvous-only: starts in the Punching stage
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);

    // 1. Learn a reflexive candidate `C` for the peer, then tick inside
    // the punch window: the peer probes `C` directly (endpoint = Some(C)).
    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, 0),
        DispatchOut::None
    ));
    let out = pm.tick(1).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        init_to(&out, candidate).is_some(),
        "punch Init is probed toward the candidate C"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    assert_eq!(
        pm.peers[0].endpoint,
        Some(candidate),
        "endpoint is the punch candidate C while probing directly"
    );
    assert!(!pm.peers[0].relay);

    // 2. Tick past PUNCH_MS: escalates to relay. The fix: `endpoint` is
    // cleared (no longer pointing at the abandoned punch target C).
    let out = pm.tick(PUNCH_MS + 2).map(<[_]>::to_vec).unwrap_or_default();
    assert!(
        out.iter().any(|d| d.dst == mock_server()
            && matches!(
                yip_rendezvous::decode(&d.bytes),
                Some(yip_rendezvous::Message::RelaySend { .. })
            )),
        "escalated to relay: a RelaySend goes to the server"
    );
    assert!(pm.peers[0].relay, "peer is now relay-reached");
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    assert_eq!(
        pm.peers[0].endpoint, None,
        "fix: stale punch-candidate endpoint C must be cleared on escalation \
         to relay, so a late direct reply from C cannot match this peer"
    );

    // 3. Simulate a late direct HandshakeResp arriving from C — a
    // plausible handshake-resp-shaped datagram (only the leading
    // PacketType byte and the source/state match matter for demux; its
    // payload need not decrypt against anything, since — post-fix — it
    // must never even reach `read_response`).
    let stray = vec![PacketType::HandshakeResp as u8; 64];
    let result = pm.on_udp(candidate, &stray, PUNCH_MS + 3);
    assert!(
        matches!(result, DispatchOut::None),
        "the stray late reply from C produces no egress"
    );

    // The load-bearing assertions: the relay handshake must NOT have been
    // poisoned/discarded by the stray datagram. Pre-fix, `endpoint` would
    // still equal `Some(candidate)`, so `handle_handshake_resp` would have
    // matched this peer, fed the garbage into the relay ephemeral's
    // `read_response` (which errors), and reverted the peer to `Idle` —
    // silently destroying the in-flight relay attempt. Post-fix,
    // `endpoint == None` means no match, so the relay attempt survives
    // untouched.
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Handshaking(_)),
        "relay handshake must survive the stray late punch reply from C \
         (pre-fix this would be Idle, having been poisoned)"
    );
    assert!(
        pm.peers[0].relay,
        "peer must still be relay-reached after the stray datagram"
    );

    // A subsequent tick still drives the (intact) relay attempt rather
    // than starting over from a clobbered Idle state.
    let out2 = pm
        .tick(PUNCH_MS + HANDSHAKE_RETRY_MS + 3)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert!(
        out2.iter().any(|d| d.dst == mock_server()
            && matches!(
                yip_rendezvous::decode(&d.bytes),
                Some(yip_rendezvous::Message::RelaySend { .. })
            )),
        "the relay attempt keeps retransmitting via the server, unbroken by the stray reply"
    );
}

/// #36 Task 1, Step 6/7: the end-to-end #36 mechanism at the unit level —
/// a responder that is `Established` (holding `cached_resp` for
/// initiator A's ephemeral E1) replays that resp when the SAME Init (E1)
/// arrives again over the relay, rather than churning a new session or
/// dropping it. This is the mechanism `retarget_handshake`'s
/// ephemeral-preserving re-target relies on: no responder-side change was
/// needed for #36 — `rekey_init_core` case 1 (cached_resp_init_eph match)
/// already replays.
#[test]
fn established_responder_completes_retargeted_initiator_via_cached_resp() {
    // Responder that adopted initiator A and is Established, caching resp for A's ephemeral.
    let (mut pm_r, a_init_pkt) = responder_established_for_initiator([3u8; 32], [4u8; 32], 100);
    let tag_before = established_tag(&pm_r, 0);

    // A re-targeted to relay and resent the SAME init (E1). It arrives relay-wrapped.
    let relayed = wrap_relay_deliver(&pm_r, &a_init_pkt); // src = A's node
    let out = pm_r.on_udp(mock_server(), &relayed, 5_000);

    // Responder replays its cached resp (a RelaySend) — completing A — and does
    // NOT churn a new session: current tag unchanged.
    assert!(
        has_relayed_handshake_resp(&out),
        "must replay cached resp over the relay"
    );
    assert_eq!(
        established_tag(&pm_r, 0),
        tag_before,
        "current session must be untouched"
    );
}

/// (h) F2 fix: a peer configured with BOTH a direct endpoint AND a
/// rendezvous must still hole-punch. It starts `Handshaking` on the direct
/// endpoint via `on_tun`'s `Idle` branch (not via `drive_path_idle`, which
/// only ever runs for `Idle` peers), so the *only* place that can drive its
/// path SM onward is the tick escalation arm. Pre-fix, that arm's `match`
/// treated `PathAction::NeedLookup` as `_ => {}` — once the direct window
/// (`DIRECT_MS`) elapses and the SM escalates `Direct -> Punching` with no
/// candidate yet known, `advance` returns `NeedLookup` every tick and NONE
/// of them ever emit a `Lookup`: no reflexive candidate is ever learned, so
/// this peer can never punch (it just rides the direct `Init` out to
/// `HANDSHAKE_TOTAL_MS` and gives up, or — with the 2b relay-escalation
/// fix — eventually relays instead of punching). Step 2's assertion below
/// is the load-bearing one and FAILS pre-fix (the mock records no `Lookup`
/// at all).
#[test]
fn endpoint_peer_emits_lookup_and_punches_after_direct_window() {
    use crate::path::DIRECT_MS;
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let endpoint: SocketAddr = "10.0.0.2:51820".parse().unwrap();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: Some(endpoint), // BOTH a direct endpoint AND (via the mock) a rendezvous
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, sent) = pm_with_mock_rdv(&local, &[peer]);

    // 1. First TUN packet: on_tun's Idle branch drives the path SM, which
    // (still within DIRECT_MS at t=0) returns Probe(endpoint) — the peer
    // starts Handshaking on the direct endpoint, exactly like 2a.
    let out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert!(
        out.iter().all(|d| d.dst == endpoint),
        "Init targets the configured endpoint"
    );
    assert_eq!(
        single_handshake(&out)[0],
        u8::from(PacketType::HandshakeInit)
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    assert_eq!(pm.peers[0].path.stage(), PathStage::Direct);

    // 2. Tick past DIRECT_MS: the peer is still Handshaking (no resp
    // arrived), so only the tick escalation arm touches its path SM. The
    // SM escalates Direct -> Punching and (no candidate known yet) returns
    // NeedLookup. THE LOAD-BEARING ASSERTION: a Lookup for this peer's
    // node id must have been emitted — this fails pre-fix, where
    // NeedLookup fell into the escalation arm's `_ => {}` and nothing was
    // ever sent.
    let out = pm
        .tick(DIRECT_MS + 1)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert_eq!(pm.peers[0].path.stage(), PathStage::Punching);
    assert!(
        out.iter().any(|d| d.dst == mock_server()
            && matches!(
                yip_rendezvous::decode(&d.bytes),
                Some(yip_rendezvous::Message::Lookup { node })
                    if node == node_id(&peer_kp.public)
            )),
        "a Lookup for the peer's node id must be emitted once the direct \
         window elapses and the SM escalates to Punching, even though the \
         peer is still Handshaking on the direct endpoint"
    );
    assert!(
        sent.borrow()
            .iter()
            .any(|m| matches!(m, yip_rendezvous::Message::Lookup { .. })),
        "the mock recorded a Lookup"
    );
    // The direct Init stays in flight alongside the lookup (NeedLookup
    // does not abandon it) — the peer is still Handshaking, not relayed.
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    assert!(!pm.peers[0].relay);

    // 3. A reflexive candidate for the peer now arrives (as if the lookup
    // above had been answered). A later tick's `advance` returns
    // `Probe(candidate)`, which the escalation arm's existing
    // `addr != target` re-target branch handles: abandon the direct Init,
    // begin a fresh handshake toward the punch candidate.
    let candidate: SocketAddr = "198.51.100.7:41000".parse().unwrap();
    let mut buf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut buf,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &buf, DIRECT_MS + 2),
        DispatchOut::None
    ));

    let out = pm
        .tick(DIRECT_MS + 3)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert!(
        init_to(&out, candidate).is_some(),
        "the peer re-targets to the punch candidate: a fresh Init is sent \
         to it, proving the punch path is reachable for an \
         endpoint-configured peer"
    );
    assert_eq!(
        pm.peers[0].endpoint,
        Some(candidate),
        "endpoint re-stamped to the punch candidate"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
}

// ── membership wiring (mock Membership via an in-test CA + certs) ──────
//
// A `Membership` built from an in-test Ed25519 CA and certs whose validity
// window straddles the real wall clock (cert checks in `PeerManager` use
// `now_secs()`, not the loop's `now_ms`), so `verify_cert` accepts them
// when the daemon runs today.

use ed25519_dalek::{Signer as _, SigningKey};
use yip_membership::cert::cert_signing_body;
use yip_membership::record::{record_signing_body, sign as record_sign};
use yip_membership::{Record, RootSet};

/// (a) `on_tun` to an unknown mesh address that `resolve`s admits the peer
/// and emits a handshake `Init` toward its directory endpoint.
#[test]
fn on_tun_unknown_addr_resolves_admits_and_handshakes() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer = generate_keypair();
    let peer_ep: SocketAddr = "198.51.100.50:6000".parse().unwrap();

    let mut membership = membership_for(&ca, local.public);
    let rec = mk_record(&ca, 201, peer.public, vec![peer_ep], 1);
    assert!(membership.ingest_record(rec, now_secs()));

    // No configured peers: the inner dst is unknown until resolved.
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    assert!(pm.peers.is_empty());

    let pkt = ipv6_pkt_to(node_addr(&peer.public));
    let out = pm.on_tun(&pkt, 0).to_vec();

    // The peer was admitted at runtime …
    assert_eq!(pm.peers.len(), 1, "resolve+admit created one peer");
    assert_eq!(pm.peers[0].pubkey, peer.public);
    assert_eq!(pm.peers[0].endpoint, Some(peer_ep));
    // … and a handshake Init was emitted toward its endpoint.
    assert!(out.iter().all(|d| d.dst == peer_ep));
    assert_eq!(
        single_handshake(&out)[0],
        u8::from(PacketType::HandshakeInit)
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
}

/// #515: a member's mesh IPv4 (its cert's `node_ipv4`) resolves through the
/// gossip directory too. Before, only IPv6 mesh addresses did, and a member's
/// IPv4 route was installed only after a handshake, so `ping <member ipv4>`
/// never started one.
#[test]
fn on_tun_unknown_member_ipv4_resolves_admits_and_handshakes() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer = generate_keypair();
    let peer_ep: SocketAddr = "198.51.100.50:6000".parse().unwrap();

    let mut membership = membership_for(&ca, local.public);
    let sign_key = SigningKey::from_bytes(&[201u8; 32]);
    let mut cert = mk_cert(&ca, peer.public, sign_key.verifying_key().to_bytes());
    cert.set_node_ipv4(Ipv4Addr::new(10, 99, 0, 3), 24);
    cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
    let mut rec = Record {
        node_id: yip_membership::node_id(&peer.public),
        cert,
        endpoints: vec![peer_ep],
        seq: 1,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    rec.sig = record_sign(&record_signing_body(&rec), &sign_key.to_bytes());
    assert!(membership.ingest_record(rec, now_secs()));

    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let out = pm.on_tun(&ipv4_pkt_to_arr([10, 99, 0, 3]), 0).to_vec();
    assert_eq!(pm.peers.len(), 1, "resolve+admit created one peer");
    assert_eq!(pm.peers[0].pubkey, peer.public);
    assert!(out.iter().all(|d| d.dst == peer_ep));
    assert_eq!(
        single_handshake(&out)[0],
        u8::from(PacketType::HandshakeInit)
    );

    // An address no member's cert grants is still dropped.
    let out = pm.on_tun(&ipv4_pkt_to_arr([10, 99, 0, 9]), 0).to_vec();
    assert!(out.is_empty());
    assert_eq!(pm.peers.len(), 1);
}

/// (a2) Regression (2c/Task 7): with exactly one already-admitted peer
/// (e.g. the seed root a mesh node bootstraps to), `on_tun` to a
/// DIFFERENT, not-yet-known mesh address must NOT be misrouted to that
/// lone peer by the 2a/2b "single configured peer" fallback in
/// `route_tun_index` — it must fall through to the membership `resolve`
/// path instead. Before the fix, `route_tun_index`'s
/// `self.peers.len() == 1 => Some(0)` fallback fired unconditionally
/// (membership-blind), so a mesh node holding just its root — exactly
/// the state every node is in right after bootstrap, before it has
/// resolved anyone else — would have every not-yet-discovered
/// destination silently routed to the root instead of resolved via
/// gossip, permanently breaking dynamic discovery whenever a node knew
/// only one peer.
#[test]
fn on_tun_single_known_peer_still_resolves_a_different_dst() {
    let ca = test_ca();
    let local = generate_keypair();
    let root = generate_keypair();
    let root_ep: SocketAddr = "198.51.100.1:51820".parse().unwrap();
    let peer = generate_keypair();
    let peer_ep: SocketAddr = "198.51.100.50:6000".parse().unwrap();

    // The root's own cert isn't needed by this node's directory — only
    // its pubkey + endpoint (via the signed `RootSet`, which
    // `PeerManager::new` auto-admits).
    let roots = RootSet {
        pq_keys: Default::default(),
        roots: vec![(root.public, root_ep)],
        version: 1,
        ca_sig: [0u8; 64],
    };
    let own_sign = SigningKey::from_bytes(&[200u8; 32]);
    let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
    let mut membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own_cert,
        own_sign.to_bytes(),
        roots,
        vec!["10.0.0.1:51820".parse().unwrap()],
    );
    let rec = mk_record(&ca, 202, peer.public, vec![peer_ep], 1);
    assert!(membership.ingest_record(rec, now_secs()));

    // `PeerManager::new` auto-admits every root from the signed root set
    // (always-admit bootstrap seed), so `pm.peers` starts with exactly
    // one entry (the root) — the precondition this regression guards.
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    assert_eq!(
        pm.peers.len(),
        1,
        "precondition: exactly one known peer (the root)"
    );
    assert_eq!(pm.peers[0].pubkey, root.public);

    // A TUN packet addressed to `peer` (a DIFFERENT node than the root)
    // must resolve+admit `peer`, not be routed to the root.
    let pkt = ipv6_pkt_to(node_addr(&peer.public));
    let out = pm.on_tun(&pkt, 0).to_vec();

    assert_eq!(pm.peers.len(), 2, "resolve+admit created a second peer");
    assert_eq!(pm.peers[1].pubkey, peer.public);
    assert_eq!(pm.peers[1].endpoint, Some(peer_ep));
    assert!(
        out.iter().all(|d| d.dst == peer_ep),
        "only the resolved peer is targeted"
    );
    assert_eq!(
        single_handshake(&out)[0],
        u8::from(PacketType::HandshakeInit)
    );
}

/// (c) With NO membership configured, `on_tun` to an unknown mesh address is
/// dropped and a `HandshakeInit` from an unconfigured key (even one bearing
/// a cert) is not admitted — byte-identical to 2a/2b.
#[test]
fn no_membership_behaves_as_2a_2b() {
    let ca = test_ca();
    let local = generate_keypair();

    // on_tun to an unknown mesh addr: dropped, no peer created.
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let unknown = generate_keypair();
    let pkt = ipv6_pkt_to(node_addr(&unknown.public));
    assert!(pm.on_tun(&pkt, 0).is_empty(), "unknown addr dropped");
    assert!(pm.peers.is_empty(), "no resolve/admit without membership");

    // A HandshakeInit bearing a valid cert from an unconfigured key: still
    // dropped (no membership ⇒ only configured keys are admitted).
    let stranger = generate_keypair();
    let stranger_sign = SigningKey::from_bytes(&[212u8; 32]);
    let cert = mk_cert(
        &ca,
        stranger.public,
        stranger_sign.verifying_key().to_bytes(),
    );
    let mut cert_bytes = Vec::new();
    cert.encode(&mut cert_bytes);
    let (_hs, init_pkt) = HandshakeState::start_initiator(
        &stranger.private,
        &local.public,
        &crate::handshake::frame_init_payload(&cert_bytes),
    )
    .unwrap();
    let src: SocketAddr = "203.0.113.5:5".parse().unwrap();
    assert!(matches!(pm.on_udp(src, &init_pkt, 0), DispatchOut::None));
    assert!(pm.peers.is_empty());
    assert!(pm.by_tag.is_empty());
}

/// (d) Anti-hijack: a gossip/resolve event never redirects an already
/// `Established` peer. A gossip `Records` frame advertising a DIFFERENT
/// endpoint for a live peer updates only the directory — the peer's
/// committed egress (endpoint, session) is untouched, and no peer is added.
#[test]
fn anti_hijack_established_peer_unmoved_by_gossip_and_resolve() {
    let ca = test_ca();
    let local = generate_keypair();
    let peer = generate_keypair();
    let committed_ep: SocketAddr = "10.0.0.2:51820".parse().unwrap();

    let cfg = PeerConfig {
        public_key: peer.public,
        endpoint: Some(committed_ep),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[cfg],
        TunnelMode::L3Tun,
        None,
        Some(membership_for(&ca, local.public)),
        false,
    );

    // Splice in a live Established session reaching `committed_ep`.
    const TAG: u64 = 0x0a0b_0c0d_0e0f_1011;
    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(TAG, committed_ep)),
        0,
    )));
    pm.by_tag.insert(TAG, 0);
    pm.peers[0].path_kind = Some(PathKind::Direct);

    // A gossip Records frame advertising a DIFFERENT endpoint for `peer`.
    // Gossip is source-restricted to `Established` peers (Task 6 fix), so
    // this must arrive from `committed_ep` — the only Established peer's
    // endpoint — for it to be processed at all.
    let hijack_ep: SocketAddr = "198.51.100.9:40000".parse().unwrap();
    let rec = mk_record(&ca, 213, peer.public, vec![hijack_ep], 9);
    let mut dg = vec![PacketType::Gossip as u8];
    GossipMsg::Records(vec![rec]).encode(&mut dg);
    assert!(matches!(pm.on_udp(committed_ep, &dg, 0), DispatchOut::None));

    // The directory learned the new endpoint …
    assert_eq!(
        pm.membership
            .as_ref()
            .unwrap()
            .resolve(&node_addr(&peer.public))
            .unwrap()
            .endpoints,
        vec![hijack_ep],
    );
    // … but the live peer is NOT redirected: same session, same endpoint,
    // no relay, and no extra peer admitted (resolve/admit is idempotent).
    assert_eq!(pm.peers.len(), 1);
    assert_eq!(established_tag(&pm, 0), Some(TAG), "session unchanged");
    assert_eq!(
        pm.peers[0].endpoint,
        Some(committed_ep),
        "committed egress unchanged"
    );
    assert!(!pm.peers[0].relay);

    // And a TUN packet to the peer still routes to the committed session
    // (the resolve path is never consulted for a peer already in the table).
    let pkt = ipv6_pkt_to(node_addr(&peer.public));
    let _ = pm.on_tun(&pkt, 0);
    assert_eq!(pm.peers.len(), 1, "no re-admit");
    assert_eq!(pm.peers[0].endpoint, Some(committed_ep));
}

// ── anti-DPI obfuscation (3a Task 3) ──────────────────────────────────

/// Build a talking pair of `DataPlane`s (via an in-process Noise-IK
/// handshake) and return `(initiator_dp, responder_dp, hp_key, conn_tag)`.
/// The responder side can OPEN what the initiator SEALS (both derive the
/// same `hp_key`), so a test can splice the responder side into a
/// `PeerManager` and feed it frames the initiator side produced.
fn established_pair(resp_peer_addr: SocketAddr) -> (DataPlane, DataPlane, [u8; 16], u64) {
    let resp_kp = generate_keypair();
    let init_kp = generate_keypair();
    let mut ini = Handshake::initiator(&init_kp.private, &resp_kp.public).unwrap();
    let mut res = Handshake::responder(&resp_kp.private).unwrap();
    let m1 = ini.write_message(&[]).unwrap();
    let _ = res.read_message(&m1).unwrap();
    let m2 = res.write_message(&[]).unwrap();
    let _ = ini.read_message(&m2).unwrap();
    let cb = ini.channel_binding();
    let (auth_key, hp_key) = derive_wire_keys(&cb);
    let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
    let (res_send_k, res_recv_k) = res.raw_split_keys();
    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
    let conn_tag = conn_tag_from_keys(&auth_key, &hp_key);
    let est_i = Established {
        session: ini.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: ini_send_k,
        raw_recv_key: ini_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };
    let est_r = Established {
        session: res.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: res_send_k,
        raw_recv_key: res_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(resp_ctrl, init_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };
    let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
    (
        DataPlane::new(est_i, conn_tag, TunnelMode::L3Tun, any, false, 1200),
        DataPlane::new(
            est_r,
            conn_tag,
            TunnelMode::L3Tun,
            resp_peer_addr,
            false,
            1200,
        ),
        hp_key,
        conn_tag,
    )
}

/// (a) With obfuscation on, a `Data` datagram produced by the send path,
/// obfuscated with the peer's session key, is deobfuscated by `on_udp` and
/// routed to that peer's `DataPlane`, which decodes the original inner
/// packet — a full send→wire→on_udp round-trip with the `PacketType` byte
/// hidden on the wire.
#[test]
fn obf_on_data_roundtrips_through_send_and_on_udp() {
    let peer_ep: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let peer = peer_cfg(2, "10.0.0.2:2000");
    let mut pm = PeerManager::new(
        [9u8; 32],
        [8u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0x11u8; 32]));

    // Splice the RESPONDER-side DataPlane so pm can open the initiator's
    // sealed frames; give the peer its matching session obf key.
    let (mut init_dp, resp_dp, hp_key, conn_tag) = established_pair(peer_ep);
    let sess = yip_obf::derive_key(&hp_key);
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(resp_dp), 0)));
    pm.peers[0].session_obf_key = Some(sess);
    pm.by_tag.insert(conn_tag, 0);

    // Sender seals a TUN packet → one or more [Data]‖frame egress datagrams.
    let inner = vec![0x33u8; 200];
    let dgs = init_dp.on_tun_packet(&inner, 0).to_vec();
    assert!(!dgs.is_empty());

    // Wrap each with the SESSION key (ptype Data) and feed through on_udp
    // until one decodes to the recovered inner (repair symbols may not).
    let mut recovered: Option<Vec<u8>> = None;
    for dg in &dgs {
        assert_eq!(dg.bytes[0], PacketType::Data as u8);
        let wrapped = yip_obf::obfuscate(&sess, PacketType::Data as u8, &dg.bytes[1..], 0)
            .expect("small test body fits u16");
        // The wire datagram carries no plaintext PacketType prefix and no
        // constant signature a DPI box could match: a second obfuscation of
        // the SAME (type, body) differs (fresh random nonce → different
        // keystream). Asserting a *single* wire byte differs from the
        // plaintext type is 1/256-flaky (the leading nonce byte can equal
        // it by chance); comparing two full wrappings is deterministic
        // (collision ≈ 2^-64) and captures the actual anti-DPI property.
        let wrapped2 = yip_obf::obfuscate(&sess, PacketType::Data as u8, &dg.bytes[1..], 0)
            .expect("small test body fits u16");
        assert_ne!(
            wrapped, wrapped2,
            "obfuscation must randomize the wire form (no constant signature)"
        );
        if let DispatchOut::Tun(buf) = pm.on_udp(peer_ep, &wrapped, 1) {
            recovered = Some(buf.to_vec());
            break;
        }
    }
    assert_eq!(
        recovered.as_deref(),
        Some(inner.as_slice()),
        "obf-wrapped Data must deobfuscate + route to the peer and decode"
    );
}

/// (b) With obfuscation on, a datagram from an unknown (not-yet-Established)
/// source that deobfuscates under the network `obf_psk` key to a
/// `HandshakeInit` is processed: the peer establishes and the emitted
/// `HandshakeResp` egress is itself obfuscated (no plaintext type byte).
#[test]
fn obf_on_unknown_src_handshake_init_via_obf_psk() {
    let kp_r = generate_keypair();
    let kp_i = generate_keypair();
    let ep_i: SocketAddr = "10.0.0.7:7000".parse().unwrap();
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: Some(ep_i),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let psk = [0x22u8; 32];
    pm.set_obf_psk(Some(psk));
    let obf_key = yip_obf::derive_key(&psk);

    // A real [HandshakeInit]‖msg1, obfuscated with the network key.
    let (_hs, init_pkt) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    assert_eq!(init_pkt[0], PacketType::HandshakeInit as u8);
    let wrapped = yip_obf::obfuscate(
        &obf_key,
        PacketType::HandshakeInit as u8,
        &init_pkt[1..],
        32,
    )
    .expect("small test body fits u16");

    // Arrives from a fresh source address (unknown / not Established). Step
    // (a) finds no session key; step (b) unmasks the handshake via obf_psk.
    let src: SocketAddr = "203.0.113.5:41000".parse().unwrap();
    let out = pm.on_udp(src, &wrapped, 0);
    let udp = match out {
        DispatchOut::Udp(e) => e.to_vec(),
        _ => panic!("expected a wrapped HandshakeResp egress"),
    };
    assert_eq!(udp.len(), 1);
    let (ptype, _body) = yip_obf::deobfuscate(&obf_key, &udp[0].bytes)
        .expect("resp is wrapped under the network obf key");
    assert_eq!(
        ptype,
        PacketType::HandshakeResp as u8,
        "the reply is an obfuscated HandshakeResp"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Established(_)
    ));
    assert_eq!(
        pm.peers[0].endpoint,
        Some(src),
        "endpoint learned from the observed source"
    );
}

/// (c) With obfuscation on, a random-garbage datagram (wrong key under any
/// trial) is dropped with no side effect and no panic — as are empty and
/// too-short datagrams.
#[test]
fn obf_on_garbage_is_dropped_no_panic() {
    let kp = generate_keypair();
    let peer = peer_cfg(3, "10.0.0.3:3000");
    let mut pm = PeerManager::new(
        kp.private,
        kp.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0x44u8; 32]));

    let src: SocketAddr = "203.0.113.9:9".parse().unwrap();
    let junk = vec![0xABu8; 80];
    assert!(matches!(pm.on_udp(src, &junk, 0), DispatchOut::None));
    assert!(matches!(pm.on_udp(src, &[], 0), DispatchOut::None));
    assert!(matches!(pm.on_udp(src, &[0u8; 3], 0), DispatchOut::None));
    // No peer disturbed.
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    assert!(pm.by_tag.is_empty());
}

/// End-to-end single-wrap proof — the actual bug this fix addresses.
/// Drives the real egress path (`on_tun` on an Idle peer, obf on), so
/// `begin_handshake`'s junk burst flows through the caller's `obf_egress`
/// pass exactly once, same as production. Before the fix, `build_junk`
/// pre-obfuscated its output and `obf_egress` wrapped it a *second* time,
/// so a single `deobfuscate` on the wire bytes recovered a garbage ptype
/// (the leading byte of the *inner* envelope's random nonce, not
/// `JUNK_TYPE`) — junk still got silently dropped, but via the generic
/// unrecognized-ptype path rather than the dedicated `JUNK_TYPE` arm.
/// Assert every datagram actually on the wire recovers under exactly one
/// `yip_obf::deobfuscate(&network_key, _)` call, that at least
/// `JUNK_BURST_MIN` of them decode to `JUNK_TYPE`, and the remaining
/// datagrams reassemble into one `HandshakeInit`.
#[test]
fn junk_burst_is_single_wrapped_end_to_end() {
    let peer = peer_cfg(12, "10.0.0.12:12000");
    let mut pm = PeerManager::new(
        [15u8; 32],
        [16u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let psk = [0xCCu8; 32];
    pm.set_obf_psk(Some(psk));
    let network_key = yip_obf::derive_key(&psk);

    let wire = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert!(!wire.is_empty(), "the first TUN packet starts a handshake");

    let mut junk_count = 0usize;
    let mut fragments = Vec::new();
    for d in &wire {
        assert!(
            d.bytes.len() <= OBF_MTU_BUDGET,
            "wrapped datagram must stay within OBF_MTU_BUDGET, got {}",
            d.bytes.len()
        );
        let (ptype, body) = yip_obf::deobfuscate(&network_key, &d.bytes).expect(
            "every emitted datagram must recover under a SINGLE deobfuscate \
             call — a double-wrap would leave the outer envelope's random \
             ptype/len/body inconsistent or simply wrong",
        );
        if ptype == yip_obf::JUNK_TYPE {
            junk_count += 1;
        } else if ptype == u8::from(PacketType::HandshakeFrag) {
            let mut packet = vec![ptype];
            packet.extend_from_slice(&body);
            fragments.push(packet);
        } else {
            panic!(
                "unexpected ptype {ptype} on the wire — this is exactly the \
                 symptom of the double-wrap bug (single deobfuscate peeling \
                 only the outer layer)"
            );
        }
    }
    assert!(
        junk_count >= usize::try_from(JUNK_BURST_MIN).expect("fits usize"),
        "at least JUNK_BURST_MIN junk datagrams, got {junk_count}"
    );
    let [init]: [Vec<u8>; 1] = handshake_messages(fragments.iter().map(Vec::as_slice))
        .try_into()
        .expect("exactly one real HandshakeInit");
    assert_eq!(init[0], u8::from(PacketType::HandshakeInit));
    assert!(init.len() > yip_crypto::FLIGHT_1_BASE_LEN);
}

/// (d) With obfuscation OFF (no `set_obf_psk`), `on_udp` runs the unchanged
/// plaintext demux: a plaintext `[HandshakeInit]‖msg1` establishes the peer
/// and the reply carries a plaintext `PacketType` prefix — byte-identical
/// to 2a (no envelope on the wire).
#[test]
fn obf_off_on_udp_is_plaintext_as_today() {
    let kp_r = generate_keypair();
    let kp_i = generate_keypair();
    let ep_i: SocketAddr = "10.0.0.7:7000".parse().unwrap();
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: Some(ep_i),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    // No set_obf_psk ⇒ obfuscation disabled.
    let (_hs, init_pkt) = HandshakeState::start_initiator(
        &kp_i.private,
        &kp_r.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    let resp = resp_bytes(&pm.on_udp(ep_i, &init_pkt, 0));
    assert_eq!(resp.len(), 1, "one plaintext HandshakeResp is emitted");
    assert_eq!(
        resp[0][0],
        PacketType::HandshakeResp as u8,
        "reply carries a plaintext PacketType prefix (no obfuscation envelope)"
    );
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Established(_)
    ));
}

/// (e) With obfuscation on and a rendezvous server configured, a `Lookup`
/// emitted toward the server is wrapped under the network `obf_key` and
/// `yip_obf::RDV_TYPE` (Task 4's `obf_egress` server-dst branch) — it no
/// longer decodes as a plain `yip_rendezvous::Message` on the wire, but
/// `deobfuscate` + `Message::decode` recovers the original `Lookup`.
#[test]
fn obf_on_egress_to_server_is_wrapped_under_rdv_type() {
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
    pm.relays.registered(0, 0);
    let psk = [0x55u8; 32];
    pm.set_obf_psk(Some(psk));
    let obf_key = yip_obf::derive_key(&psk);

    let out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert_eq!(out.len(), 1, "one lookup datagram is emitted");
    assert_eq!(out[0].dst, mock_server());
    // The on-wire bytes must not be the plaintext rendezvous encoding.
    // (A `decode(..).is_none()` check would be flaky: the obfuscated bytes
    // are random, so they can occasionally parse as a Message by chance.)
    let mut plaintext = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::Lookup {
            node: node_id(&peer_kp.public),
        },
        &mut plaintext,
    );
    assert_ne!(
        out[0].bytes, plaintext,
        "the on-wire bytes must be obfuscated, not the plaintext rendezvous encoding"
    );
    let (ptype, body) =
        yip_obf::deobfuscate(&obf_key, &out[0].bytes).expect("wrapped under the network key");
    assert_eq!(ptype, yip_obf::RDV_TYPE);
    assert_eq!(
        yip_rendezvous::decode(&body),
        Some(yip_rendezvous::Message::Lookup {
            node: node_id(&peer_kp.public),
        }),
        "unwrapping recovers the original Lookup"
    );
}

/// (f) With obfuscation on, an obf-wrapped server datagram (`RDV_TYPE`)
/// arriving from the configured server address is unwrapped by `on_udp`
/// and routed to `on_rdv` exactly like the plaintext 2b path — a
/// `PeerInfo` sets the peer's candidate address. A wrong-key or
/// wrong-ptype envelope from the same address is dropped, not mis-routed.
#[test]
fn obf_on_ingress_from_server_is_unwrapped_before_on_rdv() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, std::slice::from_ref(&peer));
    let psk = [0x66u8; 32];
    pm.set_obf_psk(Some(psk));
    let obf_key = yip_obf::derive_key(&psk);

    let candidate: SocketAddr = "198.51.100.9:41001".parse().unwrap();
    let mut plain = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut plain,
    );

    // Wrong key: dropped, no candidate learned (rendezvous-only peer
    // starts in Punching with no candidate address set).
    let wrong_key = yip_obf::derive_key(&[0x67u8; 32]);
    let wrapped_wrong = yip_obf::obfuscate(&wrong_key, yip_obf::RDV_TYPE, &plain, 0)
        .expect("small test body fits u16");
    assert!(matches!(
        pm.on_udp(mock_server(), &wrapped_wrong, 0),
        DispatchOut::None
    ));
    assert_eq!(pm.peers[0].path.candidate(), None);

    // Right key, wrong ptype: dropped, no candidate learned.
    let wrapped_wrong_type = yip_obf::obfuscate(&obf_key, PacketType::Data as u8, &plain, 0)
        .expect("small test body fits u16");
    assert!(matches!(
        pm.on_udp(mock_server(), &wrapped_wrong_type, 0),
        DispatchOut::None
    ));
    assert_eq!(pm.peers[0].path.candidate(), None);

    // Under the right key, but no message: it proves nothing.
    let junk = yip_obf::obfuscate(&obf_key, yip_obf::RDV_TYPE, &[0xff; 3], 0)
        .expect("small test body fits u16");
    pm.on_udp(mock_server(), &junk, 0);
    assert!(pm.confirmed_relays.is_empty());

    // Right key, right type: recovers the PeerInfo and sets the candidate.
    let wrapped = yip_obf::obfuscate(&obf_key, yip_obf::RDV_TYPE, &plain, 5)
        .expect("small test body fits u16");
    assert!(matches!(
        pm.on_udp(mock_server(), &wrapped, 0),
        DispatchOut::None
    ));
    assert_eq!(pm.peers[0].path.candidate(), Some(candidate));
    assert_eq!(pm.confirmed_relays, [mock_server()]);
    pm.on_udp(mock_server(), &wrapped, 1);
    assert_eq!(pm.confirmed_relays, [mock_server()], "once");

    // Without the key anybody could have sent it.
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
    pm.on_udp(mock_server(), &plain, 0);
    assert_eq!(pm.peers[0].path.candidate(), Some(candidate));
    assert!(pm.confirmed_relays.is_empty());
}

/// (g) With obfuscation OFF, egress to the server and ingress from the
/// server stay plain `yip_rendezvous::Message` bytes — byte-identical to
/// 2b, undisturbed by Task 4's obf-on branches.
#[test]
fn obf_off_rendezvous_traffic_stays_plaintext() {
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
    pm.relays.registered(0, 0);
    // No set_obf_psk ⇒ obfuscation disabled.

    let out = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert_eq!(out.len(), 1);
    assert_eq!(
        yip_rendezvous::decode(&out[0].bytes),
        Some(yip_rendezvous::Message::Lookup {
            node: node_id(&peer_kp.public),
        }),
        "obf-off Lookup egress is plain, unwrapped Message bytes"
    );

    let candidate: SocketAddr = "198.51.100.9:41002".parse().unwrap();
    let mut plain = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::PeerInfo {
            node: node_id(&peer_kp.public),
            reflexive: candidate,
            record: None,
        },
        &mut plain,
    );
    assert!(matches!(
        pm.on_udp(mock_server(), &plain, 0),
        DispatchOut::None
    ));
    assert_eq!(pm.peers[0].path.candidate(), Some(candidate));
}

// ── 3a: control-cadence jitter ─────────────────────────────────────────

/// `jitter_ms(1000)` must land in the documented ±25% band and must not
/// be a disguised constant (i.e. it actually draws from the OS RNG on
/// every call, not just once).
#[test]
fn jitter_ms_within_bounds_and_not_constant() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let v = jitter_ms(1000);
        assert!(
            (750..=1250).contains(&v),
            "jitter_ms(1000) out of the ±25% band: {v}"
        );
        seen.insert(v);
    }
    assert!(
        seen.len() > 1,
        "jitter_ms(1000) returned the same value on every call across 64 draws"
    );
}

/// The obf-off proof: every call site gates jitter with
/// `if obf_key.is_some() { jitter_ms(base) } else { base }`. With obf off
/// (`obf_key: None`) that expression must yield exactly `base` every
/// time — never a jittered value — so a timer built from it fires at
/// exactly the base interval, byte-identical to pre-3a timing. (The
/// registration refresh is the exception: jittered 16-24 s always, #386.)
#[test]
fn obf_off_gating_yields_exact_base_interval() {
    let obf_key: Option<[u8; 16]> = None;
    for _ in 0..8 {
        let retry_ms = if obf_key.is_some() {
            jitter_ms(HANDSHAKE_RETRY_MS)
        } else {
            HANDSHAKE_RETRY_MS
        };
        assert_eq!(retry_ms, HANDSHAKE_RETRY_MS);
    }
    // The registration refresh is jittered 16-24 s whatever `obf_key` is (#386).
    let local = generate_keypair();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[]);
    for round in 0..8u64 {
        let t = round * 100_000;
        pm.relays.registered(0, t);
        assert!(
            pm.relays.due_registrations(t + 15_999).is_empty(),
            "no refresh before 16 s"
        );
        assert_eq!(
            pm.relays.due_registrations(t + 24_000),
            vec![0],
            "a refresh by 24 s"
        );
    }
}

// ── 3b Task 4: idle cover traffic ───────────────────────────────────────

/// Build an obf-on `PeerManager` with a single `Established` peer whose
/// session obf key is known to the caller, ready to `tick`. Both
/// `last_activity_ms`/`last_cover_ms` start at their `Peer::new` default
/// (`0`) — "idle since the dawn of time" — so a caller only needs to
/// override whichever one it wants non-idle.
fn obf_on_established_peer_for_cover(
    cover_traffic_ms: Option<u64>,
    obf_on: bool,
) -> (PeerManager, SocketAddr, [u8; 16]) {
    const TAG: u64 = 0x1234_5678_9abc_def0;
    let peer_ep: SocketAddr = "10.0.0.20:2020".parse().unwrap();
    let peer = peer_cfg(20, "10.0.0.20:2020");
    let mut pm = PeerManager::new(
        [21u8; 32],
        [22u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    if obf_on {
        pm.set_obf_psk(Some([0xAAu8; 32]));
    }
    pm.set_cover_traffic_ms(cover_traffic_ms);

    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(TAG, peer_ep)),
        0,
    )));
    let sess = [0xBBu8; 16];
    pm.peers[0].session_obf_key = Some(sess);
    pm.by_tag.insert(TAG, 0);
    (pm, peer_ep, sess)
}

/// `tick`'s call into each `Established` peer's own `DataPlane::tick`
/// (unrelated to cover traffic — it's the loss-feedback Control
/// cadence) fires its own periodic Control datagram once
/// `now_ms >= FEEDBACK_INTERVAL_MS` (30 ms in `dataplane.rs`, private to
/// that module). Every cover test below keeps `now_ms` under that
/// threshold so `tick_egress` contains only what THIS test is checking
/// — the cover datagram (or nothing) — never an incidental feedback
/// packet that would make an exact-count/`is_none` assertion flaky.
const COVER_TEST_NOW_MS: u64 = 20;

/// With obf on and `cover_traffic_ms = Some(iv)`, an `Established` peer
/// idle for `>= iv` gets exactly one cover datagram from `tick`,
/// addressed to its endpoint, that — after `tick`'s own `obf_egress`
/// wrap — deobfuscates to plaintext `JUNK_TYPE` under that peer's
/// session key (never the network `obf_key`, since junk cover to an
/// `Established` peer is session-keyed).
#[test]
fn tick_emits_one_cover_for_idle_established_peer() {
    let (mut pm, peer_ep, sess) = obf_on_established_peer_for_cover(Some(COVER_TEST_NOW_MS), true);

    let out = pm
        .tick(COVER_TEST_NOW_MS)
        .expect("idle peer gets a cover datagram");
    assert_eq!(out.len(), 1, "exactly one cover datagram");
    assert_eq!(out[0].dst, peer_ep);
    let (ptype, _body) = yip_obf::deobfuscate(&sess, &out[0].bytes)
        .expect("cover is wrapped under the peer's session key");
    assert_eq!(
        ptype,
        yip_obf::JUNK_TYPE,
        "cover datagram deobfuscates to plaintext JUNK_TYPE"
    );
    assert_eq!(
        pm.peers[0].last_cover_ms, COVER_TEST_NOW_MS,
        "last_cover_ms updated so the next tick doesn't double-fire"
    );
}

/// A peer with recent activity (`last_activity_ms == now_ms`) is NOT
/// idle — `tick` must emit no cover for it, proving cover never races or
/// delays real data.
#[test]
fn tick_emits_no_cover_for_active_peer() {
    let (mut pm, _peer_ep, _sess) =
        obf_on_established_peer_for_cover(Some(COVER_TEST_NOW_MS), true);
    pm.peers[0].last_activity_ms = COVER_TEST_NOW_MS; // activity at "now"

    let out = pm.tick(COVER_TEST_NOW_MS);
    assert!(
        out.is_none(),
        "an active peer must not receive a cover datagram"
    );
}

/// With `cover_traffic_ms = None` (the default — cover traffic not
/// configured), `tick` emits no cover even for an idle `Established`
/// peer with obf on.
#[test]
fn tick_emits_no_cover_when_cover_traffic_ms_unset() {
    let (mut pm, _peer_ep, _sess) = obf_on_established_peer_for_cover(None, true);

    let out = pm.tick(COVER_TEST_NOW_MS);
    assert!(
        out.is_none(),
        "cover_traffic_ms absent ⇒ no cover, regardless of idle peers"
    );
}

/// With obfuscation OFF (no `set_obf_psk`), `tick` emits no cover even
/// when `cover_traffic_ms` is configured — the byte-identical
/// no-regression invariant (obf off ⇒ tick behaves exactly as pre-3b).
#[test]
fn tick_emits_no_cover_when_obf_off() {
    let (mut pm, _peer_ep, _sess) =
        obf_on_established_peer_for_cover(Some(COVER_TEST_NOW_MS), false);
    assert!(pm.obf_key.is_none());

    let out = pm.tick(COVER_TEST_NOW_MS);
    assert!(
        out.is_none(),
        "obf off ⇒ no cover, regardless of cover_traffic_ms"
    );
}

/// A relay-reached peer (`relay == true`, mirroring how
/// `relayed_handshake_init`/`relayed_handshake_resp` leave a peer: session
/// established but `endpoint` still holding the stale/candidate direct
/// address from before relay took over) must NOT receive a cover
/// datagram from `tick`, even with obf on, `cover_traffic_ms` set, and
/// the peer idle — contrast with `tick_emits_one_cover_for_idle_established_peer`,
/// whose otherwise-identical direct peer (`relay == false`) still gets
/// one. Firing cover at a relay peer's stale `endpoint` would leak junk
/// to an unrelated address and never reach the actual peer.
#[test]
fn tick_emits_no_cover_for_relay_peer() {
    let (mut pm, _peer_ep, _sess) =
        obf_on_established_peer_for_cover(Some(COVER_TEST_NOW_MS), true);
    pm.peers[0].relay = true;

    let out = pm.tick(COVER_TEST_NOW_MS);
    assert!(
        out.is_none(),
        "a relay-reached peer must not receive a cover datagram, even when idle"
    );
}

// ── #41(b): periodic cert-liveness sweep ────────────────────────────────

/// Build a mesh (`membership: Some`) `PeerManager` with TWO already-
/// `Established` (direct, non-relay) peers spliced in directly (like
/// `pm_with_established_peer`), whose mesh membership directory holds an
/// EXPIRED cert record for `expired_peer_pub` (peer 0) and a currently-
/// valid one for `valid_peer_pub` (peer 1) — the #41(b) sweep fixture.
/// Returns `(pm, established_tag_for_peer_1)`.
fn pm_mesh_two_established_one_expired(
    expired_peer_pub: [u8; 32],
    valid_peer_pub: [u8; 32],
) -> (PeerManager, u64) {
    let ca = test_ca();
    let local = generate_keypair();
    let local_sign = SigningKey::from_bytes(&[230u8; 32]);
    let local_cert = mk_cert(&ca, local.public, local_sign.verifying_key().to_bytes());
    let mut membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        local_cert,
        local_sign.to_bytes(),
        empty_roots(),
        vec!["10.0.0.1:51820".parse().unwrap()],
    );

    // Peer 0's directory record: a cert that's ALREADY expired
    // (`not_after: 1`) — inserted at `now=0`, when its `[0, 1)` window is
    // (just barely) still open, so `ingest_record` accepts it; never
    // re-swept, so it stays in the directory holding its now-expired cert.
    let expired_sign = SigningKey::from_bytes(&[231u8; 32]);
    let mut expired_cert = Cert {
        version: 1,
        member_pubkey: expired_peer_pub,
        member_sign_pubkey: expired_sign.verifying_key().to_bytes(),
        network_id: TEST_NET,
        not_before: 0,
        not_after: 1,
        tags: vec![],
        ca_sig: [0u8; 64],
    };
    expired_cert.ca_sig = ca.sign(&cert_signing_body(&expired_cert)).to_bytes();
    let mut expired_rec = Record {
        node_id: yip_membership::node_id(&expired_peer_pub),
        cert: expired_cert,
        endpoints: vec!["10.0.0.2:2000".parse().unwrap()],
        seq: 1,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    let body = record_signing_body(&expired_rec);
    expired_rec.sig = record_sign(&body, &expired_sign.to_bytes());
    assert!(membership.ingest_record(expired_rec, 0));

    // Peer 1's directory record: an ordinary far-future-valid record.
    let valid_rec = mk_record(
        &ca,
        232,
        valid_peer_pub,
        vec!["10.0.0.3:3000".parse().unwrap()],
        1,
    );
    assert!(membership.ingest_record(valid_rec, 0));

    let cfg0 = PeerConfig {
        public_key: expired_peer_pub,
        endpoint: Some("10.0.0.2:2000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let cfg1 = PeerConfig {
        public_key: valid_peer_pub,
        endpoint: Some("10.0.0.3:3000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[cfg0, cfg1],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    pm.rekey_interval_ms = 100_000;

    const TAG0: u64 = 0xAAAA_0000_0000_0001;
    const TAG1: u64 = 0xBBBB_0000_0000_0002;
    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(
            TAG0,
            "10.0.0.2:2000".parse().unwrap(),
        )),
        0,
    )));
    pm.by_tag.insert(TAG0, 0);
    pm.peers[1].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(
            TAG1,
            "10.0.0.3:3000".parse().unwrap(),
        )),
        0,
    )));
    pm.by_tag.insert(TAG1, 1);

    (pm, TAG1)
}

#[test]
fn tick_sweep_drops_established_peer_with_expired_cert() {
    // Two Established mesh peers: peer 0's directory cert is expired, peer 1's is valid.
    let (mut pm, tag1) = pm_mesh_two_established_one_expired([1u8; 32], [2u8; 32]);
    pm.tick(500_000); // a tick past the sweep cadence, now_secs shows peer 0 expired
    assert!(
        matches!(pm.peers[0].state, PeerSessionState::Idle),
        "expired-cert peer's session is dropped"
    );
    assert!(
        !pm.by_tag.values().any(|&i| i == 0),
        "its conn_tag is removed"
    );
    assert_eq!(
        established_tag(&pm, 1),
        Some(tag1),
        "the valid peer is untouched"
    );
}

#[test]
fn tick_sweep_is_noop_without_membership() {
    // Pure 2a/2b: no membership -> no sweep, Established peers untouched.
    let (mut pm, tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    pm.tick(500_000);
    assert_eq!(
        established_tag(&pm, 0),
        Some(tag),
        "membership-off: sweep is a no-op"
    );
}

// ── M2 Task 1: endpoint roaming on authenticated inbound ────────────────

#[test]
fn replayed_data_from_spoofed_src_does_not_roam_endpoint() {
    let (mut pm_i, mut pm_r, old_ep) = established_pair_for_roaming();
    let data = pm_i.on_tun(&dummy_tun_pkt(), 0).to_vec();
    let dg = data[0].bytes.clone();

    // First delivery from the legit endpoint authenticates and is
    // consumed (advances the replay window). `src == old_ep` matches
    // `route_data`'s address check directly, reaching
    // `dispatch_established`.
    let out1_is_none = matches!(pm_r.on_udp(old_ep, &dg, 1_000), DispatchOut::None);
    assert!(!out1_is_none, "the first delivery must authenticate");
    assert_eq!(pm_r.peers[0].endpoint, Some(old_ep));

    // REPLAY the exact same datagram from a spoofed source: `dg[1..9]`
    // is masked per-datagram (see the module doc), so it does not match
    // `by_tag`, and `spoof != old_ep` so it does not match by address
    // either — `route_data` returns `None` and this exercises the OTHER
    // authenticated-decrypt site, the roaming fallback loop in
    // `handle_data_or_control`. The replay window there must reject it —
    // this must fail if the replay were (incorrectly) accepted.
    let spoof: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let out2_is_none = matches!(pm_r.on_udp(spoof, &dg, 1_001), DispatchOut::None);
    assert!(
        out2_is_none,
        "a replayed datagram must be rejected, not accepted"
    );
    assert_eq!(
        pm_r.peers[0].endpoint,
        Some(old_ep),
        "a replayed packet must not move the endpoint"
    );
}

// #34 preservation: an unauthenticated Init from a spoofed source against
// an Established responder still must not move `endpoint` — M2 does not
// touch the Init path (it never calls `inbound_open`), so the existing
// guard covers this; see `stale_replayed_cold_start_init_does_not_hijack_endpoint`
// and `stale_replayed_init_is_rejected_and_endpoint_unchanged` above.

#[test]
fn reg_seq_monotonic_across_daemon_restarts() {
    let pm1 = crate::peer_manager::testutil::test_peer_manager();
    assert!(
        pm1.reg_seq > 0,
        "reg_seq must initialize to non-zero wall clock ms"
    );

    // Sleep 2ms so wall clock advances
    std::thread::sleep(std::time::Duration::from_millis(2));

    let pm2 = crate::peer_manager::testutil::test_peer_manager();
    assert!(
        pm2.reg_seq > pm1.reg_seq,
        "restart must yield strictly higher reg_seq"
    );
}

#[test]
fn dynamic_add_peer_updates_mappings_and_routes() {
    let mut pm = crate::peer_manager::testutil::test_peer_manager();
    assert_eq!(pm.peers.len(), 1);

    let new_pk = [42u8; 32];
    let new_ep: SocketAddr = "198.51.100.42:51820".parse().unwrap();
    let new_cfg = PeerConfig {
        public_key: new_pk,
        endpoint: Some(new_ep),
        alias: None,
        kem: None,
        pq_public_key: None,
    };

    // Add peer
    assert!(pm.add_peer(new_cfg.clone()).is_ok());
    assert_eq!(pm.peers.len(), 2);

    // Duplicate peer returns error
    assert!(pm.add_peer(new_cfg).is_err());

    // Verify routing to new peer initiates handshake
    let target_addr = node_addr(&new_pk);
    let mut pkt = [0u8; 48];
    pkt[0] = 0x60; // IPv6
    pkt[24..40].copy_from_slice(&target_addr.octets());
    let egress = pm.on_tun(&pkt, 1_000).to_vec();
    assert!(egress.iter().all(|d| d.dst == new_ep));
    assert_eq!(
        single_handshake(&egress)[0],
        u8::from(PacketType::HandshakeInit)
    );
}

#[test]
fn dynamic_remove_peer_cleans_mappings_and_tears_down() {
    let mut pm = crate::peer_manager::testutil::test_peer_manager();
    let p1_pk = [1u8; 32];
    let p2_pk = [2u8; 32];
    let p3_pk = [3u8; 32];

    assert!(pm
        .add_peer(PeerConfig {
            public_key: p2_pk,
            endpoint: Some("10.0.0.2:2000".parse().unwrap()),
            alias: None,
            kem: None,
            pq_public_key: None,
        })
        .is_ok());
    assert!(pm
        .add_peer(PeerConfig {
            public_key: p3_pk,
            endpoint: Some("10.0.0.3:3000".parse().unwrap()),
            alias: None,
            kem: None,
            pq_public_key: None,
        })
        .is_ok());
    assert_eq!(pm.peers.len(), 3);

    // Remove middle peer (p2)
    assert!(pm.remove_peer(&p2_pk).is_ok());
    assert_eq!(pm.peers.len(), 2);
    assert!(!pm.by_node.contains_key(&node_id(&p2_pk)));
    assert!(!pm.by_addr.contains_key(&node_addr(&p2_pk)));

    // p1 and p3 mappings remain correct
    assert_eq!(pm.by_node.get(&node_id(&p1_pk)).copied(), Some(0));
    assert_eq!(pm.by_node.get(&node_id(&p3_pk)).copied(), Some(1));
    assert_eq!(pm.peers[0].pubkey, p1_pk);
    assert_eq!(pm.peers[1].pubkey, p3_pk);

    // Removing non-existent peer returns Err
    assert!(pm.remove_peer(&p2_pk).is_err());
}

#[test]
fn peer_stats_reports_current_telemetry() {
    let pm = crate::peer_manager::testutil::test_peer_manager();
    let stats = pm.peer_stats();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].public_key, [1u8; 32]);
    assert_eq!(stats[0].state, "idle");
    assert_eq!(stats[0].endpoint, Some("10.0.0.1:1000".parse().unwrap()));
}

#[test]
fn is_peer_established_reports_correct_state() {
    let local = generate_keypair();
    let peer = peer_cfg(1, "10.0.0.1:1000");
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert!(!pm.is_peer_established(&[1u8; 32]));
    assert!(!pm.is_peer_established(&[2u8; 32]));

    let fake_dp = fake_established_dataplane(42, "10.0.0.1:1000".parse().unwrap());
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(fake_dp), 0)));
    assert!(pm.is_peer_established(&[1u8; 32]));
    assert!(!pm.is_peer_established(&[2u8; 32]));
}

#[test]
fn test_peer_manager_pq_hybrid_handshake_datagrams_fit_mtu_budget() {
    let (mut pm_a, pm_b, ..) = established_pm_pair(100);

    // Verify existing established pair operates across cold start and rekey
    let now = 10_000u64;
    let b_addr = peer_src(&pm_a, 0);

    // Attach membership so responder can include its own certificate
    let ca = test_ca();
    pm_a.membership = Some(membership_for(&ca, pm_a.local_pub));

    let cert = valid_cert_bytes(&pm_a, 0);
    let rekey_pkt = rekey_init_with_payload(&pm_a, 0, &cert);
    assert_eq!(rekey_pkt[0], PacketType::HandshakeInit as u8);
    assert_eq!(
        rekey_pkt.len(),
        1 + yip_crypto::FLIGHT_1_BASE_LEN
            + crate::handshake::frame_member_init_payload(pm_a.peers[0].kem, &cert, None).len()
            + yip_wire::cookie::MAC1_LEN
    );

    // Deliver the fragments as sent on UDP and check each masked size.
    let (mut pm_obf_a, ..) = established_pm_pair_with_obf(100, [0x42u8; 32]);
    let fragments = handshake_packets(&rekey_pkt, handshake_frag_len_for(None));
    assert_eq!(fragments.len(), 3);
    let mut resp = Vec::new();
    for frag in fragments {
        resp.extend(resp_bytes(&pm_a.on_udp(b_addr, &frag, now)));
        assert!(pm_obf_a.obf_envelope(frag, now).len() <= OBF_MTU_BUDGET);
    }
    assert_eq!(resp.len(), 1, "rekey init must produce one resp");
    let resp_pkt = &resp[0];
    assert_eq!(resp_pkt[0], PacketType::HandshakeResp as u8);
    let own_cert = pm_a.membership.as_ref().unwrap().own_cert_bytes();
    let payload = crate::handshake::frame_resp_payload(&own_cert, Some(b_addr));
    assert_eq!(
        resp_pkt.len(),
        1 + yip_crypto::FLIGHT_2_BASE_LEN + payload.len()
    );
    assert!(resp_pkt.len() <= OBF_MTU_BUDGET);
    assert!(pm_obf_a.obf_envelope(resp_pkt.clone(), now).len() <= OBF_MTU_BUDGET);

    // Peer B is established
    assert!(pm_b.is_peer_established(&pm_a.local_pub));
}

#[test]
fn copy_into_reusable_egress_preserves_capacity() {
    let mut target = Vec::new();
    let mut dg0 = EgressDatagram {
        fate: 0,
        dst: "127.0.0.1:1000".parse().unwrap(),
        bytes: Vec::with_capacity(2048),
        df_clear: false,
    };
    dg0.bytes.extend_from_slice(b"first datagram content");
    target.push(dg0);
    let target_cap = target[0].bytes.capacity();
    assert!(target_cap >= 2048);

    let src = vec![EgressDatagram {
        fate: 1,
        dst: "127.0.0.1:2000".parse().unwrap(),
        bytes: b"updated datagram content".to_vec(),
        df_clear: false,
    }];

    copy_into_reusable_egress(&mut target, &src);

    assert_eq!(target.len(), 1);
    assert_eq!(target[0].fate, 1);
    assert_eq!(target[0].dst, "127.0.0.1:2000".parse().unwrap());
    assert_eq!(&target[0].bytes, b"updated datagram content");
    assert_eq!(
        target[0].bytes.capacity(),
        target_cap,
        "existing datagram byte capacity must be preserved"
    );
}

#[test]
fn repeated_on_tun_under_obfuscation_retains_egress_and_scratch_capacity() {
    let (mut pm_a, _pm_b, _ep_a, _ep_b, _kp_a, _kp_b) =
        established_pm_pair_with_obf(100_000, [0x42u8; 32]);

    let tun_pkt = dummy_tun_pkt();
    // Warm up the circulating scratch buffers across a few cycles
    for i in 0..6 {
        let _ = pm_a.on_tun(&tun_pkt, 1000 + i);
    }

    // Capture the steady-state baseline capacities across the 3-buffer circulation cycle
    let mut baseline_egress_caps = Vec::new();
    let mut baseline_scratch_caps = Vec::new();
    for i in 0..3 {
        let egress = pm_a.on_tun(&tun_pkt, 2000 + i);
        assert!(!egress.is_empty(), "egress must not be empty");
        baseline_egress_caps.push(pm_a.egress[0].bytes.capacity());
        baseline_scratch_caps.push(pm_a.obf_scratch.capacity());
    }

    // Repeated invocations with identical packet size (steady-state forwarding)
    for i in 0..30 {
        let egress = pm_a.on_tun(&tun_pkt, 3000 + i);
        assert!(!egress.is_empty());
        assert_eq!(
            pm_a.egress[0].bytes.capacity(),
            baseline_egress_caps[(i as usize) % 3],
            "egress byte buffer capacity must remain stable without reallocating"
        );
        assert_eq!(
            pm_a.obf_scratch.capacity(),
            baseline_scratch_caps[(i as usize) % 3],
            "obf_scratch capacity must remain stable without reallocating"
        );
    }
}

// ── Traffic Defense (DAITA) Unit Tests ──────────────────────────────────────

#[test]
fn obf_egress_quantizes_to_discrete_buckets() {
    let peer = peer_cfg(1, "10.0.0.1:1000");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![256, 512, 1024, 1420],
        cover_interval_ms: Some(500),
        cover_burst_max: 2,
        jitter_max_ms: 2,
        daita_profile: yip_obf::DaitaProfile::Off,
    });

    let allowed_buckets = [256, 512, 1024, 1420];
    let payload_lens = [50, 100, 300, 600, 1100];
    let expected_buckets = [256, 256, 512, 1024, 1420];

    for (&len, &expected) in payload_lens.iter().zip(expected_buckets.iter()) {
        let pkt = vec![PacketType::Data as u8; len];
        let wire = pm.obf_envelope(pkt, 0);
        assert!(
            allowed_buckets.contains(&wire.len()),
            "payload len {} resulted in wire len {}, not in {:?}",
            len,
            wire.len(),
            allowed_buckets
        );
        assert_eq!(wire.len(), expected);
    }
}

#[test]
fn handshake_quantizes_to_bucket() {
    let peer = peer_cfg(1, "10.0.0.1:1000");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![256, 512, 1024, 1420],
        cover_interval_ms: Some(500),
        cover_burst_max: 2,
        jitter_max_ms: 2,
        daita_profile: yip_obf::DaitaProfile::Off,
    });

    // HandshakeInit (1025B) -> quantizes to 1420B
    let mut init = vec![0u8; 1025];
    init[0] = PacketType::HandshakeInit as u8;
    let wire_init = pm.obf_envelope(init, 0);
    assert_eq!(wire_init.len(), 1420);

    // HandshakeResp (945B) -> quantizes to 1024B
    let mut resp = vec![0u8; 945];
    resp[0] = PacketType::HandshakeResp as u8;
    let wire_resp = pm.obf_envelope(resp, 0);
    assert_eq!(wire_resp.len(), 1024);
}

#[test]
fn decoy_burst_emits_multiple_bucket_sized_packets() {
    const TAG: u64 = 0x1122_3344_5566_7788;
    let peer_ep: SocketAddr = "10.0.0.50:5050".parse().unwrap();
    let peer = peer_cfg(50, "10.0.0.50:5050");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Paranoid,
        buckets: vec![512, 1420],
        cover_interval_ms: Some(20),
        cover_burst_max: 3,
        jitter_max_ms: 4,
        daita_profile: yip_obf::DaitaProfile::Off,
    });
    let dp = fake_established_dataplane(TAG, peer_ep);
    let sess = [0xBBu8; 16];
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
    pm.peers[0].session_obf_key = Some(sess);
    pm.by_tag.insert(TAG, 0);

    // Peer is idle from t=0. Keep now_ms under FEEDBACK_INTERVAL_MS (30ms)
    // so tick_egress contains only the decoy burst.
    let out = pm.tick(20).expect("idle peer should emit cover burst");
    assert!(
        (1..=3).contains(&out.len()),
        "burst count {} not in 1..=3",
        out.len()
    );

    let allowed_buckets = [512, 1420];
    for dgram in out {
        assert_eq!(dgram.dst, peer_ep);
        assert!(
            allowed_buckets.contains(&dgram.bytes.len()),
            "packet len {} not in {:?}",
            dgram.bytes.len(),
            allowed_buckets
        );
        let (ptype, _) = yip_obf::deobfuscate(&sess, &dgram.bytes)
            .expect("decoy packet deobfuscates under session key");
        assert_eq!(ptype, yip_obf::JUNK_TYPE);
    }
}

/// Cover traffic and DAITA padding to a peer held DF-clear go with DF
/// clear, as its data does (#538): a DF bit of their own would tell padding
/// from data, and a hop narrower than the floor would drop them.
#[test]
fn padding_to_a_df_clear_peer_goes_df_clear() {
    use std::time::{Duration, Instant};
    const TAG: u64 = 0x5566_7788_99aa_bbcc;
    // An address of its own: DF-clear holds are process-wide.
    let peer_ep: SocketAddr = "10.0.0.77:7077".parse().unwrap();
    let peer = peer_cfg(77, "10.0.0.77:7077");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_cover_traffic_ms(Some(COVER_TEST_NOW_MS));
    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(TAG, peer_ep)),
        0,
    )));
    pm.peers[0].session_obf_key = Some([0xBBu8; 16]);
    pm.by_tag.insert(TAG, 0);
    pm.daita_ever = true;
    pm.peers[0].daita_engine = Some(yip_obf::DaitaEngine::new_test_padding_on_timer(
        Duration::from_millis(1),
        Duration::ZERO,
        Instant::now(),
    ));
    std::thread::sleep(Duration::from_millis(5));
    yip_io::local_mtu::hold_df_clear(peer_ep);
    let out = pm.tick(COVER_TEST_NOW_MS).map(<[_]>::to_vec);
    // DAITA padding on a send.
    let mut sent = Vec::new();
    pm.peers[0].daita_engine = Some(yip_obf::DaitaEngine::new_test_padding_on_tunnel_sent(
        Duration::ZERO,
        Instant::now(),
    ));
    pm.on_tun_into(&dummy_tun_pkt(), COVER_TEST_NOW_MS + 1, &mut sent);
    yip_io::local_mtu::release_df_clear(peer_ep);
    let out = out.expect("cover padding");
    assert!(!out.is_empty());
    assert!(out.iter().all(|d| d.df_clear), "tick's padding is DF-clear");
    assert!(out.iter().all(|d| d.fate == yip_io::poll::PADDING_FATE));
    assert!(!sent.is_empty());
    assert!(
        sent.iter().all(|d| d.df_clear),
        "data and its DAITA padding are DF-clear"
    );
    // Released: DF set again.
    pm.peers[0].last_cover_ms = 0;
    pm.peers[0].last_activity_ms = 0;
    pm.peers[0].next_cover_interval_ms = None;
    let out = pm
        .tick(COVER_TEST_NOW_MS + 2)
        .expect("cover again once idle");
    assert!(!out.is_empty());
    assert!(out.iter().all(|d| !d.df_clear));
    // And DAITA padding, from its timer (a send arms it) and on a send.
    pm.peers[0].daita_engine = Some(yip_obf::DaitaEngine::new_test_padding_on_timer(
        Duration::from_millis(1),
        Duration::ZERO,
        Instant::now(),
    ));
    let mut sent = Vec::new();
    pm.on_tun_into(&dummy_tun_pkt(), COVER_TEST_NOW_MS + 3, &mut sent);
    assert!(sent.iter().all(|d| !d.df_clear));
    std::thread::sleep(Duration::from_millis(5));
    let out = pm
        .tick(COVER_TEST_NOW_MS + 4)
        .expect("DAITA timer padding")
        .to_vec();
    assert!(!out.is_empty());
    assert!(out.iter().all(|d| !d.df_clear), "timer padding is DF-set");
    let mut sent = Vec::new();
    pm.peers[0].daita_engine = Some(yip_obf::DaitaEngine::new_test_padding_on_tunnel_sent(
        Duration::ZERO,
        Instant::now(),
    ));
    pm.on_tun_into(&dummy_tun_pkt(), COVER_TEST_NOW_MS + 5, &mut sent);
    assert!(sent.len() > 1, "data and its padding");
    assert!(
        sent.iter().all(|d| !d.df_clear),
        "padding on a send is DF-set"
    );
}

#[test]
fn stochastic_cover_cadence_jitters_interval() {
    const TAG: u64 = 0x2233_4455_6677_8899;
    let peer_ep: SocketAddr = "10.0.0.60:6060".parse().unwrap();
    let peer = peer_cfg(60, "10.0.0.60:6060");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0xAAu8; 32]));
    let base_iv = 1000u64;
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![256, 512, 1024, 1420],
        cover_interval_ms: Some(base_iv),
        cover_burst_max: 2,
        jitter_max_ms: 2,
        daita_profile: yip_obf::DaitaProfile::Off,
    });
    let dp = fake_established_dataplane(TAG, peer_ep);
    let sess = [0xCCu8; 16];
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
    pm.peers[0].session_obf_key = Some(sess);
    pm.by_tag.insert(TAG, 0);

    let spread = base_iv / 4; // 250 ms (±25%)
    let min_iv = base_iv - spread;
    let max_iv = base_iv + spread;

    let mut intervals = std::collections::HashSet::new();
    let mut cur_time = 0u64;

    for _ in 0..20 {
        cur_time += 2000;
        let _ = pm.tick(cur_time);
        let next_iv = pm.peers[0]
            .next_cover_interval_ms
            .expect("next_cover_interval_ms should be set");
        assert!(
            next_iv >= min_iv && next_iv <= max_iv,
            "next_iv {} outside ±25% range [{}, {}]",
            next_iv,
            min_iv,
            max_iv
        );
        intervals.insert(next_iv);
    }
    // Over 20 jitter draws with spread 250, we should see multiple distinct intervals
    assert!(
        intervals.len() > 1,
        "intervals should vary across ticks, got {:?}",
        intervals
    );
}

#[test]
fn obf_off_retains_legacy_padding_behavior() {
    let peer = peer_cfg(1, "10.0.0.1:1000");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0xAAu8; 32]));
    // preset Off
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Off,
        buckets: vec![],
        cover_interval_ms: None,
        cover_burst_max: 1,
        jitter_max_ms: 0,
        daita_profile: yip_obf::DaitaProfile::Off,
    });

    let payload = vec![PacketType::Data as u8; 50];
    let wire = pm.obf_envelope(payload, 0);
    // Legacy data padding max is 64, raw_wire = 11 + 49 = 60.
    // Wire length must be in 60..=(60 + 64).
    assert!(
        (60..=124).contains(&wire.len()),
        "wire len {} should be in legacy range 60..=124",
        wire.len()
    );
}

#[test]
fn micro_jitter_delays_packet_until_scheduled_time() {
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![256, 512, 1024, 1420],
        cover_interval_ms: Some(500),
        cover_burst_max: 2,
        jitter_max_ms: 4,
        daita_profile: yip_obf::DaitaProfile::Off,
    });

    let now_ms = 100u64;
    let mut queued = false;
    for _ in 0..50 {
        let _ = pm.on_tun(&dummy_tun_pkt(), now_ms);
        if !pm.scheduled_egress.is_empty() {
            queued = true;
            break;
        }
    }
    assert!(queued, "expected packet(s) to be queued when delta > 0");
    let queued_count = pm.scheduled_egress.len();
    assert!(queued_count >= 1);

    let earliest_deliver = pm
        .scheduled_egress
        .iter()
        .map(|s| s.deliver_after_ms)
        .min()
        .unwrap();
    assert!(earliest_deliver > now_ms);
    let expected_delta = earliest_deliver - now_ms;

    // Test next_scheduled_egress_delay_ms reports exact delay
    let delay = pm.next_scheduled_egress_delay_ms(now_ms);
    assert_eq!(delay, Some(expected_delta));

    // Test intermediate time reporting
    if expected_delta > 1 {
        let partial_delay = pm.next_scheduled_egress_delay_ms(now_ms + 1);
        assert_eq!(partial_delay, Some(expected_delta - 1));
    }

    // Advance time before earliest delivery - no packets should be drained
    let mut drained_early = Vec::new();
    pm.drain_scheduled_egress(earliest_deliver - 1, &mut drained_early);
    assert!(drained_early.is_empty());
    assert_eq!(pm.scheduled_egress.len(), queued_count);

    // Advance time past all scheduled packets
    let latest_deliver = pm
        .scheduled_egress
        .iter()
        .map(|s| s.deliver_after_ms)
        .max()
        .unwrap();
    assert_eq!(pm.next_scheduled_egress_delay_ms(latest_deliver), Some(0));
    let mut drained = Vec::new();
    pm.drain_scheduled_egress(latest_deliver, &mut drained);
    assert_eq!(drained.len(), queued_count);
    assert!(pm.scheduled_egress.is_empty());
    assert_eq!(pm.next_scheduled_egress_delay_ms(latest_deliver), None);
}

#[test]
fn reactor_timeout_clamping_matches_spec() {
    // Default 10ms with no scheduled packets -> 10ms
    assert_eq!(crate::tunnel::clamp_reactor_timeout_ms(10, None), 10);
    // Scheduled packet due in 2ms -> clamps to 2ms
    assert_eq!(crate::tunnel::clamp_reactor_timeout_ms(10, Some(2)), 2);
    // Scheduled packet already due (0ms) -> clamps to 0ms (wake immediately)
    assert_eq!(crate::tunnel::clamp_reactor_timeout_ms(10, Some(0)), 0);
    // Scheduled packet far in future (50ms) -> remains at default 10ms
    assert_eq!(crate::tunnel::clamp_reactor_timeout_ms(10, Some(50)), 10);
}

#[test]
fn micro_jitter_queue_overrun_flushes_oldest_without_loss() {
    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![256, 512, 1024, 1420],
        cover_interval_ms: Some(500),
        cover_burst_max: 2,
        jitter_max_ms: 10,
        daita_profile: yip_obf::DaitaProfile::Off,
    });

    let total_packets = super::MAX_JITTER_QUEUE + 50;
    let mut flushed_immediately = Vec::new();
    let now_ms = 1000u64;

    for i in 0..total_packets {
        let dg = EgressDatagram {
            fate: 0,
            dst: ep,
            bytes: vec![i as u8, (i >> 8) as u8],
            df_clear: false,
        };
        let deliver_after_ms = now_ms + 10;
        if pm.scheduled_egress.len() >= super::MAX_JITTER_QUEUE {
            if let Some(oldest) = pm.scheduled_egress.pop_front() {
                flushed_immediately.push(oldest.datagram);
            }
        }
        pm.scheduled_egress.push_back(super::ScheduledDatagram {
            deliver_after_ms,
            datagram: dg,
        });
        assert!(pm.scheduled_egress.len() <= super::MAX_JITTER_QUEUE);
    }

    assert_eq!(pm.scheduled_egress.len(), super::MAX_JITTER_QUEUE);
    assert_eq!(flushed_immediately.len(), 50);

    for (i, dg) in flushed_immediately.iter().enumerate() {
        assert_eq!(dg.bytes[0], i as u8);
        assert_eq!(dg.bytes[1], (i >> 8) as u8);
    }

    let mut remaining = Vec::new();
    pm.drain_scheduled_egress(now_ms + 10, &mut remaining);
    assert_eq!(remaining.len(), super::MAX_JITTER_QUEUE);
    assert!(pm.scheduled_egress.is_empty());

    for (i, dg) in remaining.iter().enumerate() {
        let expected_idx = 50 + i;
        assert_eq!(dg.bytes[0], expected_idx as u8);
        assert_eq!(dg.bytes[1], (expected_idx >> 8) as u8);
    }

    assert_eq!(flushed_immediately.len() + remaining.len(), total_packets);
}

#[test]
fn zero_jitter_bypasses_queue() {
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    pm.set_obf_psk(Some([0xAAu8; 32]));
    pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![256, 512, 1024, 1420],
        cover_interval_ms: Some(500),
        cover_burst_max: 2,
        jitter_max_ms: 0,
        daita_profile: yip_obf::DaitaProfile::Off,
    });

    for _ in 0..10 {
        let out = pm.on_tun(&dummy_tun_pkt(), 500);
        assert!(!out.is_empty(), "packet must be dispatched immediately");
        assert!(
            pm.scheduled_egress.is_empty(),
            "scheduled_egress must remain empty when jitter_max_ms == 0"
        );
        assert_eq!(pm.next_scheduled_egress_delay_ms(500), None);
    }
}

#[test]
fn split_tunnel_route_bypass_and_telemetry() {
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);

    // Build an IPv4 packet destined to 10.42.0.1 (bytes 16..20 = 10, 42, 0, 1)
    let mut pkt_bypass = vec![0x45, 0x00, 0x00, 0x28]; // IPv4, 40 bytes
    pkt_bypass.extend_from_slice(&[0u8; 12]); // id, flags, ttl, proto, checksum, src
    pkt_bypass.extend_from_slice(&[10, 42, 0, 1]); // dst = 10.42.0.1
    pkt_bypass.resize(40, 0xEE);

    // Build an IPv4 packet destined to 192.168.1.1
    let mut pkt_routed = vec![0x45, 0x00, 0x00, 0x28];
    pkt_routed.extend_from_slice(&[0u8; 12]);
    pkt_routed.extend_from_slice(&[192, 168, 1, 1]); // dst = 192.168.1.1
    pkt_routed.resize(40, 0xEE);

    // 1. With split-tunnel disabled: both packets route through overlay
    let out1 = pm.on_tun(&pkt_bypass, 100);
    assert!(
        !out1.is_empty(),
        "routed normally when split tunnel is disabled"
    );
    assert_eq!(pm.split_tunnel.telemetry.blocked_packets, 0);
    assert_eq!(pm.split_tunnel.telemetry.overlay_packets, 1);

    // 2. Enable split-tunnel in Exclude mode for 10.0.0.0/8
    pm.set_split_tunnel_config(
        Some(true),
        Some(crate::control::SplitMode::Exclude),
        Some(vec!["10.0.0.0/8".into()]),
        None,
        None,
    )
    .unwrap();

    // 10.42.0.1 should be bypassed (empty egress, bypassed telemetry increments)
    let out2 = pm.on_tun(&pkt_bypass, 110);
    assert!(
        out2.is_empty(),
        "bypassed packet must not be transmitted over overlay"
    );
    assert_eq!(pm.split_tunnel.telemetry.blocked_packets, 1);
    assert_eq!(pm.split_tunnel.telemetry.blocked_bytes, 40);

    // 192.168.1.1 is not in exclude CIDRs, so it should be routed into overlay
    let out3 = pm.on_tun(&pkt_routed, 120);
    assert!(
        !out3.is_empty(),
        "non-excluded packet must route over overlay"
    );
    assert_eq!(pm.split_tunnel.telemetry.overlay_packets, 2);
}

#[test]
fn test_peer_manager_metrics_increment_on_traffic() {
    let manager = make_test_peer_manager();
    let initial_tx = manager.metrics().snapshot(&[]).traffic.tx_bytes;
    // Dispatch dummy packet
    manager.record_test_tx_packet(128);
    let after_tx = manager.metrics().snapshot(&[]).traffic.tx_bytes;
    assert_eq!(after_tx, initial_tx + 128);
}

#[test]
fn test_peer_manager_metrics_injection_and_control_cmd() {
    use crate::control::{ControlCmd, ControlResponse};
    use crate::metrics::MetricsRegistry;
    use std::sync::Arc;

    let custom_registry = Arc::new(MetricsRegistry::new());
    custom_registry.record_tx(256, 2);
    custom_registry.record_rx(512, 4);
    custom_registry.record_fec_tx(10);
    custom_registry.record_fec_recovered(5);
    custom_registry.record_fec_burst_drop(1);
    custom_registry.record_daita_padding(64);
    custom_registry.record_daita_decoy(2, 200);
    custom_registry.record_handshake_success();
    custom_registry.record_handshake_failure();
    custom_registry.record_rekey();

    let mut manager = make_test_peer_manager().with_metrics(Arc::clone(&custom_registry));
    assert_eq!(manager.metrics().snapshot(&[]).traffic.tx_bytes, 256);
    assert_eq!(manager.metrics().snapshot(&[]).traffic.rx_bytes, 512);

    let replaced_registry = Arc::new(MetricsRegistry::new());
    replaced_registry.record_tx(1024, 8);
    manager.set_metrics(replaced_registry);
    assert_eq!(manager.metrics().snapshot(&[]).traffic.tx_bytes, 1024);

    // Test handle_control_cmd arm for ControlCmd::GetMetrics
    let resp = manager.handle_control_cmd(ControlCmd::GetMetrics { peer: None });
    match resp {
        ControlResponse::Metrics {
            ok,
            metrics,
            prometheus,
        } => {
            assert!(ok);
            assert_eq!(metrics.traffic.tx_bytes, 1024);
            assert_eq!(metrics.traffic.tx_packets, 8);
            assert!(prometheus.contains("yip_traffic_tx_bytes_total 1024"));
        }
        other => panic!("expected ControlResponse::Metrics, got: {other:?}"),
    }
}

#[test]
fn test_peer_manager_metrics_drops_and_split_tunnel() {
    use std::net::SocketAddr;

    let mut manager = make_test_peer_manager();
    let initial_drops = manager.metrics().snapshot(&[]).traffic.dropped_packets;

    // Ingress empty UDP datagram should record drop
    let fake_addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
    let _ = manager.on_udp(fake_addr, &[], 0);
    let drops_after_empty = manager.metrics().snapshot(&[]).traffic.dropped_packets;
    assert_eq!(drops_after_empty, initial_drops + 1);

    // Unroutable TUN packet (no peer matches and membership is None)
    // Create an IPv6 packet pointing to an unconfigured address
    let mut bad_ip_pkt = vec![0x60, 0, 0, 0, 0, 0, 0, 64];
    bad_ip_pkt.extend_from_slice(&[0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // src
    bad_ip_pkt.extend_from_slice(&[0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]); // dst
    bad_ip_pkt.extend_from_slice(&[0u8; 32]);

    // Give manager 2 peers so sole-peer fallback does not engage
    let p2 = peer_cfg(2, "10.0.0.2:2000");
    manager.add_peer(p2).unwrap();

    let _ = manager.on_tun(&bad_ip_pkt, 0);
    let drops_after_unroutable = manager.metrics().snapshot(&[]).traffic.dropped_packets;
    assert_eq!(drops_after_unroutable, drops_after_empty + 1);
}

#[test]
fn test_peer_manager_metrics_relayed_traffic() {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let cfg_b = PeerConfig {
        public_key: kp_b.public,
        endpoint: Some(ep_b),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let cfg_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: Some(ep_a),
        alias: None,
        kem: None,
        pq_public_key: None,
    };

    let (mut pm_a, _sent_a) = pm_with_mock_rdv(&kp_a, &[cfg_b]);
    let (mut pm_b, _sent_b) = pm_with_mock_rdv(&kp_b, &[cfg_a]);

    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp_b.public, (kp_b.private, [0xBB; 32]));
    peer_test_key_registry()
        .lock()
        .unwrap()
        .insert(kp_a.public, (kp_a.private, [0xAA; 32]));

    // Perform handshake to establish session between pm_a and pm_b
    let init = single_handshake(pm_a.on_tun(&dummy_tun_pkt(), 0));
    let resp = resp_bytes(&pm_b.on_udp(ep_a, &init, 0));
    assert_eq!(resp.len(), 1, "cold-start init must produce one resp");
    pm_a.on_udp(ep_b, &resp[0], 0);
    assert!(established_tag(&pm_a, 0).is_some());
    assert_eq!(established_tag(&pm_a, 0), established_tag(&pm_b, 0));

    let snap_before = pm_b.metrics().snapshot(&[]);
    let rx_pkts_before = snap_before.traffic.rx_packets;
    let rx_bytes_before = snap_before.traffic.rx_bytes;
    let drops_before = snap_before.traffic.dropped_packets;

    // Initiator pm_a transmits a TUN data packet
    let tun_pkt = dummy_tun_pkt();
    let data = pm_a.on_tun(&tun_pkt, 100).to_vec();
    assert_eq!(data[0].bytes[0], PacketType::Data as u8);

    // Deliver data packet via rendezvous relay server to pm_b
    let relayed = wrap_relay_deliver(&pm_b, &data[0].bytes);
    let out = pm_b.on_udp(mock_server(), &relayed, 150);

    // Verify TUN delivery and metrics incrementation
    assert!(matches!(out, DispatchOut::Tun(_)));
    let snap_after = pm_b.metrics().snapshot(&[]);
    assert_eq!(snap_after.traffic.rx_packets, rx_pkts_before + 1);
    assert_eq!(
        snap_after.traffic.rx_bytes,
        rx_bytes_before + tun_pkt.len() as u64
    );
    assert_eq!(pm_b.peers[0].rx_packets, 1);
    assert_eq!(pm_b.peers[0].rx_bytes, tun_pkt.len() as u64);

    // Verify unauthenticated / corrupted relayed packet increments drop metrics
    let bad_data = vec![PacketType::Data as u8, 0xDE, 0xAD, 0xBE, 0xEF];
    let bad_relayed = wrap_relay_deliver(&pm_b, &bad_data);
    let bad_out = pm_b.on_udp(mock_server(), &bad_relayed, 200);
    assert!(matches!(bad_out, DispatchOut::None));

    let snap_dropped = pm_b.metrics().snapshot(&[]);
    assert_eq!(snap_dropped.traffic.dropped_packets, drops_before + 1);
}

#[test]
fn test_trigger_rekey_and_crypto_status() {
    let local_pub = [1u8; 32];
    let peer_pub = [2u8; 32];
    let peer_hex: String = peer_pub.iter().map(|b| format!("{b:02x}")).collect();
    let (mut pm, _fake_tag, ep) = pm_with_established_peer(local_pub, peer_pub, 120_000);

    // 1. Query crypto_status before rekey
    let status_list = pm
        .crypto_status(None, 5000)
        .expect("crypto_status all peers");
    assert_eq!(status_list.len(), 1);
    let s = &status_list[0];
    assert_eq!(s.peer, peer_hex);
    assert_eq!(s.endpoint.as_deref(), Some("10.0.0.1:1000"));
    assert_eq!(s.session_state, "Established");
    assert_eq!(s.current_epoch, Some(1));
    assert_eq!(s.current_epoch_age_secs, Some(5)); // (5000 - 0) / 1000
    assert!(!s.rekey_in_flight);
    assert_eq!(s.next_epoch, None);
    assert_eq!(s.previous_epoch, None);
    assert_eq!(s.send_counter, Some(0));
    assert_eq!(s.replay_floor, Some(0));
    assert_eq!(s.replay_latest, Some(0));

    // Query single peer by hex prefix
    let s_single = pm
        .crypto_status(Some(&peer_hex[..8]), 5000)
        .expect("crypto_status single peer");
    assert_eq!(s_single.len(), 1);
    assert_eq!(s_single[0].peer, peer_hex);

    // Query non-existent peer
    let err_query = pm.crypto_status(Some("deadbeef"), 5000).unwrap_err();
    assert!(err_query.contains("not found in mesh routing table"));

    // 2. Trigger rekey
    let rekey_res = pm.trigger_rekey(&peer_hex, 5000).expect("trigger_rekey ok");
    assert!(rekey_res.contains("epoch 1"));
    assert!(pm.tick_egress.iter().all(|d| d.dst == ep));
    assert_eq!(
        single_handshake(&pm.tick_egress).first(),
        Some(&(PacketType::HandshakeInit as u8))
    );

    // 3. Inspect crypto_status while rekey in flight
    let status_after = pm
        .crypto_status(Some(&peer_hex), 6000)
        .expect("crypto_status after rekey");
    assert_eq!(status_after.len(), 1);
    assert!(status_after[0].rekey_in_flight);
    assert_eq!(status_after[0].current_epoch, Some(1));
    assert_eq!(status_after[0].next_epoch, None);

    // 4. Trigger rekey again while in flight -> Err
    let err_inflight = pm.trigger_rekey(&peer_hex, 6000).unwrap_err();
    assert!(err_inflight.contains("already in progress"));

    // 5. Test trigger_rekey on non-existent peer
    let err_nf = pm.trigger_rekey("unknown_peer", 6000).unwrap_err();
    assert!(err_nf.contains("not found in mesh routing table"));

    // 6. Test trigger_rekey on peer in Idle state
    let idle_cfg = peer_cfg(3, "10.0.0.3:3000");
    let idle_hex: String = idle_cfg
        .public_key
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    pm.add_peer_with_transport(idle_cfg, None).unwrap();
    let err_idle = pm.trigger_rekey(&idle_hex, 6000).unwrap_err();
    assert!(err_idle.contains("not established (state: Idle)"));
}

/// #521: `yipctl crypto` and `yipctl rekey` run on the data plane's clock
/// (milliseconds since the loop started), not on wall-clock Unix time. On Unix
/// time AGE read as ~55 years, and a manual rekey whose Init was lost was never
/// resent nor abandoned, which also stopped scheduled rekeys for that peer.
#[test]
fn control_crypto_status_and_rekey_use_the_data_plane_clock() {
    use crate::control::{ControlCmd, ControlResponse};
    let peer_pub = [2u8; 32];
    let peer_hex: String = peer_pub.iter().map(|b| format!("{b:02x}")).collect();
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], peer_pub, 120_000);
    let _ = pm.tick(5_000);

    match pm.handle_control_cmd(ControlCmd::GetCryptoStatus { peer: None }) {
        ControlResponse::CryptoStatus { sessions, .. } => {
            assert_eq!(sessions[0].current_epoch_age_secs, Some(5));
        }
        other => panic!("expected CryptoStatus, got {other:?}"),
    }

    match pm.handle_control_cmd(ControlCmd::TriggerRekey {
        peer: peer_hex.clone(),
    }) {
        ControlResponse::Ack { ok: true, .. } => {}
        other => panic!("expected Ack, got {other:?}"),
    }
    let rekey_times = |pm: &PeerManager| match &pm.peers[0].state {
        PeerSessionState::Established(epochs) => epochs
            .rekey
            .as_ref()
            .map(|r| (r.started_ms, r.last_sent_ms)),
        _ => None,
    };
    assert_eq!(rekey_times(&pm), Some((5_000, 5_000)));

    // The Init is lost: one retry interval later it goes out again ...
    let _ = pm.tick(5_000 + HANDSHAKE_RETRY_MS);
    assert_eq!(
        rekey_times(&pm),
        Some((5_000, 5_000 + HANDSHAKE_RETRY_MS)),
        "a lost rekey Init must be resent"
    );
    // ... and the round is abandoned after HANDSHAKE_TOTAL_MS, so the
    // scheduled rekey can run again.
    let _ = pm.tick(5_000 + HANDSHAKE_TOTAL_MS);
    assert_eq!(rekey_times(&pm), None, "a stalled rekey must be abandoned");
}

#[test]
fn test_peer_manager_xdp_status_and_mode() {
    let mut pm = testutil::test_peer_manager();

    // Query status directly on PeerManager
    let resp = pm.xdp_status();
    match resp {
        crate::control::ControlResponse::XdpStatus {
            ok,
            mode,
            bound_mode,
            attached_mode,
            ..
        } => {
            assert!(ok);
            assert_eq!(mode, "auto");
            assert_eq!(bound_mode, "fallback-recvmmsg");
            assert_eq!(attached_mode, "none");
        }
        other => panic!("expected XdpStatus, got: {other:?}"),
    }

    // Without a runtime switch (no sharded driver=xdp), a change is refused
    // and nothing in the status moves (#560, #564).
    let before = pm.xdp_state.clone();
    let err = pm.set_xdp_mode("native").unwrap_err();
    assert!(err.contains("driver=xdp is not in use"), "{err}");
    assert_eq!(pm.xdp_state, before);

    // Set invalid mode fails
    let err = pm.set_xdp_mode("bad_mode").unwrap_err();
    assert!(err.contains("invalid xdp mode"));
}

#[test]
fn test_peer_manager_dispatch_trait_methods() {
    use yip_io::poll::Dispatch;
    let mut pm = test_peer_manager();
    let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));

    let mut out = Vec::new();

    // 1. on_tun via Dispatch trait
    let pkt = dummy_tun_pkt();
    <PeerManager as Dispatch>::on_tun(&mut pm, &pkt, 100, &mut out);
    assert!(
        !out.is_empty(),
        "on_tun must produce at least one egress datagram"
    );
    assert!(!out[0].bytes.is_empty());

    // 1b. Call on_tun with pre-existing elements in out to test metric calculation (added = out.len() - start_len)
    let init_symbols = pm.metrics().snapshot(&[]).fec.symbols_tx;
    let start_len = out.len();
    assert!(start_len > 0);
    <PeerManager as Dispatch>::on_tun(&mut pm, &pkt, 100, &mut out);
    let added = out.len() - start_len;
    let new_symbols = pm.metrics().snapshot(&[]).fec.symbols_tx;
    assert_eq!(
        new_symbols - init_symbols,
        added as u64,
        "fec.symbols_tx must record out.len() - start_len"
    );

    // 2. queue scheduled egress to test next_timeout_ms and tick
    let deliver_after = 142u64;
    let ep = "10.0.0.1:1000".parse().unwrap();
    let scheduled_dg = EgressDatagram {
        fate: 0,
        dst: ep,
        bytes: vec![0x99; 32],
        df_clear: false,
    };
    pm.queue_scheduled_egress(scheduled_dg, deliver_after, &mut out);

    // 3. next_timeout_ms via Dispatch trait
    let timeout = <PeerManager as Dispatch>::next_timeout_ms(&pm, 100);
    assert_eq!(
        timeout,
        Some(42),
        "next_timeout_ms must report remaining delay until scheduled egress"
    );

    // 4. tick via Dispatch trait
    out.clear();
    <PeerManager as Dispatch>::tick(&mut pm, 142, &mut out);
    assert!(
        !out.is_empty(),
        "tick must drain scheduled egress at due timestamp"
    );

    // 5. recycle via Dispatch trait
    <PeerManager as Dispatch>::recycle(&mut pm, &mut out);
    assert!(out.is_empty(), "recycle must drain the batch");
}

#[test]
fn test_queue_scheduled_overrun_pop() {
    let mut queue = std::collections::VecDeque::new();
    let mut out = Vec::new();
    let ep: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let dg = EgressDatagram {
        fate: 0,
        dst: ep,
        bytes: vec![1, 2, 3],
        df_clear: false,
    };

    // Fill queue to MAX_JITTER_QUEUE (1024 elements)
    for i in 0..super::MAX_JITTER_QUEUE {
        queue.push_back(super::ScheduledDatagram {
            deliver_after_ms: i as u64,
            datagram: EgressDatagram {
                fate: 0,
                dst: ep,
                bytes: vec![(i & 0xFF) as u8],
                df_clear: false,
            },
        });
    }
    assert_eq!(queue.len(), super::MAX_JITTER_QUEUE);

    // When queue is full (len == MAX_JITTER_QUEUE):
    // >= condition: 1024 >= 1024 is true -> pops oldest (bytes [0]) into out.
    // Mutated < condition: 1024 < 1024 is false -> does NOT pop.
    super::PeerManager::queue_scheduled(&mut queue, dg, 999_999, &mut out);
    assert_eq!(out.len(), 1, "must pop oldest datagram on overrun");
    assert_eq!(out[0].bytes, vec![0]);
    assert_eq!(queue.len(), super::MAX_JITTER_QUEUE);

    // Under capacity (< MAX_JITTER_QUEUE):
    let mut small_queue = std::collections::VecDeque::new();
    let mut small_out = Vec::new();
    for i in 0..5 {
        small_queue.push_back(super::ScheduledDatagram {
            deliver_after_ms: i as u64,
            datagram: EgressDatagram {
                fate: 0,
                dst: ep,
                bytes: vec![i as u8],
                df_clear: false,
            },
        });
    }
    let dg2 = EgressDatagram {
        fate: 0,
        dst: ep,
        bytes: vec![99],
        df_clear: false,
    };
    // >= condition: 5 >= 1024 is false -> small_out remains empty.
    // Mutated < condition: 5 < 1024 is true -> would pop!
    super::PeerManager::queue_scheduled(&mut small_queue, dg2, 10, &mut small_out);
    assert!(small_out.is_empty(), "must not pop when under capacity");
    assert_eq!(small_queue.len(), 6);
}

#[test]
fn test_peer_manager_daita_profile_and_engine_mut() {
    let mut pm = test_peer_manager();
    let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));

    // Test set_traffic_defense with Front profile. Engines run only with
    // obf_psk (#559).
    pm.set_obf_psk(Some([0xAAu8; 32]));
    let cfg = TrafficDefenseConfig::default().with_daita_profile(yip_obf::DaitaProfile::Front);
    pm.set_traffic_defense(cfg);
    assert!(pm.peer_daita_engine(0).is_some());
    assert!(pm.peer_daita_engine_mut(0).is_some());
    assert_eq!(
        pm.peer_daita_engine(0).unwrap().profile(),
        &yip_obf::DaitaProfile::Front
    );

    // Mutably access daita engine
    if let Some(engine) = pm.peer_daita_engine_mut(0) {
        let acts = engine.on_normal_sent(std::time::Instant::now());
        assert!(!acts.is_empty(), "Front daita engine must emit actions");
    }

    // Test set_peer_daita_profile with Regulator
    pm.set_peer_daita_profile(0, yip_obf::DaitaProfile::Regulator);
    assert_eq!(
        pm.peer_daita_engine(0).unwrap().profile(),
        &yip_obf::DaitaProfile::Regulator
    );

    // Test set_peer_daita_profile with Off resets engine
    pm.set_peer_daita_profile(0, yip_obf::DaitaProfile::Off);
    assert!(pm.peer_daita_engine(0).is_none());
    assert!(pm.peer_daita_engine_mut(0).is_none());
}

/// #559: without obf_psk a DAITA engine's padding would leave as a plain
/// `JUNK_TYPE` byte and random bytes, which nothing obfuscates. So no engine
/// runs then, whatever the profile, and the tick sends no such decoy.
#[test]
fn no_daita_engine_runs_without_obf_psk() {
    let mut pm = test_peer_manager();
    let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
    assert!(pm.obf_key.is_none());
    for profile in [
        yip_obf::DaitaProfile::Balanced,
        yip_obf::DaitaProfile::Paranoid,
        yip_obf::DaitaProfile::Front,
    ] {
        pm.set_traffic_defense(TrafficDefenseConfig::default().with_daita_profile(profile));
        assert!(pm.peer_daita_engine(0).is_none());
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    let junk = pm.tick(10_000).is_some_and(|dgs| {
        dgs.iter()
            .any(|d| d.bytes.first() == Some(&yip_obf::JUNK_TYPE))
    });
    assert!(!junk, "no plaintext decoy without obf_psk");
}

#[test]
fn test_peer_manager_handle_daita_egress_actions() {
    use std::time::{Duration, Instant};
    use yip_obf::DaitaEngine;

    let pkt = dummy_tun_pkt();

    // Determine baseline datagram count produced by on_tun_into without DAITA
    let base_len = {
        let mut pm = test_peer_manager();
        let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        let mut out = Vec::new();
        pm.on_tun_into(&pkt, 100, &mut out);
        out.len()
    };
    assert!(base_len > 0);

    // 1. SendPadding action pushes decoy datagram into out
    {
        let mut pm = test_peer_manager();
        let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].daita_engine = Some(DaitaEngine::new_test_padding_on_tunnel_sent(
            Duration::ZERO,
            Instant::now(),
        ));

        let mut out = Vec::new();
        pm.on_tun_into(&pkt, 100, &mut out);
        assert_eq!(
            out.len(),
            base_len + 1,
            "handle_daita_egress_actions must append padding datagram alongside data packet"
        );
        assert_eq!(out[base_len].bytes[0], yip_obf::JUNK_TYPE);
    }

    // 2. BlockOutgoing action with positive duration drains out and schedules egress
    {
        let mut pm = test_peer_manager();
        let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].daita_engine = Some(DaitaEngine::new_test_blocking_engine(
            Duration::from_millis(50),
            Instant::now(),
        ));

        let mut out = Vec::new();
        pm.on_tun_into(&pkt, 100, &mut out);
        assert!(
            out.is_empty(),
            "BlockOutgoing with duration > 0 must drain outgoing datagrams for scheduled release"
        );
        assert_eq!(
            pm.next_timeout_ms(100),
            Some(50),
            "next_timeout_ms must reflect scheduled release delay"
        );
    }

    // 3. BlockOutgoing action with zero duration does not drain out
    {
        let mut pm = test_peer_manager();
        let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.peers[0].daita_engine = Some(DaitaEngine::new_test_blocking_engine(
            Duration::ZERO,
            Instant::now(),
        ));

        let mut out = Vec::new();
        pm.on_tun_into(&pkt, 100, &mut out);
        assert_eq!(
            out.len(),
            base_len,
            "BlockOutgoing with duration == 0 must not drain outgoing datagrams"
        );
    }
}

#[test]
fn test_peer_manager_tick_daita_timer_actions() {
    use std::time::{Duration, Instant};
    use yip_obf::DaitaEngine;

    let pkt = dummy_tun_pkt();

    // 1. Established peer with expired DAITA timer emits padding via tick
    {
        let mut pm = test_peer_manager();
        let dp = fake_established_dataplane(1234, "10.0.0.1:1000".parse().unwrap());
        pm.peers[0].state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        pm.daita_ever = true; // as the production setters do
        pm.peers[0].daita_engine = Some(DaitaEngine::new_test_padding_on_timer(
            Duration::from_millis(1),
            Duration::ZERO,
            Instant::now(),
        ));

        let mut out = Vec::new();
        pm.on_tun_into(&pkt, 100, &mut out);

        std::thread::sleep(Duration::from_millis(5));

        let tick_out = pm.tick(105);
        assert!(
            tick_out
                .as_ref()
                .is_some_and(|dgs| dgs.iter().any(|d| d.bytes[0] == yip_obf::JUNK_TYPE)),
            "tick on Established peer with expired DAITA timer must emit padding datagram"
        );
    }

    // 2. Idle (non-Established) peer must NOT emit DAITA padding on tick
    {
        let mut pm = test_peer_manager();
        pm.peers[0].state = PeerSessionState::Idle;
        pm.peers[0].daita_engine = Some(DaitaEngine::new_test_padding_on_timer(
            Duration::from_millis(1),
            Duration::ZERO,
            Instant::now(),
        ));

        std::thread::sleep(Duration::from_millis(5));

        let tick_out = pm.tick(105);
        assert!(
            tick_out.is_none() || tick_out.as_ref().unwrap().is_empty(),
            "tick on non-Established peer must not emit DAITA padding"
        );
    }
}

#[test]
fn test_peer_alias_lookup_and_pubkey() {
    let mut pm = test_peer_manager();
    assert_eq!(pm.find_peer_by_alias(""), None);
    assert_eq!(pm.find_peer_by_alias("   "), None);
    assert_eq!(pm.find_peer_by_alias("nonexistent"), None);

    // Add a peer with alias
    let cfg = PeerConfig::new([7u8; 32], None).with_alias("Gateway-Alpha");
    pm.add_peer(cfg).expect("add_peer");

    assert_eq!(pm.find_peer_by_alias("Gateway-Alpha"), Some(1));
    assert_eq!(pm.find_peer_by_alias("gateway-alpha"), Some(1));
    assert_eq!(pm.find_peer_by_alias("  GATEWAY-ALPHA  "), Some(1));
    assert_eq!(pm.peer_pubkey(1), Some([7u8; 32]));
    assert_eq!(pm.peer_pubkey(999), None);

    // Resolving by ID using alias
    assert_eq!(pm.find_peer_index_by_id("gateway-alpha"), Some(1));
}

#[test]
fn test_peer_alias_untrimmed_whitespace_normalization() {
    let mut pm = test_peer_manager();
    let cfg1 = PeerConfig::new([89u8; 32], None).with_alias("   edge-node-1   ");
    pm.add_peer(cfg1).expect("add peer 1");

    assert_eq!(pm.find_peer_by_alias("edge-node-1"), Some(1));
    assert_eq!(pm.find_peer_by_alias("  EDGE-NODE-1  "), Some(1));

    // Second peer trying to use same alias with different spacing/case must be rejected
    let cfg2 = PeerConfig::new([90u8; 32], None).with_alias("EDGE-NODE-1");
    let err = pm.add_peer(cfg2).expect_err("must reject duplicate alias");
    assert_eq!(err, "duplicate peer alias");
}

#[test]
fn test_install_established_session_at_rotates_existing_epoch() {
    let mut pm = test_peer_manager();
    let peer_pk = [77u8; 32];
    let ep: SocketAddr = "127.0.0.1:41000".parse().unwrap();

    let make_established = |seed: u8| {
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
        let mut cb = ini.channel_binding();
        cb[0] ^= seed;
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
    };

    let est0 = make_established(1);
    let tag0 = conn_tag_from_keys(&est0.auth_key, &est0.hp_key);
    pm.install_established_session_at(&peer_pk, est0, Some(ep), 1_000);

    let idx = pm.peers.iter().position(|p| p.pubkey == peer_pk).unwrap();
    let initial_epoch = match &pm.peers[idx].state {
        PeerSessionState::Established(epochs) => {
            assert_eq!(epochs.epoch(), 1);
            epochs.epoch()
        }
        other => panic!(
            "expected Established, got {:?}",
            std::mem::discriminant(other)
        ),
    };

    // Re-installing an established session for the same peer must rotate via promote_from_rekey
    // rather than resetting EpochSet back to epoch 1.
    let est1 = make_established(2);
    let tag1 = conn_tag_from_keys(&est1.auth_key, &est1.hp_key);
    assert_ne!(tag0, tag1);
    pm.install_established_session_at(&peer_pk, est1, Some(ep), 2_000);

    match &pm.peers[idx].state {
        PeerSessionState::Established(epochs) => {
            assert_eq!(
                epochs.epoch(),
                initial_epoch + 1,
                "epoch must increment on rekey rotation"
            );
            assert_eq!(epochs.current().conn_tag(), tag1);
            assert_eq!(
                epochs.previous.as_ref().map(|dp| dp.conn_tag()),
                Some(tag0),
                "previous epoch must remain in grace window"
            );
        }
        other => panic!(
            "expected Established, got {:?}",
            std::mem::discriminant(other)
        ),
    }
    assert_eq!(pm.by_tag.get(&tag0), Some(&idx));
    assert_eq!(pm.by_tag.get(&tag1), Some(&idx));
}

/// Two nodes of `shards` shards each, with an established session on all of them.
struct ShardedPair {
    a: Vec<PeerManager>,
    b: Vec<PeerManager>,
    ep_a: SocketAddr,
    ep_b: SocketAddr,
}

impl ShardedPair {
    fn new(shards: usize) -> Self {
        let (kp_a, kp_b) = (generate_keypair(), generate_keypair());
        let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let build = |kp: &yip_crypto::Keypair, remote: &yip_crypto::Keypair, ep| {
            (0..shards)
                .map(|shard| {
                    let (ek, _) = yip_crypto::derive_pq_keypair(
                        &remote.private,
                        yip_crypto::PqKemAlgorithm::MlKem768,
                    );
                    let peer = PeerConfig {
                        public_key: remote.public,
                        endpoint: Some(ep),
                        alias: None,
                        kem: None,
                        pq_public_key: Some(ek.as_bytes().to_vec()),
                    };
                    let mut pm = PeerManager::new(
                        kp.private,
                        kp.public,
                        &[peer],
                        TunnelMode::L3Tun,
                        None,
                        None,
                        false,
                    );
                    pm.rekey_interval_ms = u64::MAX;
                    pm.set_num_shards(shards);
                    pm.set_shard_id(shard);
                    pm
                })
                .collect::<Vec<_>>()
        };
        let mut pair = Self {
            a: build(&kp_a, &kp_b, ep_b),
            b: build(&kp_b, &kp_a, ep_a),
            ep_a,
            ep_b,
        };
        let init = single_handshake(pair.a[0].on_tun(&dummy_tun_pkt(), 0));
        let resp = resp_bytes(&pair.b[0].on_udp(ep_a, &init, 0));
        pair.a[0].on_udp(ep_b, &resp[0], 0);
        pair.sync(0);
        pair
    }

    /// Deliver what each shard has for the others.
    fn sync(&mut self, now_ms: u64) {
        for node in [&mut self.a, &mut self.b] {
            for from in 0..node.len() {
                let mut msgs: Vec<ShardMsg> = node[from]
                    .drain_new_epochs()
                    .into_iter()
                    .map(ShardMsg::SessionEpoch)
                    .collect();
                msgs.extend(node[from].drain_shard_msgs());
                for (to, pm) in node.iter_mut().enumerate() {
                    if to == from {
                        continue;
                    }
                    for msg in &msgs {
                        match msg {
                            ShardMsg::SessionEpoch(e) => pm.install_shard_epoch(e, now_ms),
                            ShardMsg::EpochConfirmed {
                                peer_pk,
                                conn_tag,
                                direct,
                            } => {
                                pm.confirm_shard_epoch(peer_pk, *conn_tag, *direct, now_ms);
                            }
                            ShardMsg::SharedControl(c) => {
                                let queued = pm.shard_msgs.len();
                                let _ = pm.on_shared_control(c, now_ms);
                                // A shard acts on the shared payload exactly once.
                                // Rebroadcasts would multiply at every sync.
                                assert!(
                                    !pm.shard_msgs
                                        .iter()
                                        .skip(queued)
                                        .any(|msg| matches!(msg, ShardMsg::SharedControl(_))),
                                    "a receiving shard must not broadcast shared control again"
                                );
                            }
                            ShardMsg::PathHint(h) => {
                                pm.on_shared_path_hint(h, now_ms);
                            }
                            ShardMsg::PeerRoamed { peer_pk, addr } => {
                                pm.follow_roam(peer_pk, *addr)
                            }
                            ShardMsg::DataFrom { peer_pk, addr } => {
                                pm.data_from(peer_pk, *addr, now_ms);
                            }
                            ShardMsg::ForceRekey { peer_pk, conn_tag } => {
                                pm.force_shard_rekey(peer_pk, *conn_tag, now_ms);
                            }
                            ShardMsg::SessionDropped(pk) => pm.drop_shard_session(pk, now_ms),
                            other if crate::sharding::apply_shard_config(pm, other) => {}
                            other => panic!("unexpected {other:?}"),
                        }
                    }
                }
            }
        }
    }

    fn tag(pm: &PeerManager) -> u64 {
        established_tag(pm, 0).expect("established")
    }
}

/// A TCP SYN from 10.0.0.2 to 10.0.0.1: a handshake segment, which gets
/// extra repair symbols unless FEC is off.
fn tcp_syn_v4() -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[10, 0, 0, 2]);
    p[16..20].copy_from_slice(&[10, 0, 0, 1]);
    p[32] = 0x50;
    p[33] = 0x02;
    p
}

/// Datagrams a TCP SYN takes on `pm`'s session with peer 0: 1 with FEC off.
fn syn_datagrams(pm: &mut PeerManager) -> usize {
    let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .current_mut()
        .on_tun_packet(&tcp_syn_v4(), 5_000)
        .len()
}

fn fec_off_config() -> crate::control::FecConfig {
    crate::control::FecPreset::Off.default_config()
}

/// #560: a session set up through a relay took the node's FEC setting
/// from nowhere (from #547's review), and on any path the packets queued
/// during the handshake went out before the setting applied, so under
/// `fec_preset=off` a queued TCP SYN still got repair symbols (from the
/// review of #579). Both handshake directions, direct and relayed: the
/// queued SYN, then one sent on the running session.
#[test]
fn fec_off_reaches_queued_packets_and_relayed_sessions() {
    // Datagrams the completing handshake sends for the queued SYN, and
    // then for a SYN on the established session.
    let syn_with = |off: bool, initiator: bool, relayed: bool| -> (usize, usize) {
        let local = generate_keypair();
        let peer_kp = generate_keypair();
        let direct: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        let peer = PeerConfig {
            public_key: peer_kp.public,
            endpoint: (!relayed).then_some(direct),
            alias: None,
            kem: None,
            pq_public_key: None,
        };
        let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
        if off {
            pm.set_fec_config(fec_off_config());
        }
        let src = if relayed { mock_server() } else { direct };
        let wrap = |pkt: Vec<u8>| {
            if relayed {
                relay_deliver(&peer_kp, pkt)
            } else {
                pkt
            }
        };
        let queued = if initiator {
            let _ = pm
                .begin_handshake(0, src, relayed, 1_000)
                .expect("emits an Init");
            pm.peers[0].pending_tun.push(tcp_syn_v4());
            let PeerSessionState::Handshaking(h) = &pm.peers[0].state else {
                panic!("handshaking");
            };
            let init_pkt = h.init_pkt.clone();
            let (_, resp, _, _) = crate::handshake::HandshakeState::start_responder(
                &peer_kp.private,
                &init_pkt,
                &crate::handshake::frame_resp_payload(&[], None),
            )
            .unwrap();
            let out = pm.on_udp(src, &wrap(resp), 1_010);
            udp_count(&out)
        } else {
            pm.peers[0].pending_tun.push(tcp_syn_v4());
            let (_hs, init) = crate::handshake::HandshakeState::start_initiator(
                &peer_kp.private,
                &local.public,
                &crate::handshake::frame_init_payload(&[]),
            )
            .unwrap();
            let out = pm.on_udp(src, &wrap(init), 1_000);
            // The first datagram is the handshake reply.
            udp_count(&out).saturating_sub(1)
        };
        let case = format!("initiator: {initiator}, relayed: {relayed}");
        assert_eq!(pm.peers[0].relay, relayed, "{case}");
        let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
            panic!("session up ({case})");
        };
        assert_eq!(epochs.current().fec_off(), off, "{case}");
        assert!(pm.peers[0].pending_tun.is_empty(), "{case}");
        (queued, syn_datagrams(&mut pm))
    };
    for relayed in [false, true] {
        for initiator in [false, true] {
            let case = format!("initiator: {initiator}, relayed: {relayed}");
            let (queued, running) = syn_with(true, initiator, relayed);
            assert_eq!(queued, 1, "queued SYN, no repair symbol ({case})");
            assert_eq!(running, 1, "running SYN, no repair symbol ({case})");
            let (queued, running) = syn_with(false, initiator, relayed);
            assert!(queued > 1, "a queued SYN gets repairs ({case})");
            assert!(running > 1, "a SYN gets repairs ({case})");
        }
    }
}

/// UDP datagrams in a dispatch result.
fn udp_count(out: &DispatchOut<'_>) -> usize {
    match out {
        DispatchOut::Udp(e) | DispatchOut::Both(_, e) => e.len(),
        _ => 0,
    }
}

/// #560 (review of #579): a rekey primes its new epoch with the packets
/// queued meanwhile before it takes the old epoch's FEC controllers, so
/// under `fec_preset=off` a queued SYN got repair symbols there too.
#[test]
fn fec_off_reaches_packets_a_rekey_primes() {
    let primed = |off: bool| -> usize {
        let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(100);
        if off {
            pm_a.set_fec_config(fec_off_config());
        }
        pm_a.peers[0].pending_tun.push(tcp_syn_v4());
        let (hs, init_pkt) = crate::handshake::HandshakeState::start_initiator(
            &kp_a.private,
            &kp_b.public,
            &crate::handshake::frame_init_payload(&[]),
        )
        .unwrap();
        {
            let PeerSessionState::Established(epochs) = &mut pm_a.peers[0].state else {
                panic!("established");
            };
            epochs.rekey = Some(crate::epoch::RekeyInFlight {
                hs,
                init_pkt: init_pkt.clone(),
                started_ms: 100,
                last_sent_ms: 100,
                sent_us: 0,
                retry_ms: 1000,
                target: ep_b,
                via_relay: false,
            });
        }
        let resp = resp_bytes(&pm_b.on_udp(ep_a, &init_pkt, 100));
        assert_eq!(resp.len(), 1, "a rekey Init gets a Resp");
        let n = udp_count(&pm_a.on_udp(ep_b, &resp[0], 100));
        let PeerSessionState::Established(epochs) = &pm_a.peers[0].state else {
            panic!("established");
        };
        assert_eq!(epochs.current().fec_off(), off);
        n
    };
    assert_eq!(primed(true), 1, "off: the SYN alone");
    assert!(primed(false) > 1, "a SYN gets repairs");
}

/// #560: `fec set` on a running relayed session, and a worker shard's
/// copy of a relayed session (`install_epoch` with `relay`).
#[test]
fn fec_off_set_at_run_time_reaches_relayed_and_worker_sessions() {
    let mut pm = test_peer_manager();
    let peer_pk = pm.peers[0].pubkey;
    pm.install_epoch(&peer_pk, established_for_test(3), None, 1_000, true, true);
    assert!(pm.peers[0].relay);
    assert!(syn_datagrams(&mut pm) > 1);
    pm.set_fec_config(fec_off_config());
    assert_eq!(
        syn_datagrams(&mut pm),
        1,
        "fec set reaches the relayed session"
    );
    // A worker that already runs off gets a relayed session from shard 0.
    let mut worker = test_peer_manager();
    worker.apply_fec_config(fec_off_config());
    let pk = worker.peers[0].pubkey;
    worker.install_epoch(&pk, established_for_test(4), None, 1_000, true, true);
    assert_eq!(
        syn_datagrams(&mut worker),
        1,
        "the worker's relayed copy is off"
    );
}

/// An `Established` for tests that install a session directly.
fn established_for_test(seed: u8) -> Established {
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
    let mut cb = ini.channel_binding();
    cb[0] ^= seed;
    let (auth_key, hp_key) = derive_wire_keys(&cb);
    let (send_k, recv_k) = ini.raw_split_keys();
    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
    Established {
        session: ini.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: send_k,
        raw_recv_key: recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    }
}

/// #559: with shards, `daita set`, `fec set` and `split set` changed only
/// shard 0, and their status counted only shard 0's share of the traffic.
/// Now shard 0 hands each setting to the workers, and the status sums them.
#[test]
fn control_settings_reach_every_shard_and_status_sums_them() {
    use crate::control::{dispatch_cmd, ControlCmd, ControlResponse};
    let mut pair = ShardedPair::new(2);
    let metrics = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    for pm in &mut pair.a {
        pm.set_metrics(std::sync::Arc::clone(&metrics));
        pm.set_obf_psk(Some([0x33; 32]));
    }
    let now = std::time::Instant::now();
    let cmds = [
        ControlCmd::SetFecConfig {
            preset: Some("hostile".into()),
            redundancy_pct: None,
            data_shards: None,
            parity_shards: None,
        },
        ControlCmd::SetDaitaConfig {
            preset: Some("balanced".into()),
            buckets: None,
            cover_interval_ms: None,
            cover_burst_max: None,
            jitter_max_ms: None,
        },
        ControlCmd::SetSplitTunnelConfig {
            enabled: Some(true),
            mode: Some("exclude".into()),
            cidrs: Some(vec!["10.42.0.0/16".into()]),
            domains: None,
            apps: None,
        },
    ];
    for cmd in cmds {
        let daita = matches!(cmd, ControlCmd::SetDaitaConfig { .. });
        let resp = dispatch_cmd(&mut pair.a[0], cmd, "yip0", now);
        assert!(
            matches!(resp, ControlResponse::Ack { ok: true, .. }),
            "{resp:?}"
        );
        // #559 review: DAITA engines and cover traffic run on shard 0
        // only; the ack and the status say so.
        if daita {
            assert!(
                matches!(&resp, ControlResponse::Ack { message, .. } if message.contains("shard 0 only")),
                "{resp:?}"
            );
        }
    }
    let ControlResponse::DaitaStatus { shard_note, .. } =
        dispatch_cmd(&mut pair.a[0], ControlCmd::GetDaitaStatus, "yip0", now)
    else {
        panic!("daita status");
    };
    assert!(shard_note.is_some_and(|n| n.contains("2-shard")));
    assert_ne!(
        pair.a[1].fec_config(),
        pair.a[0].fec_config(),
        "not yet delivered"
    );
    pair.sync(10);
    let (s0, s1) = (&pair.a[0], &pair.a[1]);
    assert_eq!(s1.fec_config(), s0.fec_config());
    assert_eq!(s1.fec_config().preset, crate::control::FecPreset::Hostile);
    // The worker's session sends at the new ratio, not just stores it.
    for pm in [s0, s1] {
        let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
            panic!("established");
        };
        assert!(
            (epochs.bulk_repair_ratio() - 0.30).abs() < 1e-6,
            "{}",
            epochs.bulk_repair_ratio()
        );
    }
    assert_eq!(s1.traffic_defense, s0.traffic_defense);
    assert_eq!(
        s1.traffic_defense.preset,
        yip_obf::TrafficDefensePreset::Balanced
    );
    assert_eq!(s1.split_tunnel.config(), s0.split_tunnel.config());
    assert!(s1.split_tunnel.enabled);
    // A worker applies a setting without passing it on.
    let mut fec = pair.a[1].fec_config();
    fec.redundancy_pct = 7;
    crate::sharding::apply_shard_config(&mut pair.a[1], &crate::sharding::ShardMsg::FecConfig(fec));
    assert_eq!(pair.a[1].drain_shard_msgs().count(), 0);

    // A packet the worker blocks shows in shard 0's status once the worker
    // publishes its counters (every tick past the stats interval).
    let mut pkt = vec![0x45, 0x00, 0x00, 0x28];
    pkt.extend_from_slice(&[0u8; 12]);
    pkt.extend_from_slice(&[10, 42, 0, 1]);
    pkt.resize(40, 0);
    assert!(pair.a[1].on_tun(&pkt, 20).is_empty(), "blocked");
    let _ = pair.a[1].tick(1_000_000);
    let resp = dispatch_cmd(
        &mut pair.a[0],
        ControlCmd::GetSplitTunnelStatus,
        "yip0",
        now,
    );
    let ControlResponse::SplitTunnelStatus {
        blocked_packets,
        blocked_bytes,
        ..
    } = resp
    else {
        panic!("{resp:?}");
    };
    assert_eq!((blocked_packets, blocked_bytes), (1, 40));
}

/// #559: a setting a worker's full queue turns away stays queued, with
/// everything after it, and reaches the worker in order once there is room.
#[test]
fn a_setting_lost_on_a_full_worker_queue_is_sent_again_in_order() {
    use crate::control::{FecConfig, FecPreset};
    let mut pair = ShardedPair::new(2);
    // Worker 1's queue is full; worker 2's is empty.
    let (full_tx, full_rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let (ok_tx, ok_rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    while full_tx.push(ShardMsg::SessionDropped([0; 32])).is_ok() {}
    let tx = [Some(full_tx), Some(ok_tx)];
    let hostile = FecPreset::Hostile.default_config();
    let custom = FecConfig {
        preset: FecPreset::Custom,
        redundancy_pct: 40,
    };
    pair.a[0].set_fec_config(hostile);
    // A peer-table message between the two settings keeps its place.
    pair.a[0].shard_msgs.push(ShardMsg::SessionDropped([7; 32]));
    pair.a[0].set_fec_config(custom);
    let want = [
        ShardMsg::FecConfig(hostile),
        ShardMsg::SessionDropped([7; 32]),
        ShardMsg::FecConfig(custom),
    ];
    crate::sharding::share_with_shards(&mut pair.a[0], &tx);
    assert!(pair.a[0].shard_msgs.is_empty());
    let healthy: Vec<ShardMsg> = std::iter::from_fn(|| ok_rx.pop()).collect();
    assert_eq!(healthy, want, "the empty queue gets each once, in order");
    assert_eq!(pair.a[0].worker_backlog[0], want, "owed to the full worker");
    // The full worker drains; the next round sends what it is owed.
    while full_rx.pop().is_some() {}
    crate::sharding::share_with_shards(&mut pair.a[0], &tx);
    let caught_up: Vec<ShardMsg> = std::iter::from_fn(|| full_rx.pop()).collect();
    assert_eq!(caught_up, want, "in order, once");
    assert!(
        ok_rx.pop().is_none(),
        "the healthy worker gets nothing twice"
    );
    assert!(pair.a[0].worker_backlog.iter().all(|o| o.is_empty()));
    for msg in &caught_up {
        crate::sharding::apply_peer_msg(&mut pair.a[1], msg, 0);
    }
    assert_eq!(
        pair.a[1].fec_config(),
        custom,
        "the worker ends on the latest"
    );
}

/// A single-shard node never queues settings for workers: nothing would
/// drain them.
#[test]
fn settings_are_not_queued_without_workers() {
    let mut pair = ShardedPair::new(1);
    pair.a[0].set_fec_config(crate::control::FecPreset::Hostile.default_config());
    assert!(pair.a[0].shard_msgs.is_empty());
}

/// A temp dir removed however the test ends.
struct ReloadDir(std::path::PathBuf);
impl Drop for ReloadDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A peer manager with `obf_psk` [0x5a; 32], and a reload of its config
/// file with `extra` lines added.
fn reloadable(
    name: &str,
) -> (
    PeerManager,
    ReloadDir,
    impl Fn(&mut PeerManager, &str) -> ReloadReport,
) {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_obf_psk(Some([0x5a; 32]));
    let dir = ReloadDir(std::env::temp_dir().join(format!("yipd-{name}-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir.0, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.0.join("yipd.conf");
    let base = format!(
        "local_private={}\nlocal_public={}\n\
         peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
         peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n",
        hex(&local.private),
        hex(&local.public),
        pm.listen_port
    );
    // As `tunnel.rs` starts it from that file: the default device MTU.
    pm.set_mtu(crate::tunnel::DEFAULT_TUN_MTU);
    // As started from that file, with the key set above.
    let started = format!("{base}obf_psk={}\n", "5a".repeat(32));
    pm.set_running_config(&crate::config::Config::parse(&started).unwrap());
    let reload = move |pm: &mut PeerManager, extra: &str| {
        std::fs::write(&conf, format!("{base}{extra}")).unwrap();
        pm.reload_config(Some(conf.to_str().unwrap())).unwrap()
    };
    (pm, dir, reload)
}

/// #559 review: a node with only the legacy `cover_traffic_ms` failed
/// every reload, and `daita set -p off` left its decoys running.
#[test]
fn legacy_cover_traffic_reloads_and_daita_off_stops_it() {
    let (mut pm, _dir, reload) = reloadable("reload-cover");
    let psk = "obf_psk=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\n";
    let r = reload(&mut pm, &format!("{psk}cover_traffic_ms=250\n"));
    assert!(r.restart_required.is_empty(), "{r:?}");
    assert_eq!(pm.traffic_defense.cover_interval_ms, Some(250));
    let now = std::time::Instant::now();
    let off = crate::control::ControlCmd::SetDaitaConfig {
        preset: Some("off".into()),
        buckets: None,
        cover_interval_ms: None,
        cover_burst_max: None,
        jitter_max_ms: None,
    };
    let resp = crate::control::dispatch_cmd(&mut pm, off, "yip0", now);
    assert!(
        matches!(resp, crate::control::ControlResponse::Ack { ok: true, .. }),
        "{resp:?}"
    );
    assert_eq!(pm.traffic_defense.cover_interval_ms, None, "no decoys left");
    // `--cover-interval 0` turns it off too.
    pm.set_cover_traffic_ms(Some(250));
    let resp = crate::control::dispatch_cmd(
        &mut pm,
        crate::control::ControlCmd::SetDaitaConfig {
            preset: None,
            buckets: None,
            cover_interval_ms: Some(0),
            cover_burst_max: None,
            jitter_max_ms: None,
        },
        "yip0",
        now,
    );
    assert!(
        matches!(resp, crate::control::ControlResponse::Ack { ok: true, .. }),
        "{resp:?}"
    );
    assert_eq!(pm.traffic_defense.cover_interval_ms, None);
}

/// #560 review: a reload took a changed `obf_psk`, `transport` or `mtu`
/// as done; they are read at start only.
#[test]
fn reload_lists_obf_psk_transport_and_mtu_as_restart_required() {
    let (mut pm, dir, reload) = reloadable("reload-start-values");
    let psk = "obf_psk=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\n";
    assert!(reload(&mut pm, psk).restart_required.is_empty());
    let other = psk.replace("5a5a", "6b6b");
    let r = reload(&mut pm, &other);
    assert!(r.restart_required.contains(&"obf_psk"), "{r:?}");
    let r = reload(&mut pm, &format!("{psk}mtu=1280\n"));
    assert!(r.restart_required.contains(&"mtu"), "{r:?}");
    assert_eq!(pm.mtu(), 1400, "the device keeps its MTU");
    assert!(reload(&mut pm, &format!("{psk}mtu=1400\n"))
        .restart_required
        .is_empty());
    let r = reload(&mut pm, "transport=tls\n");
    assert!(r.restart_required.contains(&"transport"), "{r:?}");
    // Review: the listen IP, shards, the primary relay, and removing mtu=.
    let port = pm.listen_port;
    for (extra, key) in [
        (format!("listen=127.0.0.2:{port}\n"), "listen"),
        ("shards=2\n".to_string(), "shards"),
        ("rendezvous=203.0.113.1:51821\n".to_string(), "rendezvous"),
    ] {
        let r = reload(&mut pm, &format!("{psk}{extra}"));
        assert_eq!(r.restart_required, [key], "{extra}");
    }
    // As if started with mtu=1280: removing it is a change.
    reload(&mut pm, &format!("{psk}mtu=1280\n"));
    let started = std::fs::read_to_string(dir.0.join("yipd.conf")).unwrap();
    pm.set_running_config(&crate::config::Config::parse(&started).unwrap());
    let r = reload(&mut pm, psk);
    assert_eq!(r.restart_required, ["mtu"], "mtu= removed");
}

/// #559/#560 review: a reload that turns on a traffic defence a node
/// running without `obf_psk` cannot run names it in `skipped`, with the
/// reason, keeps the running defence and says "partly reloaded".
#[test]
fn a_refused_traffic_defence_is_skipped_with_its_reason() {
    let (mut pm, _dir, reload) = reloadable("reload-td-skipped");
    // As a node that runs without obf_psk (the key is read only at start).
    pm.set_obf_psk(None);
    let before = pm.traffic_defense.clone();
    let psk = "obf_psk=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\n";
    let r = reload(&mut pm, &format!("{psk}traffic_defense=balanced\n"));
    assert!(
        r.skipped
            .iter()
            .any(|s| s.starts_with("traffic_defense") && s.contains("obf_psk")),
        "{r:?}"
    );
    assert!(!r.restart_required.contains(&"traffic_defense"), "{r:?}");
    assert_eq!(pm.traffic_defense, before, "the running defence is kept");
    assert!(r.summary().contains("partly reloaded"), "{}", r.summary());
}

/// #559 review: `split set` read MAC bytes as an IP header on TAP nodes.
#[test]
fn split_rules_are_refused_in_l2_mode() {
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L2Tap,
        None,
        None,
        false,
    );
    let e = pm
        .set_split_tunnel_config(
            Some(true),
            None,
            Some(vec!["10.0.0.0/8".into()]),
            None,
            None,
        )
        .unwrap_err();
    assert!(e.contains("L2 (TAP)"), "{e}");
    assert!(!pm.split_tunnel.enabled);
}

/// #559 review: include mode cut off the mesh's own addresses.
#[test]
fn include_mode_never_blocks_a_peers_mesh_address() {
    let mut pm = testutil::test_peer_manager();
    pm.set_local_ipv4(Some((Ipv4Addr::new(100, 64, 0, 1), 10)));
    let (peer_pk, peer_v6) = (pm.peers[0].pubkey, pm.peers[0].addr);
    pm.set_peer_allowed_ips(HashMap::from([(
        peer_pk,
        vec![(Ipv4Addr::new(100, 64, 0, 2), 32)],
    )]));
    pm.set_split_tunnel_config(
        Some(true),
        Some(crate::control::SplitMode::Include),
        Some(vec!["192.0.2.0/24".into()]),
        None,
        None,
    )
    .unwrap();
    assert!(pm.split_blocks("198.51.100.1".parse().unwrap()));
    assert!(!pm.split_blocks("192.0.2.9".parse().unwrap()));
    assert!(
        !pm.split_blocks(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))),
        "peer's mesh IPv4"
    );
    assert!(!pm.split_blocks(IpAddr::V6(peer_v6)), "peer's mesh IPv6");
    // Only known peers: not the rest of fd00::/8 or the subnet.
    assert!(
        pm.split_blocks("fd00::1234".parse().unwrap()),
        "unknown ULA"
    );
    assert!(
        pm.split_blocks("100.64.3.4".parse().unwrap()),
        "no peer there"
    );
}

/// #559 review: exclude mode keeps no mesh exemption; naming a mesh range
/// is refused instead (#562's rule and wording).
#[test]
fn excluding_a_mesh_range_is_refused() {
    let mut pm = testutil::test_peer_manager();
    pm.set_local_ipv4(Some((Ipv4Addr::new(100, 64, 0, 1), 24)));
    for bad in ["fd12::/16", "fc00::/7", "100.64.0.128/25", "100.64.0.0/16"] {
        let e = pm
            .set_split_tunnel_config(
                Some(true),
                Some(crate::control::SplitMode::Exclude),
                Some(vec![bad.into()]),
                None,
                None,
            )
            .unwrap_err();
        assert!(
            e.contains("overlaps the mesh's own range")
                && e.contains("always goes through the tunnel"),
            "{bad}: {e}"
        );
        assert!(!pm.split_tunnel.enabled, "{bad}: unchanged");
    }
    pm.set_split_tunnel_config(
        Some(true),
        Some(crate::control::SplitMode::Exclude),
        Some(vec!["10.42.0.0/16".into(), "2001:db8::/32".into()]),
        None,
        None,
    )
    .unwrap();
    assert!(pm.split_blocks("10.42.1.1".parse().unwrap()));
}

/// #560 review: FEC `off` was a floor of 0 that loss raised again.
#[test]
fn fec_off_is_off_on_the_session() {
    let mut pair = ShardedPair::new(1);
    pair.a[0].set_fec_config(crate::control::FecPreset::Off.default_config());
    let PeerSessionState::Established(epochs) = &pair.a[0].peers[0].state else {
        panic!("established");
    };
    assert!(epochs.current().fec_off());
    assert_eq!(epochs.bulk_repair_ratio(), 0.0);
}

fn delivers(out: &DispatchOut<'_>) -> bool {
    matches!(
        out,
        DispatchOut::Tun(_)
            | DispatchOut::Both(..)
            | DispatchOut::TunBatch(_)
            | DispatchOut::TunBatchThenUdp(..)
    )
}

#[test]
fn a_packet_is_delivered_once_whichever_shards_it_reaches() {
    let foreign: SocketAddr = "203.0.113.9:4444".parse().unwrap();
    for sender in 0..4 {
        for first in 0..4 {
            let mut pair = ShardedPair::new(4);
            let data = pair.a[sender].on_tun(&dummy_tun_pkt(), 1)[0].bytes.clone();
            assert!(delivers(&pair.b[first].on_udp(pair.ep_a, &data, 2)));
            for shard in 0..4 {
                for src in [pair.ep_a, foreign] {
                    let out = pair.b[shard].on_udp(src, &data, 3);
                    assert!(!delivers(&out), "shard {shard} accepted a replay");
                }
                assert_eq!(pair.b[shard].peers[0].endpoint, Some(pair.ep_a));
            }
        }
    }
}

/// Every shard acts on a control packet, but it is opened once.
#[test]
fn a_control_packet_is_shared_once_and_replays_reach_no_shard() {
    let mut pair = ShardedPair::new(4);
    // A gap in shard 1's sequence makes the receiver report a loss.
    // Only bulk traffic, such as a full-size TCP segment, is retransmitted.
    let mut segment = vec![0u8; 1400];
    segment[0] = 0x45;
    segment[2..4].copy_from_slice(&1400u16.to_be_bytes());
    segment[9] = 6;
    segment[32] = 0x50;
    segment[33] = 0x10;
    let pkts: Vec<Vec<Vec<u8>>> = (0..3)
        .map(|_| {
            let sent = pair.a[1].on_tun(&segment, 1);
            sent.iter().map(|d| d.bytes.clone()).collect()
        })
        .collect();
    for dg in pkts[0].iter().chain(&pkts[2]) {
        pair.b[1].on_udp(pair.ep_a, dg, 2);
    }
    let control = pair.b[1]
        .tick(100)
        .expect("a loss report")
        .iter()
        .find(|d| d.bytes[0] == PacketType::Control as u8)
        .expect("a control packet")
        .bytes
        .clone();

    let _ = pair.a[3].on_udp(pair.ep_b, &control, 101);
    let shared: Vec<ShardMsg> = pair.a[3].drain_shard_msgs().collect();
    let [ShardMsg::SharedControl(msg)] = shared.as_slice() else {
        panic!("expected one shared control packet, got {shared:?}");
    };
    assert_eq!(msg.conn_tag, ShardedPair::tag(&pair.a[3]));
    assert_eq!(msg.src, pair.ep_b);
    // The shard that sent the missing packet answers the report and emits a PathHint.
    let out = pair.a[1].on_shared_control(msg, 102);
    assert!(matches!(out, DispatchOut::Udp(_)), "no retransmission");
    assert!(
        pair.a[1]
            .drain_shard_msgs()
            .any(|m| matches!(m, ShardMsg::PathHint(_))),
        "active shard must emit a PathHint via EpochSet::take_path_hint"
    );

    for shard in 0..4 {
        let _ = pair.a[shard].on_udp(pair.ep_b, &control, 103);
        assert_eq!(pair.a[shard].drain_shard_msgs().count(), 0);
    }
}

#[test]
fn shared_path_hint_warms_idle_worker_shard() {
    let mut pair = ShardedPair::new(4);
    let peer_pk = pair.a[2].peers[0].pubkey;
    let conn_tag = ShardedPair::tag(&pair.a[2]);
    let before = match &pair.a[2].peers[0].state {
        PeerSessionState::Established(epochs) => epochs.bulk_repair_ratio(),
        _ => panic!("expected established peer on worker shard"),
    };
    let wrong_tag_msg = crate::sharding::PathHintMsg {
        peer_pk,
        conn_tag: conn_tag ^ 1,
        hint: crate::dataplane::PathHint {
            peer_addr: pair.ep_b,
            rtt_sample_ms: Some(55),
            loss_ppm: Some(150_000),
            bare_lost: 3,
            bare_sent: 20,
            saw_loss: true,
        },
    };
    pair.a[2].on_shared_path_hint(&wrong_tag_msg, 1_054);
    let after_wrong = match &pair.a[2].peers[0].state {
        PeerSessionState::Established(epochs) => epochs.bulk_repair_ratio(),
        _ => panic!("expected established peer on worker shard"),
    };
    assert_eq!(
        after_wrong, before,
        "PathHint with mismatched conn_tag must be ignored"
    );

    let msg = crate::sharding::PathHintMsg {
        peer_pk,
        conn_tag,
        hint: wrong_tag_msg.hint,
    };
    pair.a[2].on_shared_path_hint(&msg, 1_055);
    let after = match &pair.a[2].peers[0].state {
        PeerSessionState::Established(epochs) => epochs.bulk_repair_ratio(),
        _ => panic!("expected established peer on worker shard"),
    };
    assert!(
        after > before,
        "PeerManager::on_shared_path_hint must warm idle worker shard's loss estimate"
    );
}

#[test]
fn a_rekey_reaches_every_shard_of_both_peers() {
    let mut pair = ShardedPair::new(4);
    let old = ShardedPair::tag(&pair.a[0]);
    let peer_hex: String = pair.a[0].peers[0]
        .pubkey
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    pair.a[0].trigger_rekey(&peer_hex, 1_000).expect("rekey");
    let inits: Vec<_> = pair.a[0].drain_tick_egress();
    let mut resp = Vec::new();
    for init in &inits {
        resp.extend(resp_bytes(&pair.b[0].on_udp(pair.ep_a, &init.bytes, 1_001)));
    }
    pair.sync(1_001);
    let _ = pair.a[0].on_udp(pair.ep_b, &resp[0], 1_002);
    pair.sync(1_002);

    let new = ShardedPair::tag(&pair.a[0]);
    assert_ne!(old, new);
    for pm in &pair.a {
        assert_eq!(ShardedPair::tag(pm), new);
    }
    for pm in &pair.b {
        assert_eq!(ShardedPair::tag(pm), old, "unconfirmed: not used to send");
    }
    // A packet under the new epoch reaches a shard that did not negotiate it.
    let data = pair.a[2].on_tun(&dummy_tun_pkt(), 1_003)[0].bytes.clone();
    assert!(delivers(&pair.b[3].on_udp(pair.ep_a, &data, 1_004)));
    pair.sync(1_004);
    for pm in &pair.b {
        assert_eq!(ShardedPair::tag(pm), new, "every shard switched");
    }
    for shard in 0..4 {
        assert!(!delivers(&pair.b[shard].on_udp(pair.ep_a, &data, 1_005)));
    }
}

/// #388: a node with many peers it has not reached yet must not burst
/// messages to the rendezvous server past the relay's per-source limit (64
/// per second): neither lookups while punching nor relayed handshakes once
/// every punch window expires together. Every peer must still get its turn.
#[test]
fn rendezvous_traffic_is_paced_and_reaches_every_peer() {
    let local = generate_keypair();
    let peers: Vec<PeerConfig> = (0..500)
        .map(|_| PeerConfig {
            public_key: generate_keypair().public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        })
        .collect();
    let wanted: std::collections::HashSet<_> =
        peers.iter().map(|p| node_id(&p.public_key)).collect();
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &peers);
    let me = pm.local_node_id;

    let mut reached = std::collections::HashSet::new();
    let mut to_server = std::collections::BTreeMap::<u64, usize>::new();
    let mut now = 0;
    while now <= 30_000 {
        if let Some(out) = pm.tick(now) {
            for d in out {
                if d.dst != mock_server() {
                    continue;
                }
                *to_server.entry(now / 1_000).or_default() += 1;
                match yip_rendezvous::decode(&d.bytes) {
                    // Our own node: a self-lookup (#386), not a peer.
                    Some(yip_rendezvous::Message::Lookup { node }) if node != me => {
                        reached.insert(node);
                    }
                    Some(yip_rendezvous::Message::RelaySend { dst, .. }) => {
                        reached.insert(dst);
                    }
                    _ => {}
                }
            }
        }
        now += 10;
    }
    // Registration refreshes (one per 16-24 s) and the self-lookups (one per
    // 2 s at most) ride on top of the budget.
    let limit = usize::try_from(super::SERVER_SEND_BUDGET_PER_SEC).unwrap() + 2;
    let worst = to_server.values().copied().max().unwrap_or(0);
    assert!(
        worst <= limit,
        "{worst} messages to the server in one second: {to_server:?}"
    );
    assert_eq!(
        reached.len(),
        wanted.len(),
        "every peer was looked up or relayed to within 30 s"
    );
}

/// A bare relay Init grows from two packets to three on its first
/// timed refresh. Spend fewer retries without delaying any refresh.
#[test]
fn padded_offline_relay_retries_keep_the_refresh_schedule() {
    let local = generate_keypair();
    let peer = PeerConfig::new(generate_keypair().public, None);
    let (mut pm, _) = pm_with_mock_rdv(&local, &[peer]);
    pm.relay_only = true;
    assert!(pm.peers[0].path.skip_to_relay(0));
    let mut last = Vec::new();
    let mut versions = Vec::new();
    for t in (0..HANDSHAKE_TOTAL_MS).step_by(HANDSHAKE_RETRY_MS.try_into().unwrap()) {
        let packets = pm.tick(t).unwrap_or_default();
        let inits = relayed_handshakes(packets);
        if t > 4_000 && !t.is_multiple_of(2_000) {
            assert!(inits.is_empty(), "early retry at {t}");
            continue;
        }
        assert_eq!(inits.len(), 1, "one complete Init due at {t}");
        let init = &inits[0];
        assert_eq!(init[0], u8::from(PacketType::HandshakeInit));
        assert_eq!(init.len(), if t < 4_000 { 2398 } else { 3536 });
        if init != &last {
            versions.push(t);
            last.clone_from(init);
        }
    }
    assert_eq!(versions, [0, 4_000, 12_000, 28_000, 60_000]);
}

/// Each bare v3 Init takes two relay datagrams. All twenty peers fit
/// in the first window, then only ten fit per retry window. The second
/// retry window must serve the peers that missed the first one.
#[test]
fn relayed_init_retries_rotate_whole_flights_under_the_server_budget() {
    let local = generate_keypair();
    let peers: Vec<_> = (0..20)
        .map(|_| PeerConfig::new(generate_keypair().public, None))
        .collect();
    let (mut pm, _) = pm_with_mock_rdv(&local, &peers);
    // Isolate handshake pacing. NAT probes otherwise share the first window.
    pm.relay_only = true;
    for peer in &mut pm.peers {
        assert!(peer.path.skip_to_relay(0));
    }

    let mut sent = |now, budget: u32| {
        let out = pm.tick(now).expect("relay traffic due");
        let mut fragments = std::collections::HashMap::new();
        let mut packets = 0_u32;
        for msg in rdv_msgs_to(out, mock_server()) {
            if let yip_rendezvous::Message::RelaySend { dst, payload, .. } = msg {
                fragments.entry(dst).or_insert_with(Vec::new).push(payload);
                packets += 1;
            }
        }
        assert_eq!(packets, budget, "relay datagrams at {now} ms");
        for parts in fragments.values() {
            assert_eq!(parts.len(), 2, "a whole Init per peer");
            let messages = handshake_messages(parts.iter().map(Vec::as_slice));
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0][0], u8::from(PacketType::HandshakeInit));
        }
        fragments
    };
    let initial = sent(0, SERVER_SEND_BUDGET_PER_SEC);
    assert_eq!(initial.len(), peers.len());
    let mut retries = sent(1_000, SERVER_RETRY_BUDGET_PER_SEC);
    retries.extend(sent(2_000, SERVER_RETRY_BUDGET_PER_SEC));
    for (peer, flight) in initial {
        assert!(
            retries.get(&peer) == Some(&flight),
            "peer {peer:?} missed its retry"
        );
    }
}

/// Established peers must share the retry allowance, leave room for new
/// starts, and get their turn before earlier peers can resend again.
#[test]
fn relayed_rekeys_yield_to_cold_starts_and_rotate_whole_flights() {
    const ESTABLISHED: usize = 33;
    let peers: Vec<_> = (0..ESTABLISHED + 10)
        .map(|_| PeerConfig::new(generate_keypair().public, None))
        .collect();
    let (mut pm, _) = pm_with_mock_rdv(&generate_keypair(), &peers);
    pm.relay_only = true;
    pm.rekey_interval_ms = 100;
    // All sessions have carried data and are now idle.
    const START: u64 = 10_000;
    for (i, peer) in pm.peers.iter_mut().enumerate() {
        if i >= ESTABLISHED {
            assert!(peer.path.skip_to_relay(START));
            continue;
        }
        let tag = u64::try_from(i + 1).unwrap();
        let dp = fake_established_dataplane(tag, mock_server());
        dp.note_data();
        let epochs = crate::epoch::EpochSet::new(Box::new(dp), 0);
        peer.state = PeerSessionState::Established(Box::new(epochs));
        peer.relay = true;
        peer.path.committed(PathKind::Relayed);
    }

    let mut reached = HashSet::new();
    for offset in [0, 1_000, 2_000, 3_000] {
        let now = START + offset;
        let mut fragments = HashMap::new();
        for msg in rdv_msgs_to(pm.tick(now).unwrap(), mock_server()) {
            if let yip_rendezvous::Message::RelaySend { dst, payload, .. } = msg {
                if payload.first() == Some(&yip_wire::fragment::PACKET_TYPE_HANDSHAKE_FRAG) {
                    fragments.entry(dst).or_insert_with(Vec::new).push(payload);
                }
            }
        }
        assert_eq!(pm.server_retries_in_window, SERVER_RETRY_BUDGET_PER_SEC);
        let expected = if offset == 0 {
            SERVER_SEND_BUDGET_PER_SEC
        } else {
            SERVER_RETRY_BUDGET_PER_SEC
        };
        assert_eq!(pm.lookups_in_window, expected);
        assert_eq!(fragments.len() * 2, usize::try_from(expected).unwrap());
        for (dst, parts) in fragments {
            assert_eq!(parts.len(), 2);
            let joined = handshake_messages(parts.iter().map(Vec::as_slice));
            assert_eq!(joined.len(), 1);
            assert_eq!(joined[0][0], u8::from(PacketType::HandshakeInit));
            reached.insert(dst);
        }
        let _ = pm.tick(now + 10);
        if offset == 0 {
            assert!(pm.peers[ESTABLISHED..]
                .iter()
                .all(|p| reached.contains(&p.node)));
            assert_eq!(pm.relay_retry_cursor, Some((now, 10)));
        } else if offset == 1_000 {
            // The denied scheduled rekeys sleep on the intervening tick.
            // A later cold retry must not take the next window's first turn.
            assert_eq!(pm.relay_retry_cursor, Some((now, 20)));
        }
    }
    assert_eq!(reached.len(), peers.len());
}

/// A budget with room for only two of three fragments leaves the live
/// session alone. The first send and retry each remain due until they fit.
#[test]
fn relayed_rekey_budget_defers_without_starting_or_advancing_timers() {
    let (mut pm, _, peer, tag) = established_relay_pm(u64::MAX);
    pm.relay_only = true;
    // Both the bare Init and a padded refresh need three relay datagrams.
    pm.set_max_egress_len(1_232);
    let key = crate::config::hex_encode(&peer.public);
    pm.charge_server_budget(true, SERVER_RETRY_BUDGET_PER_SEC - 2);
    assert!(pm.trigger_rekey(&key, 0).is_err());
    assert!(pm.tick_egress.is_empty());
    let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
        panic!("lost session");
    };
    assert!(epochs.rekey.is_none());
    epochs.force_rekey = true;
    assert!(!has_relayed_handshake_init(pm.tick(0)));
    assert!(rekey_forced(&pm));
    assert_eq!(pm.lookups_in_window, SERVER_RETRY_BUDGET_PER_SEC - 2);

    assert!(has_relayed_handshake_init(pm.tick(1_000)));
    assert_eq!(pm.server_retries_in_window, 3);
    assert!(!rekey_forced(&pm));
    let retry_at = 1_000 + INIT_REFRESH_FIRST_GAP_MS;
    pm.lookup_window_start_ms = retry_at;
    pm.server_retries_in_window = SERVER_RETRY_BUDGET_PER_SEC - 2;
    pm.lookups_in_window = pm.server_retries_in_window;
    assert!(!has_relayed_handshake_init(pm.tick(retry_at)));
    let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
        panic!("lost session");
    };
    let rk = epochs.rekey.as_ref().unwrap();
    assert_eq!(rk.started_ms, 1_000);
    assert_eq!(rk.last_sent_ms, 1_000);
    assert_eq!(rk.hs.init_refreshes(), 0);
    assert_eq!(pm.server_retries_in_window, SERVER_RETRY_BUDGET_PER_SEC - 2);

    assert!(has_relayed_handshake_init(pm.tick(retry_at + 1_000)));
    assert_eq!(pm.server_retries_in_window, 3);
    assert_eq!(established_tag(&pm, 0), Some(tag));
}

/// #388: an idle established peer is ticked at most every IDLE_PEER_TICK_MS,
/// skipped in between without touching its `Peer`, and woken by traffic.
#[test]
fn idle_established_peers_are_ticked_sparingly_and_woken_by_traffic() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let base = 100_000;
    assert!(pm.peer_tick_due(0, base), "first visit ticks it");
    assert_eq!(
        pm.idle_until_ms[0],
        base + super::IDLE_PEER_TICK_MS,
        "and marks it idle"
    );
    assert!(!pm.peer_tick_due(0, base + 10), "skipped while idle");
    assert!(!pm.peer_tick_due(0, base + super::IDLE_PEER_TICK_MS - 1));
    assert!(
        pm.peer_tick_due(0, base + super::IDLE_PEER_TICK_MS),
        "due again"
    );
    pm.wake_peer(0);
    assert_eq!(pm.idle_until_ms[0], 0);
    assert!(
        pm.peer_tick_due(0, base + super::IDLE_PEER_TICK_MS + 1),
        "woken"
    );
    // Egress to the peer wakes it too.
    let _ = pm.peer_tick_due(0, base + 5_000);
    assert_ne!(pm.idle_until_ms[0], 0);
    let _ = pm.on_tun(&dummy_tun_pkt(), base + 5_001);
    assert_eq!(pm.idle_until_ms[0], 0, "sending to the peer wakes it");
    // A handshaking peer is never skipped.
    pm.drop_session(0, 50_000);
    assert!(pm.peer_tick_due(0, base + 6_000));
    assert!(pm.peer_tick_due(0, base + 6_001));
    assert!(pm.peer_tick_due(0, base + 6_002) || pm.peers.len() == 1);
}

/// #388: peer lookups by key and by endpoint are indexed, and stay right
/// when a peer in the middle is removed (indices shift).
#[test]
fn pubkey_and_endpoint_indexes_survive_peer_removal() {
    let local = generate_keypair();
    let kps: Vec<_> = (0..3).map(|_| generate_keypair()).collect();
    let cfgs: Vec<PeerConfig> = kps
        .iter()
        .enumerate()
        .map(|(i, kp)| PeerConfig {
            public_key: kp.public,
            endpoint: Some(format!("10.9.0.{}:9000", i + 1).parse().unwrap()),
            alias: None,
            kem: None,
            pq_public_key: None,
        })
        .collect();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &cfgs,
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    for (i, kp) in kps.iter().enumerate() {
        assert_eq!(pm.index_of_pubkey(&kp.public), Some(i));
    }
    assert_eq!(pm.index_of_pubkey(&[0xee; 32]), None);
    pm.remove_peer(&kps[1].public).unwrap();
    assert_eq!(pm.index_of_pubkey(&kps[1].public), None);
    assert_eq!(pm.index_of_pubkey(&kps[2].public), Some(1), "shifted down");
    assert_eq!(pm.idle_until_ms.len(), pm.peers.len());
    let ep3: SocketAddr = "10.9.0.3:9000".parse().unwrap();
    assert_eq!(pm.endpoint_index.get(&ep3), Some(&vec![1]));
    // Only Established peers are found by endpoint.
    assert_eq!(pm.established_at(ep3), None);
    // set_endpoint moves the index entry.
    let moved: SocketAddr = "10.9.9.9:1".parse().unwrap();
    pm.set_endpoint(1, Some(moved));
    assert!(!pm.endpoint_index.contains_key(&ep3));
    assert_eq!(pm.endpoint_index.get(&moved), Some(&vec![1]));
    pm.set_endpoint(1, None);
    assert!(!pm.endpoint_index.contains_key(&moved));
}

/// #388: a completed handshake marks the cached peer stats dirty instead of
/// rebuilding every peer's stats on the spot; tick refreshes them soon after.
#[test]
fn handshakes_mark_peer_stats_dirty_and_tick_refreshes_them() {
    let (mut a, _b, _, _, _, _) = established_pm_pair(u64::MAX);
    assert!(a.peer_stats_dirty || a.last_metrics_update_ms == 0);
    a.peer_stats_dirty = true;
    a.last_metrics_update_ms = 1_000;
    let _ = a.tick(1_000 + super::PEER_STATS_DIRTY_MS - 1);
    assert!(a.peer_stats_dirty, "not before PEER_STATS_DIRTY_MS");
    let _ = a.tick(1_000 + super::PEER_STATS_DIRTY_MS);
    assert!(!a.peer_stats_dirty, "refreshed");
    assert_eq!(a.metrics.get_cached_peer_stats().len(), a.peers.len());
}

/// #388: an established peer is only skipped while nothing needs it ticked:
/// cover traffic, a DAITA engine, a forced rekey or a previous epoch each
/// keep it on every pass.
#[test]
fn peers_with_pending_work_are_never_treated_as_idle() {
    let base = 100_000;
    type Setup = fn(&mut PeerManager);
    let setups: [(&str, Setup); 4] = [
        ("cover traffic", |pm| pm.set_cover_traffic_ms(Some(1_000))),
        ("daita engine", |pm| {
            pm.peers[0].daita_engine =
                yip_obf::DaitaEngine::new(yip_obf::DaitaProfile::Front, std::time::Instant::now())
                    .ok();
            assert!(pm.peers[0].daita_engine.is_some());
        }),
        ("forced rekey", |pm| {
            let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
                panic!("established");
            };
            epochs.force_rekey = true;
        }),
        ("previous epoch", |pm| {
            let ep = pm.peers[0].endpoint.unwrap();
            let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
                panic!("established");
            };
            epochs.previous = Some(Box::new(fake_established_dataplane(7, ep)));
        }),
    ];
    for (what, setup) in setups {
        let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
        setup(&mut pm);
        assert!(pm.peer_tick_due(0, base), "{what}");
        assert!(pm.peer_tick_due(0, base + 1), "{what}: ticked every pass");
    }
}

/// #388: `daita_ever` turns on (and stays on) once any DAITA profile is set,
/// so the DAITA timer pass is skipped only on nodes that never used it.
#[test]
fn daita_ever_tracks_any_daita_profile() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    pm.set_peer_daita_profile(0, yip_obf::DaitaProfile::Off);
    pm.set_traffic_defense(TrafficDefenseConfig::default());
    assert!(!pm.daita_ever);
    pm.set_peer_daita_profile(0, yip_obf::DaitaProfile::Front);
    assert!(pm.daita_ever);
    pm.set_peer_daita_profile(0, yip_obf::DaitaProfile::Off);
    assert!(pm.daita_ever, "sticky");

    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    pm.set_traffic_defense(
        TrafficDefenseConfig::default().with_daita_profile(yip_obf::DaitaProfile::Front),
    );
    assert!(pm.daita_ever);
    pm.set_traffic_defense(TrafficDefenseConfig::default());
    assert!(pm.daita_ever, "sticky");
}

/// #388: the rendezvous send budget remembers the first peer a fresh
/// request was refused for (the next pass starts there); refused retries
/// are not remembered.
#[test]
fn server_budget_remembers_first_refused_lookup_only() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let now = 50_000;
    for _ in 0..super::SERVER_RETRY_BUDGET_PER_SEC {
        assert!(pm.take_server_budget(0, now, true));
    }
    assert!(!pm.take_server_budget(3, now, true), "retry budget spent");
    assert_eq!(pm.lookup_refused_at, None, "refused retries not remembered");
    for _ in super::SERVER_RETRY_BUDGET_PER_SEC..super::SERVER_SEND_BUDGET_PER_SEC {
        assert!(pm.take_server_budget(0, now, false));
    }
    assert!(!pm.take_server_budget(7, now, false), "send budget spent");
    assert!(!pm.take_server_budget(9, now, false));
    assert_eq!(pm.lookup_refused_at, Some(7), "first refusal remembered");
    assert!(pm.take_server_budget(0, now + 1_000, false), "next window");
}

/// #395: a rendezvous-only peer whose session is dropped (cert sweep,
/// removal, expiry) is brought up again by the next TUN packet. The path
/// state machine stayed `committed` from the old session, so `advance`
/// returned `Idle` forever and the peer could never reconnect.
#[test]
fn dropped_session_reconnects_on_next_tun_packet() {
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
    pm.relays.registered(0, 0);
    // As after a relayed session came up.
    let ep = mock_server();
    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(7, ep)),
        0,
    )));
    pm.peers[0].relay = true;
    pm.peers[0].path.committed(crate::path::PathKind::Relayed);

    pm.drop_session(0, 50_000);
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    let out = pm.on_tun(&dummy_tun_pkt(), 50_001).to_vec();
    assert!(
        !out.is_empty(),
        "the next packet to a dropped peer starts a lookup or handshake"
    );
    assert!(out.iter().all(|d| d.dst == mock_server()));
}

fn ipv6_pkt_to_str(dst: &str) -> Vec<u8> {
    let dst: std::net::Ipv6Addr = dst.parse().unwrap();
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[5] = 8; // payload length
    p[6] = 58; // ICMPv6
    p[7] = 255;
    p[8..24].copy_from_slice(&"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(&dst.octets());
    p
}

fn ipv4_pkt_to_arr(dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[3] = 28;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&dst);
    p
}

/// #392: in L3 mode the host's link-scoped traffic (router solicitations,
/// MLD, mDNS, link-local unicast, IPv4 link-local multicast and limited
/// broadcast) never leaves the host: no egress, no activity, counted.
#[test]
fn link_scoped_tun_traffic_never_leaves_the_host() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let link_scoped: Vec<Vec<u8>> = vec![
        ipv6_pkt_to_str("ff02::2"),
        ipv6_pkt_to_str("ff02::16"),
        ipv6_pkt_to_str("ff02::fb"),
        ipv6_pkt_to_str("ff01::1"),
        ipv6_pkt_to_str("fe80::1234"),
        ipv4_pkt_to_arr([224, 0, 0, 251]),
        ipv4_pkt_to_arr([255, 255, 255, 255]),
        ipv4_pkt_to_arr([169, 254, 1, 2]),
    ];
    for (i, pkt) in link_scoped.iter().enumerate() {
        assert!(pm.on_tun(pkt, 1_000).is_empty(), "packet {i} left the host");
    }
    assert_eq!(pm.peers[0].last_activity_ms, 0, "not activity");
    assert_eq!(pm.metrics.link_scoped_dropped(), link_scoped.len() as u64);
    // Wider scopes and routable traffic still go to the peer.
    for pkt in [
        ipv6_pkt_to_str("ff05::1"),
        ipv6_pkt_to_str("fd00::1"),
        ipv4_pkt_to_arr([224, 0, 1, 1]),
        ipv4_pkt_to_arr([10, 0, 0, 2]),
        dummy_tun_pkt(),
    ] {
        assert!(!pm.on_tun(&pkt, 2_000).is_empty());
    }
    assert_eq!(pm.metrics.link_scoped_dropped(), link_scoped.len() as u64);
}

/// #392: L2 (TAP) mode carries the whole link, so nothing is filtered.
#[test]
fn l2_mode_keeps_link_scoped_traffic() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    pm.mode = TunnelMode::L2Tap;
    assert!(!pm.on_tun(&ipv6_pkt_to_str("ff02::2"), 1_000).is_empty());
    assert_eq!(pm.metrics.link_scoped_dropped(), 0);
}

/// #392: the link-scoped ranges, at their edges.
#[test]
fn link_scoped_destination_ranges() {
    assert!(!super::is_link_scoped_dst("ff05::1".parse().unwrap()));
    assert!(super::is_link_scoped_dst("ff02::1".parse().unwrap()));
    assert!(super::is_link_scoped_dst("febf::1".parse().unwrap()));
    assert!(!super::is_link_scoped_dst("fec0::1".parse().unwrap()));
    assert!(super::is_link_scoped_dst("224.0.0.255".parse().unwrap()));
    assert!(!super::is_link_scoped_dst("224.0.1.0".parse().unwrap()));
    assert!(super::is_link_scoped_dst(
        "169.254.255.255".parse().unwrap()
    ));
    assert!(!super::is_link_scoped_dst("169.253.0.1".parse().unwrap()));
}

fn current_dp(pm: &PeerManager) -> &DataPlane {
    match &pm.peers[0].state {
        PeerSessionState::Established(epochs) => epochs.current(),
        _ => panic!("not established"),
    }
}

/// Tick `from` at `now_ms` and hand what it sends to `to`, as from `from_ep`.
fn tick_into(from: &mut PeerManager, to: &mut PeerManager, from_ep: SocketAddr, now_ms: u64) {
    let sent: Vec<Vec<u8>> = from
        .tick(now_ms)
        .map(|out| out.iter().map(|d| d.bytes.clone()).collect())
        .unwrap_or_default();
    for dg in &sent {
        let _ = to.on_udp(from_ep, dg, now_ms);
    }
}

/// `a` rekeys with `b` at `t`, and `b` switches on `a`'s next packet.
fn rekey_pair(a: &mut PeerManager, b: &mut PeerManager, ep_a: SocketAddr, t: u64) {
    let ep_b = a.peers[0].endpoint.expect("endpoint");
    let old = established_tag(a, 0);
    let peer_hex: String = a.peers[0]
        .pubkey
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    a.trigger_rekey(&peer_hex, t).expect("rekey");
    let mut resp = Vec::new();
    for init in &a.drain_tick_egress() {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, t)));
    }
    let _ = a.on_udp(ep_b, &resp[0], t);
    assert_ne!(established_tag(a, 0), old, "a switched epochs");
    let data = a.on_tun(&dummy_tun_pkt(), t)[0].bytes.clone();
    let _ = b.on_udp(ep_a, &data, t);
    assert_eq!(established_tag(b, 0), established_tag(a, 0));
}

/// With one shard there is nobody to share an epoch with: nothing is queued,
/// for either role, at the first handshake or at any rekey.
#[test]
fn one_shard_queues_no_shard_messages() {
    let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX);
    for round in 1..=4 {
        rekey_pair(&mut a, &mut b, ep_a, round * 20_000);
        rekey_pair(&mut b, &mut a, ep_b, round * 20_000 + 5_000);
    }
    for pm in [&a, &b] {
        let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
            panic!("established");
        };
        assert_eq!(epochs.epoch(), 9, "every rekey completed");
        assert_eq!(pm.new_epochs.len(), 0);
        assert_eq!(pm.shard_msgs.len(), 0);
    }
}

/// With more shards, a queue nobody drains still holds at most one confirmed
/// and one unconfirmed epoch per peer, the newest of each.
#[test]
fn the_epoch_queue_is_bounded_per_peer() {
    let (mut a, mut b, ep_a, _, _, _) = established_pm_pair(u64::MAX);
    a.set_num_shards(2);
    b.set_num_shards(2);
    for round in 1..=4 {
        rekey_pair(&mut a, &mut b, ep_a, round * 20_000);
    }
    for (pm, confirmed) in [(&mut a, true), (&mut b, false)] {
        let current = established_tag(pm, 0).expect("established");
        let queued: Vec<_> = pm
            .drain_shard_msgs()
            .filter_map(|m| match m {
                crate::sharding::ShardMsg::SessionEpoch(e) => Some(e),
                _ => None,
            })
            .collect();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].confirmed, confirmed);
        let tag = crate::dataplane::conn_tag_from_keys(&queued[0].auth_key, &queued[0].hp_key);
        assert_eq!(tag, current, "the newest epoch");
    }
}

/// Exchange capabilities between a fresh pair, then rekey it (a initiates,
/// and its first data packet confirms the new epoch to b) at `t`.
fn exchange_then_rekey(t: u64) -> (PeerManager, PeerManager, SocketAddr, SocketAddr) {
    let (mut a, mut b, ep_a, ep_b, _, kp_b) = established_pm_pair(u64::MAX);
    for t in [10, 20, 30, 40] {
        tick_into(&mut a, &mut b, ep_a, t);
        tick_into(&mut b, &mut a, ep_b, t);
    }
    for pm in [&a, &b] {
        assert!(current_dp(pm).peer_ratchets() && current_dp(pm).peer_acked());
    }

    let old = established_tag(&a, 0);
    let peer_hex: String = kp_b.public.iter().map(|b| format!("{b:02x}")).collect();
    a.trigger_rekey(&peer_hex, t).expect("rekey");
    let inits = a.drain_tick_egress();
    let mut resp = Vec::new();
    for init in &inits {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, t + 1)));
    }
    let _ = a.on_udp(ep_b, &resp[0], t + 2);
    assert_ne!(established_tag(&a, 0), old, "a switched epochs");
    let data: Vec<Vec<u8>> = a
        .on_tun(&dummy_tun_pkt(), t + 3)
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    for dg in &data {
        let _ = b.on_udp(ep_a, dg, t + 4);
    }
    assert_eq!(established_tag(&b, 0), established_tag(&a, 0));
    (a, b, ep_a, ep_b)
}

fn current_dp_mut(pm: &mut PeerManager) -> &mut DataPlane {
    match &mut pm.peers[0].state {
        PeerSessionState::Established(epochs) => epochs.current_mut(),
        _ => panic!("not established"),
    }
}

#[test]
fn a_new_epoch_starts_unconfirmed_and_reconfirms() {
    let (mut a, mut b, ep_a, ep_b) = exchange_then_rekey(5_000);
    for pm in [&a, &b] {
        let dp = current_dp(pm);
        assert!(
            !dp.peer_ratchets() && !dp.peer_acked(),
            "a new epoch asks again"
        );
    }
    for t in [5_005, 5_015, 5_025, 5_035] {
        tick_into(&mut a, &mut b, ep_a, t);
        tick_into(&mut b, &mut a, ep_b, t);
    }
    for pm in [&a, &b] {
        let dp = current_dp(pm);
        assert!(dp.peer_ratchets() && dp.peer_acked(), "and hears back");
    }
}

/// The peer comes back on the next epoch as an older version (emulated by
/// making b's new epoch not ratchet): a must not carry over what it knew.
#[test]
fn capability_reconfirms_after_peer_restart_as_legacy() {
    let (mut a, mut b, ep_a, ep_b) = exchange_then_rekey(5_000);
    current_dp_mut(&mut b).set_ratchet_supported(false);
    let mut t = 5_005;
    while t < 5_005 + 4 * crate::dataplane::IDLE_KEEPALIVE_MS {
        tick_into(&mut a, &mut b, ep_a, t);
        tick_into(&mut b, &mut a, ep_b, t);
        t += 1_000;
    }
    let dp = current_dp(&a);
    assert!(!dp.peer_ratchets() && !dp.peer_acked());
}

/// A `Capabilities` frame opened by one shard reaches every shard.
#[test]
fn ratchet_capability_reaches_every_shard() {
    let mut pair = ShardedPair::new(4);
    // Shard 0's first tick tells the peer its shard count; the next, this.
    for t in [10, 11] {
        let sent: Vec<Vec<u8>> = pair.a[0]
            .tick(t)
            .expect("shard count, then capabilities")
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        for dg in &sent {
            let _ = pair.b[2].on_udp(pair.ep_a, dg, t);
        }
        pair.sync(t);
    }
    for (shard, pm) in pair.b.iter().enumerate() {
        assert!(current_dp(pm).peer_ratchets(), "shard {shard}");
    }
}

/// A node that never saw the peer's first `Capabilities` starts stepping when
/// one finally arrives, three and a half intervals in, straight at the step
/// the clock gives.
#[test]
fn late_capability_jumps_to_the_clock_step() {
    let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX);
    let created = match &a.peers[0].state {
        PeerSessionState::Established(epochs) => epochs.current_created_ms(),
        _ => panic!("not established"),
    };
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let held: Vec<Vec<u8>> = b
        .tick(created + 1)
        .expect("b's first capabilities")
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    let late = created + interval * 7 / 2;
    let mut t = created + 2;
    while t < late {
        // a's frames reach b; b's are all lost.
        tick_into(&mut a, &mut b, ep_a, t);
        let _ = b.tick(t);
        t += 1_000;
    }
    for dg in &held {
        let _ = a.on_udp(ep_b, dg, late);
    }
    assert!(current_dp(&a).peer_ratchets());
    let _ = a.tick(late + 1);
    let dp = current_dp(&a);
    assert_eq!(dp.session().send_step(), 3);
    assert_eq!(dp.session().recv_step(), 3);
    assert_eq!(dp.ctrl_codec.send_step(), 3);
    assert_eq!(dp.ratchet_step(late + 1), 3);
    // Gossip crosses the jump both ways: b's control chain went 0→1 (mixed)
    // →2→3 one step at a time, a's in one jump.
    assert_eq!(current_dp(&b).ctrl_codec.send_step(), 3);
    let gossip = |pm: &PeerManager| {
        current_dp(pm)
            .ctrl_codec
            .seal(9, crate::control_codec::INNER_TYPE_GOSSIP, b"members", 0)
    };
    let open = |pm: &PeerManager, dg: &[u8]| {
        current_dp(pm)
            .ctrl_codec
            .open(&mut yip_crypto::ReplayWindow::new(), dg, false)
            .map(|(_, payload)| payload)
    };
    assert_eq!(open(&a, &gossip(&b)).as_deref(), Ok(&b"members"[..]));
    assert_eq!(open(&b, &gossip(&a)).as_deref(), Ok(&b"members"[..]));
}

/// Exchange capabilities on a fresh pair, as idle peers do on keepalives.
fn ratcheting_pm_pair() -> (
    PeerManager,
    PeerManager,
    SocketAddr,
    SocketAddr,
    yip_crypto::Keypair,
) {
    let (mut a, mut b, ep_a, ep_b, _, kp_b) = established_pm_pair(u64::MAX);
    for t in [10, 20, 30, 40] {
        tick_into(&mut a, &mut b, ep_a, t);
        tick_into(&mut b, &mut a, ep_b, t);
    }
    for pm in [&a, &b] {
        assert!(current_dp(pm).peer_ratchets() && current_dp(pm).peer_acked());
    }
    (a, b, ep_a, ep_b, kp_b)
}

/// R6: from the first step on, a control key cannot be reached from the
/// `auth_key` that the epoch keeps, as it could be by the plain ratchet.
#[test]
fn gossip_keys_after_the_first_step_are_unreachable_from_auth_key() {
    let (mut a, mut b, _, _, _) = ratcheting_pm_pair();
    let auth = *current_dp(&a).auth_key();
    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth);
    let gossip = |pm: &PeerManager, nonce: u64| {
        current_dp(pm).ctrl_codec.seal(
            nonce,
            crate::control_codec::INNER_TYPE_GOSSIP,
            b"members",
            0,
        )
    };
    // Someone holding `auth_key` and the plain ratchet, at `step`.
    let opens_from_auth_key = |dg: &[u8], step: u64| {
        [(init_ctrl, resp_ctrl), (resp_ctrl, init_ctrl)]
            .into_iter()
            .any(|(send, recv)| {
                let mut codec = crate::control_codec::ControlCodec::new(send, recv);
                codec.advance_recv_to(step);
                codec
                    .open(&mut yip_crypto::ReplayWindow::new(), dg, false)
                    .is_ok()
            })
    };
    assert!(
        opens_from_auth_key(&gossip(&a, 1), 0),
        "step 0 is within its reach"
    );

    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let t = interval + 1_000;
    let _ = a.tick(t);
    let _ = b.tick(t);
    assert_eq!(current_dp(&a).ctrl_codec.send_step(), 1);
    assert_eq!(current_dp(&b).ctrl_codec.recv_step(), 1);
    let dg = gossip(&a, 2);
    assert!(!opens_from_auth_key(&dg, 1), "step 1 is not");
    let (_, payload) = current_dp(&b)
        .ctrl_codec
        .open(&mut yip_crypto::ReplayWindow::new(), &dg, false)
        .expect("the peer opens it");
    assert_eq!(payload, b"members");
    // And the other way.
    let dg = gossip(&b, 3);
    assert!(!opens_from_auth_key(&dg, 1));
    assert!(current_dp(&a)
        .ctrl_codec
        .open(&mut yip_crypto::ReplayWindow::new(), &dg, false)
        .is_ok());
}

/// R7: a responder that hears nothing under the new epoch for a while (the
/// confirm frame, the first `Capabilities` and what follows are lost)
/// switches late, but its keys step on a clock that began when it answered.
#[test]
fn responder_clock_starts_at_its_response() {
    const T: u64 = 100_000;
    const LOST_UNTIL: u64 = T + 30_000;
    let (mut a, mut b, ep_a, ep_b, kp_b) = ratcheting_pm_pair();
    let peer_hex: String = kp_b.public.iter().map(|b| format!("{b:02x}")).collect();
    a.trigger_rekey(&peer_hex, T).expect("rekey");
    let inits = a.drain_tick_egress();
    let mut resp = Vec::new();
    for init in &inits {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, T + 1)));
    }
    let _ = a.on_udp(ep_b, &resp[0], T + 2);
    let mut now = T + 2;
    while established_tag(&b, 0) != established_tag(&a, 0) {
        now += 1_000;
        assert!(now < T + 120_000, "b never switched");
        if now < LOST_UNTIL {
            let _ = a.tick(now);
        } else {
            tick_into(&mut a, &mut b, ep_a, now);
        }
        let _ = b.tick(now);
    }
    assert!(now >= LOST_UNTIL, "b switched late");
    let started_a = current_dp(&a).created_ms().expect("a's clock");
    let started_b = current_dp(&b).created_ms().expect("b's clock");
    assert!(
        started_a.abs_diff(started_b) <= crate::dataplane::PHASE_GRACE_MS,
        "a at {started_a}, b at {started_b}"
    );
}

/// Every shard's copy of an epoch counts its steps from when shard 0 installed
/// it, and steps on its own tick.
#[test]
fn every_shard_steps_its_copy_of_the_epoch() {
    let mut pair = ShardedPair::new(4);
    for t in [10, 11, 12, 13] {
        let ShardedPair { a, b, ep_a, ep_b } = &mut pair;
        tick_into(&mut a[0], &mut b[0], *ep_a, t);
        tick_into(&mut b[0], &mut a[0], *ep_b, t);
        pair.sync(t);
    }
    let interval = crate::epoch::rekey_interval_for(
        crate::dataplane::RATCHET_MS,
        current_dp(&pair.a[0]).conn_tag(),
    );
    for pm in pair.a.iter_mut().chain(pair.b.iter_mut()) {
        let _ = pm.tick(interval - 1);
        assert_eq!(current_dp(pm).session().send_step(), 0);
        let _ = pm.tick(interval + 1_000);
        assert_eq!(current_dp(pm).session().send_step(), 1);
        assert_eq!(current_dp(pm).ctrl_codec.recv_step(), 1);
    }
}

/// A session shard 0 builds after dropping the last one starts unaware of the
/// peer's capabilities on every shard: the peer may have restarted as an older
/// version. The worker shards never hear of the drop itself.
#[test]
fn a_new_session_forgets_the_capability_on_every_shard() {
    let mut pair = ShardedPair::new(4);
    // Shard 0's first tick tells the peer its shard count; the next ones, this.
    for t in [10, 11, 12, 13] {
        let ShardedPair { a, b, ep_a, ep_b } = &mut pair;
        tick_into(&mut a[0], &mut b[0], *ep_a, t);
        tick_into(&mut b[0], &mut a[0], *ep_b, t);
        pair.sync(t);
    }
    for pm in &pair.a {
        assert!(current_dp(pm).peer_ratchets() && current_dp(pm).peer_acked());
    }

    pair.a[0].drop_session(0, 1_000);
    let init = single_handshake(pair.a[0].on_tun(&dummy_tun_pkt(), 1_001));
    let resp = resp_bytes(&pair.b[0].on_udp(pair.ep_a, &init, 1_002));
    pair.a[0].on_udp(pair.ep_b, &resp[0], 1_003);
    pair.sync(1_003);
    for (shard, pm) in pair.a.iter_mut().enumerate() {
        let _ = pm.tick(1_004);
        assert!(!current_dp(pm).peer_ratchets(), "shard {shard}");
    }
}

/// What an idle pair did over a long run, for the ratchet tests.
struct IdleRun {
    /// Datagrams sent that were not handshakes.
    datagrams: usize,
    /// Handshake datagrams (rekeys).
    handshakes: usize,
    /// Step advances over every epoch, both sides.
    key_changes: u64,
    /// The highest step any epoch reached.
    max_step: u64,
    /// Epochs the pair went through.
    epochs: usize,
    a: PeerManager,
    b: PeerManager,
    ep_a: SocketAddr,
    ep_b: SocketAddr,
}

fn udp_of(out: DispatchOut<'_>) -> Vec<EgressDatagram> {
    match out {
        DispatchOut::Udp(e) | DispatchOut::Both(_, e) | DispatchOut::TunBatchThenUdp(_, e) => {
            e.to_vec()
        }
        _ => Vec::new(),
    }
}

/// How often [`idle_run`] rekeys its pair, from `a`'s side: inside the 8-10
/// minutes a real idle epoch lasts, and at least 4 step intervals (at most
/// 2 minutes each) long.
const IDLE_RUN_REKEY_MS: u64 = 9 * 60_000;

/// An established pair that has moved one data packet, then idles for
/// `minutes`, ticked every simulated second with all egress delivered.
///
/// `a` rekeys every [`IDLE_RUN_REKEY_MS`] exactly, and the pair's own rekey
/// interval is set past the run so that no other rekey happens. A natural
/// schedule would be random per session (spread by the connection tag, and
/// the initiator picked by key order), so two runs would start their epochs
/// at different times. Every epoch opens with a burst of control datagrams
/// (path MTU probes and their acks) and keepalives run on a per-epoch clock,
/// so runs on different schedules do not send the same number of datagrams:
/// one whose last rekey lands in the final seconds has its burst cut short.
/// The first keepalives after the data packet are kept an interval apart like
/// the rest: each comes as long after the last as the session had been idle
/// then, so a feedback packet a tick earlier or later, a whole second here,
/// would shift them all (`ratcheting_adds_no_early_keepalives` covers them).
/// On one schedule, runs that differ only in ratcheting must match exactly.
fn idle_run(ratchet: bool, minutes: u64) -> IdleRun {
    use std::collections::HashMap;
    let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(4 * 60 * 60_000);
    if !ratchet {
        current_dp_mut(&mut a).set_ratchet_supported(false);
        current_dp_mut(&mut b).set_ratchet_supported(false);
    }
    let mut wire: Vec<(bool, EgressDatagram)> = a
        .on_tun(&dummy_tun_pkt(), 1)
        .iter()
        .map(|d| (true, d.clone()))
        .collect();
    let (mut datagrams, mut handshakes) = (0, 0);
    // The highest step seen per (side, epoch); the epoch's tag names it.
    let mut steps: HashMap<(bool, u64), u64> = HashMap::new();
    let pin = |a: &mut PeerManager, b: &mut PeerManager| {
        // A rekey's new epoch starts as supporting, so pin every one.
        if !ratchet {
            current_dp_mut(a).set_ratchet_supported(false);
            current_dp_mut(b).set_ratchet_supported(false);
        }
        current_dp_mut(a).pin_early_keepalive(u64::MAX);
        current_dp_mut(b).pin_early_keepalive(u64::MAX);
    };
    for t in (2..=minutes * 60).map(|s| s * 1_000) {
        pin(&mut a, &mut b);
        for (from_a, d) in std::mem::take(&mut wire) {
            let back = if from_a {
                udp_of(b.on_udp(ep_a, &d.bytes, t))
            } else {
                udp_of(a.on_udp(ep_b, &d.bytes, t))
            };
            wire.extend(back.into_iter().map(|e| (!from_a, e)));
        }
        pin(&mut a, &mut b);
        if t % IDLE_RUN_REKEY_MS == 0 {
            match &mut a.peers[0].state {
                PeerSessionState::Established(epochs) => epochs.trigger_rekey(),
                _ => panic!("not established"),
            }
            a.wake_peer(0);
        }
        if let Some(out) = a.tick(t) {
            wire.extend(out.iter().map(|d| (true, d.clone())));
        }
        if let Some(out) = b.tick(t) {
            wire.extend(out.iter().map(|d| (false, d.clone())));
        }
        pin(&mut a, &mut b);
        for (_, d) in &wire {
            let first = d.bytes.first().copied();
            if first == Some(PacketType::HandshakeInit as u8)
                || first == Some(PacketType::HandshakeResp as u8)
                || first == Some(u8::from(PacketType::HandshakeFrag))
            {
                handshakes += 1;
            } else {
                datagrams += 1;
            }
        }
        // Epochs are rekeyed IDLE_RUN_REKEY_MS apart, a few handshake
        // datagrams each: fail at once on a rekey storm rather than
        // simulating the rest of it.
        let most = usize::try_from(8 * (t / IDLE_RUN_REKEY_MS + 1)).unwrap_or(usize::MAX);
        assert!(
            handshakes <= most,
            "{handshakes} handshake datagrams by {t} ms"
        );
        for (side, pm) in [(true, &a), (false, &b)] {
            let dp = current_dp(pm);
            let step = steps.entry((side, dp.conn_tag())).or_insert(0);
            *step = (*step).max(dp.session().send_step());
        }
    }
    IdleRun {
        datagrams,
        handshakes,
        key_changes: steps.values().sum(),
        max_step: steps.values().copied().max().unwrap_or(0),
        epochs: steps.len() / 2,
        a,
        b,
        ep_a,
        ep_b,
    }
}

/// Both ways, one data packet each opens at the other end.
fn assert_data_both_ways(run: &mut IdleRun, t: u64) {
    for (from_a, now) in [(true, t), (false, t + 10)] {
        let (from, to, ep) = if from_a {
            (&mut run.a, &mut run.b, run.ep_a)
        } else {
            (&mut run.b, &mut run.a, run.ep_b)
        };
        let dgs: Vec<Vec<u8>> = from
            .on_tun(&dummy_tun_pkt(), now)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        assert!(!dgs.is_empty());
        assert!(
            dgs.iter().any(|dg| delivers(&to.on_udp(ep, dg, now + 1))),
            "data delivers from {}",
            if from_a { "a" } else { "b" }
        );
    }
}

/// R4: an idle pair steps its keys for 30 minutes without sending a datagram
/// more than one that never ratchets. A full rekey every 9 idle minutes
/// starts an epoch back at step 0, so what counts is key changes over all of
/// them.
#[test]
fn idle_pair_ratchets_for_30_minutes_without_extra_packets() {
    let mut on = idle_run(true, 30);
    let off = idle_run(false, 30);
    eprintln!(
        "ratchet: {} datagrams, {} handshake, {} key changes, max step {}, {} epochs; \
         plain: {} datagrams, {} handshake, {} epochs",
        on.datagrams,
        on.handshakes,
        on.key_changes,
        on.max_step,
        on.epochs,
        off.datagrams,
        off.handshakes,
        off.epochs
    );
    assert!(on.key_changes >= 12, "key changes {}", on.key_changes);
    assert!(on.max_step >= 4, "max step {}", on.max_step);
    assert_eq!(off.key_changes, 0);
    // Both runs rekey at the same times (see `idle_run`), so ratcheting may
    // not change a single count.
    assert_eq!((on.epochs, off.epochs), (4, 4));
    assert_eq!(on.handshakes, off.handshakes);
    assert_eq!(on.datagrams, off.datagrams);
    assert_data_both_ways(&mut on, 31 * 60_000);
}

/// R4 (c), exactly: within one epoch (a data-carrying epoch is rekeyed after
/// 8 minutes at the soonest) Capabilities frames take the place of idle
/// keepalives, so ratcheting adds not one datagram.
#[test]
fn ratcheting_adds_no_datagrams_within_an_epoch() {
    for _ in 0..5 {
        let on = idle_run(true, 7);
        let off = idle_run(false, 7);
        assert_eq!((on.epochs, off.epochs), (1, 1));
        assert_eq!(on.handshakes + off.handshakes, 0);
        assert!(on.max_step >= 3, "it did ratchet: {}", on.max_step);
        assert_eq!(on.datagrams, off.datagrams);
    }
}

/// Nor does ratcheting add to the first keepalives after traffic stops, which
/// come sooner: the exchange of `Capabilities` is over by then, or takes the
/// place of one.
#[test]
fn ratcheting_adds_no_early_keepalives() {
    let keepalives = |ratchet: bool| {
        let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX);
        for dg in a.on_tun(&dummy_tun_pkt(), 1).to_vec() {
            assert!(delivers(&b.on_udp(ep_a, &dg.bytes, 1)));
        }
        let mut sent = [0, 0];
        for t in (10..60_000).step_by(10) {
            for pm in [&mut a, &mut b] {
                current_dp_mut(pm).set_ratchet_supported(ratchet);
                current_dp_mut(pm).pin_early_keepalive(1_000);
            }
            for from_a in [true, false] {
                let (from, to, ep) = if from_a {
                    (&mut a, &mut b, ep_a)
                } else {
                    (&mut b, &mut a, ep_b)
                };
                for d in from.tick(t).unwrap_or_default().to_vec() {
                    // Not the MTU probes, nor what goes out before it is idle.
                    if t >= 2_100 && d.bytes.len() < 1_000 {
                        sent[usize::from(from_a)] += 1;
                    }
                    for back in udp_of(to.on_udp(ep, &d.bytes, t)) {
                        let _ = from.on_udp(if from_a { ep_b } else { ep_a }, &back.bytes, t);
                    }
                }
            }
        }
        assert_eq!(current_dp(&a).peer_acked(), ratchet);
        sent
    };
    let plain = keepalives(false);
    assert!(plain.iter().all(|n| (4..=6).contains(n)), "{plain:?}");
    assert_eq!(keepalives(true), plain);
}

/// Every shard of both nodes steps together, and a packet sealed on any shard
/// opens on any shard of the other node.
#[test]
fn sharded_pair_steps_in_lockstep() {
    let mut pair = ShardedPair::new(4);
    for t in [10, 11, 12, 13] {
        let ShardedPair { a, b, ep_a, ep_b } = &mut pair;
        tick_into(&mut a[0], &mut b[0], *ep_a, t);
        tick_into(&mut b[0], &mut a[0], *ep_b, t);
        pair.sync(t);
    }
    let interval = crate::epoch::rekey_interval_for(
        crate::dataplane::RATCHET_MS,
        current_dp(&pair.a[0]).conn_tag(),
    );
    for pm in pair.a.iter_mut().chain(pair.b.iter_mut()) {
        assert!(current_dp(pm).peer_ratchets());
    }
    // Shard 0 steps with every shard's tick; the others only tick.
    for n in 1..=3u64 {
        let t = n * interval + 1_000;
        for pm in pair.a.iter_mut().chain(pair.b.iter_mut()) {
            let _ = pm.tick(t);
        }
        for pm in pair.a.iter().chain(pair.b.iter()) {
            let dp = current_dp(pm);
            assert_eq!(dp.session().send_step(), n);
            assert_eq!(dp.session().recv_step(), n);
            assert_eq!(dp.ctrl_codec.send_step(), n);
            assert_eq!(dp.ctrl_codec.recv_step(), n);
        }
    }
    // A packet is delivered once across shards (they share replay state), so
    // each pair of shards gets a packet of its own.
    let t = 3 * interval + 2_000;
    for sender in 0..4 {
        for receiver in 0..4 {
            let data = pair.a[sender].on_tun(&dummy_tun_pkt(), t)[0].bytes.clone();
            assert!(
                delivers(&pair.b[receiver].on_udp(pair.ep_a, &data, t + 1)),
                "a{sender} -> b{receiver}"
            );
            let data = pair.b[sender].on_tun(&dummy_tun_pkt(), t)[0].bytes.clone();
            assert!(
                delivers(&pair.a[receiver].on_udp(pair.ep_b, &data, t + 1)),
                "b{sender} -> a{receiver}"
            );
        }
    }
}

/// A full rekey starts its epoch at step 0 whatever step the old one reached.
#[test]
fn ratchet_resets_on_full_rekey() {
    let (mut a, mut b, ep_a, ep_b, kp_b) = ratcheting_pm_pair();
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let t = 2 * interval + 1_000;
    let _ = a.tick(t);
    let _ = b.tick(t);
    assert_eq!(current_dp(&a).session().send_step(), 2);
    let old = established_tag(&a, 0);

    let peer_hex: String = kp_b.public.iter().map(|b| format!("{b:02x}")).collect();
    a.trigger_rekey(&peer_hex, t + 10).expect("rekey");
    let inits = a.drain_tick_egress();
    let mut resp = Vec::new();
    for init in &inits {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, t + 11)));
    }
    let _ = a.on_udp(ep_b, &resp[0], t + 12);
    let data: Vec<Vec<u8>> = a
        .on_tun(&dummy_tun_pkt(), t + 13)
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    for dg in &data {
        let _ = b.on_udp(ep_a, dg, t + 14);
    }
    assert_ne!(established_tag(&a, 0), old);
    assert_eq!(established_tag(&a, 0), established_tag(&b, 0));
    for pm in [&a, &b] {
        let dp = current_dp(pm);
        assert_eq!(dp.session().send_step(), 0);
        assert_eq!(dp.session().recv_step(), 0);
        assert_eq!(dp.ctrl_codec.send_step(), 0);
        assert_eq!(dp.ctrl_codec.recv_step(), 0);
    }
}

/// The phase bits datagrams carry on the wire, one per distinct counter:
/// data in the clear counter the socket filter reads, `Control` big-endian
/// after the type byte, `EncryptedControl` little-endian there.
fn wire_phases(dgs: &[Vec<u8>]) -> Vec<bool> {
    let mut counters: Vec<u64> = dgs
        .iter()
        .filter_map(|dg| {
            let at = yip_io::reuseport::COUNTER_OFFSET;
            let eight = |from: usize| -> [u8; 8] { dg[from..from + 8].try_into().unwrap() };
            match dg[0] {
                t if t == PacketType::Data as u8 || t == PacketType::SteeredData as u8 => {
                    Some(u64::from_be_bytes(eight(at)))
                }
                t if t == PacketType::Control as u8 => Some(u64::from_be_bytes(eight(1))),
                t if t == PacketType::EncryptedControl as u8 => Some(u64::from_le_bytes(eight(1))),
                _ => None,
            }
        })
        .collect();
    counters.dedup();
    counters
        .iter()
        .map(|c| c & yip_crypto::PHASE_BIT != 0)
        .collect()
}

/// An older peer never sends `Capabilities`, so the newer side never steps:
/// its phase bit stays 0 and data keeps flowing both ways through five
/// ratchet intervals.
#[test]
fn legacy_peer_never_ratchets_and_keeps_working() {
    // No rekey in the run, so pinning b once holds for the whole epoch.
    let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX);
    current_dp_mut(&mut b).set_ratchet_supported(false);
    let created = match &a.peers[0].state {
        PeerSessionState::Established(epochs) => epochs.current_created_ms(),
        _ => panic!("not established"),
    };
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let mut t = created + 1;
    for n in 1..=5u64 {
        let end = created + n * interval + 1_000;
        while t < end {
            tick_into(&mut a, &mut b, ep_a, t);
            tick_into(&mut b, &mut a, ep_b, t);
            t += 1_000;
        }
        for pm in [&a, &b] {
            let dp = current_dp(pm);
            assert!(!dp.peer_ratchets(), "interval {n}");
            // The phase bit is the step's low bit, so step 0 means bit 0.
            assert_eq!(dp.session().send_step(), 0, "interval {n}");
            assert_eq!(dp.session().recv_step(), 0, "interval {n}");
            assert_eq!(dp.ctrl_codec.send_step(), 0, "interval {n}");
        }
        for (from_a, now) in [(true, t), (false, t + 10)] {
            let (from, to, ep) = if from_a {
                (&mut a, &mut b, ep_a)
            } else {
                (&mut b, &mut a, ep_b)
            };
            let dgs: Vec<Vec<u8>> = from
                .on_tun(&dummy_tun_pkt(), now)
                .iter()
                .map(|d| d.bytes.clone())
                .collect();
            assert!(!dgs.is_empty());
            if from_a {
                assert_eq!(wire_phases(&dgs), [false], "interval {n}");
            }
            assert!(
                dgs.iter().any(|dg| delivers(&to.on_udp(ep, dg, now + 1))),
                "interval {n}: data from {}",
                if from_a { "a" } else { "b" }
            );
        }
        // And what a sends on its own: feedback and keepalives.
        let control: Vec<Vec<u8>> = a
            .tick(t + 20)
            .map(|out| out.iter().map(|d| d.bytes.clone()).collect())
            .unwrap_or_default();
        assert!(!wire_phases(&control).contains(&true), "interval {n}");
        t += 20;
    }
}

fn rekey_forced(pm: &PeerManager) -> bool {
    match &pm.peers[0].state {
        PeerSessionState::Established(epochs) => epochs.is_rekey_forced(),
        _ => panic!("not established"),
    }
}

/// C1 (R10 a): b's step clock falls behind a's by more than the grace (b was
/// suspended, say). Across a's next boundary nothing opens either way; the
/// failures ask for a new handshake, and the pair carries data again on a new
/// epoch whose clocks start together.
#[test]
fn desynced_step_clocks_heal_with_a_rekey() {
    let (mut a, mut b, ep_a, ep_b, _) = ratcheting_pm_pair();
    let old = established_tag(&a, 0);
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let ahead = crate::dataplane::PHASE_GRACE_MS + 30_000;
    let mut wire: Vec<(bool, EgressDatagram)> = Vec::new();
    let mut healed_at = None;
    // b's clock, a second at a time; a's runs `ahead` of it.
    for tb in (1..=2 * interval / 1_000).map(|s| s * 1_000) {
        let ta = tb + ahead;
        wire.extend(
            a.on_tun(&dummy_tun_pkt(), ta)
                .iter()
                .map(|d| (true, d.clone())),
        );
        wire.extend(
            b.on_tun(&dummy_tun_pkt(), tb)
                .iter()
                .map(|d| (false, d.clone())),
        );
        for _ in 0..4 {
            for (from_a, d) in std::mem::take(&mut wire) {
                let back = if from_a {
                    udp_of(b.on_udp(ep_a, &d.bytes, tb))
                } else {
                    udp_of(a.on_udp(ep_b, &d.bytes, ta))
                };
                wire.extend(back.into_iter().map(|e| (!from_a, e)));
            }
        }
        if let Some(out) = a.tick(ta) {
            wire.extend(out.iter().map(|d| (true, d.clone())));
        }
        if let Some(out) = b.tick(tb) {
            wire.extend(out.iter().map(|d| (false, d.clone())));
        }
        let (ta_tag, tb_tag) = (established_tag(&a, 0), established_tag(&b, 0));
        if ta_tag != old && ta_tag == tb_tag && healed_at.is_none() {
            healed_at = Some(tb);
        }
    }
    let healed_at = healed_at.expect("a new epoch");
    assert!(
        healed_at < interval,
        "healed at {healed_at} ms, a's boundary at {} ms on b's clock",
        interval - ahead
    );
    let mut run = IdleRun {
        datagrams: 0,
        handshakes: 0,
        key_changes: 0,
        max_step: 0,
        epochs: 0,
        a,
        b,
        ep_a,
        ep_b,
    };
    let tb = 2 * interval + 1_000;
    let _ = run.a.tick(tb + ahead);
    let _ = run.b.tick(tb);
    for (from_a, t_from, t_to) in [(true, tb + ahead, tb), (false, tb, tb + ahead)] {
        let (from, to, ep) = if from_a {
            (&mut run.a, &mut run.b, run.ep_a)
        } else {
            (&mut run.b, &mut run.a, run.ep_b)
        };
        let dgs: Vec<Vec<u8>> = from
            .on_tun(&dummy_tun_pkt(), t_from)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        assert!(
            dgs.iter().any(|dg| delivers(&to.on_udp(ep, dg, t_to))),
            "data delivers from {}",
            if from_a { "a" } else { "b" }
        );
    }
}

/// A worker shard that finds the step clocks out of line asks shard 0, which
/// alone rekeys, to do so.
#[test]
fn a_worker_shard_asks_shard_0_to_rekey_a_desynced_peer() {
    let mut pair = ShardedPair::new(2);
    for t in [10, 11, 12, 13] {
        let ShardedPair { a, b, ep_a, ep_b } = &mut pair;
        tick_into(&mut a[0], &mut b[0], *ep_a, t);
        tick_into(&mut b[0], &mut a[0], *ep_b, t);
        pair.sync(t);
    }
    let interval = crate::epoch::rekey_interval_for(
        crate::dataplane::RATCHET_MS,
        current_dp(&pair.a[0]).conn_tag(),
    );
    let ahead = crate::dataplane::PHASE_GRACE_MS + 30_000;
    let t0 = interval - ahead;
    let _ = pair.a[1].tick(t0 + ahead);
    for tb in [t0, t0 + 1_000, t0 + 2_000] {
        let data = pair.a[1].on_tun(&dummy_tun_pkt(), tb + ahead)[0]
            .bytes
            .clone();
        assert!(!delivers(&pair.b[1].on_udp(pair.ep_a, &data, tb)));
    }
    assert!(!rekey_forced(&pair.b[0]) && !rekey_forced(&pair.b[1]));
    pair.sync(t0 + 2_000);
    assert!(rekey_forced(&pair.b[0]), "shard 0 rekeys");
    assert!(!rekey_forced(&pair.b[1]), "only shard 0 rekeys");
}

/// Shard 0 rekeys only the epoch a worker shard found out of line: one that
/// has been replaced since is left alone.
#[test]
fn a_rekey_request_for_a_replaced_epoch_is_ignored() {
    let mut pair = ShardedPair::new(2);
    let peer_pk = pair.b[0].peers[0].pubkey;
    let tag = ShardedPair::tag(&pair.b[0]);
    pair.b[0].force_shard_rekey(&peer_pk, tag ^ 1, 1_000);
    assert!(!rekey_forced(&pair.b[0]));
    pair.b[1].force_shard_rekey(&peer_pk, tag, 1_000);
    assert!(!rekey_forced(&pair.b[1]), "a worker shard never rekeys");
    pair.b[0].force_shard_rekey(&peer_pk, tag, 1_000);
    assert!(rekey_forced(&pair.b[0]));
    // Not again within the gap, even when asked anew.
    if let PeerSessionState::Established(epochs) = &mut pair.b[0].peers[0].state {
        epochs.force_rekey = false;
    }
    let gap = crate::epoch::DESYNC_REKEY_GAP_MS;
    pair.b[0].force_shard_rekey(&peer_pk, tag, 1_000 + gap - 1);
    assert!(!rekey_forced(&pair.b[0]), "within the gap");
    // Held, not lost: shard 0's first tick after the gap starts the rekey.
    let _ = pair.b[0].tick(1_000 + gap);
    match &pair.b[0].peers[0].state {
        PeerSessionState::Established(epochs) => {
            assert!(epochs.rekey.is_some(), "after it");
        }
        _ => panic!("not established"),
    }
}

/// I-N1: a peer reached through the relay counts failed opens as a direct
/// one does, so a desync forces a rekey there too.
#[test]
fn desynced_relayed_peer_forces_a_rekey() {
    let kp_a = generate_keypair();
    let kp_b = generate_keypair();
    let cfg = |public_key, endpoint: &str| PeerConfig {
        public_key,
        endpoint: Some(endpoint.parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let ep_a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let (mut pm_a, _) = pm_with_mock_rdv(&kp_a, &[cfg(kp_b.public, "10.0.0.2:2000")]);
    let (mut pm_b, _) = pm_with_mock_rdv(&kp_b, &[cfg(kp_a.public, "10.0.0.1:1000")]);
    for kp in [&kp_a, &kp_b] {
        peer_test_key_registry()
            .lock()
            .unwrap()
            .insert(kp.public, (kp.private, [0xAB; 32]));
    }
    let init = single_handshake(pm_a.on_tun(&dummy_tun_pkt(), 0));
    let resp = resp_bytes(&pm_b.on_udp(ep_a, &init, 0));
    pm_a.on_udp(ep_b, &resp[0], 0);
    assert!(established_tag(&pm_b, 0).is_some());
    if let PeerSessionState::Established(epochs) = &mut pm_b.peers[0].state {
        epochs.current_mut().settle_capabilities();
    }
    // Packets that reach the AEAD and fail, through the relay, over 2 s.
    for (i, t) in [1_000u64, 2_000, 3_000].into_iter().enumerate() {
        let mut junk = vec![PacketType::Control as u8];
        junk.extend_from_slice(&(i as u64 + 1).to_be_bytes());
        junk.extend_from_slice(&[0x5a; 40]);
        let relayed = wrap_relay_deliver(&pm_b, &junk);
        let _ = pm_b.on_udp(mock_server(), &relayed, t);
    }
    assert!(rekey_forced(&pm_b));
}

thread_local! {
    /// What [`b_suspended`] reports, per test thread.
    static B_SUSPENDED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A stand-in for `yip_io::clock::suspended_ms` that a test sets.
fn b_suspended() -> u64 {
    B_SUSPENDED.with(std::cell::Cell::get)
}

/// One data packet each way at `ta` on a's clock, `tb` on b's: whether both
/// open.
fn data_both_ways(
    a: &mut PeerManager,
    b: &mut PeerManager,
    ep_a: SocketAddr,
    ep_b: SocketAddr,
    ta: u64,
    tb: u64,
) -> bool {
    let to_b: Vec<Vec<u8>> = a
        .on_tun(&dummy_tun_pkt(), ta)
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    let at_b = to_b.iter().any(|dg| delivers(&b.on_udp(ep_a, dg, tb)));
    let to_a: Vec<Vec<u8>> = b
        .on_tun(&dummy_tun_pkt(), tb)
        .iter()
        .map(|d| d.bytes.clone())
        .collect();
    let at_a = to_a.iter().any(|dg| delivers(&a.on_udp(ep_b, dg, ta)));
    at_b && at_a
}

/// C1 (R10 b): b is suspended for longer than the grace. Its clock stops
/// while a's runs on; from its next tick on, b's key steps count the time
/// suspended, so the pair keeps carrying data across boundaries without a
/// handshake.
#[test]
fn a_suspended_node_keeps_its_steps_in_line() {
    let (mut a, mut b, ep_a, ep_b, _) = ratcheting_pm_pair();
    b.suspend_clock = b_suspended;
    let tag = established_tag(&a, 0);
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let suspended = crate::dataplane::PHASE_GRACE_MS + 30_000;
    // b sleeps from 1 s to `suspended` + 1 s on a's clock.
    B_SUSPENDED.with(|s| s.set(suspended));
    for ta in (suspended + 2_000..3 * interval).step_by(1_000) {
        let tb = ta - suspended;
        let _ = a.tick(ta);
        let _ = b.tick(tb);
        assert!(
            data_both_ways(&mut a, &mut b, ep_a, ep_b, ta, tb),
            "at {ta}"
        );
    }
    assert_eq!(current_dp(&a).session().send_step(), 2);
    assert_eq!(current_dp(&b).session().send_step(), 2);
    assert_eq!(established_tag(&a, 0), tag, "no handshake needed");
}

/// An epoch that begins after a suspend counts its steps from its own start:
/// the time suspended before it moves none of them.
#[test]
fn an_epoch_begun_after_a_suspend_starts_at_step_0() {
    let (mut a, mut b, ep_a, ep_b, kp_b) = ratcheting_pm_pair();
    b.suspend_clock = b_suspended;
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let suspended = 10 * interval;
    B_SUSPENDED.with(|s| s.set(suspended));
    let ta = suspended + 2_000;
    let tb = ta - suspended;
    let _ = a.tick(ta);
    let _ = b.tick(tb);
    let old = established_tag(&a, 0);
    let peer_hex: String = kp_b.public.iter().map(|b| format!("{b:02x}")).collect();
    a.trigger_rekey(&peer_hex, ta).expect("rekey");
    let inits = a.drain_tick_egress();
    let mut resp = Vec::new();
    for init in &inits {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, tb + 1)));
    }
    let _ = a.on_udp(ep_b, &resp[0], ta + 2);
    assert!(data_both_ways(&mut a, &mut b, ep_a, ep_b, ta + 3, tb + 3));
    assert_ne!(established_tag(&a, 0), old);
    assert_eq!(established_tag(&a, 0), established_tag(&b, 0));
    assert_eq!(current_dp(&b).ratchet_step(tb + 3), 0);
    // The new epoch's capabilities, then across its first two boundaries.
    for dt in [10, 20, 30, 40] {
        let to_b: Vec<Vec<u8>> = a
            .tick(ta + dt)
            .map(|out| out.iter().map(|d| d.bytes.clone()).collect())
            .unwrap_or_default();
        for dg in &to_b {
            let _ = b.on_udp(ep_a, dg, tb + dt);
        }
        let to_a: Vec<Vec<u8>> = b
            .tick(tb + dt)
            .map(|out| out.iter().map(|d| d.bytes.clone()).collect())
            .unwrap_or_default();
        for dg in &to_a {
            let _ = a.on_udp(ep_b, dg, ta + dt);
        }
    }
    assert!(current_dp(&a).peer_ratchets() && current_dp(&b).peer_ratchets());
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    // Then b sleeps again, past the grace, before the second boundary.
    let again = crate::dataplane::PHASE_GRACE_MS + 30_000;
    for step in 1..=2 {
        let dt = step * interval + 1_000;
        let lag = if step == 2 {
            B_SUSPENDED.with(|s| s.set(suspended + again));
            again
        } else {
            0
        };
        let _ = a.tick(ta + dt);
        let _ = b.tick(tb + dt - lag);
        assert_eq!(current_dp(&a).session().send_step(), step);
        assert_eq!(current_dp(&b).session().send_step(), step);
        assert!(data_both_ways(
            &mut a,
            &mut b,
            ep_a,
            ep_b,
            ta + dt,
            tb + dt - lag
        ));
    }
}

/// The first thing a node hears after a long sleep may be the peer's rekey
/// Init, before its own next tick. The epoch it builds then must count the
/// sleep already, or the next tick would push the whole of it in as steps.
#[test]
fn an_epoch_built_before_the_first_tick_after_a_suspend_starts_at_step_0() {
    let (mut a, mut b, ep_a, ep_b, kp_b) = ratcheting_pm_pair();
    b.suspend_clock = b_suspended;
    let _ = b.tick(50);
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let suspended = 10 * interval;
    B_SUSPENDED.with(|s| s.set(suspended));
    let ta = suspended + 2_000;
    let tb = ta - suspended;
    let _ = a.tick(ta);
    let peer_hex: String = kp_b.public.iter().map(|b| format!("{b:02x}")).collect();
    a.trigger_rekey(&peer_hex, ta).expect("rekey");
    let inits = a.drain_tick_egress();
    let mut resp = Vec::new();
    // No tick on b between its sleep and the Init.
    for init in &inits {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, tb + 1)));
    }
    let _ = a.on_udp(ep_b, &resp[0], ta + 2);
    assert!(data_both_ways(&mut a, &mut b, ep_a, ep_b, ta + 3, tb + 3));
    let _ = b.tick(tb + 4);
    assert_eq!(current_dp(&b).ratchet_step(tb + 4), 0);
    for dt in [10, 20, 30, 40] {
        let to_b: Vec<Vec<u8>> = a
            .tick(ta + dt)
            .map(|out| out.iter().map(|d| d.bytes.clone()).collect())
            .unwrap_or_default();
        for dg in &to_b {
            let _ = b.on_udp(ep_a, dg, tb + dt);
        }
        let to_a: Vec<Vec<u8>> = b
            .tick(tb + dt)
            .map(|out| out.iter().map(|d| d.bytes.clone()).collect())
            .unwrap_or_default();
        for dg in &to_a {
            let _ = a.on_udp(ep_b, dg, ta + dt);
        }
    }
    assert!(current_dp(&b).peer_ratchets());
    assert_eq!(current_dp(&b).ratchet_step(tb + 50), 0);
    let interval =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&a).conn_tag());
    let dt = interval + 1_000;
    let _ = a.tick(ta + dt);
    let _ = b.tick(tb + dt);
    assert_eq!(current_dp(&b).session().send_step(), 1);
    assert!(data_both_ways(&mut a, &mut b, ep_a, ep_b, ta + dt, tb + dt));
}

/// The replay state of a session's first epoch suits a peer of any shard
/// count; a rekey sizes the next for the count the peer said, so a
/// single-shard peer's session keeps one small window (#390).
#[test]
fn a_rekey_sizes_the_replay_for_the_peers_shards() {
    let (a0, b0, ..) = established_pm_pair(u64::MAX);
    let first = current_dp(&b0).replay_heap_bytes();
    drop((a0, b0));
    let (a, b, ..) = exchange_then_rekey(5_000);
    for pm in [&a, &b] {
        let bytes = current_dp(pm).replay_heap_bytes();
        assert!(bytes * 50 < first, "{bytes} of {first}");
    }
}

/// A peer that never said its shard count gets the layout that suits any.
#[test]
fn a_rekey_with_a_peer_that_never_said_keeps_the_full_replay() {
    let (mut a, mut b, ep_a, ep_b, _, kp_b) = established_pm_pair(u64::MAX);
    let first = current_dp(&b).replay_heap_bytes();
    current_dp_mut(&mut a).set_ratchet_supported(false);
    for t in [10, 20, 30, 40] {
        tick_into(&mut a, &mut b, ep_a, t);
        tick_into(&mut b, &mut a, ep_b, t);
    }
    assert_eq!(current_dp(&b).peer_shard_count(), None);
    let peer_hex: String = kp_b.public.iter().map(|b| format!("{b:02x}")).collect();
    a.trigger_rekey(&peer_hex, 5_000).expect("rekey");
    let inits = a.drain_tick_egress();
    for init in &inits {
        let _ = b.on_udp(ep_a, &init.bytes, 5_001);
    }
    let next = match &mut b.peers[0].state {
        PeerSessionState::Established(epochs) => epochs
            .next_mut()
            .expect("b holds the next epoch")
            .replay_heap_bytes(),
        _ => panic!("not established"),
    };
    assert_eq!(next, first);
}

/// Sized at a rekey, a sharded daemon's new epoch is one set of replay windows
/// on every shard: a packet accepted on one is refused on all.
#[test]
fn a_sized_rekey_gives_every_shard_the_same_replay_windows() {
    let mut pair = ShardedPair::new(4);
    for t in [10, 20, 30, 40] {
        tick_into(&mut pair.a[0], &mut pair.b[0], pair.ep_a, t);
        tick_into(&mut pair.b[0], &mut pair.a[0], pair.ep_b, t);
        pair.sync(t);
    }
    assert_eq!(current_dp(&pair.b[0]).peer_shard_count(), Some(4));
    let first = current_dp(&pair.a[0]).replay_heap_bytes();
    let peer_hex: String = pair.a[0].peers[0]
        .pubkey
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    pair.a[0].trigger_rekey(&peer_hex, 1_000).expect("rekey");
    let inits: Vec<_> = pair.a[0].drain_tick_egress();
    let mut resp = Vec::new();
    for init in &inits {
        resp.extend(resp_bytes(&pair.b[0].on_udp(pair.ep_a, &init.bytes, 1_001)));
    }
    pair.sync(1_001);
    let _ = pair.a[0].on_udp(pair.ep_b, &resp[0], 1_002);
    pair.sync(1_002);
    let data = pair.a[2].on_tun(&dummy_tun_pkt(), 1_003)[0].bytes.clone();
    assert!(delivers(&pair.b[3].on_udp(pair.ep_a, &data, 1_004)));
    pair.sync(1_004);

    for side in [&pair.a, &pair.b] {
        let zero = current_dp(&side[0]);
        assert!(zero.replay_heap_bytes() * 10 < first, "sized for 4 shards");
        for pm in side.iter() {
            assert!(current_dp(pm).session().shares_replay_with(zero.session()));
        }
    }
    for shard in 0..4 {
        assert!(!delivers(&pair.b[shard].on_udp(pair.ep_a, &data, 1_005)));
    }
}

#[test]
fn drop_session_single_shard_does_not_emit_shard_msg() {
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    assert_eq!(pm.num_shards, 1);
    assert_eq!(pm.shard_id, 0);
    pm.drop_session(0, 200);
    assert_eq!(
        pm.drain_shard_msgs().len(),
        0,
        "single-shard drop_session must not queue SessionDropped"
    );
}

#[test]
fn jitter_helpers_schedule_data_and_steered_data_but_not_handshake() {
    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    pm.set_traffic_defense(crate::peer_manager::TrafficDefenseConfig {
        jitter_max_ms: 50,
        ..Default::default()
    });

    // Unobfuscated jitter: Data and SteeredData are eligible for scheduling;
    // HandshakeInit must never be delayed.
    let mut delayed_data = false;
    let mut delayed_steered = false;
    for step in 0..32u64 {
        let now = 1000 + step * 100;
        let mut dgs = vec![
            EgressDatagram {
                fate: 0,
                dst: ep,
                bytes: vec![crate::handshake::PacketType::Data as u8, 1, 2, 3],
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: ep,
                bytes: vec![crate::handshake::PacketType::SteeredData as u8, 1, 2, 3],
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: ep,
                bytes: vec![crate::handshake::PacketType::HandshakeInit as u8, 1, 2, 3],
                df_clear: false,
            },
        ];
        pm.jitter_unobfuscated_egress(&mut dgs, now);
        assert!(
            dgs.iter()
                .any(|d| d.bytes[0] == crate::handshake::PacketType::HandshakeInit as u8),
            "HandshakeInit must be sent immediately"
        );
        if !dgs
            .iter()
            .any(|d| d.bytes[0] == crate::handshake::PacketType::Data as u8)
        {
            delayed_data = true;
        }
        if !dgs
            .iter()
            .any(|d| d.bytes[0] == crate::handshake::PacketType::SteeredData as u8)
        {
            delayed_steered = true;
        }
        pm.scheduled_egress.clear();
    }
    assert!(delayed_data, "Data datagram should be jitter-scheduled");
    assert!(
        delayed_steered,
        "SteeredData datagram should be jitter-scheduled"
    );

    // Obfuscated jitter: SteeredData must also be treated as data.
    pm.set_obf_psk(Some([0xAA; 32]));
    let mut obf_steered_delayed = false;
    for step in 0..32u64 {
        let now = 5000 + step * 100;
        let mut dgs = vec![EgressDatagram {
            fate: 0,
            dst: ep,
            bytes: vec![crate::handshake::PacketType::SteeredData as u8, 1, 2, 3],
            df_clear: false,
        }];
        pm.obf_egress_with_jitter(&mut dgs, now);
        if dgs.is_empty() && !pm.scheduled_egress.is_empty() {
            obf_steered_delayed = true;
            break;
        }
        pm.scheduled_egress.clear();
    }
    assert!(
        obf_steered_delayed,
        "obfuscated SteeredData must be jitter-scheduled"
    );
}

#[test]
fn route_tun_index_ipv4_single_peer_with_membership_and_no_v4_routes() {
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    pm.set_has_membership(true);
    let mut pkt = vec![0x45, 0x00, 0x00, 0x28];
    pkt.extend_from_slice(&[0u8; 12]);
    pkt.extend_from_slice(&[10, 77, 0, 2]);
    pkt.resize(40, 0);
    // With has_membership=true, single peer, and no IPv4 routes configured, fallback routes to peer 0.
    assert_eq!(pm.route_tun_index(&pkt), Some(0));
    // Once any IPv4 route is configured, an unmatched IPv4 dst must NOT fall back to peer 0.
    let mut allowed = std::collections::HashMap::new();
    allowed.insert([2u8; 32], vec![(std::net::Ipv4Addr::new(10, 88, 0, 2), 32)]);
    pm.set_peer_allowed_ips(allowed);
    assert_eq!(pm.route_tun_index(&pkt), None);
}

#[test]
fn is_shard0_control_datagram_obf_types_rdv_and_roam_budget() {
    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    let rdv: SocketAddr = "10.0.0.99:51821".parse().unwrap();
    pm.set_rdv_server_addrs(vec![rdv]);
    assert!(pm.is_shard0_control_datagram(rdv, &[0xFF, 0, 1]));

    let psk = [0x55u8; 32];
    pm.set_obf_psk(Some(psk));
    let net_key = pm.obf_key.unwrap();
    let sess_key = [0x77u8; 16];
    pm.peers[0].session_obf_key = Some(sess_key);

    // Known peer at `ep`: Data, SteeredData, Control -> false; EncryptedControl, Gossip -> true.
    for ptype in [
        crate::handshake::PacketType::Data as u8,
        crate::handshake::PacketType::SteeredData as u8,
        crate::handshake::PacketType::Control as u8,
    ] {
        let obf = yip_obf::obfuscate(&sess_key, ptype, &[1, 2, 3, 4], 0).unwrap();
        assert!(
            !pm.is_shard0_control_datagram(ep, &obf),
            "ptype {ptype} must stay on worker shard"
        );
    }
    for ptype in [
        crate::handshake::PacketType::EncryptedControl as u8,
        crate::handshake::PacketType::Gossip as u8,
    ] {
        let obf = yip_obf::obfuscate(&sess_key, ptype, &[1, 2, 3, 4], 0).unwrap();
        assert!(
            pm.is_shard0_control_datagram(ep, &obf),
            "ptype {ptype} must forward to shard 0"
        );
    }

    // Network-key JUNK_TYPE -> false (kills == -> != on JUNK_TYPE check).
    let junk = yip_obf::obfuscate(&net_key, yip_obf::JUNK_TYPE, &[0; 16], 0).unwrap();
    assert!(!pm.is_shard0_control_datagram("10.9.9.9:9999".parse().unwrap(), &junk));
    // Network-key HandshakeInit -> true.
    let init = yip_obf::obfuscate(
        &net_key,
        crate::handshake::PacketType::HandshakeInit as u8,
        &[0; 16],
        0,
    )
    .unwrap();
    assert!(pm.is_shard0_control_datagram("10.9.9.9:9999".parse().unwrap(), &init));

    // Roaming budget cap (64 keys): with 65 established peers at unrelated endpoints and the
    // matching session key on peer #65, `-=` exhausts the 64-key budget and returns false
    // (kills -= -> /= on line 1029).
    let mut peers_cfg = Vec::new();
    for i in 0..65u8 {
        let mut pk = [0u8; 32];
        pk[0] = i.wrapping_add(10);
        peers_cfg.push(crate::config::PeerConfig {
            public_key: pk,
            pq_public_key: None,
            endpoint: Some(SocketAddr::from(([10, 1, 0, i.wrapping_add(1)], 5000))),
            alias: None,
            kem: None,
        });
    }
    let mut pm65 = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &peers_cfg,
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm65.set_obf_psk(Some(psk));
    for (i, peer) in pm65.peers.iter_mut().enumerate() {
        let ep_i = peer.endpoint.unwrap();
        let dp = fake_established_dataplane(0x1000 + i as u64, ep_i);
        peer.state =
            PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
        peer.session_obf_key = Some([i as u8; 16]);
    }
    let last_key = [64u8; 16];
    let obf_last = yip_obf::obfuscate(
        &last_key,
        crate::handshake::PacketType::EncryptedControl as u8,
        &[1, 2, 3, 4],
        0,
    )
    .unwrap();
    let unknown_src: SocketAddr = "10.9.9.99:9999".parse().unwrap();
    assert!(
        !pm65.is_shard0_control_datagram(unknown_src, &obf_last),
        "65th peer must not be scanned past MAX_ROAM_PEEK_KEYS=64"
    );
    // Peer #0 is within budget and MUST be found during roaming scan.
    let first_key = [0u8; 16];
    let obf_first = yip_obf::obfuscate(
        &first_key,
        crate::handshake::PacketType::EncryptedControl as u8,
        &[1, 2, 3, 4],
        0,
    )
    .unwrap();
    assert!(
        pm65.is_shard0_control_datagram(unknown_src, &obf_first),
        "1st peer must be found within MAX_ROAM_PEEK_KEYS budget"
    );
}

/// The responder still sends under the old keys until it sees confirmation.
/// A worker can open that data before the dispatcher processes the response
/// at the front of the same batch.
#[test]
fn pipeline_delivers_old_epoch_data_batched_with_a_rekey_reply_once() {
    use yip_io::pipeline::{Batch, Direction, StageWork};
    use yip_io::poll::Dispatch;

    let (mut a, mut b, ep_a, ep_b, _, kp_b) = established_pm_pair(u64::MAX);
    let old = established_tag(&a, 0);
    a.trigger_rekey(&crate::config::hex_encode(&kp_b.public), 100)
        .unwrap();
    let mut batch = Batch::new();
    for init in a.drain_tick_egress() {
        if let DispatchOut::Udp(response) = b.on_udp(ep_a, &init.bytes, 101) {
            for dg in response {
                assert!(batch.push(&dg.bytes, ep_b));
            }
        }
    }
    let data_index = batch.count;
    assert!(data_index > 0);
    let inner = dummy_tun_pkt();
    let old_data = b.on_tun(&inner, 102)[0].bytes.clone();
    assert!(batch.push(&old_data, ep_b));
    assert!(batch.push(&old_data, ep_b));
    Dispatch::prepare_inbound_batch(&mut a, &mut batch);
    crate::pipeline_work::PipelineStageWork.process(Direction::Inbound, &mut batch);
    assert_eq!(
        &batch.bufs[data_index][..inner.len()],
        inner,
        "worker opened the old packet"
    );

    let mut out = Vec::new();
    for i in 0..data_index {
        Dispatch::on_udp_batch_item(&mut a, ep_b, &mut batch, i, 103, &mut out);
    }
    assert_ne!(established_tag(&a, 0), old);
    a.idle_until_ms[0] = 1000;
    let opened = Dispatch::on_udp_batch_item(&mut a, ep_b, &mut batch, data_index, 104, &mut out);
    assert!(matches!(opened, DispatchOut::Tun(p) | DispatchOut::Both(p, _) if p == inner));
    assert_eq!(a.peers[0].last_activity_ms, 104);
    assert_eq!(a.idle_until_ms[0], 0);
    a.idle_until_ms[0] = 1000;
    let duplicate =
        Dispatch::on_udp_batch_item(&mut a, ep_b, &mut batch, data_index + 1, 105, &mut out);
    assert!(matches!(duplicate, DispatchOut::None));
    assert_eq!(a.peers[0].last_activity_ms, 104);
    assert_eq!(a.idle_until_ms[0], 1000);
    assert!(matches!(a.on_udp(ep_b, &old_data, 106), DispatchOut::None));
}

/// Reusing the peer's slot, public key, epoch number and even connection
/// tag must not admit worker output from a retired session.
#[test]
fn pipeline_rejects_a_replaced_session_with_the_same_epoch_number() {
    use yip_io::pipeline::{Batch, Direction, StageWork};
    use yip_io::poll::Dispatch;
    let (mut a, mut b, ep_a, _, _, _) = established_pm_pair(u64::MAX);
    let mut batch = Batch::new();
    assert!(batch.push(&a.on_tun(&dummy_tun_pkt(), 10)[0].bytes, ep_a));
    Dispatch::prepare_inbound_batch(&mut b, &mut batch);
    crate::pipeline_work::PipelineStageWork.process(Direction::Inbound, &mut batch);
    let tag = established_tag(&b, 0).unwrap();
    let replacement = fake_established_dataplane(tag, ep_a);
    b.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(replacement),
        11,
    )));
    let rx = b.peers[0].rx_packets;
    let mut out = Vec::new();
    assert!(matches!(
        Dispatch::on_udp_batch_item(&mut b, ep_a, &mut batch, 0, 12, &mut out),
        DispatchOut::None
    ));
    assert_eq!(b.peers[0].rx_packets, rx);
}

fn opened_data_pair(
    a: &mut PeerManager,
    b: &mut PeerManager,
    ep_a: SocketAddr,
) -> Box<yip_io::pipeline::Batch> {
    use yip_io::pipeline::{Batch, Direction, StageWork};
    use yip_io::poll::Dispatch;
    let mut batch = Batch::new();
    let inner = dummy_tun_pkt();
    for t in [10, 11] {
        assert!(batch.push(&a.on_tun(&inner, t)[0].bytes, ep_a));
    }
    Dispatch::prepare_inbound_batch(b, &mut batch);
    crate::pipeline_work::PipelineStageWork.process(Direction::Inbound, &mut batch);
    for i in 0..batch.count {
        assert_eq!(&batch.bufs[i][..inner.len()], inner, "worker opened packet");
    }
    batch
}

fn assert_worker_grace_deadline(
    b: &mut PeerManager,
    ep_a: SocketAddr,
    batch: &mut yip_io::pipeline::Batch,
    expires: u64,
) {
    use yip_io::poll::Dispatch;
    let mut out = Vec::new();
    assert!(matches!(
        Dispatch::on_udp_batch_item(b, ep_a, batch, 0, expires - 1, &mut out),
        DispatchOut::Tun(_) | DispatchOut::Both(_, _)
    ));
    assert!(matches!(
        Dispatch::on_udp_batch_item(b, ep_a, batch, 1, expires, &mut out),
        DispatchOut::None
    ));
}

/// If workers pick up a batch after promotion, the previous session's
/// packets take the normal receive path. It has the same expiry instant.
#[test]
fn pipeline_fallback_obeys_previous_deadline_before_the_retirement_tick() {
    use yip_io::pipeline::{Batch, Direction, StageWork};
    use yip_io::poll::Dispatch;
    let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX);
    let mut batch = Batch::new();
    for t in [10, 11] {
        assert!(batch.push(&a.on_tun(&dummy_tun_pkt(), t)[0].bytes, ep_a));
    }
    rekey_pair(&mut b, &mut a, ep_b, 20);
    Dispatch::prepare_inbound_batch(&mut b, &mut batch);
    crate::pipeline_work::PipelineStageWork.process(Direction::Inbound, &mut batch);
    let expires = 20 + crate::epoch::PREVIOUS_EPOCH_GRACE_MS;
    assert_worker_grace_deadline(&mut b, ep_a, &mut batch, expires);
}

#[test]
fn pipeline_refuses_a_previous_epoch_at_its_grace_deadline() {
    let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(u64::MAX);
    let mut batch = opened_data_pair(&mut a, &mut b, ep_a);
    rekey_pair(&mut b, &mut a, ep_b, 20);
    let expires = 20 + crate::epoch::PREVIOUS_EPOCH_GRACE_MS;
    assert_worker_grace_deadline(&mut b, ep_a, &mut batch, expires);
}

#[test]
fn pipeline_refuses_a_previous_key_phase_at_its_grace_deadline() {
    let (mut a, mut b, ep_a, _, _, _) = established_pm_pair(u64::MAX);
    current_dp_mut(&mut b).settle_capabilities();
    let mut batch = opened_data_pair(&mut a, &mut b, ep_a);
    let step =
        crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, current_dp(&b).conn_tag());
    let expires = step + crate::dataplane::PHASE_GRACE_MS;
    assert_worker_grace_deadline(&mut b, ep_a, &mut batch, expires);
}

#[test]
fn prepare_inbound_batch_and_on_udp_batch_item_guards() {
    use yip_io::pipeline::Batch;
    use yip_io::poll::Dispatch;

    let mut pair = ShardedPair::new(1);
    let ep_a = pair.ep_a;
    let data_dg = pair.a[0].on_tun(&dummy_tun_pkt(), 101)[0].bytes.clone();
    assert_eq!(data_dg[0], crate::handshake::PacketType::Data as u8);
    let mut steered_dg = data_dg.clone();
    steered_dg[0] = crate::handshake::PacketType::SteeredData as u8;
    let init_dg = vec![crate::handshake::PacketType::HandshakeInit as u8, 1, 2, 3];

    let mut batch = Batch::new();
    batch.push(&data_dg, ep_a);
    batch.push(&steered_dg, ep_a);
    batch.push(&init_dg, ep_a);
    batch.push(&[], ep_a);

    Dispatch::prepare_inbound_batch(&mut pair.b[0], &mut batch);
    {
        let work = batch
            .work_state
            .as_ref()
            .unwrap()
            .downcast_ref::<crate::pipeline_work::PipelineBatchWork>()
            .unwrap();
        assert_eq!(
            work.inbound.len(),
            2,
            "Data and SteeredData queued; Init and empty skipped"
        );
        assert_eq!(work.inbound[0].buf_idx, 0);
        assert_eq!(work.inbound[1].buf_idx, 1);
    }

    // Run worker stage to open slot 0, then verify on_udp_batch_item delivers when pubkey matches
    // and drops cleanly when peer_idx's pubkey was replaced in flight.
    use yip_io::pipeline::{Direction, StageWork};
    crate::pipeline_work::PipelineStageWork.process(Direction::Inbound, &mut batch);

    // Replace slot 0's peer_pk with a mismatched key -> must return DispatchOut::None (kills 2955).
    {
        let work = batch
            .work_state
            .as_mut()
            .unwrap()
            .downcast_mut::<crate::pipeline_work::PipelineBatchWork>()
            .unwrap();
        if let crate::pipeline_work::InboundResult::Opened { peer_pk, .. } =
            &mut work.inbound[0].result
        {
            *peer_pk = [0xEE; 32];
        } else {
            panic!("expected Opened");
        }
    }
    let mut out = Vec::new();
    let res_mismatch =
        Dispatch::on_udp_batch_item(&mut pair.b[0], ep_a, &mut batch, 0, 102, &mut out);
    assert!(matches!(res_mismatch, DispatchOut::None));

    // Restore true peer_pk -> delivers cleanly!
    let true_pk = pair.b[0].peers[0].pubkey;
    {
        let work = batch
            .work_state
            .as_mut()
            .unwrap()
            .downcast_mut::<crate::pipeline_work::PipelineBatchWork>()
            .unwrap();
        if let crate::pipeline_work::InboundResult::Opened { peer_pk, .. } =
            &mut work.inbound[0].result
        {
            *peer_pk = true_pk;
        }
    }
    let res_ok = Dispatch::on_udp_batch_item(&mut pair.b[0], ep_a, &mut batch, 0, 103, &mut out);
    assert!(!matches!(res_ok, DispatchOut::None));
}

#[test]
fn prepare_outbound_batch_guards_and_counters() {
    use yip_io::pipeline::Batch;
    use yip_io::poll::Dispatch;

    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 100);
    let pkt = dummy_tun_pkt();
    // Link-scoped IPv6 packet (fe80::1) must be dropped in L3Tun mode.
    let mut link_local = vec![0u8; 40];
    link_local[0] = 0x60; // IPv6
    link_local[24] = 0xfe;
    link_local[25] = 0x80;
    link_local[39] = 0x01;

    let mut batch = Batch::new();
    batch.push(&link_local, ep);
    batch.push(&pkt, ep);
    batch.push(&pkt, ep);

    Dispatch::prepare_outbound_batch(&mut pm, &mut batch, 200);
    let work_len = |b: &Batch| {
        b.work_state
            .as_ref()
            .unwrap()
            .downcast_ref::<crate::pipeline_work::PipelineBatchWork>()
            .unwrap()
            .outbound
            .len()
    };
    assert_eq!(
        work_len(&batch),
        2,
        "link-local dropped, 2 normal packets offloaded"
    );
    assert_eq!(pm.peers[0].tx_packets, 2);
    assert_eq!(pm.peers[0].tx_bytes, (pkt.len() * 2) as u64);

    // Each can_offload disqualifier must independently prevent offload.
    let mut b1 = Batch::new();
    b1.push(&pkt, ep);
    pm.peers[0].relay = true;
    Dispatch::prepare_outbound_batch(&mut pm, &mut b1, 201);
    assert_eq!(work_len(&b1), 0, "relay must prevent offload");
    pm.peers[0].relay = false;

    pm.peers[0].daita_engine = Some(
        yip_obf::DaitaEngine::new(yip_obf::DaitaProfile::Balanced, std::time::Instant::now())
            .expect("daita"),
    );
    Dispatch::prepare_outbound_batch(&mut pm, &mut b1, 202);
    assert_eq!(work_len(&b1), 0, "daita_engine must prevent offload");
    pm.peers[0].daita_engine = None;

    pm.set_obf_psk(Some([0xAA; 32]));
    Dispatch::prepare_outbound_batch(&mut pm, &mut b1, 203);
    assert_eq!(work_len(&b1), 0, "obf_key must prevent offload");
    pm.set_obf_psk(None);

    pm.crypto_workers = 2;
    Dispatch::prepare_outbound_batch(&mut pm, &mut b1, 204);
    assert_eq!(work_len(&b1), 0, "crypto_workers > 0 must prevent offload");
    pm.crypto_workers = 0;

    pm.traffic_defense.jitter_max_ms = 10;
    Dispatch::prepare_outbound_batch(&mut pm, &mut b1, 205);
    assert_eq!(work_len(&b1), 0, "jitter_max_ms > 0 must prevent offload");
    pm.traffic_defense.jitter_max_ms = 0;

    pm.scheduled_egress.push_back(ScheduledDatagram {
        deliver_after_ms: 999,
        datagram: EgressDatagram {
            fate: 0,
            dst: ep,
            bytes: vec![2, 1, 2],
            df_clear: false,
        },
    });
    Dispatch::prepare_outbound_batch(&mut pm, &mut b1, 206);
    assert_eq!(
        work_len(&b1),
        0,
        "non-empty scheduled_egress must prevent offload"
    );
}

#[test]
fn dispatch_opened_tracks_rx_bytes_and_packets_on_tun_and_both() {
    let (mut b, _tag, ep_a) = pm_with_established_peer([1u8; 32], [2u8; 32], 1_000);

    // 1. Normal single-packet TunInBuf delivery increments rx_bytes and rx_packets.
    let p0 = vec![0x60u8; 64];
    assert!(matches!(
        b.dispatch_preopened(
            0,
            ep_a,
            1,
            0,
            false,
            yip_transport::FlowClass::Bulk,
            &p0,
            1_010
        ),
        DispatchOut::Tun(_)
    ));
    assert_eq!(b.peers[0].rx_bytes, 64);
    assert_eq!(b.peers[0].rx_packets, 1);

    // 2. Create a gap (counter 2 seen -> counter 1 missing) and then deliver counter 3
    //    past the gap-feedback hold so `dispatch_opened` hits `TunInBufThenSend`.
    let p2 = vec![0x60u8; 40];
    assert!(matches!(
        b.dispatch_preopened(
            0,
            ep_a,
            1,
            2,
            false,
            yip_transport::FlowClass::Bulk,
            &p2,
            1_011
        ),
        DispatchOut::Tun(_)
    ));
    assert_eq!(b.peers[0].rx_bytes, 104);
    assert_eq!(b.peers[0].rx_packets, 2);

    let p3 = vec![0x60u8; 50];
    assert!(matches!(
        b.dispatch_preopened(
            0,
            ep_a,
            1,
            3,
            false,
            yip_transport::FlowClass::Bulk,
            &p3,
            6_000
        ),
        DispatchOut::Both(_, _)
    ));
    assert_eq!(b.peers[0].rx_bytes, 154);
    assert_eq!(b.peers[0].rx_packets, 3);
}

#[test]
fn install_shard_epoch_replicates_cert_routes_v4_to_worker_shard() {
    let (mut shard0, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], 1_000);
    let peer_pk = shard0.peers[0].pubkey;
    let route = (std::net::Ipv4Addr::new(10, 42, 0, 2), 32);
    shard0.install_owned_v4_routes(peer_pk, vec![route]);
    assert_eq!(shard0.route_table_v4.cert_routes_for(&peer_pk), vec![route]);

    // Build a SessionEpochMsg carrying cert_routes_v4 and install it on a worker shard.
    let mut worker = PeerManager::new(
        [1u8; 32],
        [11u8; 32],
        &[PeerConfig {
            public_key: peer_pk,
            endpoint: Some(ep),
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
    worker.set_num_shards(4);
    assert_eq!(
        worker
            .route_table_v4
            .lookup(std::net::Ipv4Addr::new(10, 42, 0, 2)),
        None
    );

    let msg = crate::sharding::SessionEpochMsg {
        peer_pk,
        send_key: [3u8; 32],
        recv_key: [4u8; 32],
        auth_key: [5u8; 16],
        hp_key: [6u8; 16],
        endpoint: Some(ep),
        confirmed_endpoint: Some(ep),
        confirmed: true,
        replay: yip_crypto::SharedReplay::for_peer_shards(4),
        relay: false,
        cert_routes_v4: shard0.route_table_v4.cert_routes_for(&peer_pk),
        cert_routes_v4_withheld: false,
    };
    worker.install_shard_epoch(&msg, 1_010);
    assert_eq!(
        worker
            .route_table_v4
            .lookup(std::net::Ipv4Addr::new(10, 42, 0, 2)),
        Some(peer_pk),
        "worker shard must learn peer cert_routes_v4 from SessionEpochMsg"
    );

    // Clearing cert_routes_v4 removes the route on the worker shard.
    let mut cleared = msg;
    cleared.cert_routes_v4.clear();
    worker.install_shard_epoch(&cleared, 1_020);
    assert_eq!(
        worker
            .route_table_v4
            .lookup(std::net::Ipv4Addr::new(10, 42, 0, 2)),
        None
    );
}

/// A certificate the CA hands back is installed and saved only if this
/// node's CA keys signed it, for this node's keys (#422): the connection to
/// the CA is not authenticated.
#[test]
fn a_renewed_cert_is_installed_only_if_it_is_this_nodes_and_verifies() {
    use ed25519_dalek::{Signer as _, SigningKey};
    let ca = SigningKey::from_bytes(&[0x51; 32]);
    let other_ca = SigningKey::from_bytes(&[0x53; 32]);
    let local = generate_keypair();
    let sign = SigningKey::from_bytes(&[0x52; 32]);
    let sign_pub = sign.verifying_key().to_bytes();
    let mut own = mk_cert(&ca, local.public, sign_pub);
    own.not_after = now_secs() + 3_600;
    own.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&own))
        .to_bytes();
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own.clone(),
        sign.to_bytes(),
        empty_roots(),
        vec![],
    );
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let dir = std::env::temp_dir().join(format!("yipd-install-cert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.cert");
    pm.set_cert_path(Some(path.clone()));
    assert_eq!(
        pm.membership().unwrap().ca_pubkeys(),
        &[ca.verifying_key().to_bytes()]
    );

    for (cert, why) in [
        (
            mk_cert(&other_ca, local.public, sign_pub),
            "does not verify",
        ),
        (mk_cert(&ca, [9; 32], sign_pub), "other keys"),
        (mk_cert(&ca, local.public, [8; 32]), "other keys"),
    ] {
        pm.cert_renewal.inject(Ok(cert));
        assert!(pm.poll_cert_renewal(0));
        let error = pm.cert_renewal.last_error.clone().unwrap();
        assert!(error.contains(why), "{error}");
        assert_eq!(pm.membership().unwrap().own_cert(), &own, "not installed");
        assert!(!path.exists(), "not saved");
    }
    assert!(!pm.cert_renewal.due(4_000), "a failure backs off");

    let mut renewed = own.clone();
    renewed.not_before = 1_000;
    renewed.not_after = own.not_after + 100;
    renewed.ca_sig = ca
        .sign(&yip_membership::cert::cert_signing_body(&renewed))
        .to_bytes();
    pm.cert_renewal.inject(Ok(renewed.clone()));
    assert!(pm.poll_cert_renewal(10_000));
    assert_eq!(pm.membership().unwrap().own_cert(), &renewed);
    // Saved off the data-plane thread; renewal_in_progress stays true until the save completes.
    assert!(pm.cert_save_in_progress());
    assert_eq!(pm.cert_renewal_status(), (true, 1, None, None));
    assert!(pm.cert_renewal.due(10_000), "a success clears the back-off");
    pm.cert_renewal.wait_for_save();
    assert!(!pm.cert_save_in_progress());
    assert_eq!(pm.cert_renewal_status(), (false, 1, None, None));
    assert!(std::fs::read_to_string(&path).unwrap().ends_with('\n'));

    // The connection to the CA is not authenticated: the cert the node
    // sent (or any not newer than its own), other tags, one that has
    // already expired, or one that does not extend validity, is not a renewal.
    let resign = |mut c: yip_membership::Cert| {
        c.ca_sig = ca
            .sign(&yip_membership::cert::cert_signing_body(&c))
            .to_bytes();
        c
    };
    let mut tagged = renewed.clone();
    tagged.not_before = 2_000;
    tagged.not_after = renewed.not_after + 100;
    tagged.tags = vec![(1, vec![10, 9, 9, 9])];
    let mut expired = renewed.clone();
    expired.not_before = 2_000;
    expired.not_after = now_secs() - 10;
    let mut same_expiry = renewed.clone();
    same_expiry.not_before = 2_000;
    let mut shorter_expiry = renewed.clone();
    shorter_expiry.not_before = 2_000;
    shorter_expiry.not_after = now_secs() + 10;
    for (cert, why) in [
        (renewed.clone(), "no newer"),
        (resign(own.clone()), "no newer"),
        (resign(tagged), "other tags"),
        (resign(expired), "already expired"),
        (resign(same_expiry), "does not extend validity"),
        (resign(shorter_expiry), "does not extend validity"),
    ] {
        pm.cert_renewal.inject(Ok(cert));
        assert!(pm.poll_cert_renewal(10_000));
        let error = pm.cert_renewal.last_error.clone().unwrap();
        assert!(error.contains(why), "{error}");
        assert_eq!(
            pm.membership().unwrap().own_cert(),
            &renewed,
            "not installed"
        );
    }
    pm.cert_renewal.succeeded();

    // A failed save keeps the certificate in use and reports why.
    std::fs::remove_dir_all(&dir).unwrap();
    let mut renewed = renewed.clone();
    renewed.not_before = 3_000;
    renewed.not_after += 100;
    let renewed = resign(renewed);
    pm.cert_renewal.inject(Ok(renewed.clone()));
    assert!(pm.poll_cert_renewal(20_000));
    pm.cert_renewal.wait_for_save();
    let (_, renewals, error, save_error) = pm.cert_renewal_status();
    assert_eq!((renewals, error), (3, None));
    assert_eq!(pm.membership().unwrap().own_cert(), &renewed);
    assert!(save_error.unwrap().contains("cannot save"));

    // An error from the CA is reported as is.
    pm.cert_renewal.inject(Err("refused".into()));
    assert!(pm.poll_cert_renewal(30_000));
    assert_eq!(pm.cert_renewal.last_error.as_deref(), Some("refused"));
}

/// The relays are bound at start, so a reload that changes
/// `rendezvous_secondary` keeps the running ones and reports the key as
/// needing a restart (#386).
#[test]
fn reload_flags_a_changed_secondary_relay_as_restart_required() {
    let flagged = |r: &ReloadReport| r.restart_required.contains(&"rendezvous_secondary");
    let mut h = ReloadHarness::new("secondary", "rendezvous=203.0.113.1:51821\n");
    // None configured at start: unchanged is quiet, an added one is flagged,
    // and stays flagged while the file differs from what runs.
    assert!(!flagged(&h.reload("").unwrap()));
    let added = h
        .reload("rendezvous_secondary=203.0.113.2:51821\n")
        .unwrap();
    assert!(flagged(&added), "{added:?}");
    assert!(
        added
            .summary()
            .contains("NOT applied (restart required): rendezvous_secondary"),
        "{}",
        added.summary()
    );
    // What will come of an exit (#573) is in the reply, after what else it
    // says.
    // The same peer as a [peer] block, which must come last.
    let ip = crate::ctrl_routes::tests::FakeIp::default();
    let listen = crate::ctrl_routes::exit::Listen {
        tcp: false,
        port: 443,
    };
    h.pm.start_route_sync_on(Box::new(ip), "yip0", listen, false);
    let single_peer_base = h.base.clone();
    h.base = h
        .base
        .lines()
        .filter(|l| !l.starts_with("peer_public=") && !l.starts_with("peer_endpoint="))
        .map(|l| format!("{l}\n"))
        .collect();
    let full = h
        .reload(&format!(
            "rendezvous_secondary=203.0.113.2:51821\n[peer]\npublic_key={}\n\
             endpoint=127.0.0.1:51820\nallowed_ips=0.0.0.0/0,192.168.7.0/24\n",
            "03".repeat(32)
        ))
        .unwrap();
    h.base = single_peer_base;
    let text = full.summary();
    assert!(text.contains("restart required"), "{text}");
    assert!(
        text.contains("\nwarning: an exit route is being installed"),
        "{text}"
    );
    assert!(added.warning.is_none());
    assert!(flagged(
        &h.reload("rendezvous_secondary=203.0.113.2:51821\n")
            .unwrap()
    ));
    assert!(!flagged(&h.reload("").unwrap()));

    // Configured at start: the same value is quiet, another one or none is flagged.
    let mut h = ReloadHarness::new(
        "secondary-set",
        "rendezvous=203.0.113.1:51821\nrendezvous_secondary=203.0.113.2:51821\n",
    );
    assert!(!flagged(&h.reload("").unwrap()));
    h.base = h.base.replace("203.0.113.2:51821", "203.0.113.3:51821");
    assert!(flagged(&h.reload("").unwrap()));
    h.base = h
        .base
        .replace("rendezvous_secondary=203.0.113.3:51821\n", "");
    assert!(flagged(&h.reload("").unwrap()));
}

/// A reload harness: a manager started from `base`, and `reload(extra)`
/// rewriting the file as `base` + `extra` and reloading it.
struct ReloadHarness {
    pm: PeerManager,
    base: String,
    dir: std::path::PathBuf,
}

impl ReloadHarness {
    fn new(name: &str, extra_base: &str) -> Self {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let local = generate_keypair();
        let pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let dir = std::env::temp_dir().join(format!("yipd-reload-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let base = format!(
            "local_private={}\nlocal_public={}\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n{extra_base}",
            hex(&local.private),
            hex(&local.public),
            pm.listen_port
        );
        let mut h = Self { pm, base, dir };
        // Start from the base config, as the daemon would.
        let cfg = crate::config::Config::parse(&h.base).unwrap();
        crate::tunnel::configure_manager(&mut h.pm, &cfg, true).unwrap();
        let same = h.reload("").unwrap();
        assert!(same.restart_required.is_empty(), "{same:?}");
        h
    }

    fn reload(&mut self, extra: &str) -> Result<ReloadReport, String> {
        let conf = self.dir.join("yipd.conf");
        std::fs::write(&conf, format!("{}{extra}", self.base)).unwrap();
        self.pm.reload_config(Some(conf.to_str().unwrap()))
    }
}

impl Drop for ReloadHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const RELOAD_OBF: &str =
    "obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";

/// An unknown key fails the reload with its name and line, and nothing
/// from the file is applied (#567).
#[test]
fn reload_refuses_an_unknown_key_and_changes_nothing() {
    let mut h = ReloadHarness::new("unknown", RELOAD_OBF);
    let before = h.pm.traffic_defense.clone();
    let err = h
        .reload("daita_padding=true\nlog_levle=debug\n")
        .unwrap_err();
    assert!(
        err.contains("line 9: unknown config key 'log_levle'"),
        "{err}"
    );
    assert_eq!(
        h.pm.traffic_defense, before,
        "nothing from the refused file applied"
    );
    let err = h.reload("log_level=debug\n").unwrap_err();
    assert!(err.contains("log_level is not supported"), "{err}");
}

/// The ML-KEM seed is fixed at start, like the other identity keys.
#[test]
fn reload_refuses_another_ml_kem_seed() {
    let mut h = ReloadHarness::new("pq-seed", "");
    let err = h
        .reload(&format!("local_pq_seed={}\n", "ab".repeat(64)))
        .unwrap_err();
    assert!(err.contains("cannot change local_pq_seed"), "{err}");
}

/// `daita_padding=true` takes effect on reload, like the other DAITA keys.
#[test]
fn reload_applies_daita_padding() {
    let mut h = ReloadHarness::new("padding", RELOAD_OBF);
    assert_eq!(
        h.pm.traffic_defense.preset,
        yip_obf::TrafficDefensePreset::Off
    );
    let report = h.reload("daita_padding=true\n").unwrap();
    assert!(report.restart_required.is_empty(), "{report:?}");
    assert_ne!(
        h.pm.traffic_defense.preset,
        yip_obf::TrafficDefensePreset::Off
    );
    assert_eq!(h.pm.traffic_defense.cover_interval_ms, None);
    // Refused without obf_psk, as at start.
    let mut plain = ReloadHarness::new("padding-plain", "");
    let err = plain.reload("daita_padding=true\n").unwrap_err();
    assert!(err.contains("requires obf_psk"), "{err}");
}

/// The keys bound at start (#567's `overlay_ip` and REALITY sugar among
/// them) are reported as needing a restart, not taken in silence.
#[test]
fn reload_flags_start_only_keys_as_restart_required() {
    let pbk = "a".repeat(64);
    let reality = format!(
        "rendezvous=reality://relay.example.test:443?sid=0011223344556677\n\
         reality_sni=www.microsoft.com\nreality_public_key={pbk}\n"
    );
    let mut h = ReloadHarness::new("restart", &format!("{RELOAD_OBF}{reality}"));
    // Unchanged: quiet.
    let same = h.reload("").unwrap();
    assert!(same.restart_required.is_empty(), "{same:?}");

    let codec = h.reload("fec_codec=rlnc\n").unwrap();
    assert_eq!(codec.restart_required, ["fec_codec"]);
    assert!(h.reload("").unwrap().restart_required.is_empty());

    let v4 = h.reload("overlay_ip=10.99.0.5/24\n").unwrap();
    assert!(v4.restart_required.contains(&"ipv4"), "{v4:?}");
    assert_eq!(h.pm.local_ipv4(), None, "the interface keeps its address");

    // The same relay spelt the long way is not a change.
    let long = format!(
        "{}rendezvous=reality://relay.example.test:443?pbk={pbk}&sid=0011223344556677&sni=www.microsoft.com\n",
        RELOAD_OBF
    );
    let base_without_rdv = h
        .base
        .lines()
        .filter(|l| {
            !l.starts_with("rendezvous=")
                && !l.starts_with("reality_")
                && !l.starts_with("obf_psk=")
        })
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    h.base = base_without_rdv;
    let spelt = h.reload(&long).unwrap();
    assert!(!spelt.restart_required.contains(&"rendezvous"), "{spelt:?}");
    let other_sni = long.replace("sni=www.microsoft.com", "sni=www.apple.com");
    let moved = h.reload(&other_sni).unwrap();
    assert!(moved.restart_required.contains(&"rendezvous"), "{moved:?}");

    let no_rdv = h.reload(RELOAD_OBF).unwrap();
    assert!(
        no_rdv.restart_required.contains(&"rendezvous"),
        "{no_rdv:?}"
    );
    let psk = h.reload(&format!("obf_psk={}\n", "ff".repeat(32))).unwrap();
    assert!(psk.restart_required.contains(&"obf_psk"), "{psk:?}");
}

/// The mesh names apply on reload and are not reported; removing
/// `device_name` keeps the running name, which is reported (#567).
#[test]
fn reload_applies_the_names_and_reports_a_removed_device_name() {
    let mut h = ReloadHarness::new("names", "");
    let named = h
        .reload("device_name=laptop\nnetwork_name=office\ndns_suffix=home\n")
        .unwrap();
    assert!(named.restart_required.is_empty(), "{named:?}");
    assert!(named.skipped.is_empty(), "{named:?}");
    assert!(
        named.summary().starts_with("configuration reloaded"),
        "{}",
        named.summary()
    );
    let removed = h.reload("network_name=office\ndns_suffix=home\n").unwrap();
    assert_eq!(removed.restart_required, ["device_name"], "{removed:?}");
}

/// Every key a running node cannot apply is reported, security keys
/// first, and the reply does not claim a full reload (#567 review).
#[test]
fn reload_reports_every_key_it_cannot_apply() {
    let pbk = "aa".repeat(32);
    let cases: &[(&str, &str)] = &[
        ("control_allow_exit=true\n", "control_allow_exit"),
        (
            "control_accept_routes=192.168.50.0/24\n",
            "control_accept_routes",
        ),
        ("allow_plaintext_gossip=true\n", "allow_plaintext_gossip"),
        (
            "ca_public=1111111111111111111111111111111111111111111111111111111111111111\n",
            "ca_public",
        ),
        (
            "network_id=00112233445566778899aabbccddeeff\n",
            "network_id",
        ),
        ("transport=quic\n", "transport"),
        ("shards=3\n", "shards"),
        ("driver=uring\n", "driver"),
        ("metrics_listen=127.0.0.1:9101\n", "metrics_listen"),
        ("control_socket=/run/yipd/other.sock\n", "control_socket"),
        ("mtu=1280\n", "mtu"),
        ("crypto_workers=3\n", "crypto_workers"),
        ("pipeline=on\n", "pipeline"),
        ("advertise=198.51.100.9:443\n", "advertise"),
        ("dns=on\n", "dns"),
        // Only while the stub runs (set up below).
        ("dns=on\ndns_listen=127.0.0.1:5354\n", "dns_listen"),
        ("advertise_routes=10.50.0.0/24\n", "advertise_routes"),
        ("device_kind=tap\n", "device_kind"),
    ];
    for (extra, key) in cases {
        let mut h = ReloadHarness::new("each", "");
        if *key == "dns_listen" {
            h.pm.configured_dns_enabled = true;
        }
        let mtu = h.pm.mtu;
        let report = h.reload(extra).unwrap();
        assert!(report.restart_required.contains(key), "{extra}: {report:?}");
        let summary = report.summary();
        assert!(
            summary.starts_with("configuration partly reloaded"),
            "{summary}"
        );
        assert!(summary.contains(key), "{summary}");
        assert_eq!(h.pm.mtu, mtu, "{extra}: mtu is reported, not half applied");
    }

    // `dns_listen` is not reported when no stub runs (turning DNS on is
    // the restart), nor by a worker shard.
    let mut h = ReloadHarness::new("no-stub", "");
    let report = h.reload("dns=on\ndns_listen=127.0.0.1:5354\n").unwrap();
    assert!(report.restart_required.contains(&"dns"), "{report:?}");
    assert!(
        !report.restart_required.contains(&"dns_listen"),
        "{report:?}"
    );
    let mut h = ReloadHarness::new("worker-stub", "");
    h.pm.configured_dns_enabled = true;
    h.pm.shard_id = 1;
    let report = h.reload("dns=on\ndns_listen=127.0.0.1:5354\n").unwrap();
    assert!(
        !report.restart_required.contains(&"dns_listen"),
        "{report:?}"
    );

    // The security keys come first.
    let mut h = ReloadHarness::new("order", "");
    let report = h
        .reload("shards=3\nmtu=1280\ncontrol_allow_exit=true\nallow_plaintext_gossip=true\n")
        .unwrap();
    assert_eq!(
        report.restart_required,
        [
            "control_allow_exit",
            "allow_plaintext_gossip",
            "shards",
            "mtu"
        ]
    );

    // A peer's post-quantum key is bound to its session.
    let mut h = ReloadHarness::new("pq", "pq_public_key=00ff\n");
    h.base = h
        .base
        .replace("pq_public_key=00ff", &format!("pq_public_key={pbk}"));
    let report = h.reload("").unwrap();
    assert!(
        report.restart_required.contains(&"pq_public_key"),
        "{report:?}"
    );
    // Still not applied, so still reported.
    let again = h.reload("").unwrap();
    assert!(
        again.restart_required.contains(&"pq_public_key"),
        "{again:?}"
    );
}

/// FEC set in the file applies; removed, the last preset stays, which is
/// reported.
#[test]
fn reload_reports_a_removed_fec_preset() {
    let mut h = ReloadHarness::new("fec", "");
    let set = h.reload("fec_preset=hostile\n").unwrap();
    assert!(set.restart_required.is_empty(), "{set:?}");
    let removed = h.reload("").unwrap();
    assert!(
        removed.restart_required.contains(&"fec_preset"),
        "{removed:?}"
    );
}

/// The command line's flags win at start and again on reload, so an
/// unchanged file is not reported as needing a restart.
#[test]
fn reload_keeps_command_line_overrides_and_reports_nothing_unchanged() {
    let mut h = ReloadHarness::new("cli", "");
    let mut cfg = crate::config::Config::parse(&h.base).unwrap();
    crate::config::CliOverrides {
        mtu: Some(1300),
        shards: Some(2),
        crypto_workers: Some(2),
        kem: Some(yip_crypto::PqKemAlgorithm::MlKem1024),
        metrics_listen: Some("127.0.0.1:9109".parse().unwrap()),
        control_socket: Some("/run/yipd/cli.sock".into()),
        control_default: None,
        driver: Some("epoll".into()),
        xdp: Some(false),
        xdp_ifname: Some("eth9".into()),
        xdp_mode: Some("generic".into()),
    }
    .apply_to(&mut cfg);
    crate::tunnel::configure_manager(&mut h.pm, &cfg, true).unwrap();
    let report = h.reload("").unwrap();
    assert!(report.restart_required.is_empty(), "{report:?}");
    assert_eq!(
        report.summary().split(':').next(),
        Some(
            format!(
                "configuration reloaded from {}",
                h.dir.join("yipd.conf").display()
            )
            .as_str()
        )
    );
    // `--kem` still wins over the file's default.
    assert_eq!(h.pm.default_kem, yip_crypto::PqKemAlgorithm::MlKem1024);
}

/// `SIGHUP` sets a flag; the next tick reloads, a burst of signals is one
/// reload, and a bad file changes nothing and leaves the flag clear.
#[test]
fn a_reload_signal_reloads_on_the_next_tick() {
    static FLAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut h = ReloadHarness::new("signal", "");
    h.pm.set_reload_signal(Some(&FLAG));
    let conf = h.dir.join("yipd.conf");
    h.pm.set_config_path(Some(conf.clone()));
    std::fs::write(&conf, format!("{}learn_address=false\n", h.base)).unwrap();
    assert!(h.pm.learn_address);
    let _ = h.pm.tick(1_000);
    assert!(h.pm.learn_address, "no signal, no reload");
    FLAG.store(true, std::sync::atomic::Ordering::Relaxed);
    FLAG.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = h.pm.tick(1_010);
    assert!(!h.pm.learn_address, "the signal reloaded the file");
    assert!(!FLAG.load(std::sync::atomic::Ordering::Relaxed));

    std::fs::write(&conf, format!("{}log_levle=debug\n", h.base)).unwrap();
    FLAG.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = h.pm.tick(1_020);
    assert!(!h.pm.learn_address, "a refused file changes nothing");
    assert!(!FLAG.load(std::sync::atomic::Ordering::Relaxed));
}

/// Start-up wiring: the manager `configure_manager` sets up for the
/// control socket owner reloads on `SIGHUP` and knows what it runs; a
/// worker shard's does not take the signal.
#[test]
fn configure_manager_wires_the_reload_signal_and_running_config() {
    let mut h = ReloadHarness::new("wiring", "rendezvous=203.0.113.1:51821\n");
    assert!(h.pm.reloads_on_signal());
    // The running config came from configure_manager, not the test.
    let moved = h.reload("").unwrap();
    assert!(moved.restart_required.is_empty(), "{moved:?}");
    h.base = h.base.replace("203.0.113.1", "203.0.113.9");
    let moved = h.reload("").unwrap();
    assert!(moved.restart_required.contains(&"rendezvous"), "{moved:?}");

    let local = generate_keypair();
    let mut worker = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let cfg = crate::config::Config::parse(&h.base).unwrap();
    crate::tunnel::configure_manager(&mut worker, &cfg, false).unwrap();
    assert!(!worker.reloads_on_signal());
}

/// `daita_padding=true` pads every obfuscated datagram to a bucket (#567):
/// the data path checks the preset, so padding alone must set one.
#[test]
fn daita_padding_config_quantizes_egress_to_buckets() {
    let cfg = crate::config::Config::parse(
        "device=yip0\nlisten=0.0.0.0:443\npeer_endpoint=10.0.0.1:1000\n\
         local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
         local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
         peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
         obf_psk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
         daita_padding=true\n",
    )
    .unwrap();
    let peer = peer_cfg(1, "10.0.0.1:1000");
    let mut pm = PeerManager::new(
        [1u8; 32],
        [2u8; 32],
        &[peer],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    crate::tunnel::configure_manager(&mut pm, &cfg, true).unwrap();
    let buckets = yip_obf::TrafficDefensePreset::Balanced.default_buckets();
    for (len, expected) in [(50, 256), (100, 256), (300, 512), (600, 1024), (1100, 1420)] {
        let wire = pm.obf_envelope(vec![PacketType::Data as u8; len], 0);
        assert!(buckets.contains(&wire.len()), "{len} -> {}", wire.len());
        assert_eq!(wire.len(), expected);
    }
}

/// `cert=` and `threshold_ca_server` are read at start only, so `reload`
/// refuses to change them rather than renew to the old file or CA (#422).
#[test]
fn reload_refuses_to_change_where_the_cert_renews() {
    use ed25519_dalek::SigningKey;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ca = SigningKey::from_bytes(&[0x61; 32]);
    let local = generate_keypair();
    let sign = SigningKey::from_bytes(&[0x62; 32]);
    let own = mk_cert(&ca, local.public, sign.verifying_key().to_bytes());
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own,
        sign.to_bytes(),
        empty_roots(),
        vec![],
    );
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let dir = std::env::temp_dir().join(format!("yipd-reload-cert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("yipd.conf");
    let base = format!(
        "local_private={}\nlocal_public={}\n\
         peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
         peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n",
        hex(&local.private),
        hex(&local.public),
        pm.listen_port
    );
    let reload = |pm: &mut PeerManager, extra: &str| {
        std::fs::write(&conf, format!("{base}{extra}")).unwrap();
        pm.reload_config(Some(conf.to_str().unwrap()))
    };

    let ok = reload(&mut pm, "");
    assert!(ok.is_ok(), "nothing changed: {ok:?}");
    let error = reload(&mut pm, "threshold_ca_server=127.0.0.1:4443\n").unwrap_err();
    assert!(error.contains("threshold_ca_server"), "{error}");

    pm.set_cert_path(Some(dir.join("node.cert")));
    let error = reload(&mut pm, "").unwrap_err();
    assert!(error.contains("cert"), "{error}");

    // A worker shard holds no membership, and so no renewal settings.
    let mut worker = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert!(reload(&mut worker, "threshold_ca_server=127.0.0.1:4443\n").is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With `--cert`, reload re-applies the override: a config without `cert=`
/// still parses, and one naming another `cert=` does not trip the
/// where-the-cert-renews check (#448).
#[test]
fn reload_keeps_the_cert_flag_override() {
    use ed25519_dalek::SigningKey;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ca = SigningKey::from_bytes(&[0x63; 32]);
    let local = generate_keypair();
    let sign = SigningKey::from_bytes(&[0x64; 32]);
    let own = mk_cert(&ca, local.public, sign.verifying_key().to_bytes());
    let mut cert_bytes = Vec::new();
    own.encode(&mut cert_bytes);
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own,
        sign.to_bytes(),
        empty_roots(),
        vec![],
    );
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let dir = std::env::temp_dir().join(format!("yipd-reload-cert-flag-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A racing `with_umask` test can leave the new directory without its
    // execute bit; set the mode explicitly.
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let flag_cert = dir.join("state.cert");
    let other_cert = dir.join("etc.cert");
    std::fs::write(&flag_cert, hex(&cert_bytes)).unwrap();
    std::fs::write(&other_cert, hex(&cert_bytes)).unwrap();
    pm.set_cert_path(Some(flag_cert.clone()));
    pm.set_cert_override(Some(flag_cert.clone()));
    let conf = dir.join("yipd.conf");
    let base = format!(
        "local_private={}
local_public={}
         peer_public=0303030303030303030303030303030303030303030303030303030303030303
         peer_endpoint=127.0.0.1:51820
listen=127.0.0.1:{}
device=yip0
",
        hex(&local.private),
        hex(&local.public),
        pm.listen_port
    );
    let reload = |pm: &mut PeerManager, extra: &str| {
        std::fs::write(&conf, format!("{base}{extra}")).unwrap();
        pm.reload_config(Some(conf.to_str().unwrap()))
    };
    let ok = reload(&mut pm, "");
    assert!(ok.is_ok(), "no cert= in the config: {ok:?}");
    let ok = reload(
        &mut pm,
        &format!(
            "cert={}
",
            other_cert.display()
        ),
    );
    assert!(ok.is_ok(), "a different cert= loses to --cert: {ok:?}");
    assert_eq!(pm.cert_path, Some(flag_cert));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The tick starts a renewal once 70% of the cert's lifetime has passed,
/// checking every 5 s, and only on the manager holding the membership.
#[test]
fn tick_starts_a_renewal_at_70_percent_every_5_s() {
    use ed25519_dalek::{Signer as _, SigningKey};
    let ca = SigningKey::from_bytes(&[0x71; 32]);
    let sign = SigningKey::from_bytes(&[0x72; 32]);
    let now = now_secs();
    let manager = |not_before: u64, not_after: u64| {
        let local = generate_keypair();
        let mut cert = mk_cert(&ca, local.public, sign.verifying_key().to_bytes());
        cert.not_before = not_before;
        cert.not_after = not_after;
        cert.ca_sig = ca
            .sign(&yip_membership::cert::cert_signing_body(&cert))
            .to_bytes();
        let membership = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            TEST_NET,
            cert,
            sign.to_bytes(),
            empty_roots(),
            vec![],
        );
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        // Nothing listens there: the attempt fails, off the tick.
        pm.set_threshold_ca_server(Some("127.0.0.1:1".parse().unwrap()));
        pm
    };

    // 80% of the lifetime gone: renew, but not before the 5 s check.
    let mut old = manager(now - 80, now + 20);
    old.tick(1_000);
    assert!(!old.cert_renewal.in_progress(), "checked every 5 s");
    old.tick(5_000);
    assert!(old.cert_renewal.in_progress(), "due at 70%");

    // 20% gone: not yet.
    let mut fresh = manager(now - 20, now + 80);
    fresh.tick(5_000);
    assert!(!fresh.cert_renewal.in_progress());

    // Backing off after a failure: not yet either.
    let mut backing_off = manager(now - 80, now + 20);
    backing_off.cert_renewal.failed(5_000, "refused".into(), 0);
    backing_off.tick(5_000);
    assert!(!backing_off.cert_renewal.in_progress());
}

// ── #386: one or two relays ─────────────────────────────────────────────

/// A rendezvous-only peer (no endpoint): reached only through a relay.
fn rdv_only_peer(kp: &yip_crypto::Keypair) -> PeerConfig {
    PeerConfig {
        public_key: kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: None,
    }
}

fn peer_info(node: NodeId) -> Vec<u8> {
    rdv_bytes(&yip_rendezvous::Message::PeerInfo {
        node,
        reflexive: "198.51.100.7:40007".parse().unwrap(),
        record: None,
    })
}

fn is_register(m: &yip_rendezvous::Message) -> bool {
    matches!(
        m,
        yip_rendezvous::Message::Register { .. }
            | yip_rendezvous::Message::RegisterSigned { .. }
            | yip_rendezvous::Message::RegChallengeReq
            | yip_rendezvous::Message::RegisterSignedV2 { .. }
    )
}

#[test]
fn registers_with_both_relays() {
    let local = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[]);
    let me = pm.local_node_id;
    let both = [mock_server(), mock_server2()];
    let mut regs = [0usize; 2];
    let mut self_lookups = [0usize; 2];
    let mut t = 0;
    while t <= 30_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        for (k, server) in both.iter().enumerate() {
            for m in rdv_msgs_to(&out, *server) {
                if is_register(&m) {
                    regs[k] += 1;
                    if t == 0 {
                        // Registered at once, then looked itself up there.
                        assert!(rdv_msgs_to(&out, *server).iter().any(
                            |m| matches!(m, yip_rendezvous::Message::Lookup { node } if *node == me)
                        ));
                    }
                }
                if matches!(m, yip_rendezvous::Message::Lookup { node } if node == me) {
                    self_lookups[k] += 1;
                }
            }
        }
        answer_self_lookups(&mut pm, &out, &both, t);
        if t == 0 {
            assert_eq!(regs, [1, 1], "both relays get a registration at once");
        }
        t += 100;
    }
    // 30 s: the first registration plus one or two jittered (16-24 s) refreshes.
    for k in 0..2 {
        assert!(
            (2..=3).contains(&regs[k]),
            "relay {k}: {} registrations in 30 s",
            regs[k]
        );
        assert_eq!(
            self_lookups[k], regs[k],
            "relay {k}: one self-lookup per registration while it answers"
        );
    }
    assert!(pm.relays.is_up(0) && pm.relays.is_up(1));
}

#[test]
fn a_peer_found_on_the_secondary_is_relayed_there() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let (mut pm, sent_a, sent_b) = pm_with_two_mock_rdvs(&local, &[rdv_only_peer(&peer_kp)]);
    let peer_node = node_id(&peer_kp.public);
    let both = [mock_server(), mock_server2()];

    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    for server in both {
        assert!(
            rdv_msgs_to(&out, server).iter().any(
                |m| matches!(m, yip_rendezvous::Message::Lookup { node } if *node == peer_node)
            ),
            "the peer is looked up at {server}"
        );
    }
    answer_self_lookups(&mut pm, &out, &both, 0);
    // Only the secondary holds the peer.
    let not_found = rdv_bytes(&yip_rendezvous::Message::NotFound { node: peer_node });
    let _ = pm.on_udp(mock_server(), &not_found, 1);
    let _ = pm.on_udp(mock_server2(), &peer_info(peer_node), 1);
    assert_eq!(pm.peers[0].relay_track.found, 0b10);

    // Punch fails (nobody answers); the peer escalates to the relay.
    let mut relayed_at = None;
    let mut t = 100;
    while t <= 60_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &both, t);
        assert!(
            rdv_msgs_to(&out, mock_server())
                .iter()
                .all(|m| !matches!(m, yip_rendezvous::Message::RelaySend { .. })),
            "nothing is relayed through the primary"
        );
        if rdv_msgs_to(&out, mock_server2()).iter().any(
            |m| matches!(m, yip_rendezvous::Message::RelaySend { dst, .. } if *dst == peer_node),
        ) {
            relayed_at = Some(t);
            break;
        }
        t += 100;
    }
    assert!(
        relayed_at.is_some(),
        "the relayed handshake goes to the secondary"
    );
    assert!(
        pm.relays.is_up(0),
        "the primary is up: the choice came from found"
    );
    assert!(sent_a
        .borrow()
        .iter()
        .all(|m| !matches!(m, yip_rendezvous::Message::RelaySend { .. })));
    assert!(sent_b
        .borrow()
        .iter()
        .any(|m| matches!(m, yip_rendezvous::Message::RelaySend { .. })));
}

/// An established relayed peer, found on both relays.
fn relayed_peer_on_two_relays() -> (PeerManager, NodeId) {
    let (mut pm, _local, peer_kp, _tag) = established_relay_pm(u64::MAX / 4);
    let _ = add_mock_secondary(&mut pm);
    let node = node_id(&peer_kp.public);
    let _ = pm.on_udp(mock_server(), &peer_info(node), 0);
    let _ = pm.on_udp(mock_server2(), &peer_info(node), 0);
    assert_eq!(pm.peers[0].relay_track.found, 0b11);
    (pm, node)
}

#[test]
fn relayed_traffic_moves_to_the_other_relay_when_the_primary_goes_down() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    let both = [mock_server(), mock_server2()];
    // Steady state, both relays answering.
    let mut t = 0;
    while t < 40_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &both, t);
        assert_eq!(
            pm.relay_wrap(0, vec![0xAA]).map(|d| d.dst),
            Some(mock_server()),
            "both up: the primary"
        );
        t += 100;
    }
    // The primary dies.
    let died = t;
    let mut moved = None;
    while t < died + 30_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server2()], t);
        if pm.relay_wrap(0, vec![0xAA]).map(|d| d.dst) == Some(mock_server2()) {
            moved = Some(t);
            break;
        }
        t += 100;
    }
    let moved = moved.expect("relayed traffic moves to the secondary");
    assert!(
        moved - died <= 11_000,
        "moved {} ms after the primary died",
        moved - died
    );
    // And back once the primary answers again.
    let mut back = false;
    while t < moved + 60_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &both, t);
        if pm.relay_wrap(0, vec![0xAA]).map(|d| d.dst) == Some(mock_server()) {
            back = true;
            break;
        }
        t += 100;
    }
    assert!(
        back,
        "the primary takes the traffic back once it is up again"
    );
}

#[test]
fn datagrams_from_either_relay_are_shard0_control() {
    // A worker shard: no relay clients, only their addresses.
    let mut worker = test_peer_manager();
    worker.set_rdv_server_addrs(vec![mock_server(), mock_server2()]);
    let junk = [0xFFu8, 1, 2, 3];
    assert!(worker.is_shard0_control_datagram(mock_server(), &junk));
    assert!(worker.is_shard0_control_datagram(mock_server2(), &junk));
    assert!(!worker.is_shard0_control_datagram("203.0.113.3:51821".parse().unwrap(), &junk));

    // Shard 0 demuxes either relay's datagrams as rendezvous traffic.
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[rdv_only_peer(&peer_kp)]);
    assert!(pm.is_shard0_control_datagram(mock_server2(), &junk));
    let _ = pm.on_udp(mock_server2(), &peer_info(node_id(&peer_kp.public)), 0);
    assert_eq!(
        pm.peers[0].path.candidate(),
        Some("198.51.100.7:40007".parse().unwrap()),
        "a PeerInfo from the secondary is a candidate"
    );
}

#[test]
fn a_self_answer_marks_the_relay_up_and_is_not_a_peer() {
    let local = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[]);
    let me = pm.local_node_id;
    let n = pm.peers.len();
    let _ = pm.tick(0);
    // Silence on the secondary: three misses.
    for t in [2_000, 4_000, 6_000] {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server()], t);
    }
    assert!(!pm.relays.is_up(1));
    // Unsolicited (no self-lookup to it in flight): ignored.
    let _ = pm.on_udp(mock_server2(), &peer_info(me), 6_100);
    assert!(!pm.relays.is_up(1), "an unsolicited answer is ignored");
    // The answer to its next self-lookup (after its next registration)
    // brings it back up.
    let mut t = 6_100;
    while !pm.relays.is_up(1) {
        t += 50;
        assert!(t < 40_000, "no self-lookup to the secondary");
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server(), mock_server2()], t);
    }
    assert_eq!(pm.peers.len(), n, "we are never our own peer");
    assert!(!pm.by_node.contains_key(&me));
}

#[test]
fn a_self_lookup_not_found_re_registers_with_that_relay_at_once() {
    // A relay that lost our registration (restarted, or it just took our
    // network) answers our self-lookup `NotFound`: register again on the
    // next tick instead of after the 16-24 s refresh.
    let local = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[]);
    let me = pm.local_node_id;
    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    assert!(rdv_msgs_to(&out, mock_server2()).iter().any(is_register));
    let not_found = rdv_bytes(&yip_rendezvous::Message::NotFound { node: me });
    let _ = pm.on_udp(mock_server2(), &not_found, 100);
    let out = pm
        .tick(110)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    assert!(
        rdv_msgs_to(&out, mock_server2()).iter().any(is_register),
        "re-registered with the relay that answered NotFound"
    );
    assert!(
        !rdv_msgs_to(&out, mock_server()).iter().any(is_register),
        "the other relay keeps its schedule"
    );
    // An unsolicited `NotFound` (no self-lookup in flight) does nothing, so
    // a spoofed stream cannot drive registrations.
    let _ = pm.on_udp(mock_server2(), &peer_info(me), 150);
    let _ = pm.on_udp(mock_server2(), &not_found, 160);
    let _ = pm.on_udp(mock_server2(), &not_found, 170);
    let out = pm
        .tick(180)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    assert!(!rdv_msgs_to(&out, mock_server2()).iter().any(is_register));
}

#[test]
fn a_relay_that_always_answers_not_found_gets_one_early_registration_per_cycle() {
    // A relay that never holds our registration (no roots for our network,
    // or it refuses our record) must not drive a register / lookup /
    // NotFound loop at tick rate; it is marked down like a silent one.
    let local = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[]);
    let me = pm.local_node_id;
    let not_found = rdv_bytes(&yip_rendezvous::Message::NotFound { node: me });
    let mut registers = 0;
    let mut down_by_12s = false;
    for t in (0..30_000u64).step_by(50) {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        let to_b = rdv_msgs_to(&out, mock_server2());
        registers += to_b.iter().filter(|m| is_register(m)).count();
        answer_self_lookups(&mut pm, &out, &[mock_server()], t);
        let self_lookup = |m: &yip_rendezvous::Message| matches!(m, yip_rendezvous::Message::Lookup { node } if *node == me);
        if to_b.iter().any(self_lookup) {
            let _ = pm.on_udp(mock_server2(), &not_found, t + 1);
        }
        if t == 12_000 {
            down_by_12s = !pm.relays.is_up(1);
        }
    }
    // The first registration, one early re-registration, then the normal
    // 16-24 s refresh and at most one early one after it.
    assert!(registers <= 4, "{registers} registrations in 30 s");
    assert!(down_by_12s, "misses still mark the relay down");
}

#[test]
fn obf_wraps_rendezvous_traffic_to_and_from_either_relay() {
    let psk = [5u8; 32];
    let key = yip_obf::derive_key(&psk);
    let (mut pm, node) = relayed_peer_on_two_relays();
    pm.set_obf_psk(Some(psk));
    pm.peers[0].relay_track.found = 0b10;
    let mut out = vec![pm.relay_wrap(0, vec![0xAA]).expect("relay_wrap")];
    assert_eq!(out[0].dst, mock_server2());
    pm.obf_egress(&mut out);
    let (ptype, body) = yip_obf::deobfuscate(&key, &out[0].bytes).expect("obfuscated");
    assert_eq!(
        ptype,
        yip_obf::RDV_TYPE,
        "wrapped whole as rendezvous traffic"
    );
    assert!(matches!(
        yip_rendezvous::decode(&body),
        Some(yip_rendezvous::Message::RelaySend { dst, .. }) if dst == node
    ));

    // Ingress from the secondary is unwrapped as rendezvous traffic too.
    pm.peers[0].relay_track.found = 0;
    let wire = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &peer_info(node), 0).expect("obf");
    let _ = pm.on_udp(mock_server2(), &wire, 1);
    assert_eq!(pm.peers[0].relay_track.found, 0b10);
}

#[test]
fn replacing_the_relays_remaps_found_bits_by_relay_address() {
    let (mut pm, node) = relayed_peer_on_two_relays();
    let s3: SocketAddr = "203.0.113.3:51821".parse().unwrap();
    let primary_id = mock_server().to_string();
    let mock = |server| -> Box<dyn Rendezvous> {
        Box::new(MockRdv {
            server,
            sent: SentLog::default(),
        })
    };
    pm.peers[0].relay_track.found = 0b10; // found on the secondary only
                                          // The secondary becomes the primary; a new relay joins.
    pm.replace_relays(vec![
        ("secondary".to_string(), mock(mock_server2())),
        ("third".to_string(), mock(s3)),
    ]);
    assert_eq!(
        pm.peers[0].relay_track.found, 0b01,
        "bit follows the relay's address"
    );
    assert_eq!(
        pm.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server2())
    );
    assert!(pm.is_shard0_control_datagram(s3, &[0xFF]));
    assert!(!pm.is_shard0_control_datagram(mock_server(), &[0xFF]));

    // A relay that keeps its id but moves is new: its bit is dropped.
    let s4: SocketAddr = "203.0.113.4:51821".parse().unwrap();
    pm.peers[0].relay_track.found = 0b11;
    pm.replace_relays(vec![
        ("secondary".to_string(), mock(s4)),
        ("third".to_string(), mock(s3)),
    ]);
    assert_eq!(pm.peers[0].relay_track.found, 0b10);
    // A relay renamed at the same address is the same relay (#455).
    pm.replace_relays(vec![("renamed".to_string(), mock(s3))]);
    assert_eq!(pm.peers[0].relay_track.found, 0b01, "bit kept");
    assert_eq!(pm.relay_status()[0].id, "renamed");

    // A dropped relay's bit goes; found nowhere falls back to slot 0.
    pm.replace_relays(vec![(primary_id, mock(mock_server()))]);
    assert_eq!(pm.peers[0].relay_track.found, 0);
    let _ = node;
    assert_eq!(
        pm.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server())
    );
}

#[test]
fn worker_shards_relay_through_the_relay_shard0_picks() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let pk = pm.peers[0].pubkey;
    let via = |pm: &mut PeerManager| -> Vec<SocketAddr> {
        pm.drain_shard_msgs()
            .filter_map(|m| match m {
                ShardMsg::RelayVia { peer_pk, addr } if peer_pk == pk => Some(addr),
                _ => None,
            })
            .collect()
    };
    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    answer_self_lookups(&mut pm, &out, &[mock_server(), mock_server2()], 0);
    assert_eq!(
        via(&mut pm),
        vec![mock_server()],
        "the first pick is announced"
    );
    let _ = pm.tick(100);
    assert!(via(&mut pm).is_empty(), "only changes are announced");
    // The primary dies.
    let mut seen = Vec::new();
    for t in (200..20_000).step_by(100) {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server2()], t);
        seen.extend(via(&mut pm));
    }
    assert_eq!(seen, vec![mock_server2()]);

    // A dropped session forgets the announcement, so the re-established
    // peer is announced again (a worker may have recreated it).
    let tag = 0x1234_5678_9abc_def0;
    pm.drop_session(0, 20_000);
    assert_eq!(pm.peers[0].relay_track.via, None);
    pm.peers[0].state = PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(
        Box::new(fake_established_dataplane(tag, mock_server())),
        0,
    )));
    pm.peers[0].relay = true;
    let _ = pm.drain_shard_msgs().count();
    let _ = pm.tick(20_100);
    assert_eq!(via(&mut pm), vec![mock_server2()], "re-announced");

    // A worker follows the announcement.
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let mut worker = PeerManager::new(
        local.private,
        local.public,
        &[rdv_only_peer(&peer_kp)],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    worker.set_rdv_server_addrs(vec![mock_server(), mock_server2()]);
    worker.peers[0].relay = true;
    assert_eq!(
        worker.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server()),
        "before any announcement: the primary"
    );
    worker.set_relay_via(peer_kp.public, mock_server2());
    assert_eq!(
        worker.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server2())
    );
}

#[test]
fn a_relay_via_lost_on_a_full_worker_queue_is_announced_again() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let pk = pm.peers[0].pubkey;
    let (tx, rx) = yip_io::spsc::spsc_channel::<ShardMsg, 4>();
    let tx = [Some(tx)];
    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    answer_self_lookups(&mut pm, &out, &[mock_server(), mock_server2()], 0);
    crate::sharding::share_with_shards(&mut pm, &tx);
    let mut worker_msgs = Vec::new();
    while let Some(m) = rx.pop() {
        worker_msgs.push(m);
    }
    assert!(worker_msgs.iter().any(
        |m| matches!(m, ShardMsg::RelayVia { peer_pk, addr } if *peer_pk == pk && *addr == mock_server())
    ));

    // The worker's queue fills up; then the primary dies and the switch to
    // the secondary is announced into the full queue, and lost.
    while tx[0]
        .as_ref()
        .unwrap()
        .push(ShardMsg::SessionDropped([0; 32]))
        .is_ok()
    {}
    // A relay list queued during the hold is owed; the re-announced choice
    // comes after it.
    pm.shard_msgs
        .push(ShardMsg::RelayAddrs(vec![mock_server(), mock_server2()]));
    let mut t = 100;
    while pm.relay_wrap(0, vec![0xAA]).map(|d| d.dst) != Some(mock_server2()) {
        assert!(t < 30_000, "the primary is never declared down");
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server2()], t);
        crate::sharding::share_with_shards(&mut pm, &tx);
        t += 100;
    }
    let step = |pm: &mut PeerManager, t: u64| {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(pm, &out, &[mock_server2()], t);
        crate::sharding::share_with_shards(pm, &tx);
    };
    for _ in 0..3 {
        step(&mut pm, t);
        t += 100;
    }
    while let Some(m) = rx.pop() {
        assert!(
            matches!(m, ShardMsg::SessionDropped(_)),
            "the queue was full: {m:?}"
        );
    }

    // The queue drains; the switch reaches the worker on a later tick
    // (well within one registration refresh).
    let mut got = None;
    let mut list_seen = false;
    for t in (t..t + 16_000).step_by(100) {
        step(&mut pm, t);
        while let Some(m) = rx.pop() {
            match m {
                ShardMsg::RelayAddrs(_) => list_seen = true,
                ShardMsg::RelayVia { peer_pk, addr } if peer_pk == pk => {
                    assert!(list_seen, "a relay choice before the list naming it");
                    got = Some(addr);
                }
                _ => {}
            }
        }
        if got.is_some() {
            break;
        }
    }
    assert_eq!(got, Some(mock_server2()), "the lost switch is re-announced");

    // A worker following it sends the peer's relayed data to the secondary.
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let mut worker = PeerManager::new(
        local.private,
        local.public,
        &[rdv_only_peer(&peer_kp)],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    worker.set_rdv_server_addrs(vec![mock_server(), mock_server2()]);
    worker.peers[0].relay = true;
    worker.set_relay_via(peer_kp.public, got.unwrap());
    assert_eq!(
        worker.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server2())
    );
}

/// A datagram from the peer `node` relayed by the relay that sends it.
fn relayed_from(node: NodeId) -> Vec<u8> {
    rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node,
        payload: vec![PacketType::Data as u8, 0, 0, 0, 0, 0, 0, 0, 0],
    })
}

/// A relayed peer pair: `pm_a` reaches `pm_b` through two mock relays
/// (found on both), over a real session, so `pm_b`'s packets open at `pm_a`.
fn relayed_pair_on_two_relays() -> (PeerManager, PeerManager, NodeId) {
    let (mut pm_a, pm_b, _ep_a, _ep_b, _kp_a, kp_b) = established_pm_pair(u64::MAX / 4);
    pm_a.add_relay(
        mock_server().to_string(),
        Box::new(MockRdv {
            server: mock_server(),
            sent: SentLog::default(),
        }),
    );
    let _ = add_mock_secondary(&mut pm_a);
    pm_a.peers[0].relay = true;
    let node_b = node_id(&kp_b.public);
    let _ = pm_a.on_udp(mock_server(), &peer_info(node_b), 0);
    let _ = pm_a.on_udp(mock_server2(), &peer_info(node_b), 0);
    assert_eq!(pm_a.peers[0].relay_track.found, 0b11);
    (pm_a, pm_b, node_b)
}

/// A genuine data packet from `pm_b` to its peer, as a relay delivers it.
fn genuine_relayed(pm_b: &mut PeerManager, node_b: NodeId, now_ms: u64) -> Vec<u8> {
    let payload = pm_b.on_tun(&dummy_tun_pkt(), now_ms)[0].bytes.clone();
    rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node_b,
        payload,
    })
}

/// A genuine encrypted control frame from `pm_b` to its peer (inner type
/// `inner`), unwrapped: what `pm_b` would send on a direct path.
fn genuine_control(pm_b: &mut PeerManager, inner: u8) -> Vec<u8> {
    let est = pm_b.peers[0]
        .state
        .as_established_mut()
        .expect("pm_b is established");
    let nonce = est.ctrl_send_nonce();
    est.set_ctrl_send_nonce(nonce + 1);
    est.ctrl_codec().seal(nonce, inner, b"x", OBF_MTU_BUDGET)
}

/// [`genuine_control`] as a relay delivers it.
fn genuine_relayed_control(pm_b: &mut PeerManager, node_b: NodeId, inner: u8) -> Vec<u8> {
    rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node_b,
        payload: genuine_control(pm_b, inner),
    })
}

/// A control frame "from" `node_b` that does not open.
fn forged_relayed_control(node_b: NodeId) -> Vec<u8> {
    let mut payload = vec![PacketType::EncryptedControl as u8];
    payload.extend_from_slice(&[0x5A; 80]);
    rdv_bytes(&yip_rendezvous::Message::RelayDeliver {
        src: node_b,
        payload,
    })
}

#[test]
fn an_authenticated_relayed_control_frame_credits_its_relay() {
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    let dst = |pm: &mut PeerManager| pm.relay_wrap(0, vec![1]).map(|d| d.dst);
    assert_eq!(dst(&mut pm), Some(mock_server()));
    // A forged control frame through the secondary credits nothing.
    let _ = pm.on_udp(mock_server2(), &forged_relayed_control(node), 5);
    assert_eq!(dst(&mut pm), Some(mock_server()), "forgery: no switch");
    // A genuine one does, whatever its inner type (not only gossip).
    let dg = genuine_relayed_control(&mut pm_b, node, 0x7E);
    let _ = pm.on_udp(mock_server2(), &dg, 10);
    assert_eq!(
        dst(&mut pm),
        Some(mock_server2()),
        "egress follows the relay that delivered the control frame"
    );
    let dg = genuine_relayed_control(&mut pm_b, node, crate::control_codec::INNER_TYPE_GOSSIP);
    let _ = pm.on_udp(mock_server(), &dg, 20);
    assert_eq!(dst(&mut pm), Some(mock_server()), "gossip credits too");
}

#[test]
fn an_idle_peers_control_frames_keep_its_found_bit() {
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    // Only control frames arrive, through the secondary, every 30 s: the
    // secondary's bit never ages out (the primary's, unconfirmed, does).
    let mut t = 0;
    while t <= 3 * super::relay::REG_TTL_MS {
        let dg = genuine_relayed_control(&mut pm_b, node, 0x7E);
        let _ = pm.on_udp(mock_server2(), &dg, t);
        pm.peers[0].relay_track.age(t + 1);
        assert_ne!(pm.peers[0].relay_track.found & 0b10, 0, "at {t} ms");
        t += 30_000;
    }
    assert_eq!(pm.peers[0].relay_track.found, 0b10);
}

#[test]
fn a_direct_control_frame_after_a_forged_relayed_one_credits_no_relay() {
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    let ep_b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    assert_eq!(pm.peers[0].endpoint, Some(ep_b));
    // A forged frame leaves the secondary as the delivering relay...
    let _ = pm.on_udp(mock_server2(), &forged_relayed_control(node), 5);
    // ...and a genuine frame then arrives directly: no relay delivered it.
    let dg = genuine_control(&mut pm_b, 0x7E);
    let _ = pm.on_udp(ep_b, &dg, 10);
    assert_eq!(
        pm.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server()),
        "the secondary is not credited"
    );
}

#[test]
fn relayed_egress_follows_the_relay_the_peer_uses() {
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    let dst = |pm: &mut PeerManager| pm.relay_wrap(0, vec![1]).map(|d| d.dst);
    assert_eq!(dst(&mut pm), Some(mock_server()));
    // A datagram that does not open, "from" the peer through the secondary,
    // neither claims the peer for that relay nor moves its egress.
    let _ = pm.on_udp(mock_server2(), &relayed_from(node), 5);
    assert_eq!(
        dst(&mut pm),
        Some(mock_server()),
        "garbage does not switch egress"
    );
    // The peer's traffic now arrives only through the secondary.
    let dg = genuine_relayed(&mut pm_b, node, 10);
    let _ = pm.on_udp(mock_server2(), &dg, 10);
    assert_eq!(
        dst(&mut pm),
        Some(mock_server2()),
        "egress follows the relay the peer uses"
    );
    let dg = genuine_relayed(&mut pm_b, node, 20);
    let _ = pm.on_udp(mock_server(), &dg, 20);
    assert_eq!(dst(&mut pm), Some(mock_server()));
    // A relay that delivered last but is down is not used.
    let dg = genuine_relayed(&mut pm_b, node, 30);
    let _ = pm.on_udp(mock_server2(), &dg, 30);
    assert_eq!(dst(&mut pm), Some(mock_server2()));
    let _ = pm.tick(100);
    for t in [2_100, 4_100, 6_100] {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server()], t);
    }
    assert!(!pm.relays.is_up(1));
    assert_eq!(dst(&mut pm), Some(mock_server()));
}

#[test]
fn a_relay_the_peer_left_ages_out_of_its_found_set() {
    let (mut pm, node) = relayed_peer_on_two_relays();
    let both = [mock_server(), mock_server2()];
    // The peer left the primary: it stays up but stops confirming the peer;
    // the secondary keeps answering lookups for it.
    let mut relookups = [0usize; 2];
    let mut moved = None;
    let mut t = 100;
    while t <= 90_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        for (k, s) in both.iter().enumerate() {
            relookups[k] += rdv_msgs_to(&out, *s)
                .iter()
                .filter(|m| matches!(m, yip_rendezvous::Message::Lookup { node: n } if *n == node))
                .count();
        }
        answer_self_lookups(&mut pm, &out, &both, t);
        answer_peer_lookups(&mut pm, &out, node, &[mock_server2()], &[], t);
        if pm.relay_wrap(0, vec![1]).map(|d| d.dst) == Some(mock_server2()) {
            moved = Some(t);
            break;
        }
        t += 100;
    }
    let moved = moved.expect("egress leaves the relay that stopped confirming the peer");
    assert!(
        moved <= super::relay::REG_TTL_MS + 100,
        "moved at {moved} ms, past the 60000 ms TTL"
    );
    assert!(pm.relays.is_up(0), "the primary stayed up throughout");
    assert!(
        relookups[0] >= 2 && relookups[1] >= 2,
        "a relayed peer is looked up again on every up relay: {relookups:?}"
    );

    // The primary holds the peer again: it re-enters the found set at the
    // next lookup round, and the primary is preferred again.
    let mut back = false;
    while t <= moved + 30_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &both, t);
        answer_peer_lookups(&mut pm, &out, node, &both, &[], t);
        if pm.relay_wrap(0, vec![1]).map(|d| d.dst) == Some(mock_server()) {
            back = true;
            break;
        }
        t += 100;
    }
    assert!(back, "a relay that holds the peer again is used again");

    // A NotFound clears the bit at once.
    let not_found = rdv_bytes(&yip_rendezvous::Message::NotFound { node });
    let _ = pm.on_udp(mock_server(), &not_found, t + 1);
    assert_eq!(pm.peers[0].relay_track.found, 0b10);
    assert_eq!(
        pm.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server2())
    );
}

#[test]
fn the_first_relay_to_answer_drives_punching() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[rdv_only_peer(&peer_kp)]);
    let node = node_id(&peer_kp.public);
    let _ = pm.tick(0);
    let info = |port: u16| {
        rdv_bytes(&yip_rendezvous::Message::PeerInfo {
            node,
            reflexive: SocketAddr::from(([198, 51, 100, 7], port)),
            record: None,
        })
    };
    let _ = pm.on_udp(mock_server2(), &info(40_001), 1);
    let _ = pm.on_udp(mock_server(), &info(40_002), 2);
    assert_eq!(
        pm.peers[0].path.candidate(),
        Some(SocketAddr::from(([198, 51, 100, 7], 40_001))),
        "the first answer is the punch target"
    );
    assert_eq!(
        pm.peers[0].relay_track.found, 0b11,
        "the later answer still counts"
    );
}

#[test]
fn a_single_relay_gets_no_carrying_probes() {
    let (mut pm, _local, _peer, _tag) = established_relay_pm(u64::MAX / 4);
    let me = pm.local_node_id;
    let (mut regs, mut self_lookups, mut peer_lookups) = (0usize, 0usize, 0usize);
    assert!(matches!(pm.peers[0].state, PeerSessionState::Established(_)) && pm.peers[0].relay);
    let mut t = 0;
    while t <= 60_000 {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        for m in rdv_msgs_to(&out, mock_server()) {
            match m {
                yip_rendezvous::Message::Register { .. } => regs += 1,
                yip_rendezvous::Message::Lookup { node } if node == me => self_lookups += 1,
                yip_rendezvous::Message::Lookup { .. } => peer_lookups += 1,
                _ => {}
            }
        }
        answer_self_lookups(&mut pm, &out, &[mock_server()], t);
        t += 100;
    }
    assert!(regs >= 3);
    assert_eq!(
        self_lookups, regs,
        "one self-lookup per registration, no 5 s probes"
    );
    assert_eq!(
        peer_lookups, 0,
        "no periodic re-lookups of an established relayed peer with one relay"
    );
}

#[test]
fn the_first_relay_to_hint_drives_punching() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[rdv_only_peer(&peer_kp)]);
    let node = node_id(&peer_kp.public);
    let _ = pm.tick(0);
    let hint = |port: u16| {
        rdv_bytes(&yip_rendezvous::Message::PunchHint {
            node,
            reflexive: SocketAddr::from(([198, 51, 100, 9], port)),
        })
    };
    let first = SocketAddr::from(([198, 51, 100, 9], 40_011));
    let out = udp_of(pm.on_udp(mock_server2(), &hint(40_011), 1));
    assert!(out.iter().any(|d| d.dst == first), "the first hint punches");
    let out = udp_of(pm.on_udp(mock_server(), &hint(40_012), 2));
    assert!(out.is_empty(), "a later hint from another relay does not");
    assert_eq!(pm.peers[0].path.candidate(), Some(first));
    assert_eq!(pm.peers[0].relay_track.found, 0b11);
}

// ── Relay sharding boundaries (mutation tests, #386) ───────────────────

/// A node with no relay, `peers` configured, CA keys present (so it takes
/// a controller relay list).
fn pm_without_relays(peers: &[PeerConfig]) -> PeerManager {
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        peers,
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.ca_keys_configured = true;
    pm
}

fn one_relay_list() -> Vec<yip_proto::ctrl::RelayEndpoint> {
    vec![yip_proto::ctrl::RelayEndpoint {
        id: "r1".into(),
        uri: "192.0.2.90:4000".into(),
    }]
}

#[test]
fn an_admitted_member_starts_on_the_path_it_can_use() {
    use crate::path::PathStage;
    let local = generate_keypair();
    let (mut pm, _a, _b) = pm_with_two_mock_rdvs(&local, &[]);
    let stage_of = |pm: &PeerManager| pm.peers.last().unwrap().path.stage();
    pm.admit_member([0x51; 32], vec![], 0);
    assert_eq!(
        stage_of(&pm),
        PathStage::Punching,
        "no endpoint, relays: punch"
    );
    pm.admit_member(
        [0x52; 32],
        vec![
            "0.0.0.0:1000".parse().unwrap(),
            "10.0.0.52:0".parse().unwrap(),
        ],
        0,
    );
    assert_eq!(
        stage_of(&pm),
        PathStage::Punching,
        "unusable endpoints are dropped"
    );
    pm.admit_member([0x53; 32], vec!["10.0.0.53:1000".parse().unwrap()], 0);
    assert_eq!(stage_of(&pm), PathStage::Direct);
    let mut bare = pm_without_relays(&[]);
    bare.admit_member([0x54; 32], vec![], 0);
    assert_eq!(stage_of(&bare), PathStage::Failed, "no endpoint, no relay");
}

#[test]
fn an_empty_relay_address_list_keeps_the_current_one() {
    let mut pm = pm_without_relays(&[]);
    let a: SocketAddr = "192.0.2.91:4000".parse().unwrap();
    pm.set_rdv_server_addrs(vec![a]);
    assert_eq!(pm.rdv_server_addrs, vec![a]);
    pm.set_rdv_server_addrs(Vec::new());
    assert_eq!(pm.rdv_server_addrs, vec![a]);
}

#[test]
fn a_single_shard_node_announces_nothing_to_workers() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    answer_self_lookups(&mut pm, &out, &[mock_server(), mock_server2()], 0);
    pm.replace_relays(vec![(
        "secondary".to_string(),
        Box::new(MockRdv {
            server: mock_server2(),
            sent: SentLog::default(),
        }),
    )]);
    let _ = pm.tick(100);
    let msgs: Vec<_> = pm.drain_shard_msgs().collect();
    assert!(msgs.is_empty(), "{} shard messages", msgs.len());
}

#[test]
fn shard0_resends_relay_addresses_only_with_a_registration() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let addrs = |pm: &mut PeerManager| {
        pm.drain_shard_msgs()
            .filter(|m| matches!(m, ShardMsg::RelayAddrs(_)))
            .count()
    };
    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    answer_self_lookups(&mut pm, &out, &[mock_server(), mock_server2()], 0);
    assert_eq!(addrs(&mut pm), 1, "registrations due: resent");
    let _ = pm.tick(100);
    assert_eq!(addrs(&mut pm), 0, "none due: not resent");
}

#[test]
fn a_first_relay_list_restarts_only_peers_not_connecting() {
    use crate::path::PathStage;
    // An established peer is left alone, even on a failed path.
    let mut pm = pm_without_relays(&[peer_cfg(0x61, "10.0.0.61:1000")]);
    let dp = fake_established_dataplane(0x77, "10.0.0.61:1000".parse().unwrap());
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
    pm.peers[0].path = PathState::new(false, false, 0);
    pm.set_relay_list(&one_relay_list(), 10);
    assert!(!pm.relays.is_empty());
    assert_eq!(pm.peers[0].path.stage(), PathStage::Failed);

    // An idle peer starts over, now with a relay to fall back on.
    let mut pm = pm_without_relays(&[peer_cfg(0x62, "10.0.0.62:1000")]);
    pm.peers[0].path = PathState::new(true, false, 0);
    pm.set_relay_list(&one_relay_list(), 10);
    assert!(pm.peers[0].path.has_rendezvous());

    // A handshaking peer starts over only from a failed path search.
    let mut pm = pm_without_relays(&[peer_cfg(0x63, "10.0.0.63:1000")]);
    let _ = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    assert!(matches!(
        pm.peers[0].state,
        PeerSessionState::Handshaking(_)
    ));
    pm.peers[0].path = PathState::new(false, false, 0);
    pm.set_relay_list(&one_relay_list(), 10);
    assert_eq!(pm.peers[0].path.stage(), PathStage::Direct);
    let mut pm = pm_without_relays(&[peer_cfg(0x64, "10.0.0.64:1000")]);
    let _ = pm.on_tun(&dummy_tun_pkt(), 0).to_vec();
    pm.peers[0].path = PathState::new(true, false, 0);
    pm.set_relay_list(&one_relay_list(), 10);
    assert!(
        !pm.peers[0].path.has_rendezvous(),
        "a live path search is not restarted"
    );
}

/// A node run from the controller keeps its certificate in the state's
/// `.cert`, with no `cert=` line: startup points `cert_path` there, so
/// `reload` of the same config must not call that a change (#459).
#[test]
fn reload_keeps_the_controller_states_cert_and_ca() {
    reload_with_controller_state(true);
}

/// The same with no `control_state=`: the state is `<config>.ctrl`, found
/// from the config path the node started with.
#[test]
fn reload_finds_the_controller_state_beside_the_config() {
    reload_with_controller_state(false);
}

fn reload_with_controller_state(explicit_state: bool) {
    use ed25519_dalek::SigningKey;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ca = SigningKey::from_bytes(&[0x61; 32]);
    let local = generate_keypair();
    let sign = SigningKey::from_bytes(&[0x62; 32]);
    let own = mk_cert(&ca, local.public, sign.verifying_key().to_bytes());
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own.clone(),
        sign.to_bytes(),
        empty_roots(),
        vec![],
    );
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let dir = std::env::temp_dir().join(format!(
        "yipd-reload-ctrl-{}-{explicit_state}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("yipd.conf");
    let state = if explicit_state {
        dir.join("n.ctrl")
    } else {
        dir.join("yipd.conf.ctrl")
    };
    let state_line = if explicit_state {
        format!("control_state={}\n", state.display())
    } else {
        String::new()
    };
    let ca_addr = "127.0.0.1:4443";
    crate::ctrl_state::save_identity(
        &state,
        &crate::ctrl_state::CtrlIdentity {
            version: 1,
            control_url: "https://ctrl.example".into(),
            mesh_id: "m1".into(),
            node_id: "n1".into(),
            local_public: hex(&local.public),
            local_private: None,
            local_pq_seed: None,
            pq_public: None,
            sign_private: hex(&sign.to_bytes()).into(),
            ipv4: None,
            ca_addr: Some(ca_addr.into()),
            ctrl_public: None,
            ctrl_rotated_from: None,
        },
    )
    .unwrap();
    let cert_file = crate::ctrl_state::cert_path(&state);
    save_cert(&cert_file, &own).unwrap();
    // As startup left it: certificate file and CA from the state.
    pm.set_cert_path(Some(cert_file));
    pm.set_threshold_ca_server(Some(ca_addr.parse().unwrap()));

    pm.set_config_path(Some(conf.clone()));
    let text = format!(
        "local_private={}\nlocal_public={}\n\
         peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
         peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n\
         control_url=https://ctrl.example\n{state_line}",
        hex(&local.private),
        hex(&local.public),
        pm.listen_port,
    );
    std::fs::write(&conf, &text).unwrap();
    let ok = pm.reload_config(Some(conf.to_str().unwrap()));
    assert!(ok.is_ok(), "nothing changed: {ok:?}");

    // `reload OTHER-FILE` does not move the node's own config path, so a
    // plain `reload` after it still finds the state.
    let other = dir.join("other.conf");
    std::fs::write(&other, &text).unwrap();
    let ok = pm.reload_config(Some(other.to_str().unwrap()));
    assert!(ok.is_ok(), "other file: {ok:?}");
    let ok = pm.reload_config(None);
    assert!(ok.is_ok(), "plain reload after it: {ok:?}");
    assert_eq!(pm.config_path(), Some(conf.as_path()));

    // A state for another controller is an error, not a silent skip.
    std::fs::write(&conf, text.replace("ctrl.example", "other.example")).unwrap();
    let error = pm.reload_config(Some(conf.to_str().unwrap())).unwrap_err();
    assert!(error.contains("enrolment"), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With no config path from startup, the file `reload` was given becomes it;
/// with one, it stays.
#[test]
fn reload_adopts_a_config_path_only_when_it_has_none() {
    let local = generate_keypair();
    let dir = std::env::temp_dir().join(format!("yipd-reload-adopt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let port = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    )
    .listen_port;
    let text = format!(
        "local_private={}\nlocal_public={}\n\
         peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
         peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n",
        hex(&local.private),
        hex(&local.public),
        port,
    );
    let (a, b) = (dir.join("a.conf"), dir.join("b.conf"));
    std::fs::write(&a, &text).unwrap();
    std::fs::write(&b, &text).unwrap();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert_eq!(pm.config_path(), None);
    pm.reload_config(Some(a.to_str().unwrap())).unwrap();
    assert_eq!(pm.config_path(), Some(a.as_path()));
    pm.reload_config(Some(b.to_str().unwrap())).unwrap();
    assert_eq!(pm.config_path(), Some(a.as_path()));
    pm.reload_config(None).unwrap();
    assert_eq!(pm.config_path(), Some(a.as_path()));
    std::fs::remove_dir_all(&dir).unwrap();
}

// ── relay peer pass cadence (#455) ────────────────────────────────────

#[test]
fn the_relay_peer_pass_runs_every_250_ms_not_every_tick() {
    assert_eq!(RELAY_PEER_PASS_MS, 250);
    let (mut pm, _node) = relayed_peer_on_two_relays();
    // Both found bits were confirmed at 0; nobody confirms them again.
    let _ = pm.tick(59_900);
    assert_eq!(pm.peers[0].relay_track.found, 0b11, "within the TTL");
    // Past the TTL, but the next pass is not due until 59_900 + 250.
    let _ = pm.tick(60_100);
    let _ = pm.tick(60_149);
    assert_eq!(
        pm.peers[0].relay_track.found, 0b11,
        "no pass between two passes"
    );
    let _ = pm.tick(60_150);
    assert_eq!(pm.peers[0].relay_track.found, 0, "the pass at +250 ms ages");
}

#[test]
fn the_first_tick_runs_the_relay_peer_pass() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    pm.peers[0].relay_track.found = 0b10;
    let _ = pm.tick(5);
    assert_eq!(pm.relay_carrying, 0b10, "carrying computed at once");
}

#[test]
fn the_carrying_mask_names_the_slots_relayed_peers_use() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    assert_eq!(pm.relay_carrying_mask(0), 0b01, "both found: the primary");
    pm.peers[0].relay_track.found = 0b10;
    assert_eq!(pm.relay_carrying_mask(0), 0b10);
    // A peer that is not relayed carries nothing.
    pm.peers[0].relay = false;
    assert_eq!(pm.relay_carrying_mask(0), 0);
    // Computing the mask announces nothing, even on shard 0 of many.
    pm.peers[0].relay = true;
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let _ = pm.relay_carrying_mask(0);
    assert_eq!(pm.drain_shard_msgs().count(), 0);
    assert_eq!(pm.peers[0].relay_track.via, None);
}

#[test]
fn announcing_tells_workers_each_changed_relay_once() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    let vias = |pm: &mut PeerManager| -> Vec<SocketAddr> {
        pm.drain_shard_msgs()
            .filter_map(|m| match m {
                ShardMsg::RelayVia { addr, .. } => Some(addr),
                _ => None,
            })
            .collect()
    };
    // A single-shard node announces nothing.
    pm.announce_relay_vias();
    assert!(vias(&mut pm).is_empty());
    pm.set_num_shards(2);
    // A worker shard announces nothing either.
    pm.set_shard_id(1);
    pm.announce_relay_vias();
    assert!(vias(&mut pm).is_empty());
    pm.set_shard_id(0);
    pm.announce_relay_vias();
    assert_eq!(vias(&mut pm), vec![mock_server()]);
    pm.announce_relay_vias();
    assert!(vias(&mut pm).is_empty(), "unchanged: not again");
    pm.peers[0].relay_track.found = 0b10;
    pm.announce_relay_vias();
    assert_eq!(vias(&mut pm), vec![mock_server2()]);
    // Not established: not announced.
    pm.peers[0].relay_track.found = 0b01;
    pm.peers[0].state = PeerSessionState::Idle;
    pm.announce_relay_vias();
    assert!(vias(&mut pm).is_empty());
}

#[test]
fn a_relay_replace_reruns_the_pass_on_the_next_tick() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let _ = pm.tick(0);
    let _ = pm.drain_shard_msgs().count();
    assert_eq!(pm.relay_carrying, 0b01);
    // The primary leaves: the secondary is now slot 0.
    pm.replace_relays(vec![(
        mock_server2().to_string(),
        Box::new(MockRdv {
            server: mock_server2(),
            sent: SentLog::default(),
        }),
    )]);
    let _ = pm.drain_shard_msgs().count();
    let _ = pm.tick(1);
    assert_eq!(pm.relay_carrying, 0b01, "recomputed over the new slots");
    let vias: Vec<SocketAddr> = pm
        .drain_shard_msgs()
        .filter_map(|m| match m {
            ShardMsg::RelayVia { addr, .. } => Some(addr),
            _ => None,
        })
        .collect();
    assert_eq!(vias, vec![mock_server2()], "re-announced 1 ms later");
}

#[test]
fn relookups_still_run_after_the_idle_lookup_loop() {
    let (mut pm, node) = relayed_peer_on_two_relays();
    pm.relays.set_rng(Box::new(|| 0));
    let both = [mock_server(), mock_server2()];
    // The first pass schedules the relayed peer's re-lookup at 16 s.
    let out = pm
        .tick(0)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    answer_self_lookups(&mut pm, &out, &both, 0);
    assert_eq!(pm.peers[0].relay_track.relookup_ms, Some(16_000));
    // An idle peer to look up arrives: the idle loop runs first, then the
    // re-lookups, in the same tick.
    pm.admit_member([0x51; 32], vec![], 16_000);
    let idle_node = pm.peers[1].node;
    assert!(matches!(pm.peers[1].state, PeerSessionState::Idle));
    let out = pm
        .tick(16_000)
        .map(<[EgressDatagram]>::to_vec)
        .unwrap_or_default();
    for relay in both {
        let msgs = rdv_msgs_to(&out, relay);
        let looked_up = |n: NodeId| {
            msgs.iter()
                .any(|m| matches!(m, yip_rendezvous::Message::Lookup { node: x } if *x == n))
        };
        assert!(looked_up(idle_node), "idle peer looked up at {relay}");
        assert!(looked_up(node), "relayed peer re-looked up at {relay}");
    }
    assert_eq!(pm.peers[0].relay_track.relookup_ms, Some(32_000));
}

#[test]
fn a_controller_relay_at_our_listen_address_is_refused() {
    let mut pm = pm_without_relays(&[]);
    pm.set_listen_addr("192.0.2.90:4000".parse().unwrap());
    assert_eq!(pm.listen_port(), 4000);
    pm.set_relay_list(&one_relay_list(), 10);
    assert!(pm.relays.is_empty(), "192.0.2.90:4000 is this node");
    // Bound elsewhere, the same list is taken.
    pm.set_listen_addr("192.0.2.91:4000".parse().unwrap());
    pm.set_relay_list(&one_relay_list(), 20);
    assert_eq!(pm.relays.addrs(), vec!["192.0.2.90:4000".parse().unwrap()]);
}

#[test]
fn a_controller_relay_at_an_interface_address_of_a_wildcard_bind_is_refused() {
    // The relay list's 192.0.2.90:4000 is one of this host's addresses.
    fn ifaces() -> Vec<std::net::IpAddr> {
        vec!["192.0.2.90".parse().unwrap()]
    }
    fn no_ifaces() -> Vec<std::net::IpAddr> {
        Vec::new()
    }
    let mut pm = pm_without_relays(&[]);
    pm.local_ips = ifaces;
    pm.set_listen_addr("[::]:4000".parse().unwrap());
    pm.set_relay_list(&one_relay_list(), 10);
    assert!(pm.relays.is_empty(), "192.0.2.90:4000 is this node");
    // The interface list is read again for each list: the address is gone.
    pm.local_ips = no_ifaces;
    pm.set_relay_list(&one_relay_list(), 20);
    assert_eq!(pm.relays.addrs(), vec!["192.0.2.90:4000".parse().unwrap()]);
    // An explicit bind is that address alone, whatever the interfaces.
    let mut pm = pm_without_relays(&[]);
    pm.local_ips = ifaces;
    pm.set_listen_addr("192.0.2.91:4000".parse().unwrap());
    pm.set_relay_list(&one_relay_list(), 10);
    assert_eq!(pm.relays.addrs(), vec!["192.0.2.90:4000".parse().unwrap()]);
}

/// `reload` of `listen` against a node whose socket is bound at `bound`
/// after starting from a config with `configured` (#467).
fn reload_listen(configured: &str, bound: &str, reloaded: &str) -> Result<(), String> {
    let kp = generate_keypair();
    let mut pm = PeerManager::new(
        kp.private,
        kp.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.set_listen_addr(configured.parse().unwrap());
    pm.set_bound_listen_addr(bound.parse().unwrap());
    let dir = crate::ctrl_state::test_dir(&format!("reload-listen-{bound}-{reloaded}"));
    let conf = dir.join("yipd.conf");
    let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    std::fs::write(
        &conf,
        format!(
            "local_private={}\nlocal_public={}\nlisten={reloaded}\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\ndevice=yip0\n",
            hex(&kp.private),
            hex(&kp.public)
        ),
    )
    .unwrap();
    let got = pm.reload_config(Some(conf.to_str().unwrap())).map(|_| ());
    let _ = std::fs::remove_dir_all(&dir);
    got
}

#[test]
fn reload_compares_the_configured_listen_port_not_the_bound_one() {
    // The 443 -> 8443 fallback: the config still says 443.
    assert_eq!(
        reload_listen("0.0.0.0:443", "0.0.0.0:8443", "0.0.0.0:443"),
        Ok(())
    );
    // An ephemeral port: the config still says 0.
    assert_eq!(
        reload_listen("0.0.0.0:0", "0.0.0.0:40123", "0.0.0.0:0"),
        Ok(())
    );
    // A changed port is still refused.
    let err = reload_listen("0.0.0.0:443", "0.0.0.0:8443", "0.0.0.0:8443").unwrap_err();
    assert!(err.contains("listen port"), "{err}");
}

#[test]
fn the_bound_listen_address_is_what_the_own_address_check_and_status_use() {
    let mut pm = pm_without_relays(&[]);
    pm.set_listen_addr("0.0.0.0:443".parse().unwrap());
    pm.set_bound_listen_addr("192.0.2.90:4000".parse().unwrap());
    assert_eq!(pm.listen_port(), 4000);
    pm.set_relay_list(&one_relay_list(), 10);
    assert!(pm.relays.is_empty(), "192.0.2.90:4000 is this node");
}

#[test]
fn two_relayed_peers_on_one_relay_keep_its_carrying_bit() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    // A second relayed peer, found nowhere: the primary carries it too.
    pm.admit_member([0x52; 32], vec![], 0);
    pm.peers[1].relay = true;
    assert_eq!(pm.relay_slot(1), Some(0));
    assert_eq!(pm.relay_carrying_mask(0), 0b01, "or, not xor");
}

#[test]
fn a_switched_relay_is_announced_on_the_next_tick() {
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let vias = |pm: &mut PeerManager| -> Vec<SocketAddr> {
        pm.drain_shard_msgs()
            .filter_map(|m| match m {
                ShardMsg::RelayVia { addr, .. } => Some(addr),
                _ => None,
            })
            .collect()
    };
    let _ = pm.tick(0);
    assert_eq!(vias(&mut pm), vec![mock_server()]);
    // The peer's traffic arrives through the secondary: its egress moves
    // there, and the workers hear of it on the next tick, not 250 ms on.
    let dg = genuine_relayed(&mut pm_b, node, 10);
    let _ = pm.on_udp(mock_server2(), &dg, 10);
    assert_eq!(pm.relay_pass_ms, None, "the pass is due at once");
    let _ = pm.tick(20);
    assert_eq!(vias(&mut pm), vec![mock_server2()]);
    // More through the same relay changes nothing: no extra pass.
    let dg = genuine_relayed(&mut pm_b, node, 30);
    let _ = pm.on_udp(mock_server2(), &dg, 30);
    assert_eq!(pm.relay_pass_ms, Some(20));
}

#[test]
fn a_dropped_session_or_a_lost_announcement_reruns_the_pass() {
    let (mut pm, _node) = relayed_peer_on_two_relays();
    let pk = pm.peers[0].pubkey;
    let _ = pm.tick(0);
    assert_eq!(pm.relay_pass_ms, Some(0));
    pm.relay_via_lost(&pk);
    assert_eq!(pm.relay_pass_ms, None, "a lost RelayVia");
    let _ = pm.tick(10);
    assert_eq!(pm.relay_pass_ms, Some(10));
    pm.drop_session(0, 20);
    assert_eq!(pm.relay_pass_ms, None, "a dropped session");
    // An unknown key changes nothing.
    let _ = pm.tick(30);
    pm.relay_via_lost(&[0xEE; 32]);
    assert_eq!(pm.relay_pass_ms, Some(30));
}

#[test]
fn traffic_over_a_relay_that_carries_nothing_forces_the_pass() {
    // A single-shard node, the same relay throughout: no switch, nothing
    // to announce; only the empty carrying bit forces.
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    let _ = pm.tick(0);
    let dg = genuine_relayed(&mut pm_b, node, 10);
    let _ = pm.on_udp(mock_server(), &dg, 10);
    let _ = pm.tick(11);
    assert_eq!(pm.relay_pass_ms, Some(11));
    // Its bit aged out (say): within 250 ms of the last forced pass the
    // traffic waits; after them it forces.
    pm.relay_carrying = 0b10;
    let dg = genuine_relayed(&mut pm_b, node, 259);
    let _ = pm.on_udp(mock_server(), &dg, 259);
    assert_eq!(pm.relay_pass_ms, Some(11), "rate limited");
    let dg = genuine_relayed(&mut pm_b, node, 260);
    let _ = pm.on_udp(mock_server(), &dg, 260);
    assert_eq!(pm.relay_pass_ms, None);
    // Carrying again: the same traffic forces nothing.
    let _ = pm.tick(261);
    pm.relay_carrying = 0b01;
    let dg = genuine_relayed(&mut pm_b, node, 600);
    let _ = pm.on_udp(mock_server(), &dg, 600);
    assert_eq!(pm.relay_pass_ms, Some(261));
}

#[test]
fn a_peer_never_announced_does_not_force_a_pass_every_tick() {
    // Shard 0 of a sharded node; the peer is not on the relay path, so
    // `announce_relay_vias` never gives it a `via`. Its relayed traffic,
    // every tick, must not count as a new session each time.
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    pm.peers[0].relay = false;
    let _ = pm.tick(0);
    let mut forced = Vec::new();
    for t in (10..=600).step_by(10) {
        let dg = genuine_relayed(&mut pm_b, node, t);
        let _ = pm.on_udp(mock_server(), &dg, t);
        if pm.relay_pass_ms.is_none() {
            forced.push(t);
        }
        let _ = pm.tick(t + 1);
    }
    assert!(!pm.peers[0].relay);
    assert_eq!(pm.peers[0].relay_track.via, None);
    // Only the first delivery (the peer's first relay) forces.
    assert_eq!(forced, vec![10]);
}

#[test]
fn a_peer_off_the_relay_path_on_an_unused_relay_does_not_force_every_tick() {
    // The secondary carries nothing (no relay-path peer uses it), and this
    // peer, not on the relay path, sends through it every tick: its traffic
    // never sets the carrying bit, so it must not force a pass each time.
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    pm.peers[0].relay = false;
    let _ = pm.tick(0);
    let mut forced = Vec::new();
    for t in (10..=600).step_by(10) {
        let dg = genuine_relayed(&mut pm_b, node, t);
        let _ = pm.on_udp(mock_server2(), &dg, t);
        if pm.relay_pass_ms.is_none() {
            forced.push(t);
        }
        let _ = pm.tick(t + 1);
        assert_eq!(pm.relay_carrying & 0b10, 0);
    }
    assert_eq!(forced, vec![10], "only its first relay forces");
}

#[test]
fn traffic_over_a_relay_that_is_down_does_not_force_a_pass() {
    // A relay that forwards but no longer answers lookups is down, so it
    // never carries: traffic through it must not force passes.
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    let _ = pm.tick(100);
    for t in [2_100, 4_100, 6_100] {
        let out = pm
            .tick(t)
            .map(<[EgressDatagram]>::to_vec)
            .unwrap_or_default();
        answer_self_lookups(&mut pm, &out, &[mock_server()], t);
    }
    assert!(!pm.relays.is_up(1));
    // The switch onto it forces once.
    let dg = genuine_relayed(&mut pm_b, node, 6_200);
    let _ = pm.on_udp(mock_server2(), &dg, 6_200);
    assert_eq!(pm.relay_pass_ms, None);
    let _ = pm.tick(6_201);
    assert_eq!(pm.relay_carrying & 0b10, 0, "a down relay carries nothing");
    // Later traffic through it, past the 250 ms limit, does not.
    let dg = genuine_relayed(&mut pm_b, node, 6_500);
    let _ = pm.on_udp(mock_server2(), &dg, 6_500);
    assert_eq!(pm.relay_pass_ms, Some(6_201));
}

#[test]
fn a_second_relay_switch_within_250_ms_forces_no_pass() {
    // A single-shard node: nothing to announce, only switches force.
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    let _ = pm.tick(0);
    pm.relay_carrying = 0b11;
    let deliver = |pm: &mut PeerManager, pm_b: &mut PeerManager, relay, t| {
        let dg = genuine_relayed(pm_b, node, t);
        let _ = pm.on_udp(relay, &dg, t);
    };
    // The first switch forces the pass.
    deliver(&mut pm, &mut pm_b, mock_server2(), 10);
    assert_eq!(pm.relay_pass_ms, None, "first switch");
    let _ = pm.tick(11);
    // Both relays still carry (another peer, say); the pass just cleared
    // the one this peer left.
    pm.relay_carrying = 0b11;
    // Switching back and forth within 250 ms of it does not.
    deliver(&mut pm, &mut pm_b, mock_server(), 20);
    deliver(&mut pm, &mut pm_b, mock_server2(), 259);
    assert_eq!(pm.relay_pass_ms, Some(11), "rate limited");
    assert_eq!(
        pm.relay_wrap(0, vec![1]).map(|d| d.dst),
        Some(mock_server2()),
        "the egress still follows"
    );
    // 250 ms after the forced one, a switch forces again.
    deliver(&mut pm, &mut pm_b, mock_server(), 260);
    assert_eq!(pm.relay_pass_ms, None, "250 ms on");
    // The same relay again is no switch.
    let _ = pm.tick(261);
    pm.relay_carrying = 0b11;
    deliver(&mut pm, &mut pm_b, mock_server(), 600);
    assert_eq!(pm.relay_pass_ms, Some(261));
}

#[test]
fn a_new_session_on_a_carrying_relay_is_announced_on_the_next_tick() {
    let (mut pm, mut pm_b, node) = relayed_pair_on_two_relays();
    pm.set_num_shards(2);
    pm.set_shard_id(0);
    let _ = pm.tick(0);
    let _ = pm.drain_shard_msgs().count();
    // The peer already arrives through the carrying secondary, a switch
    // just forced a pass, and its announcement was lost (as after
    // `drop_session` and a new session).
    pm.relay_carrying = 0b11;
    let dg = genuine_relayed(&mut pm_b, node, 5);
    let _ = pm.on_udp(mock_server2(), &dg, 5);
    let _ = pm.tick(6);
    let _ = pm.drain_shard_msgs().count();
    pm.peers[0].relay_track.via = None;
    // Within 250 ms of the last forced pass: it waits.
    let dg = genuine_relayed(&mut pm_b, node, 10);
    let _ = pm.on_udp(mock_server2(), &dg, 10);
    assert_eq!(pm.relay_pass_ms, Some(6), "rate limited");
    // 250 ms after it: unannounced, so due at once.
    let dg = genuine_relayed(&mut pm_b, node, 255);
    let _ = pm.on_udp(mock_server2(), &dg, 255);
    assert_eq!(pm.relay_pass_ms, None, "unannounced: due at once");
    let _ = pm.tick(256);
    let vias: Vec<SocketAddr> = pm
        .drain_shard_msgs()
        .filter_map(|m| match m {
            ShardMsg::RelayVia { addr, .. } => Some(addr),
            _ => None,
        })
        .collect();
    assert_eq!(vias, vec![mock_server2()]);
    // Announced now: more traffic forces nothing.
    let dg = genuine_relayed(&mut pm_b, node, 600);
    let _ = pm.on_udp(mock_server2(), &dg, 600);
    assert_eq!(pm.relay_pass_ms, Some(256));
}

/// #522: the adaptive FEC status reads each established peer's current
/// epoch, and any proactive peer turns the summary's proactive flag on.
#[test]
fn fec_adaptive_status_reads_established_peers() {
    let empty = test_peer_manager().fec_adaptive_status();
    // This daemon reports resends (#560): none yet.
    assert_eq!(
        empty,
        yip_proto::control::FecAdaptiveStatus {
            retransmits_tx: Some(0),
            retransmit_symbols_tx: Some(0),
            ..Default::default()
        }
    );

    let (mut pm_a, ..) = established_pm_pair(u64::MAX);
    let s = pm_a.fec_adaptive_status();
    // The fresh 1% raw-loss prior of the peer's Bulk class.
    assert!(
        (s.bulk_raw_loss_pct - 1.0).abs() < 1e-4,
        "{}",
        s.bulk_raw_loss_pct
    );
    assert!(!s.bulk_proactive);

    let PeerSessionState::Established(ref mut epochs) = pm_a.peers[0].state else {
        panic!("pm_a's peer is established");
    };
    epochs.current_mut().transport_mut().set_proactive(true);
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(0.5);
    let _ = epochs.current_mut().on_tun_packet(&[7u8; 1400], 1);
    epochs
        .current_mut()
        .transport_mut()
        .note_retransmit_symbols(5);
    let own = epochs.fec_adaptive_status();
    assert!(own.source_symbols_tx > 0);
    assert_eq!(own.retransmit_symbols_tx, Some(5));
    let s = pm_a.fec_adaptive_status();
    assert!(s.bulk_proactive);
    assert_eq!(s, own);
}

/// #522: a copy owed by the pipeline planner or the inline path leaves at the
/// end of a later TUN burst or on the tick once due, and the event loop is
/// told when to wake for it.
#[test]
fn owed_copies_leave_at_the_end_of_a_burst_or_on_the_tick() {
    const ONE_COPY: u64 = crate::copy_line::COPY_GAP_MS + 1;
    use yip_io::pipeline::Batch;
    use yip_io::poll::Dispatch;

    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    // Every one-symbol object owes one copy.
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    assert_eq!(Dispatch::next_timeout_ms(&pm, 0), None);
    let pkt = dummy_tun_pkt();

    // Pipeline: the worker gets no copy to frame; it is owed.
    let mut batch = Batch::new();
    batch.push(&pkt, ep);
    Dispatch::prepare_outbound_batch(&mut pm, &mut batch, 200);
    let fate = batch
        .work_state
        .as_ref()
        .unwrap()
        .downcast_ref::<crate::pipeline_work::PipelineBatchWork>()
        .unwrap()
        .outbound[0]
        .object_id;
    assert!(batch.egress.is_empty());
    assert!(pm.copies_owed());
    assert_eq!(Dispatch::next_timeout_ms(&pm, 200), Some(ONE_COPY));
    assert_eq!(Dispatch::next_timeout_ms(&pm, 200 + ONE_COPY - 1), Some(1));
    // Not due at the end of the next burst...
    let mut out = Vec::new();
    pm.finish_tun(200 + ONE_COPY - 1, &mut out);
    assert!(out.is_empty());
    assert!(pm.copies_owed());
    // ...due on the tick, and counted as sent.
    let fec_tx = pm.metrics.fec_tx_symbols();
    let ticked = pm
        .tick(200 + ONE_COPY)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert_eq!(ticked.iter().filter(|d| d.fate == fate).count(), 1);
    assert_eq!(pm.metrics.fec_tx_symbols(), fec_tx + 1);
    assert!(!pm.copies_owed());
    assert_eq!(Dispatch::next_timeout_ms(&pm, 300), None);

    // Inline: the packet now, its copy at the end of a burst once due.
    let mut out = Vec::new();
    pm.on_tun_into(&pkt, 400, &mut out);
    assert_eq!(out.len(), 1);
    assert!(pm.copies_owed());
    pm.finish_tun(400 + ONE_COPY, &mut out);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].fate, out[1].fate);
    assert_ne!(out[0].bytes, out[1].bytes);
    assert!(!pm.copies_owed());
    // Nothing owed: the end of a burst adds nothing.
    pm.finish_tun(500, &mut out);
    assert_eq!(out.len(), 2);

    // A relayed peer's copy goes through the relay, as its packet did.
    let relay: SocketAddr = "192.0.2.9:51820".parse().unwrap();
    pm.rdv_server_addrs = vec![relay];
    pm.peers[0].relay = true;
    let mut out = Vec::new();
    pm.on_tun_into(&pkt, 600, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].dst, relay);
    assert!(pm.copies_owed());
    pm.finish_tun(600 + ONE_COPY, &mut out);
    assert_eq!(out.len(), 2);
    assert_eq!(out[1].dst, relay);
    assert_eq!(out[1].bytes[0], out[0].bytes[0], "wrapped alike");
    assert_eq!(out[1].bytes.len(), out[0].bytes.len());
}

/// A confirmed rekey on a worker shard keeps the loss its controllers
/// measured, and `fec off` reaches the old epoch, which still answers NACKs.
#[test]
fn a_worker_rekey_keeps_the_measured_loss_and_off_reaches_every_epoch() {
    let peer_pk = [2u8; 32];
    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], peer_pk, u64::MAX);
    let loss = |pm: &PeerManager| pm.fec_adaptive_status().bulk_raw_loss_pct;
    let fresh = loss(&pm);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    for _ in 0..20 {
        epochs.current_mut().transport_mut().observe_unprotected(
            yip_transport::FlowClass::Bulk,
            20,
            100,
        );
    }
    let measured = loss(&pm);
    assert!(measured > fresh + 1.0, "{measured} over {fresh}");
    pm.install_epoch(
        &peer_pk,
        established_for_test(3),
        Some(ep),
        1_000,
        true,
        false,
    );
    assert!((loss(&pm) - measured).abs() < 1e-3, "{}", loss(&pm));

    let off = yip_proto::control::FecConfig {
        preset: yip_proto::control::FecPreset::Off,
        redundancy_pct: 0,
    };
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs.apply_fec_config(&off);
    assert!(epochs.current().fec_off());
    assert!(epochs.previous_mut().expect("in its grace").fec_off());
}

/// Nothing planned in a batch (here its one packet is link-scoped, and
/// dropped): copies that are due go out at once, not with a worker's packets.
#[test]
fn due_copies_do_not_wait_for_a_batch_that_plans_nothing() {
    use yip_io::pipeline::Batch;
    use yip_io::poll::Dispatch;

    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    let mut pkt = dummy_tun_pkt();
    let mut batch = Batch::new();
    batch.push(&pkt, ep);
    Dispatch::prepare_outbound_batch(&mut pm, &mut batch, 200);
    assert!(pm.copies_owed());

    pkt[16..20].copy_from_slice(&[224, 0, 0, 1]);
    let mut batch = Batch::new();
    batch.push(&pkt, ep);
    let due = 200 + 10 * crate::copy_line::COPY_GAP_MS;
    Dispatch::prepare_outbound_batch(&mut pm, &mut batch, due);
    assert_eq!(batch.egress.len(), 1, "the copy");
    assert!(!pm.copies_owed());
}

/// #547 review: in a pipeline batch the worker frames the batch's packets
/// after planning, so copies the planning made due must go out behind those
/// packets, not ahead of them: for batches of 20 and 64 packets, the batch's
/// originals leave first, in order, and every copy leaves at least the copy
/// line's depth behind its original.
#[test]
fn pipeline_copies_leave_behind_their_originals() {
    use yip_io::pipeline::{Batch, Direction, StageWork};
    let depth = usize::try_from(crate::copy_line::MIN_DEPTH).unwrap();
    use yip_io::poll::Dispatch;

    for n in [20usize, 64] {
        let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
        let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
            panic!("established");
        };
        // Every one-symbol object owes one copy.
        epochs
            .current_mut()
            .transport_mut()
            .set_fec_repair_ratio(1.0);
        let pkt = dummy_tun_pkt();
        let mut batch = Batch::new();
        for _ in 0..n {
            batch.push(&pkt, ep);
        }
        Dispatch::prepare_outbound_batch(&mut pm, &mut batch, 200);
        let planned: Vec<u16> = batch
            .work_state
            .as_ref()
            .unwrap()
            .downcast_ref::<crate::pipeline_work::PipelineBatchWork>()
            .unwrap()
            .outbound
            .iter()
            .map(|item| item.object_id)
            .collect();
        assert_eq!(planned.len(), n);
        crate::pipeline_work::PipelineStageWork.process(Direction::Outbound, &mut batch);
        let fates: Vec<u16> = batch.egress.iter().map(|d| d.fate).collect();
        assert!(fates.len() > n, "{n}: copies came due within the batch");
        assert_eq!(
            fates[..n],
            planned[..],
            "{n}: the originals leave first, in order"
        );
        for (at, fate) in fates.iter().enumerate().skip(n) {
            let original = planned
                .iter()
                .position(|f| f == fate)
                .expect("a copy of this batch");
            assert!(
                at >= original + depth,
                "{n}: copy of packet {original} left at {at}, less than {depth} behind"
            );
        }
    }
}

#[test]
fn worker_shard_traffic_reaches_the_shared_per_peer_stats() {
    // #514: a worker shard carries part of a peer's traffic. Its tick must
    // publish that peer's counters into the registry every shard shares, or
    // `yipctl peers` and `top` report 0 B for a busy tunnel.
    let peer = PeerConfig {
        public_key: [7u8; 32],
        endpoint: Some("10.0.0.9:9000".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let shared = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    let mut shards: Vec<PeerManager> = (0..2)
        .map(|id| {
            let kp = generate_keypair();
            let mut pm = PeerManager::new(
                kp.private,
                kp.public,
                std::slice::from_ref(&peer),
                TunnelMode::L3Tun,
                None,
                None,
                false,
            );
            pm.set_shard_id(id);
            pm.num_shards = 2;
            pm.set_metrics(std::sync::Arc::clone(&shared));
            pm
        })
        .collect();
    shards[1].peers[0].tx_bytes = 9_000;
    shards[1].peers[0].rx_bytes = 1_000;
    shards[0].peers[0].tx_bytes = 500;
    for pm in &mut shards {
        let _ = pm.tick(1_000);
    }
    let stats = shared.get_cached_peer_stats();
    assert_eq!(stats.len(), 1);
    assert_eq!((stats[0].tx_bytes, stats[0].rx_bytes), (9_500, 1_000));
}

/// #522 review: the QUIC, TLS and relay-TLS loops wake for a copy that falls
/// due before their tick.
#[test]
fn quic_and_tls_loops_wake_for_owed_copies() {
    use crate::tls::TlsDispatch;
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let start = std::time::Instant::now();
    assert_eq!(
        crate::quic::clamp_to_copy(10, &pm, &start),
        10,
        "nothing owed"
    );
    assert_eq!(TlsDispatch::next_wait_ms(&pm, 0), None);
    assert_eq!(crate::relay_client::relay_tls_wait_ms(&pm, 0), 10);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    let mut out = Vec::new();
    pm.on_tun_into(&dummy_tun_pkt(), 0, &mut out);
    let waited = crate::quic::clamp_to_copy(10, &pm, &start);
    let gap = i32::try_from(crate::copy_line::COPY_GAP_MS + 1).unwrap();
    assert!((0..=gap).contains(&waited), "{waited}");
    assert!(
        crate::quic::clamp_to_copy(2, &pm, &start) <= 2,
        "a shorter wait stays"
    );
    assert_eq!(
        TlsDispatch::next_wait_ms(&pm, 1),
        Some(crate::copy_line::COPY_GAP_MS)
    );
    // The relay-TLS loop too (#547 review).
    assert_eq!(
        crate::relay_client::relay_tls_wait_ms(&pm, 1),
        i32::try_from(crate::copy_line::COPY_GAP_MS).unwrap()
    );
    assert_eq!(
        crate::relay_client::relay_tls_wait_ms(&pm, 1_000),
        0,
        "overdue"
    );
}

/// #522: the sharded loop sends a copy owed on time alone once it is due,
/// on any pass, and nothing before.
#[test]
fn shard_loop_sends_timed_copies_when_due() {
    use crate::copy_line::copy_due_ms;
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    let mut batch = Vec::new();
    // Nothing owed: the clock is not even read.
    assert!(!crate::sharding::send_due_copies(
        &mut pm,
        || panic!("read the clock with no copy owed"),
        &mut batch
    ));
    let mut out = Vec::new();
    pm.on_tun_into(&dummy_tun_pkt(), 100, &mut out);
    assert_eq!(out.len(), 1, "the packet; its copy is owed");
    let due = copy_due_ms(100, 1, 1);
    assert!(!crate::sharding::send_due_copies(
        &mut pm,
        || due - 1,
        &mut batch
    ));
    assert!(batch.is_empty());
    assert!(crate::sharding::send_due_copies(
        &mut pm,
        || due,
        &mut batch
    ));
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].fate, out[0].fate, "the packet's copy");
    assert!(!crate::sharding::send_due_copies(
        &mut pm,
        || due + 50,
        &mut batch
    ));
    assert_eq!(pm.next_copy_delay_ms(due + 50), None, "nothing owed");
}

/// A shard's own FEC counters are its established peers' counters and
/// adaptive state (#522).
#[test]
fn status_counters_are_the_shards_own() {
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    // Every one-symbol object owes a copy, so repair symbols count too.
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    for t in 0..4 {
        assert!(!pm.on_tun(&dummy_tun_pkt(), t).is_empty());
    }
    let report = pm.status_counters();
    let (total, recovered, drops, _) = pm.fec_status();
    assert!(total > 0);
    assert_eq!(report.fec_symbols_tx, total);
    assert_eq!(report.fec_recovered, recovered);
    assert_eq!(report.fec_lost, drops);
    assert_eq!(report.fec_adaptive.source_symbols_tx, 4);
    assert_eq!(report.fec_adaptive, pm.fec_adaptive_status());
}

/// #522 review: `yipctl fec status` on a sharded node shows every shard's
/// FEC traffic, not shard 0's alone: counters summed, the highest raw-loss
/// estimate, proactive copies on if any shard has them on.
#[test]
fn fec_status_sums_every_shards_report() {
    use crate::control::{ControlCmd, ControlResponse};
    use crate::metrics::ShardStatus;
    use yip_proto::control::FecAdaptiveStatus;
    let mut manager = make_test_peer_manager();
    let own = manager.status_counters();
    manager.metrics().update_shard_status(
        1,
        ShardStatus {
            fec_symbols_tx: 1_000,
            fec_recovered: 30,
            fec_lost: 10,
            fec_adaptive: FecAdaptiveStatus {
                source_symbols_tx: 900,
                repair_symbols_tx: 90,
                bulk_raw_loss_pct: 55.0,
                bulk_proactive: true,
                retransmit_symbols_tx: Some(9),
                retransmits_tx: Some(4),
            },
            ..ShardStatus::default()
        },
    );
    // A stale report of this shard's own is replaced by its fresh one.
    manager.metrics().update_shard_status(
        0,
        ShardStatus {
            fec_symbols_tx: 77_777,
            ..ShardStatus::default()
        },
    );
    match manager.handle_control_cmd(ControlCmd::GetFecStatus) {
        ControlResponse::FecStatus {
            total_symbols_tx,
            recovered_symbols_rx,
            unrecoverable_burst_drops,
            loss_recovery_rate_pct,
            adaptive: Some(a),
            ..
        } => {
            assert_eq!(total_symbols_tx, own.fec_symbols_tx + 1_000);
            assert_eq!(recovered_symbols_rx, own.fec_recovered + 30);
            assert_eq!(unrecoverable_burst_drops, own.fec_lost + 10);
            assert!((loss_recovery_rate_pct.expect("a loss was seen") - 75.0).abs() < 1e-3);
            assert_eq!(
                a.source_symbols_tx,
                own.fec_adaptive.source_symbols_tx + 900
            );
            assert_eq!(a.repair_symbols_tx, own.fec_adaptive.repair_symbols_tx + 90);
            assert_eq!(
                a.retransmit_symbols_tx,
                own.fec_adaptive.retransmit_symbols_tx.map(|n| n + 9)
            );
            assert!((a.bulk_raw_loss_pct - 55.0).abs() < 1e-6);
            assert!(a.bulk_proactive);
        }
        other => panic!("expected FecStatus, got: {other:?}"),
    }
}

/// #522 review: two shards ticking publish their FEC reports into the one
/// registry, and either reads the sum.
#[test]
fn shards_publish_fec_reports_through_the_registry() {
    let shared = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    let mut shards: Vec<PeerManager> = (0..2)
        .map(|i| {
            let mut pm = make_test_peer_manager();
            pm.set_shard_id(i);
            pm.num_shards = 2;
            pm.set_metrics(std::sync::Arc::clone(&shared));
            pm
        })
        .collect();
    for pm in &mut shards {
        let _ = pm.tick(1_000);
    }
    let one = shards[0].status_counters();
    let merged = shards[0].merged_status_counters();
    assert_eq!(merged.fec_symbols_tx, 2 * one.fec_symbols_tx);
    assert_eq!(
        merged.fec_adaptive.source_symbols_tx,
        one.fec_adaptive.source_symbols_tx
            + shards[1].status_counters().fec_adaptive.source_symbols_tx
    );
}

/// #514 review: `yipctl metrics` per-peer rows add worker shards' traffic,
/// and a worker shard's epoch promotion does not count as another rekey.
#[test]
fn get_metrics_peer_rows_sum_shards_and_rekeys_count_once() {
    use crate::control::{ControlCmd, ControlResponse};
    let mut manager = make_test_peer_manager();
    let mut worker_view = manager.peer_stats();
    assert!(!worker_view.is_empty());
    worker_view[0].tx_bytes = 1_000;
    let own_tx = manager.peer_stats()[0].tx_bytes;
    manager.metrics().update_shard_peer_stats(1, worker_view);
    match manager.handle_control_cmd(ControlCmd::GetMetrics { peer: None }) {
        ControlResponse::Metrics { metrics, .. } => {
            assert_eq!(metrics.peers.list[0].tx_bytes, own_tx + 1_000);
        }
        other => panic!("expected ControlResponse::Metrics, got: {other:?}"),
    }

    let before = manager.metrics().snapshot(&[]).crypto.rekeys;
    manager.set_shard_id(1);
    manager.note_rekey();
    assert_eq!(manager.metrics().snapshot(&[]).crypto.rekeys, before);
    manager.set_shard_id(0);
    manager.note_rekey();
    assert_eq!(manager.metrics().snapshot(&[]).crypto.rekeys, before + 1);
}

/// #515: a member with a single endpoint has no rotation list.
#[test]
fn a_member_with_one_endpoint_has_nothing_to_rotate() {
    let mut pm = pm_without_relays(&[]);
    let only: SocketAddr = "203.0.113.62:1000".parse().unwrap();
    pm.admit_member([0x62; 32], vec![only], 0);
    assert!(!pm.dial_candidates.contains_key(&[0x62; 32]));
    assert_eq!(pm.peers[pm.peers.len() - 1].endpoint, Some(only));
}

/// #515: a member that published several endpoints is dialled on each in
/// turn (public first) while its handshake gets no reply.
#[test]
fn an_unanswered_handshake_moves_through_the_members_endpoints() {
    let mut pm = pm_without_relays(&[]);
    let private: SocketAddr = "10.0.0.61:1000".parse().unwrap();
    let public: SocketAddr = "203.0.113.61:1000".parse().unwrap();
    pm.admit_member([0x61; 32], vec![private, public], 0);
    let i = pm.peers.len() - 1;
    assert_eq!(
        pm.dial_candidates.get(&[0x61; 32]).map(Vec::as_slice),
        Some(&[public, private][..]),
        "public first"
    );
    let target = pm.peers[i].endpoint.expect("dialled first");
    let _ = pm
        .begin_handshake(i, target, false, 0)
        .expect("handshake starts");
    let mut seen = Vec::new();
    for n in 1..=4u64 {
        let out = pm
            .tick(n * HANDSHAKE_RETRY_MS + n)
            .map(<[_]>::to_vec)
            .unwrap_or_default();
        for dst in [public, private] {
            if init_to(&out, dst).is_some() {
                seen.push(dst);
            }
        }
    }
    assert!(
        seen.contains(&public) && seen.contains(&private),
        "{seen:?}"
    );
    assert!(
        seen.windows(2).any(|w| w[0] != w[1]),
        "retries alternate: {seen:?}"
    );
    pm.remove_peer(&[0x61; 32]).unwrap();
    assert!(!pm.dial_candidates.contains_key(&[0x61; 32]));
}

/// `yipctl top` / `peers` show a peer's certificate state as it is: valid for
/// roots and members whose CA certificate checks out, invalid otherwise.
#[test]
fn peer_stats_cert_status_comes_from_membership() {
    let ca = test_ca();
    let local = generate_keypair();
    let root = generate_keypair();
    let peer = generate_keypair();
    let peer_ep: SocketAddr = "198.51.100.50:6000".parse().unwrap();
    let roots = RootSet {
        pq_keys: Default::default(),
        roots: vec![(root.public, "198.51.100.1:51820".parse().unwrap())],
        version: 1,
        ca_sig: [0u8; 64],
    };
    let own_sign = SigningKey::from_bytes(&[200u8; 32]);
    let own_cert = mk_cert(&ca, local.public, own_sign.verifying_key().to_bytes());
    let mut membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own_cert,
        own_sign.to_bytes(),
        roots,
        vec!["10.0.0.1:51820".parse().unwrap()],
    );
    assert!(membership.ingest_record(
        mk_record(&ca, 202, peer.public, vec![peer_ep], 1),
        now_secs()
    ));
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let _ = pm.on_tun(&ipv6_pkt_to(node_addr(&peer.public)), 0).to_vec();
    assert_eq!(pm.peers.len(), 2);
    let status = |pm: &PeerManager, pk: [u8; 32]| {
        pm.peer_stats()
            .into_iter()
            .find(|s| s.public_key == pk)
            .unwrap()
            .cert_status
    };
    assert_eq!(status(&pm, root.public), "CA valid", "root");
    assert_eq!(
        status(&pm, peer.public),
        "CA valid",
        "member with a CA cert"
    );
    let stranger = generate_keypair().public;
    pm.peers[1].pubkey = stranger;
    assert_eq!(
        status(&pm, stranger),
        "CA invalid",
        "no certificate on record"
    );
}

/// The current session of peer 0.
fn dp0(pm: &mut PeerManager) -> &mut crate::dataplane::DataPlane {
    match &mut pm.peers[0].state {
        PeerSessionState::Established(e) => e.current_mut(),
        _ => panic!("established"),
    }
}

/// Each tick tells a session which MTU checks its path takes (#536, #538):
/// both on a direct path; only the local one, toward the relay server and
/// counting the wrap, through a relay; neither once turned off (QUIC). A
/// fallback the session noted is taken (and logged) on the tick.
#[test]
fn tick_sets_each_sessions_mtu_checks() {
    use crate::dataplane::BlackholeFallback;
    let (mut pm, _tag, ep) = pm_with_established_peer([1; 32], [2; 32], u64::MAX);
    dp0(&mut pm).set_blackhole_note(BlackholeFallback {
        peer: ep,
        from: 1448,
        to: 1120,
        lost_len: 1452,
        passed_len: 1156,
        local_mtu: None,
        df_clear: false,
    });
    let _ = pm.tick(1_000_000);
    assert_eq!(dp0(&mut pm).mtu_checks(), (true, true, None));
    assert!(dp0(&mut pm).take_blackhole_note().is_none(), "taken");
    pm.set_blackhole_check(false);
    let _ = pm.tick(2_000_000);
    assert_eq!(dp0(&mut pm).mtu_checks(), (false, false, None));

    let (mut pm, _local, _peer, _tag) = established_relay_pm(u64::MAX);
    let _ = pm.tick(1_000_000);
    let (bh, local, via) = dp0(&mut pm).mtu_checks();
    assert!(!bh && local, "relay: the local check only");
    assert_eq!(via, Some((mock_server(), relay::RELAY_SEND_OVERHEAD)));
}

/// #547: after a rekey the old epoch, in its grace, still answers NACKs and
/// owes those retransmissions' copies on its own line: the flush and the
/// wake-up deadline cover it too, so they go out on time and the manager
/// stops owing them.
#[test]
fn the_previous_epochs_copies_still_go_after_a_rekey() {
    const ONE_COPY: u64 = crate::copy_line::COPY_GAP_MS + 1;
    use yip_io::poll::Dispatch;

    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let hint = pm.copy_hint.clone();
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    // The epoch about to be superseded sends a packet (kept for repair).
    let old = epochs.current_mut();
    old.transport_mut().set_fec_repair_ratio(1.0);
    let mut out = Vec::new();
    old.on_tun_into(&dummy_tun_pkt(), 200, &mut out);
    let fate = out[0].fate;
    // Rekey: it becomes `previous` (copies it owed stay behind, by design).
    let mut new = fake_established_dataplane(0x0bad_cafe_0000_0001, ep);
    new.share_copy_hint(hint);
    epochs.promote_from_rekey(Box::new(new), 201);
    let _ = pm.tick(201);
    assert!(!pm.copies_owed());
    // A NACK the old epoch answers in its grace owes a copy there.
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .previous_mut()
        .expect("in its grace")
        .owe_copies(0, 1, 210);
    assert!(pm.copies_owed());
    assert_eq!(Dispatch::next_timeout_ms(&pm, 210), Some(ONE_COPY));
    let ticked = pm
        .tick(210 + ONE_COPY)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    assert_eq!(
        ticked.iter().filter(|d| d.fate == fate).count(),
        1,
        "the old epoch's copy went"
    );
    assert!(!pm.copies_owed());
    assert_eq!(Dispatch::next_timeout_ms(&pm, 300), None);
}

/// #547: the pipelined loop sends owed copies through `flush_due` on the
/// deadline `next_flush_ms` gives, apart from the tick.
#[test]
fn pipeline_flush_hooks_send_owed_copies_on_their_deadline() {
    use crate::copy_line::copy_due_ms;
    use yip_io::poll::Dispatch;
    let (mut pm, _tag, _ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    assert_eq!(Dispatch::next_flush_ms(&pm, 100), None, "nothing owed");
    let mut out = Vec::new();
    pm.on_tun_into(&dummy_tun_pkt(), 100, &mut out);
    let due = copy_due_ms(100, 1, 1);
    assert_eq!(Dispatch::next_flush_ms(&pm, 100), Some(due - 100));
    assert_eq!(Dispatch::next_flush_ms(&pm, due - 1), Some(1));
    let mut flushed = Vec::new();
    Dispatch::flush_due(&mut pm, due - 1, &mut flushed);
    assert!(flushed.is_empty(), "not due yet");
    assert_eq!(Dispatch::next_flush_ms(&pm, due), Some(0));
    Dispatch::flush_due(&mut pm, due, &mut flushed);
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].fate, out[0].fate, "the packet's copy");
    assert_eq!(Dispatch::next_flush_ms(&pm, due + 1), None);
}

/// #547: the shared copy deadline is a lower bound. While it is ahead it is
/// answered without a scan (at worst a loop wakes early); once it has
/// passed, a scan answers, and finds nothing when the copy went away
/// (here, dropped with the old keys at a rekey).
#[test]
fn a_stale_copy_deadline_is_put_right_once_it_passes() {
    use crate::copy_line::copy_due_ms;
    let (mut pm, _tag, ep) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let hint = pm.copy_hint.clone();
    let PeerSessionState::Established(ref mut epochs) = pm.peers[0].state else {
        panic!("established");
    };
    epochs
        .current_mut()
        .transport_mut()
        .set_fec_repair_ratio(1.0);
    let mut out = Vec::new();
    epochs
        .current_mut()
        .on_tun_into(&dummy_tun_pkt(), 100, &mut out);
    let due = copy_due_ms(100, 1, 1);
    let mut new = fake_established_dataplane(0x0bad_cafe_0000_0002, ep);
    new.share_copy_hint(hint);
    epochs.promote_from_rekey(Box::new(new), 101);
    // The copy is gone; the bound still stands, unscanned, while ahead.
    assert!(pm.copies_owed());
    assert_eq!(pm.next_copy_delay_ms(101), Some(due - 101));
    assert_eq!(pm.next_copy_delay_ms(due - 1), Some(1));
    // Once reached, the scan finds nothing owed and clears it.
    assert_eq!(pm.next_copy_delay_ms(due), None);
    assert!(!pm.copies_owed());
    assert_eq!(pm.next_copy_delay_ms(due + 10), None);
}

/// What a roam must leave alone: the path state, the relay flag, the epoch
/// and its tag.
fn roam_invariants(pm: &PeerManager) -> impl PartialEq + std::fmt::Debug {
    let p = &pm.peers[0];
    let PeerSessionState::Established(epochs) = &p.state else {
        panic!("the session must survive a roam");
    };
    (
        p.path.stage(),
        p.path_kind,
        p.relay,
        epochs.epoch(),
        epochs.conn_tag(),
    )
}

/// `pm`'s peer 0 is at `new`, and the endpoint index says so.
fn assert_roamed(pm: &PeerManager, old: SocketAddr, new: SocketAddr) {
    assert_eq!(pm.peers[0].endpoint, Some(new));
    assert_eq!(pm.endpoint_index.get(&new), Some(&vec![0]));
    assert!(!pm.endpoint_index.contains_key(&old), "stale index entry");
    assert_eq!(pm.established_at(new), Some(0));
}

const HERE: &str = "10.0.0.2:2000";

/// A roam moves the endpoint index; the session carries on both ways. The address is taken as it is, so the port
/// alone may change (#576).
#[test]
fn a_roam_moves_the_endpoint_index_and_keeps_the_session() {
    for new in ["198.51.100.7:40001", "198.51.100.7:1000", "10.0.0.1:40001"] {
        let (mut pm_i, mut pm_r, old) = established_pair_for_roaming();
        let new: SocketAddr = new.parse().unwrap();
        let before = roam_invariants(&pm_r);
        roam(&mut pm_i, &mut pm_r, HERE.parse().unwrap(), new, 1);
        assert_roamed(&pm_r, old, new);
        assert_eq!(roam_invariants(&pm_r), before);

        let data = pm_i.on_tun(&dummy_tun_pkt(), 103)[0].bytes.clone();
        assert!(delivers(&pm_r.on_udp(new, &data, 104)));
        let back = pm_r.on_tun(&dummy_tun_pkt(), 105).to_vec();
        assert!(back.iter().all(|d| d.dst == new), "egress follows the roam");
        assert!(delivers(&pm_i.on_udp(
            HERE.parse().unwrap(),
            &back[0].bytes,
            106
        )));
    }
}

/// Who proved to have sent one datagram has nothing to do with the next.
#[test]
fn a_proven_sender_is_only_that_of_the_last_datagram() {
    let (mut pm_i, mut pm_r, old) = established_pair_for_roaming();
    let peer = pm_r.peers[0].pubkey;
    let data = pm_i.on_tun(&dummy_tun_pkt(), 1)[0].bytes.clone();
    assert!(delivers(&pm_r.on_udp(old, &data, 2)));
    assert_eq!(pm_r.take_proven_sender(), Some(peer));

    let data = pm_i.on_tun(&dummy_tun_pkt(), 3)[0].bytes.clone();
    assert!(delivers(&pm_r.on_udp(old, &data, 4)));
    // Nobody asked after that one. Neither junk nor a repeat is the peer's.
    let elsewhere: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    for dg in [vec![PacketType::Data as u8; 80], data] {
        let _ = pm_r.on_udp(elsewhere, &dg, 5);
        assert_eq!(pm_r.take_proven_sender(), None);
    }
}

/// Data on a connection nobody has proven names the peer whose session it is
/// of, and looking changes nothing.
#[test]
fn data_on_an_unproven_connection_names_its_peer() {
    let (mut pm_i, mut pm_r, _) = established_pair_for_roaming();
    let peer = pm_r.peers[0].pubkey;
    let elsewhere: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let data = pm_i.on_tun(&dummy_tun_pkt(), 1)[0].bytes.clone();
    assert_eq!(
        pm_r.peek_provisional_sender(elsewhere, &data, 2),
        Some(peer)
    );
    let junk = vec![PacketType::Data as u8; 80];
    assert_eq!(pm_r.peek_provisional_sender(elsewhere, &junk, 2), None);
    // Control names nobody, whoever sent it.
    let control = vec![PacketType::Control as u8; 80];
    assert_eq!(pm_r.peek_provisional_sender(elsewhere, &control, 2), None);
    assert!(delivers(&pm_r.on_udp(elsewhere, &data, 3)));
}

/// The other end of a new stream hears from us at once.
#[test]
fn a_new_stream_carries_a_keepalive_at_once() {
    let (mut pm_i, mut pm_r, old) = established_pair_for_roaming();
    let peer = pm_i.peers[0].pubkey;
    let mut now = 1;
    while now < 120_000 {
        let _ = pm_i.tick(now);
        now += 500;
    }
    // Right after a keepalive the next one is far off.
    while pm_i.tick(now).is_none_or(<[_]>::is_empty) {
        now += 10;
    }
    assert!(pm_i.tick(now + 10).is_none_or(<[_]>::is_empty));
    pm_i.stream_up(&peer);
    let sent = pm_i.tick(now + 20).map(<[_]>::to_vec).unwrap_or_default();
    assert_eq!(sent.len(), 1, "one keepalive");
    let _ = pm_r.on_udp(old, &sent[0].bytes, now + 30);
    assert!(pm_r.take_proven_sender().is_some(), "it proves the stream");
    assert!(pm_i.tick(now + 40).is_none_or(<[_]>::is_empty), "only one");
}

/// Data may leave from an egress pool nobody reads: its source is asked, once
/// in a while, and as nobody answers there nothing moves.
#[test]
fn data_from_a_new_address_moves_nothing_by_itself() {
    let (mut pm_i, mut pm_r, old) = established_pair_for_roaming();
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    let mut asked = 0;
    for now in (1..50_000).step_by(100) {
        let data = pm_i.on_tun(&dummy_tun_pkt(), now)[0].bytes.clone();
        assert!(delivers(&pm_r.on_udp(new, &data, now)));
        asked += tick_to(&mut pm_r, new, now + 1).len();
        let back = pm_r.on_tun(&dummy_tun_pkt(), now + 2).to_vec();
        assert!(back.iter().all(|d| d.dst == old));
    }
    assert_eq!(asked, 4);
}

/// Data alone gets the new address asked, whichever shard it reaches.
#[test]
fn data_from_a_new_address_is_enough_to_be_followed() {
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    for (shards, at) in [(1, 0), (4, 0), (4, 2)] {
        let mut pair = ShardedPair::new(shards);
        let data = pair.a[at].on_tun(&dummy_tun_pkt(), 1)[0].bytes.clone();
        assert!(delivers(&pair.b[at].on_udp(new, &data, 2)));
        pair.sync(2);
        let challenge = tick_to(&mut pair.b[0], new, 3);
        let answer = deliver(&mut pair.a[0], pair.ep_b, &challenge, 4);
        deliver(&mut pair.b[at], new, &answer, 5);
        pair.sync(5);
        pair.sync(5);
        for pm in &pair.b {
            assert_eq!(pm.peers[0].endpoint, Some(new), "{shards} shards, at {at}");
        }
    }
}

/// How long after a peer is back on the network, at a new IP and port, its
/// traffic goes there. It was away for `outage` ms. One of the two sends a
/// packet every 20 ms throughout: the peer if `sends`, else the other side.
/// 20 ms each way; both tick every 50 ms, as a busy shard does.
fn followed_after(psk: Option<[u8; 32]>, sends: bool, outage: u64) -> u64 {
    let (mut a, mut b, home, here) = match psk {
        Some(psk) => {
            let (a, b, home, here, ..) = established_pm_pair_with_obf(u64::MAX, psk);
            (a, b, home, here)
        }
        None => {
            let (a, b, home, here, ..) = established_pm_pair(u64::MAX);
            (a, b, home, here)
        }
    };
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    const GONE: u64 = 3_000;
    let back = GONE + outage;
    let at = |t: u64| match t {
        t if t < GONE => Some(home),
        t if t < back => None,
        _ => Some(new),
    };
    // When it arrives, where from, where to, what.
    let mut wire: Vec<(u64, SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
    for t in (0..back + 60_000).step_by(5) {
        let (now, later): (Vec<_>, Vec<_>) = wire.into_iter().partition(|p| p.0 <= t);
        wire = later;
        let mut from_a = Vec::new();
        let mut from_b = Vec::new();
        for (_, src, dst, dg) in now {
            if dst == here {
                from_b.extend(own_dispatch(b.on_udp(src, &dg, t)).2);
            } else if Some(dst) == at(t) {
                from_a.extend(own_dispatch(a.on_udp(src, &dg, t)).2);
            }
        }
        if b.peers[0].endpoint == Some(new) {
            return t - back;
        }
        if t % 20 == 0 && sends {
            from_a.extend_from_slice(a.on_tun(&dummy_tun_pkt(), t));
        } else if t % 20 == 0 {
            from_b.extend_from_slice(b.on_tun(&dummy_tun_pkt(), t));
        }
        if t % 50 == 15 {
            from_a.extend_from_slice(a.tick(t).unwrap_or_default());
        }
        if t % 50 == 35 {
            from_b.extend_from_slice(b.tick(t).unwrap_or_default());
        }
        if let Some(src) = at(t) {
            wire.extend(from_a.into_iter().map(|d| (t + 20, src, d.dst, d.bytes)));
        }
        wire.extend(from_b.into_iter().map(|d| (t + 20, here, d.dst, d.bytes)));
    }
    panic!("never followed (sends: {sends}, outage: {outage})");
}

/// A peer that only sends, or only receives, is followed within a round trip
/// plus the wait for its next packet and for a tick on each side. If it was
/// away for longer than its feedback goes on, a receiver is heard again
/// within about as long as it was away, and never later than a keepalive.
#[test]
fn a_peer_that_only_sends_or_only_receives_is_followed_soon() {
    for psk in [None, Some([7; 32])] {
        for outage in [0, 1_000, 5_000, 40_000] {
            let ms = followed_after(psk, true, outage);
            assert!(ms <= 60 + 20 + 50, "sender away {outage}: {ms} ms");
        }
        for outage in [0, 1_000] {
            let ms = followed_after(psk, false, outage);
            assert!(ms <= 60 + 100 + 50, "receiver away {outage}: {ms} ms");
        }
        for outage in [5_000, 10_000, 40_000] {
            let ms = followed_after(psk, false, outage);
            let most = outage.min(25_000) + 1_000 + 200;
            assert!(ms <= most, "receiver away {outage}: {ms} ms");
        }
    }
}

/// Nothing a relayed peer sends has an address challenged, nor does anything
/// that comes from a relay: neither says where the peer is.
#[test]
fn relayed_peers_and_relays_are_not_challenged() {
    let (_a, mut b, home) = established_pair_for_roaming();
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    b.peers[0].relay = true;
    b.heard_from(0, new, None, 1);
    b.heard_data(0, new, 1);
    assert!(!b.peers[0].roam.pending());
    b.peers[0].relay = false;
    let relay = MockRdv {
        server: new,
        sent: SentLog::default(),
    };
    b.add_relay("r".into(), Box::new(relay));
    b.heard_from(0, new, None, 2);
    b.heard_data(0, new, 2);
    assert!(!b.peers[0].roam.pending());
    b.heard_data(0, home, 3);
    assert!(!b.peers[0].roam.pending(), "its own address");
    b.heard_data(0, "198.51.100.8:1".parse().unwrap(), 4);
    assert!(b.peers[0].roam.pending());
}

/// An address is where a peer's traffic goes only if its endpoint and its
/// session agree.
#[test]
fn an_address_only_the_endpoint_or_the_session_has_is_asked() {
    let (_a, mut b, home) = established_pair_for_roaming();
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    assert!(!b.peers[0].roam.pending());
    b.write_endpoint(0, Some(new));
    b.heard_from(0, new, None, 1);
    assert!(b.peers[0].roam.pending(), "the session still sends home");
    b.peers[0].roam = Default::default();
    b.heard_from(0, home, None, 2);
    assert!(b.peers[0].roam.pending(), "the endpoint is elsewhere");
}

/// A worker says where data came from at most every 50 ms per peer, and an
/// unsharded node, which has nobody to tell, says nothing about roams.
#[test]
fn workers_report_data_from_elsewhere_sparingly() {
    let mut pair = ShardedPair::new(2);
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    let _ = pair.b[1].drain_shard_msgs().count();
    let mut told = Vec::new();
    for now in [100, 149, 150, 199, 200, 250] {
        pair.b[1].heard_data(0, new, now);
        told.push(pair.b[1].drain_shard_msgs().count());
    }
    assert_eq!(told, [1, 0, 1, 0, 0, 1], "the same one more rarely");
    pair.b[1].heard_data(0, "198.51.100.7:40002".parse().unwrap(), 300);
    assert_eq!(pair.b[1].drain_shard_msgs().count(), 1, "another one");
    pair.b[1].heard_data(0, new, 350);
    assert_eq!(pair.b[1].drain_shard_msgs().count(), 0, "not before 450");
    // The peer moved: what was told before no longer counts.
    let pk = pair.b[1].peers[0].pubkey;
    pair.b[1].follow_roam(&pk, "198.51.100.7:40003".parse().unwrap());
    pair.b[1].heard_data(0, new, 350);
    assert_eq!(pair.b[1].drain_shard_msgs().count(), 1);

    let (mut a, mut b, _) = established_pair_for_roaming();
    let _ = b.drain_shard_msgs().count();
    roam(&mut a, &mut b, HERE.parse().unwrap(), new, 1);
    assert_eq!(b.peers[0].endpoint, Some(new));
    assert_eq!(b.drain_shard_msgs().count(), 0);
}

/// An idle peer is visited when its keepalive is due rather than up to a
/// second late, and on every pass while an address of its is being asked.
#[test]
fn an_idle_peer_is_visited_for_its_keepalive_and_its_challenges() {
    let (mut pm, _, _) = pm_with_established_peer([1u8; 32], [2u8; 32], u64::MAX);
    let due = current_dp(&pm).keepalive_at();
    assert_eq!(due, crate::dataplane::IDLE_KEEPALIVE_MS);
    assert!(pm.peer_tick_due(0, due - 400));
    assert_eq!(pm.idle_until_ms[0], due);
    assert!(pm.peer_tick_due(0, due));
    assert_eq!(pm.idle_until_ms[0], due + IDLE_PEER_TICK_MS);
    pm.heard_from(0, "198.51.100.7:40001".parse().unwrap(), None, due + 1);
    assert!(pm.peer_tick_due(0, due + 2));
    assert_eq!(pm.idle_until_ms[0], 0);
}

/// Data with a real header and tag but another payload names a session and
/// fails to authenticate there. It changes nothing, from the peer's address or
/// another, and leaves the real packet good.
#[test]
fn forged_data_with_a_real_header_changes_no_peer_state() {
    let home: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    for psk in [None, Some([7; 32])] {
        for src in [home, new] {
            let mut net = HubAndSpokes::new(["10.0.0.1:1000", "10.0.0.2:1000"], psk);
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x60;
            pkt[8..24].copy_from_slice(&net.hub.peers[0].addr.octets());
            pkt[24..40].copy_from_slice(&net.hub_addr.octets());
            // The plain datagram, and what goes on the wire.
            let PeerSessionState::Established(est) = &mut net.spokes[0].peers[0].state else {
                panic!("established");
            };
            let real = est.current_mut().on_tun_packet(&pkt, 5)[0].clone();
            assert_eq!(real.bytes[0], PacketType::Data as u8);
            let mut forged = real.clone();
            let body = 1 + yip_wire::HEADER_LEN;
            forged.bytes[body + 8] ^= 1;
            let mut wire = vec![real, forged];
            if psk.is_some() {
                net.spokes[0].obf_egress(&mut wire);
            } else {
                let PeerSessionState::Established(est) = &net.hub.peers[0].state else {
                    panic!("established");
                };
                assert!(est.may_open(&wire[1].bytes), "it names the session");
            }
            let state = |pm: &PeerManager| {
                let p = &pm.peers[0];
                let PeerSessionState::Established(est) = &p.state else {
                    panic!("established");
                };
                (
                    (p.endpoint, p.confirmed_endpoint, p.last_activity_ms),
                    (pm.idle_until_ms[0], p.roam.pending(), pm.trial_hint(src)),
                    (p.rx_packets, p.rx_bytes, est.epoch(), est.is_rekey_forced()),
                    est.current().is_active(9_999),
                )
            };
            net.hub.idle_until_ms[0] = 1_000_000;
            let before = state(&net.hub);
            for now in 10_000..10_050 {
                let out = net.hub.on_udp(src, &wire[1].bytes, now);
                assert!(matches!(out, DispatchOut::None));
            }
            assert_eq!(state(&net.hub), before, "from {src}");
            assert!(!net.hub.drain_shard_msgs().any(|_| true));
            assert!(
                delivers(&net.hub.on_udp(src, &wire[0].bytes, 10_050)),
                "the replay window is untouched"
            );
            assert_eq!(net.hub.peers[0].last_activity_ms, 10_050);
            assert_eq!(net.hub.peers[0].roam.pending(), src == new);
        }
    }
}

/// With `obf_psk`, the keepalives after traffic stops are padded like any
/// control packet, and leave cover traffic to its own schedule.
#[test]
fn keepalives_are_padded_and_do_not_disturb_cover_traffic() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let run = |cover: Option<u64>| {
        let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], Some([7; 32]));
        net.hub.set_cover_traffic_ms(cover);
        assert!(net.data_reaches(0, nat, 1_000));
        let PeerSessionState::Established(est) = &net.hub.peers[0].state else {
            panic!("established");
        };
        let key = est.current_obf_key().unwrap();
        let (mut control, mut covers) = (Vec::new(), Vec::new());
        for now in (1_010..60_000).step_by(10) {
            for dg in tick_to(&mut net.hub, nat, now) {
                match yip_obf::peek_strict(&key, &dg) {
                    Some((yip_obf::JUNK_TYPE, ..)) => covers.push(now),
                    // Not the MTU probes.
                    Some((t, body, pad))
                        if t == PacketType::Control as u8 && now >= 3_100 && dg.len() < 1_000 =>
                    {
                        control.push((body, pad));
                    }
                    _ => {}
                }
            }
            assert_eq!(net.hub.peers[0].last_activity_ms, 1_000);
        }
        (control, covers)
    };
    let pads: std::collections::HashSet<_> = (0..4)
        .flat_map(|_| run(None).0)
        .map(|(_, pad)| pad)
        .collect();
    assert!(pads.len() > 4, "random padding: {pads:?}");
    let (_, covers) = run(Some(1_000));
    assert!(covers.len() > 40, "{} covers", covers.len());
    for pair in covers.windows(2) {
        let gap = pair[1] - pair[0];
        assert!((750..=1_270).contains(&gap), "cover gap {gap}");
    }
}

/// A flood of datagrams that fit no session, from any address, costs a
/// bounded number of tries, and a peer that moves meanwhile is still found:
/// from an address outside the flood at once, and from then on at that
/// address however much is spent.
#[test]
fn a_flood_neither_costs_much_nor_hides_a_roaming_peer() {
    let flood: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    for ptype in [PacketType::Data, PacketType::Control] {
        let mut net = HubAndSpokes::new(["10.0.0.1:1000", "10.0.0.2:1000"], None);
        let mut junk = vec![0x5a; 1_200];
        junk[0] = ptype as u8;
        let mut last = 0;
        let sent = (0..40_000).take_while(|_| {
            assert!(!delivers(&net.hub.on_udp(flood, &junk, 10)));
            let spent = net.hub.trials.spent_by(flood.ip());
            let more = spent > last;
            last = spent;
            more
        });
        assert!(sent.count() < 40_000, "the budget runs out");
        assert!(last <= 32_000 + 2 * trial::cost(&junk), "{last} spent");

        // An address that draws on another share.
        let share = net.hub.trials.share_of(flood.ip());
        let new = (1..=250)
            .map(|i| SocketAddr::from(([198, 51, 100, i], 40_001)))
            .find(|a| net.hub.trials.share_of(a.ip()) != share)
            .unwrap();
        assert!(net.data_arrives(0, new, 11));
        // The flood takes that share as well.
        let new_share = net.hub.trials.share_of(new.ip());
        net.hub.trials.charge(new_share, 1_000_000);
        assert!(net.data_arrives(0, new, 12), "found there before");
        net.roam(0, new, 13);
        assert!(net.data_arrives(0, new, 200));
        assert!(!net.data_arrives(1, flood, 210), "its share is spent");
        assert!(net.data_arrives(1, flood, 1_300), "until the next second");
    }
}

/// An attacker resends a captured control packet from its own address, and it
/// arrives first. Nothing but small challenges goes there, and passing them on
/// does not help: the peer answers from where it is.
#[test]
fn a_captured_control_packet_moves_no_traffic() {
    for psk in [None, Some([7; 32])] {
        let (mut a, mut b, home, here) = match psk {
            Some(psk) => {
                let (a, b, home, here, ..) = established_pm_pair_with_obf(u64::MAX, psk);
                (a, b, home, here)
            }
            None => {
                let (a, b, home, here, ..) = established_pm_pair(u64::MAX);
                (a, b, home, here)
            }
        };
        let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
        let control = control_from(&mut a, 1);
        deliver(&mut b, thief, &control, 60);
        deliver(&mut b, home, &control, 61);
        let mut challenges = 0;
        for now in (70..10_000).step_by(10) {
            for dg in b.tick(now).unwrap_or_default().to_vec() {
                if dg.dst == thief {
                    challenges += 1;
                    assert!(dg.bytes.len() <= 31 + 128, "{} bytes", dg.bytes.len());
                    let answer = deliver(&mut a, here, &[dg.bytes], now + 1);
                    assert!(!answer.is_empty(), "the peer answers");
                    deliver(&mut b, home, &answer, now + 2);
                }
            }
            let sent = b.on_tun(&dummy_tun_pkt(), now + 3).to_vec();
            assert!(sent.iter().all(|d| d.dst == home), "traffic moved");
        }
        assert_eq!(challenges, 4);
        assert_eq!(b.peers[0].endpoint, Some(home));
    }
}

/// An attacker that also gets the answer to us first does move the traffic,
/// but only until the old address, asked at once, answers in turn.
#[test]
fn traffic_moved_by_a_relayed_answer_comes_back_within_a_round_trip() {
    let (mut a, mut b, home) = established_pair_for_roaming();
    let here: SocketAddr = HERE.parse().unwrap();
    let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    roam(&mut a, &mut b, here, thief, 1);
    assert_eq!(b.peers[0].endpoint, Some(thief));

    let challenge = tick_to(&mut b, home, 100);
    let answer = deliver(&mut a, here, &challenge, 110);
    deliver(&mut b, home, &answer, 120);
    assert_eq!(b.peers[0].endpoint, Some(home));
    let sent = b.on_tun(&dummy_tun_pkt(), 121).to_vec();
    assert!(sent.iter().all(|d| d.dst == home));
}

/// The same with every challenge of the second spent on other addresses
/// before the move, and more begun after it: the old address is asked
/// regardless, and again if that is lost.
#[test]
fn traffic_comes_back_with_all_challenges_spent() {
    let (mut a, mut b, home) = established_pair_for_roaming();
    let here: SocketAddr = HERE.parse().unwrap();
    let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let other = |port| SocketAddr::from(([203, 0, 113, 66], port));
    for port in 1..=7 {
        b.heard_from(0, other(port), None, 5);
    }
    roam(&mut a, &mut b, here, thief, 10);
    assert_eq!(b.peers[0].endpoint, Some(thief));
    b.heard_from(0, other(8), None, 105);
    let asked: Vec<_> = b.tick(106).unwrap().iter().map(|d| d.dst).collect();
    assert!(!asked.contains(&other(8)), "none left this second");
    assert!(asked.contains(&home), "but for the old address");

    for port in 10..20 {
        b.heard_from(0, other(port), None, 1_100);
    }
    let challenge = tick_to(&mut b, home, 1_110);
    let answer = deliver(&mut a, here, &challenge, 1_120);
    deliver(&mut b, home, &answer, 1_130);
    assert_eq!(b.peers[0].endpoint, Some(home));
}

/// The peer answers the attacker's challenge twice, and only the first answer
/// moves the traffic. The second one, from the old address, does not end the
/// challenge there.
#[test]
fn a_late_answer_does_not_keep_traffic_away() {
    let (mut a, mut b, home) = established_pair_for_roaming();
    let here: SocketAddr = HERE.parse().unwrap();
    let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let control = control_from(&mut a, 1);
    deliver(&mut b, thief, &control, 60);
    let [first, second] = [70, 400].map(|now| {
        let challenge = tick_to(&mut b, thief, now);
        assert!(!challenge.is_empty());
        deliver(&mut a, here, &challenge, now + 10)
    });
    deliver(&mut b, thief, &first, 420);
    assert_eq!(b.peers[0].endpoint, Some(thief));
    let challenge = tick_to(&mut b, home, 430);
    deliver(&mut b, home, &second, 440);
    let answer = deliver(&mut a, here, &challenge, 450);
    deliver(&mut b, home, &answer, 460);
    assert_eq!(b.peers[0].endpoint, Some(home));
}

/// An answer that came through a relay says nothing about addresses, also not
/// together with data that later comes directly, under the next epoch.
#[test]
fn a_relayed_answer_moves_no_traffic() {
    let (mut a, mut b, home, here, ..) = established_pm_pair(u64::MAX);
    let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let control = control_from(&mut a, 900);
    deliver(&mut b, thief, &control, 960);
    let challenge = tick_to(&mut b, thief, 970);
    let answer = deliver(&mut a, here, &challenge, 980);
    assert!(!answer.is_empty());
    let b_hex = crate::config::hex_encode(&a.peers[0].pubkey);
    a.trigger_rekey(&b_hex, 1_000).expect("rekey");
    let init: Vec<Vec<u8>> = a.drain_tick_egress().into_iter().map(|d| d.bytes).collect();
    let resp = deliver(&mut b, home, &init, 1_001);
    deliver(&mut a, here, &resp, 1_002);
    let data = a.on_tun(&dummy_tun_pkt(), 1_003)[0].bytes.clone();
    assert!(delivers(&b.on_udp(home, &data, 1_004)));

    for dg in &answer {
        b.relayed_data(0, dg, 1_005);
    }
    let data = a.on_tun(&dummy_tun_pkt(), 1_006)[0].bytes.clone();
    assert!(delivers(&b.on_udp(thief, &data, 1_007)));
    assert_eq!(b.peers[0].endpoint, Some(home));
    // From there directly, it would have counted.
    assert!(b.peers[0].roam.pending());
}

/// With `traffic_defense`, a challenge and its answer have the size of a
/// bucket, like everything else.
#[test]
fn challenges_are_padded_to_the_buckets() {
    let (mut a, mut b, _, here, ..) = established_pm_pair_with_obf(u64::MAX, [7; 32]);
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    for pm in [&mut a, &mut b] {
        pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            buckets: vec![300, 600, 1_420],
            cover_interval_ms: None,
            cover_burst_max: 0,
            jitter_max_ms: 0,
            daita_profile: yip_obf::DaitaProfile::Off,
        });
    }
    let sizes = |dgs: &[Vec<u8>]| dgs.iter().map(Vec::len).collect::<Vec<_>>();
    let control = control_from(&mut a, 1);
    deliver(&mut b, new, &control, 60);
    let challenge = tick_to(&mut b, new, 70);
    assert_eq!(sizes(&challenge), [300]);
    let answer = deliver(&mut a, here, &challenge, 80);
    assert_eq!(sizes(&answer), [300]);
    deliver(&mut b, new, &answer, 90);
    assert_eq!(b.peers[0].endpoint, Some(new));
}

/// A captured rekey Init that arrives from elsewhere before the original gets
/// a reply there, but the new session does not send there.
#[test]
fn a_captured_rekey_init_does_not_aim_the_new_session() {
    let (mut a, mut b, home, here, ..) = established_pm_pair(u64::MAX);
    let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let old = established_tag(&b, 0);
    let b_hex = crate::config::hex_encode(&a.peers[0].pubkey);
    a.trigger_rekey(&b_hex, 1_000).expect("rekey");
    let init: Vec<Vec<u8>> = a.drain_tick_egress().into_iter().map(|d| d.bytes).collect();
    assert!(!deliver(&mut b, thief, &init, 1_001).is_empty());
    let resp = deliver(&mut b, home, &init, 1_002);
    assert!(!resp.is_empty(), "the original is answered too");
    deliver(&mut a, here, &resp, 1_003);
    let data = a.on_tun(&dummy_tun_pkt(), 1_004)[0].bytes.clone();
    assert!(delivers(&b.on_udp(home, &data, 1_005)));
    assert_ne!(established_tag(&b, 0), old, "the new session is in use");
    for now in (1_010..10_000).step_by(100) {
        let sent = b.on_tun(&dummy_tun_pkt(), now).to_vec();
        assert!(sent.iter().all(|d| d.dst == home), "traffic moved");
        let _ = b.tick(now + 1);
    }
}

/// A peer that moved while its old session was unusable (a suspended laptop)
/// is followed after the rekey it starts from its new address.
#[test]
fn a_rekey_from_a_new_address_is_followed_once_answered() {
    let (mut a, mut b, _home, here, ..) = established_pm_pair(u64::MAX);
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    let b_hex = crate::config::hex_encode(&a.peers[0].pubkey);
    a.trigger_rekey(&b_hex, 1_000).expect("rekey");
    let init: Vec<Vec<u8>> = a.drain_tick_egress().into_iter().map(|d| d.bytes).collect();
    let resp = deliver(&mut b, new, &init, 1_001);
    let _lost = tick_to(&mut b, new, 1_002);
    deliver(&mut a, here, &resp, 1_003);
    let data = a.on_tun(&dummy_tun_pkt(), 1_004)[0].bytes.clone();
    assert!(delivers(&b.on_udp(new, &data, 1_005)));
    let challenge = tick_to(&mut b, new, 1_400);
    let answer = deliver(&mut a, here, &challenge, 1_401);
    deliver(&mut b, new, &answer, 1_402);
    assert_eq!(b.peers[0].endpoint, Some(new));
    let sent = b.on_tun(&dummy_tun_pkt(), 1_403).to_vec();
    assert!(sent.iter().all(|d| d.dst == new));
}

impl ShardedPair {
    /// Node `a` now sends from `new`, which hashes to `b`'s shard `at`: carry
    /// its control packet, the challenge and the answer. Takes 100 ms.
    fn roam(&mut self, new: SocketAddr, at: usize, now_ms: u64) {
        let control = control_from(&mut self.a[1], now_ms);
        deliver(&mut self.b[at], new, &control, now_ms + 60);
        self.sync(now_ms + 60);
        for (shard, pm) in self.b.iter_mut().enumerate().skip(1) {
            let sent = tick_to(pm, new, now_ms + 70);
            assert!(sent.is_empty(), "shard {shard} does not ask");
        }
        let challenge = tick_to(&mut self.b[0], new, now_ms + 70);
        assert!(!challenge.is_empty(), "shard 0 asks");
        let answer = deliver(&mut self.a[3], self.ep_b, &challenge, now_ms + 80);
        deliver(&mut self.b[at], new, &answer, now_ms + 90);
        // The answer reaches shard 0, and its decision the shards before it.
        self.sync(now_ms + 90);
        self.sync(now_ms + 90);
    }
}

/// Whichever shard hears from the new address, shard 0 alone decides, and
/// every shard sends there, port included. None announces it again.
#[test]
fn a_followed_roam_moves_every_shards_endpoint_index() {
    for (at, new) in [
        (0, "198.51.100.7:40001"),
        (2, "198.51.100.7:40001"),
        (2, "10.0.0.1:40001"),
    ] {
        let mut pair = ShardedPair::new(4);
        let old = pair.ep_a;
        let new: SocketAddr = new.parse().unwrap();
        let before: Vec<_> = pair.b.iter().map(roam_invariants).collect();
        pair.roam(new, at, 1);
        for (shard, pm) in pair.b.iter_mut().enumerate() {
            assert_roamed(pm, old, new);
            assert_eq!(roam_invariants(pm), before[shard]);
            assert!(!pm
                .drain_shard_msgs()
                .any(|m| matches!(m, ShardMsg::PeerRoamed { .. })));
        }
        for shard in 0..4 {
            let data = pair.a[shard].on_tun(&dummy_tun_pkt(), 103)[0].bytes.clone();
            assert!(delivers(&pair.b[shard].on_udp(new, &data, 104)));
            let back = pair.b[shard].on_tun(&dummy_tun_pkt(), 105).to_vec();
            assert!(back.iter().all(|d| d.dst == new));
        }
    }
}

/// With `obf_psk`, a roamed peer's datagrams are matched by address again
/// instead of by trying every peer's keys out of the shared trial budget.
#[test]
fn a_roamed_peers_obfuscated_traffic_costs_no_trial_budget() {
    let (mut a, mut b, _, here, ..) = established_pm_pair_with_obf(u64::MAX, [7; 32]);
    let new: SocketAddr = "198.51.100.7:40001".parse().unwrap();
    roam(&mut a, &mut b, here, new, 1);
    assert_eq!(b.peers[0].endpoint, Some(new));
    let tried = b.roam_keys_tried;
    assert!(tried > 0, "the roam itself is found by trial");
    let data = a.on_tun(&dummy_tun_pkt(), 103)[0].bytes.clone();
    assert!(delivers(&b.on_udp(new, &data, 104)));
    assert_eq!(b.roam_keys_tried, tried);
}

/// A hub with an established session to each of two spokes, which it knows at
/// `eps` in that order.
struct HubAndSpokes {
    hub: PeerManager,
    spokes: Vec<PeerManager>,
    hub_addr: Ipv6Addr,
}

impl HubAndSpokes {
    fn new(eps: [&str; 2], psk: Option<[u8; 32]>) -> Self {
        let hub_kp = generate_keypair();
        let hub_ep: SocketAddr = "10.0.0.9:2000".parse().unwrap();
        let cfg = |kp: &yip_crypto::Keypair, ep| {
            let (ek, _) =
                yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
            PeerConfig {
                public_key: kp.public,
                endpoint: Some(ep),
                alias: None,
                kem: None,
                pq_public_key: Some(ek.as_bytes().to_vec()),
            }
        };
        let manager = |kp: &yip_crypto::Keypair, peers: &[PeerConfig]| {
            let mut pm = PeerManager::new(
                kp.private,
                kp.public,
                peers,
                TunnelMode::L3Tun,
                None,
                None,
                false,
            );
            pm.rekey_interval_ms = u64::MAX;
            pm.set_obf_psk(psk);
            pm
        };
        let kps = [generate_keypair(), generate_keypair()];
        let eps: [SocketAddr; 2] = eps.map(|e| e.parse().unwrap());
        let mut hub = manager(&hub_kp, &[cfg(&kps[0], eps[0]), cfg(&kps[1], eps[1])]);
        let mut spokes = kps
            .iter()
            .map(|kp| manager(kp, &[cfg(&hub_kp, hub_ep)]))
            .collect::<Vec<_>>();
        for (i, (spoke, ep)) in spokes.iter_mut().zip(eps).enumerate() {
            // Junk may come before the Init, and the Init in several pieces.
            let init = spoke.on_tun(&dummy_tun_pkt(), 0).to_vec();
            for dg in init {
                let (_, _, resp) = own_dispatch(hub.on_udp(ep, &dg.bytes, 0));
                for dg in resp {
                    spoke.on_udp(hub_ep, &dg.bytes, 0);
                }
            }
            assert_eq!(established_tag(spoke, 0), established_tag(&hub, i));
            assert!(established_tag(spoke, 0).is_some());
        }
        Self {
            hub,
            spokes,
            hub_addr: node_addr(&hub_kp.public),
        }
    }

    /// Whether data from spoke `i`, arriving from `src`, is delivered.
    fn data_arrives(&mut self, i: usize, src: SocketAddr, now_ms: u64) -> bool {
        // The hub takes only packets from the peer's own mesh address.
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[8..24].copy_from_slice(&self.hub.peers[i].addr.octets());
        pkt[24..40].copy_from_slice(&self.hub_addr.octets());
        let dg = self.spokes[i].on_tun(&pkt, now_ms)[0].bytes.clone();
        delivers(&self.hub.on_udp(src, &dg, now_ms))
    }

    /// Give the hub a directory with one member and return a request for it.
    fn with_directory(&mut self) -> GossipMsg {
        let ca = test_ca();
        let mut m = membership_for(&ca, self.hub.local_pub);
        let other = generate_keypair();
        let ep: SocketAddr = "192.0.2.88:6000".parse().unwrap();
        assert!(m.ingest_record(mk_record(&ca, 201, other.public, vec![ep], 1), now_secs()));
        self.hub.membership = Some(m);
        GossipMsg::PullRequest(vec![node_id(&other.public)])
    }

    /// Whether sealed gossip `msg` from spoke `i`, arriving from `src`, is
    /// answered.
    fn gossip_answered(&mut self, i: usize, src: SocketAddr, msg: &GossipMsg) -> bool {
        let est = self.spokes[i].peers[0].state.as_established_mut().unwrap();
        let dg = gossip::seal_gossip_reply(est, msg, OBF_MTU_BUDGET).unwrap();
        matches!(self.hub.on_udp(src, &dg, 1), DispatchOut::Udp(_))
    }
}

const NAT: &str = "198.51.100.7:1000";

impl HubAndSpokes {
    /// Spoke `i` roams to `new`.
    fn roam(&mut self, i: usize, new: SocketAddr, now_ms: u64) {
        let here = "10.0.0.9:2000".parse().unwrap();
        roam(&mut self.spokes[i], &mut self.hub, here, new, now_ms);
        assert_eq!(self.hub.peers[i].endpoint, Some(new));
    }
}

/// Two peers that roam behind one NAT are told apart by their ports: each
/// one's data, gossip and (with `obf_psk`) envelopes are found by address.
#[test]
fn peers_that_roam_behind_one_nat_are_told_apart() {
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new(["10.0.0.1:1000", "10.0.0.2:1000"], psk);
        let nat: [SocketAddr; 2] =
            ["198.51.100.7:40001", "198.51.100.7:40002"].map(|a| a.parse().unwrap());
        for (i, addr) in nat.into_iter().enumerate() {
            net.roam(i, addr, 1);
        }
        let tried = net.hub.roam_keys_tried;
        for (i, addr) in nat.into_iter().enumerate() {
            assert_eq!(net.hub.established_at(addr), Some(i));
            assert!(net.data_arrives(i, addr, 200), "peer {i}'s data");
        }
        assert_eq!(net.hub.roam_keys_tried, tried);
        if psk.is_none() {
            let pull = net.with_directory();
            for (i, addr) in nat.into_iter().enumerate() {
                assert!(net.gossip_answered(i, addr, &pull), "peer {i}'s gossip");
            }
        }
    }
}

/// A NAT gives a peer the mapping another peer had: what comes from there is
/// the new holder's, though it comes later in the peer table, on every path
/// that goes by address. The old holder is still heard, there and elsewhere.
#[test]
fn a_peer_takes_over_the_address_another_one_left() {
    let nat: SocketAddr = NAT.parse().unwrap();
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], psk);
        net.roam(1, nat, 1);
        assert_eq!(net.hub.established_at(nat), Some(1));
        for now in [200, 210] {
            for i in 0..2 {
                assert!(net.data_arrives(i, nat, now), "peer {i}'s data");
            }
        }
        let elsewhere = "198.51.100.7:40009".parse().unwrap();
        assert!(net.data_arrives(0, elsewhere, 220));
        net.roam(0, elsewhere, 300);
        assert_eq!(net.hub.established_at(elsewhere), Some(0));
        assert_eq!(net.hub.established_at(nat), Some(1));
    }
}

/// A peer gets the address of another one that is silent but still known
/// there, as when a NAT reuses a mapping: its data is heard from the start.
#[test]
fn data_from_a_silent_peers_address_is_not_lost() {
    let nat: SocketAddr = NAT.parse().unwrap();
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], psk);
        for now in [10, 20] {
            assert!(net.data_arrives(1, nat, now), "at {now} ms");
        }
        assert!(net.data_arrives(0, nat, 30), "nor is the other cut off");
    }
}

/// A handshake Init that arrives from another peer's address puts its sender
/// there. Data of the peer that really is there still gets through.
#[test]
fn an_init_with_a_forged_source_cuts_nobody_off() {
    let forged: SocketAddr = NAT.parse().unwrap();
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new(["10.0.0.1:1000", "10.0.0.2:1000"], psk);
        net.hub.drop_session(0, 5);
        net.spokes[0].drop_session(0, 5);
        for dg in net.spokes[0].on_tun(&dummy_tun_pkt(), 10).to_vec() {
            let _ = net.hub.on_udp(forged, &dg.bytes, 10);
        }
        assert!(established_tag(&net.hub, 0).is_some());
        assert_eq!(net.hub.peers[0].endpoint, Some(forged));
        for now in [20, 30] {
            assert!(net.data_arrives(1, forged, now), "at {now} ms");
        }
    }
}

/// Data that arrives from another address, again and again, moves no traffic,
/// feedback included.
#[test]
fn data_from_elsewhere_alone_moves_no_traffic() {
    let (mut a, mut b, home) = established_pair_for_roaming();
    let thief: SocketAddr = "203.0.113.66:5555".parse().unwrap();
    let mut big = vec![1u8; 2_000];
    big[0] = 0x45;
    big[2..4].copy_from_slice(&2_000u16.to_be_bytes());
    big[9] = 6;
    let symbols = a.on_tun(&big, 100).to_vec();
    assert!(symbols.len() >= 2, "one symbol is not enough");
    assert!(!delivers(&b.on_udp(home, &symbols[0].bytes, 100)));
    let mut answered = 0;
    for now in (1_000..5_000).step_by(500) {
        let sent = udp_of(b.on_udp(thief, &symbols[0].bytes, now));
        answered += sent.len();
        assert!(sent.iter().all(|d| d.dst == home), "at {now} ms");
        assert_eq!(b.peers[0].endpoint, Some(home));
        let data = b.on_tun(&dummy_tun_pkt(), now).to_vec();
        assert!(data.iter().all(|d| d.dst == home), "at {now} ms");
    }
    assert!(answered > 0, "loss feedback was due");
}

/// The hub's session with peer `i`, both ends past the `Capabilities`
/// exchange, and how far to run the peer's clock ahead from which moment for
/// nothing the peer sends to open.
fn settle_and_desync(net: &mut HubAndSpokes, i: usize) -> (u64, u64) {
    let mut tag = 0;
    for state in [
        &mut net.hub.peers[i].state,
        &mut net.spokes[i].peers[0].state,
    ] {
        let PeerSessionState::Established(est) = state else {
            panic!("not established");
        };
        est.current_mut().settle_capabilities();
        tag = est.conn_tag();
    }
    let interval = crate::epoch::rekey_interval_for(crate::dataplane::RATCHET_MS, tag);
    let ahead = crate::dataplane::PHASE_GRACE_MS + 30_000;
    let _ = net.spokes[i].tick(interval);
    (interval - ahead, ahead)
}

fn hub_rekeys(net: &HubAndSpokes) -> [bool; 2] {
    [0, 1].map(|i: usize| match &net.hub.peers[i].state {
        PeerSessionState::Established(est) => est.is_rekey_forced(),
        _ => panic!("not established"),
    })
}

/// A peer that shares its address recovers from step clocks out of line too:
/// its data names it, so only its own session is rekeyed.
#[test]
fn a_desynced_peer_at_a_shared_address_is_rekeyed() {
    let nat: SocketAddr = NAT.parse().unwrap();
    for i in [0, 1] {
        let mut net = HubAndSpokes::new([NAT, NAT], None);
        settle_and_desync(&mut net, 1 - i);
        let (from, ahead) = settle_and_desync(&mut net, i);
        for t in [from, from + 1_000, from + 2_000] {
            assert_eq!(hub_rekeys(&net), [false, false]);
            let dg = net.spokes[i].on_tun(&dummy_tun_pkt(), t + ahead)[0].clone();
            assert!(!delivers(&net.hub.on_udp(nat, &dg.bytes, t)));
        }
        assert_eq!(hub_rekeys(&net), [i == 0, i == 1]);
    }
}

/// Control packets that do not open count against a peer only if it is the
/// one peer at their address and they are nobody else's.
#[test]
fn other_peers_control_packets_and_junk_rekey_nobody() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let junk = |n: u8| {
        let mut dg = vec![0x5a; 60];
        dg[..9].copy_from_slice(&[PacketType::Control as u8, 0, 0, 0, 0, 0, 0, 0, n]);
        dg
    };
    for (second, theirs, want) in [
        ("10.0.0.2:1000", true, [false, false]),
        ("10.0.0.2:1000", false, [true, false]),
        (NAT, true, [false, false]),
        (NAT, false, [false, false]),
    ] {
        let mut net = HubAndSpokes::new([NAT, second], None);
        settle_and_desync(&mut net, 0);
        let mut sent = 0;
        for now in [1_000, 2_000, 3_000, 4_000] {
            if !theirs {
                let _ = net.hub.on_udp(nat, &junk((now / 1_000) as u8), now);
                continue;
            }
            net.spokes[1].on_tun(&dummy_tun_pkt(), now);
            for d in net.spokes[1].tick(now + 50).unwrap_or_default().to_vec() {
                if d.bytes[0] == PacketType::Control as u8 {
                    let _ = net.hub.on_udp(nat, &d.bytes, now + 50);
                    sent += 1;
                }
            }
        }
        assert!(!theirs || sent >= 3, "{sent} control packets");
        assert_eq!(hub_rekeys(&net), want, "{second}, theirs: {theirs}");
    }
}

/// Data that arrives from an address where another peer is known has that
/// address asked, and the peer is followed there. Junk from there is budgeted.
/// What is dropped counts once, and what is taken not at all.
#[test]
fn a_peer_is_followed_to_a_silent_peers_address_by_its_data() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], None);
    let drops = |net: &HubAndSpokes| net.hub.metrics.snapshot(&[]).traffic.dropped_packets;
    let before = drops(&net);
    assert!(net.data_arrives(1, nat, 10));
    assert_eq!(drops(&net), before);
    assert!(net.hub.peers[1].roam.pending() && !net.hub.peers[0].roam.pending());
    let hub_ep = "10.0.0.9:2000".parse().unwrap();
    let asked = tick_to(&mut net.hub, nat, 20);
    let answer = deliver(&mut net.spokes[1], hub_ep, &asked, 30);
    deliver(&mut net.hub, nat, &answer, 40);
    assert_eq!(net.hub.established_at(nat), Some(1));

    let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], None);
    let before = drops(&net);
    let mut junk = vec![0x5a; 1_200];
    for (ptype, cost) in [(PacketType::Data, 1), (PacketType::Control, 28)] {
        junk[0] = ptype as u8;
        let spent = net.hub.trials.spent_by(nat.ip());
        assert!(!delivers(&net.hub.on_udp(nat, &junk, 10)));
        assert_eq!(net.hub.trials.spent_by(nat.ip()), spent + cost);
    }
    assert_eq!(drops(&net), before + 2);
    let share = net.hub.trials.share_of(nat.ip());
    net.hub.trials.charge(share, 1_000_000);
    assert!(!net.data_arrives(1, nat, 20), "over budget");
    assert!(net.data_arrives(0, nat, 20), "the known peer needs none");
    assert!(net.data_arrives(1, nat, 1_100));
}

/// Two peers whose handshakes came from one address, one after the other:
/// neither is cut off.
#[test]
fn peers_confirmed_at_one_address_are_both_heard() {
    let nat: SocketAddr = NAT.parse().unwrap();
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new([NAT, NAT], psk);
        for p in &net.hub.peers {
            assert_eq!(p.endpoint, Some(nat));
            assert!(!p.has_roamed());
        }
        let tried = net.hub.roam_keys_tried;
        for now in [10, 20] {
            for i in 0..2 {
                assert!(net.data_arrives(i, nat, now), "peer {i}'s data");
            }
        }
        assert_eq!(net.hub.roam_keys_tried, tried, "found by address");
        if psk.is_none() {
            let pull = net.with_directory();
            for i in 0..2 {
                assert!(net.gossip_answered(i, nat, &pull), "peer {i}'s gossip");
            }
        }
    }
}

/// A peer roams away, another shakes hands from the address it left, and the
/// first comes back there: neither is cut off.
#[test]
fn a_peer_back_at_an_address_taken_meanwhile_cuts_nobody_off() {
    let nat: SocketAddr = NAT.parse().unwrap();
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], psk);
        net.roam(0, "203.0.113.5:1000".parse().unwrap(), 1);
        // As the handshake does.
        net.hub.set_endpoint(1, Some(nat));
        net.roam(0, nat, 200);
        assert_eq!(net.hub.peers[1].endpoint, Some(nat));
        let there: Vec<usize> = net.hub.all_established_at(nat).collect();
        assert_eq!(
            there,
            [0, 1],
            "each once, the one that answered there first"
        );
        for now in [400, 410] {
            for i in 0..2 {
                assert!(net.data_arrives(i, nat, now), "peer {i}'s data");
            }
        }
    }
}

/// A peer without a session is not tried, wherever its endpoint is.
#[test]
fn a_peer_without_a_session_is_not_tried_at_its_address() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let mut net = HubAndSpokes::new([NAT, NAT], None);
    net.hub.drop_session(0, 5);
    net.hub.set_endpoint(0, Some(nat));
    let there: Vec<usize> = net.hub.all_established_at(nat).collect();
    assert_eq!(there, [1]);
    assert_eq!(routed_by_address(&net.hub, nat), Some(1), "alone there now");
    assert!(net.data_arrives(1, nat, 10));
}

/// Sealed gossip that is the first thing under a rekey's new epoch switches
/// to that epoch and counts as one rekey; gossip after it does not.
#[test]
fn gossip_under_a_new_epoch_counts_one_rekey() {
    let (mut a, mut b, ep_a, ep_b, _, kp_b) = established_pm_pair(u64::MAX);
    a.trigger_rekey(&crate::config::hex_encode(&kp_b.public), 5_000)
        .expect("rekey");
    let mut resp = Vec::new();
    for init in a.drain_tick_egress() {
        resp.extend(resp_bytes(&b.on_udp(ep_a, &init.bytes, 5_001)));
    }
    let _ = a.on_udp(ep_b, &resp[0], 5_002);
    assert_ne!(established_tag(&b, 0), established_tag(&a, 0));
    // Other shards hear of the switch, once.
    b.set_num_shards(2);
    let _ = b.drain_shard_msgs();
    let mut rekeys = Vec::new();
    for now in [5_003, 5_004, 5_005] {
        rekeys.push(b.metrics.snapshot(&[]).crypto.rekeys);
        let PeerSessionState::Established(est) = &mut a.peers[0].state else {
            panic!("not established");
        };
        let msg = GossipMsg::PullRequest(Vec::new());
        let dg = gossip::seal_gossip_reply(est.as_mut(), &msg, OBF_MTU_BUDGET).unwrap();
        let _ = b.on_udp(ep_a, &dg, now);
        assert_eq!(established_tag(&b, 0), established_tag(&a, 0));
    }
    assert_eq!(rekeys[1], rekeys[0] + 1, "the switch");
    assert_eq!(rekeys[2], rekeys[1], "no switch");
    let confirmed: Vec<ShardMsg> = b
        .drain_shard_msgs()
        .filter(|m| matches!(m, ShardMsg::EpochConfirmed { .. }))
        .collect();
    let once = ShardMsg::EpochConfirmed {
        peer_pk: b.peers[0].pubkey,
        conn_tag: established_tag(&b, 0).unwrap(),
        direct: true,
    };
    assert_eq!(confirmed, [once]);
}

/// Data matched by trying sessions counts as activity like any other.
#[test]
fn data_from_a_shared_address_keeps_its_peer_awake() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let mut net = HubAndSpokes::new([NAT, NAT], None);
    net.hub.idle_until_ms[1] = 1_000_000;
    assert!(net.data_arrives(1, nat, 500));
    assert_eq!(net.hub.idle_until_ms[1], 0);
    assert_eq!(net.hub.peers[1].last_activity_ms, 500);
}

impl HubAndSpokes {
    /// Which of `dgs` spoke `i`'s session keys unmask.
    fn unmasked_by(&self, i: usize, dgs: &[Vec<u8>]) -> Vec<bool> {
        let PeerSessionState::Established(est) = &self.spokes[i].peers[0].state else {
            panic!("spoke {i} has a session");
        };
        let key = est.current_obf_key().expect("obfuscated");
        dgs.iter()
            .map(|dg| {
                yip_obf::peek_strict(&key, dg)
                    .is_some_and(|(t, ..)| t == yip_obf::JUNK_TYPE || is_session_type(t))
            })
            .collect()
    }

    /// Whether data from the hub to spoke `i` goes to `dst`, and the spoke
    /// takes it.
    fn data_reaches(&mut self, i: usize, dst: SocketAddr, now_ms: u64) -> bool {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[8..24].copy_from_slice(&self.hub_addr.octets());
        pkt[24..40].copy_from_slice(&self.hub.peers[i].addr.octets());
        let sent = self.hub.on_tun(&pkt, now_ms).to_vec();
        let hub_ep = "10.0.0.9:2000".parse().unwrap();
        assert!(sent.iter().all(|d| d.dst == dst));
        sent.iter()
            .any(|d| delivers(&self.spokes[i].on_udp(hub_ep, &d.bytes, now_ms)))
    }
}

/// With `obf_psk`, what goes to peers that share an address is wrapped under
/// the keys of the peer it is for: tunnel data, what a tick sends (control
/// and cover traffic), and replies.
#[test]
fn peers_at_one_address_each_get_their_own_keys() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let mut net = HubAndSpokes::new([NAT, NAT], Some([7; 32]));
    for now in [10, 20] {
        for i in 0..2 {
            assert!(net.data_reaches(i, nat, now), "data to peer {i}");
        }
    }
    for i in 0..2 {
        assert!(net.data_arrives(i, nat, 30));
    }
    let owned = |net: &HubAndSpokes, dgs: &[Vec<u8>]| {
        let by: Vec<_> = (0..2).map(|i| net.unmasked_by(i, dgs)).collect();
        assert!((0..dgs.len()).all(|n| by[0][n] != by[1][n]), "{by:?}");
        [0, 1].map(|i: usize| by[i].iter().filter(|&&m| m).count())
    };
    let control = tick_to(&mut net.hub, nat, 90);
    let [a, b] = owned(&net, &control);
    assert!(a > 0 && b > 0, "control for both: {a} and {b}");

    net.hub.set_cover_traffic_ms(Some(1_000));
    let cover = tick_to(&mut net.hub, nat, 60_000);
    let [a, b] = owned(&net, &cover);
    assert!(a > 0 && b > 0, "cover for both: {a} and {b}");

    for i in 0..2 {
        let PeerSessionState::Established(est) = &mut net.spokes[i].peers[0].state else {
            panic!("spoke {i} has a session");
        };
        let hub_ep = "10.0.0.9:2000".parse().unwrap();
        let ask = est.current_mut().path_challenge(7, hub_ep, 60_010).unwrap();
        let mut ask = vec![ask];
        net.spokes[i].obf_egress(&mut ask);
        let reply = deliver(&mut net.hub, nat, &[ask.remove(0).bytes], 60_010);
        assert!(!reply.is_empty());
        assert!(net.unmasked_by(i, &reply).iter().all(|&m| m), "peer {i}");
    }

    // Echo requests (`yipctl ping`) and the replies to them: each under the
    // keys of the peer it is for.
    net.hub.set_cover_traffic_ms(None);
    let hex = |pk: &[u8; 32]| pk.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let hub_ep: SocketAddr = "10.0.0.9:2000".parse().unwrap();
    for i in 0..2 {
        let now = 61_000 + 1_000 * i as u64;
        let _ = tick_to(&mut net.hub, nat, now);
        let (tx, _rx) = std::sync::mpsc::channel();
        let target = hex(&net.hub.peers[i].pubkey);
        net.hub.start_ping(&target, 1, 1_000, tx);
        let request = tick_to(&mut net.hub, nat, now + 1);
        assert!(!request.is_empty(), "a request to peer {i}");
        assert!(
            net.unmasked_by(i, &request).iter().all(|&m| m),
            "the request to peer {i}"
        );

        let _ = tick_to(&mut net.spokes[i], hub_ep, now + 2);
        let (tx, _rx) = std::sync::mpsc::channel();
        let target = hex(&net.spokes[i].peers[0].pubkey);
        net.spokes[i].start_ping(&target, 1, 1_000, tx);
        let asked = tick_to(&mut net.spokes[i], hub_ep, now + 3);
        assert!(!asked.is_empty(), "a request from peer {i}");
        let reply = deliver(&mut net.hub, nat, &asked, now + 3);
        assert!(!reply.is_empty(), "a reply to peer {i}");
        assert!(
            net.unmasked_by(i, &reply).iter().all(|&m| m),
            "the reply to peer {i}"
        );
    }
}

/// The same for what is queued between ticks (rename gossip and mDNS), on
/// either kind of shard: it goes out under the keys of the peer it is for,
/// which takes it.
#[test]
fn queued_control_packets_get_the_keys_of_the_peer_they_are_for() {
    use crate::mdns::MdnsCtrlKind::{Query, Response};
    for worker in [false, true] {
        let nat: SocketAddr = NAT.parse().unwrap();
        let hub_ep: SocketAddr = "10.0.0.9:2000".parse().unwrap();
        let mut net = HubAndSpokes::new([NAT, NAT], Some([7; 32]));
        let ca = test_ca();
        net.hub.membership = Some(membership_for(&ca, net.hub.local_pub));
        net.hub.set_mdns_config(true, 100);
        for spoke in &mut net.spokes {
            spoke.membership = Some(membership_for(&ca, spoke.local_pub));
            spoke.set_mdns_config(true, 100);
        }
        if worker {
            (net.hub.shard_id, net.hub.num_shards) = (1, 2);
        }
        let hub = node_id(&net.hub.local_pub);
        let nodes = [0, 1].map(|i: usize| net.hub.peers[i].node);

        let (_, renamed) = net.hub.rename_local("hubby", 1_000).unwrap();
        assert_eq!(renamed.len(), 2);
        net.hub.enqueue_tick_egress(renamed);
        assert_eq!(net.hub.broadcast_mdns_query(&[1; 8]), 2);
        let replies = [[2; 8], [3; 8]];
        for (node, wire) in std::iter::zip(nodes, &replies).rev() {
            assert!(net.hub.queue_mdns_frame(node, Response, wire));
        }

        let sent = tick_to(&mut net.hub, nat, 1_000);
        let by = [0, 1].map(|i| net.unmasked_by(i, &sent));
        for n in 0..sent.len() {
            assert!(by[0][n] != by[1][n], "worker {worker}: {by:?}");
        }
        for (i, mine) in by.iter().enumerate() {
            let own: Vec<Vec<u8>> = std::iter::zip(&sent, mine)
                .filter(|(_, &m)| m)
                .map(|(dg, _)| dg.clone())
                .collect();
            deliver(&mut net.spokes[i], hub_ep, &own, 1_010);
            let heard = net.spokes[i].take_mdns_inbox();
            let query = (hub, Query, vec![1; 8]);
            let response = (hub, Response, replies[i].to_vec());
            assert_eq!(heard, [query, response], "worker {worker}, peer {i}");
            let claims = net.spokes[i].membership.as_ref().unwrap().name_claims();
            assert!(
                claims
                    .iter()
                    .any(|c| c.node_id == hub && c.base_name == "hubby"),
                "worker {worker}, peer {i} learns the name"
            );
        }
    }
}

/// A removal between queueing and sending shifts the peer indices: the packet
/// still goes out under the right keys, not those of the peer now there.
#[test]
fn a_queued_packet_keeps_its_peer_when_another_one_is_removed() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let mut net = HubAndSpokes::new([NAT, NAT], Some([7; 32]));
    net.hub.set_mdns_config(true, 100);
    let node = net.hub.peers[1].node;
    let kind = crate::mdns::MdnsCtrlKind::Query;
    assert!(net.hub.queue_mdns_frame(node, kind, &[1; 8]));
    let first = net.hub.peers[0].pubkey;
    net.hub.remove_peer(&first).unwrap();
    // Takes the index the packet's peer had.
    net.hub.add_peer(peer_cfg(42, "10.0.0.42:51820")).unwrap();
    assert_eq!(net.hub.by_node.get(&node), Some(&0));

    let sent = tick_to(&mut net.hub, nat, 1_000);
    assert!(!sent.is_empty());
    assert!(net.unmasked_by(1, &sent).iter().all(|&m| m));
}

/// A peer is removed through the control socket in the middle of a tick, after
/// the tick has made packets for a later peer: they still get that peer's
/// keys, and it opens them.
#[test]
fn a_removal_during_a_tick_leaves_later_peers_their_keys() {
    use std::io::Write as _;
    use std::time::{Duration, Instant};
    let nat: SocketAddr = NAT.parse().unwrap();
    let hub_ep: SocketAddr = "10.0.0.9:2000".parse().unwrap();
    let mut net = HubAndSpokes::new([NAT, NAT], Some([7; 32]));
    // Takes the index of the peer the packets are for.
    net.hub.add_peer(peer_cfg(42, "10.0.0.42:51820")).unwrap();
    let path = std::env::temp_dir().join(format!("yipd-tick-removal-{}.sock", std::process::id()));
    let control = crate::control::ControlHandle::bind(&path).unwrap();
    net.hub
        .set_control(Some(control), "yip0".into(), Instant::now());

    let first = crate::config::hex_encode(&net.hub.peers[0].pubkey);
    let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    writeln!(client, r#"{{"cmd":"remove_peer","public_key":"{first}"}}"#).unwrap();
    let later = ipv6_pkt_to(net.hub.peers[1].addr);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut now = 1_000;
    // Every tick has something for the later peer, so the one that runs the
    // command does too.
    let sent = loop {
        assert!(Instant::now() < deadline, "the command never ran");
        net.hub.on_tun(&later, now);
        let sent = tick_to(&mut net.hub, nat, now + 50);
        if net.hub.peers.len() == 2 {
            break sent;
        }
        now += 100;
        std::thread::sleep(Duration::from_millis(5));
    };
    let own: Vec<_> = std::iter::zip(net.unmasked_by(1, &sent), sent)
        .filter_map(|(mine, dg)| mine.then_some(dg))
        .collect();
    assert!(!own.is_empty(), "nothing got the later peer's keys");
    net.spokes[1].opened = false;
    deliver(&mut net.spokes[1], hub_ep, &own, now + 60);
    assert!(net.spokes[1].opened, "the later peer opens it");
}

/// What goes to a relay server is wrapped for the server, under the network
/// key, also when it is sent on behalf of a peer.
#[test]
fn packets_to_a_relay_server_never_get_a_peers_keys() {
    let mut net = HubAndSpokes::new([NAT, NAT], Some([7; 32]));
    let server: SocketAddr = "192.0.2.1:7000".parse().unwrap();
    net.hub.rdv_server_addrs = vec![server];
    let plain = vec![0x42; 40];
    for owner in [None, Some(0), Some(1)] {
        let mut dgs = vec![EgressDatagram {
            fate: 0,
            dst: server,
            bytes: plain.clone(),
            df_clear: false,
        }];
        net.hub.obf_egress_by(&mut dgs, |_| owner);
        let key = net.hub.obf_key.unwrap();
        let (ptype, body) = yip_obf::deobfuscate(&key, &dgs[0].bytes).expect("network key");
        assert_eq!((ptype, body), (yip_obf::RDV_TYPE, plain.clone()));
        for i in 0..2 {
            assert_eq!(net.unmasked_by(i, &[dgs[0].bytes.clone()]), [false]);
        }
    }
}

/// A peer sends its own packets with another peer's address as the source.
/// That address is asked, under the sender's keys, and nothing else changes:
/// both peers keep their addresses, keys and traffic.
#[test]
fn a_peer_spoofing_another_ones_address_does_not_affect_it() {
    let nat: SocketAddr = NAT.parse().unwrap();
    let own: SocketAddr = "10.0.0.2:1000".parse().unwrap();
    for psk in [None, Some([7; 32])] {
        let mut net = HubAndSpokes::new([NAT, "10.0.0.2:1000"], psk);
        let spoofed = control_from(&mut net.spokes[1], 1);
        deliver(&mut net.hub, nat, &spoofed, 60);
        let asked = tick_to(&mut net.hub, nat, 70);
        assert!(!asked.is_empty(), "the address is asked");
        // The victim gets the question; nothing it says answers it.
        let hub_ep = "10.0.0.9:2000".parse().unwrap();
        let said = deliver(&mut net.spokes[0], hub_ep, &asked, 75);
        deliver(&mut net.hub, nat, &said, 77);
        for now in [80, 5_000] {
            let _ = net.hub.tick(now);
            assert_eq!(net.hub.peers[0].endpoint, Some(nat));
            assert_eq!(net.hub.peers[1].endpoint, Some(own));
            assert!(!net.hub.peers[0].has_roamed());
            net.hub.roam_keys_tried = 0;
            for (i, addr) in [(0, nat), (1, own)] {
                assert!(net.data_reaches(i, addr, now), "data to peer {i}");
                assert!(net.data_arrives(i, addr, now), "data from peer {i}");
            }
            assert_eq!(net.hub.roam_keys_tried, 0, "found by address");
        }
    }
}

/// However many peers roamed to one address, only a few are tried there
/// without a budget, and the one that answered from there last is first.
#[test]
fn peers_tried_at_one_address_are_bounded() {
    let mut net = HubAndSpokes::new(["10.0.0.1:1000", NAT], None);
    let nat: SocketAddr = NAT.parse().unwrap();
    let mut last = 0;
    for _ in 0..2 * MAX_PEERS_TRIED_AT_ADDR {
        let kp = generate_keypair();
        net.hub
            .add_peer(PeerConfig {
                public_key: kp.public,
                endpoint: Some("10.0.0.3:1000".parse().unwrap()),
                alias: None,
                kem: None,
                pq_public_key: None,
            })
            .unwrap();
        let idx = net.hub.index_of_pubkey(&kp.public).unwrap();
        net.hub.peers[idx].state = PeerSessionState::Established(Box::new(
            crate::epoch::EpochSet::new(Box::new(fake_established_dataplane(9, nat)), 0),
        ));
        net.hub.move_endpoint(idx, nat);
        last = idx;
    }
    let tried: Vec<usize> = net.hub.all_established_at(nat).collect();
    assert_eq!(tried.len(), MAX_PEERS_TRIED_AT_ADDR);
    assert_eq!(tried[0], last);
}

/// Where `pm` sends an untagged datagram from `src` by its address alone.
fn routed_by_address(pm: &PeerManager, src: SocketAddr) -> Option<usize> {
    pm.route_data(src, &[PacketType::Control as u8])
}

/// Once answered from, a new address tells the sender like any other.
#[test]
fn a_roamed_peer_is_matched_by_its_new_address() {
    let (_pm_i, mut pm, home) = established_pair_for_roaming();
    let away: SocketAddr = NAT.parse().unwrap();
    for (to, from) in [(away, home), (home, away)] {
        pm.move_endpoint(0, to);
        assert_eq!(routed_by_address(&pm, to), Some(0));
        assert_eq!(routed_by_address(&pm, from), None);
    }
}

/// A rekey after a roam leaves every shard sending to the new address.
#[test]
fn a_rekey_after_a_roam_leaves_every_shard_agreeing_on_the_address() {
    let mut pair = ShardedPair::new(4);
    let new = "198.51.100.7:40001".parse::<SocketAddr>().unwrap();
    pair.roam(new, 1, 1);

    let old = ShardedPair::tag(&pair.b[0]);
    let peer_hex = crate::config::hex_encode(&pair.a[0].peers[0].pubkey);
    pair.a[0].trigger_rekey(&peer_hex, 1_000).expect("rekey");
    let mut resp = Vec::new();
    for init in pair.a[0].drain_tick_egress() {
        resp.extend(resp_bytes(&pair.b[0].on_udp(new, &init.bytes, 1_001)));
    }
    pair.sync(1_001);
    let _ = pair.a[0].on_udp(pair.ep_b, &resp[0], 1_002);
    pair.sync(1_002);
    let data = pair.a[2].on_tun(&dummy_tun_pkt(), 1_003)[0].bytes.clone();
    assert!(delivers(&pair.b[2].on_udp(new, &data, 1_004)));
    pair.sync(1_004);

    for (shard, pm) in pair.b.iter().enumerate() {
        assert_ne!(ShardedPair::tag(pm), old, "shard {shard} rekeyed");
        assert_eq!(pm.peers[0].endpoint, Some(new));
        assert_eq!(routed_by_address(pm, new), Some(0), "shard {shard}");
        let PeerSessionState::Established(epochs) = &pm.peers[0].state else {
            panic!("established");
        };
        assert_eq!(epochs.current().peer_addr(), new, "shard {shard}");
    }
}

#[test]
fn name_table_precedence_and_rename_local_snapshot() {
    use yip_membership::{NameSource, Record, TAG_DEVICE_NAME};

    let ca = test_ca();
    let local = yip_crypto::generate_keypair();
    let peer_alias = yip_crypto::generate_keypair();
    let peer_ca = yip_crypto::generate_keypair();
    let peer_gossip = yip_crypto::generate_keypair();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let make_cert = |member_pub: [u8; 32], sign_pub: [u8; 32], pinned: Option<&str>| {
        use ed25519_dalek::Signer;
        let mut tags = Vec::new();
        if let Some(name) = pinned {
            tags.push((TAG_DEVICE_NAME, name.as_bytes().to_vec()));
        }
        let mut cert = yip_membership::Cert {
            version: 1,
            network_id: TEST_NET,
            member_pubkey: member_pub,
            member_sign_pubkey: sign_pub,
            not_before: now - 60,
            not_after: now + 3600,
            tags,
            ca_sig: [0u8; 64],
        };
        let body = yip_membership::cert::cert_signing_body(&cert);
        cert.ca_sig = ca.sign(&body).to_bytes();
        cert
    };

    let make_record = |kp: &yip_crypto::Keypair, pinned: Option<&str>, hint: Option<&str>| {
        let sign_sk = SigningKey::from_bytes(&kp.private);
        let cert = make_cert(kp.public, sign_sk.verifying_key().to_bytes(), pinned);
        let nid = node_id(&kp.public);
        let mut rec = Record {
            node_id: nid,
            cert,
            endpoints: vec!["198.51.100.10:51820".parse().unwrap()],
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        if let Some(h) = hint {
            rec.set_device_name(h).unwrap();
        }
        let body = yip_membership::record::record_signing_body(&rec);
        rec.sig = yip_membership::record::sign(&body, &kp.private);
        rec
    };

    let mut membership = membership_for(&ca, local.public);
    // Ingest records for:
    // - peer_alias: CA-pinned to "db" (but locally overridden by PeerConfig.alias = "local-db")
    // - peer_ca: CA-pinned to "gateway"
    // - peer_gossip: uncertified gossip hint "gateway" (collides with peer_ca)
    let rec_alias = make_record(&peer_alias, Some("db"), None);
    let rec_ca = make_record(&peer_ca, Some("gateway"), None);
    let rec_gossip = make_record(&peer_gossip, None, Some("gateway"));
    let _ = membership.on_gossip(GossipMsg::Records(vec![rec_alias, rec_ca, rec_gossip]), now);

    let cfg_alias = PeerConfig {
        public_key: peer_alias.public,
        endpoint: Some("198.51.100.1:51820".parse().unwrap()),
        alias: Some("local-db".to_string()),
        kem: None,
        pq_public_key: None,
    };
    let cfg_ca = PeerConfig {
        public_key: peer_ca.public,
        endpoint: Some("198.51.100.2:51820".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let cfg_gossip = PeerConfig {
        public_key: peer_gossip.public,
        endpoint: Some("198.51.100.3:51820".parse().unwrap()),
        alias: None,
        kem: None,
        pq_public_key: None,
    };

    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[cfg_alias, cfg_ca, cfg_gossip],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );

    let snap_before = pm.name_table();

    // 1. LocalAlias beats CA-pinned gossip locally.
    let e_alias = snap_before.by_node(&node_id(&peer_alias.public)).unwrap();
    assert_eq!(e_alias.name, "local-db");
    assert_eq!(e_alias.source, NameSource::LocalAlias);
    assert!(!e_alias.name_collision);

    // 2. CA-pinned gossip beats uncertified gossip hint on collision.
    let e_ca = snap_before.by_node(&node_id(&peer_ca.public)).unwrap();
    assert_eq!(e_ca.name, "gateway");
    assert_eq!(e_ca.source, NameSource::CaPinned);
    assert!(e_ca.name_collision);

    let e_gossip = snap_before.by_node(&node_id(&peer_gossip.public)).unwrap();
    assert_eq!(e_gossip.name, "gateway-2");
    assert_eq!(e_gossip.source, NameSource::GossipHint);
    assert!(e_gossip.name_collision);
    assert_eq!(pm.metrics().naming_collisions(), 2);

    // PeerStats reflects resolved names, provenance, and collision flag.
    let stats = pm.peer_stats();
    let s_alias = stats
        .iter()
        .find(|p| p.public_key == peer_alias.public)
        .unwrap();
    assert_eq!(s_alias.name.as_deref(), Some("local-db"));
    assert_eq!(s_alias.name_source.as_deref(), Some("local_alias"));
    assert!(!s_alias.name_collision);

    let s_gossip = stats
        .iter()
        .find(|p| p.public_key == peer_gossip.public)
        .unwrap();
    assert_eq!(s_gossip.name.as_deref(), Some("gateway-2"));
    assert_eq!(s_gossip.name_source.as_deref(), Some("gossip_hint"));
    assert!(s_gossip.name_collision);

    // 3. rename_local swaps Arc<NameTable> snapshot without mutating snap_before.
    assert_eq!(pm.rename_count(), 0);
    let _ = pm.tick_dispatch(12_345);
    assert_eq!(pm.last_tick_ms(), 12_345);

    let local_nid = node_id(&local.public);
    let old_local_name = snap_before.by_node(&local_nid).unwrap().name.clone();
    assert!(old_local_name.starts_with("node-"));

    let (renamed, _dgs) = pm.rename_local("Workstation", 1_000).unwrap();
    assert_eq!(renamed, "workstation");
    assert_eq!(pm.rename_count(), 1);
    assert_eq!(pm.metrics().name_renames(), 1);

    let snap_after = pm.name_table();
    assert_eq!(snap_after.by_node(&local_nid).unwrap().name, "workstation");
    assert_eq!(
        snap_before.by_node(&local_nid).unwrap().name,
        old_local_name,
        "previous Arc<NameTable> snapshot must remain immutable"
    );

    // A worker shard applies the same reload's rename; the counter, which
    // the shards share, counts it on shard 0 only.
    pm.set_shard_id(1);
    let later = 1_000 + crate::membership::RENAME_COOLDOWN_MS;
    pm.rename_local("laptop", later).unwrap();
    assert_eq!(pm.rename_count(), 2);
    assert_eq!(pm.metrics().name_renames(), 1);
}

#[test]
fn name_table_netmap_delta_ignores_unverified_cert_hex_without_membership() {
    use yip_membership::{NameSource, TAG_DEVICE_NAME};
    use yip_proto::ctrl::{CtrlPeer, NetmapDelta};

    let local = yip_crypto::generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None, // membership.is_none()
        false,
    );

    let peer = yip_crypto::generate_keypair();
    let sign_sk = SigningKey::from_bytes(&peer.private);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let forged_cert = yip_membership::Cert {
        version: 1,
        network_id: TEST_NET,
        member_pubkey: peer.public,
        member_sign_pubkey: sign_sk.verifying_key().to_bytes(),
        not_before: now - 60,
        not_after: now + 3600,
        tags: vec![(TAG_DEVICE_NAME, b"forged-pinned".to_vec())],
        ca_sig: [0xAB; 64], // invalid/unverified signature
    };
    let mut cert_bytes = Vec::new();
    forged_cert.encode(&mut cert_bytes);

    let delta = NetmapDelta {
        rev: 1,
        full_snapshot: true,
        self_ipv4: None,
        self_ipv6: None,
        upsert_peers: vec![CtrlPeer {
            node_id: crate::config::hex_encode(&peer.public[..8]),
            name: Some("ctrl-name".to_string()),
            public_key: crate::config::hex_encode(&peer.public),
            sign_pubkey: crate::config::hex_encode(&sign_sk.verifying_key().to_bytes()),
            pq_public_key: None,
            cert_hex: Some(crate::config::hex_encode(&cert_bytes)),
            endpoint: Some("192.0.2.10:443".into()),
            ipv4: None,
            ipv6: format!("{}/128", node_addr(&peer.public)),
            routes_v4: Vec::new(),
            routes_v6: Vec::new(),
            online: true,
        }],
        remove_peers: Vec::new(),
        keepalive: false,
        relays: None,
        dns: None,
    };

    pm.apply_vetted_netmap_delta(&delta);

    assert!(
        !pm.ctrl_cert_names.contains_key(&peer.public),
        "unverified cert_hex must not populate ctrl_cert_names when membership is None"
    );
    let table = pm.name_table();
    let entry = table
        .by_node(&node_id(&peer.public))
        .expect("peer must appear in NameTable");
    assert_eq!(entry.name, "ctrl-name");
    assert_eq!(entry.source, NameSource::ControllerName);
    assert_ne!(entry.source, NameSource::ControllerCert);
}

#[test]
fn name_table_on_gossip_updates_snapshot_immediately() {
    use ed25519_dalek::Signer;
    use yip_membership::{NameSource, Record};

    let ca = test_ca();
    let local = yip_crypto::generate_keypair();
    let peer = yip_crypto::generate_keypair();
    let peer_ep: SocketAddr = "198.51.100.42:51820".parse().unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let sign_sk = SigningKey::from_bytes(&peer.private);
    let mut cert = yip_membership::Cert {
        version: 1,
        network_id: TEST_NET,
        member_pubkey: peer.public,
        member_sign_pubkey: sign_sk.verifying_key().to_bytes(),
        not_before: now - 60,
        not_after: now + 3600,
        tags: Vec::new(),
        ca_sig: [0u8; 64],
    };
    let cert_body = yip_membership::cert::cert_signing_body(&cert);
    cert.ca_sig = ca.sign(&cert_body).to_bytes();

    let make_signed_rec = |seq: u64, name: &str| {
        let mut rec = Record {
            node_id: node_id(&peer.public),
            cert: cert.clone(),
            endpoints: vec![peer_ep],
            seq,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        rec.set_device_name(name).unwrap();
        let body = yip_membership::record::record_signing_body(&rec);
        rec.sig = yip_membership::record::sign(&body, &peer.private);
        rec
    };

    let mut membership = membership_for(&ca, local.public);
    let _ = membership.on_gossip(GossipMsg::Records(vec![make_signed_rec(1, "old-box")]), now);

    let cfg = PeerConfig {
        public_key: peer.public,
        endpoint: Some(peer_ep),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[cfg],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    // Mark peer as Established so on_gossip accepts datagrams from peer_ep.
    let mut ini = yip_crypto::Handshake::initiator(&local.private, &peer.public).unwrap();
    let mut res = yip_crypto::Handshake::responder(&peer.private).unwrap();
    let init_msg = ini.write_message(&[]).unwrap();
    res.read_message(&init_msg).unwrap();
    let resp_msg = res.write_message(&[]).unwrap();
    ini.read_message(&resp_msg).unwrap();
    let cb = ini.channel_binding();
    let (auth_key, hp_key) = crate::wire_glue::derive_wire_keys(&cb);
    let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);

    let est = Established {
        session: ini.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: ini_send_k,
        raw_recv_key: ini_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };
    let dp = crate::dataplane::DataPlane::new(
        est,
        0x5555_6666_7777_8888,
        TunnelMode::L3Tun,
        peer_ep,
        false,
        1200,
    );
    pm.peers[0].state =
        PeerSessionState::Established(Box::new(crate::epoch::EpochSet::new(Box::new(dp), 0)));
    pm.by_tag.insert(0x5555_6666_7777_8888, 0);

    let peer_nid = node_id(&peer.public);
    assert_eq!(pm.name_table().by_node(&peer_nid).unwrap().name, "old-box");

    // Deliver a newer gossip record renaming the peer to "new-box".
    let renamed_msg = GossipMsg::Records(vec![make_signed_rec(2, "new-box")]);
    let mut dg = vec![PacketType::Gossip as u8];
    renamed_msg.encode(&mut dg);
    let _ = pm.on_gossip(peer_ep, &dg, 1_000);

    let updated = pm.name_table().by_node(&peer_nid).unwrap().clone();
    assert_eq!(updated.name, "new-box");
    assert_eq!(updated.source, NameSource::GossipHint);
}

#[test]
fn name_table_static_rename_enforces_cooldown_and_control_egress_survives_tick() {
    use crate::membership::RENAME_COOLDOWN_MS;

    let local = yip_crypto::generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None, // membership.is_none()
        false,
    );

    let (first, _) = pm.rename_local("alpha", 1_000).unwrap();
    assert_eq!(first, "alpha");

    // Second rename within RENAME_COOLDOWN_MS must fail with exact remaining ms (8000ms).
    let err = pm.rename_local("beta", 1_000 + 2_000).unwrap_err();
    assert!(
        err.contains("rate-limited") && err.contains("8000"),
        "expected rate-limit error with 8000ms remaining, got: {err}"
    );
    assert_eq!(pm.resolved_local_device_name().as_deref(), Some("alpha"));

    // Once cooldown elapses, rename succeeds.
    let (second, _) = pm.rename_local("beta", 1_000 + RENAME_COOLDOWN_MS).unwrap();
    assert_eq!(second, "beta");
    assert_eq!(pm.resolved_local_device_name().as_deref(), Some("beta"));

    // Control egress enqueued before tick() must NOT be wiped by tick_egress.clear().
    let dst: SocketAddr = "198.51.100.99:51820".parse().unwrap();
    let queued = EgressDatagram {
        fate: 0,
        dst,
        bytes: vec![0xAA, 0xBB, 0xCC],
        df_clear: false,
    };
    pm.enqueue_tick_egress(vec![([1; 16], queued)]);
    let emitted = pm
        .tick(2_000 + RENAME_COOLDOWN_MS)
        .expect("tick must emit queued control egress");
    assert!(
        emitted
            .iter()
            .any(|d| d.dst == dst && d.bytes == [0xAA, 0xBB, 0xCC]),
        "queued control egress must survive tick_dispatch clear"
    );
}

#[test]
fn name_table_set_metrics_syncs_collisions_and_reload_updates_naming() {
    let local = yip_crypto::generate_keypair();
    let peer1 = yip_crypto::generate_keypair();
    let peer2 = yip_crypto::generate_keypair();
    let cfg1 = PeerConfig {
        public_key: peer1.public,
        endpoint: Some("198.51.100.1:51820".parse().unwrap()),
        alias: Some("dup".to_string()),
        kem: None,
        pq_public_key: None,
    };
    let cfg2 = PeerConfig {
        public_key: peer2.public,
        endpoint: Some("198.51.100.2:51820".parse().unwrap()),
        alias: Some("dup".to_string()),
        kem: None,
        pq_public_key: None,
    };
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[cfg1, cfg2],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    assert_eq!(pm.name_table().collision_count(), 2);

    let m1 = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    pm.set_metrics(std::sync::Arc::clone(&m1));
    assert_eq!(m1.naming_collisions(), 2);

    let m2 = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
    let mut pm = pm.with_metrics(std::sync::Arc::clone(&m2));
    assert_eq!(m2.naming_collisions(), 2);

    // Reload config updates network_name, dns_suffix, and device_name.
    let tmp_path = std::env::temp_dir().join(format!(
        "yip-reload-naming-{}-{}.conf",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg_text = format!(
        "local_private={}\nlocal_public={}\ndevice=yip0\nlisten=127.0.0.1:443\ndevice_name=reloaded-box\nnetwork_name=corp\ndns_suffix=corpnet\n[peer]\npublic_key={}\nendpoint=198.51.100.1:51820\nalias=dup\n",
        crate::config::hex_encode(&local.private),
        crate::config::hex_encode(&local.public),
        crate::config::hex_encode(&peer1.public),
    );
    std::fs::write(&tmp_path, cfg_text).unwrap();
    let res = pm.reload_config(Some(tmp_path.to_str().unwrap()));
    let _ = std::fs::remove_file(&tmp_path);
    res.expect("reload_config should succeed");

    assert_eq!(pm.network_name(), "corp");
    assert_eq!(pm.dns_suffix(), "corpnet");
    assert_eq!(
        pm.resolved_local_device_name().as_deref(),
        Some("reloaded-box")
    );
}

#[test]
fn name_table_ipv4_and_local_fallback_boundaries() {
    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::{node_id, Cert, Record, RootSet};

    let ca = SigningKey::from_bytes(&[71u8; 32]);
    let ca_pub = ca.verifying_key().to_bytes();
    let net = [0x55u8; 16];

    let local = yip_crypto::generate_keypair();
    let local_sk = SigningKey::from_bytes(&[72u8; 32]);
    let mut local_cert = Cert {
        version: 1,
        member_pubkey: local.public,
        member_sign_pubkey: local_sk.verifying_key().to_bytes(),
        network_id: net,
        not_before: 0,
        not_after: u64::MAX / 2,
        ca_sig: [0u8; 64],
        tags: Vec::new(),
    };
    let local_body = yip_membership::cert::cert_signing_body(&local_cert);
    local_cert.ca_sig = ca.sign(&local_body).to_bytes();

    let remote = yip_crypto::generate_keypair();
    let remote_sk = SigningKey::from_bytes(&[73u8; 32]);
    let mut remote_cert = Cert {
        version: 1,
        member_pubkey: remote.public,
        member_sign_pubkey: remote_sk.verifying_key().to_bytes(),
        network_id: net,
        not_before: 0,
        not_after: u64::MAX / 2,
        ca_sig: [0u8; 64],
        tags: Vec::new(),
    };
    let remote_body = yip_membership::cert::cert_signing_body(&remote_cert);
    remote_cert.ca_sig = ca.sign(&remote_body).to_bytes();
    let mut remote_rec = Record {
        node_id: node_id(&remote.public),
        cert: remote_cert,
        endpoints: vec![],
        seq: 1,
        sig: [0u8; 64],
        tags: Vec::new(),
    };
    remote_rec.set_device_name("remote-box").unwrap();
    let rec_body = yip_membership::record::record_signing_body(&remote_rec);
    remote_rec.sig = remote_sk.sign(&rec_body).to_bytes();

    let mut roots = RootSet {
        version: 1,
        roots: vec![],
        pq_keys: Default::default(),
        ca_sig: [0u8; 64],
    };
    let roots_body = yip_membership::cert::rootset_signing_body(&roots);
    roots.ca_sig = ca.sign(&roots_body).to_bytes();

    let mut membership = crate::membership::Membership::new(
        vec![ca_pub],
        net,
        local_cert,
        local_sk.to_bytes(),
        roots,
        vec![],
    );
    assert!(membership.ingest_record(remote_rec, 100));

    let static_peer = yip_crypto::generate_keypair();
    let peer_cfg = PeerConfig::new(remote.public, None);
    let static_peer_cfg = PeerConfig::new(static_peer.public, None);
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[peer_cfg, static_peer_cfg],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    // Non-/32 route must NOT become peer's host IPv4 (kills prefix == 32 -> != 32).
    let mut allowed = HashMap::new();
    allowed.insert(
        static_peer.public,
        vec![(std::net::Ipv4Addr::new(10, 88, 0, 0), 24)],
    );
    pm.set_peer_allowed_ips(allowed);
    // Local IPv4 must apply ONLY to local_node_id, never to remote peers (kills 2246 ==/&&).
    pm.set_local_ipv4(Some((std::net::Ipv4Addr::new(10, 77, 0, 1), 24)));
    // Unpinned cert with no gossip own_device_name uses local_device_name fallback (kills 2251 &&).
    pm.set_naming_config(
        Some("local-box".into()),
        Some("yip".into()),
        "internal".into(),
    );

    let nt = pm.name_table();
    let local_entry = nt.by_node(&node_id(&local.public)).unwrap();
    assert_eq!(local_entry.name, "local-box");
    assert_eq!(
        local_entry.ipv4,
        Some(std::net::Ipv4Addr::new(10, 77, 0, 1))
    );

    let remote_entry = nt.by_node(&node_id(&remote.public)).unwrap();
    assert_eq!(remote_entry.name, "remote-box");
    assert_eq!(remote_entry.ipv4, None);

    let static_entry = nt.by_node(&node_id(&static_peer.public)).unwrap();
    assert_eq!(static_entry.ipv4, None);

    // Adding a /32 alongside the /24 selects ONLY the /32 as peer's host IPv4
    // (kills `prefix == 32` -> `!= 32`).
    let mut allowed_with_host = HashMap::new();
    allowed_with_host.insert(
        static_peer.public,
        vec![
            (std::net::Ipv4Addr::new(10, 88, 0, 0), 24),
            (std::net::Ipv4Addr::new(10, 88, 0, 42), 32),
        ],
    );
    pm.set_peer_allowed_ips(allowed_with_host);
    pm.rebuild_name_table();
    let static_entry = pm
        .name_table()
        .by_node(&node_id(&static_peer.public))
        .unwrap()
        .clone();
    assert_eq!(
        static_entry.ipv4,
        Some(std::net::Ipv4Addr::new(10, 88, 0, 42))
    );

    // CA-pinned local cert must NOT be overridden by local_device_name fallback.
    let mut pinned_cert = Cert {
        version: 1,
        member_pubkey: local.public,
        member_sign_pubkey: local_sk.verifying_key().to_bytes(),
        network_id: net,
        not_before: 0,
        not_after: u64::MAX / 2,
        ca_sig: [0u8; 64],
        tags: vec![(yip_membership::TAG_DEVICE_NAME, b"pinned".to_vec())],
    };
    let pinned_body = yip_membership::cert::cert_signing_body(&pinned_cert);
    pinned_cert.ca_sig = ca.sign(&pinned_body).to_bytes();
    let mut pinned_roots = RootSet {
        version: 1,
        roots: vec![],
        pq_keys: Default::default(),
        ca_sig: [0u8; 64],
    };
    let pinned_roots_body = yip_membership::cert::rootset_signing_body(&pinned_roots);
    pinned_roots.ca_sig = ca.sign(&pinned_roots_body).to_bytes();
    let pinned_membership = crate::membership::Membership::new(
        vec![ca_pub],
        net,
        pinned_cert,
        local_sk.to_bytes(),
        pinned_roots,
        vec![],
    );
    let mut pm_pinned = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(pinned_membership),
        false,
    );
    pm_pinned.set_naming_config(Some("other".into()), Some("yip".into()), "internal".into());
    let pinned_entry = pm_pinned
        .name_table()
        .by_node(&node_id(&local.public))
        .unwrap()
        .clone();
    assert_eq!(pinned_entry.name, "pinned");
}

/// `--accept-dns` and the other daemon flags both outlive a reload of a
/// file that names neither (docs/02).
#[test]
fn a_reload_keeps_accept_dns_and_the_command_line_overrides() {
    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let tmp_path = std::env::temp_dir().join(format!(
        "yip-reload-flags-{}-{}.conf",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let peer = generate_keypair();
    let base = format!(
        "local_private={}\nlocal_public={}\ndevice=yip0\nlisten=127.0.0.1:{}\n\
         [peer]\npublic_key={}\nendpoint=198.51.100.1:51820\n",
        crate::config::hex_encode(&local.private),
        crate::config::hex_encode(&local.public),
        pm.listen_port,
        crate::config::hex_encode(&peer.public),
    );
    std::fs::write(&tmp_path, &base).unwrap();
    let mut running = crate::config::Config::parse(&base).unwrap();
    crate::config::CliOverrides {
        mtu: Some(1300),
        ..Default::default()
    }
    .apply_to(&mut running);
    running.set_accept_dns().unwrap();
    pm.set_running_config(&running);
    pm.set_accept_dns(true);

    let r = pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(pm.dns_mode, crate::config::DnsMode::Auto);
    assert!(!r.restart_required.contains(&"mtu"), "{r:?}");
}

#[test]
fn reload_flags_dns_enabled_changes_as_restart_required() {
    let local = generate_keypair();
    let peer1 = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    let tmp_path = std::env::temp_dir().join(format!(
        "yip-reload-dns-restart-{}-{}.conf",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let base = format!(
        "local_private={}\nlocal_public={}\ndevice=yip0\nlisten=127.0.0.1:{}\n\
         [peer]\npublic_key={}\nendpoint=198.51.100.1:51820\n",
        crate::config::hex_encode(&local.private),
        crate::config::hex_encode(&local.public),
        pm.listen_port,
        crate::config::hex_encode(&peer1.public),
    );

    // Baseline reload: dns=off (default for static peer), dns_listen=None -> no restart flags.
    std::fs::write(&tmp_path, &base).unwrap();
    let r0 = pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    assert!(!r0.restart_required.contains(&"dns"));
    assert!(!r0.restart_required.contains(&"dns_listen"));

    // A reload refuses what a start does.
    #[cfg(not(feature = "unstable-mdns"))]
    {
        std::fs::write(&tmp_path, format!("{base}mdns=on\n")).unwrap();
        let err = pm
            .reload_config(Some(tmp_path.to_str().unwrap()))
            .unwrap_err();
        assert!(err.contains(crate::config::MDNS_NOT_READY), "{err}");
        assert!(!pm.mdns_enabled());
    }

    // So is a dns_mode that starts the stub, and --accept-dns stays in force
    // for a config that doesn't mention DNS.
    std::fs::write(&tmp_path, format!("{base}dns_mode=auto\n")).unwrap();
    let r = pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    assert!(r.restart_required.contains(&"dns"));
    std::fs::write(&tmp_path, &base).unwrap();
    pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    assert_eq!(pm.dns_mode, crate::config::DnsMode::None);
    pm.set_accept_dns(true);
    pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    assert_eq!(pm.dns_mode, crate::config::DnsMode::Auto);
    std::fs::write(&tmp_path, format!("{base}dns=off\n")).unwrap();
    let err = pm
        .reload_config(Some(tmp_path.to_str().unwrap()))
        .unwrap_err();
    assert!(err.contains("--accept-dns"), "{err}");
    pm.set_accept_dns(false);

    // With the stub off, a dns_listen is not a restart of its own, on
    // every reload; turning the stub on is.
    std::fs::write(
        &tmp_path,
        format!("{base}dns=off\ndns_listen=127.0.0.1:5353\n"),
    )
    .unwrap();
    for _ in 0..2 {
        let r = pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
        assert!(!r.restart_required.contains(&"dns"), "{r:?}");
        assert!(!r.restart_required.contains(&"dns_listen"), "{r:?}");
    }
    std::fs::write(
        &tmp_path,
        format!("{base}dns=on\ndns_listen=127.0.0.1:5353\n"),
    )
    .unwrap();
    let r1 = pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    let _ = std::fs::remove_file(&tmp_path);
    assert!(r1.restart_required.contains(&"dns"), "{r1:?}");
}

/// #510's exit-node DNS warning: a default route counts only on shard 0, which
/// installs routes; a worker with `dns_mode=none` never warns.
#[test]
fn only_an_installed_default_route_draws_the_exit_dns_warning() {
    use crate::config::DnsMode;
    use crate::ctrl_routes::Route;

    let peer = generate_keypair();
    for shard in [0usize, 1] {
        let local = generate_keypair();
        let mut pm = PeerManager::new(
            local.private,
            local.public,
            &[],
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_shard_id(shard);
        pm.dns_mode = DnsMode::None;
        pm.static_allowed_v4
            .insert(peer.public, vec![(std::net::Ipv4Addr::UNSPECIFIED, 0)]);
        pm.sync_kernel_routes();
        pm.sync_dns_snapshot();
        if shard == 0 {
            assert!(
                pm.ctrl_desired_routes()
                    .contains(&Route::v4(std::net::Ipv4Addr::UNSPECIFIED, 0)),
                "shard 0 should want the default route"
            );
            assert!(pm.exit_dns_warned, "shard 0 should warn on exit route");
        } else {
            assert!(!pm.exit_dns_warned, "worker shard {shard} should not warn");
            assert!(pm.ctrl_desired_routes().is_empty(), "shard {shard}");
        }
    }
}

#[test]
fn peer_manager_dns_handle_exit_routes_sync_and_reload_mode() {
    use crate::config::{DnsMode, IpCidr};
    use crate::dns::{DnsHandle, DnsSnapshot};
    use yip_dns::split::{RuleOrigin, SplitDnsRule, SplitDnsTable};

    let local = generate_keypair();
    let peer1 = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    assert!(pm.dns_handle().is_none());
    assert!(!pm.has_active_exit_route());
    assert!(!pm.exit_dns_warned);

    // Syncing without an exit route must NOT set `exit_dns_warned`.
    pm.sync_dns_snapshot();
    assert!(!pm.exit_dns_warned);

    // Non-default routes (prefix != 0) must NOT count as exit routes.
    pm.static_allowed_v4.insert(
        peer1.public,
        vec![(std::net::Ipv4Addr::new(10, 0, 0, 0), 8)],
    );
    pm.static_allowed_v6.insert(
        peer1.public,
        vec![("fd00:1::".parse::<Ipv6Addr>().unwrap(), 64)],
    );
    pm.sync_kernel_routes();
    assert!(!pm.has_active_exit_route());

    // A default route yipd installs counts: IPv4 (`0.0.0.0/0`) alone ...
    pm.static_allowed_v4
        .insert(peer1.public, vec![(std::net::Ipv4Addr::UNSPECIFIED, 0)]);
    pm.static_allowed_v6.clear();
    pm.sync_kernel_routes();
    assert!(pm.has_active_exit_route());

    // ... or as two halves ...
    let halves = [0u8, 128].map(|a| (std::net::Ipv4Addr::new(a, 0, 0, 0), 1));
    pm.static_allowed_v4.insert(peer1.public, halves.to_vec());
    pm.sync_kernel_routes();
    assert!(pm.has_active_exit_route());

    // ... and IPv6 (`::/0`) alone.
    pm.static_allowed_v4.clear();
    pm.static_allowed_v6
        .insert(peer1.public, vec![(Ipv6Addr::UNSPECIFIED, 0)]);
    pm.sync_kernel_routes();
    assert!(pm.has_active_exit_route());

    // With exit route active and `dns_mode != None`, `sync_dns_snapshot` must NOT warn.
    pm.dns_mode = DnsMode::ResolvConf;
    pm.sync_dns_snapshot();
    assert!(!pm.exit_dns_warned);

    // With exit route active and `dns_mode == None`, `sync_dns_snapshot` sets `exit_dns_warned`.
    pm.dns_mode = DnsMode::None;
    pm.sync_dns_snapshot();
    assert!(pm.exit_dns_warned);

    // `set_dns` attaches the handle and pushes local split-DNS rules into the live snapshot.
    let initial = DnsSnapshot {
        names: pm.name_table(),
        mesh_domain: "yip.internal".to_owned(),
        mesh_ipv4_cidr: None,
        split: SplitDnsTable::default(),
        fallback_upstreams: Vec::new(),
        own_overlay_ipv6: pm.local_addr(),
        allow_cidrs: Vec::new(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
    };
    // A host in memory: the test must not touch the real one, also as root.
    let host = crate::dns::os::fake::FakeHost::new(|_| ());
    struct RemoveOnDrop(std::path::PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let handle = std::sync::Arc::new(DnsHandle::start_with_ops(
        initial,
        DnsMode::None,
        "yip0",
        crate::dns::forward::DnsForwarder::new(),
        host,
    ));
    let local_rules = vec![SplitDnsRule {
        domain: "corp.example".to_owned(),
        upstreams: vec!["1.1.1.1:53".parse().unwrap()],
        origin: RuleOrigin::Local,
    }];
    pm.set_dns(
        std::sync::Arc::clone(&handle),
        local_rules,
        DnsMode::None,
        vec![IpCidr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0), 8)],
        Some("127.0.0.1:0".parse().unwrap()),
    );
    assert!(pm.dns_handle().is_some());
    assert_eq!(handle.snapshot().split.rules().len(), 1);
    assert_eq!(handle.snapshot().split.rules()[0].domain, "corp.example");

    // `reload_config`: changing `dns_mode` from None -> ResolvConf updates `pm.dns_mode`
    // and clears `exit_dns_warned`; changing ResolvConf -> None updates `pm.dns_mode`
    // while keeping `exit_dns_warned` set if already warned.
    let tmp_path = std::env::temp_dir().join(format!(
        "yip-reload-dns-mode-{}-{}.conf",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _tmp_guard = RemoveOnDrop(tmp_path.clone());
    let base = format!(
        "local_private={}\nlocal_public={}\ndevice=yip0\nlisten=127.0.0.1:{}\n\
         [peer]\npublic_key={}\nendpoint=198.51.100.1:51820\n",
        crate::config::hex_encode(&local.private),
        crate::config::hex_encode(&local.public),
        pm.listen_port,
        crate::config::hex_encode(&peer1.public),
    );

    pm.exit_dns_warned = true;
    std::fs::write(&tmp_path, format!("{base}dns_mode=resolv-conf\n")).unwrap();
    pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    assert_eq!(pm.dns_mode, DnsMode::ResolvConf);
    assert!(!pm.exit_dns_warned);

    pm.exit_dns_warned = true;
    std::fs::write(&tmp_path, format!("{base}dns_mode=none\n")).unwrap();
    pm.reload_config(Some(tmp_path.to_str().unwrap())).unwrap();
    assert_eq!(pm.dns_mode, DnsMode::None);
    assert!(pm.exit_dns_warned);
    handle.shutdown();
}

/// A reload with the same `dns_mode` tries again at once what failed, and
/// does nothing to a host that has the settings.
#[test]
fn a_reload_retries_the_hosts_dns_settings_and_repeats_nothing() {
    use crate::config::DnsMode;

    let local = generate_keypair();
    let peer = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let host = crate::dns::os::fake::FakeHost::new(|h| {
        h.programs.insert("resolvectl");
        h.failing.insert("resolvectl dnssec");
    });
    let handle = std::sync::Arc::new(crate::dns::DnsHandle::start_with_ops(
        crate::dns::DnsSnapshot {
            names: pm.name_table(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: yip_dns::split::SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: pm.local_addr(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        },
        DnsMode::SystemdResolved,
        "yip0",
        crate::dns::forward::DnsForwarder::new(),
        std::sync::Arc::clone(&host) as std::sync::Arc<dyn crate::dns::os::OsDnsOps>,
    ));
    pm.set_dns(
        std::sync::Arc::clone(&handle),
        Vec::new(),
        DnsMode::SystemdResolved,
        Vec::new(),
        None,
    );
    handle.flush_os_reconcile();
    assert_eq!(handle.os_backend(), "none");

    let dir = std::env::temp_dir().join(format!("yip-reload-dns-retry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("yipd.conf");
    std::fs::write(
        &conf,
        format!(
            "local_private={}\nlocal_public={}\ndevice=yip0\nlisten=127.0.0.1:{}\n\
             dns_mode=systemd-resolved\n[peer]\npublic_key={}\nendpoint=198.51.100.1:51820\n",
            crate::config::hex_encode(&local.private),
            crate::config::hex_encode(&local.public),
            pm.listen_port,
            crate::config::hex_encode(&peer.public),
        ),
    )
    .unwrap();

    // Adds the peer, so that the next reload finds an unchanged file.
    pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    handle.flush_os_reconcile();
    assert_eq!(handle.os_backend(), "none");

    host.with(|h| h.failing.clear());
    pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    handle.flush_os_reconcile();
    assert_eq!(handle.os_backend(), "systemd-resolved");

    host.with(|h| h.commands.clear());
    pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    handle.flush_os_reconcile();
    assert_eq!(handle.os_backend(), "systemd-resolved");
    host.with(|h| assert!(h.commands.is_empty(), "{:?}", h.commands));
    handle.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mdns_peer_manager_config_eviction_handle_and_pump() {
    use yip_dns::mdns::{encode_mdns_packet, MdnsPacket, MdnsRData, MdnsRecord};
    use yip_dns::wire::QType;

    let local = generate_keypair();
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );

    // 1. set_mdns_config(true, ...) preserves existing inbox/evicted; set_mdns_config(false, ...) clears them.
    pm.set_mdns_config(true, 1_000);
    let peer_a: NodeId = [0xAA; 16];
    pm.record_mdns_evicted_peer(peer_a);
    pm.set_mdns_config(true, 1_000);
    assert_eq!(pm.mdns_evicted_peers.len(), 1);
    pm.set_mdns_config(false, 1_000);
    assert!(pm.mdns_evicted_peers.is_empty());
    assert!(pm.mdns_inbox.is_empty());

    // 2. record_mdns_evicted_peer respects mdns_enabled, dedups, and caps at MAX_MDNS_EVICTED_PEERS.
    pm.record_mdns_evicted_peer(peer_a);
    assert!(pm.take_mdns_evicted_peers().is_empty());
    pm.set_mdns_config(true, 1_000);
    pm.record_mdns_evicted_peer(peer_a);
    pm.record_mdns_evicted_peer(peer_a);
    assert_eq!(pm.take_mdns_evicted_peers().len(), 1);
    for i in 0..(MAX_MDNS_EVICTED_PEERS + 2) {
        let mut id = [0u8; 16];
        id[0..2].copy_from_slice(&(i as u16).to_be_bytes());
        pm.record_mdns_evicted_peer(id);
    }
    assert_eq!(pm.take_mdns_evicted_peers().len(), MAX_MDNS_EVICTED_PEERS);

    // 3. set_mdns_handle, mdns_handle, and pump_mdns.
    let handle = std::sync::Arc::new(crate::mdns::MdnsHandle::start(
        crate::mdns::MdnsReflectorConfig {
            services: vec!["_ssh._tcp".to_owned()],
            bound_interfaces: Vec::new(),
            local_host_ips: Vec::new(),
            own_overlay_ipv6: pm.local_addr(),
            own_overlay_ipv4: None,
            resolved_node_name: "local".to_owned(),
        },
        pm.name_table(),
    ));
    pm.set_mdns_handle(std::sync::Arc::clone(&handle));
    assert!(pm.mdns_handle().is_some());

    let peer_resp = encode_mdns_packet(
        &MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 60,
                rdata: MdnsRData::Ptr("p._ssh._tcp.local".to_owned()),
            }],
            additionals: Vec::new(),
        },
        false,
    );
    pm.mdns_inbox
        .push_back((peer_a, crate::mdns::MdnsCtrlKind::Response, peer_resp));
    pm.pump_mdns();
    for _ in 0..200 {
        if !handle.catalog().read().unwrap().list_services().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(handle.catalog().read().unwrap().list_services().len(), 1);
    pm.record_mdns_evicted_peer(peer_a);
    pm.pump_mdns();
    for _ in 0..200 {
        if handle.catalog().read().unwrap().list_services().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(handle.catalog().read().unwrap().list_services().is_empty());
    handle.shutdown();
}

/// A reload that adds a peer does not report `shards` and `crypto_workers`;
/// one that sets them does, `shards` even to what auto means (#567).
#[test]
fn reload_compares_shards_as_set_not_as_auto_resolves() {
    let base = "device=yip0\nlisten=0.0.0.0:443\n\
                local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                crypto_workers=2\n";
    let peer1 =
        "[peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n";
    let peer2 =
        "[peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000cc\n";
    let one = crate::config::Config::parse(&format!("{base}{peer1}")).unwrap();
    let two = crate::config::Config::parse(&format!("{base}{peer1}{peer2}")).unwrap();
    assert!(super::reload::not_applied(&one, &two).is_empty());
    let set = crate::config::Config::parse(&format!("{base}shards=1\n{peer1}{peer2}")).unwrap();
    assert_eq!(super::reload::not_applied(&one, &set), vec!["shards"]);
    let workers =
        crate::config::Config::parse(&format!("{base}{peer1}{peer2}").replace("=2\n", "=3\n"))
            .unwrap();
    assert_eq!(
        super::reload::not_applied(&two, &workers),
        vec!["crypto_workers"]
    );
}

/// A certificate the reload cannot install is reported: an inline one
/// replaced, new contents behind the same path, or one added to a node
/// without membership. With membership the file is compared with the
/// certificate the node runs with, so a renewal it saved is not (#567).
#[test]
fn reload_reports_a_certificate_it_does_not_install() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let cert_hex = |c: &Cert| {
        let mut b = Vec::new();
        c.encode(&mut b);
        hex(&b)
    };
    let ca = SigningKey::from_bytes(&[0x61; 32]);
    let local = generate_keypair();
    let own = mk_cert(
        &ca,
        local.public,
        SigningKey::from_bytes(&[0x62; 32])
            .verifying_key()
            .to_bytes(),
    );
    let other = mk_cert(
        &ca,
        local.public,
        SigningKey::from_bytes(&[0x63; 32])
            .verifying_key()
            .to_bytes(),
    );
    assert_ne!(own, other);

    // Pure: any change to the certificate's contents, or one added.
    let base = "device=yip0\nlisten=0.0.0.0:443\n\
                local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n";
    let none = crate::config::Config::parse(base).unwrap();
    let with =
        |c: &Cert| crate::config::Config::parse(&format!("cert={}\n{base}", cert_hex(c))).unwrap();
    assert_eq!(super::reload::not_applied(&none, &with(&own)), vec!["cert"]);
    assert_eq!(
        super::reload::not_applied(&with(&own), &with(&other)),
        vec!["cert"]
    );
    assert!(super::reload::not_applied(&with(&own), &with(&own)).is_empty());

    // A node whose membership runs on `own`, started from a file that
    // held `other`: a file holding `own` is what it runs, not a change.
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        own.clone(),
        [0x62; 32],
        empty_roots(),
        vec![],
    );
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let dir = std::env::temp_dir().join(format!("yipd-reload-certdiff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("yipd.conf");
    let port = pm.listen_port;
    let file = |c: &Cert| {
        format!(
            "local_private={}\nlocal_public={}\ncert={}\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n",
            hex(&local.private),
            hex(&local.public),
            cert_hex(c),
            port
        )
    };
    let started = crate::config::Config::parse(&file(&other)).unwrap();
    pm.set_running_config(&started);
    let reload = |pm: &mut PeerManager, text: String| {
        std::fs::write(&conf, text).unwrap();
        pm.reload_config(Some(conf.to_str().unwrap()))
    };
    let renewed = reload(&mut pm, file(&own)).unwrap();
    let replaced = reload(&mut pm, file(&other)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(renewed.restart_required.is_empty(), "{renewed:?}");
    assert_eq!(replaced.restart_required, vec!["cert"], "{replaced:?}");
    assert!(replaced.summary().contains("partly reloaded"));
}

/// A worker shard follows shard 0's reload and never says it was
/// complete: shard 0 reports what needs a restart (#567).
#[test]
fn a_worker_shard_does_not_claim_a_complete_reload() {
    let report = ReloadReport {
        path: "/etc/yip/yipd.conf".into(),
        added_peers: 1,
        removed_peers: 0,
        updated_peers: 0,
        preserved_peers: 2,
        restart_required: Vec::new(),
        skipped: Vec::new(),
        warning: None,
    };
    let line = report.follower_summary();
    assert!(!line.contains("configuration reloaded"), "{line}");
    assert!(
        line.contains("shard 0 reports what needs a restart"),
        "{line}"
    );
    assert!(line.contains("1 peers added"), "{line}");
    let skipped = ReloadReport {
        skipped: vec!["peer aa..: alias taken".into()],
        ..report
    };
    assert!(skipped
        .follower_summary()
        .contains("NOT applied: peer aa..: alias taken"));
}

/// Each part of a combined key is reported on its own: the listen address
/// or its auto port, and each part of the controller state (#567).
#[test]
fn reload_reports_each_part_of_a_combined_key() {
    let base = crate::config::Config::parse(
        "device=yip0\nlisten=127.0.0.1:443\n\
         local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
         local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
         [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n",
    )
    .unwrap();
    let changed = |edit: &dyn Fn(&mut crate::config::Config)| {
        let mut new = base.clone();
        edit(&mut new);
        super::reload::not_applied(&base, &new)
    };
    assert_eq!(
        changed(&|c| c.listen.set_ip("127.0.0.2".parse().unwrap())),
        vec!["listen"]
    );
    assert_eq!(
        changed(&|c| c.listen_port_auto = !c.listen_port_auto),
        vec!["listen"]
    );
    assert_eq!(
        changed(&|c| c.control_state = Some("/var/lib/yip/state".into())),
        vec!["control_state"]
    );
    assert_eq!(
        changed(&|c| c.control_mesh_id = Some("m".into())),
        vec!["control_state"]
    );
    assert_eq!(
        changed(&|c| c.control_node_id = Some("n".into())),
        vec!["control_state"]
    );
    assert_eq!(
        changed(&|c| c.control_sign_private = Some([7; 32])),
        vec!["control_state"]
    );
}

/// A warning (a route the file asks for and does not get) is not a
/// complete reload either.
#[test]
fn reload_with_a_warning_is_a_partial_reload() {
    let report = ReloadReport {
        path: "/etc/yip/yipd.conf".into(),
        added_peers: 0,
        removed_peers: 0,
        updated_peers: 0,
        preserved_peers: 0,
        restart_required: Vec::new(),
        skipped: Vec::new(),
        warning: Some("not routed: 0.0.0.0/0".into()),
    };
    let line = report.summary();
    assert!(line.starts_with("configuration partly reloaded"), "{line}");
    assert!(line.ends_with("\nwarning: not routed: 0.0.0.0/0"), "{line}");
}

/// The summary adds a "NOT applied" part only for what was not applied.
#[test]
fn reload_summary_names_only_what_was_skipped() {
    let report = ReloadReport {
        path: "/etc/yip/yipd.conf".into(),
        added_peers: 0,
        removed_peers: 0,
        updated_peers: 0,
        preserved_peers: 0,
        restart_required: vec!["mtu"],
        skipped: Vec::new(),
        warning: None,
    };
    let line = report.summary();
    assert!(line.contains("partly reloaded"), "{line}");
    assert!(
        line.ends_with("; NOT applied (restart required): mtu"),
        "{line}"
    );
    assert!(!line.contains("; NOT applied: "), "{line}");
    let skipped = ReloadReport {
        restart_required: Vec::new(),
        skipped: vec!["alias x taken".into()],
        ..report.clone()
    };
    assert!(skipped.summary().ends_with("; NOT applied: alias x taken"));
    let clean = ReloadReport {
        restart_required: Vec::new(),
        ..report
    };
    assert!(clean.summary().starts_with("configuration reloaded from"));
    assert!(!clean.summary().contains("NOT applied"));
}

/// A file holding an older certificate than the one the node runs with is
/// a renewal that was not saved: the reload says so, and does not ask for
/// the restart that would load the older one (#567).
#[test]
fn reload_says_a_renewal_was_not_saved() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let cert_hex = |c: &Cert| {
        let mut b = Vec::new();
        c.encode(&mut b);
        hex(&b)
    };
    let ca = SigningKey::from_bytes(&[0x61; 32]);
    let local = generate_keypair();
    let sign_pub = SigningKey::from_bytes(&[0x62; 32])
        .verifying_key()
        .to_bytes();
    let saved = mk_cert(&ca, local.public, sign_pub);
    let mut renewed = saved.clone();
    renewed.not_before = 100;
    renewed.ca_sig = ca.sign(&cert_signing_body(&renewed)).to_bytes();
    let membership = Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        renewed,
        [0x62; 32],
        empty_roots(),
        vec![],
    );
    let mut pm = PeerManager::new(
        local.private,
        local.public,
        &[],
        TunnelMode::L3Tun,
        None,
        Some(membership),
        false,
    );
    let dir = std::env::temp_dir().join(format!("yipd-reload-unsaved-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("yipd.conf");
    let text = format!(
        "local_private={}\nlocal_public={}\ncert={}\n\
         peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
         peer_endpoint=127.0.0.1:51820\nlisten=127.0.0.1:{}\ndevice=yip0\n",
        hex(&local.private),
        hex(&local.public),
        cert_hex(&saved),
        pm.listen_port
    );
    pm.set_running_config(&crate::config::Config::parse(&text).unwrap());
    std::fs::write(&conf, &text).unwrap();
    let report = pm.reload_config(Some(conf.to_str().unwrap())).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!report.restart_required.contains(&"cert"), "{report:?}");
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.contains("the renewed certificate is not saved")),
        "{report:?}"
    );
    assert!(report.summary().contains("partly reloaded"));
}

/// Every key `not_applied` reports, changed on its own, is reported under
/// its name and nothing else: the security keys first (#567).
#[test]
fn reload_reports_each_start_only_key_alone() {
    use crate::config::{Config, PipelineMode, TransportMode};
    let base = Config::parse(
        "device=yip0\nlisten=127.0.0.1:443\n\
         local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
         local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
         [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n",
    )
    .unwrap();
    type Edit = fn(&mut Config);
    let cases: &[(Edit, &str)] = &[
        // What the node accepts, and from whom.
        (|c| c.roots = Some(empty_roots()), "roots"),
        (
            |c| c.member_sign_private = Some([1; 32]),
            "member_sign_private",
        ),
        (|c| c.control_public = Some([2; 32]), "control_public"),
        (
            |c| c.control_require_signed_map = !c.control_require_signed_map,
            "control_require_signed_map",
        ),
        (
            |c| c.control_allow_unsigned_map = !c.control_allow_unsigned_map,
            "control_allow_unsigned_map",
        ),
        (
            |c| c.control_insecure = !c.control_insecure,
            "control_insecure",
        ),
        (
            |c| c.control_ca = Some("/etc/yip/ca.pem".into()),
            "control_ca",
        ),
        (
            |c| c.control_allow_exit = !c.control_allow_exit,
            "control_allow_exit",
        ),
        (
            |c| c.control_accept_v4 = vec![("192.168.9.0".parse().unwrap(), 24)],
            "control_accept_routes",
        ),
        (
            |c| c.allow_plaintext_gossip = Some(true),
            "allow_plaintext_gossip",
        ),
        (|c| c.ca_public = vec![[3; 32]], "ca_public"),
        (|c| c.network_id = Some([4; 16]), "network_id"),
        (|c| c.obf_psk = Some([5; 32]), "obf_psk"),
        // The transport and the event loop.
        (|c| c.transport = TransportMode::Quic, "transport"),
        (|c| c.tls_sni = "example.org".into(), "tls_sni"),
        (|c| c.shards_set = Some(3), "shards"),
        (|c| c.shard_cpu_offset += 1, "shard_cpu_offset"),
        (|c| c.crypto_workers_set = Some(3), "crypto_workers"),
        (|c| c.pipeline = PipelineMode::On, "pipeline"),
        (|c| c.pipeline_workers += 1, "pipeline_workers"),
        (|c| c.fec_codec = yip_transport::FecCodec::Rlnc, "fec_codec"),
        (|c| c.driver = Some("uring".into()), "driver"),
        (|c| c.xdp = !c.xdp, "xdp"),
        (|c| c.xdp_ifname = Some("eth9".into()), "xdp_ifname"),
        (|c| c.xdp_mode = Some("native".into()), "xdp_mode"),
        (
            |c| c.metrics_listen = Some("127.0.0.1:9101".parse().unwrap()),
            "metrics_listen",
        ),
        (
            |c| c.control_socket = Some("/run/yipd/other.sock".into()),
            "control_socket",
        ),
        (|c| c.mtu = Some(1280), "mtu"),
        // Addresses and names.
        (
            |c| c.node_ipv4 = Some(("10.9.0.1".parse().unwrap(), 24)),
            "ipv4",
        ),
        (
            |c| c.advertise = vec!["198.51.100.9:443".parse().unwrap()],
            "advertise",
        ),
        (
            |c| c.advertise_routes_v4 = vec![("10.8.0.0".parse().unwrap(), 16)],
            "advertise_routes",
        ),
        (|c| c.device_kind = TunnelMode::L2Tap, "device_kind"),
        (|c| c.mdns_enabled = !c.mdns_enabled, "mdns"),
        (|c| c.mdns_services = vec!["_ssh._tcp".into()], "mdns"),
        (|c| c.mdns_interfaces = vec!["eth9".into()], "mdns"),
        (|c| c.mdns_rate_limit += 1, "mdns"),
        (
            |c| c.threshold_ca_server = Some("127.0.0.1:4443".parse().unwrap()),
            "threshold_ca_server",
        ),
        // The controller connection.
        (
            |c| c.control_url = Some("https://ctrl.example".into()),
            "control_url",
        ),
        (
            |c| c.control_endpoint = Some("ctrl.example:443".into()),
            "control_endpoint",
        ),
    ];
    for (edit, key) in cases {
        let mut new = base.clone();
        edit(&mut new);
        assert_eq!(super::reload::not_applied(&base, &new), vec![*key], "{key}");
    }
    // A removed fec_preset.
    let mut set = base.clone();
    set.fec = Some(yip_proto::control::FecPreset::Hostile.default_config());
    assert_eq!(super::reload::not_applied(&set, &base), vec!["fec_preset"]);
    // The names and the DNS stub's rules apply; a removed device_name does
    // not (the node keeps its name).
    let mut named = base.clone();
    named.device_name = Some("laptop".into());
    named.network_name = Some("office".into());
    named.dns_suffix = "home".into();
    named.dns_mode = crate::config::DnsMode::Auto;
    crate::config::parse_split_dns_rules("corp.example:192.0.2.53", &mut named.split_dns).unwrap();
    named.dns_allow_cidrs = vec![crate::config::IpCidr::V4("192.0.2.0".parse().unwrap(), 24)];
    assert!(super::reload::not_applied(&base, &named).is_empty());
    assert_eq!(
        super::reload::not_applied(&named, &base),
        vec!["device_name"]
    );
    named.control_accept_split_dns = vec!["corp.example".into()];
    assert!(super::reload::not_applied(&base, &named).is_empty());
    // With publish_hostname=false a name comes from the node, so taking
    // device_name away applies, and so does switching it off; switching it
    // back on without device_name does not.
    let mut quiet = base.clone();
    quiet.publish_hostname = false;
    let mut named_quiet = quiet.clone();
    named_quiet.device_name = Some("laptop".into());
    assert!(super::reload::not_applied(&named_quiet, &quiet).is_empty());
    assert!(super::reload::not_applied(&base, &quiet).is_empty());
    assert_eq!(
        super::reload::not_applied(&quiet, &base),
        vec!["publish_hostname"]
    );
    assert!(super::reload::not_applied(&quiet, &named).is_empty());
    let mut flag = base.clone();
    flag.accept_dns = true;
    assert!(super::reload::not_applied(&base, &flag).is_empty());
}

/// The stop check the event loops call follows the stop flag.
#[test]
fn the_event_loops_stop_check_follows_the_stop_flag() {
    static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut pm = test_peer_manager();
    pm.set_stop_flag(&STOP);
    assert!(!Dispatch::should_stop(&pm));
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(Dispatch::should_stop(&pm));
}

/// A manager reports the shard it was given.
#[test]
fn a_manager_reports_its_shard() {
    let mut pm = test_peer_manager();
    pm.set_shard_id(3);
    assert_eq!(pm.shard_id(), 3);
}

/// A blank alias is no alias: two peers added with one both go in,
/// without a name.
#[test]
fn a_blank_peer_alias_is_no_alias() {
    let mut pm = test_peer_manager();
    for b in [0x71u8, 0x72] {
        let cfg = PeerConfig {
            public_key: [b; 32],
            endpoint: None,
            alias: Some("   ".into()),
            kem: None,
            pq_public_key: None,
        };
        assert_eq!(pm.add_peer_with_transport(cfg, None), Ok(()));
        let i = pm.index_of_pubkey(&[b; 32]).unwrap();
        assert_eq!(pm.peers[i].alias, None);
    }
}

/// A direct raw-UDP peer has a fixed tunnel overhead, by address family;
/// obfuscation, a cap on what is sent, or a carrier takes it away.
#[test]
fn only_a_plain_direct_path_has_a_wire_margin() {
    let (mut pm, _b, _ep_a, _ep_b, _ka, _kb) = established_pm_pair(u64::MAX / 4);
    assert_eq!(PeerManager::path_of(&pm.peers[0]), PeerPath::Direct);
    pm.peers[0].endpoint = Some("198.51.100.7:443".parse().unwrap());
    let v4 = u16::try_from(crate::tunnel::IPV4_WIRE_OVERHEAD).unwrap();
    assert_eq!(pm.wire_margin(&pm.peers[0]), Some(v4));
    pm.peers[0].endpoint = Some("[2001:db8::7]:443".parse().unwrap());
    let v6 = u16::try_from(crate::tunnel::IPV6_WIRE_OVERHEAD).unwrap();
    assert_eq!(pm.wire_margin(&pm.peers[0]), Some(v6));

    pm.obf_key = Some([7; 16]);
    assert_eq!(pm.wire_margin(&pm.peers[0]), None, "obfuscated");
    pm.obf_key = None;
    pm.max_egress_len = Some(1200);
    assert_eq!(pm.wire_margin(&pm.peers[0]), None, "capped");
    pm.max_egress_len = None;
    pm.carrier = Some("quic");
    assert_eq!(pm.wire_margin(&pm.peers[0]), None, "a carrier");
}

/// When the configured roles now resolve to other users than the socket
/// took at the start (a name moved to another uid, say), shard 0 reports
/// `control_roles` as needing a restart; a worker shard does not.
#[test]
fn reload_flags_control_roles_that_resolve_differently_on_shard_zero() {
    use crate::config::{ControlPrincipal, ControlRolesSpec};
    let access = crate::control::SocketAccess {
        group: Some("no such group yip".into()),
        mode: None,
    };
    let configured = ControlRolesSpec {
        read: Some(vec![ControlPrincipal::Uid(4242)]),
        ..ControlRolesSpec::default()
    };
    let at_start = ControlRolesSpec {
        read: Some(vec![ControlPrincipal::Uid(4243)]),
        ..ControlRolesSpec::default()
    };
    for shard in [0usize, 1] {
        let mut h = ReloadHarness::new(&format!("roles-{shard}"), "control_read=uid:4242\n");
        let sock = h.dir.join("yip.sock");
        let control = crate::control::ControlHandle::bind_with_roles(&sock, &access, &configured)
            .unwrap()
            .resolved_at_start_as(&at_start);
        h.pm.set_control(Some(control), "yip0".into(), std::time::Instant::now());
        h.pm.shard_id = shard;
        let report = h.reload("").unwrap();
        assert_eq!(
            report.restart_required.contains(&"control_roles"),
            shard == 0,
            "shard {shard}: {report:?}"
        );
    }
}

/// A peer reached through the relay has no fixed tunnel overhead, even
/// with an address known for it.
#[test]
fn a_relayed_peer_has_no_wire_margin() {
    let (mut pm, _local, _peer, _tag) = established_relay_pm(100);
    pm.peers[0].endpoint = Some("198.51.100.7:443".parse().unwrap());
    assert_eq!(PeerManager::path_of(&pm.peers[0]), PeerPath::Relayed);
    assert_eq!(pm.wire_margin(&pm.peers[0]), None);
}

/// The controller's ignored split-DNS rules are logged with their domains,
/// and nothing is logged when none are ignored.
#[test]
fn ignored_controller_split_dns_rules_are_named() {
    assert_eq!(refused_split_dns_notice(&[]), None);
    let line = refused_split_dns_notice(&["corp.example".into(), "lab.local".into()]).unwrap();
    assert!(line.contains("corp.example, lab.local"), "{line}");
    assert!(line.contains("control_accept_split_dns"), "{line}");
}

/// `yipctl xdp set` (#564): with no XDP switch the request is given back for
/// the ordinary dispatch to answer; with one it goes to the switch, and a
/// mode that does not parse is answered at once.
#[test]
fn an_xdp_set_goes_to_the_switch_or_back_to_the_dispatch() {
    let mut pm = test_peer_manager();
    let (reply, answers) = std::sync::mpsc::channel();
    let back = pm.forward_xdp_set("native", reply);
    assert!(back.is_some(), "no switch: given back");

    let (switch_tx, switch_rx) = std::sync::mpsc::channel();
    pm.set_xdp_switch(Some(switch_tx));
    let (reply, _answer) = std::sync::mpsc::channel();
    assert!(pm.forward_xdp_set("native", reply).is_none());
    let req = switch_rx.try_recv().expect("forwarded to the switch");
    assert_eq!(req.mode, crate::control::XdpMode::Native);

    let (reply, answer) = std::sync::mpsc::channel();
    assert!(pm.forward_xdp_set("sideways", reply).is_none());
    assert!(matches!(
        answer.try_recv(),
        Ok(crate::control::ControlResponse::Err { .. })
    ));
    assert!(switch_rx.try_recv().is_err(), "a bad mode is not forwarded");
    drop(answers);
}

#[test]
fn follow_next_path_guards_tag_relay_and_on_relay() {
    let direct_ep: SocketAddr = "198.51.100.42:4000".parse().unwrap();
    // 1. Mismatched conn_tag: must stay on relay.
    let (mut pm, _local, _peer, tag) = established_relay_pm(100);
    pm.peers[0].next_path = Some(super::NextPath {
        conn_tag: tag ^ 1,
        relay: false,
        addr: direct_ep,
    });
    pm.follow_next_path(0, true, 200);
    assert!(pm.peers[0].relay, "wrong conn_tag must not move off relay");

    // 2. next_path.relay == true: must stay on relay.
    let (mut pm, _local, _peer, tag) = established_relay_pm(100);
    pm.peers[0].next_path = Some(super::NextPath {
        conn_tag: tag,
        relay: true,
        addr: direct_ep,
    });
    pm.follow_next_path(0, true, 200);
    assert!(pm.peers[0].relay, "relay next_path must not move off relay");

    // 3. Peer not currently on relay: must not alter endpoint or relay state.
    let (mut pm, _local, _peer, tag) = established_relay_pm(100);
    let orig_ep: SocketAddr = "198.51.100.1:4000".parse().unwrap();
    pm.peers[0].relay = false;
    pm.set_endpoint(0, Some(orig_ep));
    pm.peers[0].next_path = Some(super::NextPath {
        conn_tag: tag,
        relay: false,
        addr: direct_ep,
    });
    pm.follow_next_path(0, true, 200);
    assert_eq!(pm.peers[0].endpoint, Some(orig_ep));
}

#[test]
fn install_epoch_defers_only_unconfirmed_direct_for_established_relayed_peer() {
    let direct_ep: SocketAddr = "198.51.100.55:4433".parse().unwrap();
    let make_est = || {
        let a = generate_keypair();
        let b = generate_keypair();
        let mut ini = yip_crypto::Handshake::initiator(&a.private, &b.public).unwrap();
        let mut rsp = yip_crypto::Handshake::responder(&b.private).unwrap();
        let msg1 = ini.write_message(&[]).unwrap();
        rsp.read_message(&msg1).unwrap();
        let msg2 = rsp.write_message(&[]).unwrap();
        ini.read_message(&msg2).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = crate::wire_glue::derive_wire_keys(&cb);
        let (raw_send_key, raw_recv_key) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
        crate::handshake::Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key,
            raw_recv_key,
            ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        }
    };

    // confirmed == true -> must NOT defer (updates endpoint immediately).
    let (mut pm, _local, peer_kp, _tag) = established_relay_pm(100);
    pm.install_epoch(
        &peer_kp.public,
        make_est(),
        Some(direct_ep),
        200,
        true,
        false,
    );
    assert!(pm.peers[0].next_path.is_none());
    assert_eq!(pm.peers[0].endpoint, Some(direct_ep));

    // relay == true -> must NOT defer.
    let (mut pm, _local, peer_kp, _tag) = established_relay_pm(100);
    pm.install_epoch(
        &peer_kp.public,
        make_est(),
        Some(direct_ep),
        200,
        false,
        true,
    );
    assert!(pm.peers[0].next_path.is_none());

    // self.peers[idx].relay == false -> must NOT defer.
    let (mut pm, _local, peer_kp, _tag) = established_relay_pm(100);
    pm.peers[0].relay = false;
    pm.install_epoch(
        &peer_kp.public,
        make_est(),
        Some(direct_ep),
        200,
        false,
        false,
    );
    assert!(pm.peers[0].next_path.is_none());
    assert_eq!(pm.peers[0].endpoint, Some(direct_ep));

    // state != Established -> must NOT defer.
    let (mut pm, _local, peer_kp, _tag) = established_relay_pm(100);
    pm.peers[0].state = PeerSessionState::Idle;
    pm.install_epoch(
        &peer_kp.public,
        make_est(),
        Some(direct_ep),
        200,
        false,
        false,
    );
    assert!(pm.peers[0].next_path.is_none());
    assert_eq!(pm.peers[0].endpoint, Some(direct_ep));
}

#[test]
fn remove_peer_shifts_and_clears_tick_owners() {
    let mut pm = test_peer_manager();
    let kp0 = generate_keypair();
    let kp1 = generate_keypair();
    let kp2 = generate_keypair();
    for kp in [&kp0, &kp1, &kp2] {
        pm.add_peer(PeerConfig {
            public_key: kp.public,
            endpoint: None,
            alias: None,
            kem: None,
            pq_public_key: None,
        })
        .unwrap();
    }
    let i0 = pm.index_of_pubkey(&kp0.public).unwrap();
    let i1 = pm.index_of_pubkey(&kp1.public).unwrap();
    let i2 = pm.index_of_pubkey(&kp2.public).unwrap();
    pm.tick_owners = vec![Some(i0), Some(i1), Some(i2), None];
    pm.remove_peer(&kp1.public).unwrap();
    assert_eq!(pm.tick_owners, vec![Some(i0), None, Some(i2 - 1), None]);
}

#[test]
fn on_udp_routes_primary_rdv_and_nat_probe_sources_cleanly() {
    let psk = [0x42u8; 32];
    let key = yip_obf::derive_key(&psk);

    // 1. Kills `&&` -> `||`: when `src` is in BOTH `nat_probe_addrs` and
    //    `rdv_server_addrs`, `(true && false)` must take the `else if` rdv
    //    branch (not the NAT-probe-only `if` branch, which would fall through
    //    to peer dispatch and increment `dropped_packets`).
    let (mut pm, _local, _peer_kp, _tag) = established_relay_pm(100);
    pm.set_obf_psk(Some(psk));
    let rdv = pm.server_addr();
    pm.set_nat_probe_addrs(vec![rdv]);
    let drops_before = pm.metrics.snapshot(&[]).traffic.dropped_packets;
    let mut nf = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::NotFound { node: [9; 16] },
        &mut nf,
    );
    let wire = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &nf, 0).unwrap();
    let _ = pm.on_udp(rdv, &wire, 200);
    assert_eq!(
        pm.metrics.snapshot(&[]).traffic.dropped_packets,
        drops_before,
        "NotFound from primary rdv must hit on_rdv even if rdv is in nat_probe_addrs"
    );

    // 2. Kills `delete !`: an obfuscated Reflected from an alternate probe
    //    address (in `nat_probe_addrs`, NOT in `rdv_server_addrs`) must be
    //    handed to `on_nat_datagram` rather than dropped as unknown peer traffic.
    let (mut pm, _local, _peer_kp, _tag) = established_relay_pm(100);
    pm.set_obf_psk(Some(psk));
    let alt_port: SocketAddr = "198.51.100.61:51821".parse().unwrap();
    pm.set_nat_probe_addrs(vec![alt_port]);
    pm.nat.prober.set_server(Some(alt_port), 100);
    let mut probe_msgs = Vec::new();
    pm.nat
        .prober
        .poll(100, &|_| false, &|_| false, &mut probe_msgs);
    let probe_txid = probe_msgs
        .into_iter()
        .find_map(|(dst, msg)| {
            (dst == alt_port).then_some(match msg {
                yip_rendezvous::Message::Reflect { txid, .. } => Some(txid),
                _ => None,
            })?
        })
        .expect("prober emitted Reflect to alt_port");
    let drops_before = pm.metrics.snapshot(&[]).traffic.dropped_packets;
    let mut refl = Vec::new();
    yip_rendezvous::encode(
        &yip_rendezvous::Message::Reflected {
            txid: probe_txid,
            applied: 0,
            observed: "203.0.113.1:12345".parse().unwrap(),
            other_port: None,
            other_ip: None,
        },
        &mut refl,
    );
    let wire2 = yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &refl, 0).unwrap();
    let _ = pm.on_udp(alt_port, &wire2, 201);
    assert_eq!(
        pm.metrics.snapshot(&[]).traffic.dropped_packets,
        drops_before,
        "Reflected from alt_port must be consumed by on_nat_datagram, not dropped"
    );
}

#[test]
fn record_next_epoch_install_shard_epoch_and_is_data_of_guards() {
    let direct_ep: SocketAddr = "198.51.100.88:51820".parse().unwrap();
    let conf_ep: SocketAddr = "198.51.100.89:51820".parse().unwrap();

    // Helper: install a next epoch on an established peer
    let make_next = |pm: &mut PeerManager, peer_pk: &[u8; 32], ep: SocketAddr| {
        let a = generate_keypair();
        let b = generate_keypair();
        let mut ini = yip_crypto::Handshake::initiator(&a.private, &b.public).unwrap();
        let mut rsp = yip_crypto::Handshake::responder(&b.private).unwrap();
        let m1 = ini.write_message(&[]).unwrap();
        rsp.read_message(&m1).unwrap();
        let m2 = rsp.write_message(&[]).unwrap();
        ini.read_message(&m2).unwrap();
        let cb = ini.channel_binding();
        let (auth_key, hp_key) = crate::wire_glue::derive_wire_keys(&cb);
        let (raw_send_key, raw_recv_key) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);
        let tag = conn_tag_from_keys(&auth_key, &hp_key);
        let est = crate::handshake::Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key,
            raw_recv_key,
            ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        };
        pm.install_epoch(peer_pk, est, Some(ep), 200, false, false);
        tag
    };

    // 1. record_next_epoch with mismatched next_path.conn_tag -> falls back to peer.relay (true)
    let (mut pm, _local, peer_kp, _old_tag) = established_relay_pm(100);
    pm.num_shards = 2;
    let next_tag = make_next(&mut pm, &peer_kp.public, direct_ep);
    pm.peers[0].next_path = Some(super::NextPath {
        conn_tag: next_tag ^ 1,
        relay: false,
        addr: direct_ep,
    });
    pm.shard_msgs.clear();
    pm.record_next_epoch(0);
    let msg1 = pm
        .shard_msgs
        .iter()
        .find_map(|m| match m {
            crate::sharding::ShardMsg::SessionEpoch(e) => Some(e),
            _ => None,
        })
        .expect("SessionEpoch emitted");
    assert!(
        msg1.relay,
        "mismatched next_path tag must keep peer.relay=true"
    );

    // 2. record_next_epoch with matching tag and np.relay == true on non-relayed peer -> relay == true
    pm.peers[0].relay = false;
    pm.peers[0].next_path = Some(super::NextPath {
        conn_tag: next_tag,
        relay: true,
        addr: direct_ep,
    });
    pm.shard_msgs.clear();
    pm.record_next_epoch(0);
    let msg2 = pm
        .shard_msgs
        .iter()
        .find_map(|m| match m {
            crate::sharding::ShardMsg::SessionEpoch(e) => Some(e),
            _ => None,
        })
        .expect("SessionEpoch emitted");
    assert!(
        msg2.relay,
        "np.relay=true must emit relay=true even when peer.relay=false"
    );

    // 3. install_shard_epoch preserves confirmed_endpoint when endpoint matches (kills `==` -> `!=`)
    let mut worker = test_peer_manager();
    worker.num_shards = 2;
    worker.set_shard_id(1);
    let mut epoch_msg = msg2.clone();
    epoch_msg.endpoint = Some(direct_ep);
    epoch_msg.confirmed_endpoint = Some(conf_ep);
    epoch_msg.confirmed = true;
    epoch_msg.relay = false;
    worker.install_shard_epoch(&epoch_msg, 300);
    let widx = worker.index_of_pubkey(&peer_kp.public).unwrap();
    assert_eq!(worker.peers[widx].confirmed_endpoint, Some(conf_ep));

    // 4. is_data_of returns false on Control and true on matching Data header
    let (pm_d, _l, _p, tag_d) = established_relay_pm(100);
    let mut ctrl_dg = vec![PacketType::Control as u8; 40];
    ctrl_dg[1..9].copy_from_slice(&tag_d.to_le_bytes());
    assert!(!pm_d.is_data_of(0, &ctrl_dg));
    // Data packet sealed by the peer's own DataPlane passes may_open -> is_data_of == true
    let mut data_dg = vec![PacketType::Data as u8; 40];
    data_dg[1..9].copy_from_slice(&tag_d.to_le_bytes());
    if let PeerSessionState::Established(ref epochs) = pm_d.peers[0].state {
        assert_eq!(pm_d.is_data_of(0, &data_dg), epochs.may_open(&data_dg));
    }
}

#[test]
fn honest_status_helpers_daita_note_fec_status_and_mesh_ranges() {
    // 1. recovery_rate_pct (0/0 -> None; 3/1 -> Some(75.0))
    assert_eq!(recovery_rate_pct(0, 0), None);
    let pct = recovery_rate_pct(3, 1).expect("non-zero total");
    assert!((pct - 75.0).abs() < 1e-4, "expected 75.0, got {pct}");

    // 2. mesh_ranges masks IPv4 address using `32 - p` (not `32 / p`)
    let ranges = mesh_ranges(Some((std::net::Ipv4Addr::new(10, 20, 30, 40), 24)));
    assert_eq!(
        ranges[1],
        (
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 30, 0)),
            24
        )
    );

    // 3. daita_shard_note guards
    let a = generate_keypair();
    let b = generate_keypair();
    let ep_a: SocketAddr = "198.51.100.10:51820".parse().unwrap();
    let ep_b: SocketAddr = "198.51.100.20:51820".parse().unwrap();
    let mut pm_a = PeerManager::new(
        a.private,
        a.public,
        &[PeerConfig::new(b.public, Some(ep_b))],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let mut pm_b = PeerManager::new(
        b.private,
        b.public,
        &[PeerConfig::new(a.public, Some(ep_a))],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm_a.set_listen_port(0);
    assert_eq!(pm_a.get_active_config().listen, None);

    pm_a.num_shards = 2;
    pm_a.set_obf_psk(Some([0x11u8; 32]));
    pm_a.set_traffic_defense(crate::config::TrafficDefenseConfig {
        daita_profile: yip_obf::DaitaProfile::Balanced,
        cover_interval_ms: None,
        ..Default::default()
    });
    assert!(pm_a.daita_shard_note().is_some());
    pm_a.num_shards = 1;
    assert!(pm_a.daita_shard_note().is_none());
    pm_a.num_shards = 2;
    pm_a.set_obf_psk(None);
    assert!(pm_a.daita_shard_note().is_none());
    pm_a.set_obf_psk(Some([0x11u8; 32]));
    pm_a.set_traffic_defense(crate::config::TrafficDefenseConfig::default());
    assert!(pm_a.daita_shard_note().is_none());
    pm_a.num_shards = 1;
    pm_a.set_obf_psk(None);

    // 4. status_counters (daita + fec_symbols_tx / fec_recovered / fec_lost) and fec_status
    pm_b.daita_stats.padding_bytes_tx = 77;
    assert_eq!(pm_b.status_counters().daita.padding_bytes_tx, 77);

    // Establish A <-> B with Hostile FEC (produces K>=2 source + R>=1 repair on 2500B packets).
    pm_a.set_fec_config(yip_proto::control::FecConfig {
        preset: yip_proto::control::FecPreset::Hostile,
        redundancy_pct: 30,
    });
    pm_b.set_fec_config(yip_proto::control::FecConfig {
        preset: yip_proto::control::FecPreset::Hostile,
        redundancy_pct: 30,
    });
    let init = pm_a.begin_handshake(0, ep_b, false, 100).unwrap();
    let mut resp = Vec::new();
    for d in &init {
        resp.extend(udp_of(pm_b.on_udp(ep_a, &d.bytes, 100)));
    }
    // B gets what A answers with too: its copy goes out later, with the next
    // packet, and would count as a recovery if the original never arrived.
    for d in &resp {
        for c in udp_of(pm_a.on_udp(ep_b, &d.bytes, 100)) {
            let _ = pm_b.on_udp(ep_a, &c.bytes, 100);
        }
    }

    // Build a valid IPv6 packet (~2500B) to trigger multi-symbol FEC.
    let mut big_pkt = vec![0u8; 2500];
    big_pkt[0] = 0x60;
    let payload_len = (big_pkt.len() - 40) as u16;
    big_pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    big_pkt[6] = 17;
    big_pkt[7] = 64;
    big_pkt[8..24].copy_from_slice(&node_addr(&a.public).octets());
    big_pkt[24..40].copy_from_slice(&node_addr(&b.public).octets());

    // B sends 2 packets so B has fec_symbols_tx >= 2.
    let mut b_pkt = big_pkt.clone();
    b_pkt[8..24].copy_from_slice(&node_addr(&b.public).octets());
    b_pkt[24..40].copy_from_slice(&node_addr(&a.public).octets());
    let _ = pm_b.on_tun(&b_pkt, 200);
    let _ = pm_b.on_tun(&b_pkt, 210);

    // A sends 2 packets; drop first datagram of each so B recovers both via FEC (recovered == 2).
    for t in [300u64, 310] {
        let dgs = pm_a.on_tun(&big_pkt, t).to_vec();
        assert!(
            dgs.len() >= 3,
            "expected K+R >= 3 symbols, got {}",
            dgs.len()
        );
        for d in &dgs[1..] {
            let _ = pm_b.on_udp(ep_a, &d.bytes, t);
        }
    }
    // A sends 2 more packets; deliver only 1 symbol of each so B marks both unrecoverable on timeout (lost == 2).
    for t in [400u64, 410] {
        let dgs = pm_a.on_tun(&big_pkt, t).to_vec();
        let _ = pm_b.on_udp(ep_a, &dgs[0].bytes, t);
    }
    // Advance clock past FEC eviction timeout and deliver a newer packet so
    // ObjectTable evicts both incomplete objects as unrecoverable (lost == 2).
    let dgs_late = pm_a.on_tun(&big_pkt, 10_000).to_vec();
    for d in &dgs_late {
        let _ = pm_b.on_udp(ep_a, &d.bytes, 10_000);
    }

    let (tx, rec, lost, rate) = pm_b.fec_status();
    assert!(tx >= 2, "expected fec_symbols_tx >= 2, got {tx}");
    assert_eq!(rec, 2, "expected fec_recovered == 2, got {rec}");
    assert_eq!(lost, 2, "expected fec_lost == 2, got {lost}");
    let rate = rate.expect("recovery rate should be Some");
    assert!((rate - 50.0).abs() < 1e-3, "expected 50.0%, got {rate}");
}

/// #618: B restarts and has nothing to send. A, which still has the old
/// session, notices that its data goes unanswered and starts a new one.
#[test]
fn a_silent_restarted_peer_is_reached_again() {
    let (mut a, old_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(1_000_000);
    drop(old_b);
    let cfg_a = PeerConfig {
        public_key: kp_a.public,
        endpoint: Some(ep_a),
        alias: None,
        kem: None,
        pq_public_key: None,
    };
    let mut b = PeerManager::new(
        kp_b.private,
        kp_b.public,
        &[cfg_a],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let old = established_tag(&a, 0);
    let (mut reached, mut inits) = (None, 0);
    for now in (1_000..40_000).step_by(100) {
        let mut to_b = a.tick(now).map(<[_]>::to_vec).unwrap_or_default();
        inits += handshake_messages(to_b.iter().map(|d| d.bytes.as_slice()))
            .iter()
            .filter(|msg| msg[0] == u8::from(PacketType::HandshakeInit))
            .count();
        if now % 500 == 0 {
            to_b.extend(a.on_tun(&dummy_tun_pkt(), now).to_vec());
        }
        for d in to_b {
            for answer in udp_of(b.on_udp(ep_a, &d.bytes, now)) {
                a.on_udp(ep_b, &answer.bytes, now);
            }
        }
        for d in b.tick(now).map(<[_]>::to_vec).unwrap_or_default() {
            a.on_udp(ep_b, &d.bytes, now);
        }
        if reached.is_none() && established_tag(&b, 0).is_some() {
            reached = Some(now);
        }
    }
    let at = reached.expect("a new session");
    assert!((15_000..18_000).contains(&at), "after {at} ms");
    assert_ne!(established_tag(&a, 0), old);
    assert_eq!(established_tag(&a, 0), established_tag(&b, 0));
    assert!(
        (1..10).contains(&inits),
        "one handshake, not one every tick: {inits}"
    );
}

/// #618: a worker shard's data goes unanswered: it asks shard 0, once.
#[test]
fn a_worker_shard_tells_of_unanswered_data_once() {
    let (mut a, _b, ..) = established_pm_pair(1_000_000);
    (a.num_shards, a.shard_id) = (2, 1);
    let mut asked = 0;
    for now in (1_000..30_000).step_by(100) {
        a.on_tun(&dummy_tun_pkt(), now);
        a.tick(now);
        asked += std::mem::take(&mut a.shard_msgs)
            .iter()
            .filter(|m| matches!(m, crate::sharding::ShardMsg::ForceRekey { .. }))
            .count();
    }
    assert_eq!(asked, 1);
}

/// Two established peers rekey at the same moment, asked to or after a silence
/// of the link, and their Inits cross on the wire. The one with the larger key
/// gives way, and both end on one epoch and stay there.
#[test]
fn crossing_rekeys_end_on_one_epoch() {
    for silence in [false, true] {
        let (mut a, mut b, ep_a, ep_b, _, _) = established_pm_pair(1_000_000);
        let old = established_tag(&a, 0);
        let epochs = |pm: &mut PeerManager, f: fn(&mut crate::epoch::EpochSet) -> bool| {
            let PeerSessionState::Established(epochs) = &mut pm.peers[0].state else {
                panic!("established");
            };
            f(epochs)
        };
        if !silence {
            for pm in [&mut a, &mut b] {
                epochs(pm, |e| {
                    e.trigger_rekey();
                    true
                });
            }
        }
        let link_back = if silence { 20_000 } else { 0 };
        // What is on its way to each side; a round trip is two steps.
        let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
        let (mut a_heard, mut b_heard, mut crossed_at) = (0, 0, None);
        let has_tun =
            |out: &DispatchOut<'_>| !matches!(out, DispatchOut::None | DispatchOut::Udp(_));
        for now in (1_000..60_000).step_by(100) {
            let (mut in_a, mut in_b) = (std::mem::take(&mut to_a), std::mem::take(&mut to_b));
            if now < link_back {
                in_a.clear();
                in_b.clear();
            }
            let crossed = has_handshake_init(Some(&in_a)) && has_handshake_init(Some(&in_b));
            for (pm, from, arrived, out, got) in [
                (&mut a, ep_b, in_a, &mut to_b, &mut a_heard),
                (&mut b, ep_a, in_b, &mut to_a, &mut b_heard),
            ] {
                for d in arrived {
                    let d: EgressDatagram = d;
                    let answer = pm.on_udp(from, &d.bytes, now);
                    *got += u32::from(now >= 45_000 && has_tun(&answer));
                    out.extend(udp_of(answer));
                }
                out.extend(pm.tick(now).map(<[_]>::to_vec).unwrap_or_default());
                if now % 500 == 0 {
                    out.extend(pm.on_tun(&dummy_tun_pkt(), now).to_vec());
                }
            }
            if crossed {
                assert_eq!(crossed_at.replace(now), None, "they cross once");
                let a_first = a.local_pub < b.local_pub;
                assert_eq!(epochs(&mut a, |e| e.rekey.is_some()), a_first);
                assert_eq!(epochs(&mut b, |e| e.rekey.is_some()), !a_first);
            }
        }
        assert!(crossed_at.is_some(), "silence: {silence}");
        assert_ne!(established_tag(&a, 0), old, "rekeyed");
        assert_eq!(established_tag(&a, 0), established_tag(&b, 0));
        // 30 packets each way in the last 15 s, long after the old epochs went.
        assert!(a_heard >= 25 && b_heard >= 25, "{a_heard}, {b_heard}");
    }
}

/// #568, #618: an unanswered rekey Init gets a new timestamp now and then.
#[test]
fn an_unanswered_rekey_init_is_refreshed() {
    let (mut a, _b, ..) = established_pm_pair(1_000_000);
    let PeerSessionState::Established(epochs) = &mut a.peers[0].state else {
        panic!("established");
    };
    epochs.trigger_rekey();
    let mut last = rekey_version(&mut a, 1_000);
    let first_eph = crate::handshake::init_ephemeral(&last).unwrap();
    let mut at = Vec::new();
    for age in (1_000..HANDSHAKE_TOTAL_MS).step_by(1_000) {
        let packet = rekey_version(&mut a, 1_000 + age);
        if packet != last {
            assert_eq!(crate::handshake::init_ephemeral(&packet), Some(first_eph));
            at.push(age);
            last = packet;
        }
    }
    assert_eq!(at, [4_000, 12_000, 28_000, 60_000]);
}

/// Collect the Init sent on this tick, including any fragments.
fn rekey_version(pm: &mut PeerManager, now_ms: u64) -> Vec<u8> {
    let mut fragments = yip_wire::fragment::HandshakeReassembler::new();
    pm.tick(now_ms)
        .expect("scheduled send")
        .iter()
        .filter_map(|d| fragments.process_datagram(&d.bytes).unwrap())
        .find(|pkt| super::handshake::in_flight_ephemeral(pkt).is_some())
        .expect("rekey Init")
}

fn rekey_cookie_echo(rebuilt: &[EgressDatagram]) -> Vec<u8> {
    let mut fragments = yip_wire::fragment::HandshakeReassembler::new();
    let cookie = rebuilt
        .iter()
        .find_map(|d| fragments.process_datagram(&d.bytes).unwrap())
        .expect("cookie-bearing Init");
    assert_eq!(
        cookie[0],
        yip_wire::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE
    );
    cookie
}

/// #605: the growing refresh gaps run from the latest version, including
/// one made for a cookie. The attempt still expires at its original deadline.
#[test]
fn rekey_rebuild_waits_after_a_cookie_and_keeps_the_round() {
    let (mut a, mut b, ep_a, ep_b, ..) = established_pm_pair(1_000_000);
    let PeerSessionState::Established(epochs) = &mut a.peers[0].state else {
        panic!("established");
    };
    epochs.trigger_rekey();
    let first = rekey_version(&mut a, 1_000);
    b.set_handshake_cookie_threshold(0);
    let challenge = udp_of(b.on_udp(ep_a, &first, 4_500));
    assert_eq!(challenge.len(), 1);
    let rebuilt = udp_of(a.on_udp(ep_b, &challenge[0].bytes, 4_500));
    let cookie = rekey_cookie_echo(&rebuilt);
    assert!(
        rekey_version(&mut a, 5_500) == cookie,
        "too early to rebuild"
    );
    let refreshed = rekey_version(&mut a, 8_500);
    assert_ne!(refreshed, cookie);
    assert_eq!(
        refreshed[0],
        yip_wire::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE
    );
    assert_eq!(
        super::handshake::in_flight_ephemeral(&refreshed),
        crate::handshake::init_ephemeral(&first)
    );
    assert_eq!(rekey_version(&mut a, 15_500), refreshed);
    assert_ne!(rekey_version(&mut a, 16_500), refreshed);
    let _ = a.tick(1_000 + HANDSHAKE_TOTAL_MS);
    assert!(matches!(&a.peers[0].state, PeerSessionState::Established(e) if !e.rekey_in_flight()));
}

/// #605: the reply to version one wins, and a newer version of that
/// same round arrives after confirmation and after the rekey cooldown.
#[test]
fn rekey_rebuild_after_confirmation_cannot_start_another_round() {
    for via_relay in [false, true] {
        let (mut a, mut b, ep_a, ep_b, kp_a, _) = established_pm_pair(1_000_000);
        let PeerSessionState::Established(epochs) = &mut a.peers[0].state else {
            panic!("established");
        };
        epochs.trigger_rekey();
        let first = rekey_version(&mut a, 1_000);
        let resp = resp_bytes(&b.on_udp(ep_a, &first, 1_001));
        assert_eq!(resp.len(), 1);
        let accepted = b.peers[0].last_accepted_init_ts;
        let tag = next_conn_tag(&b);
        let late = rekey_version(&mut a, 5_000);
        assert_ne!(late, first);
        assert_eq!(
            crate::handshake::init_ephemeral(&late),
            crate::handshake::init_ephemeral(&first)
        );
        for d in udp_of(a.on_udp(ep_b, &resp[0], 5_001)) {
            let _ = b.on_udp(ep_a, &d.bytes, 5_002);
        }
        assert_eq!(established_tag(&a, 0), Some(tag));
        assert_eq!(established_tag(&b, 0), Some(tag));

        let out = if via_relay {
            b.add_relay(
                mock_server().to_string(),
                Box::new(MockRdv {
                    server: mock_server(),
                    sent: SentLog::default(),
                }),
            );
            b.on_udp(mock_server(), &relay_deliver(&kp_a, late.clone()), 10_000)
        } else {
            b.on_udp(ep_a, &late, 10_000)
        };
        assert!(
            matches!(out, DispatchOut::None),
            "confirmed round, relay={via_relay}"
        );
        assert!(!b.peers[0].relay);
        assert_eq!(b.peers[0].last_rekey_init_ms, Some(1_001));
        assert!(b.peers[0].last_accepted_init_ts > accepted);
        assert!(
            matches!(&b.peers[0].state, PeerSessionState::Established(e) if e.next_epoch().is_none())
        );

        // A genuinely new round can still start. While its reply is in
        // flight, the confirmed round still needs no reply or cookie.
        let PeerSessionState::Established(epochs) = &mut a.peers[0].state else {
            panic!("established");
        };
        epochs.trigger_rekey();
        let fresh = rekey_version(&mut a, 11_000);
        let pending = resp_bytes(&b.on_udp(ep_a, &fresh, 11_001));
        assert_eq!(pending.len(), 1);
        let next = next_conn_tag(&b);
        assert_ne!(next, tag);
        let watermark = b.peers[0].last_accepted_init_ts;
        assert!(matches!(b.on_udp(ep_a, &late, 17_000), DispatchOut::None));
        assert_eq!(b.peers[0].last_accepted_init_ts, watermark);
        assert_eq!(next_conn_tag(&b), next);
        assert_eq!(resp_bytes(&b.on_udp(ep_a, &fresh, 17_001)), pending);

        // The first rekey is now the receive-only previous epoch.
        // A stale Init would ordinarily elicit a cookie on this path.
        for d in udp_of(a.on_udp(ep_b, &pending[0], 17_002)) {
            let _ = b.on_udp(ep_a, &d.bytes, 17_003);
        }
        assert_eq!(established_tag(&b, 0), Some(next));
        b.set_handshake_cookie_on_stale(Some(true));
        assert!(matches!(b.on_udp(ep_a, &late, 17_004), DispatchOut::None));
        assert!(matches!(b.on_udp(ep_a, &fresh, 17_005), DispatchOut::None));
        assert_eq!(b.peers[0].last_accepted_init_ts, watermark);
    }
}

/// #605: a delayed copy of a confirmed rekey must leave a later challenge
/// usable when the initiator still needs a cookie for its clock skew.
#[test]
fn confirmed_rekey_duplicate_does_not_spend_the_next_challenge() {
    let (mut a, mut b, ep_a, ep_b, ..) = established_pm_pair(1_000_000);
    let ahead = (0..3600).fold(crate::handshake::now_tai64n(), |t, _| newer_ts(t));
    b.peers[0].last_accepted_init_ts = Some(ahead);
    let mut duplicate = None;
    for now in [1_000, 7_000] {
        let PeerSessionState::Established(epochs) = &mut a.peers[0].state else {
            panic!("established");
        };
        epochs.trigger_rekey();
        let first = rekey_version(&mut a, now);
        let challenge = udp_of(b.on_udp(ep_a, &first, now + 1));
        assert_eq!(challenge.len(), 1);
        let rebuilt = udp_of(a.on_udp(ep_b, &challenge[0].bytes, now + 2));
        let retry = rekey_cookie_echo(&rebuilt);

        if let Some(old) = duplicate.as_deref() {
            assert!(matches!(b.on_udp(ep_a, old, now + 3), DispatchOut::None));
        }
        let resp = resp_bytes(&b.on_udp(ep_a, &retry, now + 4));
        assert_eq!(resp.len(), 1, "each challenge works on its first echo");
        let next = next_conn_tag(&b);
        for d in udp_of(a.on_udp(ep_b, &resp[0], now + 5)) {
            let _ = b.on_udp(ep_a, &d.bytes, now + 6);
        }
        assert_eq!(established_tag(&b, 0), Some(next));
        assert_eq!(b.peers[0].last_accepted_init_ts, Some(ahead));
        duplicate = Some(retry);
    }
}

#[test]
fn handshake_packet_count_exact_boundary() {
    use yip_wire::fragment::FRAGMENT_HEADER_LEN;
    let limit = 100;
    let chunk = limit - FRAGMENT_HEADER_LEN;
    // (pkt_len - 1).div_ceil(chunk) == 2, whereas (pkt_len / 1).div_ceil(chunk) == 3.
    assert_eq!(super::handshake_packet_count(1 + 2 * chunk, limit), Some(2));
    assert_eq!(super::handshake_packet_count(2 + 2 * chunk, limit), Some(3));
}

#[test]
fn relayed_handshaking_retry_stays_at_base_interval_without_growth() {
    let local = generate_keypair();
    let peer_kp = generate_keypair();
    let (ek, _) =
        yip_crypto::derive_pq_keypair(&peer_kp.private, yip_crypto::PqKemAlgorithm::MlKem768);
    let peer = PeerConfig {
        public_key: peer_kp.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: Some(ek.as_bytes().to_vec()),
    };
    let (mut pm, _sent) = pm_with_mock_rdv(&local, &[peer]);
    let _ = pm.begin_handshake(0, mock_server(), true, 1_000).unwrap();
    // Case 1: pkts.len() > initial_packets, but init_refreshes() == 0 -> stays at base.
    if let PeerSessionState::Handshaking(h) = &mut pm.peers[0].state {
        h.initial_packets = 1;
    }
    let _ = pm.tick(1_000 + HANDSHAKE_RETRY_MS);
    let PeerSessionState::Handshaking(h) = &mut pm.peers[0].state else {
        panic!("still handshaking");
    };
    assert_eq!(h.hs.init_refreshes(), 0);
    assert_eq!(h.retry_ms, HANDSHAKE_RETRY_MS);

    // Case 2: init_refreshes() > 0, but pkts.len() == initial_packets -> stays at base.
    let frag_len = handshake_frag_len_for_path(pm.max_egress_len, true);
    let t_refresh = 1_000 + INIT_REFRESH_FIRST_GAP_MS;
    let _ = pm.tick(t_refresh);
    let PeerSessionState::Handshaking(h) = &mut pm.peers[0].state else {
        panic!("still handshaking after refresh");
    };
    assert!(h.hs.init_refreshes() > 0);
    let refreshed_pkts = handshake_packets(&h.init_pkt, frag_len).len();
    h.initial_packets = refreshed_pkts;
    let next_retry = h.retry_ms;
    let _ = pm.tick(t_refresh + next_retry);
    let PeerSessionState::Handshaking(h) = &pm.peers[0].state else {
        panic!("still handshaking after equal-packet retry");
    };
    assert_eq!(h.retry_ms, HANDSHAKE_RETRY_MS);
}

#[test]
fn obf_egress_clamps_only_resp_fragments_not_init_fragments() {
    let mut pm = test_peer_manager();
    pm.set_obf_psk(Some([0xABu8; 32]));
    pm.set_traffic_defense(TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: vec![1280],
        ..Default::default()
    });
    let ep: SocketAddr = "10.0.0.1:1000".parse().unwrap();
    let mut init_frag = vec![
        PacketType::HandshakeFrag as u8,
        PacketType::HandshakeInit as u8,
    ];
    init_frag.resize(64, 0x11);
    let mut resp_frag = vec![
        PacketType::HandshakeFrag as u8,
        PacketType::HandshakeResp as u8,
    ];
    resp_frag.resize(64, 0x22);
    let mut out = vec![
        EgressDatagram {
            fate: 0,
            dst: ep,
            bytes: init_frag,
            df_clear: false,
        },
        EgressDatagram {
            fate: 0,
            dst: ep,
            bytes: resp_frag,
            df_clear: false,
        },
    ];
    pm.obf_egress_by(&mut out, |_| Some(0));
    assert!(
        out[0].bytes.len() > 64 + super::handshake::REPLY_FRAGMENT_PAD_MAX + 64,
        "HandshakeInit fragment must not be clamped to REPLY_FRAGMENT_PAD_MAX: {}",
        out[0].bytes.len()
    );
    assert!(
        out[1].bytes.len() <= 64 + super::handshake::REPLY_FRAGMENT_PAD_MAX + 64,
        "HandshakeResp fragment must stay within REPLY_FRAGMENT_PAD_MAX: {}",
        out[1].bytes.len()
    );
}

/// A relayed established peer must drop a stale direct-addressed rekey Init
/// (which does not qualify for the #568 fresh relay-to-direct upgrade) without
/// issuing a cookie challenge or installing a next epoch.
#[test]
fn direct_rekey_init_for_relayed_peer_is_dropped() {
    let (mut a, mut b, ep_a, _ep_b, ..) = established_pm_pair(1_000_000);
    let orig_tag = established_tag(&b, 0).expect("established");
    let ahead = (0..3600).fold(crate::handshake::now_tai64n(), |t, _| newer_ts(t));
    b.peers[0].relay = true;
    b.peers[0].last_accepted_init_ts = Some(ahead);
    b.set_handshake_cookie_on_stale(Some(true));

    let PeerSessionState::Established(epochs) = &mut a.peers[0].state else {
        panic!("established");
    };
    epochs.trigger_rekey();
    let init = rekey_version(&mut a, 1_000);

    let out = b.on_udp(ep_a, &init, 1_001);
    assert!(
        matches!(out, DispatchOut::None),
        "stale direct rekey Init must be dropped while peer is relayed"
    );
    assert_eq!(established_tag(&b, 0), Some(orig_tag));
    assert!(
        matches!(&b.peers[0].state, PeerSessionState::Established(e) if e.next_epoch().is_none())
    );
}
