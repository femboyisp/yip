//! Per-peer transports (#565): two or three real `PeerManager`s driven
//! through their `Dispatch` impl, their UDP egress shuttled by hand and their
//! TLS streams over real loopback TCP.

use std::net::{SocketAddr, UdpSocket};

use yip_io::poll::{Dispatch, DispatchOut, EgressDatagram};

use super::testutil::*;
use super::*;
use crate::config::TransportMode;

/// A free loopback address (UDP and TCP both free at the time).
fn free_loopback() -> SocketAddr {
    for _ in 0..100 {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        if std::net::TcpListener::bind(addr).is_ok() {
            return addr;
        }
    }
    panic!("no loopback port free for both UDP and TCP in 100 tries");
}

/// One node: its manager and the endpoint its peers have for it.
struct Node {
    pm: PeerManager,
    ep: SocketAddr,
    public: [u8; 32],
    /// Inner packets this node delivered to its TUN.
    tun: Vec<Vec<u8>>,
}

/// `n` nodes, each listing every other as a static peer at its loopback
/// endpoint, with carriers bound there. No session yet.
fn mesh(n: usize) -> Vec<Node> {
    mesh_with_kem(n, yip_crypto::PqKemAlgorithm::MlKem768)
}

fn mesh_with_kem(n: usize, kem: yip_crypto::PqKemAlgorithm) -> Vec<Node> {
    let kps: Vec<_> = (0..n).map(|_| yip_crypto::generate_keypair()).collect();
    let eps: Vec<_> = (0..n).map(|_| free_loopback()).collect();
    for kp in &kps {
        peer_test_key_registry()
            .lock()
            .unwrap()
            .insert(kp.public, (kp.private, [0xAB; 32]));
    }
    (0..n)
        .map(|i| {
            let peers: Vec<PeerConfig> = (0..n)
                .filter(|&j| j != i)
                .map(|j| {
                    let (ek, _) = yip_crypto::derive_pq_keypair(&kps[j].private, kem);
                    PeerConfig {
                        public_key: kps[j].public,
                        endpoint: Some(eps[j]),
                        alias: None,
                        kem: None,
                        pq_public_key: Some(ek.as_bytes().to_vec()),
                    }
                })
                .collect();
            let mut pm = PeerManager::new(
                kps[i].private,
                kps[i].public,
                &peers,
                TunnelMode::L3Tun,
                None,
                None,
                false,
            );
            pm.set_kem(kem);
            let carriers =
                crate::carrier::Carriers::new(kps[i].public, eps[i], "www.apple.com").unwrap();
            pm.enable_carriers(carriers);
            Node {
                pm,
                ep: eps[i],
                public: kps[i].public,
                tun: Vec::new(),
            }
        })
        .collect()
}

fn collect_tun(disp: DispatchOut<'_>, tun: &mut Vec<Vec<u8>>) {
    match disp {
        DispatchOut::Tun(p) | DispatchOut::Both(p, _) => tun.push(p.to_vec()),
        DispatchOut::TunBatch(b) | DispatchOut::TunBatchThenUdp(b, _) => {
            tun.extend(b.iter().cloned());
        }
        DispatchOut::None | DispatchOut::Udp(_) => {}
    }
}

/// The poll driver, for every node at once: tick and aux (TLS sockets),
/// then deliver every UDP datagram to the node at its destination, until
/// nothing is in flight.
fn pump(nodes: &mut [Node], now_ms: &mut u64, rounds: usize) {
    for _ in 0..rounds {
        *now_ms += 10;
        let mut wire: Vec<(SocketAddr, EgressDatagram)> = Vec::new();
        for n in nodes.iter_mut() {
            let mut out = Vec::new();
            Dispatch::tick(&mut n.pm, *now_ms, &mut out);
            Dispatch::on_aux(&mut n.pm, *now_ms, &mut out);
            Dispatch::drain_tun(&mut n.pm, &mut n.tun);
            wire.extend(out.into_iter().map(|d| (n.ep, d)));
        }
        let mut hops = 0;
        while !wire.is_empty() && hops < 64 {
            hops += 1;
            let batch = std::mem::take(&mut wire);
            for (src, d) in batch {
                let Some(n) = nodes.iter_mut().find(|n| n.ep == d.dst) else {
                    continue;
                };
                let mut out = Vec::new();
                let disp = Dispatch::on_udp(&mut n.pm, src, &d.bytes, *now_ms, &mut out);
                collect_tun(disp, &mut n.tun);
                wire.extend(out.into_iter().map(|o| (n.ep, o)));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Raw datagrams each node got from a QUIC/TLS peer's address, reset.
fn take_raw_from_costume(nodes: &mut [Node]) -> u64 {
    nodes
        .iter_mut()
        .map(|n| std::mem::take(&mut n.pm.raw_from_costume))
        .sum()
}

/// Send one inner packet from `from` toward peer `to` (by index into
/// `nodes`), through `Dispatch::on_tun`, and pump until it arrives.
fn ping(nodes: &mut [Node], from: usize, to: usize, now_ms: &mut u64) -> bool {
    let dst = node_addr(&nodes[to].public);
    let pkt = ipv6_pkt_to(dst);
    let before = nodes[to].tun.len();
    for _ in 0..60 {
        let mut out = Vec::new();
        let src = nodes[from].ep;
        Dispatch::on_tun(&mut nodes[from].pm, &pkt, *now_ms, &mut out);
        Dispatch::finish_tun(&mut nodes[from].pm, *now_ms, &mut out);
        let mut wire: Vec<(SocketAddr, EgressDatagram)> =
            out.into_iter().map(|d| (src, d)).collect();
        // Deliver the burst, then pump.
        for (s, d) in wire.drain(..) {
            if let Some(n) = nodes.iter_mut().find(|n| n.ep == d.dst) {
                let mut o = Vec::new();
                let disp = Dispatch::on_udp(&mut n.pm, s, &d.bytes, *now_ms, &mut o);
                collect_tun(disp, &mut n.tun);
            }
        }
        pump(nodes, now_ms, 20);
        if nodes[to].tun[before..].contains(&pkt) {
            return true;
        }
    }
    false
}

fn idx_of(n: &Node, peer: &Node) -> usize {
    n.pm.index_of_pubkey(&peer.public).unwrap()
}

fn transport_shown(n: &Node, peer: &Node) -> String {
    n.pm.peer_stats()
        .into_iter()
        .find(|s| s.public_key == peer.public)
        .unwrap()
        .transport
}

/// Switch the A–B pair (both ends) to `t`.
fn switch(nodes: &mut [Node], a: usize, b: usize, t: TransportMode) {
    let pk_b = nodes[b].public;
    let pk_a = nodes[a].public;
    nodes[a].pm.set_peer_transport(&pk_b, t).unwrap();
    nodes[b].pm.set_peer_transport(&pk_a, t).unwrap();
}

#[test]
fn only_authenticated_inner_traffic_proves_an_accepted_quic_connection() {
    let mut nodes = mesh(2);
    nodes.sort_by_key(|n| n.public);
    let mut now_ms = 0;
    // Configure at startup so the QUIC handshake runs before the first
    // TUN packet triggers the inner handshake.
    for n in &mut nodes {
        n.pm.init_peer_transport(0, TransportMode::Quic).unwrap();
    }
    pump(&mut nodes, &mut now_ms, 20);
    let client = nodes[0].ep;
    let server = nodes[1].ep;
    let accepted = nodes[1].pm.carriers.as_ref().unwrap();
    assert!(accepted.is_up(&nodes[0].public));
    assert!(!accepted.quic_proven(client));

    // The carrier delivers the datagram, but the inner protocol drops it.
    let drops = |n: &Node| n.pm.metrics.snapshot(&[]).traffic.dropped_packets;
    let before = drops(&nodes[1]);
    nodes[0].pm.carrier_pending.push(EgressDatagram {
        dst: server,
        bytes: vec![0xff; 80],
        fate: 0,
        df_clear: false,
    });
    pump(&mut nodes, &mut now_ms, 5);
    assert_eq!(drops(&nodes[1]), before + 1);
    assert!(!nodes[1].pm.carriers.as_ref().unwrap().quic_proven(client));

    assert!(ping(&mut nodes, 0, 1, &mut now_ms));
    assert!(nodes[1].pm.carriers.as_ref().unwrap().quic_proven(client));
}

/// Two dialers behind the same NAT. Configure both routes before the
/// first dial so assigning the first socket by IP alone is ambiguous.
#[test]
fn tls_dialers_at_one_ip_keep_their_own_streams_in_both_orders() {
    for (first, second) in [(0, 1), (1, 0)] {
        let mut nodes = mesh(3);
        nodes.sort_by_key(|n| n.public);
        let mut now_ms = 0;
        let server = 2;
        if first == 1 {
            // Force a challenge before the inner sender is known.
            nodes[server].pm.set_handshake_cookie_threshold(0);
        }
        for client in [first, second] {
            let idx = idx_of(&nodes[server], &nodes[client]);
            nodes[server]
                .pm
                .init_peer_transport(idx, TransportMode::Tls)
                .unwrap();
        }
        for client in [first, second] {
            let idx = idx_of(&nodes[client], &nodes[server]);
            nodes[client]
                .pm
                .init_peer_transport(idx, TransportMode::Tls)
                .unwrap();
            // The server has the first application packet.
            assert!(ping(&mut nodes, server, client, &mut now_ms));
            assert!(ping(&mut nodes, client, server, &mut now_ms));
            if client == first {
                let c = nodes[server].pm.carriers.as_ref().unwrap();
                assert!(c.is_up(&nodes[first].public));
                assert!(!c.is_up(&nodes[second].public));
            }
        }
        let other = idx_of(&nodes[server], &nodes[second]);
        let tag = established_tag(&nodes[server].pm, other).unwrap();
        let key = nodes[server].public;
        let ep = nodes[server].ep;
        // Reconnect one client, leaving the server's routes untouched.
        let c = nodes[first].pm.carriers.as_mut().unwrap();
        let now = std::time::Instant::now();
        c.set_route(key, None, TransportMode::RawUdp, now).unwrap();
        c.set_route(key, Some(ep), TransportMode::Tls, now).unwrap();
        pump(&mut nodes, &mut now_ms, 120);
        for client in [second, first] {
            assert!(ping(&mut nodes, server, client, &mut now_ms));
            assert!(ping(&mut nodes, client, server, &mut now_ms));
        }
        for client in [first, second] {
            assert!(nodes[client]
                .pm
                .carriers
                .as_ref()
                .unwrap()
                .tls_proven(&nodes[server].public));
            assert!(nodes[server]
                .pm
                .carriers
                .as_ref()
                .unwrap()
                .tls_proven(&nodes[client].public));
        }
        assert_eq!(established_tag(&nodes[server].pm, other), Some(tag));
        assert_eq!(take_raw_from_costume(&mut nodes), 0);
    }
}

#[test]
fn a_pair_moves_udp_to_quic_to_tls_and_traffic_flows() {
    let mut nodes = mesh(2);
    let mut now_ms = 0;
    assert!(ping(&mut nodes, 0, 1, &mut now_ms), "udp");
    assert_eq!(transport_shown(&nodes[0], &nodes[1]), "Direct UDP");

    switch(&mut nodes, 0, 1, TransportMode::Quic);
    assert!(ping(&mut nodes, 0, 1, &mut now_ms), "quic, A to B");
    assert!(ping(&mut nodes, 1, 0, &mut now_ms), "quic, B to A");
    assert_eq!(transport_shown(&nodes[0], &nodes[1]), "QUIC");
    assert_eq!(transport_shown(&nodes[1], &nodes[0]), "QUIC");
    // The session is QUIC's: the pinned QUIC symbol size.
    let i = idx_of(&nodes[0], &nodes[1]);
    assert_eq!(
        nodes[0].pm.dp_symbol(i),
        (crate::carrier::QUIC_PEER_SYMBOL_SIZE, true)
    );
    // Once on QUIC, nothing raw reaches either end.
    take_raw_from_costume(&mut nodes);
    assert!(ping(&mut nodes, 0, 1, &mut now_ms));
    pump(&mut nodes, &mut now_ms, 30);
    assert_eq!(
        take_raw_from_costume(&mut nodes),
        0,
        "raw UDP while on QUIC"
    );

    switch(&mut nodes, 0, 1, TransportMode::Tls);
    assert!(ping(&mut nodes, 0, 1, &mut now_ms), "tls, A to B");
    assert!(ping(&mut nodes, 1, 0, &mut now_ms), "tls, B to A");
    assert_eq!(transport_shown(&nodes[0], &nodes[1]), "TLS");
    assert_eq!(transport_shown(&nodes[1], &nodes[0]), "TLS");
    // On TLS, nothing at all reaches the UDP socket once the QUIC
    // connections have closed.
    pump(&mut nodes, &mut now_ms, 50);
    take_raw_from_costume(&mut nodes);
    assert!(ping(&mut nodes, 0, 1, &mut now_ms));
    pump(&mut nodes, &mut now_ms, 30);
    assert_eq!(take_raw_from_costume(&mut nodes), 0, "raw UDP while on TLS");

    switch(&mut nodes, 0, 1, TransportMode::RawUdp);
    assert!(ping(&mut nodes, 0, 1, &mut now_ms), "back to udp");
    assert_eq!(transport_shown(&nodes[0], &nodes[1]), "Direct UDP");
}

#[test]
fn a_node_carries_a_udp_peer_and_a_quic_peer_at_once() {
    let mut nodes = mesh(3);
    let mut now_ms = 0;
    // A–C on QUIC; A–B stays on UDP.
    switch(&mut nodes, 0, 2, TransportMode::Quic);
    assert!(ping(&mut nodes, 0, 1, &mut now_ms), "udp peer");
    assert!(ping(&mut nodes, 0, 2, &mut now_ms), "quic peer");
    assert!(ping(&mut nodes, 1, 0, &mut now_ms), "udp peer, back");
    assert!(ping(&mut nodes, 2, 0, &mut now_ms), "quic peer, back");
    assert_eq!(transport_shown(&nodes[0], &nodes[1]), "Direct UDP");
    assert_eq!(transport_shown(&nodes[0], &nodes[2]), "QUIC");
    assert_eq!(transport_shown(&nodes[2], &nodes[0]), "QUIC");
    take_raw_from_costume(&mut nodes);
    assert!(ping(&mut nodes, 0, 2, &mut now_ms));
    assert!(ping(&mut nodes, 0, 1, &mut now_ms));
    assert_eq!(
        take_raw_from_costume(&mut nodes),
        0,
        "only QUIC between A and C"
    );
}

#[test]
fn an_unknown_peer_is_an_error() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    let err = pm
        .set_peer_transport(&[0x77; 32], TransportMode::Quic)
        .unwrap_err();
    assert_eq!(err, "unknown peer");
}

#[test]
fn a_node_without_carriers_refuses_and_says_why() {
    let mut pm = test_peer_manager();
    let pk = pm.peers[0].pubkey;
    assert_eq!(Dispatch::aux_fd(&pm), None);
    let err = pm.set_peer_transport(&pk, TransportMode::Quic).unwrap_err();
    assert!(err.contains("can't switch a peer's transport"), "{err}");
    pm.set_carriers_refusal(no_carriers::URING);
    assert_eq!(
        pm.set_peer_transport(&pk, TransportMode::Tls).unwrap_err(),
        no_carriers::URING
    );
    assert_eq!(pm.peer_transport_at(0), TransportMode::RawUdp);
    // Setting what it already is succeeds, carriers or not.
    assert!(pm.set_peer_transport(&pk, TransportMode::RawUdp).is_ok());
}

#[test]
fn adding_a_peer_installs_only_its_carrier_before_the_first_handshake() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    assert!(!pm.any_costume_peer());
    assert!(!pm.carriers_engaged());
    for (cfg, mode) in [
        (peer_cfg(2, "127.0.0.1:41002"), TransportMode::Quic),
        (peer_cfg(3, "127.0.0.1:41003"), TransportMode::Tls),
    ] {
        let pk = cfg.public_key;
        let ep = cfg.endpoint.unwrap();
        pm.add_peer_with_transport(cfg, Some(mode)).unwrap();
        let idx = pm.index_of_pubkey(&pk).unwrap();
        assert_eq!(pm.peer_transport_at(idx), mode);
        assert!(pm.peers[idx].path.is_direct_only());
        assert!(matches!(pm.peers[idx].state, PeerSessionState::Idle));
        assert!(pm.any_costume_peer());
        assert!(pm.carriers_engaged());
        let c = pm.carriers.as_ref().unwrap();
        assert_eq!(c.kind_to(ep), Some(mode));
        assert_eq!(
            c.tls_listening(),
            mode == TransportMode::Tls && pm.local_pub > pk
        );
        assert_eq!(pm.peer_transport_at(0), TransportMode::RawUdp);
    }
}

#[test]
fn a_busy_tls_port_preserves_the_session_and_rolls_back_a_peer_add() {
    let (a, b, ..) = established_pm_pair(u64::MAX);
    let (mut pm, mut dialer) = if a.local_pub > b.local_pub {
        (a, b)
    } else {
        (b, a)
    };
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = busy.local_addr().unwrap();
    pm.enable_carriers(
        crate::carrier::Carriers::new(pm.local_pub, listen, crate::config::DEFAULT_TLS_SNI)
            .unwrap(),
    );
    let pk = pm.peers[0].pubkey;
    let tag = established_tag(&pm, 0).unwrap();
    let err = pm.set_peer_transport(&pk, TransportMode::Tls).unwrap_err();
    assert!(err.contains("cannot listen"), "{err}");
    assert_eq!(established_tag(&pm, 0), Some(tag));
    assert_eq!(pm.peer_transport_at(0), TransportMode::RawUdp);

    pm.set_mdns_config(true, 100);
    let cfg = peer_cfg(0, "127.0.0.1:41002");
    let pk = cfg.public_key;
    let err = pm
        .add_peer_with_transport(cfg, Some(TransportMode::Tls))
        .unwrap_err();
    assert!(err.contains("cannot listen"), "{err}");
    assert!(pm.index_of_pubkey(&pk).is_none());
    assert!(pm.take_mdns_evicted_peers().is_empty());
    assert_eq!(pm.peer_count(), 1);
    assert!(!pm.carriers_engaged());

    // The client needs no local listener and can switch with its TCP port busy.
    dialer.enable_carriers(
        crate::carrier::Carriers::new(dialer.local_pub, listen, crate::config::DEFAULT_TLS_SNI)
            .unwrap(),
    );
    dialer
        .set_peer_transport(&pm.local_pub, TransportMode::Tls)
        .unwrap();
    assert!(!dialer.carriers.as_ref().unwrap().tls_listening());
}

#[test]
fn aux_poll_dials_quic_and_arms_the_dispatch_timer() {
    let mut nodes = mesh(2);
    // Smaller key dials, larger key waits for an Initial.
    nodes.sort_by_key(|n| n.public);
    let server_ep = nodes[1].ep;
    let pm = &mut nodes[0].pm;
    let fd = pm.carriers.as_ref().unwrap().aux_fd();
    assert_eq!(Dispatch::aux_fd(pm), Some(fd));
    assert_eq!(Dispatch::next_timeout_ms(pm, 0), None);
    pm.init_peer_transport(0, TransportMode::Quic).unwrap();
    let mut out = Vec::new();
    Dispatch::on_aux(pm, 10, &mut out);
    assert!(!out.is_empty());
    assert!(out
        .iter()
        .all(|d| d.dst == server_ep && d.bytes[0] & 0x80 != 0));
    assert_eq!(Dispatch::next_timeout_ms(pm, 10), Some(10));
}

#[test]
fn raw_datagrams_are_counted_only_from_carried_endpoints() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    pm.init_peer_transport(0, TransportMode::Quic).unwrap();
    let ep = pm.peers[0].endpoint.unwrap();
    let other = "127.0.0.1:41002".parse().unwrap();
    let mut out = Vec::new();
    for src in [ep, other, ep] {
        Dispatch::on_udp(&mut pm, src, &[0; 8], 10, &mut out);
    }
    assert_eq!(pm.raw_from_costume, 2);
}

#[test]
fn obf_cover_and_daita_refuse_quic_and_tls_per_peer() {
    for setup in 0..3 {
        let mut pm = test_peer_manager();
        pm.enable_test_carriers();
        match setup {
            0 => pm.set_obf_psk(Some([3; 32])),
            1 => pm.set_cover_traffic_ms(Some(100)),
            _ => pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
                preset: yip_obf::TrafficDefensePreset::Balanced,
                daita_profile: yip_obf::DaitaProfile::Balanced,
                ..Default::default()
            }),
        }
        let pk = pm.peers[0].pubkey;
        for t in [TransportMode::Quic, TransportMode::Tls] {
            let err = pm.set_peer_transport(&pk, t).unwrap_err();
            assert!(err.contains("mutually exclusive"), "setup {setup}: {err}");
        }
        assert_eq!(pm.peer_transport_at(0), TransportMode::RawUdp);
    }
}

#[test]
fn a_costume_peer_needs_an_endpoint() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    pm.add_peer(PeerConfig::new([0x42; 32], None)).unwrap();
    let err = pm
        .set_peer_transport(&[0x42; 32], TransportMode::Quic)
        .unwrap_err();
    assert!(err.contains("needs the peer's endpoint"), "{err}");
    // And `peer add --transport` refuses it before adding the peer.
    let err = pm
        .add_peer_with_transport(PeerConfig::new([0x43; 32], None), Some(TransportMode::Tls))
        .unwrap_err();
    assert!(err.contains("needs the peer's endpoint"), "{err}");
    assert!(pm.index_of_pubkey(&[0x43; 32]).is_none());
}

#[test]
fn a_costume_peer_is_pinned_to_its_endpoint() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    let pk = pm.peers[0].pubkey;
    let ep = pm.peers[0].endpoint.unwrap();
    pm.set_peer_transport(&pk, TransportMode::Quic).unwrap();
    assert!(pm.peers[0].path.is_direct_only());
    let elsewhere: SocketAddr = "198.51.100.9:9".parse().unwrap();
    pm.set_endpoint(0, Some(elsewhere));
    assert_eq!(pm.peers[0].endpoint, Some(ep), "roaming never moves it");
    pm.peers[0].path.on_peer_candidate(elsewhere, 0);
    assert_eq!(
        pm.peers[0].path.candidate(),
        Some(ep),
        "nor a punch candidate"
    );
    // Back on UDP it roams again.
    pm.set_peer_transport(&pk, TransportMode::RawUdp).unwrap();
    assert!(!pm.peers[0].path.is_direct_only());
    pm.set_endpoint(0, Some(elsewhere));
    assert_eq!(pm.peers[0].endpoint, Some(elsewhere));
}

#[test]
fn a_switch_rehandshakes_and_never_sends_raw_to_the_peer() {
    let (mut pm, _b, _ep_a, ep_b, _kp_a, _kp_b) = established_pm_pair(u64::MAX);
    pm.enable_test_carriers();
    let old_tag = established_tag(&pm, 0).unwrap();
    let pk = pm.peers[0].pubkey;
    pm.set_peer_transport(&pk, TransportMode::Quic).unwrap();
    assert!(
        !matches!(pm.peers[0].state, PeerSessionState::Established(_)),
        "the old session is dropped"
    );
    assert!(!pm.by_tag.contains_key(&old_tag));
    // The new Init waits for the next tick, which puts it on QUIC (no
    // connection yet: dropped); the dialer (smaller key) dials. Nothing raw
    // goes to the peer either way.
    let dials = matches!(
        crate::quic::connection_role(&pm.local_pub, &pk),
        crate::quic::ConnRole::Client
    );
    let mut out = Vec::new();
    Dispatch::tick(&mut pm, 10, &mut out);
    assert_eq!(
        !out.is_empty(),
        dials,
        "only the dialer sends (its Initial)"
    );
    // Before the connection is up only long-header (handshake) QUIC
    // packets exist, and no yip packet type has the long-header bit.
    for d in &out {
        assert_eq!(d.dst, ep_b);
        assert!(d.bytes[0] & 0x80 != 0, "only QUIC to the peer");
    }
    // TUN traffic for it is not sent raw either.
    let mut out = Vec::new();
    Dispatch::on_tun(&mut pm, &dummy_tun_pkt(), 20, &mut out);
    assert!(out.iter().all(|d| d.bytes[0] & 0x80 != 0));
}

#[test]
fn a_udp_peer_keeps_the_raw_symbol_size_and_mtu_checks() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    pm.set_data_symbol_size(1448);
    assert_eq!(pm.dp_symbol(0), (1448, false));
    assert!(pm.mtu_checks_for(0));
    let pk = pm.peers[0].pubkey;
    pm.set_peer_transport(&pk, TransportMode::Quic).unwrap();
    assert_eq!(
        pm.dp_symbol(0),
        (crate::carrier::QUIC_PEER_SYMBOL_SIZE, true)
    );
    assert!(!pm.mtu_checks_for(0));
    pm.set_peer_transport(&pk, TransportMode::Tls).unwrap();
    assert_eq!(pm.dp_symbol(0), (1448, false));
    assert!(pm.mtu_checks_for(0));
}

#[test]
fn removing_a_costume_peer_drops_its_carrier() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    let pk = pm.peers[0].pubkey;
    let ep = pm.peers[0].endpoint.unwrap();
    pm.set_peer_transport(&pk, TransportMode::Quic).unwrap();
    assert_eq!(
        pm.carriers.as_ref().unwrap().kind_to(ep),
        Some(TransportMode::Quic)
    );
    // The switch's Init cannot escape over raw UDP after teardown.
    pm.carrier_pending.push(EgressDatagram {
        dst: ep,
        bytes: vec![1],
        fate: 0,
        df_clear: false,
    });
    pm.remove_peer(&pk).unwrap();
    assert!(pm.carrier_pending.is_empty());
    assert_eq!(pm.carriers.as_ref().unwrap().kind_to(ep), None);
    assert!(!pm.carriers.as_ref().unwrap().quic_accepting());
}

#[test]
fn status_on_a_node_wide_quic_node_is_quic_not_direct_udp() {
    let (mut a, _b, _ep_a, _ep_b, _kp_a, _kp_b) = established_pm_pair(u64::MAX);
    // `run_quic` says so; the session above completed "over" it.
    a.set_transport_mode(TransportMode::Quic);
    a.peers[0].path_transport = Some(TransportMode::Quic);
    assert_eq!(a.peer_stats()[0].transport, "QUIC");
    // A node-wide QUIC peer with no session shows none, not "Direct UDP".
    a.drop_session(0, 0);
    assert_eq!(a.peer_stats()[0].transport, "None");
}

/// Apply already parsed peer blocks through the same path as a live reload.
fn reload_carriers(pm: &mut PeerManager, peers: &[([u8; 32], SocketAddr, TransportMode)]) {
    use crate::config::{hex_encode, Config};
    use std::fmt::Write;
    let mut text = format!(
        "device=yip0\nlisten=127.0.0.1:443\nlocal_private={}\nlocal_public={}\n",
        hex_encode(&pm.local_priv),
        hex_encode(&pm.local_pub),
    );
    for (pk, ep, mode) in peers {
        writeln!(
            text,
            "[peer]\npublic_key={}\nendpoint={ep}\ntransport={}",
            hex_encode(pk),
            mode.as_str()
        )
        .unwrap();
    }
    let config = Config::parse(&text).unwrap();
    let report = pm.apply_reload("yipd.conf".into(), &config, Vec::new(), Vec::new());
    assert!(report.skipped.is_empty(), "{report:?}");
    assert_eq!(report.updated_peers, peers.len(), "{report:?}");
}

#[test]
fn reload_restarts_a_carried_handshake_without_losing_its_queued_packet() {
    let mut nodes = mesh(2);
    nodes.sort_by_key(|n| n.public);
    let pk = nodes[1].public;
    let new = nodes[1].ep;
    let old = "192.0.2.99:1234".parse().unwrap();
    nodes[1]
        .pm
        .init_peer_transport(0, TransportMode::Quic)
        .unwrap();
    let pm = &mut nodes[0].pm;
    pm.point_at_configured_endpoint(0, old);
    pm.set_peer_transport(&pk, TransportMode::Quic).unwrap();
    let PeerSessionState::Handshaking(h) = &pm.peers[0].state else {
        panic!("expected the switch to start the handshake");
    };
    let old_init = h.init_pkt.clone();
    let packet = ipv6_pkt_to(node_addr(&pk));
    let mut out = Vec::new();
    Dispatch::on_tun(pm, &packet, 0, &mut out);
    assert!(out.is_empty());
    assert!(pm.carrier_pending.iter().any(|d| d.dst == old));

    reload_carriers(pm, &[(pk, new, TransportMode::Quic)]);
    let PeerSessionState::Handshaking(h) = &pm.peers[0].state else {
        panic!("expected an in-flight handshake on the new route");
    };
    assert_eq!(h.target, new);
    assert_ne!(h.init_pkt, old_init);
    assert!(!pm.carrier_pending.is_empty());
    assert!(pm.carrier_pending.iter().all(|d| d.dst == new));
    assert_eq!(pm.peers[0].pending_tun, std::slice::from_ref(&packet));
    // Inspect the retry before carrier encapsulation. No other TUN packet
    // arrives to restart the handshake or drain the original packet.
    let mut now_ms = HANDSHAKE_RETRY_MS;
    let retry = pm.tick(now_ms).expect("handshake retry");
    assert!(retry.iter().all(|d| d.dst == new));
    pump(&mut nodes, &mut now_ms, 125);
    assert_eq!(nodes[1].tun, [packet]);
    assert_eq!(transport_shown(&nodes[0], &nodes[1]), "QUIC");
    assert_eq!(take_raw_from_costume(&mut nodes), 0);
}

#[test]
fn reload_swaps_two_endpoints_in_either_config_order() {
    for mode in [TransportMode::Tls, TransportMode::RawUdp] {
        for reverse in [false, true] {
            let mut nodes = mesh(3);
            let quic = nodes[1].public;
            let other = nodes[2].public;
            let first = nodes[1].ep;
            let second = nodes[2].ep;
            let pm = &mut nodes[0].pm;
            pm.set_peer_transport(&quic, TransportMode::Quic).unwrap();
            if mode == TransportMode::RawUdp {
                pm.begin_handshake(1, second, false, 0).unwrap();
            } else {
                pm.set_peer_transport(&other, mode).unwrap();
            }
            let mut peers = [(quic, second, TransportMode::Quic), (other, first, mode)];
            if reverse {
                peers.reverse();
            }
            reload_carriers(pm, &peers);
            let carriers = pm.carriers.as_ref().unwrap();
            for (pk, endpoint, mode) in peers {
                assert_eq!(
                    carriers.kind_to(endpoint),
                    mode.is_costume().then_some(mode)
                );
                let peer = &pm.peers[pm.index_of_pubkey(&pk).unwrap()];
                let PeerSessionState::Handshaking(h) = &peer.state else {
                    panic!("expected an in-flight handshake");
                };
                assert_eq!(h.target, endpoint);
                assert!(pm.carrier_pending.iter().any(|d| d.dst == endpoint));
            }
            pm.remove_peer(&other).unwrap();
            let carriers = pm.carriers.as_ref().unwrap();
            assert_eq!(carriers.kind_to(first), None);
            assert_eq!(carriers.kind_to(second), Some(TransportMode::Quic));
        }
    }
}

#[test]
fn mixed_quic_large_init_and_retry_respect_the_datagram_limit() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use yip_membership::cert::cert_signing_body;

    let mut nodes = mesh_with_kem(3, yip_crypto::PqKemAlgorithm::MlKem1024);
    let mut now = 0;
    let idx = idx_of(&nodes[0], &nodes[1]);
    let other = idx_of(&nodes[0], &nodes[2]);
    let dst = nodes[1].ep;
    let udp = nodes[2].ep;
    let pm = &mut nodes[0].pm;
    pm.init_peer_transport(idx, TransportMode::Quic).unwrap();
    let ca = test_ca();
    let sign = SigningKey::from_bytes(&[233; 32]);
    let mut cert = mk_cert(&ca, pm.local_pub, sign.verifying_key().to_bytes());
    cert.tags
        .push((yip_membership::TAG_PQ_ENCAPS_KEY, vec![0x42; 1568]));
    cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
    pm.membership = Some(Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        cert,
        sign.to_bytes(),
        empty_roots(),
        vec![dst],
    ));
    let check = |dgs: &[EgressDatagram], dst, size| {
        let mut r = yip_wire::fragment::HandshakeReassembler::new();
        let mut complete = None;
        for dg in dgs.iter().filter(|d| d.dst == dst) {
            assert!(
                dg.bytes.len() <= size,
                "fragment too large: {} > {size}",
                dg.bytes.len()
            );
            if let Some(whole) = r.process_datagram_from(None, &dg.bytes).unwrap() {
                complete = Some(whole);
            }
        }
        let bytes = complete.expect("all fragments arrived");
        assert!(bytes.len() > 3000);
        bytes
    };
    let quic = pm.begin_handshake(idx, dst, false, now).unwrap();
    let expected = |pm: &PeerManager, i: usize| {
        let PeerSessionState::Handshaking(h) = &pm.peers[i].state else {
            panic!("expected a pending handshake");
        };
        h.init_pkt.clone()
    };
    let quic_init = expected(pm, idx);
    assert_eq!(check(&quic, dst, 1162), quic_init);
    let raw = pm.begin_handshake(other, udp, false, now).unwrap();
    assert_eq!(raw[0].bytes.len(), 1400, "UDP remains independent");
    let raw_init = expected(pm, other);
    assert_eq!(check(&raw, udp, 1400), raw_init);
    now += HANDSHAKE_RETRY_MS + 1;
    let retried = pm.tick(now).unwrap();
    assert_eq!(check(retried, dst, 1162), quic_init);
    assert_eq!(check(retried, udp, 1400), raw_init);
}

#[test]
fn mixed_quic_routes_a_translated_client_and_its_cookie_on_quic() {
    let mut nodes = mesh_with_kem(2, yip_crypto::PqKemAlgorithm::MlKem1024);
    nodes.sort_by_key(|n| n.public);
    let mut now = 0;
    for n in &mut nodes {
        n.pm.init_peer_transport(0, TransportMode::Quic).unwrap();
    }
    // The accepting peer knows the configured port, but the client's
    // packets and all QUIC replies travel through a different NAT port.
    let configured = nodes[0].ep;
    let translated = SocketAddr::from(([127, 0, 0, 1], 12001));
    nodes[0].ep = translated;
    nodes[1].pm.set_handshake_cookie_threshold(0);
    pump(&mut nodes, &mut now, 25);
    assert!(!nodes[1]
        .pm
        .carriers
        .as_ref()
        .unwrap()
        .quic_proven(translated));
    assert!(ping(&mut nodes, 0, 1, &mut now));
    assert!(ping(&mut nodes, 1, 0, &mut now));
    assert_eq!(nodes[1].pm.peers[0].endpoint, Some(configured));
    let c = nodes[1].pm.carriers.as_ref().unwrap();
    assert!(c.quic_proven(translated));
    assert!(c.is_up(&nodes[0].public));
    assert_eq!(take_raw_from_costume(&mut nodes), 0, "including the cookie");
    let before = established_tag(&nodes[1].pm, 0).unwrap();
    // The accepting side must be able to initiate a fresh flight too.
    nodes[1].pm.peers[0]
        .state
        .as_established_mut()
        .unwrap()
        .trigger_rekey();
    pump(&mut nodes, &mut now, 60);
    assert_ne!(established_tag(&nodes[1].pm, 0).unwrap(), before);
    assert!(ping(&mut nodes, 1, 0, &mut now));
    assert_eq!(take_raw_from_costume(&mut nodes), 0);
    let client = nodes[0].public;
    nodes[1].pm.remove_peer(&client).unwrap();
    assert!(!nodes[1].pm.carriers.as_ref().unwrap().is_up(&client));
}

#[test]
fn reload_wraps_a_raw_peers_restarted_handshake_once() {
    let mut nodes = mesh(2);
    let pk = nodes[1].public;
    let old = nodes[1].ep;
    let new = "192.0.2.99:1234".parse().unwrap();
    let pm = &mut nodes[0].pm;
    let psk = [0xab; 32];
    pm.set_obf_psk(Some(psk));
    pm.begin_handshake(0, old, false, 0).unwrap();
    reload_carriers(pm, &[(pk, new, TransportMode::RawUdp)]);
    let mut out = Vec::new();
    Dispatch::on_aux(pm, 1, &mut out);
    let key = yip_obf::derive_key(&psk);
    let PeerSessionState::Handshaking(h) = &pm.peers[0].state else {
        panic!("expected a new direct handshake");
    };
    assert_eq!(h.target, new);
    let mut init = Vec::new();
    for dg in out {
        assert_eq!(dg.dst, new);
        let (kind, body) = yip_obf::deobfuscate(&key, &dg.bytes).unwrap();
        if kind != yip_obf::JUNK_TYPE {
            init.push(kind);
            init.extend_from_slice(&body);
        }
    }
    assert_eq!(init, h.init_pkt);
}

#[test]
fn reloading_a_direct_address_leaves_a_relay_handshake_alone() {
    let peer = peer_cfg(9, "192.0.2.1:1234");
    let pk = peer.public_key;
    let (mut pm, _) = pm_with_mock_rdv(&yip_crypto::generate_keypair(), &[peer]);
    pm.enable_test_carriers();
    pm.begin_handshake(0, mock_server(), true, 0).unwrap();
    let new = "192.0.2.2:1234".parse().unwrap();
    reload_carriers(&mut pm, &[(pk, new, TransportMode::RawUdp)]);
    let PeerSessionState::Handshaking(h) = &pm.peers[0].state else {
        panic!("expected the relay handshake");
    };
    assert!(h.via_relay);
    assert_eq!(h.target, mock_server());
    assert!(pm.carrier_pending.is_empty());
}

#[test]
fn live_add_and_transport_switch_require_distinct_carrier_endpoints() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    let other = peer_cfg(2, "10.0.0.1:1000");
    let key = pm.peers[0].pubkey;
    let err = pm
        .add_peer_with_transport(other.clone(), Some(TransportMode::Quic))
        .unwrap_err();
    assert!(err.contains("duplicate peer endpoint"));
    assert_eq!(pm.peers.len(), 1);
    pm.add_peer_with_transport(other.clone(), None).unwrap();
    let err = pm.set_peer_transport(&key, TransportMode::Tls).unwrap_err();
    assert!(err.contains("duplicate peer endpoint"));
    assert!(!pm.carriers_engaged());
    pm.remove_peer(&other.public_key).unwrap();
    pm.set_peer_transport(&key, TransportMode::Quic).unwrap();
    let err = pm.add_peer_with_transport(other, None).unwrap_err();
    assert!(err.contains("duplicate peer endpoint"));
    assert_eq!(pm.peers.len(), 1);
    assert_eq!(pm.peer_transport_at(0), TransportMode::Quic);
}

#[test]
fn a_carried_peer_cannot_start_or_move_a_session_over_raw_udp() {
    for transport in [TransportMode::Quic, TransportMode::Tls] {
        let mut nodes = mesh(2);
        let configured = nodes[0].ep;
        let other = SocketAddr::from(([127, 0, 0, 1], 12009));
        let remote = nodes[1].ep;
        let init = nodes[0].pm.begin_handshake(0, remote, false, 0).unwrap();
        let pm = &mut nodes[1].pm;
        pm.init_peer_transport(0, transport).unwrap();
        pm.peers[0].pending_tun.push(dummy_tun_pkt());
        let mut out = Vec::new();
        for src in [other, configured] {
            for dg in &init {
                let disp = Dispatch::on_udp(pm, src, &dg.bytes, 1, &mut out);
                assert!(matches!(disp, DispatchOut::None));
                assert!(out.is_empty());
            }
        }
        assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
        assert!(pm.peers[0].last_seen_init_ts.is_none());
        assert_eq!(pm.peers[0].pending_tun.len(), 1);
        assert!(pm.begin_handshake(0, other, false, 2).is_none());
        assert!(pm.begin_handshake(0, configured, true, 2).is_none());
        assert_eq!(pm.peers[0].endpoint, Some(configured));
    }
}

#[test]
fn carried_data_only_opens_on_its_carrier_and_roaming_keeps_the_session_pinned() {
    for transport in [TransportMode::Quic, TransportMode::Tls] {
        let (mut a, mut b, configured, _, client, _) = established_pm_pair(u64::MAX);
        let other = SocketAddr::from(([127, 0, 0, 1], 12010));
        b.enable_test_carriers();
        b.init_peer_transport(0, transport).unwrap();
        let packet = a.on_tun(&dummy_tun_pkt(), 3)[0].bytes.clone();
        for src in [configured, other] {
            assert!(matches!(b.on_udp(src, &packet, 4), DispatchOut::None));
            assert!(b.take_proven_sender().is_none());
        }
        // Rejected packets must not advance the inner replay window.
        b.ingress_carrier = transport;
        b.on_udp(configured, &packet, 5);
        assert_eq!(b.take_proven_sender(), Some(client.public));
        b.heard_from(0, other, None, 6);
        b.heard_data(0, other, 6);
        b.roam_to(0, other, 6);
        b.follow_roam(&client.public, other);
        b.bind_peer_endpoint(&client.public, other);
        assert!(!b.peers[0].roam.pending());
        assert_eq!(b.peers[0].endpoint, Some(configured));
        let PeerSessionState::Established(epochs) = &b.peers[0].state else {
            panic!("session lost");
        };
        assert_eq!(epochs.current().peer_addr(), configured);
    }
}

#[test]
fn udp_roaming_and_pending_challenges_respect_carrier_routes() {
    let mut nodes = mesh(3);
    let carried = nodes[1].ep;
    let raw = nodes[2].ep;
    let pm = &mut nodes[0].pm;
    pm.heard_from(0, raw, None, 1);
    assert!(pm.peers[0].roam.pending());
    let peer = pm.peers[0].pubkey;
    pm.set_peer_transport(&peer, TransportMode::Quic).unwrap();
    assert!(!pm.peers[0].roam.pending());
    pm.heard_from(1, carried, None, 2);
    pm.roam_to(1, carried, 2);
    assert_eq!(pm.peers[1].endpoint, Some(raw));
    assert!(!pm.peers[1].roam.pending());
}

#[test]
fn raw_candidates_cannot_claim_a_carrier_even_through_mapped_ipv4() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    let alias = peer_cfg(2, "[::ffff:10.0.0.1]:1000");
    let ep = alias.endpoint.unwrap();
    let key = pm.peers[0].pubkey;
    pm.add_peer(alias.clone()).unwrap();
    assert!(pm.set_peer_transport(&key, TransportMode::Quic).is_err());
    pm.remove_peer(&alias.public_key).unwrap();
    pm.set_peer_transport(&key, TransportMode::Quic).unwrap();
    assert!(pm.add_peer(alias.clone()).is_err());
    assert!(pm.add_peer_with_transport(alias.clone(), None).is_err());

    let allowed = "192.0.2.99:444".parse().unwrap();
    pm.admit_member(alias.public_key, vec![ep, allowed], 0);
    assert_eq!(pm.peers[1].endpoint, Some(allowed));
    assert!(pm.begin_handshake(1, ep, false, 0).is_none());
    pm.begin_handshake(1, allowed, false, 0).unwrap();
    // The candidate list could have been populated before the switch.
    pm.dial_candidates
        .insert(alias.public_key, vec![allowed, ep]);
    pm.tick(HANDSHAKE_RETRY_MS);
    let PeerSessionState::Handshaking(h) = &pm.peers[1].state else {
        panic!("expected a direct handshake");
    };
    assert_eq!(h.target, allowed);
    assert_eq!(pm.peers[1].endpoint, Some(allowed));
}

#[test]
fn failed_tls_setup_does_not_publish_or_evict_a_peer() {
    let mut pm = test_peer_manager();
    pm.enable_test_carriers();
    pm.set_mdns_config(true, 100);
    let mut invalid = peer_cfg(2, "192.0.2.2:443");
    invalid.public_key = pm.local_pub;
    let err = pm
        .add_peer_with_transport(invalid, Some(TransportMode::Tls))
        .unwrap_err();
    assert!(err.contains("local_public"), "{err}");
    assert!(pm.take_mdns_evicted_peers().is_empty());
    assert_eq!(pm.peer_count(), 1);
    assert!(!pm.carriers_engaged());
}

#[test]
fn adding_a_peer_late_gives_it_a_full_direct_window() {
    let mut pm = test_peer_manager();
    pm.last_tick_ms = 60_000;
    pm.add_peer(peer_cfg(2, "192.0.2.2:443")).unwrap();
    let ep = pm.peers[1].endpoint.unwrap();
    assert_eq!(
        pm.peers[1].path.advance(pm.last_tick_ms),
        PathAction::Probe(ep)
    );
}

#[test]
fn dial_candidates_rotate_by_modulo_on_first_retry() {
    let mut pm = test_peer_manager();
    let ep0: SocketAddr = "192.0.2.10:444".parse().unwrap();
    let ep1: SocketAddr = "192.0.2.11:444".parse().unwrap();
    let key = [42u8; 32];
    pm.admit_member(key, vec![ep0, ep1], 0);
    let idx = pm.index_of_pubkey(&key).unwrap();
    pm.begin_handshake(idx, ep0, false, 0).unwrap();
    pm.dial_candidates.insert(key, vec![ep0, ep1]);
    // On retry 1, `1 % 2 == 1` picks `ep1` (whereas `1 / 2 == 0` stays on `ep0`).
    pm.tick(HANDSHAKE_RETRY_MS);
    let PeerSessionState::Handshaking(h) = &pm.peers[idx].state else {
        panic!("expected a direct handshake");
    };
    assert_eq!(h.target, ep1);
}

#[test]
fn raw_udp_peer_with_carriers_keeps_ingress_src_in_dataplane() {
    let mut nodes = mesh(2);
    nodes[1].pm.enable_test_carriers();
    let alt_src: SocketAddr = "198.51.100.77:5555".parse().unwrap();
    let ep1 = nodes[1].ep;
    let init = nodes[0].pm.begin_handshake(0, ep1, false, 1_000).unwrap();
    let out = nodes[1].pm.on_udp(alt_src, &init[0].bytes, 1_001);
    assert!(!matches!(out, DispatchOut::None));
    let PeerSessionState::Established(epochs) = &nodes[1].pm.peers[0].state else {
        panic!("expected established session");
    };
    assert_eq!(epochs.current().peer_addr(), alt_src);
}

#[test]
fn unconfigured_member_init_rejected_on_costume_carrier_but_admitted_on_raw_udp() {
    use ed25519_dalek::SigningKey;
    use yip_crypto::generate_keypair;

    let ca = test_ca();
    let local_kp = generate_keypair();
    let local_sign = SigningKey::from_bytes(&[201; 32]);
    let local_cert = mk_cert(&ca, local_kp.public, local_sign.verifying_key().to_bytes());
    let mut pm = PeerManager::new(
        local_kp.private,
        local_kp.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm.enable_test_carriers();
    pm.membership = Some(Membership::new(
        vec![ca.verifying_key().to_bytes()],
        TEST_NET,
        local_cert,
        local_sign.to_bytes(),
        empty_roots(),
        vec![],
    ));

    let member_kp = generate_keypair();
    let member_sign = SigningKey::from_bytes(&[202; 32]);
    let member_cert = mk_cert(
        &ca,
        member_kp.public,
        member_sign.verifying_key().to_bytes(),
    );
    let mut cert_bytes = Vec::new();
    member_cert.encode(&mut cert_bytes);
    let payload = crate::handshake::frame_init_payload(&cert_bytes);
    let (_hs, init) = crate::handshake::HandshakeState::start_initiator(
        &member_kp.private,
        &local_kp.public,
        &payload,
    )
    .unwrap();
    let src: SocketAddr = "198.51.100.88:443".parse().unwrap();

    // Over a costume carrier (TLS), an unconfigured member must be dropped.
    pm.ingress_carrier = TransportMode::Tls;
    let out = pm.on_udp(src, &init, 1_000);
    assert!(matches!(out, DispatchOut::None));
    assert!(pm.index_of_pubkey(&member_kp.public).is_none());

    // Over raw UDP, the same cert-bearing Init must admit the member.
    pm.ingress_carrier = TransportMode::RawUdp;
    let out = pm.on_udp(src, &init, 1_001);
    assert!(!matches!(out, DispatchOut::None));
    assert!(pm.index_of_pubkey(&member_kp.public).is_some());
}

#[test]
fn deliver_pending_tls_rewrites_reply_dst_from_ephemeral_to_peer_endpoint() {
    let mut nodes = mesh(2);
    nodes.sort_by_key(|n| n.public);
    let client = 0;
    let server = 1;
    let client_ep = nodes[client].ep;

    let s_idx = idx_of(&nodes[server], &nodes[client]);
    nodes[server]
        .pm
        .init_peer_transport(s_idx, TransportMode::Tls)
        .unwrap();
    let c_idx = idx_of(&nodes[client], &nodes[server]);
    nodes[client]
        .pm
        .init_peer_transport(c_idx, TransportMode::Tls)
        .unwrap();

    // Drive client dial + server TLS accept until `deliver_pending_tls` receives
    // the client's HandshakeInit and emits HandshakeResp.
    let mut now_ms = 1_000u64;
    let mut saw_rewritten_reply = false;
    for _ in 0..200 {
        let mut client_out = Vec::new();
        nodes[client].pm.carrier_poll(now_ms, &mut client_out);

        let mut wire = Vec::new();
        if let Some(c) = nodes[server].pm.carriers.as_mut() {
            c.poll(std::time::Instant::now(), &mut wire);
        }
        let mut server_out = Vec::new();
        let mut server_tun = Vec::new();
        nodes[server]
            .pm
            .deliver_pending_tls(now_ms, &mut server_out, &mut server_tun);
        if !server_out.is_empty() {
            assert!(
                server_out.iter().all(|dg| dg.dst == client_ep),
                "expected reply dst rewritten from ephemeral TCP port to {client_ep}, got {server_out:?}"
            );
            saw_rewritten_reply = true;
            break;
        }
        now_ms += 10;
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        saw_rewritten_reply,
        "server never received pending TLS HandshakeInit"
    );
}
