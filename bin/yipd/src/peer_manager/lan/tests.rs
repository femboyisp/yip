use super::*;
use crate::nat::{Filtering, Mapping, NatResult, NatType};
use crate::peer_manager::nat::tests::{mesh_pair, relayed_session};
use crate::peer_manager::testutil::*;
use yip_rendezvous::{decode, Message};

const PUBLIC: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 32);
const OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 2);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 3);
const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

fn iface(ip: Ipv4Addr) -> LocalInterfaceInfo {
    LocalInterfaceInfo {
        name: "lan".to_string(),
        index: 1,
        is_up: true,
        is_loopback: false,
        is_point_to_point: false,
        supports_multicast: true,
        ipv4: Some((ip, MASK)),
        ipv6_link_local: None,
        all_addrs: vec![ip.into()],
    }
}

fn reply(addrs: &[Ipv4Addr]) -> Vec<u8> {
    let mut out = 443u16.to_be_bytes().to_vec();
    for ip in addrs {
        out.extend_from_slice(&ip.octets());
    }
    out
}

#[test]
fn only_attached_lan_interfaces_offer_addresses() {
    let mut cert = mk_cert(&test_ca(), [1; 32], [2; 32]);
    cert.set_node_ipv4(OTHER, 24);
    cert.set_advertised_routes_v4(&[(Ipv4Addr::new(10, 0, 0, 0), 8)]);
    let ifaces = [
        iface(OWN),
        iface(PUBLIC),
        iface(OTHER),
        iface(Ipv4Addr::new(10, 100, 0, 3)),
        LocalInterfaceInfo {
            is_up: false,
            ..iface(OWN)
        },
        LocalInterfaceInfo {
            is_loopback: true,
            ..iface(OWN)
        },
        LocalInterfaceInfo {
            is_point_to_point: true,
            ..iface(OWN)
        },
        LocalInterfaceInfo {
            ipv4: None,
            ..iface(OWN)
        },
        LocalInterfaceInfo {
            ipv4: Some((OWN, Ipv4Addr::UNSPECIFIED)),
            ..iface(OWN)
        },
    ];
    assert_eq!(
        interfaces(&ifaces, &cert).collect::<Vec<_>>(),
        [(OWN, MASK)]
    );
}

#[test]
fn only_one_in_subnet_unicast_target_from_a_bounded_reply() {
    let cert = mk_cert(&test_ca(), [1; 32], [2; 32]);
    let mut local = iface(OWN);
    let secondary = Ipv4Addr::new(192, 168, 10, 4);
    local.all_addrs.push(secondary.into());
    let pick = |bytes: &[u8]| target(bytes, std::slice::from_ref(&local), &cert);
    let dst = Some(SocketAddr::new(OTHER.into(), 443));
    assert_eq!(pick(&reply(&[OTHER])), dst);
    assert_eq!(pick(&reply(&[OWN, secondary, PUBLIC, OTHER])), dst);
    assert_eq!(pick(&reply(&[OTHER; 5])), None);
    for ip in [
        OWN,
        secondary,
        PUBLIC,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(192, 168, 11, 3),
        Ipv4Addr::new(192, 168, 10, 0),
        Ipv4Addr::new(192, 168, 10, 255),
    ] {
        assert_eq!(pick(&reply(&[ip])), None, "{ip}");
    }
    for bytes in [
        &[][..],
        &[1],
        &[1, 2],
        &[0, 0, 192, 168, 10, 3],
        &[1, 2, 192, 168, 10, 3, 5],
    ] {
        assert_eq!(pick(bytes), None);
    }
    // Even a broad interface mask cannot make a public address a LAN target.
    let mut wide = iface(OWN);
    wide.ipv4 = Some((OWN, Ipv4Addr::new(255, 0, 0, 0)));
    assert_eq!(
        target(&reply(&[Ipv4Addr::new(192, 0, 2, 8)]), &[wide], &cert),
        None
    );
}

#[test]
fn exchange_budget_limits_each_direction() {
    let mut lan = LanExchange::default();
    assert!(lan.take_send(0));
    assert!(!lan.take_send(RETRY_MS - 1));
    assert!(lan.take_send(RETRY_MS));
    assert!(lan.take_send(RETRY_MS * 2));
    assert!(!lan.take_send(RETRY_MS * 3));
    assert_eq!(lan.sends, 3);
    let mut finished = LanExchange {
        done: true,
        ..Default::default()
    };
    assert!(!finished.take_send(0));
}

fn behind_nat(pm: &mut PeerManager, public: Ipv4Addr, now: u64) {
    pm.listen_port = 443;
    pm.nat.prober.set_server(Some(mock_server()), now);
    pm.nat.prober.set_result_for_test(NatResult {
        nat_type: NatType::PortRestricted,
        mapping: Mapping::EndpointIndependent,
        filtering: Filtering::AddressAndPortDependent,
        mapped: Some(SocketAddr::new(public.into(), 41000)),
        observations: vec![],
        port_delta: None,
        predictable: false,
        provisional: false,
        reason: None,
        at_ms: now,
    });
    pm.nat_note_seen(0, mock_server(), SocketAddr::new(public.into(), 42000), now);
    pm.tick_egress.clear();
}

fn pair() -> (PeerManager, PeerManager, u64) {
    let ca = test_ca();
    let (mut a, mut b, small, large) = mesh_pair(&ca, &ca);
    let now = relayed_session(&mut a, &mut b, &small, &large);
    behind_nat(&mut a, PUBLIC, now);
    behind_nat(&mut b, PUBLIC, now);
    (a, b, now)
}

#[test]
fn matching_fresh_primary_relay_observations_and_an_admitted_session_are_required() {
    let (mut a, _, now) = pair();
    let pk = a.peers[0].pubkey;
    assert_eq!(a.shared_public_ip(0, now), Some(PUBLIC));
    let expiry = now + crate::peer_manager::nat::PEER_NAT_TTL_MS;
    assert_eq!(a.shared_public_ip(0, expiry - 1), Some(PUBLIC));
    assert_eq!(a.shared_public_ip(0, expiry), None);
    a.set_lan_discovery(false);
    assert_eq!(a.shared_public_ip(0, now), None);
    a.set_lan_discovery(true);
    a.relay_only = true;
    assert_eq!(a.shared_public_ip(0, now), None);
    a.relay_only = false;
    a.peers[0].relay = false;
    assert_eq!(a.shared_public_ip(0, now), None);
    a.peers[0].relay = true;
    a.listen_ip = OWN.into();
    assert_eq!(a.shared_public_ip(0, now), None);
    a.listen_ip = Ipv4Addr::UNSPECIFIED.into();
    a.listen_port = 0;
    assert_eq!(a.shared_public_ip(0, now), None);
    a.listen_port = 443;
    let membership = a.membership.take();
    assert_eq!(a.shared_public_ip(0, now), None);
    a.membership = membership;
    let state = std::mem::replace(&mut a.peers[0].state, PeerSessionState::Idle);
    assert_eq!(a.shared_public_ip(0, now), None);
    a.peers[0].state = state;
    a.peers[0].admitted_cert_not_after = Some(now_secs());
    assert_eq!(a.shared_public_ip(0, now), None);
    a.peers[0].admitted_cert_not_after = None;
    assert_eq!(a.shared_public_ip(0, now), None);
    a.peers[0].admitted_cert_not_after = Some(u64::MAX);
    assert_eq!(a.shared_public_ip(0, now), Some(PUBLIC));
    a.nat_note_seen(
        0,
        mock_server2(),
        SocketAddr::new(PUBLIC.into(), 42000),
        now,
    );
    assert_eq!(a.shared_public_ip(0, now), None);
    a.nat_note_seen(0, mock_server(), "203.0.113.44:42000".parse().unwrap(), now);
    assert_eq!(a.shared_public_ip(0, now), None);
    behind_nat(&mut a, OWN, now);
    a.nat.peers.get_mut(&pk).unwrap().seen = Some(SocketAddr::new(OWN.into(), 42000));
    assert_eq!(a.shared_public_ip(0, now), None);
}

fn relay_payload(d: &EgressDatagram) -> Vec<u8> {
    assert_eq!(d.dst, mock_server());
    let Some(Message::RelaySend { payload, .. }) = decode(&d.bytes) else {
        panic!("expected a relayed frame")
    };
    payload
}

#[test]
fn only_encrypted_requests_received_over_the_relay_are_answered() {
    let (mut a, mut b, now) = pair();
    a.request_lan_hint(0, now);
    let packet = relay_payload(a.tick_egress.first().unwrap());
    let pk = a.local_pub;
    b.process_encrypted_control(0, &packet, now, false);
    assert_eq!(b.nat.peers[&pk].lan.sends, 0);
    a.request_lan_hint(0, now + RETRY_MS);
    let retry = relay_payload(a.tick_egress.last().unwrap());
    b.process_encrypted_control(0, &retry, now + RETRY_MS, true);
    assert_eq!(b.nat.peers[&pk].lan.sends, 1);
    b.process_encrypted_control(0, &retry, now + RETRY_MS * 2, true);
    assert_eq!(b.nat.peers[&pk].lan.sends, 1);
}

#[test]
fn the_smaller_key_requests_one_hint_and_attempts_one_direct_upgrade() {
    let (mut a, mut b, now) = pair();
    let request = PUBLIC.octets();
    let wire = [request.to_vec(), reply(&[OTHER])].concat();
    let none = || panic!("must not enumerate local interfaces");
    assert!(matches!(
        a.on_lan_hint(0, &wire, now, none),
        DispatchOut::None
    ));
    b.request_lan_hint(0, now);
    assert!(b.tick_egress.is_empty());
    assert!(matches!(
        b.on_lan_hint(0, &wire, now, none),
        DispatchOut::None
    ));
    assert!(matches!(
        b.on_lan_hint(0, &[1, 2, 3, 4], now, none),
        DispatchOut::None
    ));
    assert!(matches!(
        b.on_lan_hint(0, &request, now, || Ok(vec![])),
        DispatchOut::None
    ));
    assert!(matches!(
        b.on_lan_hint(0, &request, now + 1, none),
        DispatchOut::None
    ));
    a.request_lan_hint(0, now);
    assert_eq!(a.tick_egress.len(), 1);
    assert!(matches!(
        a.on_lan_hint(0, &request, now, none),
        DispatchOut::None
    ));
    let DispatchOut::Udp(d) =
        b.on_lan_hint(0, &request, now + RETRY_MS, || Ok(vec![iface(OTHER); 5]))
    else {
        panic!("expected reply")
    };
    let encrypted = relay_payload(&d[0]);
    let (kind, bytes) = a.peers[0]
        .state
        .as_established_mut()
        .unwrap()
        .inbound_open_control(&encrypted, now + RETRY_MS)
        .unwrap();
    assert_eq!(kind, crate::control_codec::INNER_TYPE_LAN);
    assert_eq!(bytes, [request.to_vec(), reply(&[OTHER; 4])].concat());
    let tag = established_tag(&a, 0);
    let DispatchOut::Udp(first) = a.on_lan_hint(0, &bytes, now + RETRY_MS, || Ok(vec![iface(OWN)]))
    else {
        panic!("expected a direct Init")
    };
    let dst = SocketAddr::new(OTHER.into(), 443);
    assert!(!first.is_empty());
    assert!(first.iter().all(|d| d.dst == dst));
    assert!(matches!(
        a.on_lan_hint(0, &bytes, now + RETRY_MS + 1, none),
        DispatchOut::None
    ));
    let out = a
        .tick(now + RETRY_MS + HANDSHAKE_RETRY_MS)
        .unwrap_or_default();
    assert!(out.iter().all(|d| d.dst != dst));
    assert!(a.peers[0]
        .state
        .as_established_mut()
        .unwrap()
        .rekey
        .is_none());
    assert!(a.peers[0].relay);
    assert_eq!(established_tag(&a, 0), tag);
}
