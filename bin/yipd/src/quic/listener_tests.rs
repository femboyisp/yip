//! Who gets a place on the `transport=quic` endpoint.

use super::*;
use std::time::Duration;

/// Clients of one server, each at its own address, in virtual time.
struct Net {
    server: QuicEndpoint,
    clients: Vec<(SocketAddr, QuicEndpoint)>,
    now: Instant,
}

const SERVER: &str = "198.51.100.1:443";

impl Net {
    fn new(server: QuicEndpoint) -> Self {
        Self {
            server,
            clients: Vec::new(),
            now: Instant::now(),
        }
    }

    fn join(&mut self, addr: &str) -> SocketAddr {
        let addr: SocketAddr = addr.parse().unwrap();
        let mut client = QuicEndpoint::new();
        client.connect(self.now, SERVER.parse().unwrap()).unwrap();
        self.clients.push((addr, client));
        addr
    }

    /// `rounds` exchanges of everything in flight, 5 ms each.
    fn run(&mut self, rounds: usize) {
        for _ in 0..rounds {
            let mut to_server = Vec::new();
            for (addr, client) in &mut self.clients {
                let mut out = Vec::new();
                client.drive(self.now, &mut out, &mut Vec::new(), &mut Vec::new());
                to_server.extend(out.into_iter().map(|p| (*addr, p)));
            }
            let mut out = Vec::new();
            for (from, p) in to_server {
                self.server
                    .handle_datagram(self.now, from, BytesMut::from(&p.bytes[..]), &mut out);
            }
            self.server
                .drive(self.now, &mut out, &mut Vec::new(), &mut Vec::new());
            for p in out {
                if let Some((_, client)) = self.clients.iter_mut().find(|(a, _)| *a == p.dst) {
                    client.handle_datagram(
                        self.now,
                        SERVER.parse().unwrap(),
                        BytesMut::from(&p.bytes[..]),
                        &mut Vec::new(),
                    );
                }
            }
            self.now += Duration::from_millis(5);
        }
    }

    /// Let `secs` pass with every client pinging, so none times out.
    fn pass(&mut self, secs: u64) {
        for _ in 0..secs.div_ceil(5) {
            for (_, client) in &mut self.clients {
                for c in &mut client.conns {
                    c.conn.ping();
                }
            }
            self.run(4);
            self.now += Duration::from_secs(5);
        }
        self.run(4);
    }

    fn up(&self, addr: SocketAddr) -> bool {
        self.server
            .conns
            .iter()
            .any(|c| c.peer_addr == addr && c.up && !c.dead)
    }
}

/// Connections that finish the QUIC handshake and then say nothing of yip's
/// must not hold the endpoint's places for as long as they like.
#[test]
fn idle_strangers_do_not_fill_the_endpoint_for_good() {
    let mut net = Net::new(QuicEndpoint::new());
    for i in 0..MAX_QUIC_CONNS {
        net.join(&format!("10.0.{}.{}:1234", i / 256, i % 256));
    }
    net.run(12);
    net.pass(40);
    let peer = net.join("192.0.2.1:51820");
    net.run(12);
    assert!(
        net.up(peer),
        "a peer was refused: {} connections held",
        net.server.conns.len()
    );
}

/// First packets that nobody follows up on do not keep the peer at their address
/// out, nor do as many real connections from there as fit.
#[test]
fn a_peers_address_stays_open_to_it() {
    let mut server = QuicEndpoint::new();
    server.set_peer_ips(["192.0.2.1".parse().unwrap()].into_iter());
    let mut net = Net::new(server);
    for i in 0..50u16 {
        // The first packet only, and nothing after it.
        let from: SocketAddr = format!("192.0.2.1:{}", 2000 + i).parse().unwrap();
        let mut silent = QuicEndpoint::new();
        silent.connect(net.now, SERVER.parse().unwrap()).unwrap();
        let mut out = Vec::new();
        silent.drive(net.now, &mut out, &mut Vec::new(), &mut Vec::new());
        net.server.handle_datagram(
            net.now,
            from,
            BytesMut::from(&out[0].bytes[..]),
            &mut Vec::new(),
        );
    }
    assert_eq!(
        net.server.conns.len(),
        1,
        "the rest had to show their address"
    );
    for i in 0..10 {
        net.join(&format!("192.0.2.1:{}", 3000 + i));
        net.run(12);
    }
    assert!(net.server.conns.len() <= QUIC_UNPROVEN_PER_IP);
    let peer = net.join("192.0.2.1:51820");
    net.run(12);
    assert!(net.up(peer));
}

/// Strangers hold no more than their own places; a peer gets in beside them
/// at once, and once proven it stays while they come and go.
#[test]
fn a_proven_connection_keeps_its_place() {
    let mut server = QuicEndpoint::new();
    server.set_peer_ips(["192.0.2.1".parse().unwrap()].into_iter());
    let mut net = Net::new(server);
    for i in 0..QUIC_UNPROVEN_MAX + 20 {
        net.join(&format!("10.0.0.{}:1234", i + 1));
    }
    net.run(24);
    assert!(net.server.conns.len() <= QUIC_UNPROVEN_MAX);
    let peer = net.join("192.0.2.1:51820");
    // A peer that has moved to an address of its own accord.
    let moved = net.join("198.51.100.77:51820");
    net.run(24);
    assert!(net.up(peer) && net.up(moved));
    for addr in [peer, moved] {
        let handle = net.server.live_conn(addr).unwrap().handle;
        net.server.prove(handle, None);
    }
    net.pass(20);
    for i in 0..QUIC_UNPROVEN_MAX + 20 {
        net.join(&format!("10.0.1.{}:1234", i + 1));
    }
    net.pass(20);
    assert!(net.up(peer) && net.up(moved));
    assert!(net.server.conns.len() <= QUIC_UNPROVEN_MAX + 2);
}

/// Who is let in, who has to show its address first, and who gives way.
#[test]
fn strangers_and_peers_are_judged_apart() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let mut server = QuicEndpoint::new();
    server.set_peer_ips([ip("192.0.2.1")].into_iter());
    let mut net = Net::new(server);
    // One from each of several networks: none of them crowds the others.
    for i in 1..=QUIC_UNPROVEN_PER_IP + 1 {
        net.join(&format!("10.0.{i}.1:1234"));
    }
    net.run(12);
    for validated in [false, true] {
        let judged = net.server.admit(ip("10.0.200.1"), validated);
        assert!(matches!(judged, Admission::Accept));
    }
    // Half of the strangers' places taken: the next one shows its address.
    for i in QUIC_UNPROVEN_PER_IP + 2..=QUIC_UNPROVEN_MAX / 2 {
        net.join(&format!("10.0.{i}.1:1234"));
    }
    net.run(12);
    assert_eq!(net.server.conns.len(), QUIC_UNPROVEN_MAX / 2);
    let judge = |net: &Net, from: &str, validated| net.server.admit(ip(from), validated);
    assert!(matches!(judge(&net, "10.0.200.1", false), Admission::Retry));
    assert!(matches!(judge(&net, "10.0.200.1", true), Admission::Accept));
    // None of that is a peer's concern.
    assert!(matches!(judge(&net, "192.0.2.1", false), Admission::Accept));
    // All taken: the oldest gives way to a stranger, and none to a peer.
    for i in QUIC_UNPROVEN_MAX / 2 + 1..=QUIC_UNPROVEN_MAX {
        net.join(&format!("10.0.{i}.1:1234"));
    }
    net.run(24);
    assert_eq!(net.server.conns.len(), QUIC_UNPROVEN_MAX);
    let oldest = net.server.conns[0].handle;
    assert!(matches!(
        judge(&net, "10.0.200.1", true),
        Admission::Replace(h) if h == oldest
    ));
    assert!(matches!(judge(&net, "192.0.2.1", false), Admission::Accept));
}

/// An unproven connection has its whole time, and no more.
#[test]
fn an_unproven_connection_has_its_whole_time() {
    let mut net = Net::new(QuicEndpoint::new());
    let from = net.join("10.0.0.1:1234");
    net.run(12);
    net.pass(25);
    assert!(net.up(from));
    net.now = net.server.conns[0].created_at + QUIC_UNPROVEN_TIMEOUT;
    let drive = |net: &mut Net| {
        let now = net.now;
        net.server
            .drive(now, &mut Vec::new(), &mut Vec::new(), &mut Vec::new());
    };
    drive(&mut net);
    assert!(net.up(from));
    net.now += Duration::from_millis(1);
    drive(&mut net);
    assert!(net.server.conns.is_empty());
    assert_eq!(net.server.endpoint.open_connections(), 0);
}

/// Strangers' connections do not count toward the limit that turns
/// newcomers away.
#[test]
fn only_other_connections_fill_the_endpoint() {
    let mut net = Net::new(QuicEndpoint::new());
    for i in 1..=8 {
        net.join(&format!("10.0.{i}.1:1234"));
    }
    net.run(12);
    let newcomer = "10.0.200.1".parse().unwrap();
    let dial = |net: &mut Net, n: usize| {
        for i in 0..n {
            let to = format!("198.51.100.7:{}", 1_000 + i).parse().unwrap();
            net.server.connect(net.now, to).unwrap();
        }
    };
    dial(&mut net, MAX_QUIC_CONNS - 1);
    assert!(matches!(
        net.server.admit(newcomer, true),
        Admission::Accept
    ));
    dial(&mut net, 1);
    assert!(matches!(
        net.server.admit(newcomer, true),
        Admission::Refuse
    ));
}

/// Strangers in one IPv6 /64 count as one address, and a peer's address by
/// itself.
#[test]
fn a_network_of_strangers_holds_one_share() {
    let mut server = QuicEndpoint::new();
    server.set_peer_ips(["2001:db8:0:1::99".parse().unwrap()].into_iter());
    let mut net = Net::new(server);
    for i in 1..=QUIC_UNPROVEN_PER_IP {
        net.join(&format!("[2001:db8:0:1::{i}]:1234"));
    }
    net.run(12);
    assert_eq!(net.server.conns.len(), QUIC_UNPROVEN_PER_IP);
    let judge = |ip: &str| net.server.admit(ip.parse().unwrap(), true);
    assert!(matches!(judge("2001:db8:0:1::50"), Admission::Replace(_)));
    assert!(matches!(judge("2001:db8:0:2::50"), Admission::Accept));
    assert!(matches!(judge("2001:db8:0:1::99"), Admission::Accept));
}

/// Peers behind one address have a share each.
#[test]
fn peers_at_one_address_have_a_share_each() {
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let mut server = QuicEndpoint::new();
    server.set_peer_ips([ip, ip].into_iter());
    let mut net = Net::new(server);
    for (joined, port) in (1..=2 * QUIC_UNPROVEN_PER_IP).zip(1_000..) {
        assert!(matches!(net.server.admit(ip, true), Admission::Accept));
        net.join(&format!("10.0.0.1:{port}"));
        net.run(12);
        assert_eq!(net.server.conns.len(), joined);
    }
    assert!(matches!(net.server.admit(ip, true), Admission::Replace(_)));
}

/// A handshake nobody answers is given up only after its whole time.
#[test]
fn a_quic_handshake_has_its_whole_time() {
    let mut node = QuicEndpoint::new();
    let start = Instant::now();
    node.connect(start, SERVER.parse().unwrap()).unwrap();
    let end = start + QUIC_HANDSHAKE_TIMEOUT;
    for (now, held) in [(end, 1), (end + Duration::from_millis(1), 0)] {
        node.drive(now, &mut Vec::new(), &mut Vec::new(), &mut Vec::new());
        assert_eq!(node.conns.len(), held);
    }
}
