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
    net.server.prove(peer);
    net.server.prove(moved);
    net.pass(20);
    for i in 0..QUIC_UNPROVEN_MAX + 20 {
        net.join(&format!("10.0.1.{}:1234", i + 1));
    }
    net.pass(20);
    assert!(net.up(peer) && net.up(moved));
    assert!(net.server.conns.len() <= QUIC_UNPROVEN_MAX + 2);
}
