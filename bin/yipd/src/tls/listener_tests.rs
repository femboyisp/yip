//! Who gets a peer's place on the `transport=tls` listener.

use super::*;
use crate::config::PeerConfig;
use crate::handshake::{frame_init_payload, HandshakeState, PacketType};
use crate::mode::TunnelMode;
use std::sync::mpsc;
use yip_crypto::{generate_keypair, Keypair};

const SNI: &str = "example.test";
/// How long a peer may take to get in. Less than the time an unproven
/// connection may stay, so nobody gets in by waiting for that.
const PATIENCE: Duration = Duration::from_secs(5);

/// A node with a TLS listener, and the peers it accepts from.
struct Node {
    poller: Epoll,
    listener: TcpListener,
    acceptor: SslAcceptor,
    manager: PeerManager,
    slots: Vec<PeerSlot>,
    held: Provisionals,
    keys: Keypair,
    tun: std::net::UdpSocket,
    tun_far: std::net::UdpSocket,
    start: Instant,
}

impl Node {
    fn new(peers: &[(&Keypair, &str)]) -> Self {
        let keys = generate_keypair();
        let configs: Vec<PeerConfig> = peers
            .iter()
            .map(|(k, ep)| PeerConfig {
                public_key: k.public,
                endpoint: Some(ep.parse().unwrap()),
                alias: None,
                kem: None,
                pq_public_key: None,
            })
            .collect();
        let manager = PeerManager::new(
            keys.private,
            keys.public,
            &configs,
            TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        let poller = Epoll::create().unwrap();
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        poller.add(listener.as_raw_fd(), TOKEN_LISTENER).unwrap();
        let tun = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tun_far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tun_far.connect(tun.local_addr().unwrap()).unwrap();
        tun.connect(tun_far.local_addr().unwrap()).unwrap();
        poller.add(tun.as_raw_fd(), TOKEN_TUN).unwrap();
        let start = Instant::now();
        let slots = configs
            .iter()
            .map(|c| PeerSlot {
                public_key: c.public_key,
                addr: c.endpoint.unwrap(),
                role: Role::Server,
                conn: PeerConn::new_disconnected(start),
            })
            .collect();
        Self {
            poller,
            listener,
            acceptor: build_server_acceptor(SNI).unwrap(),
            manager,
            slots,
            held: Provisionals::default(),
            keys,
            tun,
            tun_far,
            start,
        }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    /// Run the loop until `done` or for `limit`; whether it was done.
    fn run(&mut self, limit: Duration, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let end = Instant::now() + limit;
        loop {
            if done(self) {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            pump(
                &self.poller,
                self.tun.as_raw_fd(),
                Some(&self.listener),
                Some(&self.acceptor),
                &mut self.manager,
                &mut self.slots,
                &mut self.held,
                SNI,
                self.start,
                INNER_HANDSHAKE_TIMEOUT,
                false,
                Some(2),
            )
            .unwrap();
        }
    }

    /// Run the loop until `client` has something to say.
    fn wait_for<T>(&mut self, client: &mpsc::Receiver<T>) -> Option<T> {
        let mut got = None;
        self.run(PATIENCE, |_| {
            got = client.try_recv().ok();
            got.is_some()
        });
        got
    }
}

fn dial(from: &str, port: u16) -> io::Result<TcpStream> {
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    let from: SocketAddr = format!("{from}:0").parse().unwrap();
    sock.bind(&from.into())?;
    let to: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    sock.connect(&to.into())?;
    let tcp: TcpStream = sock.into();
    tcp.set_read_timeout(Some(PATIENCE))?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

/// Connect from `from`, finish the TLS handshake, send any framed Init,
/// and hand the stream over.
fn client(
    from: &'static str,
    port: u16,
    init: Option<Vec<u8>>,
) -> mpsc::Receiver<SslStream<TcpStream>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok(tcp) = dial(from, port) else { return };
        let connector = build_client_connector().unwrap();
        // Closed by the server: `tx` drops, and the test sees nothing arrive.
        let Ok(mut stream) = connector.connect(SNI, tcp) else {
            return;
        };
        if let Some(dg) = init {
            let wire = framed_init(&dg);
            let mut left = &wire[..];
            while !left.is_empty() {
                match stream.ssl_write(left) {
                    Ok(n) => left = &left[n..],
                    Err(_) => return,
                }
            }
        }
        let _ = tx.send(stream);
    });
    rx
}

fn init_from(peer: &Keypair, node: &Node) -> Vec<u8> {
    HandshakeState::start_initiator(&peer.private, &node.keys.public, &frame_init_payload(&[]))
        .unwrap()
        .1
}

/// Reassemble the first handshake flight received over `stream`.
fn first_flight(mut stream: SslStream<TcpStream>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = FrameReader::default();
        let mut fragments = yip_wire::fragment::HandshakeReassembler::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.ssl_read(&mut buf) {
            if n == 0 {
                return;
            }
            reader.push(&buf[..n]);
            while let Ok(Some(dg)) = reader.next() {
                let Some(flight) = fragments.process_datagram(&dg).unwrap() else {
                    continue;
                };
                let _ = tx.send(flight);
                // Keep the connection until the test is over.
                std::thread::sleep(PATIENCE);
                return;
            }
        }
    });
    rx
}

/// All streams asked for one peer share its configured address. Their
/// fragments still have to come from the same connection.
#[test]
fn provisional_fragments_are_bound_to_the_connection() {
    let a = TOKEN_PROVISIONAL_BASE;
    let b = a + 1;
    for kind in [
        u8::from(PacketType::HandshakeInit),
        u8::from(PacketType::HandshakeInitCookie),
        u8::from(PacketType::HandshakeResp),
        u8::from(PacketType::EncryptedControl),
    ] {
        let mut held = Provisionals::default();
        for token in [a, b] {
            held.held.insert(
                token,
                Provisional {
                    from: "127.0.0.2:4000".parse().unwrap(),
                    asked: Some(0),
                    conn: PeerConn::new_disconnected(Instant::now()),
                },
            );
        }
        let mut dg = vec![42; 2000];
        dg[0] = kind;
        let parts = yip_wire::fragment::chunk_handshake_datagram(&dg, 1400, 1);
        assert!(held.complete_datagram(a, parts[0].clone()).is_none());
        assert!(held.complete_datagram(b, parts[1].clone()).is_none());
        held.remove(a).unwrap();
        // A closed stream has no partial flight left in the table.
        assert!(held.complete_datagram(a, parts[1].clone()).is_none());
        assert_eq!(
            held.complete_datagram(b, parts[0].clone()),
            Some(dg.clone())
        );
        assert_eq!(held.complete_datagram(a, parts[0].clone()), Some(dg));
    }
}

#[test]
fn provisional_frames_reject_nested_fragments_and_fragmented_data() {
    let token = TOKEN_PROVISIONAL_BASE;
    let mut held = Provisionals::default();
    for kind in [
        u8::from(PacketType::HandshakeFrag),
        u8::from(PacketType::Data),
    ] {
        let mut dg = vec![42; 2000];
        dg[0] = kind;
        for part in yip_wire::fragment::chunk_handshake_datagram(&dg, 1400, 1) {
            assert!(held.complete_datagram(token, part).is_none());
        }
    }
    let plain = vec![u8::from(PacketType::Data), 42];
    assert_eq!(held.complete_datagram(token, plain.clone()), Some(plain));
}

/// A connection that proves nothing must not take a peer's place: the peer
/// gets in from its own address while the other one is there.
#[test]
fn a_silent_stranger_does_not_keep_a_peer_out() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    let stranger = client("127.0.0.9", node.port(), None);
    let _stranger = node.wait_for(&stranger).expect("TLS with the stranger");

    let init = init_from(&peer, &node);
    let _peer = client("127.0.0.2", node.port(), Some(init));
    assert!(
        node.run(PATIENCE, |n| n.manager.is_peer_established(&peer.public)),
        "the peer could not get in while a stranger was connected"
    );
}

/// The same for a peer whose address is not the one configured, and it gets
/// its answer on its own connection.
#[test]
fn a_silent_stranger_does_not_keep_a_moved_peer_out() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    let stranger = client("127.0.0.9", node.port(), None);
    let _stranger = node.wait_for(&stranger).expect("TLS with the stranger");

    let init = init_from(&peer, &node);
    let moved = client("127.0.0.3", node.port(), Some(init));
    let stream = node
        .wait_for(&moved)
        .expect("the moved peer was turned away");
    let answer = first_flight(stream);
    let answer = node.wait_for(&answer).expect("no answer");
    assert_eq!(answer[0], PacketType::HandshakeResp as u8);
    assert!(node.manager.is_peer_established(&peer.public));
}

/// Bare TCP connections from many addresses are held up to the limits only,
/// and a peer still gets in, from its own address or another.
#[test]
fn a_crowd_is_bounded_and_peers_get_in() {
    for home in ["127.0.0.2", "127.0.0.3"] {
        let peer = generate_keypair();
        let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
        let mut crowd = Vec::new();
        for i in 0..40 {
            crowd.push(dial(&format!("127.0.1.{}", i + 1), node.port()).unwrap());
        }
        for _ in 0..5 {
            crowd.push(dial("127.0.0.2", node.port()).unwrap());
        }
        node.run(Duration::from_millis(300), |_| false);
        let at_home = node
            .held
            .held
            .values()
            .filter(|p| p.from.ip().to_string() == "127.0.0.2")
            .count();
        assert_eq!(at_home, TLS_PROVISIONAL_PER_IP);
        assert_eq!(node.held.held.len() - at_home, TLS_PROVISIONAL_MAX);

        let init = init_from(&peer, &node);
        let _peer = client(home, node.port(), Some(init));
        assert!(
            node.run(PATIENCE, |n| n.manager.is_peer_established(&peer.public)),
            "the peer from {home} did not get in"
        );
        drop(crowd);
    }
}

/// One address no peer is configured at holds no more than its share.
#[test]
fn one_address_holds_only_its_share() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    let _many: Vec<_> = (0..10)
        .map(|_| dial("127.0.0.9", node.port()).unwrap())
        .collect();
    node.run(Duration::from_millis(300), |_| false);
    assert_eq!(node.held.held.len(), TLS_PROVISIONAL_PER_IP);
}

/// A peer's stream is replaced by the peer's own new one, and by nothing a
/// stranger at the same address does.
#[test]
fn a_live_stream_gives_way_only_to_its_own_peer() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    let init = init_from(&peer, &node);
    let _first = client("127.0.0.2", node.port(), Some(init));
    assert!(node.run(PATIENCE, |n| n.manager.is_peer_established(&peer.public)));
    let first_fd = node.slots[0].conn.raw_fd().expect("the peer's stream");

    let other = generate_keypair();
    let not_a_peer = init_from(&other, &node);
    let junk = client("127.0.0.2", node.port(), Some(not_a_peer));
    let _junk = node.wait_for(&junk).expect("TLS with the stranger");
    node.run(Duration::from_millis(300), |_| false);
    assert_eq!(node.slots[0].conn.raw_fd(), Some(first_fd));
    assert_eq!(node.held.held.len(), 1);

    // Its label has to be newer than the first one's.
    let again = init_from(&peer, &node);
    let _second = client("127.0.0.2", node.port(), Some(again));
    assert!(
        node.run(PATIENCE, |n| n.slots[0]
            .conn
            .raw_fd()
            .is_some_and(|fd| fd != first_fd)),
        "the peer's new stream did not take over"
    );
}

/// Our own handshake reaches a peer that has connected and said nothing.
#[test]
fn a_silent_peer_is_asked() {
    for from in ["127.0.0.2", "127.0.0.3"] {
        let peer = generate_keypair();
        let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
        let quiet = client(from, node.port(), None);
        let quiet = node.wait_for(&quiet).expect("TLS with the peer");
        let first = first_flight(quiet);
        node.tun_far.send(&[0u8; 40]).unwrap();
        let first = node.wait_for(&first).expect("the peer was not asked");
        assert_eq!(first[0], u8::from(PacketType::HandshakeInit));
        assert_eq!(node.held.held.len(), 1, "asked, not closed");
    }
}

/// A connection that proves nothing in time is closed, and gives its token up.
#[test]
fn an_unproven_connection_expires() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    let quiet = client("127.0.0.9", node.port(), None);
    let _quiet = node.wait_for(&quiet).expect("TLS with the stranger");
    assert!(node.run(PATIENCE, |n| n
        .held
        .held
        .values()
        .all(|p| p.conn.is_connected())));
    let later = Instant::now() + INNER_HANDSHAKE_TIMEOUT;
    node.held
        .expire(&node.poller, later, INNER_HANDSHAKE_TIMEOUT);
    assert!(node.held.held.is_empty());
}

/// Every framed datagram `stream` gets, until the test is over.
fn frames(mut stream: SslStream<TcpStream>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = FrameReader::default();
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.ssl_read(&mut buf) {
            if n == 0 {
                return;
            }
            reader.push(&buf[..n]);
            while let Ok(Some(dg)) = reader.next() {
                if tx.send(dg).is_err() {
                    return;
                }
            }
        }
    });
    rx
}

/// A connection that was asked for one peer is asked again for that one and
/// for no other, and one still in its TLS handshake is not asked at all.
#[test]
fn a_connection_is_asked_for_one_peer() {
    let (one, two) = (generate_keypair(), generate_keypair());
    let mut node = Node::new(&[(&one, "127.0.0.2:4000"), (&two, "127.0.0.3:4000")]);
    let quiet = client("127.0.0.9", node.port(), None);
    let got = frames(node.wait_for(&quiet).expect("TLS with the stranger"));
    assert!(node.run(PATIENCE, |n| n
        .held
        .held
        .values()
        .all(|p| p.conn.is_connected())));
    let _bare = dial("127.0.0.8", node.port()).unwrap();
    assert!(node.run(PATIENCE, |n| n.held.held.len() == 2));

    let init = |n: u8| vec![PacketType::HandshakeInit as u8, n];
    for (idx, n) in [(0, 1), (1, 2), (0, 3)] {
        node.held.ask(idx, &init(n), &node.slots, &node.poller);
    }
    let asked: Vec<_> = node.held.held.values().map(|p| p.asked).collect();
    assert_eq!(asked, [Some(0), None]);
    assert_eq!(got.recv_timeout(PATIENCE), Ok(init(1)));
    assert_eq!(got.recv_timeout(PATIENCE), Ok(init(3)));
}

/// The stream of a peer that is not the first is read as that peer's.
#[test]
fn a_second_peers_stream_is_its_own() {
    let (one, two) = (generate_keypair(), generate_keypair());
    let mut node = Node::new(&[(&one, "127.0.0.2:4000"), (&two, "127.0.0.3:4000")]);
    let dialed = client("127.0.0.3", node.port(), Some(init_from(&two, &node)));
    let mut stream = node.wait_for(&dialed).expect("TLS with the peer");
    assert!(node.run(PATIENCE, |n| n.manager.is_peer_established(&two.public)));
    assert!(node.slots[1].conn.is_connected() && node.slots[0].conn.is_disconnected());

    // It starts again, on the same stream.
    let wire = framed_init(&init_from(&two, &node));
    assert_eq!(stream.ssl_write(&wire).unwrap(), wire.len());
    let got = frames(stream);
    let mut answers = 0;
    while answers < 2 {
        let dg = node.wait_for(&got).expect("no answer");
        answers += usize::from(dg[0] == PacketType::HandshakeResp as u8);
    }
}

/// A member of the mesh that no slot was made for gets one.
#[test]
fn a_peer_without_a_slot_gets_one() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    node.slots.clear();
    let _peer = client("127.0.0.2", node.port(), Some(init_from(&peer, &node)));
    assert!(node.run(PATIENCE, |n| n.manager.is_peer_established(&peer.public)));
    assert_eq!(node.slots.len(), 1);
    assert_eq!(node.slots[0].public_key, peer.public);
    assert!(node.slots[0].conn.is_connected());
}

/// A peer that we dial gets no place for a stream it opened, and other peers
/// get in beside it.
#[test]
fn a_peer_we_dial_takes_no_accepted_stream() {
    let (dialed, other) = (generate_keypair(), generate_keypair());
    let mut node = Node::new(&[(&other, "127.0.0.2:4000")]);
    node.slots.push(PeerSlot {
        public_key: dialed.public,
        addr: "127.0.0.1:1".parse().unwrap(),
        role: Role::Client,
        // Not dialed while the test runs.
        conn: PeerConn::new_disconnected(node.start + Duration::from_secs(3_600)),
    });
    let _other = client("127.0.0.2", node.port(), Some(init_from(&other, &node)));
    assert!(
        node.run(PATIENCE, |n| n.manager.is_peer_established(&other.public)),
        "a peer that dials us was turned away"
    );

    let quiet = client("127.0.0.9", node.port(), None);
    let _quiet = node.wait_for(&quiet).expect("TLS");
    let token = *node.held.held.keys().next().expect("held");
    let now = Instant::now();
    let slot = node
        .held
        .prove(token, &dialed.public, &mut node.slots, &node.poller, now);
    assert_eq!(slot, None);
    assert!(node.slots[1].conn.raw_fd().is_none());
}

/// Counts how often it is asked who sent a datagram.
struct Peeks<'a> {
    inner: &'a mut PeerManager,
    peeks: &'a mut usize,
}

impl TlsDispatch for Peeks<'_> {
    fn next_wait_ms(&self, _now_ms: u64) -> Option<u64> {
        None
    }
    fn should_stop(&self) -> bool {
        false
    }
    fn on_udp(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> (Vec<Vec<u8>>, Vec<EgressDatagram>) {
        TlsDispatch::on_udp(self.inner, src, dg, now_ms)
    }
    fn on_tun(&mut self, inner: &[u8], now_ms: u64) -> Vec<EgressDatagram> {
        TlsDispatch::on_tun(self.inner, inner, now_ms)
    }
    fn tick(&mut self, now_ms: u64) -> Vec<EgressDatagram> {
        TlsDispatch::tick(self.inner, now_ms)
    }
    fn drain_tun(&mut self, out: &mut Vec<Vec<u8>>) {
        TlsDispatch::drain_tun(self.inner, out);
    }
    fn is_peer_established(&self, pubkey: &[u8; 32]) -> bool {
        self.inner.is_peer_established(pubkey)
    }
    fn take_proven_sender(&mut self) -> Option<[u8; 32]> {
        self.inner.take_proven_sender()
    }
    fn peek_provisional_sender(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> Option<[u8; 32]> {
        *self.peeks += 1;
        self.inner.peek_provisional_sender(src, dg, now_ms)
    }
}

/// With no peer that we dial there is nobody to look out for, so nobody is
/// made to work out who sent a datagram.
#[test]
fn senders_are_looked_up_only_with_peers_we_dial() {
    let peer = generate_keypair();
    let mut node = Node::new(&[(&peer, "127.0.0.2:4000")]);
    let _peer = client("127.0.0.2", node.port(), Some(init_from(&peer, &node)));
    let mut peeks = 0;
    let end = Instant::now() + PATIENCE;
    while !node.manager.is_peer_established(&peer.public) {
        assert!(Instant::now() < end, "the peer did not get in");
        pump(
            &node.poller,
            node.tun.as_raw_fd(),
            Some(&node.listener),
            Some(&node.acceptor),
            &mut Peeks {
                inner: &mut node.manager,
                peeks: &mut peeks,
            },
            &mut node.slots,
            &mut node.held,
            SNI,
            node.start,
            INNER_HANDSHAKE_TIMEOUT,
            false,
            Some(2),
        )
        .unwrap();
    }
    assert_eq!(peeks, 0);
}

/// The loop does not run without a peer.
#[test]
fn the_loop_needs_a_peer() {
    let keys = generate_keypair();
    let mut manager = PeerManager::new(
        keys.private,
        keys.public,
        &[],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let listen = "127.0.0.1:0".parse().unwrap();
    let ran = run_tls(-1, &mut manager, keys.public, &[], None, listen, false, SNI);
    assert_eq!(ran.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

/// Peers behind one address have a share each.
#[test]
fn peers_at_one_address_have_a_share_each() {
    let (one, two) = (generate_keypair(), generate_keypair());
    let mut node = Node::new(&[(&one, "127.0.0.2:4000"), (&two, "127.0.0.2:4001")]);
    let _many: Vec<_> = (0..10)
        .map(|_| dial("127.0.0.2", node.port()).unwrap())
        .collect();
    let share = 2 * TLS_PROVISIONAL_PER_IP;
    assert!(node.run(PATIENCE, |n| n.held.held.len() >= share));
    node.run(Duration::from_millis(300), |_| false);
    assert_eq!(node.held.held.len(), share);
}

/// Once a peer has its stream, its other connections are nobody's again, and
/// those asked for another peer are left as they are.
#[test]
fn a_proven_stream_ends_the_asking_for_its_peer() {
    let (one, two) = (generate_keypair(), generate_keypair());
    let mut node = Node::new(&[(&one, "127.0.0.2:4000"), (&two, "127.0.0.3:4000")]);
    let quiet: Vec<_> = ["127.0.0.7", "127.0.0.8", "127.0.0.9"]
        .into_iter()
        .map(|from| {
            let dialed = client(from, node.port(), None);
            node.wait_for(&dialed).expect("TLS")
        })
        .collect();
    let tokens: Vec<u64> = node.held.held.keys().copied().collect();
    assert_eq!(tokens.len(), quiet.len());
    for (token, slot) in [(tokens[1], 0), (tokens[2], 1)] {
        node.held.held.get_mut(&token).unwrap().asked = Some(slot);
    }
    let now = Instant::now();
    let slot = node
        .held
        .prove(tokens[0], &one.public, &mut node.slots, &node.poller, now);
    assert_eq!(slot, Some(0));
    let asked: Vec<_> = node.held.held.values().map(|p| p.asked).collect();
    assert_eq!(asked, [None, Some(1)]);
}
