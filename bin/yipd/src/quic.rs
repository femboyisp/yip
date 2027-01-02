//! QUIC-mimicry transport (3c.1): a `quinn-proto` (sans-IO) QUIC costume that
//! carries yip's UNCHANGED inner protocol (Noise-IK / FEC / AEAD, driven by
//! [`PeerManager`]) inside RFC 9221 unreliable DATAGRAM frames.
//!
//! # Two layers
//!
//! - **Outer QUIC (the costume, zero-auth by design):** a throwaway self-signed
//!   server cert, ALPN `h3`, client SNI `www.cloudflare.com`, and an
//!   accept-any-cert client verifier ([`SkipServerVerification`]). A QUIC MITM
//!   recovers only inner yip ciphertext — the QUIC layer authenticates nothing.
//! - **Inner yip (the real security), UNCHANGED:** every yip datagram that the
//!   raw-UDP path would put directly on the wire is instead handed to
//!   [`quinn_proto::Connection::datagrams`]`().send()` and rides one QUIC
//!   DATAGRAM frame. [`PeerManager`] still runs the Noise-IK handshake, FEC,
//!   AEAD, cert admission and anti-hijack exactly as on the raw path — this
//!   module is purely the transport.
//!
//! # Architecture: Option B (a dedicated `run_quic` loop)
//!
//! `quinn-proto`'s I/O is decoupled from received packets (it emits ACKs, PMTUD
//! probes, handshake and timeout-driven packets that are not tied to any single
//! `recv`), and it wants dynamic timers (`Connection::poll_timeout()`, often
//! well under 10 ms during the handshake). The existing [`yip_io::poll::run_poll`]
//! `Dispatch` shape returns at most one output per `on_udp` call against a fixed
//! 10 ms tick — a poor fit for that model. So [`run_quic`] is a dedicated pump
//! that drives the state machines directly, using a small SAFE epoll primitive
//! ([`yip_io::epoll::Epoll`]) so all `unsafe` stays in yip-io and `yipd` keeps
//! `#![forbid(unsafe_code)]`. The per-iteration timeout is
//! `min(Connection::poll_timeout(), 10 ms)`.
//!
//! # Connection-role policy (avoid QUIC glare)
//!
//! yip is peer-to-peer, so both ends could open a QUIC connection → two
//! connections. A deterministic role by static-key order (mirroring yip's own
//! handshake glare tiebreak) keeps it to one connection per pair: the peer with
//! the **smaller** `local_public` is the QUIC **client** (`Endpoint::connect`);
//! the **larger** is the **server** (accepts). One [`Endpoint`] does both.
//!
//! # The pump (per iteration)
//!
//! recv UDP → [`Endpoint::handle`] → drive each connection (endpoint events,
//! `poll` events, drain received DATAGRAM frames) → each received frame is a
//! plain yip datagram → [`PeerManager::on_udp`] → wrap the returned egress via
//! `datagrams().send()` → drain `poll_transmit` → `sendto`. TUN frames go
//! through [`PeerManager::on_tun`] the same way; [`PeerManager::tick`] fires on
//! cadence.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Instant;
use std::{cmp::Ordering, io};

use bytes::{Bytes, BytesMut};
use quinn_proto::congestion;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, ConnectError, Connection, ConnectionHandle, DatagramEvent, Endpoint,
    EndpointConfig, EndpointEvent, Event, RttEstimator, SendDatagramError, ServerConfig,
    TransportConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use yip_io::epoll::{read_fd, write_fd, Epoll};
use yip_io::poll::DispatchOut;
use yip_io::MAX_WIRE_DATAGRAM;
use yip_transport::plpmtu::PLPMTU_LADDER;

use crate::config::canonical_endpoint;
use crate::handshake::PacketType;
use crate::net_group::net_group;
use crate::peer_manager::PeerManager;

// ── tunables shared with the Task-1 spike (proven; do NOT re-derive) ──────────

/// yip's own framing around one FEC symbol, subtracted from QUIC's
/// `max_datagram_size` when picking the symbol size. `max_datagram_size` is
/// already the *application* datagram budget (quinn has taken off its short
/// header, connection id, packet number, DATAGRAM frame header and AEAD tag),
/// so this covers only what yip wraps a symbol in: `1 (PacketType) +
/// yip_wire::HEADER_LEN (15) + 8 (wire counter) + 4 (object size) +
/// yip_wire::TAG_LEN (8) = 36` bytes. A yip *data* datagram is at most
/// `symbol_size + QUIC_YIP_OVERHEAD` bytes (pinned by
/// `dataplane::tests::egress_never_exceeds_symbol_plus_quic_yip_overhead`).
/// Handshake flights are larger and are split to fit
/// ([`QuicEndpoint::send_yip_datagram`]).
/// The old value, 28, counted only the yip-wire header and tag (23) plus a
/// margin, so a full symbol sized from it was 8 bytes too big for the budget.
pub(crate) const QUIC_YIP_OVERHEAD: usize = 1 + yip_wire::HEADER_LEN + 8 + 4 + yip_wire::TAG_LEN;

/// quinn's own cost per DATAGRAM: what `Connection::datagrams().max_size()`
/// takes off the path MTU (1-RTT short header and connection id, worst-case
/// packet number, AEAD tag and DATAGRAM frame header).
/// Measured, not derived from quinn internals: 1200 → 1162. Pinned by
/// `quic_mtu_carries_the_largest_yip_datagram`.
const QUIC_DATAGRAM_OVERHEAD: usize = 38;

/// quinn's path MTU (largest UDP payload) for every QUIC connection, both
/// ways, fixed: `min_mtu == initial_mtu`, PMTUD off ([`transport_config`]).
///
/// It is RFC 9000's 1200, which is also quinn's, curl's (ngtcp2) and
/// Cloudflare quiche's default and, in APNIC's 2022 measurement of real
/// clients, the most common QUIC packet size. quinn pads Initials (the
/// client's, and the server's ack-eliciting ones) to `min_mtu`, so the
/// costume's first packets are 1200 bytes. 1200 + 28 (IPv4) or + 48 (IPv6)
/// fits every IPv6 path (1280 minimum) and any IPv4 path that carries 1228
/// bytes, so no packet ever needs IP fragmentation or an ICMP "fragmentation
/// needed" / "packet too big" to get through.
const QUIC_MTU: u16 = 1200;

/// The DATAGRAM budget quinn offers at [`QUIC_MTU`]: 1162 bytes. `run_quic`
/// sizes yip's egress to it before any connection is up.
pub(crate) fn quic_datagram_budget() -> usize {
    usize::from(QUIC_MTU) - QUIC_DATAGRAM_OVERHEAD
}

/// The FEC symbol size over QUIC, pinned for each session's life
/// ([`PeerManager::pin_data_symbol_size`]): yip's PLPMTUD floor tier, 1120.
/// A full data datagram is `1120 + 36 = 1156` bytes, inside the 1162-byte
/// DATAGRAM budget quinn offers at [`QUIC_MTU`] (1200 - 38).
///
/// Why pinned and fixed (#528, #533):
/// - quinn's MTU black-hole detector counts a burst of lost packets as MTU
///   evidence unless the burst holds a packet smaller than one acked since.
///   Over QUIC nearly every packet is a full-size yip datagram, so plain random
///   loss trips it, and quinn drops the MTU to `min_mtu` for 60 s.
/// - When PMTUD raised quinn's MTU to 1452 and yip's PLPMTUD raised the symbol
///   to its 1320 tier, that drop left a 1162-byte budget, every full-size yip
///   datagram (up to 1356 B) failed `TooLarge`, and TCP in the tunnel stalled
///   while ping still worked.
/// - Raising the floor to 1394 fixed the stall, but quinn pads Initials to the
///   floor: 1394-byte first packets both ways, outside the 1200-1357 range
///   QUIC clients send, and dropped by any narrower path that filters ICMP, so
///   the tunnel never came up there.
///
/// With the MTU fixed at `min_mtu` the detector has no evidence (it ignores
/// packets no larger than `min_mtu`) and nowhere to drop to. Both upgraded
/// peers use the same size, so neither receiver sees symbols of a length it
/// does not expect.
pub(crate) const QUIC_SYMBOL_CAP: u16 = {
    let sym = PLPMTU_LADDER[0];
    assert!(sym as usize + QUIC_YIP_OVERHEAD + QUIC_DATAGRAM_OVERHEAD <= QUIC_MTU as usize);
    sym
};

/// Deliberately larger than `u32::MAX` (so quinn-proto's pacer early-returns
/// `None` and the `in_flight + to_send >= window()` gate never trips) but well
/// clear of `u64::MAX` to leave arithmetic headroom. See [`NoCcController`].
const NO_CC_WINDOW: u64 = u64::MAX / 2;

/// Outer-costume ALPN: HTTP/3, the protocol a real QUIC/H3 endpoint speaks.
const QUIC_ALPN: &[u8] = b"h3";

/// Outer-costume client SNI: a real, ubiquitous HTTP/3 domain, so the
/// ClientHello's server-name looks like ordinary web traffic. The inner yip
/// Noise-IK handshake is the real security; the accept-any-cert verifier means
/// this name is never actually checked.
const QUIC_SNI: &str = "www.cloudflare.com";

/// Maximum number of concurrent QUIC connections permitted on one endpoint (#49).
const MAX_QUIC_CONNS: usize = 256;

/// Timeout for inbound unestablished QUIC handshakes before pruning (#49).
const QUIC_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long an accepted connection may go without carrying a datagram that a
/// peer's keys vouch for: quinn's idle timeout, so a quiet connection of a
/// peer's is kept no shorter than before, and longer than the keepalive
/// interval of a session.
const QUIC_UNPROVEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Unproven connections from addresses no peer is configured at, at most.
/// They do not count against [`MAX_QUIC_CONNS`].
const QUIC_UNPROVEN_MAX: usize = 64;

/// Unproven connections from one address (or IPv6 /64). A peer's configured
/// address has as many of its own for each peer there, outside the total.
const QUIC_UNPROVEN_PER_IP: usize = 4;

/// FEC symbol size for a QUIC connection whose `max_datagram_size` is `mds`:
/// `min(QUIC_SYMBOL_CAP, mds − QUIC_YIP_OVERHEAD)`. At the fixed
/// [`QUIC_MTU`], `mds` is 1162 and this is exactly 1120; the `min` only
/// matters if quinn ever offers less.
#[expect(
    clippy::expect_used,
    reason = "capped <= QUIC_SYMBOL_CAP (1120) fits u16"
)]
fn quic_symbol_size(mds: usize) -> u16 {
    let avail = mds.saturating_sub(QUIC_YIP_OVERHEAD);
    let capped = avail.min(usize::from(QUIC_SYMBOL_CAP));
    u16::try_from(capped).expect("value <= QUIC_SYMBOL_CAP (1120) fits u16")
}

// ── NoCc congestion controller (MANDATORY — see task-1-report.md) ─────────────
//
// DATAGRAM frames are ack-eliciting, so quinn-proto gates the packets carrying
// them behind the same congestion-window/pacing checks as STREAM data. Under a
// realistic WAN RTT the default Cubic controller delays a majority of a datagram
// burst by 50–103 ms — a silent, severe regression against yip's low-latency
// north star. A controller with an always-huge window disables both the cwnd
// gate and the pacer, so datagrams go out promptly (spike: 0/40 over 1 ms).

/// A no-op congestion controller whose window is always [`NO_CC_WINDOW`].
#[derive(Debug)]
struct NoCcController;

impl congestion::Controller for NoCcController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}

    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
    ) {
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        NO_CC_WINDOW
    }

    fn clone_box(&self) -> Box<dyn congestion::Controller> {
        Box::new(Self)
    }

    fn initial_window(&self) -> u64 {
        NO_CC_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Factory for [`NoCcController`], installed via
/// [`TransportConfig::congestion_controller_factory`].
#[derive(Debug)]
struct NoCcFactory;

impl congestion::ControllerFactory for NoCcFactory {
    fn build(self: Arc<Self>, _now: Instant, _current_mtu: u16) -> Box<dyn congestion::Controller> {
        Box::new(NoCcController)
    }
}

// ── accept-any-cert client verifier (the costume authenticates nothing) ───────

/// A rustls [`ServerCertVerifier`] that accepts any certificate. The outer QUIC
/// layer is a throwaway costume; the inner yip Noise-IK handshake is the real
/// security (double encryption is intentional — a QUIC MITM recovers only inner
/// yip ciphertext).
#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── config builders (the spike's exact knobs) ─────────────────────────────────

/// Install the ring crypto provider as the rustls process default, once. Makes
/// `rustls::{Client,Server}Config::builder()` work without relying on ambient
/// global state having been set elsewhere.
fn install_ring_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Ignore the error: `Err` only means a provider is already installed,
        // which is exactly the state we want.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// The `TransportConfig` the Task-1 spike proved: generous datagram buffers
/// (FEC bursts must never be dropped for lack of space), a fixed MTU, and —
/// the critical knob — the [`NoCcFactory`] congestion controller.
///
/// `min_mtu == initial_mtu ==` [`QUIC_MTU`] with PMTUD off: the Initials are
/// 1200 bytes, every packet fits any path with no ICMP needed, and quinn's
/// black-hole detector cannot lower the MTU (see [`QUIC_SYMBOL_CAP`]). A larger
/// MTU would buy yip nothing: it sends one DATAGRAM per packet, never above
/// the pinned symbol plus framing.
fn transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    cfg.datagram_send_buffer_size(4 * 1024 * 1024);

    cfg.mtu_discovery_config(None);
    cfg.min_mtu(QUIC_MTU);
    cfg.initial_mtu(QUIC_MTU);

    cfg.congestion_controller_factory(Arc::new(NoCcFactory));
    Arc::new(cfg)
}

/// Generate a throwaway self-signed server certificate for the outer costume.
#[expect(
    clippy::expect_used,
    reason = "static localhost throwaway cert generation"
)]
fn gen_cert() -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("self-signed cert generation");
    let cert_der = cert.cert.into();
    let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    (cert_der, key_der)
}

/// Build the QUIC server config (throwaway cert + ALPN `h3` + the spike's
/// `TransportConfig`). One `Endpoint` carries this to *accept*.
#[expect(
    clippy::expect_used,
    reason = "throwaway self-signed cert and rustls->quinn server config conversion are infallible"
)]
fn server_config() -> ServerConfig {
    install_ring_provider();
    let (cert, key) = gen_cert();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .expect("throwaway server cert");
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let crypto = QuicServerConfig::try_from(tls).expect("rustls ServerConfig -> QuicServerConfig");
    let mut cfg = ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport_config());
    cfg
}

/// Build the QUIC client config (accept-any-cert verifier + ALPN `h3` + the
/// spike's `TransportConfig`). The same `Endpoint` uses this to *connect*.
#[expect(
    clippy::expect_used,
    reason = "rustls->quinn client config conversion is infallible"
)]
fn client_config() -> ClientConfig {
    install_ring_provider();
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let crypto = QuicClientConfig::try_from(tls).expect("rustls ClientConfig -> QuicClientConfig");
    let mut cfg = ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(transport_config());
    cfg
}

/// The QUIC role this node takes toward a peer, decided by static-key order to
/// avoid glare (two connections for one pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnRole {
    /// Smaller `local_public` ⇒ we `connect()`.
    Client,
    /// Larger `local_public` ⇒ we accept.
    Server,
}

/// Decide our QUIC role toward `peer_pub`: the smaller static key is the client.
/// Equal keys can't occur (a node is never its own peer); treat the degenerate
/// tie as `Server` so neither side dials itself.
pub(crate) fn connection_role(local_pub: &[u8; 32], peer_pub: &[u8; 32]) -> ConnRole {
    match local_pub.cmp(peer_pub) {
        Ordering::Less => ConnRole::Client,
        Ordering::Greater | Ordering::Equal => ConnRole::Server,
    }
}

// ── the pump ──────────────────────────────────────────────────────────────────

/// One outgoing UDP packet: a fully-framed QUIC packet and where it goes.
pub(crate) struct OutPacket {
    pub(crate) dst: SocketAddr,
    pub(crate) bytes: Vec<u8>,
}

/// Why a yip egress datagram could not be handed to QUIC.
#[derive(Debug)]
pub(crate) enum QuicSendError {
    /// No live, 1-RTT connection to the datagram's destination.
    NoConnection,
    /// The QUIC layer rejected the datagram (e.g. oversized ⇒ `TooLarge`).
    /// Rejected, never truncated.
    Datagram(SendDatagramError),
}

/// One QUIC connection to a single peer endpoint.
struct ConnEntry {
    handle: ConnectionHandle,
    conn: Connection,
    /// The peer's outer UDP address, which may have a translated port.
    peer_addr: SocketAddr,
    /// The configured inner endpoint on a mixed-transport node. A server
    /// learns this only when a peer proves its identity on this connection.
    route: Option<SocketAddr>,
    /// Whether the connection has reached 1-RTT (`Event::Connected`).
    up: bool,
    /// Set on `Event::ConnectionLost`; the entry is reaped after the drive pass.
    dead: bool,
    /// When the connection was instantiated.
    created_at: Instant,
    /// Closed by us ([`QuicEndpoint::close_to`]): no longer carries egress,
    /// reaped once quinn has drained it.
    closing: bool,
    /// We dialed it, so it goes to a peer's configured address.
    dialed: bool,
    /// It carried a datagram that a peer's keys vouch for
    /// ([`QuicEndpoint::prove`]). QUIC itself authenticates nobody.
    proven: bool,
}

impl ConnEntry {
    /// Compare the configured route to the canonical lookup address.
    /// The peer manager still receives its exact configured spelling.
    fn matches_route(&self, addr: SocketAddr) -> bool {
        self.route.map_or(self.peer_addr, canonical_endpoint) == addr
    }

    /// Whether it may be anybody's.
    fn unproven(&self) -> bool {
        !self.dialed && !self.proven
    }
}

/// A single `quinn-proto` [`Endpoint`] multiplexing every peer connection. The
/// endpoint carries a `ServerConfig` (to accept) and also `connect()`s — one
/// endpoint does both, per the connection-role policy.
pub(crate) struct QuicEndpoint {
    endpoint: Endpoint,
    conns: Vec<ConnEntry>,
    /// The server config, built once, for [`QuicEndpoint::set_accepting`].
    server: Option<Arc<ServerConfig>>,
    /// Whether the endpoint holds a server config (accepts connections).
    accepting: bool,
    /// The addresses peers are configured at, once for each peer.
    peer_ips: Vec<IpAddr>,
}

/// What to do with a new connection.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Accept,
    /// Accept it in place of this older one.
    Replace(ConnectionHandle),
    /// Have it prove its address first, which holds no place meanwhile.
    Retry,
    Refuse,
}

/// Tell the endpoint that `entry` is gone, so that it forgets it too.
fn forget(endpoint: &mut Endpoint, entry: &mut ConnEntry) {
    while let Some(ev) = entry.conn.poll_endpoint_events() {
        let _ = endpoint.handle_event(entry.handle, ev);
    }
    if !entry.conn.is_drained() {
        let _ = endpoint.handle_event(entry.handle, EndpointEvent::drained());
    }
}

impl QuicEndpoint {
    /// Build an endpoint that can both accept and initiate.
    fn new() -> Self {
        Self::with_endpoint_config(EndpointConfig::default())
    }

    /// [`QuicEndpoint::new`] with a given `EndpointConfig` (tests seed its RNG).
    fn with_endpoint_config(ep_cfg: EndpointConfig) -> Self {
        let server = Arc::new(server_config());
        let endpoint = Endpoint::new(Arc::new(ep_cfg), Some(server.clone()), true, None);
        Self {
            endpoint,
            conns: Vec::new(),
            server: Some(server),
            accepting: true,
            peer_ips: Vec::new(),
        }
    }

    /// The addresses peers are configured at, once for each peer.
    pub(crate) fn set_peer_ips(&mut self, ips: impl Iterator<Item = IpAddr>) {
        self.peer_ips = ips.map(|ip| ip.to_canonical()).collect();
    }

    /// Associate a proven inner peer with the exact connection that
    /// delivered its packet. A reconnect can reuse the same outer address.
    pub(crate) fn prove(&mut self, handle: ConnectionHandle, route: Option<SocketAddr>) {
        if let Some(c) = self
            .conns
            .iter_mut()
            .find(|c| c.handle == handle && !c.closing)
        {
            c.proven = true;
            if route.is_some() {
                c.route = route;
            }
        }
    }

    /// Judge a new connection from `ip`; `validated` if it is known to
    /// receive there. A newcomer is never refused because of unproven
    /// connections: the oldest of them gives way, once the newcomer has
    /// shown that it is not a forged source address.
    fn admit(&self, ip: IpAddr, validated: bool) -> Admission {
        let ip = ip.to_canonical();
        let peers_at = |ip: IpAddr| {
            let ip = ip.to_canonical();
            self.peer_ips.iter().filter(|&&p| p == ip).count()
        };
        let known = peers_at(ip);
        let strangers: Vec<&ConnEntry> = self
            .conns
            .iter()
            .filter(|c| c.unproven() && peers_at(c.peer_addr.ip()) == 0)
            .collect();
        if self.conns.len() - strangers.len() >= MAX_QUIC_CONNS {
            return Admission::Refuse;
        }
        let same: Vec<&ConnEntry> = if known > 0 {
            self.conns
                .iter()
                .filter(|c| c.unproven() && c.peer_addr.ip().to_canonical() == ip)
                .collect()
        } else {
            strangers
                .iter()
                .copied()
                .filter(|c| net_group(c.peer_addr.ip()) == net_group(ip))
                .collect()
        };
        // `conns` is in order of arrival.
        let gives_way = if same.len() >= QUIC_UNPROVEN_PER_IP * known.max(1) {
            same.first()
        } else if known == 0 && strangers.len() >= QUIC_UNPROVEN_MAX {
            strangers.first()
        } else {
            None
        };
        let crowded = gives_way.is_some()
            || same.iter().any(|c| !c.up)
            || (known == 0 && strangers.len() >= QUIC_UNPROVEN_MAX / 2);
        match gives_way {
            _ if crowded && !validated => Admission::Retry,
            Some(c) => Admission::Replace(c.handle),
            None => Admission::Accept,
        }
    }

    /// An endpoint that dials but does not accept until
    /// [`QuicEndpoint::set_accepting`] (per-peer transports, #565): a node
    /// whose peers are all on UDP must not answer QUIC probes.
    pub(crate) fn new_dial_only() -> Self {
        let endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        Self {
            endpoint,
            conns: Vec::new(),
            server: None,
            accepting: false,
            peer_ips: Vec::new(),
        }
    }

    /// Accept new connections (`true`) or refuse them (`false`). Existing
    /// connections are untouched.
    pub(crate) fn set_accepting(&mut self, on: bool) {
        let cfg = if on {
            Some(
                self.server
                    .get_or_insert_with(|| Arc::new(server_config()))
                    .clone(),
            )
        } else {
            None
        };
        self.endpoint.set_server_config(cfg);
        self.accepting = on;
    }

    /// Whether quinn accepts new connections ([`QuicEndpoint::set_accepting`]).
    pub(crate) fn accepting(&self) -> bool {
        self.accepting
    }

    /// Close every connection to `addr` (its peer left QUIC, #565). quinn
    /// sends the CONNECTION_CLOSE on the next drive; the entry is reaped once
    /// drained.
    pub(crate) fn close_to(&mut self, addr: SocketAddr, now: Instant) {
        let addr = canonical_endpoint(addr);
        for c in self.conns.iter_mut().filter(|c| c.matches_route(addr)) {
            if !c.closing {
                c.closing = true;
                c.conn
                    .close(now, quinn_proto::VarInt::from_u32(0), Bytes::new());
            }
        }
    }

    /// Whether any connection, live or closing, is to `addr`.
    pub(crate) fn any_conn_to(&self, addr: SocketAddr) -> bool {
        let addr = canonical_endpoint(addr);
        self.conns.iter().any(|c| c.peer_addr == addr && !c.dead)
    }

    /// Whether a 1-RTT, live connection to `addr` exists.
    pub(crate) fn is_up_to(&self, addr: SocketAddr) -> bool {
        let addr = canonical_endpoint(addr);
        self.conns
            .iter()
            .any(|c| c.matches_route(addr) && c.up && !c.dead && !c.closing)
    }

    /// The number of connections held, closing ones included.
    pub(crate) fn conn_count(&self) -> usize {
        self.conns.len()
    }

    /// Open a QUIC connection to `peer_addr` (we are the client for this peer).
    pub(crate) fn connect(
        &mut self,
        now: Instant,
        peer_addr: SocketAddr,
    ) -> Result<(), ConnectError> {
        let configured = peer_addr;
        let peer_addr = canonical_endpoint(peer_addr);
        let (handle, conn) = self
            .endpoint
            .connect(now, client_config(), peer_addr, QUIC_SNI)?;
        self.conns.push(ConnEntry {
            handle,
            conn,
            peer_addr,
            route: (configured != peer_addr).then_some(configured),
            up: false,
            dead: false,
            created_at: now,
            closing: false,
            dialed: true,
            proven: false,
        });
        Ok(())
    }

    /// Whether we already hold a live (non-dead) connection to `addr`.
    pub(crate) fn has_conn_to(&self, addr: SocketAddr) -> bool {
        let addr = canonical_endpoint(addr);
        self.conns
            .iter()
            .any(|c| c.peer_addr == addr && !c.dead && !c.closing)
    }

    /// Feed one received UDP datagram into the endpoint, routing it to an
    /// existing connection, accepting a new one, or emitting a stateless
    /// response into `out`.
    fn handle_datagram(
        &mut self,
        now: Instant,
        from: SocketAddr,
        data: BytesMut,
        out: &mut Vec<OutPacket>,
    ) {
        self.handle(now, from, data, out, true);
    }

    /// [`QuicEndpoint::handle_datagram`], saying whether quinn took the
    /// datagram: routed it to a connection or accepted a new one. With
    /// `respond` false a stateless response (a reset, say) is dropped: the
    /// per-peer carrier (#565) hands quinn a datagram from a QUIC peer's
    /// address that may be a raw yip datagram, and one quinn does not route
    /// goes to the raw path instead, unanswered.
    pub(crate) fn handle(
        &mut self,
        now: Instant,
        from: SocketAddr,
        data: BytesMut,
        out: &mut Vec<OutPacket>,
        respond: bool,
    ) -> bool {
        // Dual-stack sockets report IPv4 peers in either form. Present
        // one consistent path to quinn from the first packet.
        let from = canonical_endpoint(from);
        let mut resp = Vec::new();
        let Some(event) = self.endpoint.handle(now, from, None, None, data, &mut resp) else {
            return false;
        };
        match event {
            DatagramEvent::ConnectionEvent(ch, ev) => {
                if let Some(entry) = self.conns.iter_mut().find(|c| c.handle == ch) {
                    entry.conn.handle_event(ev);
                }
                true
            }
            DatagramEvent::Response(t) => {
                if respond {
                    out.push(OutPacket {
                        dst: t.destination,
                        bytes: resp[..t.size].to_vec(),
                    });
                }
                false
            }
            DatagramEvent::NewConnection(incoming) => {
                let answer = |t: quinn_proto::Transmit, buf: &[u8]| OutPacket {
                    dst: t.destination,
                    bytes: buf[..t.size].to_vec(),
                };
                match self.admit(from.ip(), incoming.remote_address_validated()) {
                    Admission::Accept => {}
                    Admission::Replace(old) => {
                        if let Some(i) = self.conns.iter().position(|c| c.handle == old) {
                            let mut entry = self.conns.remove(i);
                            forget(&mut self.endpoint, &mut entry);
                        }
                    }
                    Admission::Retry => {
                        let mut buf = Vec::new();
                        // It can only fail for a client that has already
                        // been through one, and that one is validated.
                        if let Ok(t) = self.endpoint.retry(incoming, &mut buf) {
                            out.push(answer(t, &buf));
                        }
                        return true;
                    }
                    Admission::Refuse => {
                        let mut buf = Vec::new();
                        let t = self.endpoint.refuse(incoming, &mut buf);
                        out.push(answer(t, &buf));
                        return true;
                    }
                }
                let mut buf = Vec::new();
                match self.endpoint.accept(incoming, now, &mut buf, None) {
                    Ok((handle, conn)) => self.conns.push(ConnEntry {
                        handle,
                        conn,
                        peer_addr: from,
                        route: None,
                        up: false,
                        dead: false,
                        created_at: now,
                        closing: false,
                        dialed: false,
                        proven: false,
                    }),
                    Err(e) => {
                        if let Some(t) = e.response {
                            out.push(OutPacket {
                                dst: t.destination,
                                bytes: buf[..t.size].to_vec(),
                            });
                        }
                    }
                }
                true
            }
        }
    }

    /// Drive every connection one step: timers, endpoint-event round trip,
    /// connection events (marking newly-established connections in `newly_up`
    /// with their `max_datagram_size`, draining received DATAGRAM frames into
    /// `recv`), then draining `poll_transmit` into `out` (one datagram per QUIC
    /// packet — `max_datagrams = 1`). Reaps lost connections.
    pub(crate) fn drive(
        &mut self,
        now: Instant,
        out: &mut Vec<OutPacket>,
        recv: &mut Vec<(ConnectionHandle, SocketAddr, Bytes)>,
        newly_up: &mut Vec<usize>,
    ) {
        let Self {
            endpoint, conns, ..
        } = self;
        for entry in conns.iter_mut() {
            entry.conn.handle_timeout(now);

            while let Some(ev) = entry.conn.poll_endpoint_events() {
                if let Some(cev) = endpoint.handle_event(entry.handle, ev) {
                    entry.conn.handle_event(cev);
                }
            }

            while let Some(event) = entry.conn.poll() {
                match event {
                    Event::Connected => {
                        if !entry.up {
                            entry.up = true;
                            if let Some(mds) = entry.conn.datagrams().max_size() {
                                newly_up.push(mds);
                            }
                        }
                    }
                    Event::DatagramReceived => {
                        while let Some(bytes) = entry.conn.datagrams().recv() {
                            recv.push((
                                entry.handle,
                                entry.route.unwrap_or(entry.peer_addr),
                                bytes,
                            ));
                        }
                    }
                    Event::ConnectionLost { .. } => entry.dead = true,
                    _ => {}
                }
            }

            let age = now.saturating_duration_since(entry.created_at);
            if (!entry.up && age > QUIC_HANDSHAKE_TIMEOUT)
                || (entry.unproven() && age > QUIC_UNPROVEN_TIMEOUT)
            {
                entry.dead = true;
            }

            drain_transmits(&mut entry.conn, now, out);
        }
        conns.retain_mut(|c| {
            if c.dead {
                forget(endpoint, c);
            }
            !c.dead && !(c.closing && c.conn.is_drained())
        });
    }

    /// Hand one yip egress datagram to the connection for `dst`.
    ///
    /// `PeerManager` already splits handshake Inits to the DATAGRAM budget
    /// ([`PeerManager::set_max_egress_len`]), and those `HandshakeFrag`
    /// packets go as they are. Two kinds of datagram can still exceed the
    /// 1162-byte budget, and they are split here into `HandshakeFrag` packets
    /// that the peer's `PeerManager` reassembles:
    /// - a `HandshakeResp` (about 1196 B with ML-KEM-768), which `PeerManager`
    ///   sends whole;
    /// - an `EncryptedControl` frame carrying a single gossip record too large
    ///   for one datagram (a cert with a post-quantum key is about 1.5 KB).
    ///
    /// A `HandshakeInit` sent before the budget was known is split the same
    /// way. The fragment `message_id` is derived from the datagram's bytes,
    /// so a retransmitted flight reuses it and its fragments complete one
    /// reassembly instead of starting another. Anything else goes as is
    /// ([`QuicEndpoint::send_datagram`]), and is refused if too large.
    pub(crate) fn send_yip_datagram(
        &mut self,
        dst: SocketAddr,
        bytes: &[u8],
        now: Instant,
        out: &mut Vec<OutPacket>,
    ) -> Result<(), QuicSendError> {
        let entry = self.live_conn(dst).ok_or(QuicSendError::NoConnection)?;
        Self::send_yip_on(entry, bytes, now, out)
    }

    /// Direct response to a received QUIC datagram, including a cookie
    /// challenge issued before a configured endpoint can be identified.
    pub(crate) fn reply_on(
        &mut self,
        handle: ConnectionHandle,
        bytes: &[u8],
        now: Instant,
        out: &mut Vec<OutPacket>,
    ) -> Result<(), QuicSendError> {
        let entry = self
            .conns
            .iter_mut()
            .find(|c| c.handle == handle && c.up && !c.dead && !c.closing)
            .ok_or(QuicSendError::NoConnection)?;
        Self::send_yip_on(entry, bytes, now, out)
    }

    fn send_yip_on(
        entry: &mut ConnEntry,
        bytes: &[u8],
        now: Instant,
        out: &mut Vec<OutPacket>,
    ) -> Result<(), QuicSendError> {
        // The packet type is the plaintext first byte: `transport=quic` and
        // `obf_psk` are mutually exclusive (config.rs refuses both), so no
        // datagram reaching here is obfuscated.
        let splittable = matches!(
            bytes.first(),
            Some(&t) if t == PacketType::HandshakeInit as u8
                || t == PacketType::HandshakeInitCookie as u8
                || t == PacketType::HandshakeResp as u8
                || t == PacketType::EncryptedControl as u8
        );
        let budget = if splittable {
            entry.conn.datagrams().max_size()
        } else {
            None
        };
        match budget {
            // `chunk_handshake_datagram` returns a datagram that fits whole.
            Some(budget) => {
                let id = flight_id(bytes);
                for frag in yip_wire::fragment::chunk_handshake_datagram(bytes, budget, id) {
                    send_on(entry, Bytes::from(frag), now, out)?;
                }
                Ok(())
            }
            None => send_on(entry, Bytes::copy_from_slice(bytes), now, out),
        }
    }

    /// Hand one plain yip datagram to the QUIC connection for `dst` as a single
    /// DATAGRAM frame, then flush that connection's transmits into `out` so the
    /// datagram rides its own QUIC packet (1 yip datagram per QUIC packet — FEC
    /// loss independence). Oversized datagrams are rejected, never truncated.
    fn send_datagram(
        &mut self,
        dst: SocketAddr,
        payload: Bytes,
        now: Instant,
        out: &mut Vec<OutPacket>,
    ) -> Result<(), QuicSendError> {
        let entry = self.live_conn(dst).ok_or(QuicSendError::NoConnection)?;
        send_on(entry, payload, now, out)
    }

    /// The established (1-RTT), live connection to `dst`, if any.
    fn live_conn(&mut self, dst: SocketAddr) -> Option<&mut ConnEntry> {
        // Prefer the newest proven connection on reconnect. Until
        // proof, an exact address match lets the first Init go out.
        let dst = canonical_endpoint(dst);
        let mut pending = None;
        for c in self.conns.iter_mut().rev() {
            if c.matches_route(dst) && c.up && !c.dead && !c.closing {
                if c.proven {
                    return Some(c);
                }
                pending.get_or_insert(c);
            }
        }
        pending
    }

    /// Drain any pending transmits across all connections into `out` (used after
    /// a batch of sends to flush handshake/ACK progression).
    pub(crate) fn flush_transmits(&mut self, now: Instant, out: &mut Vec<OutPacket>) {
        for entry in &mut self.conns {
            drain_transmits(&mut entry.conn, now, out);
        }
    }

    /// The soonest `Connection::poll_timeout` across all connections, expressed
    /// as an epoll timeout in ms, clamped to `[0, 10]` so `PeerManager::tick`
    /// still fires at least every 10 ms and quinn timers are never overslept.
    pub(crate) fn next_timeout_ms(&mut self, now: Instant) -> i32 {
        let mut earliest: Option<Instant> = None;
        for entry in &mut self.conns {
            if let Some(t) = entry.conn.poll_timeout() {
                earliest = Some(earliest.map_or(t, |e| e.min(t)));
            }
        }
        match earliest {
            None => 10,
            Some(t) if t <= now => 0,
            Some(t) => {
                let ms = (t - now).as_millis();
                i32::try_from(ms.min(10)).unwrap_or(10)
            }
        }
    }
}

/// The `HandshakeFrag` `message_id` for a datagram split at the QUIC egress:
/// FNV-1a of its bytes. Equal for a verbatim retransmit (so its fragments
/// fill the same reassembly), and different flights from one sender collide
/// only by chance (the reassembler then drops the mixed message, as for any
/// corrupt one, and the next retransmit recovers).
fn flight_id(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// Drain one connection's `poll_transmit` queue into `out`, one UDP datagram per
/// entry (`max_datagrams = 1`: no GSO batching, one DATAGRAM frame per packet).
fn drain_transmits(conn: &mut Connection, now: Instant, out: &mut Vec<OutPacket>) {
    let mut buf = Vec::new();
    while let Some(t) = conn.poll_transmit(now, 1, &mut buf) {
        out.push(OutPacket {
            dst: t.destination,
            bytes: buf[..t.size].to_vec(),
        });
        buf.clear();
    }
}

/// Take a `PeerManager` UDP/TUN outcome as owned data, decoupling it from the
/// manager borrow so the caller can immediately drive QUIC sends.
fn owned_out(out: DispatchOut<'_>) -> (Vec<Vec<u8>>, Vec<yip_io::poll::EgressDatagram>) {
    match out {
        DispatchOut::None => (Vec::new(), Vec::new()),
        DispatchOut::Tun(inner) => (vec![inner.to_vec()], Vec::new()),
        DispatchOut::Udp(dgs) => (Vec::new(), dgs.to_vec()),
        DispatchOut::Both(inner, dgs) => (vec![inner.to_vec()], dgs.to_vec()),
        DispatchOut::TunBatch(batch) => (batch.to_vec(), Vec::new()),
        DispatchOut::TunBatchThenUdp(batch, dgs) => (batch.to_vec(), dgs.to_vec()),
    }
}

/// Send each yip egress datagram over its QUIC connection, logging (and
/// dropping, never truncating) any that don't fit or have no live connection.
fn send_egress(
    qe: &mut QuicEndpoint,
    egress: &[yip_io::poll::EgressDatagram],
    now: Instant,
    out: &mut Vec<OutPacket>,
) {
    for d in egress {
        match qe.send_yip_datagram(d.dst, &d.bytes, now, out) {
            Ok(()) => {}
            Err(QuicSendError::NoConnection) => {
                eprintln!(
                    "quic: no live connection to {}; dropping egress datagram",
                    d.dst
                );
            }
            Err(QuicSendError::Datagram(cause)) => {
                eprintln!(
                    "quic: QUIC rejected egress datagram to {} ({cause}); dropped",
                    d.dst
                );
            }
        }
    }
}

/// Write a decoded inner frame to the TUN device (best-effort: a single failed
/// write is logged and swallowed rather than tearing down the tunnel).
fn write_tun(tun_fd: RawFd, inner: &[u8]) {
    if let Err(e) = write_fd(tun_fd, inner) {
        eprintln!("quic: tun write error: {e}");
    }
}

// ── public entry point ─────────────────────────────────────────────────────────

/// A client-role peer we must keep a QUIC connection open to.
struct ClientPeer {
    addr: SocketAddr,
    /// When we last called `connect` (debounces reconnect after loss).
    last_attempt: Option<Instant>,
}

/// Minimum spacing between `connect` attempts for a client-role peer whose
/// connection is missing or was lost.
const RECONNECT_DEBOUNCE_MS: u128 = 1_000;

/// Run the QUIC-mimicry data loop until a fatal I/O error.
///
/// `peers` is the list of `(peer_public_key, endpoint)` for every peer with a
/// known direct endpoint. This node opens a QUIC connection to each peer for
/// which it is the client by static-key order (see [`connection_role`]) and
/// accepts from the rest. `manager` is driven UNCHANGED — it runs the inner
/// yip Noise-IK/FEC/AEAD protocol inside the QUIC DATAGRAM frames.
pub fn run_quic(
    sock: UdpSocket,
    tun_fd: RawFd,
    manager: &mut PeerManager,
    local_pub: [u8; 32],
    peers: &[([u8; 32], SocketAddr)],
) -> io::Result<()> {
    let poller = Epoll::new(sock.as_raw_fd(), tun_fd)?;

    let mut qe = QuicEndpoint::new();
    qe.set_peer_ips(peers.iter().map(|(_, addr)| addr.ip()));
    let start = Instant::now();
    size_for_quic(manager);

    // Client-role peers we must dial; server-role peers are reached by accepting.
    let mut client_peers: Vec<ClientPeer> = peers
        .iter()
        .filter(|(pk, _)| connection_role(&local_pub, pk) == ConnRole::Client)
        .map(|(_, addr)| ClientPeer {
            addr: *addr,
            last_attempt: None,
        })
        .collect();

    let mut tun_batch = Vec::new();

    loop {
        if manager.should_stop() {
            return Ok(());
        }
        let now = Instant::now();
        let mut out: Vec<OutPacket> = Vec::new();

        // (Re)dial any client-role peer whose connection is missing, debounced.
        for cp in &mut client_peers {
            if qe.has_conn_to(cp.addr) {
                continue;
            }
            let due = cp
                .last_attempt
                .is_none_or(|t| now.duration_since(t).as_millis() >= RECONNECT_DEBOUNCE_MS);
            if due {
                cp.last_attempt = Some(now);
                if let Err(e) = qe.connect(now, cp.addr) {
                    eprintln!("quic: connect to {} failed: {e:?}", cp.addr);
                }
            }
        }

        // Wait for I/O or the next quinn timer / 10 ms tick, whichever is sooner.
        // ...or the next FEC copy owed (#522).
        let timeout_ms = clamp_to_copy(qe.next_timeout_ms(now), manager, &start);
        let ready = poller.wait(timeout_ms)?;
        // Recompute the clock after the (up-to-10 ms) wait so the manager's
        // `now_ms` and quinn's `now` agree for this iteration's work.
        let now = Instant::now();
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // 1. Ingest UDP → endpoint (routes to connections / accepts new ones).
        if ready.udp {
            recv_all_udp(&sock, &mut qe, now, &mut out)?;
        }

        // 2. Drive connections: events + received DATAGRAM frames + transmits.
        let mut recv = Vec::new();
        qe.drive(now, &mut out, &mut recv, &mut Vec::new());

        // 3. Each received DATAGRAM frame is a plain yip datagram → PeerManager.
        for (handle, peer_addr, payload) in recv {
            let (tun, egress) = owned_out(manager.on_udp(peer_addr, &payload, now_ms));
            if manager.take_proven_sender().is_some() {
                qe.prove(handle, None);
            }
            for inner in tun {
                write_tun(tun_fd, &inner);
            }
            send_egress(&mut qe, &egress, now, &mut out);
        }

        // 4. TUN frames → PeerManager → QUIC egress.
        if ready.tun {
            drain_tun(tun_fd, manager, &mut qe, now, now_ms, &mut out);
        }

        // 5. Cadence tick (feedback / keepalive / handshake retry / cover).
        let ticked = manager.tick(now_ms).map(|dgs| dgs.to_vec());
        if let Some(egress) = ticked {
            send_egress(&mut qe, &egress, now, &mut out);
        }
        manager.drain_tun(&mut tun_batch);
        for inner in tun_batch.drain(..) {
            write_tun(tun_fd, &inner);
        }

        // 6. Flush any transmits the sends/handshake progression produced.
        qe.flush_transmits(now, &mut out);

        // 7. Put everything on the wire.
        for p in &out {
            send_packet(&sock, p);
        }
    }
}

/// [`QuicEndpoint::send_datagram`] on a connection already looked up.
fn send_on(
    entry: &mut ConnEntry,
    payload: Bytes,
    now: Instant,
    out: &mut Vec<OutPacket>,
) -> Result<(), QuicSendError> {
    entry
        .conn
        .datagrams()
        .send(payload, false)
        .map_err(QuicSendError::Datagram)?;
    drain_transmits(&mut entry.conn, now, out);
    Ok(())
}

/// `wait_ms`, or less if a FEC copy falls due sooner (#522): a copy owed to
/// the last packet of a flight must not wait out a whole tick.
pub(crate) fn clamp_to_copy(wait_ms: i32, manager: &PeerManager, start: &Instant) -> i32 {
    let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    match manager.next_copy_delay_ms(now_ms) {
        Some(d) => wait_ms.min(i32::try_from(d).unwrap_or(i32::MAX)),
        None => wait_ms,
    }
}

/// Send one packet; one that cannot be sent is dropped and counted.
fn send_packet(sock: &UdpSocket, p: &OutPacket) {
    if let Err(e) = sock.send_to(&p.bytes, p.dst) {
        yip_io::send_error::note_dropped(&e, 1);
    }
}

/// Size what `manager` sends for the QUIC costume: every session's symbols,
/// pinned, and the longest datagram, both for the fixed MTU and before any
/// connection is up. Never from a connection's own limit: the peer names that
/// one, and QUIC does not say who the peer is.
fn size_for_quic(manager: &mut PeerManager) {
    manager.pin_data_symbol_size(quic_symbol_size(quic_datagram_budget()));
    manager.set_max_egress_len(quic_datagram_budget());
}

/// Drain pending datagrams from the UDP socket (non-blocking) into the
/// endpoint. Transient/would-block conditions end the drain; a fatal error
/// propagates.
fn recv_all_udp(
    sock: &UdpSocket,
    qe: &mut QuicEndpoint,
    now: Instant,
    out: &mut Vec<OutPacket>,
) -> io::Result<()> {
    drain_udp_with(
        |buf| sock.recv_from(buf),
        |from, bytes| qe.handle_datagram(now, from, bytes, out),
    )
}

/// [`recv_all_udp`]'s loop: `recv` until it would block, handing each
/// datagram to `handle`.
fn drain_udp_with(
    mut recv: impl FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)>,
    mut handle: impl FnMut(SocketAddr, BytesMut),
) -> io::Result<()> {
    let mut buf = [0u8; MAX_WIRE_DATAGRAM];
    let mut errors = yip_io::send_error::RecvErrors::new();
    // Bounded, like `drain_tun`, so that neither source starves the other.
    for _ in 0..yip_io::poll::MAX_UDP_BATCHES_PER_WAKE * yip_io::MAX_DATAGRAM_BATCH {
        match recv(&mut buf) {
            Ok((n, from)) => {
                errors.received();
                handle(from, BytesMut::from(&buf[..n]));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            // Interrupted, or another error that leaves the socket usable.
            Err(e) if errors.soft(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Drain pending frames from the TUN device (non-blocking) through the
/// manager and out over QUIC. TUN read errors other than would-block are logged
/// and end the drain (a transient TUN read failure must not tear down the loop).
fn drain_tun(
    tun_fd: RawFd,
    manager: &mut PeerManager,
    qe: &mut QuicEndpoint,
    now: Instant,
    now_ms: u64,
    out: &mut Vec<OutPacket>,
) {
    let mut buf = [0u8; MAX_WIRE_DATAGRAM];
    for _ in 0..yip_io::poll::MAX_TUN_READS_PER_WAKE {
        match read_fd(tun_fd, &mut buf) {
            Ok(0) => return,
            Ok(n) => {
                let egress = manager.on_tun(&buf[..n], now_ms).to_vec();
                send_egress(qe, &egress, now, out);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("quic: tun read error: {e}");
                return;
            }
        }
    }
}

// ── tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod listener_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    impl QuicEndpoint {
        pub(crate) fn peer_ips(&self) -> &[IpAddr] {
            &self.peer_ips
        }

        pub(crate) fn is_proven(&self, addr: SocketAddr) -> bool {
            let addr = canonical_endpoint(addr);
            self.conns.iter().any(|c| c.peer_addr == addr && c.proven)
        }
    }

    /// An empty socket ends the drain at the first receive: it does not
    /// spin to the bound on would-block.
    #[test]
    fn drain_udp_stops_at_the_first_would_block() {
        let mut calls = 0;
        let mut handled = 0;
        let r = drain_udp_with(
            |_| {
                calls += 1;
                Err(io::Error::from_raw_os_error(libc::EAGAIN))
            },
            |_, _| handled += 1,
        );
        assert!(r.is_ok());
        assert_eq!((calls, handled), (1, 0));
    }

    /// A socket that never runs dry is read at most
    /// `MAX_UDP_BATCHES_PER_WAKE * MAX_DATAGRAM_BATCH` times per wake, so the
    /// TUN side still gets its turn.
    #[test]
    fn drain_udp_stops_after_its_bound() {
        use yip_io::{poll::MAX_UDP_BATCHES_PER_WAKE as B, MAX_DATAGRAM_BATCH as D};
        // Else a bound of `B + D` would pass too.
        assert_ne!(B * D, B + D);
        let from: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut calls = 0;
        let mut handled = 0;
        let r = drain_udp_with(
            |_| {
                calls += 1;
                Ok((1, from))
            },
            |_, _| handled += 1,
        );
        assert!(r.is_ok());
        assert_eq!((calls, handled), (B * D, B * D));
    }

    /// An interrupted receive is retried, each datagram handed on, and an
    /// error that leaves the socket unusable ends the drain with it.
    #[test]
    fn drain_udp_retries_soft_errors_and_returns_hard_ones() {
        let from: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut script = vec![
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Ok(3),
            Err(io::Error::from_raw_os_error(libc::EAGAIN)),
        ]
        .into_iter();
        let mut calls = 0;
        let mut got = Vec::new();
        let r = drain_udp_with(
            |buf| {
                calls += 1;
                let n = script.next().unwrap()?;
                buf[..n].copy_from_slice(b"abc");
                Ok((n, from))
            },
            |src, b| got.push((src, b.to_vec())),
        );
        assert!(r.is_ok());
        assert_eq!(calls, 3);
        assert_eq!(got, vec![(from, b"abc".to_vec())]);

        let r = drain_udp_with(
            |_| Err(io::Error::from_raw_os_error(libc::EBADF)),
            |_, _| panic!("nothing to hand on"),
        );
        assert_eq!(r.unwrap_err().raw_os_error(), Some(libc::EBADF));
    }

    /// An in-process client+server pair driven synchronously (no real sockets,
    /// no netns): packets are shuttled by destination address, `now` advances
    /// monotonically in virtual time. This exercises exactly the pump surface
    /// `run_quic` uses (`handle_datagram` / `drive` / `send_datagram`).
    struct TestPair {
        client: QuicEndpoint,
        server: QuicEndpoint,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        now: Instant,
        pending: Vec<OutPacket>,
        recvd: Vec<(SocketAddr, Vec<u8>)>,
        /// Drop one in `drop_one_in` delivered packets (both directions); 0 = lossless.
        drop_one_in: u64,
        /// Deterministic LCG state for the dropper (no `rand` in tests).
        rng: u64,
    }

    impl TestPair {
        fn new() -> Self {
            Self::with_addrs("127.0.0.1:1", "127.0.0.1:2")
        }

        fn with_addrs(client_addr: &str, server_addr: &str) -> Self {
            Self::build(client_addr, server_addr, None)
        }

        /// Both endpoints' quinn RNGs seeded (connection ids, packet-number
        /// skips), so a lossy run can be reproduced.
        fn seeded() -> Self {
            Self::build("127.0.0.1:1", "127.0.0.1:2", Some([0x52; 32]))
        }

        fn build(client_addr: &str, server_addr: &str, seed: Option<[u8; 32]>) -> Self {
            let client_addr: SocketAddr = client_addr.parse().unwrap();
            let server_addr: SocketAddr = server_addr.parse().unwrap();
            let endpoint = |seed| {
                let mut cfg = EndpointConfig::default();
                cfg.rng_seed(seed);
                QuicEndpoint::with_endpoint_config(cfg)
            };
            let mut client = endpoint(seed);
            let server = endpoint(seed.map(|mut s| {
                s[0] ^= 1;
                s
            }));
            let now = Instant::now();
            client.connect(now, server_addr).expect("client connect");
            Self {
                client,
                server,
                client_addr,
                server_addr,
                now,
                pending: Vec::new(),
                recvd: Vec::new(),
                drop_one_in: 0,
                rng: 0x5DEE_CE66_D1CE_4E5B,
            }
        }

        /// Deterministic pseudo-random drop decision (one in `drop_one_in`).
        fn drop_this(&mut self) -> bool {
            if self.drop_one_in == 0 {
                return false;
            }
            self.rng = self
                .rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.rng >> 33).is_multiple_of(self.drop_one_in)
        }

        /// One round: drive both endpoints, then deliver every in-flight packet
        /// by destination address (which may enqueue stateless responses).
        fn round(&mut self) {
            let mut newly_up = Vec::new();
            let mut recv = Vec::new();
            self.client
                .drive(self.now, &mut self.pending, &mut recv, &mut newly_up);
            self.server
                .drive(self.now, &mut self.pending, &mut recv, &mut newly_up);
            for (_, addr, bytes) in recv {
                self.recvd.push((addr, bytes.to_vec()));
            }

            let batch = std::mem::take(&mut self.pending);
            for p in batch {
                if self.drop_this() {
                    continue;
                }
                if p.dst == canonical_endpoint(self.server_addr) {
                    self.server.handle_datagram(
                        self.now,
                        self.client_addr,
                        BytesMut::from(&p.bytes[..]),
                        &mut self.pending,
                    );
                } else if p.dst == canonical_endpoint(self.client_addr) {
                    self.client.handle_datagram(
                        self.now,
                        self.server_addr,
                        BytesMut::from(&p.bytes[..]),
                        &mut self.pending,
                    );
                }
            }
            self.now += Duration::from_millis(1);
        }

        fn run(&mut self, rounds: usize) {
            for _ in 0..rounds {
                self.round();
            }
        }

        fn established(&self) -> bool {
            self.client.conns.iter().any(|c| c.up) && self.server.conns.iter().any(|c| c.up)
        }

        fn client_max_datagram(&mut self) -> Option<usize> {
            self.client
                .conns
                .first_mut()
                .and_then(|c| c.conn.datagrams().max_size())
        }

        /// The client connection's current QUIC path MTU and black-hole count.
        fn client_path(&mut self) -> (u16, u64) {
            let stats = self.client.conns[0].conn.stats();
            (stats.path.current_mtu, stats.path.black_holes_detected)
        }

        /// The server connection's current QUIC path MTU.
        fn server_mtu(&mut self) -> u16 {
            self.server.conns[0].conn.stats().path.current_mtu
        }

        /// Send one yip egress datagram from the client the way `run_quic`
        /// does (handshake flights split to fit).
        fn send_client_yip(&mut self, bytes: &[u8]) -> Result<(), QuicSendError> {
            let mut out = Vec::new();
            let r = self
                .client
                .send_yip_datagram(self.server_addr, bytes, self.now, &mut out);
            self.pending.extend(out);
            r
        }

        fn send_client(&mut self, payload: Bytes) -> Result<(), QuicSendError> {
            let mut out = Vec::new();
            let r = self
                .client
                .send_datagram(self.server_addr, payload, self.now, &mut out);
            self.pending.extend(out);
            r
        }
    }

    #[test]
    fn closing_a_carrier_disables_only_that_live_destination() {
        let mut pair = TestPair::new();
        let target = pair.server_addr;
        let other = pair.client_addr;
        assert!(pair.client.any_conn_to(target));
        assert!(pair.client.has_conn_to(target));
        assert!(!pair.client.is_up_to(target), "no handshake yet");
        pair.run(300);
        assert!(pair.client.is_up_to(target));
        assert!(!pair.client.any_conn_to(other));
        assert!(!pair.client.has_conn_to(other));
        assert!(!pair.client.is_up_to(other));

        pair.client.close_to(other, pair.now);
        assert!(pair.client.is_up_to(target));
        pair.client.close_to(target, pair.now);
        pair.client.close_to(target, pair.now);
        assert!(pair.client.any_conn_to(target), "still draining");
        assert!(!pair.client.has_conn_to(target));
        assert!(!pair.client.is_up_to(target));
        assert!(pair.client.live_conn(target).is_none());
        pair.round();
        assert!(
            pair.client.any_conn_to(target),
            "retain the closing connection until QUIC finishes draining"
        );
        pair.run(1_000);
        assert!(!pair.client.any_conn_to(target));
        assert_eq!(pair.client.conn_count(), 0);
    }

    #[test]
    fn dual_stack_ipv4_endpoints_share_one_quic_path() {
        // Deliver packets with the addresses recv_from on a dual-stack
        // socket yields, and use the configured IPv4 addresses for egress.
        let mut pair = TestPair::new();
        let client = pair.client_addr;
        let server = pair.server_addr;
        pair.client_addr = "[::ffff:127.0.0.1]:1".parse().unwrap();
        pair.server_addr = "[::ffff:127.0.0.1]:2".parse().unwrap();
        pair.run(300);
        assert!(pair.established());
        assert!(pair.client.has_conn_to(pair.server_addr));
        assert!(pair.client.is_up_to(server));
        assert!(pair.server.any_conn_to(pair.client_addr));
        let handle = pair.server.live_conn(client).unwrap().handle;
        pair.server.prove(handle, Some(client));
        assert!(pair.server.is_up_to(pair.client_addr));
        assert!(pair.server.is_proven(client));
        pair.server
            .send_yip_datagram(client, b"hello", pair.now, &mut pair.pending)
            .unwrap();
        pair.run(50);
        assert!(pair.recvd.contains(&(server, b"hello".to_vec())));
        pair.server.close_to(pair.client_addr, pair.now);
        assert!(!pair.server.is_up_to(client));
    }

    #[test]
    fn a_proven_quic_route_keeps_the_outer_socket_and_closes_by_configured_endpoint() {
        let mut pair = TestPair::new();
        pair.run(300);
        let observed = pair.client_addr;
        let configured = SocketAddr::new(observed.ip(), observed.port() + 1);
        let handle = pair.server.live_conn(observed).unwrap().handle;
        pair.server.prove(handle, Some(configured));
        assert!(pair.server.any_conn_to(observed));
        assert!(!pair.server.is_up_to(observed));
        assert!(pair.server.is_up_to(configured));
        assert_eq!(pair.server.live_conn(configured).unwrap().handle, handle);
        pair.server.close_to(configured, pair.now);
        assert!(pair.server.live_conn(configured).is_none());
        assert!(pair
            .server
            .reply_on(handle, &[7], pair.now, &mut Vec::new())
            .is_err());
    }

    #[test]
    fn a_dead_connection_cannot_route_or_carry_another_datagram() {
        let mut pair = TestPair::new();
        pair.run(300);
        let addr = pair.server_addr;
        pair.client.conns[0].dead = true;
        assert!(!pair.client.any_conn_to(addr));
        assert!(!pair.client.has_conn_to(addr));
        assert!(!pair.client.is_up_to(addr));
        assert!(pair.client.live_conn(addr).is_none());
        pair.round();
        assert_eq!(pair.client.conn_count(), 0);
    }

    #[test]
    fn quic_symbol_size_matches_spec() {
        assert_eq!(QUIC_YIP_OVERHEAD, 36);
        // yip's PLPMTUD floor tier.
        assert_eq!(QUIC_SYMBOL_CAP, 1120);
        // quinn at 1200: mds 1162 ⇒ min(1162 - 36, 1120) = 1120.
        assert_eq!(quic_symbol_size(1162), 1120);
        // Constrained path: 1000 − 36 = 964.
        assert_eq!(quic_symbol_size(1000), 964);
        // Pathologically small: saturates to 0, never underflows/panics.
        assert_eq!(quic_symbol_size(10), 0);
    }

    #[test]
    fn connection_role_is_by_static_key_order() {
        let small = [0x01u8; 32];
        let large = [0x02u8; 32];
        assert_eq!(connection_role(&small, &large), ConnRole::Client);
        assert_eq!(connection_role(&large, &small), ConnRole::Server);
        // Degenerate tie (cannot happen in practice) resolves to Server.
        assert_eq!(connection_role(&small, &small), ConnRole::Server);
    }

    #[test]
    fn client_server_handshake_reaches_1rtt() {
        let mut pair = TestPair::new();
        pair.run(300);
        assert!(
            pair.established(),
            "both endpoints must reach 1-RTT via the sans-IO pump"
        );
    }

    #[test]
    fn yip_datagram_round_trips_through_a_datagram_frame() {
        let mut pair = TestPair::new();
        pair.run(300);
        assert!(pair.established(), "handshake must complete first");

        // A yip-datagram-sized blob (a plausible FEC symbol payload).
        let payload = Bytes::from(vec![0xABu8; 1000]);
        pair.send_client(payload.clone()).expect("send datagram");
        pair.run(30);

        // The server must have received exactly these bytes, tagged with the
        // client's address (the `on_udp` source the real PeerManager keys on).
        assert!(
            pair.recvd
                .iter()
                .any(|(addr, bytes)| *addr == pair.client_addr && bytes.as_slice() == payload),
            "server did not receive the datagram intact; got {:?}",
            pair.recvd
        );
    }

    #[test]
    fn oversized_datagram_is_rejected_not_truncated() {
        let mut pair = TestPair::new();
        pair.run(300);
        assert!(pair.established(), "handshake must complete first");

        let max = pair
            .client_max_datagram()
            .expect("established connection advertises a max datagram size");
        let oversized = Bytes::from(vec![0x5Au8; max + 1]);

        let err = pair
            .send_client(oversized)
            .expect_err("oversized datagram must be rejected");
        assert!(
            matches!(err, QuicSendError::Datagram(SendDatagramError::TooLarge)),
            "expected TooLarge, got {err:?}"
        );

        // And nothing of that size must reach the peer (no silent truncation).
        pair.run(20);
        assert!(
            !pair.recvd.iter().any(|(_, bytes)| bytes.len() > max),
            "an over-max datagram must never appear on the peer (would be truncation)"
        );
    }

    #[test]
    fn max_datagram_size_stays_within_symbol_budget() {
        // Sanity: a freshly-established connection's MDS yields a symbol size no
        // larger than the cap and strictly inside the datagram budget.
        let mut pair = TestPair::new();
        pair.run(300);
        assert!(pair.established());
        let mds = pair.client_max_datagram().expect("established MDS");
        let sym = quic_symbol_size(mds);
        assert!(sym <= QUIC_SYMBOL_CAP, "symbol size {sym} exceeds cap");
        assert!(
            usize::from(sym) + QUIC_YIP_OVERHEAD <= mds || sym == QUIC_SYMBOL_CAP,
            "symbol size {sym} + overhead must fit MDS {mds}"
        );
    }

    #[test]
    fn quic_endpoint_enforces_max_conns_cap() {
        let mut server = QuicEndpoint::new();
        let now = Instant::now();

        // Fill server connections to capacity
        for i in 0..MAX_QUIC_CONNS {
            let addr: SocketAddr = format!("10.0.{}.{}:1234", i / 256, i % 256)
                .parse()
                .unwrap();
            server
                .connect(now, addr)
                .expect("server connect to fill capacity");
        }
        assert_eq!(server.conns.len(), MAX_QUIC_CONNS);

        // A new inbound connection attempt arrives from a client
        let mut client = QuicEndpoint::new();
        let client_addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();
        client.connect(now, server_addr).expect("client connect");

        let mut pending = Vec::new();
        let mut recv = Vec::new();
        let mut newly_up = Vec::new();
        client.drive(now, &mut pending, &mut recv, &mut newly_up);
        assert!(!pending.is_empty(), "client should emit initial packet");

        // Deliver initial packet to server
        server.handle_datagram(
            now,
            client_addr,
            BytesMut::from(&pending[0].bytes[..]),
            &mut Vec::new(),
        );

        // Connection cap must be enforced: conns count unchanged, and client_addr not admitted
        assert_eq!(server.conns.len(), MAX_QUIC_CONNS);
        assert!(!server.has_conn_to(client_addr));
    }

    #[test]
    fn quic_endpoint_prunes_stalled_unauthenticated_connections() {
        let mut server = QuicEndpoint::new();
        let now = Instant::now();

        let mut client = QuicEndpoint::new();
        let client_addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:2".parse().unwrap();
        client.connect(now, server_addr).expect("client connect");

        let mut pending = Vec::new();
        let mut recv = Vec::new();
        let mut newly_up = Vec::new();
        client.drive(now, &mut pending, &mut recv, &mut newly_up);
        assert!(!pending.is_empty());

        // Ingest initial datagram on server so an unestablished connection is created
        server.handle_datagram(
            now,
            client_addr,
            BytesMut::from(&pending[0].bytes[..]),
            &mut Vec::new(),
        );
        assert_eq!(server.conns.len(), 1);
        assert!(!server.conns[0].up);

        // Advance time past QUIC_HANDSHAKE_TIMEOUT and drive
        let later = now + QUIC_HANDSHAKE_TIMEOUT + Duration::from_secs(1);
        let mut out = Vec::new();
        server.drive(later, &mut out, &mut recv, &mut newly_up);

        // Stalled unauthenticated connection must be reaped
        assert!(server.conns.is_empty());
    }

    /// #533: the first packet a QUIC client sends is the padded Initial, and
    /// its size is the cheapest fingerprint there is. It must be RFC 9000's
    /// 1200 (quinn's, curl's and Cloudflare quiche's default; browsers send
    /// 1200 to 1252), over IPv4 and IPv6 alike. The server's first flight
    /// and every later packet stay within the same MTU, so nothing needs a
    /// path wider than 1200 + IP + UDP headers.
    #[test]
    fn initials_are_browser_sized_and_no_packet_exceeds_the_mtu() {
        for (client, server, mtu) in [
            ("127.0.0.1:1", "127.0.0.1:2", 1200usize),
            ("[::1]:1", "[::1]:2", 1200),
        ] {
            let mut pair = TestPair::with_addrs(client, server);
            pair.client.drive(
                pair.now,
                &mut pair.pending,
                &mut Vec::new(),
                &mut Vec::new(),
            );
            let first = pair.pending.first().expect("client Initial");
            assert_eq!(first.bytes.len(), mtu, "client Initial over {client}");
            assert_eq!(first.bytes[0] & 0xf0, 0xc0, "a long-header Initial");

            let mut largest = 0;
            for _ in 0..2_000 {
                largest = pair
                    .pending
                    .iter()
                    .map(|p| p.bytes.len())
                    .fold(largest, usize::max);
                pair.round();
            }
            assert!(pair.established(), "handshake over {client}");
            assert_eq!(pair.client_path().0, mtu as u16, "client MTU over {client}");
            assert_eq!(
                usize::from(pair.server_mtu()),
                mtu,
                "server MTU over {client}"
            );
            assert!(largest <= mtu, "a {largest}-byte packet over {client}");
            let stats = pair.client.conns[0].conn.stats();
            assert_eq!(stats.path.sent_plpmtud_probes, 0, "PMTUD is off");
        }
    }

    #[test]
    fn quic_mtu_carries_the_largest_yip_datagram() {
        // QUIC_DATAGRAM_OVERHEAD matches what quinn takes off the path MTU,
        // and the budget carries a full symbol plus yip's framing.
        for (client, server) in [("127.0.0.1:1", "127.0.0.1:2"), ("[::1]:1", "[::1]:2")] {
            let mut pair = TestPair::with_addrs(client, server);
            pair.run(300);
            assert!(pair.established(), "handshake must complete first");
            let (mtu, _) = pair.client_path();
            let mds = pair.client_max_datagram().expect("established MDS");
            assert_eq!(
                usize::from(mtu) - mds,
                QUIC_DATAGRAM_OVERHEAD,
                "at MTU {mtu}"
            );
            assert_eq!(quic_symbol_size(mds), QUIC_SYMBOL_CAP);
            assert!(usize::from(QUIC_SYMBOL_CAP) + QUIC_YIP_OVERHEAD <= mds);
            // `run_quic`'s egress limit before any connection is up.
            assert_eq!(mds, quic_datagram_budget());
        }
    }

    /// #528: under random loss quinn's MTU black-hole detector fires (nearly
    /// every lost packet is a full-size yip datagram, so every loss burst
    /// looks like an MTU problem) and drops the path MTU to `min_mtu` for
    /// 60 s. While PMTUD had raised the MTU and yip's symbol with it, that
    /// left every full-size yip datagram `TooLarge`, and TCP in the tunnel
    /// stalled. With the MTU fixed at `min_mtu` there is nothing to drop: the
    /// budget never changes and a full-size yip datagram always fits.
    #[test]
    fn black_hole_under_random_loss_keeps_full_size_yip_datagrams() {
        let largest = usize::from(QUIC_SYMBOL_CAP) + QUIC_YIP_OVERHEAD;
        let mut pair = TestPair::seeded();
        pair.run(300);
        assert!(pair.established(), "handshake must complete first");
        let mds_before = pair.client_max_datagram().expect("established MDS");

        // 5% random loss, both directions, under a stream of datagrams as
        // large as quinn allows (what trips its black-hole detector).
        pair.drop_one_in = 20;
        for _ in 0..1_500 {
            for _ in 0..64 {
                let mds = pair.client_max_datagram().expect("established MDS");
                if mds != mds_before || mds < largest {
                    let (mtu, black_holes) = pair.client_path();
                    panic!(
                        "datagram budget {mds_before} -> {mds} (largest yip datagram \
                         {largest}): quinn MTU {mtu}, {black_holes} black hole(s)"
                    );
                }
                pair.send_client(Bytes::from(vec![0xA5u8; mds]))
                    .expect("a datagram of exactly max_size is accepted");
            }
            pair.round();
        }
        let (mtu_after, black_holes) = pair.client_path();
        // quinn counts only packets larger than `min_mtu` as black-hole
        // evidence; at a fixed MTU of `min_mtu` there are none, so the
        // detector never fires and the MTU never moves.
        assert_eq!(black_holes, 0, "no packet exceeds min_mtu");
        assert_eq!(mtu_after, QUIC_MTU);
    }

    /// Handshake flights (ML-KEM-768 Init about 1336 B, Resp about 1196 B) and
    /// a gossip frame with one post-quantum record are larger than the
    /// 1162-byte DATAGRAM budget. The QUIC egress splits them into
    /// `HandshakeFrag` packets that fit, and they reassemble into the
    /// original. Without this the inner handshake was refused as `TooLarge`,
    /// and the tunnel never came up wherever quinn could not raise its MTU (a
    /// narrow, ICMP-filtered path).
    #[test]
    fn oversized_handshake_flights_are_split_to_fit_a_datagram() {
        for (client, server) in [("127.0.0.1:1", "127.0.0.1:2"), ("[::1]:1", "[::1]:2")] {
            let mut pair = TestPair::with_addrs(client, server);
            pair.run(300);
            assert!(pair.established(), "handshake must complete first");
            let mds = pair.client_max_datagram().expect("established MDS");

            for (ptype, len) in [
                (PacketType::HandshakeInit, 1336usize),
                // #566: an Init rebuilt with a cookie is 24 bytes longer.
                (PacketType::HandshakeInitCookie, 1360),
                (PacketType::HandshakeResp, 1196),
                // A gossip frame holding one record with a post-quantum cert.
                (PacketType::EncryptedControl, 1520),
            ] {
                let mut flight: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                flight[0] = ptype as u8;
                pair.recvd.clear();
                pair.send_client_yip(&flight)
                    .expect("an oversized handshake flight is split, not refused");
                pair.run(30);

                let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();
                let mut assembled = None;
                for (_, bytes) in &pair.recvd {
                    assert!(
                        bytes.len() <= mds,
                        "a {}-byte fragment over {mds}",
                        bytes.len()
                    );
                    if bytes.len() == flight.len() {
                        assembled = Some(bytes.clone());
                    } else if let Ok(Some(full)) =
                        reassembler.process_datagram_from(Some(pair.client_addr), bytes)
                    {
                        assembled = Some(full);
                    }
                }
                assert_eq!(
                    assembled.as_deref(),
                    Some(flight.as_slice()),
                    "{ptype:?} of {len} B over {client} (budget {mds})"
                );
            }

            // A retransmitted flight reuses its fragment id, so its fragments
            // fill the reassembly the first send started.
            let mut flight = vec![0x11u8; 1400];
            flight[0] = PacketType::HandshakeResp as u8;
            let ids = |pair: &mut TestPair| {
                pair.recvd.clear();
                pair.send_client_yip(&flight).expect("split");
                pair.run(30);
                pair.recvd
                    .iter()
                    .map(|(_, b)| u32::from_be_bytes(b[2..6].try_into().unwrap()))
                    .collect::<Vec<_>>()
            };
            let first = ids(&mut pair);
            assert!(first.len() > 1 && first.iter().all(|&id| id == first[0]));
            assert_eq!(ids(&mut pair), first, "a retransmit reuses the id");

            // #566: a cookie reply is small and goes whole.
            let mut cookie = vec![0x22u8; yip_wire::cookie::COOKIE_REPLY_LEN];
            cookie[0] = PacketType::HandshakeCookie as u8;
            pair.recvd.clear();
            pair.send_client_yip(&cookie)
                .expect("a cookie reply goes whole");
            pair.run(30);
            assert!(pair.recvd.iter().any(|(_, b)| *b == cookie));

            // Anything else still goes whole, or not at all: data, and a
            // `HandshakeFrag` (already split by `PeerManager`, never re-split).
            for ptype in [PacketType::Data, PacketType::HandshakeFrag] {
                let mut dg = vec![0u8; mds + 1];
                dg[0] = ptype as u8;
                assert!(matches!(
                    pair.send_client_yip(&dg),
                    Err(QuicSendError::Datagram(SendDatagramError::TooLarge))
                ));
            }
        }
    }

    fn manager() -> PeerManager {
        let kp = yip_crypto::generate_keypair();
        PeerManager::new(
            kp.private,
            kp.public,
            &[],
            crate::mode::TunnelMode::L3Tun,
            None,
            None,
            false,
        )
    }

    /// A flight exactly as long as the DATAGRAM budget goes whole; one byte
    /// longer, it is split.
    #[test]
    fn a_flight_of_exactly_the_budget_goes_whole() {
        let mut pair = TestPair::new();
        pair.run(300);
        assert!(pair.established(), "handshake must complete first");
        let mds = pair.client_max_datagram().expect("established MDS");
        for len in [mds, mds + 1] {
            let mut flight = vec![0x33u8; len];
            flight[0] = PacketType::HandshakeResp as u8;
            pair.recvd.clear();
            pair.send_client_yip(&flight).expect("sent");
            pair.run(30);
            let whole = pair.recvd.iter().filter(|(_, b)| *b == flight).count();
            if len == mds {
                assert_eq!(pair.recvd.len(), 1, "{len} B goes as one datagram");
                assert_eq!(whole, 1);
            } else {
                assert!(pair.recvd.len() > 1, "{len} B is split");
                assert_eq!(whole, 0);
            }
        }
    }

    /// Only an established, live connection to the destination carries a
    /// datagram: not one still in its handshake, and not one to another
    /// address.
    #[test]
    fn sends_need_an_established_connection_to_the_destination() {
        let mut pair = TestPair::new();
        let mut flight = vec![0x44u8; 2000];
        flight[0] = PacketType::HandshakeResp as u8;
        assert!(matches!(
            pair.send_client_yip(&flight),
            Err(QuicSendError::NoConnection)
        ));
        assert!(matches!(
            pair.send_client(Bytes::from_static(b"x")),
            Err(QuicSendError::NoConnection)
        ));
        pair.run(300);
        assert!(pair.established(), "handshake must complete first");
        let elsewhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut out = Vec::new();
        for bytes in [&flight[..], &b"x"[..]] {
            assert!(matches!(
                pair.client
                    .send_yip_datagram(elsewhere, bytes, pair.now, &mut out),
                Err(QuicSendError::NoConnection)
            ));
        }
        assert!(out.is_empty());
    }

    /// `send_egress` puts each yip egress datagram on its connection.
    #[test]
    fn send_egress_delivers_each_datagram() {
        let mut pair = TestPair::new();
        pair.run(300);
        assert!(pair.established(), "handshake must complete first");
        let egress: Vec<_> = [0xABu8, 0xCD]
            .into_iter()
            .map(|b| yip_io::poll::EgressDatagram {
                fate: 0,
                dst: pair.server_addr,
                bytes: vec![b; 500],
                df_clear: false,
            })
            .collect();
        let mut out = Vec::new();
        send_egress(&mut pair.client, &egress, pair.now, &mut out);
        pair.pending.extend(out);
        pair.run(30);
        for d in &egress {
            assert!(
                pair.recvd.iter().any(|(_, b)| *b == d.bytes),
                "datagram {:#x} not delivered",
                d.bytes[0]
            );
        }
    }

    /// The fragment id is FNV-1a (32-bit) of the datagram.
    #[test]
    fn flight_id_is_fnv1a_32() {
        assert_eq!(flight_id(b""), 0x811c_9dc5);
        assert_eq!(flight_id(b"a"), 0xe40c_292c);
        assert_eq!(flight_id(b"foobar"), 0xbf9c_f968);
    }

    /// The sizes are the fixed MTU's, and set before anyone connects.
    #[test]
    fn the_node_is_sized_for_the_fixed_mtu() {
        let mut pm = manager();
        size_for_quic(&mut pm);
        assert_eq!(pm.data_symbol(), (QUIC_SYMBOL_CAP, true));
        assert_eq!(pm.control_bucket(), quic_datagram_budget());
    }

    /// An earlier send's error does not end the receive, an unusable socket
    /// does, and a packet that cannot be sent is counted.
    #[test]
    fn udp_errors_of_the_quic_loop() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let mut qe = QuicEndpoint::with_endpoint_config(EndpointConfig::default());
        let mut out = Vec::new();
        let before = yip_io::send_error::dropped(yip_io::send_error::DropReason::Refused);
        send_packet(
            &sock,
            &OutPacket {
                dst: "255.255.255.255:9".parse().unwrap(),
                bytes: b"x".to_vec(),
            },
        );
        assert!(yip_io::send_error::dropped(yip_io::send_error::DropReason::Refused) > before);

        // An address no other test binds.
        let closed = UdpSocket::bind("127.0.0.97:0").unwrap();
        sock.connect(closed.local_addr().unwrap()).unwrap();
        drop(closed);
        sock.send(b"x").unwrap();
        recv_all_udp(&sock, &mut qe, Instant::now(), &mut out).expect("goes on");

        let null = std::fs::File::open("/dev/null").unwrap();
        let null = UdpSocket::from(std::os::fd::OwnedFd::from(null));
        let e = recv_all_udp(&null, &mut qe, Instant::now(), &mut out).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK));
    }

    /// `run_quic` returns the error when it cannot watch its fds, rather
    /// than running or returning `Ok`.
    #[test]
    fn run_quic_returns_a_poller_error() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut pm = manager();
        let err = run_quic(sock, -1, &mut pm, [1u8; 32], &[]).expect_err("an invalid TUN fd");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn connect_sets_route_only_when_endpoint_is_non_canonical() {
        let mut qe = QuicEndpoint::with_endpoint_config(EndpointConfig::default());
        let now = Instant::now();
        let canonical: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:4001".parse().unwrap();
        qe.connect(now, canonical).unwrap();
        qe.connect(now, mapped).unwrap();
        assert_eq!(qe.conns[0].route, None);
        assert_eq!(qe.conns[1].route, Some(mapped));
    }
}
