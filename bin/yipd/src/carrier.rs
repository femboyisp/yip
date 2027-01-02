//! Per-peer transports (#565): the QUIC and TLS costumes, hosted by the
//! raw-UDP poll driver for the peers that use them.
//!
//! `transport=quic|tls` used to pick one whole-daemon loop (`quic::run_quic`
//! or `tls::run_tls`). [`Carriers`] instead lives in [`PeerManager`] on the
//! single-shard poll driver (`yip_io::poll::run_poll`), next to the raw path,
//! and carries only the peers whose transport is QUIC or TLS. The inner
//! protocol is unchanged either way: every datagram a carrier delivers goes
//! to `PeerManager::on_udp` attributed to the peer's endpoint, exactly as the
//! whole-daemon loops did, and the inner Noise handshake authenticates it.
//!
//! - **Egress.** Datagrams `PeerManager` addresses to a costume peer's
//!   endpoint are taken out of the poll driver's egress batch
//!   ([`Carriers::take_egress`]) and given to that peer's QUIC connection
//!   (whose packets go back into the batch, for the same UDP socket) or TLS
//!   stream. Everything else (raw peers, relays, the rendezvous) goes out raw.
//! - **Ingress.** A UDP datagram goes to quinn when it comes from an address
//!   we hold a QUIC connection to and quinn routes it to that connection, or
//!   when it is a QUIC v1 Initial and some peer uses QUIC
//!   ([`Carriers::ingest_udp`]). Anything else is a raw yip datagram. TLS
//!   connections are accepted from a configured peer IP and must prove the
//!   inner sender before claiming a server slot, including on reconnect.
//! - **Probing.** quinn accepts connections only while some peer uses QUIC,
//!   and the TCP listener is bound only while a TLS server slot exists. A node
//!   whose peers are all on UDP answers neither.
//! - **Roles.** As in the whole-daemon loops, the smaller static key dials and
//!   the larger accepts, so both ends of a pair must use the same transport.
//! - **TLS writes never block the loop.** Each stream has a capped write
//!   buffer; a frame that does not fit is dropped whole, like a lost UDP
//!   datagram.
//!
//! [`PeerManager`]: crate::peer_manager::PeerManager

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd, RawFd};
use std::time::Instant;

use boring::ssl::{ErrorCode, SslAcceptor, SslMode};
use bytes::BytesMut;
use yip_io::epoll::Epoll;
use yip_io::poll::EgressDatagram;

use crate::config::{canonical_endpoint, TransportMode};
use crate::quic::{self, ConnRole, OutPacket, QuicEndpoint, QuicSendError};
use crate::tls::{self, FrameReader, PeerConn, Role};

/// Nested-epoll token of the TLS listener.
const TOKEN_LISTENER: u64 = 1;
/// First nested-epoll token of a TLS stream; each slot gets its own, never
/// reused, so a stale readiness can't reach a new slot.
const TOKEN_SLOT_BASE: u64 = 100;
/// TLS connections awaiting their handshake or peer identity, at most.
/// Past it a new connection is closed at once; peers' streams are untouched.
pub(crate) const TLS_HALF_OPEN_MAX: usize = 16;
/// Of those, from one source IP.
pub(crate) const TLS_HALF_OPEN_PER_IP: usize = 2;
/// TLS plaintext read from one stream per poll, at most; the rest is read on
/// the next poll, so one fast sender neither holds the loop nor grows the
/// frame buffer past this plus one partial frame.
pub(crate) const TLS_READ_BUDGET: usize = 256 * 1024;
/// The most bytes a TLS stream buffers for writing before frames are dropped.
pub(crate) const TLS_WBUF_CAP: usize = 256 * 1024;
/// Minimum spacing between QUIC dials to a peer whose connection is missing.
const QUIC_REDIAL_MS: u128 = 1_000;

/// The FEC symbol size a QUIC peer's sessions use, pinned for their life:
/// what `quic::run_quic` pins at the fixed QUIC MTU (1120).
pub(crate) const QUIC_PEER_SYMBOL_SIZE: u16 = quic::QUIC_SYMBOL_CAP;

/// Whether `dg` is a QUIC version 1 Initial: long header, type Initial,
/// version 1, padded to the 1200 bytes RFC 9000 requires of a client's first
/// datagram. A raw yip datagram starts with a packet type below 16, so it can
/// never look like one.
pub(crate) fn looks_like_quic_initial(dg: &[u8]) -> bool {
    dg.len() >= 1200 && dg[0] & 0xf0 == 0xc0 && dg[1..5] == [0, 0, 0, 1]
}

/// A costume peer, by its endpoint.
#[derive(Debug, Clone, Copy)]
struct Route {
    pubkey: [u8; 32],
    kind: TransportMode,
}

/// A QUIC peer we dial (we have the smaller key).
struct QuicDial {
    addr: SocketAddr,
    last_attempt: Option<Instant>,
}

/// One TLS peer's stream.
struct TlsSlot {
    pubkey: [u8; 32],
    addr: SocketAddr,
    role: Role,
    conn: PeerConn,
    wbuf: TlsWrites,
}

impl TlsSlot {
    fn accepts(&self, ip: IpAddr) -> bool {
        self.role == Role::Server && self.addr.ip().to_canonical() == ip.to_canonical()
    }
}

/// A bounded incoming connection. Finishing the outer TLS handshake
/// alone does not identify which of several same-IP peers dialed us.
struct HalfOpen {
    conn: PeerConn,
    from: SocketAddr,
    wbuf: TlsWrites,
}

/// A stream's framed datagrams, including any blocked SSL_write prefix.
/// Retrying a nonblocking TLS write requires the same bytes and length
/// even if more datagrams have since joined the queue.
#[derive(Default)]
struct TlsWrites {
    bytes: Vec<u8>,
    retry_len: usize,
    writable: bool,
}

impl TlsWrites {
    fn queue(&mut self, dg: &[u8]) -> bool {
        self.bytes.len() + 2 + dg.len() <= TLS_WBUF_CAP
            && tls::frame_datagram(dg, &mut self.bytes).is_ok()
    }

    fn flush(&mut self, conn: &mut PeerConn, poller: &Epoll, token: u64) -> io::Result<()> {
        if self.bytes.is_empty() {
            return Ok(());
        }
        let PeerConn::Connected { stream, .. } = conn else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let mut pending = &self.bytes[..];
        let mut want_write = false;
        while !pending.is_empty() {
            let len = match self.retry_len {
                0 => pending.len(),
                n => n,
            };
            match stream.ssl_write(&pending[..len]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.retry_len = 0;
                    pending = &pending[n..];
                }
                Err(e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                    self.retry_len = len;
                    want_write = e.code() == ErrorCode::WANT_WRITE;
                    break;
                }
                Err(e) => return Err(io::Error::other(e.to_string())),
            }
        }
        self.bytes.drain(..self.bytes.len() - pending.len());
        if self.writable != want_write {
            poller.set_write_interest(stream.get_ref().as_raw_fd(), token, want_write)?;
            self.writable = want_write;
        }
        Ok(())
    }
}

/// A yip datagram a carrier received, for `PeerManager::on_udp`.
pub(crate) struct Inbound {
    /// The peer's endpoint: the source `PeerManager` demuxes by.
    pub(crate) src: SocketAddr,
    pub(crate) bytes: Vec<u8>,
    pub(crate) via: TransportMode,
    pub(crate) quic_handle: Option<quinn_proto::ConnectionHandle>,
    /// Only present until a dialed stream proves its expected sender.
    pub(crate) verify_tls_slot: Option<u64>,
}

/// The QUIC and TLS carriers of one node (see the module docs).
pub(crate) struct Carriers {
    local_pub: [u8; 32],
    /// The bound data-plane address; the TLS listener takes the same port.
    listen: SocketAddr,
    tls_sni: String,
    routes: HashMap<SocketAddr, Route>,
    by_peer: HashMap<[u8; 32], SocketAddr>,
    quic: QuicEndpoint,
    quic_dials: HashMap<[u8; 32], QuicDial>,
    /// Watches the TLS listener and streams; `run_poll` watches this.
    poller: Epoll,
    listener: Option<TcpListener>,
    acceptor: Option<SslAcceptor>,
    slots: HashMap<u64, TlsSlot>,
    half_open: HashMap<u64, HalfOpen>,
    /// Hold the listener across a batch of route removals and additions.
    defer_tls_cleanup: bool,
    /// First frames waiting for inner protocol authentication, by stream.
    pending_tls: Vec<(u64, Vec<Inbound>)>,
    /// Dialers that can now send an Init or a keepalive on a fresh stream.
    tls_connected: Vec<[u8; 32]>,
    /// Streams whose read budget ran out with data left (in the socket or
    /// inside the TLS layer, which epoll can't see): read on the next poll.
    reread: Vec<u64>,
    next_token: u64,
    inbound: Vec<Inbound>,
    /// Fate tags for QUIC packets that wrap no yip datagram (ACKs, handshake).
    fate: u16,
    scratch: Vec<EgressDatagram>,
    pkts: Vec<OutPacket>,
    tokens: Vec<u64>,
    read_buf: Vec<u8>,
    /// Costume egress dropped: no live connection, or a full write buffer.
    pub(crate) dropped: u64,
}

impl Carriers {
    /// Carriers for a node with static key `local_pub`, bound at `listen`,
    /// presenting `tls_sni` from its TLS server.
    pub(crate) fn new(local_pub: [u8; 32], listen: SocketAddr, tls_sni: &str) -> io::Result<Self> {
        Ok(Self {
            local_pub,
            listen,
            tls_sni: tls_sni.to_owned(),
            routes: HashMap::new(),
            by_peer: HashMap::new(),
            quic: QuicEndpoint::new_dial_only(),
            quic_dials: HashMap::new(),
            poller: Epoll::create()?,
            listener: None,
            acceptor: None,
            slots: HashMap::new(),
            half_open: HashMap::new(),
            defer_tls_cleanup: false,
            pending_tls: Vec::new(),
            tls_connected: Vec::new(),
            reread: Vec::new(),
            next_token: TOKEN_SLOT_BASE,
            inbound: Vec::new(),
            fate: 0x8000,
            scratch: Vec::new(),
            pkts: Vec::new(),
            tokens: Vec::new(),
            read_buf: vec![0u8; tls::TLS_FRAME_MAX],
            dropped: 0,
        })
    }

    /// The fd `run_poll` watches (`Dispatch::aux_fd`).
    pub(crate) fn aux_fd(&self) -> RawFd {
        self.poller.as_raw_fd()
    }

    /// Whether any costume peer or connection exists. When not, the poll
    /// driver's raw path runs exactly as without carriers.
    pub(crate) fn engaged(&self) -> bool {
        !self.routes.is_empty() || self.quic.conn_count() > 0 || !self.slots.is_empty()
    }

    /// The transport egress to `dst` takes, if it is a costume peer's.
    pub(crate) fn kind_to(&self, dst: SocketAddr) -> Option<TransportMode> {
        self.routes.get(&canonical_endpoint(dst)).map(|r| r.kind)
    }

    /// Whether the TLS listener is bound.
    pub(crate) fn tls_listening(&self) -> bool {
        self.listener.is_some()
    }

    /// Whether quinn accepts new connections.
    pub(crate) fn quic_accepting(&self) -> bool {
        self.quic.accepting()
    }

    /// Bind the TLS listener on the data-plane port, if it is not bound yet.
    /// The exact port, no fallback: peers dial the endpoint they have.
    pub(crate) fn ensure_tls_listener(&mut self) -> Result<(), String> {
        if self.listener.is_some() {
            return Ok(());
        }
        let listener = TcpListener::bind(self.listen)
            .map_err(|e| format!("transport=tls: cannot listen on TCP {}: {e}", self.listen))?;
        // Non-blocking: `accept_tls` takes connections until WouldBlock, on
        // the poll loop's thread.
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("transport=tls: cannot make the listener non-blocking: {e}"))?;
        let acceptor = tls::build_server_acceptor(&self.tls_sni)
            .map_err(|e| format!("transport=tls: cannot build the TLS server: {e}"))?;
        self.poller
            .add(listener.as_raw_fd(), TOKEN_LISTENER)
            .map_err(|e| format!("transport=tls: cannot watch the listener: {e}"))?;
        self.listener = Some(listener);
        self.acceptor = Some(acceptor);
        Ok(())
    }

    /// Only the larger key accepts TLS connections.
    pub(crate) fn prepare_tls(&mut self, peer: &[u8; 32]) -> Result<(), String> {
        if tls::connection_role(&self.local_pub, peer).map_err(|e| e.to_string())? == Role::Server {
            self.ensure_tls_listener()?;
        }
        Ok(())
    }

    pub(crate) fn defer_tls_cleanup(&mut self, defer: bool) {
        self.defer_tls_cleanup = defer;
        if !defer {
            self.release_unused_tls();
        }
    }

    /// Reconcile the listener and pending connections with the current
    /// server slots. A reload can temporarily remove every slot in a swap.
    fn release_unused_tls(&mut self) {
        if self.defer_tls_cleanup || self.listener.is_none() {
            return;
        }
        self.half_open.retain(|_, h| {
            if self.slots.values().any(|s| s.accepts(h.from.ip())) {
                return true;
            }
            if let Some(fd) = h.conn.raw_fd() {
                let _ = self.poller.remove(fd);
            }
            false
        });
        if !self.slots.values().any(|s| s.role == Role::Server) {
            if let Some(listener) = self.listener.take() {
                let _ = self.poller.remove(listener.as_raw_fd());
            }
            self.acceptor = None;
            self.pending_tls.clear();
        }
    }

    /// Release the address and its connection before reassigning routes.
    /// A reload detaches all moving peers before the first install. Each
    /// subsequent `set_route` refreshes admission from the remaining routes.
    pub(crate) fn detach_route(&mut self, pubkey: [u8; 32], now: Instant) {
        if let Some(old_addr) = self.by_peer.remove(&pubkey) {
            if let Some(old) = self.routes.remove(&canonical_endpoint(old_addr)) {
                match old.kind {
                    TransportMode::Quic => {
                        self.quic.close_to(old_addr, now);
                        self.quic_dials.remove(&pubkey);
                    }
                    TransportMode::Tls => self.remove_slot(&pubkey),
                    TransportMode::RawUdp => {}
                }
            }
        }
    }

    /// Carry peer `pubkey`, at `endpoint`, over `kind` from now on. Its old
    /// carrier, if any, is torn down: the QUIC connection closed, or the TLS
    /// stream dropped. `kind` UDP (or no endpoint) leaves the peer to the
    /// raw path.
    pub(crate) fn set_route(
        &mut self,
        pubkey: [u8; 32],
        endpoint: Option<SocketAddr>,
        kind: TransportMode,
        now: Instant,
    ) -> Result<(), String> {
        // Check ownership before tearing down the caller's current route.
        // A reload has already detached every peer that is moving.
        if let Some(ep) = endpoint.map(canonical_endpoint) {
            if self.routes.get(&ep).is_some_and(|r| r.pubkey != pubkey) {
                return Err(format!(
                    "duplicate peer endpoint {ep}: already assigned to another carrier"
                ));
            }
        }
        self.detach_route(pubkey, now);
        if let (true, Some(ep)) = (kind.is_costume(), endpoint) {
            self.routes
                .insert(canonical_endpoint(ep), Route { pubkey, kind });
            self.by_peer.insert(pubkey, ep);
            match kind {
                TransportMode::Quic => {
                    if quic::connection_role(&self.local_pub, &pubkey) == ConnRole::Client {
                        self.quic_dials.insert(
                            pubkey,
                            QuicDial {
                                addr: ep,
                                last_attempt: None,
                            },
                        );
                    }
                }
                TransportMode::Tls => {
                    let role =
                        tls::connection_role(&self.local_pub, &pubkey).unwrap_or(Role::Server);
                    let token = self.next_token;
                    self.next_token += 1;
                    self.slots.insert(
                        token,
                        TlsSlot {
                            pubkey,
                            addr: ep,
                            role,
                            conn: PeerConn::new_disconnected(now),
                            wbuf: TlsWrites::default(),
                        },
                    );
                }
                TransportMode::RawUdp => {}
            }
        }
        self.release_unused_tls();
        // Admission counts configured peers, including distinct endpoints
        // behind the same NAT. Refresh on removals and endpoint moves too.
        self.quic.set_peer_ips(
            self.routes
                .iter()
                .filter(|(_, route)| route.kind == TransportMode::Quic)
                .map(|(addr, _)| addr.ip()),
        );
        let any_quic = self.routes.values().any(|r| r.kind == TransportMode::Quic);
        if any_quic != self.quic.accepting() {
            self.quic.set_accepting(any_quic);
        }
        Ok(())
    }

    /// The inner peer authenticated a datagram on this QUIC connection.
    pub(crate) fn prove_quic(&mut self, handle: quinn_proto::ConnectionHandle, peer: &[u8; 32]) {
        if let Some(&addr) = self.by_peer.get(peer) {
            if self.kind_to(addr) == Some(TransportMode::Quic) {
                self.quic.prove(handle, Some(addr));
            }
        }
    }

    /// Give quinn a UDP datagram from `src` if it may be QUIC; `true` if
    /// quinn took it, `false` if it is a raw yip datagram. QUIC packets quinn
    /// sends in reply are appended to `out`; received yip datagrams wait in
    /// [`Carriers::take_inbound`].
    pub(crate) fn ingest_udp(
        &mut self,
        now: Instant,
        src: SocketAddr,
        dg: &[u8],
        out: &mut Vec<EgressDatagram>,
    ) -> bool {
        if !self.quic.any_conn_to(src) && !self.may_accept_initial(dg) {
            return false;
        }
        // A raw datagram from a QUIC peer's address (it moved to UDP) is not
        // routed to any connection; it goes to the raw path, unanswered.
        let took = self
            .quic
            .handle(now, src, BytesMut::from(dg), &mut self.pkts, false);
        if took {
            self.drive_quic(now, out);
        }
        took
    }

    fn may_accept_initial(&self, dg: &[u8]) -> bool {
        self.quic.accepting() && looks_like_quic_initial(dg)
    }

    /// Received yip datagrams, oldest first.
    pub(crate) fn take_inbound(&mut self, into: &mut Vec<Inbound>) {
        into.append(&mut self.inbound);
    }

    /// Send a reply over the original connection even if its observed
    /// address differs from the peer's configured socket address.
    pub(crate) fn send_quic(
        &mut self,
        now: Instant,
        d: &EgressDatagram,
        reply: Option<quinn_proto::ConnectionHandle>,
        out: &mut Vec<EgressDatagram>,
    ) {
        let result = match reply {
            Some(handle) => self.quic.reply_on(handle, &d.bytes, now, &mut self.pkts),
            None => self
                .quic
                .send_yip_datagram(d.dst, &d.bytes, now, &mut self.pkts),
        };
        if let Err(e) = result {
            self.dropped += 1;
            if let QuicSendError::Datagram(cause) = e {
                eprintln!(
                    "carrier: QUIC refused a {}-byte datagram ({cause}); dropped",
                    d.bytes.len()
                );
            }
        }
        out.extend(self.pkts.drain(..).map(|p| EgressDatagram {
            fate: d.fate,
            dst: p.dst,
            bytes: p.bytes,
            df_clear: false,
        }));
    }

    /// Move the datagrams in `out[start..]` addressed to costume peers onto
    /// their carriers. QUIC packets join `out`; TLS frames are queued on
    /// their streams and written.
    pub(crate) fn take_egress(
        &mut self,
        now: Instant,
        out: &mut Vec<EgressDatagram>,
        start: usize,
    ) {
        if self.routes.is_empty() {
            return;
        }
        let Some(pending) = out.get(start..) else {
            return;
        };
        if !pending
            .iter()
            .any(|d| self.routes.contains_key(&canonical_endpoint(d.dst)))
        {
            return;
        }
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.extend(out.drain(start..));
        let mut wrote_tls = false;
        for d in scratch.drain(..) {
            let Some(route) = self.routes.get(&canonical_endpoint(d.dst)).copied() else {
                out.push(d);
                continue;
            };
            match route.kind {
                TransportMode::Quic => {
                    self.send_quic(now, &d, None, out);
                }
                TransportMode::Tls => {
                    if self.queue_tls(&route.pubkey, &d.bytes) {
                        wrote_tls = true;
                    } else {
                        self.dropped += 1;
                    }
                }
                TransportMode::RawUdp => out.push(d),
            }
        }
        self.scratch = scratch;
        if wrote_tls {
            self.flush_tls(now);
        }
    }

    /// Timers, dials, accepts and reads: called from the poll driver's tick
    /// and whenever [`Carriers::aux_fd`] is readable.
    pub(crate) fn poll(&mut self, now: Instant, out: &mut Vec<EgressDatagram>) {
        for d in self.quic_dials.values_mut() {
            if self.quic.has_conn_to(d.addr) {
                continue;
            }
            let due = d
                .last_attempt
                .is_none_or(|t| now.duration_since(t).as_millis() >= QUIC_REDIAL_MS);
            if due {
                d.last_attempt = Some(now);
                if let Err(e) = self.quic.connect(now, d.addr) {
                    eprintln!("carrier: QUIC connect to {} failed: {e:?}", d.addr);
                }
            }
        }
        self.drive_quic(now, out);
        self.poll_tls(now);
    }

    /// How soon quinn (or a buffered TLS stream) needs [`Carriers::poll`], in
    /// ms (at most 10).
    pub(crate) fn next_timeout_ms(&mut self, now: Instant) -> Option<u64> {
        if !self.reread.is_empty() {
            return Some(0);
        }
        if self.quic.conn_count() == 0 {
            return None;
        }
        u64::try_from(self.quic.next_timeout_ms(now)).ok()
    }

    /// Whether the costume peer `pubkey`'s carrier is up: a 1-RTT QUIC
    /// connection or a TLS stream past its handshake.
    pub(crate) fn is_up(&self, pubkey: &[u8; 32]) -> bool {
        let Some(&addr) = self.by_peer.get(pubkey) else {
            return false;
        };
        match self.kind_to(addr) {
            Some(TransportMode::Quic) => self.quic.is_up_to(addr),
            Some(TransportMode::Tls) => self
                .slots
                .values()
                .any(|s| s.pubkey == *pubkey && s.conn.is_connected()),
            _ => false,
        }
    }

    fn next_fate(&mut self) -> u16 {
        self.fate = self.fate.wrapping_add(1) | 0x8000;
        self.fate
    }

    fn drive_quic(&mut self, now: Instant, out: &mut Vec<EgressDatagram>) {
        if self.quic.conn_count() == 0 {
            return;
        }
        let mut recv = Vec::new();
        let mut newly_up = Vec::new();
        self.quic
            .drive(now, &mut self.pkts, &mut recv, &mut newly_up);
        for (handle, src, bytes) in recv {
            self.inbound.push(Inbound {
                src,
                bytes: bytes.to_vec(),
                via: TransportMode::Quic,
                quic_handle: Some(handle),
                verify_tls_slot: None,
            });
        }
        let pkts = std::mem::take(&mut self.pkts);
        for p in pkts {
            let fate = self.next_fate();
            out.push(EgressDatagram {
                fate,
                dst: p.dst,
                bytes: p.bytes,
                df_clear: false,
            });
        }
    }

    fn slot_token(&self, pubkey: &[u8; 32]) -> Option<u64> {
        self.slots
            .iter()
            .find(|(_, s)| s.pubkey == *pubkey)
            .map(|(&t, _)| t)
    }

    fn remove_slot(&mut self, pubkey: &[u8; 32]) {
        if let Some(token) = self.slot_token(pubkey) {
            if let Some(slot) = self.slots.remove(&token) {
                if let Some(fd) = slot.conn.raw_fd() {
                    let _ = self.poller.remove(fd);
                }
            }
        }
    }

    /// Queue one framed datagram on `pubkey`'s TLS stream; `false` if the
    /// stream is not up or its buffer is full (the datagram is dropped).
    fn queue_tls(&mut self, pubkey: &[u8; 32], dg: &[u8]) -> bool {
        let Some(token) = self.slot_token(pubkey) else {
            return false;
        };
        let Some(slot) = self.slots.get_mut(&token) else {
            return false;
        };
        slot.conn.is_connected() && slot.wbuf.queue(dg)
    }

    /// Drop slot `token`'s stream; a dialer redials after its backoff.
    fn teardown(&mut self, token: u64, now: Instant) {
        let Some(slot) = self.slots.get_mut(&token) else {
            return;
        };
        if let Some(fd) = slot.conn.raw_fd() {
            let _ = self.poller.remove(fd);
        }
        slot.wbuf = TlsWrites::default();
        if slot.role == Role::Client {
            slot.conn.record_failure(now);
        } else {
            slot.conn = PeerConn::new_disconnected(now);
        }
    }

    /// Flush fresh egress. Blocked writes resume on socket readiness.
    fn flush_tls(&mut self, now: Instant) {
        let mut failed = Vec::new();
        for (&token, slot) in &mut self.slots {
            if slot.wbuf.retry_len != 0 || slot.wbuf.bytes.is_empty() {
                continue;
            }
            if let Err(e) = slot.wbuf.flush(&mut slot.conn, &self.poller, token) {
                eprintln!("carrier: TLS write to {} failed: {e}", slot.addr);
                failed.push(token);
            }
        }
        for token in failed {
            self.teardown(token, now);
        }
    }

    fn poll_tls(&mut self, now: Instant) {
        if self.slots.is_empty() && self.listener.is_none() {
            return;
        }
        // Enforce both deadlines before processing more input.
        let timed_out = |conn: &PeerConn| {
            conn.is_handshake_timeout(now) || conn.is_inner_handshake_timeout(now)
        };
        let expired: Vec<_> = self
            .half_open
            .iter()
            .filter_map(|(&t, h)| timed_out(&h.conn).then_some(t))
            .collect();
        for token in expired {
            self.close_half_open(token);
        }
        let expired: Vec<_> = self
            .slots
            .iter()
            .filter_map(|(&t, s)| timed_out(&s.conn).then_some(t))
            .collect();
        for token in expired {
            self.teardown(token, now);
        }
        // Dial the TLS peers we are the client of.
        let mut dial = Vec::new();
        for (&token, slot) in &self.slots {
            if slot.role == Role::Client && slot.conn.should_dial(now) {
                dial.push(token);
            }
        }
        for token in dial {
            self.dial_tls(token, now);
        }
        // Accepts and reads.
        let mut tokens = std::mem::take(&mut self.tokens);
        tokens.clear();
        if let Err(e) = self.poller.wait_tokens(0, &mut tokens) {
            eprintln!("carrier: TLS poll failed: {e}");
        }
        // Retry connecting handshakes once per poll, including those
        // without a readable event. A ready token is deduplicated below.
        tokens.extend(
            self.slots
                .iter()
                .filter_map(|(&t, s)| s.conn.is_connecting().then_some(t)),
        );
        tokens.append(&mut self.reread);
        tokens.sort_unstable();
        tokens.dedup();
        for &token in &tokens {
            if token == TOKEN_LISTENER {
                self.accept_tls(now);
            } else if self.half_open.contains_key(&token) {
                self.drive_half_open(token, now);
            } else {
                self.read_tls(token, now);
            }
        }
        self.tokens = tokens;
    }

    fn dial_tls(&mut self, token: u64, now: Instant) {
        let Some(slot) = self.slots.get_mut(&token) else {
            return;
        };
        let stream = match tls::try_connect(slot.addr, &self.tls_sni) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("carrier: TLS connect to {} failed: {e}", slot.addr);
                slot.conn.record_failure(now);
                return;
            }
        };
        let fd = stream.get_ref().as_raw_fd();
        if let Err(e) = self.poller.add(fd, token) {
            eprintln!("carrier: cannot watch the TLS stream to {}: {e}", slot.addr);
            slot.conn.record_failure(now);
            return;
        }
        // Nonblocking TCP connect() signals completion via EPOLLOUT.
        let _ = self.poller.set_write_interest(fd, token, true);
        slot.conn = PeerConn::Connecting { stream, start: now };
    }

    fn drive_dial(&mut self, token: u64, now: Instant) {
        let failed = {
            let Some(slot) = self.slots.get_mut(&token) else {
                return;
            };
            match slot.conn.drive_handshake(now, false) {
                Ok(true) => match slot.conn.stream_mut() {
                    // The queue can grow or drain a prefix across a retry.
                    Some(stream) => {
                        let fd = stream.get_ref().as_raw_fd();
                        stream
                            .ssl_mut()
                            .set_mode(SslMode::ACCEPT_MOVING_WRITE_BUFFER);
                        let _ = self.poller.set_write_interest(fd, token, false);
                        self.tls_connected.push(slot.pubkey);
                        false
                    }
                    None => true,
                },
                Ok(false) => false,
                Err(e) => {
                    eprintln!("carrier: TLS handshake with {} failed: {e}", slot.addr);
                    true
                }
            }
        };
        if failed {
            self.teardown(token, now);
        }
    }

    pub(crate) fn prove_tls_dial(&mut self, token: u64, peer: &[u8; 32]) {
        if let Some(slot) = self.slots.get_mut(&token) {
            if slot.role == Role::Client && &slot.pubkey == peer {
                slot.conn.mark_inner_confirmed();
            }
        }
    }

    pub(crate) fn take_tls_connected(&mut self) -> Vec<[u8; 32]> {
        std::mem::take(&mut self.tls_connected)
    }

    /// Take every pending connection. One from an address that is no TLS
    /// peer's, or past [`TLS_HALF_OPEN_MAX`] / [`TLS_HALF_OPEN_PER_IP`], is
    /// closed at once. The rest wait in `half_open` for their TLS handshake.
    fn accept_tls(&mut self, now: Instant) {
        loop {
            let Some(listener) = self.listener.as_ref() else {
                return;
            };
            let (tcp, mut from) = match accept_pending(|| listener.accept()) {
                Ok(Some(conn)) => conn,
                Ok(None) => return,
                Err(e) => {
                    eprintln!("carrier: TLS accept failed: {e}");
                    return;
                }
            };
            from.set_ip(from.ip().to_canonical());
            // A TLS peer we accept from (it has the smaller key), by IP.
            if !self.slots.values().any(|s| s.accepts(from.ip())) {
                eprintln!("carrier: TLS connection from {from} matches no TLS peer; closed");
                continue;
            }
            let from_ip = self
                .half_open
                .values()
                .filter(|h| h.from.ip() == from.ip())
                .count();
            if self.half_open.len() >= TLS_HALF_OPEN_MAX || from_ip >= TLS_HALF_OPEN_PER_IP {
                eprintln!("carrier: too many TLS handshakes pending; closed the one from {from}");
                continue;
            }
            // An accepted socket does not inherit O_NONBLOCK from its
            // listener: blocking, the TLS handshake would stall the loop.
            if let Err(e) = tcp.set_nonblocking(true) {
                eprintln!("carrier: TLS connection from {from}: cannot make it non-blocking: {e}");
                continue;
            }
            let _ = tcp.set_nodelay(true);
            let Some(acceptor) = self.acceptor.as_ref() else {
                eprintln!(
                    "carrier: TLS listener has no acceptor; closed the connection from {from}"
                );
                continue;
            };
            let stream = match tls::try_accept(acceptor, tcp) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("carrier: TLS accept from {from} failed: {e}");
                    continue;
                }
            };
            let token = self.next_token;
            self.next_token += 1;
            if let Err(e) = self.poller.add(stream.get_ref().as_raw_fd(), token) {
                eprintln!("carrier: cannot watch the TLS stream from {from}: {e}");
                continue;
            }
            self.half_open.insert(
                token,
                HalfOpen {
                    conn: PeerConn::Connecting { stream, start: now },
                    from,
                    wbuf: TlsWrites::default(),
                },
            );
            self.drive_half_open(token, now);
        }
    }

    fn close_half_open(&mut self, token: u64) {
        if let Some(h) = self.half_open.remove(&token) {
            if let Some(fd) = h.conn.raw_fd() {
                let _ = self.poller.remove(fd);
            }
            self.pending_tls.retain(|(t, _)| *t != token);
        }
    }

    /// A completed outer TLS handshake never claims a slot by itself.
    /// Keep every accepted stream in the bounded pool until inner proof.
    fn drive_half_open(&mut self, token: u64, now: Instant) {
        enum Step {
            Read,
            Stop,
            Close,
        }
        let step = {
            let Some(h) = self.half_open.get_mut(&token) else {
                return;
            };
            if h.conn.is_connecting() {
                match h.conn.drive_handshake(now, false) {
                    Ok(true) => match h.conn.stream_mut() {
                        Some(stream) => {
                            stream
                                .ssl_mut()
                                .set_mode(SslMode::ACCEPT_MOVING_WRITE_BUFFER);
                            Step::Read
                        }
                        None => Step::Close,
                    },
                    Ok(false) => Step::Stop,
                    Err(_) => Step::Close,
                }
            } else {
                Step::Read
            }
        };
        if matches!(step, Step::Stop) {
            return;
        }
        if matches!(step, Step::Close) {
            self.close_half_open(token);
            return;
        }
        let Some(h) = self.half_open.get_mut(&token) else {
            return;
        };
        if h.wbuf.flush(&mut h.conn, &self.poller, token).is_err() {
            self.close_half_open(token);
            return;
        }
        let mut frames = Vec::new();
        match read_conn(&mut h.conn, &mut self.read_buf, h.from, &mut frames) {
            Ok(true) => self.reread.push(token),
            Ok(false) => {}
            Err(_) => {
                self.close_half_open(token);
                return;
            }
        }
        if !frames.is_empty() {
            self.pending_tls.push((token, frames));
        }
    }

    pub(crate) fn take_pending_tls(&mut self) -> Vec<(u64, Vec<Inbound>)> {
        std::mem::take(&mut self.pending_tls)
    }

    /// A cookie challenge can precede peer identification. Reply on
    /// this stream only, under the same buffer cap as a bound stream.
    pub(crate) fn reply_pending_tls(&mut self, token: u64, dg: &[u8]) {
        let Some(h) = self.half_open.get_mut(&token) else {
            return;
        };
        if !h.wbuf.queue(dg)
            || (h.wbuf.retry_len == 0 && h.wbuf.flush(&mut h.conn, &self.poller, token).is_err())
        {
            self.close_half_open(token);
        }
    }

    pub(crate) fn attach_tls(
        &mut self,
        token: u64,
        pubkey: &[u8; 32],
        now: Instant,
    ) -> Option<SocketAddr> {
        let h = self.half_open.get(&token)?;
        let fd = h.conn.raw_fd()?;
        let Some(slot_token) = self
            .slot_token(pubkey)
            .filter(|t| self.slots[t].accepts(h.from.ip()))
        else {
            self.close_half_open(token);
            return None;
        };
        if let Err(e) = self
            .poller
            .set_write_interest(fd, slot_token, h.wbuf.writable)
        {
            eprintln!("carrier: cannot watch the TLS stream from {}: {e}", h.from);
            self.close_half_open(token);
            return None;
        }
        let mut h = self.half_open.remove(&token)?;
        h.conn.mark_inner_confirmed();
        self.teardown(slot_token, now);
        let slot = self.slots.get_mut(&slot_token)?;
        slot.conn = h.conn;
        slot.wbuf = h.wbuf;
        // The TLS reader may already have buffered more data.
        self.reread.push(slot_token);
        Some(slot.addr)
    }

    fn read_tls(&mut self, token: u64, now: Instant) {
        if self
            .slots
            .get(&token)
            .is_some_and(|s| s.conn.is_connecting())
        {
            self.drive_dial(token, now);
        }
        let Some(slot) = self.slots.get_mut(&token) else {
            return;
        };
        if let Err(e) = slot.wbuf.flush(&mut slot.conn, &self.poller, token) {
            eprintln!("carrier: TLS write to {} failed: {e}", slot.addr);
            self.teardown(token, now);
            return;
        }
        let start = self.inbound.len();
        let result = read_conn(
            &mut slot.conn,
            &mut self.read_buf,
            slot.addr,
            &mut self.inbound,
        );
        if matches!(
            &slot.conn,
            PeerConn::Connected {
                inner_confirmed: false,
                ..
            }
        ) {
            for frame in &mut self.inbound[start..] {
                frame.verify_tls_slot = Some(token);
            }
        }
        match result {
            Ok(true) => self.reread.push(token),
            Ok(false) => {}
            Err(e) => {
                eprintln!("carrier: TLS stream with {} closed: {e}", slot.addr);
                self.teardown(token, now);
            }
        }
    }
}

fn read_conn(
    conn: &mut PeerConn,
    scratch: &mut [u8],
    addr: SocketAddr,
    inbound: &mut Vec<Inbound>,
) -> io::Result<bool> {
    let PeerConn::Connected { stream, reader, .. } = conn else {
        return Ok(false);
    };
    read_frames(reader, scratch, addr, inbound, |buf| {
        match stream.ssl_read(buf) {
            Ok(n) => Ok(n),
            Err(e) => match e.code() {
                ErrorCode::WANT_READ | ErrorCode::WANT_WRITE => Ok(0),
                _ => Err(io::Error::other(e.to_string())),
            },
        }
    })
}

/// Retry an interrupted accept. Only WouldBlock means the nonblocking
/// listener has no more pending connections.
fn accept_pending<T>(mut accept: impl FnMut() -> io::Result<T>) -> io::Result<Option<T>> {
    loop {
        match accept() {
            Ok(conn) => return Ok(Some(conn)),
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock => return Ok(None),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(e),
            },
        }
    }
}

/// Read complete frames until the stream would block or exhausts this
/// poll's byte allowance. A partial frame stays with its stream.
fn read_frames(
    reader: &mut FrameReader,
    scratch: &mut [u8],
    src: SocketAddr,
    inbound: &mut Vec<Inbound>,
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> io::Result<bool> {
    let mut remaining = TLS_READ_BUDGET;
    while remaining != 0 {
        let limit = remaining.min(scratch.len());
        // WANT_READ and WANT_WRITE yield the poll thread. Only a positive
        // read can advance the frame reader and consume the budget.
        let Some(n) = NonZeroUsize::new(read(&mut scratch[..limit])?) else {
            return Ok(false);
        };
        let n = n.get();
        remaining -= n;
        reader.push(&scratch[..n]);
        while let Some(bytes) = FrameReader::next(reader)? {
            inbound.push(Inbound {
                src,
                bytes,
                via: TransportMode::Tls,
                quic_handle: None,
                verify_tls_slot: None,
            });
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Carriers {
        pub(crate) fn tls_proven(&self, peer: &[u8; 32]) -> bool {
            self.slot_token(peer).is_some_and(|t| {
                matches!(
                    self.slots[&t].conn,
                    PeerConn::Connected {
                        inner_confirmed: true,
                        ..
                    }
                )
            })
        }

        pub(crate) fn quic_proven(&self, addr: SocketAddr) -> bool {
            self.quic.is_proven(addr)
        }
    }

    fn pk(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn carriers(local: u8) -> Carriers {
        Carriers::new(pk(local), "127.0.0.1:0".parse().unwrap(), "www.apple.com").unwrap()
    }

    fn dg(dst: SocketAddr, byte: u8) -> EgressDatagram {
        EgressDatagram {
            fate: 7,
            dst,
            bytes: vec![byte; 100],
            df_clear: false,
        }
    }

    #[test]
    fn tls_accept_retries_interrupts_and_distinguishes_idle_from_failure() {
        use io::ErrorKind::{ConnectionAborted, Interrupted, WouldBlock};
        let mut accepts = [
            Err(io::Error::from(Interrupted)),
            Ok(42),
            Err(io::Error::from(WouldBlock)),
            Err(io::Error::from(ConnectionAborted)),
        ]
        .into_iter();
        let mut accept = || accepts.next().expect("unexpected extra accept");
        assert_eq!(accept_pending(&mut accept).unwrap(), Some(42));
        assert_eq!(accept_pending(&mut accept).unwrap(), None);
        assert_eq!(
            accept_pending(accept).unwrap_err().kind(),
            ConnectionAborted
        );
    }

    #[test]
    fn tls_read_yields_immediately_when_the_stream_would_block() {
        let mut reader = FrameReader::default();
        let mut rx = Vec::new();
        let src = "127.0.0.1:443".parse().unwrap();
        let mut reads = 0;
        let more = read_frames(&mut reader, &mut [0; 32], src, &mut rx, |_| {
            reads += 1;
            assert_eq!(reads, 1, "a blocked read must wait for the next poll");
            Ok(0)
        })
        .unwrap();
        assert_eq!(reads, 1);
        assert!(!more);
        assert!(rx.is_empty());
    }

    #[test]
    fn tls_read_budget_stops_mid_frame_and_resumes_in_order() {
        assert_eq!(TLS_READ_BUDGET, 262_144);
        let src = "127.0.0.1:443".parse().unwrap();
        let mut frames = Vec::new();
        for i in 0..=256u16 {
            let mut body = vec![1; 1_021];
            body[..2].copy_from_slice(&i.to_be_bytes());
            tls::frame_datagram(&body, &mut frames).unwrap();
        }
        let mut reader = FrameReader::default();
        let mut buf = [0u8; 1_500];
        let mut rx = Vec::new();
        let mut rest = &frames[..];
        for exhausted in [true, false] {
            let more = read_frames(&mut reader, &mut buf, src, &mut rx, |out| {
                std::io::Read::read(&mut rest, out)
            })
            .unwrap();
            assert_eq!(more, exhausted);
            if exhausted {
                assert_eq!(frames.len() - rest.len(), TLS_READ_BUDGET);
                assert_eq!(rx.len(), 256);
            }
        }
        assert!(rest.is_empty());
        assert_eq!(rx.len(), 257);
        for (i, frame) in rx.iter().enumerate() {
            assert_eq!(frame.src, src);
            assert_eq!(frame.via, TransportMode::Tls);
            assert_eq!(&frame.bytes[..2], &u16::try_from(i).unwrap().to_be_bytes());
        }
        assert!(read_frames(&mut reader, &mut buf, src, &mut rx, |_| {
            Err(io::ErrorKind::ConnectionReset.into())
        })
        .is_err());
        assert!(read_frames(&mut reader, &mut buf, src, &mut rx, |out| {
            out[..2].fill(0);
            Ok(2)
        })
        .is_err());
    }

    #[test]
    fn tls_slot_selects_only_the_configured_address_and_server_role() {
        let (mut a, mut b, a_ep, b_ep) = tls_pair();
        let client = a.slot_token(&pk(9)).unwrap();
        let server = b.slot_token(&pk(1)).unwrap();
        assert!(!a.slots[&client].accepts(b_ep.ip()));
        assert!(b.slots[&server].accepts(a_ep.ip()));
        assert!(b.slots[&server].accepts("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!b.slots[&server].accepts("127.0.0.2".parse().unwrap()));
        assert_eq!(TLS_WBUF_CAP, 262_144);
        a.slots
            .get_mut(&client)
            .unwrap()
            .wbuf
            .bytes
            .resize(TLS_WBUF_CAP - 5, 1);
        assert!(!a.queue_tls(&pk(9), &[1; 4]));
        assert!(a.queue_tls(&pk(9), &[2; 3]));
        assert_eq!(a.slots[&client].wbuf.bytes.len(), TLS_WBUF_CAP);
        assert!(!a.queue_tls(&pk(9), &[3]));
        let now = Instant::now();
        a.teardown(client, now);
        b.teardown(server, now);
        assert!(a.slots[&client].wbuf.bytes.is_empty());
        assert!(a.slots[&client].conn.next_dial().unwrap() > now);
        assert_eq!(b.slots[&server].conn.next_dial(), Some(now));
        assert!(!a.is_up(&pk(9)) && !b.is_up(&pk(1)));
    }

    #[test]
    fn carrier_polling_fates_and_redial_follow_the_connection() {
        use std::time::Duration;
        let mut c = carriers(1);
        let now = Instant::now();
        assert_eq!(c.aux_fd(), c.poller.as_raw_fd());
        assert!(!c.engaged());
        assert_eq!(c.next_timeout_ms(now), None);
        assert_eq!(c.next_fate(), 0x8001);
        c.fate = u16::MAX;
        assert_eq!(c.next_fate(), 0x8000);
        let ep = "127.0.0.1:41002".parse().unwrap();
        let mut initial = vec![0u8; 1200];
        initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        assert!(!c.may_accept_initial(&initial));
        c.set_route(pk(9), Some(ep), TransportMode::Quic, now)
            .unwrap();
        assert!(c.engaged() && c.may_accept_initial(&initial));
        assert!(!c.may_accept_initial(&[0u8; 200]));
        let mut out = Vec::new();
        c.quic_dials.get_mut(&pk(9)).unwrap().last_attempt = Some(now);
        c.poll(now + Duration::from_millis(999), &mut out);
        assert!(out.is_empty());
        let next = now + Duration::from_secs(1);
        c.poll(next, &mut out);
        assert!(!out.is_empty());
        assert_eq!(c.quic_dials[&pk(9)].last_attempt, Some(next));
        assert_eq!(c.next_timeout_ms(next), Some(10));
        let mut prefix = vec![dg(ep, 5)];
        c.take_egress(next, &mut prefix, 2);
        assert_eq!(prefix.len(), 1);
        c.routes.clear();
        assert!(c.engaged());
    }

    #[test]
    fn a_quic_initial_is_told_apart_from_raw_yip() {
        let mut initial = vec![0u8; 1200];
        initial[0] = 0xc3;
        initial[1..5].copy_from_slice(&[0, 0, 0, 1]);
        assert!(looks_like_quic_initial(&initial));
        // Too short to be a client's first datagram.
        assert!(!looks_like_quic_initial(&initial[..1199]));
        // Another version, or a Handshake packet, is not an Initial.
        let mut v2 = initial.clone();
        v2[4] = 2;
        assert!(!looks_like_quic_initial(&v2));
        let mut hs = initial.clone();
        hs[0] = 0xe3;
        assert!(!looks_like_quic_initial(&hs));
        // Every raw yip packet type, however long.
        for t in 0u8..16 {
            let mut raw = vec![0u8; 1400];
            raw[0] = t;
            raw[1..5].copy_from_slice(&[0, 0, 0, 1]);
            assert!(!looks_like_quic_initial(&raw), "type {t}");
        }
    }

    #[test]
    fn an_all_udp_node_carries_nothing_and_answers_no_quic() {
        let mut c = carriers(1);
        assert!(!c.engaged());
        assert!(!c.quic_accepting());
        assert!(!c.tls_listening());
        let mut initial = vec![0u8; 1200];
        initial[0] = 0xc3;
        initial[1..5].copy_from_slice(&[0, 0, 0, 1]);
        let mut out = Vec::new();
        let src: SocketAddr = "192.0.2.9:443".parse().unwrap();
        assert!(!c.ingest_udp(Instant::now(), src, &initial, &mut out));
        assert!(out.is_empty());
        // Egress is left alone.
        let mut out = vec![dg(src, 1), dg(src, 2)];
        c.take_egress(Instant::now(), &mut out, 0);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn quic_accepts_only_while_a_peer_uses_quic() {
        let mut c = carriers(9);
        let ep: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let now = Instant::now();
        c.set_route(pk(1), Some(ep), TransportMode::Quic, now)
            .unwrap();
        assert!(c.quic_accepting());
        assert_eq!(c.kind_to(ep), Some(TransportMode::Quic));
        c.set_route(pk(1), Some(ep), TransportMode::RawUdp, now)
            .unwrap();
        assert!(!c.quic_accepting());
        assert_eq!(c.kind_to(ep), None);
    }

    #[test]
    fn route_collision_preserves_both_owners_and_canonicalizes_egress() {
        let mut c = carriers(1);
        let now = Instant::now();
        let ep = "192.0.2.1:443".parse().unwrap();
        let mapped = "[::ffff:192.0.2.1]:443".parse().unwrap();
        let other = "192.0.2.1:444".parse().unwrap();
        c.set_route(pk(2), Some(mapped), TransportMode::Tls, now)
            .unwrap();
        c.set_route(pk(3), Some(other), TransportMode::Quic, now)
            .unwrap();
        for mode in [
            TransportMode::RawUdp,
            TransportMode::Tls,
            TransportMode::Quic,
        ] {
            let err = c.set_route(pk(3), Some(ep), mode, now).unwrap_err();
            assert!(err.contains("duplicate peer endpoint"));
            assert_eq!(c.by_peer[&pk(2)], mapped);
            assert_eq!(c.by_peer[&pk(3)], other);
            assert_eq!(c.quic_dials[&pk(3)].addr, other);
            assert_eq!(c.kind_to(ep), Some(TransportMode::Tls));
            assert_eq!(c.kind_to(mapped), Some(TransportMode::Tls));
            assert_eq!(c.kind_to(other), Some(TransportMode::Quic));
            assert_eq!(c.slots.len(), 1);
        }
        let mut out = vec![dg(ep, 2)];
        c.take_egress(now, &mut out, 0);
        assert!(out.is_empty());
        c.set_route(pk(2), None, TransportMode::RawUdp, now)
            .unwrap();
        assert_eq!(c.kind_to(ep), None);
        assert!(c.slots.is_empty());
    }

    #[test]
    fn quic_admission_counts_only_current_quic_routes_even_behind_one_nat() {
        let mut c = carriers(9);
        let now = Instant::now();
        let first: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let second: SocketAddr = "192.0.2.1:444".parse().unwrap();
        let moved: SocketAddr = "192.0.2.2:443".parse().unwrap();
        c.set_route(pk(1), Some(first), TransportMode::Quic, now)
            .unwrap();
        c.set_route(pk(2), Some(second), TransportMode::Quic, now)
            .unwrap();
        assert_eq!(c.quic.peer_ips(), &[first.ip(), second.ip()]);

        c.set_route(pk(2), Some(second), TransportMode::Tls, now)
            .unwrap();
        assert_eq!(c.quic.peer_ips(), &[first.ip()]);
        c.set_route(pk(1), Some(moved), TransportMode::Quic, now)
            .unwrap();
        assert_eq!(c.quic.peer_ips(), &[moved.ip()]);
        c.set_route(pk(1), None, TransportMode::RawUdp, now)
            .unwrap();
        assert!(c.quic.peer_ips().is_empty());
    }

    #[test]
    fn egress_to_a_costume_peer_never_leaves_raw() {
        let mut c = carriers(9);
        let now = Instant::now();
        let quic_ep: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let tls_ep: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let raw_ep: SocketAddr = "192.0.2.3:443".parse().unwrap();
        c.set_route(pk(1), Some(quic_ep), TransportMode::Quic, now)
            .unwrap();
        c.set_route(pk(2), Some(tls_ep), TransportMode::Tls, now)
            .unwrap();
        // Neither carrier is up yet: the costume datagrams are dropped, the
        // raw one goes out, and nothing raw goes to a costume endpoint.
        let mut out = vec![dg(quic_ep, 1), dg(raw_ep, 2), dg(tls_ep, 3)];
        c.take_egress(now, &mut out, 0);
        assert!(out.iter().all(|d| d.dst != tls_ep));
        assert!(out
            .iter()
            .filter(|d| d.dst == quic_ep)
            .all(|d| d.bytes != vec![1u8; 100]));
        assert_eq!(out.iter().filter(|d| d.dst == raw_ep).count(), 1);
        assert_eq!(c.dropped, 2);
    }

    #[test]
    fn only_datagrams_after_start_are_taken() {
        let mut c = carriers(9);
        let now = Instant::now();
        let ep: SocketAddr = "192.0.2.2:443".parse().unwrap();
        c.set_route(pk(2), Some(ep), TransportMode::Tls, now)
            .unwrap();
        let mut out = vec![dg(ep, 1), dg(ep, 2)];
        c.take_egress(now, &mut out, 1);
        assert_eq!(
            out.len(),
            1,
            "the datagram before `start` is not ours to take"
        );
    }

    #[test]
    fn moving_a_peer_off_tls_drops_its_stream() {
        let mut c = carriers(9);
        let now = Instant::now();
        let ep: SocketAddr = "192.0.2.2:443".parse().unwrap();
        c.set_route(pk(2), Some(ep), TransportMode::Tls, now)
            .unwrap();
        assert_eq!(c.slots.len(), 1);
        c.set_route(pk(2), Some(ep), TransportMode::Quic, now)
            .unwrap();
        assert!(c.slots.is_empty());
        assert_eq!(c.kind_to(ep), Some(TransportMode::Quic));
    }

    #[test]
    fn the_smaller_key_dials_quic() {
        let now = Instant::now();
        let ep: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut small = carriers(1);
        small
            .set_route(pk(9), Some(ep), TransportMode::Quic, now)
            .unwrap();
        assert_eq!(small.quic_dials.len(), 1);
        let mut large = carriers(9);
        large
            .set_route(pk(1), Some(ep), TransportMode::Quic, now)
            .unwrap();
        assert!(large.quic_dials.is_empty());
    }

    #[test]
    fn the_tls_listener_takes_the_bound_port_or_says_why_not() {
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        let mut c = Carriers::new(pk(1), addr, "www.apple.com").unwrap();
        let err = c.ensure_tls_listener().unwrap_err();
        assert!(err.contains("cannot listen on TCP"), "{err}");
        assert!(!c.tls_listening());
        drop(taken);
        c.ensure_tls_listener().unwrap();
        assert!(c.tls_listening());
        // Idempotent.
        c.ensure_tls_listener().unwrap();
    }

    /// A loopback port free for TCP (the carrier's TLS listener takes it).
    fn free_tcp() -> SocketAddr {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    }

    /// A raw TCP client from `src_ip` that never speaks, with a read timeout
    /// so a test can't wait on it for ever.
    fn silent_client(src_ip: &str, to: SocketAddr) -> std::net::TcpStream {
        let sock =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let src: SocketAddr = format!("{src_ip}:0").parse().unwrap();
        sock.bind(&src.into()).unwrap();
        sock.connect(&to.into()).unwrap();
        let tcp: std::net::TcpStream = sock.into();
        tcp.set_read_timeout(Some(std::time::Duration::from_millis(500)))
            .unwrap();
        tcp
    }

    /// Whether the carrier closed `c`: EOF or a reset, not a timeout. Skips
    /// the TLS server's bytes, if any.
    fn closed_by_server(mut c: &std::net::TcpStream) -> bool {
        use std::io::Read;
        let mut buf = [0u8; 4096];
        for _ in 0..16 {
            match c.read(&mut buf) {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return true,
                Err(_) => return false,
            }
        }
        false
    }

    /// A carrier that accepts TLS (local key pk(200)) from peers pk(1..=n)
    /// at 127.0.0.(10+i), and its listener address.
    fn tls_server(n: u8) -> (Carriers, SocketAddr) {
        let addr = free_tcp();
        let mut c = Carriers::new(pk(200), addr, "www.apple.com").unwrap();
        for i in 1..=n {
            let peer: SocketAddr = format!("127.0.0.{}:9", 10 + i).parse().unwrap();
            c.set_route(pk(i), Some(peer), TransportMode::Tls, Instant::now())
                .unwrap();
        }
        c.ensure_tls_listener().unwrap();
        (c, addr)
    }

    fn poll_n(c: &mut Carriers, now: Instant, n: usize) {
        let mut out = Vec::new();
        for _ in 0..n {
            c.poll(now, &mut out);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn removing_last_tls_server_releases_pending_streams_and_listener() {
        let (mut c, listen) = tls_server(2);
        let now = Instant::now();
        let a = silent_client("127.0.0.11", listen);
        let b = silent_client("127.0.0.12", listen);
        poll_n(&mut c, now, 3);
        assert_eq!(c.half_open.len(), 2);
        let client_ep = "127.0.0.13:9".parse().unwrap();
        c.set_route(pk(201), Some(client_ep), TransportMode::Tls, now)
            .unwrap();
        c.set_route(pk(1), None, TransportMode::RawUdp, now)
            .unwrap();
        assert!(c.tls_listening());
        assert!(closed_by_server(&a));
        assert_eq!(c.half_open.len(), 1);
        let server_ep = "127.0.0.12:9".parse().unwrap();
        c.set_route(pk(2), Some(server_ep), TransportMode::RawUdp, now)
            .unwrap();
        assert!(!c.tls_listening());
        assert!(c.acceptor.is_none() && c.half_open.is_empty());
        assert!(closed_by_server(&b));
        assert_eq!(c.kind_to(client_ep), Some(TransportMode::Tls));
        drop(TcpListener::bind(listen).expect("the old listener still holds the port"));
        c.ensure_tls_listener().unwrap();
        c.set_route(pk(2), Some(server_ep), TransportMode::Tls, now)
            .unwrap();
        let _again = silent_client("127.0.0.12", listen);
        poll_n(&mut c, now, 3);
        assert_eq!(c.half_open.len(), 1);
    }

    #[test]
    fn tls_listener_lives_through_reload_but_closes_after_the_last_removal() {
        let (mut c, addr) = tls_server(1);
        let now = Instant::now();
        let peer = "127.0.0.11:42".parse().unwrap();
        c.defer_tls_cleanup(true);
        c.set_route(pk(1), None, TransportMode::RawUdp, now)
            .unwrap();
        assert!(c.tls_listening());
        c.set_route(pk(1), Some(peer), TransportMode::Tls, now)
            .unwrap();
        c.defer_tls_cleanup(false);
        assert!(c.tls_listening());
        c.defer_tls_cleanup(true);
        c.set_route(pk(1), None, TransportMode::RawUdp, now)
            .unwrap();
        c.defer_tls_cleanup(false);
        assert!(!c.tls_listening());
        drop(TcpListener::bind(addr).unwrap());
    }

    /// A client that connects and says nothing must not stall the loop (the
    /// listener and every accepted socket are non-blocking; a blocking
    /// accepted socket parked `poll` in the handshake's `read`), and is
    /// closed at the handshake deadline. Bounded: the polls run on their own
    /// thread and the test gives them 10 s.
    #[test]
    fn a_silent_tls_client_does_not_stall_the_loop_and_is_closed_at_the_deadline() {
        let (mut c, addr) = tls_server(1);
        let silent = silent_client("127.0.0.11", addr);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let now = Instant::now();
            poll_n(&mut c, now, 5);
            let pending = c.half_open.len();
            // Past the deadline it goes, and nothing is left of it.
            poll_n(&mut c, now + tls::HANDSHAKE_TIMEOUT, 1);
            let _ = tx.send((
                pending,
                c.half_open.len(),
                c.slots.values().all(|s| !s.conn.is_connected()),
            ));
        });
        let (pending, after, no_stream) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("poll blocked on a silent TLS client");
        assert_eq!(pending, 1, "its handshake waits");
        assert_eq!(after, 0, "closed at the deadline");
        assert!(no_stream, "a half-open connection is no peer's stream");
        assert!(closed_by_server(&silent));
    }

    #[test]
    fn half_open_tls_connections_are_capped_per_ip_and_in_total() {
        // Per IP: one peer's address, ten silent connections.
        let (mut c, addr) = tls_server(1);
        let clients: Vec<_> = (0..10).map(|_| silent_client("127.0.0.11", addr)).collect();
        poll_n(&mut c, Instant::now(), 5);
        assert_eq!(c.half_open.len(), TLS_HALF_OPEN_PER_IP);
        let closed = clients.iter().filter(|cl| closed_by_server(cl)).count();
        assert_eq!(
            closed,
            10 - TLS_HALF_OPEN_PER_IP,
            "the rest are closed, not kept"
        );

        // In total: one connection from each of 20 peers' addresses.
        let (mut c, addr) = tls_server(20);
        let clients: Vec<_> = (1..=20u8)
            .map(|i| silent_client(&format!("127.0.0.{}", 10 + i), addr))
            .collect();
        let start = Instant::now();
        poll_n(&mut c, start, 5);
        assert_eq!(c.half_open.len(), TLS_HALF_OPEN_MAX);

        // From an address that is no TLS peer's: closed, never held. (Polled
        // at `start`, so the half-open ones are not past their deadline.)
        let stranger = silent_client("127.0.0.250", addr);
        poll_n(&mut c, start, 3);
        assert_eq!(c.half_open.len(), TLS_HALF_OPEN_MAX);
        assert!(closed_by_server(&stranger));
        let closed = clients.iter().filter(|cl| closed_by_server(cl)).count();
        assert_eq!(closed, 20 - TLS_HALF_OPEN_MAX);
    }

    /// Complete the outer TLS handshake without sending inner traffic.
    fn tls_waiting_pair() -> (Carriers, Carriers, SocketAddr, SocketAddr) {
        let a_ep: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let b_ep = free_tcp();
        let mut a = Carriers::new(pk(1), a_ep, "www.apple.com").unwrap();
        let mut b = Carriers::new(pk(9), b_ep, "www.apple.com").unwrap();
        let now = Instant::now();
        a.set_route(pk(9), Some(b_ep), TransportMode::Tls, now)
            .unwrap();
        b.set_route(pk(1), Some(a_ep), TransportMode::Tls, now)
            .unwrap();
        b.ensure_tls_listener().unwrap();
        let mut out = Vec::new();
        for _ in 0..400 {
            a.poll(Instant::now(), &mut out);
            b.poll(Instant::now(), &mut out);
            if a.is_up(&pk(9)) && b.half_open.values().any(|h| h.conn.is_connected()) {
                return (a, b, a_ep, b_ep);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("no TLS stream between the carriers in 2 s");
    }

    /// These tests exercise the carriers alone. Emulate the proof that
    /// the peer manager supplies after verifying the inner handshake.
    fn tls_pair() -> (Carriers, Carriers, SocketAddr, SocketAddr) {
        let (mut a, mut b, a_ep, b_ep) = tls_waiting_pair();
        let token = *b.half_open.keys().next().unwrap();
        assert_eq!(b.attach_tls(token, &pk(1), Instant::now()), Some(a_ep));
        a.prove_tls_dial(a.slot_token(&pk(9)).unwrap(), &pk(9));
        (a, b, a_ep, b_ep)
    }

    #[test]
    fn outer_tls_alone_cannot_claim_a_slot_and_both_sides_expire() {
        let (mut a, mut b, _, _) = tls_waiting_pair();
        assert!(!b.is_up(&pk(1)));
        assert_eq!(b.half_open.len(), 1);
        let client = a.slot_token(&pk(9)).unwrap();
        a.prove_tls_dial(client, &pk(8));
        let deadline = Instant::now() + tls::INNER_HANDSHAKE_TIMEOUT;
        poll_n(&mut a, deadline, 1);
        assert!(!a.is_up(&pk(9)));
        assert!(a.slots[&client].conn.next_dial().unwrap() > deadline);
        poll_n(&mut b, deadline, 1);
        assert!(b.half_open.is_empty());
        assert!(!b.is_up(&pk(1)));
    }

    #[test]
    fn complete_outer_handshake_cannot_displace_a_verified_stream() {
        let (mut a, mut b, _, b_ep) = tls_pair();
        let server = b.slot_token(&pk(1)).unwrap();
        let original = b.slots[&server].conn.raw_fd().unwrap();
        let mut newcomer = PeerConn::Connecting {
            stream: tls::try_connect(b_ep, "www.apple.com").unwrap(),
            start: Instant::now(),
        };
        for _ in 0..400 {
            poll_n(&mut b, Instant::now(), 1);
            newcomer.drive_handshake(Instant::now(), false).unwrap();
            if b.half_open.values().any(|h| h.conn.is_connected()) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(b.half_open.values().any(|h| h.conn.is_connected()));
        assert_eq!(b.slots[&server].conn.raw_fd(), Some(original));
        let deadline = Instant::now() + tls::INNER_HANDSHAKE_TIMEOUT;
        poll_n(&mut a, deadline, 1);
        poll_n(&mut b, deadline, 1);
        assert!(b.half_open.is_empty());
        assert!(crosses(&mut a, &mut b, b_ep, 0x54));
    }

    #[test]
    fn blocked_tls_writes_resume_and_disarm_after_draining() {
        let (mut a, mut b, _, b_ep) = tls_pair();
        let token = a.slot_token(&pk(9)).unwrap();
        let tcp = a.slots[&token].conn.stream().unwrap().get_ref();
        socket2::SockRef::from(tcp)
            .set_send_buffer_size(4096)
            .unwrap();
        for _ in 0..512 {
            assert!(a.queue_tls(&pk(9), &[0x7a; 1200]));
            a.flush_tls(Instant::now());
            if a.slots[&token].wbuf.writable {
                break;
            }
        }
        assert!(a.slots[&token].wbuf.writable);
        // Append while blocked. The retried prefix must remain intact.
        assert!(a.queue_tls(&pk(9), &[0x7b; 100]));
        let mut got = Vec::new();
        for _ in 0..500 {
            poll_n(&mut b, Instant::now(), 1);
            b.take_inbound(&mut got);
            if got.last().is_some_and(|d| d.bytes == [0x7b; 100]) {
                break;
            }
            poll_n(&mut a, Instant::now(), 1);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(got.last().is_some_and(|d| d.bytes == [0x7b; 100]));
        assert!(a.slots[&token].wbuf.bytes.is_empty());
        assert!(!a.slots[&token].wbuf.writable);
        assert!(crosses(&mut a, &mut b, b_ep, 0x55));
    }

    fn crosses(a: &mut Carriers, b: &mut Carriers, b_ep: SocketAddr, byte: u8) -> bool {
        let mut out = vec![dg(b_ep, byte)];
        a.take_egress(Instant::now(), &mut out, 0);
        let mut got = Vec::new();
        let mut sink = Vec::new();
        for _ in 0..200 {
            a.poll(Instant::now(), &mut sink);
            b.poll(Instant::now(), &mut sink);
            b.take_inbound(&mut got);
            if got.iter().any(|g| g.bytes == vec![byte; 100]) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn a_flood_of_half_open_connections_leaves_a_live_stream_alone() {
        let (mut a, mut b, _a_ep, b_ep) = tls_pair();
        assert!(crosses(&mut a, &mut b, b_ep, 0x51));
        // From the peer's own IP, more than the caps allow.
        let _flood: Vec<_> = (0..40).map(|_| silent_client("127.0.0.1", b_ep)).collect();
        poll_n(&mut b, Instant::now(), 5);
        assert!(b.half_open.len() <= TLS_HALF_OPEN_PER_IP);
        assert!(b.is_up(&pk(1)), "the peer's stream is not displaced");
        assert!(crosses(&mut a, &mut b, b_ep, 0x52), "and still carries");
        // The flood times out; the stream stays.
        poll_n(&mut b, Instant::now() + tls::HANDSHAKE_TIMEOUT, 1);
        assert!(b.half_open.is_empty());
        assert!(crosses(&mut a, &mut b, b_ep, 0x53));
    }

    #[test]
    fn a_peer_that_stops_reading_neither_blocks_nor_grows_the_send_buffer() {
        let (mut a, _b, _a_ep, b_ep) = tls_pair();
        // b is never polled again: its socket buffers fill, then a's.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            // 4000 x 16 x 1200 B, far past any loopback socket buffer.
            for _ in 0..4_000 {
                let mut out: Vec<_> = (0..16)
                    .map(|_| EgressDatagram {
                        bytes: vec![0x61; 1200],
                        ..dg(b_ep, 0)
                    })
                    .collect();
                a.take_egress(Instant::now(), &mut out, 0);
                a.poll(Instant::now(), &mut sink);
            }
            let wbuf = a
                .slots
                .values()
                .map(|s| s.wbuf.bytes.len())
                .max()
                .unwrap_or(0);
            let _ = tx.send((wbuf, a.dropped, a.is_up(&pk(9))));
        });
        let (wbuf, dropped, up) = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("a peer that stops reading blocked the loop");
        assert!(wbuf <= TLS_WBUF_CAP, "send buffer {wbuf} past its cap");
        assert!(dropped > 0, "what does not fit is dropped, like lost UDP");
        assert!(up, "the stream itself stays up");
    }

    /// Two carriers, QUIC between them, driven by hand over loopback-shaped
    /// addresses: a yip datagram sent to the peer's endpoint arrives as an
    /// `Inbound` attributed to the sender's endpoint.
    #[test]
    fn a_datagram_crosses_a_quic_carrier() {
        let a_ep: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let b_ep: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let mut a = carriers(1);
        let mut b = carriers(9);
        let mut now = Instant::now();
        a.set_route(pk(9), Some(b_ep), TransportMode::Quic, now)
            .unwrap();
        b.set_route(pk(1), Some(a_ep), TransportMode::Quic, now)
            .unwrap();
        let mut got = Vec::new();
        for round in 0..200 {
            let mut a_out = Vec::new();
            let mut b_out = Vec::new();
            a.poll(now, &mut a_out);
            b.poll(now, &mut b_out);
            if round > 20 {
                a_out.push(dg(b_ep, 0x42));
                let start = a_out.len() - 1;
                a.take_egress(now, &mut a_out, start);
            }
            for d in a_out {
                assert_eq!(d.dst, b_ep);
                assert!(
                    b.ingest_udp(now, a_ep, &d.bytes, &mut b_out),
                    "B takes A's QUIC"
                );
            }
            for d in b_out {
                assert_eq!(d.dst, a_ep);
                assert!(a.ingest_udp(now, b_ep, &d.bytes, &mut Vec::new()));
            }
            b.take_inbound(&mut got);
            if !got.is_empty() {
                break;
            }
            now += std::time::Duration::from_millis(1);
        }
        assert!(a.is_up(&pk(9)) && b.is_up(&pk(1)));
        let first = got.first().expect("a datagram crossed");
        assert_eq!(first.src, a_ep);
        assert_eq!(first.via, TransportMode::Quic);
        assert_eq!(first.bytes, vec![0x42; 100]);
        // Data, unlike the handshake, cannot be split across QUIC datagrams.
        let mut large = vec![dg(b_ep, 0x42)];
        large[0].bytes.resize(8_192, 0x42);
        let dropped = a.dropped;
        a.take_egress(now, &mut large, 0);
        assert_eq!(a.dropped, dropped + 1);
        assert!(large.iter().all(|d| d.bytes.len() < 8_192));
        // A raw yip datagram from the same address is not QUIC's.
        let mut raw = vec![0u8; 200];
        raw[0] = 2;
        assert!(!b.ingest_udp(now, a_ep, &raw, &mut Vec::new()));
    }

    #[test]
    fn half_open_cleanup_reply_and_flush_tls_boundaries() {
        let now = Instant::now();
        let mut c = carriers(1);
        let ep1: SocketAddr = "127.0.0.1:41101".parse().unwrap();
        let ep2: SocketAddr = "127.0.0.1:41102".parse().unwrap();
        let t1 = 1001u64;
        let t2 = 1002u64;

        // `close_half_open(t1)` must drop only `t1`'s pending frames and retain `t2`.
        c.half_open.insert(
            t1,
            HalfOpen {
                conn: PeerConn::new_disconnected(now),
                from: ep1,
                wbuf: TlsWrites::default(),
            },
        );
        c.pending_tls.push((t1, vec![]));
        c.pending_tls.push((t2, vec![]));
        c.close_half_open(t1);
        assert_eq!(c.pending_tls.len(), 1);
        assert_eq!(c.pending_tls[0].0, t2);

        // `reply_pending_tls` must close the half-open entry when `queue` overflows
        // (even if `retry_len != 0`) AND when `retry_len == 0` and `flush` fails.
        c.half_open.insert(
            t1,
            HalfOpen {
                conn: PeerConn::new_disconnected(now),
                from: ep1,
                wbuf: TlsWrites {
                    bytes: vec![0u8; TLS_WBUF_CAP],
                    retry_len: 1,
                    writable: false,
                },
            },
        );
        c.reply_pending_tls(t1, b"overflow");
        assert!(!c.half_open.contains_key(&t1));

        c.half_open.insert(
            t2,
            HalfOpen {
                conn: PeerConn::new_disconnected(now),
                from: ep2,
                wbuf: TlsWrites::default(),
            },
        );
        c.reply_pending_tls(t2, b"reply");
        assert!(!c.half_open.contains_key(&t2));

        // `flush_tls` must skip slots with a blocked write (`retry_len != 0`)
        // instead of flushing and tearing them down.
        c.set_route(pk(9), Some(ep1), TransportMode::Tls, now)
            .unwrap();
        let slot_tok = c.slot_token(&pk(9)).unwrap();
        {
            let slot = c.slots.get_mut(&slot_tok).unwrap();
            slot.conn = PeerConn::new_disconnected(now);
            slot.wbuf.bytes = vec![1, 2, 3, 4];
            slot.wbuf.retry_len = 4;
        }
        c.flush_tls(now);
        assert_eq!(c.slots[&slot_tok].wbuf.bytes.len(), 4);
    }

    #[test]
    fn tls_writes_flush_propagates_hard_ssl_error() {
        let (mut a, b, _, _) = tls_pair();
        let slot_tok = a.slot_token(&pk(9)).unwrap();
        let slot = a.slots.get_mut(&slot_tok).unwrap();
        let _ = slot
            .conn
            .stream_mut()
            .unwrap()
            .get_ref()
            .shutdown(std::net::Shutdown::Both);
        drop(b);

        let mut wbuf = TlsWrites::default();
        let mut saw_err = false;
        for _ in 0..16 {
            assert!(wbuf.queue(&[0x55; 64]));
            if wbuf.flush(&mut slot.conn, &a.poller, slot_tok).is_err() {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "flush on a shut-down TLS socket must return Err");
    }

    #[test]
    fn next_timeout_ms_returns_zero_when_reread_is_pending() {
        let (mut a, _b, _, _) = tls_pair();
        let now = Instant::now();
        assert_eq!(a.next_timeout_ms(now), None);
        a.reread.push(42);
        assert_eq!(a.next_timeout_ms(now), Some(0));
    }
}
