//! Isolated Tokio UDP + TCP DNS stub server reading lock-free `Arc<DnsSnapshot>`.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, Semaphore};
use yip_dns::resolver::{resolve_query, DnsAction};
use yip_dns::wire::{
    encode_error_response, encode_response, parse_query, WireParseError, MAX_DNS_TCP_MSG,
};
use yip_io::send_error::{LogLimiter, RecvErrors};

use super::forward::{servfail_response, DnsForwarder};
use super::{is_source_allowed, DnsSnapshot, SharedServiceCatalog};
use crate::metrics::{DnsRcodeLabel, DnsTransportLabel, DnsZoneLabel, MetricsRegistry};

/// Maximum concurrent TCP client connections (Slowloris guard).
pub const MAX_CONCURRENT_TCP_CONNS: usize = 64;
/// Maximum DNS queries processed on a single TCP connection (RFC 7766 / Slowloris guard).
pub const MAX_TCP_QUERIES_PER_CONN: usize = 16;
/// Idle timeout for each TCP frame read/write.
pub const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause after a socket error: one that lasts (no free file descriptors)
/// must not keep a CPU, and the log, busy.
const ERROR_DELAY: Duration = Duration::from_millis(500);
/// How long the host's own addresses are remembered.
const LOCAL_ADDRS_TTL: Duration = Duration::from_secs(2);

/// Decides whose queries are answered: [`is_source_allowed`], and the host's
/// own at whatever address the stub listens on. A host that asks one of its
/// own addresses does so from that address.
struct SourceGuard {
    listen_ip: Option<IpAddr>,
    /// For a stub on a wildcard address.
    local_addrs: Vec<IpAddr>,
    read_at: Option<Instant>,
}

impl SourceGuard {
    fn new(listen_ip: Option<IpAddr>) -> Self {
        Self {
            listen_ip,
            local_addrs: Vec::new(),
            read_at: None,
        }
    }

    fn allow(&mut self, src: IpAddr, snap: &DnsSnapshot) -> bool {
        if is_source_allowed(src, snap.own_overlay_ipv6, &snap.allow_cidrs) {
            return true;
        }
        let src = src.to_canonical();
        match self.listen_ip.map(|ip| ip.to_canonical()) {
            Some(ip) if ip.is_unspecified() => {
                if self.read_at.is_none_or(|t| t.elapsed() >= LOCAL_ADDRS_TTL) {
                    self.local_addrs = yip_io::local_interface_addrs().unwrap_or_default();
                    self.read_at = Some(Instant::now());
                }
                self.local_addrs.contains(&src)
            }
            ip => ip == Some(src),
        }
    }
}

/// Result of binding the UDP and TCP DNS stub sockets.
pub(crate) struct BoundDnsSockets {
    pub udp: Option<Arc<UdpSocket>>,
    pub tcp: Option<TcpListener>,
    /// Where the stub answers over UDP. TCP alone is not a resolver that a
    /// host can be pointed at.
    pub bound_addr: Option<SocketAddr>,
}

/// Bind UDP and TCP sockets on `listen_addr` (fail-soft with warnings on error).
///
/// When `listen_addr.port() == 0` (ephemeral port, e.g. in tests), UDP is bound
/// first and TCP is bound on the exact same assigned port so both transports
/// share one address.
pub(crate) async fn bind_dns_sockets(listen_addr: SocketAddr) -> BoundDnsSockets {
    bind_dns_sockets_with(listen_addr, TcpListener::bind).await
}

async fn bind_dns_sockets_with<F>(
    listen_addr: SocketAddr,
    mut bind_tcp: impl FnMut(SocketAddr) -> F,
) -> BoundDnsSockets
where
    F: std::future::Future<Output = std::io::Result<TcpListener>>,
{
    // The kernel allocates ephemeral UDP and TCP ports independently. If
    // another TCP socket owns the UDP port, release UDP and ask for a new
    // pair. A configured port must never move. Keep UDP on the last try.
    let mut retries = 0..3;
    loop {
        let udp = match UdpSocket::bind(listen_addr).await {
            Ok(sock) => Some(Arc::new(sock)),
            Err(e) => {
                eprintln!(
                    "yipd: warning: failed to bind DNS UDP stub on {listen_addr}: {e} \
                     (hint: grant CAP_NET_BIND_SERVICE for port 53 or set dns_listen=)"
                );
                None
            }
        };

        let bound_addr = udp.as_ref().and_then(|u| u.local_addr().ok());
        let tcp_target = bound_addr.unwrap_or(listen_addr);
        let tcp = match bind_tcp(tcp_target).await {
            Ok(listener) => Some(listener),
            Err(e) => {
                if listen_addr.port() == 0
                    && e.kind() == std::io::ErrorKind::AddrInUse
                    && retries.next().is_some()
                {
                    continue;
                }
                eprintln!(
                    "yipd: warning: failed to bind DNS TCP stub on {tcp_target}: {e} \
                     (hint: grant CAP_NET_BIND_SERVICE for port 53 or set dns_listen=)"
                );
                None
            }
        };

        return BoundDnsSockets {
            udp,
            tcp,
            bound_addr,
        };
    }
}

static UDP_LOG: LogLimiter = LogLimiter::new();
static TCP_LOG: LogLimiter = LogLimiter::new();

/// Most failed receives in a row without a pause.
const MAX_FAILED_RECVS: u32 = 100;

/// Decides how long to wait after a failed receive.
///
/// The limit is here and not in [`RecvErrors`]: the tunnel ends its loop at an
/// error that isn't soft, and a peer that is down can refuse any number of
/// sends in a row.
#[derive(Default)]
struct RecvPause {
    errors: RecvErrors,
    failed: u32,
}

impl RecvPause {
    /// Not at all when the kernel only reported an earlier send's error, else
    /// [`ERROR_DELAY`], as it may fail again. Also after [`MAX_FAILED_RECVS`]
    /// in a row, so that no error can keep the CPU busy.
    fn after(&mut self, e: &std::io::Error) -> Option<Duration> {
        self.failed = self.failed.saturating_add(1);
        let soft = self.errors.soft(e) && self.failed < MAX_FAILED_RECVS;
        (!soft).then_some(ERROR_DELAY)
    }

    fn received(&mut self) {
        self.failed = 0;
        self.errors.received();
    }
}

/// Run the UDP + TCP DNS stub server loop until `shutdown_rx` fires.
pub(crate) async fn run_server(
    sockets: BoundDnsSockets,
    snapshot: Arc<RwLock<Arc<DnsSnapshot>>>,
    service_catalog: SharedServiceCatalog,
    forwarder: DnsForwarder,
    metrics: Option<Arc<MetricsRegistry>>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let BoundDnsSockets {
        udp,
        tcp,
        bound_addr,
    } = sockets;
    if udp.is_none() && tcp.is_none() {
        let _ = shutdown_rx.await;
        return;
    }

    let tcp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNS));
    let mut udp_buf = vec![0u8; MAX_DNS_TCP_MSG];
    let mut sources = SourceGuard::new(bound_addr.map(|a| a.ip()));
    let mut recv_pause = RecvPause::default();

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            res = async {
                match udp.as_ref() {
                    Some(sock) => sock.recv_from(&mut udp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok((len, src)) => {
                        recv_pause.received();
                        let Some(sock) = udp.as_ref() else { continue };
                        let snap = load_snapshot(&snapshot);
                        if !sources.allow(src.ip(), &snap) {
                            continue;
                        }
                        handle_udp_packet(
                            Arc::clone(sock),
                            src,
                            &udp_buf[..len],
                            snap,
                            Arc::clone(&service_catalog),
                            forwarder.clone(),
                            metrics.clone(),
                        )
                        .await;
                    }
                    Err(e) => {
                        UDP_LOG.log("DNS UDP receive", &e);
                        if let Some(delay) = recv_pause.after(&e) {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            res = async {
                match tcp.as_ref() {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok((stream, src)) => {
                        let snap = load_snapshot(&snapshot);
                        if !sources.allow(src.ip(), &snap) {
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                            // Slowloris guard: drop immediately when connection cap is reached.
                            drop(stream);
                            continue;
                        };
                        let snap_handle = Arc::clone(&snapshot);
                        let cat_handle = Arc::clone(&service_catalog);
                        let fwd = forwarder.clone();
                        let met = metrics.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_tcp_connection(stream, snap_handle, cat_handle, fwd, met).await;
                        });
                    }
                    Err(e) => {
                        TCP_LOG.log("DNS TCP accept", &e);
                        tokio::time::sleep(ERROR_DELAY).await;
                    }
                }
            }
        }
    }
}

fn load_snapshot(snapshot: &RwLock<Arc<DnsSnapshot>>) -> Arc<DnsSnapshot> {
    snapshot
        .read()
        .map(|guard| Arc::clone(&guard))
        .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
}

fn rcode_from_wire(wire: &[u8]) -> DnsRcodeLabel {
    if wire.len() < 4 {
        return DnsRcodeLabel::Other;
    }
    DnsRcodeLabel::from_rcode_u16(u16::from(wire[3] & 0x0F))
}

fn rcode_from_parse_err(err: &WireParseError) -> Option<DnsRcodeLabel> {
    match err {
        WireParseError::TooShort | WireParseError::NotAQuery => None,
        WireParseError::Malformed { .. } => Some(DnsRcodeLabel::FormErr),
        WireParseError::NotImp { .. } => Some(DnsRcodeLabel::NotImp),
        WireParseError::BadVers { .. } => Some(DnsRcodeLabel::BadVers),
    }
}

fn resolve_with_optional_catalog(
    query: &yip_dns::wire::DnsQuery,
    snap: &DnsSnapshot,
    service_catalog: &SharedServiceCatalog,
) -> DnsAction {
    let catalog_arc = service_catalog
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(ref cat_lock) = catalog_arc {
        let guard = cat_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        resolve_query(
            query,
            &snap.names,
            &snap.mesh_domain,
            snap.mesh_ipv4_cidr,
            &snap.split,
            !snap.fallback_upstreams.is_empty(),
            Some(&*guard),
        )
    } else {
        resolve_query(
            query,
            &snap.names,
            &snap.mesh_domain,
            snap.mesh_ipv4_cidr,
            &snap.split,
            !snap.fallback_upstreams.is_empty(),
            None,
        )
    }
}

async fn handle_udp_packet(
    sock: Arc<UdpSocket>,
    src: SocketAddr,
    pkt: &[u8],
    snap: Arc<DnsSnapshot>,
    service_catalog: SharedServiceCatalog,
    forwarder: DnsForwarder,
    metrics: Option<Arc<MetricsRegistry>>,
) {
    let query = match parse_query(pkt) {
        Ok(q) => q,
        Err(err) => {
            if let Some(reply) = encode_error_response(&err) {
                if let (Some(ref m), Some(rcode)) = (&metrics, rcode_from_parse_err(&err)) {
                    m.record_dns_query(rcode, DnsZoneLabel::Error, DnsTransportLabel::Udp);
                }
                let _ = sock.send_to(&reply, src).await;
            }
            return;
        }
    };

    let action = resolve_with_optional_catalog(&query, &snap, &service_catalog);

    match action {
        DnsAction::Respond(resp) => {
            if let Some(ref m) = metrics {
                m.record_dns_query(
                    DnsRcodeLabel::from_rcode_u16(resp.rcode as u16),
                    DnsZoneLabel::Mesh,
                    DnsTransportLabel::Udp,
                );
            }
            let wire = encode_response(&resp, false);
            let _ = sock.send_to(&wire, src).await;
        }
        DnsAction::ForwardSplit { upstreams, .. } => {
            let raw = pkt.to_vec();
            tokio::spawn(async move {
                let (wire, rcode) = match forwarder
                    .forward_query(&raw, &query, &upstreams, false)
                    .await
                {
                    Ok(reply) => {
                        let rc = rcode_from_wire(&reply);
                        (reply, rc)
                    }
                    Err(err) => (
                        servfail_response(&query, err.ede_code(), false),
                        DnsRcodeLabel::ServFail,
                    ),
                };
                if let Some(ref m) = metrics {
                    m.record_dns_query(rcode, DnsZoneLabel::Split, DnsTransportLabel::Udp);
                }
                let _ = sock.send_to(&wire, src).await;
            });
        }
        DnsAction::ForwardFallback => {
            let raw = pkt.to_vec();
            let upstreams = snap.fallback_upstreams.clone();
            tokio::spawn(async move {
                let (wire, rcode) = match forwarder
                    .forward_query(&raw, &query, &upstreams, false)
                    .await
                {
                    Ok(reply) => {
                        let rc = rcode_from_wire(&reply);
                        (reply, rc)
                    }
                    Err(err) => (
                        servfail_response(&query, err.ede_code(), false),
                        DnsRcodeLabel::ServFail,
                    ),
                };
                if let Some(ref m) = metrics {
                    m.record_dns_query(rcode, DnsZoneLabel::Fallback, DnsTransportLabel::Udp);
                }
                let _ = sock.send_to(&wire, src).await;
            });
        }
    }
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    snapshot: Arc<RwLock<Arc<DnsSnapshot>>>,
    service_catalog: SharedServiceCatalog,
    forwarder: DnsForwarder,
    metrics: Option<Arc<MetricsRegistry>>,
) {
    for _ in 0..MAX_TCP_QUERIES_PER_CONN {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }

        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > MAX_DNS_TCP_MSG {
            break;
        }

        let mut msg_buf = vec![0u8; msg_len];
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut msg_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }

        let reply = match parse_query(&msg_buf) {
            Ok(query) => {
                let snap = load_snapshot(&snapshot);
                let action = resolve_with_optional_catalog(&query, &snap, &service_catalog);
                match action {
                    DnsAction::Respond(resp) => {
                        if let Some(ref m) = metrics {
                            m.record_dns_query(
                                DnsRcodeLabel::from_rcode_u16(resp.rcode as u16),
                                DnsZoneLabel::Mesh,
                                DnsTransportLabel::Tcp,
                            );
                        }
                        encode_response(&resp, true)
                    }
                    DnsAction::ForwardSplit { upstreams, .. } => {
                        let (wire, rcode) = match forwarder
                            .forward_query(&msg_buf, &query, &upstreams, true)
                            .await
                        {
                            Ok(r) => {
                                let rc = rcode_from_wire(&r);
                                (r, rc)
                            }
                            Err(err) => (
                                servfail_response(&query, err.ede_code(), true),
                                DnsRcodeLabel::ServFail,
                            ),
                        };
                        if let Some(ref m) = metrics {
                            m.record_dns_query(rcode, DnsZoneLabel::Split, DnsTransportLabel::Tcp);
                        }
                        wire
                    }
                    DnsAction::ForwardFallback => {
                        let (wire, rcode) = match forwarder
                            .forward_query(&msg_buf, &query, &snap.fallback_upstreams, true)
                            .await
                        {
                            Ok(r) => {
                                let rc = rcode_from_wire(&r);
                                (r, rc)
                            }
                            Err(err) => (
                                servfail_response(&query, err.ede_code(), true),
                                DnsRcodeLabel::ServFail,
                            ),
                        };
                        if let Some(ref m) = metrics {
                            m.record_dns_query(
                                rcode,
                                DnsZoneLabel::Fallback,
                                DnsTransportLabel::Tcp,
                            );
                        }
                        wire
                    }
                }
            }
            Err(err) => match encode_error_response(&err) {
                Some(r) => {
                    if let (Some(ref m), Some(rcode)) = (&metrics, rcode_from_parse_err(&err)) {
                        m.record_dns_query(rcode, DnsZoneLabel::Error, DnsTransportLabel::Tcp);
                    }
                    r
                }
                None => break,
            },
        };

        let Ok(reply_len) = u16::try_from(reply.len()) else {
            break;
        };
        let mut framed = Vec::with_capacity(2 + reply.len());
        framed.extend_from_slice(&reply_len.to_be_bytes());
        framed.extend_from_slice(&reply);

        if tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.write_all(&framed))
            .await
            .map_or(true, |r| r.is_err())
        {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(allow_cidrs: Vec<crate::config::IpCidr>) -> DnsSnapshot {
        DnsSnapshot {
            names: Arc::default(),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: yip_dns::split::SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: "fd12::1".parse().unwrap(),
            allow_cidrs,
            listen_addr: "127.0.0.1:53".parse().unwrap(),
        }
    }

    #[test]
    fn the_host_may_ask_at_the_address_the_stub_listens_on() {
        let snap = snapshot(vec![crate::config::IpCidr::V4([172, 17, 0, 0].into(), 16)]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // The node's overlay IPv4 or LAN address: only that one.
        let mut guard = SourceGuard::new(Some(ip("10.42.0.1")));
        assert!(guard.allow(ip("10.42.0.1"), &snap));
        assert!(guard.allow(ip("::ffff:10.42.0.1"), &snap));
        assert!(!guard.allow(ip("10.42.0.2"), &snap));
        // What was allowed before still is.
        assert!(guard.allow(ip("127.0.0.1"), &snap));
        assert!(guard.allow(ip("fd12::1"), &snap));
        assert!(guard.allow(ip("172.17.0.9"), &snap));
        assert!(!SourceGuard::new(None).allow(ip("10.42.0.1"), &snap));

        // A wildcard: any address of the host, read at most every 2 s.
        for wildcard in ["0.0.0.0", "::"] {
            let mut guard = SourceGuard::new(Some(ip(wildcard)));
            assert!(!guard.allow(ip("192.0.2.77"), &snap));
            assert!(guard.read_at.is_some());
            guard.local_addrs = vec![ip("192.0.2.77")];
            assert!(guard.allow(ip("192.0.2.77"), &snap));
            guard.read_at = Instant::now().checked_sub(LOCAL_ADDRS_TTL);
            assert!(!guard.allow(ip("192.0.2.77"), &snap));
        }
    }

    #[tokio::test]
    async fn an_ephemeral_tcp_collision_retries_the_pair() {
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut first = true;
        let sockets = bind_dns_sockets_with(addr, |target| {
            let collide = std::mem::take(&mut first);
            async move {
                if collide {
                    return Err(std::io::ErrorKind::AddrInUse.into());
                }
                TcpListener::bind(target).await
            }
        })
        .await;
        assert!(!first);
        let udp = sockets.udp.unwrap().local_addr().unwrap();
        assert_eq!(sockets.bound_addr, Some(udp));
        assert_eq!(sockets.tcp.unwrap().local_addr().unwrap(), udp);
    }

    #[tokio::test]
    async fn only_ephemeral_tcp_collisions_retry_and_retries_are_bounded() {
        use std::io::ErrorKind;
        for (error, attempts) in [(ErrorKind::AddrInUse, 4), (ErrorKind::PermissionDenied, 1)] {
            let mut calls = 0;
            let sockets = bind_dns_sockets_with("127.0.0.1:0".parse().unwrap(), |_| {
                calls += 1;
                assert!(calls <= attempts);
                std::future::ready(Err(error.into()))
            })
            .await;
            assert_eq!(calls, attempts);
            assert!(sockets.tcp.is_none());
            assert_eq!(
                sockets.bound_addr,
                Some(sockets.udp.unwrap().local_addr().unwrap())
            );
        }

        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixed = taken.local_addr().unwrap();
        let mut calls = 0;
        let sockets = bind_dns_sockets_with(fixed, |target| {
            calls += 1;
            assert_eq!(calls, 1);
            assert_eq!(target, fixed);
            TcpListener::bind(target)
        })
        .await;
        assert_eq!(calls, 1);
        assert!(sockets.tcp.is_none());
    }

    #[tokio::test]
    async fn a_stub_without_udp_is_not_bound() {
        let taken = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sockets = bind_dns_sockets(taken.local_addr().unwrap()).await;
        assert!(sockets.udp.is_none());
        assert_eq!(sockets.bound_addr, None);
    }

    #[tokio::test]
    async fn a_response_is_not_answered() {
        let stub = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = client.local_addr().unwrap();
        // An empty query gets an error, the same as a response nothing.
        for (id, flags) in [(1u8, 0x80u8), (2, 0)] {
            let mut pkt = [0u8; 12];
            pkt[1] = id;
            pkt[2] = flags;
            let snap = Arc::new(snapshot(Vec::new()));
            let stub = Arc::clone(&stub);
            let no_cat = SharedServiceCatalog::default();
            handle_udp_packet(stub, to, &pkt, snap, no_cat, DnsForwarder::new(), None).await;
        }
        let mut buf = [0u8; 64];
        let (_, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf[1], 2);
    }

    #[test]
    fn rcode_from_wire_and_parse_err_mapping() {
        assert_eq!(rcode_from_wire(&[]), DnsRcodeLabel::Other);
        assert_eq!(rcode_from_wire(&[0, 0, 0]), DnsRcodeLabel::Other);
        // Byte 3 has RA=1 (0x80) | RCODE=3 (NXDOMAIN) -> must mask low 4 bits (`& 0x0F`).
        assert_eq!(
            rcode_from_wire(&[0, 0, 0x81, 0x83]),
            DnsRcodeLabel::NxDomain
        );
        assert_eq!(rcode_from_wire(&[0, 0, 0x81, 0x80]), DnsRcodeLabel::NoError);

        assert_eq!(rcode_from_parse_err(&WireParseError::TooShort), None);
        assert_eq!(
            rcode_from_parse_err(&WireParseError::Malformed { id: 1, rd: false }),
            Some(DnsRcodeLabel::FormErr)
        );
        assert_eq!(
            rcode_from_parse_err(&WireParseError::NotImp { id: 1, rd: false }),
            Some(DnsRcodeLabel::NotImp)
        );
        assert_eq!(
            rcode_from_parse_err(&WireParseError::BadVers { id: 1, rd: false }),
            Some(DnsRcodeLabel::BadVers)
        );
    }

    #[tokio::test]
    async fn server_single_transport_fallback_and_tcp_frame_bounds() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use yip_dns::split::SplitDnsTable;
        use yip_dns::wire::{DnsResponse, QType, RData, Rcode, ResourceRecord};
        use yip_membership::names::NameTable;

        fn build_a_query(id: u16, qname: &str) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&id.to_be_bytes());
            buf.extend_from_slice(&0x0100u16.to_be_bytes());
            buf.extend_from_slice(&1u16.to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes());
            for label in qname.split('.') {
                buf.push(label.len() as u8);
                buf.extend_from_slice(label.as_bytes());
            }
            buf.push(0);
            buf.extend_from_slice(&u16::from(QType::A).to_be_bytes());
            buf.extend_from_slice(&1u16.to_be_bytes());
            buf
        }

        // Mock upstream UDP responder returning 203.0.113.7 for any query.
        // (`DnsForwarder` sends upstream queries over UDP unless TC=1 triggers TCP retry.)
        let up_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let up_addr = up_udp.local_addr().unwrap();
        let up_udp_task = tokio::spawn({
            let up_udp = Arc::clone(&up_udp);
            async move {
                let mut buf = [0u8; 512];
                while let Ok((n, src)) = up_udp.recv_from(&mut buf).await {
                    if let Ok(q) = parse_query(&buf[..n]) {
                        let resp = DnsResponse {
                            id: q.id,
                            rd: q.rd,
                            ra: true,
                            aa: false,
                            rcode: Rcode::NoError,
                            qname_raw: q.qname_raw,
                            qtype: q.qtype,
                            qclass: q.qclass,
                            answers: vec![ResourceRecord {
                                name: "example.com".to_owned(),
                                ttl: 60,
                                rdata: RData::A(Ipv4Addr::new(203, 0, 113, 7)),
                            }],
                            authorities: Vec::new(),
                            additionals: Vec::new(),
                            edns_client_max: None,
                            ede: None,
                        };
                        let wire = encode_response(&resp, false);
                        let _ = up_udp.send_to(&wire, src).await;
                    }
                }
            }
        });

        let snap = Arc::new(RwLock::new(Arc::new(DnsSnapshot {
            names: Arc::new(NameTable::default()),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: vec![up_addr],
            own_overlay_ipv6: "fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        })));
        let no_cat: SharedServiceCatalog = Arc::new(RwLock::new(None));

        // 1. UDP-only `run_server` (tcp = None): kills `udp.is_none() && tcp.is_none()` -> `||`
        //    and kills `delete !` in `handle_udp_packet` (`!snap.fallback_upstreams.is_empty()`).
        let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr = udp_sock.local_addr().unwrap();
        let (shut_tx, shut_rx) = oneshot::channel();
        let udp_srv = tokio::spawn(run_server(
            BoundDnsSockets {
                udp: Some(udp_sock),
                tcp: None,
                bound_addr: Some(udp_addr),
            },
            Arc::clone(&snap),
            Arc::clone(&no_cat),
            DnsForwarder::new(),
            None,
            shut_rx,
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = build_a_query(0x1234, "example.com");
        client.send_to(&q, udp_addr).await.unwrap();
        let mut rbuf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
            .await
            .expect("UDP-only server must respond")
            .unwrap();
        assert!(n > 12);
        // RCODE must be NOERROR (0), not REFUSED (5).
        assert_eq!(rbuf[3] & 0x0F, 0);
        let _ = shut_tx.send(());
        let _ = udp_srv.await;

        // 2. TCP-only `run_server` (udp = None): tests TCP fallback forwarding (`delete !`),
        //    `msg_len == 0` close (`||` -> `&&`), `msg_len == MAX_DNS_TCP_MSG + 1` reject (`>` -> `==`),
        //    and `msg_len == MAX_DNS_TCP_MSG` accept (`>` -> `>=`).
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let (shut_tx2, shut_rx2) = oneshot::channel();
        let tcp_srv = tokio::spawn(run_server(
            BoundDnsSockets {
                udp: None,
                tcp: Some(tcp_listener),
                bound_addr: Some(tcp_addr),
            },
            Arc::clone(&snap),
            Arc::clone(&no_cat),
            DnsForwarder::new(),
            None,
            shut_rx2,
        ));

        // 2a. Valid TCP fallback query returns NOERROR.
        {
            let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
            let q = build_a_query(0x2345, "example.com");
            let mut framed = Vec::with_capacity(2 + q.len());
            framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
            framed.extend_from_slice(&q);
            stream.write_all(&framed).await.unwrap();
            let mut rlen = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rlen))
                .await
                .unwrap()
                .unwrap();
            let len = u16::from_be_bytes(rlen) as usize;
            let mut rmsg = vec![0u8; len];
            stream.read_exact(&mut rmsg).await.unwrap();
            assert_eq!(rmsg[3] & 0x0F, 0);
        }

        // 2b. `msg_len == 0` closes connection immediately (EOF).
        {
            let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
            stream.write_all(&0u16.to_be_bytes()).await.unwrap();
            let mut b = [0u8; 1];
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut b))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0, "msg_len == 0 must close connection");
        }

        // 2c. `msg_len == MAX_DNS_TCP_MSG + 1` closes connection without replying.
        {
            let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
            let oversized = (MAX_DNS_TCP_MSG + 1) as u16;
            let mut payload = vec![0u8; MAX_DNS_TCP_MSG + 1];
            payload[0..2].copy_from_slice(&0x3333u16.to_be_bytes());
            payload[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1, malformed body
            let mut framed = Vec::with_capacity(2 + payload.len());
            framed.extend_from_slice(&oversized.to_be_bytes());
            framed.extend_from_slice(&payload);
            let _ = stream.write_all(&framed).await;
            let mut b = [0u8; 1];
            let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut b))
                .await
                .unwrap();
            assert!(
                matches!(res, Ok(0) | Err(_)),
                "msg_len > MAX_DNS_TCP_MSG must close connection, got {res:?}"
            );
        }

        // 2d. `msg_len == MAX_DNS_TCP_MSG` is accepted and returns a DNS error response (FORMERR).
        {
            let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
            let exact_max = MAX_DNS_TCP_MSG as u16;
            let mut payload = vec![0u8; MAX_DNS_TCP_MSG];
            payload[0..2].copy_from_slice(&0x4444u16.to_be_bytes());
            payload[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1, truncated/malformed -> FORMERR
            payload[12] = 63; // invalid label length pointing past zeros -> Malformed
            let mut framed = Vec::with_capacity(2 + payload.len());
            framed.extend_from_slice(&exact_max.to_be_bytes());
            framed.extend_from_slice(&payload);
            stream.write_all(&framed).await.unwrap();
            let mut rlen = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rlen))
                .await
                .expect("msg_len == MAX_DNS_TCP_MSG must be accepted")
                .unwrap();
            let len = u16::from_be_bytes(rlen) as usize;
            assert!(len >= 12);
        }

        let _ = shut_tx2.send(());
        let _ = tcp_srv.await;
        up_udp_task.abort();
    }

    #[test]
    fn only_a_lasting_receive_error_delays_the_stub() {
        let mut pause = RecvPause::default();
        let mut delay = |errno| pause.after(&std::io::Error::from_raw_os_error(errno));
        assert_eq!(delay(libc::ECONNREFUSED), None);
        assert_eq!(delay(libc::EINVAL), Some(ERROR_DELAY));
    }

    #[test]
    fn receive_errors_without_end_delay_the_stub() {
        let refused = std::io::Error::from_raw_os_error(libc::ECONNREFUSED);
        let mut pause = RecvPause::default();
        for _ in 0..2 {
            let free = (0..1_000)
                .take_while(|_| pause.after(&refused).is_none())
                .count();
            assert_eq!(free, 99);
            // It stays that way until a receive works.
            assert_eq!(pause.after(&refused), Some(ERROR_DELAY));
            pause.received();
        }
    }

    #[test]
    fn resolve_with_optional_catalog_honors_fallback_upstreams_flag() {
        use std::net::{IpAddr, Ipv4Addr};
        use yip_dns::mdns::PeerServiceCatalog;
        use yip_dns::split::SplitDnsTable;
        use yip_dns::wire::{DnsQuery, QType};
        use yip_membership::names::NameTable;

        let q = DnsQuery {
            id: 42,
            rd: true,
            opcode: 0,
            qname_raw: b"\x07example\x03com\x00".to_vec(),
            qname_labels_lower: vec!["example".to_owned(), "com".to_owned()],
            qtype: QType::A.to_u16(),
            qclass: 1,
            edns: None,
        };
        let snap_no_fb = DnsSnapshot {
            names: Arc::new(NameTable::default()),
            mesh_domain: "yip.internal".to_owned(),
            mesh_ipv4_cidr: None,
            split: SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: "fd00:1234::1".parse().unwrap(),
            allow_cidrs: Vec::new(),
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353),
        };
        let snap_with_fb = DnsSnapshot {
            fallback_upstreams: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)],
            ..snap_no_fb.clone()
        };

        let no_cat: SharedServiceCatalog = Arc::new(RwLock::new(None));
        let with_cat: SharedServiceCatalog = Arc::new(RwLock::new(Some(Arc::new(RwLock::new(
            PeerServiceCatalog::new(),
        )))));

        // Without fallback upstreams: external query must NOT forward (both None & Some catalog).
        assert!(!matches!(
            resolve_with_optional_catalog(&q, &snap_no_fb, &no_cat),
            DnsAction::ForwardFallback
        ));
        assert!(!matches!(
            resolve_with_optional_catalog(&q, &snap_no_fb, &with_cat),
            DnsAction::ForwardFallback
        ));

        // With fallback upstreams: external query MUST forward (both None & Some catalog).
        assert!(matches!(
            resolve_with_optional_catalog(&q, &snap_with_fb, &no_cat),
            DnsAction::ForwardFallback
        ));
        assert!(matches!(
            resolve_with_optional_catalog(&q, &snap_with_fb, &with_cat),
            DnsAction::ForwardFallback
        ));
    }
}
