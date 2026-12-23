//! Isolated Tokio UDP + TCP DNS stub server reading lock-free `Arc<DnsSnapshot>`.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, Semaphore};
use yip_dns::resolver::{resolve_query, DnsAction};
use yip_dns::wire::{
    encode_error_response, encode_response, parse_query, WireParseError, MAX_DNS_TCP_MSG,
};

use super::forward::{servfail_response, DnsForwarder};
use super::{is_source_allowed, DnsSnapshot};
use crate::metrics::{DnsRcodeLabel, DnsTransportLabel, DnsZoneLabel, MetricsRegistry};

/// Maximum concurrent TCP client connections (Slowloris guard).
pub const MAX_CONCURRENT_TCP_CONNS: usize = 64;
/// Maximum DNS queries processed on a single TCP connection (RFC 7766 / Slowloris guard).
pub const MAX_TCP_QUERIES_PER_CONN: usize = 16;
/// Idle timeout for each TCP frame read/write.
pub const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Result of binding the UDP and TCP DNS stub sockets.
pub(crate) struct BoundDnsSockets {
    pub udp: Option<Arc<UdpSocket>>,
    pub tcp: Option<TcpListener>,
    pub bound_addr: Option<SocketAddr>,
}

/// Bind UDP and TCP sockets on `listen_addr` (fail-soft with warnings on error).
///
/// When `listen_addr.port() == 0` (ephemeral port, e.g. in tests), UDP is bound
/// first and TCP is bound on the exact same assigned port so both transports
/// share one address.
pub(crate) async fn bind_dns_sockets(listen_addr: SocketAddr) -> BoundDnsSockets {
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

    let tcp_target = udp
        .as_ref()
        .and_then(|u| u.local_addr().ok())
        .unwrap_or(listen_addr);

    let tcp = match TcpListener::bind(tcp_target).await {
        Ok(listener) => Some(listener),
        Err(e) => {
            eprintln!(
                "yipd: warning: failed to bind DNS TCP stub on {tcp_target}: {e} \
                 (hint: grant CAP_NET_BIND_SERVICE for port 53 or set dns_listen=)"
            );
            None
        }
    };

    let bound_addr = udp
        .as_ref()
        .and_then(|u| u.local_addr().ok())
        .or_else(|| tcp.as_ref().and_then(|t| t.local_addr().ok()));

    BoundDnsSockets {
        udp,
        tcp,
        bound_addr,
    }
}

/// Run the UDP + TCP DNS stub server loop until `shutdown_rx` fires.
pub(crate) async fn run_server(
    sockets: BoundDnsSockets,
    snapshot: Arc<RwLock<Arc<DnsSnapshot>>>,
    forwarder: DnsForwarder,
    metrics: Option<Arc<MetricsRegistry>>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let BoundDnsSockets { udp, tcp, .. } = sockets;
    if udp.is_none() && tcp.is_none() {
        let _ = shutdown_rx.await;
        return;
    }

    let tcp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNS));
    let mut udp_buf = vec![0u8; MAX_DNS_TCP_MSG];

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
                        let Some(sock) = udp.as_ref() else { continue };
                        let snap = load_snapshot(&snapshot);
                        if !is_source_allowed(src.ip(), snap.own_overlay_ipv6, &snap.allow_cidrs) {
                            continue;
                        }
                        handle_udp_packet(
                            Arc::clone(sock),
                            src,
                            &udp_buf[..len],
                            snap,
                            forwarder.clone(),
                            metrics.clone(),
                        )
                        .await;
                    }
                    Err(e) => {
                        eprintln!("yipd: warning: DNS UDP recv error: {e}");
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
                        if !is_source_allowed(src.ip(), snap.own_overlay_ipv6, &snap.allow_cidrs) {
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                            // Slowloris guard: drop immediately when connection cap is reached.
                            drop(stream);
                            continue;
                        };
                        let snap_handle = Arc::clone(&snapshot);
                        let fwd = forwarder.clone();
                        let met = metrics.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_tcp_connection(stream, snap_handle, fwd, met).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("yipd: warning: DNS TCP accept error: {e}");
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
        WireParseError::TooShort => None,
        WireParseError::Malformed { .. } => Some(DnsRcodeLabel::FormErr),
        WireParseError::NotImp { .. } => Some(DnsRcodeLabel::NotImp),
        WireParseError::BadVers { .. } => Some(DnsRcodeLabel::BadVers),
    }
}

async fn handle_udp_packet(
    sock: Arc<UdpSocket>,
    src: SocketAddr,
    pkt: &[u8],
    snap: Arc<DnsSnapshot>,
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

    let action = resolve_query(
        &query,
        &snap.names,
        &snap.mesh_domain,
        snap.mesh_ipv4_cidr,
        &snap.split,
        !snap.fallback_upstreams.is_empty(),
        None,
    );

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
                let action = resolve_query(
                    &query,
                    &snap.names,
                    &snap.mesh_domain,
                    snap.mesh_ipv4_cidr,
                    &snap.split,
                    !snap.fallback_upstreams.is_empty(),
                    None,
                );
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

        if reply.len() > u16::MAX as usize {
            break;
        }
        let mut framed = Vec::with_capacity(2 + reply.len());
        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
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
}
