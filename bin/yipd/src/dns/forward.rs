//! Loop-safe, bounded DNS forwarder with UDP-to-TCP retry on `TC=1` and
//! RFC 9520 negative failure caching.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use yip_dns::wire::{
    answers_question, encode_response, truncate_udp_response_if_needed, DnsQuery, DnsResponse,
    EdeCode, Rcode,
};

use crate::metrics::{DnsUpstreamErrorReason, MetricsRegistry};

/// Maximum concurrent in-flight upstream forwarding queries.
pub const MAX_INFLIGHT_FORWARD_QUERIES: usize = 64;
/// Per-upstream query timeout.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum entries stored in the RFC 9520 negative failure cache.
pub const NEGATIVE_CACHE_MAX_ENTRIES: usize = 512;
/// Default TTL for negative failure cache entries (RFC 9520).
pub const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

const DNS_HEADER_LEN: usize = 12;
/// The largest message the two-byte length prefix of DNS over TCP allows.
const MAX_UPSTREAM_MSG: usize = u16::MAX as usize;
/// Datagrams that are not the reply, after which an upstream is given up.
const MAX_STRAY_REPLIES: usize = 16;
const RCODE_SERVFAIL: u8 = 2;

/// Failure modes returned by [`DnsForwarder::forward_query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardError {
    /// Concurrent in-flight forwarding cap ([`MAX_INFLIGHT_FORWARD_QUERIES`]) reached.
    Saturated,
    /// No eligible upstream resolvers were available.
    NoUpstreams,
    /// All candidate upstreams timed out, errored, returned `SERVFAIL`, or were negatively cached.
    UpstreamFailed,
}

impl ForwardError {
    /// RFC 8914 Extended DNS Error code corresponding to this failure.
    #[must_use]
    pub const fn ede_code(self) -> EdeCode {
        match self {
            Self::Saturated => EdeCode::NetworkError,
            Self::NoUpstreams | Self::UpstreamFailed => EdeCode::NoReachableAuthority,
        }
    }
}

/// Bounded RFC 9520 negative failure cache damping repeated `SERVFAIL`/timeout storms.
#[derive(Debug)]
pub struct NegativeFailureCache {
    entries: HashMap<(String, u16, SocketAddr), Instant>,
    ttl: Duration,
    max_entries: usize,
}

impl NegativeFailureCache {
    /// Create a negative failure cache with the given entry cap and TTL.
    #[must_use]
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    /// Returns `true` if `(qname_lower, qtype, upstream)` has an unexpired failure entry.
    pub fn is_failed(
        &mut self,
        qname_lower: &str,
        qtype: u16,
        upstream: SocketAddr,
        now: Instant,
    ) -> bool {
        let key = (qname_lower.to_owned(), qtype, upstream);
        if let Some(&expires_at) = self.entries.get(&key) {
            if now < expires_at {
                return true;
            }
            self.entries.remove(&key);
        }
        false
    }

    /// Record a `SERVFAIL` or timeout failure for `(qname_lower, qtype, upstream)`.
    pub fn record_failure(
        &mut self,
        qname_lower: String,
        qtype: u16,
        upstream: SocketAddr,
        now: Instant,
    ) {
        let key = (qname_lower, qtype, upstream);
        let expires_at = now + self.ttl;
        if let Some(exp) = self.entries.get_mut(&key) {
            *exp = expires_at;
            return;
        }
        if self.entries.len() >= self.max_entries {
            self.entries.retain(|_, exp| now < *exp);
        }
        if self.entries.len() >= self.max_entries {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key, expires_at);
    }

    /// Current number of cached entries (including not-yet-evicted expired entries).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Shared with the control path. A write lock serializes policy changes
/// with answers that are about to be released to a client.
pub(crate) type SplitHook = Arc<std::sync::RwLock<Option<Arc<crate::split::domains::DomainSplit>>>>;

/// Bounded asynchronous DNS forwarder.
#[derive(Debug, Clone)]
pub struct DnsForwarder {
    pub(crate) split_hook: SplitHook,
    semaphore: Arc<Semaphore>,
    neg_cache: Arc<Mutex<NegativeFailureCache>>,
    timeout: Duration,
    metrics: Option<Arc<MetricsRegistry>>,
}

impl Default for DnsForwarder {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsForwarder {
    /// Create a forwarder with default production bounds (64 in-flight, 2s timeout, 5s negative cache).
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(
            MAX_INFLIGHT_FORWARD_QUERIES,
            UPSTREAM_TIMEOUT,
            NEGATIVE_CACHE_TTL,
        )
    }

    /// Create a forwarder with custom concurrency, timeout, and negative-cache TTL (for testing).
    #[must_use]
    pub fn with_config(max_inflight: usize, timeout: Duration, neg_ttl: Duration) -> Self {
        Self {
            split_hook: SplitHook::default(),
            semaphore: Arc::new(Semaphore::new(max_inflight.max(1))),
            neg_cache: Arc::new(Mutex::new(NegativeFailureCache::new(
                NEGATIVE_CACHE_MAX_ENTRIES,
                neg_ttl,
            ))),
            timeout,
            metrics: None,
        }
    }

    /// Attach a lock-free [`MetricsRegistry`] to record upstream errors and latency.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Option<Arc<MetricsRegistry>>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Forward `raw_query` to the first succeeding upstream in `upstreams`.
    ///
    /// Randomizes the upstream 16-bit TXID, uses an ephemeral UDP source port,
    /// retries over TCP if the upstream replies with `TC=1`, restores the
    /// client's original TXID, and applies UDP truncation when answering a UDP
    /// client.
    pub async fn forward_query(
        &self,
        raw_query: &[u8],
        query: &DnsQuery,
        upstreams: &[SocketAddr],
        is_tcp_client: bool,
    ) -> Result<Vec<u8>, ForwardError> {
        let _permit = match self.semaphore.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                if let Some(ref m) = self.metrics {
                    m.record_dns_upstream_error(DnsUpstreamErrorReason::Saturated);
                }
                return Err(ForwardError::Saturated);
            }
        };

        if upstreams.is_empty() || raw_query.len() < DNS_HEADER_LEN {
            return Err(ForwardError::NoUpstreams);
        }

        let qname_lower = query.qname_labels_lower.join(".");
        let client_edns_max = query.edns.map(|e| e.udp_payload_size);

        for &upstream in upstreams {
            let now = Instant::now();
            if let Ok(mut cache) = self.neg_cache.lock() {
                if cache.is_failed(&qname_lower, query.qtype, upstream, now) {
                    continue;
                }
            }

            let upstream_txid = random_txid();
            let mut outbound = raw_query.to_vec();
            outbound[0..2].copy_from_slice(&upstream_txid.to_be_bytes());

            let started = Instant::now();
            match exchange_with_upstream(&outbound, upstream_txid, upstream, self.timeout).await {
                Ok(mut reply) => {
                    if let Some(ref m) = self.metrics {
                        m.record_dns_upstream_latency(started.elapsed());
                    }
                    let rcode_low = reply[3] & 0x0F;
                    if rcode_low == RCODE_SERVFAIL {
                        if let Some(ref m) = self.metrics {
                            m.record_dns_upstream_error(DnsUpstreamErrorReason::ServFail);
                        }
                        if let Ok(mut cache) = self.neg_cache.lock() {
                            cache.record_failure(
                                qname_lower.clone(),
                                query.qtype,
                                upstream,
                                Instant::now(),
                            );
                        }
                        continue;
                    }
                    // Only a verified upstream answer can teach the host
                    // routes. The worker may wait for nft, so keep it off
                    // the DNS executor and under the in-flight permit.
                    if self
                        .split_hook
                        .read()
                        .map_err(|_| ForwardError::UpstreamFailed)?
                        .is_some()
                    {
                        let hook = Arc::clone(&self.split_hook);
                        reply = tokio::task::spawn_blocking(move || {
                            let active = hook.read().map_err(|_| ForwardError::UpstreamFailed)?;
                            if let Some(domain) = active.as_ref() {
                                if let crate::split::domains::Verdict::ServFail(_) =
                                    domain.on_answer(&mut reply, Instant::now())
                                {
                                    return Err(ForwardError::UpstreamFailed);
                                }
                            }
                            Ok(reply)
                        })
                        .await
                        .map_err(|_| ForwardError::UpstreamFailed)??;
                    }
                    // Restore original client TXID.
                    reply[0..2].copy_from_slice(&query.id.to_be_bytes());
                    let final_wire = if is_tcp_client {
                        reply
                    } else {
                        truncate_udp_response_if_needed(&reply, client_edns_max)
                    };
                    return Ok(final_wire);
                }
                Err(err) => {
                    if let Some(ref m) = self.metrics {
                        m.record_dns_upstream_latency(started.elapsed());
                        let reason = match err {
                            UpstreamExchangeError::Timeout => DnsUpstreamErrorReason::Timeout,
                            UpstreamExchangeError::Io => DnsUpstreamErrorReason::Io,
                        };
                        m.record_dns_upstream_error(reason);
                    }
                    if let Ok(mut cache) = self.neg_cache.lock() {
                        cache.record_failure(
                            qname_lower.clone(),
                            query.qtype,
                            upstream,
                            Instant::now(),
                        );
                    }
                }
            }
        }

        Err(ForwardError::UpstreamFailed)
    }
}

/// Build an encoded `SERVFAIL` response with an optional RFC 8914 EDE code.
#[must_use]
pub fn servfail_response(query: &DnsQuery, ede: EdeCode, is_tcp: bool) -> Vec<u8> {
    let resp = DnsResponse {
        id: query.id,
        rd: query.rd,
        ra: true,
        aa: false,
        rcode: Rcode::ServFail,
        qname_raw: query.qname_raw.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns_client_max: query.edns.map(|e| e.udp_payload_size),
        ede: Some(ede),
    };
    encode_response(&resp, is_tcp)
}

fn random_txid() -> u16 {
    let mut bytes = [0u8; 2];
    if getrandom::fill(&mut bytes).is_err() {
        // Fallback should never trigger on Linux; mix monotonic nanos if it ever did.
        let nanos = Instant::now().elapsed().subsec_nanos();
        return (nanos as u16) ^ ((nanos >> 16) as u16);
    }
    u16::from_be_bytes(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamExchangeError {
    Timeout,
    Io,
}

async fn exchange_with_upstream(
    outbound: &[u8],
    expected_txid: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamExchangeError> {
    let udp_reply = exchange_udp(outbound, expected_txid, upstream, timeout).await?;
    let truncated = (udp_reply[2] & 0x02) != 0;
    if truncated {
        // RFC 1035 §4.2.2 / RFC 7766: retry over TCP when upstream sets TC=1.
        exchange_tcp(outbound, expected_txid, upstream, timeout).await
    } else {
        Ok(udp_reply)
    }
}

async fn exchange_udp(
    outbound: &[u8],
    expected_txid: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamExchangeError> {
    let bind_addr: SocketAddr = match upstream {
        SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|_| UpstreamExchangeError::Io)?;
    sock.connect(upstream)
        .await
        .map_err(|_| UpstreamExchangeError::Io)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; MAX_UPSTREAM_MSG];
    let mut strays = 0;
    // A lost packet costs half the time, not the upstream.
    for wait_until in [deadline - timeout / 2, deadline] {
        sock.send(outbound)
            .await
            .map_err(|_| UpstreamExchangeError::Io)?;
        while let Ok(received) = tokio::time::timeout_at(wait_until, sock.recv(&mut buf)).await {
            let n = received.map_err(|_| UpstreamExchangeError::Io)?;
            if is_reply(&buf[..n], outbound, expected_txid) {
                buf.truncate(n);
                return Ok(buf);
            }
            strays += 1;
            if strays >= MAX_STRAY_REPLIES {
                return Err(UpstreamExchangeError::Io);
            }
        }
    }
    Err(UpstreamExchangeError::Timeout)
}

/// Whether `msg` is a response with the right ID to the question in `query`.
fn is_reply(msg: &[u8], query: &[u8], expected_txid: u16) -> bool {
    msg.len() >= DNS_HEADER_LEN
        && msg[0..2] == expected_txid.to_be_bytes()
        && msg[2] & 0x80 != 0
        && answers_question(query, msg)
}

async fn exchange_tcp(
    outbound: &[u8],
    expected_txid: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamExchangeError> {
    let Ok(outbound_len) = u16::try_from(outbound.len()) else {
        return Err(UpstreamExchangeError::Io);
    };
    let deadline = tokio::time::Instant::now() + timeout;

    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let mut stream = tokio::time::timeout(rem, TcpStream::connect(upstream))
        .await
        .map_err(|_| UpstreamExchangeError::Timeout)?
        .map_err(|_| UpstreamExchangeError::Io)?;

    let mut frame = Vec::with_capacity(2 + outbound.len());
    frame.extend_from_slice(&outbound_len.to_be_bytes());
    frame.extend_from_slice(outbound);

    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    tokio::time::timeout(rem, stream.write_all(&frame))
        .await
        .map_err(|_| UpstreamExchangeError::Timeout)?
        .map_err(|_| UpstreamExchangeError::Io)?;

    let mut len_buf = [0u8; 2];
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    tokio::time::timeout(rem, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| UpstreamExchangeError::Timeout)?
        .map_err(|_| UpstreamExchangeError::Io)?;

    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < DNS_HEADER_LEN {
        return Err(UpstreamExchangeError::Io);
    }

    let mut body = vec![0u8; msg_len];
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    tokio::time::timeout(rem, stream.read_exact(&mut body))
        .await
        .map_err(|_| UpstreamExchangeError::Timeout)?
        .map_err(|_| UpstreamExchangeError::Io)?;

    if is_reply(&body, outbound, expected_txid) {
        Ok(body)
    } else {
        Err(UpstreamExchangeError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use yip_dns::wire::{parse_query, QType};

    fn sample_query_bytes(id: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0x0100u16.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(b"\x04test\x07example\x00");
        buf.extend_from_slice(&QType::A.to_u16().to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf
    }

    #[test]
    fn negative_cache_is_empty_and_expired_prune_at_capacity() {
        let mut cache = NegativeFailureCache::new(2, Duration::from_secs(5));
        assert!(cache.is_empty());
        let t0 = Instant::now();
        let up1: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let up2: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let up3: SocketAddr = "9.9.9.9:53".parse().unwrap();

        cache.record_failure("a.test".into(), 1, up1, t0);
        assert!(!cache.is_empty());
        cache.record_failure("b.test".into(), 1, up2, t0);
        // At t0 + 5s, BOTH a.test and b.test expire at `now == exp`: `retain` must prune both
        // so only c.test remains (len == 1, distinguishing `retain` from single-entry eviction).
        cache.record_failure("c.test".into(), 1, up3, t0 + Duration::from_secs(5));
        assert_eq!(cache.len(), 1);
        assert!(!cache.is_failed("a.test", 1, up1, t0 + Duration::from_secs(5)));
        assert!(!cache.is_failed("b.test", 1, up2, t0 + Duration::from_secs(5)));
        assert!(cache.is_failed("c.test", 1, up3, t0 + Duration::from_secs(5)));
    }

    #[test]
    fn servfail_response_and_random_txid_sanity() {
        let raw = sample_query_bytes(0xBEEF);
        let q = parse_query(&raw).unwrap();
        let sf = servfail_response(&q, EdeCode::NoReachableAuthority, false);
        assert!(sf.len() >= DNS_HEADER_LEN);
        assert_eq!(u16::from_be_bytes([sf[0], sf[1]]), 0xBEEF);
        assert_eq!(sf[3] & 0x0F, RCODE_SERVFAIL);

        // random_txid should produce distinct values across samples (kills constant 0/1).
        let samples: std::collections::HashSet<u16> = (0..16).map(|_| random_txid()).collect();
        assert!(samples.len() > 1, "expected non-constant random_txid");
    }

    #[tokio::test]
    async fn forwarder_saturation_empty_upstreams_and_mismatched_txid() {
        let metrics = Arc::new(MetricsRegistry::new());
        let fwd = DnsForwarder::with_config(1, Duration::from_millis(250), Duration::from_secs(5))
            .with_metrics(Some(Arc::clone(&metrics)));
        let raw = sample_query_bytes(0x1234);
        let q = parse_query(&raw).unwrap();

        // Empty upstreams or short raw query -> NoUpstreams.
        assert_eq!(
            fwd.forward_query(&raw, &q, &[], false).await.unwrap_err(),
            ForwardError::NoUpstreams
        );
        assert_eq!(
            fwd.forward_query(&raw[..4], &q, &["127.0.0.2:53".parse().unwrap()], false)
                .await
                .unwrap_err(),
            ForwardError::NoUpstreams
        );

        // Saturation: hold the single semaphore permit and verify Saturated + metric.
        let _held = fwd.semaphore.try_acquire().unwrap();
        assert_eq!(
            fwd.forward_query(&raw, &q, &["127.0.0.2:53".parse().unwrap()], false)
                .await
                .unwrap_err(),
            ForwardError::Saturated
        );
        drop(_held);
        let rendered = metrics.render_prometheus(&[]);
        assert!(rendered.contains("yip_dns_upstream_errors_total{reason=\"saturated\"} 1\n"));

        // Mismatched TXID / QR=0 over UDP is ignored, then valid reply is accepted.
        let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_udp.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, src) = mock_udp.recv_from(&mut buf).await.unwrap();
            let txid = u16::from_be_bytes([buf[0], buf[1]]);
            // 1) Too short packet (< 12 bytes) -> ignored.
            let _ = mock_udp.send_to(&[0u8; 4], src).await;
            // 2) QR=0 (query, not response) with matching TXID -> ignored.
            let _ = mock_udp.send_to(&buf[..n], src).await;
            // 3) Wrong TXID with QR=1 -> ignored.
            let mut wrong = buf[..n].to_vec();
            wrong[0..2].copy_from_slice(&txid.wrapping_add(1).to_be_bytes());
            wrong[2] |= 0x80;
            let _ = mock_udp.send_to(&wrong, src).await;
            // 4) Valid response with matching TXID -> accepted (distinct RA=1 marker in byte 3).
            let mut good = buf[..n].to_vec();
            good[2] |= 0x80;
            good[3] = 0x80;
            let _ = mock_udp.send_to(&good, src).await;
        });

        let reply = fwd
            .forward_query(&raw, &q, &[mock_addr], false)
            .await
            .expect("should accept 4th valid response");
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0x1234);
        assert_ne!(reply[2] & 0x80, 0, "must have rejected QR=0 packet");
        assert_eq!(reply[3], 0x80, "must have rejected wrong-TXID packet");
        udp_task.await.unwrap();

        // Exact 12-byte query + exact 12-byte UDP reply (kills `<` -> `<=` / `==` on DNS_HEADER_LEN).
        let exact12_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exact12_addr = exact12_udp.local_addr().unwrap();
        let exact12_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, src) = exact12_udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, DNS_HEADER_LEN);
            let mut resp = [0u8; DNS_HEADER_LEN];
            resp[0..2].copy_from_slice(&buf[0..2]);
            resp[2] = 0x81; // QR=1, RD=1
            resp[3] = 0x80; // RA=1, NOERROR
            let _ = exact12_udp.send_to(&resp, src).await;
        });
        let reply12 = fwd
            .forward_query(&raw[..DNS_HEADER_LEN], &q, &[exact12_addr], false)
            .await
            .expect("12-byte query and 12-byte reply must succeed");
        assert_eq!(reply12.len(), DNS_HEADER_LEN);
        exact12_task.await.unwrap();

        // Upstream returning RA=1 | SERVFAIL (0x82) must be detected via `& 0x0F` (kills `|` and `^`).
        let sf_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sf_addr = sf_udp.local_addr().unwrap();
        let sf_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, src) = sf_udp.recv_from(&mut buf).await.unwrap();
            let mut resp = buf[..n].to_vec();
            resp[2] |= 0x80;
            resp[3] = 0x80 | RCODE_SERVFAIL;
            let _ = sf_udp.send_to(&resp, src).await;
        });
        assert_eq!(
            fwd.forward_query(&raw, &q, &[sf_addr], false)
                .await
                .unwrap_err(),
            ForwardError::UpstreamFailed
        );
        sf_task.await.unwrap();

        // TCP exchange succeeds with small delay (kills `now + timeout` -> `now - timeout`)
        // and rejects QR=0 / wrong TXID.
        let mock_tcp_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_ok_addr = mock_tcp_ok.local_addr().unwrap();
        let tcp_ok_task = tokio::spawn(async move {
            let (mut s, _) = mock_tcp_ok.accept().await.unwrap();
            let mut lbuf = [0u8; 2];
            s.read_exact(&mut lbuf).await.unwrap();
            let len = u16::from_be_bytes(lbuf) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            body[2] |= 0x80;
            let mut out = Vec::with_capacity(2 + body.len());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            let _ = s.write_all(&out).await;
        });
        let ok_tcp = exchange_tcp(&raw, 0x1234, tcp_ok_addr, Duration::from_millis(500))
            .await
            .expect("valid delayed TCP exchange should succeed");
        assert_eq!(u16::from_be_bytes([ok_tcp[0], ok_tcp[1]]), 0x1234);
        tcp_ok_task.await.unwrap();

        let mock_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = mock_tcp.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            let (mut s, _) = mock_tcp.accept().await.unwrap();
            let mut lbuf = [0u8; 2];
            s.read_exact(&mut lbuf).await.unwrap();
            let len = u16::from_be_bytes(lbuf) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).await.unwrap();
            // Echo back with QR=0 (not a response).
            let mut out = Vec::with_capacity(2 + body.len());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            let _ = s.write_all(&out).await;
        });
        let err = exchange_tcp(&raw, 0x1234, tcp_addr, Duration::from_millis(250))
            .await
            .unwrap_err();
        assert_eq!(err, UpstreamExchangeError::Io);
        tcp_task.await.unwrap();
    }

    /// A stub upstream that answers each datagram as `reply` says.
    async fn udp_upstream(
        mut reply: impl FnMut(usize, &[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut i = 0;
            loop {
                let (n, src) = sock.recv_from(&mut buf).await.unwrap();
                for r in reply(i, &buf[..n]) {
                    sock.send_to(&r, src).await.unwrap();
                }
                i += 1;
            }
        });
        (addr, task)
    }

    fn answered(query: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80;
        r
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn split_dns_waits_for_kernel_transaction_and_sweeps_both_families() {
        use crate::control::SplitTunnelState;
        use crate::split::apps::fake::FakeOps;
        use crate::split::dns_answer::{self, build_reply, Rdata};

        let (addr, task) = udp_upstream(|_, query| {
            let mut reply = build_reply(
                "test.example",
                &[
                    (
                        "test.example",
                        7200,
                        Rdata::A("198.51.100.7".parse().unwrap()),
                    ),
                    (
                        "test.example",
                        7200,
                        Rdata::Aaaa("2001:db8::7".parse().unwrap()),
                    ),
                ],
            );
            reply[..2].copy_from_slice(&query[..2]);
            vec![reply]
        })
        .await;
        let raw = sample_query_bytes(0xBEAD);
        let q = parse_query(&raw).unwrap();
        let fwd = DnsForwarder::new();
        let worker = fwd.clone();
        let ops = FakeOps::default();
        let mut runtime = crate::split::SplitRuntime::default();
        runtime.dns_stub = true;
        runtime.app_ops = Some(Box::new(ops.clone()));
        let cfg = SplitTunnelState {
            enabled: true,
            mode: crate::control::SplitMode::Exclude,
            domains: vec!["test.example".into()],
            ..Default::default()
        };
        runtime.apply(&Default::default(), &cfg).unwrap();
        *fwd.split_hook.write().unwrap() = runtime.dns_hook();

        ops.0.lock().unwrap().fail = Some("nft");
        let error = worker
            .forward_query(&raw, &q, &[addr], false)
            .await
            .unwrap_err();
        assert_eq!(error, ForwardError::UpstreamFailed);
        let failure = servfail_response(&q, error.ede_code(), false);
        assert_eq!(&failure[..2], &raw[..2]);
        assert_eq!(&failure[12..], &raw[12..]);
        assert_eq!(failure[3] & 0x0f, 2);
        assert_eq!(&failure[6..12], &[0; 6]);
        assert!(cfg.learned.is_empty());

        ops.0.lock().unwrap().fail = None;
        for tcp in [false, true] {
            let reply = worker.forward_query(&raw, &q, &[addr], tcp).await.unwrap();
            assert_eq!(&reply[..2], &raw[..2]);
            let answer = dns_answer::parse(&reply).unwrap();
            assert_eq!(answer.ttl, Some(3600));
            assert_eq!(answer.addrs.len(), 2);
            assert!(answer.addrs.iter().all(|ip| cfg.should_block(*ip)));
            let state = ops.0.lock().unwrap();
            assert!(state.nft_text.contains("ip daddr { 198.51.100.7 }"));
            assert!(state.nft_text.contains("ip6 daddr { 2001:db8::7 }"));
        }
        let hook = runtime.dns_hook().unwrap();
        let expiry = Instant::now() + Duration::from_secs(3720);
        ops.0.lock().unwrap().fail = Some("nft");
        hook.sweep(expiry);
        assert_eq!(cfg.learned.len(), 2, "kernel rejected the removal");
        assert!(hook.status().2.is_some());
        ops.0.lock().unwrap().fail = None;
        hook.sweep(expiry);
        assert!(cfg.learned.is_empty());
        assert!(!ops.0.lock().unwrap().nft_text.contains("daddr {"));
        task.abort();
    }

    #[tokio::test]
    async fn a_lost_packet_is_sent_again() {
        let fwd = DnsForwarder::with_config(1, Duration::from_millis(600), Duration::from_secs(5));
        let raw = sample_query_bytes(1);
        let q = parse_query(&raw).unwrap();
        let (addr, task) = udp_upstream(|i, query| match i {
            0 => Vec::new(),
            _ => vec![answered(query)],
        })
        .await;
        let reply = fwd.forward_query(&raw, &q, &[addr], false).await.unwrap();
        assert_eq!(reply, answered(&raw));
        task.abort();
    }

    #[tokio::test]
    async fn a_reply_to_another_question_is_not_taken() {
        let fwd = DnsForwarder::with_config(1, Duration::from_millis(600), Duration::from_secs(5));
        let raw = sample_query_bytes(1);
        let q = parse_query(&raw).unwrap();
        let (addr, task) = udp_upstream(|_, query| {
            let mut other = answered(query);
            other[13] ^= 1; // another name
            let mut upper = answered(query);
            upper[13..17].make_ascii_uppercase(); // the same one
            vec![other, upper]
        })
        .await;
        let reply = fwd.forward_query(&raw, &q, &[addr], false).await.unwrap();
        assert_eq!(&reply[12..17], b"\x04TEST");
        task.abort();

        // Nothing but strays: given up before the time is.
        let fwd = DnsForwarder::with_config(1, Duration::from_secs(20), Duration::from_secs(5));
        let (addr, task) = udp_upstream(|_, query| vec![query.to_vec(); MAX_STRAY_REPLIES]).await;
        let started = Instant::now();
        assert_eq!(
            fwd.forward_query(&raw, &q, &[addr], false).await,
            Err(ForwardError::UpstreamFailed)
        );
        assert!(started.elapsed() < Duration::from_secs(8));
        task.abort();
    }

    #[tokio::test]
    async fn tcp_answers_up_to_the_limit_of_the_protocol_are_passed_on() {
        for len in [MAX_UPSTREAM_MSG, 4097, DNS_HEADER_LEN - 1] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let raw = sample_query_bytes(7);
            let mut body = answered(&raw);
            body.resize(len, 0);
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut query = vec![0u8; 2 + sample_query_bytes(7).len()];
                s.read_exact(&mut query).await.unwrap();
                s.write_all(&(body.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                s.write_all(&body).await.unwrap();
            });
            let got = exchange_tcp(&raw, 7, addr, Duration::from_secs(5)).await;
            if len < DNS_HEADER_LEN {
                assert_eq!(got, Err(UpstreamExchangeError::Io));
            } else {
                assert_eq!(got.unwrap().len(), len);
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_slow_upstream_is_asked_once() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let raw = sample_query_bytes(7);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            let mut again = [0u8; 512];
            let second = tokio::time::timeout(Duration::from_millis(100), sock.recv(&mut again));
            let asked_twice = second.await.is_ok();
            sock.send_to(&answered(&buf[..n]), src).await.unwrap();
            asked_twice
        });
        // The second packet is due after half of this.
        let got = exchange_udp(&raw, 7, addr, Duration::from_secs(10)).await;
        assert_eq!(got.unwrap(), answered(&raw));
        assert!(!server.await.unwrap());
    }

    #[tokio::test]
    async fn the_shortest_tcp_answer_is_a_header() {
        for len in [DNS_HEADER_LEN - 1, DNS_HEADER_LEN, DNS_HEADER_LEN + 1] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let raw = sample_query_bytes(7);
            // A refusal without the question.
            let mut body = vec![0, 7, 0x81, 0x85];
            body.resize(len, 0);
            let sent = body.clone();
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut query = vec![0u8; 2 + sample_query_bytes(7).len()];
                s.read_exact(&mut query).await.unwrap();
                let mut out = (sent.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&sent);
                s.write_all(&out).await.unwrap();
            });
            let got = exchange_tcp(&raw, 7, addr, Duration::from_secs(5)).await;
            if len < DNS_HEADER_LEN {
                assert_eq!(got, Err(UpstreamExchangeError::Io), "{len}");
            } else {
                assert_eq!(got, Ok(body), "{len}");
            }
            server.await.unwrap();
        }
    }
}
