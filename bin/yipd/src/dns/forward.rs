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
    encode_response, truncate_udp_response_if_needed, DnsQuery, DnsResponse, EdeCode, Rcode,
    MAX_DNS_TCP_MSG,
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

/// Bounded asynchronous DNS forwarder.
#[derive(Debug, Clone)]
pub struct DnsForwarder {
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
    sock.send(outbound)
        .await
        .map_err(|_| UpstreamExchangeError::Io)?;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; MAX_DNS_TCP_MSG];
    for _ in 0..4 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(UpstreamExchangeError::Timeout);
        }
        let n = tokio::time::timeout(remaining, sock.recv(&mut buf))
            .await
            .map_err(|_| UpstreamExchangeError::Timeout)?
            .map_err(|_| UpstreamExchangeError::Io)?;
        if n < DNS_HEADER_LEN {
            continue;
        }
        let reply_txid = u16::from_be_bytes([buf[0], buf[1]]);
        let is_response = (buf[2] & 0x80) != 0;
        if is_response && reply_txid == expected_txid {
            buf.truncate(n);
            return Ok(buf);
        }
    }
    Err(UpstreamExchangeError::Io)
}

async fn exchange_tcp(
    outbound: &[u8],
    expected_txid: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamExchangeError> {
    if outbound.len() > u16::MAX as usize {
        return Err(UpstreamExchangeError::Io);
    }
    let deadline = tokio::time::Instant::now() + timeout;

    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let mut stream = tokio::time::timeout(rem, TcpStream::connect(upstream))
        .await
        .map_err(|_| UpstreamExchangeError::Timeout)?
        .map_err(|_| UpstreamExchangeError::Io)?;

    let mut frame = Vec::with_capacity(2 + outbound.len());
    frame.extend_from_slice(&(outbound.len() as u16).to_be_bytes());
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
    if !(DNS_HEADER_LEN..=MAX_DNS_TCP_MSG).contains(&msg_len) {
        return Err(UpstreamExchangeError::Io);
    }

    let mut body = vec![0u8; msg_len];
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    tokio::time::timeout(rem, stream.read_exact(&mut body))
        .await
        .map_err(|_| UpstreamExchangeError::Timeout)?
        .map_err(|_| UpstreamExchangeError::Io)?;

    let reply_txid = u16::from_be_bytes([body[0], body[1]]);
    let is_response = (body[2] & 0x80) != 0;
    if is_response && reply_txid == expected_txid {
        Ok(body)
    } else {
        Err(UpstreamExchangeError::Io)
    }
}
