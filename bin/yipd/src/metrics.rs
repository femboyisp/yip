//! Lock-free metrics registry and Prometheus 0.0.4 exposition formatter.

use std::fmt::Write;
use std::io::{BufRead, BufReader, Read, Write as IoWrite};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Maximum concurrent HTTP client connections allowed to the scraper server.
pub const MAX_CONCURRENT_HTTP_CLIENTS: usize = 16;

/// One shard's FEC, DAITA and split-tunnel counters, which the status
/// commands sum over shards (#559): each shard carries part of the traffic.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ShardStatus {
    pub fec_symbols_tx: u64,
    pub fec_recovered: u64,
    pub fec_lost: u64,
    pub fec_adaptive: yip_proto::control::FecAdaptiveStatus,
    pub daita: crate::peer_manager::DaitaStats,
    pub split: SplitTunnelTelemetry,
}

impl ShardStatus {
    /// `self` plus `other`: counters summed, the worst raw loss kept, and
    /// proactive copies on if any shard has them on.
    fn add(&mut self, o: &Self) {
        self.fec_symbols_tx = self.fec_symbols_tx.saturating_add(o.fec_symbols_tx);
        self.fec_recovered = self.fec_recovered.saturating_add(o.fec_recovered);
        self.fec_lost = self.fec_lost.saturating_add(o.fec_lost);
        let (a, b) = (&mut self.fec_adaptive, &o.fec_adaptive);
        a.source_symbols_tx = a.source_symbols_tx.saturating_add(b.source_symbols_tx);
        a.repair_symbols_tx = a.repair_symbols_tx.saturating_add(b.repair_symbols_tx);
        let sum = |x: Option<u64>, y: Option<u64>| match (x, y) {
            (Some(x), Some(y)) => Some(x.saturating_add(y)),
            (x, y) => x.or(y),
        };
        a.retransmits_tx = sum(a.retransmits_tx, b.retransmits_tx);
        a.retransmit_symbols_tx = sum(a.retransmit_symbols_tx, b.retransmit_symbols_tx);
        a.bulk_raw_loss_pct = a.bulk_raw_loss_pct.max(b.bulk_raw_loss_pct);
        a.bulk_proactive |= b.bulk_proactive;
        let (a, b) = (&mut self.daita, &o.daita);
        a.authentic_bytes_tx = a.authentic_bytes_tx.saturating_add(b.authentic_bytes_tx);
        a.padding_bytes_tx = a.padding_bytes_tx.saturating_add(b.padding_bytes_tx);
        a.decoy_packets_tx = a.decoy_packets_tx.saturating_add(b.decoy_packets_tx);
        a.decoy_bytes_tx = a.decoy_bytes_tx.saturating_add(b.decoy_bytes_tx);
        let (a, b) = (&mut self.split, &o.split);
        a.blocked_packets = a.blocked_packets.saturating_add(b.blocked_packets);
        a.blocked_bytes = a.blocked_bytes.saturating_add(b.blocked_bytes);
        a.overlay_packets = a.overlay_packets.saturating_add(b.overlay_packets);
        a.overlay_bytes = a.overlay_bytes.saturating_add(b.overlay_bytes);
    }
}

/// Recovered over recovered plus lost; `None` with neither (#560).
fn recovery_ratio(recovered: u64, lost: u64) -> Option<f64> {
    let total = recovered.saturating_add(lost);
    (total > 0).then(|| recovered as f64 / total as f64)
}

/// DNS response code label for `yip_dns_queries_total` (#383, #375).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DnsRcodeLabel {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
    BadVers = 6,
    Other = 7,
}

impl DnsRcodeLabel {
    const ALL: [Self; 8] = [
        Self::NoError,
        Self::FormErr,
        Self::ServFail,
        Self::NxDomain,
        Self::NotImp,
        Self::Refused,
        Self::BadVers,
        Self::Other,
    ];

    /// Canonical uppercase DNS RCODE label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoError => "NOERROR",
            Self::FormErr => "FORMERR",
            Self::ServFail => "SERVFAIL",
            Self::NxDomain => "NXDOMAIN",
            Self::NotImp => "NOTIMP",
            Self::Refused => "REFUSED",
            Self::BadVers => "BADVERS",
            Self::Other => "OTHER",
        }
    }

    /// Map a 12-bit DNS RCODE (including EDNS0 extended RCODE) to a metric label.
    #[must_use]
    pub const fn from_rcode_u16(code: u16) -> Self {
        match code {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            16 => Self::BadVers,
            _ => Self::Other,
        }
    }
}

/// DNS routing zone label for `yip_dns_queries_total` (#383, #375).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DnsZoneLabel {
    Mesh = 0,
    Split = 1,
    Fallback = 2,
    Error = 3,
}

impl DnsZoneLabel {
    const ALL: [Self; 4] = [Self::Mesh, Self::Split, Self::Fallback, Self::Error];

    /// Canonical lowercase zone label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mesh => "mesh",
            Self::Split => "split",
            Self::Fallback => "fallback",
            Self::Error => "error",
        }
    }
}

/// DNS transport label for `yip_dns_queries_total` (#383, #375).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DnsTransportLabel {
    Udp = 0,
    Tcp = 1,
}

impl DnsTransportLabel {
    const ALL: [Self; 2] = [Self::Udp, Self::Tcp];

    /// Canonical lowercase transport label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

/// Upstream forwarding error reason label for `yip_dns_upstream_errors_total` (#383, #375).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DnsUpstreamErrorReason {
    Timeout = 0,
    ServFail = 1,
    Saturated = 2,
    Io = 3,
}

impl DnsUpstreamErrorReason {
    const ALL: [Self; 4] = [Self::Timeout, Self::ServFail, Self::Saturated, Self::Io];

    /// Canonical lowercase error reason label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::ServFail => "servfail",
            Self::Saturated => "saturated",
            Self::Io => "io",
        }
    }
}

const DNS_QUERY_BUCKETS: usize =
    DnsRcodeLabel::ALL.len() * DnsZoneLabel::ALL.len() * DnsTransportLabel::ALL.len();
const DNS_LATENCY_BUCKET_BOUNDS_SECS: [f64; 9] =
    [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5];
const DNS_LATENCY_BUCKET_LABELS: [&str; 9] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5",
];

/// Reflection direction label for `yip_mdns_reflected_total` (#383).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum MdnsDirectionLabel {
    Tx = 0,
    Rx = 1,
}

impl MdnsDirectionLabel {
    const ALL: [Self; 2] = [Self::Tx, Self::Rx];

    /// Canonical lowercase direction label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tx => "tx",
            Self::Rx => "rx",
        }
    }
}

/// Reflection message kind label for `yip_mdns_reflected_total` (#383).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum MdnsKindLabel {
    Query = 0,
    Response = 1,
}

impl MdnsKindLabel {
    const ALL: [Self; 2] = [Self::Query, Self::Response];

    /// Canonical lowercase message kind label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Response => "response",
        }
    }
}

/// Drop reason label for `yip_mdns_dropped_total` (#383).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum MdnsDropReason {
    RateLimit = 0,
    Dedupe = 1,
    NotAllowlisted = 2,
    Oversized = 3,
    NonLinkLocal = 4,
    BadTtl = 5,
    Quota = 6,
}

impl MdnsDropReason {
    const ALL: [Self; 7] = [
        Self::RateLimit,
        Self::Dedupe,
        Self::NotAllowlisted,
        Self::Oversized,
        Self::NonLinkLocal,
        Self::BadTtl,
        Self::Quota,
    ];

    /// Canonical lowercase drop reason label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RateLimit => "rate_limit",
            Self::Dedupe => "dedupe",
            Self::NotAllowlisted => "not_allowlisted",
            Self::Oversized => "oversized",
            Self::NonLinkLocal => "non_link_local",
            Self::BadTtl => "bad_ttl",
            Self::Quota => "quota",
        }
    }
}

const MDNS_REFLECTED_BUCKETS: usize = MdnsDirectionLabel::ALL.len() * MdnsKindLabel::ALL.len();

const fn mdns_reflected_index(dir: MdnsDirectionLabel, kind: MdnsKindLabel) -> usize {
    (dir as usize) * MdnsKindLabel::ALL.len() + (kind as usize)
}

const fn dns_query_index(
    rcode: DnsRcodeLabel,
    zone: DnsZoneLabel,
    transport: DnsTransportLabel,
) -> usize {
    ((rcode as usize) * DnsZoneLabel::ALL.len() + (zone as usize)) * DnsTransportLabel::ALL.len()
        + (transport as usize)
}

/// Lock-free metrics registry holding data-plane counters and gauges.
#[derive(Debug)]
pub struct MetricsRegistry {
    start_time: Instant,
    /// Swapped whole, so readers hold the lock only to clone the `Arc`.
    /// With shards, the merge of every shard's latest report (#514).
    cached_peer_stats: RwLock<std::sync::Arc<Vec<crate::peer_manager::PeerStats>>>,
    /// Each shard's latest per-peer report, indexed by shard id. Shards share
    /// one registry; each carries part of a peer's traffic.
    shard_peer_stats: Mutex<Vec<Vec<crate::peer_manager::PeerStats>>>,
    /// A shard reported since `cached_peer_stats` was last merged: the next
    /// read merges (#522 review), so a publish only stores its own report.
    peer_stats_stale: std::sync::atomic::AtomicBool,
    /// Each shard's latest status counters, indexed by shard id (#559).
    shard_status: Mutex<Vec<ShardStatus>>,
    // Traffic
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    dropped_packets: AtomicU64,
    ingress_denied: AtomicU64,
    // FEC
    fec_tx_symbols: AtomicU64,
    fec_recovered_symbols: AtomicU64,
    arq_retransmits: AtomicU64,
    fec_burst_drops: AtomicU64,
    // DAITA
    daita_padding_bytes: AtomicU64,
    daita_decoy_packets: AtomicU64,
    daita_decoy_bytes: AtomicU64,
    // Crypto
    handshakes_success: AtomicU64,
    handshakes_failure: AtomicU64,
    rekeys: AtomicU64,
    current_epoch: AtomicU64,
    // Split tunnel
    split_blocked_packets: AtomicU64,
    tun_link_scoped_dropped: AtomicU64,
    split_blocked_bytes: AtomicU64,
    /// Inits dropped for a missing or wrong `mac1` (#566).
    handshake_bad_mac1: AtomicU64,
    split_overlay_packets: AtomicU64,
    split_overlay_bytes: AtomicU64,
    // Membership certificate (#422)
    cert_not_after: AtomicU64,
    cert_renewals: AtomicU64,
    cert_renewal_failures: AtomicU64,
    // Device naming (#383)
    naming_collisions: AtomicU64,
    name_renames: AtomicU64,
    // Unified DNS & Split-DNS (#383, #375)
    dns_queries: [AtomicU64; DNS_QUERY_BUCKETS],
    dns_upstream_errors: [AtomicU64; DnsUpstreamErrorReason::ALL.len()],
    dns_upstream_latency_buckets: [AtomicU64; DNS_LATENCY_BUCKET_BOUNDS_SECS.len() + 1],
    dns_upstream_latency_sum_nanos: AtomicU64,
    dns_upstream_latency_count: AtomicU64,
    dns_loop_prevented: AtomicU64,
    // mDNS / DNS-SD Mesh Reflector (#383)
    mdns_reflected: [AtomicU64; MDNS_REFLECTED_BUCKETS],
    mdns_dropped: [AtomicU64; MdnsDropReason::ALL.len()],
    mdns_goodbyes_sent: AtomicU64,
    // Kernel routes (#573)
    routes_not_installed: AtomicU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    /// How many wanted routes are not in the kernel; `yipctl status` lists
    /// them.
    pub fn set_routes_not_installed(&self, n: u64) {
        self.routes_not_installed.store(n, Ordering::Relaxed);
    }

    /// Create a new registry with counters initialized to zero.
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            cached_peer_stats: RwLock::new(std::sync::Arc::new(Vec::new())),
            shard_peer_stats: Mutex::new(Vec::new()),
            peer_stats_stale: std::sync::atomic::AtomicBool::new(false),
            shard_status: Mutex::new(Vec::new()),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            ingress_denied: AtomicU64::new(0),
            fec_tx_symbols: AtomicU64::new(0),
            fec_recovered_symbols: AtomicU64::new(0),
            arq_retransmits: AtomicU64::new(0),
            fec_burst_drops: AtomicU64::new(0),
            daita_padding_bytes: AtomicU64::new(0),
            daita_decoy_packets: AtomicU64::new(0),
            daita_decoy_bytes: AtomicU64::new(0),
            handshakes_success: AtomicU64::new(0),
            handshakes_failure: AtomicU64::new(0),
            rekeys: AtomicU64::new(0),
            cert_not_after: AtomicU64::new(0),
            cert_renewals: AtomicU64::new(0),
            cert_renewal_failures: AtomicU64::new(0),
            naming_collisions: AtomicU64::new(0),
            name_renames: AtomicU64::new(0),
            dns_queries: std::array::from_fn(|_| AtomicU64::new(0)),
            dns_upstream_errors: std::array::from_fn(|_| AtomicU64::new(0)),
            dns_upstream_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            dns_upstream_latency_sum_nanos: AtomicU64::new(0),
            dns_upstream_latency_count: AtomicU64::new(0),
            dns_loop_prevented: AtomicU64::new(0),
            mdns_reflected: std::array::from_fn(|_| AtomicU64::new(0)),
            mdns_dropped: std::array::from_fn(|_| AtomicU64::new(0)),
            mdns_goodbyes_sent: AtomicU64::new(0),
            routes_not_installed: AtomicU64::new(0),
            current_epoch: AtomicU64::new(1),
            split_blocked_packets: AtomicU64::new(0),
            tun_link_scoped_dropped: AtomicU64::new(0),
            split_blocked_bytes: AtomicU64::new(0),
            handshake_bad_mac1: AtomicU64::new(0),
            split_overlay_packets: AtomicU64::new(0),
            split_overlay_bytes: AtomicU64::new(0),
        }
    }

    /// Update the cached peer telemetry statistics (a single-shard node).
    pub fn update_peer_stats(&self, stats: Vec<crate::peer_manager::PeerStats>) {
        self.update_shard_peer_stats(0, stats);
    }

    /// Record shard `shard`'s latest per-peer statistics. Only that shard's
    /// own report is stored here; the merge across shards (#514) happens on
    /// the next read: counters are summed per peer; state, endpoint, RTT and
    /// the other descriptive fields come from the lowest shard that knows the
    /// peer (shard 0 runs handshakes and control).
    pub fn update_shard_peer_stats(
        &self,
        shard: usize,
        stats: Vec<crate::peer_manager::PeerStats>,
    ) {
        let mut shards = self
            .shard_peer_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if shards.len() <= shard {
            shards.resize_with(shard + 1, Vec::new);
        }
        shards[shard] = stats;
        self.peer_stats_stale.store(true, Ordering::Release);
    }

    /// `fresh`, shard `shard`'s statistics right now, merged with every other
    /// shard's latest report (#514). A single-shard node gets `fresh` back.
    pub fn merged_peer_stats(
        &self,
        shard: usize,
        fresh: Vec<crate::peer_manager::PeerStats>,
    ) -> Vec<crate::peer_manager::PeerStats> {
        let shards = self
            .shard_peer_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if shards.len() <= 1 {
            return fresh;
        }
        let mut all: Vec<Vec<crate::peer_manager::PeerStats>> = shards.clone();
        drop(shards);
        if all.len() <= shard {
            all.resize_with(shard + 1, Vec::new);
        }
        all[shard] = fresh;
        merge_shard_peer_stats(&all)
    }

    /// Record shard `shard`'s latest status counters (#559).
    pub fn update_shard_status(&self, shard: usize, status: ShardStatus) {
        let mut all = self.shard_status.lock().unwrap_or_else(|e| e.into_inner());
        if all.len() <= shard {
            all.resize_with(shard + 1, ShardStatus::default);
        }
        all[shard] = status;
    }

    /// `fresh`, shard `shard`'s counters right now, plus every other
    /// shard's latest report (#559). A single-shard node gets `fresh` back.
    pub fn merged_shard_status(&self, shard: usize, fresh: ShardStatus) -> ShardStatus {
        let all = self.shard_status.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = fresh;
        for (i, st) in all.iter().enumerate() {
            if i != shard {
                out.add(st);
            }
        }
        out
    }

    /// Retrieve the cached peer telemetry statistics.
    pub fn get_cached_peer_stats(&self) -> Vec<crate::peer_manager::PeerStats> {
        self.shared_peer_stats().as_ref().clone()
    }

    /// The cached peer statistics without copying them, merged across shards
    /// first if any shard reported since the last read.
    pub fn shared_peer_stats(&self) -> std::sync::Arc<Vec<crate::peer_manager::PeerStats>> {
        if self.peer_stats_stale.swap(false, Ordering::AcqRel) {
            let merged = {
                let shards = self
                    .shard_peer_stats
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                merge_shard_peer_stats(&shards)
            };
            if let Ok(mut lock) = self.cached_peer_stats.write() {
                *lock = std::sync::Arc::new(merged);
            }
        }
        self.cached_peer_stats
            .read()
            .map(|lock| lock.clone())
            .unwrap_or_default()
    }

    /// Record transmitted payload and packets.
    pub fn record_tx(&self, bytes: u64, packets: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.tx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// Record received payload and packets.
    pub fn record_rx(&self, bytes: u64, packets: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.rx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// An authenticated inner packet was denied by the ingress policy.
    pub fn record_ingress_denied(&self) {
        self.ingress_denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Record dropped packets.
    pub fn record_drop(&self, packets: u64) {
        self.dropped_packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// Record transmitted Reed-Solomon parity symbols.
    pub fn record_fec_tx(&self, symbols: u64) {
        self.fec_tx_symbols.fetch_add(symbols, Ordering::Relaxed);
    }

    /// FEC symbols recorded as sent so far.
    #[cfg(test)]
    pub(crate) fn fec_tx_symbols(&self) -> u64 {
        self.fec_tx_symbols.load(Ordering::Relaxed)
    }

    /// Record recovered Reed-Solomon data symbols.
    pub fn record_fec_recovered(&self, symbols: u64) {
        self.fec_recovered_symbols
            .fetch_add(symbols, Ordering::Relaxed);
    }

    /// Record objects retransmitted in answer to a NACK.
    pub fn record_arq_retransmits(&self, objects: u64) {
        self.arq_retransmits.fetch_add(objects, Ordering::Relaxed);
    }

    /// Record unrecoverable FEC burst drops.
    pub fn record_fec_burst_drop(&self, bursts: u64) {
        self.fec_burst_drops.fetch_add(bursts, Ordering::Relaxed);
    }

    /// Record DAITA traffic padding bytes.
    pub fn record_daita_padding(&self, bytes: u64) {
        self.daita_padding_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record DAITA decoy cover packets and bytes.
    pub fn record_daita_decoy(&self, packets: u64, bytes: u64) {
        self.daita_decoy_packets
            .fetch_add(packets, Ordering::Relaxed);
        self.daita_decoy_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record a successful Noise handshake completion.
    pub fn record_handshake_success(&self) {
        self.handshakes_success.fetch_add(1, Ordering::Relaxed);
    }

    /// Alias for record_handshake_success.
    pub fn record_handshake(&self) {
        self.record_handshake_success();
    }

    /// Record a failed Noise handshake attempt.
    pub fn record_handshake_failure(&self) {
        self.handshakes_failure.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an epoch rekey event.
    pub fn record_rekey(&self) {
        self.rekeys.fetch_add(1, Ordering::Relaxed);
    }

    /// Set this node's certificate expiry (unix seconds).
    pub fn set_cert_not_after(&self, not_after: u64) {
        self.cert_not_after.store(not_after, Ordering::Relaxed);
    }

    /// Record an installed certificate renewal and its new expiry.
    pub fn record_cert_renewal(&self, not_after: u64) {
        self.cert_renewals.fetch_add(1, Ordering::Relaxed);
        self.set_cert_not_after(not_after);
    }

    /// Record a failed certificate renewal attempt.
    pub fn record_cert_renewal_failure(&self) {
        self.cert_renewal_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Set the current observed count of device entries experiencing a base-name collision (#383).
    pub fn set_naming_collisions(&self, count: u64) {
        self.naming_collisions.store(count, Ordering::Relaxed);
    }

    /// Current observed count of device entries experiencing a base-name collision (#383).
    pub fn naming_collisions(&self) -> u64 {
        self.naming_collisions.load(Ordering::Relaxed)
    }

    /// Record a successful local device rename (#383).
    pub fn record_name_rename(&self) {
        self.name_renames.fetch_add(1, Ordering::Relaxed);
    }

    /// Total successful local device renames (#383).
    pub fn name_renames(&self) -> u64 {
        self.name_renames.load(Ordering::Relaxed)
    }

    /// Record a completed DNS stub query (#383, #375).
    pub fn record_dns_query(
        &self,
        rcode: DnsRcodeLabel,
        zone: DnsZoneLabel,
        transport: DnsTransportLabel,
    ) {
        let idx = dns_query_index(rcode, zone, transport);
        self.dns_queries[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Record an upstream DNS forwarding error (#383, #375).
    pub fn record_dns_upstream_error(&self, reason: DnsUpstreamErrorReason) {
        self.dns_upstream_errors[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Record an upstream DNS forwarding round-trip duration (#383, #375).
    pub fn record_dns_upstream_latency(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.dns_upstream_latency_sum_nanos
            .fetch_add(nanos, Ordering::Relaxed);
        self.dns_upstream_latency_count
            .fetch_add(1, Ordering::Relaxed);
        let mut idx = DNS_LATENCY_BUCKET_BOUNDS_SECS.len();
        for (i, &bound) in DNS_LATENCY_BUCKET_BOUNDS_SECS.iter().enumerate() {
            if secs <= bound {
                idx = i;
                break;
            }
        }
        self.dns_upstream_latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Record looping upstream DNS entries stripped by the loop guard (#383, #375).
    pub fn record_dns_loop_prevented(&self, count: u64) {
        self.dns_loop_prevented.fetch_add(count, Ordering::Relaxed);
    }

    /// Record a reflected mDNS query or response (#383).
    pub fn record_mdns_reflected(&self, dir: MdnsDirectionLabel, kind: MdnsKindLabel) {
        self.mdns_reflected[mdns_reflected_index(dir, kind)].fetch_add(1, Ordering::Relaxed);
    }

    /// Record a dropped mDNS packet or record by reason (#383).
    pub fn record_mdns_dropped(&self, reason: MdnsDropReason) {
        self.record_mdns_dropped_n(reason, 1);
    }

    /// Record `count` dropped mDNS packets or records by reason (#383).
    pub fn record_mdns_dropped_n(&self, reason: MdnsDropReason, count: u64) {
        if count > 0 {
            self.mdns_dropped[reason as usize].fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Record `count` RFC 6762 `TTL = 0` mDNS goodbye packets emitted (#383).
    pub fn record_mdns_goodbyes_sent(&self, count: u64) {
        if count > 0 {
            self.mdns_goodbyes_sent.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Update the current active cryptographic epoch ID.
    pub fn set_current_epoch(&self, epoch: u64) {
        self.current_epoch.store(epoch, Ordering::Relaxed);
    }

    /// Record a TUN packet dropped for a link-scoped destination (#392).
    pub fn record_link_scoped_drop(&self) {
        self.tun_link_scoped_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// TUN packets dropped for a link-scoped destination (#392).
    pub fn link_scoped_dropped(&self) -> u64 {
        self.tun_link_scoped_dropped.load(Ordering::Relaxed)
    }

    /// Record an Init dropped for a missing or wrong `mac1` (#566).
    pub fn record_bad_mac1(&self) {
        self.handshake_bad_mac1.fetch_add(1, Ordering::Relaxed);
    }

    /// Inits dropped for a missing or wrong `mac1` (#566).
    pub fn bad_mac1_dropped(&self) -> u64 {
        self.handshake_bad_mac1.load(Ordering::Relaxed)
    }

    /// Record packets and bytes the split-tunnel rules dropped (blocked).
    pub fn record_split_tunnel_block(&self, bytes: u64, packets: u64) {
        self.split_blocked_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.split_blocked_packets
            .fetch_add(packets, Ordering::Relaxed);
    }

    /// Record split-tunnel mesh overlay routed packets and bytes.
    pub fn record_split_tunnel_overlay(&self, bytes: u64, packets: u64) {
        self.split_overlay_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.split_overlay_packets
            .fetch_add(packets, Ordering::Relaxed);
    }

    /// Take a structured snapshot of all telemetry metrics.
    pub fn snapshot(&self, peer_stats: &[crate::peer_manager::PeerStats]) -> TelemetrySnapshot {
        self.snapshot_with(peer_stats, true)
    }

    /// [`snapshot`](Self::snapshot) without the per-peer list: the peer
    /// counts and every counter, but `peers.list` empty. Telemetry frames
    /// carry the list on its own, and only when it changes.
    pub fn counters_snapshot(
        &self,
        peer_stats: &[crate::peer_manager::PeerStats],
    ) -> TelemetrySnapshot {
        self.snapshot_with(peer_stats, false)
    }

    fn snapshot_with(
        &self,
        peer_stats: &[crate::peer_manager::PeerStats],
        with_list: bool,
    ) -> TelemetrySnapshot {
        let fallback_stats;
        let peer_stats = if peer_stats.is_empty() {
            fallback_stats = self.get_cached_peer_stats();
            &fallback_stats[..]
        } else {
            peer_stats
        };
        let uptime_seconds = self.start_time.elapsed().as_secs();
        let tx_bytes = self.tx_bytes.load(Ordering::Relaxed);
        let rx_bytes = self.rx_bytes.load(Ordering::Relaxed);
        let tx_packets = self.tx_packets.load(Ordering::Relaxed);
        let rx_packets = self.rx_packets.load(Ordering::Relaxed);
        let dropped_packets = self.dropped_packets.load(Ordering::Relaxed);

        let fec_tx = self.fec_tx_symbols.load(Ordering::Relaxed);
        let fec_recovered = self.fec_recovered_symbols.load(Ordering::Relaxed);
        let fec_bursts = self.fec_burst_drops.load(Ordering::Relaxed);
        // `None` until there has been a loss to repair (#560).
        let recovery_rate_ratio = recovery_ratio(fec_recovered, fec_bursts);

        let daita_pad = self.daita_padding_bytes.load(Ordering::Relaxed);
        let daita_decoy_pkts = self.daita_decoy_packets.load(Ordering::Relaxed);
        let daita_decoy_bytes = self.daita_decoy_bytes.load(Ordering::Relaxed);
        let daita_total = tx_bytes + daita_pad;
        let padding_ratio = if daita_total > 0 {
            daita_pad as f64 / daita_total as f64
        } else {
            0.0
        };

        let handshakes_success = self.handshakes_success.load(Ordering::Relaxed);
        let handshakes_failure = self.handshakes_failure.load(Ordering::Relaxed);
        let rekeys = self.rekeys.load(Ordering::Relaxed);
        let current_epoch = self.current_epoch.load(Ordering::Relaxed);

        let blocked_packets = self.split_blocked_packets.load(Ordering::Relaxed);
        let blocked_bytes = self.split_blocked_bytes.load(Ordering::Relaxed);
        let overlay_packets = self.split_overlay_packets.load(Ordering::Relaxed);
        let overlay_bytes = self.split_overlay_bytes.load(Ordering::Relaxed);

        let active_peers = peer_stats
            .iter()
            .filter(|p| p.state.eq_ignore_ascii_case("established"))
            .count();
        let total_peers = peer_stats.len();

        let peer_items = peer_stats
            .iter()
            .take(if with_list { usize::MAX } else { 0 })
            .map(|p| PeerTelemetryItem {
                public_key: p.public_key.iter().map(|b| format!("{b:02x}")).collect(),
                node_addr: p.node_addr.to_string(),
                endpoint: p.endpoint.map(|e| e.to_string()),
                state: p.state.clone(),
                transport: p.transport.clone(),
                tx_bytes: p.tx_bytes,
                rx_bytes: p.rx_bytes,
                tx_packets: p.tx_packets,
                rx_packets: p.rx_packets,
                fec_recovered: p.fec_recovered,
                rtt_ms: p.rtt_ms,
                fec_ratio_pct: p.fec_ratio_pct,
                cert_status: p.cert_status.clone(),
            })
            .collect();

        TelemetrySnapshot {
            uptime_seconds,
            traffic: TrafficTelemetry {
                tx_bytes,
                rx_bytes,
                tx_packets,
                rx_packets,
                dropped_packets,
            },
            fec: FecTelemetry {
                symbols_tx: fec_tx,
                recovered_symbols: fec_recovered,
                unrecoverable_bursts: fec_bursts,
                recovery_rate_ratio,
            },
            daita: DaitaTelemetry {
                padding_bytes: daita_pad,
                decoy_packets: daita_decoy_pkts,
                decoy_bytes: daita_decoy_bytes,
                padding_ratio,
            },
            crypto: CryptoTelemetry {
                handshakes: handshakes_success,
                handshake_failures: handshakes_failure,
                rekeys,
                current_epoch,
            },
            split_tunnel: SplitTunnelTelemetry {
                blocked_packets,
                blocked_bytes,
                overlay_packets,
                overlay_bytes,
            },
            peers: PeersTelemetry {
                active: active_peers,
                total: total_peers,
                list: peer_items,
            },
        }
    }

    /// Render metrics in standard Prometheus 0.0.4 text format.
    pub fn render_prometheus(&self, peer_stats: &[crate::peer_manager::PeerStats]) -> String {
        let fallback_stats;
        let peer_stats = if peer_stats.is_empty() {
            fallback_stats = self.get_cached_peer_stats();
            &fallback_stats[..]
        } else {
            peer_stats
        };
        let mut out = String::with_capacity(2048);

        let uptime_seconds = self.start_time.elapsed().as_secs();
        let tx_bytes = self.tx_bytes.load(Ordering::Relaxed);
        let rx_bytes = self.rx_bytes.load(Ordering::Relaxed);
        let tx_packets = self.tx_packets.load(Ordering::Relaxed);
        let rx_packets = self.rx_packets.load(Ordering::Relaxed);
        let dropped_packets = self.dropped_packets.load(Ordering::Relaxed);

        let fec_tx = self.fec_tx_symbols.load(Ordering::Relaxed);
        let fec_recovered = self.fec_recovered_symbols.load(Ordering::Relaxed);
        let fec_bursts = self.fec_burst_drops.load(Ordering::Relaxed);
        // `None` until there has been a loss to repair (#560).
        let recovery_rate_ratio = recovery_ratio(fec_recovered, fec_bursts);

        let daita_pad = self.daita_padding_bytes.load(Ordering::Relaxed);
        let daita_decoy_pkts = self.daita_decoy_packets.load(Ordering::Relaxed);
        let daita_decoy_bytes = self.daita_decoy_bytes.load(Ordering::Relaxed);
        let daita_total = tx_bytes + daita_pad;
        let padding_ratio = if daita_total > 0 {
            daita_pad as f64 / daita_total as f64
        } else {
            0.0
        };

        let handshakes_success = self.handshakes_success.load(Ordering::Relaxed);
        let handshakes_failure = self.handshakes_failure.load(Ordering::Relaxed);
        let rekeys = self.rekeys.load(Ordering::Relaxed);
        let current_epoch = self.current_epoch.load(Ordering::Relaxed);

        let blocked_packets = self.split_blocked_packets.load(Ordering::Relaxed);
        let blocked_bytes = self.split_blocked_bytes.load(Ordering::Relaxed);
        let overlay_packets = self.split_overlay_packets.load(Ordering::Relaxed);
        let overlay_bytes = self.split_overlay_bytes.load(Ordering::Relaxed);

        let active_peers = peer_stats
            .iter()
            .filter(|p| p.state.eq_ignore_ascii_case("established"))
            .count();
        let total_peers = peer_stats.len();

        // Uptime
        out.push_str("# HELP yip_uptime_seconds Process runtime in seconds\n");
        out.push_str("# TYPE yip_uptime_seconds counter\n");
        let _ = writeln!(out, "yip_uptime_seconds {uptime_seconds}");

        // Peers summary
        out.push_str("# HELP yip_peers_active Count of actively handshaked mesh peers\n");
        out.push_str("# TYPE yip_peers_active gauge\n");
        let _ = writeln!(out, "yip_peers_active {active_peers}");

        out.push_str("# HELP yip_peers_total Count of all configured mesh peers\n");
        out.push_str("# TYPE yip_peers_total gauge\n");
        let _ = writeln!(out, "yip_peers_total {total_peers}");

        out.push_str(
            "# HELP yip_routes_not_installed Routes this node wants that are not in the kernel\n",
        );
        out.push_str("# TYPE yip_routes_not_installed gauge\n");
        let not_installed = self.routes_not_installed.load(Ordering::Relaxed);
        let _ = writeln!(out, "yip_routes_not_installed {not_installed}");

        // Traffic totals
        out.push_str("# HELP yip_traffic_tx_bytes_total Total bytes transmitted\n");
        out.push_str("# TYPE yip_traffic_tx_bytes_total counter\n");
        let _ = writeln!(out, "yip_traffic_tx_bytes_total {tx_bytes}");

        out.push_str(
            "# HELP yip_traffic_rx_bytes_total Total payload and control bytes received\n",
        );
        out.push_str("# TYPE yip_traffic_rx_bytes_total counter\n");
        let _ = writeln!(out, "yip_traffic_rx_bytes_total {rx_bytes}");

        out.push_str("# HELP yip_traffic_tx_packets_total Total packets dispatched\n");
        out.push_str("# TYPE yip_traffic_tx_packets_total counter\n");
        let _ = writeln!(out, "yip_traffic_tx_packets_total {tx_packets}");

        out.push_str("# HELP yip_traffic_rx_packets_total Total packets received\n");
        out.push_str("# TYPE yip_traffic_rx_packets_total counter\n");
        let _ = writeln!(out, "yip_traffic_rx_packets_total {rx_packets}");

        out.push_str("# HELP yip_traffic_dropped_packets_total Packets and datagrams that delivered nothing, among them unroutable or filtered packets, datagrams that did not open, FEC symbols the receiver did not need (a repair or copy after its packet was already delivered), symbols of a packet not yet complete, packets held for reordering, and loss reports that set off no resend\n");
        out.push_str("# TYPE yip_traffic_dropped_packets_total counter\n");
        let _ = writeln!(out, "yip_traffic_dropped_packets_total {dropped_packets}");
        out.push_str("# HELP yip_ingress_denied_total Authenticated packets denied by the receiving policy\n");
        out.push_str("# TYPE yip_ingress_denied_total counter\n");
        let _ = writeln!(
            out,
            "yip_ingress_denied_total {}",
            self.ingress_denied.load(Ordering::Relaxed)
        );

        let spsc_drops = crate::sharding::SPSC_QUEUE_DROPS.load(Ordering::Relaxed);
        out.push_str("# HELP yip_spsc_queue_drops_total Total datagrams dropped due to cross-shard ring buffer overflow\n");
        out.push_str("# TYPE yip_spsc_queue_drops_total counter\n");
        let _ = writeln!(out, "yip_spsc_queue_drops_total {spsc_drops}");

        out.push_str("# HELP yip_udp_send_dropped_total Datagrams not sent and dropped\n");
        out.push_str("# TYPE yip_udp_send_dropped_total counter\n");
        for reason in yip_io::send_error::DropReason::ALL {
            let _ = writeln!(
                out,
                "yip_udp_send_dropped_total{{reason=\"{}\"}} {}",
                reason.label(),
                yip_io::send_error::dropped(reason)
            );
        }

        // Per-peer metrics
        if !peer_stats.is_empty() {
            out.push_str("# HELP yip_peer_tx_bytes_total Transmitted bytes per peer\n");
            out.push_str("# TYPE yip_peer_tx_bytes_total counter\n");
            for p in peer_stats {
                let _ = writeln!(
                    out,
                    "yip_peer_tx_bytes_total{{peer=\"{}\",transport=\"{}\"}} {}",
                    p.node_addr, p.transport, p.tx_bytes
                );
            }

            out.push_str("# HELP yip_peer_rx_bytes_total Received bytes per peer\n");
            out.push_str("# TYPE yip_peer_rx_bytes_total counter\n");
            for p in peer_stats {
                let _ = writeln!(
                    out,
                    "yip_peer_rx_bytes_total{{peer=\"{}\",transport=\"{}\"}} {}",
                    p.node_addr, p.transport, p.rx_bytes
                );
            }

            // Only measured peers get a sample: an absent series, not a
            // made-up 0, until a round trip has been timed (#558).
            out.push_str(
                "# HELP yip_peer_rtt_milliseconds Last round trip measured per peer on its \
current path (handshake or yipctl ping), in milliseconds\n",
            );
            out.push_str("# TYPE yip_peer_rtt_milliseconds gauge\n");
            for p in peer_stats {
                if let Some(rtt) = p.rtt_ms {
                    let _ = writeln!(
                        out,
                        "yip_peer_rtt_milliseconds{{peer=\"{}\",transport=\"{}\"}} {}",
                        p.node_addr, p.transport, rtt
                    );
                }
            }

            // The FEC encoder's repair ratio, not a loss measurement: it was
            // exported as `yip_peer_loss_ratio` before #558.
            out.push_str(
                "# HELP yip_peer_fec_repair_ratio Repair symbols sent per data symbol (0.0 to 1.0), \
as the FEC encoder is set per peer\n",
            );
            out.push_str("# TYPE yip_peer_fec_repair_ratio gauge\n");
            for p in peer_stats {
                let ratio = p.fec_ratio_pct as f64 / 100.0;
                let _ = writeln!(
                    out,
                    "yip_peer_fec_repair_ratio{{peer=\"{}\",transport=\"{}\"}} {:.4}",
                    p.node_addr, p.transport, ratio
                );
            }
        }

        // FEC metrics
        out.push_str("# HELP yip_fec_symbols_tx_total Total Reed-Solomon symbols transmitted\n");
        out.push_str("# TYPE yip_fec_symbols_tx_total counter\n");
        let _ = writeln!(out, "yip_fec_symbols_tx_total {fec_tx}");

        out.push_str(
            "# HELP yip_fec_recovered_symbols_total Total Reed-Solomon symbols reconstructed\n",
        );
        out.push_str("# TYPE yip_fec_recovered_symbols_total counter\n");
        let _ = writeln!(out, "yip_fec_recovered_symbols_total {fec_recovered}");

        out.push_str(
            "# HELP yip_fec_unrecoverable_bursts_total Block drops exceeding parity capacity\n",
        );
        out.push_str("# TYPE yip_fec_unrecoverable_bursts_total counter\n");
        let _ = writeln!(out, "yip_fec_unrecoverable_bursts_total {fec_bursts}");

        // RLNC (#570): whether a run with fec_codec=rlnc used it.
        let (rlnc_sent, rlnc_recovered) = crate::dataplane::rlnc_totals();
        out.push_str("# HELP yip_rlnc_repairs_sent_total RLNC repairs sent in place of copies\n");
        out.push_str("# TYPE yip_rlnc_repairs_sent_total counter\n");
        let _ = writeln!(out, "yip_rlnc_repairs_sent_total {rlnc_sent}");
        out.push_str("# HELP yip_rlnc_recovered_total Packets RLNC repairs recovered (opened)\n");
        out.push_str("# TYPE yip_rlnc_recovered_total counter\n");
        let _ = writeln!(out, "yip_rlnc_recovered_total {rlnc_recovered}");
        let (rlc_sent, rlc_recovered) = crate::dataplane::rlc_totals();
        out.push_str("# HELP yip_rlc_repairs_sent_total RLC-v1 repairs sent in place of copies\n");
        out.push_str("# TYPE yip_rlc_repairs_sent_total counter\n");
        let _ = writeln!(out, "yip_rlc_repairs_sent_total {rlc_sent}");
        out.push_str("# HELP yip_rlc_recovered_total Packets RLC-v1 repairs recovered (opened)\n");
        out.push_str("# TYPE yip_rlc_recovered_total counter\n");
        let _ = writeln!(out, "yip_rlc_recovered_total {rlc_recovered}");

        let arq_retransmits = self.arq_retransmits.load(Ordering::Relaxed);
        out.push_str("# HELP yip_arq_retransmits_total Objects retransmitted after a NACK\n");
        out.push_str("# TYPE yip_arq_retransmits_total counter\n");
        let _ = writeln!(out, "yip_arq_retransmits_total {arq_retransmits}");

        out.push_str(
            "# HELP yip_fec_recovery_rate_ratio Recovered objects over recovered plus lost; absent until a loss\n",
        );
        out.push_str("# TYPE yip_fec_recovery_rate_ratio gauge\n");
        // No sample at all when nothing was measured (#560), not a 1.0.
        if let Some(ratio) = recovery_rate_ratio {
            let _ = writeln!(out, "yip_fec_recovery_rate_ratio {ratio:.4}");
        }

        // DAITA metrics
        out.push_str(
            "# HELP yip_daita_padding_bytes_total Total DAITA dummy padding bytes transmitted\n",
        );
        out.push_str("# TYPE yip_daita_padding_bytes_total counter\n");
        let _ = writeln!(out, "yip_daita_padding_bytes_total {daita_pad}");

        out.push_str(
            "# HELP yip_daita_decoy_packets_total Total DAITA cover traffic decoy packets emitted\n",
        );
        out.push_str("# TYPE yip_daita_decoy_packets_total counter\n");
        let _ = writeln!(out, "yip_daita_decoy_packets_total {daita_decoy_pkts}");

        out.push_str("# HELP yip_daita_decoy_bytes_total Total bytes of cover traffic\n");
        out.push_str("# TYPE yip_daita_decoy_bytes_total counter\n");
        let _ = writeln!(out, "yip_daita_decoy_bytes_total {daita_decoy_bytes}");

        out.push_str(
            "# HELP yip_daita_padding_ratio Ratio of defense padding bytes to authentic bytes\n",
        );
        out.push_str("# TYPE yip_daita_padding_ratio gauge\n");
        let _ = writeln!(out, "yip_daita_padding_ratio {padding_ratio:.4}");

        // Crypto metrics
        out.push_str(
            "# HELP yip_crypto_handshakes_total Successful Noise IK handshakes completed\n",
        );
        out.push_str("# TYPE yip_crypto_handshakes_total counter\n");
        let _ = writeln!(out, "yip_crypto_handshakes_total {handshakes_success}");

        out.push_str("# HELP yip_crypto_handshake_failures_total Failed handshake attempts\n");
        out.push_str("# TYPE yip_crypto_handshake_failures_total counter\n");
        let _ = writeln!(
            out,
            "yip_crypto_handshake_failures_total {handshakes_failure}"
        );

        out.push_str(
            "# HELP yip_crypto_rekeys_total Epoch key ratchets and manual rekeys executed\n",
        );
        out.push_str("# TYPE yip_crypto_rekeys_total counter\n");
        let _ = writeln!(out, "yip_crypto_rekeys_total {rekeys}");

        let cert_not_after = self.cert_not_after.load(Ordering::Relaxed);
        if cert_not_after > 0 {
            out.push_str(
                "# HELP yip_cert_not_after_seconds Expiry of this node's membership certificate (unix seconds)\n",
            );
            out.push_str("# TYPE yip_cert_not_after_seconds gauge\n");
            let _ = writeln!(out, "yip_cert_not_after_seconds {cert_not_after}");
        }
        out.push_str("# HELP yip_cert_renewals_total Certificates renewed online and installed\n");
        out.push_str("# TYPE yip_cert_renewals_total counter\n");
        let _ = writeln!(
            out,
            "yip_cert_renewals_total {}",
            self.cert_renewals.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP yip_cert_renewal_failures_total Failed online certificate renewal attempts\n",
        );
        out.push_str("# TYPE yip_cert_renewal_failures_total counter\n");
        let _ = writeln!(
            out,
            "yip_cert_renewal_failures_total {}",
            self.cert_renewal_failures.load(Ordering::Relaxed)
        );

        out.push_str("# HELP yip_crypto_current_epoch Current active cryptographic epoch ID\n");
        out.push_str("# TYPE yip_crypto_current_epoch gauge\n");
        let _ = writeln!(out, "yip_crypto_current_epoch {current_epoch}");

        out.push_str("# HELP yip_tun_link_scoped_dropped_total TUN packets to link-scoped destinations, kept off the tunnel\n");
        out.push_str("# TYPE yip_tun_link_scoped_dropped_total counter\n");
        let _ = writeln!(
            out,
            "yip_tun_link_scoped_dropped_total {}",
            self.tun_link_scoped_dropped.load(Ordering::Relaxed)
        );

        out.push_str("# HELP yip_handshake_init_bad_mac1_total Inits dropped for a missing or wrong mac1 (an older peer, or one holding another public key for this node)\n");
        out.push_str("# TYPE yip_handshake_init_bad_mac1_total counter\n");
        let _ = writeln!(
            out,
            "yip_handshake_init_bad_mac1_total {}",
            self.handshake_bad_mac1.load(Ordering::Relaxed)
        );

        // Split tunnel metrics
        out.push_str("# HELP yip_split_tunnel_blocked_packets_total Packets the split-tunnel rules kept out of the tunnel, dropped (not routed elsewhere)\n");
        out.push_str("# TYPE yip_split_tunnel_blocked_packets_total counter\n");
        let _ = writeln!(
            out,
            "yip_split_tunnel_blocked_packets_total {blocked_packets}"
        );

        out.push_str(
            "# HELP yip_split_tunnel_blocked_bytes_total Bytes the split-tunnel rules dropped\n",
        );
        out.push_str("# TYPE yip_split_tunnel_blocked_bytes_total counter\n");
        let _ = writeln!(out, "yip_split_tunnel_blocked_bytes_total {blocked_bytes}");

        out.push_str("# HELP yip_split_tunnel_overlay_packets_total Packets matched and forwarded across mesh overlay\n");
        out.push_str("# TYPE yip_split_tunnel_overlay_packets_total counter\n");
        let _ = writeln!(
            out,
            "yip_split_tunnel_overlay_packets_total {overlay_packets}"
        );

        out.push_str(
            "# HELP yip_split_tunnel_overlay_bytes_total Bytes routed across mesh overlay\n",
        );
        out.push_str("# TYPE yip_split_tunnel_overlay_bytes_total counter\n");
        let _ = writeln!(out, "yip_split_tunnel_overlay_bytes_total {overlay_bytes}");

        // Device naming metrics (#383)
        let naming_collisions = self.naming_collisions.load(Ordering::Relaxed);
        out.push_str("# HELP yip_naming_collisions Current count of mesh devices experiencing a base-name collision\n");
        out.push_str("# TYPE yip_naming_collisions gauge\n");
        let _ = writeln!(out, "yip_naming_collisions {naming_collisions}");

        let name_renames = self.name_renames.load(Ordering::Relaxed);
        out.push_str("# HELP yip_name_renames_total Total successful local device renames\n");
        out.push_str("# TYPE yip_name_renames_total counter\n");
        let _ = writeln!(out, "yip_name_renames_total {name_renames}");

        // Unified DNS & Split-DNS metrics (#383, #375)
        out.push_str(
            "# HELP yip_dns_queries_total Total DNS stub queries handled by rcode, zone, and transport\n",
        );
        out.push_str("# TYPE yip_dns_queries_total counter\n");
        for rcode in DnsRcodeLabel::ALL {
            for zone in DnsZoneLabel::ALL {
                for transport in DnsTransportLabel::ALL {
                    let count = self.dns_queries[dns_query_index(rcode, zone, transport)]
                        .load(Ordering::Relaxed);
                    if count > 0 {
                        let _ = writeln!(
                            out,
                            "yip_dns_queries_total{{rcode=\"{}\",zone=\"{}\",transport=\"{}\"}} {count}",
                            rcode.as_str(),
                            zone.as_str(),
                            transport.as_str()
                        );
                    }
                }
            }
        }

        out.push_str(
            "# HELP yip_dns_upstream_errors_total Total upstream DNS forwarding errors by reason\n",
        );
        out.push_str("# TYPE yip_dns_upstream_errors_total counter\n");
        for reason in DnsUpstreamErrorReason::ALL {
            let count = self.dns_upstream_errors[reason as usize].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "yip_dns_upstream_errors_total{{reason=\"{}\"}} {count}",
                reason.as_str()
            );
        }

        out.push_str(
            "# HELP yip_dns_upstream_latency_seconds Upstream DNS forwarding latency in seconds\n",
        );
        out.push_str("# TYPE yip_dns_upstream_latency_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, label) in DNS_LATENCY_BUCKET_LABELS.iter().enumerate() {
            cumulative += self.dns_upstream_latency_buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "yip_dns_upstream_latency_seconds_bucket{{le=\"{label}\"}} {cumulative}"
            );
        }
        cumulative += self.dns_upstream_latency_buckets[DNS_LATENCY_BUCKET_BOUNDS_SECS.len()]
            .load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "yip_dns_upstream_latency_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
        );
        let latency_sum_secs =
            self.dns_upstream_latency_sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let latency_count = self.dns_upstream_latency_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "yip_dns_upstream_latency_seconds_sum {latency_sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "yip_dns_upstream_latency_seconds_count {latency_count}"
        );

        let loop_prevented = self.dns_loop_prevented.load(Ordering::Relaxed);
        out.push_str(
            "# HELP yip_dns_loop_prevented_total Total looping upstream DNS resolvers stripped\n",
        );
        out.push_str("# TYPE yip_dns_loop_prevented_total counter\n");
        let _ = writeln!(out, "yip_dns_loop_prevented_total {loop_prevented}");

        // mDNS / DNS-SD Mesh Reflector metrics (#383)
        out.push_str(
            "# HELP yip_mdns_reflected_total Total mDNS queries and responses reflected across the mesh\n",
        );
        out.push_str("# TYPE yip_mdns_reflected_total counter\n");
        for dir in MdnsDirectionLabel::ALL {
            for kind in MdnsKindLabel::ALL {
                let count =
                    self.mdns_reflected[mdns_reflected_index(dir, kind)].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "yip_mdns_reflected_total{{dir=\"{}\",kind=\"{}\"}} {count}",
                    dir.as_str(),
                    kind.as_str()
                );
            }
        }

        out.push_str(
            "# HELP yip_mdns_dropped_total Total mDNS messages or records dropped by reason\n",
        );
        out.push_str("# TYPE yip_mdns_dropped_total counter\n");
        for reason in MdnsDropReason::ALL {
            let count = self.mdns_dropped[reason as usize].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "yip_mdns_dropped_total{{reason=\"{}\"}} {count}",
                reason.as_str()
            );
        }

        let goodbyes_sent = self.mdns_goodbyes_sent.load(Ordering::Relaxed);
        out.push_str(
            "# HELP yip_mdns_goodbyes_sent_total Total RFC 6762 TTL=0 mDNS goodbye packets emitted\n",
        );
        out.push_str("# TYPE yip_mdns_goodbyes_sent_total counter\n");
        let _ = writeln!(out, "yip_mdns_goodbyes_sent_total {goodbyes_sent}");

        out
    }
}

pub use yip_proto::metrics::*;

/// Embedded HTTP/1.1 scraper server exposing Prometheus metrics and health check.
pub struct MetricsHttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread_handle: Mutex<Option<JoinHandle<()>>>,
    active_conns: Arc<AtomicUsize>,
}

impl std::fmt::Debug for MetricsHttpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsHttpServer")
            .field("local_addr", &self.local_addr)
            .field("shutdown", &self.shutdown.load(Ordering::Relaxed))
            .field("active_conns", &self.active_conns.load(Ordering::Relaxed))
            .finish()
    }
}

impl MetricsHttpServer {
    /// Start the HTTP scraper server bound to `addr`.
    pub fn start(
        addr: SocketAddr,
        registry: Arc<MetricsRegistry>,
        stats_fn: Box<dyn Fn() -> Vec<crate::peer_manager::PeerStats> + Send + Sync + 'static>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_conns_clone = Arc::clone(&active_conns);
        let stats_fn: Arc<dyn Fn() -> Vec<crate::peer_manager::PeerStats> + Send + Sync + 'static> =
            Arc::from(stats_fn);

        let thread_handle = std::thread::Builder::new()
            .name("metrics-http-server".into())
            .spawn(move || {
                while !shutdown_clone.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if active_conns_clone.load(Ordering::Relaxed) >= MAX_CONCURRENT_HTTP_CLIENTS {
                                let _ = IoWrite::write_all(
                                    &mut stream,
                                    b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\ntoo many requests\n",
                                );
                                let _ = IoWrite::flush(&mut stream);
                                continue;
                            }
                            active_conns_clone.fetch_add(1, Ordering::Relaxed);
                            let reg = Arc::clone(&registry);
                            let s_fn = Arc::clone(&stats_fn);
                            let conns = Arc::clone(&active_conns_clone);
                            let spawned = std::thread::Builder::new()
                                .name("metrics-http-conn".into())
                                .spawn(move || {
                                    struct ConnGuard(Arc<AtomicUsize>);
                                    impl Drop for ConnGuard {
                                        fn drop(&mut self) {
                                            self.0.fetch_sub(1, Ordering::Relaxed);
                                        }
                                    }
                                    let _guard = ConnGuard(conns);
                                    let _ = handle_client(stream, &reg, &*s_fn);
                                });
                            if spawned.is_err() {
                                active_conns_clone.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            shutdown,
            thread_handle: Mutex::new(Some(thread_handle)),
            active_conns,
        })
    }

    /// Return the local socket address this server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the number of currently active HTTP scraper connections.
    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    /// Signal shutdown to the background server thread and await its termination.
    pub fn stop(&self) {
        if self.shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(mut lock) = self.thread_handle.lock() {
            if let Some(handle) = lock.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for MetricsHttpServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_client(
    mut stream: TcpStream,
    registry: &MetricsRegistry,
    stats_fn: &(dyn Fn() -> Vec<crate::peer_manager::PeerStats> + Send + Sync),
) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    stream.set_read_timeout(Some(Duration::from_millis(3000)))?;
    stream.set_write_timeout(Some(Duration::from_millis(3000)))?;

    let (method, path) = {
        let mut reader = BufReader::new(&mut stream).take(4096);
        let mut first_line = String::new();
        if reader.read_line(&mut first_line)? == 0 {
            return Ok(());
        }

        let mut header_line = String::new();
        let mut header_count = 0;
        while header_count < 64 && reader.read_line(&mut header_line)? > 0 {
            let trimmed = header_line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            header_line.clear();
            header_count += 1;
        }

        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 {
            ("".to_string(), "".to_string())
        } else {
            (
                parts[0].to_string(),
                parts[1].split('?').next().unwrap_or(parts[1]).to_string(),
            )
        }
    };

    if method.is_empty() {
        let response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        IoWrite::write_all(&mut stream, response.as_bytes())?;
        IoWrite::flush(&mut stream)?;
        return Ok(());
    }

    if method != "GET" && method != "HEAD" {
        let body = "Method Not Allowed";
        let response = format!(
            "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        IoWrite::write_all(&mut stream, response.as_bytes())?;
        IoWrite::flush(&mut stream)?;
        return Ok(());
    }

    match path.as_str() {
        "/metrics" => {
            let mut peer_stats = stats_fn();
            if peer_stats.is_empty() {
                peer_stats = registry.get_cached_peer_stats();
            }
            let body = registry.render_prometheus(&peer_stats);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                if method == "HEAD" { "" } else { &body }
            );
            IoWrite::write_all(&mut stream, response.as_bytes())?;
        }
        "/healthz" => {
            let body = "ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                if method == "HEAD" { "" } else { body }
            );
            IoWrite::write_all(&mut stream, response.as_bytes())?;
        }
        _ => {
            let body = "Not Found";
            let response = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                if method == "HEAD" { "" } else { body }
            );
            IoWrite::write_all(&mut stream, response.as_bytes())?;
        }
    }
    IoWrite::flush(&mut stream)?;
    Ok(())
}

/// Per-peer merge of every shard's report, in first-seen order.
fn merge_shard_peer_stats(
    shards: &[Vec<crate::peer_manager::PeerStats>],
) -> Vec<crate::peer_manager::PeerStats> {
    let mut out: Vec<crate::peer_manager::PeerStats> = Vec::new();
    let mut index: std::collections::HashMap<[u8; 32], usize> = std::collections::HashMap::new();
    for report in shards {
        for p in report {
            match index.get(&p.public_key) {
                None => {
                    index.insert(p.public_key, out.len());
                    out.push(p.clone());
                }
                Some(&i) => {
                    let m = &mut out[i];
                    m.tx_bytes = m.tx_bytes.saturating_add(p.tx_bytes);
                    m.rx_bytes = m.rx_bytes.saturating_add(p.rx_bytes);
                    m.tx_packets = m.tx_packets.saturating_add(p.tx_packets);
                    m.rx_packets = m.rx_packets.saturating_add(p.rx_packets);
                    m.fec_recovered = m.fec_recovered.saturating_add(p.fec_recovered);
                    m.last_activity_ms = m.last_activity_ms.max(p.last_activity_ms);
                    if m.rtt_ms.is_none() {
                        m.rtt_ms = p.rtt_ms;
                    }
                    if m.endpoint.is_none() {
                        m.endpoint = p.endpoint;
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(
        key: u8,
        state: &str,
        tx: u64,
        rx: u64,
        fec: u64,
        rtt: Option<u32>,
        active: u64,
    ) -> crate::peer_manager::PeerStats {
        crate::peer_manager::PeerStats {
            public_key: [key; 32],
            alias: None,
            controller_name: None,
            endpoint: None,
            node_addr: std::net::Ipv6Addr::UNSPECIFIED,
            state: state.to_string(),
            last_activity_ms: active,
            tx_bytes: tx,
            rx_bytes: rx,
            tx_packets: tx / 100,
            rx_packets: rx / 100,
            fec_recovered: fec,
            transport: "Direct UDP".to_string(),
            rtt_ms: rtt.map(f64::from),
            fec_ratio_pct: 5,
            cert_status: "CA Valid".to_string(),
            name: None,
            name_source: None,
            name_collision: false,
            allowed_ips: Vec::new(),
            path: None,
        }
    }

    #[test]
    fn routes_that_are_not_in_are_counted() {
        let reg = MetricsRegistry::new();
        assert!(reg
            .render_prometheus(&[])
            .contains("\nyip_routes_not_installed 0\n"));
        reg.set_routes_not_installed(3);
        let text = reg.render_prometheus(&[]);
        assert!(
            text.contains("# TYPE yip_routes_not_installed gauge\nyip_routes_not_installed 3\n")
        );
    }

    #[test]
    fn shard_peer_stats_are_merged_per_peer() {
        // #514: with shards, each shard carries part of a peer's traffic and
        // the control socket must report the sum, not shard 0's share.
        let reg = MetricsRegistry::new();
        reg.update_shard_peer_stats(0, vec![stats(1, "established", 0, 10, 0, Some(70), 5)]);
        reg.update_shard_peer_stats(
            2,
            vec![
                stats(1, "established", 3000, 500, 7, None, 9),
                stats(2, "idle", 100, 0, 0, None, 1),
            ],
        );
        let merged = reg.get_cached_peer_stats();
        assert_eq!(merged.len(), 2);
        let p1 = merged.iter().find(|p| p.public_key == [1; 32]).unwrap();
        assert_eq!((p1.tx_bytes, p1.rx_bytes, p1.fec_recovered), (3000, 510, 7));
        assert_eq!((p1.tx_packets, p1.rx_packets), (30, 5));
        assert_eq!(
            p1.rtt_ms,
            Some(70.0),
            "descriptive fields come from shard 0"
        );
        assert_eq!(p1.last_activity_ms, 9, "latest activity across shards");
        let p2 = merged.iter().find(|p| p.public_key == [2; 32]).unwrap();
        assert_eq!(p2.tx_bytes, 100, "a peer only one shard knows is kept");
        // A shard's newer report replaces its older one rather than adding to it.
        reg.update_shard_peer_stats(2, vec![stats(1, "established", 4000, 500, 7, None, 9)]);
        let p1 = reg
            .get_cached_peer_stats()
            .into_iter()
            .find(|p| p.public_key == [1; 32])
            .unwrap();
        assert_eq!(p1.tx_bytes, 4000);
    }

    #[test]
    fn fresh_shard_stats_merge_with_the_other_shards() {
        // #514: `yipctl peers` asks shard 0, whose own list is fresh but holds
        // only its share; the other shards' latest reports are added in.
        let reg = MetricsRegistry::new();
        reg.update_shard_peer_stats(0, vec![stats(1, "idle", 1, 1, 0, None, 1)]);
        reg.update_shard_peer_stats(1, vec![stats(1, "established", 800, 200, 4, None, 7)]);
        let got = reg.merged_peer_stats(0, vec![stats(1, "established", 50, 5, 1, Some(40), 8)]);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].tx_bytes, got[0].rx_bytes, got[0].fec_recovered),
            (850, 205, 5)
        );
        assert_eq!(
            got[0].state, "established",
            "shard 0's fresh state, not its stale report"
        );
        assert_eq!(got[0].rtt_ms, Some(40.0));
    }

    #[test]
    fn fresh_stats_from_a_shard_not_yet_reported_are_merged_too() {
        // A shard whose first report has not arrived yet still gets a slot.
        let reg = MetricsRegistry::new();
        reg.update_shard_peer_stats(0, vec![stats(1, "established", 10, 1, 0, None, 1)]);
        reg.update_shard_peer_stats(1, vec![stats(1, "established", 20, 2, 0, None, 1)]);
        let got = reg.merged_peer_stats(3, vec![stats(1, "established", 300, 3, 0, None, 1)]);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].tx_bytes, got[0].rx_bytes), (330, 6));
    }

    #[test]
    fn single_shard_update_still_reports_as_is() {
        let reg = MetricsRegistry::new();
        reg.update_peer_stats(vec![stats(1, "established", 42, 7, 1, Some(3), 2)]);
        let got = reg.get_cached_peer_stats();
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].tx_bytes, got[0].rx_bytes), (42, 7));
    }
    use std::net::{Ipv6Addr, SocketAddr};

    #[test]
    fn test_atomic_counters_monotonic() {
        let registry = MetricsRegistry::new();
        registry.record_tx(100, 1);
        registry.record_tx(50, 1);
        registry.record_rx(200, 2);

        let snap = registry.snapshot(&[]);
        assert_eq!(snap.traffic.tx_bytes, 150);
        assert_eq!(snap.traffic.tx_packets, 2);
        assert_eq!(snap.traffic.rx_bytes, 200);
        assert_eq!(snap.traffic.rx_packets, 2);
    }

    #[test]
    fn test_prometheus_rendering_format() {
        let registry = MetricsRegistry::new();
        registry.record_tx(1500, 3);
        registry.record_ingress_denied();
        registry.record_handshake_success();
        registry.record_rekey();

        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("# HELP yip_traffic_tx_bytes_total Total bytes transmitted"));
        assert!(rendered.contains("# TYPE yip_traffic_tx_bytes_total counter"));
        assert!(rendered.contains("yip_traffic_tx_bytes_total 1500"));
        assert!(rendered.contains("yip_ingress_denied_total 1"));
        assert!(rendered.contains("yip_crypto_handshakes_total 1"));
        assert!(rendered.contains("yip_crypto_rekeys_total 1"));
        assert!(rendered.ends_with('\n'));
    }

    #[test]
    fn certificate_renewal_metrics_render() {
        let registry = MetricsRegistry::new();
        let rendered = registry.render_prometheus(&[]);
        assert!(
            !rendered.contains("yip_cert_not_after_seconds"),
            "unknown until set"
        );
        assert!(rendered.contains("yip_cert_renewals_total 0"));

        registry.set_cert_not_after(1_000);
        registry.record_cert_renewal_failure();
        registry.record_cert_renewal_failure();
        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("yip_cert_not_after_seconds 1000"));
        assert!(rendered.contains("yip_cert_renewal_failures_total 2"));

        registry.record_cert_renewal(2_000);
        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("yip_cert_not_after_seconds 2000"));
        assert!(rendered.contains("yip_cert_renewals_total 1"));
    }

    #[test]
    fn test_prometheus_exposition_spsc_queue_drops() {
        let registry = MetricsRegistry::new();

        // Increment drop counter
        let prev = crate::sharding::SPSC_QUEUE_DROPS.load(Ordering::Relaxed);
        crate::sharding::SPSC_QUEUE_DROPS.fetch_add(15, Ordering::Relaxed);

        let rendered = registry.render_prometheus(&[]);
        assert!(
            rendered.contains("# HELP yip_spsc_queue_drops_total Total datagrams dropped due to cross-shard ring buffer overflow\n"),
            "Prometheus output missing HELP for yip_spsc_queue_drops_total"
        );
        assert!(
            rendered.contains("# TYPE yip_spsc_queue_drops_total counter\n"),
            "Prometheus output missing TYPE counter for yip_spsc_queue_drops_total"
        );
        let expected_line = format!("yip_spsc_queue_drops_total {}\n", prev + 15);
        assert!(
            rendered.contains(&expected_line),
            "Prometheus output missing expected metric line: {expected_line}"
        );
    }

    #[test]
    fn prometheus_exposition_has_dropped_sends() {
        use yip_io::send_error::{dropped, note_dropped, DropReason};
        for (errno, reason, label) in [
            (libc::EAGAIN, DropReason::Buffer, "buffer"),
            (libc::EMSGSIZE, DropReason::TooBig, "too_big"),
            (libc::ENETUNREACH, DropReason::Refused, "refused"),
        ] {
            let before = dropped(reason);
            note_dropped(&std::io::Error::from_raw_os_error(errno), 7);
            let rendered = MetricsRegistry::new().render_prometheus(&[]);
            assert!(rendered.contains("# TYPE yip_udp_send_dropped_total counter\n"));
            let series = format!("yip_udp_send_dropped_total{{reason=\"{label}\"}} ");
            let value: u64 = rendered
                .lines()
                .find_map(|l| l.strip_prefix(&series))
                .and_then(|v| v.parse().ok())
                .expect(label);
            assert!(value >= before + 7, "{label}: {value} after {before}");
        }
    }

    #[test]
    fn test_fec_and_daita_metrics() {
        let registry = MetricsRegistry::new();
        registry.record_fec_tx(64);
        registry.record_fec_recovered(16);
        registry.record_fec_burst_drop(4);

        registry.record_daita_padding(512);
        registry.record_daita_decoy(2, 256);

        let snap = registry.snapshot(&[]);
        assert_eq!(snap.fec.symbols_tx, 64);
        assert_eq!(snap.fec.recovered_symbols, 16);
        assert_eq!(snap.fec.unrecoverable_bursts, 4);
        assert!((snap.fec.recovery_rate_ratio.unwrap() - 0.8).abs() < 1e-6);

        assert_eq!(snap.daita.padding_bytes, 512);
        assert_eq!(snap.daita.decoy_packets, 2);
        assert_eq!(snap.daita.decoy_bytes, 256);

        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("yip_fec_symbols_tx_total 64"));
        assert!(rendered.contains("yip_fec_recovered_symbols_total 16"));
        assert!(rendered.contains("yip_fec_unrecoverable_bursts_total 4"));
        assert!(rendered.contains("yip_fec_recovery_rate_ratio 0.8000"));
        assert!(rendered.contains("yip_daita_padding_bytes_total 512"));
        assert!(rendered.contains("yip_daita_decoy_packets_total 2"));
        assert!(rendered.contains("yip_daita_decoy_bytes_total 256"));
    }

    /// #570: the RLNC totals are in the output, at least what they were.
    #[test]
    fn rlnc_totals_are_rendered() {
        let (sent, recovered) = crate::dataplane::rlnc_totals();
        let (rlc_sent, rlc_recovered) = crate::dataplane::rlc_totals();
        let rendered = MetricsRegistry::new().render_prometheus(&[]);
        let value = |name: &str| -> u64 {
            rendered
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
                .unwrap_or_else(|| panic!("{name} missing"))
        };
        assert!(value("yip_rlnc_repairs_sent_total") >= sent);
        assert!(value("yip_rlnc_recovered_total") >= recovered);
        assert!(value("yip_rlc_repairs_sent_total") >= rlc_sent);
        assert!(value("yip_rlc_recovered_total") >= rlc_recovered);
    }

    #[test]
    fn an_unmeasured_fec_recovery_rate_is_absent_not_one() {
        // #560: with no loss there is no rate; a gauge of 1.0 claimed 100%.
        let registry = MetricsRegistry::new();
        registry.record_fec_tx(64);
        assert_eq!(registry.snapshot(&[]).fec.recovery_rate_ratio, None);
        let rendered = registry.render_prometheus(&[]);
        assert!(
            !rendered.contains("\nyip_fec_recovery_rate_ratio "),
            "no sample without a measurement: {rendered}"
        );
    }

    #[test]
    fn split_tunnel_help_says_blocked_packets_are_dropped() {
        // #559: nothing routes them out the physical interface.
        let rendered = MetricsRegistry::new().render_prometheus(&[]);
        assert!(!rendered.contains("physical interface"), "{rendered}");
        assert!(!rendered.contains("bypassed"), "{rendered}");
        assert!(rendered.contains("yip_split_tunnel_blocked_packets_total 0"));
    }

    #[test]
    fn test_split_tunnel_and_crypto_metrics() {
        let registry = MetricsRegistry::new();
        registry.record_split_tunnel_block(1024, 8);
        registry.record_split_tunnel_overlay(2048, 16);
        registry.record_handshake_failure();
        registry.set_current_epoch(42);

        let snap = registry.snapshot(&[]);
        assert_eq!(snap.split_tunnel.blocked_bytes, 1024);
        assert_eq!(snap.split_tunnel.blocked_packets, 8);
        assert_eq!(snap.split_tunnel.overlay_bytes, 2048);
        assert_eq!(snap.split_tunnel.overlay_packets, 16);
        assert_eq!(snap.crypto.handshake_failures, 1);
        assert_eq!(snap.crypto.current_epoch, 42);

        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("yip_split_tunnel_blocked_packets_total 8"));
        assert!(rendered.contains("yip_split_tunnel_blocked_bytes_total 1024"));
        assert!(rendered.contains("yip_split_tunnel_overlay_packets_total 16"));
        assert!(rendered.contains("yip_split_tunnel_overlay_bytes_total 2048"));
        assert!(rendered.contains("yip_crypto_handshake_failures_total 1"));
        assert!(rendered.contains("yip_crypto_current_epoch 42"));
    }

    #[test]
    fn test_peer_stats_rendering() {
        let registry = MetricsRegistry::new();
        let peer = crate::peer_manager::PeerStats {
            public_key: [0xab; 32],
            endpoint: Some("192.168.1.100:51820".parse::<SocketAddr>().unwrap()),
            node_addr: "fd00::1".parse::<Ipv6Addr>().unwrap(),
            state: "Established".into(),
            last_activity_ms: 12345,
            tx_bytes: 8192,
            rx_bytes: 4096,
            tx_packets: 10,
            rx_packets: 5,
            fec_recovered: 2,
            transport: "Direct UDP".into(),
            rtt_ms: Some(15.0),
            fec_ratio_pct: 5,
            cert_status: "CA valid".into(),
            alias: None,
            controller_name: None,
            allowed_ips: Vec::new(),
            path: None,
            name: None,
            name_source: None,
            name_collision: false,
        };

        let snap = registry.snapshot(std::slice::from_ref(&peer));
        assert_eq!(snap.peers.active, 1);
        assert_eq!(snap.peers.total, 1);
        assert_eq!(snap.peers.list.len(), 1);
        assert_eq!(snap.peers.list[0].node_addr, "fd00::1");

        let rendered = registry.render_prometheus(std::slice::from_ref(&peer));
        assert!(rendered.contains("yip_peers_active 1"));
        assert!(rendered.contains("yip_peers_total 1"));
        assert!(rendered
            .contains("yip_peer_tx_bytes_total{peer=\"fd00::1\",transport=\"Direct UDP\"} 8192"));
        assert!(rendered
            .contains("yip_peer_rx_bytes_total{peer=\"fd00::1\",transport=\"Direct UDP\"} 4096"));
        assert!(rendered
            .contains("yip_peer_rtt_milliseconds{peer=\"fd00::1\",transport=\"Direct UDP\"} 15"));
        assert!(rendered.contains(
            "yip_peer_fec_repair_ratio{peer=\"fd00::1\",transport=\"Direct UDP\"} 0.0500"
        ));
        assert!(!rendered.contains("yip_peer_loss_ratio"));
        assert!(!rendered.contains("Smoothed"));
    }

    /// A peer whose RTT was never measured has no RTT sample, not a 0 (#558).
    #[test]
    fn unmeasured_rtt_has_no_sample() {
        let registry = MetricsRegistry::new();
        let peer = stats(1, "established", 0, 10, 0, None, 5);
        let rendered = registry.render_prometheus(std::slice::from_ref(&peer));
        assert!(rendered.contains("# TYPE yip_peer_rtt_milliseconds gauge"));
        assert!(
            !rendered.contains("yip_peer_rtt_milliseconds{"),
            "no made-up sample: {rendered}"
        );
        let measured = stats(1, "established", 0, 10, 0, Some(3), 5);
        let rendered = registry.render_prometheus(std::slice::from_ref(&measured));
        assert!(
            rendered.contains("yip_peer_rtt_milliseconds{peer=\"::\",transport=\"Direct UDP\"} 3")
        );
    }

    #[test]
    fn test_concurrent_counter_increments() {
        use std::sync::Arc;
        let registry = Arc::new(MetricsRegistry::new());
        let mut handles = Vec::new();

        for _ in 0..10 {
            let reg = Arc::clone(&registry);
            handles.push(std::thread::spawn(move || {
                for _ in 0..100 {
                    reg.record_tx(10, 1);
                    reg.record_rx(20, 1);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let snap = registry.snapshot(&[]);
        assert_eq!(snap.traffic.tx_bytes, 10000);
        assert_eq!(snap.traffic.tx_packets, 1000);
        assert_eq!(snap.traffic.rx_bytes, 20000);
        assert_eq!(snap.traffic.rx_packets, 1000);
    }

    #[test]
    fn test_http_metrics_and_healthz_endpoint() {
        use std::io::{Read, Write};
        use std::sync::Arc;

        let registry = Arc::new(MetricsRegistry::new());
        registry.record_tx(4096, 4);

        let server = MetricsHttpServer::start(
            "127.0.0.1:0".parse().unwrap(),
            registry.clone(),
            Box::new(Vec::new),
        )
        .expect("failed to start metrics http server");

        let port = server.local_addr().port();

        // Test GET /metrics
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("Content-Type: text/plain; version=0.0.4"));
        assert!(resp.contains("yip_traffic_tx_bytes_total 4096"));

        // Test GET /healthz
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("ok"));

        server.stop();
    }

    #[test]
    fn test_http_not_found_and_method_not_allowed() {
        use std::io::{Read, Write};
        use std::sync::Arc;

        let registry = Arc::new(MetricsRegistry::new());
        let server =
            MetricsHttpServer::start("127.0.0.1:0".parse().unwrap(), registry, Box::new(Vec::new))
                .expect("failed to start server");

        let port = server.local_addr().port();

        // Test 404 on unknown route
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /notfound HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"));
        assert!(resp.ends_with("Not Found"));

        // Test 405 on POST
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed"));

        // Test HEAD on /healthz
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"HEAD /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("Content-Length: 2"));
        // HEAD must not include response body
        assert!(resp.ends_with("\r\n\r\n"));

        server.stop();
    }

    #[test]
    fn test_http_server_stop_idempotent_and_drop() {
        use std::sync::Arc;

        let registry = Arc::new(MetricsRegistry::new());
        let server = MetricsHttpServer::start(
            "127.0.0.1:0".parse().unwrap(),
            registry.clone(),
            Box::new(Vec::new),
        )
        .expect("failed to start server");

        // Idempotent stop calls
        server.stop();
        server.stop();

        // Clean drop without explicit stop
        let server2 =
            MetricsHttpServer::start("127.0.0.1:0".parse().unwrap(), registry, Box::new(Vec::new))
                .expect("failed to start server2");
        drop(server2);
    }

    #[test]
    fn test_http_metrics_with_live_peers() {
        use std::io::{Read, Write};
        use std::sync::Arc;

        let registry = Arc::new(MetricsRegistry::new());
        let peer = crate::peer_manager::PeerStats {
            public_key: [0x11; 32],
            endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            node_addr: "fd00::99".parse().unwrap(),
            state: "established".into(),
            last_activity_ms: 100,
            tx_bytes: 512,
            rx_bytes: 256,
            tx_packets: 4,
            rx_packets: 2,
            fec_recovered: 1,
            transport: "Direct UDP".into(),
            rtt_ms: Some(25.0),
            fec_ratio_pct: 10,
            cert_status: "CA valid".into(),
            alias: None,
            controller_name: None,
            allowed_ips: Vec::new(),
            path: None,
            name: None,
            name_source: None,
            name_collision: false,
        };

        let server = MetricsHttpServer::start(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Box::new(move || vec![peer.clone()]),
        )
        .expect("failed to start server");

        let port = server.local_addr().port();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("yip_peers_active 1"));
        assert!(resp
            .contains("yip_peer_tx_bytes_total{peer=\"fd00::99\",transport=\"Direct UDP\"} 512"));

        server.stop();
    }

    #[test]
    fn shard_status_merge_and_recovery_ratio() {
        use yip_proto::control::FecAdaptiveStatus;
        let mut a = ShardStatus {
            fec_symbols_tx: 1,
            fec_recovered: 2,
            fec_lost: 3,
            fec_adaptive: FecAdaptiveStatus {
                source_symbols_tx: 4,
                repair_symbols_tx: 5,
                bulk_raw_loss_pct: 6.0,
                bulk_proactive: false,
                retransmit_symbols_tx: Some(7),
                retransmits_tx: Some(8),
            },
            ..Default::default()
        };
        let b = ShardStatus {
            fec_symbols_tx: 10,
            fec_recovered: 20,
            fec_lost: 30,
            fec_adaptive: FecAdaptiveStatus {
                source_symbols_tx: 40,
                repair_symbols_tx: 50,
                bulk_raw_loss_pct: 3.0,
                bulk_proactive: true,
                retransmit_symbols_tx: Some(70),
                retransmits_tx: Some(80),
            },
            ..Default::default()
        };
        a.add(&b);
        assert_eq!(
            (a.fec_symbols_tx, a.fec_recovered, a.fec_lost),
            (11, 22, 33)
        );
        assert_eq!(
            (
                a.fec_adaptive.source_symbols_tx,
                a.fec_adaptive.repair_symbols_tx,
                a.fec_adaptive.retransmit_symbols_tx
            ),
            (44, 55, Some(77))
        );
        assert_eq!(a.fec_adaptive.retransmits_tx, Some(88));
        assert!((a.fec_adaptive.bulk_raw_loss_pct - 6.0).abs() < f32::EPSILON);
        assert!(a.fec_adaptive.bulk_proactive);
        assert_eq!(recovery_ratio(a.fec_recovered, a.fec_lost), Some(0.4));
        let reg = MetricsRegistry::new();
        reg.update_shard_status(2, b.clone());
        assert_eq!(reg.merged_shard_status(0, ShardStatus::default()), b);
        assert_eq!(
            reg.merged_shard_status(2, ShardStatus::default()),
            ShardStatus::default()
        );
    }

    /// A shard's publish stores only its report; the merge happens on read.
    #[test]
    fn peer_stats_merge_on_read() {
        let reg = MetricsRegistry::new();
        let a = stats(1, "established", 5, 0, 0, None, 0);
        let b = stats(1, "established", 7, 0, 0, None, 0);
        reg.update_shard_peer_stats(0, vec![a]);
        assert_eq!(reg.get_cached_peer_stats()[0].tx_bytes, 5);
        reg.update_shard_peer_stats(1, vec![b]);
        assert_eq!(
            reg.get_cached_peer_stats()[0].tx_bytes,
            12,
            "merged on read"
        );
        assert_eq!(reg.get_cached_peer_stats()[0].tx_bytes, 12, "and cached");
    }

    #[test]
    fn test_naming_metrics_prometheus_rendering() {
        let registry = MetricsRegistry::new();
        let initial = registry.render_prometheus(&[]);
        assert!(initial.contains("yip_naming_collisions 0"));
        assert!(initial.contains("yip_name_renames_total 0"));

        registry.set_naming_collisions(3);
        registry.record_name_rename();
        registry.record_name_rename();

        assert_eq!(registry.naming_collisions(), 3);
        assert_eq!(registry.name_renames(), 2);

        let updated = registry.render_prometheus(&[]);
        assert!(updated.contains("# TYPE yip_naming_collisions gauge\n"));
        assert!(updated.contains("yip_naming_collisions 3\n"));
        assert!(updated.contains("# TYPE yip_name_renames_total counter\n"));
        assert!(updated.contains("yip_name_renames_total 2\n"));
    }

    #[test]
    fn bad_mac1_drops_have_a_counter_of_their_own() {
        let registry = MetricsRegistry::new();
        assert!(registry
            .render_prometheus(&[])
            .contains("yip_handshake_init_bad_mac1_total 0\n"));
        registry.record_bad_mac1();
        registry.record_bad_mac1();
        assert_eq!(registry.bad_mac1_dropped(), 2);
        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("# TYPE yip_handshake_init_bad_mac1_total counter\n"));
        assert!(rendered.contains("yip_handshake_init_bad_mac1_total 2\n"));
        assert!(rendered.contains("yip_crypto_handshake_failures_total 0"));
    }

    #[test]
    fn test_dns_metrics_prometheus_rendering() {
        // Verify all DnsRcodeLabel::from_rcode_u16 arms and unique dns_query_index mapping.
        assert_eq!(DnsRcodeLabel::from_rcode_u16(0), DnsRcodeLabel::NoError);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(1), DnsRcodeLabel::FormErr);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(2), DnsRcodeLabel::ServFail);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(3), DnsRcodeLabel::NxDomain);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(4), DnsRcodeLabel::NotImp);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(5), DnsRcodeLabel::Refused);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(16), DnsRcodeLabel::BadVers);
        assert_eq!(DnsRcodeLabel::from_rcode_u16(99), DnsRcodeLabel::Other);

        let mut seen_indices = std::collections::HashSet::new();
        for rcode in DnsRcodeLabel::ALL {
            for zone in DnsZoneLabel::ALL {
                for transport in DnsTransportLabel::ALL {
                    let idx = dns_query_index(rcode, zone, transport);
                    assert!(idx < DNS_QUERY_BUCKETS);
                    assert!(
                        seen_indices.insert(idx),
                        "duplicate dns_query_index {idx} for ({rcode:?}, {zone:?}, {transport:?})"
                    );
                }
            }
        }
        assert_eq!(seen_indices.len(), DNS_QUERY_BUCKETS);

        let registry = MetricsRegistry::new();
        registry.record_dns_query(
            DnsRcodeLabel::NoError,
            DnsZoneLabel::Mesh,
            DnsTransportLabel::Udp,
        );
        registry.record_dns_query(
            DnsRcodeLabel::NxDomain,
            DnsZoneLabel::Split,
            DnsTransportLabel::Tcp,
        );
        registry.record_dns_upstream_error(DnsUpstreamErrorReason::Timeout);
        registry.record_dns_upstream_error(DnsUpstreamErrorReason::ServFail);
        registry.record_dns_upstream_error(DnsUpstreamErrorReason::Saturated);
        registry.record_dns_upstream_error(DnsUpstreamErrorReason::Io);
        registry.record_dns_upstream_latency(Duration::from_millis(20));
        registry.record_dns_upstream_latency(Duration::from_millis(200));
        // Overflow (+Inf) latency bucket so `+Inf` cumulative addition (`+=` vs `-=`) is non-zero.
        registry.record_dns_upstream_latency(Duration::from_secs(5));
        registry.record_dns_loop_prevented(0);
        registry.record_dns_loop_prevented(3);

        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("# TYPE yip_dns_queries_total counter\n"));
        assert!(rendered.contains(
            "yip_dns_queries_total{rcode=\"NOERROR\",zone=\"mesh\",transport=\"udp\"} 1\n"
        ));
        assert!(rendered.contains(
            "yip_dns_queries_total{rcode=\"NXDOMAIN\",zone=\"split\",transport=\"tcp\"} 1\n"
        ));
        // Unobserved combinations must not be emitted (kills `count > 0` -> `>= 0`).
        assert!(!rendered.contains("yip_dns_queries_total{rcode=\"REFUSED\""));
        assert!(rendered.contains("# TYPE yip_dns_upstream_errors_total counter\n"));
        assert!(rendered.contains("yip_dns_upstream_errors_total{reason=\"timeout\"} 1\n"));
        assert!(rendered.contains("yip_dns_upstream_errors_total{reason=\"servfail\"} 1\n"));
        assert!(rendered.contains("yip_dns_upstream_errors_total{reason=\"saturated\"} 1\n"));
        assert!(rendered.contains("yip_dns_upstream_errors_total{reason=\"io\"} 1\n"));
        assert!(rendered.contains("# TYPE yip_dns_upstream_latency_seconds histogram\n"));
        assert!(rendered.contains("yip_dns_upstream_latency_seconds_bucket{le=\"0.025\"} 1\n"));
        assert!(rendered.contains("yip_dns_upstream_latency_seconds_bucket{le=\"0.25\"} 2\n"));
        assert!(rendered.contains("yip_dns_upstream_latency_seconds_bucket{le=\"+Inf\"} 3\n"));
        assert!(rendered.contains("yip_dns_upstream_latency_seconds_sum 5.220000\n"));
        assert!(rendered.contains("yip_dns_upstream_latency_seconds_count 3\n"));
        assert!(rendered.contains("# TYPE yip_dns_loop_prevented_total counter\n"));
        assert!(rendered.contains("yip_dns_loop_prevented_total 3\n"));
    }

    #[test]
    fn test_mdns_metrics_prometheus_rendering() {
        let registry = MetricsRegistry::new();
        registry.record_mdns_reflected(MdnsDirectionLabel::Tx, MdnsKindLabel::Query);
        registry.record_mdns_reflected(MdnsDirectionLabel::Tx, MdnsKindLabel::Response);
        registry.record_mdns_reflected(MdnsDirectionLabel::Rx, MdnsKindLabel::Query);
        registry.record_mdns_reflected(MdnsDirectionLabel::Rx, MdnsKindLabel::Response);
        registry.record_mdns_reflected(MdnsDirectionLabel::Rx, MdnsKindLabel::Response);
        registry.record_mdns_dropped(MdnsDropReason::RateLimit);
        registry.record_mdns_dropped(MdnsDropReason::Dedupe);
        registry.record_mdns_dropped(MdnsDropReason::NotAllowlisted);
        registry.record_mdns_dropped_n(MdnsDropReason::Oversized, 2);
        registry.record_mdns_dropped(MdnsDropReason::NonLinkLocal);
        registry.record_mdns_dropped(MdnsDropReason::BadTtl);
        registry.record_mdns_dropped(MdnsDropReason::Quota);
        registry.record_mdns_goodbyes_sent(0);
        registry.record_mdns_goodbyes_sent(4);

        let rendered = registry.render_prometheus(&[]);
        assert!(rendered.contains("# TYPE yip_mdns_reflected_total counter\n"));
        assert!(rendered.contains("yip_mdns_reflected_total{dir=\"tx\",kind=\"query\"} 1\n"));
        assert!(rendered.contains("yip_mdns_reflected_total{dir=\"tx\",kind=\"response\"} 1\n"));
        assert!(rendered.contains("yip_mdns_reflected_total{dir=\"rx\",kind=\"query\"} 1\n"));
        assert!(rendered.contains("yip_mdns_reflected_total{dir=\"rx\",kind=\"response\"} 2\n"));
        assert!(rendered.contains("# TYPE yip_mdns_dropped_total counter\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"rate_limit\"} 1\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"dedupe\"} 1\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"not_allowlisted\"} 1\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"oversized\"} 2\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"non_link_local\"} 1\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"bad_ttl\"} 1\n"));
        assert!(rendered.contains("yip_mdns_dropped_total{reason=\"quota\"} 1\n"));
        assert!(rendered.contains("# TYPE yip_mdns_goodbyes_sent_total counter\n"));
        assert!(rendered.contains("yip_mdns_goodbyes_sent_total 4\n"));
    }

    #[test]
    fn shard_status_add_ors_bulk_proactive() {
        let mut a = ShardStatus::default();
        let mut b = ShardStatus::default();
        a.fec_adaptive.bulk_proactive = false;
        b.fec_adaptive.bulk_proactive = true;
        a.add(&b);
        assert!(
            a.fec_adaptive.bulk_proactive,
            "ShardStatus::add must OR bulk_proactive across shards"
        );
    }
}
