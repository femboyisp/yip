//! Opt-in mDNS / DNS-SD mesh reflector runtime, engine, and socket hygiene (#383).
//!
//! Runs on a dedicated background worker thread (`"yipd-mdns"`) with zero
//! datapath lock contention, sharing `Arc<RwLock<PeerServiceCatalog>>` read-only
//! with Track 2's `DnsHandle` for unicast DNS-SD resolution.
#![forbid(unsafe_code)]

pub mod socket;
pub mod state;

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use yip_dns::mdns::{
    deduplicate_mdns_records, encode_mdns_packet, filter_and_rewrite_response,
    is_hazardous_hostname, is_valid_mdns_name, parse_mdns_packet, rrset_fingerprint,
    sanitize_cross_mesh_query, split_response_packets, synthesize_local_name_response,
    validate_service_type, MdnsPacket, MdnsRData, MdnsRecord, PeerServiceCatalog,
    ReflectedServiceInfo, MDNS_MAX_INBOUND_TTL_SECS, MDNS_MAX_MESH_PAYLOAD,
};
use yip_membership::names::NameTable;
use yip_rendezvous::NodeId;

use crate::metrics::{MdnsDirectionLabel, MdnsDropReason, MdnsKindLabel, MetricsRegistry};

pub use socket::{
    bind_mdns_ipv4, bind_mdns_ipv6, discover_local_interfaces, is_valid_mdns_source,
    LocalInterface, MDNS_IPV4_GROUP, MDNS_IPV6_GROUP, MDNS_PORT,
};
pub use state::{
    decode_mdns_ctrl, encode_mdns_ctrl, MdnsCtrlKind, MdnsDedupeCache, MdnsInterestTable,
    MdnsPeerRateLimiter, CTRL_SUBTAG_MDNS, MDNS_DEDUPE_TTL, MDNS_INTEREST_TTL,
    MDNS_MAX_DEDUPE_ENTRIES, MDNS_MAX_INTEREST_ENTRIES, SERVICES_ENUM_TYPE,
};

/// Bounded channel capacity between `PeerManager` and the `"yipd-mdns"` worker thread.
const MDNS_CHANNEL_CAP: usize = 512;

/// Maximum UDP datagrams drained per socket per poll cycle.
const MDNS_MAX_RECV_BATCH: usize = 64;

/// Maximum mDNS UDP datagram receive buffer size (RFC 6762 §17).
const MDNS_RECV_BUF_BYTES: usize = 9000;

/// Poll interval while idle so LAN multicast packets are serviced promptly with
/// near-zero idle CPU usage.
const MDNS_WORKER_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Periodic prune cadence for the interest table and 2-second dedupe cache.
const MDNS_PRUNE_INTERVAL: Duration = Duration::from_secs(2);

/// Configuration passed to [`MdnsReflectorEngine`] / [`MdnsHandle`].
#[derive(Debug, Clone)]
pub struct MdnsReflectorConfig {
    /// Allowlisted canonical DNS-SD service types (e.g. `["_ssh._tcp"]`).
    pub services: Vec<String>,
    /// Bound local LAN interfaces for multicast membership and source validation.
    pub bound_interfaces: Vec<LocalInterface>,
    /// All local host IP addresses (for self-hosted `SRV.target` rewriting).
    pub local_host_ips: Vec<IpAddr>,
    /// This node's authenticated overlay IPv6 address.
    pub own_overlay_ipv6: Ipv6Addr,
    /// This node's optional overlay IPv4 address.
    pub own_overlay_ipv4: Option<Ipv4Addr>,
    /// This node's resolved mesh device name (collision-safe, e.g. `"desktop-2"`).
    pub resolved_node_name: String,
}

/// Outbound message from the mDNS reflector to the authenticated mesh control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsMeshOutbound {
    /// Broadcast a sanitized `CTRL_SUBTAG_MDNS(Query)` to all established peers.
    BroadcastQuery(Vec<u8>),
    /// Send a `CTRL_SUBTAG_MDNS` frame to a specific interested peer.
    SendToPeer {
        peer: NodeId,
        kind: MdnsCtrlKind,
        wire: Vec<u8>,
    },
}

/// Outbound datagram from the mDNS reflector to local LAN multicast/unicast sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsLanOutbound {
    /// Emit onto both IPv4 (`224.0.0.251:5353`) and IPv6 (`[ff02::fb]:5353`) multicast groups.
    Multicast(Vec<u8>),
    /// Reply directly to a legacy unicast querier (`sport != 5353`).
    Unicast { dst: SocketAddr, wire: Vec<u8> },
}

/// Actions produced by [`MdnsReflectorEngine`] for a single event.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MdnsReflectorActions {
    pub lan: Vec<MdnsLanOutbound>,
    pub mesh: Vec<MdnsMeshOutbound>,
}

/// Snapshot of mDNS reflector counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MdnsReflectorStats {
    pub rx_queries: u64,
    pub tx_queries: u64,
    pub rx_responses: u64,
    pub tx_responses: u64,
    pub dropped_non_link_local: u64,
    pub dropped_dedupe: u64,
    pub dropped_not_allowlisted: u64,
    pub dropped_oversized: u64,
    pub dropped_quota: u64,
    pub goodbyes_sent: u64,
}

#[derive(Debug, Default)]
struct MdnsAtomicStats {
    rx_queries: AtomicU64,
    tx_queries: AtomicU64,
    rx_responses: AtomicU64,
    tx_responses: AtomicU64,
    dropped_non_link_local: AtomicU64,
    dropped_dedupe: AtomicU64,
    dropped_not_allowlisted: AtomicU64,
    dropped_oversized: AtomicU64,
    dropped_quota: AtomicU64,
    goodbyes_sent: AtomicU64,
}

impl MdnsAtomicStats {
    fn snapshot(&self) -> MdnsReflectorStats {
        MdnsReflectorStats {
            rx_queries: self.rx_queries.load(Ordering::Relaxed),
            tx_queries: self.tx_queries.load(Ordering::Relaxed),
            rx_responses: self.rx_responses.load(Ordering::Relaxed),
            tx_responses: self.tx_responses.load(Ordering::Relaxed),
            dropped_non_link_local: self.dropped_non_link_local.load(Ordering::Relaxed),
            dropped_dedupe: self.dropped_dedupe.load(Ordering::Relaxed),
            dropped_not_allowlisted: self.dropped_not_allowlisted.load(Ordering::Relaxed),
            dropped_oversized: self.dropped_oversized.load(Ordering::Relaxed),
            dropped_quota: self.dropped_quota.load(Ordering::Relaxed),
            goodbyes_sent: self.goodbyes_sent.load(Ordering::Relaxed),
        }
    }
}

/// Runtime status summary exposed for `yipctl mdns status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsRuntimeStatus {
    pub enabled: bool,
    pub services: Vec<String>,
    pub bound_interfaces: Vec<String>,
    pub ipv4_bound: bool,
    pub ipv6_bound: bool,
    pub reflected_services: Vec<ReflectedServiceInfo>,
    pub stats: MdnsReflectorStats,
}

/// Pure, I/O-free mDNS reflector state machine (fully unit-testable without
/// root privileges or port 5353).
pub struct MdnsReflectorEngine {
    services: Vec<String>,
    bound_interfaces: Vec<LocalInterface>,
    local_host_ips: Vec<IpAddr>,
    own_overlay_ipv6: Ipv6Addr,
    own_overlay_ipv4: Option<Ipv4Addr>,
    resolved_node_name: String,
    names: Arc<NameTable>,
    catalog: Arc<RwLock<PeerServiceCatalog>>,
    interest_table: MdnsInterestTable,
    dedupe_cache: MdnsDedupeCache,
    stats: Arc<MdnsAtomicStats>,
    metrics: Option<Arc<MetricsRegistry>>,
}

impl MdnsReflectorEngine {
    /// Construct a new reflector engine backed by the shared `catalog`.
    #[must_use]
    pub fn new(
        config: MdnsReflectorConfig,
        names: Arc<NameTable>,
        catalog: Arc<RwLock<PeerServiceCatalog>>,
    ) -> Self {
        Self::with_stats_and_metrics(
            config,
            names,
            catalog,
            Arc::new(MdnsAtomicStats::default()),
            None,
        )
    }

    /// Construct a new reflector engine wired to a Prometheus [`MetricsRegistry`].
    #[must_use]
    pub fn with_metrics(
        config: MdnsReflectorConfig,
        names: Arc<NameTable>,
        catalog: Arc<RwLock<PeerServiceCatalog>>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        Self::with_stats_and_metrics(
            config,
            names,
            catalog,
            Arc::new(MdnsAtomicStats::default()),
            metrics,
        )
    }

    fn with_stats_and_metrics(
        config: MdnsReflectorConfig,
        names: Arc<NameTable>,
        catalog: Arc<RwLock<PeerServiceCatalog>>,
        stats: Arc<MdnsAtomicStats>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        Self {
            services: config.services,
            bound_interfaces: config.bound_interfaces,
            local_host_ips: config.local_host_ips,
            own_overlay_ipv6: config.own_overlay_ipv6,
            own_overlay_ipv4: config.own_overlay_ipv4,
            resolved_node_name: config.resolved_node_name,
            names,
            catalog,
            interest_table: MdnsInterestTable::new(),
            dedupe_cache: MdnsDedupeCache::new(),
            stats,
            metrics,
        }
    }

    fn record_reflected(&self, dir: MdnsDirectionLabel, kind: MdnsKindLabel) {
        match (dir, kind) {
            (MdnsDirectionLabel::Tx, MdnsKindLabel::Query) => {
                self.stats.tx_queries.fetch_add(1, Ordering::Relaxed);
            }
            (MdnsDirectionLabel::Tx, MdnsKindLabel::Response) => {
                self.stats.tx_responses.fetch_add(1, Ordering::Relaxed);
            }
            (MdnsDirectionLabel::Rx, MdnsKindLabel::Query) => {
                self.stats.rx_queries.fetch_add(1, Ordering::Relaxed);
            }
            (MdnsDirectionLabel::Rx, MdnsKindLabel::Response) => {
                self.stats.rx_responses.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(ref m) = self.metrics {
            m.record_mdns_reflected(dir, kind);
        }
    }

    fn record_dropped(&self, reason: MdnsDropReason) {
        self.record_dropped_n(reason, 1);
    }

    fn record_dropped_n(&self, reason: MdnsDropReason, count: u64) {
        if count == 0 {
            return;
        }
        match reason {
            MdnsDropReason::NonLinkLocal => {
                self.stats
                    .dropped_non_link_local
                    .fetch_add(count, Ordering::Relaxed);
            }
            MdnsDropReason::Dedupe => {
                self.stats
                    .dropped_dedupe
                    .fetch_add(count, Ordering::Relaxed);
            }
            MdnsDropReason::NotAllowlisted => {
                self.stats
                    .dropped_not_allowlisted
                    .fetch_add(count, Ordering::Relaxed);
            }
            MdnsDropReason::Oversized => {
                self.stats
                    .dropped_oversized
                    .fetch_add(count, Ordering::Relaxed);
            }
            MdnsDropReason::Quota => {
                self.stats.dropped_quota.fetch_add(count, Ordering::Relaxed);
            }
            MdnsDropReason::RateLimit | MdnsDropReason::BadTtl => {}
        }
        if let Some(ref m) = self.metrics {
            m.record_mdns_dropped_n(reason, count);
        }
    }

    fn record_goodbyes_sent(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.stats.goodbyes_sent.fetch_add(count, Ordering::Relaxed);
        if let Some(ref m) = self.metrics {
            m.record_mdns_goodbyes_sent(count);
        }
    }

    /// Update the local `NameTable` snapshot and collision-resolved local node
    /// identity whenever `PeerManager::rebuild_name_table()` runs.
    pub fn update_local_identity(
        &mut self,
        names: Arc<NameTable>,
        resolved_node_name: String,
        overlay_ipv4: Option<Ipv4Addr>,
    ) {
        self.names = names;
        self.resolved_node_name = resolved_node_name;
        self.own_overlay_ipv4 = overlay_ipv4;
    }

    /// Current counter snapshot.
    #[must_use]
    pub fn stats(&self) -> MdnsReflectorStats {
        self.stats.snapshot()
    }

    /// Shared reference to the bounded [`PeerServiceCatalog`].
    #[must_use]
    pub fn catalog(&self) -> Arc<RwLock<PeerServiceCatalog>> {
        Arc::clone(&self.catalog)
    }

    /// Prune expired entries from the 10-second interest table and 2-second dedupe cache.
    pub fn prune(&mut self, now: Instant) {
        self.interest_table.prune(now);
        self.dedupe_cache.prune(now);
    }

    /// Process a raw mDNS UDP datagram received on a local LAN socket from `src`.
    pub fn handle_lan_packet(
        &mut self,
        src: SocketAddr,
        buf: &[u8],
        now: Instant,
    ) -> MdnsReflectorActions {
        let mut actions = MdnsReflectorActions::default();

        if !is_valid_mdns_source(src, &self.bound_interfaces) {
            self.record_dropped(MdnsDropReason::NonLinkLocal);
            return actions;
        }

        let Some(pkt) = parse_mdns_packet(buf) else {
            return actions;
        };

        let legacy_unicast = src.port() != MDNS_PORT;

        if !pkt.is_response {
            // 1. `<device>.local` A/AAAA synthesis directly from `NameTable` (zero mesh chatter).
            if let Some(wire) = synthesize_local_name_response(&pkt, &self.names, legacy_unicast) {
                if legacy_unicast {
                    actions
                        .lan
                        .push(MdnsLanOutbound::Unicast { dst: src, wire });
                } else {
                    if let Some(parsed) = parse_mdns_packet(&wire) {
                        self.dedupe_cache
                            .check_and_insert(rrset_fingerprint(&parsed.answers), now);
                    }
                    actions.lan.push(MdnsLanOutbound::Multicast(wire));
                }
            }

            // 2. Allowlisted service query reflection -> broadcast to mesh peers.
            if let Some(sanitized) = sanitize_cross_mesh_query(&pkt, &self.services) {
                let fp = query_fingerprint(&sanitized);
                if self.dedupe_cache.check_and_insert(fp, now) {
                    self.record_dropped(MdnsDropReason::Dedupe);
                } else {
                    let wire = encode_mdns_packet(&sanitized, false);
                    if wire.len() <= MDNS_MAX_MESH_PAYLOAD {
                        self.record_reflected(MdnsDirectionLabel::Tx, MdnsKindLabel::Query);
                        actions.mesh.push(MdnsMeshOutbound::BroadcastQuery(wire));
                    } else {
                        self.record_dropped(MdnsDropReason::Oversized);
                    }
                }
            }
        } else {
            // Allowlisted service response reflection -> ONLY to peers with an active
            // 10-second `MdnsInterestTable` entry!
            if self.services.is_empty() {
                return actions;
            }

            let rewritten = filter_and_rewrite_response(
                &pkt,
                &self.services,
                &self.local_host_ips,
                &self.resolved_node_name,
                self.own_overlay_ipv6,
                self.own_overlay_ipv4,
            );
            if rewritten.is_empty() {
                return actions;
            }

            let service_types = extract_service_types_from_records(&rewritten);
            let mut interested_peers: BTreeSet<NodeId> = BTreeSet::new();
            for svc in &service_types {
                for peer in self.interest_table.interested_peers(svc, now) {
                    interested_peers.insert(peer);
                }
            }
            if interested_peers.is_empty() {
                return actions;
            }

            let fp = rrset_fingerprint(&rewritten);
            if self.dedupe_cache.check_and_insert(fp, now) {
                self.record_dropped(MdnsDropReason::Dedupe);
                return actions;
            }

            let (packets, oversized) = split_response_packets(&rewritten);
            if oversized > 0 {
                self.record_dropped_n(MdnsDropReason::Oversized, oversized as u64);
            }

            for peer in interested_peers {
                for wire in &packets {
                    self.record_reflected(MdnsDirectionLabel::Tx, MdnsKindLabel::Response);
                    actions.mesh.push(MdnsMeshOutbound::SendToPeer {
                        peer,
                        kind: MdnsCtrlKind::Response,
                        wire: wire.clone(),
                    });
                }
            }
        }

        actions
    }

    /// Process an authenticated `CTRL_SUBTAG_MDNS` message received from `peer`.
    pub fn handle_mesh_message(
        &mut self,
        peer: NodeId,
        kind: MdnsCtrlKind,
        wire: &[u8],
        now: Instant,
    ) -> MdnsReflectorActions {
        let mut actions = MdnsReflectorActions::default();

        let Some(pkt) = parse_mdns_packet(wire) else {
            return actions;
        };

        match kind {
            MdnsCtrlKind::Query => {
                let Some(sanitized) = sanitize_cross_mesh_query(&pkt, &self.services) else {
                    self.record_dropped(MdnsDropReason::NotAllowlisted);
                    return actions;
                };

                let out_wire = encode_mdns_packet(&sanitized, false);
                if out_wire.len() > MDNS_MAX_MESH_PAYLOAD {
                    self.record_dropped(MdnsDropReason::Oversized);
                    return actions;
                }

                for q in &sanitized.questions {
                    if let Some(svc) = extract_service_type_from_qname(&q.name) {
                        self.interest_table.record_interest(&svc, peer, now);
                    }
                }
                self.record_reflected(MdnsDirectionLabel::Rx, MdnsKindLabel::Query);
                // Record fingerprint before emitting so `IP_MULTICAST_LOOP=1` does not
                // reflect our own locally emitted query back to the mesh.
                self.dedupe_cache
                    .check_and_insert(query_fingerprint(&sanitized), now);
                actions.lan.push(MdnsLanOutbound::Multicast(out_wire));
            }
            MdnsCtrlKind::Response => {
                if !pkt.is_response {
                    return actions;
                }
                if self.services.is_empty() {
                    self.record_dropped(MdnsDropReason::NotAllowlisted);
                    return actions;
                }
                let existing_srv_targets = {
                    let guard = self
                        .catalog
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.peer_srv_targets(&peer)
                };
                let mut records = filter_inbound_peer_response(
                    &pkt,
                    &self.services,
                    peer,
                    &self.names,
                    &existing_srv_targets,
                );
                // Authorize any TTL=0 goodbye records inside a Response:
                // only records currently owned by `peer` in the catalog may be goodbyed.
                if records.iter().any(|r| r.ttl == 0) {
                    let guard = self
                        .catalog
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    records.retain(|r| r.ttl > 0 || guard.peer_owns_record(&peer, r));
                    for r in &mut records {
                        if r.ttl == 0 {
                            r.cache_flush = false;
                        }
                    }
                }
                if records.is_empty() {
                    self.record_dropped(MdnsDropReason::NotAllowlisted);
                    return actions;
                }

                let ingest_res = {
                    let mut guard = self
                        .catalog
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.ingest_peer_records(peer, &records)
                };
                if ingest_res.is_err() {
                    self.record_dropped(MdnsDropReason::Quota);
                    return actions;
                }

                self.record_reflected(MdnsDirectionLabel::Rx, MdnsKindLabel::Response);
                // Suppress LAN emission for any TTL=0 goodbye record still owned by another peer.
                let emit_records: Vec<MdnsRecord> = if records.iter().any(|r| r.ttl == 0) {
                    let guard = self
                        .catalog
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    records
                        .into_iter()
                        .filter(|r| r.ttl > 0 || !guard.any_other_peer_owns_record(&peer, r))
                        .collect()
                } else {
                    records
                };
                if emit_records.is_empty() {
                    return actions;
                }

                self.dedupe_cache
                    .check_and_insert(rrset_fingerprint(&emit_records), now);

                let (packets, oversized) = split_response_packets(&emit_records);
                if oversized > 0 {
                    self.record_dropped_n(MdnsDropReason::Oversized, oversized as u64);
                }
                for pkt_wire in packets {
                    if let Some(parsed) = parse_mdns_packet(&pkt_wire) {
                        self.dedupe_cache
                            .check_and_insert(rrset_fingerprint(&parsed.answers), now);
                    }
                    actions.lan.push(MdnsLanOutbound::Multicast(pkt_wire));
                }
            }
            MdnsCtrlKind::Goodbye => {
                if !pkt.is_response {
                    return actions;
                }
                if self.services.is_empty() {
                    self.record_dropped(MdnsDropReason::NotAllowlisted);
                    return actions;
                }
                let existing_srv_targets = {
                    let guard = self
                        .catalog
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.peer_srv_targets(&peer)
                };
                let mut records: Vec<MdnsRecord> = filter_inbound_peer_response(
                    &pkt,
                    &self.services,
                    peer,
                    &self.names,
                    &existing_srv_targets,
                )
                .into_iter()
                .filter(|r| !matches!(r.rdata, MdnsRData::Nsec { .. }))
                .map(|mut r| {
                    r.ttl = 0;
                    r.cache_flush = false;
                    r
                })
                .collect();
                // Reject Goodbye records not currently owned by `peer` in the catalog.
                {
                    let guard = self
                        .catalog
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    records.retain(|r| guard.peer_owns_record(&peer, r));
                }
                if records.is_empty() {
                    self.record_dropped(MdnsDropReason::NotAllowlisted);
                    return actions;
                }

                {
                    let mut guard = self
                        .catalog
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let _ = guard.ingest_peer_records(peer, &records);
                }
                {
                    let guard = self
                        .catalog
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    records.retain(|r| !guard.any_other_peer_owns_record(&peer, r));
                }
                if records.is_empty() {
                    return actions;
                }

                self.dedupe_cache
                    .check_and_insert(rrset_fingerprint(&records), now);
                let (packets, oversized) = split_response_packets(&records);
                if oversized > 0 {
                    self.record_dropped_n(MdnsDropReason::Oversized, oversized as u64);
                }
                for pkt_wire in packets {
                    if let Some(parsed) = parse_mdns_packet(&pkt_wire) {
                        self.dedupe_cache
                            .check_and_insert(rrset_fingerprint(&parsed.answers), now);
                    }
                    self.record_goodbyes_sent(1);
                    actions.lan.push(MdnsLanOutbound::Multicast(pkt_wire));
                }
            }
        }

        actions
    }

    /// Evict a disconnected/expired/revoked peer from the interest table and
    /// service catalog, returning RFC 6762 `TTL = 0` goodbye packets for LAN emission.
    pub fn handle_peer_evicted(&mut self, peer: NodeId, now: Instant) -> MdnsReflectorActions {
        let mut actions = MdnsReflectorActions::default();
        self.interest_table.remove_peer(&peer);

        let goodbyes: Vec<MdnsRecord> = {
            let mut guard = self
                .catalog
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let evicted = guard.evict_peer(&peer);
            evicted
                .into_iter()
                .filter(|r| !guard.any_other_peer_owns_record(&peer, r))
                .collect()
        };
        if goodbyes.is_empty() {
            return actions;
        }

        self.dedupe_cache
            .check_and_insert(rrset_fingerprint(&goodbyes), now);
        let (packets, oversized) = split_response_packets(&goodbyes);
        if oversized > 0 {
            self.record_dropped_n(MdnsDropReason::Oversized, oversized as u64);
        }
        for wire in packets {
            if let Some(parsed) = parse_mdns_packet(&wire) {
                self.dedupe_cache
                    .check_and_insert(rrset_fingerprint(&parsed.answers), now);
            }
            self.record_goodbyes_sent(1);
            actions.lan.push(MdnsLanOutbound::Multicast(wire));
        }

        actions
    }

    /// Evict every cached peer on shutdown and return all `TTL = 0` goodbye packets.
    pub fn shutdown_goodbyes(&mut self) -> Vec<Vec<u8>> {
        let all_goodbyes = {
            let mut guard = self
                .catalog
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.evict_all()
        };
        self.interest_table = MdnsInterestTable::new();

        if all_goodbyes.is_empty() {
            return Vec::new();
        }

        let (packets, oversized) = split_response_packets(&all_goodbyes);
        if oversized > 0 {
            self.record_dropped_n(MdnsDropReason::Oversized, oversized as u64);
        }
        self.record_goodbyes_sent(packets.len() as u64);
        packets
    }
}

enum WorkerMsg {
    MeshInbound {
        peer: NodeId,
        kind: MdnsCtrlKind,
        wire: Vec<u8>,
    },
    PeerEvicted(NodeId),
    UpdateIdentity {
        names: Arc<NameTable>,
        resolved_node_name: String,
        overlay_ipv4: Option<Ipv4Addr>,
    },
    Shutdown,
}

/// Handle to the dedicated background `"yipd-mdns"` reflector thread.
///
/// Shares `Arc<RwLock<PeerServiceCatalog>>` read-only with Track 2's `DnsHandle`
/// and communicates with `PeerManager` strictly via non-blocking bounded channels
/// (zero datapath lock contention).
pub struct MdnsHandle {
    services: Vec<String>,
    bound_interface_names: Vec<String>,
    catalog: Arc<RwLock<PeerServiceCatalog>>,
    stats: Arc<MdnsAtomicStats>,
    ipv4_bound: Arc<AtomicBool>,
    ipv6_bound: Arc<AtomicBool>,
    to_worker: mpsc::SyncSender<WorkerMsg>,
    from_worker: Mutex<mpsc::Receiver<MdnsMeshOutbound>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for MdnsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MdnsHandle")
            .field("services", &self.services)
            .field("bound_interfaces", &self.bound_interface_names)
            .field("ipv4_bound", &self.ipv4_bound.load(Ordering::Relaxed))
            .field("ipv6_bound", &self.ipv6_bound.load(Ordering::Relaxed))
            .finish()
    }
}

impl MdnsHandle {
    /// Start the dedicated `"yipd-mdns"` reflector worker thread.
    ///
    /// Fail-soft: if binding port 5353 fails (e.g. `EADDRINUSE`), an actionable
    /// diagnostic is logged and the handle remains active for mesh catalog
    /// synchronization and Track 2 unicast DNS-SD.
    #[must_use]
    pub fn start(config: MdnsReflectorConfig, names: Arc<NameTable>) -> Self {
        Self::start_with_metrics(config, names, None)
    }

    /// Start the dedicated `"yipd-mdns"` reflector worker thread wired to a
    /// Prometheus [`MetricsRegistry`].
    #[must_use]
    pub fn start_with_metrics(
        config: MdnsReflectorConfig,
        names: Arc<NameTable>,
        metrics: Option<Arc<MetricsRegistry>>,
    ) -> Self {
        let services = config.services.clone();
        let bound_interface_names: Vec<String> = config
            .bound_interfaces
            .iter()
            .map(|i| i.name.clone())
            .collect();
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let stats = Arc::new(MdnsAtomicStats::default());
        let ipv4_bound = Arc::new(AtomicBool::new(false));
        let ipv6_bound = Arc::new(AtomicBool::new(false));

        let (to_worker_tx, to_worker_rx) = mpsc::sync_channel::<WorkerMsg>(MDNS_CHANNEL_CAP);
        let (from_worker_tx, from_worker_rx) =
            mpsc::sync_channel::<MdnsMeshOutbound>(MDNS_CHANNEL_CAP);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);

        let cat_for_thread = Arc::clone(&catalog);
        let stats_for_thread = Arc::clone(&stats);
        let v4_flag = Arc::clone(&ipv4_bound);
        let v6_flag = Arc::clone(&ipv6_bound);

        let thread = std::thread::Builder::new()
            .name("yipd-mdns".to_owned())
            .spawn(move || {
                let v4_sock = bind_mdns_ipv4(&config.bound_interfaces);
                let v6_sock = bind_mdns_ipv6(&config.bound_interfaces);
                v4_flag.store(v4_sock.is_some(), Ordering::Relaxed);
                v6_flag.store(v6_sock.is_some(), Ordering::Relaxed);
                let _ = ready_tx.send(());

                let mut engine = MdnsReflectorEngine::with_stats_and_metrics(
                    config,
                    names,
                    cat_for_thread,
                    stats_for_thread,
                    metrics,
                );
                run_worker_loop(
                    &mut engine,
                    v4_sock.as_ref(),
                    v6_sock.as_ref(),
                    &to_worker_rx,
                    &from_worker_tx,
                );
            })
            .ok();

        if thread.is_some() {
            let _ = ready_rx.recv();
        }

        Self {
            services,
            bound_interface_names,
            catalog,
            stats,
            ipv4_bound,
            ipv6_bound,
            to_worker: to_worker_tx,
            from_worker: Mutex::new(from_worker_rx),
            thread: Mutex::new(thread),
        }
    }

    /// Return the shared [`PeerServiceCatalog`] for Track 2's `DnsHandle` unicast DNS-SD.
    #[must_use]
    pub fn catalog(&self) -> Arc<RwLock<PeerServiceCatalog>> {
        Arc::clone(&self.catalog)
    }

    /// Non-blocking enqueue of an authenticated inbound `CTRL_SUBTAG_MDNS` frame.
    pub fn enqueue_mesh_inbound(&self, peer: NodeId, kind: MdnsCtrlKind, wire: Vec<u8>) {
        let _ = self
            .to_worker
            .try_send(WorkerMsg::MeshInbound { peer, kind, wire });
    }

    /// Non-blocking notification that `peer` disconnected, expired, or was revoked.
    pub fn notify_peer_evicted(&self, peer: NodeId) {
        let _ = self.to_worker.try_send(WorkerMsg::PeerEvicted(peer));
    }

    /// Non-blocking update of the local `NameTable` snapshot and collision-resolved
    /// node identity.
    pub fn update_local_identity(
        &self,
        names: Arc<NameTable>,
        resolved_node_name: String,
        overlay_ipv4: Option<Ipv4Addr>,
    ) {
        let _ = self.to_worker.try_send(WorkerMsg::UpdateIdentity {
            names,
            resolved_node_name,
            overlay_ipv4,
        });
    }

    /// Non-blocking pop of an outbound mesh frame produced by the reflector worker.
    #[must_use]
    pub fn try_recv_mesh_outbound(&self) -> Option<MdnsMeshOutbound> {
        self.from_worker
            .lock()
            .ok()
            .and_then(|rx| rx.try_recv().ok())
    }

    /// Return a live runtime status snapshot for `yipctl mdns status`.
    #[must_use]
    pub fn status(&self) -> MdnsRuntimeStatus {
        let reflected_services = self
            .catalog
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .list_services();
        MdnsRuntimeStatus {
            enabled: true,
            services: self.services.clone(),
            bound_interfaces: self.bound_interface_names.clone(),
            ipv4_bound: self.ipv4_bound.load(Ordering::Relaxed),
            ipv6_bound: self.ipv6_bound.load(Ordering::Relaxed),
            reflected_services,
            stats: self.stats.snapshot(),
        }
    }

    /// Gracefully shut down the reflector thread, emitting `TTL = 0` goodbyes for
    /// all reflected peer records before exiting.
    pub fn shutdown(&self) {
        let _ = self.to_worker.send(WorkerMsg::Shutdown);
        if let Ok(mut guard) = self.thread.lock() {
            if let Some(join) = guard.take() {
                let _ = join.join();
            }
        }
    }
}

impl Drop for MdnsHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_worker_loop(
    engine: &mut MdnsReflectorEngine,
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
    to_worker: &mpsc::Receiver<WorkerMsg>,
    from_worker: &mpsc::SyncSender<MdnsMeshOutbound>,
) {
    let mut recv_buf = vec![0u8; MDNS_RECV_BUF_BYTES];
    let mut last_prune = Instant::now();

    loop {
        // 1. Wait briefly for mesh/control messages (wakes immediately on mesh activity).
        match to_worker.recv_timeout(MDNS_WORKER_POLL_INTERVAL) {
            Ok(msg) => {
                if handle_worker_msg(engine, msg, v4_sock, v6_sock, from_worker) {
                    return;
                }
                while let Ok(next) = to_worker.try_recv() {
                    if handle_worker_msg(engine, next, v4_sock, v6_sock, from_worker) {
                        return;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                emit_shutdown_goodbyes(engine, v4_sock, v6_sock);
                return;
            }
        }

        // 2. Drain ready LAN mDNS packets (non-blocking) on IPv4 and IPv6 sockets.
        let now = Instant::now();
        if let Some(sock) = v4_sock {
            drain_lan_socket(
                sock,
                &mut recv_buf,
                engine,
                v4_sock,
                v6_sock,
                from_worker,
                now,
            );
        }
        if let Some(sock) = v6_sock {
            drain_lan_socket(
                sock,
                &mut recv_buf,
                engine,
                v4_sock,
                v6_sock,
                from_worker,
                now,
            );
        }

        // 3. Periodically prune expired interest & dedupe entries.
        if now.duration_since(last_prune) >= MDNS_PRUNE_INTERVAL {
            engine.prune(now);
            last_prune = now;
        }
    }
}

fn handle_worker_msg(
    engine: &mut MdnsReflectorEngine,
    msg: WorkerMsg,
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
    from_worker: &mpsc::SyncSender<MdnsMeshOutbound>,
) -> bool {
    match msg {
        WorkerMsg::MeshInbound { peer, kind, wire } => {
            let actions = engine.handle_mesh_message(peer, kind, &wire, Instant::now());
            dispatch_actions(
                actions,
                v4_sock,
                v6_sock,
                &engine.bound_interfaces,
                from_worker,
            );
            false
        }
        WorkerMsg::PeerEvicted(peer) => {
            let actions = engine.handle_peer_evicted(peer, Instant::now());
            dispatch_actions(
                actions,
                v4_sock,
                v6_sock,
                &engine.bound_interfaces,
                from_worker,
            );
            false
        }
        WorkerMsg::UpdateIdentity {
            names,
            resolved_node_name,
            overlay_ipv4,
        } => {
            engine.update_local_identity(names, resolved_node_name, overlay_ipv4);
            false
        }
        WorkerMsg::Shutdown => {
            emit_shutdown_goodbyes(engine, v4_sock, v6_sock);
            true
        }
    }
}

fn drain_lan_socket(
    sock: &UdpSocket,
    buf: &mut [u8],
    engine: &mut MdnsReflectorEngine,
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
    from_worker: &mpsc::SyncSender<MdnsMeshOutbound>,
    now: Instant,
) {
    for _ in 0..MDNS_MAX_RECV_BATCH {
        match sock.recv_from(buf) {
            Ok((len, src)) => {
                let actions = engine.handle_lan_packet(src, &buf[..len], now);
                dispatch_actions(
                    actions,
                    v4_sock,
                    v6_sock,
                    &engine.bound_interfaces,
                    from_worker,
                );
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

fn dispatch_actions(
    actions: MdnsReflectorActions,
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
    bound_interfaces: &[LocalInterface],
    from_worker: &mpsc::SyncSender<MdnsMeshOutbound>,
) {
    for lan in actions.lan {
        emit_lan_outbound(&lan, v4_sock, v6_sock, bound_interfaces);
    }
    for mesh in actions.mesh {
        let _ = from_worker.try_send(mesh);
    }
}

fn emit_shutdown_goodbyes(
    engine: &mut MdnsReflectorEngine,
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
) {
    let goodbyes = engine.shutdown_goodbyes();
    for wire in goodbyes {
        emit_lan_outbound(
            &MdnsLanOutbound::Multicast(wire),
            v4_sock,
            v6_sock,
            &engine.bound_interfaces,
        );
    }
}

fn emit_lan_outbound(
    out: &MdnsLanOutbound,
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
    bound_interfaces: &[LocalInterface],
) {
    match out {
        MdnsLanOutbound::Multicast(wire) => {
            if let Some(sock) = v4_sock {
                socket::send_multicast_v4(sock, wire, bound_interfaces);
            }
            if let Some(sock) = v6_sock {
                socket::send_multicast_v6(sock, wire, bound_interfaces);
            }
        }
        MdnsLanOutbound::Unicast { dst, wire } => match dst {
            SocketAddr::V4(_) => {
                if let Some(sock) = v4_sock {
                    let _ = sock.send_to(wire, *dst);
                }
            }
            SocketAddr::V6(_) => {
                if let Some(sock) = v6_sock {
                    let _ = sock.send_to(wire, *dst);
                }
            }
        },
    }
}

/// Compute a deterministic 32-byte fingerprint for a sanitized mDNS query.
fn query_fingerprint(pkt: &MdnsPacket) -> [u8; 32] {
    let mut keys: Vec<(String, u16)> = pkt
        .questions
        .iter()
        .map(|q| (q.name.trim_end_matches('.').to_ascii_lowercase(), q.qtype))
        .collect();
    keys.sort();
    keys.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"yip-mdns-query-v1\0");
    for (name, qtype) in keys {
        hasher.update(&(name.len() as u32).to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update(&qtype.to_be_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Extract the canonical DNS-SD service type (or `_services._dns-sd._udp`) from a
/// `.local` query name (`_ssh._tcp.local`, `inst._ssh._tcp.local`, or
/// `_services._dns-sd._udp.local`).
fn extract_service_type_from_qname(raw: &str) -> Option<String> {
    let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = norm.strip_suffix(".local").unwrap_or(&norm);
    if base == SERVICES_ENUM_TYPE {
        return Some(SERVICES_ENUM_TYPE.to_owned());
    }
    if let Ok(svc) = validate_service_type(base) {
        return Some(svc);
    }
    // Check `<instance>.<_service>._(tcp|udp)`.
    let labels: Vec<&str> = base.split('.').collect();
    if labels.len() >= 3 {
        let candidate = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if let Ok(svc) = validate_service_type(&candidate) {
            return Some(svc);
        }
    }
    None
}

/// Filter and authenticate an inbound `CTRL_SUBTAG_MDNS(Response)` from `peer`:
/// 1. Enforces the receiver's `allowlist` on `PTR`, `SRV`, and `TXT` records,
///    and keeps only `A`/`AAAA` records referenced by an allowlisted `SRV.target`.
/// 2. Strips any `fe80::/10` link-local IPv6 address.
/// 3. For any `A`/`AAAA` whose owner name is `<device>.local` present in `names`:
///    - Drops it if `entry.node_id != peer` (prevents `.local` name poisoning).
///    - If `entry.node_id == peer`, requires `AAAA == entry.ipv6` and
///      `A == entry.ipv4` (when `Some`), dropping mismatched IP claims.
fn filter_inbound_peer_response(
    pkt: &MdnsPacket,
    allowlist: &[String],
    peer: NodeId,
    names: &NameTable,
    existing_srv_targets: &[String],
) -> Vec<MdnsRecord> {
    if !pkt.is_response || allowlist.is_empty() {
        return Vec::new();
    }

    let allowed_locals: Vec<String> = allowlist
        .iter()
        .filter_map(|raw| validate_service_type(raw).ok())
        .map(|svc| format!("{svc}.local"))
        .collect();
    if allowed_locals.is_empty() {
        return Vec::new();
    }

    let enum_local = format!("{SERVICES_ENUM_TYPE}.local");
    let all_records: Vec<&MdnsRecord> = pkt.answers.iter().chain(pkt.additionals.iter()).collect();
    let mut kept: Vec<MdnsRecord> = Vec::new();
    let mut srv_targets: BTreeSet<String> = existing_srv_targets
        .iter()
        .map(|t| t.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();

    for rec in &all_records {
        if !is_valid_mdns_name(&rec.name) {
            continue;
        }
        let owner_norm = rec.name.trim().trim_end_matches('.').to_ascii_lowercase();
        match &rec.rdata {
            MdnsRData::Ptr(target) => {
                if !is_valid_mdns_name(target) {
                    continue;
                }
                let target_norm = target.trim().trim_end_matches('.').to_ascii_lowercase();
                let is_enum_ptr = owner_norm == enum_local && allowed_locals.contains(&target_norm);
                let is_service_ptr = allowed_locals.contains(&owner_norm);
                if is_enum_ptr || is_service_ptr {
                    let mut cloned = (*rec).clone();
                    cloned.cache_flush = false;
                    cloned.ttl = cloned.ttl.min(MDNS_MAX_INBOUND_TTL_SECS);
                    kept.push(cloned);
                }
            }
            MdnsRData::Txt(_) => {
                if is_instance_of_any_service(&owner_norm, &allowed_locals) {
                    let mut cloned = (*rec).clone();
                    cloned.cache_flush = false;
                    cloned.ttl = cloned.ttl.min(MDNS_MAX_INBOUND_TTL_SECS);
                    kept.push(cloned);
                }
            }
            MdnsRData::Srv { target, .. } => {
                if !is_valid_mdns_name(target) || is_hazardous_hostname(target) {
                    continue;
                }
                let target_norm = target.trim().trim_end_matches('.').to_ascii_lowercase();
                if !target_norm.ends_with(".local") {
                    continue;
                }
                if is_instance_of_any_service(&owner_norm, &allowed_locals) {
                    let mut cloned = (*rec).clone();
                    cloned.cache_flush = false;
                    cloned.ttl = cloned.ttl.min(MDNS_MAX_INBOUND_TTL_SECS);
                    kept.push(cloned);
                }
            }
            MdnsRData::A(_) | MdnsRData::Aaaa(_) | MdnsRData::Nsec { .. } => {}
        }
    }

    // Deduplicate Pass 1 non-address records before collecting SRV targets so
    // dropped duplicate SRVs cannot sneak orphaned A/AAAA records into Pass 2.
    kept = deduplicate_mdns_records(&kept);
    for rec in &kept {
        if let MdnsRData::Srv { target, .. } = &rec.rdata {
            srv_targets.insert(target.trim().trim_end_matches('.').to_ascii_lowercase());
        }
    }

    for rec in &all_records {
        if !is_valid_mdns_name(&rec.name) {
            continue;
        }
        let owner_norm = rec.name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !owner_norm.ends_with(".local")
            || !srv_targets.contains(&owner_norm)
            || is_hazardous_hostname(&owner_norm)
        {
            continue;
        }
        match rec.rdata {
            MdnsRData::A(v4)
                if v4.is_unspecified()
                    || v4.is_loopback()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local() =>
            {
                continue;
            }
            MdnsRData::Aaaa(v6)
                if v6.is_unicast_link_local()
                    || v6.is_unspecified()
                    || v6.is_loopback()
                    || v6.is_multicast()
                    || v6.to_ipv4_mapped().is_some() =>
            {
                continue;
            }
            MdnsRData::A(_) | MdnsRData::Aaaa(_) => {}
            _ => continue,
        }
        if let Some(device) = owner_norm.strip_suffix(".local") {
            if let Some(entry) = names.by_name(device) {
                if entry.node_id != peer {
                    continue;
                }
                match rec.rdata {
                    MdnsRData::Aaaa(v6) if v6 == entry.ipv6 => {
                        let mut cloned = (*rec).clone();
                        cloned.ttl = cloned.ttl.min(MDNS_MAX_INBOUND_TTL_SECS);
                        kept.push(cloned);
                    }
                    MdnsRData::A(v4) if entry.ipv4 == Some(v4) => {
                        let mut cloned = (*rec).clone();
                        cloned.ttl = cloned.ttl.min(MDNS_MAX_INBOUND_TTL_SECS);
                        kept.push(cloned);
                    }
                    _ => {}
                }
                continue;
            }
        }
        // Non-NameTable LAN-behind-node A/AAAA: cap TTL and strip cache_flush so
        // remote peers cannot flush existing LAN host records.
        let mut cloned = (*rec).clone();
        cloned.cache_flush = false;
        cloned.ttl = cloned.ttl.min(MDNS_MAX_INBOUND_TTL_SECS);
        kept.push(cloned);
    }

    deduplicate_mdns_records(&kept)
}

fn is_instance_of_any_service(owner_norm: &str, allowed_locals: &[String]) -> bool {
    allowed_locals.iter().any(|svc_local| {
        owner_norm
            .strip_suffix(&format!(".{svc_local}"))
            .is_some_and(|prefix| !prefix.is_empty())
    })
}

/// Extract all canonical DNS-SD service types represented in a slice of mDNS records.
fn extract_service_types_from_records(records: &[MdnsRecord]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for rec in records {
        match &rec.rdata {
            MdnsRData::Ptr(target) => {
                let owner_norm = rec.name.trim_end_matches('.').to_ascii_lowercase();
                if owner_norm == format!("{SERVICES_ENUM_TYPE}.local") {
                    if let Some(svc) = extract_service_type_from_qname(target) {
                        out.insert(svc);
                    }
                } else if let Some(svc) = extract_service_type_from_qname(&rec.name) {
                    out.insert(svc);
                }
            }
            MdnsRData::Srv { .. } | MdnsRData::Txt(_) => {
                if let Some(svc) = extract_service_type_from_qname(&rec.name) {
                    out.insert(svc);
                }
            }
            MdnsRData::A(_) | MdnsRData::Aaaa(_) | MdnsRData::Nsec { .. } => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket as TokioUdpSocket;
    use yip_dns::mdns::{MdnsQuestion, MDNS_CACHE_FLUSH_BIT};
    use yip_dns::split::SplitDnsTable;
    use yip_dns::wire::{parse_query, QType};
    use yip_membership::names::{NameClaim, NameSource};

    /// Each kind of address that means something else on the receiver's link is
    /// left out by itself.
    #[test]
    fn a_peer_response_keeps_only_addresses_of_hosts() {
        let peer: NodeId = [0xBB; 16];
        let names = NameTable::default();
        let record = |name: &str, rdata: MdnsRData| MdnsRecord {
            name: name.into(),
            rtype: rdata.rtype(),
            class: 1,
            cache_flush: false,
            ttl: 120,
            rdata,
        };
        let kept = |ip: &str| {
            let address = match ip.parse().unwrap() {
                IpAddr::V4(v4) => MdnsRData::A(v4),
                IpAddr::V6(v6) => MdnsRData::Aaaa(v6),
            };
            let target = "printer.local".to_owned();
            let srv = MdnsRData::Srv {
                priority: 0,
                weight: 0,
                port: 80,
                target,
            };
            let pkt = MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    record("p._http._tcp.local", srv),
                    record("printer.local", address.clone()),
                ],
                additionals: Vec::new(),
            };
            let out = filter_inbound_peer_response(&pkt, &["_http._tcp".into()], peer, &names, &[]);
            out.iter().any(|r| r.rdata == address)
        };
        for ip in ["192.168.50.7", "2001:db8::7", "fd00::7"] {
            assert!(kept(ip), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "169.254.1.1",
            "::",
            "::1",
            "ff02::fb",
            "fe80::1",
            "::ffff:192.168.50.7",
        ] {
            assert!(!kept(ip), "{ip}");
        }
    }

    fn test_ifaces() -> Vec<LocalInterface> {
        vec![LocalInterface {
            name: "eth0".to_owned(),
            ipv4: Some((
                Ipv4Addr::new(192, 168, 50, 10),
                Ipv4Addr::new(255, 255, 255, 0),
            )),
            ipv6_link_local: Some("fe80::10".parse().unwrap()),
            index: 2,
        }]
    }

    fn test_name_table(
        peer_b_id: NodeId,
        peer_b_v6: Ipv6Addr,
        peer_b_v4: Ipv4Addr,
    ) -> Arc<NameTable> {
        Arc::new(NameTable::build(vec![
            NameClaim {
                node_id: [0x01u8; 16],
                base_name: "desktop".to_owned(),
                is_ca_pinned: true,
                first_issued_at: 100,
                source: NameSource::CaPinned,
                ipv6: "fd12:3456:789a::1".parse().unwrap(),
                ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
            },
            NameClaim {
                node_id: peer_b_id,
                base_name: "desktop".to_owned(),
                is_ca_pinned: false,
                first_issued_at: 200,
                source: NameSource::GossipHint,
                ipv6: peer_b_v6,
                ipv4: Some(peer_b_v4),
            },
        ]))
    }

    fn build_dns_query_wire(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        for label in qname.trim_end_matches('.').split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf
    }

    #[test]
    fn full_in_memory_reflector_pipeline_and_unicast_dns_sd_bridge() {
        let peer_a_id: NodeId = [0xAAu8; 16];
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_c_id: NodeId = [0xCCu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        assert_eq!(names.by_node(&peer_b_id).unwrap().name, "desktop-2");

        let catalog_a = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine_a = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog_a),
        );

        let catalog_b = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine_b = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 20))],
                own_overlay_ipv6: peer_b_v6,
                own_overlay_ipv4: Some(peer_b_v4),
                resolved_node_name: "desktop-2".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog_b),
        );

        let t0 = Instant::now();
        let lan_src_a: SocketAddr = "192.168.50.99:5353".parse().unwrap();
        let wan_src: SocketAddr = "8.8.8.8:5353".parse().unwrap();

        // 1. Avahi #203: remote WAN query is silently dropped.
        let local_name_q = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![MdnsQuestion {
                    name: "desktop-2.local".to_owned(),
                    qtype: QType::Aaaa.to_u16(),
                    qclass: 1,
                    qu: false,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );
        let wan_actions = engine_a.handle_lan_packet(wan_src, &local_name_q, t0);
        assert!(wan_actions.lan.is_empty() && wan_actions.mesh.is_empty());
        assert_eq!(engine_a.stats().dropped_non_link_local, 1);

        // 2. `<device>.local` synthesis on Node A (zero mesh chatter, 0x8000 set on multicast).
        let local_actions = engine_a.handle_lan_packet(lan_src_a, &local_name_q, t0);
        assert!(local_actions.mesh.is_empty());
        assert_eq!(local_actions.lan.len(), 1);
        let MdnsLanOutbound::Multicast(ref resp_wire) = local_actions.lan[0] else {
            panic!("expected multicast response");
        };
        let parsed_local = parse_mdns_packet(resp_wire).unwrap();
        assert_eq!(parsed_local.answers.len(), 1);
        assert_eq!(parsed_local.answers[0].name, "desktop-2.local");
        assert!(parsed_local.answers[0].cache_flush);
        assert_eq!(parsed_local.answers[0].rdata, MdnsRData::Aaaa(peer_b_v6));

        // Legacy unicast (`sport != 5353`) clears 0x8000 and replies unicast.
        let legacy_src: SocketAddr = "192.168.50.99:44444".parse().unwrap();
        let legacy_actions = engine_a.handle_lan_packet(legacy_src, &local_name_q, t0);
        let MdnsLanOutbound::Unicast { dst, wire } = &legacy_actions.lan[0] else {
            panic!("expected unicast reply for sport != 5353");
        };
        assert_eq!(*dst, legacy_src);
        let parsed_legacy = parse_mdns_packet(wire).unwrap();
        assert!(!parsed_legacy.answers[0].cache_flush);

        // 3. Cross-mesh service query on Node A -> BroadcastQuery -> Node B records interest for Peer A ONLY.
        let ssh_query = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![MdnsQuestion {
                    name: "_ssh._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: 1,
                    qu: true,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );
        let q_actions_a = engine_a.handle_lan_packet(lan_src_a, &ssh_query, t0);
        assert_eq!(q_actions_a.mesh.len(), 1);
        let MdnsMeshOutbound::BroadcastQuery(ref mesh_q_wire) = q_actions_a.mesh[0] else {
            panic!("expected BroadcastQuery");
        };
        let parsed_mesh_q = parse_mdns_packet(mesh_q_wire).unwrap();
        assert!(!parsed_mesh_q.questions[0].qu, "QU bit must be cleared");

        // Node B receives Peer A's query -> emits QM multicast locally & records interest for Peer A.
        let b_rx_q = engine_b.handle_mesh_message(peer_a_id, MdnsCtrlKind::Query, mesh_q_wire, t0);
        assert_eq!(b_rx_q.lan.len(), 1);
        assert!(b_rx_q.mesh.is_empty());

        // 4. Node B's LAN responds with self-hosted `_ssh._tcp` (plus un-allowlisted `_printer._tcp`).
        // Response must be rewritten to `desktop-2.local` + overlay IPs and sent ONLY to Peer A (NOT Peer C!).
        let lan_resp_b = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Ptr("host-b._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "_printer._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Ptr("hp._printer._tcp.local".to_owned()),
                    },
                ],
                additionals: vec![
                    MdnsRecord {
                        name: "host-b._ssh._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 22,
                            target: "desktop.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "desktop.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 20)),
                    },
                ],
            },
            false,
        );
        let b_lan_src: SocketAddr = "192.168.50.20:5353".parse().unwrap();
        let b_resp_actions =
            engine_b.handle_lan_packet(b_lan_src, &lan_resp_b, t0 + Duration::from_millis(50));
        assert_eq!(b_resp_actions.mesh.len(), 1);
        let MdnsMeshOutbound::SendToPeer {
            peer: target_peer,
            kind: MdnsCtrlKind::Response,
            wire: ref reflected_wire,
        } = b_resp_actions.mesh[0]
        else {
            panic!("expected SendToPeer Response");
        };
        assert_eq!(target_peer, peer_a_id);
        assert_ne!(target_peer, peer_c_id);

        // Verify collision-safe rewrite: SRV.target == desktop-2.local and _printer._tcp stripped.
        let reflected_pkt = parse_mdns_packet(reflected_wire).unwrap();
        assert!(!reflected_pkt
            .answers
            .iter()
            .any(|r| r.name.contains("_printer")));
        assert!(reflected_pkt.answers.iter().any(|r| matches!(
            &r.rdata,
            MdnsRData::Srv { port: 22, target, .. } if target == "desktop-2.local"
        )));

        // 5. Node A ingests Peer B's Response -> populates PeerServiceCatalog + emits locally.
        let a_rx_resp = engine_a.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            reflected_wire,
            t0 + Duration::from_millis(100),
        );
        assert_eq!(a_rx_resp.lan.len(), 1);

        // Verify IP_MULTICAST_LOOP=1 dedupe: even when another peer (Peer C) has
        // active interest on Node A, feeding Node A's own emitted packet back does
        // not loop and is dropped by the 2-second dedupe cache!
        let _ = engine_a.handle_mesh_message(
            peer_c_id,
            MdnsCtrlKind::Query,
            mesh_q_wire,
            t0 + Duration::from_millis(110),
        );
        let MdnsLanOutbound::Multicast(ref looped_wire) = a_rx_resp.lan[0] else {
            panic!("expected multicast emission");
        };
        let loop_actions =
            engine_a.handle_lan_packet(lan_src_a, looped_wire, t0 + Duration::from_millis(120));
        assert!(loop_actions.mesh.is_empty());
        assert_eq!(engine_a.stats().dropped_dedupe, 1);

        // 6. Track 2 DnsHandle unicast DNS-SD lookup resolves `_services._dns-sd._udp.corp.internal`!
        let dns_snap = crate::dns::DnsSnapshot {
            names: Arc::clone(&names),
            mesh_domain: "corp.internal".to_owned(),
            mesh_ipv4_cidr: Some((Ipv4Addr::new(10, 99, 0, 1), 24)),
            split: SplitDnsTable::default(),
            fallback_upstreams: Vec::new(),
            own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
            allow_cidrs: Vec::new(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        };
        let dns_handle = crate::dns::DnsHandle::start(dns_snap, crate::config::DnsMode::None, "lo");
        dns_handle.set_service_catalog(Some(Arc::clone(&catalog_a)));
        let dns_addr = dns_handle.actual_listen_addr().expect("ephemeral DNS bind");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let client = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
            let qwire = build_dns_query_wire(
                0x1337,
                "_services._dns-sd._udp.corp.internal",
                QType::Ptr.to_u16(),
            );
            client.send_to(&qwire, dns_addr).await.unwrap();
            let mut resp_buf = vec![0u8; 2048];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp_buf))
                    .await
                    .unwrap()
                    .unwrap();
            // Confirm header is NOERROR (rcode 0) and ANCOUNT >= 1.
            let flags = u16::from_be_bytes([resp_buf[2], resp_buf[3]]);
            let ancount = u16::from_be_bytes([resp_buf[6], resp_buf[7]]);
            assert_eq!(flags & 0x000F, 0, "expected NOERROR");
            assert!(ancount >= 1, "expected >= 1 PTR answer for unicast DNS-SD");
            let parsed_sd = parse_mdns_packet(&resp_buf[..n]).unwrap();
            assert!(parsed_sd.answers.iter().any(|r| matches!(
                &r.rdata,
                MdnsRData::Ptr(t) if t == "_ssh._tcp.corp.internal"
            )));
            // Also verify query wire parses cleanly with standard parser.
            assert!(parse_query(&qwire).is_ok());
        });
        dns_handle.shutdown();

        // 7. Peer B eviction emits TTL=0 goodbye packets locally (with cache_flush cleared)
        //    and removes Peer B from the catalog!
        let evict_actions =
            engine_a.handle_peer_evicted(peer_b_id, t0 + Duration::from_millis(200));
        assert!(!evict_actions.lan.is_empty());
        assert_eq!(
            engine_a.stats().goodbyes_sent,
            evict_actions.lan.len() as u64
        );
        let MdnsLanOutbound::Multicast(ref goodbye_wire) = evict_actions.lan[0] else {
            panic!("expected multicast goodbye");
        };
        let parsed_goodbye = parse_mdns_packet(goodbye_wire).unwrap();
        assert!(!parsed_goodbye.answers.is_empty());
        for rr in &parsed_goodbye.answers {
            assert_eq!(rr.ttl, 0, "goodbye RR must have TTL=0");
            assert!(!rr.cache_flush, "goodbye RR must clear cache-flush bit");
            assert_eq!(rr.class & MDNS_CACHE_FLUSH_BIT, 0);
        }
        assert!(catalog_a.read().unwrap().list_services().is_empty());
    }

    #[test]
    fn inbound_response_enforces_receiver_allowlist_and_peer_ip_binding() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let t0 = Instant::now();

        let ssh_resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![MdnsRecord {
                    name: "_ssh._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: 1,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("host-b._ssh._tcp.local".to_owned()),
                }],
                additionals: Vec::new(),
            },
            false,
        );

        // (a1) Receiver with empty `mdns_services` drops inbound Response and increments metric.
        let metrics_empty = Arc::new(MetricsRegistry::new());
        let cat_empty = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine_empty = MdnsReflectorEngine::with_metrics(
            MdnsReflectorConfig {
                services: Vec::new(),
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&cat_empty),
            Some(Arc::clone(&metrics_empty)),
        );
        let actions =
            engine_empty.handle_mesh_message(peer_b_id, MdnsCtrlKind::Response, &ssh_resp_wire, t0);
        assert!(actions.lan.is_empty());
        assert_eq!(engine_empty.stats().dropped_not_allowlisted, 1);
        assert!(cat_empty.read().unwrap().list_services().is_empty());
        assert!(metrics_empty
            .render_prometheus(&[])
            .contains("yip_mdns_dropped_total{reason=\"not_allowlisted\"} 1\n"));

        // (a2) Receiver allowlisting only `_ssh._tcp` drops inbound `_printer._tcp` Response.
        let cat_a = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine_a = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&cat_a),
        );
        let printer_resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![MdnsRecord {
                    name: "_printer._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: 1,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("hp._printer._tcp.local".to_owned()),
                }],
                additionals: Vec::new(),
            },
            false,
        );
        let actions =
            engine_a.handle_mesh_message(peer_b_id, MdnsCtrlKind::Response, &printer_resp_wire, t0);
        assert!(actions.lan.is_empty());
        assert_eq!(engine_a.stats().dropped_not_allowlisted, 1);

        // (b1) Spoofed `<other_peer>.local` (`desktop.local`, owned by [0x01; 16], NOT peer_b)
        //      must have its A/AAAA records stripped.
        let spoof_other_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Ptr("evil._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "evil._ssh._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 22,
                            target: "desktop.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "desktop.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Aaaa("fd99::dead".parse().unwrap()),
                    },
                    MdnsRecord {
                        name: "desktop.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(10, 99, 0, 99)),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        let actions = engine_a.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &spoof_other_wire,
            t0 + Duration::from_secs(1),
        );
        let MdnsLanOutbound::Multicast(ref out_wire) = actions.lan[0] else {
            panic!("expected multicast");
        };
        let parsed = parse_mdns_packet(out_wire).unwrap();
        assert!(
            !parsed
                .answers
                .iter()
                .any(|r| matches!(r.rdata, MdnsRData::A(_) | MdnsRData::Aaaa(_))),
            "spoofed <other_peer>.local A/AAAA must be dropped"
        );

        // (b2) Mismatched overlay IP or fe80::/10 link-local IPv6 for `<peer_b>.local`
        //      (`desktop-2.local`) must be stripped, while matching overlay IPs are preserved.
        let mismatch_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Ptr("host-b._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "host-b._ssh._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 22,
                            target: "desktop-2.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "desktop-2.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Aaaa("fe80::2".parse().unwrap()),
                    },
                    MdnsRecord {
                        name: "desktop-2.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Aaaa("fd99::bad".parse().unwrap()),
                    },
                    MdnsRecord {
                        name: "desktop-2.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(10, 99, 0, 250)),
                    },
                    MdnsRecord {
                        name: "desktop-2.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Aaaa(peer_b_v6),
                    },
                    MdnsRecord {
                        name: "desktop-2.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(peer_b_v4),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        let actions = engine_a.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &mismatch_wire,
            t0 + Duration::from_secs(2),
        );
        let MdnsLanOutbound::Multicast(ref out_wire) = actions.lan[0] else {
            panic!("expected multicast");
        };
        let parsed = parse_mdns_packet(out_wire).unwrap();
        let addrs: Vec<IpAddr> = parsed
            .answers
            .iter()
            .filter_map(|r| match r.rdata {
                MdnsRData::A(v4) => Some(IpAddr::V4(v4)),
                MdnsRData::Aaaa(v6) => Some(IpAddr::V6(v6)),
                _ => None,
            })
            .collect();
        assert_eq!(addrs, vec![IpAddr::V6(peer_b_v6), IpAddr::V4(peer_b_v4)]);

        // 4. Inbound Goodbye for un-allowlisted service or another peer's .local is dropped.
        let spoof_goodbye_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_printer._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 0,
                        rdata: MdnsRData::Ptr("HP._printer._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "desktop.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 0,
                        rdata: MdnsRData::Aaaa("fd00::1".parse().unwrap()),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        let gb_actions = engine_a.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Goodbye,
            &spoof_goodbye_wire,
            t0 + Duration::from_secs(3),
        );
        assert!(
            gb_actions.lan.is_empty(),
            "spoofed/un-allowlisted Goodbye must not be multicast onto LAN"
        );
    }

    /// A goodbye for a record the peer never had is dropped; the live records
    /// beside it are taken.
    #[test]
    fn a_goodbye_the_peer_may_not_say_leaves_the_records_beside_it() {
        let peer: NodeId = [0xBB; 16];
        let names = test_name_table(
            peer,
            "fd12:3456:789a::2".parse().unwrap(),
            Ipv4Addr::new(10, 99, 0, 2),
        );
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: Vec::new(),
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: None,
                resolved_node_name: "desktop".to_owned(),
            },
            names,
            Arc::clone(&catalog),
        );
        let ptr = |instance: &str, ttl| MdnsRecord {
            name: "_ssh._tcp.local".to_owned(),
            rtype: QType::Ptr.to_u16(),
            class: 1,
            cache_flush: false,
            ttl,
            rdata: MdnsRData::Ptr(format!("{instance}._ssh._tcp.local")),
        };
        let (live, goodbye) = (ptr("new", 120), ptr("never", 0));
        let wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![live.clone(), goodbye],
                additionals: Vec::new(),
            },
            false,
        );
        engine.handle_mesh_message(peer, MdnsCtrlKind::Response, &wire, Instant::now());
        assert!(catalog.read().unwrap().peer_owns_record(&peer, &live));

        // One it may say goes out without the cache-flush bit, which the live
        // record of its own address beside it keeps.
        let address = |ttl, rdata: MdnsRData| MdnsRecord {
            name: "desktop-2.local".to_owned(),
            rtype: rdata.rtype(),
            class: 1,
            cache_flush: true,
            ttl,
            rdata,
        };
        let srv = MdnsRecord {
            name: "new._ssh._tcp.local".to_owned(),
            rtype: QType::Srv.to_u16(),
            class: 1,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::Srv {
                priority: 0,
                weight: 0,
                port: 22,
                target: "desktop-2.local".to_owned(),
            },
        };
        let v4 = MdnsRData::A(Ipv4Addr::new(10, 99, 0, 2));
        let v6 = MdnsRData::Aaaa("fd12:3456:789a::2".parse().unwrap());
        let mut say = |answers: Vec<MdnsRecord>| {
            let pkt = MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers,
                additionals: Vec::new(),
            };
            let wire = encode_mdns_packet(&pkt, false);
            let now = Instant::now();
            let actions = engine.handle_mesh_message(peer, MdnsCtrlKind::Response, &wire, now);
            let [MdnsLanOutbound::Multicast(out)] = &actions.lan[..] else {
                panic!("one multicast packet");
            };
            parse_mdns_packet(out).unwrap().answers
        };
        say(vec![
            srv.clone(),
            address(120, v4.clone()),
            address(120, v6.clone()),
        ]);
        let out = say(vec![srv, address(0, v4.clone()), address(120, v6.clone())]);
        let sent = |rdata: &MdnsRData| {
            let r = out.iter().find(|r| r.rdata == *rdata).unwrap();
            (r.ttl, r.cache_flush)
        };
        assert_eq!(sent(&v4), (0, false));
        assert_eq!(sent(&v6), (120, true));
    }

    #[test]
    fn split_response_continuation_retains_address_records_and_enforces_security() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog_a = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine_a = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog_a),
        );

        // Construct a >1232 B response in the same order `filter_and_rewrite_response`
        // emits: PTR/SRV first, then TXT records filling packet 0, so the trailing
        // A/AAAA records for `desktop-2.local` spill into a continuation packet
        // containing NO `SRV` records.
        let mut records = Vec::new();
        for idx in 0..4 {
            let inst = format!("svc-{idx}._ssh._tcp.local");
            records.push(MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Ptr(inst.clone()),
            });
            records.push(MdnsRecord {
                name: inst,
                rtype: QType::Srv.to_u16(),
                class: 1,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Srv {
                    priority: 0,
                    weight: 0,
                    port: 2200 + idx as u16,
                    target: "desktop-2.local".to_owned(),
                },
            });
        }
        for idx in 0..4 {
            let inst = format!("svc-{idx}._ssh._tcp.local");
            records.push(MdnsRecord {
                name: inst,
                rtype: QType::Txt.to_u16(),
                class: 1,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Txt(vec![vec![b'a'; 200], vec![b'b'; 200]]),
            });
        }
        // Trailing A/AAAA records (plus a link-local fe80::2 and a spoofed desktop.local
        // record that must still be stripped even in continuation packets).
        records.push(MdnsRecord {
            name: "desktop-2.local".to_owned(),
            rtype: QType::Aaaa.to_u16(),
            class: 1,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::Aaaa("fe80::2".parse().unwrap()),
        });
        records.push(MdnsRecord {
            name: "desktop.local".to_owned(),
            rtype: QType::Aaaa.to_u16(),
            class: 1,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::Aaaa("fd99::dead".parse().unwrap()),
        });
        records.push(MdnsRecord {
            name: "desktop-2.local".to_owned(),
            rtype: QType::Aaaa.to_u16(),
            class: 1,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::Aaaa(peer_b_v6),
        });
        records.push(MdnsRecord {
            name: "desktop-2.local".to_owned(),
            rtype: QType::A.to_u16(),
            class: 1,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::A(peer_b_v4),
        });

        let (packets, oversized) = split_response_packets(&records);
        assert_eq!(oversized, 0);
        assert!(
            packets.len() >= 2,
            "expected response to split across >= 2 packets, got {}",
            packets.len()
        );
        // Confirm the final continuation packet carries A/AAAA without any SRV record.
        let last_pkt = parse_mdns_packet(packets.last().unwrap()).unwrap();
        assert!(last_pkt
            .answers
            .iter()
            .any(|r| matches!(r.rdata, MdnsRData::A(_) | MdnsRData::Aaaa(_))));
        assert!(!last_pkt
            .answers
            .iter()
            .any(|r| matches!(r.rdata, MdnsRData::Srv { .. })));

        let t0 = Instant::now();
        for (idx, wire) in packets.iter().enumerate() {
            let actions = engine_a.handle_mesh_message(
                peer_b_id,
                MdnsCtrlKind::Response,
                wire,
                t0 + Duration::from_millis(idx as u64 * 10),
            );
            assert_eq!(
                actions.lan.len(),
                1,
                "split packet {idx} should be emitted to LAN, not dropped"
            );
        }
        assert_eq!(engine_a.stats().dropped_not_allowlisted, 0);

        let services = catalog_a.read().unwrap().list_services();
        assert_eq!(services.len(), 4);
        for svc in &services {
            assert_eq!(svc.target.as_deref(), Some("desktop-2.local"));
            assert_eq!(
                svc.addresses,
                vec![IpAddr::V4(peer_b_v4), IpAddr::V6(peer_b_v6)],
                "continuation A/AAAA must be retained while fe80::2 & spoofed desktop.local are stripped"
            );
        }
    }

    #[test]
    fn unsolicited_lan_response_does_not_poison_dedupe_for_solicited_reply() {
        let peer_a_id: NodeId = [0xAAu8; 16];
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog_b = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine_b = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 20))],
                own_overlay_ipv6: peer_b_v6,
                own_overlay_ipv4: Some(peer_b_v4),
                resolved_node_name: "desktop-2".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog_b),
        );

        let lan_resp = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![MdnsRecord {
                    name: "_ssh._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: 1,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("host-b._ssh._tcp.local".to_owned()),
                }],
                additionals: vec![
                    MdnsRecord {
                        name: "host-b._ssh._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 22,
                            target: "desktop.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "desktop.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 20)),
                    },
                ],
            },
            false,
        );
        let query_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![MdnsQuestion {
                    name: "_ssh._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: 1,
                    qu: false,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );

        let lan_src: SocketAddr = "192.168.50.20:5353".parse().unwrap();
        let t0 = Instant::now();

        // t = 0s: unsolicited LAN response arrives with NO interested peers.
        let unsolicited = engine_b.handle_lan_packet(lan_src, &lan_resp, t0);
        assert!(unsolicited.mesh.is_empty());
        assert_eq!(engine_b.stats().dropped_dedupe, 0);

        // t = 1s (inside 2s dedupe window): Peer A queries `_ssh._tcp.local`,
        // followed by the identical solicited LAN response.
        let t1 = t0 + Duration::from_secs(1);
        let q_actions =
            engine_b.handle_mesh_message(peer_a_id, MdnsCtrlKind::Query, &query_wire, t1);
        assert_eq!(q_actions.lan.len(), 1);

        let solicited = engine_b.handle_lan_packet(lan_src, &lan_resp, t1);
        assert_eq!(
            solicited.mesh.len(),
            1,
            "solicited response must be reflected to querying peer, not poisoned by unsolicited announcement"
        );
        assert!(matches!(
            solicited.mesh[0],
            MdnsMeshOutbound::SendToPeer {
                peer,
                kind: MdnsCtrlKind::Response,
                ..
            } if peer == peer_a_id
        ));
        assert_eq!(engine_b.stats().dropped_dedupe, 0);
    }

    #[test]
    fn engine_stats_identity_prune_goodbyes_and_helpers() {
        let peer_a: NodeId = [0xAA; 16];
        let peer_b: NodeId = [0xBB; 16];
        let peer_b_v6: Ipv6Addr = "fd00:abcd::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(100, 64, 0, 2);
        let names = test_name_table(peer_b, peer_b_v6, peer_b_v4);
        let cat = Arc::new(RwLock::new(PeerServiceCatalog::new()));

        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd00:abcd::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(100, 64, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&cat),
        );

        // catalog() returns the exact shared Arc.
        assert!(Arc::ptr_eq(&engine.catalog(), &cat));

        // 1. update_local_identity updates NameTable + resolved_node_name + overlay_ipv4.
        let new_names = Arc::new(NameTable::build(vec![NameClaim {
            node_id: [0x01; 16],
            base_name: "workstation".to_owned(),
            is_ca_pinned: true,
            first_issued_at: 100,
            source: NameSource::CaPinned,
            ipv6: "fd00:abcd::1".parse().unwrap(),
            ipv4: Some(Ipv4Addr::new(100, 64, 0, 99)),
        }]));
        engine.update_local_identity(
            new_names,
            "workstation".to_owned(),
            Some(Ipv4Addr::new(100, 64, 0, 99)),
        );
        let ws_q = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![MdnsQuestion {
                    name: "workstation.local".to_owned(),
                    qtype: QType::A.to_u16(),
                    qclass: 1,
                    qu: false,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );
        let t0 = Instant::now();
        let lan_src: SocketAddr = "192.168.50.20:5353".parse().unwrap();
        let ws_act = engine.handle_lan_packet(lan_src, &ws_q, t0);
        assert_eq!(ws_act.lan.len(), 1);

        // 2. record_reflected counters: tx_queries, rx_queries, tx_responses, rx_responses.
        let ssh_q_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![MdnsQuestion {
                    name: "_ssh._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: 1,
                    qu: false,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );
        let _ = engine.handle_lan_packet(lan_src, &ssh_q_wire, t0);
        assert_eq!(engine.stats().tx_queries, 1);

        let t1 = t0 + Duration::from_secs(3);
        let _ = engine.handle_mesh_message(peer_a, MdnsCtrlKind::Query, &ssh_q_wire, t1);
        assert_eq!(engine.stats().rx_queries, 1);

        // LAN response with 1 normal + 2 oversized RRs (> 1232 B) increments tx_responses and dropped_oversized.
        let lan_resp = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Ptr("box._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "big1._ssh._tcp.local".to_owned(),
                        rtype: QType::Txt.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Txt(vec![vec![b'a'; 255]; 6]),
                    },
                    MdnsRecord {
                        name: "big2._ssh._tcp.local".to_owned(),
                        rtype: QType::Txt.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Txt(vec![vec![b'b'; 255]; 6]),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        let _ = engine.handle_lan_packet(lan_src, &lan_resp, t1);
        assert_eq!(engine.stats().tx_responses, 1);
        assert_eq!(engine.stats().dropped_oversized, 2);

        // 3. prune() drops expired interest & dedupe entries.
        engine.prune(t1 + Duration::from_secs(15));
        assert!(engine.interest_table.is_empty());
        assert!(engine.dedupe_cache.is_empty());

        // 4. Inbound mesh Response increments rx_responses, populates catalog;
        //    Goodbye with is_response=false is ignored; Goodbye with NSEC strips NSEC.
        let peer_resp = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Ptr("p._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "p._ssh._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 22,
                            target: "nas-lan.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "nas-lan.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(10, 0, 0, 5)),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        let rx_act = engine.handle_mesh_message(peer_b, MdnsCtrlKind::Response, &peer_resp, t1);
        assert_eq!(rx_act.lan.len(), 1);
        assert_eq!(engine.stats().rx_responses, 1);

        // Goodbye carrying a Query (is_response == false) must be ignored.
        let bad_bye = engine.handle_mesh_message(peer_b, MdnsCtrlKind::Goodbye, &ssh_q_wire, t1);
        assert!(bad_bye.lan.is_empty());

        // Goodbye carrying PTR + NSEC must exclude NSEC from emitted goodbye wire.
        let bye_with_nsec = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 0,
                        rdata: MdnsRData::Ptr("p._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "p._ssh._tcp.local".to_owned(),
                        rtype: yip_dns::mdns::MDNS_TYPE_NSEC,
                        class: 1,
                        cache_flush: true,
                        ttl: 0,
                        rdata: MdnsRData::Nsec {
                            next_domain: "p._ssh._tcp.local".to_owned(),
                            types: vec![33],
                        },
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        let bye_act = engine.handle_mesh_message(peer_b, MdnsCtrlKind::Goodbye, &bye_with_nsec, t1);
        assert_eq!(bye_act.lan.len(), 1);
        if let MdnsLanOutbound::Multicast(ref w) = bye_act.lan[0] {
            let parsed = parse_mdns_packet(w).unwrap();
            assert!(parsed
                .answers
                .iter()
                .all(|r| r.ttl == 0 && !matches!(r.rdata, MdnsRData::Nsec { .. })));
        }

        // 5. shutdown_goodbyes emits TTL=0 packets and clears catalog.
        let _ = engine.handle_mesh_message(
            peer_b,
            MdnsCtrlKind::Response,
            &peer_resp,
            t1 + Duration::from_secs(5),
        );
        let sd_byes = engine.shutdown_goodbyes();
        assert!(!sd_byes.is_empty());
        let parsed_sd = parse_mdns_packet(&sd_byes[0]).unwrap();
        assert!(parsed_sd.answers.iter().all(|r| r.ttl == 0));

        // 6. Helper functions: query_fingerprint, extract_service_type_from_qname,
        //    filter_inbound_peer_response, is_instance_of_any_service, extract_service_types_from_records.
        let q1 = MdnsPacket {
            id: 0,
            is_response: false,
            questions: vec![MdnsQuestion {
                name: "_ssh._tcp.local".to_owned(),
                qtype: QType::Ptr.to_u16(),
                qclass: 1,
                qu: false,
            }],
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        let q2 = MdnsPacket {
            questions: vec![MdnsQuestion {
                name: "_http._tcp.local".to_owned(),
                qtype: QType::Ptr.to_u16(),
                qclass: 1,
                qu: false,
            }],
            ..q1.clone()
        };
        assert_ne!(query_fingerprint(&q1), query_fingerprint(&q2));
        assert_ne!(query_fingerprint(&q1), [0u8; 32]);
        assert_ne!(query_fingerprint(&q1), [1u8; 32]);

        assert_eq!(
            extract_service_type_from_qname("_services._dns-sd._udp.local"),
            Some(SERVICES_ENUM_TYPE.to_owned())
        );
        assert_eq!(
            extract_service_type_from_qname("_ssh._tcp.local"),
            Some("_ssh._tcp".to_owned())
        );
        assert_eq!(
            extract_service_type_from_qname("inst._ssh._tcp.local"),
            Some("_ssh._tcp".to_owned())
        );
        assert_eq!(extract_service_type_from_qname("host.local"), None);

        // filter_inbound_peer_response: query carrying Known-Answers rejected, enum PTR allowlist checked,
        // non-allowlisted TXT dropped, LAN-behind-node A/AAAA kept.
        let q_with_ka = MdnsPacket {
            answers: vec![MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 60,
                rdata: MdnsRData::Ptr("box._ssh._tcp.local".to_owned()),
            }],
            ..q1.clone()
        };
        assert!(filter_inbound_peer_response(
            &q_with_ka,
            &["_ssh._tcp".to_owned()],
            peer_b,
            &names,
            &[]
        )
        .is_empty());
        let mix_resp = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![
                MdnsRecord {
                    name: format!("{SERVICES_ENUM_TYPE}.local"),
                    rtype: QType::Ptr.to_u16(),
                    class: 1,
                    cache_flush: false,
                    ttl: 60,
                    rdata: MdnsRData::Ptr("_ssh._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: format!("{SERVICES_ENUM_TYPE}.local"),
                    rtype: QType::Ptr.to_u16(),
                    class: 1,
                    cache_flush: false,
                    ttl: 60,
                    rdata: MdnsRData::Ptr("_printer._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "hp._printer._tcp.local".to_owned(),
                    rtype: QType::Txt.to_u16(),
                    class: 1,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Txt(vec![b"a=b".to_vec()]),
                },
                MdnsRecord {
                    name: "nas._ssh._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: 1,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "nas.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "nas.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: 1,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::A(Ipv4Addr::new(10, 0, 0, 9)),
                },
            ],
            additionals: Vec::new(),
        };
        let filtered =
            filter_inbound_peer_response(&mix_resp, &["_ssh._tcp".to_owned()], peer_b, &names, &[]);
        assert!(filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::Ptr("_ssh._tcp.local".to_owned())));
        assert!(!filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::Ptr("_printer._tcp.local".to_owned())));
        assert!(!filtered.iter().any(|r| r.name.contains("_printer")));
        assert!(filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::A(Ipv4Addr::new(10, 0, 0, 9))));

        let svcs = extract_service_types_from_records(&filtered);
        assert!(svcs.contains("_ssh._tcp"));
        // Enum-only PTR record (no SRV/TXT) must extract target service type.
        let enum_only = extract_service_types_from_records(&[MdnsRecord {
            name: format!("{SERVICES_ENUM_TYPE}.local"),
            rtype: QType::Ptr.to_u16(),
            class: 1,
            cache_flush: false,
            ttl: 60,
            rdata: MdnsRData::Ptr("_ipp._tcp.local".to_owned()),
        }]);
        assert_eq!(enum_only, BTreeSet::from(["_ipp._tcp".to_owned()]));

        // 7. Worker message dispatch, handle_worker_msg, dispatch_actions, emit_shutdown_goodbyes.
        let (tx_out, rx_out) = mpsc::sync_channel(8);
        assert!(!handle_worker_msg(
            &mut engine,
            WorkerMsg::MeshInbound {
                peer: peer_b,
                kind: MdnsCtrlKind::Response,
                wire: peer_resp.clone(),
            },
            None,
            None,
            &tx_out,
        ));
        assert_eq!(cat.read().unwrap().list_services().len(), 1);
        assert!(!handle_worker_msg(
            &mut engine,
            WorkerMsg::PeerEvicted(peer_b),
            None,
            None,
            &tx_out,
        ));
        assert!(cat.read().unwrap().list_services().is_empty());
        assert!(!handle_worker_msg(
            &mut engine,
            WorkerMsg::UpdateIdentity {
                names: Arc::clone(&names),
                resolved_node_name: "desktop".to_owned(),
                overlay_ipv4: None,
            },
            None,
            None,
            &tx_out,
        ));
        assert!(handle_worker_msg(
            &mut engine,
            WorkerMsg::Shutdown,
            None,
            None,
            &tx_out
        ));

        dispatch_actions(
            MdnsReflectorActions {
                lan: Vec::new(),
                mesh: vec![MdnsMeshOutbound::BroadcastQuery(vec![1, 2, 3])],
            },
            None,
            None,
            &[],
            &tx_out,
        );
        assert_eq!(
            rx_out.try_recv().unwrap(),
            MdnsMeshOutbound::BroadcastQuery(vec![1, 2, 3])
        );

        let _ = engine.handle_mesh_message(
            peer_b,
            MdnsCtrlKind::Response,
            &peer_resp,
            t1 + Duration::from_secs(10),
        );
        assert!(!cat.read().unwrap().list_services().is_empty());
        emit_shutdown_goodbyes(&mut engine, None, None);
        assert!(cat.read().unwrap().list_services().is_empty());

        // 8. MdnsHandle lifecycle: Debug, catalog, update_local_identity, enqueue_mesh_inbound,
        //    notify_peer_evicted, shutdown.
        let handle = MdnsHandle::start(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: Vec::new(),
                local_host_ips: Vec::new(),
                own_overlay_ipv6: "fd00:abcd::1".parse().unwrap(),
                own_overlay_ipv4: None,
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::new(NameTable::default()),
        );
        assert!(format!("{handle:?}").contains("MdnsHandle"));
        let h_cat = handle.catalog();
        // Start with empty NameTable, then push `names` (which binds desktop-2 -> peer_b_v4).
        // A response claiming desktop-2.local -> wrong IP must now be rejected because `names` updated!
        handle.update_local_identity(Arc::clone(&names), "desktop".to_owned(), None);
        let spoofed_resp = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "spoof._ssh._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 60,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 22,
                            target: "desktop-2.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "desktop-2.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 60,
                        rdata: MdnsRData::A(Ipv4Addr::new(10, 99, 99, 99)),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );
        handle.enqueue_mesh_inbound(peer_b, MdnsCtrlKind::Response, spoofed_resp);
        for _ in 0..200 {
            if !h_cat.read().unwrap().list_services().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let svcs_after_spoof = h_cat.read().unwrap().list_services();
        assert_eq!(svcs_after_spoof.len(), 1);
        // Because update_local_identity installed `names`, the spoofed IP 10.99.99.99 was stripped!
        assert!(svcs_after_spoof[0].addresses.is_empty());

        handle.notify_peer_evicted(peer_b);
        for _ in 0..200 {
            if h_cat.read().unwrap().list_services().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(h_cat.read().unwrap().list_services().is_empty());

        // Re-populate and verify shutdown() synchronously drains & evicts the catalog.
        handle.enqueue_mesh_inbound(peer_b, MdnsCtrlKind::Response, peer_resp);
        for _ in 0..200 {
            if !h_cat.read().unwrap().list_services().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(h_cat.read().unwrap().list_services().len(), 1);
        handle.shutdown();
        assert!(h_cat.read().unwrap().list_services().is_empty());
    }

    #[test]
    fn mdns_empty_label_cannot_bypass_name_table_binding() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        // Craft raw mDNS response wire with label ".desktop" + "local" in SRV target & A owner.
        let mut wire = vec![
            0x00, 0x00, // ID
            0x84, 0x00, // QR=1, AA=1
            0x00, 0x00, // QDCOUNT=0
            0x00, 0x02, // ANCOUNT=2 (SRV + A)
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        // RR1: SRV evil._ssh._tcp.local -> "\x08.desktop\x05local\x00"
        for lbl in ["evil", "_ssh", "_tcp", "local"] {
            wire.push(lbl.len() as u8);
            wire.extend_from_slice(lbl.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&QType::Srv.to_u16().to_be_bytes());
        wire.extend_from_slice(&0x8001u16.to_be_bytes());
        wire.extend_from_slice(&120u32.to_be_bytes());
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        srv_rdata.extend_from_slice(&22u16.to_be_bytes()); // port
        srv_rdata.push(8);
        srv_rdata.extend_from_slice(b".desktop");
        srv_rdata.push(5);
        srv_rdata.extend_from_slice(b"local");
        srv_rdata.push(0);
        wire.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(&srv_rdata);

        // RR2: A "\x08.desktop\x05local\x00" -> 10.99.0.66 with cache_flush=true
        wire.push(8);
        wire.extend_from_slice(b".desktop");
        wire.push(5);
        wire.extend_from_slice(b"local");
        wire.push(0);
        wire.extend_from_slice(&QType::A.to_u16().to_be_bytes());
        wire.extend_from_slice(&0x8001u16.to_be_bytes());
        wire.extend_from_slice(&120u32.to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[10, 99, 0, 66]);

        let actions =
            engine.handle_mesh_message(peer_b_id, MdnsCtrlKind::Response, &wire, Instant::now());
        for out in &actions.lan {
            if let MdnsLanOutbound::Multicast(w) = out {
                let parsed = parse_mdns_packet(w).unwrap();
                assert!(
                    !parsed.answers.iter().any(|r| r.name.eq_ignore_ascii_case("desktop.local")),
                    "empty-label '.desktop.local' must not be re-encoded as 'desktop.local' onto LAN"
                );
            }
        }
        assert!(actions.lan.is_empty());
    }

    #[test]
    fn mdns_non_nametable_a_aaaa_caps_ttl_strips_flush_and_blocks_hazardous_names() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_http._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "nas._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 86_400,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: "nas.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "nas.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 86_400,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 50)),
                    },
                    MdnsRecord {
                        name: "proxy._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 3600,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: "wpad.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "wpad.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 3600,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 99)),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );

        let actions = engine.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &resp_wire,
            Instant::now(),
        );
        assert!(
            !actions.lan.is_empty(),
            "legitimate nas.local record should still be reflected onto LAN"
        );

        for out in &actions.lan {
            let MdnsLanOutbound::Multicast(w) = out else {
                continue;
            };
            let parsed = parse_mdns_packet(w).unwrap();
            for rec in &parsed.answers {
                assert!(
                    !rec.name.eq_ignore_ascii_case("wpad.local"),
                    "hazardous hostname wpad.local must be dropped"
                );
                assert!(
                    rec.ttl <= 120,
                    "inbound peer record TTL ({}) must be capped <= 120s",
                    rec.ttl
                );
                if rec.name.eq_ignore_ascii_case("nas.local") {
                    assert!(
                        !rec.cache_flush,
                        "non-peer-owned A/AAAA record must have cache_flush stripped"
                    );
                }
            }
        }
        assert!(
            yip_dns::resolver::ServiceCatalog::resolve_unicast_sd(
                &*catalog.read().unwrap(),
                "wpad.yip.internal",
                QType::A.to_u16(),
                "yip.internal",
            )
            .is_none(),
            "wpad.<mesh_domain> must never resolve via unicast DNS-SD"
        );
    }

    #[test]
    fn mdns_rejects_goodbye_for_unowned_records() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_c_id: NodeId = [0xCCu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let t0 = Instant::now();
        // Peer C registers a legitimate _ssh._tcp service.
        let peer_c_resp = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![MdnsRecord {
                    name: "_ssh._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: 1,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("legit._ssh._tcp.local".to_owned()),
                }],
                additionals: Vec::new(),
            },
            false,
        );
        let c_act = engine.handle_mesh_message(peer_c_id, MdnsCtrlKind::Response, &peer_c_resp, t0);
        assert_eq!(c_act.lan.len(), 1);

        // Peer B tries to send a Goodbye for Peer C's service AND for a LAN host's service.
        let foreign_bye = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 0,
                        rdata: MdnsRData::Ptr("legit._ssh._tcp.local".to_owned()),
                    },
                    MdnsRecord {
                        name: "_ssh._tcp.local".to_owned(),
                        rtype: QType::Ptr.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 0,
                        rdata: MdnsRData::Ptr("lan-host._ssh._tcp.local".to_owned()),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );

        let gb_act = engine.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Goodbye,
            &foreign_bye,
            t0 + Duration::from_secs(1),
        );
        assert!(
            gb_act.lan.is_empty(),
            "Goodbye for records not owned by from_peer must not be emitted onto LAN"
        );

        // Also test a TTL=0 record inside MdnsCtrlKind::Response.
        let resp_bye_act = engine.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &foreign_bye,
            t0 + Duration::from_secs(2),
        );
        assert!(
            resp_bye_act.lan.is_empty(),
            "TTL=0 record in Response for unowned record must not be emitted onto LAN"
        );
    }

    #[test]
    fn mdns_rejects_fe80_with_unscoped_or_unbound_interface_scope() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        // bound_interfaces has eth0 with index == 2.
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let q_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![MdnsQuestion {
                    name: "_ssh._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: 1,
                    qu: false,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );
        let t0 = Instant::now();

        // 1. fe80:: with scope_id == 0 must be rejected.
        let unscoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            MDNS_PORT,
            0,
            0,
        ));
        let act0 = engine.handle_lan_packet(unscoped, &q_wire, t0);
        assert!(
            act0.mesh.is_empty() && act0.lan.is_empty(),
            "fe80:: source with scope_id=0 must be dropped"
        );
        assert_eq!(engine.stats().dropped_non_link_local, 1);

        // 2. fe80:: arriving on unbound interface (e.g. yip0 ifindex=99) must be rejected.
        let tunnel_scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().unwrap(),
            MDNS_PORT,
            0,
            99,
        ));
        let act99 = engine.handle_lan_packet(tunnel_scoped, &q_wire, t0);
        assert!(
            act99.mesh.is_empty() && act99.lan.is_empty(),
            "fe80:: source from unbound interface (ifindex=99) must be dropped"
        );
        assert_eq!(engine.stats().dropped_non_link_local, 2);

        // 3. fe80:: arriving on bound interface eth0 (ifindex=2) must be accepted.
        let bound_scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::3".parse().unwrap(),
            MDNS_PORT,
            0,
            2,
        ));
        let act2 = engine.handle_lan_packet(bound_scoped, &q_wire, t0);
        assert_eq!(
            act2.mesh.len(),
            1,
            "fe80:: source on bound LAN interface (ifindex=2) must be accepted"
        );
    }

    #[test]
    fn mdns_compressed_inbound_response_splits_to_1232_and_dedups_srv() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_ssh._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        // Build a compressed <= 1232 B mDNS response with 40 duplicate SRV records
        // pointing via 2-byte compression pointers to a ~70 B owner name and target.
        let dup_count: u16 = 40;
        let mut wire = vec![
            0x00, 0x00, // ID
            0x84, 0x00, // QR=1, AA=1
            0x00, 0x00, // QDCOUNT=0
        ];
        wire.extend_from_slice(&dup_count.to_be_bytes()); // ANCOUNT=40
        wire.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        wire.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

        let owner_offset = wire.len(); // 12
        let long_inst = "a".repeat(60);
        for lbl in [long_inst.as_str(), "_ssh", "_tcp", "local"] {
            wire.push(lbl.len() as u8);
            wire.extend_from_slice(lbl.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&QType::Srv.to_u16().to_be_bytes());
        wire.extend_from_slice(&0x0001u16.to_be_bytes());
        wire.extend_from_slice(&120u32.to_be_bytes());
        let target_lbl = "desktop-2";
        let rdlen = 6 + (1 + target_lbl.len()) + (1 + 5) + 1;
        wire.extend_from_slice(&(rdlen as u16).to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&22u16.to_be_bytes());
        let target_offset = wire.len();
        wire.push(target_lbl.len() as u8);
        wire.extend_from_slice(target_lbl.as_bytes());
        wire.push(5);
        wire.extend_from_slice(b"local");
        wire.push(0);

        let owner_ptr = 0xC000u16 | (owner_offset as u16);
        let target_ptr = 0xC000u16 | (target_offset as u16);
        for _ in 1..dup_count {
            wire.extend_from_slice(&owner_ptr.to_be_bytes());
            wire.extend_from_slice(&QType::Srv.to_u16().to_be_bytes());
            wire.extend_from_slice(&0x0001u16.to_be_bytes());
            wire.extend_from_slice(&120u32.to_be_bytes());
            wire.extend_from_slice(&8u16.to_be_bytes()); // 6 + 2-byte ptr
            wire.extend_from_slice(&0u16.to_be_bytes());
            wire.extend_from_slice(&0u16.to_be_bytes());
            wire.extend_from_slice(&22u16.to_be_bytes());
            wire.extend_from_slice(&target_ptr.to_be_bytes());
        }
        assert!(wire.len() <= MDNS_MAX_MESH_PAYLOAD);

        let actions =
            engine.handle_mesh_message(peer_b_id, MdnsCtrlKind::Response, &wire, Instant::now());
        assert!(!actions.lan.is_empty());

        let mut total_srvs = 0usize;
        for out in &actions.lan {
            let MdnsLanOutbound::Multicast(w) = out else {
                panic!("expected multicast");
            };
            assert!(
                w.len() <= MDNS_MAX_MESH_PAYLOAD,
                "outbound LAN datagram ({} B) must not exceed MDNS_MAX_MESH_PAYLOAD ({} B)",
                w.len(),
                MDNS_MAX_MESH_PAYLOAD
            );
            let parsed = parse_mdns_packet(w).unwrap();
            total_srvs += parsed
                .answers
                .iter()
                .filter(|r| matches!(r.rdata, MdnsRData::Srv { .. }))
                .count();
        }
        assert_eq!(
            total_srvs, 1,
            "40 duplicate SRV records must be deduplicated to 1"
        );
    }

    #[test]
    fn mdns_rejects_ipv4_mapped_aaaa_hazardous_subdomains_and_non_local_targets() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_http._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let mapped_imds: Ipv6Addr = "::ffff:169.254.169.254".parse().unwrap();
        let resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    // Legitimate SRV target, but IPv4-mapped AAAA pointing to cloud IMDS.
                    MdnsRecord {
                        name: "imds._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: "imds-host.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "imds-host.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Aaaa(mapped_imds),
                    },
                    // Hazardous subdomain & leading-whitespace hostname.
                    MdnsRecord {
                        name: "subwpad._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: "sub.wpad.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "sub.wpad.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 91)),
                    },
                    MdnsRecord {
                        name: "ws._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: " wpad.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: " wpad.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 92)),
                    },
                    // Non-.local SRV target and A record.
                    MdnsRecord {
                        name: "ext._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: "evil.example.com".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "evil.example.com".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: 1,
                        cache_flush: false,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(203, 0, 113, 10)),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );

        let actions = engine.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &resp_wire,
            Instant::now(),
        );
        assert!(!actions.lan.is_empty());

        let mut emitted = Vec::new();
        for out in &actions.lan {
            if let MdnsLanOutbound::Multicast(w) = out {
                let parsed = parse_mdns_packet(w).unwrap();
                emitted.extend(parsed.answers);
            }
        }
        assert!(
            !emitted
                .iter()
                .any(|r| matches!(r.rdata, MdnsRData::Aaaa(v6) if v6 == mapped_imds)),
            "IPv4-mapped AAAA ::ffff:169.254.169.254 must be rejected"
        );
        assert!(
            !emitted.iter().any(|r| {
                let n = r.name.to_ascii_lowercase();
                n.contains("wpad") || n.contains("example.com")
            }),
            "sub.wpad.local, ' wpad.local', and non-.local records must be rejected"
        );
        assert!(
            !emitted.iter().any(|r| match &r.rdata {
                MdnsRData::Srv { target, .. } => {
                    let t = target.to_ascii_lowercase();
                    t.contains("wpad") || t.contains("example.com")
                }
                _ => false,
            }),
            "SRV records targeting hazardous subdomains or non-.local domains must be rejected"
        );
    }

    #[test]
    fn split_inbound_response_packets_do_not_re_reflect_on_multicast_loopback() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_c_id: NodeId = [0xCCu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_http._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let now = Instant::now();
        // Register peer C's active interest in `_http._tcp` so any non-deduped LAN response
        // would be re-reflected back into the mesh to peer C.
        let query_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: false,
                questions: vec![yip_dns::mdns::MdnsQuestion {
                    name: "_http._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: 1,
                    qu: false,
                }],
                answers: Vec::new(),
                additionals: Vec::new(),
            },
            false,
        );
        let _ = engine.handle_mesh_message(peer_c_id, MdnsCtrlKind::Query, &query_wire, now);

        // Build a multi-record inbound response large enough to split into >= 2 LAN packets.
        let mut answers = Vec::new();
        for i in 0..8usize {
            let inst = format!("svc-{i:02}._http._tcp.local");
            answers.push(MdnsRecord {
                name: "_http._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Ptr(inst.clone()),
            });
            answers.push(MdnsRecord {
                name: inst,
                rtype: QType::Txt.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Txt(vec![vec![b'x'; 200]]),
            });
        }
        let resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers,
                additionals: Vec::new(),
            },
            false,
        );

        let rx_actions =
            engine.handle_mesh_message(peer_b_id, MdnsCtrlKind::Response, &resp_wire, now);
        assert!(
            rx_actions.lan.len() >= 2,
            "expected multi-record response to split into >= 2 LAN packets, got {}",
            rx_actions.lan.len()
        );

        let lan_src: SocketAddr = "192.168.50.10:5353".parse().unwrap();
        for out in &rx_actions.lan {
            let MdnsLanOutbound::Multicast(wire) = out else {
                panic!("expected multicast LAN packet");
            };
            assert!(
                wire.len() <= MDNS_MAX_MESH_PAYLOAD,
                "split LAN packet ({} B) must be <= MDNS_MAX_MESH_PAYLOAD ({} B)",
                wire.len(),
                MDNS_MAX_MESH_PAYLOAD
            );
            let loopback_actions = engine.handle_lan_packet(lan_src, wire, now);
            assert!(
                loopback_actions.mesh.is_empty(),
                "IP_MULTICAST_LOOP=1 loopback of split packet must be suppressed by dedupe_cache"
            );
        }
    }

    #[test]
    fn goodbye_from_one_peer_does_not_evict_record_still_owned_by_another_peer() {
        let peer_a_id: NodeId = [0xAAu8; 16];
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_http._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let now = Instant::now();
        let shared_ptr = MdnsRecord {
            name: "_http._tcp.local".to_owned(),
            rtype: QType::Ptr.to_u16(),
            class: 1,
            cache_flush: false,
            ttl: 120,
            rdata: MdnsRData::Ptr("shared._http._tcp.local".to_owned()),
        };
        let advertise_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![shared_ptr.clone()],
                additionals: Vec::new(),
            },
            false,
        );
        // Both peer A and peer B advertise the same PTR record.
        let _ = engine.handle_mesh_message(peer_a_id, MdnsCtrlKind::Response, &advertise_wire, now);
        let _ = engine.handle_mesh_message(peer_b_id, MdnsCtrlKind::Response, &advertise_wire, now);

        // 1. Peer A sends an explicit Goodbye: LAN must NOT receive TTL=0 because peer B still owns it.
        let mut bye_rec = shared_ptr.clone();
        bye_rec.ttl = 0;
        let goodbye_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![bye_rec.clone()],
                additionals: Vec::new(),
            },
            false,
        );
        let bye_actions =
            engine.handle_mesh_message(peer_a_id, MdnsCtrlKind::Goodbye, &goodbye_wire, now);
        assert!(
            bye_actions.lan.is_empty(),
            "Goodbye from peer A must not emit LAN TTL=0 while peer B still owns the record"
        );

        // Re-advertise from peer A, then send TTL=0 inside Response: still suppressed while peer B owns it.
        let _ = engine.handle_mesh_message(peer_a_id, MdnsCtrlKind::Response, &advertise_wire, now);
        let resp_bye_actions =
            engine.handle_mesh_message(peer_a_id, MdnsCtrlKind::Response, &goodbye_wire, now);
        assert!(
            resp_bye_actions.lan.is_empty(),
            "TTL=0 in Response from peer A must not emit LAN TTL=0 while peer B still owns the record"
        );

        // Re-advertise from peer A, then evict peer A: still suppressed while peer B owns it.
        let _ = engine.handle_mesh_message(peer_a_id, MdnsCtrlKind::Response, &advertise_wire, now);
        let evict_a_actions = engine.handle_peer_evicted(peer_a_id, now);
        assert!(
            evict_a_actions.lan.is_empty(),
            "Evicting peer A must not emit LAN TTL=0 while peer B still owns the record"
        );

        // Once peer B (the last owner) is evicted, LAN SHOULD receive the TTL=0 Goodbye.
        let evict_b_actions = engine.handle_peer_evicted(peer_b_id, now);
        assert!(
            !evict_b_actions.lan.is_empty(),
            "Evicting the last owning peer B must emit LAN TTL=0 Goodbye"
        );
    }

    #[test]
    fn inbound_srv_and_txt_strip_cache_flush_bit() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_http._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![
                    MdnsRecord {
                        name: "web._http._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 8080,
                            target: "webhost.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "web._http._tcp.local".to_owned(),
                        rtype: QType::Txt.to_u16(),
                        class: 1,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Txt(vec![b"path=/".to_vec()]),
                    },
                ],
                additionals: Vec::new(),
            },
            false,
        );

        let actions = engine.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &resp_wire,
            Instant::now(),
        );
        assert!(!actions.lan.is_empty());
        let mut saw_srv = false;
        let mut saw_txt = false;
        for out in &actions.lan {
            if let MdnsLanOutbound::Multicast(w) = out {
                let parsed = parse_mdns_packet(w).unwrap();
                for rec in parsed.answers {
                    match rec.rdata {
                        MdnsRData::Srv { .. } => {
                            saw_srv = true;
                            assert!(
                                !rec.cache_flush,
                                "inbound peer SRV must have cache_flush cleared"
                            );
                        }
                        MdnsRData::Txt(_) => {
                            saw_txt = true;
                            assert!(
                                !rec.cache_flush,
                                "inbound peer TXT must have cache_flush cleared"
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(
            saw_srv && saw_txt,
            "expected both SRV and TXT to be emitted"
        );
    }

    #[test]
    fn duplicate_srv_dedup_prevents_orphaned_a_aaaa_records() {
        let peer_b_id: NodeId = [0xBBu8; 16];
        let peer_b_v6: Ipv6Addr = "fd12:3456:789a::2".parse().unwrap();
        let peer_b_v4 = Ipv4Addr::new(10, 99, 0, 2);
        let names = test_name_table(peer_b_id, peer_b_v6, peer_b_v4);
        let catalog = Arc::new(RwLock::new(PeerServiceCatalog::new()));
        let mut engine = MdnsReflectorEngine::new(
            MdnsReflectorConfig {
                services: vec!["_http._tcp".to_owned()],
                bound_interfaces: test_ifaces(),
                local_host_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))],
                own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
                own_overlay_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
                resolved_node_name: "desktop".to_owned(),
            },
            Arc::clone(&names),
            Arc::clone(&catalog),
        );

        let mut answers = Vec::new();
        for i in 0..20u8 {
            let target = format!("host{i}.local");
            answers.push(MdnsRecord {
                name: "dup._http._tcp.local".to_owned(),
                rtype: QType::Srv.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Srv {
                    priority: 0,
                    weight: 0,
                    port: 8000 + u16::from(i),
                    target: target.clone(),
                },
            });
            answers.push(MdnsRecord {
                name: target,
                rtype: QType::A.to_u16(),
                class: 1,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 100 + i)),
            });
        }
        let resp_wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers,
                additionals: Vec::new(),
            },
            false,
        );

        let actions = engine.handle_mesh_message(
            peer_b_id,
            MdnsCtrlKind::Response,
            &resp_wire,
            Instant::now(),
        );
        assert!(!actions.lan.is_empty());

        let mut emitted = Vec::new();
        for out in &actions.lan {
            if let MdnsLanOutbound::Multicast(w) = out {
                emitted.extend(parse_mdns_packet(w).unwrap().answers);
            }
        }
        let srvs: Vec<&MdnsRecord> = emitted
            .iter()
            .filter(|r| matches!(r.rdata, MdnsRData::Srv { .. }))
            .collect();
        let a_recs: Vec<&MdnsRecord> = emitted
            .iter()
            .filter(|r| matches!(r.rdata, MdnsRData::A(_)))
            .collect();

        assert_eq!(srvs.len(), 1, "only the winning SRV must survive");
        assert_eq!(
            a_recs.len(),
            1,
            "only the winning SRV's single A record must survive (no orphaned A records)"
        );
        let MdnsRData::Srv { target, .. } = &srvs[0].rdata else {
            unreachable!();
        };
        assert_eq!(
            a_recs[0].name.to_ascii_lowercase(),
            target.to_ascii_lowercase()
        );
    }
}
