//! Control socket commands, responses, and wire configuration types.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub use crate::metrics::SplitTunnelTelemetry;
use crate::peer::PeerStats;
use crate::ticket::NetworkTicket;

/// One rendezvous relay's state, in [`ControlResponse::Status`] (#386).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatus {
    /// The relay's id: its `rendezvous=` / `rendezvous_secondary=` value
    /// (e.g. `relay.example:7000`, `tls://relay.example:443`). A relay from
    /// the controller's list shows its resolved `ip:port`, or the configured
    /// relay's id when it is at the same address.
    pub id: String,
    pub addr: std::net::SocketAddr,
    /// Down after three self-lookups in a row went unanswered.
    pub up: bool,
    /// How long ago the relay last answered a self-lookup; `None` if never.
    #[serde(default)]
    pub last_answer_ms_ago: Option<u64>,
}

/// What this node found out about the NAT in front of its UDP socket (#568),
/// by probing its rendezvous server: `yipctl nat`, and `nat` in
/// [`ControlResponse::Status`]. Additive like the rest of the protocol: a
/// client must accept values it does not know in the string fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NatStatus {
    /// `not_started`, `probing` (first run), `done`, `no_answer` (the server
    /// did not answer the base probe; retried with back-off) or
    /// `unavailable` (no UDP rendezvous server).
    pub state: String,
    /// `none` (no NAT: the public address is the socket's own),
    /// `full_cone`, `address_restricted`, `port_restricted`, `cone`
    /// (endpoint-independent mapping, filtering not told apart),
    /// `symmetric` or `unknown`.
    pub nat_type: String,
    /// RFC 4787 mapping: `endpoint_independent`, `address_dependent`,
    /// `address_and_port_dependent`, `endpoint_dependent` (one of the two,
    /// not told apart) or `unknown`.
    pub mapping: String,
    /// RFC 4787 filtering: `endpoint_independent`, `address_dependent`,
    /// `address_and_port_dependent`, `not_port_dependent` (one of the first
    /// two, not told apart) or `unknown`.
    pub filtering: String,
    /// The rendezvous server probed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<std::net::SocketAddr>,
    /// This node's public address as the server's main address saw it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapped: Option<std::net::SocketAddr>,
    /// Symmetric NAT: the port step between the last two new mappings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_delta: Option<i32>,
    /// Symmetric NAT: three new mappings took one step, so peers may predict
    /// the next ports.
    pub predictable: bool,
    /// An open filter (`full_cone`, `address_restricted`, or `cone` with
    /// not-port-dependent filtering) not yet confirmed: flows toward the
    /// server's other addresses may still have been open. The node acts on
    /// it as unknown until a later run confirms it.
    pub provisional: bool,
    /// `nat_port_prediction`: this node opens its NAT toward a peer's
    /// predicted ports.
    pub prediction_enabled: bool,
    /// Why parts of the result are unknown, for people.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Every probe of the last run: the evidence.
    pub probes: Vec<NatProbeResult>,
    /// How long ago the result was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<u64>,
}

/// One NAT probe and its answer (#568).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatProbeResult {
    /// `base`, `change_ip`, `change_port`, `control`, `map_other_port`,
    /// `map_other_ip` or `map_other_both`.
    pub test: String,
    /// Where the probe went.
    pub to: std::net::SocketAddr,
    /// Where its answer had to come from.
    pub reply_from: std::net::SocketAddr,
    /// Times it was sent.
    pub sent: u32,
    pub answered: bool,
    /// The public address the answer reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped: Option<std::net::SocketAddr>,
}

/// The newest control protocol version this build speaks.
///
/// Version 0 is the unversioned protocol: a connection that never sends
/// [`ControlCmd::Hello`]. From version 1 on, evolution is additive only: new
/// commands, new optional request fields, new response fields. A change that
/// would break a version-1 client is a new version.
pub const PROTOCOL_VERSION: u32 = 1;

/// The oldest versioned protocol this build still speaks.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

/// A range of protocol versions, both ends inclusive.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionRange {
    pub min_version: u32,
    pub max_version: u32,
}

impl VersionRange {
    /// The versions this build speaks.
    pub const SUPPORTED: Self = Self {
        min_version: MIN_PROTOCOL_VERSION,
        max_version: PROTOCOL_VERSION,
    };

    /// The newest version both ranges contain, if any.
    pub fn negotiate(self, other: Self) -> Option<u32> {
        let hi = self.max_version.min(other.max_version);
        let lo = self.min_version.max(other.min_version);
        (lo <= hi).then_some(hi)
    }
}

/// Why a command failed, for clients to act on without parsing `error`.
///
/// Unknown codes from a newer daemon decode as [`ErrorCode::Failed`], and
/// new codes may be added, so match with a `_` arm.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// No protocol version in common (`supported` says which the daemon
    /// speaks), or the command needs a newer version than the connection's.
    UnsupportedVersion,
    /// The request was not a JSON object with a `cmd` string.
    InvalidRequest,
    /// The `cmd` is not one this daemon knows.
    UnknownCommand,
    /// A field is not allowed at the negotiated protocol version.
    FieldNotAllowed,
    /// The caller's role does not cover the command, or only root and the
    /// daemon's user may name a file.
    Forbidden,
    /// The request line exceeds the size limit.
    PayloadTooLarge,
    /// Too many control clients are connected.
    Busy,
    /// The daemon is shutting down.
    ShuttingDown,
    /// The command ran and did not succeed (peer unknown, bad value, ...).
    /// Last, so codes from a newer daemon decode as this.
    #[default]
    #[serde(other)]
    Failed,
}

/// The wire name (`cmd`) of every [`ControlCmd`], so a server can tell an
/// unknown command from a malformed known one.
pub const COMMAND_NAMES: &[&str] = &[
    "hello",
    "subscribe",
    "unsubscribe",
    "status",
    "list_peers",
    "add_peer",
    "remove_peer",
    "set_transport",
    "cert_status",
    "cert_renew",
    "get_fec_status",
    "set_fec_config",
    "get_daita_status",
    "set_daita_config",
    "get_routes",
    "get_topology",
    "get_split_tunnel",
    "set_split_tunnel",
    "trace_path",
    "ping_peer",
    "get_metrics",
    "get_crypto_status",
    "trigger_rekey",
    "get_xdp_status",
    "set_xdp_mode",
    "create_ticket",
    "reload",
    "get_config",
    "get_nat_status",
    "bert_start",
    "bert_status",
    "bert_stop",
    "rename",
    "dns_status",
    "dns_lookup",
    "mdns_status",
];

/// Inbound control commands received over the UNIX socket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "cmd")]
pub enum ControlCmd {
    /// Negotiate a protocol version. The reply is [`ControlResponse::Hello`],
    /// or an `unsupported_version` error that leaves the connection open.
    #[serde(rename = "hello")]
    Hello { min_version: u32, max_version: u32 },
    /// Stream a [`ControlResponse::Telemetry`] frame every `interval_ms`
    /// (protocol version 1). Replies to other commands interleave with the
    /// frames; a frame is the response with a `telemetry` field.
    #[serde(rename = "subscribe")]
    Subscribe {
        interval_ms: u64,
        /// Include every peer's stats in each frame.
        #[serde(default = "default_true")]
        peers: bool,
    },
    /// Stop the telemetry stream.
    #[serde(rename = "unsubscribe")]
    Unsubscribe,
    #[serde(rename = "status")]
    Status,
    #[serde(rename = "list_peers")]
    ListPeers,
    #[serde(rename = "add_peer")]
    AddPeer {
        public_key: String,
        endpoint: Option<String>,
        #[serde(default)]
        transport: Option<String>,
        #[serde(default)]
        alias: Option<String>,
        #[serde(default)]
        pq_public_key: Option<String>,
    },
    #[serde(rename = "remove_peer")]
    RemovePeer { public_key: String },
    #[serde(rename = "set_transport")]
    SetTransport {
        public_key: String,
        transport: String,
    },
    #[serde(rename = "cert_status")]
    CertStatus,
    #[serde(rename = "cert_renew")]
    CertRenew,
    #[serde(rename = "get_fec_status")]
    GetFecStatus,
    #[serde(rename = "set_fec_config")]
    SetFecConfig {
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        redundancy_pct: Option<u8>,
        /// Removed (#560): the codec sizes each block itself, so a fixed `k`
        /// was never applied. Kept so that a client still sending it gets
        /// an error rather than an acknowledgement it was set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_shards: Option<usize>,
        /// Removed (#560), as `data_shards`: parity is `redundancy_pct`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parity_shards: Option<usize>,
    },
    #[serde(rename = "get_daita_status")]
    GetDaitaStatus,
    #[serde(rename = "set_daita_config")]
    SetDaitaConfig {
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        buckets: Option<Vec<usize>>,
        #[serde(default)]
        cover_interval_ms: Option<u64>,
        #[serde(default)]
        cover_burst_max: Option<u64>,
        #[serde(default)]
        jitter_max_ms: Option<u64>,
    },
    #[serde(rename = "get_routes")]
    GetRoutes,
    #[serde(rename = "get_topology")]
    GetTopology,
    #[serde(rename = "get_split_tunnel")]
    GetSplitTunnelStatus,
    #[serde(rename = "set_split_tunnel")]
    SetSplitTunnelConfig {
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        cidrs: Option<Vec<String>>,
        #[serde(default)]
        domains: Option<Vec<String>>,
        #[serde(default)]
        apps: Option<Vec<String>>,
    },
    #[serde(rename = "trace_path")]
    TracePath { peer_node_id: String },
    #[serde(rename = "ping_peer")]
    PingPeer {
        peer_node_id: String,
        #[serde(default = "default_ping_count")]
        count: u32,
        #[serde(default = "default_ping_timeout_ms")]
        timeout_ms: u64,
    },
    #[serde(rename = "get_metrics")]
    GetMetrics {
        #[serde(default)]
        peer: Option<String>,
    },
    #[serde(rename = "get_crypto_status")]
    GetCryptoStatus {
        #[serde(default)]
        peer: Option<String>,
    },
    #[serde(rename = "trigger_rekey")]
    TriggerRekey { peer: String },
    #[serde(rename = "get_xdp_status")]
    GetXdpStatus,
    #[serde(rename = "set_xdp_mode")]
    SetXdpMode { mode: String },
    #[serde(rename = "create_ticket")]
    CreateTicket {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        route_mode: Option<String>,
        #[serde(default)]
        endpoint: Option<String>,
    },
    #[serde(rename = "reload")]
    Reload {
        /// Deprecated, version 0 only: a config file to read instead of the
        /// daemon's own. Refused (`field_not_allowed`) from version 1 on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    #[serde(rename = "get_config")]
    GetConfig,
    /// The NAT classification (#568): [`ControlResponse::NatStatus`].
    #[serde(rename = "get_nat_status")]
    GetNatStatus,
    /// Start a bit error rate test towards `peer` (#557): this node sends a
    /// PRBS test stream, the peer counts errors and reports back. The peer
    /// must allow it (`bert_allow=true`). Unset fields take the defaults
    /// ([`BERT_DEFAULT_RATE_KBPS`] and so on). Answered at once with the
    /// new test's [`ControlResponse::Bert`]; poll [`ControlCmd::BertStatus`].
    #[serde(rename = "bert_start")]
    BertStart {
        /// Public key (hex), mesh address or alias.
        peer: String,
        #[serde(default)]
        pattern: Option<crate::bert::BertPattern>,
        #[serde(default)]
        transport: Option<crate::bert::BertTransport>,
        #[serde(default)]
        rate_kbps: Option<u32>,
        #[serde(default)]
        duration_secs: Option<u32>,
        #[serde(default)]
        payload_len: Option<u16>,
    },
    /// A test's state and, once done, its report. `id` unset: the latest.
    #[serde(rename = "bert_status")]
    BertStatus {
        #[serde(default)]
        id: Option<String>,
    },
    /// Stop a bit error rate test on this node, as sender or receiver: test
    /// `id`, or with none the one running.
    #[serde(rename = "bert_stop")]
    BertStop {
        #[serde(default)]
        id: Option<String>,
    },
    /// Rename this node's local device name (admin tier, #383).
    #[serde(rename = "rename")]
    Rename { name: String },
    /// Inspect runtime DNS stub resolver & split-DNS status (read tier, #383, #375).
    #[serde(rename = "dns_status")]
    DnsStatus,
    /// Query the daemon's `NameTable` directly for a device name (read tier, #383).
    #[serde(rename = "dns_lookup")]
    DnsLookup { name: String },
    /// Inspect runtime opt-in mDNS / DNS-SD mesh reflector status (read tier, #383).
    #[serde(rename = "mdns_status")]
    MdnsStatus,
}

/// `bert_start`'s rate when none is given, kbit/s.
pub const BERT_DEFAULT_RATE_KBPS: u32 = 2_000;
/// `bert_start`'s duration when none is given, seconds.
pub const BERT_DEFAULT_DURATION_SECS: u32 = 10;
/// `bert_start`'s UDP payload size when none is given, bytes.
pub const BERT_DEFAULT_PAYLOAD_LEN: u16 = 1200;

/// How much power a control command needs, lowest first. A peer granted a
/// tier may run every command at or below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlTier {
    /// Look at the daemon: status, peers, routes, metrics, config.
    Read,
    /// Run the tunnel without changing who is in it: FEC, DAITA and
    /// split-tunnel settings, pings, traces, crypto counters.
    Operate,
    /// Change membership or the daemon itself: peers, transports, tickets,
    /// certificates, rekeys, XDP mode, reloads.
    Admin,
}

impl ControlTier {
    /// The tier's name, as the config and error messages spell it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Operate => "operate",
            Self::Admin => "admin",
        }
    }
}

impl ControlCmd {
    /// The tier a peer needs to run this command.
    pub fn tier(&self) -> ControlTier {
        match self {
            Self::Hello { .. }
            | Self::Subscribe { .. }
            | Self::Unsubscribe
            | Self::Status
            | Self::ListPeers
            | Self::CertStatus
            | Self::GetFecStatus
            | Self::GetDaitaStatus
            | Self::GetRoutes
            | Self::GetTopology
            | Self::GetSplitTunnelStatus
            | Self::GetMetrics { .. }
            | Self::GetXdpStatus
            | Self::GetNatStatus
            | Self::GetConfig
            | Self::BertStatus { .. }
            | Self::DnsStatus
            | Self::DnsLookup { .. }
            | Self::MdnsStatus => ControlTier::Read,
            Self::SetFecConfig { .. }
            | Self::SetDaitaConfig { .. }
            | Self::SetSplitTunnelConfig { .. }
            | Self::PingPeer { .. }
            | Self::TracePath { .. }
            | Self::GetCryptoStatus { .. } => ControlTier::Operate,
            Self::AddPeer { .. }
            | Self::RemovePeer { .. }
            | Self::SetTransport { .. }
            | Self::CertRenew
            | Self::TriggerRekey { .. }
            | Self::SetXdpMode { .. }
            | Self::CreateTicket { .. }
            | Self::Reload { .. }
            | Self::BertStart { .. }
            | Self::BertStop { .. }
            | Self::Rename { .. } => ControlTier::Admin,
        }
    }

    /// Whether this command needs more than the read tier.
    pub fn is_privileged(&self) -> bool {
        self.tier() > ControlTier::Read
    }
}

const fn default_true() -> bool {
    true
}

/// The shortest telemetry interval a client may ask for.
pub const MIN_TELEMETRY_INTERVAL_MS: u64 = 100;

/// The longest telemetry interval a client may ask for (an hour).
pub const MAX_TELEMETRY_INTERVAL_MS: u64 = 3_600_000;

/// One telemetry frame: the daemon-wide counters and, if asked for, every
/// peer's stats (state, RTT, traffic, FEC recoveries) when the daemon has
/// refreshed them since the previous frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryFrame {
    /// Counts frames on this subscription from 0, so a client sees gaps.
    pub seq: u64,
    pub snapshot: crate::metrics::TelemetrySnapshot,
    /// Every peer's stats, in the first frame and whenever the daemon has
    /// refreshed them since; absent otherwise (keep the last list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<PeerStats>>,
}

const fn default_ping_count() -> u32 {
    4
}

const fn default_ping_timeout_ms() -> u64 {
    2000
}

/// AF_XDP data path counters beyond the ring drop counters (#531).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct XdpPathCounters {
    /// Kernel: RX descriptors it refused (`rx_invalid_descs`).
    pub rx_invalid_descs: u64,
    /// Kernel: times it found the TX ring empty when kicked
    /// (`tx_ring_empty_descs`).
    pub tx_ring_empty_descs: u64,
    /// Redirected frames that were not a deliverable UDP datagram (dropped).
    pub rx_malformed: u64,
    /// Redirected frames to an address the listener does not take (dropped).
    pub rx_not_local: u64,
    /// Datagrams sent on the kernel UDP socket instead of the TX ring (not
    /// drops). Includes `tx_ring_full` and `tx_build_errors`.
    pub tx_kernel_fallbacks: u64,
    /// Of `tx_kernel_fallbacks`: the TX ring or chunk pool was full.
    pub tx_ring_full: u64,
    /// Of `tx_kernel_fallbacks`: the frame could not be built.
    pub tx_build_errors: u64,
    /// Of `tx_kernel_fallbacks`: the TX ring was stalled, after a hard kick
    /// error (link down) or after the kernel held a frame 2 s without
    /// completing it (and a kick to nudge it did not help).
    pub tx_stalled: u64,
    /// Failed send calls (TX kick or kernel socket), plus staged frames the
    /// TX ring had no room for (dropped; never expected), plus the datagrams
    /// the kernel held when the TX ring was stalled for making no progress
    /// (once per stall).
    pub tx_errors: u64,
    /// Frames received over more than one descriptor (multi-buffer, #542).
    pub rx_multi_buffer: u64,
    /// Frames sent over more than one descriptor (multi-buffer, #542).
    pub tx_multi_buffer: u64,
    /// Redirected datagrams from a martian source (loopback, multicast,
    /// broadcast, unspecified, reserved) or this host's own address
    /// (dropped).
    pub rx_martian: u64,
    /// Redirected datagrams with a wrong UDP checksum (dropped).
    pub rx_bad_checksum: u64,
}

/// The adaptive FEC controller's state, summed over established peers (#522).
///
/// The counters belong to each peer's session; a rekey carries them to the
/// new epoch.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FecAdaptiveStatus {
    /// Source symbols sent (one per packet for full-size packets).
    pub source_symbols_tx: u64,
    /// Repair symbols planned alongside them (parity and up-front copies).
    /// ARQ resends are not in it: see `retransmits_tx`.
    pub repair_symbols_tx: u64,
    /// Packets resent after the peer reported them lost (ARQ), each with
    /// one or two repair symbols of its own (none under `fec_preset=off`);
    /// none of it is in `source_symbols_tx` or `repair_symbols_tx`. `None`
    /// from a daemon that does not report it. Unlike the other counters it
    /// covers the current session epoch only and restarts at zero on each
    /// rekey. `retransmit_symbols_tx` counts the symbols of these resends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmits_tx: Option<u64>,
    /// The highest raw (pre-FEC) loss estimate of any peer's Bulk class, in %.
    pub bulk_raw_loss_pct: f32,
    /// Whether any peer's Bulk class is sending copies of every packet up front.
    pub bulk_proactive: bool,
    /// Symbols sent again in answer to the peer's NACKs (ARQ): with the repair
    /// symbols, the rest of the wire cost beyond the source. `None` from a
    /// daemon that does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmit_symbols_tx: Option<u64>,
}

/// A route left out of the kernel (see [`ControlResponse::Status`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteNotInstalled {
    /// The prefix, e.g. `0.0.0.0/0`.
    pub route: String,
    pub reason: String,
}

/// The exit of one IP family (#573).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitStatus {
    /// `IPv4` or `IPv6`.
    pub family: String,
    /// - `active`: all public traffic goes through the exit;
    /// - `partial`: an exit is up, but not for everything, see `direct` and
    ///   `uncovered`;
    /// - `unchecked`: one was put in place and left there, but the last look at
    ///   the host failed, see `reason`;
    /// - `blocked`: `require_exit` is set and there is no exit;
    /// - `not-blocked`: the same, but blocking is not possible;
    /// - `ended`: there was one, and traffic now leaves directly;
    /// - `inactive`: one is offered or configured, but not in place;
    /// - `unused`: this family has none, the other has.
    pub state: String,
    /// `require_exit` is set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    /// Why it is not `active` or `partial`, or what failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the last exit ended (Unix time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// What goes by the host's own routes beside the exit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct: Vec<String>,
    /// Public space the exit has no route for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncovered: Vec<String>,
}

impl ExitStatus {
    /// One line. `now`: Unix time.
    pub fn summary(&self, now: u64) -> String {
        const SHOWN: usize = 4;
        let ago = self
            .since
            .map(|t| match now.saturating_sub(t) {
                s @ 0..=119 => format!(" {s} s ago"),
                s @ 120..=7199 => format!(" {} min ago", s / 60),
                s => format!(" {} h ago", s / 3600),
            })
            .unwrap_or_default();
        let why = self.reason.as_deref().unwrap_or("unknown reason");
        let mut out = match self.state.as_str() {
            "active" => "active".to_string(),
            "partial" => "active, NOT ALL TRAFFIC".into(),
            "unchecked" => format!("left in place, LAST CHECK FAILED: {why}"),
            "blocked" if ago.is_empty() => format!("REQUIRED, traffic is blocked: {why}"),
            "blocked" => format!("REQUIRED, traffic is blocked: {why} (ended{ago})"),
            "not-blocked" => format!("REQUIRED BUT NOT BLOCKED, traffic leaves directly: {why}"),
            "ended" => format!("ENDED{ago}, traffic leaves directly: {why}"),
            "unused" => format!("not used, traffic leaves directly: {why}"),
            _ => format!("not active, traffic leaves directly: {why}"),
        };
        if !self.uncovered.is_empty() {
            out += &format!("; no route for {}", short_list(&self.uncovered, SHOWN));
        }
        if !self.direct.is_empty() {
            out += &format!("; direct: {}", short_list(&self.direct, SHOWN));
        }
        out
    }
}

/// `items` for a message: the first `shown`, and how many more.
pub fn short_list(items: &[String], shown: usize) -> String {
    let head = items[..items.len().min(shown)].join(", ");
    match items.len().saturating_sub(shown) {
        0 => head,
        more => format!("{head} and {more} more"),
    }
}

/// Outbound control command responses returned to clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum ControlResponse {
    /// One frame of a [`ControlCmd::Subscribe`] stream.
    Telemetry {
        ok: bool,
        telemetry: TelemetryFrame,
    },
    /// A bit error rate test (#557), from `bert_start` or `bert_status`.
    /// Before the variants whose fields are all optional, so that the
    /// untagged decoder picks it by its `bert` field.
    Bert {
        ok: bool,
        bert: crate::bert::BertStatus,
    },
    /// The version a [`ControlCmd::Hello`] settled on.
    Hello {
        ok: bool,
        protocol_version: u32,
        supported: VersionRange,
    },
    Status {
        ok: bool,
        version: String,
        node_addr: String,
        device: String,
        #[serde(default)]
        public_key: String,
        #[serde(default)]
        listen_port: u16,
        #[serde(default)]
        network_id: String,
        peers_count: usize,
        uptime_secs: u64,
        #[serde(default)]
        ca_status: Option<String>,
        #[serde(default)]
        spsc_queue_drops: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mesh_ipv4: Option<String>,
        /// The rendezvous relays this node uses (#386), primary first.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        relays: Vec<RelayStatus>,
        /// With a controller (#464): the pinned key (hex) every network map
        /// frame is verified against; for a node enrolled before the map was
        /// signed that pinned none, `unverified`, or `refused` under
        /// `control_require_signed_map`. Absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        netmap_key: Option<String>,
        /// Each exit route (a `/0` or a `/1`) refused on FreeBSD and
        /// OpenBSD, with "exit is NOT active; traffic leaves by the normal
        /// route, outside the tunnel.". Absent with none (always on Linux).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exit_routes: Vec<String>,
        /// The NAT classification (#568), with a UDP rendezvous server.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nat: Option<Box<NatStatus>>,
        /// The exit, one entry per IP family (#573). Absent if there is none
        /// and none is wanted.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exits: Vec<ExitStatus>,
        /// Routes this node wants that are not in the kernel, and why: an exit
        /// that cannot be, or a prefix the host already has a route for.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        routes_not_installed: Vec<RouteNotInstalled>,
        /// What to know about the host's own routes: those an exit ignores,
        /// or a default route an older version left on the device (#573).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        route_warnings: Vec<String>,
        /// Resolved local device name (#383).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_name: Option<String>,
        /// Configured mesh network name (#383).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_name: Option<String>,
        /// Configured DNS suffix (#383).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_suffix: Option<String>,
        /// Whether yipd's DNS resolver is turned on (#559); absent from a
        /// daemon that does not say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_enabled: Option<bool>,
        /// Whether it is listening, so serves that zone: it can be on and
        /// not listening when binding its address failed (#559).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns_served: Option<bool>,
    },
    ListPeers {
        ok: bool,
        peers: Vec<PeerStats>,
    },
    CertStatus {
        ok: bool,
        not_before: u64,
        not_after: u64,
        ttl_remaining_secs: u64,
        renewal_threshold_secs: u64,
        is_threshold_ca: bool,
        /// An online renewal is running.
        #[serde(default)]
        renewal_in_progress: bool,
        /// Online renewals installed since the daemon started.
        #[serde(default)]
        renewals: u64,
        /// Why the last online renewal failed, until one succeeds.
        #[serde(default)]
        last_renewal_error: Option<String>,
        /// Why the last renewed certificate was not saved to the `cert=` file.
        #[serde(default)]
        cert_save_error: Option<String>,
    },
    CertRenew {
        ok: bool,
        renewed: bool,
        message: String,
        new_not_after: Option<u64>,
    },
    FecStatus {
        ok: bool,
        preset: String,
        redundancy_pct: u8,
        total_symbols_tx: u64,
        recovered_symbols_rx: u64,
        unrecoverable_burst_drops: u64,
        /// Recovered over recovered plus lost objects, in percent; `None`
        /// (JSON `null`) until FEC has had a loss to repair (#560).
        #[serde(default)]
        loss_recovery_rate_pct: Option<f32>,
        /// What the adaptive controller is doing now; absent from daemons
        /// before 0.3.0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adaptive: Option<FecAdaptiveStatus>,
    },
    DaitaStatus {
        ok: bool,
        preset: String,
        buckets: Vec<usize>,
        cover_interval_ms: Option<u64>,
        cover_burst_max: u64,
        jitter_max_ms: u64,
        authentic_bytes_tx: u64,
        padding_bytes_tx: u64,
        decoy_packets_tx: u64,
        decoy_bytes_tx: u64,
        padding_ratio_pct: f32,
        /// What of the defence does not run on every shard of a sharded
        /// node (#559); absent when it all does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shard_note: Option<String>,
    },
    Routes {
        ok: bool,
        routes: Vec<RouteEntry>,
    },
    Topology {
        ok: bool,
        topology: MeshTopologyGraph,
    },
    SplitTunnelStatus {
        ok: bool,
        enabled: bool,
        mode: String,
        cidrs: Vec<String>,
        domains: Vec<String>,
        apps: Vec<String>,
        /// Packets the rules kept out of the tunnel, dropped (#559): yipd
        /// does not route them out another interface.
        #[serde(alias = "bypassed_packets")]
        blocked_packets: u64,
        #[serde(alias = "bypassed_bytes")]
        blocked_bytes: u64,
        overlay_packets: u64,
        overlay_bytes: u64,
    },
    TracePath {
        ok: bool,
        target: String,
        /// Whether the peer answered a probe over its session.
        reachable: bool,
        hops: Vec<HopTrace>,
        /// `None` when the peer did not answer.
        #[serde(default)]
        total_rtt_ms: Option<f64>,
        /// Why the peer is unreachable, when it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    PingPeer {
        ok: bool,
        target: String,
        endpoint: Option<String>,
        sent: u32,
        received: u32,
        /// Lost probes in percent of those sent; `None` when none was sent.
        packet_loss_pct: Option<f64>,
        min_rtt_ms: Option<f64>,
        avg_rtt_ms: Option<f64>,
        max_rtt_ms: Option<f64>,
        stddev_rtt_ms: Option<f64>,
        /// The round trips of the probes answered, in ms, in order.
        samples: Vec<f64>,
        /// One entry per probe sent, in order: its round trip in ms, or
        /// `null` when no reply came within `timeout_ms`. Absent from
        /// daemons older than 0.3.0.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        replies: Vec<Option<f64>>,
        /// Why the numbers look as they do, when that needs saying (no
        /// reply at all, the session closed).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    CryptoStatus {
        ok: bool,
        sessions: Vec<PeerCryptoStatus>,
    },
    XdpStatus {
        ok: bool,
        interface: Option<String>,
        mode: String,
        bound_mode: String,
        attached_mode: String,
        zero_copy_supported: bool,
        prog_id: Option<u32>,
        /// Why no XDP program is attached (`attached_mode` `none`): AF_XDP
        /// setup failed at startup, or a runtime mode change left nothing
        /// attached, or one is in progress (#564). `None` while attached,
        /// and from older daemons.
        #[serde(default)]
        inactive_reason: Option<String>,
        queues_count: usize,
        hardware_offload_queues: Vec<u32>,
        umem_slabs: usize,
        umem_chunk_size: usize,
        umem_total_chunks: usize,
        /// Free UMEM chunks, or `None` (JSON `null`) when the daemon does
        /// not measure them (#560), or not yet (#564: until every shard's
        /// sockets have reported, within a second of opening).
        #[serde(default)]
        umem_free_chunks: Option<usize>,
        fill_ring_drops: u64,
        rx_ring_drops: u64,
        tx_ring_drops: u64,
        completion_ring_drops: u64,
        rx_packets: u64,
        tx_packets: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        /// AF_XDP data path counters (#531); absent from older daemons.
        #[serde(default)]
        path: XdpPathCounters,
        /// Why zero-copy is not in use when it was tried (refused, busy,
        /// or only some queues bound zero-copy); absent from older daemons.
        #[serde(default)]
        zero_copy_refused: Option<String>,
    },
    Metrics {
        ok: bool,
        metrics: crate::metrics::TelemetrySnapshot,
        prometheus: String,
    },
    Ticket {
        ok: bool,
        ticket: NetworkTicket,
        uri: String,
        #[serde(default)]
        qr_terminal: String,
    },
    Config {
        ok: bool,
        config: DaemonConfig,
    },
    /// [`ControlCmd::GetNatStatus`].
    NatStatus {
        ok: bool,
        nat: NatStatus,
    },
    Reload {
        ok: bool,
        message: String,
        reloaded: bool,
    },
    /// Runtime DNS stub resolver and split-DNS status (#383, #375).
    DnsStatus {
        ok: bool,
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listen_addr: Option<String>,
        os_backend: String,
        mesh_domain: String,
        #[serde(default)]
        fallback_upstreams: Vec<String>,
        #[serde(default)]
        split_rules: Vec<SplitDnsRuleInfo>,
    },
    /// Direct `NameTable` lookup response (#383).
    DnsLookup {
        ok: bool,
        query: String,
        found: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        canonical_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fqdn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ipv6: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ipv4: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    /// Runtime mDNS / DNS-SD mesh reflector status (#383).
    MdnsStatus {
        ok: bool,
        enabled: bool,
        #[serde(default)]
        services: Vec<String>,
        #[serde(default)]
        interfaces: Vec<String>,
        #[serde(default)]
        reflected_services: Vec<MdnsServiceInfo>,
    },
    Ack {
        ok: bool,
        message: String,
    },
    Err {
        ok: bool,
        error: String,
        #[serde(default)]
        code: ErrorCode,
        /// The daemon's versions, on an `unsupported_version` error.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supported: Option<VersionRange>,
    },
}

impl ControlResponse {
    /// A failed command: [`ErrorCode::Failed`] with `error` for people.
    pub fn err(error: impl Into<String>) -> Self {
        Self::err_with(ErrorCode::Failed, error)
    }

    /// A failure with a specific code.
    pub fn err_with(code: ErrorCode, error: impl Into<String>) -> Self {
        Self::Err {
            ok: false,
            error: error.into(),
            code,
            supported: None,
        }
    }

    /// No version in common with `client`.
    pub fn unsupported_version(client: VersionRange) -> Self {
        let ours = VersionRange::SUPPORTED;
        Self::Err {
            ok: false,
            error: format!(
                "no common protocol version: client speaks {}..={}, daemon speaks {}..={}",
                client.min_version, client.max_version, ours.min_version, ours.max_version
            ),
            code: ErrorCode::UnsupportedVersion,
            supported: Some(ours),
        }
    }
}

/// One split-DNS forwarding rule reported in [`ControlResponse::DnsStatus`] (#383, #375).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsRuleInfo {
    pub domain: String,
    pub upstreams: Vec<String>,
    pub origin: String,
}

/// One reflected remote mDNS / DNS-SD service reported in [`ControlResponse::MdnsStatus`] (#383).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdnsServiceInfo {
    pub service_type: String,
    pub instance: String,
    pub host: String,
    /// `None` when the reflected record carried no SRV port (#559): `null`,
    /// not port 0.
    #[serde(default)]
    pub port: Option<u16>,
    pub peer_node_id: String,
}

/// Static daemon configuration inspectable via control socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DaemonConfig {
    #[serde(default)]
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    #[serde(default)]
    pub peers: Vec<PeerConfigEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec: Option<FecConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daita: Option<DaitaConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_tunnel: Option<SplitTunnelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
}

/// A single remote peer configuration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PeerConfigEntry {
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
}

/// Supported Reed-Solomon dynamic FEC presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FecPreset {
    Off,
    Low,
    #[default]
    Adaptive,
    Hostile,
    Custom,
}

impl FecPreset {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Adaptive => "adaptive",
            Self::Hostile => "hostile",
            Self::Custom => "custom",
        }
    }

    pub const fn default_config(&self) -> FecConfig {
        match self {
            Self::Off => FecConfig {
                preset: *self,
                redundancy_pct: 0,
            },
            Self::Low => FecConfig {
                preset: *self,
                redundancy_pct: 5,
            },
            Self::Adaptive => FecConfig {
                preset: *self,
                redundancy_pct: 12,
            },
            Self::Hostile => FecConfig {
                preset: *self,
                redundancy_pct: 30,
            },
            Self::Custom => FecConfig {
                preset: *self,
                redundancy_pct: 15,
            },
        }
    }
}

impl FromStr for FecPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "low" => Ok(Self::Low),
            "adaptive" => Ok(Self::Adaptive),
            "hostile" => Ok(Self::Hostile),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "unknown FEC preset: {other} (valid: off, low, adaptive, hostile, custom)"
            )),
        }
    }
}

impl fmt::Display for FecPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Dynamic FEC runtime configuration.
///
/// Only the parity share is configurable: the codec picks each block's
/// source count from the object it carries, so the fixed `data_shards` /
/// `parity_shards` this used to carry were never applied and are gone
/// (#560). JSON from older daemons that still has them is read, the two
/// fields ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FecConfig {
    pub preset: FecPreset,
    pub redundancy_pct: u8,
}

impl FecConfig {
    /// Parity floor, in percent, that this configuration pins on every flow class.
    ///
    /// `None` means no floor: each class's adaptive controller follows measured
    /// loss, down to zero parity on a clean link. The stock `Adaptive` preset is
    /// the only such configuration — its `redundancy_pct` is a nominal figure
    /// for status output. Every other preset, and `Adaptive` with an explicitly
    /// overridden percentage, is an operator asking for that much parity always.
    pub fn parity_floor_pct(&self) -> Option<u8> {
        let nominal = FecPreset::Adaptive.default_config().redundancy_pct;
        if self.preset == FecPreset::Off
            || (self.preset == FecPreset::Adaptive && self.redundancy_pct == nominal)
        {
            None
        } else {
            Some(self.redundancy_pct)
        }
    }

    /// Whether FEC is off: no parity and no up-front copies at any loss
    /// (#560: `off` used to be a floor of 0 that the controller raised
    /// again after loss).
    pub fn is_off(&self) -> bool {
        self.preset == FecPreset::Off
    }

    /// The configuration an operator asked for with a preset and/or a
    /// parity percentage (`yipctl fec set -p/-r`, `fec_preset=` /
    /// `fec_redundancy=`) (#560). One rule for both:
    ///
    /// - A percentage alone pins that much parity: preset `custom`.
    /// - `off`, `low` and `hostile` fix their percentage (0, 5, 30): naming
    ///   one with its own value applies it, with any other value is refused.
    /// - `adaptive` follows measured loss, so it takes no percentage.
    /// - `custom` takes any percentage.
    pub fn from_request(
        preset: Option<FecPreset>,
        redundancy_pct: Option<u8>,
    ) -> Result<FecConfig, String> {
        if let Some(pct) = redundancy_pct {
            if pct > 100 {
                return Err(format!(
                    "redundancy percentage must be between 0 and 100, got {pct}"
                ));
            }
        }
        match (preset, redundancy_pct) {
            (None, None) => Err(
                "nothing to change: give a preset (off, low, adaptive, hostile, custom) \
                 and/or a redundancy percentage"
                    .into(),
            ),
            (None, Some(pct)) | (Some(FecPreset::Custom), Some(pct)) => Ok(FecConfig {
                preset: FecPreset::Custom,
                redundancy_pct: pct,
            }),
            (Some(p), None) => Ok(p.default_config()),
            (Some(FecPreset::Adaptive), Some(pct)) => Err(format!(
                "preset adaptive follows measured loss and takes no redundancy \
                 percentage: use preset custom for a fixed {pct}%"
            )),
            (Some(p), Some(pct)) => {
                let fixed = p.default_config();
                if fixed.redundancy_pct == pct {
                    Ok(fixed)
                } else {
                    Err(format!(
                        "preset {} fixes redundancy at {}%: use preset custom for {pct}%",
                        p.as_str(),
                        fixed.redundancy_pct
                    ))
                }
            }
        }
    }
}

impl Default for FecConfig {
    fn default() -> Self {
        FecPreset::Adaptive.default_config()
    }
}

/// Supported DAITA traffic defense presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DaitaPreset {
    #[default]
    Off,
    Low,
    Balanced,
    Max,
    Paranoid,
    Custom,
}

impl DaitaPreset {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Balanced => "balanced",
            Self::Max => "max",
            Self::Paranoid => "paranoid",
            Self::Custom => "custom",
        }
    }

    pub fn default_config(&self) -> DaitaConfig {
        match self {
            Self::Off => DaitaConfig {
                preset: *self,
                buckets: vec![],
                cover_interval_ms: None,
                cover_burst_max: 1,
                jitter_max_ms: 0,
            },
            Self::Low | Self::Balanced => DaitaConfig {
                preset: *self,
                buckets: vec![256, 512, 1024, 1420],
                cover_interval_ms: Some(500),
                cover_burst_max: 2,
                jitter_max_ms: 2,
            },
            Self::Max | Self::Paranoid => DaitaConfig {
                preset: *self,
                buckets: vec![512, 1420],
                cover_interval_ms: Some(150),
                cover_burst_max: 4,
                jitter_max_ms: 4,
            },
            Self::Custom => DaitaConfig {
                preset: *self,
                buckets: vec![256, 512, 1024, 1420],
                cover_interval_ms: Some(500),
                cover_burst_max: 2,
                jitter_max_ms: 2,
            },
        }
    }
}

impl FromStr for DaitaPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "low" => Ok(Self::Low),
            "balanced" => Ok(Self::Balanced),
            "max" => Ok(Self::Max),
            "paranoid" => Ok(Self::Paranoid),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "unknown DAITA preset: {other} (valid: off, low, balanced, max, paranoid, custom)"
            )),
        }
    }
}

impl fmt::Display for DaitaPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// DAITA traffic analysis defense runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaitaConfig {
    pub preset: DaitaPreset,
    #[serde(default)]
    pub buckets: Vec<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover_interval_ms: Option<u64>,
    #[serde(default)]
    pub cover_burst_max: u64,
    #[serde(default)]
    pub jitter_max_ms: u64,
}

impl Default for DaitaConfig {
    fn default() -> Self {
        DaitaPreset::Off.default_config()
    }
}

/// An entry in the active overlay routing table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RouteEntry {
    pub prefix: String,
    pub next_hop: String,
    pub peer_name: String,
    /// A session over the peer's own endpoint.
    pub direct: bool,
    /// A session through a relay. Neither this nor `direct`: no session,
    /// so no path (#558).
    #[serde(default)]
    pub relayed: bool,
    pub mtu: u16,
    /// Bytes the tunnel adds to each packet on this path (outer IP, UDP and
    /// yip framing); `None` when it is not fixed (relayed, obfuscated or
    /// QUIC paths) or there is no path yet.
    #[serde(default)]
    pub margin: Option<u16>,
    /// Route preference from the peer's measured RTT; `None` until an RTT
    /// has been measured.
    #[serde(default)]
    pub metric: Option<u32>,
}

/// A node in the projected mesh topology graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub ip: String,
    pub is_self: bool,
    pub is_relay: bool,
    /// The measured RTT; `None` for this node and for a peer not yet
    /// measured.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    pub kem_algo: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Latency classification for link visualization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LatencyCategory {
    #[default]
    Optimal,
    Normal,
    Elevated,
}

/// A bidirectional or directional edge in the projected mesh topology graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TopologyLink {
    pub source: String,
    pub target: String,
    pub direct: bool,
    /// Through a relay; neither this nor `direct`: no path yet (#558).
    #[serde(default)]
    pub relayed: bool,
    /// The measured RTT, `None` until measured; `metric` and
    /// `latency_category` are `None` with it.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub metric: Option<u32>,
    #[serde(default)]
    pub latency_category: Option<LatencyCategory>,
}

/// Complete network mesh topology projection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MeshTopologyGraph {
    pub nodes: Vec<TopologyNode>,
    pub links: Vec<TopologyLink>,
    pub total_peers: usize,
    pub direct_peers: usize,
    /// Peers reached through a relay; a peer with no path yet is neither
    /// direct nor relayed.
    pub relay_peers: usize,
    /// Mean RTT of the peers measured; `None` when none has been.
    #[serde(default)]
    pub avg_rtt_ms: Option<f64>,
}

/// Supported split-tunnel policy routing modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SplitMode {
    #[default]
    Exclude,
    Include,
}

impl SplitMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Exclude => "exclude",
            Self::Include => "include",
        }
    }
}

impl FromStr for SplitMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "exclude" => Ok(Self::Exclude),
            "include" => Ok(Self::Include),
            other => Err(format!(
                "unknown split mode: {other} (valid: exclude, include)"
            )),
        }
    }
}

impl fmt::Display for SplitMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Split-tunnel route and application bypass configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SplitTunnelConfig {
    pub enabled: bool,
    pub mode: SplitMode,
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
    pub apps: Vec<String>,
}

/// A single segment or hop along a mesh circuit trace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HopTrace {
    pub hop_index: u32,
    pub node_id: String,
    pub endpoint: Option<String>,
    /// The round trip measured to this hop; `None` when it did not answer.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    pub is_direct: bool,
    pub transport: String,
}

/// Statistics and probe samples from pinging a mesh peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PingPeerResult {
    pub target: String,
    pub endpoint: Option<String>,
    pub sent: u32,
    pub received: u32,
    pub packet_loss_pct: f64,
    pub min_rtt_ms: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub stddev_rtt_ms: Option<f64>,
    pub samples: Vec<f64>,
}

/// Active cryptographic session states and anti-replay floors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PeerCryptoStatus {
    pub peer: String,
    pub node_addr: String,
    pub endpoint: Option<String>,
    pub session_state: String,
    pub cipher_suite: String,
    pub current_epoch: Option<u64>,
    pub current_epoch_age_secs: Option<u64>,
    pub next_epoch: Option<u64>,
    pub previous_epoch: Option<u64>,
    pub rekey_in_flight: bool,
    pub send_counter: Option<u64>,
    pub replay_floor: Option<u64>,
    pub replay_latest: Option<u64>,
    pub last_accepted_init_tai64n: Option<String>,
}

/// eBPF XDP attachment and driver offload modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum XdpMode {
    #[default]
    Auto,
    Generic,
    Native,
    Offload,
}

impl XdpMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Generic => "generic",
            Self::Native => "native",
            Self::Offload => "offload",
        }
    }

    /// Convert mode into Linux kernel XDP attach flags.
    pub const fn to_flags(self) -> u32 {
        match self {
            Self::Auto => 0,
            Self::Generic => 2, // XDP_FLAGS_SKB_MODE
            Self::Native => 4,  // XDP_FLAGS_DRV_MODE
            Self::Offload => 8, // XDP_FLAGS_HW_MODE
        }
    }
}

impl FromStr for XdpMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "generic" | "skb" => Ok(Self::Generic),
            "native" | "drv" | "driver" => Ok(Self::Native),
            "offload" | "hw" | "hardware" => Ok(Self::Offload),
            other => Err(format!(
                "invalid xdp mode '{other}', expected one of: auto, generic, native, offload"
            )),
        }
    }
}

impl fmt::Display for XdpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Parse a CIDR string into an IP address and prefix length.
pub fn parse_cidr(cidr_str: &str) -> Result<(IpAddr, u8), String> {
    let parts: Vec<&str> = cidr_str.trim().split('/').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(format!("invalid CIDR syntax: '{cidr_str}'"));
    }
    let ip: IpAddr = parts[0]
        .parse()
        .map_err(|e| format!("invalid IP address '{}': {e}", parts[0]))?;
    let prefix = if parts.len() == 2 {
        let p: u8 = parts[1]
            .parse()
            .map_err(|e| format!("invalid prefix '{}': {e}", parts[1]))?;
        match ip {
            IpAddr::V4(_) if p > 32 => {
                return Err(format!("IPv4 prefix /{p} must be <= 32"));
            }
            IpAddr::V6(_) if p > 128 => {
                return Err(format!("IPv6 prefix /{p} must be <= 128"));
            }
            _ => p,
        }
    } else {
        match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    };
    Ok((ip, prefix))
}

/// Check if an IP address falls within a given CIDR subnet.
pub fn ip_matches_cidr(target: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (target, net) {
        (IpAddr::V4(t), IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = if prefix >= 32 {
                !0u32
            } else {
                !((1u32 << (32 - prefix)) - 1)
            };
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = if prefix >= 128 {
                !0u128
            } else {
                !((1u128 << (128 - prefix)) - 1)
            };
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

/// Extract destination IP address from raw IPv4 or IPv6 packet bytes.
pub fn extract_ip_dst(inner: &[u8]) -> Option<IpAddr> {
    if inner.len() >= 20 && inner[0] >> 4 == 4 {
        let mut octets = [0u8; 4];
        octets.copy_from_slice(&inner[16..20]);
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if inner.len() >= 40 && inner[0] >> 4 == 6 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&inner[24..40]);
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fec_request_applies_what_was_asked_or_says_why_not() {
        let req = |p: Option<FecPreset>, r: Option<u8>| FecConfig::from_request(p, r);
        let cfg = |preset, redundancy_pct| FecConfig {
            preset,
            redundancy_pct,
        };
        // #560: `-p hostile -r 30` was silently `custom`.
        assert_eq!(
            req(Some(FecPreset::Hostile), Some(30)),
            Ok(cfg(FecPreset::Hostile, 30))
        );
        let e = req(Some(FecPreset::Hostile), Some(25)).unwrap_err();
        assert!(e.contains("fixes redundancy at 30%"), "{e}");
        // `-r 12` on the default preset pinned nothing.
        assert_eq!(req(None, Some(12)), Ok(cfg(FecPreset::Custom, 12)));
        assert_eq!(req(None, Some(12)).unwrap().parity_floor_pct(), Some(12));
        assert!(req(Some(FecPreset::Adaptive), Some(12)).is_err());
        assert_eq!(
            req(Some(FecPreset::Custom), Some(7)),
            Ok(cfg(FecPreset::Custom, 7))
        );
        assert_eq!(req(Some(FecPreset::Off), None), Ok(cfg(FecPreset::Off, 0)));
        assert!(req(None, None).is_err());
        assert!(req(None, Some(101)).is_err());
        // Off is a ceiling, not a floor.
        assert!(cfg(FecPreset::Off, 0).is_off());
        assert_eq!(cfg(FecPreset::Off, 0).parity_floor_pct(), None);
    }

    #[test]
    fn only_stock_adaptive_has_no_parity_floor() {
        assert_eq!(FecConfig::default().parity_floor_pct(), None);
        assert_eq!(FecPreset::Off.default_config().parity_floor_pct(), None);
        for (preset, pct) in [(FecPreset::Low, 5), (FecPreset::Hostile, 30)] {
            assert_eq!(preset.default_config().parity_floor_pct(), Some(pct));
        }
        let pinned = FecConfig {
            redundancy_pct: 25,
            ..FecConfig::default()
        };
        assert_eq!(pinned.parity_floor_pct(), Some(25));
    }

    #[test]
    fn test_status_response_spsc_queue_drops_backward_compatibility() {
        // Payload from an older daemon lacking spsc_queue_drops
        let legacy_json = r#"{
            "ok": true,
            "version": "0.1.0",
            "node_addr": "fd00::1",
            "device": "yip0",
            "peers_count": 2,
            "uptime_secs": 120
        }"#;

        let resp: ControlResponse = serde_json::from_str(legacy_json)
            .expect("legacy status JSON must deserialize with default spsc_queue_drops");

        match resp {
            ControlResponse::Status {
                spsc_queue_drops,
                node_addr,
                ..
            } => {
                assert_eq!(node_addr, "fd00::1");
                assert_eq!(spsc_queue_drops, 0, "legacy status must default to 0 drops");
            }
            other => panic!("expected ControlResponse::Status, got {other:?}"),
        }

        // Payload with explicit non-zero spsc_queue_drops
        let modern_json = r#"{
            "ok": true,
            "version": "0.1.0",
            "node_addr": "fd00::2",
            "device": "yip0",
            "peers_count": 1,
            "uptime_secs": 60,
            "spsc_queue_drops": 42
        }"#;

        let resp_modern: ControlResponse =
            serde_json::from_str(modern_json).expect("modern status JSON must deserialize");

        match resp_modern {
            ControlResponse::Status {
                spsc_queue_drops, ..
            } => {
                assert_eq!(spsc_queue_drops, 42);
            }
            other => panic!("expected ControlResponse::Status, got {other:?}"),
        }
    }

    #[test]
    fn versions_negotiate_to_the_newest_common_one() {
        let r = |min_version, max_version| VersionRange {
            min_version,
            max_version,
        };
        assert_eq!(r(1, 3).negotiate(r(2, 5)), Some(3));
        assert_eq!(r(1, 1).negotiate(r(1, 1)), Some(1));
        assert_eq!(r(1, 1).negotiate(r(2, 3)), None);
        assert_eq!(r(2, 3).negotiate(r(1, 1)), None);
        assert_eq!(r(1, 3).negotiate(r(3, 2)), None, "an empty client range");
    }

    fn sample_nat() -> NatStatus {
        NatStatus {
            state: "done".into(),
            nat_type: "symmetric".into(),
            mapping: "address_and_port_dependent".into(),
            filtering: "address_and_port_dependent".into(),
            server: Some("198.51.100.1:51821".parse().unwrap()),
            mapped: Some("203.0.113.5:20000".parse().unwrap()),
            port_delta: Some(1),
            predictable: true,
            provisional: false,
            prediction_enabled: true,
            reason: None,
            probes: vec![NatProbeResult {
                test: "base".into(),
                to: "198.51.100.1:51821".parse().unwrap(),
                reply_from: "198.51.100.1:51821".parse().unwrap(),
                sent: 1,
                answered: true,
                mapped: Some("203.0.113.5:20000".parse().unwrap()),
            }],
            age_ms: Some(1_200),
        }
    }

    /// The JSON shape `yipctl nat --json` prints and yip-client reads
    /// (#568): pinned so a rename is a deliberate, visible change.
    #[test]
    fn nat_status_json_shape() {
        let v = serde_json::to_value(ControlResponse::NatStatus {
            ok: true,
            nat: sample_nat(),
        })
        .unwrap();
        let want = serde_json::json!({
            "ok": true,
            "nat": {
                "state": "done",
                "nat_type": "symmetric",
                "mapping": "address_and_port_dependent",
                "filtering": "address_and_port_dependent",
                "server": "198.51.100.1:51821",
                "mapped": "203.0.113.5:20000",
                "port_delta": 1,
                "predictable": true,
                "provisional": false,
                "prediction_enabled": true,
                "probes": [{
                    "test": "base",
                    "to": "198.51.100.1:51821",
                    "reply_from": "198.51.100.1:51821",
                    "sent": 1,
                    "answered": true,
                    "mapped": "203.0.113.5:20000"
                }],
                "age_ms": 1200
            }
        });
        assert_eq!(v, want);
        // An older daemon's status (no `nat`) still decodes, and a client
        // given only a state gets defaults for the rest.
        let n: NatStatus = serde_json::from_str(r#"{"state":"probing"}"#).unwrap();
        assert_eq!(n.state, "probing");
        assert!(n.probes.is_empty());
    }

    /// Responses are untagged: each must decode back as itself, an error
    /// without a code (an older daemon) as `failed`, and an unknown code
    /// (a newer one) as `failed` too.
    #[test]
    fn responses_round_trip_and_error_codes_degrade() {
        let bert_params = crate::bert::BertParams {
            pattern: crate::bert::BertPattern::Prbs31,
            transport: crate::bert::BertTransport::ZeroChecksum,
            rate_kbps: 2000,
            duration_ms: 10_000,
            payload_len: 1200,
        };
        for resp in [
            ControlResponse::Bert {
                ok: true,
                bert: crate::bert::BertStatus {
                    id: "00112233aabbccdd".into(),
                    peer: "ab".repeat(32),
                    phase: crate::bert::BertPhase::Done,
                    params: bert_params,
                    packets_sent: 10,
                    error: None,
                    report: Some(crate::bert::BertReport {
                        params: bert_params,
                        packets_sent: Some(10),
                        packets_received: 9,
                        packets_lost: 1,
                        packets_errored: 1,
                        packets_header_errored: 0,
                        packets_duplicate: 0,
                        packets_reordered: 0,
                        bits_tested: 84_000,
                        bit_errors: 2,
                        ber: 2.0 / 84_000.0,
                        ber_lower_95: 0.5,
                        ber_upper_95: 1.5,
                        errors_per_packet: crate::bert::BertErrorHistogram {
                            two_to_seven: 1,
                            ..Default::default()
                        },
                        seconds: 1,
                        errored_seconds: 1,
                        severely_errored_seconds: 0,
                        bursts: 1,
                        max_burst_bits: 2,
                        nic: vec![],
                        nic_counters_read: true,
                        sender_elapsed_ms: Some(1000),
                        packets_send_errors: Some(0),
                    }),
                },
            },
            ControlResponse::Bert {
                ok: true,
                bert: crate::bert::BertStatus {
                    id: "1".into(),
                    peer: "p".into(),
                    phase: crate::bert::BertPhase::Failed,
                    params: bert_params,
                    packets_sent: 0,
                    error: Some("refused".into()),
                    report: None,
                },
            },
            ControlResponse::Hello {
                ok: true,
                protocol_version: 1,
                supported: VersionRange::SUPPORTED,
            },
            ControlResponse::err("peer not found"),
            ControlResponse::err_with(ErrorCode::Forbidden, "no"),
            ControlResponse::unsupported_version(VersionRange {
                min_version: 2,
                max_version: 3,
            }),
            ControlResponse::Ack {
                ok: true,
                message: "done".into(),
            },
            ControlResponse::Telemetry {
                ok: true,
                telemetry: TelemetryFrame {
                    seq: 7,
                    snapshot: crate::metrics::TelemetrySnapshot::default(),
                    peers: Some(Vec::new()),
                },
            },
            ControlResponse::NatStatus {
                ok: true,
                nat: sample_nat(),
            },
        ] {
            let json = serde_json::to_string(&resp).unwrap();
            let back: ControlResponse = serde_json::from_str(&json).unwrap();
            assert_eq!(back, resp, "{json}");
        }
        let old: ControlResponse = serde_json::from_str(r#"{"ok":false,"error":"x"}"#).unwrap();
        assert_eq!(old, ControlResponse::err("x"));
        let newer: ControlResponse =
            serde_json::from_str(r#"{"ok":false,"error":"x","code":"from_the_future"}"#).unwrap();
        assert_eq!(newer, ControlResponse::err("x"));
        let json = serde_json::to_string(&ControlResponse::err_with(
            ErrorCode::UnsupportedVersion,
            "x",
        ))
        .unwrap();
        assert!(json.contains(r#""code":"unsupported_version""#), "{json}");
    }

    #[test]
    fn test_control_cmd_privilege_classification() {
        assert!(!ControlCmd::Status.is_privileged());
        assert!(!ControlCmd::ListPeers.is_privileged());
        assert!(!ControlCmd::CertStatus.is_privileged());
        assert!(!ControlCmd::GetFecStatus.is_privileged());
        assert!(!ControlCmd::GetDaitaStatus.is_privileged());
        assert!(!ControlCmd::GetRoutes.is_privileged());
        assert!(!ControlCmd::GetTopology.is_privileged());
        assert!(!ControlCmd::GetSplitTunnelStatus.is_privileged());
        assert!(!ControlCmd::GetMetrics { peer: None }.is_privileged());
        assert!(!ControlCmd::GetXdpStatus.is_privileged());
        assert!(!ControlCmd::GetNatStatus.is_privileged());
        assert!(!ControlCmd::GetConfig.is_privileged());
        assert!(!ControlCmd::DnsStatus.is_privileged());
        assert!(!ControlCmd::DnsLookup {
            name: "laptop".into()
        }
        .is_privileged());
        assert!(!ControlCmd::MdnsStatus.is_privileged());

        assert!(ControlCmd::AddPeer {
            public_key: "abc".into(),
            endpoint: None,
            transport: None,
            alias: None,
            pq_public_key: None,
        }
        .is_privileged());
        assert!(ControlCmd::RemovePeer {
            public_key: "abc".into(),
        }
        .is_privileged());
        assert!(ControlCmd::Reload { path: None }.is_privileged());
        assert!(ControlCmd::CertRenew.is_privileged());
        assert!(ControlCmd::CreateTicket {
            name: None,
            route_mode: None,
            endpoint: None,
        }
        .is_privileged());
    }

    #[test]
    fn a_subscription_includes_the_peers_unless_told_not_to() {
        let sub = |json: &str| serde_json::from_str::<ControlCmd>(json).unwrap();
        assert_eq!(
            sub(r#"{"cmd":"subscribe","interval_ms":500}"#),
            ControlCmd::Subscribe {
                interval_ms: 500,
                peers: true
            }
        );
        assert_eq!(
            sub(r#"{"cmd":"subscribe","interval_ms":500,"peers":false}"#),
            ControlCmd::Subscribe {
                interval_ms: 500,
                peers: false
            }
        );
    }

    /// Every name in the list is a command, once, and every command is in
    /// the list: a bare `{"cmd": name}` is never an unknown variant, and
    /// each unit command's own name is listed.
    #[test]
    fn command_names_lists_every_command() {
        let mut seen = std::collections::HashSet::new();
        for name in COMMAND_NAMES {
            assert!(seen.insert(name), "{name} twice");
            let json = format!(r#"{{"cmd":"{name}"}}"#);
            if let Err(e) = serde_json::from_str::<ControlCmd>(&json) {
                assert!(!e.to_string().contains("unknown variant"), "{name}: {e}");
            }
        }
        assert!(serde_json::from_str::<ControlCmd>(r#"{"cmd":"no_such"}"#).is_err());
        assert_eq!(COMMAND_NAMES.len(), 36);
        for cmd in [
            ControlCmd::Status,
            ControlCmd::ListPeers,
            ControlCmd::CertStatus,
            ControlCmd::CertRenew,
            ControlCmd::GetFecStatus,
            ControlCmd::GetDaitaStatus,
            ControlCmd::GetRoutes,
            ControlCmd::GetTopology,
            ControlCmd::GetSplitTunnelStatus,
            ControlCmd::GetXdpStatus,
            ControlCmd::GetConfig,
            ControlCmd::GetNatStatus,
            ControlCmd::DnsStatus,
            ControlCmd::MdnsStatus,
            ControlCmd::Unsubscribe,
        ] {
            let v = serde_json::to_value(&cmd).unwrap();
            let name = v["cmd"].as_str().unwrap();
            assert!(COMMAND_NAMES.contains(&name), "{name} missing");
        }
    }

    #[test]
    fn each_command_needs_its_tier() {
        let tier = |json: &str| {
            serde_json::from_str::<ControlCmd>(json)
                .unwrap_or_else(|e| panic!("{json}: {e}"))
                .tier()
        };
        for json in [
            r#"{"cmd":"hello","min_version":1,"max_version":1}"#,
            r#"{"cmd":"status"}"#,
            r#"{"cmd":"get_config"}"#,
            r#"{"cmd":"get_nat_status"}"#,
            r#"{"cmd":"bert_status"}"#,
            r#"{"cmd":"dns_status"}"#,
            r#"{"cmd":"dns_lookup","name":"laptop"}"#,
            r#"{"cmd":"mdns_status"}"#,
        ] {
            assert_eq!(tier(json), ControlTier::Read, "{json}");
        }
        for json in [
            r#"{"cmd":"set_fec_config"}"#,
            r#"{"cmd":"set_daita_config"}"#,
            r#"{"cmd":"set_split_tunnel"}"#,
            r#"{"cmd":"ping_peer","peer_node_id":"x"}"#,
            r#"{"cmd":"trace_path","peer_node_id":"x"}"#,
            r#"{"cmd":"get_crypto_status"}"#,
        ] {
            assert_eq!(tier(json), ControlTier::Operate, "{json}");
        }
        for json in [
            r#"{"cmd":"add_peer","public_key":"x"}"#,
            r#"{"cmd":"remove_peer","public_key":"x"}"#,
            r#"{"cmd":"set_transport","public_key":"x","transport":"udp"}"#,
            r#"{"cmd":"cert_renew"}"#,
            r#"{"cmd":"trigger_rekey","peer":"x"}"#,
            r#"{"cmd":"set_xdp_mode","mode":"off"}"#,
            r#"{"cmd":"create_ticket"}"#,
            r#"{"cmd":"reload"}"#,
            r#"{"cmd":"bert_start","peer":"x"}"#,
            r#"{"cmd":"bert_stop"}"#,
            r#"{"cmd":"rename","name":"laptop"}"#,
        ] {
            assert_eq!(tier(json), ControlTier::Admin, "{json}");
        }
        assert!(ControlTier::Read < ControlTier::Operate);
        assert!(ControlTier::Operate < ControlTier::Admin);
        let names: Vec<_> = [ControlTier::Read, ControlTier::Operate, ControlTier::Admin]
            .map(ControlTier::name)
            .into();
        assert_eq!(names, ["read", "operate", "admin"]);
    }

    #[test]
    fn dns_control_cmd_and_response_round_trip() {
        let cmd_status = ControlCmd::DnsStatus;
        let json = serde_json::to_string(&cmd_status).unwrap();
        assert_eq!(json, r#"{"cmd":"dns_status"}"#);
        assert_eq!(
            serde_json::from_str::<ControlCmd>(&json).unwrap(),
            cmd_status
        );

        let cmd_lookup = ControlCmd::DnsLookup {
            name: "alpha.yip.internal".into(),
        };
        let json = serde_json::to_string(&cmd_lookup).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlCmd>(&json).unwrap(),
            cmd_lookup
        );

        let resp_status = ControlResponse::DnsStatus {
            ok: true,
            enabled: true,
            listen_addr: Some("[fd12::1]:53".into()),
            os_backend: "systemd-resolved".into(),
            mesh_domain: "yip.internal".into(),
            fallback_upstreams: vec!["1.1.1.1:53".into()],
            split_rules: vec![SplitDnsRuleInfo {
                domain: "corp.example".into(),
                upstreams: vec!["10.0.0.53:53".into()],
                origin: "ctrl".into(),
            }],
        };
        let json = serde_json::to_string(&resp_status).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&json).unwrap(),
            resp_status
        );

        let resp_lookup = ControlResponse::DnsLookup {
            ok: true,
            query: "alpha".into(),
            found: true,
            canonical_name: Some("alpha".into()),
            fqdn: Some("alpha.yip.internal".into()),
            ipv6: Some("fd12::1".into()),
            ipv4: Some("10.99.0.1".into()),
            source: Some("ca_pinned".into()),
        };
        let json = serde_json::to_string(&resp_lookup).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&json).unwrap(),
            resp_lookup
        );
    }

    #[test]
    fn mdns_control_cmd_and_response_round_trip() {
        let cmd = ControlCmd::MdnsStatus;
        assert_eq!(cmd.tier(), ControlTier::Read);
        assert!(!cmd.is_privileged());
        let json = serde_json::to_string(&cmd).unwrap();
        assert_eq!(json, r#"{"cmd":"mdns_status"}"#);
        assert_eq!(serde_json::from_str::<ControlCmd>(&json).unwrap(), cmd);

        let resp_disabled = ControlResponse::MdnsStatus {
            ok: true,
            enabled: false,
            services: Vec::new(),
            interfaces: Vec::new(),
            reflected_services: Vec::new(),
        };
        let json_disabled = serde_json::to_string(&resp_disabled).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&json_disabled).unwrap(),
            resp_disabled
        );

        let resp_enabled = ControlResponse::MdnsStatus {
            ok: true,
            enabled: true,
            services: vec!["_ssh._tcp".into()],
            interfaces: vec!["eth0".into()],
            reflected_services: vec![MdnsServiceInfo {
                service_type: "_ssh._tcp".into(),
                instance: "host-b._ssh._tcp.local".into(),
                host: "desktop-2.local".into(),
                port: Some(22),
                peer_node_id: "bb".repeat(16),
            }],
        };
        let json_enabled = serde_json::to_string(&resp_enabled).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&json_enabled).unwrap(),
            resp_enabled
        );
    }

    #[test]
    fn fec_config_is_off_and_100_pct_boundary() {
        assert!(!FecConfig::default().is_off());
        let off = FecConfig::from_request(Some(FecPreset::Off), None).unwrap();
        assert!(off.is_off());
        let full = FecConfig::from_request(None, Some(100)).unwrap();
        assert_eq!(full.redundancy_pct, 100);
        assert!(FecConfig::from_request(None, Some(101)).is_err());
    }
}
