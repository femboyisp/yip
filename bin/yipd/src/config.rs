//! Static two-peer config for the yip daemon.
//!
//! The config file is a simple `key=value` text format (one pair per line,
//! `#`-prefixed comment lines and blank lines are ignored). All three 32-byte
//! keys are hex-encoded (64 hex digits). No external parser is required.

// The mesh fields (`ca_public`/`cert`/`roots`/`member_sign_private`/
// `network_id`) are parsed here in Task 5 but only *read* once Task 6 wires
// `Membership::new` into `tunnel.rs`; until then they're dead code outside
// this module's own tests.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};

use crate::mode::TunnelMode;
use yip_membership::names::{
    fallback_device_name, sanitize_label, validate_label, validate_own_label,
};
use yip_membership::{Cert, NodeId, RootSet};

/// Default mesh DNS suffix (ICANN-reserved `.internal`).
pub const DEFAULT_DNS_SUFFIX: &str = "internal";

/// Default mesh network name when `network_name=` is omitted.
pub const DEFAULT_NETWORK_NAME: &str = "yip";

/// Default per-peer mDNS control message rate limit (messages/sec).
pub const DEFAULT_MDNS_RATE_LIMIT: u32 = 20;

/// Unreserved TLDs that are accepted for `dns_suffix=` but trigger a load-time
/// warning because they commonly collide with external or enterprise DNS.
const RISKY_DNS_SUFFIXES: &[&str] = &["lan", "vpn", "corp", "mail", "private"];

/// The plausible default listen port (looks like HTTPS to DPI port-matching)
/// used when `listen` is absent or gives only an IP with no port — anti-DPI
/// R8 (#45).
pub(crate) const DEFAULT_LISTEN_PORT: u16 = 443;

/// Fallback listen port applied at bind time (see `tunnel.rs`) if binding
/// [`DEFAULT_LISTEN_PORT`] fails (e.g. unprivileged process, port in use by a
/// real HTTPS server) — Task 2.
pub(crate) const FALLBACK_LISTEN_PORT: u16 = 8443;

/// Wire transport selected via `transport=quic|tls|raw|udp` (absent ⇒
/// `RawUdp`).
///
/// Used for the node default and for overrides inside a `[peer]` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    #[default]
    RawUdp,
    Quic,
    Tls,
}

impl TransportMode {
    /// Parse a transport name: `udp` (or `raw`), `quic` or `tls`. The one
    /// parser for `transport=` (node-wide and per peer), `yipctl peer add
    /// --transport` and `yipctl peer set-transport` (#565).
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "udp" | "raw" => Ok(Self::RawUdp),
            "quic" => Ok(Self::Quic),
            "tls" => Ok(Self::Tls),
            other => Err(format!(
                "unknown transport {other:?} (expected udp, raw, quic or tls)"
            )),
        }
    }

    /// The config/CLI name: `udp`, `quic` or `tls`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RawUdp => "udp",
            Self::Quic => "quic",
            Self::Tls => "tls",
        }
    }

    /// Whether this is a costume (QUIC or TLS) rather than raw UDP.
    pub fn is_costume(self) -> bool {
        self != Self::RawUdp
    }
}

/// Why peer traffic can't ride `transport` on this node, if it can't (#565).
/// The one validator for a per-peer `transport=` in the config file, `yipctl
/// peer add --transport` and `yipctl peer set-transport`.
///
/// The QUIC and TLS costumes bring their own wire framing, so the raw-UDP
/// defences (`obf_psk`, `cover_traffic_ms`, traffic defense / DAITA) are
/// mutually exclusive with them, per peer exactly as node-wide (#559). A
/// costume peer also needs a known endpoint: its path is pinned to Direct, so
/// it never falls back to raw punch or relay traffic.
pub fn peer_transport_refusal(
    transport: TransportMode,
    obf_psk: bool,
    cover_traffic: bool,
    traffic_defense: bool,
    has_endpoint: bool,
) -> Option<String> {
    if !transport.is_costume() {
        return None;
    }
    let t = transport.as_str();
    if obf_psk || cover_traffic {
        return Some(format!(
            "transport={t} is mutually exclusive with obf_psk/cover_traffic_ms \
             ({t} provides its own wire framing)"
        ));
    }
    if traffic_defense {
        return Some(format!(
            "transport={t} is mutually exclusive with traffic_defense (DAITA)"
        ));
    }
    if !has_endpoint {
        return Some(format!(
            "transport={t} needs the peer's endpoint: a {t} peer is reached directly only"
        ));
    }
    None
}

/// A dual-stack socket can report an IPv4 endpoint as IPv4-mapped IPv6.
/// Keep native IPv6 addresses intact, including link-local scope IDs.
pub(crate) fn canonical_endpoint(ep: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = ep {
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::new(v4.into(), v6.port());
        }
    }
    ep
}

/// A carrier is selected by destination socket address. Two raw UDP
/// peers can still share an address, including a relay.
pub(crate) fn check_carrier_endpoints(
    peers: impl IntoIterator<Item = (SocketAddr, TransportMode)>,
    relays: impl IntoIterator<Item = SocketAddr>,
) -> Result<(), String> {
    let mut by_address = HashMap::new();
    for (ep, mode) in peers {
        let ep = canonical_endpoint(ep);
        if let Some(old) = by_address.insert(ep, mode) {
            if old.is_costume() || mode.is_costume() {
                return Err(format!(
                    "duplicate peer endpoint {ep}: each QUIC or TLS peer needs a distinct IP:port"
                ));
            }
        }
    }
    for relay in relays {
        if by_address
            .get(&canonical_endpoint(relay))
            .is_some_and(|t| t.is_costume())
        {
            return Err(format!(
                "QUIC or TLS peer endpoint {relay} conflicts with a UDP relay"
            ));
        }
    }
    Ok(())
}

/// Whether the threaded data plane is used (`pipeline=off|on|auto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PipelineMode {
    #[default]
    Off,
    On,
    Auto,
}

/// Host OS DNS integration mode (`dns_mode=none|auto|resolv-conf|resolvconf|systemd-resolved`).
///
/// Strictly decoupled from the local DNS stub listener (`dns=on|off`): defaults
/// to [`DnsMode::None`] so `yipd` never mutates host DNS configuration unless
/// explicitly opted in via `dns_mode=` or `--accept-dns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    None,
    Auto,
    ResolvConf,
    Resolvconf,
    SystemdResolved,
}

impl DnsMode {
    /// Canonical lowercase configuration string for this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Auto => "auto",
            Self::ResolvConf => "resolv-conf",
            Self::Resolvconf => "resolvconf",
            Self::SystemdResolved => "systemd-resolved",
        }
    }

    /// Parse a `dns_mode=` configuration value.
    pub fn parse(raw: &str) -> io::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "auto" => Ok(Self::Auto),
            "resolv-conf" => Ok(Self::ResolvConf),
            "resolvconf" => Ok(Self::Resolvconf),
            "systemd-resolved" => Ok(Self::SystemdResolved),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid dns_mode {other:?} (want none|auto|resolv-conf|resolvconf|systemd-resolved)"
                ),
            )),
        }
    }
}

impl std::fmt::Display for DnsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An IPv4 or IPv6 CIDR prefix (used by `dns_allow_cidrs=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4(std::net::Ipv4Addr, u8),
    V6(std::net::Ipv6Addr, u8),
}

impl IpCidr {
    /// Returns `true` if `ip` falls within this CIDR prefix.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are matched against
    /// [`IpCidr::V4`] rules as well as [`IpCidr::V6`] rules.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4(net, prefix), IpAddr::V4(addr)) => ipv4_in_cidr(addr, net, prefix),
            (Self::V4(net, prefix), IpAddr::V6(addr)) => addr
                .to_ipv4_mapped()
                .is_some_and(|v4| ipv4_in_cidr(v4, net, prefix)),
            (Self::V6(net, prefix), IpAddr::V6(addr)) => ipv6_in_cidr(addr, net, prefix),
            (Self::V6(_, _), IpAddr::V4(_)) => false,
        }
    }
}

fn ipv4_in_cidr(addr: std::net::Ipv4Addr, net: std::net::Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 32 {
        return addr == net;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(addr) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(addr: std::net::Ipv6Addr, net: std::net::Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 128 {
        return addr == net;
    }
    let mask = !0u128 << (128 - prefix);
    (u128::from(addr) & mask) == (u128::from(net) & mask)
}

/// The most worker shards a node runs. A peer keeps the replay windows of up to
/// 8 sending shards apart ([`yip_crypto::SharedReplay`]); with more, two shards
/// share a window, and the slower one's packets are refused as too old.
const MAX_SHARDS: usize = 8;

fn too_many_shards(shards: usize) -> bool {
    shards > MAX_SHARDS
}

/// What `shards=auto` means, whatever the CPUs and peers. With several shards
/// a TCP connection through the tunnel can run many times slower on a long or
/// lossy path than with one, so more than one is only used when asked for.
pub const AUTO_SHARDS: usize = 1;

/// `shards`, or [`MAX_SHARDS`] with a warning if it is more.
fn cap_shards(shards: usize) -> usize {
    if too_many_shards(shards) {
        eprintln!("yipd: warning: shards={shards} is more than {MAX_SHARDS}; using {MAX_SHARDS}");
        return MAX_SHARDS;
    }
    shards
}

fn auto_pipeline_workers_for(cpus: usize) -> usize {
    cpus.saturating_sub(4).clamp(1, 4)
}

fn auto_pipeline_workers() -> usize {
    auto_pipeline_workers_for(available_cpus())
}

/// How many CPUs yipd may use, counted once: a reload or a join reads the
/// config on a thread that may be pinned to one of them, and what `auto`
/// means must not change with that.
fn available_cpus() -> usize {
    static CPUS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CPUS.get_or_init(|| std::thread::available_parallelism().map_or(1, |p| p.get()))
}

/// Default SNI presented by `transport=tls` when `tls_sni` is not
/// configured — a widely-fronted, unremarkable domain chosen so a mimicry
/// handshake doesn't stand out with a blank or bespoke SNI.
pub const DEFAULT_TLS_SNI: &str = "www.apple.com";

/// Where and how to reach the rendezvous+relay server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rendezvous {
    /// Plain UDP rendezvous (2b), `rendezvous=<ip:port>`.
    Udp(SocketAddr),
    /// Plain UDP rendezvous with hostname resolved at runtime, `rendezvous=<host:port>`.
    HostUdp { host: String, port: u16 },
    /// TLS relay-dial (3c.4), `rendezvous=tls://host:port`.
    Tls { host: String, port: u16 },
    /// REALITY relay-dial (REALITY.4a/4b), `rendezvous=reality://host:port?pbk=&sid=&sni=&verify=`.
    Reality {
        host: String,
        port: u16,
        /// Relay's REALITY X25519 public key (pinned; `pbk=` 64 hex).
        pubkey: [u8; 32],
        /// Auth short-id (`sid=` 16 hex).
        short_id: [u8; 8],
        /// Borrowed SNI presented in the crafted ClientHello (`sni=`).
        sni: String,
        /// Relay verification policy (`verify=on|off`, default `on` —
        /// REALITY.4b). `off` disables Xray-style relay authentication (the
        /// client no longer confirms it is talking to the genuine relay
        /// rather than an on-path MITM/decoy) — a downgrade, warned about at
        /// config load.
        verify: bool,
    },
}

/// If `port` is a canonical VPN/tunnel default port that DPI port-matches,
/// return the protocol it makes yip look like; `None` for a plausible port.
/// Used to warn (not reject) at config load — anti-DPI R8 (#45).
pub fn fingerprinted_vpn_port(port: u16) -> Option<&'static str> {
    match port {
        51820 => Some("WireGuard"),
        1194 => Some("OpenVPN"),
        500 | 4500 => Some("IPsec/IKE"),
        1701 => Some("L2TP"),
        1723 => Some("PPTP"),
        655 => Some("tinc"),
        _ => None,
    }
}

/// Configuration for a single remote peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    /// This peer's known direct UDP endpoint, or `None` if the peer is known
    /// only by public key (reachable only via rendezvous/relay once Task 6
    /// wires that path in).
    pub endpoint: Option<SocketAddr>,
    /// Optional human-readable nickname or alias for this peer.
    pub alias: Option<String>,
    /// Optional post-quantum KEM algorithm override for this peer.
    pub kem: Option<yip_crypto::PqKemAlgorithm>,
    /// Optional post-quantum public encapsulation key for this peer (GHSA-cw9q-4c58-hv9p).
    pub pq_public_key: Option<Vec<u8>>,
}

impl PeerConfig {
    /// Create a peer configuration without an alias.
    pub fn new(public_key: [u8; 32], endpoint: Option<SocketAddr>) -> Self {
        Self {
            public_key,
            endpoint,
            alias: None,
            kem: None,
            pq_public_key: None,
        }
    }

    /// Attach a human-readable alias to this peer configuration.
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        let a = alias.into().trim().to_string();
        if !a.is_empty() {
            self.alias = Some(a);
        }
        self
    }

    /// Attach an optional post-quantum public encapsulation key to this peer configuration.
    pub fn with_pq_public_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.pq_public_key = Some(key.into());
        self
    }

    /// Attach an explicit post-quantum KEM algorithm override to this peer configuration.
    pub fn with_kem(mut self, kem: yip_crypto::PqKemAlgorithm) -> Self {
        self.kem = Some(kem);
        self
    }
}

/// The largest useful size bucket: no tunnel datagram is larger.
pub const MAX_DEFENSE_BUCKET: usize = 1420;

/// Traffic-defence settings given on top of a base: the config file's
/// `defense_*` keys over its preset, or `yipctl daita set` options over the
/// running settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenseOverrides {
    pub buckets: Option<Vec<usize>>,
    /// `Some(0)` turns cover traffic off (`daita set --cover-interval 0`).
    pub cover_interval_ms: Option<u64>,
    pub cover_burst_max: Option<u64>,
    pub jitter_max_ms: Option<u64>,
}

impl DefenseOverrides {
    /// Whether nothing is overridden.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// `base` with `over` applied, checked as the config file is (#559): the
/// one rule for the config file, `reload` and `daita set`. `asked` is
/// whether the base itself asks for a defence (a preset other than off);
/// every override does too, except turning cover traffic off. Size buckets
/// under the `off` preset are refused: nothing pads to them.
pub fn resolve_traffic_defense(
    mut base: TrafficDefenseConfig,
    asked: bool,
    over: DefenseOverrides,
    transport: TransportMode,
    has_obf_psk: bool,
) -> Result<TrafficDefenseConfig, String> {
    let enabled = asked
        || over.buckets.is_some()
        || over.cover_interval_ms.is_some_and(|c| c != 0)
        || over.cover_burst_max.is_some()
        || over.jitter_max_ms.is_some();
    if let Some(b) = over.buckets {
        base.buckets = b;
    }
    if let Some(c) = over.cover_interval_ms {
        base.cover_interval_ms = (c != 0).then_some(c);
    }
    if let Some(b) = over.cover_burst_max {
        base.cover_burst_max = b;
    }
    if let Some(j) = over.jitter_max_ms {
        base.jitter_max_ms = j;
    }
    if base.preset == yip_obf::TrafficDefensePreset::Off && !base.buckets.is_empty() {
        return Err(
            "size buckets pad nothing under the off preset: choose a preset (balanced or \
             paranoid) as well"
                .into(),
        );
    }
    validate_traffic_defense(&base, enabled, transport, has_obf_psk)?;
    Ok(base)
}

/// [`validate_traffic_defense`]'s refusal without `obf_psk`.
pub const NEEDS_OBF_PSK: &str = "traffic_defense requires obf_psk";
/// [`validate_traffic_defense`]'s refusal over QUIC or TLS.
pub const NOT_WITH_QUIC_TLS: &str =
    "traffic_defense is mutually exclusive with transport=quic and transport=tls";

/// Bucket padding on its own (#567): `defense_buckets` or `daita_padding`
/// without a preset, in the config file and in `daita set`. The data path
/// pads only under a preset, so it runs under `Balanced` with its buckets
/// and none of its cover traffic, jitter or DAITA machine (`cover_ms`, the
/// legacy `cover_traffic_ms`, aside).
pub fn padding_only_defense(cover_ms: Option<u64>) -> TrafficDefenseConfig {
    let off = yip_obf::TrafficDefensePreset::Off;
    TrafficDefenseConfig {
        preset: yip_obf::TrafficDefensePreset::Balanced,
        buckets: yip_obf::TrafficDefensePreset::Balanced
            .default_buckets()
            .to_vec(),
        cover_interval_ms: cover_ms,
        cover_burst_max: off.default_cover_burst_max(),
        jitter_max_ms: off.default_jitter_max_ms(),
        daita_profile: yip_obf::DaitaProfile::Off,
    }
}

/// The traffic-defence checks a config file and `yipctl daita set` share
/// (#559), so the control socket cannot turn on a defence the config would
/// refuse. With `enabled`, the defence must have something to run on: the
/// raw-UDP transport (QUIC and TLS bring their own framing) and `obf_psk`,
/// without which no bucket padding or cover traffic is sent. The bucket,
/// jitter, burst and cover-interval ranges hold either way.
pub fn validate_traffic_defense(
    cfg: &TrafficDefenseConfig,
    enabled: bool,
    transport: TransportMode,
    has_obf_psk: bool,
) -> Result<(), String> {
    if enabled {
        if transport == TransportMode::Quic || transport == TransportMode::Tls {
            return Err(NOT_WITH_QUIC_TLS.into());
        }
        if !has_obf_psk {
            return Err(NEEDS_OBF_PSK.into());
        }
        if cfg.buckets.is_empty() {
            return Err("defense_buckets must be non-empty when traffic_defense is enabled".into());
        }
        let mut prev = 0usize;
        for &b in &cfg.buckets {
            // A datagram is at most 1420 bytes: a larger bucket is never used.
            if !(64..=MAX_DEFENSE_BUCKET).contains(&b) {
                return Err(format!(
                    "defense_buckets values must be between 64 and {MAX_DEFENSE_BUCKET}, got {b}"
                ));
            }
            if b <= prev {
                return Err(format!(
                    "defense_buckets must be strictly ascending, got {:?}",
                    cfg.buckets
                ));
            }
            prev = b;
        }
    }
    if cfg.jitter_max_ms > 10 {
        return Err("defense_jitter_max_ms cannot exceed 10".into());
    }
    if !(1..=8).contains(&cfg.cover_burst_max) {
        return Err(format!(
            "defense_cover_burst_max must be between 1 and 8, got {}",
            cfg.cover_burst_max
        ));
    }
    if let Some(0) = cfg.cover_interval_ms {
        return Err("defense_cover_interval_ms must be non-zero".into());
    }
    Ok(())
}

/// Configuration for packet length quantization (DAITA) and cover traffic defenses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficDefenseConfig {
    pub preset: yip_obf::TrafficDefensePreset,
    pub buckets: Vec<usize>,
    pub cover_interval_ms: Option<u64>,
    pub cover_burst_max: u64,
    pub jitter_max_ms: u64,
    pub daita_profile: yip_obf::DaitaProfile,
}

impl Default for TrafficDefenseConfig {
    fn default() -> Self {
        Self {
            preset: yip_obf::TrafficDefensePreset::Off,
            buckets: vec![],
            cover_interval_ms: None,
            cover_burst_max: 1,
            jitter_max_ms: 0,
            daita_profile: yip_obf::DaitaProfile::Off,
        }
    }
}

impl TrafficDefenseConfig {
    pub fn with_daita_profile(mut self, profile: yip_obf::DaitaProfile) -> Self {
        self.daita_profile = profile;
        self
    }

    /// Whether a defence that needs `obf_psk` is set: a preset, a DAITA
    /// profile, size buckets, bursts or jitter. Cover traffic alone is not:
    /// the legacy `cover_traffic_ms` sets it too and runs only with
    /// `obf_psk` (#559: counting it made every reload of such a node fail).
    pub fn is_enabled(&self) -> bool {
        let off = Self::default();
        self.preset != off.preset
            || self.daita_profile != off.daita_profile
            || !self.buckets.is_empty()
            || self.cover_burst_max != off.cover_burst_max
            || self.jitter_max_ms != off.jitter_max_ms
    }
}

/// Static configuration for one yip tunnel endpoint.
#[derive(Clone)]
pub struct Config {
    /// Local X25519 private key (32 bytes).
    pub local_private: [u8; 32],
    /// Local X25519 public key (32 bytes). Used by `PeerManager` to derive
    /// this node's self-certifying mesh address (`node_addr`).
    pub local_public: [u8; 32],
    /// Independent 64-byte post-quantum ML-KEM static seed (`local_pq_seed=<128 hex chars>`).
    ///
    /// When `Some`, the node's static ML-KEM keypair is derived from this seed instead of from
    /// `local_private`. When `None` (legacy configs), falls back to deriving ML-KEM from
    /// `local_private` with a startup warning.
    pub local_pq_seed: Option<[u8; 64]>,
    /// List of remote peers.
    pub peers: Vec<PeerConfig>,
    /// Local UDP address to bind. Port defaults to
    /// `DEFAULT_LISTEN_PORT` (443) when `listen=` gives no port, or is
    /// absent entirely — see `listen_port_auto`.
    pub listen: SocketAddr,
    /// `true` when `listen`'s port was auto-selected (absent `listen`, or
    /// `listen=<IP>` with no port) rather than explicitly configured. Lets
    /// the bind site (`tunnel.rs`) fall back to `FALLBACK_LISTEN_PORT`
    /// (8443) if binding the auto-selected 443 fails; an explicit port is
    /// never silently substituted.
    pub listen_port_auto: bool,
    /// Endpoints a mesh member publishes for other members to dial
    /// (`advertise=<ip:port>`, repeatable or comma-separated, at most 8). Empty:
    /// the listen address, or with a wildcard listen every usable interface
    /// address (#515).
    pub advertise: Vec<SocketAddr>,
    /// Whether a mesh member learns its public address from what its peers
    /// report (`learn_address=`, default `true`, #527).
    pub learn_address: bool,
    /// Whether this node opens its NAT toward the predicted next ports of a
    /// mesh peer behind a symmetric NAT (`nat_port_prediction=`, default
    /// `true`, #568).
    pub nat_port_prediction: bool,
    /// TUN/TAP device name (e.g. `"yip0"`).
    pub device: String,
    /// Optional human-readable mesh device label (`device_name=<label>`).
    pub device_name: Option<String>,
    /// Whether the OS hostname is this node's device name when neither the
    /// CA nor `device_name=` gives one (`publish_hostname=`, default `true`).
    /// `false`: the mesh sees only `node-<hex>`.
    pub publish_hostname: bool,
    /// Optional mesh network DNS label (`network_name=<label>`; defaults to
    /// `"yip"` at FQDN construction time when omitted).
    pub network_name: Option<String>,
    /// Mesh DNS suffix TLD (`dns_suffix=<label>`, default `"internal"`).
    pub dns_suffix: String,
    /// Optional explicit toggle for the local DNS stub resolver (`dns=on|off`).
    /// `None`: only with a `dns_mode` other than `none`.
    pub dns_enabled: Option<bool>,
    /// Optional explicit listen address for the DNS stub resolver (`dns_listen=<ip:port>`).
    /// Defaults to `[<self_overlay_ipv6>]:53`.
    pub dns_listen: Option<SocketAddr>,
    /// Opt-in source CIDRs allowed to query the DNS stub resolver (`dns_allow_cidrs=<cidr,...>`),
    /// e.g. Docker/Podman/VM bridge subnets.
    pub dns_allow_cidrs: Vec<IpCidr>,
    /// Host OS DNS integration mode (`dns_mode=none|auto|resolv-conf|resolvconf|systemd-resolved`).
    /// Defaults to [`DnsMode::None`]; `--accept-dns` sets [`DnsMode::Auto`].
    pub dns_mode: DnsMode,
    /// `--accept-dns` was given: a reload applies it to the new config again.
    pub accept_dns: bool,
    /// Local split-DNS forwarding rules (`split_dns=<domain>:<ip[:port]>,...`).
    pub split_dns: Vec<yip_dns::split::SplitDnsRule>,
    /// mDNS / DNS-SD mesh reflector (`mdns=off|on`, default `false`). Not ready
    /// yet: `on` is refused without the `unstable-mdns` feature. The keys below
    /// are refused without `mdns=on` (#567).
    pub mdns_enabled: bool,
    /// Allowlisted DNS-SD service types reflected over the mesh
    /// (`mdns_services=_ssh._tcp,_http._tcp,...`, default empty).
    pub mdns_services: Vec<String>,
    /// Optional explicit LAN interface allowlist for mDNS reflection
    /// (`mdns_interfaces=eth0,wlan0`, default empty).
    pub mdns_interfaces: Vec<String>,
    /// Per-peer mDNS control message rate limit in messages/sec
    /// (`mdns_rate_limit=<u32>`, default `20`, must be `>= 1`).
    pub mdns_rate_limit: u32,
    /// Tunnel mode selected from `device_kind=tun|tap` (`tun` by default).
    pub device_kind: TunnelMode,
    /// Configured rendezvous+relay server, if any (`rendezvous=<IP:port>` or
    /// `rendezvous=tls://host:port`). Enables lazy Direct→Punch→Relay peer
    /// bring-up in `PeerManager` via `ConfiguredServerRendezvous` (UDP form)
    /// or the TLS relay-dial client (3c.4, TLS form).
    pub rendezvous: Option<Rendezvous>,
    /// Optional second UDP relay (`rendezvous_secondary=<ip:port|host:port>`).
    /// Requires `rendezvous=` and both entries must be UDP.
    pub rendezvous_secondary: Option<Rendezvous>,
    /// Mesh CA public key(s) trusted to sign member certs (repeatable
    /// `ca_public=<hex64>`). Empty when mesh mode is not configured.
    pub ca_public: Vec<[u8; 32]>,
    /// This node's CA-issued membership cert, decoded from the file named
    /// by `cert=<path>` (a hex-encoded `Cert::encode` blob, one line).
    pub cert: Option<Cert>,
    /// The file `cert=` named, where a renewed certificate is saved; `None`
    /// when the certificate was given inline.
    pub cert_path: Option<std::path::PathBuf>,
    /// The command line's `--cert`, kept so `reload` applies it again.
    pub cert_override: Option<std::path::PathBuf>,
    /// The CA-signed bootstrap root set, decoded from the file named by
    /// `roots=<path>` (a hex-encoded `RootSet::encode` blob, one line).
    pub roots: Option<RootSet>,
    /// This node's Ed25519 record-signing private key
    /// (`member_sign_private=<hex64>`), generated alongside the X25519
    /// data-plane key. Used to sign this node's gossip `Record`.
    pub member_sign_private: Option<[u8; 32]>,
    /// The mesh network id (`network_id=<hex32>`), embedded in and checked
    /// against every cert/record.
    pub network_id: Option<[u8; 16]>,
    /// Optional online Threshold CA coordinator address for automated 70% TTL rotation and control commands.
    pub threshold_ca_server: Option<SocketAddr>,
    /// Network-wide anti-DPI obfuscation shared secret (`obf_psk=<hex64>`).
    /// Absent (`None`) means obfuscation is disabled for this node. Feeds
    /// `yip_obf::derive_key` once Tasks 3/4 wire obfuscation into the wire
    /// path; this task only parses it.
    pub obf_psk: Option<[u8; 32]>,
    /// Opt-in idle cover-traffic interval in milliseconds
    /// (`cover_traffic_ms=<u64>`). Absent (`None`, the default) means no
    /// cover traffic is emitted. Only meaningful when `obf_psk` is also
    /// configured — `PeerManager` gates emission on both. A configured value
    /// of `0` is rejected as invalid (there is no such thing as a zero-length
    /// idle interval).
    pub cover_traffic_ms: Option<u64>,
    /// Traffic analysis defense (DAITA) packet length quantization and cover traffic configuration.
    pub traffic_defense: TrafficDefenseConfig,
    /// Wire transport (`transport=quic|tls|raw|udp`, absent ⇒ `RawUdp`).
    /// Mutually exclusive with `obf_psk`/`cover_traffic_ms` — QUIC and TLS
    /// mimicry each provide their own wire obfuscation.
    pub transport: TransportMode,
    /// TLS SNI presented by `transport=tls` (`tls_sni=<domain>`), defaulting
    /// to [`DEFAULT_TLS_SNI`] when absent. Ignored for other transports.
    pub tls_sni: String,
    /// Number of worker shards for multi-core throughput scaling (`shards=N` or `threads=N`).
    /// Defaults to [`AUTO_SHARDS`].
    pub shards: usize,
    /// First CPU core worker shards are pinned to (`shard_cpu_offset=N`):
    /// shard `k` runs on core `(N + k) % cores`. Defaults to 0. Lets two
    /// daemons on one machine use different cores.
    pub shard_cpu_offset: usize,
    /// Dedicated parallel worker crypto threads (`crypto_workers=N|auto` or `--crypto-workers <N|auto>`).
    /// Defaults to 0 (inline crypto).
    pub crypto_workers: usize,
    /// `shards=` and `crypto_workers=` as the file or the command line set
    /// them (`None`: auto). A reload compares these, not the counts auto
    /// derives from the peers (#567).
    pub shards_set: Option<usize>,
    pub crypto_workers_set: Option<usize>,
    /// Threaded data plane (`pipeline=off|on|auto`). Defaults to `auto`.
    pub pipeline: PipelineMode,
    /// Codec for eligible one-symbol copies (`fec_codec=rs|rlnc|hybrid`).
    /// Only matching offers enable sliding repairs. Defaults to `rs`.
    pub fec_codec: yip_transport::FecCodec,
    /// Pipeline worker threads (`pipeline_workers=1..64|auto`); auto is
    /// `available_parallelism - 4` clamped to 1..=4.
    pub pipeline_workers: usize,
    /// Optional path to UNIX domain control socket (`control_socket=<path>` or `--control <path>`).
    pub control_socket: Option<std::path::PathBuf>,
    /// Who may use the control socket, and for what (`control_read=`,
    /// `control_operate=`, `control_admin=`).
    pub control_roles: ControlRolesSpec,
    /// Configured TUN device MTU (`mtu=<576..=65535>`).
    pub mtu: Option<u32>,
    /// Optional Prometheus/OpenTelemetry HTTP metrics scraping endpoint (`metrics_listen=<ip:port>`).
    pub metrics_listen: Option<SocketAddr>,
    /// Data plane I/O driver engine (`driver=epoll|uring|xdp`, defaulting to epoll).
    pub driver: Option<String>,
    /// Whether AF_XDP (XSK) kernel bypass is enabled (`xdp=true|false` or `--xdp`).
    pub xdp: bool,
    /// Underlay network interface name for AF_XDP socket binding (`xdp_ifname=<ifname>` or `--xdp-ifname <ifname>`).
    pub xdp_ifname: Option<String>,
    /// Hardware/kernel driver XDP mode (`xdp_mode=auto|generic|native|offload`, defaults to `auto`).
    pub xdp_mode: Option<String>,
    /// Optional dynamic Reed-Solomon FEC runtime configuration (`fec=preset`).
    pub fec: Option<yip_proto::control::FecConfig>,
    /// Post-quantum KEM algorithm (`kem=mlkem768|mlkem1024|mlkem512`, default `mlkem768`).
    pub kem: yip_crypto::PqKemAlgorithm,
    /// Optional filesystem path from which this configuration was loaded.
    pub config_path: Option<std::path::PathBuf>,
    /// Whether unencrypted plaintext gossip is permitted (#207).
    pub allow_plaintext_gossip: Option<bool>,
    /// Bit error rate test limits (#557): `bert_allow` (default off: peers'
    /// tests are refused), `bert_max_rate_kbps`, `bert_max_duration_secs`.
    pub bert: crate::bert::BertPolicy,
    /// Optional local IPv4 overlay address and prefix length (`ipv4 = "10.99.0.1/24"`).
    pub node_ipv4: Option<(std::net::Ipv4Addr, u8)>,
    /// Optional IPv4 CIDRs advertised by this node in its signed certificate.
    pub advertise_routes_v4: Vec<(std::net::Ipv4Addr, u8)>,
    /// Static per-peer allowed IPv4 CIDRs (`allowed_ips` / `allowed_ips_v4` inside `[peer]` blocks).
    pub peer_allowed_ips: std::collections::HashMap<[u8; 32], Vec<(std::net::Ipv4Addr, u8)>>,
    /// Static per-peer allowed IPv6 CIDRs (`allowed_ips` / `allowed_ips_v6` inside `[peer]` blocks).
    pub peer_allowed_ips_v6: std::collections::HashMap<[u8; 32], Vec<(std::net::Ipv6Addr, u8)>>,
    /// Per-peer transports (`transport=` inside a `[peer]` block, #565). A
    /// peer not in the map uses the node-wide [`Config::transport`].
    pub peer_transport: std::collections::HashMap<[u8; 32], TransportMode>,
    /// Optional `yip-ctrl` coordination server URL (`control_url=` or `--control <url>`).
    pub control_url: Option<String>,
    /// Optional `yip-ctrl` enrolment ticket (`control_ticket=` or `--ticket <ticket>`).
    pub control_ticket: Option<String>,
    /// Enrolled mesh ID returned by `yip-ctrl` (set at runtime after enrolment).
    pub control_mesh_id: Option<String>,
    /// Enrolled node ID returned by `yip-ctrl` (set at runtime after enrolment).
    pub control_node_id: Option<String>,
    /// Ed25519 signing private key used to authenticate `YipSig` requests to `yip-ctrl`.
    pub control_sign_private: Option<[u8; 32]>,
    /// PEM CA bundle trusted for an `https://` controller (`control_ca=`).
    pub control_ca: Option<std::path::PathBuf>,
    /// Allow plain `http://` to a controller that is not loopback (`control_insecure=`).
    pub control_insecure: bool,
    /// The controller's network map key (#464): from `control_public=`
    /// (which pins it, replacing a saved one), else the one saved at
    /// enrolment. `None`: the map is not verified.
    pub control_public: Option<[u8; 32]>,
    /// Enrol with a controller that does not sign its map, so with no key
    /// to verify it (`control_allow_unsigned_map=`, #464).
    pub control_allow_unsigned_map: bool,
    /// Refuse the controller's map unless it verifies under a pinned key,
    /// on a node with no pin too (`control_require_signed_map=`, #464).
    /// Off by default for now; the default becomes `true` in 0.4.0.
    pub control_require_signed_map: bool,
    /// UDP endpoint advertised to the controller (`control_endpoint=ip:port`).
    pub control_endpoint: Option<String>,
    /// Where the controller enrolment is kept (`control_state=`): identity,
    /// certificate and the last network map, so later starts skip enrolment
    /// and run while the controller is down.
    pub control_state: Option<std::path::PathBuf>,
    /// Accept routes from the controller that cover `0.0.0.0/0` or `::/0`
    /// (exit nodes) (`control_allow_exit=`).
    pub control_allow_exit: bool,
    /// Prefixes outside the mesh pool accepted from the controller
    /// (`control_accept_routes=`, IPv4 and IPv6 CIDRs).
    pub control_accept_v4: Vec<(std::net::Ipv4Addr, u8)>,
    pub control_accept_v6: Vec<(std::net::Ipv6Addr, u8)>,
    /// Domains for which (and for the names under them) the controller may
    /// choose the nameservers (`control_accept_split_dns=`). Empty: none.
    pub control_accept_split_dns: Vec<String>,
    /// While yipd runs, traffic an exit would carry is blocked when there is
    /// none, instead of leaving by the host's own routes (`require_exit=`,
    /// #573). Never from the controller.
    pub require_exit: bool,
    /// Prefixes for which the host's own routes stay in force beside an exit,
    /// whatever their width and wherever they come from (`exit_local=`).
    pub exit_local: Vec<crate::ctrl_routes::Route>,
    /// The daemon flags that override the file (`yipd <conf> --mtu …`),
    /// kept so a reload applies them again (#567). Empty for a parsed file.
    pub cli_overrides: CliOverrides,
    /// The control socket came from `--control-default`: if it cannot be
    /// opened, yipd logs it and runs without one.
    pub control_socket_optional: bool,
}

/// Daemon command-line flags that override the config file. A reload
/// re-reads the file and applies these again, so a flag keeps winning and
/// is not mistaken for a change the reload cannot apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub control_socket: Option<std::path::PathBuf>,
    /// `--control-default <path>` (the packaged service files): a control
    /// socket when neither the config nor `--control` names one, which
    /// yipd runs without if it cannot be opened.
    pub control_default: Option<std::path::PathBuf>,
    pub kem: Option<yip_crypto::PqKemAlgorithm>,
    pub mtu: Option<u32>,
    pub metrics_listen: Option<SocketAddr>,
    pub shards: Option<usize>,
    pub crypto_workers: Option<usize>,
    pub driver: Option<String>,
    pub xdp: Option<bool>,
    pub xdp_ifname: Option<String>,
    pub xdp_mode: Option<String>,
}

impl CliOverrides {
    /// Override `config`'s values with the flags given, and keep them in it.
    pub fn apply_to(self, config: &mut Config) {
        if let Some(path) = &self.control_socket {
            config.control_socket = Some(path.clone());
        }
        if config.control_socket.is_none() {
            if let Some(path) = &self.control_default {
                config.control_socket = Some(path.clone());
                config.control_socket_optional = true;
            }
        }
        if let Some(kem) = self.kem {
            config.kem = kem;
        }
        if let Some(mtu) = self.mtu {
            config.mtu = Some(mtu);
        }
        if let Some(addr) = self.metrics_listen {
            config.metrics_listen = Some(addr);
        }
        if let Some(shards) = self.shards.map(cap_shards) {
            config.shards = shards;
            config.shards_set = Some(shards);
        }
        if let Some(workers) = self.crypto_workers {
            config.crypto_workers = workers;
            config.crypto_workers_set = Some(workers);
        }
        // As the file's own `shards=N`: several shards seal inline.
        if config.shards > 1 {
            config.crypto_workers = 0;
        }
        if let Some(driver) = &self.driver {
            config.driver = Some(driver.clone());
        }
        if let Some(xdp) = self.xdp {
            config.xdp = xdp;
        }
        if let Some(ifname) = &self.xdp_ifname {
            config.xdp_ifname = Some(ifname.clone());
        }
        if let Some(mode) = &self.xdp_mode {
            config.xdp_mode = Some(mode.clone());
        }
        config.cli_overrides = self;
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("local_private", &"<redacted>")
            .field("local_public", &self.local_public)
            .field(
                "local_pq_seed",
                &self.local_pq_seed.as_ref().map(|_| "<redacted>"),
            )
            .field("peers", &self.peers)
            .field("listen", &self.listen)
            .field("listen_port_auto", &self.listen_port_auto)
            .field("advertise", &self.advertise)
            .field("learn_address", &self.learn_address)
            .field("nat_port_prediction", &self.nat_port_prediction)
            .field("device", &self.device)
            .field("device_kind", &self.device_kind)
            .field("rendezvous", &self.rendezvous)
            .field("rendezvous_secondary", &self.rendezvous_secondary)
            .field(
                "member_sign_private",
                &self.member_sign_private.as_ref().map(|_| "<redacted>"),
            )
            .field("obf_psk", &self.obf_psk.as_ref().map(|_| "<redacted>"))
            .field("transport", &self.transport)
            .field("shards", &self.shards)
            .field("fec_codec", &self.fec_codec)
            .field("control_url", &self.control_url)
            .field(
                "control_ticket",
                &self.control_ticket.as_ref().map(|_| "<redacted>"),
            )
            .field("control_mesh_id", &self.control_mesh_id)
            .field("control_node_id", &self.control_node_id)
            .field(
                "control_sign_private",
                &self.control_sign_private.as_ref().map(|_| "<redacted>"),
            )
            .field("control_public", &self.control_public)
            .field("control_state", &self.control_state)
            .field("dns_enabled", &self.dns_enabled)
            .field("dns_listen", &self.dns_listen)
            .field("dns_mode", &self.dns_mode)
            .field("mdns_enabled", &self.mdns_enabled)
            .field("mdns_services", &self.mdns_services)
            .field("mdns_interfaces", &self.mdns_interfaces)
            .field("mdns_rate_limit", &self.mdns_rate_limit)
            .finish_non_exhaustive()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.local_private.zeroize();
        if let Some(ref mut s) = self.local_pq_seed {
            s.zeroize();
        }
        if let Some(ref mut k) = self.member_sign_private {
            k.zeroize();
        }
        if let Some(ref mut k) = self.obf_psk {
            k.zeroize();
        }
        if let Some(ref mut k) = self.control_sign_private {
            k.zeroize();
        }
        if let Some(ref mut t) = self.control_ticket {
            t.zeroize();
        }
    }
}

fn unquote(val: &str) -> &str {
    val.trim().trim_matches(|c| c == '"' || c == '\'').trim()
}

/// Validate a `dns_suffix=` TLD label: ASCII `[a-z0-9-]{1,63}` (folded to
/// lowercase), no leading or trailing `-`, and never `"local"` (mDNS).
fn validate_dns_suffix(raw: &str) -> io::Result<String> {
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid dns_suffix: must not be empty",
        ));
    }
    if raw.len() > 63 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid dns_suffix {raw:?}: must be at most 63 bytes"),
        ));
    }
    let mut normalized = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let lower = byte.to_ascii_lowercase();
        match lower {
            b'a'..=b'z' | b'0'..=b'9' | b'-' => normalized.push(lower as char),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "invalid dns_suffix {raw:?}: may only contain ASCII letters, digits, and '-'"
                    ),
                ));
            }
        }
    }
    if normalized.starts_with('-') || normalized.ends_with('-') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid dns_suffix {raw:?}: must not start or end with '-'"),
        ));
    }
    if normalized == "local" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid dns_suffix \"local\": reserved for mDNS (RFC 6762)",
        ));
    }
    Ok(normalized)
}

/// Pure hostname resolution helper over optional `/etc/hostname` and env values.
fn os_hostname_from(
    etc_hostname: Option<&str>,
    env_hostname: Option<&str>,
    env_computername: Option<&str>,
) -> Option<String> {
    for candidate in [etc_hostname, env_hostname, env_computername]
        .into_iter()
        .flatten()
    {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

/// Best-effort OS hostname lookup in pure Rust (no `unsafe` FFI).
fn os_hostname() -> Option<String> {
    let etc = std::fs::read_to_string("/etc/hostname").ok();
    let h = std::env::var("HOSTNAME").ok();
    let c = std::env::var("COMPUTERNAME").ok();
    os_hostname_from(etc.as_deref(), h.as_deref(), c.as_deref())
}

fn parse_bool_key(key: &str, val: &str) -> io::Result<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid boolean value for {key}: {other}"),
        )),
    }
}

/// Parse an IPv4 CIDR string (`10.99.0.1/24` or `10.99.0.1`, defaulting to `/32`).
pub fn parse_ipv4_cidr(raw: &str) -> io::Result<(std::net::Ipv4Addr, u8)> {
    let clean = raw.trim().trim_matches('"').trim();
    if let Some((ip_str, prefix_str)) = clean.split_once('/') {
        let ip: std::net::Ipv4Addr = ip_str.trim().parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv4 address '{ip_str}': {e}"),
            )
        })?;
        let prefix: u8 = prefix_str.trim().parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv4 prefix '{prefix_str}': {e}"),
            )
        })?;
        if prefix > 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("IPv4 prefix length {prefix} exceeds 32"),
            ));
        }
        Ok((ip, prefix))
    } else {
        let ip: std::net::Ipv4Addr = clean.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv4 address '{clean}': {e}"),
            )
        })?;
        Ok((ip, 32))
    }
}

/// Parse a comma-separated or bracketed list of IPv4 CIDRs (`["10.99.0.2/32", "192.168.50.0/24"]`).
pub(crate) fn parse_ipv4_cidr_list(raw: &str) -> io::Result<Vec<(std::net::Ipv4Addr, u8)>> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let mut out = Vec::new();
    for item in inner.split(',') {
        let clean = item.trim().trim_matches('"').trim();
        if clean.is_empty() {
            continue;
        }
        out.push(parse_ipv4_cidr(clean)?);
    }
    Ok(out)
}

/// Parse an IPv6 CIDR string (`fdcd:edcb:d76f::/64` or bare `fdcd:edcb:d76f::2` -> `/128`).
pub(crate) fn parse_ipv6_cidr(raw: &str) -> io::Result<(std::net::Ipv6Addr, u8)> {
    let clean = raw.trim().trim_matches(&['"', '\''][..]).trim();
    if let Some((ip_str, prefix_str)) = clean.split_once('/') {
        let ip: std::net::Ipv6Addr = ip_str.trim().parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv6 address '{ip_str}': {e}"),
            )
        })?;
        let prefix: u8 = prefix_str.trim().parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv6 prefix '{prefix_str}': {e}"),
            )
        })?;
        if prefix > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("IPv6 prefix length {prefix} exceeds 128"),
            ));
        }
        Ok((ip, prefix))
    } else {
        let ip: std::net::Ipv6Addr = clean.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv6 address '{clean}': {e}"),
            )
        })?;
        Ok((ip, 128))
    }
}

/// Parse a comma-separated or bracketed list of IPv6 CIDRs.
pub(crate) fn parse_ipv6_cidr_list(raw: &str) -> io::Result<Vec<(std::net::Ipv6Addr, u8)>> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let mut out = Vec::new();
    for item in inner.split(',') {
        let clean = item.trim().trim_matches(&['"', '\''][..]).trim();
        if clean.is_empty() {
            continue;
        }
        out.push(parse_ipv6_cidr(clean)?);
    }
    Ok(out)
}

pub(crate) type Ipv4Cidr = (std::net::Ipv4Addr, u8);
pub(crate) type Ipv6Cidr = (std::net::Ipv6Addr, u8);

/// Parse a mixed comma-separated or bracketed list of IPv4 and IPv6 CIDRs.
pub(crate) fn parse_mixed_cidr_list(raw: &str) -> io::Result<(Vec<Ipv4Cidr>, Vec<Ipv6Cidr>)> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for item in inner.split(',') {
        let clean = item.trim().trim_matches(&['"', '\''][..]).trim();
        if clean.is_empty() {
            continue;
        }
        let ip_part = clean.split_once('/').map_or(clean, |(ip, _)| ip).trim();
        if ip_part.contains(':') {
            v6.push(parse_ipv6_cidr(clean)?);
        } else {
            v4.push(parse_ipv4_cidr(clean)?);
        }
    }
    Ok((v4, v6))
}

/// Parse a comma-separated or bracketed list of IPv4/IPv6 CIDRs into [`IpCidr`] values.
pub fn parse_ip_cidr_list(raw: &str) -> io::Result<Vec<IpCidr>> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let mut out = Vec::new();
    for item in inner.split(',') {
        let clean = item.trim().trim_matches(&['"', '\''][..]).trim();
        if clean.is_empty() {
            continue;
        }
        let ip_part = clean.split_once('/').map_or(clean, |(ip, _)| ip).trim();
        if ip_part.contains(':') {
            let (ip, prefix) = parse_ipv6_cidr(clean)?;
            out.push(IpCidr::V6(ip, prefix));
        } else {
            let (ip, prefix) = parse_ipv4_cidr(clean)?;
            out.push(IpCidr::V4(ip, prefix));
        }
    }
    Ok(out)
}

/// Why `mdns=on` is refused. The release workflow looks for this text in the
/// binaries, to be sure that they do refuse it.
#[cfg(not(feature = "unstable-mdns"))]
pub const MDNS_NOT_READY: &str =
    "the mDNS reflector is not ready in this version; remove the line or set mdns=off";

/// Parse a comma-separated list of domains (`control_accept_split_dns=`).
fn parse_domain_list(raw: &str) -> io::Result<Vec<String>> {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .split(',')
        .map(|item| item.trim().trim_matches(&['"', '\''][..]).trim())
        .filter(|item| !item.is_empty())
        .map(|item| {
            yip_dns::split::validate_domain(item).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid control_accept_split_dns domain {item:?}: {e}"),
                )
            })
        })
        .collect()
}

/// Parse a comma-separated `split_dns=<domain>:<ip[:port]>,...` value into
/// validated local [`yip_dns::split::SplitDnsRule`] entries, merging multiple
/// upstreams for the same domain.
pub fn parse_split_dns_rules(
    raw: &str,
    existing: &mut Vec<yip_dns::split::SplitDnsRule>,
) -> io::Result<()> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    for item in inner.split(',') {
        let entry = item.trim().trim_matches(&['"', '\''][..]).trim();
        if entry.is_empty() {
            continue;
        }
        let (domain_raw, upstream_raw) = entry.split_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid split_dns entry {entry:?}: expected <domain>:<ip[:port]>"),
            )
        })?;
        let domain = yip_dns::split::validate_domain(domain_raw.trim()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid split_dns domain in {entry:?}: {e}"),
            )
        })?;
        let upstream = yip_dns::split::parse_and_validate_upstream(upstream_raw.trim(), &[])
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid split_dns upstream in {entry:?}: {e}"),
                )
            })?;
        if let Some(rule) = existing.iter_mut().find(|r| r.domain == domain) {
            if !rule.upstreams.contains(&upstream)
                && rule.upstreams.len() < yip_dns::split::MAX_SPLIT_DNS_UPSTREAMS
            {
                rule.upstreams.push(upstream);
            }
        } else {
            if existing.len() >= yip_dns::split::MAX_SPLIT_DNS_RULES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "split_dns exceeds maximum of {} rules",
                        yip_dns::split::MAX_SPLIT_DNS_RULES
                    ),
                ));
            }
            existing.push(yip_dns::split::SplitDnsRule {
                domain,
                upstreams: vec![upstream],
                origin: yip_dns::split::RuleOrigin::Local,
            });
        }
    }
    Ok(())
}

// ── hex decode helper ─────────────────────────────────────────────────────────

/// Encode a byte slice as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Decode a 128-char hex string into 64 bytes (`local_pq_seed=<hex128>`).
///
/// The decoded buffer is wrapped in [`zeroize::Zeroizing`] so any early
/// parse error automatically wipes partial secret bytes on drop and callers
/// do not hold unwrapped copies on the stack.
pub fn hex_to_64(hex: &str) -> io::Result<zeroize::Zeroizing<[u8; 64]>> {
    if hex.len() != 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 128 hex chars, got {}", hex.len()),
        ));
    }
    let mut out = zeroize::Zeroizing::new([0u8; 64]);
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = hi * 16 + lo;
    }
    Ok(out)
}

/// Decode a 64-char hex string into 32 bytes. Shared with `main.rs`'s
/// `--addr` subcommand so the two paths cannot drift.
pub fn hex_to_32(hex: &str) -> io::Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 64 hex chars, got {}", hex.len()),
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Decode a 32-char hex string into 16 bytes (`network_id=<hex32>`).
pub(crate) fn hex_to_16(hex: &str) -> io::Result<[u8; 16]> {
    if hex.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 32 hex chars, got {}", hex.len()),
        ));
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Parse a network id: if 32 hex digits, decode directly; otherwise, hash
/// the string with BLAKE3 to produce a deterministic 16-byte network id.
/// A user or group named in a `control_*` role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlPrincipal {
    User(String),
    Group(String),
    Uid(u32),
    Gid(u32),
}

/// Who holds each control tier, beyond root and the daemon's own user (who
/// always hold all three). `None` keeps a tier's default: `group:yip` reads,
/// `group:yip-operators` operates, nobody else administers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlRolesSpec {
    pub read: Option<Vec<ControlPrincipal>>,
    pub operate: Option<Vec<ControlPrincipal>>,
    pub admin: Option<Vec<ControlPrincipal>>,
}

/// A comma-separated list of `user:NAME`, `group:NAME`, `uid:N` or `gid:N`.
/// An empty list (or `none`) grants the tier to nobody.
pub(crate) fn parse_principals(val: &str) -> io::Result<Vec<ControlPrincipal>> {
    let bad = |item: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control role entry `{item}`: expected user:NAME, group:NAME, uid:N or gid:N"),
        )
    };
    let val = val.trim();
    if val.is_empty() || val.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    val.split(',')
        .map(str::trim)
        .map(|item| {
            let (kind, name) = item.split_once(':').ok_or_else(|| bad(item))?;
            let name = name.trim();
            let id = || name.parse::<u32>().map_err(|_| bad(item));
            match kind.trim() {
                _ if name.is_empty() => Err(bad(item)),
                "user" => Ok(ControlPrincipal::User(name.to_string())),
                "group" => Ok(ControlPrincipal::Group(name.to_string())),
                "uid" => id().map(ControlPrincipal::Uid),
                "gid" => id().map(ControlPrincipal::Gid),
                _ => Err(bad(item)),
            }
        })
        .collect()
}

pub(crate) fn parse_network_id(val: &str) -> io::Result<[u8; 16]> {
    let clean = val.trim_matches('"').trim();
    if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        hex_to_16(clean)
    } else {
        let hash = blake3::hash(clean.as_bytes());
        let mut nid = [0u8; 16];
        nid.copy_from_slice(&hash.as_bytes()[..16]);
        Ok(nid)
    }
}

/// Decode a 16-char hex string into 8 bytes (REALITY `sid=<hex16>`).
pub(crate) fn hex_to_8(hex: &str) -> io::Result<[u8; 8]> {
    if hex.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 16 hex chars, got {}", hex.len()),
        ));
    }
    let mut out = [0u8; 8];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Decode an arbitrary-length hex string into bytes — used for the
/// variable-length `cert=<path>`/`roots=<path>` file contents (a
/// `Cert`/`RootSet` encodes to a variable number of bytes, unlike the
/// fixed-size 32/16-byte keys `hex_to_32`/`hex_to_16` handle).
pub(crate) fn hex_decode_vec(hex: &str) -> io::Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "odd-length hex string".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Whether a `cert=`/`roots=` value is the hex blob itself, not a path.
fn is_inline_hex(val: &str) -> bool {
    val.len() >= 64 && val.chars().all(|c| c.is_ascii_hexdigit())
}

/// Load a certificate file in the `cert=` format.
pub(crate) fn load_cert_path(path: &std::path::Path) -> io::Result<Cert> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to load cert from {}: {e}", path.display()),
        )
    })?;
    Cert::decode(&hex_decode_vec(text.trim())?).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode cert from {}", path.display()),
        )
    })
}

/// Load and decode a `cert=<path_or_hex>` value: either a path to a file
/// containing a hex-encoded `Cert::encode` blob, or the hex-encoded blob inline.
fn load_cert_file(val: &str) -> io::Result<Cert> {
    let clean = val.trim();
    let bytes = if is_inline_hex(clean) {
        hex_decode_vec(clean)?
    } else {
        match std::fs::read_to_string(clean) {
            Ok(contents) => hex_decode_vec(contents.trim())?,
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to load cert from {clean}: {e}"),
                ))
            }
        }
    };
    Cert::decode(&bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode cert from {clean}"),
        )
    })
}

/// Load and decode a `roots=<path_or_hex>` value: either a path to a file
/// containing a hex-encoded `RootSet::encode` blob, or the hex-encoded blob inline.
fn load_roots_file(val: &str) -> io::Result<RootSet> {
    let clean = val.trim();
    let bytes = if clean.len() >= 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        hex_decode_vec(clean)?
    } else {
        match std::fs::read_to_string(clean) {
            Ok(contents) => hex_decode_vec(contents.trim())?,
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to load roots from {clean}: {e}"),
                ))
            }
        }
    };
    RootSet::decode(&bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to decode roots from {clean}"),
        )
    })
}

fn hex_nibble(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hex digit: {}", b as char),
        )),
    }
}

/// Parse a `rendezvous=` value: UDP `ip:port` / `host:port`, `tls://`, or
/// `reality://`.
pub fn parse_rendezvous(val: &str) -> io::Result<Rendezvous> {
    Ok(if let Some(rest) = val.strip_prefix("reality://") {
        parse_reality_rendezvous(rest)?
    } else if let Some(rest) = val.strip_prefix("tls://") {
        let (host, port_str) = parse_rendezvous_host_port(rest, "tls://")?;
        let port = port_str
            .parse::<u16>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Rendezvous::Tls { host, port }
    } else if let Ok(sa) = val.parse::<SocketAddr>() {
        Rendezvous::Udp(sa)
    } else if let Ok((host, port_str)) = parse_rendezvous_host_port(val, "") {
        let port = port_str
            .parse::<u16>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Rendezvous::HostUdp { host, port }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid rendezvous address: {val}"),
        ));
    })
}

// ── rendezvous host:port split (tls://, reality://) ─────────────────────────

/// Split a scheme-stripped rendezvous value into `(host, port_str)`. Handles a
/// bracketed IPv6 literal (`[::1]:443`) as its own case; the common
/// hostname/IPv4 case is a single `rsplit_once(':')`. `scheme` names the
/// caller (`"tls://"` / `"reality://"`) only for error messages.
///
/// The common case — a DNS hostname (the intended SNI-decoy model) or a bare
/// IPv4 literal — has exactly one `:`, so `rsplit_once(':')` alone handles
/// it. A bracketed IPv6 literal (`tls://[::1]:443`, `tls://[2001:db8::1]:443`)
/// has multiple `:` characters *inside* the address, which `rsplit_once(':')`
/// would mis-split on the address's own last colon rather than the one
/// separating it from the port (3c.4 final review FIX 4) — so a leading `[`
/// is handled as its own case, splitting on the closing `]` instead. The
/// returned `host` has brackets stripped: `to_socket_addrs`'s `(&str, u16)`
/// impl parses a bare IPv6 literal like `::1` directly (no brackets needed),
/// so keeping the brackets in `host` would make every later resolution fail.
fn parse_rendezvous_host_port<'a>(rest: &'a str, scheme: &str) -> io::Result<(String, &'a str)> {
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let (host, tail) = after_bracket.split_once(']').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{scheme} rendezvous has an unterminated IPv6 literal (missing ']')"),
            )
        })?;
        let port_str = tail.strip_prefix(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{scheme} rendezvous IPv6 literal must be followed by :port"),
            )
        })?;
        Ok((host.to_owned(), port_str))
    } else {
        let (host, port_str) = rest.rsplit_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{scheme} rendezvous must be {scheme}host:port"),
            )
        })?;
        Ok((host.to_owned(), port_str))
    }
}

/// Parse a `reality://`-stripped value:
/// `host:port?pbk=<64hex>&sid=<16hex>&sni=<domain>&verify=<on|off>`.
/// Fail-closed: missing/duplicate/unknown params, malformed hex, empty sni, or an
/// invalid `verify=` value all error. `verify=` (REALITY.4b) selects whether the
/// client performs Xray-style relay authentication: `on`/`true` (the default when
/// absent) or `off`/`false`, which is a downgrade — WARNed about at config load,
/// not rejected, since it is occasionally a deliberate operator choice (e.g.
/// debugging against a relay that hasn't rotated its REALITY key yet).
fn parse_reality_rendezvous(rest: &str) -> io::Result<Rendezvous> {
    parse_reality_rendezvous_with(rest, None, None)
}

/// [`parse_reality_rendezvous`], with `reality_sni=` and
/// `reality_public_key=` from the config supplying `sni=` and `pbk=` when
/// the URL leaves them out (#567). Set in both places, they must agree.
fn parse_reality_rendezvous_with(
    rest: &str,
    config_sni: Option<&str>,
    config_pbk: Option<[u8; 32]>,
) -> io::Result<Rendezvous> {
    let (hostport, query) = rest.split_once('?').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "reality:// rendezvous must be reality://host:port?pbk=&sid=&sni=",
        )
    })?;
    let (host, port_str) = parse_rendezvous_host_port(hostport, "reality://")?;
    let port = port_str.parse::<u16>().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid reality:// port: {e}"),
        )
    })?;

    let mut pbk: Option<[u8; 32]> = None;
    let mut sid: Option<[u8; 8]> = None;
    let mut sni: Option<String> = None;
    let mut verify: Option<bool> = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("reality:// query param '{pair}' is not key=value"),
            )
        })?;
        match key {
            "pbk" => {
                if pbk.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality:// duplicate pbk=",
                    ));
                }
                pbk = Some(hex_to_32(value)?);
            }
            "sid" => {
                if sid.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality:// duplicate sid=",
                    ));
                }
                sid = Some(hex_to_8(value)?);
            }
            "sni" => {
                if sni.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality:// duplicate sni=",
                    ));
                }
                if value.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality:// sni is empty",
                    ));
                }
                sni = Some(value.to_owned());
            }
            "verify" => {
                if verify.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality:// duplicate verify=",
                    ));
                }
                verify = Some(match value {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "reality:// verify must be on|off",
                        ));
                    }
                });
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("reality:// unknown query param '{other}'"),
                ));
            }
        }
    }

    if pbk.is_some() && config_pbk.is_some() && pbk != config_pbk {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality_public_key differs from the rendezvous URL's pbk=; set it in one place",
        ));
    }
    if let (Some(url_sni), Some(cfg_sni)) = (sni.as_deref(), config_sni) {
        if url_sni != cfg_sni {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reality_sni differs from the rendezvous URL's sni=; set it in one place",
            ));
        }
    }
    let pubkey = pbk.or(config_pbk).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "reality:// missing pbk= (or reality_public_key=)",
        )
    })?;
    let short_id =
        sid.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "reality:// missing sid="))?;
    let sni = sni
        .or_else(|| config_sni.map(str::to_owned))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "reality:// missing sni= (or reality_sni=)",
            )
        })?;
    let verify = verify.unwrap_or(true);
    if !verify {
        eprintln!(
            "yipd: WARNING - rendezvous=reality://{host}:{port} has verify=off — REALITY relay \
             verification is DISABLED; this client will not detect an on-path MITM or decoy \
             posing as the relay (REALITY.4b downgrade, not recommended in production)"
        );
    }
    Ok(Rendezvous::Reality {
        host,
        port,
        pubkey,
        short_id,
        sni,
        verify,
    })
}

// ── keys with nothing behind them (#567) ─────────────────────────────────────

/// Why `key` (read in `[section]`, lowercased, empty before any header) is
/// refused, for keys an earlier docs/02 listed that yipd has no feature
/// for. `None` for any other key, which is then simply unknown. These are
/// refused rather than accepted and ignored: a config that sets them
/// expects a behaviour yipd does not have.
fn unsupported_key_reason(section: &str, key: &str) -> Option<&'static str> {
    Some(match key {
        "initiate" => "removed: both peers start the handshake; delete this line",
        "log_level" => {
            "yipd has no log levels and no setting for them; it writes every message to \
             stderr (the journal under systemd); remove this line"
        }
        "flow_class" => {
            "yipd classifies each packet itself (pure TCP ACKs, then DSCP marks, then flow \
             rate) and picks the FEC block, deadline and retransmission per class; no setting \
             forces a class: an application gets the low-latency class by marking its packets \
             DSCP EF (46); remove this line"
        }
        "enabled" if section == "fec" => {
            "FEC is switched off with fec_preset=off (no parity and no copies; lost packets are still resent), \
             not with this setting; remove this line"
        }
        "scheme" if section == "fec" => {
            "yip has one FEC codec (Reed-Solomon over GF(2^8)) and no setting to choose \
             another; remove this line"
        }
        "initial_repair_ratio" => {
            "the setting for fixed parity is fec_redundancy= (a floor, in percent) or \
             fec_preset=; remove this line"
        }
        "max_repair_ratio" => {
            "no setting caps adaptive parity except fec_preset=off, which sends none (otherwise \
             the controller goes up to 50% under heavy loss); fec_redundancy= sets only the \
             floor; remove this line"
        }
        "target_loss_fraction" => {
            "no setting changes the loss target (the controller aims for under 0.1% loss \
             after FEC); fec_redundancy= sets only the parity floor; remove this line"
        }
        "arq_timeout_ms" => {
            "the retransmission (NACK) retry interval is derived from the measured RTT and \
             is not configurable: there is no setting for it; remove this line"
        }
        _ => return None,
    })
}

/// `overlay_ip=` (#567): the tunnel interface's IPv4 address, the same
/// setting as `ipv4=`. The IPv6 overlay address is derived from
/// `local_public` and cannot be set.
fn parse_overlay_ip(val: &str, line_no: usize) -> io::Result<(std::net::Ipv4Addr, u8)> {
    let addr = unquote(val);
    let host = addr.split_once('/').map_or(addr, |(h, _)| h);
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "line {line_no}: overlay_ip takes an IPv4 address: the IPv6 overlay address is \
                 derived from local_public (see `yipd --addr`) and cannot be set"
            ),
        ));
    }
    parse_ipv4_cidr(addr).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("line {line_no}: invalid overlay_ip: {e}"),
        )
    })
}

// ── missing key helper ────────────────────────────────────────────────────────

fn missing(key: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("missing required config key: {key}"),
    )
}

// ── peer block flush helper ──────────────────────────────────────────────────

fn flush_peer_block(
    cur_pk: Option<[u8; 32]>,
    cur_ep: Option<SocketAddr>,
    cur_alias: Option<String>,
    cur_kem: Option<yip_crypto::PqKemAlgorithm>,
    cur_pq_pk: Option<Vec<u8>>,
    peers: &mut Vec<PeerConfig>,
    aliases: &mut HashSet<String>,
) -> io::Result<()> {
    match cur_pk {
        // `endpoint` is optional: a peer known only by public key is
        // rendezvous-only (unreachable directly until Task 6 supplies a
        // candidate).
        Some(pk) => {
            if let Some(ref alias) = cur_alias {
                let clean = alias.trim();
                if !clean.is_empty() && !aliases.insert(clean.to_ascii_lowercase()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("duplicate peer alias: {clean}"),
                    ));
                }
            }
            peers.push(PeerConfig {
                public_key: pk,
                endpoint: cur_ep,
                alias: cur_alias,
                kem: cur_kem,
                pq_public_key: cur_pq_pk,
            });
        }
        None if cur_ep.is_some()
            || cur_alias.is_some()
            || cur_kem.is_some()
            || cur_pq_pk.is_some() =>
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer block has an endpoint, alias, kem, or pq_public_key but no public_key"
                    .to_string(),
            ));
        }
        None => {}
    }
    Ok(())
}

/// A `[peer]` block that ends without its `public_key` (#567): it used to
/// be dropped, with any `allowed_ips` in it.
fn peer_without_key(header_line: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("line {header_line}: [peer] block has no public_key"),
    )
}

/// The spellings of the traffic-defense keys, for errors that name one.
const DEFENSE_PRESET_KEYS: &[&str] = &["traffic_defense", "daita", "daita_preset"];
const DEFENSE_BUCKET_KEYS: &[&str] = &["defense_buckets", "daita_buckets"];
const DEFENSE_TUNING_KEYS: &[&str] = &[
    "defense_buckets",
    "daita_buckets",
    "defense_cover_interval_ms",
    "daita_cover_interval_ms",
    "defense_cover_burst_max",
    "daita_cover_burst_max",
    "defense_jitter_max_ms",
    "daita_jitter_max_ms",
];

/// `line N: key` for whichever of `names` (one key's spellings) the file
/// set last, or the first name when it set none of them.
fn key_at(key_lines: &HashMap<String, usize>, names: &[&str]) -> String {
    names
        .iter()
        .filter_map(|n| key_lines.get(*n).map(|line| (*line, *n)))
        .max()
        .map_or_else(
            || names[0].to_owned(),
            |(line, name)| format!("line {line}: {name}"),
        )
}

// ── Config::parse ─────────────────────────────────────────────────────────────

impl Config {
    /// Whether some `[peer]` block puts its peer on QUIC or TLS (#565): such a
    /// node runs the single-shard poll driver, which hosts the carriers.
    pub fn has_costume_peers(&self) -> bool {
        self.peer_transport.values().any(|t| t.is_costume())
    }

    /// Derive this node's static ML-KEM keypair for `algo`.
    ///
    /// Uses the independent `local_pq_seed` when configured; otherwise falls back to the legacy
    /// [`yip_crypto::derive_pq_keypair`] derivation from `local_private`.
    pub fn local_pq_keypair(
        &self,
        algo: yip_crypto::PqKemAlgorithm,
    ) -> (yip_crypto::PqEncapsKey, yip_crypto::PqDecapsKey) {
        match &self.local_pq_seed {
            Some(seed) => yip_crypto::generate_pq_keypair_from_seed_for_algo(algo, seed),
            None => yip_crypto::derive_pq_keypair(&self.local_private, algo),
        }
    }

    /// Parse a `key=value` config text into a [`Config`].
    ///
    /// Lines beginning with `#` and blank lines are ignored.
    /// Supports `[peer]` block syntax with `public_key` and `endpoint` fields.
    /// Also supports legacy single `peer_public`+`peer_endpoint` fields.
    /// Returns an `io::Error` for any missing or malformed fields.
    pub fn parse(text: &str) -> io::Result<Config> {
        Self::parse_with_cert(text, None, &mut |_| {})
    }

    /// [`Config::parse`] with the command line's `--cert` applied: when
    /// `cert_override` is set, the certificate is loaded from that file (and
    /// a renewed one is saved there) instead of from the config's `cert=`,
    /// which is then not read at all. `notice` gets the one line to log when
    /// the config also set `cert=`.
    pub fn parse_with_cert(
        text: &str,
        cert_override: Option<&std::path::Path>,
        notice: &mut dyn FnMut(String),
    ) -> io::Result<Config> {
        // Before anything is pinned, also if this file needs no `auto`.
        let _ = available_cpus();
        let mut config_cert: Option<String> = None;
        let mut local_private: Option<[u8; 32]> = None;
        let mut local_public: Option<[u8; 32]> = None;
        let mut local_pq_seed: Option<zeroize::Zeroizing<[u8; 64]>> = None;
        let mut peers: Vec<PeerConfig> = Vec::new();
        let mut aliases = HashSet::new();
        let mut cur_pk: Option<[u8; 32]> = None;
        let mut cur_ep: Option<SocketAddr> = None;
        let mut cur_alias: Option<String> = None;
        let mut cur_kem: Option<yip_crypto::PqKemAlgorithm> = None;
        let mut cur_pq_pk: Option<Vec<u8>> = None;
        let mut in_peer_block = false;
        let mut global_kem: Option<yip_crypto::PqKemAlgorithm> = None;
        let mut legacy_peer_public: Option<[u8; 32]> = None;
        let mut legacy_peer_endpoint: Option<SocketAddr> = None;
        let mut legacy_pq_public: Option<Vec<u8>> = None;
        let mut listen: Option<SocketAddr> = None;
        let mut listen_port_auto = false;
        let mut advertise: Vec<SocketAddr> = Vec::new();
        let mut learn_address = true;
        let mut nat_port_prediction = true;
        let mut device: Option<String> = None;
        let mut device_name: Option<String> = None;
        let mut publish_hostname = true;
        let mut network_name: Option<String> = None;
        let mut dns_suffix: Option<String> = None;
        let mut dns_enabled: Option<bool> = None;
        let mut dns_listen: Option<SocketAddr> = None;
        let mut dns_allow_cidrs: Vec<IpCidr> = Vec::new();
        let mut dns_mode = DnsMode::None;
        let mut split_dns: Vec<yip_dns::split::SplitDnsRule> = Vec::new();
        let mut mdns_enabled = false;
        let mut mdns_services: Vec<String> = Vec::new();
        let mut mdns_interfaces: Vec<String> = Vec::new();
        let mut mdns_rate_limit: u32 = DEFAULT_MDNS_RATE_LIMIT;
        // The first `mdns_services` / `mdns_interfaces` / `mdns_rate_limit`
        // line: without `mdns=on` they do nothing, so they are refused (#567).
        let mut mdns_detail_line: Option<(usize, &'static str)> = None;
        let mut device_kind = TunnelMode::default();
        let mut rendezvous: Option<Rendezvous> = None;
        let mut rendezvous_secondary: Option<Rendezvous> = None;
        let mut ca_public: Vec<[u8; 32]> = Vec::new();
        let mut cert: Option<Cert> = None;
        let mut cert_path: Option<std::path::PathBuf> = None;
        let mut roots: Option<RootSet> = None;
        let mut member_sign_private: Option<[u8; 32]> = None;
        let mut network_id: Option<[u8; 16]> = None;
        let mut threshold_ca_server: Option<SocketAddr> = None;
        let mut obf_psk: Option<[u8; 32]> = None;
        let mut cover_traffic_ms: Option<u64> = None;
        let mut raw_defense_preset: Option<yip_obf::TrafficDefensePreset> = None;
        let mut raw_defense_buckets: Option<Vec<usize>> = None;
        let mut raw_defense_cover_interval_ms: Option<u64> = None;
        let mut raw_defense_cover_burst_max: Option<u64> = None;
        let mut raw_defense_jitter_max_ms: Option<u64> = None;
        let mut raw_fec_preset: Option<yip_proto::control::FecPreset> = None;
        let mut raw_fec_redundancy: Option<u8> = None;
        let mut transport = TransportMode::default();
        let mut tls_sni: Option<String> = None;
        let mut shards: Option<usize> = None;
        let mut shard_cpu_offset: usize = 0;
        let mut crypto_workers: Option<usize> = None;
        let mut pipeline = PipelineMode::Auto;
        let mut fec_codec = yip_transport::FecCodec::Rs;
        let mut pipeline_workers: Option<usize> = None;
        let mut control_socket: Option<std::path::PathBuf> = None;
        let mut control_roles = ControlRolesSpec::default();
        let mut mtu: Option<u32> = None;
        let mut metrics_listen: Option<SocketAddr> = None;
        let mut driver: Option<String> = None;
        let mut xdp = false;
        let mut xdp_ifname: Option<String> = None;
        let mut xdp_mode: Option<String> = None;
        let mut allow_plaintext_gossip: Option<bool> = None;
        let mut bert = crate::bert::BertPolicy::default();
        let mut node_ipv4: Option<(std::net::Ipv4Addr, u8)> = None;
        let mut advertise_routes_v4: Vec<(std::net::Ipv4Addr, u8)> = Vec::new();
        let mut cur_allowed_ips: Vec<(std::net::Ipv4Addr, u8)> = Vec::new();
        let mut cur_allowed_ips_v6: Vec<(std::net::Ipv6Addr, u8)> = Vec::new();
        let mut peer_allowed_ips: std::collections::HashMap<
            [u8; 32],
            Vec<(std::net::Ipv4Addr, u8)>,
        > = std::collections::HashMap::new();
        let mut peer_allowed_ips_v6: std::collections::HashMap<
            [u8; 32],
            Vec<(std::net::Ipv6Addr, u8)>,
        > = std::collections::HashMap::new();
        let mut peer_transport: std::collections::HashMap<[u8; 32], TransportMode> =
            std::collections::HashMap::new();
        let mut cur_transport: Option<TransportMode> = None;
        let mut control_url: Option<String> = None;
        let mut control_ticket: Option<String> = None;
        let mut control_ca: Option<std::path::PathBuf> = None;
        let mut control_insecure = false;
        let mut control_public: Option<[u8; 32]> = None;
        let mut control_allow_unsigned_map = false;
        let mut control_require_signed_map = false;
        let mut control_endpoint: Option<String> = None;
        let mut control_state: Option<std::path::PathBuf> = None;
        let mut control_allow_exit = false;
        let mut control_accept_v4 = Vec::new();
        let mut control_accept_v6 = Vec::new();
        let mut control_accept_split_dns = Vec::new();
        let mut require_exit = false;
        let mut exit_local = Vec::new();
        // #567: `overlay_ip=` (an alias of `ipv4=`), `daita_padding=`, the
        // REALITY sugar keys, and the `reality://` URL they complete.
        let mut overlay_ip: Option<(std::net::Ipv4Addr, u8)> = None;
        let mut daita_padding: Option<bool> = None;
        let mut reality_sni: Option<String> = None;
        let mut reality_public_key: Option<[u8; 32]> = None;
        let mut reality_url: Option<String> = None;
        let mut section = String::new();
        // Each key as spelt in the file and the line it was last set on, for
        // the errors found after the loop (#567).
        let mut key_lines: HashMap<String, usize> = HashMap::new();
        // The line of the open `[peer]` header, if one is open.
        let mut peer_header: Option<usize> = None;
        let mut legacy_pq_line: Option<usize> = None;

        for (line_no, line) in text.lines().enumerate() {
            let line_no = line_no + 1;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Check for section headers (e.g. [peer], [mesh], [node], [general])
            if line.starts_with('[') && line.ends_with(']') {
                section = line
                    .trim_matches(|c| c == '[' || c == ']')
                    .trim()
                    .to_ascii_lowercase();
                if let Some(pk) = cur_pk {
                    if let Some(mode) = cur_transport.take() {
                        peer_transport.insert(pk, mode);
                    }
                    if !cur_allowed_ips.is_empty() {
                        peer_allowed_ips
                            .entry(pk)
                            .or_default()
                            .append(&mut cur_allowed_ips);
                    }
                    if !cur_allowed_ips_v6.is_empty() {
                        peer_allowed_ips_v6
                            .entry(pk)
                            .or_default()
                            .append(&mut cur_allowed_ips_v6);
                    }
                }
                cur_allowed_ips.clear();
                cur_allowed_ips_v6.clear();
                if let (Some(header), None) = (peer_header, cur_pk) {
                    return Err(peer_without_key(header));
                }
                flush_peer_block(
                    cur_pk,
                    cur_ep,
                    cur_alias,
                    cur_kem,
                    cur_pq_pk,
                    &mut peers,
                    &mut aliases,
                )?;
                cur_pk = None;
                cur_ep = None;
                cur_alias = None;
                cur_kem = None;
                cur_pq_pk = None;
                in_peer_block =
                    line.eq_ignore_ascii_case("[peer]") || line.eq_ignore_ascii_case("[[peer]]");
                peer_header = in_peer_block.then_some(line_no);
                continue;
            }

            // Only the line number: the line may hold a key (#567).
            let (key, val) = line.split_once('=').ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("line {line_no}: malformed config line (no '=')"),
                )
            })?;
            let key = key.trim();
            key_lines.insert(key.to_owned(), line_no);
            let val = val.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            match key {
                "local_private" => local_private = Some(hex_to_32(val)?),
                "local_public" => local_public = Some(hex_to_32(val)?),
                "local_pq_seed" => local_pq_seed = Some(hex_to_64(val)?),
                "public_key" => cur_pk = Some(hex_to_32(val)?),
                "alias" => {
                    let clean = val.trim_matches(|c| c == '"' || c == '\'').trim();
                    if !clean.is_empty() {
                        cur_alias = Some(clean.to_string());
                    }
                }
                "endpoint" => {
                    cur_ep =
                        Some(val.parse::<SocketAddr>().map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                        })?)
                }
                "peer_public" => legacy_peer_public = Some(hex_to_32(val)?),
                "peer_endpoint" => {
                    legacy_peer_endpoint =
                        Some(val.parse::<SocketAddr>().map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                        })?)
                }
                "listen" => {
                    // Accept `IP:port` (explicit) or `IP` (auto port). An
                    // explicit VPN-default port is warned about (R8) but honored.
                    if let Ok(sa) = val.parse::<SocketAddr>() {
                        if let Some(proto) = fingerprinted_vpn_port(sa.port()) {
                            eprintln!(
                                "yipd: listen port {} is {}'s default; DPI classifies yip as {} \
                                 by port regardless of payload — prefer 443 (anti-DPI R8)",
                                sa.port(),
                                proto,
                                proto
                            );
                        }
                        listen = Some(sa);
                        listen_port_auto = false;
                    } else if let Ok(ip) = val.parse::<IpAddr>() {
                        listen = Some(SocketAddr::new(ip, DEFAULT_LISTEN_PORT));
                        listen_port_auto = true;
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid listen address: {val}"),
                        ));
                    }
                }
                "advertise" => {
                    for part in val.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                        let ep: SocketAddr = part.parse().map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid advertise endpoint {part:?}: {e}"),
                            )
                        })?;
                        if ep.ip().is_unspecified() || ep.port() == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("advertise endpoint {ep} is not dialable"),
                            ));
                        }
                        if !advertise.contains(&ep) {
                            advertise.push(ep);
                        }
                    }
                    if advertise.len() > crate::membership::MAX_OWN_ENDPOINTS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "at most {} advertise endpoints",
                                crate::membership::MAX_OWN_ENDPOINTS
                            ),
                        ));
                    }
                }
                "learn_address" => learn_address = parse_bool_key("learn_address", val)?,
                "nat_port_prediction" => {
                    nat_port_prediction = parse_bool_key("nat_port_prediction", val)?
                }
                "device" => device = Some(val.trim_matches(|c| c == '"' || c == '\'').to_owned()),
                "device_name" => {
                    let validated = validate_label(val).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line {line_no}: invalid device_name {val:?}: {e}"),
                        )
                    })?;
                    device_name = Some(validated);
                }
                "publish_hostname" => publish_hostname = parse_bool_key("publish_hostname", val)?,
                "network_name" => {
                    let validated = validate_label(val).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line {line_no}: invalid network_name {val:?}: {e}"),
                        )
                    })?;
                    network_name = Some(validated);
                }
                "dns_suffix" => {
                    let validated = validate_dns_suffix(val)
                        .map_err(|e| io::Error::new(e.kind(), format!("line {line_no}: {e}")))?;
                    if RISKY_DNS_SUFFIXES.contains(&validated.as_str()) {
                        notice(format!(
                            "warning: dns_suffix={validated:?} is an unreserved TLD that may \
                             collide with external DNS; prefer \"{DEFAULT_DNS_SUFFIX}\""
                        ));
                    }
                    dns_suffix = Some(validated);
                }
                "dns" => {
                    dns_enabled = Some(parse_bool_key("dns", val)?);
                }
                "dns_listen" => {
                    let addr = val.parse::<SocketAddr>().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid dns_listen address {val:?}: {e}"),
                        )
                    })?;
                    dns_listen = Some(addr);
                }
                "dns_allow_cidrs" => {
                    dns_allow_cidrs.extend(parse_ip_cidr_list(val).map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!("line {line_no}: invalid dns_allow_cidrs: {e}"),
                        )
                    })?);
                }
                "dns_mode" => {
                    dns_mode = DnsMode::parse(val)?;
                }
                "split_dns" => {
                    parse_split_dns_rules(val, &mut split_dns)?;
                }
                "mdns" => {
                    mdns_enabled = parse_bool_key("mdns", val)?;
                    #[cfg(not(feature = "unstable-mdns"))]
                    if mdns_enabled {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("mdns=on: {MDNS_NOT_READY}"),
                        ));
                    }
                }
                "mdns_services" => {
                    mdns_detail_line.get_or_insert((line_no, "mdns_services"));
                    let inner = val
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(val);
                    for item in inner.split(',') {
                        let clean = item.trim().trim_matches(&['"', '\''][..]).trim();
                        if clean.is_empty() {
                            continue;
                        }
                        let canonical =
                            yip_dns::mdns::validate_service_type(clean).map_err(|e| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("invalid mdns_services entry {clean:?}: {e}"),
                                )
                            })?;
                        if !mdns_services.contains(&canonical) {
                            mdns_services.push(canonical);
                        }
                    }
                }
                "mdns_interfaces" => {
                    mdns_detail_line.get_or_insert((line_no, "mdns_interfaces"));
                    let inner = val
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(val);
                    for item in inner.split(',') {
                        let clean = item.trim().trim_matches(&['"', '\''][..]).trim();
                        if clean.is_empty() {
                            continue;
                        }
                        if !mdns_interfaces.iter().any(|existing| existing == clean) {
                            mdns_interfaces.push(clean.to_owned());
                        }
                    }
                }
                "mdns_rate_limit" => {
                    mdns_detail_line.get_or_insert((line_no, "mdns_rate_limit"));
                    let rate = val.parse::<u32>().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid mdns_rate_limit {val:?}: {e}"),
                        )
                    })?;
                    if rate == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid mdns_rate_limit: must be >= 1",
                        ));
                    }
                    mdns_rate_limit = rate;
                }
                "device_kind" => device_kind = TunnelMode::parse_device_kind(val)?,
                "rendezvous" => {
                    // A `reality://` URL is parsed after the loop, once
                    // `reality_sni=` / `reality_public_key=` are known (#567).
                    if val.starts_with("reality://") {
                        reality_url = Some(val.to_owned());
                        rendezvous = None;
                    } else {
                        rendezvous = Some(parse_rendezvous(val)?);
                        reality_url = None;
                    }
                }
                "rendezvous_secondary" => rendezvous_secondary = Some(parse_rendezvous(val)?),
                "ca_public" => ca_public.push(hex_to_32(val)?),
                "cert" if cert_override.is_some() => {
                    config_cert = Some(if is_inline_hex(val.trim()) {
                        "an inline certificate".to_string()
                    } else {
                        val.trim().to_string()
                    });
                }
                "cert" => {
                    cert = Some(load_cert_file(val)?);
                    cert_path = (!is_inline_hex(val.trim())).then(|| val.trim().into());
                }
                "roots" => roots = Some(load_roots_file(val)?),
                "member_sign_private" => member_sign_private = Some(hex_to_32(val)?),
                "network_id" => network_id = Some(parse_network_id(val)?),
                "ca_server" | "threshold_ca_server" => {
                    let addr = val
                        .parse::<SocketAddr>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    threshold_ca_server = Some(addr);
                }
                "obf_psk" => obf_psk = Some(hex_to_32(val)?),
                "cover_traffic_ms" => {
                    let ms = val
                        .parse::<u64>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if ms == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "cover_traffic_ms must be non-zero",
                        ));
                    }
                    cover_traffic_ms = Some(ms);
                }
                "traffic_defense" | "daita" | "daita_preset" => {
                    let p = match val {
                        "off" => yip_obf::TrafficDefensePreset::Off,
                        "low" | "balanced" => yip_obf::TrafficDefensePreset::Balanced,
                        "max" | "paranoid" => yip_obf::TrafficDefensePreset::Paranoid,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown traffic_defense preset: {other}"),
                            ));
                        }
                    };
                    raw_defense_preset = Some(p);
                }
                "defense_buckets" | "daita_buckets" => {
                    let mut buckets = Vec::new();
                    for part in val.split(',') {
                        let part = part.trim();
                        if part.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "empty bucket in defense_buckets",
                            ));
                        }
                        let b = part.parse::<usize>().map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid defense_buckets value: {e}"),
                            )
                        })?;
                        buckets.push(b);
                    }
                    raw_defense_buckets = Some(buckets);
                }
                "defense_cover_interval_ms" | "daita_cover_interval_ms" => {
                    let ms = val
                        .parse::<u64>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if ms == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "defense_cover_interval_ms must be non-zero",
                        ));
                    }
                    raw_defense_cover_interval_ms = Some(ms);
                }
                "defense_cover_burst_max" | "daita_cover_burst_max" => {
                    let burst = val
                        .parse::<u64>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    raw_defense_cover_burst_max = Some(burst);
                }
                "defense_jitter_max_ms" | "daita_jitter_max_ms" => {
                    let jitter = val
                        .parse::<u64>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    raw_defense_jitter_max_ms = Some(jitter);
                }
                "fec" | "fec_preset" => {
                    let p = val
                        .parse::<yip_proto::control::FecPreset>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    raw_fec_preset = Some(p);
                }
                "fec_redundancy" | "fec_redundancy_pct" => {
                    let pct = val
                        .parse::<u8>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if pct > 100 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "fec_redundancy must be between 0 and 100",
                        ));
                    }
                    raw_fec_redundancy = Some(pct);
                }
                // #560: never applied (the codec sizes each block itself).
                "fec_data_shards" | "fec_k" | "fec_parity_shards" | "fec_m" => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{key} was removed: FEC block sizes are not configurable (the \
                             codec sizes each block itself); remove it and set the parity \
                             share with fec_redundancy"
                        ),
                    ));
                }
                // Inside a `[peer]` block, `transport=` is that peer's
                // transport (#565); outside, the node-wide default.
                "transport" if in_peer_block => {
                    cur_transport = Some(
                        TransportMode::parse(val)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                    );
                }
                "transport" => {
                    transport = TransportMode::parse(val)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                }
                "tls_sni" => tls_sni = Some(val.to_owned()),
                "shards" | "threads" => {
                    if val.eq_ignore_ascii_case("auto") {
                        // `None`, as if `shards` were left out: `AUTO_SHARDS`.
                        shards = None;
                    } else {
                        let parsed = val.parse::<usize>().map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid shards count: {e}"),
                            )
                        })?;
                        if parsed == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shards must be at least 1",
                            ));
                        }
                        shards = Some(cap_shards(parsed));
                    }
                }
                "shard_cpu_offset" => {
                    shard_cpu_offset = val.parse::<usize>().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid shard_cpu_offset: {e}"),
                        )
                    })?;
                }
                "crypto_workers" | "crypto_threads" => {
                    let n = if val.eq_ignore_ascii_case("auto") {
                        match available_cpus() {
                            0..=2 => 0,
                            n => (n / 2).min(4),
                        }
                    } else {
                        val.parse::<usize>().map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid crypto_workers count: {e}"),
                            )
                        })?
                    };
                    crypto_workers = Some(n);
                }
                "pipeline" => {
                    pipeline = match val.to_ascii_lowercase().as_str() {
                        "off" => PipelineMode::Off,
                        "on" => PipelineMode::On,
                        "auto" => PipelineMode::Auto,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid pipeline value {other:?} (want off|on|auto)"),
                            ));
                        }
                    };
                }
                "fec_codec" => {
                    fec_codec = match val.to_ascii_lowercase().as_str() {
                        "rs" => yip_transport::FecCodec::Rs,
                        "rlnc" => yip_transport::FecCodec::Rlnc,
                        "hybrid" => yip_transport::FecCodec::Hybrid,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid fec_codec value {other:?} (want rs|rlnc|hybrid)"),
                            ));
                        }
                    };
                }
                "pipeline_workers" => {
                    let n = if val.eq_ignore_ascii_case("auto") {
                        auto_pipeline_workers()
                    } else {
                        let n = val.parse::<usize>().map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid pipeline_workers count: {e}"),
                            )
                        })?;
                        if !(1..=64).contains(&n) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "invalid pipeline_workers count: {n} (want 1..=64 or auto)"
                                ),
                            ));
                        }
                        n
                    };
                    pipeline_workers = Some(n);
                }
                "control_socket" | "control" => {
                    control_socket = Some(std::path::PathBuf::from(val));
                }
                "control_read" | "control_operate" | "control_admin" => {
                    let slot = match key {
                        "control_read" => &mut control_roles.read,
                        "control_operate" => &mut control_roles.operate,
                        _ => &mut control_roles.admin,
                    };
                    if slot.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("`{key}` is set twice: list everyone on one line"),
                        ));
                    }
                    *slot = Some(parse_principals(val)?);
                }
                "mtu" => {
                    let m = val
                        .parse::<u32>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if !(576..=65535).contains(&m) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("mtu must be between 576 and 65535, got {m}"),
                        ));
                    }
                    mtu = Some(m);
                }
                "metrics_listen" | "metrics" => {
                    let clean = val.trim_matches('"');
                    let addr = clean
                        .parse::<SocketAddr>()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    metrics_listen = Some(addr);
                }
                "driver" | "io_driver" | "engine" => match val.to_ascii_lowercase().as_str() {
                    "epoll" | "poll" => {
                        driver = Some("epoll".to_string());
                        xdp = false;
                    }
                    "uring" | "io_uring" => {
                        driver = Some("uring".to_string());
                        xdp = false;
                    }
                    "xdp" | "af_xdp" => {
                        driver = Some("xdp".to_string());
                        xdp = true;
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid driver '{other}', expected one of: epoll, uring, xdp"),
                        ));
                    }
                },
                "xdp" => {
                    xdp = parse_bool_key("xdp", val)
                        .map_err(|e| io::Error::new(e.kind(), format!("line {line_no}: {e}")))?;
                }
                "xdp_ifname" => {
                    xdp_ifname = Some(val.to_owned());
                }
                "xdp_mode" => match val.to_ascii_lowercase().as_str() {
                    "auto" | "generic" | "native" | "offload" => {
                        xdp_mode = Some(val.to_ascii_lowercase());
                    }
                    other => {
                        return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "invalid xdp_mode '{other}', expected one of: auto, generic, native, offload"
                                ),
                            ));
                    }
                },
                "kem" | "pq_kem" => {
                    let k = val.parse::<yip_crypto::PqKemAlgorithm>().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid kem '{val}': {e}"),
                        )
                    })?;
                    if in_peer_block || cur_pk.is_some() {
                        cur_kem = Some(k);
                    } else {
                        global_kem = Some(k);
                    }
                }
                "pq_public_key" | "pq_key" | "pq_pk" => {
                    let bytes = hex_decode_vec(val)?;
                    if in_peer_block || cur_pk.is_some() {
                        cur_pq_pk = Some(bytes);
                    } else {
                        legacy_pq_public = Some(bytes);
                        legacy_pq_line = Some(line_no);
                    }
                }
                "allow_plaintext_gossip" => {
                    let b = match val.to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" | "on" => true,
                        "false" | "0" | "no" | "off" => false,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "invalid boolean value for allow_plaintext_gossip: {other}"
                                ),
                            ));
                        }
                    };
                    allow_plaintext_gossip = Some(b);
                }
                "bert_allow" => {
                    bert.allow = match val.to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" | "on" => true,
                        "false" | "0" | "no" | "off" => false,
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid boolean value for bert_allow: {other}"),
                            ));
                        }
                    };
                }
                "bert_max_rate_kbps" => {
                    let v = val
                        .parse::<u32>()
                        .ok()
                        .filter(|v| (1..=crate::bert::RATE_CEILING_KBPS).contains(v));
                    bert.max_rate_kbps = v.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "bert_max_rate_kbps must be 1..={}: {val}",
                                crate::bert::RATE_CEILING_KBPS
                            ),
                        )
                    })?;
                }
                "bert_max_duration_secs" => {
                    let v = val
                        .parse::<u32>()
                        .ok()
                        .filter(|v| (1..=crate::bert::DURATION_CEILING_SECS).contains(v));
                    bert.max_duration_secs = v.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "bert_max_duration_secs must be 1..={}: {val}",
                                crate::bert::DURATION_CEILING_SECS
                            ),
                        )
                    })?;
                }
                "ipv4" => {
                    node_ipv4 = Some(parse_ipv4_cidr(val)?);
                }
                "advertise_routes" | "advertise_routes_v4" => {
                    advertise_routes_v4.extend(parse_ipv4_cidr_list(val)?);
                }
                "allowed_ips" => {
                    let (v4, v6) = parse_mixed_cidr_list(val)?;
                    if in_peer_block || cur_pk.is_some() {
                        cur_allowed_ips.extend(v4);
                        cur_allowed_ips_v6.extend(v6);
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "allowed_ips must be specified inside a [peer] block",
                        ));
                    }
                }
                "allowed_ips_v4" => {
                    let parsed = parse_ipv4_cidr_list(val)?;
                    if in_peer_block || cur_pk.is_some() {
                        cur_allowed_ips.extend(parsed);
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "allowed_ips_v4 must be specified inside a [peer] block",
                        ));
                    }
                }
                "control_url" => {
                    let clean = unquote(val);
                    if !clean.is_empty() {
                        control_url = Some(clean.to_string());
                    }
                }
                "control_ticket" => {
                    let clean = unquote(val);
                    if !clean.is_empty() {
                        control_ticket = Some(clean.to_string());
                    }
                }
                "control_ca" => {
                    let clean = unquote(val);
                    if !clean.is_empty() {
                        control_ca = Some(std::path::PathBuf::from(clean));
                    }
                }
                "control_state" => {
                    let clean = unquote(val);
                    if !clean.is_empty() {
                        control_state = Some(std::path::PathBuf::from(clean));
                    }
                }
                "control_endpoint" => {
                    let clean = unquote(val);
                    if !clean.is_empty() {
                        clean.parse::<std::net::SocketAddr>().map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid control_endpoint '{clean}': {e}"),
                            )
                        })?;
                        control_endpoint = Some(clean.to_string());
                    }
                }
                "control_insecure" => control_insecure = parse_bool_key("control_insecure", val)?,
                "control_public" => {
                    control_public = Some(hex_to_32(unquote(val)).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid control_public: {e}"),
                        )
                    })?)
                }
                "control_allow_unsigned_map" => {
                    control_allow_unsigned_map = parse_bool_key("control_allow_unsigned_map", val)?
                }
                "control_require_signed_map" => {
                    control_require_signed_map = parse_bool_key("control_require_signed_map", val)?
                }
                "control_allow_exit" => {
                    control_allow_exit = parse_bool_key("control_allow_exit", val)?
                }
                "control_accept_routes" => {
                    let (v4, v6) = parse_mixed_cidr_list(val)?;
                    control_accept_v4.extend(v4);
                    control_accept_v6.extend(v6);
                }
                "control_accept_split_dns" => {
                    control_accept_split_dns.extend(parse_domain_list(val)?);
                }
                "require_exit" => require_exit = parse_bool_key("require_exit", val)?,
                "exit_local" => {
                    use crate::ctrl_routes::Route;
                    let (v4, v6) = parse_mixed_cidr_list(val)?;
                    if v4.iter().any(|r| r.1 == 0) || v6.iter().any(|r| r.1 == 0) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "exit_local cannot be everything: leave the exit out instead",
                        ));
                    }
                    exit_local.extend(v4.into_iter().map(|(ip, p)| Route::v4(ip, p)));
                    exit_local.extend(v6.into_iter().map(|(ip, p)| Route::v6(ip, p)));
                }
                "allowed_ips_v6" => {
                    let parsed = parse_ipv6_cidr_list(val)?;
                    if in_peer_block || cur_pk.is_some() {
                        cur_allowed_ips_v6.extend(parsed);
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "allowed_ips_v6 must be specified inside a [peer] block",
                        ));
                    }
                }
                "overlay_ip" => {
                    overlay_ip = Some(parse_overlay_ip(val, line_no)?);
                }
                "daita_padding" => daita_padding = Some(parse_bool_key("daita_padding", val)?),
                "reality_sni" => {
                    if val.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line {line_no}: reality_sni is empty"),
                        ));
                    }
                    reality_sni = Some(val.to_owned());
                }
                "reality_public_key" => {
                    reality_public_key = Some(hex_to_32(val).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line {line_no}: invalid reality_public_key: {e}"),
                        )
                    })?)
                }
                // An unknown key is an error (#567): a typo or a key from
                // another tool must not be silently dropped. Keys that were
                // documented but have nothing behind them are refused with
                // the reason. Only the key is named, never the value, which
                // may be a secret.
                _ => {
                    if let Some(reason) = unsupported_key_reason(&section, key) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line {line_no}: {key} is not supported: {reason}"),
                        ));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "line {line_no}: unknown config key '{key}' (see \
                             docs/02-configuration.md for the keys yipd reads)"
                        ),
                    ));
                }
            }
        }

        if let (false, Some((line, key))) = (mdns_enabled, mdns_detail_line) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "line {line}: {key} is not supported: it has no effect without mdns=on, \
                     and the mDNS reflector is not ready yet; remove this line"
                ),
            ));
        }

        // Flush any trailing peer block
        if let Some(pk) = cur_pk {
            if let Some(mode) = cur_transport.take() {
                peer_transport.insert(pk, mode);
            }
            if !cur_allowed_ips.is_empty() {
                peer_allowed_ips
                    .entry(pk)
                    .or_default()
                    .append(&mut cur_allowed_ips);
            }
            if !cur_allowed_ips_v6.is_empty() {
                peer_allowed_ips_v6
                    .entry(pk)
                    .or_default()
                    .append(&mut cur_allowed_ips_v6);
            }
        }
        if let (Some(header), None) = (peer_header, cur_pk) {
            return Err(peer_without_key(header));
        }
        flush_peer_block(
            cur_pk,
            cur_ep,
            cur_alias,
            cur_kem,
            cur_pq_pk,
            &mut peers,
            &mut aliases,
        )?;
        let at = |names: &[&str]| key_at(&key_lines, names);

        // `overlay_ip=` is `ipv4=` under its docs/02 name (#567); both
        // naming different addresses is a mistake, not a precedence rule.
        if let Some((ip, prefix)) = overlay_ip {
            match node_ipv4 {
                Some((v4, v4_prefix)) if (v4, v4_prefix) != (ip, prefix) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{}={ip}/{prefix} and {}={v4}/{v4_prefix} name different \
                             addresses; set one of them",
                            at(&["overlay_ip"]),
                            at(&["ipv4"]),
                        ),
                    ));
                }
                _ => node_ipv4 = Some((ip, prefix)),
            }
        }

        // A `reality://` rendezvous, completed by `reality_sni=` /
        // `reality_public_key=` (#567).
        if let Some(url) = reality_url {
            let rest = url.strip_prefix("reality://").unwrap_or(&url);
            rendezvous = Some(
                parse_reality_rendezvous_with(rest, reality_sni.as_deref(), reality_public_key)
                    .map_err(|e| {
                        io::Error::new(e.kind(), format!("{}: {e}", at(&["rendezvous"])))
                    })?,
            );
        } else if reality_sni.is_some() || reality_public_key.is_some() {
            let key = if reality_sni.is_some() {
                at(&["reality_sni"])
            } else {
                at(&["reality_public_key"])
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{key} needs rendezvous=reality://host:port?sid=<16 hex>"),
            ));
        }

        // The single-peer keys and `[peer]` blocks do not mix: with blocks,
        // the single-peer keys used to be dropped in silence (#567).
        if !peers.is_empty() {
            let single = if legacy_peer_public.is_some() {
                Some(at(&["peer_public"]))
            } else if legacy_peer_endpoint.is_some() {
                Some(at(&["peer_endpoint"]))
            } else {
                legacy_pq_line.map(|line| format!("line {line}: pq_public_key"))
            };
            if let Some(key) = single {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{key} is a single-peer key, and this file has [peer] blocks: \
                         move it into its peer's [peer] block (peer_public= is public_key=, \
                         peer_endpoint= is endpoint=)"
                    ),
                ));
            }
        }

        // If no [peer] blocks, try legacy single-peer format
        if peers.is_empty() {
            if let Some(pk) = legacy_peer_public {
                peers.push(PeerConfig {
                    public_key: pk,
                    endpoint: legacy_peer_endpoint,
                    alias: None,
                    kem: global_kem,
                    pq_public_key: legacy_pq_public,
                });
            }
        }

        if let Some(path) = cert_override {
            cert = Some(load_cert_path(path)?);
            cert_path = Some(path.to_path_buf());
            if let Some(configured) = config_cert {
                notice(format!(
                    "--cert {} overrides the config's cert= ({configured}); \
                     renewed certificates are saved to {}",
                    path.display(),
                    path.display()
                ));
            }
        }

        if let (Some(c), Some(cfg_name)) = (cert.as_ref(), device_name.as_ref()) {
            if let Some(pinned) = c.device_name() {
                if cfg_name != pinned {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "device_name={cfg_name:?} conflicts with CA-pinned cert name {pinned:?}"
                        ),
                    ));
                }
            }
        }

        // Peers list must not be empty, UNLESS full mesh config is present: a
        // mesh node (2c) legitimately has zero statically-configured peers —
        // it bootstraps via the signed root set and discovers everyone else
        // (including a root acting purely as a seed, with no `[peer]` for it
        // either) via gossip. `tunnel.rs` gates `Membership::new` on this same
        // five-field condition (`ca_public` non-empty + `cert`/`roots`/
        // `member_sign_private`/`network_id` all present), so this check is
        // single-sourced with what actually enables mesh mode.
        let mesh_mode = !ca_public.is_empty()
            && cert.is_some()
            && roots.is_some()
            && member_sign_private.is_some()
            && network_id.is_some();
        if peers.is_empty() && !mesh_mode && control_url.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no peers configured (use [peer] blocks or legacy peer_public/peer_endpoint, \
                 or full mesh config to bootstrap via the root set)"
                    .to_string(),
            ));
        }

        // A signed root set is only as trustworthy as its signature: verify
        // `roots.ca_sig` against the configured `ca_public` set here, at
        // config-load time, rather than trusting whatever `load_roots_file`
        // decoded. `verify_rootset` returns `false` (and this rejects) both
        // for a bad/foreign signature AND for an empty `ca_public` — a roots
        // file with no CA to check it against is unsafe either way.
        if let Some(r) = &roots {
            if !r.verify_rootset(&ca_public) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "root set signature does not verify against any configured ca_public",
                ));
            }

            // Issue #106: Check that at least one configured ca_public anchor is
            // represented in the roots list. If an operator configures roots without
            // including the CA pubkey (e.g. roots only list peer keys), emit a warning.
            if !ca_public.is_empty()
                && !ca_public
                    .iter()
                    .any(|ca| r.roots.iter().any(|(pk, _)| pk == ca))
            {
                eprintln!(
                    "yipd: warning: configured ca_public is not represented in roots entries; \
                     standalone rendezvous servers using roots as CA trust anchors will reject member records"
                );
            }
        }

        // `daita_padding` (#567): bucket padding on its own. The data path
        // pads only under a preset (`obf_egress`), so padding without one
        // runs under `Balanced` with none of its cover traffic, jitter or
        // DAITA machine; `defense_buckets=` without a preset does the same
        // (it used to be accepted and never applied).
        let off = yip_obf::TrafficDefensePreset::Off;
        let padding_asked = daita_padding == Some(true) || raw_defense_buckets.is_some();
        if daita_padding == Some(false) {
            if let Some(p) = raw_defense_preset.filter(|&p| p != off) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{}=false conflicts with {}={}, which pads every datagram; \
                         remove one of them",
                        at(&["daita_padding"]),
                        at(DEFENSE_PRESET_KEYS),
                        if p == yip_obf::TrafficDefensePreset::Paranoid {
                            "paranoid"
                        } else {
                            "balanced"
                        }
                    ),
                ));
            }
            if raw_defense_buckets.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{}=false conflicts with {}; remove one of them",
                        at(&["daita_padding"]),
                        at(DEFENSE_BUCKET_KEYS)
                    ),
                ));
            }
        }
        if raw_defense_preset == Some(off) && padding_asked {
            let padding = if daita_padding == Some(true) {
                format!("{}=true", at(&["daita_padding"]))
            } else {
                at(DEFENSE_BUCKET_KEYS)
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}=off conflicts with {padding}; remove one of them",
                    at(DEFENSE_PRESET_KEYS)
                ),
            ));
        }
        let padding_only = padding_asked && raw_defense_preset.is_none();

        // Traffic defense (DAITA): padding only (#567), or the preset's
        // defaults (the legacy `cover_traffic_ms` standing in for its cover
        // interval), then the `defense_*` keys, checked by the rule
        // `daita set` uses (#559).
        let preset = raw_defense_preset.unwrap_or(yip_obf::TrafficDefensePreset::Off);
        let base = if padding_only {
            padding_only_defense(cover_traffic_ms)
        } else {
            TrafficDefenseConfig {
                preset,
                buckets: preset.default_buckets().to_vec(),
                cover_interval_ms: cover_traffic_ms.or_else(|| preset.default_cover_interval_ms()),
                cover_burst_max: preset.default_cover_burst_max(),
                jitter_max_ms: preset.default_jitter_max_ms(),
                daita_profile: match preset {
                    yip_obf::TrafficDefensePreset::Off => yip_obf::DaitaProfile::Off,
                    yip_obf::TrafficDefensePreset::Balanced => yip_obf::DaitaProfile::Balanced,
                    yip_obf::TrafficDefensePreset::Paranoid => yip_obf::DaitaProfile::Paranoid,
                },
            }
        };
        // Name the key in the file that turned the defense on.
        let enabled_by = if raw_defense_preset.is_some() {
            at(DEFENSE_PRESET_KEYS)
        } else if daita_padding == Some(true) {
            format!("{}=true", at(&["daita_padding"]))
        } else {
            at(DEFENSE_TUNING_KEYS)
        };
        let traffic_defense = resolve_traffic_defense(
            base,
            padding_only || preset != yip_obf::TrafficDefensePreset::Off,
            DefenseOverrides {
                buckets: raw_defense_buckets,
                cover_interval_ms: raw_defense_cover_interval_ms,
                cover_burst_max: raw_defense_cover_burst_max,
                jitter_max_ms: raw_defense_jitter_max_ms,
            },
            transport,
            obf_psk.is_some(),
        )
        .map_err(|e| {
            let e = match e.as_str() {
                NEEDS_OBF_PSK => format!("{enabled_by} (traffic defense) requires obf_psk"),
                NOT_WITH_QUIC_TLS => format!(
                    "{enabled_by} (traffic defense) is mutually exclusive with {}={}",
                    at(&["transport"]),
                    if transport == TransportMode::Quic {
                        "quic"
                    } else {
                        "tls"
                    }
                ),
                _ => e,
            };
            io::Error::new(io::ErrorKind::InvalidData, e)
        })?;

        // `transport=quic`/`transport=tls` each provide their own wire
        // obfuscation, so the obf/cover-traffic knobs (which assume the
        // raw-UDP path) don't apply — reject the combination rather than
        // silently ignoring one side.
        if matches!(transport, TransportMode::Quic | TransportMode::Tls)
            && (obf_psk.is_some() || cover_traffic_ms.is_some())
        {
            return Err(match transport {
                TransportMode::Tls => io::Error::new(
                    io::ErrorKind::InvalidData,
                    "transport=tls is mutually exclusive with obf_psk/cover_traffic_ms",
                ),
                _ => io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "transport=quic is mutually exclusive with obf_psk / cover_traffic_ms \
                     (QUIC provides its own wire obfuscation)",
                ),
            });
        }

        // Per-peer transports (#565): the node-wide rules above, per peer,
        // through the same validator `yipctl` uses. A peer that names one must
        // be one of the `[peer]` blocks.
        for (pk, &t) in &peer_transport {
            let Some(peer) = peers.iter().find(|p| p.public_key == *pk) else {
                continue;
            };
            if let Some(why) = peer_transport_refusal(
                t,
                obf_psk.is_some(),
                traffic_defense.cover_interval_ms.is_some(),
                traffic_defense.is_enabled(),
                peer.endpoint.is_some(),
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("[peer] {}: {why}", hex_encode(&pk[..4])),
                ));
            }
        }
        if !peer_transport.is_empty() {
            let relay_addresses =
                [&rendezvous, &rendezvous_secondary]
                    .into_iter()
                    .filter_map(|r| match r {
                        Some(Rendezvous::Udp(addr)) => Some(*addr),
                        _ => None,
                    });
            check_carrier_endpoints(
                peers.iter().filter_map(|peer| {
                    let mode = peer_transport
                        .get(&peer.public_key)
                        .copied()
                        .unwrap_or_default();
                    Some((peer.endpoint?, mode))
                }),
                relay_addresses,
            )
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidData, why))?;
            // A peer without its own transport (one discovered later, say)
            // rides the node's; with carriers, that must be raw UDP, or its
            // traffic would have no carrier to ride.
            if transport != TransportMode::RawUdp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "a per-peer transport= needs the node-wide transport=udp (the \
                         default), not transport={}",
                        transport.as_str()
                    ),
                ));
            }
            if matches!(
                rendezvous,
                Some(Rendezvous::Tls { .. } | Rendezvous::Reality { .. })
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a per-peer transport= needs direct peers; rendezvous=tls:// and \
                     rendezvous=reality:// relay every peer",
                ));
            }
            if xdp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a per-peer transport= is not supported with AF_XDP (xdp=on)",
                ));
            }
        }

        // `rendezvous_secondary` is a second UDP relay for the same mesh: it
        // needs a primary, and both entries must be UDP. Checked here, after
        // every line is parsed, so config line order does not matter.
        if let Some(secondary) = &rendezvous_secondary {
            let Some(primary) = &rendezvous else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rendezvous_secondary needs rendezvous",
                ));
            };
            let is_udp =
                |r: &Rendezvous| matches!(r, Rendezvous::Udp(_) | Rendezvous::HostUdp { .. });
            if !is_udp(primary) || !is_udp(secondary) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rendezvous_secondary needs UDP rendezvous entries",
                ));
            }
            // The same endpoint twice is one relay, not two: refuse it
            // rather than register twice and fail over to itself.
            let same = match (primary, secondary) {
                (Rendezvous::Udp(a), Rendezvous::Udp(b)) => a == b,
                (
                    Rendezvous::HostUdp { host: a, port: pa },
                    Rendezvous::HostUdp { host: b, port: pb },
                ) => pa == pb && a.eq_ignore_ascii_case(b),
                _ => false,
            };
            if same {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rendezvous_secondary is the same relay as rendezvous",
                ));
            }
        }

        // A TLS or REALITY rendezvous dial is only as unobservable as the
        // obfuscation wrapped around it — `obf_psk` is the relay's
        // discriminator (how it tells our TLS-mimicry handshake apart from
        // every other TLS connection it terminates), so either scheme with
        // no `obf_psk` is a misconfiguration, not a degraded-but-working
        // mode.
        if matches!(
            rendezvous,
            Some(Rendezvous::Tls { .. } | Rendezvous::Reality { .. })
        ) && obf_psk.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rendezvous=tls://|reality:// requires obf_psk (it is the relay's discriminator)",
            ));
        }

        // `listen` absent ⇒ auto-select all interfaces on the plausible default
        // port (443; the 8443 fallback is applied at bind time — see tunnel.rs).
        let listen_port_auto = listen.is_none() || listen_port_auto;
        let listen = listen.unwrap_or_else(|| {
            SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), DEFAULT_LISTEN_PORT)
        });

        // The same rule as `yipctl fec set` (#560): a fixed preset with
        // another percentage is refused, a percentage alone is `custom`.
        let fec = if raw_fec_preset.is_some() || raw_fec_redundancy.is_some() {
            Some(
                yip_proto::control::FecConfig::from_request(raw_fec_preset, raw_fec_redundancy)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("fec: {e}")))?,
            )
        } else {
            None
        };

        let resolved_shards = shards.unwrap_or(AUTO_SHARDS);
        let resolved_crypto_workers = if resolved_shards > 1 {
            0
        } else {
            crypto_workers.unwrap_or(0)
        };

        let config = Config {
            local_private: local_private.ok_or_else(|| missing("local_private"))?,
            local_public: local_public.ok_or_else(|| missing("local_public"))?,
            local_pq_seed: local_pq_seed.as_deref().copied(),
            peers,
            listen,
            listen_port_auto,
            advertise,
            learn_address,
            nat_port_prediction,
            device: device.ok_or_else(|| missing("device"))?,
            device_name,
            publish_hostname,
            network_name,
            dns_suffix: dns_suffix.unwrap_or_else(|| DEFAULT_DNS_SUFFIX.to_owned()),
            dns_enabled,
            dns_listen,
            dns_allow_cidrs,
            dns_mode,
            accept_dns: false,
            split_dns,
            mdns_enabled,
            mdns_services,
            mdns_interfaces,
            mdns_rate_limit,
            device_kind,
            rendezvous,
            rendezvous_secondary,
            ca_public,
            cert,
            cert_path,
            cert_override: cert_override.map(std::path::Path::to_path_buf),
            roots,
            member_sign_private,
            network_id,
            threshold_ca_server,
            obf_psk,
            cover_traffic_ms,
            traffic_defense,
            transport,
            tls_sni: tls_sni.unwrap_or_else(|| DEFAULT_TLS_SNI.to_owned()),
            shards: resolved_shards,
            shard_cpu_offset,
            crypto_workers: resolved_crypto_workers,
            shards_set: shards,
            crypto_workers_set: crypto_workers,
            pipeline,
            fec_codec,
            pipeline_workers: pipeline_workers.unwrap_or_else(auto_pipeline_workers),
            control_socket,
            control_roles,
            mtu,
            metrics_listen,
            driver,
            xdp,
            xdp_ifname,
            xdp_mode,
            fec,
            kem: global_kem.unwrap_or(yip_crypto::PqKemAlgorithm::MlKem768),
            config_path: None,
            allow_plaintext_gossip,
            bert,
            node_ipv4,
            advertise_routes_v4,
            peer_allowed_ips,
            peer_allowed_ips_v6,
            peer_transport,
            control_url,
            control_ticket,
            control_mesh_id: None,
            control_node_id: None,
            control_sign_private: None,
            control_ca,
            control_insecure,
            control_public,
            control_allow_unsigned_map,
            control_require_signed_map,
            control_endpoint,
            control_state,
            control_allow_exit,
            control_accept_v4,
            control_accept_v6,
            control_accept_split_dns,
            require_exit,
            exit_local,
            cli_overrides: CliOverrides::default(),
            control_socket_optional: false,
        };
        config.check_dns_mode()?;
        Ok(config)
    }

    /// Whether the local DNS stub resolver should be started: `dns=on`, or a
    /// `dns_mode` that points the host at it. Off by default.
    #[must_use]
    pub fn effective_dns_enabled(&self) -> bool {
        self.dns_enabled.unwrap_or(self.dns_mode != DnsMode::None)
    }

    /// `dns=off` leaves nothing that a `dns_mode` could point the host at.
    fn check_dns_mode(&self) -> io::Result<()> {
        if self.dns_enabled == Some(false) && self.dns_mode != DnsMode::None {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "dns=off contradicts {}: remove one of them",
                    if self.accept_dns {
                        "--accept-dns".to_owned()
                    } else {
                        format!("dns_mode={}", self.dns_mode)
                    }
                ),
            ));
        }
        Ok(())
    }

    /// Applies `--accept-dns`: `dns_mode=auto`, unless the config names a
    /// mode itself.
    ///
    /// # Errors
    ///
    /// If the config says `dns=off`.
    pub fn set_accept_dns(&mut self) -> io::Result<()> {
        self.accept_dns = true;
        if self.dns_mode == DnsMode::None {
            self.dns_mode = DnsMode::Auto;
        }
        self.check_dns_mode()
    }

    /// Resolve this node's local device name with CA-pin precedence:
    /// 1. If `own_cert` has a CA-pinned `TAG_DEVICE_NAME`, fail closed if
    ///    `self.device_name` contradicts it, else return the pinned name.
    /// 2. Otherwise return explicit `self.device_name` if configured (an
    ///    error if it is another node's `node-<hex>` name).
    /// 3. Otherwise fall back to the sanitized OS hostname, or
    ///    `fallback_device_name(own_node_id)` if unavailable/invalid or
    ///    `publish_hostname=false`.
    pub fn resolve_local_device_name(
        &self,
        own_cert: Option<&Cert>,
        own_node_id: &NodeId,
    ) -> Result<String, String> {
        let host = os_hostname();
        self.resolve_local_device_name_with_hostname(own_cert, own_node_id, host.as_deref())
    }

    fn resolve_local_device_name_with_hostname(
        &self,
        own_cert: Option<&Cert>,
        own_node_id: &NodeId,
        hostname: Option<&str>,
    ) -> Result<String, String> {
        if let Some(pinned) = own_cert.and_then(Cert::device_name) {
            if let Some(ref cfg) = self.device_name {
                if cfg != pinned {
                    return Err(format!(
                        "device_name={cfg:?} conflicts with CA-pinned cert name {pinned:?}"
                    ));
                }
            }
            return Ok(pinned.to_owned());
        }
        if let Some(ref cfg) = self.device_name {
            return validate_own_label(cfg, own_node_id)
                .map_err(|e| format!("invalid device_name {cfg:?}: {e}"));
        }
        Ok(hostname
            .filter(|_| self.publish_hostname)
            .and_then(sanitize_label)
            .and_then(|n| validate_own_label(&n, own_node_id).ok())
            .unwrap_or_else(|| fallback_device_name(own_node_id)))
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_min_config(extra: &str) -> Config {
        Config::parse(&format!("{BASE_CFG}{extra}")).unwrap()
    }

    fn parse_min_config_err(extra: &str) -> String {
        Config::parse(&format!("{BASE_CFG}{extra}"))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn pipeline_defaults_auto() {
        let c = parse_min_config("");
        assert_eq!(c.pipeline, PipelineMode::Auto);
        assert!(c.pipeline_workers >= 1);
    }

    #[test]
    fn fec_codec_defaults_to_rs_and_parses() {
        let c = parse_min_config("");
        assert_eq!(c.fec_codec, yip_transport::FecCodec::Rs);
        let c = parse_min_config("fec_codec = rlnc\n");
        assert_eq!(c.fec_codec, yip_transport::FecCodec::Rlnc);
        let c = parse_min_config("fec_codec = HyBrId\n");
        assert_eq!(c.fec_codec, yip_transport::FecCodec::Hybrid);
        let c = parse_min_config("fec_codec = RS\n");
        assert_eq!(c.fec_codec, yip_transport::FecCodec::Rs);
        assert!(parse_min_config_err("fec_codec = raptorq\n").contains("fec_codec"));
    }

    #[test]
    fn pipeline_keys_parse() {
        let c = parse_min_config("pipeline = on\npipeline_workers = 3\n");
        assert_eq!(c.pipeline, PipelineMode::On);
        assert_eq!(c.pipeline_workers, 3);
        assert!(parse_min_config_err("pipeline = sometimes\n").contains("pipeline"));
        assert!(parse_min_config_err("pipeline_workers = 0\n").contains("pipeline_workers"));
    }

    /// BERT (#557): off unless asked for, limits within their ceilings.
    #[test]
    fn bert_keys_default_to_refusing_and_check_their_limits() {
        let base = BASE_CFG;
        let c = Config::parse(base).unwrap();
        assert_eq!(c.bert, crate::bert::BertPolicy::default());
        assert!(!c.bert.allow);
        let set =
            format!("{base}bert_allow=yes\nbert_max_rate_kbps=500\nbert_max_duration_secs=5\n");
        let c = Config::parse(&set).unwrap();
        assert_eq!(
            c.bert,
            crate::bert::BertPolicy {
                allow: true,
                max_rate_kbps: 500,
                max_duration_secs: 5,
            }
        );
        for bad in [
            "bert_allow=maybe",
            "bert_max_rate_kbps=0",
            "bert_max_rate_kbps=999999999",
            "bert_max_duration_secs=0",
            "bert_max_duration_secs=86400",
        ] {
            let key = bad.split('=').next().unwrap();
            assert!(
                parse_min_config_err(&format!("{bad}\n")).contains(key),
                "{bad}"
            );
        }
    }

    #[test]
    fn shard_cpu_offset_is_read_and_defaults_to_zero() {
        let base = BASE_CFG;
        assert_eq!(Config::parse(base).unwrap().shard_cpu_offset, 0);
        let set = format!("{base}shard_cpu_offset=6\n");
        assert_eq!(Config::parse(&set).unwrap().shard_cpu_offset, 6);
        assert!(Config::parse(&format!("{base}shard_cpu_offset=-1\n")).is_err());
    }
    use crate::mode::TunnelMode;

    #[test]
    fn parse_config_from_kv() {
        let text = "device=yip0\nlisten=0.0.0.0:443\npeer_endpoint=10.0.0.2:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.device, "yip0");
        assert_eq!(c.local_private[31], 0xff);
        assert_eq!(c.peers[0].public_key[31], 0xbb);
        assert_eq!(c.shards, 1);
        assert!(!c.xdp);
        assert_eq!(c.xdp_ifname, None);
        assert_eq!(c.xdp_mode, None);
    }

    #[test]
    fn parse_config_legacy_peer_with_pq_public_key() {
        let text = "device=yip0\nlisten=0.0.0.0:443\npeer_endpoint=10.0.0.2:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    pq_public_key=deadbeef\n";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.peers.len(), 1);
        assert_eq!(c.peers[0].public_key[31], 0xbb);
        assert_eq!(c.peers[0].endpoint, Some("10.0.0.2:443".parse().unwrap()));
        assert_eq!(
            c.peers[0].pq_public_key.as_deref(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..])
        );
    }

    #[test]
    fn parse_config_peer_block_order_independent_with_pq_key() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    [peer]\n\
                    endpoint=10.0.0.2:443\n\
                    pq_public_key=cafebabe\n\
                    kem=mlkem768\n\
                    public_key=00000000000000000000000000000000000000000000000000000000000000bb\n";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.peers.len(), 1);
        assert_eq!(c.peers[0].public_key[31], 0xbb);
        assert_eq!(c.peers[0].endpoint, Some("10.0.0.2:443".parse().unwrap()));
        assert_eq!(
            c.peers[0].pq_public_key.as_deref(),
            Some(&[0xca, 0xfe, 0xba, 0xbe][..])
        );
        assert_eq!(c.peers[0].kem, Some(yip_crypto::PqKemAlgorithm::MlKem768));
    }

    #[test]
    fn parse_config_xdp_options() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n";

        let text_xdp = format!("{base}xdp=true\nxdp_ifname=eth0\nxdp_mode=native\n");
        let c = Config::parse(&text_xdp).unwrap();
        assert!(c.xdp);
        assert_eq!(c.xdp_ifname.as_deref(), Some("eth0"));
        assert_eq!(c.xdp_mode.as_deref(), Some("native"));

        let text_bad_mode = format!("{base}xdp=true\nxdp_mode=invalid\n");
        assert!(Config::parse(&text_bad_mode).is_err());
    }

    #[test]
    fn parse_config_driver_options() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n";

        let text_epoll = format!("{base}driver=epoll\n");
        let c_epoll = Config::parse(&text_epoll).unwrap();
        assert_eq!(c_epoll.driver.as_deref(), Some("epoll"));
        assert!(!c_epoll.xdp);

        let text_uring = format!("{base}driver=uring\n");
        let c_uring = Config::parse(&text_uring).unwrap();
        assert_eq!(c_uring.driver.as_deref(), Some("uring"));
        assert!(!c_uring.xdp);

        let text_xdp = format!("{base}driver=xdp\n");
        let c_xdp = Config::parse(&text_xdp).unwrap();
        assert_eq!(c_xdp.driver.as_deref(), Some("xdp"));
        assert!(c_xdp.xdp);

        let text_override_xdp = format!("{base}xdp=true\ndriver=epoll\n");
        let c_override = Config::parse(&text_override_xdp).unwrap();
        assert_eq!(c_override.driver.as_deref(), Some("epoll"));
        assert!(!c_override.xdp);

        let text_invalid = format!("{base}driver=custom_nonexistent\n");
        assert!(Config::parse(&text_invalid).is_err());
    }

    #[test]
    fn parse_config_shards_and_threads() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n";

        let text_shards = format!("{base}shards=4\n");
        let c = Config::parse(&text_shards).unwrap();
        assert_eq!(c.shards, 4);

        let text_threads = format!("{base}threads=8\n");
        let c2 = Config::parse(&text_threads).unwrap();
        assert_eq!(c2.shards, 8);

        // More than a peer can tell apart is capped, in the file and on the command line.
        assert!(!too_many_shards(8) && too_many_shards(9));
        let mut c3 = Config::parse(&format!("{base}shards=16\n")).unwrap();
        assert_eq!((c3.shards, c3.shards_set), (8, Some(8)));
        let cli = CliOverrides {
            shards: Some(9),
            ..Default::default()
        };
        cli.apply_to(&mut c3);
        assert_eq!((c3.shards, c3.shards_set), (8, Some(8)));

        let text_zero = format!("{base}shards=0\n");
        assert!(Config::parse(&text_zero).is_err());

        let text_auto = format!("{base}shards=auto\n");
        let c_auto = Config::parse(&text_auto).unwrap();
        assert_eq!((c_auto.shards, c_auto.shards_set), (1, None));

        let text_threads_auto = format!("{base}threads=auto\n");
        let c_threads_auto = Config::parse(&text_threads_auto).unwrap();
        assert_eq!(
            (c_threads_auto.shards, c_threads_auto.shards_set),
            (1, None)
        );
    }

    #[test]
    fn shards_auto_is_one_for_any_number_of_peers() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n";
        let peer1 =
            "[peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n";
        let peer2 =
            "[peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000cc\n";

        let c_single = Config::parse(&format!("{base}crypto_workers=2\n{peer1}")).unwrap();
        assert_eq!(c_single.peers.len(), 1);
        assert_eq!(c_single.shards, 1);
        assert_eq!(c_single.crypto_workers, 2);

        let c_multi = Config::parse(&format!("{base}crypto_workers=2\n{peer1}{peer2}")).unwrap();
        assert_eq!(c_multi.peers.len(), 2);
        assert_eq!(c_multi.shards, 1);
        assert_eq!(c_multi.crypto_workers, 2);

        // Several shards seal inline, so asking for them drops the workers.
        let c_sharded =
            Config::parse(&format!("{base}crypto_workers=2\nshards=4\n{peer1}{peer2}")).unwrap();
        assert_eq!((c_sharded.shards, c_sharded.crypto_workers), (4, 0));
        let mut c_flag = c_multi;
        CliOverrides::default().apply_to(&mut c_flag);
        assert_eq!((c_flag.shards, c_flag.crypto_workers), (1, 2));
        CliOverrides {
            shards: Some(4),
            ..Default::default()
        }
        .apply_to(&mut c_flag);
        assert_eq!((c_flag.shards, c_flag.crypto_workers), (4, 0));

        // Explicit `shards=auto` must match omitted `shards` for both single-peer and multi-peer.
        let c_single_explicit = Config::parse(&format!("{base}shards=auto\n{peer1}")).unwrap();
        assert_eq!(c_single_explicit.shards, 1);
        let c_multi_explicit =
            Config::parse(&format!("{base}shards=auto\n{peer1}{peer2}")).unwrap();
        assert_eq!(c_multi_explicit.shards, 1);
    }

    #[test]
    fn parse_config_valid_mtu() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n";

        for m in [1400, 9000, 576] {
            let text = format!("{base}mtu={m}\n");
            let c = Config::parse(&text).unwrap();
            assert_eq!(c.mtu, Some(m));
        }

        let c_default = Config::parse(base).unwrap();
        assert_eq!(c_default.mtu, None);
    }

    #[test]
    fn parse_config_rejects_out_of_range_mtu() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n";

        for bad in ["575", "70000"] {
            let text = format!("{base}mtu={bad}\n");
            let err = Config::parse(&text).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn parse_config_comments_and_blank_lines_ignored() {
        let text = "\
# this is a comment
device=yip1

listen=127.0.0.1:443
peer_endpoint=127.0.0.1:51821
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.device, "yip1");
        assert_eq!(c.peers.len(), 1);
    }

    #[test]
    fn parse_config_missing_listen_defaults_to_auto_443() {
        // `listen` absent is no longer an error — it defaults to auto-443.
        let text = "\
device=yip0
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        let cfg = Config::parse(text).unwrap();
        assert!(cfg.listen_port_auto);
        assert_eq!(cfg.listen.port(), 443);
    }

    #[test]
    fn parse_config_bad_hex_returns_error() {
        let text = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=zzzz0000000000000000000000000000000000000000000000000000000000ff
local_public=00000000000000000000000000000000000000000000000000000000000000aa
peer_public=00000000000000000000000000000000000000000000000000000000000000bb
";
        assert!(Config::parse(text).is_err());
    }

    #[test]
    fn hex_to_32_wrong_length_returns_error() {
        // Too short — exercises the hex.len() != 64 branch in hex_to_32.
        let text = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=deadbeef
local_public=00000000000000000000000000000000000000000000000000000000000000aa
peer_public=00000000000000000000000000000000000000000000000000000000000000bb
";
        let err = Config::parse(text).unwrap_err();
        assert!(err.to_string().contains("64 hex chars"));
    }

    #[test]
    fn parse_config_malformed_line_no_equals() {
        // A line without '=' triggers the split_once error path.
        let text = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
THISISMALFORMED
";
        assert!(Config::parse(text).is_err());
    }

    #[test]
    fn a_malformed_line_is_reported_by_number_only() {
        // `local_private <hex>` (a missing `=`) must not reach the log (#567).
        let secret = "4".repeat(64);
        let err = parse_min_config_err(&format!("local_private {secret}\n"));
        assert!(err.contains("line 7: malformed config line"), "{err}");
        assert!(!err.contains(&secret), "{err}");
    }

    #[test]
    fn xdp_takes_a_boolean_or_fails() {
        // `xdp=ture` used to mean false.
        assert!(parse_min_config("xdp=on\n").xdp);
        assert!(!parse_min_config("xdp=false\n").xdp);
        let err = parse_min_config_err("xdp=ture\n");
        assert!(
            err.contains("line 7: invalid boolean value for xdp"),
            "{err}"
        );
    }

    /// Two keys, no `peer_public`: the single-peer form's `BASE_CFG` minus it.
    const PEERLESS: &str = "device=yip0\nlisten=0.0.0.0:443\n\
        local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
        local_public=0000000000000000000000000000000000000000000000000000000000000002\n";

    #[test]
    fn single_peer_keys_beside_peer_blocks_are_refused() {
        let block = format!("[peer]\npublic_key={}\n", "05".repeat(32));
        // They used to be dropped in silence.
        let err = Config::parse(&format!(
            "{PEERLESS}peer_public={}\n{block}",
            "03".repeat(32)
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("line 5: peer_public is a single-peer key"),
            "{err}"
        );
        let err = Config::parse(&format!("{PEERLESS}peer_endpoint=10.0.0.2:443\n{block}"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("line 5: peer_endpoint is a single-peer key"),
            "{err}"
        );
        let err = Config::parse(&format!("{PEERLESS}pq_public_key=00ff\n{block}"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("line 5: pq_public_key is a single-peer key"),
            "{err}"
        );
        // Blocks alone are fine.
        assert_eq!(
            Config::parse(&format!("{PEERLESS}{block}"))
                .unwrap()
                .peers
                .len(),
            1
        );
    }

    #[test]
    fn a_peer_block_without_public_key_is_refused() {
        let good = format!("[peer]\npublic_key={}\n", "05".repeat(32));
        for (text, line) in [
            // Empty, at the end.
            (format!("{PEERLESS}{good}[peer]\n"), 7),
            // Only allowed_ips, which used to be dropped with the block.
            (
                format!("{PEERLESS}[peer]\nallowed_ips=10.1.0.0/24\n{good}"),
                5,
            ),
            // Empty, followed by another section.
            (format!("{PEERLESS}{good}[peer]\n[mesh]\n"), 7),
        ] {
            let err = Config::parse(&text).unwrap_err().to_string();
            assert!(
                err.contains(&format!("line {line}: [peer] block has no public_key")),
                "{text}: {err}"
            );
        }
    }

    #[test]
    fn parse_config_bad_peer_endpoint_returns_error() {
        let text = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=not_a_valid_addr
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        assert!(Config::parse(text).is_err());
    }

    #[test]
    fn parse_config_bad_listen_returns_error() {
        let text = "\
device=yip0
listen=not_valid
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        assert!(Config::parse(text).is_err());
    }

    // ── unknown and unsupported keys (#567) ─────────────────────────────

    #[test]
    fn unknown_key_is_an_error_naming_the_key_and_line() {
        // Line 7: BASE_CFG is six lines.
        let err = parse_min_config_err("future_key=whatever\n");
        assert!(err.contains("line 7"), "{err}");
        assert!(err.contains("unknown config key 'future_key'"), "{err}");
    }

    #[test]
    fn unknown_key_error_never_echoes_the_value() {
        // A misspelt key carrying a secret must not put the secret in logs.
        let secret = "ab".repeat(32);
        let err = parse_min_config_err(&format!("local_privat={secret}\n"));
        assert!(err.contains("local_privat"), "{err}");
        assert!(!err.contains(&secret), "{err}");
    }

    #[test]
    fn unknown_key_line_counts_comments_and_blank_lines() {
        let err = parse_min_config_err("# comment\n\n[node]\ntypo_key=1\n");
        assert!(err.contains("line 10"), "{err}");
    }

    #[test]
    fn initiate_is_refused_as_removed() {
        let err = parse_min_config_err("initiate=true\n");
        assert!(err.contains("line 7: initiate is not supported"), "{err}");
        assert!(err.contains("delete this line"), "{err}");
    }

    #[test]
    fn log_level_is_refused_with_the_reason() {
        let err = parse_min_config_err("log_level=debug\n");
        assert!(err.contains("log_level is not supported"), "{err}");
        assert!(err.contains("no setting for them"), "{err}");
        assert!(err.contains("no log levels"), "{err}");
    }

    #[test]
    fn flow_class_is_refused_with_the_reason() {
        let err = parse_min_config_err("flow_class=bulk\n");
        assert!(err.contains("flow_class is not supported"), "{err}");
        assert!(err.contains("classifies each packet"), "{err}");
        assert!(err.contains("DSCP EF"), "names what covers it: {err}");
    }

    #[test]
    fn fec_section_knobs_are_refused_by_name() {
        for (line, needle) in [
            ("enabled=false", "fec_preset=off"),
            ("scheme=cauchy", "one FEC codec"),
            ("initial_repair_ratio=0.1", "fec_redundancy"),
            ("max_repair_ratio=0.5", "fec_redundancy"),
            ("target_loss_fraction=0.01", "fec_redundancy"),
            ("arq_timeout_ms=30", "not configurable"),
        ] {
            let key = line.split('=').next().unwrap();
            let err = parse_min_config_err(&format!("[fec]\n{line}\n"));
            assert!(
                err.contains(&format!("line 8: {key} is not supported")),
                "{err}"
            );
            assert!(err.contains(needle), "{line}: {err}");
        }
    }

    #[test]
    fn fec_generic_names_outside_fec_section_are_unknown_keys() {
        for line in ["enabled=true", "scheme=cauchy"] {
            let err = parse_min_config_err(&format!("[transport]\n{line}\n"));
            assert!(err.contains("unknown config key"), "{line}: {err}");
        }
    }

    #[test]
    fn fec_section_still_takes_the_real_fec_keys() {
        // hostile with 20% is refused (#560): a preset takes only its own.
        let c = parse_min_config("[fec]\nfec_preset=custom\nfec_redundancy=20\n");
        let fec = c.fec.expect("fec set");
        assert_eq!(fec.redundancy_pct, 20);
    }

    // ── overlay_ip (#567) ────────────────────────────────────────────────

    #[test]
    fn overlay_ip_sets_the_interface_ipv4() {
        let c = parse_min_config("overlay_ip=10.99.0.5/24\n");
        assert_eq!(c.node_ipv4, Some(("10.99.0.5".parse().unwrap(), 24)));
        let bare = parse_min_config("overlay_ip=10.99.0.5\n");
        assert_eq!(bare.node_ipv4, Some(("10.99.0.5".parse().unwrap(), 32)));
    }

    #[test]
    fn overlay_ip_agreeing_with_ipv4_is_accepted_and_a_conflict_is_refused() {
        let same = parse_min_config("ipv4=10.99.0.5/24\noverlay_ip=10.99.0.5/24\n");
        assert_eq!(same.node_ipv4, Some(("10.99.0.5".parse().unwrap(), 24)));
        // Either order is a conflict.
        for extra in [
            "ipv4=10.99.0.5/24\noverlay_ip=10.99.0.6/24\n",
            "overlay_ip=10.99.0.6/24\nipv4=10.99.0.5/24\n",
            "ipv4=10.99.0.5/24\noverlay_ip=10.99.0.5/16\n",
        ] {
            let err = parse_min_config_err(extra);
            assert!(err.contains("name different addresses"), "{extra}: {err}");
        }
        // Both keys, as written, with their lines (#567).
        let err = parse_min_config_err("ipv4=10.99.0.5/24\noverlay_ip=10.99.0.6/24\n");
        assert!(
            err.contains("line 8: overlay_ip=10.99.0.6/24 and line 7: ipv4=10.99.0.5/24"),
            "{err}"
        );
    }

    #[test]
    fn overlay_ip_refuses_ipv6_and_garbage() {
        let err = parse_min_config_err("overlay_ip=fd00::1/64\n");
        assert!(err.contains("derived from local_public"), "{err}");
        let err = parse_min_config_err("overlay_ip=not-an-ip\n");
        assert!(err.contains("line 7: invalid overlay_ip"), "{err}");
    }

    // ── daita_padding (#567) ─────────────────────────────────────────────

    const OBF: &str = "obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";

    #[test]
    fn daita_padding_turns_on_bucket_padding_alone() {
        let c = parse_min_config(&format!("{OBF}daita_padding=true\n"));
        let td = &c.traffic_defense;
        // The data path pads only under a preset (`obf_egress`).
        assert_ne!(td.preset, yip_obf::TrafficDefensePreset::Off);
        assert_eq!(
            td.buckets,
            yip_obf::TrafficDefensePreset::Balanced.default_buckets()
        );
        // Padding only: no cover traffic, jitter or DAITA machine.
        assert_eq!(td.cover_interval_ms, None);
        assert_eq!(td.jitter_max_ms, 0);
        assert_eq!(td.daita_profile, yip_obf::DaitaProfile::Off);
    }

    #[test]
    fn daita_padding_takes_explicit_buckets() {
        let c = parse_min_config(&format!(
            "{OBF}daita_padding=true\ndefense_buckets=512,1024\n"
        ));
        assert_eq!(c.traffic_defense.buckets, vec![512, 1024]);
        assert_ne!(c.traffic_defense.preset, yip_obf::TrafficDefensePreset::Off);
    }

    #[test]
    fn defense_buckets_without_a_preset_now_pads() {
        // Accepted and never applied before #567.
        let c = parse_min_config(&format!("{OBF}defense_buckets=512,1024\n"));
        assert_ne!(c.traffic_defense.preset, yip_obf::TrafficDefensePreset::Off);
        assert_eq!(c.traffic_defense.cover_interval_ms, None);
    }

    #[test]
    fn daita_padding_needs_obf_psk_and_raw_udp() {
        // The same check `traffic_defense` (and #559's `daita set`) uses.
        // The error names the key the user wrote, and its line (#567).
        let err = parse_min_config_err("daita_padding=true\n");
        assert!(
            err.contains("line 7: daita_padding=true (traffic defense) requires obf_psk"),
            "{err}"
        );
        let err = parse_min_config_err("daita_padding=true\ntransport=quic\n");
        assert!(
            err.contains(
                "line 7: daita_padding=true (traffic defense) is mutually exclusive with \
                 line 8: transport=quic"
            ),
            "{err}"
        );
    }

    #[test]
    fn daita_padding_conflicts_are_refused() {
        for (extra, want) in [
            (
                format!("{OBF}daita_padding=false\ntraffic_defense=balanced\n"),
                "line 8: daita_padding=false conflicts with line 9: traffic_defense=balanced",
            ),
            (
                format!("{OBF}daita_padding=false\ndaita_buckets=512\n"),
                "line 8: daita_padding=false conflicts with line 9: daita_buckets",
            ),
            (
                format!("{OBF}daita_padding=true\ndaita=off\n"),
                "line 9: daita=off conflicts with line 8: daita_padding=true",
            ),
        ] {
            let err = parse_min_config_err(&extra);
            assert!(err.contains(want), "{extra}: {err}");
        }
    }

    #[test]
    fn daita_padding_false_or_with_a_preset_changes_nothing() {
        let plain = parse_min_config("");
        let off = parse_min_config("daita_padding=false\n");
        assert_eq!(off.traffic_defense, plain.traffic_defense);
        let preset = parse_min_config(&format!("{OBF}traffic_defense=paranoid\n"));
        let both = parse_min_config(&format!(
            "{OBF}traffic_defense=paranoid\ndaita_padding=true\n"
        ));
        assert_eq!(both.traffic_defense, preset.traffic_defense);
    }

    #[test]
    fn daita_padding_rejects_a_non_boolean() {
        let err = parse_min_config_err(&format!("{OBF}daita_padding=maybe\n"));
        assert!(
            err.contains("invalid boolean value for daita_padding"),
            "{err}"
        );
    }

    // ── reality_sni / reality_public_key (#567) ──────────────────────────

    fn reality_cfg(rendezvous: &str, extra: &str) -> io::Result<Config> {
        Config::parse(&format!("{BASE_CFG}{OBF}rendezvous={rendezvous}\n{extra}"))
    }

    #[test]
    fn reality_sugar_keys_complete_the_url() {
        let pbk = "a".repeat(64);
        let sugar = reality_cfg(
            "reality://relay.example.test:8443?sid=0011223344556677",
            &format!("reality_sni=www.microsoft.com\nreality_public_key={pbk}\n"),
        )
        .unwrap();
        let url = reality_cfg(
            &format!(
                "reality://relay.example.test:8443?pbk={pbk}&sid=0011223344556677&sni=www.microsoft.com"
            ),
            "",
        )
        .unwrap();
        assert_eq!(sugar.rendezvous, url.rendezvous);
        assert!(matches!(sugar.rendezvous, Some(Rendezvous::Reality { .. })));
    }

    #[test]
    fn reality_sugar_keys_may_come_before_the_url_and_may_repeat_it() {
        let pbk = "a".repeat(64);
        let text = format!(
            "{BASE_CFG}{OBF}reality_sni=www.microsoft.com\nreality_public_key={pbk}\n\
             rendezvous=reality://relay.example.test:8443?sid=0011223344556677&sni=www.microsoft.com\n"
        );
        let c = Config::parse(&text).unwrap();
        match c.rendezvous.clone() {
            Some(Rendezvous::Reality { sni, pubkey, .. }) => {
                assert_eq!(sni, "www.microsoft.com");
                assert_eq!(pubkey, [0xAA; 32]);
            }
            other => panic!("expected Reality, got {other:?}"),
        }
    }

    #[test]
    fn reality_sugar_keys_disagreeing_with_the_url_are_refused() {
        let pbk = "a".repeat(64);
        let other = "b".repeat(64);
        let err = reality_cfg(
            &format!("reality://r.example.test:443?pbk={pbk}&sid=0011223344556677&sni=a.test"),
            &format!("reality_public_key={other}\n"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("reality_public_key differs"), "{err}");
        let err = reality_cfg(
            &format!("reality://r.example.test:443?pbk={pbk}&sid=0011223344556677&sni=a.test"),
            "reality_sni=b.test\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("reality_sni differs"), "{err}");
    }

    #[test]
    fn reality_sugar_keys_need_a_reality_rendezvous() {
        let err = parse_min_config_err("reality_sni=www.microsoft.com\n");
        assert!(
            err.contains("line 7: reality_sni needs rendezvous=reality://"),
            "{err}"
        );
        let err = reality_cfg("203.0.113.1:443", "reality_public_key=00\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("reality_public_key"), "{err}");
        let err = reality_cfg(
            "203.0.113.1:443",
            &format!("reality_public_key={}\n", "a".repeat(64)),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(": reality_public_key needs rendezvous=reality://"),
            "{err}"
        );
        // A later plain rendezvous replaces an earlier reality:// one.
        let pbk = "a".repeat(64);
        let text = format!(
            "{BASE_CFG}{OBF}rendezvous=reality://r.example.test:443?pbk={pbk}&sid=0011223344556677&sni=a.test\n\
             rendezvous=203.0.113.1:443\n"
        );
        assert!(matches!(
            Config::parse(&text).unwrap().rendezvous,
            Some(Rendezvous::Udp(_))
        ));
    }

    #[test]
    fn reality_sugar_keys_still_need_every_field() {
        let err = reality_cfg(
            "reality://r.example.test:443?sid=0011223344556677",
            "reality_sni=a.test\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("missing pbk= (or reality_public_key=)"),
            "{err}"
        );
        let err = parse_min_config_err("reality_public_key=zz\n");
        assert!(err.contains("line 7: invalid reality_public_key"), "{err}");
        let err = parse_min_config_err("reality_sni=\n");
        assert!(err.contains("reality_sni is empty"), "{err}");
    }

    #[test]
    fn parse_config_device_kind_tun() {
        let text = "\
device=yip0
device_kind=tun
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.device_kind, TunnelMode::L3Tun);
    }

    #[test]
    fn parse_config_device_kind_tap() {
        let text = "\
device=yip0
device_kind=tap
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.device_kind, TunnelMode::L2Tap);
    }

    #[test]
    fn parse_config_device_kind_defaults_to_tun_when_absent() {
        let text = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        let c = Config::parse(text).unwrap();
        assert_eq!(c.device_kind, TunnelMode::L3Tun);
    }

    #[test]
    fn parse_config_device_kind_unknown_value_returns_error() {
        let text = "\
device=yip0
device_kind=foo
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";
        let err = Config::parse(text).unwrap_err();
        assert_eq!(err.to_string(), "invalid device_kind: foo");
    }

    #[test]
    fn parses_multiple_peers_and_legacy_single() {
        // New [peer] block form:
        let text = "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=000000000000000000000000000000000000000000000000000000000000aa01\n\
                    listen=0.0.0.0:443\ndevice=yip0\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b1\nendpoint=10.0.0.2:443\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b2\nendpoint=10.0.0.3:443\n";
        let cfg = Config::parse(text).expect("parses");
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.peers[0].endpoint, Some("10.0.0.2:443".parse().unwrap()));
        assert_eq!(cfg.peers[1].public_key[31], 0xb2);
    }

    #[test]
    fn parses_peers_with_optional_aliases() {
        let text = "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=000000000000000000000000000000000000000000000000000000000000aa01\n\
                    listen=0.0.0.0:443\ndevice=yip0\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b1\nendpoint=10.0.0.2:443\nalias=home-gateway\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b2\nalias=\"alice-laptop\"\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b3\n";
        let cfg = Config::parse(text).expect("parses");
        assert_eq!(cfg.peers.len(), 3);
        assert_eq!(cfg.peers[0].alias.as_deref(), Some("home-gateway"));
        assert_eq!(cfg.peers[1].alias.as_deref(), Some("alice-laptop"));
        assert_eq!(cfg.peers[2].alias, None);
    }

    #[test]
    fn peer_aliases_compare_only_final_nonempty_values_with_ascii_case_folded() {
        let text = format!(
            "{CTRL_BASE}[peer]\npublic_key={:064x}\nalias=old\nalias=\"  Home  \"\n\
             [peer]\npublic_key={:064x}\nalias=old\n\
             [peer]\npublic_key={:064x}\nalias=\"  \"\n\
             [peer]\npublic_key={:064x}\nalias=\n\
             [peer]\npublic_key={:064x}\nalias=Ä\n\
             [peer]\npublic_key={:064x}\nalias=ä\n",
            10, 11, 12, 13, 15, 16
        );
        let cfg = Config::parse(&text).expect("blank and superseded aliases are free");
        assert_eq!(cfg.peers[0].alias.as_deref(), Some("Home"));
        assert_eq!(cfg.peers[1].alias.as_deref(), Some("old"));
        assert_eq!(cfg.peers[2].alias, None);
        assert_eq!(cfg.peers[3].alias, None);
        assert_eq!(cfg.peers[4].alias.as_deref(), Some("Ä"));
        assert_eq!(cfg.peers[5].alias.as_deref(), Some("ä"));

        let duplicate = format!("{text}[peer]\npublic_key={:064x}\nalias=' hOME '\n", 14);
        for suffix in ["", "[peer]\ninvalid\n"] {
            let err = Config::parse(&format!("{duplicate}{suffix}"))
                .expect_err("reject the duplicate when closing its block");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(err.to_string(), "duplicate peer alias: hOME");
        }
    }

    #[test]
    fn test_peer_config_constructors_and_alias() {
        let p = PeerConfig::new([1u8; 32], None);
        assert_eq!(p.alias, None);
        let p2 = p.with_alias("   ");
        assert_eq!(p2.alias, None);
        let p3 = PeerConfig::new([1u8; 32], None).with_alias("gateway");
        assert_eq!(p3.alias.as_deref(), Some("gateway"));
    }

    #[test]
    fn test_peer_block_with_alias_no_public_key_is_error() {
        let text =
            "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=000000000000000000000000000000000000000000000000000000000000aa01\n\
                    listen=0.0.0.0:443\ndevice=yip0\n\
                    [peer]\nalias=no-pubkey-peer\n";
        assert!(Config::parse(text).is_err());
    }

    #[test]
    fn legacy_single_peer_becomes_one_entry() {
        let text = "device=yip0\nlisten=0.0.0.0:443\npeer_endpoint=10.0.0.2:443\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n";
        let cfg = Config::parse(text).expect("legacy parses");
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].public_key[31], 0xbb);
    }

    #[test]
    fn parses_rendezvous_and_optional_endpoint() {
        let text = "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=000000000000000000000000000000000000000000000000000000000000aa01\n\
                    listen=0.0.0.0:443\ndevice=yip0\nrendezvous=203.0.113.1:51821\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b1\n";
        let cfg = Config::parse(text).expect("parses");
        assert_eq!(
            cfg.rendezvous,
            Some(Rendezvous::Udp("203.0.113.1:51821".parse().unwrap()))
        );
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(
            cfg.peers[0].endpoint, None,
            "peer with no endpoint is rendezvous-only"
        );
    }

    // ── rendezvous_secondary (#386) ─────────────────────────────────────

    const SECONDARY_BASE: &str =
        "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
         local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
         listen=0.0.0.0:443\ndevice=yip0\nobf_psk=00000000000000000000000000000000000000000000000000000000000000aa\n";
    const SECONDARY_PEER: &str =
        "[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n";

    /// Parse the shared fixture with `lines` appended, then a peer block (a
    /// `[peer]` section must come last so it does not swallow the key lines).
    fn parse_secondary(lines: &str) -> io::Result<Config> {
        Config::parse(&format!("{SECONDARY_BASE}{lines}{SECONDARY_PEER}"))
    }

    #[test]
    fn secondary_rendezvous_parses() {
        // Order-independent: the secondary line may precede the primary.
        let cfg = parse_secondary(
            "rendezvous_secondary=203.0.113.2:51821\nrendezvous=203.0.113.1:51821\n",
        )
        .unwrap();
        assert_eq!(
            cfg.rendezvous,
            Some(Rendezvous::Udp("203.0.113.1:51821".parse().unwrap()))
        );
        assert_eq!(
            cfg.rendezvous_secondary,
            Some(Rendezvous::Udp("203.0.113.2:51821".parse().unwrap()))
        );
        let cfg = parse_secondary("rendezvous=relay-a.example.com:51821\nrendezvous_secondary=relay-b.example.com:51821\n")
        .unwrap();
        assert!(matches!(
            cfg.rendezvous_secondary,
            Some(Rendezvous::HostUdp { .. })
        ));
        let cfg = parse_secondary("rendezvous=203.0.113.1:51821\n").unwrap();
        assert_eq!(cfg.rendezvous_secondary, None);
    }

    #[test]
    fn secondary_without_primary_is_an_error() {
        let err = parse_secondary("rendezvous_secondary=203.0.113.2:51821\n").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err
            .to_string()
            .contains("rendezvous_secondary needs rendezvous"));
    }

    #[test]
    fn secondary_with_tls_or_reality_is_an_error() {
        let pbk = "00".repeat(32);
        let reality = format!("reality://h.test:443?pbk={pbk}&sid=0011223344556677&sni=a.test");
        let cases = [
            (
                "rendezvous=tls://r.test:443",
                "rendezvous_secondary=203.0.113.2:51821",
            ),
            (
                "rendezvous=203.0.113.1:51821",
                "rendezvous_secondary=tls://r.test:443",
            ),
            (
                &format!("rendezvous={reality}"),
                "rendezvous_secondary=203.0.113.2:51821",
            ),
            (
                "rendezvous=203.0.113.1:51821",
                &format!("rendezvous_secondary={reality}"),
            ),
        ];
        for (a, b) in cases {
            for text in [format!("{a}\n{b}\n"), format!("{b}\n{a}\n")] {
                let err = parse_secondary(&text).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{text}");
                assert!(
                    err.to_string()
                        .contains("rendezvous_secondary needs UDP rendezvous entries"),
                    "{text}: {err}"
                );
            }
        }
    }

    #[test]
    fn secondary_equal_to_primary_is_an_error() {
        for (a, b) in [
            ("203.0.113.1:51821", "203.0.113.1:51821"),
            ("relay.example.com:51821", "relay.example.com:51821"),
            ("relay.example.com:51821", "Relay.Example.COM:51821"),
            ("[2001:db8::1]:51821", "[2001:db8:0::1]:51821"),
        ] {
            let err = parse_secondary(&format!("rendezvous={a}\nrendezvous_secondary={b}\n"))
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{a} {b}");
            assert!(
                err.to_string()
                    .contains("rendezvous_secondary is the same relay as rendezvous"),
                "{a} {b}: {err}"
            );
        }
        // Same host, another port: a different relay.
        parse_secondary(
            "rendezvous=relay.example.com:51821\nrendezvous_secondary=relay.example.com:51822\n",
        )
        .unwrap();
    }

    #[test]
    fn repeated_rendezvous_still_replaces() {
        let cfg = parse_secondary("rendezvous=203.0.113.1:51821\nrendezvous=203.0.113.9:51821\n")
            .unwrap();
        assert_eq!(
            cfg.rendezvous,
            Some(Rendezvous::Udp("203.0.113.9:51821".parse().unwrap()))
        );
    }

    #[test]
    fn rendezvous_absent_is_none() {
        let text = "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=000000000000000000000000000000000000000000000000000000000000aa01\n\
                    listen=0.0.0.0:443\ndevice=yip0\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b1\nendpoint=10.0.0.2:443\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.rendezvous, None);
        assert_eq!(cfg.peers[0].endpoint, Some("10.0.0.2:443".parse().unwrap()));
    }

    // ── tls:// rendezvous (3c.4 Task 1) ─────────────────────────────────

    #[test]
    fn parses_tls_rendezvous_scheme() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=tls://relay.example.com:443\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert!(matches!(
            cfg.rendezvous,
            Some(Rendezvous::Tls { ref host, port }) if host == "relay.example.com" && port == 443
        ));
    }

    // 3c.4 final review FIX 4: `tls://[ipv6]:port` must parse, with brackets
    // stripped from `host` (so downstream `to_socket_addrs` resolution
    // doesn't choke on them — `Ipv6Addr::from_str` wants a bare literal).
    #[test]
    fn parses_tls_rendezvous_ipv6_literal() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=tls://[2001:db8::1]:443\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert!(matches!(
            cfg.rendezvous,
            Some(Rendezvous::Tls { ref host, port }) if host == "2001:db8::1" && port == 443
        ));
    }

    #[test]
    fn tls_rendezvous_ipv6_literal_missing_close_bracket_is_error() {
        let err = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=tls://[2001:db8::1:443\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn tls_rendezvous_without_obf_psk_is_error() {
        let err = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             rendezvous=tls://relay.example.com:443\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn parses_udp_rendezvous_unchanged() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             rendezvous=203.0.113.9:51821\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert!(matches!(cfg.rendezvous, Some(Rendezvous::Udp(_))));
    }

    // ── reality:// rendezvous (REALITY.4a) ──────────────────────────────

    #[test]
    fn reality_rendezvous_parses_all_fields() {
        let pbk = "a".repeat(64);
        let text = format!(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=reality://relay.example.test:8443?pbk={pbk}&sid=0011223344556677&sni=www.microsoft.com\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        );
        let cfg = Config::parse(&text).expect("reality:// config parses");
        match cfg.rendezvous.clone() {
            Some(Rendezvous::Reality {
                host,
                port,
                pubkey,
                short_id,
                sni,
                verify,
            }) => {
                assert_eq!(host, "relay.example.test");
                assert_eq!(port, 8443);
                assert_eq!(pubkey, [0xAA; 32]);
                assert_eq!(short_id, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
                assert_eq!(sni, "www.microsoft.com");
                assert!(verify, "verify= absent must default to true");
            }
            other => panic!("expected Rendezvous::Reality, got {other:?}"),
        }
    }

    // ── verify=on|off (REALITY.4b) ──────────────────────────────────────

    #[test]
    fn reality_rendezvous_verify_off_parses_false() {
        let p = "a".repeat(64);
        let text = format!(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&verify=off\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        );
        let cfg = Config::parse(&text).expect("verify=off parses");
        match cfg.rendezvous.clone() {
            Some(Rendezvous::Reality { verify, .. }) => assert!(!verify),
            other => panic!("expected Rendezvous::Reality, got {other:?}"),
        }
    }

    #[test]
    fn reality_rendezvous_verify_true_and_on_parse_true() {
        let p = "a".repeat(64);
        for word in ["true", "on"] {
            let text = format!(
                "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                 local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                 listen=0.0.0.0:443\ndevice=yip0\n\
                 obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
                 rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&verify={word}\n\
                 [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
            );
            let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("verify={word} parses: {e}"));
            match cfg.rendezvous.clone() {
                Some(Rendezvous::Reality { verify, .. }) => {
                    assert!(verify, "verify={word} must parse to true")
                }
                other => panic!("expected Rendezvous::Reality, got {other:?}"),
            }
        }
    }

    #[test]
    fn reality_rendezvous_verify_absent_defaults_true() {
        let p = "a".repeat(64);
        let text = format!(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        );
        let cfg = Config::parse(&text).expect("verify absent parses");
        match cfg.rendezvous.clone() {
            Some(Rendezvous::Reality { verify, .. }) => assert!(verify),
            other => panic!("expected Rendezvous::Reality, got {other:?}"),
        }
    }

    #[test]
    fn reality_rendezvous_verify_bogus_value_is_error() {
        let p = "a".repeat(64);
        let text = format!(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&verify=bogus\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        );
        let err = Config::parse(&text).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn reality_rendezvous_duplicate_verify_is_error() {
        let p = "a".repeat(64);
        let text = format!(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&verify=on&verify=off\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        );
        let err = Config::parse(&text).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn reality_rendezvous_ipv6_host() {
        let pbk = "b".repeat(64);
        let text = format!(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n\
             obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\
             rendezvous=reality://[2001:db8::1]:443?pbk={pbk}&sid=0011223344556677&sni=a.test\n\
             [peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        );
        let cfg = Config::parse(&text).expect("reality:// ipv6 parses");
        match cfg.rendezvous.clone() {
            Some(Rendezvous::Reality { host, port, .. }) => {
                assert_eq!(host, "2001:db8::1");
                assert_eq!(port, 443);
            }
            other => panic!("expected Rendezvous::Reality ipv6, got {other:?}"),
        }
    }

    #[test]
    fn reality_rendezvous_rejects_bad_and_missing_params() {
        const HEAD: &str =
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n";
        const PEER: &str =
            "[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n";
        let base_psk = "obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
        let p = "a".repeat(64);

        // verify=on now parses (REALITY.4b) rather than hard-rejecting.
        let with_verify = format!(
            "{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&verify=on\n{PEER}"
        );
        assert!(
            Config::parse(&with_verify).is_ok(),
            "verify=on must parse (REALITY.4b)"
        );

        // unknown param
        let unknown = format!(
            "{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&fp=chrome\n{PEER}"
        );
        assert!(
            Config::parse(&unknown).is_err(),
            "unknown param must be rejected"
        );

        // short pbk
        let short_pbk = format!(
            "{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk=deadbeef&sid=0011223344556677&sni=a.test\n{PEER}"
        );
        assert!(
            Config::parse(&short_pbk).is_err(),
            "short pbk must be rejected"
        );

        // missing sni
        let no_sni = format!(
            "{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677\n{PEER}"
        );
        assert!(
            Config::parse(&no_sni).is_err(),
            "missing sni must be rejected"
        );

        // no obf_psk
        let no_psk = format!(
            "{HEAD}rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test\n{PEER}"
        );
        assert!(
            Config::parse(&no_psk).is_err(),
            "reality:// without obf_psk must be rejected"
        );

        // missing sid
        let no_sid =
            format!("{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk={p}&sni=a.test\n{PEER}");
        assert!(
            Config::parse(&no_sid).is_err(),
            "missing sid must be rejected"
        );
    }

    #[test]
    fn reality_rendezvous_rejects_duplicate_pbk() {
        const HEAD: &str =
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n";
        const PEER: &str =
            "[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n";
        let base_psk = "obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
        let pbk_a = "a".repeat(64);
        let pbk_b = "b".repeat(64);

        let dup_pbk = format!(
            "{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk={pbk_a}&pbk={pbk_b}&sid=0011223344556677&sni=a.test\n{PEER}"
        );
        assert!(
            Config::parse(&dup_pbk).is_err(),
            "duplicate pbk= must be rejected, not silently last-wins"
        );
    }

    #[test]
    fn reality_rendezvous_rejects_query_pair_without_equals() {
        const HEAD: &str =
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             listen=0.0.0.0:443\ndevice=yip0\n";
        const PEER: &str =
            "[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n";
        let base_psk = "obf_psk=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
        let p = "a".repeat(64);

        let no_equals = format!(
            "{HEAD}{base_psk}rendezvous=reality://h.test:443?pbk={p}&sid=0011223344556677&sni=a.test&garbage\n{PEER}"
        );
        assert!(
            Config::parse(&no_equals).is_err(),
            "query param with no '=' must be rejected"
        );
    }

    #[test]
    fn hex_to_8_roundtrip_and_length() {
        assert_eq!(
            hex_to_8("0011223344556677").unwrap(),
            [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
        );
        assert!(hex_to_8("00112233").is_err());
        assert!(hex_to_8("zzzzzzzzzzzzzzzz").is_err());
    }

    // ── mesh config (2c/Task 5) ────────────────────────────────────────

    fn hex_encode_bytes(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    const BASE_CFG: &str = "\
device=yip0
listen=0.0.0.0:443
peer_endpoint=10.0.0.2:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
peer_public=0000000000000000000000000000000000000000000000000000000000000003
";

    #[test]
    fn mesh_fields_absent_are_default() {
        let cfg = Config::parse(BASE_CFG).unwrap();
        assert!(cfg.ca_public.is_empty());
        assert!(cfg.cert.is_none());
        assert!(cfg.roots.is_none());
        assert!(cfg.member_sign_private.is_none());
        assert!(cfg.network_id.is_none());
    }

    #[test]
    fn mesh_fields_present_are_some() {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::{cert_signing_body, rootset_signing_body};

        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let mut cert = Cert {
            version: 1,
            member_pubkey: [2u8; 32],
            member_sign_pubkey: [3u8; 32],
            network_id: [4u8; 16],
            not_before: 0,
            not_after: 1_000_000,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);

        let mut roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = ca.sign(&rootset_signing_body(&roots)).to_bytes();
        let mut roots_bytes = Vec::new();
        roots.encode(&mut roots_bytes);

        let dir = std::env::temp_dir();
        let cert_path = dir.join("yipd_test_mesh_cert_present.hex");
        let roots_path = dir.join("yipd_test_mesh_roots_present.hex");
        std::fs::write(&cert_path, hex_encode_bytes(&cert_bytes)).unwrap();
        std::fs::write(&roots_path, hex_encode_bytes(&roots_bytes)).unwrap();

        // `ca_pub_1` must be the verifying key of the CA that actually signed
        // `cert`/`roots` above, now that `Config::parse` verifies the root
        // set's `ca_sig` against `ca_public` at load time. `ca_pub_2` is an
        // unrelated second entry, kept to exercise the multi-CA list.
        let ca_pub_1 = ca.verifying_key().to_bytes();
        let ca_pub_2 = [0x22u8; 32];
        let member_sign_priv = [0x33u8; 32];
        let network_id = [0x44u8; 16];

        let text = format!(
            "{BASE_CFG}\
             ca_public={}\n\
             ca_public={}\n\
             member_sign_private={}\n\
             network_id={}\n\
             cert={}\n\
             roots={}\n",
            hex_encode_bytes(&ca_pub_1),
            hex_encode_bytes(&ca_pub_2),
            hex_encode_bytes(&member_sign_priv),
            hex_encode_bytes(&network_id),
            cert_path.display(),
            roots_path.display(),
        );
        let cfg = Config::parse(&text).expect("mesh config parses");

        assert_eq!(cfg.ca_public, vec![ca_pub_1, ca_pub_2]);
        assert_eq!(cfg.member_sign_private, Some(member_sign_priv));
        assert_eq!(cfg.network_id, Some(network_id));
        assert_eq!(cfg.cert, Some(cert.clone()));
        assert_eq!(cfg.roots, Some(roots));
        // A cert loaded from a file is renewed into that file (#422).
        assert_eq!(cfg.cert_path, Some(cert_path.clone()));

        // Given inline, there is no file to save a renewal to.
        let inline = text.replace(
            &format!("cert={}\n", cert_path.display()),
            &format!("cert={}\n", hex_encode_bytes(&cert_bytes)),
        );
        let cfg = Config::parse(&inline).expect("inline cert parses");
        assert_eq!(cfg.cert, Some(cert));
        assert_eq!(cfg.cert_path, None);

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&roots_path);
    }

    #[test]
    fn inline_hex_is_64_or_more_hex_digits() {
        assert!(is_inline_hex(&"ab".repeat(32)));
        assert!(
            !is_inline_hex(&"ab".repeat(31)),
            "too short for a key or cert"
        );
        assert!(!is_inline_hex(&format!("{}/x", "ab".repeat(40))), "a path");
        assert!(!is_inline_hex("/etc/yip/node.cert"));
    }

    #[test]
    fn bad_cert_file_missing_path_is_parse_error() {
        let text = format!("{BASE_CFG}cert=/nonexistent/path/yipd-does-not-exist.hex\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn bad_cert_file_garbage_content_is_parse_error() {
        let dir = std::env::temp_dir();
        let path = dir.join("yipd_test_mesh_cert_garbage.hex");
        std::fs::write(&path, "not_valid_hex!!").unwrap();
        let text = format!("{BASE_CFG}cert={}\n", path.display());
        assert!(Config::parse(&text).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bad_roots_file_garbage_content_is_parse_error() {
        let dir = std::env::temp_dir();
        let path = dir.join("yipd_test_mesh_roots_garbage.hex");
        std::fs::write(&path, "deadbeef").unwrap(); // valid hex, not a valid RootSet
        let text = format!("{BASE_CFG}roots={}\n", path.display());
        assert!(Config::parse(&text).is_err());
        let _ = std::fs::remove_file(&path);
    }

    // ── zero-peer mesh mode (2c/Task 7) ────────────────────────────────
    //
    // A pure mesh node (2c) has no statically-configured `[peer]` at all —
    // everyone it talks to (including a seed root) is reached via the signed
    // root set + gossip, never a `[peer]` block. `Config::parse` must accept
    // an empty peer list when the full mesh config (all five fields) is
    // present, while still rejecting an empty peer list for a plain 2a/2b
    // config (no way to reach anyone).

    #[test]
    fn zero_peers_with_full_mesh_config_parses() {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::{cert_signing_body, rootset_signing_body};

        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let mut cert = Cert {
            version: 1,
            member_pubkey: [2u8; 32],
            member_sign_pubkey: [3u8; 32],
            network_id: [4u8; 16],
            not_before: 0,
            not_after: 1_000_000,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);

        let mut roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = ca.sign(&rootset_signing_body(&roots)).to_bytes();
        let mut roots_bytes = Vec::new();
        roots.encode(&mut roots_bytes);

        let dir = std::env::temp_dir();
        let cert_path = dir.join("yipd_test_zero_peer_mesh_cert.hex");
        let roots_path = dir.join("yipd_test_zero_peer_mesh_roots.hex");
        std::fs::write(&cert_path, hex_encode_bytes(&cert_bytes)).unwrap();
        std::fs::write(&roots_path, hex_encode_bytes(&roots_bytes)).unwrap();

        let text = format!(
            "device=yip0\n\
             listen=0.0.0.0:443\n\
             local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             ca_public={}\n\
             member_sign_private={}\n\
             network_id={}\n\
             cert={}\n\
             roots={}\n",
            // `ca_public` must be the verifying key of the CA that signed
            // `cert`/`roots` above (`ca`), now that `Config::parse` verifies
            // the root set's `ca_sig` at load time.
            hex_encode_bytes(&ca.verifying_key().to_bytes()),
            hex_encode_bytes(&[0x33u8; 32]),
            hex_encode_bytes(&[0x44u8; 16]),
            cert_path.display(),
            roots_path.display(),
        );
        let cfg = Config::parse(&text).expect("zero-peer full-mesh config parses");
        assert!(cfg.peers.is_empty());

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&roots_path);
    }

    #[test]
    fn zero_peers_with_full_mesh_config_inline_hex_parses() {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::{cert_signing_body, rootset_signing_body};

        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let mut cert = Cert {
            version: 1,
            member_pubkey: [2u8; 32],
            member_sign_pubkey: [3u8; 32],
            network_id: [4u8; 16],
            not_before: 0,
            not_after: 1_000_000,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);

        let mut roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = ca.sign(&rootset_signing_body(&roots)).to_bytes();
        let mut roots_bytes = Vec::new();
        roots.encode(&mut roots_bytes);

        let text = format!(
            "device=yip0\n\
             listen=0.0.0.0:443\n\
             local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             ca_public={}\n\
             member_sign_private={}\n\
             network_id={}\n\
             cert={}\n\
             roots={}\n",
            hex_encode_bytes(&ca.verifying_key().to_bytes()),
            hex_encode_bytes(&[0x33u8; 32]),
            hex_encode_bytes(&[0x44u8; 16]),
            hex_encode_bytes(&cert_bytes),
            hex_encode_bytes(&roots_bytes),
        );
        let cfg = Config::parse(&text).expect("zero-peer full-mesh inline hex config parses");
        assert!(cfg.peers.is_empty());
        assert_eq!(cfg.cert, Some(cert));
        assert_eq!(cfg.roots, Some(roots));
    }

    // ── root set signature verification (2c Task 7 F1) ─────────────────
    //
    // The signed root set is only as trustworthy as its `ca_sig`: a tampered
    // or wrong-CA roots file must be rejected at config-load time, not
    // silently accepted (the spec's "signed root set is CA-signed" promise).

    #[test]
    fn roots_with_wrong_ca_is_parse_error() {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::{cert_signing_body, rootset_signing_body};

        // `ca` signs the cert (and matches `ca_public`); `wrong_ca` signs the
        // root set instead — a config whose roots file was swapped in from a
        // different (or forged) CA.
        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let wrong_ca = SigningKey::from_bytes(&[7u8; 32]);

        let mut cert = Cert {
            version: 1,
            member_pubkey: [2u8; 32],
            member_sign_pubkey: [3u8; 32],
            network_id: [4u8; 16],
            not_before: 0,
            not_after: 1_000_000,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);

        let mut roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = wrong_ca.sign(&rootset_signing_body(&roots)).to_bytes();
        let mut roots_bytes = Vec::new();
        roots.encode(&mut roots_bytes);

        let dir = std::env::temp_dir();
        let cert_path = dir.join("yipd_test_roots_wrong_ca_cert.hex");
        let roots_path = dir.join("yipd_test_roots_wrong_ca_roots.hex");
        std::fs::write(&cert_path, hex_encode_bytes(&cert_bytes)).unwrap();
        std::fs::write(&roots_path, hex_encode_bytes(&roots_bytes)).unwrap();

        let text = format!(
            "device=yip0\n\
             listen=0.0.0.0:443\n\
             local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             ca_public={}\n\
             member_sign_private={}\n\
             network_id={}\n\
             cert={}\n\
             roots={}\n",
            // Only `ca`'s key is configured; the roots file was signed by
            // `wrong_ca`, so verification must fail.
            hex_encode_bytes(&ca.verifying_key().to_bytes()),
            hex_encode_bytes(&[0x33u8; 32]),
            hex_encode_bytes(&[0x44u8; 16]),
            cert_path.display(),
            roots_path.display(),
        );
        let err = Config::parse(&text).unwrap_err();
        assert!(
            err.to_string().contains("root set signature"),
            "unexpected error: {err}"
        );

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&roots_path);
    }

    #[test]
    fn roots_without_ca_public_parses() {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::{cert_signing_body, rootset_signing_body};

        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let mut cert = Cert {
            version: 1,
            member_pubkey: [2u8; 32],
            member_sign_pubkey: [3u8; 32],
            network_id: [4u8; 16],
            not_before: 0,
            not_after: 1_000_000,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);

        // RootSet lists only another peer's key, not the CA's key.
        let other_peer_pk = [88u8; 32];
        let mut roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(other_peer_pk, "198.51.100.1:9000".parse().unwrap())],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = ca.sign(&rootset_signing_body(&roots)).to_bytes();
        let mut roots_bytes = Vec::new();
        roots.encode(&mut roots_bytes);

        let dir = std::env::temp_dir();
        let cert_path = dir.join("yipd_test_roots_no_ca_cert.hex");
        let roots_path = dir.join("yipd_test_roots_no_ca_roots.hex");
        std::fs::write(&cert_path, hex_encode_bytes(&cert_bytes)).unwrap();
        std::fs::write(&roots_path, hex_encode_bytes(&roots_bytes)).unwrap();

        let text = format!(
            "device=yip0\n\
             listen=0.0.0.0:443\n\
             local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             ca_public={}\n\
             member_sign_private={}\n\
             network_id={}\n\
             cert={}\n\
             roots={}\n",
            hex_encode_bytes(&ca.verifying_key().to_bytes()),
            hex_encode_bytes(&[0x33u8; 32]),
            hex_encode_bytes(&[0x44u8; 16]),
            cert_path.display(),
            roots_path.display(),
        );
        let cfg = Config::parse(&text).expect("parses even if ca_public not in roots");
        assert_eq!(cfg.roots.as_ref().unwrap().roots.len(), 1);

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&roots_path);
    }

    // ── obf_psk (3a Task 2) ─────────────────────────────────────────────

    #[test]
    fn parses_obf_psk_when_present() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(
            cfg.obf_psk,
            Some({
                let mut a = [0u8; 32];
                a[31] = 0xff;
                a
            })
        );
    }

    #[test]
    fn obf_psk_absent_is_none() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n";
        assert_eq!(Config::parse(text).unwrap().obf_psk, None);
    }

    // ── cover_traffic_ms (3b Task 4) ────────────────────────────────────

    #[test]
    fn parses_cover_traffic_ms_when_present() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    cover_traffic_ms=250\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.cover_traffic_ms, Some(250));
    }

    #[test]
    fn cover_traffic_ms_absent_is_none() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n";
        assert_eq!(Config::parse(text).unwrap().cover_traffic_ms, None);
    }

    #[test]
    fn cover_traffic_ms_zero_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    cover_traffic_ms=0\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string().contains("non-zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn cover_traffic_ms_non_integer_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    cover_traffic_ms=abc\n";
        assert!(Config::parse(text).is_err());
    }

    // ── transport (3c.1 Task 3) ──────────────────────────────────────────

    // ── per-peer transport (#565) ─────────────────────────────────────────

    /// A two-peer config whose first `[peer]` block carries `peer_extra`,
    /// and `node_extra` at the top.
    fn two_peer_cfg(node_extra: &str, peer_extra: &str) -> String {
        format!(
            "device=yip0\nlisten=0.0.0.0:443\n\
             local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             {node_extra}\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n\
             endpoint=10.0.0.2:443\n{peer_extra}\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000cc\n\
             endpoint=10.0.0.3:443\n"
        )
    }

    fn pk_bb() -> [u8; 32] {
        let mut k = [0u8; 32];
        k[31] = 0xbb;
        k
    }

    #[test]
    fn transport_in_a_peer_block_is_that_peers_not_the_nodes() {
        for (val, want) in [
            ("quic", TransportMode::Quic),
            ("tls", TransportMode::Tls),
            ("udp", TransportMode::RawUdp),
            ("raw", TransportMode::RawUdp),
        ] {
            let cfg = Config::parse(&two_peer_cfg("", &format!("transport={val}\n"))).unwrap();
            assert_eq!(cfg.transport, TransportMode::RawUdp, "the node keeps udp");
            assert_eq!(cfg.peer_transport.get(&pk_bb()), Some(&want), "{val}");
            assert_eq!(cfg.peer_transport.len(), 1, "the second peer has none");
            assert_eq!(cfg.has_costume_peers(), want.is_costume());
        }
    }

    #[test]
    fn a_carrier_endpoint_cannot_also_belong_to_another_peer() {
        let duplicate = |mode: &str| two_peer_cfg("", mode).replace("10.0.0.3:443", "10.0.0.2:443");
        Config::parse(&duplicate("transport=udp\n")).unwrap();
        for t in ["tls", "quic"] {
            let error = Config::parse(&duplicate(&format!("transport={t}\n"))).unwrap_err();
            assert!(error
                .to_string()
                .contains("duplicate peer endpoint 10.0.0.2:443"));
        }
    }

    #[test]
    fn a_carrier_endpoint_uses_one_key_for_both_views_of_ipv4() {
        let mixed =
            two_peer_cfg("", "transport=quic\n").replace("10.0.0.3:443", "[::ffff:10.0.0.2]:443");
        let err = Config::parse(&mixed).unwrap_err();
        assert!(err
            .to_string()
            .contains("duplicate peer endpoint 10.0.0.2:443"));
        let scoped: SocketAddr = "[fe80::1%7]:443".parse().unwrap();
        assert_eq!(canonical_endpoint(scoped), scoped);
    }

    #[test]
    fn a_udp_relay_cannot_double_as_a_carrier_endpoint() {
        let relay = "rendezvous=[::ffff:10.0.0.2]:443\n";
        Config::parse(&two_peer_cfg(relay, "transport=udp\n")).unwrap();
        let err = Config::parse(&two_peer_cfg(relay, "transport=tls\n")).unwrap_err();
        assert!(
            err.to_string().contains("conflicts with a UDP relay"),
            "{err}"
        );
    }

    #[test]
    fn a_peer_transport_shares_the_parser() {
        let err = Config::parse(&two_peer_cfg("", "transport=wireguard\n")).unwrap_err();
        assert!(err.to_string().contains("unknown transport"), "{err}");
        assert_eq!(TransportMode::parse(" QUIC "), Ok(TransportMode::Quic));
        for t in [
            TransportMode::RawUdp,
            TransportMode::Quic,
            TransportMode::Tls,
        ] {
            assert_eq!(TransportMode::parse(t.as_str()), Ok(t));
        }
    }

    #[test]
    fn a_quic_or_tls_peer_refuses_obf_cover_and_daita() {
        for t in ["quic", "tls"] {
            for node in [
                "obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n",
                "obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n\
                 cover_traffic_ms=200\n",
                "obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n\
                 traffic_defense=balanced\n",
            ] {
                let err =
                    Config::parse(&two_peer_cfg(node, &format!("transport={t}\n"))).unwrap_err();
                assert!(
                    err.to_string().contains("mutually exclusive"),
                    "{t} {node}: {err}"
                );
            }
        }
        // obf_psk and a udp peer are fine.
        Config::parse(&two_peer_cfg(
            "obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n",
            "transport=udp\n",
        ))
        .unwrap();
    }

    #[test]
    fn a_quic_peer_needs_an_endpoint() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=quic\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string().contains("needs the peer's endpoint"),
            "{err}"
        );
    }

    #[test]
    fn a_peer_transport_needs_a_node_wide_udp_and_direct_peers() {
        let err = Config::parse(&two_peer_cfg("transport=quic\n", "transport=tls\n")).unwrap_err();
        assert!(err.to_string().contains("node-wide transport=udp"), "{err}");
        let err = Config::parse(&two_peer_cfg("xdp=on\n", "transport=quic\n")).unwrap_err();
        assert!(err.to_string().contains("AF_XDP"), "{err}");
    }

    #[test]
    fn a_peer_transport_without_a_public_key_is_an_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    [peer]\ntransport=quic\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string()
                .contains("line 7: [peer] block has no public_key"),
            "{err}"
        );
    }

    #[test]
    fn peer_transport_refusal_is_none_for_udp_whatever_the_node_has() {
        assert_eq!(
            peer_transport_refusal(TransportMode::RawUdp, true, true, true, false),
            None
        );
        assert_eq!(
            peer_transport_refusal(TransportMode::Quic, false, false, false, true),
            None
        );
    }

    #[test]
    fn parses_transport_quic_when_present() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=quic\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::Quic);
    }

    #[test]
    fn transport_absent_defaults_to_raw_udp() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::RawUdp);
    }

    #[test]
    fn transport_raw_and_udp_aliases_parse_to_raw_udp() {
        for val in ["raw", "udp"] {
            let text = format!(
                "device=yip0\nlisten=0.0.0.0:443\n\
                 local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                 local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                 peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                 transport={val}\n"
            );
            let cfg = Config::parse(&text).unwrap();
            assert_eq!(cfg.transport, TransportMode::RawUdp, "transport={val}");
        }
    }

    #[test]
    fn transport_unknown_value_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=bogus\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string().contains("unknown transport"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn transport_quic_with_obf_psk_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=quic\n\
                    obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n";
        let err = Config::parse(text).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("mutually exclusive"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn transport_quic_with_cover_traffic_ms_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=quic\n\
                    cover_traffic_ms=200\n";
        let err = Config::parse(text).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("mutually exclusive"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn transport_quic_alone_parses_ok() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=quic\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::Quic);
        assert_eq!(cfg.obf_psk, None);
        assert_eq!(cfg.cover_traffic_ms, None);
    }

    // ── transport=tls (3c.2 Task 1) ──────────────────────────────────────

    #[test]
    fn parses_transport_tls_with_sni() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=tls\ntls_sni=www.apple.com\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::Tls);
        assert_eq!(cfg.tls_sni, "www.apple.com");
    }

    #[test]
    fn transport_tls_default_sni_when_absent() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=tls\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::Tls);
        assert_eq!(cfg.tls_sni, DEFAULT_TLS_SNI);
    }

    #[test]
    fn transport_tls_with_obf_psk_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=tls\n\
                    obf_psk=00000000000000000000000000000000000000000000000000000000000000ff\n";
        let err = Config::parse(text).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("transport=tls") && err.to_string().contains("obf_psk"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn transport_tls_with_cover_traffic_ms_is_parse_error() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=tls\n\
                    cover_traffic_ms=200\n";
        let err = Config::parse(text).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("mutually exclusive"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn transport_tls_alone_parses_ok() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    transport=tls\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::Tls);
        assert_eq!(cfg.obf_psk, None);
        assert_eq!(cfg.cover_traffic_ms, None);
    }

    #[test]
    fn multi_peer_transport_tls_parses_cleanly() {
        let text = "\
device=yip0
listen=0.0.0.0:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
transport=tls
[peer]
public_key=0000000000000000000000000000000000000000000000000000000000000003
endpoint=10.0.0.2:443
[peer]
public_key=0000000000000000000000000000000000000000000000000000000000000004
endpoint=10.0.0.3:443
";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.transport, TransportMode::Tls);
        assert_eq!(cfg.peers.len(), 2);
    }

    const CTRL_BASE: &str = "\
device=yip0
listen=0.0.0.0:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
";

    #[test]
    fn controller_keys_are_parsed_and_need_no_peers() {
        let c = Config::parse(&format!(
            "{CTRL_BASE}control_url = \"https://ctrl.example/\"\n\
             control_ticket = 'yip-tkt-1'\n\
             control_ca = \"/etc/yip/ca.pem\"\n\
             control_state = '/var/lib/yip/n.ctrl'\n\
             control_insecure = yes\n\
             control_allow_exit = on\n\
             control_public = \"0101010101010101010101010101010101010101010101010101010101010101\"\n\
             control_allow_unsigned_map = true\n\
             control_require_signed_map = true\n\
             control_endpoint = 198.51.100.1:443\n\
             control_accept_routes = 192.168.0.0/16, fd12::/48\n\
             control_accept_routes = 172.16.0.0/12\n"
        ))
        .unwrap();
        assert_eq!(c.control_url.as_deref(), Some("https://ctrl.example/"));
        assert_eq!(c.control_ticket.as_deref(), Some("yip-tkt-1"));
        assert_eq!(
            c.control_ca,
            Some(std::path::PathBuf::from("/etc/yip/ca.pem"))
        );
        assert_eq!(
            c.control_state,
            Some(std::path::PathBuf::from("/var/lib/yip/n.ctrl"))
        );
        assert!(c.control_insecure && c.control_allow_exit);
        assert!(!c.require_exit && c.exit_local.is_empty());
        assert_eq!(c.control_public, Some([1; 32]));
        assert!(c.control_allow_unsigned_map);
        assert!(c.control_require_signed_map);
        assert_eq!(c.control_endpoint.as_deref(), Some("198.51.100.1:443"));
        assert_eq!(
            c.control_accept_v4,
            vec![
                ("192.168.0.0".parse().unwrap(), 16),
                ("172.16.0.0".parse().unwrap(), 12)
            ]
        );
        assert_eq!(c.control_accept_v6, vec![("fd12::".parse().unwrap(), 48)]);

        let c = Config::parse(&format!(
            "{CTRL_BASE}control_url=https://c\nrequire_exit = true\n\
             exit_local = 203.0.113.9/24, 2001:db8::/56\nexit_local = 198.51.100.0/24\n"
        ))
        .unwrap();
        assert!(c.require_exit);
        let local: Vec<String> = c.exit_local.iter().map(ToString::to_string).collect();
        assert_eq!(
            local,
            ["203.0.113.0/24", "2001:db8::/56", "198.51.100.0/24"]
        );

        // Empty values set nothing; booleans parse both ways.
        let c = Config::parse(&format!(
            "{CTRL_BASE}control_url=https://c\ncontrol_ticket=''\ncontrol_ca=\ncontrol_state=\"\"\n\
             control_endpoint=\ncontrol_insecure=off\ncontrol_allow_exit=0\n"
        ))
        .unwrap();
        assert_eq!(c.control_ticket, None);
        assert_eq!(c.control_ca, None);
        assert_eq!(c.control_state, None);
        assert_eq!(c.control_endpoint, None);
        assert!(!c.control_insecure && !c.control_allow_exit);
        assert_eq!(c.control_public, None);
        assert!(!c.control_allow_unsigned_map);
        assert!(!c.control_require_signed_map, "off by default until 0.4.0");

        // An empty control_url is no controller, so there are no peers.
        let err = Config::parse(&format!("{CTRL_BASE}control_url=\"\"\n")).unwrap_err();
        assert!(err.to_string().contains("no peers configured"), "{err}");
        for bad in [
            "control_insecure=maybe",
            "control_endpoint=nope",
            "control_accept_routes=x",
            "require_exit=perhaps",
            "exit_local=0.0.0.0/0",
            "exit_local=fd12::/48, ::/0",
            "control_public=abcd",
            "control_require_signed_map=perhaps",
            "control_public=zz01010101010101010101010101010101010101010101010101010101010101",
            "control_allow_unsigned_map=perhaps",
        ] {
            assert!(
                Config::parse(&format!("{CTRL_BASE}control_url=https://c\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn mesh_mode_needs_every_field_network_id_included() {
        use ed25519_dalek::{Signer, SigningKey};
        use yip_membership::cert::{cert_signing_body, rootset_signing_body};
        let ca = SigningKey::from_bytes(&[9u8; 32]);
        let mut cert = Cert {
            version: 1,
            member_pubkey: [2u8; 32],
            member_sign_pubkey: [3u8; 32],
            network_id: [4u8; 16],
            not_before: 0,
            not_after: 1_000_000,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut cert_bytes = Vec::new();
        cert.encode(&mut cert_bytes);
        let mut roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = ca.sign(&rootset_signing_body(&roots)).to_bytes();
        let mut roots_bytes = Vec::new();
        roots.encode(&mut roots_bytes);
        let dir = std::env::temp_dir();
        let cert_path = dir.join(format!(
            "yipd_test_meshmode_cert_{}.hex",
            std::process::id()
        ));
        let roots_path = dir.join(format!(
            "yipd_test_meshmode_roots_{}.hex",
            std::process::id()
        ));
        std::fs::write(&cert_path, hex_encode_bytes(&cert_bytes)).unwrap();
        std::fs::write(&roots_path, hex_encode_bytes(&roots_bytes)).unwrap();
        let mesh = format!(
            "{CTRL_BASE}ca_public={}\nmember_sign_private={}\ncert={}\nroots={}\n",
            hex_encode_bytes(&ca.verifying_key().to_bytes()),
            hex_encode_bytes(&[0x33u8; 32]),
            cert_path.display(),
            roots_path.display(),
        );
        let err = Config::parse(&mesh).unwrap_err();
        assert!(err.to_string().contains("no peers configured"), "{err}");
        let with_id = format!("{mesh}network_id={}\n", hex_encode_bytes(&[0x44u8; 16]));
        Config::parse(&with_id).expect("a full mesh config needs no peers");
        let _ = std::fs::remove_file(cert_path);
        let _ = std::fs::remove_file(roots_path);
    }

    #[test]
    fn values_are_unquoted_and_booleans_are_strict() {
        assert_eq!(unquote(" \"a b\" "), "a b");
        assert_eq!(unquote("'x'"), "x");
        assert_eq!(unquote("\"'y'\""), "y");
        for t in ["true", "1", "YES", " on "] {
            assert!(parse_bool_key("k", t).unwrap(), "{t}");
        }
        for f in ["false", "0", "No", "off"] {
            assert!(!parse_bool_key("k", f).unwrap(), "{f}");
        }
        let err = parse_bool_key("k", "2").unwrap_err();
        assert!(err.to_string().contains("invalid boolean value for k"));
    }

    #[test]
    fn zero_peers_without_mesh_config_is_parse_error() {
        let text = "\
device=yip0
listen=0.0.0.0:443
local_private=0000000000000000000000000000000000000000000000000000000000000001
local_public=0000000000000000000000000000000000000000000000000000000000000002
";
        let err = Config::parse(text).unwrap_err();
        assert!(err.to_string().contains("no peers configured"));
    }

    // ── port plausibility (3d Task 1) ───────────────────────────────────

    #[test]
    fn fingerprinted_vpn_ports_are_flagged() {
        assert_eq!(fingerprinted_vpn_port(51820), Some("WireGuard"));
        assert_eq!(fingerprinted_vpn_port(1194), Some("OpenVPN"));
        assert_eq!(fingerprinted_vpn_port(500), Some("IPsec/IKE"));
        assert_eq!(fingerprinted_vpn_port(4500), Some("IPsec/IKE"));
        assert_eq!(fingerprinted_vpn_port(1701), Some("L2TP"));
        assert_eq!(fingerprinted_vpn_port(1723), Some("PPTP"));
        assert_eq!(fingerprinted_vpn_port(655), Some("tinc"));
        assert_eq!(fingerprinted_vpn_port(443), None);
        assert_eq!(fingerprinted_vpn_port(8443), None);
    }

    #[test]
    fn advertise_lists_the_endpoints_a_member_publishes() {
        let base =
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             device=yip0\n\
             peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
             peer_endpoint=198.51.100.2:443\n";
        let cfg = Config::parse(&format!(
            "{base}advertise=203.0.113.9:443, [2001:db8::9]:443\nadvertise=203.0.113.9:443\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.advertise,
            vec![
                "203.0.113.9:443".parse::<SocketAddr>().unwrap(),
                "[2001:db8::9]:443".parse().unwrap()
            ]
        );
        assert!(Config::parse(base).unwrap().advertise.is_empty());
        for bad in ["0.0.0.0:443", "203.0.113.9:0", "nonsense"] {
            assert!(
                Config::parse(&format!("{base}advertise={bad}\n")).is_err(),
                "{bad}"
            );
        }
        let nine: Vec<String> = (1..=9).map(|i| format!("203.0.113.{i}:443")).collect();
        assert!(Config::parse(&format!("{base}advertise={}\n", nine.join(","))).is_err());
        let eight = &nine[..8];
        assert_eq!(
            Config::parse(&format!("{base}advertise={}\n", eight.join(",")))
                .unwrap()
                .advertise
                .len(),
            8
        );
    }

    #[test]
    fn listen_absent_defaults_to_auto_443() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             device=yip0\n[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:443".parse().unwrap());
        assert!(cfg.listen_port_auto);
    }

    #[test]
    fn listen_ip_only_defaults_port_to_auto_443() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             device=yip0\nlisten=127.0.0.1\n[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:443".parse().unwrap());
        assert!(cfg.listen_port_auto);
    }

    #[test]
    fn listen_explicit_port_is_honored_not_auto() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             device=yip0\nlisten=0.0.0.0:9999\n[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:9999".parse().unwrap());
        assert!(!cfg.listen_port_auto);
    }

    #[test]
    fn parses_control_roles() {
        use super::ControlPrincipal::{Gid, Group, Uid, User};
        let with = |roles: &str| {
            Config::parse(&format!(
                "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                 local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                 device=yip0\n{roles}[peer]\n\
                 public_key=0000000000000000000000000000000000000000000000000000000000000003\n"
            ))
        };
        assert_eq!(with("").unwrap().control_roles, ControlRolesSpec::default());
        let cfg = with(
            "control_read=group:yip, user:alice\ncontrol_operate=uid:1001,gid:20\ncontrol_admin=none\n",
        )
        .unwrap();
        assert_eq!(
            cfg.control_roles,
            ControlRolesSpec {
                read: Some(vec![Group("yip".into()), User("alice".into())]),
                operate: Some(vec![Uid(1001), Gid(20)]),
                admin: Some(vec![]),
            }
        );
        let twice = with("control_read=uid:1\ncontrol_read=uid:2\n").unwrap_err();
        assert!(twice.to_string().contains("set twice"), "{twice}");
        assert_eq!(
            with("control_admin=\n").unwrap().control_roles.admin,
            Some(vec![])
        );
        for bad in ["alice", "user:", "uid:x", "gid:-1", "host:a", "group:yip,"] {
            assert!(with(&format!("control_operate={bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_control_socket_when_present() {
        let cfg = Config::parse(
            "local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
             local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
             device=yip0\ncontrol_socket=/run/yipd/control.sock\n[peer]\npublic_key=0000000000000000000000000000000000000000000000000000000000000003\n",
        )
        .unwrap();
        assert_eq!(
            cfg.control_socket,
            Some(std::path::PathBuf::from("/run/yipd/control.sock"))
        );
    }

    // ── traffic_defense (DAITA) tests ────────────────────────────────────

    #[test]
    fn parses_traffic_defense_balanced_with_defaults() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    obf_psk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
                    traffic_defense=balanced\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(
            cfg.traffic_defense.preset,
            yip_obf::TrafficDefensePreset::Balanced
        );
        assert_eq!(cfg.traffic_defense.buckets, vec![256, 512, 1024, 1420]);
        assert_eq!(cfg.traffic_defense.cover_interval_ms, Some(500));
        assert_eq!(cfg.traffic_defense.cover_burst_max, 2);
        assert_eq!(cfg.traffic_defense.jitter_max_ms, 2);
    }

    #[test]
    fn parses_traffic_defense_granular_overrides() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    obf_psk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
                    traffic_defense=balanced\n\
                    defense_buckets=512,1024,1420\n\
                    defense_cover_interval_ms=250\n\
                    defense_cover_burst_max=4\n\
                    defense_jitter_max_ms=5\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(
            cfg.traffic_defense.preset,
            yip_obf::TrafficDefensePreset::Balanced
        );
        assert_eq!(cfg.traffic_defense.buckets, vec![512, 1024, 1420]);
        assert_eq!(cfg.traffic_defense.cover_interval_ms, Some(250));
        assert_eq!(cfg.traffic_defense.cover_burst_max, 4);
        assert_eq!(cfg.traffic_defense.jitter_max_ms, 5);
    }

    #[test]
    fn rejects_traffic_defense_without_obf_psk() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    traffic_defense=balanced\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string()
                .contains("line 7: traffic_defense (traffic defense) requires obf_psk"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn fec_shard_counts_are_refused_not_ignored() {
        // #560: k and m were parsed and echoed but never applied.
        for key in ["fec_k", "fec_m", "fec_data_shards", "fec_parity_shards"] {
            let text = format!(
                "device=yip0\nlisten=0.0.0.0:443\n\
                 local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                 local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                 {key}=4\n"
            );
            let err = Config::parse(&text).unwrap_err().to_string();
            assert!(
                err.contains(&format!("{key} was removed")) && err.contains("fec_redundancy"),
                "{key}: {err}"
            );
        }
    }

    #[test]
    fn the_shared_traffic_defense_check_is_the_config_files() {
        // #559: `yipctl daita set` runs these same checks.
        use super::{validate_traffic_defense as check, TransportMode as T};
        let on = TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            buckets: vec![256, 512],
            cover_interval_ms: Some(500),
            cover_burst_max: 2,
            jitter_max_ms: 2,
            daita_profile: yip_obf::DaitaProfile::Balanced,
        };
        assert!(on.is_enabled());
        assert_eq!(check(&on, true, T::RawUdp, true), Ok(()));
        assert_eq!(
            check(&on, true, T::RawUdp, false).unwrap_err(),
            "traffic_defense requires obf_psk"
        );
        for t in [T::Quic, T::Tls] {
            assert!(check(&on, true, t, true)
                .unwrap_err()
                .contains("transport=quic"));
        }
        let small = TrafficDefenseConfig {
            buckets: vec![32],
            ..on.clone()
        };
        assert!(check(&small, true, T::RawUdp, true)
            .unwrap_err()
            .contains("between 64 and 1420"));
        let jittery = TrafficDefenseConfig {
            jitter_max_ms: 11,
            ..on.clone()
        };
        assert!(check(&jittery, true, T::RawUdp, true).is_err());
        // Off needs nothing.
        let off = TrafficDefenseConfig::default();
        assert!(!off.is_enabled());
        assert_eq!(check(&off, off.is_enabled(), T::Quic, false), Ok(()));
    }

    #[test]
    fn rejects_non_ascending_defense_buckets() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    obf_psk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
                    traffic_defense=balanced\n\
                    defense_buckets=1024,512,1420\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string().contains("strictly ascending"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_excessive_jitter_max() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    obf_psk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
                    traffic_defense=balanced\n\
                    defense_jitter_max_ms=11\n";
        let err = Config::parse(text).unwrap_err();
        assert!(
            err.to_string()
                .contains("defense_jitter_max_ms cannot exceed 10"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_traffic_defense_with_quic_or_tls() {
        let quic_text = "device=yip0\nlisten=0.0.0.0:443\n\
                         local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                         local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                         peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                         transport=quic\n\
                         traffic_defense=balanced\n";
        let err_quic = Config::parse(quic_text).unwrap_err();
        assert!(
            err_quic.to_string().contains(
                "line 8: traffic_defense (traffic defense) is mutually exclusive with \
                 line 7: transport=quic"
            ),
            "unexpected error: {err_quic}"
        );

        let tls_text = "device=yip0\nlisten=0.0.0.0:443\n\
                        local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                        local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                        peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                        transport=tls\n\
                        traffic_defense=balanced\n";
        let err_tls = Config::parse(tls_text).unwrap_err();
        assert!(
            err_tls.to_string().contains(
                "line 8: traffic_defense (traffic defense) is mutually exclusive with \
                 line 7: transport=tls"
            ),
            "unexpected error: {err_tls}"
        );
    }

    #[test]
    fn legacy_cover_traffic_ms_maps_to_defense_cover_interval() {
        let text = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    cover_traffic_ms=250\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.cover_traffic_ms, Some(250));
        assert_eq!(cfg.traffic_defense.cover_interval_ms, Some(250));
        assert_eq!(
            cfg.traffic_defense.preset,
            yip_obf::TrafficDefensePreset::Off
        );
        assert_eq!(cfg.traffic_defense.buckets, Vec::<usize>::new());
    }

    #[test]
    fn traffic_defense_config_default() {
        let def = TrafficDefenseConfig::default();
        assert_eq!(def.preset, yip_obf::TrafficDefensePreset::Off);
        assert_eq!(def.buckets, Vec::<usize>::new());
        assert_eq!(def.cover_interval_ms, None);
        assert_eq!(def.cover_burst_max, 1);
        assert_eq!(def.jitter_max_ms, 0);
        assert_eq!(def.daita_profile, yip_obf::DaitaProfile::Off);
    }

    #[test]
    fn test_traffic_defense_config_with_daita_profile() {
        let def = TrafficDefenseConfig::default().with_daita_profile(yip_obf::DaitaProfile::Front);
        assert_eq!(def.daita_profile, yip_obf::DaitaProfile::Front);

        let def_reg = def.with_daita_profile(yip_obf::DaitaProfile::Regulator);
        assert_eq!(def_reg.daita_profile, yip_obf::DaitaProfile::Regulator);
    }

    #[test]
    fn rejects_invalid_burst_or_interval_or_bucket_range() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    obf_psk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
                    traffic_defense=balanced\n";

        // burst max 0
        let text_burst0 = format!("{base}defense_cover_burst_max=0\n");
        assert!(Config::parse(&text_burst0).is_err());

        // burst max 9 (>8)
        let text_burst9 = format!("{base}defense_cover_burst_max=9\n");
        assert!(Config::parse(&text_burst9).is_err());

        // interval 0
        let text_interval0 = format!("{base}defense_cover_interval_ms=0\n");
        assert!(Config::parse(&text_interval0).is_err());

        // bucket < 64
        let text_bucket_small = format!("{base}defense_buckets=32,512\n");
        assert!(Config::parse(&text_bucket_small).is_err());

        // bucket > 1500
        let text_bucket_large = format!("{base}defense_buckets=512,1600\n");
        assert!(Config::parse(&text_bucket_large).is_err());
        // #559 review: no datagram is larger than 1420 bytes.
        let text_bucket_1421 = format!("{base}defense_buckets=512,1421\n");
        assert!(Config::parse(&text_bucket_1421).is_err());
        assert!(Config::parse(&format!("{base}defense_buckets=512,1420\n")).is_ok());
        // Buckets without a preset pad only (#567), still within 1420.
        let none = base.replace("traffic_defense=balanced\n", "");
        let td = Config::parse(&format!("{none}defense_buckets=512,1420\n"))
            .unwrap()
            .traffic_defense
            .clone();
        assert_eq!(td.buckets, [512, 1420]);
        assert_eq!(td.cover_interval_ms, None);
        assert_eq!(td.daita_profile, yip_obf::DaitaProfile::Off);
        assert!(Config::parse(&format!("{none}defense_buckets=512,1421\n")).is_err());
        // Under the off preset they pad nothing, and are refused.
        let err = Config::parse(&format!(
            "{none}traffic_defense=off\ndefense_buckets=512,1420\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("conflicts"), "{err}");
    }

    /// #559 review: the legacy `cover_traffic_ms` alone is no defence that
    /// needs `obf_psk` (every reload of such a node failed), and #560: the
    /// FEC keys follow `yipctl fec set`'s rule.
    #[test]
    fn legacy_cover_traffic_and_fec_keys_parse_by_the_shared_rules() {
        let base = "device=yip0\nlisten=0.0.0.0:443\n\
                    local_private=0000000000000000000000000000000000000000000000000000000000000001\n\
                    local_public=0000000000000000000000000000000000000000000000000000000000000002\n\
                    peer_endpoint=10.0.0.2:443\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\n";
        let cfg = Config::parse(&format!("{base}cover_traffic_ms=250\n")).unwrap();
        assert_eq!(cfg.traffic_defense.cover_interval_ms, Some(250));
        assert!(!cfg.traffic_defense.is_enabled());
        use yip_proto::control::FecPreset;
        let fec = |extra: &str| Config::parse(&format!("{base}{extra}")).map(|c| c.fec);
        let cfg = fec("fec_preset=hostile\nfec_redundancy=30\n")
            .unwrap()
            .unwrap();
        assert_eq!(cfg.preset, FecPreset::Hostile);
        assert!(fec("fec_preset=hostile\nfec_redundancy=25\n").is_err());
        assert!(fec("fec_preset=adaptive\nfec_redundancy=20\n").is_err());
        let cfg = fec("fec_redundancy=12\n").unwrap().unwrap();
        assert_eq!(
            (cfg.preset, cfg.parity_floor_pct()),
            (FecPreset::Custom, Some(12))
        );
    }

    #[test]
    fn test_config_metrics_listen_parsing() {
        let conf =
            "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n\
                    device = \"tun0\"\nmetrics_listen = \"127.0.0.1:9184\"\n";
        let parsed = Config::parse(conf).unwrap();
        assert_eq!(
            parsed.metrics_listen,
            Some("127.0.0.1:9184".parse().unwrap())
        );
    }

    #[test]
    fn test_config_metrics_listen_absent_and_invalid() {
        let base =
            "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=10.0.0.2:443\n\
                    device=tun0\n";
        let parsed_none = Config::parse(base).unwrap();
        assert_eq!(parsed_none.metrics_listen, None);

        let parsed_alias = Config::parse(&format!("{base}metrics=0.0.0.0:9090\n")).unwrap();
        assert_eq!(
            parsed_alias.metrics_listen,
            Some("0.0.0.0:9090".parse().unwrap())
        );

        let bad_conf = format!("{base}metrics_listen=invalid_addr\n");
        assert!(Config::parse(&bad_conf).is_err());
    }

    #[test]
    fn test_config_kem_parsing_default_global_and_per_peer() {
        let base =
            "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    listen=0.0.0.0:443\ndevice=yip0\n";

        // Default global KEM is ML-KEM-768
        let text_default = format!("{base}peer_public=00000000000000000000000000000000000000000000000000000000000000bb\npeer_endpoint=10.0.0.2:443\n");
        let cfg_default = Config::parse(&text_default).unwrap();
        assert_eq!(cfg_default.kem, yip_crypto::PqKemAlgorithm::MlKem768);
        assert_eq!(cfg_default.peers[0].kem, None);

        // Global KEM configured to ML-KEM-1024
        let text_global_1024 = format!("{base}kem=mlkem1024\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\npeer_endpoint=10.0.0.2:443\n");
        let cfg_global_1024 = Config::parse(&text_global_1024).unwrap();
        assert_eq!(cfg_global_1024.kem, yip_crypto::PqKemAlgorithm::MlKem1024);

        // Per-peer KEM override
        let text_peer_kem = format!(
            "{base}kem=mlkem768\n\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b1\nendpoint=10.0.0.1:443\nkem=mlkem1024\n\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b2\nendpoint=10.0.0.2:443\nkem=mlkem512\n\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000b3\nendpoint=10.0.0.3:443\n"
        );
        let cfg_peer = Config::parse(&text_peer_kem).unwrap();
        assert_eq!(cfg_peer.kem, yip_crypto::PqKemAlgorithm::MlKem768);
        assert_eq!(
            cfg_peer.peers[0].kem,
            Some(yip_crypto::PqKemAlgorithm::MlKem1024)
        );
        assert_eq!(
            cfg_peer.peers[1].kem,
            Some(yip_crypto::PqKemAlgorithm::MlKem512)
        );
        assert_eq!(cfg_peer.peers[2].kem, None);

        // Invalid KEM
        let text_invalid = format!("{base}kem=kyber999\npeer_public=00000000000000000000000000000000000000000000000000000000000000bb\npeer_endpoint=10.0.0.2:443\n");
        assert!(Config::parse(&text_invalid).is_err());
    }

    #[test]
    fn test_config_pq_public_key_parsing() {
        let base =
            "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
             local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
             listen=0.0.0.0:443\ndevice=yip0\n";
        let text = format!(
            "{base}\
             [peer]\n\
             public_key=00000000000000000000000000000000000000000000000000000000000000b1\n\
             endpoint=10.0.0.1:443\n\
             pq_public_key=0102030405060708\n\
             [peer]\n\
             public_key=00000000000000000000000000000000000000000000000000000000000000b2\n\
             endpoint=10.0.0.2:443\n"
        );
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(
            cfg.peers[0].pq_public_key,
            Some(vec![1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(cfg.peers[1].pq_public_key, None);
    }

    #[test]
    fn test_config_ipv4_advertise_routes_and_peer_allowed_ips() {
        let base =
            "local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
             local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
             listen=0.0.0.0:443\ndevice=yip0\n";
        let pk1 = [0xb1u8; 32];
        let pk1_hex = hex_encode(&pk1);
        let text = format!(
            "{base}\
             ipv4=\"10.99.0.1/24\"\n\
             advertise_routes=[\"192.168.50.0/24\", \"10.20.0.0/16\"]\n\
             [peer]\n\
             public_key={pk1_hex}\n\
             endpoint=10.0.0.1:443\n\
             allowed_ips=[\"10.99.0.2/32\", \"192.168.60.0/24\"]\n"
        );
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(
            cfg.node_ipv4,
            Some((std::net::Ipv4Addr::new(10, 99, 0, 1), 24))
        );
        assert_eq!(
            cfg.advertise_routes_v4,
            vec![
                (std::net::Ipv4Addr::new(192, 168, 50, 0), 24),
                (std::net::Ipv4Addr::new(10, 20, 0, 0), 16),
            ]
        );
        assert_eq!(
            cfg.peer_allowed_ips.get(&pk1),
            Some(&vec![
                (std::net::Ipv4Addr::new(10, 99, 0, 2), 32),
                (std::net::Ipv4Addr::new(192, 168, 60, 0), 24),
            ])
        );

        let bad_prefix = format!("{base}ipv4=10.99.0.1/33\n");
        assert!(Config::parse(&bad_prefix).is_err());
    }

    #[test]
    fn test_config_ipv6_and_mixed_peer_allowed_ips() {
        let base = "device=yip0\nlisten=0.0.0.0:51820\nlocal_private=1111111111111111111111111111111111111111111111111111111111111111\nlocal_public=1212121212121212121212121212121212121212121212121212121212121212\n";
        let pk1_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        let pk2_hex = "3333333333333333333333333333333333333333333333333333333333333333";
        let text = format!(
            "{base}\
             [peer]\n\
             allowed_ips=['fdcd:edcb:d76f::/64', \"fdcc:c99d:b6cf::/48\", \"10.99.0.2/32\", \"\"]\n\
             allowed_ips_v4=10.99.0.3/32\n\
             public_key={pk1_hex}\n\
             endpoint=127.0.0.1:51821\n\
             [[peer]]\n\
             allowed_ips_v6=fdcd:edcb:d76f::2/128,::/0\n\
             public_key={pk2_hex}\n\
             endpoint=127.0.0.1:51822\n"
        );
        let cfg = Config::parse(&text).expect("parse mixed v4+v6 allowed_ips");
        let pk1 = [0x22u8; 32];
        let pk2 = [0x33u8; 32];
        assert_eq!(
            cfg.peer_allowed_ips.get(&pk1),
            Some(&vec![
                (std::net::Ipv4Addr::new(10, 99, 0, 2), 32),
                (std::net::Ipv4Addr::new(10, 99, 0, 3), 32),
            ])
        );
        assert_eq!(
            cfg.peer_allowed_ips_v6.get(&pk1),
            Some(&vec![
                ("fdcd:edcb:d76f::".parse().unwrap(), 64),
                ("fdcc:c99d:b6cf::".parse().unwrap(), 48),
            ])
        );
        assert_eq!(
            cfg.peer_allowed_ips_v6.get(&pk2),
            Some(&vec![
                ("fdcd:edcb:d76f::2".parse().unwrap(), 128),
                ("::".parse().unwrap(), 0),
            ])
        );
        // Bare IPv6 without /prefix defaults to /128.
        assert_eq!(
            parse_ipv6_cidr("fdcd:edcb:d76f::9").unwrap(),
            ("fdcd:edcb:d76f::9".parse().unwrap(), 128)
        );

        let bad_v6_prefix =
            format!("{base}[peer]\npublic_key={pk1_hex}\nallowed_ips=fdcd:edcb:d76f::/129\n");
        assert!(Config::parse(&bad_v6_prefix).is_err());

        let outside_peer = format!("{base}allowed_ips_v6=fdcd:edcb:d76f::/64\n");
        assert!(Config::parse(&outside_peer).is_err());
    }

    #[test]
    fn auto_does_not_change_on_a_pinned_thread() {
        let read = || {
            let c = Config::parse(&format!("{BASE_CFG}crypto_workers=auto\n")).unwrap();
            (c.crypto_workers_set, c.pipeline_workers)
        };
        let before = read();
        let pinned = std::thread::spawn(move || {
            let core = (0..1024)
                .find(|&c| yip_io::pin_current_thread(c).is_ok())
                .expect("a CPU to pin to");
            assert_eq!(
                std::thread::available_parallelism().unwrap().get(),
                1,
                "pinned to {core}"
            );
            read()
        });
        assert_eq!(pinned.join().unwrap(), before);
    }

    #[test]
    fn auto_pipeline_workers_scales_with_cpu_count() {
        assert_eq!(auto_pipeline_workers_for(1), 1);
        assert_eq!(auto_pipeline_workers_for(4), 1);
        assert_eq!(auto_pipeline_workers_for(5), 1);
        assert_eq!(auto_pipeline_workers_for(6), 2);
        assert_eq!(auto_pipeline_workers_for(8), 4);
        assert_eq!(auto_pipeline_workers_for(16), 4);
    }

    // ── `--cert` override ─────────────────────────────────────────────────────

    fn cert_with_not_after(not_after: u64) -> Cert {
        Cert {
            version: 1,
            member_pubkey: [1; 32],
            member_sign_pubkey: [2; 32],
            network_id: [3; 16],
            not_before: 100,
            not_after,
            tags: Vec::new(),
            ca_sig: [4; 64],
        }
    }

    fn write_cert_file(dir: &std::path::Path, name: &str, not_after: u64) -> std::path::PathBuf {
        let mut bytes = Vec::new();
        cert_with_not_after(not_after).encode(&mut bytes);
        let path = dir.join(name);
        std::fs::write(&path, hex_encode(&bytes)).unwrap();
        path
    }

    fn cert_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("yipd-cert-flag-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A racing `with_umask` test can leave the directory without its
        // execute bit; set the mode explicitly.
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        dir
    }

    #[test]
    fn cert_flag_beats_the_configs_cert_and_logs_both_paths_once() {
        let dir = cert_dir("beats");
        let from_config = write_cert_file(&dir, "etc.cert", 1000);
        let from_flag = write_cert_file(&dir, "state.cert", 2000);
        let text = format!("{BASE_CFG}cert={}\n", from_config.display());

        let mut notices = Vec::new();
        let c = Config::parse_with_cert(&text, Some(&from_flag), &mut |m| notices.push(m)).unwrap();
        assert_eq!(c.cert.as_ref().unwrap().not_after, 2000);
        assert_eq!(c.cert_path, Some(from_flag.clone()));
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(notices[0].contains(&from_flag.display().to_string()));
        assert!(notices[0].contains(&from_config.display().to_string()));
    }

    #[test]
    fn cert_flag_does_not_read_the_configs_cert_file() {
        // The configured file may be a store link, or absent where the flag
        // is used: it is not read at all.
        let dir = cert_dir("unread");
        let from_flag = write_cert_file(&dir, "state.cert", 2000);
        let text = format!("{BASE_CFG}cert={}/missing.cert\n", dir.display());
        let c = Config::parse_with_cert(&text, Some(&from_flag), &mut |_| {}).unwrap();
        assert_eq!(c.cert_path, Some(from_flag));
    }

    #[test]
    fn config_cert_is_used_without_the_flag_and_logs_nothing() {
        let dir = cert_dir("noflag");
        let from_config = write_cert_file(&dir, "etc.cert", 1000);
        let text = format!("{BASE_CFG}cert={}\n", from_config.display());
        let mut notices = Vec::new();
        let c = Config::parse_with_cert(&text, None, &mut |m| notices.push(m)).unwrap();
        assert_eq!(c.cert.as_ref().unwrap().not_after, 1000);
        assert_eq!(c.cert_path, Some(from_config));
        assert!(notices.is_empty());
    }

    #[test]
    fn cert_flag_without_a_config_cert_logs_nothing() {
        let dir = cert_dir("nocfg");
        let from_flag = write_cert_file(&dir, "state.cert", 2000);
        let mut notices = Vec::new();
        let c =
            Config::parse_with_cert(BASE_CFG, Some(&from_flag), &mut |m| notices.push(m)).unwrap();
        assert_eq!(c.cert_path, Some(from_flag));
        assert!(notices.is_empty());
    }

    #[test]
    fn cert_flag_overriding_an_inline_cert_logs_once_and_missing_file_errors() {
        let dir = cert_dir("inline");
        let from_flag = write_cert_file(&dir, "state.cert", 2000);
        let mut bytes = Vec::new();
        cert_with_not_after(1000).encode(&mut bytes);
        let text = format!("{BASE_CFG}cert={}\n", hex_encode(&bytes));
        let mut notices = Vec::new();
        Config::parse_with_cert(&text, Some(&from_flag), &mut |m| notices.push(m)).unwrap();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("inline"));

        let err =
            Config::parse_with_cert(BASE_CFG, Some(&dir.join("absent")), &mut |_| {}).unwrap_err();
        assert!(err.to_string().contains("failed to load cert"), "{err}");
    }

    #[test]
    fn a_renewal_saves_to_the_flags_path_not_the_configs() {
        let dir = cert_dir("save");
        let from_config = write_cert_file(&dir, "etc.cert", 1000);
        let from_flag = write_cert_file(&dir, "state.cert", 2000);
        let text = format!("{BASE_CFG}cert={}\n", from_config.display());
        let c = Config::parse_with_cert(&text, Some(&from_flag), &mut |_| {}).unwrap();
        // `tunnel` hands `config.cert_path` to the manager, which saves there.
        crate::peer_manager::save_cert(c.cert_path.as_ref().unwrap(), &cert_with_not_after(3000))
            .unwrap();
        assert_eq!(load_cert_path(&from_flag).unwrap().not_after, 3000);
        assert_eq!(load_cert_path(&from_config).unwrap().not_after, 1000);
    }

    #[test]
    fn config_and_cli_control_debug_redact_secrets() {
        let mut cfg = Config::parse(BASE_CFG).unwrap();
        cfg.local_private = [0x99; 32];
        cfg.member_sign_private = Some([0x88; 32]);
        cfg.obf_psk = Some([0x77; 32]);
        cfg.control_sign_private = Some([0x66; 32]);
        cfg.control_ticket = Some("super-secret-ticket-123".into());
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("super-secret-ticket-123"));
        assert!(!dbg.contains("153, 153, 153"));
        assert!(!dbg.contains("136, 136, 136"));
        assert!(!dbg.contains("119, 119, 119"));
        assert!(!dbg.contains("102, 102, 102"));

        let cli = crate::ctrl_state::CliControl {
            url: "https://ctrl.example.com".into(),
            ticket: Some("cli-secret-ticket-456".into()),
            ..crate::ctrl_state::CliControl::default()
        };
        let cli_dbg = format!("{cli:?}");
        assert!(cli_dbg.contains("<redacted>"));
        assert!(!cli_dbg.contains("cli-secret-ticket-456"));

        let default_cfg = Config::parse(BASE_CFG).unwrap();
        let default_dbg = format!("{default_cfg:?}");
        assert!(default_dbg.contains("member_sign_private: None"));
        assert!(default_dbg.contains("obf_psk: None"));
        assert!(default_dbg.contains("control_sign_private: None"));
        assert!(default_dbg.contains("control_ticket: None"));

        let default_cli = crate::ctrl_state::CliControl::default();
        assert!(format!("{default_cli:?}").contains("ticket: None"));
    }

    // ── device naming config (#383) ───────────────────────────────────────────

    #[test]
    fn naming_keys_parse_and_dns_suffix_defaults_to_internal() {
        let default_cfg = parse_min_config("");
        assert_eq!(default_cfg.device_name, None);
        assert_eq!(default_cfg.network_name, None);
        assert_eq!(default_cfg.dns_suffix, "internal");

        let mut notices = Vec::new();
        let text =
            format!("{BASE_CFG}device_name=Laptop\nnetwork_name=Home\ndns_suffix=internal\n");
        let cfg = Config::parse_with_cert(&text, None, &mut |m| notices.push(m)).unwrap();
        assert_eq!(cfg.device_name.as_deref(), Some("laptop"));
        assert_eq!(cfg.network_name.as_deref(), Some("home"));
        assert_eq!(cfg.dns_suffix, "internal");
        assert!(
            notices.is_empty(),
            "internal suffix must not warn: {notices:?}"
        );
    }

    #[test]
    fn naming_keys_reject_invalid_and_reserved_labels() {
        let err_bad = parse_min_config_err("device_name=bad_name\n");
        assert!(err_bad.contains("device_name"), "{err_bad}");

        let err_wpad = parse_min_config_err("device_name=wpad\n");
        assert!(err_wpad.contains("device_name"), "{err_wpad}");

        let err_net = parse_min_config_err("network_name=localhost\n");
        assert!(err_net.contains("network_name"), "{err_net}");

        let err_local = parse_min_config_err("dns_suffix=local\n");
        assert!(err_local.contains("local"), "{err_local}");

        let err_hyphen = parse_min_config_err("dns_suffix=-bad\n");
        assert!(err_hyphen.contains("dns_suffix"), "{err_hyphen}");
    }

    #[test]
    fn risky_dns_suffix_emits_warning_but_parses() {
        for suffix in ["lan", "vpn", "corp", "mail", "private"] {
            let mut notices = Vec::new();
            let text = format!("{BASE_CFG}dns_suffix={suffix}\n");
            let cfg = Config::parse_with_cert(&text, None, &mut |m| notices.push(m)).unwrap();
            assert_eq!(cfg.dns_suffix, suffix);
            assert_eq!(
                notices.len(),
                1,
                "expected warning for {suffix}: {notices:?}"
            );
            assert!(
                notices[0].contains(suffix) && notices[0].contains("warning"),
                "unexpected warning for {suffix}: {:?}",
                notices[0]
            );
        }
    }

    #[test]
    fn parse_with_cert_rejects_ca_pin_contradiction_and_allows_match() {
        let mut pinned_cert = cert_with_not_after(2000);
        pinned_cert.set_device_name("alpha").unwrap();
        let mut bytes = Vec::new();
        pinned_cert.encode(&mut bytes);
        let inline = hex_encode(&bytes);

        // Matching device_name succeeds.
        let ok_text = format!("{BASE_CFG}cert={inline}\ndevice_name=alpha\n");
        let cfg = Config::parse(&ok_text).unwrap();
        assert_eq!(cfg.device_name.as_deref(), Some("alpha"));

        // Contradicting device_name fails closed.
        let bad_text = format!("{BASE_CFG}cert={inline}\ndevice_name=beta\n");
        let err = Config::parse(&bad_text).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("conflicts with CA-pinned cert name"),
            "{err}"
        );
    }

    #[test]
    fn resolve_local_device_name_enforces_precedence_and_fallbacks() {
        let nid: NodeId = [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        let mut pinned_cert = cert_with_not_after(2000);
        pinned_cert.set_device_name("pinned-host").unwrap();
        let unpinned_cert = cert_with_not_after(2000);

        // 1. CA-pin takes precedence when config has no device_name.
        let cfg_empty = parse_min_config("");
        assert_eq!(
            cfg_empty
                .resolve_local_device_name(Some(&pinned_cert), &nid)
                .unwrap(),
            "pinned-host"
        );

        // 2. CA-pin succeeds when config matches.
        let cfg_match = parse_min_config("device_name=pinned-host\n");
        assert_eq!(
            cfg_match
                .resolve_local_device_name(Some(&pinned_cert), &nid)
                .unwrap(),
            "pinned-host"
        );

        // 3. CA-pin fails closed on contradiction.
        let cfg_conflict = parse_min_config("device_name=other-host\n");
        let err = cfg_conflict
            .resolve_local_device_name(Some(&pinned_cert), &nid)
            .unwrap_err();
        assert!(err.contains("conflicts with CA-pinned cert name"), "{err}");

        // 4. Explicit config used when cert is absent or unpinned.
        assert_eq!(
            cfg_conflict
                .resolve_local_device_name(Some(&unpinned_cert), &nid)
                .unwrap(),
            "other-host"
        );
        assert_eq!(
            cfg_conflict.resolve_local_device_name(None, &nid).unwrap(),
            "other-host"
        );

        // 5. Sanitized hostname fallback when unpinned and unconfigured.
        assert_eq!(
            cfg_empty
                .resolve_local_device_name_with_hostname(
                    Some(&unpinned_cert),
                    &nid,
                    Some("My_Laptop.local")
                )
                .unwrap(),
            "my-laptop"
        );

        // 6. Deterministic node-<hex> fallback when hostname is missing or reserved.
        assert_eq!(
            cfg_empty
                .resolve_local_device_name_with_hostname(None, &nid, None)
                .unwrap(),
            "node-deadbeef"
        );
        assert_eq!(
            cfg_empty
                .resolve_local_device_name_with_hostname(None, &nid, Some("localhost"))
                .unwrap(),
            "node-deadbeef"
        );
        // So does one that reads as another node's.
        assert_eq!(
            cfg_empty
                .resolve_local_device_name_with_hostname(None, &nid, Some("node-0badcafe"))
                .unwrap(),
            "node-deadbeef"
        );

        // 7. publish_hostname=false keeps the hostname private; an explicit
        // name and a CA-pinned one still apply.
        let quiet = parse_min_config("publish_hostname=false\n");
        assert!(cfg_empty.publish_hostname && !quiet.publish_hostname);
        let host = Some("alices-laptop");
        let resolve = |cfg: &Config, cert: Option<&Cert>| {
            cfg.resolve_local_device_name_with_hostname(cert, &nid, host)
                .unwrap()
        };
        assert_eq!(resolve(&quiet, None), "node-deadbeef");
        assert_eq!(resolve(&quiet, Some(&pinned_cert)), "pinned-host");
        let named = parse_min_config("publish_hostname=false\ndevice_name=gw\n");
        assert_eq!(resolve(&named, None), "gw");

        // 8. Another node's fallback name is refused, our own is not.
        let err = parse_min_config("device_name=node-0badcafe\n")
            .resolve_local_device_name(None, &nid)
            .unwrap_err();
        assert!(err.contains("invalid device_name"), "{err}");
        let own = parse_min_config("device_name=node-deadbeef\n");
        assert_eq!(resolve(&own, None), "node-deadbeef");
    }

    #[test]
    fn validate_dns_suffix_boundaries_and_case_handling() {
        // Empty rejected.
        assert!(validate_dns_suffix("").is_err());

        // 63 bytes accepted; 64 bytes rejected.
        let max_len = "a".repeat(63);
        assert_eq!(validate_dns_suffix(&max_len).unwrap(), max_len);
        let too_long = "a".repeat(64);
        assert!(validate_dns_suffix(&too_long).is_err());

        // Leading and trailing hyphens rejected.
        assert!(validate_dns_suffix("-bad").is_err());
        assert!(validate_dns_suffix("bad-").is_err());

        // Invalid characters rejected.
        assert!(validate_dns_suffix("bad_char").is_err());
        assert!(validate_dns_suffix("bad.dot").is_err());

        // Uppercase LOCAL rejected (mDNS).
        assert!(validate_dns_suffix("LOCAL").is_err());

        // Uppercase LAN folds to "lan" and triggers a warning notice via Config::parse_with_cert.
        assert_eq!(validate_dns_suffix("LAN").unwrap(), "lan");
        let mut notices = Vec::new();
        let cfg =
            Config::parse_with_cert(&format!("{BASE_CFG}dns_suffix=LAN\n"), None, &mut |msg| {
                notices.push(msg);
            })
            .unwrap();
        assert_eq!(cfg.dns_suffix, "lan");
        assert_eq!(notices.len(), 1, "expected warning for LAN: {notices:?}");
        assert!(
            notices[0].contains("lan") && notices[0].contains("warning"),
            "unexpected warning for LAN: {:?}",
            notices[0]
        );
    }

    #[test]
    fn os_hostname_from_and_os_hostname_cover_fallbacks() {
        assert_eq!(
            os_hostname_from(Some("  box-a \n"), Some("env-h"), Some("env-c")).as_deref(),
            Some("box-a")
        );
        assert_eq!(
            os_hostname_from(Some("  \n"), Some(" env-h "), Some("env-c")).as_deref(),
            Some("env-h")
        );
        assert_eq!(
            os_hostname_from(None, Some(""), Some(" env-c ")).as_deref(),
            Some("env-c")
        );
        assert_eq!(os_hostname_from(None, Some("   "), None), None);

        // Verify os_hostname() matches the live environment's /etc/hostname or HOSTNAME/COMPUTERNAME.
        let expected = std::fs::read_to_string("/etc/hostname")
            .ok()
            .and_then(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_owned())
            })
            .or_else(|| {
                std::env::var("HOSTNAME").ok().and_then(|s| {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_owned())
                })
            })
            .or_else(|| {
                std::env::var("COMPUTERNAME").ok().and_then(|s| {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_owned())
                })
            });
        assert_eq!(os_hostname(), expected);
    }

    #[test]
    fn dns_config_defaults_and_keys() {
        // Defaults on a static peer config: dns_enabled=None (effective=false), dns_mode=None.
        let cfg = parse_min_config("");
        assert_eq!(cfg.dns_enabled, None);
        assert!(!cfg.effective_dns_enabled());
        assert_eq!(cfg.dns_listen, None);
        assert!(cfg.dns_allow_cidrs.is_empty());
        assert_eq!(cfg.dns_mode, DnsMode::None);
        assert!(cfg.split_dns.is_empty());

        // A controller doesn't switch it on, and gets no domains by itself.
        let ctrl_cfg = parse_min_config("control_url = https://ctrl.example.com\n");
        assert_eq!(ctrl_cfg.dns_enabled, None);
        assert!(!ctrl_cfg.effective_dns_enabled());
        assert_eq!(ctrl_cfg.dns_mode, DnsMode::None);
        assert!(ctrl_cfg.control_accept_split_dns.is_empty());
        let accept = parse_min_config(
            "control_accept_split_dns = Corp.Example., lab.example,\n\
             control_accept_split_dns = [\"a.example\", 'b.example']\n",
        );
        assert_eq!(
            accept.control_accept_split_dns,
            ["corp.example", "lab.example", "a.example", "b.example"]
        );

        // dns=on starts only the stub; a dns_mode starts it too.
        let on = parse_min_config("dns = on\n");
        assert!(on.effective_dns_enabled());
        assert_eq!(on.dns_mode, DnsMode::None);
        assert!(parse_min_config("dns_mode = auto\n").effective_dns_enabled());
        assert!(!parse_min_config("dns_mode = none\n").effective_dns_enabled());

        // --accept-dns: auto, or the mode that the config names.
        let mut flag = parse_min_config("");
        flag.set_accept_dns().unwrap();
        assert!(flag.accept_dns && flag.effective_dns_enabled());
        assert_eq!(flag.dns_mode, DnsMode::Auto);
        let mut named = parse_min_config("dns_mode = resolv-conf\n");
        named.set_accept_dns().unwrap();
        assert_eq!(named.dns_mode, DnsMode::ResolvConf);

        // dns=off with either is a contradiction.
        let mut off = parse_min_config("dns = off\n");
        assert!(!off.effective_dns_enabled());
        let err = off.set_accept_dns().unwrap_err().to_string();
        assert!(err.contains("--accept-dns"), "{err}");
        assert!(parse_min_config_err("dns_mode = auto\ndns = off\n").contains("dns_mode=auto"));

        // Full DNS key parsing.
        let full = parse_min_config(
            "dns = on\n\
             dns_listen = [::1]:5353\n\
             dns_allow_cidrs = 172.17.0.0/16, fc00:db8::/64\n\
             dns_mode = systemd-resolved\n\
             split_dns = corp.example:10.0.0.53, corp.example:10.0.0.54:5353, internal.org:[fd00::53]:5353\n",
        );
        assert_eq!(full.dns_enabled, Some(true));
        assert!(full.effective_dns_enabled());
        assert_eq!(full.dns_listen, Some("[::1]:5353".parse().unwrap()));
        assert_eq!(
            full.dns_allow_cidrs,
            vec![
                IpCidr::V4(std::net::Ipv4Addr::new(172, 17, 0, 0), 16),
                IpCidr::V6("fc00:db8::".parse().unwrap(), 64),
            ]
        );
        assert_eq!(full.dns_mode, DnsMode::SystemdResolved);
        assert_eq!(full.split_dns.len(), 2);
        assert_eq!(full.split_dns[0].domain, "corp.example");
        assert_eq!(
            full.split_dns[0].upstreams,
            vec![
                "10.0.0.53:53".parse::<SocketAddr>().unwrap(),
                "10.0.0.54:5353".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(full.split_dns[0].origin, yip_dns::split::RuleOrigin::Local);
        assert_eq!(full.split_dns[1].domain, "internal.org");
        assert_eq!(
            full.split_dns[1].upstreams,
            vec!["[fd00::53]:5353".parse::<SocketAddr>().unwrap()]
        );

        // All DnsMode variants parse cleanly and implement Display.
        for (raw, expected) in [
            ("none", DnsMode::None),
            ("auto", DnsMode::Auto),
            ("resolv-conf", DnsMode::ResolvConf),
            ("resolvconf", DnsMode::Resolvconf),
            ("systemd-resolved", DnsMode::SystemdResolved),
        ] {
            let c = parse_min_config(&format!("dns_mode = {raw}\n"));
            assert_eq!(c.dns_mode, expected);
            assert_eq!(c.dns_mode.as_str(), raw);
            assert_eq!(c.dns_mode.to_string(), raw);
        }

        // IpCidr /0, /24, /32, /64, /128 boundaries (kills `prefix == 0` -> `!= 0` and `addr == net` -> `!=`).
        assert!(IpCidr::V4(std::net::Ipv4Addr::UNSPECIFIED, 0)
            .contains(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1))));
        assert!(IpCidr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0), 24)
            .contains(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 42))));
        assert!(!IpCidr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0), 24)
            .contains(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 1))));
        assert!(IpCidr::V4(std::net::Ipv4Addr::new(10, 0, 0, 42), 32)
            .contains(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 42))));
        assert!(!IpCidr::V4(std::net::Ipv4Addr::new(10, 0, 0, 42), 32)
            .contains(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 43))));
        assert!(IpCidr::V6(std::net::Ipv6Addr::UNSPECIFIED, 0)
            .contains(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(IpCidr::V6("fd00:1::".parse().unwrap(), 64)
            .contains(IpAddr::V6("fd00:1::42".parse().unwrap())));
        assert!(!IpCidr::V6("fd00:1::".parse().unwrap(), 64)
            .contains(IpAddr::V6("fd00:2::1".parse().unwrap())));
        assert!(IpCidr::V6("fd00:1::42".parse().unwrap(), 128)
            .contains(IpAddr::V6("fd00:1::42".parse().unwrap())));
        assert!(!IpCidr::V6("fd00:1::42".parse().unwrap(), 128)
            .contains(IpAddr::V6("fd00:1::43".parse().unwrap())));

        // Duplicate and >4 upstreams for the same split_dns domain are deduplicated and capped at 4.
        let capped = parse_min_config(
            "split_dns = corp.example:10.0.0.1, corp.example:10.0.0.1, corp.example:10.0.0.2, \
             corp.example:10.0.0.3, corp.example:10.0.0.4, corp.example:10.0.0.5\n",
        );
        assert_eq!(capped.split_dns.len(), 1);
        assert_eq!(
            capped.split_dns[0].upstreams.len(),
            yip_dns::split::MAX_SPLIT_DNS_UPSTREAMS
        );
    }

    #[test]
    fn dns_config_rejects_invalid_values() {
        assert!(parse_min_config_err("dns = maybe\n").contains("dns"));
        assert!(parse_min_config_err("dns_listen = not-an-addr\n").contains("dns_listen"));
        assert!(parse_min_config_err("control_accept_split_dns = com\n")
            .contains("control_accept_split_dns"));
        assert!(parse_min_config_err("dns_mode = magic\n").contains("dns_mode"));
        assert!(parse_min_config_err("dns_allow_cidrs = 10.0.0.1/99\n").contains("prefix"));
        assert!(parse_min_config_err("dns_allow_cidrs = fd00::1/129\n").contains("prefix"));
        assert!(parse_min_config_err("split_dns = missing-colon\n").contains("split_dns"));
        assert!(parse_min_config_err("split_dns = singlelabel:10.0.0.53\n").contains("split_dns"));
        assert!(parse_min_config_err("split_dns = corp.example:0.0.0.0\n").contains("split_dns"));
        assert!(parse_min_config_err("split_dns = corp.example:224.0.0.1\n").contains("split_dns"));
        assert!(
            parse_min_config_err("split_dns = corp.example:10.0.0.53:0\n").contains("split_dns")
        );
    }

    #[test]
    fn mdns_config_defaults_and_parsing() {
        let def = parse_min_config("");
        assert!(!def.mdns_enabled);
        assert!(def.mdns_services.is_empty());
        assert!(def.mdns_interfaces.is_empty());
        assert_eq!(def.mdns_rate_limit, DEFAULT_MDNS_RATE_LIMIT);

        assert!(!parse_min_config("mdns = off\n").mdns_enabled);

        let keys = "mdns_services = _SSH._TCP.local, _http._tcp, _ssh._tcp\n\
                    mdns_services = _ipp._tcp\n\
                    mdns_interfaces = eth0, wlan0, eth0\n\
                    mdns_rate_limit = 50\n";
        // Without `mdns=on` they do nothing, so they are refused (#567).
        let err = parse_min_config_err(&format!("mdns = off\n{keys}"));
        assert!(err.contains("mdns_services is not supported"), "{err}");

        #[cfg(feature = "unstable-mdns")]
        {
            let full = parse_min_config(&format!("mdns = on\n{keys}"));
            assert!(full.mdns_enabled);
            assert_eq!(
                full.mdns_services,
                vec!["_ssh._tcp", "_http._tcp", "_ipp._tcp"]
            );
            assert_eq!(full.mdns_interfaces, vec!["eth0", "wlan0"]);
            assert_eq!(full.mdns_rate_limit, 50);

            let dbg = format!("{full:?}");
            assert!(dbg.contains("mdns_enabled: true"));
            assert!(dbg.contains("mdns_rate_limit: 50"));
        }
    }

    #[test]
    fn mdns_can_only_be_switched_on_in_test_builds() {
        #[cfg(feature = "unstable-mdns")]
        assert!(parse_min_config("mdns = on\n").mdns_enabled);
        #[cfg(not(feature = "unstable-mdns"))]
        for text in ["mdns = on\n", "mdns = true\nmdns_services = _ssh._tcp\n"] {
            assert!(parse_min_config_err(text).contains(MDNS_NOT_READY));
        }
    }

    #[test]
    fn mdns_config_rejects_invalid_values() {
        assert!(parse_min_config_err("mdns = maybe\n").contains("mdns"));
        assert!(parse_min_config_err("mdns_services = ssh._tcp\n").contains("mdns_services"));
        assert!(parse_min_config_err("mdns_services = _ssh._sctp\n").contains("mdns_services"));
        assert!(
            parse_min_config_err("mdns_services = _bad._tcp._extra\n").contains("mdns_services")
        );
        assert!(parse_min_config_err("mdns_rate_limit = 0\n").contains("mdns_rate_limit"));
        assert!(parse_min_config_err("mdns_rate_limit = -5\n").contains("mdns_rate_limit"));
        assert!(parse_min_config_err("mdns_rate_limit = fast\n").contains("mdns_rate_limit"));
    }

    /// Without `mdns=on` the reflector's own keys do nothing, so they are
    /// refused with the line, like any key without effect (#567).
    #[test]
    fn mdns_detail_keys_without_mdns_on_are_refused() {
        let base_lines = BASE_CFG.lines().count();
        for (extra, key) in [
            ("mdns_services = _ssh._tcp\n", "mdns_services"),
            ("mdns_interfaces = eth0\n", "mdns_interfaces"),
            ("mdns_rate_limit = 50\n", "mdns_rate_limit"),
            ("mdns = off\nmdns_rate_limit = 50\n", "mdns_rate_limit"),
        ] {
            let err = parse_min_config_err(extra);
            let line = base_lines + extra.lines().count();
            assert!(
                err.contains(&format!("line {line}: {key} is not supported")),
                "{extra}: {err}"
            );
            assert!(err.contains("not ready yet"), "{err}");
        }
        // The first such line is named.
        let err = parse_min_config_err("mdns_interfaces = eth0\nmdns_services = _ssh._tcp\n");
        assert!(
            err.contains(&format!("line {}: mdns_interfaces", base_lines + 1)),
            "{err}"
        );
        // With mdns=on, before or after them, they are read.
        #[cfg(feature = "unstable-mdns")]
        {
            let on = parse_min_config("mdns_rate_limit = 50\nmdns = on\n");
            assert_eq!(on.mdns_rate_limit, 50);
        }
    }

    #[test]
    fn dns_allow_cidrs_errors_name_the_key_and_line() {
        let err = parse_min_config_err("dns_allow_cidrs = 192.0.2.0/33\n");
        let line = BASE_CFG.lines().count() + 1;
        assert!(
            err.contains(&format!("line {line}: invalid dns_allow_cidrs")),
            "{err}"
        );
    }

    #[test]
    fn nat_port_prediction_parses_on_and_off() {
        assert!(parse_min_config("").nat_port_prediction);
        assert!(!parse_min_config("nat_port_prediction = off\n").nat_port_prediction);
        assert!(parse_min_config("nat_port_prediction = on\n").nat_port_prediction);
    }

    #[test]
    fn traffic_defense_resolve_validate_and_is_enabled_boundaries() {
        let balanced = TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            buckets: vec![128, 512],
            ..Default::default()
        };
        // Each override alone must trigger `enabled = true` (refused without obf_psk).
        let with_buckets = DefenseOverrides {
            buckets: Some(vec![128]),
            ..Default::default()
        };
        assert_eq!(
            resolve_traffic_defense(
                balanced.clone(),
                false,
                with_buckets,
                TransportMode::RawUdp,
                false
            )
            .unwrap_err(),
            NEEDS_OBF_PSK
        );
        let with_cover = DefenseOverrides {
            cover_interval_ms: Some(100),
            ..Default::default()
        };
        assert_eq!(
            resolve_traffic_defense(
                balanced.clone(),
                false,
                with_cover,
                TransportMode::RawUdp,
                false
            )
            .unwrap_err(),
            NEEDS_OBF_PSK
        );
        let with_burst = DefenseOverrides {
            cover_burst_max: Some(2),
            ..Default::default()
        };
        assert_eq!(
            resolve_traffic_defense(
                balanced.clone(),
                false,
                with_burst,
                TransportMode::RawUdp,
                false
            )
            .unwrap_err(),
            NEEDS_OBF_PSK
        );
        let with_jitter = DefenseOverrides {
            jitter_max_ms: Some(5),
            ..Default::default()
        };
        assert_eq!(
            resolve_traffic_defense(balanced, false, with_jitter, TransportMode::RawUdp, false)
                .unwrap_err(),
            NEEDS_OBF_PSK
        );

        // validate_traffic_defense: jitter_max_ms == 10 is allowed, 11 is refused.
        let mut ok_jitter = TrafficDefenseConfig {
            jitter_max_ms: 10,
            ..Default::default()
        };
        assert!(validate_traffic_defense(&ok_jitter, false, TransportMode::RawUdp, false).is_ok());
        ok_jitter.jitter_max_ms = 11;
        assert!(validate_traffic_defense(&ok_jitter, false, TransportMode::RawUdp, false).is_err());

        // TrafficDefenseConfig::is_enabled: each single field flips it true.
        assert!(!TrafficDefenseConfig::default().is_enabled());
        assert!(TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Balanced,
            ..Default::default()
        }
        .is_enabled());
        assert!(TrafficDefenseConfig {
            daita_profile: yip_obf::DaitaProfile::Balanced,
            ..Default::default()
        }
        .is_enabled());
        assert!(TrafficDefenseConfig {
            buckets: vec![128],
            ..Default::default()
        }
        .is_enabled());
        assert!(TrafficDefenseConfig {
            cover_burst_max: 2,
            ..Default::default()
        }
        .is_enabled());
        assert!(TrafficDefenseConfig {
            jitter_max_ms: 1,
            ..Default::default()
        }
        .is_enabled());
    }

    #[test]
    fn local_pq_seed_parses_redacts_and_derives_independent_keypair() {
        let seed_hex = "ab".repeat(64);
        let cfg = parse_min_config(&format!("local_pq_seed={seed_hex}\n"));
        assert_eq!(cfg.local_pq_seed, Some([0xab; 64]));

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("local_pq_seed: Some(\"<redacted>\")"), "{dbg}");
        assert!(!dbg.contains(&seed_hex), "seed hex leaked into Debug");

        let (ek_seeded, _) = cfg.local_pq_keypair(yip_crypto::PqKemAlgorithm::MlKem768);
        let (ek_expected, _) = yip_crypto::generate_pq_keypair_from_seed_for_algo(
            yip_crypto::PqKemAlgorithm::MlKem768,
            &[0xab; 64],
        );
        let (ek_legacy, _) =
            yip_crypto::derive_pq_keypair(&cfg.local_private, yip_crypto::PqKemAlgorithm::MlKem768);
        assert_eq!(ek_seeded.as_bytes(), ek_expected.as_bytes());
        assert_ne!(ek_seeded.as_bytes(), ek_legacy.as_bytes());

        // Legacy config without local_pq_seed falls back to derive_pq_keypair.
        let legacy = parse_min_config("");
        assert_eq!(legacy.local_pq_seed, None);
        assert!(format!("{legacy:?}").contains("local_pq_seed: None"));
        let (ek_fallback, _) = legacy.local_pq_keypair(yip_crypto::PqKemAlgorithm::MlKem768);
        assert_eq!(ek_fallback.as_bytes(), ek_legacy.as_bytes());

        // Invalid lengths / non-hex are rejected.
        assert!(parse_min_config_err("local_pq_seed=deadbeef\n").contains("128 hex chars"));
        let bad_hex = format!("zz{}", "00".repeat(63));
        assert!(!parse_min_config_err(&format!("local_pq_seed={bad_hex}\n")).is_empty());
    }

    #[test]
    fn hex_to_64_returns_zeroizing_and_rejects_partial_error() {
        let good = "ab".repeat(64);
        let decoded: zeroize::Zeroizing<[u8; 64]> = hex_to_64(&good).unwrap();
        assert_eq!(*decoded, [0xab; 64]);

        // Partially valid 128-char hex string that fails halfway through.
        let partial_bad = format!("{}zz{}", "ab".repeat(32), "cd".repeat(31));
        assert_eq!(partial_bad.len(), 128);
        let err = hex_to_64(&partial_bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
