//! UNIX domain control socket implementation for headless yipd management (#124).
//!
//! Provides a non-blocking UNIX domain socket server speaking newline-delimited JSON
//! for querying daemon status, listing peer telemetry, and dynamically adding/removing peers.
//!
//! On Windows the same protocol runs over a named pipe instead, see
//! [`windows`] (#408); [`pipe_roles`] maps Windows identities to the roles.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
#[cfg(unix)]
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::config::ControlPrincipal;
use crate::config::ControlRolesSpec;
use crate::config::PeerConfig;
use crate::peer_manager::{PeerManager, PeerStats};

pub use yip_proto::control::*;

pub mod pipe_roles;
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::{resolve_control_socket, top, DEFAULT_CONTROL_PIPE};

/// Who holds which role: by uid and gid on Unix, by token on Windows.
#[cfg(unix)]
type Roles = ControlRoles;
#[cfg(windows)]
type Roles = pipe_roles::PipeRoles;

/// A connected control client: a Unix socket, or on Windows the named
/// pipe. Reads time out with `WouldBlock` or `TimedOut`, which a
/// subscription uses to wake for its next frame.
pub(crate) trait ControlStream: Read + Write + Sized + Send + 'static {
    fn set_read_timeout(&self, t: Option<Duration>) -> std::io::Result<()>;
    fn set_write_timeout(&self, t: Option<Duration>) -> std::io::Result<()>;
    fn try_clone(&self) -> std::io::Result<Self>;
    /// Once the connection is done and this is its last end, before it is
    /// dropped. A Unix socket keeps what the client has not read yet after
    /// it is closed; a named pipe instance does not, so the Windows end
    /// waits (bounded) for the client to read and close.
    fn finish(&mut self) {}
    /// True when the peer has closed its end of the connection while we are
    /// waiting for the event loop to answer (e.g. a cancelled ping, #558).
    fn peer_hung_up(&self) -> bool;
}

#[cfg(unix)]
impl ControlStream for UnixStream {
    fn set_read_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        UnixStream::set_read_timeout(self, t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        UnixStream::set_write_timeout(self, t)
    }
    fn try_clone(&self) -> std::io::Result<Self> {
        UnixStream::try_clone(self)
    }
    fn peer_hung_up(&self) -> bool {
        use std::os::fd::AsRawFd;
        yip_io::epoll::peer_hung_up(self.as_raw_fd())
    }
}

pub trait DaitaPresetExt {
    fn to_defense_config(self) -> crate::config::TrafficDefenseConfig;
}

impl DaitaPresetExt for DaitaPreset {
    fn to_defense_config(self) -> crate::config::TrafficDefenseConfig {
        match self {
            DaitaPreset::Off => crate::config::TrafficDefenseConfig {
                preset: yip_obf::TrafficDefensePreset::Off,
                buckets: vec![],
                cover_interval_ms: None,
                cover_burst_max: 1,
                jitter_max_ms: 0,
                daita_profile: yip_obf::DaitaProfile::Off,
            },
            DaitaPreset::Low | DaitaPreset::Balanced => crate::config::TrafficDefenseConfig {
                preset: yip_obf::TrafficDefensePreset::Balanced,
                buckets: vec![256, 512, 1024, 1420],
                cover_interval_ms: Some(500),
                cover_burst_max: 2,
                jitter_max_ms: 2,
                daita_profile: yip_obf::DaitaProfile::Balanced,
            },
            DaitaPreset::Max | DaitaPreset::Paranoid => crate::config::TrafficDefenseConfig {
                preset: yip_obf::TrafficDefensePreset::Paranoid,
                buckets: vec![512, 1420],
                cover_interval_ms: Some(150),
                cover_burst_max: 4,
                jitter_max_ms: 4,
                daita_profile: yip_obf::DaitaProfile::Paranoid,
            },
            DaitaPreset::Custom => crate::config::TrafficDefenseConfig {
                preset: yip_obf::TrafficDefensePreset::Balanced,
                buckets: vec![256, 512, 1024, 1420],
                cover_interval_ms: Some(500),
                cover_burst_max: 2,
                jitter_max_ms: 2,
                daita_profile: yip_obf::DaitaProfile::Front,
            },
        }
    }
}

pub fn defense_preset_name(preset: yip_obf::TrafficDefensePreset) -> &'static str {
    match preset {
        yip_obf::TrafficDefensePreset::Off => "off",
        yip_obf::TrafficDefensePreset::Balanced => "balanced",
        yip_obf::TrafficDefensePreset::Paranoid => "paranoid",
    }
}

/// A FEC configuration's parity as `fec set`, `fec status` and `config`
/// show it: `adaptive` and `off` pin no percentage (#560).
pub fn fec_redundancy_label(cfg: &FecConfig) -> String {
    match cfg.preset {
        FecPreset::Adaptive if cfg.parity_floor_pct().is_none() => "adaptive".into(),
        FecPreset::Off => "off".into(),
        _ => format!("{}%", cfg.redundancy_pct),
    }
}

/// Internal split-tunnel engine state with pre-parsed CIDR masks.
///
/// A packet the rules keep out of the tunnel is dropped and counted as
/// blocked: yipd installs no route sending it out another interface
/// (#559). Domain and application rules are not matched, so they are
/// refused rather than stored.
#[derive(Debug, Clone, Default)]
pub struct SplitTunnelState {
    pub enabled: bool,
    pub mode: SplitMode,
    pub cidrs: Vec<String>,
    pub parsed_cidrs: Vec<(std::net::IpAddr, u8)>,
    pub domains: Vec<String>,
    pub apps: Vec<String>,
    pub telemetry: SplitTunnelTelemetry,
}

impl SplitTunnelState {
    pub fn config(&self) -> SplitTunnelConfig {
        SplitTunnelConfig {
            enabled: self.enabled,
            mode: self.mode,
            cidrs: self.cidrs.clone(),
            domains: self.domains.clone(),
            apps: self.apps.clone(),
        }
    }

    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        for &(net, prefix) in &self.parsed_cidrs {
            if ip_matches_cidr(ip, net, prefix) {
                return true;
            }
        }
        false
    }

    /// `self` with the given changes, checked as a whole (#559): nothing is
    /// changed unless the result is valid. Refuses domain and application
    /// rules (never matched) and an enabled include list with no CIDRs,
    /// which would drop every packet. Empty lists clear.
    pub fn with_changes(
        &self,
        enabled: Option<bool>,
        mode: Option<SplitMode>,
        cidrs: Option<Vec<String>>,
        domains: Option<Vec<String>>,
        apps: Option<Vec<String>>,
    ) -> Result<Self, String> {
        if enabled.is_none()
            && mode.is_none()
            && cidrs.is_none()
            && domains.is_none()
            && apps.is_none()
        {
            return Err("nothing to change: give --enable/--disable, --mode or --cidrs".into());
        }
        let mut next = self.clone();
        if let Some(en) = enabled {
            next.enabled = en;
        }
        if let Some(m) = mode {
            next.mode = m;
        }
        if let Some(list) = cidrs {
            next.parsed_cidrs = list
                .iter()
                .map(|c| parse_cidr(c))
                .collect::<Result<_, _>>()?;
            next.cidrs = list;
        }
        if domains.as_ref().is_some_and(|d| !d.is_empty()) {
            return Err(
                "split-tunnel domain rules are not supported yet: yipd does not match \
                 packets by domain; use CIDRs"
                    .into(),
            );
        }
        if apps.as_ref().is_some_and(|a| !a.is_empty()) {
            return Err(
                "split-tunnel application rules are not supported yet: yipd does not \
                 match packets by application; use CIDRs"
                    .into(),
            );
        }
        if let Some(d) = domains {
            next.domains = d;
        }
        if let Some(a) = apps {
            next.apps = a;
        }
        if next.enabled && next.mode == SplitMode::Include && next.parsed_cidrs.is_empty() {
            return Err(
                "split-tunnel include mode with no CIDRs would drop all traffic: \
                 give --cidrs, or use exclude mode"
                    .into(),
            );
        }
        Ok(next)
    }

    /// Whether the rules keep a packet to `ip` out of the tunnel; such a
    /// packet is dropped (#559).
    pub fn should_block(&self, ip: std::net::IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        match self.mode {
            SplitMode::Exclude => self.matches_ip(ip),
            SplitMode::Include => !self.matches_ip(ip),
        }
    }

    pub fn record_blocked(&mut self, bytes: u64) {
        self.telemetry.blocked_packets += 1;
        self.telemetry.blocked_bytes += bytes;
    }

    pub fn record_routed(&mut self, bytes: u64) {
        self.telemetry.overlay_packets += 1;
        self.telemetry.overlay_bytes += bytes;
    }
}

/// Runtime eBPF XDP and zero-copy packet telemetry state (#186).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpState {
    pub interface: Option<String>,
    pub configured_mode: XdpMode,
    pub bound_mode: String,
    pub attached_mode: String,
    pub zero_copy_supported: bool,
    pub prog_id: Option<u32>,
    /// Why nothing is attached, when nothing is (#564).
    pub inactive_reason: Option<String>,
    pub queues_count: usize,
    pub hardware_offload_queues: Vec<u32>,
    pub umem_slabs: usize,
    pub umem_chunk_size: usize,
    pub umem_total_chunks: usize,
    /// `None` ("unknown") while not measured: no AF_XDP data path open, or
    /// a shard's sockets not reported yet (#564).
    pub umem_free_chunks: Option<usize>,
    pub fill_ring_drops: u64,
    pub rx_ring_drops: u64,
    pub tx_ring_drops: u64,
    pub completion_ring_drops: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// AF_XDP data path counters (#531).
    pub path: yip_proto::control::XdpPathCounters,
    /// Why zero-copy is not in use, when it was tried (#545).
    pub zero_copy_refused: Option<String>,
}

impl Default for XdpState {
    fn default() -> Self {
        Self {
            interface: None,
            configured_mode: XdpMode::Auto,
            bound_mode: "fallback-recvmmsg".to_string(),
            attached_mode: "none".to_string(),
            zero_copy_supported: false,
            prog_id: None,
            inactive_reason: None,
            queues_count: 1,
            hardware_offload_queues: Vec::new(),
            umem_slabs: 0,
            #[cfg(unix)]
            umem_chunk_size: yip_io::af_xdp::UMEM_CHUNK_SIZE,
            #[cfg(not(unix))]
            umem_chunk_size: 4096,
            umem_total_chunks: 0,
            umem_free_chunks: None,
            fill_ring_drops: 0,
            rx_ring_drops: 0,
            tx_ring_drops: 0,
            completion_ring_drops: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            path: Default::default(),
            zero_copy_refused: None,
        }
    }
}

impl XdpState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status(&self) -> ControlResponse {
        ControlResponse::XdpStatus {
            ok: true,
            interface: self.interface.clone(),
            mode: self.configured_mode.to_string(),
            bound_mode: self.bound_mode.clone(),
            attached_mode: self.attached_mode.clone(),
            zero_copy_supported: self.zero_copy_supported,
            prog_id: self.prog_id,
            inactive_reason: self.inactive_reason.clone(),
            queues_count: self.queues_count,
            hardware_offload_queues: self.hardware_offload_queues.clone(),
            umem_slabs: self.umem_slabs,
            umem_chunk_size: self.umem_chunk_size,
            umem_total_chunks: self.umem_total_chunks,
            umem_free_chunks: self.umem_free_chunks,
            fill_ring_drops: self.fill_ring_drops,
            rx_ring_drops: self.rx_ring_drops,
            tx_ring_drops: self.tx_ring_drops,
            completion_ring_drops: self.completion_ring_drops,
            rx_packets: self.rx_packets,
            tx_packets: self.tx_packets,
            rx_bytes: self.rx_bytes,
            tx_bytes: self.tx_bytes,
            path: self.path.clone(),
            zero_copy_refused: self.zero_copy_refused.clone(),
        }
    }

    /// `yipctl xdp set` where no runtime switch is wired up (#560, #564):
    /// only a sharded `driver=xdp` daemon can reattach its program
    /// (`PeerManager::set_xdp_switch`), so here the change is refused and
    /// the state left untouched.
    pub fn set_mode(&self, mode_str: &str) -> Result<String, String> {
        let mode: XdpMode = mode_str.parse()?;
        if matches!(mode, XdpMode::Offload) {
            // `xdp_mode=offload` is refused at startup too: no restart advice.
            return Err(
                "xdp mode offload is not supported by any driver; use native, generic or auto"
                    .to_string(),
            );
        }
        Err(format!(
            "xdp mode cannot be changed at runtime here: driver=xdp is not in use; set \
             driver=xdp and xdp_mode={mode} in the config and restart yipd"
        ))
    }
}

/// A request dispatched from a socket client to the main dataplane thread.
pub struct ControlRequest {
    pub cmd: ControlCmd,
    pub responder: Sender<ControlResponse>,
    /// Gone (no strong count) once the client that asked has disconnected:
    /// a ping or trace still in progress is then dropped, freeing its slot
    /// (#558).
    pub client: std::sync::Weak<()>,
}

/// Who may use the control socket, beyond root and the daemon's own user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketAccess {
    /// The control group, whose members may connect (default `yip`).
    pub group: Option<String>,
    /// The socket's mode; default 0660 with the control group, else 0600.
    pub mode: Option<u32>,
}

/// The group whose members may use the control socket by default.
pub const DEFAULT_CONTROL_GROUP: &str = "yip";

impl SocketAccess {
    /// From `YIP_CONTROL_SOCKET_GROUP` (default `yip`) and
    /// `YIP_CONTROL_SOCKET_MODE` (octal).
    pub fn from_env() -> Self {
        let group = std::env::var("YIP_CONTROL_SOCKET_GROUP")
            .unwrap_or_else(|_| DEFAULT_CONTROL_GROUP.to_string());
        let mode = std::env::var("YIP_CONTROL_SOCKET_MODE")
            .ok()
            .and_then(|v| parse_octal_mode(&v));
        Self {
            group: (!group.trim().is_empty()).then(|| group.trim().to_string()),
            mode,
        }
    }
}

/// An octal permission string (`0660`, `0o660`, `660`), at most 0o777.
fn parse_octal_mode(v: &str) -> Option<u32> {
    let digits = v.trim().trim_start_matches("0o");
    u32::from_str_radix(digits, 8).ok().filter(|m| *m <= 0o777)
}

/// Controller handle maintained by the dataplane / tunnel event loop.
pub struct ControlHandle {
    rx: Receiver<ControlRequest>,
    _worker: JoinHandle<()>,
    socket_path: PathBuf,
    metrics: MetricsSlot,
    /// The roles the socket was bound with, resolved.
    roles: std::sync::Arc<Roles>,
    /// And as configured: what a reload compares.
    #[cfg(unix)]
    spec: ControlRolesSpec,
    /// How to resolve a spec the same way.
    access: SocketAccess,
}

#[cfg(windows)]
use windows::TelemetrySource;

/// What the connection threads share to build telemetry frames without
/// the event loop: the daemon's metrics, which it publishes once, and the
/// serialized pieces of the latest frame, built once for every subscriber.
#[cfg(unix)]
#[derive(Default)]
pub struct TelemetrySource {
    metrics: std::sync::RwLock<Option<std::sync::Arc<MetricsRegistry>>>,
    parts: std::sync::Mutex<FrameParts>,
}

/// The serialized pieces of a telemetry frame.
#[cfg(unix)]
#[derive(Default)]
struct FrameParts {
    snapshot_at: Option<Instant>,
    snapshot: std::sync::Arc<str>,
    /// The peer statistics `peers` was built from, and a count of rebuilds.
    peers_of: Option<std::sync::Arc<Vec<PeerStats>>>,
    peers_gen: u64,
    peers: std::sync::Arc<str>,
}

/// How long a serialized snapshot serves every subscriber: half the
/// shortest interval, so each frame still carries fresh counters.
#[cfg(unix)]
const SNAPSHOT_REUSE: Duration = Duration::from_millis(MIN_TELEMETRY_INTERVAL_MS / 2);

#[cfg(unix)]
impl TelemetrySource {
    /// The latest snapshot, the peer statistics and their generation, or
    /// `None` before the event loop has published its metrics.
    fn parts(&self, now: Instant) -> Option<(std::sync::Arc<str>, u64, std::sync::Arc<str>)> {
        let metrics = self.metrics.read().ok()?.clone()?;
        let mut parts = self.parts.lock().unwrap_or_else(|e| e.into_inner());
        let stats = metrics.shared_peer_stats();
        if !parts
            .peers_of
            .as_ref()
            .is_some_and(|old| std::sync::Arc::ptr_eq(old, &stats))
        {
            parts.peers = serde_json::to_string(stats.as_ref()).ok()?.into();
            parts.peers_gen += 1;
            parts.peers_of = Some(stats.clone());
        }
        if parts
            .snapshot_at
            .is_none_or(|at| now.saturating_duration_since(at) >= SNAPSHOT_REUSE)
        {
            parts.snapshot = serde_json::to_string(&metrics.counters_snapshot(&stats))
                .ok()?
                .into();
            parts.snapshot_at = Some(now);
        }
        Some((parts.snapshot.clone(), parts.peers_gen, parts.peers.clone()))
    }
}

type MetricsSlot = std::sync::Arc<TelemetrySource>;

#[cfg(unix)]
use crate::metrics::MetricsRegistry;

impl ControlHandle {
    #[cfg(unix)]
    /// Bind a new UNIX domain socket listener at `path` and spawn the
    /// background listener thread, with access from [`SocketAccess::from_env`].
    pub fn bind(path: impl AsRef<Path>) -> std::io::Result<Self> {
        Self::bind_with(path, &SocketAccess::from_env())
    }

    #[cfg(unix)]
    /// [`bind`](Self::bind) with explicit access settings.
    ///
    /// The socket is chowned to the control group first and only then given
    /// group permissions, so a failed chown never opens it to the daemon's
    /// own group: without the control group it is owner-only (0600). Every
    /// connection is then checked against the peer's credentials too, see
    /// [`may_control`].
    pub fn bind_with(path: impl AsRef<Path>, access: &SocketAccess) -> std::io::Result<Self> {
        Self::bind_with_roles(path, access, &ControlRolesSpec::default())
    }

    #[cfg(unix)]
    /// [`bind`](Self::bind) for a daemon's config: the socket access from
    /// the environment, the roles from `control_read` / `control_operate` /
    /// `control_admin`.
    pub fn bind_configured(
        path: impl AsRef<Path>,
        roles: &ControlRolesSpec,
    ) -> std::io::Result<Self> {
        Self::bind_with_roles(path, &SocketAccess::from_env(), roles)
    }

    /// The config's control socket, if it names one. One from
    /// `--control-default` (the packaged service files) that cannot be
    /// opened is logged and left out, so turning the socket on never stops
    /// the tunnel; one the operator named (`control_socket=`, `--control`)
    /// is an error.
    #[cfg(unix)]
    pub fn open_configured(config: &crate::config::Config) -> std::io::Result<Option<Self>> {
        let Some(path) = &config.control_socket else {
            return Ok(None);
        };
        match Self::bind_configured(path, &config.control_roles) {
            Ok(handle) => Ok(Some(handle)),
            Err(e) if config.control_socket_optional => {
                eprintln!(
                    "yipd: error: cannot open the control socket at {}: {e}; running without \
                     it (yipctl cannot reach this yipd; SIGHUP still reloads)",
                    path.display()
                );
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(unix)]
    /// [`bind_with`](Self::bind_with) and the roles that say who may run
    /// what, see [`ControlRoles`].
    pub fn bind_with_roles(
        path: impl AsRef<Path>,
        access: &SocketAccess,
        roles: &ControlRolesSpec,
    ) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let spec = roles.clone();
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let listener = bind_private(&path)?;
        listener.set_nonblocking(false)?;
        // What was bound, so nothing put in its place (a symlink, another
        // file) is chowned or chmodded below.
        let bound = socket_identity(&path)?;

        let control_gid = access.group.as_deref().and_then(|name| {
            let Some(gid) = lookup_group_gid(name) else {
                eprintln!("yipd: control: no group `{name}`: the socket is for root and the daemon's user only");
                return None;
            };
            match std::os::unix::fs::lchown(&path, None, Some(gid)) {
                Ok(()) => Some(gid),
                Err(e) => {
                    eprintln!(
                        "yipd: control: cannot give the socket to group `{name}` ({e}); \
                         the service needs CAP_CHOWN. It is for root and the daemon's user only"
                    );
                    None
                }
            }
        });
        let (roles, warnings) = ControlRoles::resolve_reporting(roles, access);
        for warning in warnings {
            eprintln!("yipd: control: {warning}");
        }
        let roles = std::sync::Arc::new(roles);
        let listener_roles = roles.clone();
        let mode = match (access.mode, control_gid) {
            (Some(mode), Some(_)) => mode,
            // Without the control group, owner-only whatever was asked.
            (Some(mode), None) => mode & 0o700,
            (None, Some(_)) => 0o660,
            (None, None) => 0o600,
        };
        if socket_identity(&path)? != bound {
            return Err(std::io::Error::other(format!(
                "{} was replaced while yipd set it up",
                path.display()
            )));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;

        let (tx, rx) = channel();
        let socket_path = path.clone();
        let metrics = MetricsSlot::default();
        let listener_metrics = metrics.clone();

        let worker = thread::Builder::new()
            .name("yipd-control".into())
            .spawn(move || {
                run_listener(listener, tx, listener_roles, listener_metrics);
            })?;

        Ok(Self {
            rx,
            _worker: worker,
            socket_path,
            metrics,
            roles,
            spec: spec.clone(),
            access: access.clone(),
        })
    }

    /// Whether `spec` configures other roles than the socket was bound
    /// with; `reload` cannot change them. The entries as configured are
    /// compared, both looked up now: so reordering or repeating them, or
    /// naming a group by its gid, is no change, and neither is a user or
    /// group that appeared or went while yipd runs (the `yip` group, made
    /// after it started), which resolving only the new spec made one.
    pub fn changes_roles(&self, spec: &ControlRolesSpec) -> bool {
        #[cfg(not(unix))]
        {
            Roles::resolve(spec, &self.access) != *self.roles
        }
        #[cfg(unix)]
        {
            fn now(list: &Option<Vec<ControlPrincipal>>) -> Option<Vec<ControlPrincipal>> {
                list.as_ref().map(|l| {
                    l.iter()
                        .map(|p| match p {
                            ControlPrincipal::User(n) => {
                                lookup_user_uid(n).map_or_else(|| p.clone(), ControlPrincipal::Uid)
                            }
                            ControlPrincipal::Group(n) => {
                                lookup_group_gid(n).map_or_else(|| p.clone(), ControlPrincipal::Gid)
                            }
                            _ => p.clone(),
                        })
                        .collect()
                })
            }
            let same = |a: &Option<Vec<ControlPrincipal>>, b: &Option<Vec<ControlPrincipal>>| match (
                now(a),
                now(b),
            ) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.iter().all(|p| b.contains(p)) && b.iter().all(|p| a.contains(p))
                }
                _ => false,
            };
            !(same(&self.spec.read, &spec.read)
                && same(&self.spec.operate, &spec.operate)
                && same(&self.spec.admin, &spec.admin))
        }
    }

    /// Whether `spec`, looked up now, names other users or groups than the
    /// socket was bound with: a group created, or given another gid, since
    /// the start. The socket keeps the start's until a restart.
    pub fn resolves_differently(&self, spec: &ControlRolesSpec) -> bool {
        Roles::resolve(spec, &self.access) != *self.roles
    }

    /// Tests: the socket as if, at the start, its roles had resolved as
    /// `spec` does now (a name since moved to another uid, say).
    #[cfg(test)]
    pub(crate) fn resolved_at_start_as(mut self, spec: &ControlRolesSpec) -> Self {
        self.roles = std::sync::Arc::new(ControlRoles::resolve(spec, &self.access));
        self
    }

    /// Try to receive the next pending control request without blocking.
    pub fn try_recv(&self) -> Result<ControlRequest, TryRecvError> {
        self.rx.try_recv()
    }
}

#[cfg(unix)]
impl ControlHandle {
    /// Let the connection threads see `pm`'s metrics: a read lock and a
    /// pointer compare each tick, a write only when the registry changes
    /// (once, or after `set_metrics`).
    pub(crate) fn publish_metrics(&self, pm: &PeerManager) {
        let current = pm.metrics();
        let same = self.metrics.metrics.read().is_ok_and(|slot| {
            slot.as_ref()
                .is_some_and(|m| std::sync::Arc::ptr_eq(m, &current))
        });
        if !same {
            if let Ok(mut slot) = self.metrics.metrics.write() {
                *slot = Some(current);
            }
        }
    }
}

#[cfg(windows)]
impl ControlHandle {
    pub(crate) fn publish_metrics(&self, _pm: &PeerManager) {}
}

#[cfg(unix)]
impl Drop for ControlHandle {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
/// Bind a Unix socket at `path` that is owner-only (0600) from the moment it
/// appears there, without touching the process umask (which other threads
/// share). It is bound inside a fresh 0700 directory next to `path`, so no
/// other user can reach it while it still has its default mode, then
/// chmodded and renamed into place; the rename is atomic.
fn bind_private(path: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::FileTypeExt;
    // Only a stale socket may be replaced: never a live one (another yipd
    // serves it), a file, a symlink (even a dangling one) or a directory
    // somebody put there.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(path) {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!(
                        "control socket {} is served by another process (another yipd?); \
                         not taking it over",
                        path.display()
                    ),
                ));
            }
            // Only a refused connection says nobody listens; any other
            // error (EACCES) leaves that open.
            Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => std::fs::remove_file(path)?,
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "control socket {} may be in use ({e}); not replacing it",
                        path.display()
                    ),
                ));
            }
        },
        Ok(_) => {
            return Err(std::io::Error::other(format!(
                "control socket path {} exists and is not a socket; not replacing it",
                path.display()
            )))
        }
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    bind_via_private_dir(path, &mut random_dir_name)
}

#[cfg(unix)]
/// A fresh name for the temporary directory: `.yc` and 64 random bits.
fn random_dir_name() -> std::io::Result<String> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("os rng: {e}")))?;
    Ok(format!(".yc{:016x}", u64::from_le_bytes(rnd)))
}

#[cfg(unix)]
/// The bind itself, see [`bind_private`]: the temporary directory is
/// `.yc` and 16 hex digits, the socket in it `s`.
fn bind_via_private_dir(
    path: &Path,
    next_name: &mut dyn FnMut() -> std::io::Result<String>,
) -> std::io::Result<UnixListener> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    /// `sun_path` is 108 bytes, with the terminating NUL.
    const SUN_PATH_MAX: usize = 107;
    // Empty for a bare file name, which joins to a relative path.
    let parent = path.parent().unwrap_or(Path::new(""));
    if path.file_name().is_none() {
        return Err(std::io::Error::other(format!(
            "control socket path {} has no file name",
            path.display()
        )));
    }
    let mut created = None;
    for _ in 0..8 {
        let dir = parent.join(next_name()?);
        let tmp = dir.join("s");
        if tmp.as_os_str().as_bytes().len() > SUN_PATH_MAX {
            return Err(std::io::Error::other(format!(
                "control socket path too long (temporary bind path {} is {} bytes, limit {SUN_PATH_MAX})",
                tmp.display(),
                tmp.as_os_str().as_bytes().len()
            )));
        }
        // The mode is subject to the umask, which only ever removes bits,
        // so set it outright afterwards.
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                created = Some((dir, tmp));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (dir, tmp) = created.ok_or_else(|| {
        std::io::Error::other("could not create a private directory for the control socket")
    })?;
    let result = (|| {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let listener = UnixListener::bind(&tmp)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, path)?;
        Ok(listener)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[cfg(unix)]
/// The device and inode of the socket at `path`, without following a
/// symlink; an error if it is not a socket.
fn socket_identity(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(std::io::Error::other(format!(
            "{} is not the socket yipd bound",
            path.display()
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

/// The gid of group `group_name`, through the system's group database.
#[cfg(unix)]
pub(crate) fn lookup_group_gid(group_name: &str) -> Option<u32> {
    yip_io::group_gid(group_name)
}

/// Maximum concurrent active control client connections.
pub const MAX_CONCURRENT_CLIENTS: usize = 64;

/// Maximum allowable size for a single control command request line (64 KiB).
pub const MAX_REQUEST_LINE_BYTES: usize = 65536;

/// Default socket read/write timeout for control connections.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

static ACTIVE_CLIENTS: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
/// The users and groups holding one control tier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Principals {
    pub uids: Vec<u32>,
    pub gids: Vec<u32>,
}

#[cfg(unix)]
impl Principals {
    /// Whether `cred` is one of these users or in one of these groups,
    /// primary or supplementary.
    pub fn admits(&self, cred: &yip_io::PeerCred) -> bool {
        self.uids.contains(&cred.uid) || self.gids.iter().any(|gid| cred.in_group(*gid))
    }

    /// Look the names up. A name that does not exist is left out, and
    /// returned.
    fn resolve(list: &[ControlPrincipal]) -> (Self, Vec<&ControlPrincipal>) {
        let mut out = Self::default();
        let mut missing = Vec::new();
        for p in list {
            let found = match p {
                ControlPrincipal::Uid(uid) => {
                    out.uids.push(*uid);
                    true
                }
                ControlPrincipal::Gid(gid) => {
                    out.gids.push(*gid);
                    true
                }
                ControlPrincipal::User(name) => {
                    lookup_user_uid(name).map(|u| out.uids.push(u)).is_some()
                }
                ControlPrincipal::Group(name) => {
                    lookup_group_gid(name).map(|g| out.gids.push(g)).is_some()
                }
            };
            if !found {
                missing.push(p);
            }
        }
        for ids in [&mut out.uids, &mut out.gids] {
            ids.sort_unstable();
            ids.dedup();
        }
        (out, missing)
    }
}

/// What a connected peer may do: run commands up to `tier`, and, as root or
/// the daemon's own user (`owner`), name files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub tier: ControlTier,
    pub owner: bool,
}

#[cfg(unix)]
/// Who holds each control tier. Root and the daemon's own user hold all
/// three; a higher tier includes the lower ones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlRoles {
    pub read: Principals,
    pub operate: Principals,
    pub admin: Principals,
}

/// The group whose members may operate the daemon by default.
pub const DEFAULT_OPERATOR_GROUP: &str = "yip-operators";

#[cfg(unix)]
impl ControlRoles {
    /// The roles in `spec`, with its defaults: the control group (`yip`)
    /// reads, `yip-operators` operates, nobody else administers.
    pub fn resolve(spec: &ControlRolesSpec, access: &SocketAccess) -> Self {
        Self::resolve_reporting(spec, access).0
    }

    /// [`resolve`](Self::resolve), and a warning for each configured name
    /// that does not exist (a missing default group is not worth one).
    pub fn resolve_reporting(
        spec: &ControlRolesSpec,
        access: &SocketAccess,
    ) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let default_read: Vec<_> = access
            .group
            .iter()
            .cloned()
            .map(ControlPrincipal::Group)
            .collect();
        let default_operate = vec![ControlPrincipal::Group(DEFAULT_OPERATOR_GROUP.into())];
        let mut tier = |list: &Option<Vec<ControlPrincipal>>,
                        default: &[ControlPrincipal],
                        t: ControlTier| match list {
            Some(list) => {
                let (found, missing) = Principals::resolve(list);
                warnings.extend(missing.into_iter().map(|p| {
                    format!(
                        "`control_{}` names {p:?}, which does not exist; skipped",
                        t.name()
                    )
                }));
                found
            }
            None => Principals::resolve(default).0,
        };
        let roles = Self {
            read: tier(&spec.read, &default_read, ControlTier::Read),
            operate: tier(&spec.operate, &default_operate, ControlTier::Operate),
            admin: tier(&spec.admin, &[], ControlTier::Admin),
        };
        (roles, warnings)
    }

    /// What `cred` may do, or `None` if it may not use the socket at all.
    /// Unknown credentials get nothing.
    pub fn grant(&self, cred: Option<&yip_io::PeerCred>, daemon_uid: u32) -> Option<Grant> {
        let cred = cred?;
        let owner = cred.uid == 0 || cred.uid == daemon_uid;
        let tier = if owner || self.admin.admits(cred) {
            ControlTier::Admin
        } else if self.operate.admits(cred) {
            ControlTier::Operate
        } else if self.read.admits(cred) {
            ControlTier::Read
        } else {
            return None;
        };
        Some(Grant { tier, owner })
    }
}

#[cfg(unix)]
/// The uid of user `name`, through the system's user database.
fn lookup_user_uid(name: &str) -> Option<u32> {
    yip_io::user_uid(name)
}

/// The command's wire name (`add_peer`, ...), for messages.
fn command_name(cmd: &ControlCmd) -> String {
    serde_json::to_value(cmd)
        .ok()
        .and_then(|v| v.get("cmd")?.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Whether `cmd` names a file, which the daemon would open with its own
/// rights: only root and the daemon's own user may do that.
/// On Windows a `:` makes one too (`C:curl.exe` is relative to drive C's
/// current directory); elsewhere it can be part of a process name.
fn names_a_file(cmd: &ControlCmd) -> bool {
    match cmd {
        ControlCmd::Reload { path } => path.is_some(),
        ControlCmd::SetSplitTunnelConfig {
            apps: Some(apps), ..
        } => apps
            .iter()
            .any(|a| a.contains('/') || a.contains('\\') || (cfg!(windows) && a.contains(':'))),
        _ => false,
    }
}

#[cfg(unix)]
/// Background thread loop accepting connections and servicing client requests.
fn run_listener(
    listener: UnixListener,
    req_tx: Sender<ControlRequest>,
    roles: std::sync::Arc<ControlRoles>,
    metrics: MetricsSlot,
) {
    let daemon_uid = yip_io::get_current_uid();
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            break;
        };
        // Credentials are read on Linux only; elsewhere every peer is refused.
        #[cfg(target_os = "linux")]
        let cred = yip_io::get_unix_peer_cred(&stream).ok();
        #[cfg(not(target_os = "linux"))]
        let cred: Option<yip_io::PeerCred> = None;
        let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));
        let Some(grant) = roles.grant(cred.as_ref(), daemon_uid) else {
            let mut writer = stream;
            let _ = send_response(&mut writer, &no_role_response());
            continue;
        };
        let uid = cred.as_ref().map_or(0, |c| c.uid);

        let Some(slot) = ClientSlot::take(uid, grant) else {
            let mut writer = stream;
            let _ = send_response(&mut writer, &busy_response());
            continue;
        };

        let tx = req_tx.clone();
        let metrics = metrics.clone();
        thread::spawn(move || {
            let _slot = slot;
            handle_client(stream, tx, grant, metrics);
        });
    }
}

/// The answer to a client no control role includes, before it is dropped.
fn no_role_response() -> ControlResponse {
    ControlResponse::err_with(
        ErrorCode::Forbidden,
        "permission denied: no control role (control_read, control_operate, control_admin) includes you",
    )
}

/// The answer to a client over the connection limits, before it is dropped.
fn busy_response() -> ControlResponse {
    ControlResponse::err_with(
        ErrorCode::Busy,
        "server busy: max concurrent control clients exceeded",
    )
}

/// Connection slots kept for root and the daemon's own user, so other
/// users holding every other slot cannot lock them out.
pub const RESERVED_OWNER_CLIENTS: usize = 8;

/// Further slots kept for the operate and admin roles, so read-only
/// subscribers cannot lock them out.
pub const RESERVED_OPERATOR_CLIENTS: usize = 8;

/// The most connections one user other than root or the daemon's own may
/// hold at once.
pub const MAX_CLIENTS_PER_UID: usize = 16;

/// Connections held per uid (not counting root and the daemon's user).
static CLIENTS_BY_UID: std::sync::Mutex<std::collections::BTreeMap<u32, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Whether one more connection fits for a peer granted `grant`: `active`
/// connections in all, `mine` of them this user's.
fn may_open(active: usize, mine: usize, grant: Grant) -> bool {
    if grant.owner {
        return active < MAX_CONCURRENT_CLIENTS;
    }
    let kept = match grant.tier {
        ControlTier::Read => RESERVED_OWNER_CLIENTS + RESERVED_OPERATOR_CLIENTS,
        ControlTier::Operate | ControlTier::Admin => RESERVED_OWNER_CLIENTS,
    };
    active < MAX_CONCURRENT_CLIENTS - kept && mine < MAX_CLIENTS_PER_UID
}

/// A held connection slot, given back when dropped.
struct ClientSlot {
    /// The uid it counts against; `None` for root and the daemon's user.
    uid: Option<u32>,
}

impl ClientSlot {
    fn take(uid: u32, grant: Grant) -> Option<Self> {
        let counted = (!grant.owner).then_some(uid);
        let mut by_uid = CLIENTS_BY_UID.lock().unwrap_or_else(|e| e.into_inner());
        let mine = counted.map_or(0, |u| by_uid.get(&u).copied().unwrap_or(0));
        if !may_open(ACTIVE_CLIENTS.load(Ordering::SeqCst), mine, grant) {
            return None;
        }
        ACTIVE_CLIENTS.fetch_add(1, Ordering::SeqCst);
        if let Some(u) = counted {
            *by_uid.entry(u).or_insert(0) += 1;
        }
        Some(Self { uid: counted })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut by_uid = CLIENTS_BY_UID.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = self.uid {
            if let Some(n) = by_uid.get_mut(&u) {
                *n -= 1;
                if *n == 0 {
                    by_uid.remove(&u);
                }
            }
        }
        ACTIVE_CLIENTS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Read newline-delimited JSON commands from a client connection and write
/// responses. A connection starts at protocol version 0 (unversioned) and
/// moves to the version a `hello` settles on; it can say `hello` again.
fn handle_client<S: ControlStream>(
    stream: S,
    req_tx: Sender<ControlRequest>,
    grant: Grant,
    metrics: MetricsSlot,
) {
    let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));

    let mut reader = match stream.try_clone() {
        Ok(clone) => BufReader::new(clone),
        Err(_) => {
            let mut stream = stream;
            stream.finish();
            return;
        }
    };
    let mut writer = stream;

    let mut session = Session {
        version: 0,
        grant,
        subscription: None,
        metrics,
    };
    // Bytes of the request being read; kept across read timeouts, which a
    // subscription uses to wake for its next frame.
    let mut line: Vec<u8> = Vec::new();
    loop {
        let wait = session.subscription.as_ref().map_or(CLIENT_TIMEOUT, |s| {
            s.next
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        });
        let _ = reader.get_ref().set_read_timeout(Some(wait));
        let room = (MAX_REQUEST_LINE_BYTES + 1).saturating_sub(line.len());
        let read = (&mut reader)
            .take(u64::try_from(room).unwrap_or(u64::MAX))
            .read_until(b'\n', &mut line);
        // At EOF a request held from before a wake-up is still answered;
        // then the connection ends.
        let (got_line, eof) = match read {
            Ok(0) => (!line.is_empty(), true),
            Ok(_) => (true, false),
            Err(e)
                if session.subscription.is_some()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                (false, false)
            }
            Err(_) => break,
        };
        if line.len() > MAX_REQUEST_LINE_BYTES {
            let _ = send_response(
                &mut writer,
                &ControlResponse::err_with(
                    ErrorCode::PayloadTooLarge,
                    "request payload exceeds maximum size limit (64 KiB)",
                ),
            );
            break;
        }
        if got_line {
            let request = std::mem::take(&mut line);
            let resp = match std::str::from_utf8(&request) {
                Err(_) => Some(ControlResponse::err_with(
                    ErrorCode::InvalidRequest,
                    "a request is UTF-8 JSON",
                )),
                Ok(text) if text.trim().is_empty() => None,
                Ok(text) => match session.answer(text.trim(), &req_tx, &writer) {
                    Ok(resp) => Some(resp),
                    Err((code, msg)) => {
                        let _ = send_response(&mut writer, &ControlResponse::err_with(code, msg));
                        break;
                    }
                },
            };
            if let Some(resp) = resp {
                if send_response(&mut writer, &resp).is_err() {
                    break;
                }
            }
        }
        if eof {
            break;
        }
        if let Some(frame) = session.frame_if_due(Instant::now()) {
            if frame
                .write_to(&mut writer)
                .and_then(|()| writer.flush())
                .is_err()
            {
                break;
            }
        }
    }
    // The writer is the last end now: let it see the last reply out.
    drop(reader);
    writer.finish();
}

/// One connection's protocol state.
struct Session {
    /// The negotiated protocol version; 0 until a `hello`.
    version: u32,
    /// What the peer may run.
    grant: Grant,
    /// Where telemetry frames come from.
    metrics: MetricsSlot,
    subscription: Option<Subscription>,
}

/// A telemetry stream: a frame every `interval`, the next one at `next`.
struct Subscription {
    interval: Duration,
    peers: bool,
    next: Instant,
    seq: u64,
    /// The generation of the peer statistics last sent, see [`FrameParts`].
    peers_gen: Option<u64>,
}

impl Session {
    /// Answer one request. `Err` is a refusal after which the connection
    /// closes (the event loop is gone).
    fn answer<S: ControlStream>(
        &mut self,
        line: &str,
        req_tx: &Sender<ControlRequest>,
        client: &S,
    ) -> Result<ControlResponse, Refusal> {
        let refused = |(code, msg): Refusal| ControlResponse::err_with(code, msg);
        let cmd = match parse_command(line) {
            Ok(cmd) => cmd,
            Err(refusal) => return Ok(refused(refusal)),
        };
        Ok(match cmd {
            ControlCmd::Hello {
                min_version,
                max_version,
            } => {
                let client = VersionRange {
                    min_version,
                    max_version,
                };
                match VersionRange::SUPPORTED.negotiate(client) {
                    Some(v) => {
                        self.version = v;
                        ControlResponse::Hello {
                            ok: true,
                            protocol_version: v,
                            supported: VersionRange::SUPPORTED,
                        }
                    }
                    None => ControlResponse::unsupported_version(client),
                }
            }
            ControlCmd::Subscribe { interval_ms, peers } => {
                match self.subscribe(interval_ms, peers) {
                    Ok(()) => ControlResponse::Ack {
                        ok: true,
                        message: format!("subscribed: a telemetry frame every {interval_ms} ms"),
                    },
                    Err(refusal) => refused(refusal),
                }
            }
            ControlCmd::Unsubscribe => {
                self.subscription = None;
                ControlResponse::Ack {
                    ok: true,
                    message: "unsubscribed".into(),
                }
            }
            cmd => match admit(&cmd, self.grant, self.version) {
                Err(refusal) => refused(refusal),
                Ok(note) => {
                    if let Some(note) = note {
                        eprintln!("yipd: control: {note}");
                    }
                    run_on_event_loop(req_tx, cmd, client)?
                }
            },
        })
    }

    /// Start (or retime) the telemetry stream; the first frame is due now.
    fn subscribe(&mut self, interval_ms: u64, peers: bool) -> Result<(), Refusal> {
        if self.version < 1 {
            return Err((
                ErrorCode::UnsupportedVersion,
                "`subscribe` needs protocol version 1: send `hello` first".into(),
            ));
        }
        if !(MIN_TELEMETRY_INTERVAL_MS..=MAX_TELEMETRY_INTERVAL_MS).contains(&interval_ms) {
            return Err((
                ErrorCode::InvalidRequest,
                format!(
                    "`interval_ms` must be {MIN_TELEMETRY_INTERVAL_MS}..={MAX_TELEMETRY_INTERVAL_MS}"
                ),
            ));
        }
        self.subscription = Some(Subscription {
            interval: Duration::from_millis(interval_ms),
            peers,
            next: Instant::now(),
            seq: 0,
            peers_gen: None,
        });
        Ok(())
    }

    /// The next telemetry frame as a JSON line, if one is due at `now`. A
    /// frame sent late does not bring on a burst: the next is an interval
    /// after `now`. Its pieces are shared by every subscriber (see
    /// [`TelemetrySource`]); `peers` goes out only when the daemon has
    /// refreshed it since this subscriber's last frame. `None` until the
    /// event loop has run.
    fn frame_if_due(&mut self, now: Instant) -> Option<Frame> {
        let sub = self.subscription.as_mut()?;
        if now < sub.next {
            return None;
        }
        sub.next = (sub.next + sub.interval).max(now + sub.interval / 2);
        let (snapshot, peers_gen, peers) = self.metrics.parts(now)?;
        let send_peers = sub.peers && sub.peers_gen != Some(peers_gen);
        if send_peers {
            sub.peers_gen = Some(peers_gen);
        }
        let frame = Frame {
            head: format!(r#"{{"ok":true,"telemetry":{{"seq":{},"snapshot":"#, sub.seq),
            snapshot,
            peers: send_peers.then_some(peers),
        };
        sub.seq += 1;
        Some(frame)
    }
}

/// One telemetry frame, as its pieces: the shared snapshot and peers are
/// written from where they are, not copied per subscriber.
struct Frame {
    head: String,
    snapshot: std::sync::Arc<str>,
    peers: Option<std::sync::Arc<str>>,
}

impl Frame {
    fn slices(&self) -> Vec<std::io::IoSlice<'_>> {
        use std::io::IoSlice;
        let mut out = vec![
            IoSlice::new(self.head.as_bytes()),
            IoSlice::new(self.snapshot.as_bytes()),
        ];
        if let Some(peers) = &self.peers {
            out.push(IoSlice::new(br#","peers":"#));
            out.push(IoSlice::new(peers.as_bytes()));
        }
        out.push(IoSlice::new(b"}}\n"));
        out
    }

    /// Write the whole frame with as few calls as the socket allows.
    fn write_to(&self, w: &mut impl Write) -> std::io::Result<()> {
        let mut slices = self.slices();
        let mut rest = &mut slices[..];
        while !rest.is_empty() {
            match w.write_vectored(rest) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => std::io::IoSlice::advance_slices(&mut rest, n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn bytes(&self) -> Vec<u8> {
        self.slices().iter().flat_map(|s| s.to_vec()).collect()
    }
}

/// Why a request was refused: the error code and a message for people.
type Refusal = (ErrorCode, String);

/// Decode one request line, telling a malformed request from an unknown
/// command.
fn parse_command(line: &str) -> Result<ControlCmd, Refusal> {
    let value: serde_json::Value = serde_json::from_str(line)
        .map_err(|e| (ErrorCode::InvalidRequest, format!("invalid JSON: {e}")))?;
    let Some(name) = value.get("cmd").and_then(serde_json::Value::as_str) else {
        return Err((
            ErrorCode::InvalidRequest,
            "a request is a JSON object with a string `cmd`".into(),
        ));
    };
    if !yip_proto::control::COMMAND_NAMES.contains(&name) {
        return Err((
            ErrorCode::UnknownCommand,
            format!("unknown command `{name}`"),
        ));
    }
    let name = name.to_string();
    serde_json::from_value(value)
        .map_err(|e| (ErrorCode::InvalidRequest, format!("invalid `{name}`: {e}")))
}

/// Whether a peer granted `grant`, on protocol `version`, may run `cmd`:
/// its role must cover the command, only root and the daemon's user name
/// files, and from version 1 no field is a path. `Ok(Some(note))` runs it
/// with a deprecation note for the log.
fn admit(cmd: &ControlCmd, grant: Grant, version: u32) -> Result<Option<&'static str>, Refusal> {
    if cmd.tier() > grant.tier {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "permission denied: `{}` needs the {} role; you have {}",
                command_name(cmd),
                cmd.tier().name(),
                grant.tier.name()
            ),
        ));
    }
    if names_a_file(cmd) && !grant.owner {
        return Err((
            ErrorCode::Forbidden,
            "permission denied: only root and the daemon's user may name files".into(),
        ));
    }
    check_fields(cmd, version)
}

/// The version-dependent field rules, see [`admit`].
fn check_fields(cmd: &ControlCmd, version: u32) -> Result<Option<&'static str>, Refusal> {
    let refuse = |msg: &str| Err((ErrorCode::FieldNotAllowed, msg.to_string()));
    match cmd {
        ControlCmd::Reload { path: Some(_) } if version >= 1 => refuse(
            "`reload` takes no `path` from protocol version 1: the daemon re-reads its own config",
        ),
        ControlCmd::Reload { path: Some(_) } => Ok(Some(
            "`reload` with a `path` is deprecated and goes away with protocol version 0",
        )),
        ControlCmd::SetSplitTunnelConfig {
            apps: Some(apps), ..
        } if version >= 1 && apps.iter().any(|a| a.contains('/') || a.contains('\\')) => {
            refuse("split-tunnel `apps` are application names, not paths")
        }
        _ => Ok(None),
    }
}

/// Hand `cmd` to the event loop and wait for its response. `Err` is a
/// response after which the connection should close. If `client` hangs up
/// meanwhile (a ping cancelled with Ctrl-C), stop waiting: the event loop
/// then drops the request (#558).
fn run_on_event_loop<S: ControlStream>(
    req_tx: &Sender<ControlRequest>,
    cmd: ControlCmd,
    client: &S,
) -> Result<ControlResponse, Refusal> {
    let (resp_tx, resp_rx) = channel();
    let alive = std::sync::Arc::new(());
    let req = ControlRequest {
        cmd,
        responder: resp_tx,
        client: std::sync::Arc::downgrade(&alive),
    };
    if req_tx.send(req).is_err() {
        return Err((ErrorCode::ShuttingDown, "server shutting down".into()));
    }
    loop {
        match resp_rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(resp) => return Ok(resp),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if client.peer_hung_up() {
                    drop(alive);
                    return Err((ErrorCode::ShuttingDown, "client went away".into()));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err((
                    ErrorCode::ShuttingDown,
                    "request dropped by event loop".into(),
                ))
            }
        }
    }
}

fn send_response(writer: &mut impl Write, resp: &ControlResponse) -> std::io::Result<()> {
    let mut json = serde_json::to_string(resp).map_err(|e| std::io::Error::other(e.to_string()))?;
    json.push('\n');
    writer.write_all(json.as_bytes())?;
    writer.flush()
}

/// Synchronously process a command against `PeerManager`.
pub fn dispatch_cmd(
    pm: &mut PeerManager,
    cmd: ControlCmd,
    device_name: &str,
    start_time: Instant,
) -> ControlResponse {
    match cmd {
        // Answered by the connection handler, which owns the version.
        ControlCmd::Hello { .. } | ControlCmd::Subscribe { .. } | ControlCmd::Unsubscribe => {
            ControlResponse::err_with(
                ErrorCode::InvalidRequest,
                "answered by the connection, not the event loop",
            )
        }
        ControlCmd::Status => {
            let spsc_drops =
                crate::sharding::SPSC_QUEUE_DROPS.load(std::sync::atomic::Ordering::Relaxed);
            ControlResponse::Status {
                ok: true,
                version: env!("CARGO_PKG_VERSION").into(),
                node_addr: pm.local_addr().to_string(),
                device: device_name.into(),
                public_key: pm.local_pub_hex(),
                listen_port: pm.listen_port(),
                network_id: pm.network_id_hex(),
                peers_count: pm.peer_count(),
                uptime_secs: start_time.elapsed().as_secs(),
                ca_status: Some(
                    if pm.membership().is_some() {
                        "Enforced (CA-signed membership certificates)"
                    } else {
                        "Off (no membership directory; peers by static key)"
                    }
                    .into(),
                ),
                spsc_queue_drops: spsc_drops,
                mesh_ipv4: pm.local_ipv4().map(|(ip, prefix)| format!("{ip}/{prefix}")),
                relays: pm.relay_status(),
                netmap_key: pm.netmap_key_status(),
                nat: Some(Box::new(pm.nat_status())).filter(|n| n.state != "unavailable"),
                exits: pm.exits(),
                routes_not_installed: pm.routes_not_installed(),
                route_warnings: pm.route_warnings(),
                device_name: pm.resolved_local_device_name(),
                network_name: Some(pm.network_name().to_string()),
                dns_suffix: Some(pm.dns_suffix().to_string()),
                dns_enabled: Some(pm.dns_handle().is_some()),
                // A handle exists also when binding the address failed.
                dns_served: Some(
                    pm.dns_handle()
                        .is_some_and(|h| h.actual_listen_addr().is_some()),
                ),
            }
        }
        ControlCmd::GetNatStatus => ControlResponse::NatStatus {
            ok: true,
            nat: pm.nat_status(),
        },
        ControlCmd::ListPeers => {
            // The control socket is served by shard 0 (the only shard when
            // not sharded), which holds only its share of each peer's
            // traffic: merge in the other shards' reports (#514).
            let peers = pm.metrics().merged_peer_stats(0, pm.peer_stats());
            ControlResponse::ListPeers { ok: true, peers }
        }
        ControlCmd::AddPeer {
            public_key,
            endpoint,
            transport,
            alias,
            pq_public_key,
        } => {
            let pk = match crate::config::hex_to_32(&public_key) {
                Ok(k) => k,
                Err(_) => {
                    return ControlResponse::err(
                        "invalid public_key hex (must be 64 hex characters)",
                    );
                }
            };
            let ep: Option<SocketAddr> = match endpoint {
                Some(s) => match s.parse() {
                    Ok(a) => Some(a),
                    Err(_) => {
                        return ControlResponse::err("invalid endpoint socket address");
                    }
                },
                None => None,
            };
            let normalized_alias = match alias.as_deref().map(str::trim) {
                Some(s) if !s.is_empty() => Some(s.to_string()),
                _ => None,
            };
            let parsed_pq_pk = match pq_public_key {
                Some(ref s) => match crate::config::hex_decode_vec(s.trim()) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => {
                        return ControlResponse::err("invalid pq_public_key hex");
                    }
                },
                None => None,
            };
            let cfg = PeerConfig {
                public_key: pk,
                endpoint: ep,
                alias: normalized_alias,
                kem: None,
                pq_public_key: parsed_pq_pk,
            };
            // A transport is refused before anything is added (#560).
            match pm.add_peer_with_transport(cfg, transport) {
                Ok(()) => {
                    // Operator-owned: the controller never takes it over.
                    pm.mark_operator_peer(pk);
                    pm.sync_kernel_routes();
                    ControlResponse::Ack {
                        ok: true,
                        message: "peer added".into(),
                    }
                }
                Err(e) => ControlResponse::err(e),
            }
        }
        ControlCmd::RemovePeer { public_key } => {
            let pk = match crate::config::hex_to_32(&public_key) {
                Ok(k) => k,
                Err(_) => {
                    if let Some(idx) = pm.find_peer_by_alias(&public_key) {
                        pm.peer_pubkey(idx).expect("peer exists")
                    } else {
                        return ControlResponse::err(
                            "invalid public_key hex or unknown peer alias",
                        );
                    }
                }
            };
            match pm.remove_peer(&pk) {
                Ok(()) => {
                    pm.sync_kernel_routes();
                    ControlResponse::Ack {
                        ok: true,
                        message: "peer removed".into(),
                    }
                }
                Err(e) => ControlResponse::err(e),
            }
        }
        // Only ever changed a status label (#560): refused, after saying
        // whether the peer exists at all.
        ControlCmd::SetTransport { public_key, .. } => {
            let known = match crate::config::hex_to_32(&public_key) {
                Ok(pk) => pm.peer_stats().iter().any(|p| p.public_key == pk),
                Err(_) => pm.find_peer_by_alias(&public_key).is_some(),
            };
            if known {
                ControlResponse::err(crate::peer_manager::PER_PEER_TRANSPORT_UNSUPPORTED)
            } else {
                ControlResponse::err(format!("unknown peer: {public_key}"))
            }
        }
        ControlCmd::CertStatus => {
            let Some(m) = pm.membership() else {
                return ControlResponse::err("membership directory is not enabled");
            };
            let cert = m.own_cert();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let ttl_remaining = cert.not_after.saturating_sub(now);
            let total_ttl = cert.not_after.saturating_sub(cert.not_before);
            let renewal_threshold = (total_ttl * 7) / 10;
            let (renewal_in_progress, renewals, last_renewal_error, cert_save_error) =
                pm.cert_renewal_status();
            ControlResponse::CertStatus {
                ok: true,
                not_before: cert.not_before,
                not_after: cert.not_after,
                ttl_remaining_secs: ttl_remaining,
                renewal_threshold_secs: renewal_threshold,
                is_threshold_ca: pm.threshold_ca_server.is_some(),
                renewal_in_progress,
                renewals,
                last_renewal_error,
                cert_save_error,
            }
        }
        // Starts a renewal and answers at once (#422): the CA round trip
        // runs off the data-plane thread. `yipd cert renew` then follows
        // it through `CertStatus`.
        ControlCmd::CertRenew => match pm.start_cert_renewal() {
            Ok(()) => ControlResponse::CertRenew {
                ok: true,
                renewed: false,
                message: "certificate renewal started".into(),
                new_not_after: None,
            },
            Err(e) => ControlResponse::err(format!("certificate renewal not started: {e}")),
        },
        ControlCmd::GetFecStatus => {
            // Every shard's counters, not only this one's (#559).
            let (
                total_symbols_tx,
                recovered_symbols_rx,
                unrecoverable_burst_drops,
                loss_recovery_rate_pct,
            ) = pm.fec_status();
            let cfg = pm.fec_config();
            ControlResponse::FecStatus {
                ok: true,
                preset: cfg.preset.to_string(),
                redundancy_pct: cfg.redundancy_pct,
                total_symbols_tx,
                recovered_symbols_rx,
                unrecoverable_burst_drops,
                loss_recovery_rate_pct,
                adaptive: Some(pm.fec_adaptive_status()),
            }
        }
        ControlCmd::SetFecConfig {
            preset,
            redundancy_pct,
            data_shards,
            parity_shards,
        } => {
            // #560: the codec sizes each block from the object it carries;
            // a fixed k or m was echoed back but never applied.
            if data_shards.is_some() || parity_shards.is_some() {
                return ControlResponse::err(
                    "FEC data/parity shard counts (k, m) are not configurable: the codec \
                     sizes each block itself; set the parity share with redundancy_pct",
                );
            }
            let preset = match preset.map(|p| p.parse::<FecPreset>()).transpose() {
                Ok(p) => p,
                Err(e) => return ControlResponse::err(e),
            };
            // #560: applied as asked, or refused with the reason.
            let current = match FecConfig::from_request(preset, redundancy_pct) {
                Ok(c) => c,
                Err(e) => {
                    return ControlResponse::err(format!("FEC configuration not changed: {e}"))
                }
            };

            pm.set_fec_config(current);

            ControlResponse::Ack {
                ok: true,
                message: format!(
                    "FEC configuration updated: preset={}, redundancy={}",
                    current.preset,
                    fec_redundancy_label(&current),
                ),
            }
        }
        ControlCmd::GetDaitaStatus => {
            let (cfg, stats, ratio) = pm.daita_status();
            ControlResponse::DaitaStatus {
                ok: true,
                preset: defense_preset_name(cfg.preset).to_string(),
                buckets: cfg.buckets,
                cover_interval_ms: cfg.cover_interval_ms,
                cover_burst_max: cfg.cover_burst_max,
                jitter_max_ms: cfg.jitter_max_ms,
                authentic_bytes_tx: stats.authentic_bytes_tx,
                padding_bytes_tx: stats.padding_bytes_tx,
                decoy_packets_tx: stats.decoy_packets_tx,
                decoy_bytes_tx: stats.decoy_bytes_tx,
                padding_ratio_pct: ratio,
                shard_note: pm.daita_shard_note(),
            }
        }
        ControlCmd::SetDaitaConfig {
            preset,
            buckets,
            cover_interval_ms,
            cover_burst_max,
            jitter_max_ms,
        } => {
            let over = crate::config::DefenseOverrides {
                // Given in any order on the command line; the config file
                // must list them ascending.
                buckets: buckets.map(|mut b| {
                    b.sort_unstable();
                    b
                }),
                cover_interval_ms,
                cover_burst_max,
                jitter_max_ms,
            };
            if preset.is_none() && over.is_empty() {
                return ControlResponse::err(
                    "DAITA configuration not changed: nothing to change (give a preset or an option)",
                );
            }
            let (base, asked) = match preset.map(|p| p.parse::<DaitaPreset>()).transpose() {
                Ok(Some(p)) => {
                    let base = p.to_defense_config();
                    let asked = base.is_enabled();
                    (base, asked)
                }
                // Buckets with no preset on a node without a defence: padding
                // only, as in the config file (#567).
                Ok(None) if !pm.traffic_defense.is_enabled() && over.buckets.is_some() => (
                    crate::config::padding_only_defense(pm.traffic_defense.cover_interval_ms),
                    true,
                ),
                Ok(None) => (pm.traffic_defense.clone(), pm.traffic_defense.is_enabled()),
                Err(e) => return ControlResponse::err(e),
            };
            // #559: the config file's rule, against what this daemon runs:
            // without obf_psk nothing pads or sends cover traffic.
            let current = match pm.resolve_traffic_defense(base, asked, over) {
                Ok(c) => c,
                Err(e) => {
                    return ControlResponse::err(format!("DAITA configuration not changed: {e}"))
                }
            };
            let summary = format!(
                "preset={}, buckets={:?}, cover_interval={:?}, burst_max={}, jitter={}ms",
                defense_preset_name(current.preset),
                current.buckets,
                current.cover_interval_ms,
                current.cover_burst_max,
                current.jitter_max_ms,
            );
            pm.set_traffic_defense(current);

            ControlResponse::Ack {
                ok: true,
                message: format!(
                    "DAITA traffic defense configuration updated: {summary}{}",
                    pm.daita_shard_note()
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default()
                ),
            }
        }
        ControlCmd::GetRoutes => {
            let routes = pm.routes();
            ControlResponse::Routes { ok: true, routes }
        }
        ControlCmd::GetTopology => {
            let topology = pm.topology(device_name);
            ControlResponse::Topology { ok: true, topology }
        }
        ControlCmd::GetSplitTunnelStatus => {
            let (cfg, telem) = pm.split_tunnel_status();
            ControlResponse::SplitTunnelStatus {
                ok: true,
                enabled: cfg.enabled,
                mode: cfg.mode.to_string(),
                cidrs: cfg.cidrs,
                domains: cfg.domains,
                apps: cfg.apps,
                blocked_packets: telem.blocked_packets,
                blocked_bytes: telem.blocked_bytes,
                overlay_packets: telem.overlay_packets,
                overlay_bytes: telem.overlay_bytes,
            }
        }
        ControlCmd::SetSplitTunnelConfig {
            enabled,
            mode,
            cidrs,
            domains,
            apps,
        } => {
            let parsed_mode = if let Some(m_str) = mode {
                match m_str.parse::<SplitMode>() {
                    Ok(m) => Some(m),
                    Err(e) => {
                        return ControlResponse::err(e);
                    }
                }
            } else {
                None
            };
            match pm.set_split_tunnel_config(enabled, parsed_mode, cidrs, domains, apps) {
                Ok(cfg) => ControlResponse::Ack {
                    ok: true,
                    message: format!(
                        "split-tunnel configuration updated: enabled={}, mode={}, cidrs={} \
                         (traffic kept out of the tunnel is dropped, not routed elsewhere)",
                        cfg.enabled,
                        cfg.mode,
                        cfg.cidrs.len()
                    ),
                },
                Err(e) => ControlResponse::err(e),
            }
        }
        // Answered later, from `tick`: see `PeerManager::start_ping`.
        ControlCmd::PingPeer { .. } | ControlCmd::TracePath { .. } => ControlResponse::err_with(
            ErrorCode::InvalidRequest,
            "answered by the event loop's probes, not dispatch_cmd",
        ),
        ControlCmd::GetMetrics { peer } => {
            let mut stats = pm.metrics().merged_peer_stats(0, pm.peer_stats());
            if let Some(target) = peer {
                stats.retain(|p| {
                    p.node_addr.to_string() == target
                        || p.public_key
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                            .starts_with(&target)
                });
            }
            let registry = pm.metrics();
            let snapshot = registry.snapshot(&stats);
            let prometheus = registry.render_prometheus(&stats);
            ControlResponse::Metrics {
                ok: true,
                metrics: snapshot,
                prometheus,
            }
        }
        ControlCmd::GetCryptoStatus { peer } => {
            // The data plane's clock, not wall-clock time: epochs and rekey
            // rounds are stamped with it (#521).
            match pm.crypto_status(peer.as_deref(), pm.clock_ms()) {
                Ok(sessions) => ControlResponse::CryptoStatus { ok: true, sessions },
                Err(error) => ControlResponse::err(error),
            }
        }
        ControlCmd::TriggerRekey { peer } => {
            let now_ms = pm.clock_ms();
            match pm.trigger_rekey(&peer, now_ms) {
                Ok(message) => ControlResponse::Ack { ok: true, message },
                Err(error) => ControlResponse::err(error),
            }
        }
        ControlCmd::GetXdpStatus => pm.xdp_status(),
        ControlCmd::SetXdpMode { mode } => match pm.set_xdp_mode(&mode) {
            Ok(message) => ControlResponse::Ack { ok: true, message },
            Err(error) => ControlResponse::err(error),
        },
        ControlCmd::CreateTicket {
            name,
            route_mode,
            endpoint,
        } => {
            // A ticket names the network to join: without one there is
            // nothing to name, so refuse rather than invent `default` (#560).
            let net_id = pm.network_id_hex();
            if net_id.is_empty() {
                return ControlResponse::err(
                    "cannot create a ticket: this node has no mesh network id \
                     (no membership directory: configure network_id= and roots=)",
                );
            }
            let net_name = name.unwrap_or_else(|| {
                let pubkey = pm.local_pub_hex();
                if pubkey.len() >= 8 {
                    format!("yip-{}", &pubkey[..8])
                } else {
                    "yip-mesh".to_string()
                }
            });
            let mode = route_mode.unwrap_or_else(|| "MeshOnly".to_string());
            let mut ticket = crate::ticket::NetworkTicket::new(net_name, net_id, mode);
            if let Some(ep) = endpoint {
                ticket = ticket.with_endpoint(ep);
            }
            let uri = match ticket.to_uri() {
                Ok(u) => u,
                Err(e) => {
                    return ControlResponse::err(format!("failed to format ticket URI: {e}"));
                }
            };
            let qr_terminal = ticket.render_qr_terminal().unwrap_or_default();
            ControlResponse::Ticket {
                ok: true,
                ticket,
                uri,
                qr_terminal,
            }
        }
        ControlCmd::Reload { path } => match pm.reload_config(path.as_deref()) {
            Ok(report) => ControlResponse::Reload {
                ok: true,
                message: report.summary(),
                reloaded: true,
            },
            Err(e) => ControlResponse::Reload {
                ok: false,
                message: e,
                reloaded: false,
            },
        },
        ControlCmd::GetConfig => {
            let config = pm.get_active_config();
            ControlResponse::Config { ok: true, config }
        }
        ControlCmd::BertStart {
            peer,
            pattern,
            transport,
            rate_kbps,
            duration_secs,
            payload_len,
        } => {
            let params = yip_proto::bert::BertParams {
                pattern: pattern.unwrap_or_default(),
                transport: transport.unwrap_or_default(),
                rate_kbps: rate_kbps.unwrap_or(BERT_DEFAULT_RATE_KBPS),
                duration_ms: u64::from(duration_secs.unwrap_or(BERT_DEFAULT_DURATION_SECS)) * 1000,
                payload_len: payload_len.unwrap_or(BERT_DEFAULT_PAYLOAD_LEN),
            };
            match pm.bert_start(&peer, params) {
                Ok(bert) => ControlResponse::Bert { ok: true, bert },
                Err(e) => ControlResponse::err(e),
            }
        }
        ControlCmd::BertStatus { id } => match pm.bert_status(id.as_deref()) {
            Some(bert) => ControlResponse::Bert { ok: true, bert },
            None => ControlResponse::err("no such bit error rate test"),
        },
        ControlCmd::BertStop { id } => match pm.bert_stop(id.as_deref()) {
            Ok(message) => ControlResponse::Ack { ok: true, message },
            Err(e) => ControlResponse::err(e),
        },
        ControlCmd::Rename { name } => {
            let now_ms = pm
                .last_tick_ms()
                .max(start_time.elapsed().as_millis() as u64);
            match pm.rename_local(&name, now_ms) {
                Ok((validated, dgs)) => {
                    // Say who was told and for how long (#559): the name is
                    // held in memory, and only a membership directory
                    // announces it.
                    let told = if pm.membership().is_some() {
                        format!("announced to {} connected peer(s)", dgs.len())
                    } else {
                        "this node only (no membership directory to announce it)".to_string()
                    };
                    pm.enqueue_tick_egress(dgs);
                    ControlResponse::Ack {
                        ok: true,
                        message: format!(
                            "renamed local device to {validated}: {told}; until restart \
                             (set device_name={validated} in the config to keep it)"
                        ),
                    }
                }
                Err(e) => ControlResponse::err(e),
            }
        }
        ControlCmd::DnsStatus => {
            if let Some(handle) = pm.dns_handle() {
                let st = handle.status();
                let split_rules = st
                    .split_rules
                    .into_iter()
                    .map(|r| SplitDnsRuleInfo {
                        domain: r.domain,
                        upstreams: r.upstreams.into_iter().map(|u| u.to_string()).collect(),
                        origin: match r.origin {
                            yip_dns::split::RuleOrigin::Local => "local".to_owned(),
                            yip_dns::split::RuleOrigin::Controller => "ctrl".to_owned(),
                        },
                    })
                    .collect();
                ControlResponse::DnsStatus {
                    ok: true,
                    enabled: st.enabled,
                    listen_addr: st.listen_addr.map(|a| a.to_string()),
                    os_backend: st.os_backend,
                    mesh_domain: st.mesh_domain,
                    fallback_upstreams: st
                        .fallback_upstreams
                        .into_iter()
                        .map(|u| u.to_string())
                        .collect(),
                    split_rules,
                }
            } else {
                ControlResponse::DnsStatus {
                    ok: true,
                    enabled: false,
                    listen_addr: None,
                    os_backend: "none".to_owned(),
                    mesh_domain: format!("{}.{}", pm.network_name(), pm.dns_suffix()),
                    fallback_upstreams: Vec::new(),
                    split_rules: Vec::new(),
                }
            }
        }
        ControlCmd::DnsLookup { name } => {
            let (mesh_domain, resolved) = if let Some(handle) = pm.dns_handle() {
                let snap = handle.snapshot();
                (snap.mesh_domain.clone(), handle.lookup(&name))
            } else {
                let domain = format!("{}.{}", pm.network_name(), pm.dns_suffix());
                let trimmed = name.trim().strip_suffix('.').unwrap_or(name.trim());
                let entry = if trimmed.is_empty() {
                    None
                } else {
                    let lower = trimmed.to_ascii_lowercase();
                    let suffix = format!(".{}", domain.to_ascii_lowercase());
                    let label = lower.strip_suffix(&suffix).unwrap_or(&lower);
                    pm.name_table().by_name(label).cloned()
                };
                (domain, entry)
            };
            match resolved {
                Some(entry) => {
                    let fqdn = format!("{}.{mesh_domain}", entry.name);
                    ControlResponse::DnsLookup {
                        ok: true,
                        query: name,
                        found: true,
                        canonical_name: Some(entry.name),
                        fqdn: Some(fqdn),
                        ipv6: Some(entry.ipv6.to_string()),
                        ipv4: entry.ipv4.map(|v4| v4.to_string()),
                        source: Some(entry.source.as_str().to_owned()),
                    }
                }
                None => ControlResponse::DnsLookup {
                    ok: true,
                    query: name,
                    found: false,
                    canonical_name: None,
                    fqdn: None,
                    ipv6: None,
                    ipv4: None,
                    source: None,
                },
            }
        }
        ControlCmd::MdnsStatus => {
            if let Some(handle) = pm.mdns_handle() {
                let st = handle.status();
                let reflected_services = st
                    .reflected_services
                    .into_iter()
                    .map(|s| MdnsServiceInfo {
                        service_type: s.service_type,
                        instance: s.instance_name,
                        host: s.target.unwrap_or_default(),
                        port: s.port,
                        peer_node_id: s.peer.iter().map(|b| format!("{b:02x}")).collect(),
                    })
                    .collect();
                ControlResponse::MdnsStatus {
                    ok: true,
                    enabled: st.enabled,
                    services: st.services,
                    interfaces: st.bound_interfaces,
                    reflected_services,
                }
            } else {
                ControlResponse::MdnsStatus {
                    ok: true,
                    enabled: false,
                    services: Vec::new(),
                    interfaces: Vec::new(),
                    reflected_services: Vec::new(),
                }
            }
        }
    }
}

pub const DEFAULT_CONTROL_SOCKET: &str = "/run/yipd/yip.sock";

/// The control socket `yipctl` talks to: `-c <path>`, or
/// `/run/yipd/yip.sock`. There is no `/tmp` fallback (#567); a daemon on
/// another path is reached with `-c`.
#[cfg(unix)]
pub fn resolve_control_socket(override_path: Option<&Path>) -> PathBuf {
    override_path.map_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET), Path::to_path_buf)
}

/// Whether `yipctl`, running as `caller_uid`, talks to a control socket
/// whose server runs as `server_uid`: root, the caller, or the user named
/// with `yipctl --server-user` (#567).
pub fn server_is_trusted(server_uid: u32, caller_uid: u32, server_user: Option<u32>) -> bool {
    server_uid == 0 || server_uid == caller_uid || server_user == Some(server_uid)
}

/// The uid `yipctl --server-user <name|uid>` names: a number is taken as
/// a uid, anything else is looked up in the user database.
#[cfg(unix)]
pub fn resolve_server_user(arg: &str) -> Result<u32, String> {
    if let Ok(uid) = arg.parse::<u32>() {
        return Ok(uid);
    }
    lookup_user_uid(arg).ok_or_else(|| format!("--server-user: no such user '{arg}'"))
}

#[cfg(not(unix))]
pub fn resolve_server_user(_arg: &str) -> Result<u32, String> {
    Err("--server-user is only supported on Unix (Windows uses YIP_CONTROL_SERVER_SID)".into())
}

/// Refuse a control socket served by anyone but root, the caller, or the
/// `--server-user` given (#567). The kernel's `SO_PEERCRED` says who
/// listens; the socket file's owner and mode are not consulted.
#[cfg(unix)]
fn check_server(
    socket_path: &Path,
    stream: &UnixStream,
    me: u32,
    server_user: Option<u32>,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let cred = yip_io::get_unix_peer_cred(stream).map_err(|e| {
            format!(
                "cannot tell who serves the control socket at {} ({e}); not using it",
                socket_path.display()
            )
        })?;
        if !server_is_trusted(cred.uid, me, server_user) {
            return Err(format!(
                "refusing the control socket at {path}: it is served by uid {uid}, which is not \
                 root, you (uid {me}) or the --server-user given. If uid {uid} runs yipd, add \
                 `--server-user {uid}` to the command, for example: \
                 yipctl --server-user {uid} -c {path} status",
                path = socket_path.display(),
                uid = cred.uid
            ));
        }
        Ok(())
    }
    // Without peer credentials there is no telling who serves the socket,
    // so yipctl does not use it (#549 adds them for other platforms).
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (stream, me, server_user);
        Err(format!(
            "refusing the control socket at {}: yipctl cannot check which user serves it on \
             this platform",
            socket_path.display()
        ))
    }
}

/// How long a client waits for the answer to `cmd`: 3 s, or for a ping
/// or trace as long as its probes can take, plus that. Reattaching the XDP
/// program (#564) drains every shard's rings and binds new sockets: it gets
/// [`XDP_SET_TIMEOUT`].
pub fn client_wait(cmd: &ControlCmd) -> std::time::Duration {
    let base = std::time::Duration::from_secs(3);
    match cmd {
        ControlCmd::PingPeer {
            count, timeout_ms, ..
        } => {
            base + std::time::Duration::from_millis(crate::peer_manager::ping::ping_budget_ms(
                *count,
                *timeout_ms,
            ))
        }
        ControlCmd::TracePath { .. } => {
            base + std::time::Duration::from_millis(crate::peer_manager::ping::TRACE_TIMEOUT_MS)
        }
        ControlCmd::SetXdpMode { .. } => XDP_SET_TIMEOUT,
        _ => base,
    }
}

/// How long `yipctl xdp set` waits for the daemon's answer.
pub const XDP_SET_TIMEOUT: Duration = Duration::from_secs(15);

/// Connect to a running yipd daemon over UNIX domain socket and send a control command.
pub fn client_query(socket_path: &Path, cmd: ControlCmd) -> Result<ControlResponse, String> {
    #[cfg(unix)]
    {
        client_query_as(socket_path, None, cmd)
    }
    #[cfg(windows)]
    {
        let connect_err = |e: std::io::Error| {
            format!(
                "failed to connect to yipd control socket at {}: {e}",
                socket_path.display()
            )
        };
        let stream =
            yip_windows::pipe::connect(&socket_path.to_string_lossy()).map_err(connect_err)?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(3)))
            .map_err(|e| e.to_string())?;

        let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);

        let mut req_str = serde_json::to_string(&cmd).map_err(|e| e.to_string())?;
        req_str.push('\n');
        writer
            .write_all(req_str.as_bytes())
            .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;

        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 || line.trim().is_empty() {
            return Err("empty response received from yipd daemon".into());
        }

        serde_json::from_str(line.trim())
            .map_err(|e| format!("failed to parse daemon response: {e}"))
    }
}

/// [`client_query`], also trusting a server that runs as `server_user`
/// (`yipctl --server-user`).
#[cfg(not(unix))]
pub fn client_query_as(
    socket_path: &Path,
    _server_user: Option<u32>,
    cmd: ControlCmd,
) -> Result<ControlResponse, String> {
    client_query(socket_path, cmd)
}

#[cfg(unix)]
pub fn client_query_as(
    socket_path: &Path,
    server_user: Option<u32>,
    cmd: ControlCmd,
) -> Result<ControlResponse, String> {
    query_as_uid(socket_path, yip_io::get_current_uid(), server_user, cmd)
}

/// Why yipctl could not reach the socket at `path`, and what to do.
#[cfg(unix)]
fn connect_error(path: &Path, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return format!(
            "no permission to use the yipd control socket at {}: {e} (members of the \
             `{DEFAULT_CONTROL_GROUP}` group may use it: usermod -aG {DEFAULT_CONTROL_GROUP} <user>, \
             then log in again; or run yipctl as root)",
            path.display()
        );
    }
    format!(
        "failed to connect to yipd control socket at {}: {e} (yipd opens a control \
         socket only when its config sets control_socket=, or it runs as `yipd <conf> \
         --control <path>` or with --control-default <path>, which the packaged systemd, \
         OpenRC, runit, NixOS and OpenWrt services and the container images pass; give \
         yipctl that path with -c)",
        path.display()
    )
}

/// [`client_query_as`] for a caller running as `me`.
#[cfg(unix)]
fn query_as_uid(
    socket_path: &Path,
    me: u32,
    server_user: Option<u32>,
    cmd: ControlCmd,
) -> Result<ControlResponse, String> {
    let stream = UnixStream::connect(socket_path).map_err(|e| connect_error(socket_path, &e))?;
    check_server(socket_path, &stream, me, server_user)?;
    stream
        .set_read_timeout(Some(client_wait(&cmd)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);

    let mut req_str = serde_json::to_string(&cmd).map_err(|e| e.to_string())?;
    req_str.push('\n');
    writer
        .write_all(req_str.as_bytes())
        .map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;

    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if n == 0 || line.trim().is_empty() {
        return Err("empty response received from yipd daemon".into());
    }

    serde_json::from_str(line.trim()).map_err(|e| format!("failed to parse daemon response: {e}"))
}

/// Format bytes as human-readable unit (B, KiB, MiB, GiB).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GiB", b / GB)
    } else if b >= MB {
        format!("{:.2} MiB", b / MB)
    } else if b >= KB {
        format!("{:.1} KiB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

/// Format transfer rate in bits per second (bps, Kbps, Mbps, Gbps).
pub fn format_rate(bytes_per_sec: f64) -> String {
    let bits_per_sec = bytes_per_sec * 8.0;
    if bits_per_sec >= 1_000_000_000.0 {
        format!("{:.2} Gbps", bits_per_sec / 1_000_000_000.0)
    } else if bits_per_sec >= 1_000_000.0 {
        format!("{:.2} Mbps", bits_per_sec / 1_000_000.0)
    } else if bits_per_sec >= 1_000.0 {
        format!("{:.1} Kbps", bits_per_sec / 1_000.0)
    } else {
        format!("{:.0} bps", bits_per_sec)
    }
}

/// Format duration in seconds as human-readable time string.
pub fn format_duration(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// Generate a horizontal progress/level bar of length `width` using block characters.
pub fn render_bar(current: f64, max: f64, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let fraction = if max <= 0.0 {
        0.0
    } else {
        (current / max).clamp(0.0, 1.0)
    };
    let filled = ((fraction * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

/// Generate a Unicode block sparkline from a series of values.
pub fn sparkline(values: &[f64]) -> String {
    if values.is_empty() {
        return String::new();
    }
    const BARS: [char; 8] = [' ', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = values.iter().copied().fold(0.0, f64::max);
    if max <= 0.0 {
        return " ".repeat(values.len());
    }
    values
        .iter()
        .map(|&v| {
            let fraction = (v / max).clamp(0.0, 1.0);
            let idx = ((fraction * (BARS.len() - 1) as f64).round() as usize).min(BARS.len() - 1);
            BARS[idx]
        })
        .collect()
}

/// What `status` adds after the DNS zone (#559): nothing when the resolver
/// serves it, or when an older daemon does not say.
fn dns_zone_note(enabled: Option<bool>, served: Option<bool>) -> &'static str {
    match (enabled, served) {
        (_, Some(true)) | (_, None) => "",
        (Some(true), Some(false)) => " (not served: DNS is on but not listening, see the log)",
        (_, Some(false)) => " (not served: DNS is off)",
    }
}

/// One line per reason, its routes first.
fn not_routed(routes: &[RouteNotInstalled]) -> Vec<String> {
    let mut by_reason: Vec<(&str, Vec<String>)> = Vec::new();
    for r in routes {
        match by_reason.iter_mut().find(|(why, _)| *why == r.reason) {
            Some((_, l)) => l.push(r.route.clone()),
            None => by_reason.push((&r.reason, vec![r.route.clone()])),
        }
    }
    by_reason
        .iter()
        .map(|(why, l)| format!("{}: {why}", short_list(l, 4)))
        .collect()
}

/// Format the text output for CLI daemon status.
pub fn format_cli_status(resp: &ControlResponse) -> Result<String, &str> {
    match resp {
        ControlResponse::Status {
            ok,
            version,
            node_addr,
            device,
            public_key,
            listen_port,
            network_id,
            peers_count,
            uptime_secs,
            ca_status,
            spsc_queue_drops,
            mesh_ipv4,
            relays,
            netmap_key,
            nat,
            exits,
            routes_not_installed,
            route_warnings,
            device_name,
            network_name,
            dns_suffix,
            dns_enabled,
            dns_served,
        } => {
            if !ok {
                return Err("daemon reported status error");
            }
            use std::fmt::Write;
            let mut out = String::new();
            let _ = writeln!(out, "\x1b[1;32m●\x1b[0m \x1b[1myipd\x1b[0m v{version}");
            let _ = writeln!(out, "  Device:     \x1b[1m{device}\x1b[0m");
            if let Some(name) = device_name {
                let _ = writeln!(out, "  Name:       \x1b[1m{name}\x1b[0m");
            }
            if let (Some(net), Some(suffix)) = (network_name, dns_suffix) {
                // Only a running resolver serves the zone (#559).
                let note = dns_zone_note(*dns_enabled, *dns_served);
                let _ = writeln!(out, "  DNS Zone:   {net}.{suffix}{note}");
            }
            let _ = writeln!(out, "  Mesh IPv6:  \x1b[36m{node_addr}\x1b[0m");
            if let Some(ip4) = mesh_ipv4 {
                let _ = writeln!(out, "  Mesh IPv4:  \x1b[36m{ip4}\x1b[0m");
            }
            if !public_key.is_empty() {
                let _ = writeln!(out, "  Public Key: \x1b[33m{public_key}\x1b[0m");
            }
            if *listen_port > 0 {
                let _ = writeln!(out, "  Listen:     :{listen_port}");
            }
            if !network_id.is_empty() {
                let _ = writeln!(out, "  Network ID: {network_id}");
            }
            let ca_str = ca_status
                .as_deref()
                .unwrap_or("unknown (daemon did not report it)");
            let colour = if ca_str.starts_with("Off") || ca_str.starts_with("unknown") {
                33
            } else {
                32
            };
            let _ = writeln!(out, "  CA Gating:  \x1b[{colour}m{ca_str}\x1b[0m");
            let _ = writeln!(out, "  Uptime:     {}", format_duration(*uptime_secs));
            let _ = writeln!(out, "  Peers:      {peers_count} configured");
            if !relays.is_empty() {
                let list: Vec<String> = relays
                    .iter()
                    .map(|r| format!("{} ({})", r.id, if r.up { "up" } else { "down" }))
                    .collect();
                let _ = writeln!(out, "  Relays:     {}", list.join(", "));
            }
            match netmap_key.as_deref() {
                None => {}
                Some("refused") => {
                    let _ = writeln!(
                        out,
                        "  Netmap:     \x1b[31mrefused\x1b[0m (no pin: set control_public=)"
                    );
                }
                Some("unverified") => {
                    let _ = writeln!(
                        out,
                        "  Netmap:     \x1b[33munverified\x1b[0m (no controller key pinned; set control_public=)"
                    );
                }
                Some(key) => {
                    let _ = writeln!(out, "  Netmap:     \x1b[32mverified\x1b[0m (key {key})");
                }
            }
            if let Some(n) = nat {
                let _ = writeln!(out, "  NAT:        {}", nat_summary(n));
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            for e in exits {
                let colour = match e.state.as_str() {
                    "active" => 32,
                    "partial" | "unchecked" | "unused" => 33,
                    _ => 31,
                };
                let line = e.summary(now);
                let _ = writeln!(out, "  Exit {}:  \x1b[{colour}m{line}\x1b[0m", e.family);
            }
            for text in not_routed(routes_not_installed) {
                let _ = writeln!(out, "  Not routed: \x1b[33m{text}\x1b[0m");
            }
            for text in route_warnings {
                let _ = writeln!(out, "  Routes:     \x1b[33m{text}\x1b[0m");
            }
            if *spsc_queue_drops > 0 {
                let _ = writeln!(out, "  Ring Drops: \x1b[31m{spsc_queue_drops}\x1b[0m");
            }
            Ok(out)
        }
        ControlResponse::Err { error, .. } => Err(error.as_str()),
        _ => Err("unexpected response format from daemon"),
    }
}

/// Why a CLI helper failed: a message, or a write to the terminal that
/// did, with its `io::ErrorKind` kept so a closed pipe can be told apart.
#[derive(Debug)]
#[non_exhaustive]
pub enum CliError {
    Msg(String),
    Write(std::io::Error),
    /// The command printed its result, which is a failure (a ping with no
    /// reply, an unreachable trace): exit non-zero without another message.
    Failed(String),
}

impl From<String> for CliError {
    fn from(m: String) -> Self {
        CliError::Msg(m)
    }
}

impl From<&str> for CliError {
    fn from(m: &str) -> Self {
        CliError::Msg(m.to_string())
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Msg(m) | CliError::Failed(m) => f.write_str(m),
            CliError::Write(e) => write!(f, "cannot write output: {e}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<CliError> for String {
    fn from(e: CliError) -> Self {
        e.to_string()
    }
}

/// A write that failed, as the `io::Error` payload made from
/// [`CliError::Write`].
#[derive(Debug)]
struct WriteFailed(String);

impl std::fmt::Display for WriteFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WriteFailed {}

/// A result already printed that is a failure, as the `io::Error` payload
/// made from [`CliError::Failed`].
#[derive(Debug)]
struct ResultFailed(String);

impl std::fmt::Display for ResultFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ResultFailed {}

impl From<CliError> for std::io::Error {
    fn from(e: CliError) -> Self {
        match e {
            CliError::Msg(m) => std::io::Error::other(m),
            CliError::Failed(m) => std::io::Error::other(ResultFailed(m)),
            // The kind survives: a closed pipe is still `BrokenPipe`.
            CliError::Write(w) => {
                let kind = w.kind();
                std::io::Error::new(kind, WriteFailed(format!("cannot write output: {w}")))
            }
        }
    }
}

/// Whether `e` is a printed result that is a failure, see
/// [`CliError::Failed`]: exit non-zero, print nothing more.
pub fn is_result_failure(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<ResultFailed>())
}

/// Whether `e` is a failed write to the terminal, see [`CliError::Write`].
pub fn is_write_failure(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|r| r.is::<WriteFailed>())
}

/// A CLI write's result as the CLI's error type: a closed stdout is an
/// error, not a panic as with `println!`.
fn wr(r: std::io::Result<()>) -> Result<(), CliError> {
    r.map_err(CliError::Write)
}

/// `resp` as `--json` prints it.
fn print_json(resp: &ControlResponse, out: &mut dyn Write) -> Result<(), CliError> {
    let text = serde_json::to_string_pretty(resp).map_err(|e| e.to_string())?;
    wr(writeln!(out, "{text}"))
}

/// One line for a NAT classification (#568), as `yipctl status` shows it.
pub fn nat_summary(n: &yip_proto::control::NatStatus) -> String {
    match n.state.as_str() {
        "done" => {
            let mut s = format!(
                "{} (mapping {}, filtering {})",
                n.nat_type, n.mapping, n.filtering
            );
            if let Some(m) = n.mapped {
                s.push_str(&format!(", public {m}"));
            }
            if n.provisional {
                s.push_str(", filtering provisional");
            }
            if n.nat_type == "symmetric" {
                s.push_str(if n.predictable {
                    ", ports predictable"
                } else {
                    ", ports not predictable: peers behind port-restricted NATs use the relay"
                });
            }
            s
        }
        "probing" => "probing...".to_string(),
        "not_started" => "not probed yet".to_string(),
        other => match &n.reason {
            Some(r) => format!("{other}: {r}"),
            None => other.to_string(),
        },
    }
}

/// `yipctl nat`: the classification and every probe behind it (#568).
pub fn format_nat(n: &yip_proto::control::NatStatus) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "NAT:          {}", nat_summary(n));
    if let Some(s) = n.server {
        let _ = writeln!(out, "Probed:       {s}");
    }
    if let Some(d) = n.port_delta {
        let _ = writeln!(out, "Port step:    {d}");
    }
    let _ = writeln!(
        out,
        "Prediction:   {}",
        if n.prediction_enabled {
            "on (opens this NAT toward a symmetric peer's next ports)"
        } else {
            "off (nat_port_prediction=false)"
        }
    );
    if let (Some(r), "done") = (&n.reason, n.state.as_str()) {
        let _ = writeln!(out, "Note:         {r}");
    }
    if let Some(age) = n.age_ms {
        let _ = writeln!(out, "Found:        {} ago", format_duration(age / 1000));
    }
    if !n.probes.is_empty() {
        let _ = writeln!(out, "Probes:");
        for p in &n.probes {
            let answer = match (p.answered, p.mapped) {
                (true, Some(m)) => format!("seen as {m}"),
                (true, None) => "answered".to_string(),
                (false, _) => "no answer".to_string(),
            };
            let from = if p.reply_from == p.to {
                String::new()
            } else {
                format!(" (answer from {})", p.reply_from)
            };
            let _ = writeln!(
                out,
                "  {:<15} to {}{from}, sent {}: {answer}",
                p.test, p.to, p.sent
            );
        }
    }
    out
}

/// Query and display the NAT classification (`yipctl nat`).
pub fn run_cli_nat(socket_path: &Path, json: bool) -> Result<(), CliError> {
    nat_status(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_nat`] with the daemon behind `query`, printing to `out`.
pub fn nat_status(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetNatStatus)?;
    if json {
        return print_json_or_err(resp, out);
    }
    match resp {
        ControlResponse::NatStatus { nat, .. } => wr(write!(out, "{}", format_nat(&nat))),
        ControlResponse::Err { error, .. } => Err(CliError::Msg(error)),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Query and display daemon status.
pub fn run_cli_status(socket_path: &Path, json: bool) -> Result<(), CliError> {
    show_status(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_status`] with the daemon behind `query`, printing to `out`.
pub fn show_status(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let resp = query(ControlCmd::Status)?;
    if json {
        return print_json(&resp, out);
    }
    let text = format_cli_status(&resp).map_err(|e| e.to_string())?;
    wr(write!(out, "{text}"))
}

/// Query and display peer table.
pub fn run_cli_peers(socket_path: &Path, json: bool) -> Result<(), CliError> {
    show_peers(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_peers`] with the daemon behind `query`, printing to `out`.
pub fn show_peers(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let resp = query(ControlCmd::ListPeers)?;
    if json {
        return print_json(&resp, out);
    }
    match resp {
        ControlResponse::ListPeers { ok, peers } => {
            if !ok {
                return Err("daemon reported error listing peers".into());
            }
            if peers.is_empty() {
                return wr(writeln!(out, "No peers currently configured."));
            }
            let tw = transport_width(&peers);
            wr(writeln!(
                out,
                "\x1b[1;4m{:<39} {:<22} {:<8} {:<13} {:<tw$} {:<10} {:<24} {:<10} {:<12}\x1b[0m",
                "PEER",
                "ENDPOINT",
                "RTT",
                "STATE",
                "TRANSPORT",
                "CERT",
                "TX / RX",
                "FEC PARITY",
                "FEC RECOVERED"
            ))?;
            for p in peers {
                let ep_str = p
                    .endpoint
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".into());
                let rtt_str = fmt_rtt(p.rtt_ms);
                let traffic = format!(
                    "{} / {}",
                    format_bytes(p.tx_bytes),
                    format_bytes(p.rx_bytes)
                );
                let parity = format!("{}%", p.fec_ratio_pct);
                let rec = format!("{} pkts", p.fec_recovered);
                let state_colored = match p.state.as_str() {
                    "established" => format!("\x1b[32m{}\x1b[0m", p.state),
                    "handshaking" => format!("\x1b[33m{}\x1b[0m", p.state),
                    _ => format!("\x1b[90m{}\x1b[0m", p.state),
                };
                let cert_colored = cert_colored(&p.cert_status);
                let peer_str = match (&p.name, &p.alias) {
                    (Some(name), _) if !name.is_empty() => {
                        let collision = if p.name_collision { "!" } else { "" };
                        let src = p
                            .name_source
                            .as_deref()
                            .map(|s| format!(" [{s}]"))
                            .unwrap_or_default();
                        format!("{} ({name}{collision}{src})", p.node_addr)
                    }
                    (_, Some(alias)) if !alias.is_empty() => format!("{} ({alias})", p.node_addr),
                    _ => p.node_addr.to_string(),
                };
                wr(writeln!(
                    out,
                    "{:<39} {:<22} {:<8} {:<22} {:<tw$} {:<19} {:<24} {:<10} {:<12}",
                    peer_str,
                    ep_str,
                    rtt_str,
                    state_colored,
                    p.transport,
                    cert_colored,
                    traffic,
                    parity,
                    rec
                ))?;
                if !p.allowed_ips.is_empty() {
                    wr(writeln!(out, "  allowed_ips: {}", p.allowed_ips.join(", ")))?;
                }
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Ping a peer through the mesh and display live latency (#187).
pub fn run_cli_ping(
    socket_path: &Path,
    target: &str,
    count: u32,
    timeout_ms: u64,
    json: bool,
) -> Result<(), CliError> {
    ping(
        &mut |cmd| client_query(socket_path, cmd),
        target,
        count,
        timeout_ms,
        json,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// [`run_cli_ping`] with the daemon behind `query`, printing to `out` and
/// the daemon's error to `err`.
pub fn ping(
    query: &mut Query<'_>,
    target: &str,
    count: u32,
    timeout_ms: u64,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::PingPeer {
        peer_node_id: target.to_string(),
        count,
        timeout_ms,
    })?;
    if json {
        print_json(&resp, out)?;
        return match resp {
            ControlResponse::PingPeer { received: 0, .. } => {
                Err(CliError::Failed("no reply".into()))
            }
            ControlResponse::PingPeer { .. } => Ok(()),
            ControlResponse::Err { error, .. } => Err(CliError::Failed(error)),
            _ => Err("unexpected response format from daemon".into()),
        };
    }
    match resp {
        ControlResponse::PingPeer {
            target,
            endpoint,
            sent,
            received,
            packet_loss_pct,
            min_rtt_ms,
            avg_rtt_ms,
            max_rtt_ms,
            stddev_rtt_ms,
            samples,
            replies,
            hint,
            ..
        } => {
            let mut print = || -> std::io::Result<()> {
                let ep_str = endpoint.as_deref().unwrap_or("overlay-mesh");
                // No byte counts: an echo probe is an encrypted control
                // frame whose size depends on padding (#558).
                writeln!(
                    out,
                    "\x1b[1mPING\x1b[0m \x1b[36m{}\x1b[0m ({}): echo probes over the session",
                    target, ep_str
                )?;
                if !replies.is_empty() {
                    // One line per probe, in order (#558).
                    for (seq, reply) in replies.iter().enumerate() {
                        match reply {
                            Some(rtt) => writeln!(
                                out,
                                "reply from {}: seq={} time={:.3} ms",
                                target,
                                seq + 1,
                                rtt
                            )?,
                            None => writeln!(out, "Request timeout for seq {}", seq + 1)?,
                        }
                    }
                } else if samples.is_empty() {
                    for seq in 1..=sent {
                        writeln!(out, "Request timeout for seq {}", seq)?;
                    }
                } else {
                    for (seq, sample) in samples.iter().enumerate() {
                        writeln!(
                            out,
                            "reply from {}: seq={} time={:.3} ms",
                            target,
                            seq + 1,
                            sample
                        )?;
                    }
                }
                writeln!(out)?;
                writeln!(out, "--- {} ping statistics ---", target)?;
                let loss_color = match packet_loss_pct {
                    Some(0.0) => "\x1b[32m",
                    Some(l) if l < 20.0 => "\x1b[33m",
                    _ => "\x1b[31m",
                };
                writeln!(
                    out,
                    "{} probes transmitted, {} received, {}{} packet loss\x1b[0m",
                    sent,
                    received,
                    loss_color,
                    packet_loss_pct.map_or_else(|| "--".to_string(), |l| format!("{l:.1}%"))
                )?;
                if let (Some(min), Some(avg), Some(max), Some(stddev)) =
                    (min_rtt_ms, avg_rtt_ms, max_rtt_ms, stddev_rtt_ms)
                {
                    writeln!(
                        out,
                        "rtt min/avg/max/stddev = {:.2}/{:.2}/{:.2}/{:.2} ms",
                        min, avg, max, stddev
                    )?;
                }
                if let Some(hint) = &hint {
                    writeln!(out, "note: {hint}")?;
                }
                Ok(())
            };
            wr(print())?;
            if received == 0 {
                return Err(CliError::Failed("no reply".into()));
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => {
            wr(writeln!(err, "\x1b[1;31m✗\x1b[0m Error: {error}"))?;
            Err(CliError::Failed(error))
        }
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// What `yipctl bert` asks for (#557); unset fields take the daemon's
/// defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BertRequest {
    pub pattern: Option<yip_proto::bert::BertPattern>,
    pub transport: Option<yip_proto::bert::BertTransport>,
    pub rate_kbps: Option<u32>,
    pub duration_secs: Option<u32>,
    pub payload_len: Option<u16>,
}

/// `s` safe to print on a terminal: control characters (escape sequences
/// included) replaced, at most `max` characters. Peer-supplied text goes
/// through this even though the daemon cleans it too.
fn printable(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if s.chars().count() > max {
        out.push_str("...");
    }
    out
}

/// A BER and its bounds, in the report's words. The BER covers the tested
/// bits only: header-errored packets are left out of it and its bounds.
fn format_ber(r: &yip_proto::bert::BertReport) -> String {
    let left_out = if r.packets_header_errored > 0 {
        format!(
            "; leaves out {} header-errored packet{}",
            r.packets_header_errored,
            if r.packets_header_errored == 1 {
                ""
            } else {
                "s"
            }
        )
    } else {
        String::new()
    };
    if r.bits_tested == 0 {
        format!("n/a (no bits tested{left_out})")
    } else if r.bit_errors == 0 {
        format!(
            "0 in the tested bits (one-sided 95% upper bound {:.2e}{left_out})",
            r.ber_upper_95
        )
    } else {
        format!(
            "{:.3e} (one-sided 95% bounds: lower {:.2e}, upper {:.2e}{left_out})",
            r.ber, r.ber_lower_95, r.ber_upper_95
        )
    }
}

/// A finished test's report, as `yipctl bert` prints it.
pub fn format_bert_report(r: &yip_proto::bert::BertReport) -> String {
    use std::fmt::Write as _;
    let p = &r.params;
    let h = &r.errors_per_packet;
    let mut s = String::new();
    let sent = r
        .packets_sent
        .map_or_else(|| "? (sender's count lost)".to_string(), |n| n.to_string());
    let _ = writeln!(
        s,
        "pattern {}, {}, {}-byte packets, {} kbit/s for {:.1} s",
        p.pattern.name(),
        p.transport.name(),
        p.payload_len,
        p.rate_kbps,
        p.duration_ms as f64 / 1000.0
    );
    if let (Some(n), Some(ms)) = (r.packets_sent, r.sender_elapsed_ms) {
        let kbps = if ms == 0 {
            "n/a".to_string()
        } else {
            format!(
                "{:.1}",
                n as f64 * f64::from(p.payload_len) * 8.0 / ms as f64
            )
        };
        let _ = writeln!(
            s,
            "sender:  {n} packets in {:.1} s (achieved {kbps} kbit/s), {} send error{}",
            ms as f64 / 1000.0,
            r.packets_send_errors.unwrap_or(0),
            if r.packets_send_errors == Some(1) {
                ""
            } else {
                "s"
            }
        );
    }
    let _ = writeln!(
        s,
        "(below, all but \"sent\" was counted by the peer and cannot be verified on this node)"
    );
    let _ = writeln!(
        s,
        "packets: {sent} sent, {} received, {} lost, {} errored, {} header-errored, {} duplicate, {} reordered",
        r.packets_received,
        r.packets_lost,
        r.packets_errored,
        r.packets_header_errored,
        r.packets_duplicate,
        r.packets_reordered
    );
    let _ = writeln!(
        s,
        "bits:    {} tested, {} errored",
        r.bits_tested, r.bit_errors
    );
    let _ = writeln!(s, "BER:     {}", format_ber(r));
    let _ = writeln!(
        s,
        "errored bits per packet: 1: {}  2-7: {}  8-63: {}  64+: {}",
        h.one, h.two_to_seven, h.eight_to_63, h.sixty_four_plus
    );
    let _ = writeln!(
        s,
        "seconds: {}, errored {} (ES), severely errored {} (SES)",
        r.seconds, r.errored_seconds, r.severely_errored_seconds
    );
    let _ = writeln!(
        s,
        "bursts:  {}, longest {} bit{}",
        r.bursts,
        r.max_burst_bits,
        if r.max_burst_bits == 1 { "" } else { "s" }
    );
    // More errored bits than errored packets: errors cluster, which a
    // Poisson count does not allow for.
    if r.bit_errors > r.packets_errored {
        let _ = writeln!(
            s,
            "         errors come in bursts, so the Poisson bounds above are too narrow"
        );
    }
    if !r.nic_counters_read {
        let _ = writeln!(s, "peer NIC rx errors: not available");
    } else if r.nic.is_empty() {
        let _ = writeln!(s, "peer NIC rx errors: no change");
    } else {
        for n in &r.nic {
            let _ = writeln!(
                s,
                "peer NIC rx errors (interface-wide, any traffic): {} crc +{} frame +{}",
                printable(&n.iface, 16),
                n.rx_crc_errors,
                n.rx_frame_errors
            );
        }
    }
    s
}

/// The test status from a `bert_*` reply, or the daemon's error printed.
fn ask_bert(
    query: &mut Query<'_>,
    cmd: ControlCmd,
    err: &mut dyn Write,
) -> Result<yip_proto::bert::BertStatus, CliError> {
    match query(cmd)? {
        ControlResponse::Bert { bert, .. } => Ok(bert),
        ControlResponse::Err { error, .. } => {
            wr(writeln!(err, "\x1b[1;31m✗\x1b[0m Error: {error}"))?;
            Err(error.into())
        }
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Run a bit error rate test to `target` (#557): start it, then poll every
/// half second (`pause` waits, and says whether to go on: false on Ctrl-C,
/// which stops the test on the daemon too) until it ends, and print the
/// report, or the status as JSON.
pub fn bert(
    query: &mut Query<'_>,
    target: &str,
    req: &BertRequest,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
    pause: &mut dyn FnMut(Duration) -> bool,
) -> Result<(), CliError> {
    use yip_proto::bert::BertPhase;
    let mut st = ask_bert(
        query,
        ControlCmd::BertStart {
            peer: target.to_string(),
            pattern: req.pattern,
            transport: req.transport,
            rate_kbps: req.rate_kbps,
            duration_secs: req.duration_secs,
            payload_len: req.payload_len,
        },
        err,
    )?;
    if !json {
        wr(writeln!(
            out,
            "\x1b[1mBERT\x1b[0m test {} to \x1b[36m{}\x1b[0m: {} kbit/s for {:.1} s (the peer may lower these)",
            printable(&st.id, 16),
            printable(target, 128),
            st.params.rate_kbps,
            st.params.duration_ms as f64 / 1000.0
        ))?;
    }
    // At most the test's length plus a minute of negotiation and report.
    let polls = st.params.duration_ms / 500 + 120;
    for _ in 0..polls {
        if matches!(st.phase, BertPhase::Done | BertPhase::Failed) {
            break;
        }
        if !pause(Duration::from_millis(500)) {
            // Ctrl-C: the daemon stops the test and tells the peer.
            let stopped = query(ControlCmd::BertStop {
                id: Some(st.id.clone()),
            });
            let note = match stopped {
                Ok(ControlResponse::Ack { .. }) => "stopped".to_string(),
                Ok(ControlResponse::Err { error, .. }) => {
                    // It may have just ended: show how, once.
                    if let Ok(last) = ask_bert(
                        query,
                        ControlCmd::BertStatus {
                            id: Some(st.id.clone()),
                        },
                        err,
                    ) {
                        if matches!(last.phase, BertPhase::Done | BertPhase::Failed) {
                            st = last;
                            break;
                        }
                    }
                    format!("could not stop it: {}", printable(&error, 200))
                }
                Ok(_) => "could not stop it: unexpected response".to_string(),
                Err(e) => format!("could not stop it: {}", printable(&e, 200)),
            };
            wr(writeln!(err, "BERT test {}: {note}", printable(&st.id, 16)))?;
            return Err("interrupted".into());
        }
        st = ask_bert(
            query,
            ControlCmd::BertStatus {
                id: Some(st.id.clone()),
            },
            err,
        )?;
    }
    if json {
        print_json(
            &ControlResponse::Bert {
                ok: true,
                bert: st.clone(),
            },
            out,
        )?;
    }
    match (st.phase, &st.report) {
        (BertPhase::Done, Some(r)) => {
            if !json {
                wr(write!(out, "{}", format_bert_report(r)))?;
            }
            Ok(())
        }
        (BertPhase::Failed, _) => {
            let e = printable(
                &st.error.clone().unwrap_or_else(|| "the test failed".into()),
                300,
            );
            if !json {
                wr(writeln!(err, "\x1b[1;31m✗\x1b[0m BERT failed: {e}"))?;
            }
            Err(e.into())
        }
        _ => Err("gave up waiting for the test to finish".into()),
    }
}

/// `yipctl bert --stop [ID]`: stop test `id`, or the one running, on this
/// node, from any client (the one that started it may be gone).
pub fn bert_stop(
    query: &mut Query<'_>,
    id: Option<&str>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    match query(ControlCmd::BertStop {
        id: id.map(str::to_string),
    })? {
        ControlResponse::Ack { message, .. } => {
            wr(writeln!(out, "{}", printable(&message, 200)))?;
            Ok(())
        }
        ControlResponse::Err { error, .. } => {
            wr(writeln!(err, "\x1b[1;31m✗\x1b[0m Error: {error}"))?;
            Err(error.into())
        }
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// A peer's RTT for the `peers` table: whole milliseconds from 10 ms,
/// one decimal below (so a LAN peer's 0.4 ms is not "0 ms"), `--` when
/// not measured (#558).
fn fmt_rtt(ms: Option<f64>) -> String {
    match ms {
        Some(v) if v >= 10.0 => format!("{v:.0} ms"),
        Some(v) => format!("{v:.1} ms"),
        None => "--".to_string(),
    }
}

/// `ms` with `decimals` places and `unit`, or `--` when not measured.
fn fmt_ms(ms: Option<f64>, decimals: usize, unit: &str) -> String {
    ms.map_or_else(|| "--".to_string(), |v| format!("{v:.decimals$}{unit}"))
}

/// Trace the path to a peer (#187): one echo probe over its session,
/// reported as the hop to it, direct or through its relay, with the
/// round trip it measured (#558).
pub fn run_cli_trace(socket_path: &Path, target: &str, json: bool) -> Result<(), CliError> {
    trace(
        &mut |cmd| client_query(socket_path, cmd),
        target,
        json,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// [`run_cli_trace`] with the daemon behind `query`, printing to `out` and
/// the daemon's error to `err`.
pub fn trace(
    query: &mut Query<'_>,
    target: &str,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::TracePath {
        peer_node_id: target.to_string(),
    })?;
    if json {
        print_json(&resp, out)?;
        return match resp {
            ControlResponse::TracePath {
                reachable: true, ..
            } => Ok(()),
            ControlResponse::TracePath { .. } => Err(CliError::Failed("unreachable".into())),
            ControlResponse::Err { error, .. } => Err(CliError::Failed(error)),
            _ => Err("unexpected response format from daemon".into()),
        };
    }
    match resp {
        ControlResponse::TracePath {
            target,
            reachable,
            hops,
            total_rtt_ms,
            hint,
            ..
        } => {
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "traceroute to {} ({} hops max):",
                    target,
                    hops.len().max(1)
                )?;
                if !reachable {
                    if hops.is_empty() {
                        // Nothing was probed: no session (#558).
                        writeln!(out, "  \x1b[1;31m* * * not probed\x1b[0m")?;
                    } else {
                        writeln!(out, "  \x1b[1;31m* * * no reply\x1b[0m")?;
                    }
                    if let Some(hint) = &hint {
                        writeln!(out, "note: {hint}")?;
                    }
                    return Ok(());
                }
                for hop in &hops {
                    let ep_display = hop.endpoint.as_deref().unwrap_or("overlay-internal");
                    let direct_badge = if hop.is_direct {
                        "\x1b[32m[DIRECT]\x1b[0m"
                    } else {
                        "\x1b[33m[RELAYED]\x1b[0m"
                    };
                    writeln!(
                        out,
                        " {:>2}  {:<16} ({})  {}  {} via \x1b[1;34m{}\x1b[0m",
                        hop.hop_index,
                        hop.node_id,
                        ep_display,
                        fmt_ms(hop.rtt_ms, 2, " ms"),
                        direct_badge,
                        hop.transport
                    )?;
                }
                writeln!(
                    out,
                    "Trace complete: {} total circuit latency",
                    fmt_ms(total_rtt_ms, 2, " ms")
                )
            };
            wr(print())?;
            if !reachable {
                return Err(CliError::Failed("unreachable".into()));
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => {
            wr(writeln!(err, "\x1b[1;31m✗\x1b[0m Error: {error}"))?;
            Err(CliError::Failed(error))
        }
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// The daemon as a CLI command sees it: one request, one reply. In
/// production it is [`client_query`] on the control socket; tests pass a
/// script, so the CLI code runs in process where cargo-mutants sees it.
pub type Query<'a> = dyn FnMut(ControlCmd) -> Result<ControlResponse, String> + 'a;

/// Dynamically add a new remote peer.
pub fn run_cli_peer_add(
    socket_path: &Path,
    public_key: &str,
    endpoint: Option<&str>,
    transport: Option<&str>,
    alias: Option<&str>,
) -> Result<(), CliError> {
    peer_add(
        &mut |cmd| client_query(socket_path, cmd),
        public_key,
        endpoint,
        transport,
        alias,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_peer_add`] with the daemon behind `query`, printing to `out`.
pub fn peer_add(
    query: &mut Query<'_>,
    public_key: &str,
    endpoint: Option<&str>,
    transport: Option<&str>,
    alias: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let cmd = ControlCmd::AddPeer {
        public_key: public_key.into(),
        endpoint: endpoint.map(|s| s.into()),
        transport: transport.map(|s| s.into()),
        alias: alias.map(|s| s.into()),
        pq_public_key: None,
    };
    match query(cmd)? {
        ControlResponse::Ack { message, .. } => {
            writeln!(out, "\x1b[1;32m✓\x1b[0m {message}").map_err(CliError::Write)
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Create an invitation ticket for the running node or specified parameters.
pub fn run_cli_ticket_create(
    socket_path: &Path,
    name: Option<String>,
    route_mode: Option<String>,
    endpoint: Option<String>,
    no_qr: bool,
    json: bool,
) -> Result<(), CliError> {
    ticket_create(
        &mut |cmd| client_query(socket_path, cmd),
        name,
        route_mode,
        endpoint,
        no_qr,
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_ticket_create`] with the daemon behind `query`, printing to
/// `out`.
pub fn ticket_create(
    query: &mut Query<'_>,
    name: Option<String>,
    route_mode: Option<String>,
    endpoint: Option<String>,
    no_qr: bool,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::CreateTicket {
        name,
        route_mode,
        endpoint,
    })?;
    if json {
        return print_json(&resp, out);
    }
    match resp {
        ControlResponse::Ticket {
            ok,
            ticket,
            uri,
            qr_terminal,
        } => {
            if !ok {
                return Err("daemon reported error creating ticket".into());
            }
            let qr = if no_qr { "" } else { qr_terminal.as_str() };
            wr(print_ticket(&ticket, &uri, qr, out))
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// A ticket as `ticket create` and `ticket show` print it, after its QR
/// code unless `qr` is empty.
fn print_ticket(
    ticket: &crate::ticket::NetworkTicket,
    uri: &str,
    qr: &str,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    if !qr.is_empty() {
        writeln!(out, "{qr}\n")?;
    }
    writeln!(
        out,
        "\x1b[1;38;5;208m●\x1b[0m \x1b[1mYip Network Invitation Ticket\x1b[0m"
    )?;
    writeln!(out, "  Network Name:  \x1b[1m{}\x1b[0m", ticket.name)?;
    writeln!(
        out,
        "  Network ID:    \x1b[1;36m{}\x1b[0m",
        ticket.network_id
    )?;
    writeln!(
        out,
        "  Route Mode:    \x1b[1;32m{}\x1b[0m",
        ticket.route_mode
    )?;
    if let Some(ep) = &ticket.endpoint {
        writeln!(out, "  Endpoint:      {ep}")?;
    }
    writeln!(
        out,
        "\n\x1b[1mInvitation URI:\x1b[0m\n  \x1b[4;34m{uri}\x1b[0m\n"
    )?;
    let b64 = ticket.to_base64().unwrap_or_default();
    writeln!(out, "\x1b[1mBase64 Payload:\x1b[0m\n  {b64}")
}

/// Inspect and display a ticket or URI.
pub fn run_cli_ticket_show(raw_ticket: &str, no_qr: bool, json: bool) -> Result<(), CliError> {
    ticket_show(raw_ticket, no_qr, json, &mut std::io::stdout())
}

/// [`run_cli_ticket_show`], printing to `out`.
pub fn ticket_show(
    raw_ticket: &str,
    no_qr: bool,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let ticket = crate::ticket::NetworkTicket::parse(raw_ticket)?;
    if json {
        let text = serde_json::to_string_pretty(&ticket).map_err(|e| e.to_string())?;
        return wr(writeln!(out, "{text}"));
    }
    let uri = ticket.to_uri()?;
    let qr = if !no_qr {
        ticket.render_qr_terminal().unwrap_or_default()
    } else {
        String::new()
    };
    wr(print_ticket(&ticket, &uri, &qr, out))
}

/// Query and display Reed-Solomon dynamic FEC status.
pub fn run_cli_fec_status(socket_path: &Path, json: bool) -> Result<(), CliError> {
    fec_status(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_fec_status`] with the daemon behind `query`, printing to `out`.
pub fn fec_status(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetFecStatus)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
        return writeln!(out, "{text}").map_err(CliError::Write);
    }
    match resp {
        ControlResponse::FecStatus {
            ok,
            preset,
            redundancy_pct,
            total_symbols_tx,
            recovered_symbols_rx,
            unrecoverable_burst_drops,
            loss_recovery_rate_pct,
            adaptive,
        } => {
            if !ok {
                return Err("daemon reported FEC status error".into());
            }
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;38;5;208m●\x1b[0m \x1b[1mReed-Solomon FEC Controller\x1b[0m"
                )?;
                writeln!(out, "  Preset:              \x1b[1;36m{preset}\x1b[0m")?;
                // #560: stock adaptive pins nothing; its nominal 12% is no
                // ratio. (An older daemon's adaptive with another figure
                // does pin it, so that one is shown.)
                let ratio = match preset.as_str() {
                    "adaptive" if redundancy_pct == 12 => {
                        "adaptive (follows measured loss)".to_string()
                    }
                    "off" => {
                        "off (no parity and no copies; lost packets are still resent)".to_string()
                    }
                    _ => format!("{redundancy_pct}%"),
                };
                writeln!(out, "  Redundancy Ratio:    \x1b[1;32m{ratio}\x1b[0m")?;
                writeln!(out, "  Symbols Transmitted: {total_symbols_tx}")?;
                if let Some(a) = &adaptive {
                    // Repair and retransmitted symbols: all FEC and ARQ add.
                    // Without the second the sum is unknown, not lower.
                    let extra = a
                        .retransmit_symbols_tx
                        .map(|n| a.repair_symbols_tx.saturating_add(n));
                    let overhead = match extra {
                        None => "unknown".to_string(),
                        Some(n) if a.source_symbols_tx > 0 => {
                            format!("{:.1}%", n as f64 * 100.0 / a.source_symbols_tx as f64)
                        }
                        Some(_) => "—".to_string(),
                    };
                    let retransmitted = a
                        .retransmit_symbols_tx
                        .map_or_else(|| "unknown".to_string(), |n| n.to_string());
                    writeln!(
                        out,
                        "  Repair Overhead:     {overhead} ({} repair + {retransmitted} retransmitted / {} source symbols)",
                        a.repair_symbols_tx, a.source_symbols_tx
                    )?;
                    writeln!(out, "  Retransmitted:       {retransmitted} symbols (ARQ)")?;
                    // #560: how many packets those resends were for.
                    let resent = a
                        .retransmits_tx
                        .map_or_else(|| "unknown".to_string(), |n| n.to_string());
                    writeln!(out, "  ARQ Resends:         {resent} lost packets resent")?;
                    writeln!(out, "  Raw Loss (bulk):     {:.2}%", a.bulk_raw_loss_pct)?;
                    writeln!(
                        out,
                        "  Proactive Copies:    {}",
                        if a.bulk_proactive { "on" } else { "off" }
                    )?;
                }
                writeln!(
                    out,
                    "  Symbols Recovered:   \x1b[1;32m{recovered_symbols_rx}\x1b[0m"
                )?;
                writeln!(
                    out,
                    "  Unrecoverable Drops: {}",
                    if unrecoverable_burst_drops > 0 {
                        format!("\x1b[1;31m{unrecoverable_burst_drops}\x1b[0m")
                    } else {
                        "\x1b[1;32m0\x1b[0m".to_string()
                    }
                )?;
                match loss_recovery_rate_pct {
                    Some(pct) => writeln!(
                        out,
                        "  Loss Recovery Rate:  \x1b[1;38;5;48m{pct:.1}%\x1b[0m"
                    ),
                    None => writeln!(out, "  Loss Recovery Rate:  n/a (no losses yet)"),
                }
            };
            print().map_err(CliError::Write)
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Dynamically update Reed-Solomon FEC configuration.
pub fn run_cli_fec_set(
    socket_path: &Path,
    preset: Option<String>,
    redundancy_pct: Option<u8>,
) -> Result<(), CliError> {
    fec_set(
        &mut |cmd| client_query(socket_path, cmd),
        preset,
        redundancy_pct,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_fec_set`] with the daemon behind `query`, printing to `out`.
pub fn fec_set(
    query: &mut Query<'_>,
    preset: Option<String>,
    redundancy_pct: Option<u8>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::SetFecConfig {
        preset,
        redundancy_pct,
        data_shards: None,
        parity_shards: None,
    })?;
    match resp {
        ControlResponse::Ack { message, .. } => {
            writeln!(out, "\x1b[1;32m✓\x1b[0m {message}").map_err(CliError::Write)
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Query and display DAITA traffic defense status.
pub fn run_cli_daita_status(socket_path: &Path, json: bool) -> Result<(), CliError> {
    daita_status(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_daita_status`] with the daemon behind `query`, printing to
/// `out`.
pub fn daita_status(
    query: &mut Query<'_>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetDaitaStatus)?;
    if json {
        return print_json(&resp, out);
    }
    match resp {
        ControlResponse::DaitaStatus {
            ok,
            preset,
            buckets,
            cover_interval_ms,
            cover_burst_max,
            jitter_max_ms,
            authentic_bytes_tx,
            padding_bytes_tx,
            decoy_packets_tx,
            decoy_bytes_tx,
            padding_ratio_pct,
            shard_note,
        } => {
            if !ok {
                return Err("daemon reported DAITA status error".into());
            }
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;38;5;208m●\x1b[0m \x1b[1mDAITA Traffic Defense Controller\x1b[0m"
                )?;
                writeln!(out, "  Preset:              \x1b[1;36m{preset}\x1b[0m")?;
                if let Some(note) = &shard_note {
                    writeln!(out, "  \x1b[33mNote:\x1b[0m                {note}")?;
                }
                let buckets_str = if buckets.is_empty() {
                    "none (raw wire size)".to_string()
                } else {
                    buckets
                        .iter()
                        .map(|b| format!("{b}B"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                writeln!(
                    out,
                    "  Quantization Buckets: \x1b[1;32m{buckets_str}\x1b[0m"
                )?;
                writeln!(
                    out,
                    "  Cover Interval:      {}",
                    cover_interval_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "disabled".into())
                )?;
                writeln!(out, "  Burst Ceiling:       {cover_burst_max} pkts")?;
                writeln!(out, "  Max Egress Jitter:   {jitter_max_ms} ms")?;
                writeln!(
                    out,
                    "  Authentic Data:      {} ({authentic_bytes_tx} B)",
                    format_bytes(authentic_bytes_tx)
                )?;
                writeln!(
                    out,
                    "  Padding Overhead:    {} ({padding_bytes_tx} B)",
                    format_bytes(padding_bytes_tx)
                )?;
                writeln!(
                    out,
                    "  Decoy Cover Bursts:  {decoy_packets_tx} pkts / {} ({decoy_bytes_tx} B)",
                    format_bytes(decoy_bytes_tx)
                )?;
                writeln!(
                    out,
                    "  Padding Ratio:       \x1b[1;38;5;48m{padding_ratio_pct:.1}%\x1b[0m"
                )
            };
            wr(print())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// A daemon's reply to a change: its `Ack` as a green tick, or its error.
fn print_change(resp: ControlResponse, out: &mut dyn Write) -> Result<(), CliError> {
    match resp {
        ControlResponse::Ack { message, .. } => wr(writeln!(out, "\x1b[1;32m✓\x1b[0m {message}")),
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Dynamically update DAITA traffic defense configuration.
pub fn run_cli_daita_set(
    socket_path: &Path,
    preset: Option<String>,
    buckets: Option<Vec<usize>>,
    cover_interval_ms: Option<u64>,
    cover_burst_max: Option<u64>,
    jitter_max_ms: Option<u64>,
) -> Result<(), CliError> {
    daita_set(
        &mut |cmd| client_query(socket_path, cmd),
        preset,
        buckets,
        cover_interval_ms,
        cover_burst_max,
        jitter_max_ms,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_daita_set`] with the daemon behind `query`, printing to `out`.
pub fn daita_set(
    query: &mut Query<'_>,
    preset: Option<String>,
    buckets: Option<Vec<usize>>,
    cover_interval_ms: Option<u64>,
    cover_burst_max: Option<u64>,
    jitter_max_ms: Option<u64>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::SetDaitaConfig {
        preset,
        buckets,
        cover_interval_ms,
        cover_burst_max,
        jitter_max_ms,
    })?;
    print_change(resp, out)
}

/// Query and display the live mesh overlay routing table (#183).
pub fn run_cli_routes(socket_path: &Path, json: bool) -> Result<(), CliError> {
    show_routes(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_routes`] with the daemon behind `query`, printing to `out`.
pub fn show_routes(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetRoutes)?;
    if json {
        return print_json(&resp, out);
    }
    match resp {
        ControlResponse::Routes { ok, routes } => {
            if !ok {
                return Err("daemon reported routes error".into());
            }
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;38;5;208m●\x1b[0m \x1b[1mActive Overlay Routing Table\x1b[0m ({} routes)",
                    routes.len()
                )?;
                if routes.is_empty() {
                    return writeln!(out, "  No active routes established.");
                }
                writeln!(
                    out,
                    "  {:<36} {:<24} {:<18} {:<8} {:<6} {:<8} {:<6}",
                    "PREFIX", "NEXT_HOP", "PEER", "KIND", "MTU", "MARGIN", "METRIC"
                )?;
                writeln!(out, "  {}", "-".repeat(112))?;
                for r in &routes {
                    let kind_str = if r.direct {
                        "\x1b[1;32mDirect\x1b[0m"
                    } else if r.relayed {
                        "\x1b[1;33mRelayed\x1b[0m"
                    } else {
                        "\x1b[90mno path\x1b[0m"
                    };
                    writeln!(
                        out,
                        "  {:<36} {:<24} {:<18} {:<8} {:<6} {:<8} {:<6}",
                        r.prefix,
                        r.next_hop,
                        r.peer_name,
                        kind_str,
                        r.mtu,
                        r.margin.map_or_else(|| "--".to_string(), |m| m.to_string()),
                        r.metric.map_or_else(|| "--".to_string(), |m| m.to_string())
                    )?;
                }
                Ok(())
            };
            wr(print())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Query and display the projected mesh topology graph (#183).
pub fn run_cli_topology(socket_path: &Path, json: bool) -> Result<(), CliError> {
    show_topology(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_topology`] with the daemon behind `query`, printing to `out`.
pub fn show_topology(
    query: &mut Query<'_>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetTopology)?;
    if json {
        return print_json(&resp, out);
    }
    match resp {
        ControlResponse::Topology { ok, topology } => {
            if !ok {
                return Err("daemon reported topology error".into());
            }
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;38;5;208m●\x1b[0m \x1b[1mMesh Topology Graph\x1b[0m ({} peers: {} direct, {} relayed, avg {} RTT)",
                    topology.total_peers,
                    topology.direct_peers,
                    topology.relay_peers,
                    fmt_ms(topology.avg_rtt_ms, 1, "ms")
                )?;
                writeln!(out, "\n  \x1b[1mNodes:\x1b[0m")?;
                for n in &topology.nodes {
                    let role = if n.is_self {
                        "\x1b[1;32m[SELF]\x1b[0m"
                    } else if n.is_relay {
                        "\x1b[1;33m[RELAY]\x1b[0m"
                    } else {
                        "\x1b[1;36m[PEER]\x1b[0m"
                    };
                    let rtt_str = if n.is_self {
                        "local".to_string()
                    } else {
                        fmt_ms(n.rtt_ms, 1, "ms")
                    };
                    writeln!(
                        out,
                        "    {:<8} {:<20} {:<36} {:<12} {}",
                        role, n.label, n.ip, n.kem_algo, rtt_str
                    )?;
                }
                if !topology.links.is_empty() {
                    writeln!(out, "\n  \x1b[1mLinks:\x1b[0m")?;
                    for l in &topology.links {
                        let direct_str = if l.direct {
                            "Direct P2P"
                        } else if l.relayed {
                            "Relayed"
                        } else {
                            "no path"
                        };
                        let cat_color = match l.latency_category {
                            Some(LatencyCategory::Optimal) => "\x1b[1;32mOptimal\x1b[0m",
                            Some(LatencyCategory::Normal) => "\x1b[1;36mNormal\x1b[0m",
                            Some(LatencyCategory::Elevated) => "\x1b[1;31mElevated\x1b[0m",
                            None => "--",
                        };
                        writeln!(
                            out,
                            "    {} -> {} ({}, {}, metric {}, category: {})",
                            l.source,
                            l.target,
                            direct_str,
                            fmt_ms(l.rtt_ms, 1, "ms"),
                            l.metric.map_or_else(|| "--".to_string(), |m| m.to_string()),
                            cat_color
                        )?;
                    }
                }
                Ok(())
            };
            wr(print())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Query and display the split-tunnel rules and what they blocked (#184).
pub fn run_cli_split_status(socket_path: &Path, json: bool) -> Result<(), CliError> {
    split_status(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_split_status`] with the daemon behind `query`, printing to
/// `out`.
pub fn split_status(
    query: &mut Query<'_>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetSplitTunnelStatus)?;
    if json {
        return print_json(&resp, out);
    }
    match resp {
        ControlResponse::SplitTunnelStatus {
            ok,
            enabled,
            mode,
            cidrs,
            domains,
            apps,
            blocked_packets,
            blocked_bytes,
            overlay_packets,
            overlay_bytes,
        } => {
            if !ok {
                return Err("daemon reported split tunnel error".into());
            }
            let list = |items: &[String]| {
                if items.is_empty() {
                    "none".to_string()
                } else {
                    items.join(", ")
                }
            };
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;38;5;208m●\x1b[0m \x1b[1mSplit-Tunnel Policy Controller\x1b[0m"
                )?;
                writeln!(
                    out,
                    "  Status:              {}",
                    if enabled {
                        "\x1b[1;32mENABLED\x1b[0m"
                    } else {
                        "\x1b[1;31mDISABLED\x1b[0m"
                    }
                )?;
                writeln!(
                    out,
                    "  Policy Mode:         \x1b[1;36m{}\x1b[0m",
                    mode.to_uppercase()
                )?;
                // Exclude mode blocks these; include mode tunnels only these.
                writeln!(out, "  CIDRs ({}):           {}", cidrs.len(), list(&cidrs))?;
                // Never matched; refused since #559, shown if a daemon has some.
                if !domains.is_empty() || !apps.is_empty() {
                    writeln!(
                        out,
                        "  Domains/Apps:        {} / {} (not matched)",
                        list(&domains),
                        list(&apps)
                    )?;
                }
                // #559: dropped, not routed out another interface.
                writeln!(
                    out,
                    "  Blocked (dropped):   {} pkts / {} ({blocked_bytes} B)",
                    blocked_packets,
                    format_bytes(blocked_bytes)
                )?;
                writeln!(
                    out,
                    "  Overlay Traffic:     {} pkts / {} ({overlay_bytes} B)",
                    overlay_packets,
                    format_bytes(overlay_bytes)
                )
            };
            wr(print())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Change the split-tunnel CIDR rules (#184); domain and app rules are refused (#563).
pub fn run_cli_split_set(
    socket_path: &Path,
    enabled: Option<bool>,
    mode: Option<String>,
    cidrs: Option<Vec<String>>,
    domains: Option<Vec<String>>,
    apps: Option<Vec<String>>,
) -> Result<(), CliError> {
    split_set(
        &mut |cmd| client_query(socket_path, cmd),
        enabled,
        mode,
        cidrs,
        domains,
        apps,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_split_set`] with the daemon behind `query`, printing to `out`.
pub fn split_set(
    query: &mut Query<'_>,
    enabled: Option<bool>,
    mode: Option<String>,
    cidrs: Option<Vec<String>>,
    domains: Option<Vec<String>>,
    apps: Option<Vec<String>>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::SetSplitTunnelConfig {
        enabled,
        mode,
        cidrs,
        domains,
        apps,
    })?;
    print_change(resp, out)
}

/// Query and display telemetry metrics.
pub fn run_cli_metrics(socket_path: &Path, json: bool) -> Result<(), CliError> {
    show_metrics(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_metrics`] with the daemon behind `query`, printing to `out`.
pub fn show_metrics(
    query: &mut Query<'_>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetMetrics { peer: None })?;
    match resp {
        ControlResponse::Metrics {
            ok,
            metrics,
            prometheus,
        } => {
            if !ok {
                return Err("daemon reported metrics error".into());
            }
            if json {
                let text = serde_json::to_string_pretty(&metrics).map_err(|e| e.to_string())?;
                wr(writeln!(out, "{text}"))
            } else if prometheus.ends_with('\n') {
                wr(write!(out, "{prometheus}"))
            } else {
                wr(writeln!(out, "{prometheus}"))
            }
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// `--json` output of a reply whose error is also the command's error.
fn print_json_or_err(resp: ControlResponse, out: &mut dyn Write) -> Result<(), CliError> {
    print_json(&resp, out)?;
    match resp {
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Ok(()),
    }
}

/// Query and display cryptographic session status and anti-replay counters (#185).
pub fn run_cli_crypto_status(
    socket_path: &Path,
    target: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    crypto_status(
        &mut |cmd| client_query(socket_path, cmd),
        target,
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_crypto_status`] with the daemon behind `query`, printing to
/// `out`.
pub fn crypto_status(
    query: &mut Query<'_>,
    target: Option<&str>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetCryptoStatus {
        peer: target.map(|s| s.to_string()),
    })?;
    if json {
        return print_json_or_err(resp, out);
    }
    match resp {
        ControlResponse::CryptoStatus { ok, sessions } => {
            if !ok {
                return Err("daemon reported error querying crypto status".into());
            }
            if sessions.is_empty() {
                return wr(writeln!(out, "No active crypto sessions found."));
            }
            let mut print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;4m{:<20} {:<13} {:<7} {:<8} {:<10} {:<14} {:<18}\x1b[0m",
                    "PEER", "STATE", "EPOCH", "AGE", "REKEY", "TX COUNTER", "REPLAY WINDOW"
                )?;
                for s in &sessions {
                    let short_peer = if s.peer.len() > 16 {
                        format!("{}...", &s.peer[..16])
                    } else {
                        s.peer.clone()
                    };
                    let state_colored = match s.session_state.as_str() {
                        "Established" => format!("\x1b[32m{}\x1b[0m", s.session_state),
                        "Handshaking" => format!("\x1b[33m{}\x1b[0m", s.session_state),
                        _ => format!("\x1b[90m{}\x1b[0m", s.session_state),
                    };
                    let epoch_str = match (s.current_epoch, s.next_epoch) {
                        (Some(curr), Some(next)) => format!("{curr} (->{next})"),
                        (Some(curr), None) => format!("{curr}"),
                        _ => "--".to_string(),
                    };
                    let age_str = s
                        .current_epoch_age_secs
                        .map(|secs| format!("{secs}s"))
                        .unwrap_or_else(|| "--".into());
                    let rekey_str = if s.rekey_in_flight {
                        "\x1b[33min-flight\x1b[0m".to_string()
                    } else {
                        "\x1b[90midle\x1b[0m".to_string()
                    };
                    let tx_str = s
                        .send_counter
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "--".into());
                    let replay_str = match (s.replay_floor, s.replay_latest) {
                        (Some(floor), Some(latest)) => format!("{floor}..{latest}"),
                        _ => "--".to_string(),
                    };

                    writeln!(
                        out,
                        "{:<20} {:<22} {:<7} {:<8} {:<19} {:<14} {:<18}",
                        short_peer,
                        state_colored,
                        epoch_str,
                        age_str,
                        rekey_str,
                        tx_str,
                        replay_str
                    )?;
                }
                Ok(())
            };
            wr(print())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Trigger on-demand session rekeying for a target peer (#185).
pub fn run_cli_trigger_rekey(socket_path: &Path, target: &str, json: bool) -> Result<(), CliError> {
    trigger_rekey(
        &mut |cmd| client_query(socket_path, cmd),
        target,
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_trigger_rekey`] with the daemon behind `query`, printing to
/// `out`.
pub fn trigger_rekey(
    query: &mut Query<'_>,
    target: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::TriggerRekey {
        peer: target.to_string(),
    })?;
    if json {
        return print_json_or_err(resp, out);
    }
    print_change(resp, out)
}

/// Query live eBPF XDP zero-copy packet telemetry and driver status (#186).
pub fn run_cli_xdp_status(socket_path: &Path, json: bool) -> Result<(), CliError> {
    xdp_status(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_xdp_status`] with the daemon behind `query`, printing to `out`.
pub fn xdp_status(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let resp = query(ControlCmd::GetXdpStatus)?;
    if json {
        return print_json_or_err(resp, out);
    }
    match resp {
        ControlResponse::XdpStatus {
            ok,
            interface,
            mode,
            bound_mode,
            attached_mode,
            zero_copy_supported,
            prog_id,
            inactive_reason,
            queues_count,
            hardware_offload_queues,
            umem_slabs,
            umem_chunk_size,
            umem_total_chunks,
            umem_free_chunks,
            fill_ring_drops,
            rx_ring_drops,
            tx_ring_drops,
            completion_ring_drops,
            rx_packets,
            tx_packets,
            rx_bytes,
            tx_bytes,
            path,
            zero_copy_refused,
        } => {
            if !ok {
                return Err("daemon reported error querying XDP status".into());
            }
            let print = || -> std::io::Result<()> {
                writeln!(
                    out,
                    "\x1b[1;36meBPF XDP & Zero-Copy Packet Telemetry\x1b[0m"
                )?;
                writeln!(
                    out,
                    "  {:<24} {}",
                    "Interface:",
                    interface.unwrap_or_else(|| "none (unbound)".to_string())
                )?;
                writeln!(out, "  {:<24} {}", "Configured Mode:", mode)?;
                writeln!(out, "  {:<24} {}", "Bound Mode:", bound_mode)?;
                let attached = inactive_reason.is_none();
                // `unknown` when the attached program's id was not found (#560).
                let prog_str = match prog_id {
                    Some(id) => format!(" (prog id: {id})"),
                    None if attached && attached_mode != "none" => {
                        " (prog id: unknown)".to_string()
                    }
                    None => String::new(),
                };
                let why = inactive_reason
                    .map(|r| format!(" (not attached: {r})"))
                    .unwrap_or_default();
                writeln!(
                    out,
                    "  {:<24} {}{}{}",
                    "Attached BPF Mode:", attached_mode, prog_str, why
                )?;
                let zc_str = match (zero_copy_supported, zero_copy_refused) {
                    // Nothing attached (#564): nothing in use, whatever an
                    // older daemon says beside it.
                    _ if !attached => "\x1b[33mnot in use (nothing attached)\x1b[0m".to_string(),
                    (true, _) => {
                        "\x1b[32msupported (hardware zero-copy enabled)\x1b[0m".to_string()
                    }
                    (false, Some(why)) => format!("\x1b[33mnot in use: {why}\x1b[0m"),
                    (false, None) => {
                        "\x1b[33mnot in use (copy mode or fallback)\x1b[0m".to_string()
                    }
                };
                writeln!(out, "  {:<24} {}", "Zero-Copy:", zc_str)?;
                let hw_queues_str = if hardware_offload_queues.is_empty() {
                    "none".to_string()
                } else {
                    format!("{:?}", hardware_offload_queues)
                };
                writeln!(
                    out,
                    "  {:<24} {} (offloaded queues: {})",
                    "Queues:", queues_count, hw_queues_str
                )?;
                writeln!(out)?;
                writeln!(out, "\x1b[1mUMEM Shared Memory Pool:\x1b[0m")?;
                writeln!(out, "  {:<24} {}", "Slabs:", umem_slabs)?;
                writeln!(out, "  {:<24} {} B", "Chunk Size:", umem_chunk_size)?;
                writeln!(out, "  {:<24} {}", "Total Chunks:", umem_total_chunks)?;
                match umem_free_chunks {
                    Some(free) if umem_total_chunks > 0 => writeln!(
                        out,
                        "  {:<24} {} ({:.1}% available)",
                        "Free Chunks:",
                        free,
                        (free as f64 / umem_total_chunks as f64) * 100.0
                    )?,
                    Some(free) => writeln!(out, "  {:<24} {}", "Free Chunks:", free)?,
                    None => writeln!(out, "  {:<24} unknown", "Free Chunks:")?,
                }
                writeln!(out)?;
                writeln!(out, "\x1b[1mRing Drop Counters:\x1b[0m")?;
                writeln!(out, "  {:<24} {}", "Fill Ring Drops:", fill_ring_drops)?;
                writeln!(out, "  {:<24} {}", "RX Ring Drops:", rx_ring_drops)?;
                writeln!(out, "  {:<24} {}", "TX Ring Drops:", tx_ring_drops)?;
                writeln!(
                    out,
                    "  {:<24} {}",
                    "Completion Ring Drops:", completion_ring_drops
                )?;
                writeln!(
                    out,
                    "  {:<24} {}",
                    "RX Invalid Descs:", path.rx_invalid_descs
                )?;
                writeln!(
                    out,
                    "  {:<24} {}",
                    "TX Ring Empty (kicks):", path.tx_ring_empty_descs
                )?;
                writeln!(out)?;
                writeln!(out, "\x1b[1mTraffic Counters:\x1b[0m")?;
                writeln!(out, "  {:<24} {} pkts ({} B)", "RX:", rx_packets, rx_bytes)?;
                writeln!(out, "  {:<24} {} pkts ({} B)", "TX:", tx_packets, tx_bytes)?;
                writeln!(
                    out,
                    "  {:<24} {} malformed, {} not for this host, {} martian source, {} bad \
                     UDP checksum (dropped)",
                    "RX Rejected:",
                    path.rx_malformed,
                    path.rx_not_local,
                    path.rx_martian,
                    path.rx_bad_checksum
                )?;
                writeln!(
                    out,
                    "  {:<24} {} (ring full {}, frame build failed {}, ring stalled {})",
                    "TX via Kernel Socket:",
                    path.tx_kernel_fallbacks,
                    path.tx_ring_full,
                    path.tx_build_errors,
                    path.tx_stalled
                )?;
                // Dropped datagrams (a send the kernel refused, a frame the
                // device refused) are counted in the metrics, not here.
                writeln!(
                    out,
                    "  {:<24} {} (dropped datagrams: yip_udp_send_dropped_total in yipctl metrics)",
                    "TX Send Errors:", path.tx_errors
                )?;
                writeln!(
                    out,
                    "  {:<24} rx {} tx {}",
                    "Multi-buffer Frames:", path.rx_multi_buffer, path.tx_multi_buffer
                )
            };
            wr(print())
        }
        ControlResponse::Err { error, .. } => Err(error.into()),
        _ => Err("unexpected response format from daemon".into()),
    }
}

/// Set or update eBPF XDP hardware offload and attachment mode (#186).
pub fn run_cli_xdp_set(socket_path: &Path, mode: &str, json: bool) -> Result<(), CliError> {
    xdp_set(
        &mut |cmd| client_query(socket_path, cmd),
        mode,
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_xdp_set`] with the daemon behind `query`, printing to `out`.
pub fn xdp_set(
    query: &mut Query<'_>,
    mode: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let resp = query(ControlCmd::SetXdpMode {
        mode: mode.to_string(),
    })?;
    if json {
        return print_json_or_err(resp, out);
    }
    print_change(resp, out)
}

/// The TRANSPORT column's width: 16, or the longest transport shown, so a
/// long one does not shift the rest of its row.
fn transport_width(peers: &[PeerStats]) -> usize {
    peers
        .iter()
        .map(|p| p.transport.chars().count())
        .max()
        .unwrap_or(0)
        .max(16)
}

/// A peer's certificate state, green only when a CA certificate checks out.
fn cert_colored(status: &str) -> String {
    let colour = if status == "CA valid" { 32 } else { 33 };
    format!("\x1b[{colour}m{status}\x1b[0m")
}

#[cfg(unix)]
#[expect(clippy::too_many_arguments)]
pub fn render_top_dashboard(
    device: &str,
    version: &str,
    uptime_secs: u64,
    node_addr: &str,
    peers_count: usize,
    peers: &[PeerStats],
    rate_history: &mut Vec<f64>,
    last_tx: &mut u64,
    last_rx: &mut u64,
    first_tick: &mut bool,
    elapsed_secs: f64,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut total_tx = 0u64;
    let mut total_rx = 0u64;
    let mut total_fec_rec = 0u64;
    for p in peers {
        total_tx += p.tx_bytes;
        total_rx += p.rx_bytes;
        total_fec_rec += p.fec_recovered;
    }

    let delta_tx = if *first_tick {
        0.0
    } else {
        (total_tx.saturating_sub(*last_tx)) as f64 / elapsed_secs
    };
    let delta_rx = if *first_tick {
        0.0
    } else {
        (total_rx.saturating_sub(*last_rx)) as f64 / elapsed_secs
    };
    *first_tick = false;
    *last_tx = total_tx;
    *last_rx = total_rx;

    let combined_rate = delta_tx + delta_rx;
    if rate_history.len() >= 20 {
        rate_history.remove(0);
    }
    rate_history.push(combined_rate);

    let max_rate = rate_history.iter().copied().fold(1_000_000.0, f64::max);
    let tx_bar = render_bar(delta_tx, max_rate, 20);
    let rx_bar = render_bar(delta_rx, max_rate, 20);

    let _ = writeln!(
        &mut out,
        "\x1b[1;36myipctl top\x1b[0m — \x1b[1myipd\x1b[0m v{version} (Uptime: {})",
        format_duration(uptime_secs)
    );
    let _ = writeln!(
        &mut out,
        "Device: \x1b[1m{}\x1b[0m  Node: \x1b[36m{}\x1b[0m  Peers: \x1b[1;32m{}\x1b[0m  Total Healed: \x1b[1;32m{} pkts\x1b[0m",
        device, node_addr, peers_count, total_fec_rec
    );
    let _ = writeln!(
        &mut out,
        "Throughput:  \x1b[34mTX:\x1b[0m [\x1b[34m{}\x1b[0m] {:>10} (Total: {})",
        tx_bar,
        format_rate(delta_tx),
        format_bytes(total_tx)
    );
    let _ = writeln!(
        &mut out,
        "             \x1b[35mRX:\x1b[0m [\x1b[35m{}\x1b[0m] {:>10} (Total: {})",
        rx_bar,
        format_rate(delta_rx),
        format_bytes(total_rx)
    );
    let _ = writeln!(&mut out, "{}", "─".repeat(162));
    let tw = transport_width(peers);

    let _ = writeln!(
        &mut out,
        "\x1b[1;4m{:<39} {:<22} {:<8} {:<13} {:<tw$} {:<10} {:<24} {:<10} {:<12}\x1b[0m",
        "PEER",
        "ENDPOINT",
        "RTT",
        "STATE",
        "TRANSPORT",
        "CERT",
        "TX / RX",
        "FEC PARITY",
        "FEC RECOVERED"
    );
    for p in peers {
        let ep_str = p
            .endpoint
            .map(|a| a.to_string())
            .unwrap_or_else(|| "none".into());
        let rtt_str = fmt_rtt(p.rtt_ms);
        let traffic = format!(
            "{} / {}",
            format_bytes(p.tx_bytes),
            format_bytes(p.rx_bytes)
        );
        let parity = format!("{}%", p.fec_ratio_pct);
        let rec = format!("{} pkts", p.fec_recovered);
        let state_colored = match p.state.as_str() {
            "established" => format!("\x1b[32m{}\x1b[0m", p.state),
            "handshaking" => format!("\x1b[33m{}\x1b[0m", p.state),
            _ => format!("\x1b[90m{}\x1b[0m", p.state),
        };
        let cert_colored = cert_colored(&p.cert_status);
        let _ = writeln!(
            &mut out,
            "{:<39} {:<22} {:<8} {:<22} {:<tw$} {:<19} {:<24} {:<10} {:<12}",
            p.node_addr.to_string(),
            ep_str,
            rtt_str,
            state_colored,
            p.transport,
            cert_colored,
            traffic,
            parity,
            rec
        );
    }
    let _ = writeln!(&mut out, "{}", "─".repeat(162));
    // Only measured values: how many peers have a session, and how many
    // packets FEC has repaired. (It used to print "MESH HEALTHY", "Zero TCP
    // Retransmissions" and "100% loss concealment" whatever the state.)
    let established = peers.iter().filter(|p| p.state == "established").count();
    let fec = if total_fec_rec > 0 {
        let unit = if total_fec_rec == 1 {
            "packet"
        } else {
            "packets"
        };
        format!("\x1b[1;32m{total_fec_rec} {unit} repaired\x1b[0m")
    } else {
        "\x1b[1;36mno losses repaired yet\x1b[0m".to_string()
    };
    let _ = writeln!(
        &mut out,
        "{established}/{} peers established  |  Reed-Solomon FEC: {fec}",
        peers.len()
    );
    out
}

#[cfg(unix)]
/// Run real-time ANSI terminal top dashboard.
pub fn run_cli_top(socket_path: &Path, interval_ms: u64) -> Result<(), CliError> {
    top(
        &mut |cmd| client_query(socket_path, cmd),
        interval_ms,
        &mut std::io::stdout(),
        &mut |interval| {
            std::thread::sleep(interval);
            true
        },
    )
}

#[cfg(unix)]
/// [`run_cli_top`] with the daemon behind `query`, drawing to `out`.
/// Between frames `pause` waits out the interval and says whether to draw
/// another; [`run_cli_top`]'s always does, so it runs until it is killed or
/// a write fails. The cursor is shown again when it stops.
pub fn top(
    query: &mut Query<'_>,
    interval_ms: u64,
    out: &mut dyn Write,
    pause: &mut dyn FnMut(Duration) -> bool,
) -> Result<(), CliError> {
    let result = top_frames(query, interval_ms, out, pause);
    let _ = writeln!(out, "\x1b[?25h\x1b[0m");
    let _ = out.flush();
    wr(result)
}

#[cfg(unix)]
fn top_frames(
    query: &mut Query<'_>,
    interval_ms: u64,
    out: &mut dyn Write,
    pause: &mut dyn FnMut(Duration) -> bool,
) -> std::io::Result<()> {
    let mut rate_history: Vec<f64> = Vec::with_capacity(20);
    let mut last_tx = 0u64;
    let mut last_rx = 0u64;
    let mut last_time = Instant::now();
    let mut first_tick = true;

    write!(out, "\x1b[?25l")?;
    let _ = out.flush();

    loop {
        let status_resp = query(ControlCmd::Status);
        let peers_resp = query(ControlCmd::ListPeers);

        let now = Instant::now();
        let elapsed_secs = last_time.elapsed().as_secs_f64().max(0.001);
        last_time = now;

        write!(out, "\x1b[2J\x1b[H")?;

        match (status_resp, peers_resp) {
            (
                Ok(ControlResponse::Status {
                    version,
                    node_addr,
                    device,
                    peers_count,
                    uptime_secs,
                    ..
                }),
                Ok(ControlResponse::ListPeers { peers, .. }),
            ) => {
                let dashboard = render_top_dashboard(
                    &device,
                    &version,
                    uptime_secs,
                    &node_addr,
                    peers_count,
                    &peers,
                    &mut rate_history,
                    &mut last_tx,
                    &mut last_rx,
                    &mut first_tick,
                    elapsed_secs,
                );
                write!(out, "{dashboard}")?;
            }
            (Err(e), _) | (_, Err(e)) => {
                writeln!(
                    out,
                    "\x1b[1;31mError connecting to yipd control socket:\x1b[0m {e}"
                )?;
                writeln!(
                    out,
                    "Retrying in {}ms... (press Ctrl+C to exit)",
                    interval_ms
                )?;
            }
            _ => {
                writeln!(out, "Waiting for daemon telemetry...")?;
            }
        }

        let _ = out.flush();
        if !pause(Duration::from_millis(interval_ms)) {
            return Ok(());
        }
    }
}

/// Dynamically reload daemon configuration from disk.
pub fn run_cli_reload(
    socket_path: &Path,
    custom_path: Option<&str>,
    json: bool,
) -> std::io::Result<()> {
    reload(
        &mut |cmd| client_query(socket_path, cmd),
        custom_path,
        json,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// [`run_cli_reload`] with the daemon behind `query`, printing to `out`
/// and the deprecation notice to `err`.
pub fn reload(
    query: &mut Query<'_>,
    custom_path: Option<&str>,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> std::io::Result<()> {
    if custom_path.is_some() {
        writeln!(
            err,
            "yipctl: reload CONFIG_FILE is deprecated: only root and the daemon's user may \
             pass one, and a later version drops it. Edit the daemon's config file instead."
        )?;
    }
    let cmd = ControlCmd::Reload {
        path: custom_path.map(|s| s.to_string()),
    };
    let resp = query(cmd).map_err(std::io::Error::other)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
        writeln!(out, "{text}")?;
        // The exit status says whether it reloaded, as without --json.
        return match resp {
            ControlResponse::Reload { ok: true, .. } => Ok(()),
            ControlResponse::Reload { message, .. } => Err(std::io::Error::other(message)),
            ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
            other => Err(std::io::Error::other(format!(
                "unexpected response: {other:?}"
            ))),
        };
    }
    match resp {
        ControlResponse::Reload { ok, message, .. } => {
            if ok {
                writeln!(out, "{message}")
            } else {
                Err(std::io::Error::other(message))
            }
        }
        ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
        other => Err(std::io::Error::other(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

/// Rename this node's local device name via the control socket (#383).
pub fn rename(
    query: &mut Query<'_>,
    name: &str,
    json: bool,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let resp = query(ControlCmd::Rename {
        name: name.to_string(),
    })
    .map_err(std::io::Error::other)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
        return writeln!(out, "{text}");
    }
    match resp {
        ControlResponse::Ack { ok, message } => {
            if ok {
                writeln!(out, "\x1b[1;32m✓\x1b[0m {message}")
            } else {
                Err(std::io::Error::other(message))
            }
        }
        ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
        other => Err(std::io::Error::other(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

/// Inspect runtime DNS stub resolver and split-DNS status via the control socket (#383, #375).
pub fn dns_status(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> std::io::Result<()> {
    let resp = query(ControlCmd::DnsStatus).map_err(std::io::Error::other)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
        return writeln!(out, "{text}");
    }
    match resp {
        ControlResponse::DnsStatus {
            ok,
            enabled,
            listen_addr,
            os_backend,
            mesh_domain,
            fallback_upstreams,
            split_rules,
        } => {
            if !ok {
                return Err(std::io::Error::other("failed to retrieve DNS status"));
            }
            writeln!(out, "DNS Status:")?;
            writeln!(
                out,
                "  Enabled:            {}",
                if enabled { "yes" } else { "no" }
            )?;
            writeln!(
                out,
                "  Listen Address:     {}",
                listen_addr.as_deref().unwrap_or("(none)")
            )?;
            writeln!(out, "  OS Backend:         {os_backend}")?;
            writeln!(out, "  Mesh Domain:        {mesh_domain}")?;
            if fallback_upstreams.is_empty() {
                writeln!(out, "  Fallback Upstreams: (none)")?;
            } else {
                writeln!(
                    out,
                    "  Fallback Upstreams: {}",
                    fallback_upstreams.join(", ")
                )?;
            }
            if split_rules.is_empty() {
                writeln!(out, "  Split-DNS Rules:    (none)")?;
            } else {
                writeln!(out, "  Split-DNS Rules ({}):", split_rules.len())?;
                for rule in split_rules {
                    writeln!(
                        out,
                        "    - {} -> [{}] ({})",
                        rule.domain,
                        rule.upstreams.join(", "),
                        rule.origin
                    )?;
                }
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
        other => Err(std::io::Error::other(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

/// Query the daemon's `NameTable` directly via the control socket (#383).
pub fn dns_lookup(
    query: &mut Query<'_>,
    name: &str,
    json: bool,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let resp = query(ControlCmd::DnsLookup {
        name: name.to_string(),
    })
    .map_err(std::io::Error::other)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
        return writeln!(out, "{text}");
    }
    match resp {
        ControlResponse::DnsLookup {
            ok,
            query: q,
            found,
            canonical_name,
            fqdn,
            ipv6,
            ipv4,
            source,
        } => {
            if !ok {
                return Err(std::io::Error::other("DNS lookup failed"));
            }
            if !found {
                writeln!(out, "DNS Lookup: {q} (not found)")?;
                return Ok(());
            }
            writeln!(out, "DNS Lookup: {q}")?;
            if let Some(c) = canonical_name {
                writeln!(out, "  Name:   {c}")?;
            }
            if let Some(f) = fqdn {
                writeln!(out, "  FQDN:   {f}")?;
            }
            if let Some(v6) = ipv6 {
                writeln!(out, "  IPv6:   {v6}")?;
            }
            if let Some(v4) = ipv4 {
                writeln!(out, "  IPv4:   {v4}")?;
            }
            if let Some(s) = source {
                writeln!(out, "  Source: {s}")?;
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
        other => Err(std::io::Error::other(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

/// Inspect runtime opt-in mDNS / DNS-SD mesh reflector status via the control socket (#383).
pub fn mdns_status(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> std::io::Result<()> {
    let resp = query(ControlCmd::MdnsStatus).map_err(std::io::Error::other)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
        return writeln!(out, "{text}");
    }
    match resp {
        ControlResponse::MdnsStatus {
            ok,
            enabled,
            services,
            interfaces,
            reflected_services,
        } => {
            if !ok {
                return Err(std::io::Error::other("failed to retrieve mDNS status"));
            }
            writeln!(out, "mDNS Status:")?;
            writeln!(
                out,
                "  Enabled:            {}",
                if enabled { "yes" } else { "no" }
            )?;
            if !enabled {
                writeln!(
                    out,
                    "  The mDNS reflector is not ready yet; it can't be switched on in this version."
                )?;
                return Ok(());
            }
            if services.is_empty() {
                writeln!(out, "  Services:           (none)")?;
            } else {
                writeln!(out, "  Services:           {}", services.join(", "))?;
            }
            if interfaces.is_empty() {
                writeln!(out, "  Interfaces:         (none)")?;
            } else {
                writeln!(out, "  Interfaces:         {}", interfaces.join(", "))?;
            }
            if reflected_services.is_empty() {
                writeln!(out, "  Reflected Services: (none)")?;
            } else {
                writeln!(out, "  Reflected Services ({}):", reflected_services.len())?;
                for svc in reflected_services {
                    // Unknown parts say so (#559), not an empty host or port 0.
                    let host = if svc.host.is_empty() {
                        "unknown"
                    } else {
                        svc.host.as_str()
                    };
                    let port = svc.port.map_or("unknown".to_string(), |p| p.to_string());
                    writeln!(
                        out,
                        "    - {} ({}) -> {host}:{port} [peer {}]",
                        svc.instance, svc.service_type, svc.peer_node_id
                    )?;
                }
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
        other => Err(std::io::Error::other(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

/// Inspect active running daemon configuration.
pub fn run_cli_config(socket_path: &Path, json: bool) -> std::io::Result<()> {
    show_config(
        &mut |cmd| client_query(socket_path, cmd),
        json,
        &mut std::io::stdout(),
    )
}

/// [`run_cli_config`] with the daemon behind `query`, printing to `out`.
pub fn show_config(query: &mut Query<'_>, json: bool, out: &mut dyn Write) -> std::io::Result<()> {
    let resp = query(ControlCmd::GetConfig).map_err(std::io::Error::other)?;
    if json {
        let text = serde_json::to_string_pretty(&resp).map_err(std::io::Error::other)?;
        return writeln!(out, "{text}");
    }
    match resp {
        ControlResponse::Config { ok, config } => {
            if !ok {
                return Err(std::io::Error::other("failed to retrieve daemon config"));
            }
            writeln!(
                out,
                "\x1b[1;32m●\x1b[0m \x1b[1mActive Daemon Configuration\x1b[0m"
            )?;
            writeln!(out, "  Device:     \x1b[1m{}\x1b[0m", config.device)?;
            if let Some(ref pk) = config.public_key {
                writeln!(out, "  Public Key: \x1b[33m{}\x1b[0m", pk)?;
            }
            if let Some(ref l) = config.listen {
                writeln!(out, "  Listen:     {}", l)?;
            }
            if let Some(ref rdv) = config.rendezvous {
                writeln!(out, "  Rendezvous: {}", rdv)?;
            }
            if let Some(ref nid) = config.network_id {
                writeln!(out, "  Network ID: {}", nid)?;
            }
            if let Some(ref fec) = config.fec {
                writeln!(
                    out,
                    "  FEC:        preset={} redundancy={}",
                    fec.preset,
                    fec_redundancy_label(fec)
                )?;
            }
            if let Some(ref daita) = config.daita {
                writeln!(
                    out,
                    "  DAITA:      preset={} buckets={:?} burst_max={} jitter={}ms",
                    daita.preset, daita.buckets, daita.cover_burst_max, daita.jitter_max_ms
                )?;
            }
            if let Some(ref st) = config.split_tunnel {
                writeln!(out, "  Split:      enabled={} mode={}", st.enabled, st.mode)?;
            }
            writeln!(out, "  Peers ({}):", config.peers.len())?;
            for p in &config.peers {
                let alias = p.alias.as_deref().unwrap_or("-");
                let ep = p.endpoint.as_deref().unwrap_or("-");
                let tr = p.transport.as_deref().unwrap_or("-");
                writeln!(
                    out,
                    "    • {} alias={} endpoint={} transport={}",
                    p.public_key, alias, ep, tr
                )?;
            }
            Ok(())
        }
        ControlResponse::Err { error, .. } => Err(std::io::Error::other(error)),
        other => Err(std::io::Error::other(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn xdp_set_waits_longer_than_a_query() {
        use super::{client_wait, ControlCmd, XDP_SET_TIMEOUT};
        let set = ControlCmd::SetXdpMode {
            mode: "native".into(),
        };
        assert_eq!(client_wait(&set), XDP_SET_TIMEOUT);
        assert_eq!(
            client_wait(&ControlCmd::GetXdpStatus),
            std::time::Duration::from_secs(3)
        );
        assert!(XDP_SET_TIMEOUT > client_wait(&ControlCmd::Status));
    }

    #[test]
    fn a_cli_error_converts_to_its_message() {
        use super::CliError;
        assert_eq!(
            String::from(CliError::Msg("no such peer".into())),
            "no such peer"
        );
        let w = CliError::Write(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        let text = String::from(w);
        assert!(text.starts_with("cannot write output: "), "{text}");
        assert!(text.contains("roken pipe"), "{text}");
    }

    fn cred(uid: u32, gid: u32, groups: &[u32]) -> yip_io::PeerCred {
        yip_io::PeerCred {
            uid,
            gid,
            groups: groups.to_vec(),
        }
    }

    fn roles() -> super::ControlRoles {
        use super::{ControlRoles, Principals};
        ControlRoles {
            read: Principals {
                uids: vec![],
                gids: vec![960],
            },
            operate: Principals {
                uids: vec![3000],
                gids: vec![961],
            },
            admin: Principals {
                uids: vec![4000],
                gids: vec![962],
            },
        }
    }

    /// Root and the daemon's user hold every tier and may name files; the
    /// roles give the rest their highest tier, primary or supplementary
    /// group; nobody else, and no unreadable credentials, gets in.
    #[test]
    fn each_peer_gets_its_highest_role() {
        use super::Grant;
        use yip_proto::control::ControlTier::{Admin, Operate, Read};
        let (r, daemon) = (roles(), 1000);
        let grant = |c: yip_io::PeerCred| r.grant(Some(&c), daemon);
        let g = |tier, owner| Some(Grant { tier, owner });
        assert_eq!(grant(cred(0, 0, &[])), g(Admin, true));
        assert_eq!(grant(cred(daemon, 5, &[])), g(Admin, true));
        assert_eq!(grant(cred(4000, 5, &[])), g(Admin, false));
        assert_eq!(grant(cred(2000, 5, &[962])), g(Admin, false));
        assert_eq!(grant(cred(3000, 5, &[])), g(Operate, false));
        assert_eq!(grant(cred(2000, 961, &[])), g(Operate, false));
        assert_eq!(
            grant(cred(2000, 960, &[961])),
            g(Operate, false),
            "the higher"
        );
        assert_eq!(grant(cred(2000, 960, &[])), g(Read, false));
        assert_eq!(grant(cred(2000, 5, &[1, 960])), g(Read, false));
        assert_eq!(grant(cred(2000, 5, &[1])), None);
        assert_eq!(r.grant(None, daemon), None);
        let nobody = super::ControlRoles::default();
        assert_eq!(nobody.grant(Some(&cred(2000, 960, &[960])), daemon), None);
    }

    /// Defaults: the control group reads, `yip-operators` operates (when it
    /// exists), nobody else administers; a configured list replaces its
    /// default, and an empty one grants nothing.
    #[test]
    fn roles_resolve_with_their_defaults() {
        use super::{ControlRoles, Principals, SocketAccess};
        use crate::config::{ControlPrincipal as P, ControlRolesSpec};
        let access = |group: Option<&str>| SocketAccess {
            group: group.map(str::to_owned),
            mode: None,
        };
        let root_gid = super::lookup_group_gid("root").expect("a root group");
        let d = ControlRoles::resolve(&ControlRolesSpec::default(), &access(Some("root")));
        assert_eq!(d.read.gids, vec![root_gid]);
        assert_eq!(
            d.operate.gids,
            super::lookup_group_gid("yip-operators")
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(d.admin, Principals::default());
        assert_eq!(
            ControlRoles::resolve(&ControlRolesSpec::default(), &access(None)).read,
            Principals::default()
        );
        let spec = ControlRolesSpec {
            read: Some(vec![]),
            operate: Some(vec![
                P::Uid(7),
                P::User("root".into()),
                P::Group("no such group yip".into()),
            ]),
            admin: Some(vec![P::Gid(9), P::User("no such user yip".into())]),
        };
        let c = ControlRoles::resolve(&spec, &access(Some("root")));
        assert_eq!(c.read, Principals::default());
        assert_eq!(
            c.operate,
            Principals {
                uids: vec![0, 7],
                gids: vec![]
            },
            "sorted, so a reordered spec resolves the same"
        );
        assert_eq!(
            c.admin,
            Principals {
                uids: vec![],
                gids: vec![9]
            }
        );
    }

    /// Others leave root and the daemon's user their reserved slots, read
    /// leaves operate and admin theirs, and no one other user holds more
    /// than their share.
    #[test]
    fn connection_slots_are_kept_for_higher_roles_and_shared_out() {
        use super::{
            may_open, Grant, MAX_CLIENTS_PER_UID as PER_UID, MAX_CONCURRENT_CLIENTS as MAX,
            RESERVED_OPERATOR_CLIENTS as OPS, RESERVED_OWNER_CLIENTS as OWNERS,
        };
        use yip_proto::control::ControlTier::{Admin, Operate, Read};
        let g = |tier, owner| Grant { tier, owner };
        let edge = |grant, limit: usize| {
            assert!(may_open(limit - 1, 0, grant), "{grant:?} below {limit}");
            assert!(!may_open(limit, 0, grant), "{grant:?} at {limit}");
        };
        edge(g(Admin, true), MAX);
        edge(g(Admin, false), MAX - OWNERS);
        edge(g(Operate, false), MAX - OWNERS);
        edge(g(Read, false), MAX - OWNERS - OPS);
        for grant in [g(Read, false), g(Operate, false), g(Admin, false)] {
            assert!(may_open(0, PER_UID - 1, grant));
            assert!(
                !may_open(0, PER_UID, grant),
                "{grant:?} over the per-user cap"
            );
        }
        assert!(
            may_open(0, PER_UID, g(Admin, true)),
            "owners have no per-user cap"
        );
    }

    #[test]
    fn a_slot_counts_against_its_user_until_dropped() {
        use super::{ClientSlot, Grant, CLIENTS_BY_UID, MAX_CLIENTS_PER_UID};
        use yip_proto::control::ControlTier::{Admin, Read};
        let uid = 4_000_000_123;
        let (reader, owner) = (
            Grant {
                tier: Read,
                owner: false,
            },
            Grant {
                tier: Admin,
                owner: true,
            },
        );
        let held = |u| CLIENTS_BY_UID.lock().unwrap().get(&u).copied().unwrap_or(0);
        let mut slots: Vec<_> = (0..MAX_CLIENTS_PER_UID)
            .map(|_| ClientSlot::take(uid, reader).expect("a slot"))
            .collect();
        assert_eq!(held(uid), MAX_CLIENTS_PER_UID);
        assert!(ClientSlot::take(uid, reader).is_none(), "over the cap");
        let mine = ClientSlot::take(uid, owner).expect("an owner is not capped");
        assert_eq!(held(uid), MAX_CLIENTS_PER_UID, "an owner is not counted");
        drop(mine);
        slots.pop();
        assert_eq!(
            held(uid),
            MAX_CLIENTS_PER_UID - 1,
            "one given back, the rest still held"
        );
        assert!(ClientSlot::take(uid, reader).is_some_and(|s| {
            slots.push(s);
            true
        }));
        drop(slots);
        assert_eq!(held(uid), 0);
        assert!(!CLIENTS_BY_UID.lock().unwrap().contains_key(&uid));
    }

    /// The role must cover the command, only owners name files, and the
    /// version decides which fields are allowed.
    #[test]
    fn admit_checks_role_files_and_fields() {
        use super::{admit, ControlCmd, ErrorCode, Grant};
        use yip_proto::control::ControlTier::{Admin, Operate, Read};
        let g = |tier, owner| Grant { tier, owner };
        let code = |r: Result<Option<&'static str>, (ErrorCode, String)>| r.map_err(|(c, _)| c);
        let fec = ControlCmd::SetFecConfig {
            preset: None,
            redundancy_pct: None,
            data_shards: None,
            parity_shards: None,
        };
        let rm = ControlCmd::RemovePeer {
            public_key: "00".into(),
        };
        let reload_path = ControlCmd::Reload {
            path: Some("/etc/shadow".into()),
        };
        assert_eq!(
            code(admit(&ControlCmd::Status, g(Read, false), 1)),
            Ok(None)
        );
        assert_eq!(
            code(admit(&fec, g(Read, false), 1)),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(code(admit(&fec, g(Operate, false), 1)), Ok(None));
        assert_eq!(
            code(admit(&rm, g(Operate, false), 1)),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(code(admit(&rm, g(Admin, false), 1)), Ok(None));
        let (_, msg) = admit(&rm, g(Read, false), 1).unwrap_err();
        assert!(
            msg.contains("`remove_peer` needs the admin role; you have read"),
            "{msg}"
        );
        // Files: an admin who is not an owner names none; an owner may on
        // version 0, with a deprecation note, and not on version 1.
        assert_eq!(
            code(admit(&reload_path, g(Admin, false), 0)),
            Err(ErrorCode::Forbidden)
        );
        let note = admit(&reload_path, g(Admin, true), 0).expect("allowed on v0");
        assert!(note.is_some_and(|n| n.contains("deprecated")), "{note:?}");
        assert_eq!(
            code(admit(&reload_path, g(Admin, true), 1)),
            Err(ErrorCode::FieldNotAllowed)
        );
        assert_eq!(
            code(admit(
                &ControlCmd::Reload { path: None },
                g(Admin, false),
                1
            )),
            Ok(None)
        );
    }

    /// A reload compares the role entries as configured: the defaults stay
    /// the defaults even if their group appears later, the order does not
    /// count, and a different entry is a change even if it names nobody.
    #[test]
    fn a_reload_compares_the_configured_role_entries() {
        use super::{ControlHandle, SocketAccess};
        use crate::config::{ControlPrincipal as P, ControlRolesSpec};
        let dir = scratch("roles-reload");
        let access = SocketAccess {
            group: Some("no such group yip".into()),
            mode: None,
        };
        let spec = ControlRolesSpec {
            read: Some(vec![P::Uid(4242), P::Gid(4243)]),
            ..ControlRolesSpec::default()
        };
        let h = ControlHandle::bind_with_roles(dir.join("ctl"), &access, &spec).unwrap();
        assert!(!h.changes_roles(&spec));
        let reordered = ControlRolesSpec {
            read: Some(vec![P::Gid(4243), P::Uid(4242)]),
            ..ControlRolesSpec::default()
        };
        assert!(!h.changes_roles(&reordered));
        let root_by_name = ControlRolesSpec {
            read: Some(vec![P::Uid(4242), P::Gid(4243)]),
            admin: Some(vec![P::Group("root".into())]),
            ..ControlRolesSpec::default()
        };
        let root_by_gid = ControlRolesSpec {
            admin: Some(vec![P::Gid(0), P::Gid(0)]),
            ..root_by_name.clone()
        };
        let mut h2 =
            ControlHandle::bind_with_roles(dir.join("ctl2"), &access, &root_by_name).unwrap();
        assert!(!h2.changes_roles(&root_by_gid));
        assert!(!h2.resolves_differently(&root_by_gid));
        // As if `root` had not existed at the start: the same entries, but
        // the socket's ids are not what they resolve to now.
        h2.roles = std::sync::Arc::new(super::ControlRoles::default());
        assert!(!h2.changes_roles(&root_by_name));
        assert!(h2.resolves_differently(&root_by_name));
        drop(h2);
        let nobody_more = ControlRolesSpec {
            admin: Some(vec![P::User("no such user yip".into())]),
            ..spec.clone()
        };
        assert!(h.changes_roles(&nobody_more));
        assert!(h.changes_roles(&ControlRolesSpec::default()));
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A user named in one list and given by uid in the other is the same
    /// entry, whichever of the two the socket was bound with.
    #[test]
    fn a_reload_matches_a_user_name_to_its_uid() {
        use super::{ControlHandle, SocketAccess};
        use crate::config::{ControlPrincipal as P, ControlRolesSpec};
        let dir = scratch("roles-user-uid");
        let access = SocketAccess {
            group: Some("no such group yip".into()),
            mode: None,
        };
        let by_name = ControlRolesSpec {
            admin: Some(vec![P::User("root".into())]),
            ..ControlRolesSpec::default()
        };
        let by_uid = ControlRolesSpec {
            admin: Some(vec![P::Uid(0)]),
            ..ControlRolesSpec::default()
        };
        let h = ControlHandle::bind_with_roles(dir.join("ctl"), &access, &by_name).unwrap();
        assert!(!h.changes_roles(&by_uid), "running by name, new by uid");
        drop(h);
        let h = ControlHandle::bind_with_roles(dir.join("ctl2"), &access, &by_uid).unwrap();
        assert!(!h.changes_roles(&by_name), "running by uid, new by name");
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fewer entries or more entries in a role is a change, in each of the
    /// three roles.
    #[test]
    fn a_reload_with_a_subset_or_a_superset_of_a_role_is_a_change() {
        use super::{ControlHandle, SocketAccess};
        use crate::config::{ControlPrincipal as P, ControlRolesSpec};
        let dir = scratch("roles-subset");
        let access = SocketAccess {
            group: Some("no such group yip".into()),
            mode: None,
        };
        let with = |role: usize, list: &[u32]| {
            let list = Some(list.iter().map(|&u| P::Uid(u)).collect());
            let mut spec = ControlRolesSpec::default();
            match role {
                0 => spec.read = list,
                1 => spec.operate = list,
                _ => spec.admin = list,
            }
            spec
        };
        for (role, name) in ["read", "operate", "admin"].into_iter().enumerate() {
            let running = with(role, &[4242, 4244]);
            let h = ControlHandle::bind_with_roles(dir.join(name), &access, &running).unwrap();
            assert!(!h.changes_roles(&running), "{name}: the same list");
            assert!(h.changes_roles(&with(role, &[4242])), "{name}: a subset");
            assert!(
                h.changes_roles(&with(role, &[4242, 4244, 4245])),
                "{name}: a superset"
            );
            drop(h);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A configured name that does not exist is reported; a missing default
    /// group is not.
    #[test]
    fn missing_configured_names_are_reported() {
        use super::{ControlRoles, SocketAccess};
        use crate::config::{ControlPrincipal as P, ControlRolesSpec};
        let access = SocketAccess {
            group: Some("no such group yip".into()),
            mode: None,
        };
        let (_, quiet) = ControlRoles::resolve_reporting(&ControlRolesSpec::default(), &access);
        assert!(quiet.is_empty(), "{quiet:?}");
        let spec = ControlRolesSpec {
            admin: Some(vec![P::User("no such user yip".into()), P::Uid(5)]),
            ..ControlRolesSpec::default()
        };
        let (roles, warnings) = ControlRoles::resolve_reporting(&spec, &access);
        assert_eq!(roles.admin.uids, vec![5]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("control_admin") && warnings[0].contains("no such user yip"));
    }

    fn subscribed_session(interval_ms: u64) -> (super::Session, super::MetricsSlot, Instant) {
        use super::{Grant, Session, TelemetrySource};
        use yip_proto::control::ControlTier::Read;
        let source = std::sync::Arc::new(TelemetrySource::default());
        *source.metrics.write().unwrap() =
            Some(std::sync::Arc::new(crate::metrics::MetricsRegistry::new()));
        let mut session = Session {
            version: 1,
            grant: Grant {
                tier: Read,
                owner: false,
            },
            metrics: source.clone(),
            subscription: None,
        };
        session.subscribe(interval_ms, true).expect("subscribed");
        let t0 = session.subscription.as_ref().unwrap().next;
        (session, source, t0)
    }

    /// A frame is due at each interval, not before; a late one does not
    /// bring on a burst, the next comes an interval after it.
    #[test]
    fn frames_come_once_per_interval_without_bursts() {
        let (mut s, _, t0) = subscribed_session(100);
        let ms = Duration::from_millis;
        let seq = |frame: super::Frame| -> u64 {
            let v: serde_json::Value = serde_json::from_slice(&frame.bytes()).unwrap();
            v["telemetry"]["seq"].as_u64().unwrap()
        };
        assert_eq!(s.frame_if_due(t0).map(seq), Some(0), "the first at once");
        assert!(
            s.frame_if_due(t0 + ms(99)).is_none(),
            "not before the interval"
        );
        assert_eq!(s.frame_if_due(t0 + ms(100)).map(seq), Some(1));
        assert_eq!(s.frame_if_due(t0 + ms(1000)).map(seq), Some(2), "late");
        assert!(s.frame_if_due(t0 + ms(1049)).is_none(), "no burst");
        assert_eq!(s.frame_if_due(t0 + ms(1050)).map(seq), Some(3));
    }

    /// The peers go out in the first frame and again only after the daemon
    /// refreshes them.
    #[test]
    fn peers_are_sent_only_after_a_refresh() {
        let (mut s, source, t0) = subscribed_session(100);
        let ms = Duration::from_millis;
        let has_peers = |frame: super::Frame| -> bool {
            let v: serde_json::Value = serde_json::from_slice(&frame.bytes()).unwrap();
            v["telemetry"].get("peers").is_some()
        };
        assert_eq!(s.frame_if_due(t0).map(has_peers), Some(true));
        assert_eq!(s.frame_if_due(t0 + ms(100)).map(has_peers), Some(false));
        let metrics = source.metrics.read().unwrap().clone().unwrap();
        metrics.update_peer_stats(Vec::new());
        assert_eq!(
            s.frame_if_due(t0 + ms(200)).map(has_peers),
            Some(true),
            "refreshed"
        );
        assert_eq!(s.frame_if_due(t0 + ms(300)).map(has_peers), Some(false));
    }

    /// One serialized snapshot serves every subscriber for 50 ms.
    #[test]
    fn a_snapshot_is_reused_for_half_the_shortest_interval() {
        let (_, source, t0) = subscribed_session(100);
        let ms = Duration::from_millis;
        let snap = |at| source.parts(at).unwrap().0;
        let first = snap(t0);
        assert!(std::sync::Arc::ptr_eq(&first, &snap(t0 + ms(49))), "reused");
        assert!(
            !std::sync::Arc::ptr_eq(&first, &snap(t0 + ms(50))),
            "rebuilt"
        );
    }

    /// A frame comes out whole however little each write takes, and a
    /// writer that takes nothing is an error, not a spin.
    #[test]
    fn a_frame_is_written_whole_through_short_writes() {
        struct Trickle(Vec<u8>, usize);
        impl std::io::Write for Trickle {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.1 += 1;
                if self.1.is_multiple_of(3) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let n = buf.len().min(3);
                self.0.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct Full;
        impl std::io::Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Ok(0)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for peers in [None, Some(r#"[{"a":1}]"#.into())] {
            let frame = super::Frame {
                head: r#"{"ok":true,"telemetry":{"seq":7,"snapshot":"#.into(),
                snapshot: r#"{"uptime_seconds":1}"#.into(),
                peers,
            };
            let mut out = Trickle(Vec::new(), 0);
            frame.write_to(&mut out).expect("written");
            assert_eq!(out.0, frame.bytes());
            let v: serde_json::Value = serde_json::from_slice(&out.0).expect("one JSON line");
            assert_eq!(v["telemetry"]["seq"], 7);
            assert_eq!(v["telemetry"].get("peers").is_some(), frame.peers.is_some());
            assert!(out.0.ends_with(b"}}\n"));
            let err = frame.write_to(&mut Full).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yip-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn no_temp_dirs(dir: &Path) -> bool {
        !std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with(".yc"))
    }

    #[test]
    fn a_socket_without_permission_names_the_group() {
        let p = std::path::Path::new("/run/yipd/yip.sock");
        let denied = super::connect_error(p, &std::io::ErrorKind::PermissionDenied.into());
        assert!(denied.contains("usermod -aG yip <user>"), "{denied}");
        let missing = super::connect_error(p, &std::io::ErrorKind::NotFound.into());
        assert!(!missing.contains("usermod"), "{missing}");
        assert!(missing.contains("-c"), "{missing}");
    }

    /// Whether the effective user is root, who connects to any socket.
    fn running_as_root() -> bool {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                let uid = s.lines().find(|l| l.starts_with("Uid:"))?;
                Some(uid.split_whitespace().nth(2) == Some("0"))
            })
            .unwrap_or(false)
    }

    #[test]
    fn bind_private_replaces_a_stale_socket_only() {
        let dir = scratch("bp-stale");
        let sock = dir.join("ctl");
        drop(bind_private(&sock).unwrap());
        // The first listener is gone but its socket file stays: stale.
        let live = bind_private(&sock).expect("stale socket replaced");
        // A socket something still listens on is not taken over.
        let err = bind_private(&sock).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        assert!(
            err.to_string().contains("served by another process"),
            "{err}"
        );
        // One this user may not connect to is not known to be stale.
        if !running_as_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = bind_private(&sock).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
            assert!(err.to_string().contains("not replacing it"), "{err}");
            assert!(std::fs::symlink_metadata(&sock).is_ok());
        }
        drop(live);

        let file = dir.join("file");
        std::fs::write(&file, b"keep").unwrap();
        let err = bind_private(&file).unwrap_err().to_string();
        assert!(
            err.contains("file") && err.contains("not a socket"),
            "{err}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");

        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("nowhere"), &link).unwrap();
        assert!(bind_private(&link).is_err(), "dangling symlink refused");
        assert!(std::fs::symlink_metadata(&link).is_ok());
        assert!(!dir.join("nowhere").exists());

        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert!(bind_private(&sub).is_err(), "directory refused");
        assert!(no_temp_dirs(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A control socket from `--control-default` that cannot be opened is
    /// left out and yipd runs on; one the operator named stops it (#567).
    #[test]
    fn only_a_default_control_socket_may_fail_to_open() {
        let dir = scratch("open-default");
        let blocker = dir.join("file");
        std::fs::write(&blocker, b"x").unwrap();
        let mut config = crate::config::Config::parse(
            "device=yip0\nlisten=127.0.0.1:443\n\
             local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
             local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n",
        )
        .unwrap();
        assert!(ControlHandle::open_configured(&config).unwrap().is_none());
        crate::config::CliOverrides {
            control_default: Some(blocker.join("yip.sock")),
            ..Default::default()
        }
        .apply_to(&mut config);
        assert!(config.control_socket_optional);
        assert!(ControlHandle::open_configured(&config).unwrap().is_none());
        config.control_socket_optional = false;
        assert!(ControlHandle::open_configured(&config).is_err());
        // The config's own control_socket= wins over the default.
        let mut named = crate::config::Config::parse(
            "control_socket=/run/me/ctl.sock\ndevice=yip0\nlisten=127.0.0.1:443\n\
             local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
             local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
             [peer]\npublic_key=00000000000000000000000000000000000000000000000000000000000000bb\n",
        )
        .unwrap();
        crate::config::CliOverrides {
            control_default: Some("/run/yipd/yip.sock".into()),
            ..Default::default()
        }
        .apply_to(&mut named);
        assert_eq!(
            named.control_socket.as_deref(),
            Some(Path::new("/run/me/ctl.sock"))
        );
        assert!(!named.control_socket_optional);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_private_names_are_random_and_a_long_path_is_refused() {
        let dir = scratch("bp-long");
        let long = dir.join("x".repeat(90)).join("ctl");
        std::fs::create_dir_all(long.parent().unwrap()).unwrap();
        let err = bind_private(&long).unwrap_err().to_string();
        assert!(
            err.contains("too long") && err.contains("limit 107"),
            "{err}"
        );
        assert!(no_temp_dirs(long.parent().unwrap()));
        let err = bind_private(Path::new("/")).unwrap_err().to_string();
        assert!(err.contains('/'), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A temporary path of exactly 107 bytes binds; one more is refused.
    #[test]
    fn bind_private_accepts_the_longest_socket_path_that_fits() {
        let dir = scratch("bp-edge");
        // tmp = parent + "/" + ".yc" + 16 hex + "/s" = parent + 22 bytes.
        let base = dir.as_os_str().len();
        let pad = |total: usize| dir.join("p".repeat(total - base - 1));
        let ok = pad(107 - 22);
        std::fs::create_dir(&ok).unwrap();
        assert!(bind_private(&ok.join("ctl")).is_ok());
        let over = pad(107 - 22 + 1);
        std::fs::create_dir(&over).unwrap();
        let err = bind_private(&over.join("ctl")).unwrap_err().to_string();
        assert!(err.contains("too long"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A name that is taken is retried; any other failure stops at once.
    #[test]
    fn bind_private_retries_only_a_taken_directory_name() {
        let dir = scratch("bp-retry");
        std::fs::create_dir(dir.join(".ycfirst")).unwrap();
        let mut names = vec![".ycsecond".to_string(), ".ycfirst".to_string()];
        let l = bind_via_private_dir(&dir.join("ctl"), &mut || Ok(names.pop().unwrap()));
        assert!(l.is_ok(), "{:?}", l.err());
        assert!(names.is_empty());

        let mut calls = 0;
        let missing = dir.join("no-such-dir").join("ctl");
        let err = bind_via_private_dir(&missing, &mut || {
            calls += 1;
            Ok(format!(".ycx{calls}"))
        });
        assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert_eq!(calls, 1, "no retry on another error");

        // A bare file name works too: its parent is the empty path.
        let mut n = 0;
        let rel = bind_via_private_dir(Path::new("yip-bp-rel.sock"), &mut || {
            n += 1;
            Ok(format!(".ycrel{n}"))
        });
        let _ = std::fs::remove_file("yip-bp-rel.sock");
        assert!(rel.is_ok(), "{:?}", rel.err());

        // A parent that is a file is an error, not a missing socket.
        let f = dir.join("f");
        std::fs::write(&f, b"x").unwrap();
        assert!(bind_private(&f.join("ctl")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bind that fails after the temporary directory exists removes it.
    #[test]
    fn a_failed_bind_leaves_no_temp_dir() {
        let dir = scratch("bp-fail");
        let target = dir.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("occupied"), b"x").unwrap();
        // The socket cannot be renamed over a non-empty directory.
        assert!(bind_via_private_dir(&target, &mut random_dir_name).is_err());
        assert!(no_temp_dirs(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Binding the control socket leaves the process umask alone, so files
    /// and directories other threads create at the same time keep their
    /// mode, and the socket is owner-only.
    #[test]
    fn bind_private_leaves_the_umask_alone_and_the_socket_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yip-bindpriv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let baseline = dir.join("baseline");
        std::fs::create_dir(&baseline).unwrap();
        let want = mode(&baseline);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let maker = {
            let (dir, stop) = (dir.clone(), stop.clone());
            thread::spawn(move || {
                let mut bad = Vec::new();
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    let d = dir.join(format!("made-{n}"));
                    n += 1;
                    std::fs::create_dir(&d).unwrap();
                    let m = mode(&d);
                    if m != want {
                        bad.push(m);
                    }
                }
                (n, bad)
            })
        };
        for i in 0..200 {
            let sock = dir.join(format!("ctl-{i}"));
            let l = bind_private(&sock).unwrap();
            assert_eq!(mode(&sock), 0o600);
            drop(l);
        }
        stop.store(true, Ordering::Relaxed);
        let (n, bad) = maker.join().unwrap();
        assert!(n > 0);
        assert!(
            bad.is_empty(),
            "{} of {n} directories lost permission bits",
            bad.len()
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".yc"))
            .collect();
        assert!(leftovers.is_empty(), "temp dir left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the bound socket itself is set up: not a symlink to it, not a
    /// file in its place.
    #[test]
    fn socket_identity_takes_only_a_socket() {
        let dir = std::env::temp_dir().join(format!("yip-sockid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sock = dir.join("s");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let id = super::socket_identity(&sock).expect("a socket");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&sock, &link).unwrap();
        assert!(super::socket_identity(&link).is_err(), "a symlink");
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(super::socket_identity(&file).is_err(), "a file");
        let other = dir.join("t");
        let _m = std::os::unix::net::UnixListener::bind(&other).unwrap();
        assert_ne!(
            super::socket_identity(&other).unwrap(),
            id,
            "another socket"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn users_are_looked_up_by_name() {
        assert_eq!(super::lookup_user_uid("root"), Some(0));
        assert_eq!(super::lookup_user_uid("no such user yip"), None);
    }

    #[test]
    fn reload_paths_and_app_paths_name_files() {
        use super::{names_a_file, ControlCmd};
        let split = |apps: &[&str]| ControlCmd::SetSplitTunnelConfig {
            enabled: None,
            mode: None,
            cidrs: None,
            domains: None,
            apps: Some(apps.iter().map(|a| a.to_string()).collect()),
        };
        assert!(names_a_file(&ControlCmd::Reload {
            path: Some("/etc/shadow".into())
        }));
        assert!(!names_a_file(&ControlCmd::Reload { path: None }));
        assert!(names_a_file(&split(&["firefox", "/usr/bin/curl"])));
        assert!(names_a_file(&split(&["C:\\curl.exe"])));
        // A `:` names a file only on Windows (`C:curl.exe`); here it is
        // part of a process name.
        assert!(!names_a_file(&split(&["gmain:1"])));
        assert!(!names_a_file(&split(&["firefox"])));
        assert!(!names_a_file(&ControlCmd::Status));
        assert_eq!(
            super::command_name(&ControlCmd::Reload { path: None }),
            "reload"
        );
    }

    #[test]
    fn octal_modes_parse_and_out_of_range_ones_do_not() {
        use super::parse_octal_mode;
        assert_eq!(parse_octal_mode("0660"), Some(0o660));
        assert_eq!(parse_octal_mode("0o600"), Some(0o600));
        assert_eq!(parse_octal_mode(" 640 "), Some(0o640));
        assert_eq!(parse_octal_mode("0"), Some(0));
        assert_eq!(parse_octal_mode("1777"), None);
        assert_eq!(parse_octal_mode("rw"), None);
    }

    use super::*;

    /// The error text of `resp`, if it is an error.
    fn err_text(resp: &ControlResponse) -> Option<&str> {
        match resp {
            ControlResponse::Err { error, .. } => Some(error),
            _ => None,
        }
    }

    /// A transport longer than 16 characters widens the TRANSPORT column
    /// for every row, so the columns after it stay aligned.
    #[test]
    fn a_long_transport_widens_its_column() {
        let peer = |n: u8, transport: &str| PeerStats {
            public_key: [n; 32],
            node_addr: format!("fd00::{n}").parse().unwrap(),
            endpoint: None,
            alias: None,
            controller_name: None,
            name: None,
            name_source: None,
            name_collision: false,
            state: "idle".into(),
            rtt_ms: None,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            transport: transport.into(),
            cert_status: "valid".into(),
            fec_ratio_pct: 0,
            fec_recovered: 0,
            last_activity_ms: 0,
            allowed_ips: Vec::new(),
            path: None,
        };
        let long = "a transport longer than 16";
        let peers = vec![peer(1, long), peer(2, "None")];
        assert_eq!(transport_width(&peers), long.len());
        assert_eq!(transport_width(&peers[1..]), 16);
        assert_eq!(transport_width(&[]), 16);
        let resp = ControlResponse::ListPeers {
            ok: true,
            peers: peers.clone(),
        };
        let mut query = |_: ControlCmd| Ok(resp.clone());
        let mut buf = Vec::new();
        show_peers(&mut query, false, &mut buf).unwrap();
        let out = String::from_utf8(buf).unwrap();
        let rows: Vec<&str> = out.lines().filter(|l| l.starts_with("fd00::")).collect();
        assert_eq!(rows.len(), 2, "{out}");
        // The CERT column starts at the same place in both rows.
        assert_eq!(rows[0].find("valid"), rows[1].find("valid"), "{out}");
        assert!(rows[0].contains(&format!("{long} ")), "{out}");
    }

    /// RTTs under 10 ms keep a decimal, longer ones do not; none is `--`.
    #[test]
    fn fmt_rtt_keeps_a_decimal_under_10_ms() {
        assert_eq!(fmt_rtt(Some(0.42)), "0.4 ms");
        assert_eq!(fmt_rtt(Some(9.94)), "9.9 ms");
        assert_eq!(fmt_rtt(Some(10.0)), "10 ms");
        assert_eq!(fmt_rtt(Some(42.6)), "43 ms");
        assert_eq!(fmt_rtt(None), "--");
    }

    /// A client that closes its control connection mid-ping stops the
    /// wait, and the request's client token goes with it, so the event
    /// loop drops the ping (#558).
    #[test]
    fn a_client_closing_mid_ping_stops_the_wait() {
        let (client, server) = UnixStream::pair().unwrap();
        let (req_tx, req_rx) = channel::<ControlRequest>();
        let (done_tx, done_rx) = channel();
        let waiter = thread::spawn(move || {
            let cmd = ControlCmd::PingPeer {
                peer_node_id: "peer".into(),
                count: 5,
                timeout_ms: 1000,
            };
            let _ = done_tx.send(run_on_event_loop(&req_tx, cmd, &server));
        });
        // The event loop holds the request (and its responder) unanswered.
        let req = req_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the request reaches the event loop");
        assert!(req.client.upgrade().is_some(), "client still there");
        assert!(done_rx
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err());
        drop(client);
        let got = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the wait stops once the client has gone");
        assert!(
            matches!(&got, Err((_, msg)) if msg == "client went away"),
            "{got:?}"
        );
        assert!(req.client.upgrade().is_none(), "client token dropped");
        waiter.join().unwrap();
    }

    fn setup_test_peer_manager() -> (PeerManager, Instant) {
        (
            crate::peer_manager::testutil::test_peer_manager(),
            Instant::now(),
        )
    }

    #[test]
    fn test_format_cli_status_ring_drops() {
        let resp_zero = ControlResponse::Status {
            ok: true,
            version: "0.1.0".into(),
            node_addr: "fd00::1".into(),
            device: "yip0".into(),
            public_key: "".into(),
            listen_port: 0,
            network_id: "".into(),
            peers_count: 2,
            uptime_secs: 10,
            ca_status: None,
            spsc_queue_drops: 0,
            mesh_ipv4: None,
            relays: Vec::new(),
            netmap_key: None,
            nat: None,
            exits: Vec::new(),
            routes_not_installed: Vec::new(),
            route_warnings: Vec::new(),
            device_name: None,
            network_name: None,
            dns_suffix: None,
            dns_enabled: None,
            dns_served: None,
        };
        let text_zero = format_cli_status(&resp_zero).unwrap();
        assert!(!text_zero.contains("Ring Drops"));
        assert!(!text_zero.contains("Public Key:"));
        assert!(!text_zero.contains("Listen:"));
        assert!(!text_zero.contains("Network ID:"));
        assert!(text_zero.contains("v0.1.0"));

        let resp_nonzero = ControlResponse::Status {
            ok: true,
            version: "0.1.0".into(),
            node_addr: "fd00::1".into(),
            device: "yip0".into(),
            public_key: "0123456789abcdef".into(),
            listen_port: 51820,
            network_id: "net42".into(),
            peers_count: 2,
            uptime_secs: 10,
            ca_status: None,
            spsc_queue_drops: 42,
            mesh_ipv4: None,
            relays: Vec::new(),
            netmap_key: None,
            nat: None,
            exits: Vec::new(),
            routes_not_installed: Vec::new(),
            route_warnings: Vec::new(),
            device_name: None,
            network_name: None,
            dns_suffix: None,
            dns_enabled: None,
            dns_served: None,
        };
        let text_nonzero = format_cli_status(&resp_nonzero).unwrap();
        assert!(text_nonzero.contains("Ring Drops: \x1b[31m42\x1b[0m\n"));
        assert!(text_nonzero.contains("Public Key: \x1b[33m0123456789abcdef\x1b[0m"));
        assert!(text_nonzero.contains("Listen:     :51820"));
        assert!(text_nonzero.contains("Network ID: net42"));
        assert!(text_nonzero.contains("v0.1.0"));

        let resp_err = ControlResponse::err("mock error");
        assert_eq!(format_cli_status(&resp_err), Err("mock error"));

        let resp_other = ControlResponse::Ack {
            ok: true,
            message: "ack".into(),
        };
        assert_eq!(
            format_cli_status(&resp_other),
            Err("unexpected response format from daemon")
        );

        let resp_not_ok = ControlResponse::Status {
            ok: false,
            version: "0.1.0".into(),
            node_addr: "fd00::1".into(),
            device: "yip0".into(),
            public_key: "".into(),
            listen_port: 0,
            network_id: "".into(),
            peers_count: 2,
            uptime_secs: 10,
            ca_status: None,
            spsc_queue_drops: 0,
            mesh_ipv4: None,
            relays: Vec::new(),
            netmap_key: None,
            nat: None,
            exits: Vec::new(),
            routes_not_installed: Vec::new(),
            route_warnings: Vec::new(),
            device_name: None,
            network_name: None,
            dns_suffix: None,
            dns_enabled: None,
            dns_served: None,
        };
        assert_eq!(
            format_cli_status(&resp_not_ok),
            Err("daemon reported status error")
        );
    }

    #[test]
    fn status_shows_whether_the_controller_map_is_verified() {
        let with = |netmap_key: Option<String>| {
            format_cli_status(&ControlResponse::Status {
                ok: true,
                version: "0.1.0".into(),
                node_addr: "fd00::1".into(),
                device: "yip0".into(),
                public_key: "".into(),
                listen_port: 0,
                network_id: "".into(),
                peers_count: 0,
                uptime_secs: 1,
                ca_status: None,
                spsc_queue_drops: 0,
                mesh_ipv4: None,
                relays: Vec::new(),
                netmap_key,
                nat: None,
                exits: Vec::new(),
                routes_not_installed: Vec::new(),
                route_warnings: Vec::new(),
                device_name: None,
                network_name: None,
                dns_suffix: None,
                dns_enabled: None,
                dns_served: None,
            })
            .unwrap()
        };
        assert!(!with(None).contains("Netmap:"));
        let key = "ab".repeat(32);
        let text = with(Some(key.clone()));
        assert!(text.contains("Netmap:"), "{text}");
        assert!(text.contains("verified"), "{text}");
        assert!(text.contains(&key), "{text}");
        let text = with(Some("unverified".into()));
        assert!(text.contains("unverified"), "{text}");
        assert!(text.contains("control_public="), "{text}");
        let text = with(Some("refused".into()));
        assert!(text.contains("refused"), "{text}");
        assert!(text.contains("(no pin: set control_public=)"), "{text}");
        assert!(!text.contains("verified"), "{text}");
    }

    #[test]
    fn status_shows_the_routes_that_are_not_in() {
        let with = |routes: &[(&str, &str)]| {
            format_cli_status(&ControlResponse::Status {
                ok: true,
                version: "0.1.0".into(),
                node_addr: "fd00::1".into(),
                device: "yip0".into(),
                public_key: "".into(),
                listen_port: 0,
                network_id: "".into(),
                peers_count: 0,
                uptime_secs: 1,
                ca_status: None,
                spsc_queue_drops: 0,
                mesh_ipv4: None,
                relays: Vec::new(),
                netmap_key: None,
                nat: None,
                exits: Vec::new(),
                routes_not_installed: routes
                    .iter()
                    .map(|(route, reason)| RouteNotInstalled {
                        route: route.to_string(),
                        reason: reason.to_string(),
                    })
                    .collect(),
                route_warnings: routes.iter().map(|r| format!("about {}", r.0)).collect(),
                device_name: None,
                network_name: None,
                dns_suffix: None,
                dns_enabled: None,
                dns_served: None,
            })
            .unwrap()
        };
        assert!(!with(&[]).contains("Not routed"));
        let full = "another full tunnel is up";
        let text = with(&[("0.0.0.0/0", full), ("10.9.0.0/16", "x"), ("::/0", full)]);
        assert_eq!(text.matches("Not routed:").count(), 2, "{text}");
        assert!(text.contains(&format!("0.0.0.0/0, ::/0: {full}")), "{text}");
        assert!(text.contains("10.9.0.0/16: x"), "{text}");
        assert!(
            text.contains("Routes:     \x1b[33mabout 10.9.0.0/16"),
            "{text}"
        );
    }

    #[test]
    fn status_shows_each_familys_exit() {
        let (mut pm, start) = setup_test_peer_manager();
        let resp = dispatch_cmd(&mut pm, ControlCmd::Status, "yip0", start);
        assert!(!format_cli_status(&resp).unwrap().contains("Exit"));
        let with = |state: &str, colour: u8| {
            let mut resp = resp.clone();
            let ControlResponse::Status { exits, .. } = &mut resp else {
                panic!("not a status");
            };
            *exits = vec![yip_proto::control::ExitStatus {
                family: "IPv4".into(),
                state: state.into(),
                reason: Some("why".into()),
                ..Default::default()
            }];
            let text = format_cli_status(&resp).unwrap();
            assert!(
                text.contains(&format!("Exit IPv4:  \x1b[{colour}m")),
                "{text}"
            );
        };
        for (state, colour) in [
            ("active", 32),
            ("partial", 33),
            ("unchecked", 33),
            ("unused", 33),
            ("ended", 31),
            ("blocked", 31),
            ("inactive", 31),
        ] {
            with(state, colour);
        }
    }

    #[test]
    fn status_counts_idle_peers_after_add_and_remove() {
        let (mut pm, start) = setup_test_peer_manager();
        let check = |pm: &mut PeerManager, expected: usize| {
            assert_eq!(pm.peer_count(), pm.peer_stats().len());
            let response = dispatch_cmd(pm, ControlCmd::Status, "yip0", start);
            assert!(
                matches!(
                    response,
                    ControlResponse::Status { peers_count, .. } if peers_count == expected
                ),
                "expected {expected} peers in {response:?}"
            );
        };
        let first = pm.peer_pubkey(0).expect("fixture has one peer");
        pm.add_peer(PeerConfig::new([2; 32], None))
            .expect("distinct peer");
        check(&mut pm, 2);
        pm.remove_peer(&first).expect("remove original peer");
        pm.remove_peer(&[2; 32]).expect("remove remaining peer");
        check(&mut pm, 0);
    }

    #[test]
    fn test_dispatch_status_includes_spsc_queue_drops() {
        let (mut pm, start) = setup_test_peer_manager();

        // Record drops before check
        let initial_drops =
            crate::sharding::SPSC_QUEUE_DROPS.load(std::sync::atomic::Ordering::Relaxed);
        crate::sharding::SPSC_QUEUE_DROPS.fetch_add(7, std::sync::atomic::Ordering::Relaxed);

        let resp = dispatch_cmd(&mut pm, ControlCmd::Status, "yip0", start);
        match resp {
            ControlResponse::Status {
                spsc_queue_drops, ..
            } => {
                assert_eq!(spsc_queue_drops, initial_drops + 7);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    /// `bert_start` needs a named, established, direct peer; `bert_status`
    /// a test that exists (#557).
    #[test]
    fn bert_commands_refuse_what_they_cannot_test() {
        let (mut pm, start) = setup_test_peer_manager();
        let start_to = |peer: &str| ControlCmd::BertStart {
            peer: peer.into(),
            pattern: None,
            transport: None,
            rate_kbps: None,
            duration_secs: None,
            payload_len: None,
        };
        let err = |resp: ControlResponse| match resp {
            ControlResponse::Err { error, .. } => error,
            other => panic!("expected an error, got {other:?}"),
        };
        let e = err(dispatch_cmd(&mut pm, start_to(""), "yip0", start));
        assert!(e.contains("name the peer"), "{e}");
        let e = err(dispatch_cmd(
            &mut pm,
            start_to("no-such-alias"),
            "yip0",
            start,
        ));
        assert!(e.contains("not found"), "{e}");
        let e = err(dispatch_cmd(
            &mut pm,
            ControlCmd::BertStatus { id: None },
            "yip0",
            start,
        ));
        assert!(e.contains("no such"), "{e}");
        let e = err(dispatch_cmd(
            &mut pm,
            ControlCmd::BertStop { id: None },
            "yip0",
            start,
        ));
        assert!(e.contains("no bit error rate test is running"), "{e}");
    }

    #[test]
    fn printable_strips_control_characters_and_caps_length() {
        assert_eq!(printable("eth0", 16), "eth0");
        assert_eq!(printable("a\x1b[2Jb\n", 16), "a?[2Jb?");
        assert_eq!(printable("abcdef", 3), "abc...");
    }

    #[test]
    fn control_protocol_status_serialization() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        pm.set_listen_port(51820);
        let start = Instant::now();
        let resp = dispatch_cmd(&mut pm, ControlCmd::Status, "yip0", start);
        let expected_drops = match &resp {
            ControlResponse::Status {
                spsc_queue_drops, ..
            } => *spsc_queue_drops,
            _ => panic!("expected Status"),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"ok\":true"));
        assert!(json.contains("\"device\":\"yip0\""));
        assert!(json.contains("\"peers_count\":1"));
        assert!(json.contains("\"public_key\":"));
        assert!(json.contains("\"listen_port\":51820"));
        assert!(json.contains("\"network_id\":"));

        // Test round-trip deserialization
        let deserialized: ControlResponse = serde_json::from_str(&json).unwrap();
        if let ControlResponse::Status {
            ok,
            device,
            public_key,
            listen_port,
            spsc_queue_drops,
            ..
        } = deserialized
        {
            assert!(ok);
            assert_eq!(device, "yip0");
            assert_eq!(public_key, pm.local_pub_hex());
            assert_eq!(listen_port, 51820);
            assert_eq!(spsc_queue_drops, expected_drops);
        } else {
            panic!("expected ControlResponse::Status deserialization");
        }

        // Test backward-compatibility: deserializing old json without the new fields
        let old_json = r#"{"ok":true,"version":"0.1.0","node_addr":"fd00::1","device":"yip0","peers_count":0,"uptime_secs":10}"#;
        let old_parsed: ControlResponse = serde_json::from_str(old_json).unwrap();
        if let ControlResponse::Status {
            public_key,
            listen_port,
            network_id,
            spsc_queue_drops,
            ..
        } = old_parsed
        {
            assert_eq!(public_key, "");
            assert_eq!(listen_port, 0);
            assert_eq!(network_id, "");
            assert_eq!(spsc_queue_drops, 0);
        } else {
            panic!("expected backward-compatible Status deserialization");
        }
    }

    #[test]
    fn control_protocol_add_and_list_peers() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        let new_pk_hex = "02".repeat(32);
        let add_cmd = ControlCmd::AddPeer {
            public_key: new_pk_hex.clone(),
            endpoint: Some("198.51.100.2:51820".into()),
            transport: None,
            alias: Some("peer2".into()),
            pq_public_key: None,
        };
        let resp = dispatch_cmd(&mut pm, add_cmd, "yip0", start);
        assert_eq!(
            resp,
            ControlResponse::Ack {
                ok: true,
                message: "peer added".into()
            }
        );

        let list_cmd = ControlCmd::ListPeers;
        let resp = dispatch_cmd(&mut pm, list_cmd, "yip0", start);
        if let ControlResponse::ListPeers { ok, peers } = resp {
            assert!(ok);
            assert_eq!(peers.len(), 2);
            assert_eq!(peers[1].public_key, [2u8; 32]);
        } else {
            panic!("expected ListPeers response");
        }

        let remove_cmd = ControlCmd::RemovePeer {
            public_key: new_pk_hex,
        };
        let resp = dispatch_cmd(&mut pm, remove_cmd, "yip0", start);
        assert_eq!(
            resp,
            ControlResponse::Ack {
                ok: true,
                message: "peer removed".into()
            }
        );
        assert_eq!(pm.peer_stats().len(), 1);
    }

    #[test]
    fn control_protocol_add_peer_with_alias_and_actions_by_alias() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        let new_pk_hex = "05".repeat(32);
        let add_cmd = ControlCmd::AddPeer {
            public_key: new_pk_hex,
            endpoint: Some("198.51.100.5:51820".into()),
            transport: None,
            alias: Some("office-relay".into()),
            pq_public_key: None,
        };
        let resp = dispatch_cmd(&mut pm, add_cmd, "yip0", start);
        assert_eq!(
            resp,
            ControlResponse::Ack {
                ok: true,
                message: "peer added".into()
            }
        );

        // Verify alias is exposed in PeerStats
        let peers = pm.peer_stats();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[1].alias.as_deref(), Some("office-relay"));

        // Set transport by alias: found, then refused (#560), the
        // transport shown unchanged.
        let before = pm.peer_stats()[1].transport.clone();
        let set_tr_cmd = ControlCmd::SetTransport {
            public_key: "office-relay".into(),
            transport: "TLS Over Proxy".into(),
        };
        let resp = dispatch_cmd(&mut pm, set_tr_cmd, "yip0", start);
        assert_eq!(
            err_text(&resp),
            Some(crate::peer_manager::PER_PEER_TRANSPORT_UNSUPPORTED)
        );
        assert_eq!(pm.peer_stats()[1].transport, before);

        // Remove peer using alias instead of hex key
        let rm_cmd = ControlCmd::RemovePeer {
            public_key: "office-relay".into(),
        };
        let resp = dispatch_cmd(&mut pm, rm_cmd, "yip0", start);
        assert_eq!(
            resp,
            ControlResponse::Ack {
                ok: true,
                message: "peer removed".into()
            }
        );
        assert_eq!(pm.peer_stats().len(), 1);
    }

    #[test]
    fn a_ticket_without_a_network_id_is_refused() {
        // #560: it used to name the network `default`.
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let cmd = ControlCmd::CreateTicket {
            name: None,
            route_mode: None,
            endpoint: None,
        };
        let resp = dispatch_cmd(&mut pm, cmd, "yip0", Instant::now());
        assert!(
            err_text(&resp).is_some_and(|e| e.contains("no mesh network id")),
            "{resp:?}"
        );
    }

    #[test]
    fn control_protocol_create_ticket_rpc_and_serialization() {
        use crate::peer_manager::testutil::{membership_for, test_ca};
        let kp = yip_crypto::generate_keypair();
        let mut pm = PeerManager::new(
            kp.private,
            kp.public,
            &[],
            crate::mode::TunnelMode::L3Tun,
            None,
            Some(membership_for(&test_ca(), kp.public)),
            false,
        );
        pm.set_listen_port(51820);
        let start = Instant::now();

        // 1. Create ticket via dispatch_cmd
        let cmd = ControlCmd::CreateTicket {
            name: Some("TestCluster".into()),
            route_mode: Some("ExitNode".into()),
            endpoint: Some("203.0.113.88:51820".into()),
        };
        let resp = dispatch_cmd(&mut pm, cmd, "yip0", start);
        if let ControlResponse::Ticket {
            ok,
            ticket,
            uri,
            qr_terminal,
        } = resp
        {
            assert!(ok);
            assert_eq!(ticket.network_id, pm.network_id_hex());
            assert_ne!(ticket.network_id, "default");
            assert_eq!(ticket.name, "TestCluster");
            assert_eq!(ticket.route_mode, "ExitNode");
            assert_eq!(ticket.endpoint.as_deref(), Some("203.0.113.88:51820"));
            assert!(uri.starts_with("yip://join?ticket="));
            assert!(!qr_terminal.is_empty());

            // Parse URI back and assert equality
            let parsed = crate::ticket::NetworkTicket::parse(&uri).expect("parse URI");
            assert_eq!(parsed.name, ticket.name);
            assert_eq!(parsed.network_id, ticket.network_id);
            assert_eq!(parsed.route_mode, ticket.route_mode);
            assert_eq!(parsed.endpoint, ticket.endpoint);
        } else {
            panic!("expected Ticket response");
        }

        // 2. Test JSON round-trip serialization of CreateTicket and Ticket
        let cmd_json = r#"{"cmd":"create_ticket","name":"QuickNet","route_mode":"MeshOnly"}"#;
        let deserialized_cmd: ControlCmd =
            serde_json::from_str(cmd_json).expect("deserialize CreateTicket");
        if let ControlCmd::CreateTicket {
            name,
            route_mode,
            endpoint,
        } = deserialized_cmd
        {
            assert_eq!(name.as_deref(), Some("QuickNet"));
            assert_eq!(route_mode.as_deref(), Some("MeshOnly"));
            assert_eq!(endpoint, None);
        } else {
            panic!("expected CreateTicket cmd variant");
        }

        // 3. Test CreateTicket with omitted endpoint leaves endpoint as None (no 0.0.0.0 fallback)
        let omitted_ep_cmd = ControlCmd::CreateTicket {
            name: Some("NoFallbackNet".into()),
            route_mode: Some("MeshOnly".into()),
            endpoint: None,
        };
        let omitted_resp = dispatch_cmd(&mut pm, omitted_ep_cmd, "yip0", start);
        if let ControlResponse::Ticket { ok, ticket, .. } = omitted_resp {
            assert!(ok);
            assert_eq!(ticket.endpoint, None);
        } else {
            panic!("expected Ticket response");
        }
    }

    #[test]
    fn control_handle_socket_round_trip() {
        let socket_path = format!("/tmp/test_control_{}.sock", std::process::id());
        let handle = ControlHandle::bind(&socket_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&socket_path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        let client = UnixStream::connect(&socket_path).unwrap();
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);

        // Send status request
        writer.write_all(b"{\"cmd\":\"status\"}\n").unwrap();
        writer.flush().unwrap();

        // Wait for request in main thread
        let mut req = None;
        for _ in 0..50 {
            if let Ok(r) = handle.try_recv() {
                req = Some(r);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let req = req.expect("request should arrive at handle within 500ms");
        let resp = dispatch_cmd(&mut pm, req.cmd, "yip0", start);
        req.responder.send(resp).unwrap();

        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"device\":\"yip0\""));
    }

    #[test]
    fn test_lookup_group_gid_root() {
        #[cfg(unix)]
        {
            let gid = lookup_group_gid("root");
            assert_eq!(gid, Some(0));
            assert_eq!(lookup_group_gid("nonexistent_test_group_xyz"), None);
        }
    }

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_control_handle_custom_permissions() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        let socket_path = format!("/tmp/test_control_perm_{}.sock", std::process::id());
        // A mode from the environment applies, but without a control group
        // to own the socket its group bits are dropped (#369).
        std::env::set_var("YIP_CONTROL_SOCKET_MODE", "0640");
        std::env::set_var("YIP_CONTROL_SOCKET_GROUP", "nonexistent_test_group_xyz");
        let handle = ControlHandle::bind(&socket_path).unwrap();
        std::env::remove_var("YIP_CONTROL_SOCKET_MODE");
        std::env::remove_var("YIP_CONTROL_SOCKET_GROUP");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&socket_path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(handle);
    }

    #[test]
    fn socket_access_comes_from_the_environment() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::remove_var("YIP_CONTROL_SOCKET_GROUP");
        std::env::remove_var("YIP_CONTROL_SOCKET_MODE");
        assert_eq!(
            SocketAccess::from_env(),
            SocketAccess {
                group: Some("yip".into()),
                mode: None
            }
        );
        std::env::set_var("YIP_CONTROL_SOCKET_GROUP", " wheel ");
        std::env::set_var("YIP_CONTROL_SOCKET_MODE", "0640");
        let set = SocketAccess::from_env();
        std::env::set_var("YIP_CONTROL_SOCKET_GROUP", "");
        let empty = SocketAccess::from_env();
        std::env::remove_var("YIP_CONTROL_SOCKET_GROUP");
        std::env::remove_var("YIP_CONTROL_SOCKET_MODE");
        assert_eq!(
            set,
            SocketAccess {
                group: Some("wheel".into()),
                mode: Some(0o640)
            }
        );
        assert_eq!(empty.group, None, "an empty group means none");
    }

    #[test]
    fn test_format_helpers_and_sparkline() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(1048576 * 5), "5.00 MiB");
        assert_eq!(format_bytes(1073741824 * 3), "3.00 GiB");

        assert_eq!(format_rate(100.0), "800 bps");
        assert_eq!(format_rate(12500.0), "100.0 Kbps");
        assert_eq!(format_rate(1250000.0), "10.00 Mbps");
        assert_eq!(format_rate(125000000.0), "1.00 Gbps");

        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(125), "2m 5s");
        assert_eq!(format_duration(3665), "1h 1m 5s");
        assert_eq!(format_duration(86400 * 2 + 3600 * 3), "2d 3h 0m");

        let values = [0.0, 10.0, 50.0, 100.0];
        let spark = sparkline(&values);
        assert_eq!(spark.chars().count(), 4);
        assert_eq!(spark.chars().next().unwrap(), ' ');
        assert_eq!(spark.chars().last().unwrap(), '█');

        let bar_half = render_bar(50.0, 100.0, 10);
        assert_eq!(bar_half, "█████░░░░░");
        let bar_full = render_bar(100.0, 100.0, 10);
        assert_eq!(bar_full, "██████████");
        let bar_empty = render_bar(0.0, 100.0, 10);
        assert_eq!(bar_empty, "░░░░░░░░░░");
    }

    #[test]
    fn test_resolve_control_socket() {
        let custom = Path::new("/tmp/custom_yipd.sock");
        assert_eq!(resolve_control_socket(Some(custom)), custom);
        // No `/tmp` fallback, even when a socket is there (#567).
        assert_eq!(
            resolve_control_socket(None),
            Path::new(DEFAULT_CONTROL_SOCKET)
        );
    }

    /// `yipctl` talks to a socket its own user serves (#567). Another
    /// user's is refused: `control_protocol_test`, run as root in CI.
    #[test]
    #[cfg(target_os = "linux")]
    fn client_query_talks_to_its_own_users_socket() {
        let dir = std::env::temp_dir().join(format!("yipd-peercheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        // Our own socket: answered.
        let serve = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut w = s.try_clone().unwrap();
            let mut line = String::new();
            BufReader::new(s).read_line(&mut line).unwrap();
            w.write_all(b"{\"ok\":true}\n").unwrap();
        });
        let mine = client_query(&sock, ControlCmd::Status);
        serve.join().unwrap();
        assert!(
            !mine.as_ref().is_err_and(|e| e.contains("refusing")),
            "{mine:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_root_the_caller_or_the_server_user_may_serve_yipctl() {
        assert!(server_is_trusted(0, 1000, None));
        assert!(server_is_trusted(1000, 1000, None));
        assert!(server_is_trusted(0, 0, None));
        assert!(!server_is_trusted(1001, 1000, None));
        assert!(!server_is_trusted(65534, 0, None));
        // `--server-user` adds exactly that user.
        assert!(server_is_trusted(998, 0, Some(998)));
        assert!(server_is_trusted(998, 1000, Some(998)));
        assert!(!server_is_trusted(999, 1000, Some(998)));
        assert!(server_is_trusted(0, 1000, Some(998)));
    }

    /// The check reads who serves the socket from the kernel and refuses
    /// anyone but root, the caller and `--server-user` (#567). A socket
    /// pair is served by this test's own uid; calling as another uid makes
    /// that a stranger.
    #[test]
    #[cfg(target_os = "linux")]
    fn check_server_refuses_a_server_that_is_not_trusted() {
        let me = yip_io::get_current_uid();
        if me == 0 {
            // Root serves it, and root is always trusted.
            return;
        }
        let (stream, _peer) = UnixStream::pair().unwrap();
        let path = Path::new("/run/yipd/yip.sock");
        let err = check_server(path, &stream, me + 1, None).unwrap_err();
        assert!(
            err.contains(&format!("served by uid {me}"))
                && err.ends_with(&format!(
                    "yipctl --server-user {me} -c /run/yipd/yip.sock status"
                )),
            "{err}"
        );
        assert!(check_server(path, &stream, me + 1, Some(me + 2)).is_err());
        assert_eq!(check_server(path, &stream, me + 1, Some(me)), Ok(()));
        assert_eq!(check_server(path, &stream, me, None), Ok(()));
    }

    /// A query checks who serves the socket before it sends anything: as
    /// another uid, this test's own listener is a stranger (#567).
    #[test]
    #[cfg(target_os = "linux")]
    fn a_query_checks_the_server_before_sending() {
        let me = yip_io::get_current_uid();
        if me == 0 {
            return;
        }
        let dir = std::env::temp_dir().join(format!("yipd-querycheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("ctl.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let serve = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(s).read_line(&mut line);
            line
        });
        let refused = query_as_uid(&sock, me + 1, None, ControlCmd::Status);
        let received = serve.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let err = refused.unwrap_err();
        assert!(err.contains("refusing the control socket"), "{err}");
        assert_eq!(received, "", "nothing was sent to the stranger");
    }

    #[test]
    fn server_user_takes_a_uid_or_a_known_name() {
        assert_eq!(resolve_server_user("998"), Ok(998));
        assert_eq!(resolve_server_user("root"), Ok(0));
        let err = resolve_server_user("no-such-user-567").unwrap_err();
        assert!(err.contains("--server-user"), "{err}");
        assert!(err.contains("no such user 'no-such-user-567'"), "{err}");
    }

    #[test]
    fn test_dispatch_cmd_errors_and_transport() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        // AddPeer with invalid public key
        let bad_add = ControlCmd::AddPeer {
            public_key: "bad_hex".into(),
            endpoint: None,
            transport: None,
            alias: None,
            pq_public_key: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_add, "yip0", start),
            ControlResponse::Err { .. }
        ));

        // AddPeer with invalid endpoint
        let bad_ep = ControlCmd::AddPeer {
            public_key: "03".repeat(32),
            endpoint: Some("not_an_ip".into()),
            transport: None,
            alias: None,
            pq_public_key: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_ep, "yip0", start),
            ControlResponse::Err { .. }
        ));

        // AddPeer with an explicit transport: refused, nothing added (#560)
        let pk3 = "03".repeat(32);
        let tr_add = |transport: Option<&str>| ControlCmd::AddPeer {
            public_key: pk3.clone(),
            endpoint: Some("127.0.0.1:51820".into()),
            transport: transport.map(String::from),
            alias: Some("peer3".into()),
            pq_public_key: None,
        };
        let peers_before = pm.peer_stats().len();
        assert_eq!(
            err_text(&dispatch_cmd(&mut pm, tr_add(Some("tls")), "yip0", start)),
            Some(crate::peer_manager::PER_PEER_TRANSPORT_UNSUPPORTED)
        );
        assert_eq!(pm.peer_stats().len(), peers_before, "not added");
        assert_eq!(
            dispatch_cmd(&mut pm, tr_add(None), "yip0", start),
            ControlResponse::Ack {
                ok: true,
                message: "peer added".into()
            }
        );

        // AddPeer with valid and invalid pq_public_key
        let pk4 = "04".repeat(32);
        let bad_pq = ControlCmd::AddPeer {
            public_key: pk4.clone(),
            endpoint: None,
            transport: None,
            alias: None,
            pq_public_key: Some("not_hex".into()),
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_pq, "yip0", start),
            ControlResponse::Err { .. }
        ));

        let good_pq = ControlCmd::AddPeer {
            public_key: pk4,
            endpoint: None,
            transport: None,
            alias: Some("peer4".into()),
            pq_public_key: Some("aabbccdd".into()),
        };
        assert_eq!(
            dispatch_cmd(&mut pm, good_pq, "yip0", start),
            ControlResponse::Ack {
                ok: true,
                message: "peer added".into()
            }
        );

        // SetTransport for a peer that does not exist: an error naming it,
        // by alias or by key (#560: it used to be acknowledged)
        for unknown in ["invalid".to_string(), "0e".repeat(32)] {
            let bad_set = ControlCmd::SetTransport {
                public_key: unknown.clone(),
                transport: "TLS (REALITY)".into(),
            };
            assert_eq!(
                err_text(&dispatch_cmd(&mut pm, bad_set, "yip0", start)),
                Some(format!("unknown peer: {unknown}").as_str())
            );
        }

        // SetTransport for a known peer: refused, not acknowledged
        let ok_set = ControlCmd::SetTransport {
            public_key: pk3.clone(),
            transport: "TLS (REALITY)".into(),
        };
        assert_eq!(
            err_text(&dispatch_cmd(&mut pm, ok_set, "yip0", start)),
            Some(crate::peer_manager::PER_PEER_TRANSPORT_UNSUPPORTED)
        );

        // RemovePeer bad hex
        let bad_rm = ControlCmd::RemovePeer {
            public_key: "bad_hex".into(),
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_rm, "yip0", start),
            ControlResponse::Err { .. }
        ));
    }

    #[test]
    fn test_render_top_dashboard() {
        let p1 = PeerStats {
            public_key: [1u8; 32],
            endpoint: Some("13.222.130.225:51833".parse().unwrap()),
            node_addr: crate::addr::node_addr(&[1u8; 32]),
            state: "established".into(),
            last_activity_ms: 25,
            tx_bytes: 10_000_000,
            rx_bytes: 50_000_000,
            tx_packets: 10_000,
            rx_packets: 50_000,
            fec_recovered: 150,
            transport: "Direct UDP".into(),
            rtt_ms: Some(28.0),
            fec_ratio_pct: 3,
            cert_status: "CA valid".into(),
            alias: None,
            controller_name: None,
            name: None,
            name_source: None,
            name_collision: false,
            allowed_ips: Vec::new(),
            path: None,
        };

        let p2 = PeerStats {
            public_key: [2u8; 32],
            endpoint: None,
            node_addr: crate::addr::node_addr(&[2u8; 32]),
            state: "handshaking".into(),
            last_activity_ms: 120,
            tx_bytes: 5_000_000,
            rx_bytes: 20_000_000,
            tx_packets: 5_000,
            rx_packets: 20_000,
            fec_recovered: 0,
            transport: "Relayed".into(),
            rtt_ms: None,
            fec_ratio_pct: 0,
            cert_status: "CA valid".into(),
            alias: None,
            controller_name: None,
            name: None,
            name_source: None,
            name_collision: false,
            allowed_ips: Vec::new(),
            path: None,
        };

        let peers = vec![p1, p2];
        let mut rate_history = vec![100_000.0, 500_000.0];
        let mut last_tx = 0u64;
        let mut last_rx = 0u64;
        let mut first_tick = true;

        // First tick
        let out1 = render_top_dashboard(
            "yip0",
            "0.1.0",
            3600,
            "fdbc:1234::1",
            2,
            &peers,
            &mut rate_history,
            &mut last_tx,
            &mut last_rx,
            &mut first_tick,
            1.0,
        );
        assert!(out1.contains("yipctl top"));
        assert!(out1.contains("Direct UDP"));
        assert!(out1.contains("Relayed"));
        assert!(out1.contains("CA valid"));

        // Second tick with elapsed time
        let out2 = render_top_dashboard(
            "yip0",
            "0.1.0",
            3601,
            "fdbc:1234::1",
            2,
            &peers,
            &mut rate_history,
            &mut last_tx,
            &mut last_rx,
            &mut first_tick,
            1.0,
        );
        assert!(out2.contains("yipctl top"));
        assert!(out2.contains("Total Healed:"));
    }

    /// The footer reports only what was measured: with no repaired packets it
    /// says so instead of claiming any.
    #[test]
    fn top_footer_with_no_repairs_says_so() {
        let peer = PeerStats {
            public_key: [3u8; 32],
            endpoint: None,
            node_addr: crate::addr::node_addr(&[3u8; 32]),
            state: "established".into(),
            last_activity_ms: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            fec_recovered: 0,
            transport: "Direct UDP".into(),
            rtt_ms: None,
            fec_ratio_pct: 0,
            cert_status: "CA valid".into(),
            alias: None,
            controller_name: None,
            name: None,
            name_source: None,
            name_collision: false,
            allowed_ips: Vec::new(),
            path: None,
        };
        let (mut hist, mut tx, mut rx, mut first) = (Vec::new(), 0u64, 0u64, true);
        let out = render_top_dashboard(
            "yip0",
            "0.3.0",
            1,
            "fdbc::1",
            1,
            &[peer],
            &mut hist,
            &mut tx,
            &mut rx,
            &mut first,
            1.0,
        );
        assert!(out.contains("1/1 peers established"));
        assert!(out.contains("no losses repaired yet"));
        assert!(
            !out.contains("repaired\x1b"),
            "zero repairs must not print a count"
        );
    }

    #[test]
    fn test_cli_runners_with_mock_socket() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let sock_path = format!("/tmp/test_cli_runners_{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);
        let handle = ControlHandle::bind(&sock_path).unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();
        let srv = std::thread::spawn(move || {
            // A mesh member with obf_psk, so tickets and DAITA can be set.
            use crate::peer_manager::testutil::{membership_for, peer_cfg, test_ca};
            let kp = yip_crypto::generate_keypair();
            let mut pm = PeerManager::new(
                kp.private,
                kp.public,
                &[peer_cfg(1, "10.0.0.1:1000")],
                crate::mode::TunnelMode::L3Tun,
                None,
                Some(membership_for(&test_ca(), kp.public)),
                false,
            );
            pm.set_obf_psk(Some([0x22; 32]));
            while running_clone.load(Ordering::Relaxed) {
                // What the event loop does: pings and traces answer from
                // their probes, the rest at once.
                while let Ok(req) = handle.try_recv() {
                    pm.handle_control_request(req);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        let path = Path::new(&sock_path);

        assert!(run_cli_status(Path::new("/tmp/nonexistent_status_12345.sock"), false).is_err());
        assert!(run_cli_status(Path::new("/tmp/nonexistent_status_12345.sock"), true).is_err());

        assert!(run_cli_status(path, false).is_ok());
        assert!(run_cli_status(path, true).is_ok());
        crate::sharding::SPSC_QUEUE_DROPS.fetch_add(5, Ordering::Relaxed);
        assert!(run_cli_status(path, false).is_ok());
        assert!(run_cli_status(path, true).is_ok());
        assert!(run_cli_peers(path, false).is_ok());
        assert!(run_cli_peers(path, true).is_ok());
        // 10.0.0.1 has an endpoint but no session: an error, not numbers.
        assert!(run_cli_ping(path, "10.0.0.1", 1, 1000, false).is_err());
        // No session, so nothing probed: every form exits non-zero (#558).
        assert!(run_cli_ping(path, "10.0.0.1", 1, 1000, true).is_err());
        assert!(run_cli_ping(path, "nonexistent", 1, 1000, false).is_err());
        assert!(run_cli_trace(path, "10.0.0.1", false).is_err());
        assert!(run_cli_trace(path, "10.0.0.1", true).is_err());
        assert!(run_cli_trace(path, "nonexistent", false).is_err());
        assert!(run_cli_peer_add(
            path,
            &"04".repeat(32),
            Some("1.2.3.4:51820"),
            Some("TLS"),
            Some("peer4")
        )
        .is_err());
        assert!(run_cli_peer_add(
            path,
            &"04".repeat(32),
            Some("1.2.3.4:51820"),
            None,
            Some("peer4")
        )
        .is_ok());
        assert!(run_cli_peer_add(path, "bad_hex", None, None, None).is_err());
        assert!(run_cli_ticket_create(
            path,
            Some("MyNet".into()),
            Some("MeshOnly".into()),
            Some("1.2.3.4:51820".into()),
            false,
            false
        )
        .is_ok());
        assert!(run_cli_ticket_create(path, None, None, None, true, true).is_ok());
        assert!(run_cli_ticket_create(path, None, None, None, false, true).is_ok());
        let sample_ticket = "yip://join?ticket=eyJuYW1lIjoiVGVzdE5ldCIsIm5ldHdvcmtfaWQiOiJhYWJiY2NkZCIsInJvdXRlX21vZGUiOiJNZXNoT25seSJ9";
        assert!(run_cli_ticket_show(sample_ticket, false, false).is_ok());
        assert!(run_cli_ticket_show(sample_ticket, false, true).is_ok());
        assert!(run_cli_ticket_show(sample_ticket, true, true).is_ok());
        assert!(run_cli_ticket_show(sample_ticket, true, false).is_ok());
        assert!(run_cli_ticket_show("not-a-ticket@@@", false, false).is_err());
        assert!(run_cli_ticket_show("not-a-ticket@@@", true, false).is_err());
        let nowhere = Path::new("/tmp/nonexistent_status_12345.sock");
        assert!(run_cli_fec_status(nowhere, false).is_err());
        assert!(run_cli_fec_set(nowhere, None, None).is_err());
        assert!(run_cli_peer_add(nowhere, &"04".repeat(32), None, None, None).is_err());
        // Each runner asks the socket it is given.
        assert!(run_cli_peers(nowhere, false).is_err());
        assert!(run_cli_ping(nowhere, "x", 1, 1, false).is_err());
        assert!(run_cli_trace(nowhere, "x", false).is_err());
        assert!(run_cli_ticket_create(nowhere, None, None, None, true, false).is_err());
        assert!(run_cli_daita_status(nowhere, false).is_err());
        assert!(run_cli_daita_set(nowhere, None, None, None, None, None).is_err());
        assert!(run_cli_routes(nowhere, false).is_err());
        assert!(run_cli_topology(nowhere, false).is_err());
        assert!(run_cli_split_status(nowhere, false).is_err());
        assert!(run_cli_split_set(nowhere, None, None, None, None, None).is_err());
        assert!(run_cli_metrics(nowhere, false).is_err());
        assert!(run_cli_crypto_status(nowhere, None, false).is_err());
        assert!(run_cli_trigger_rekey(nowhere, "x", false).is_err());
        assert!(run_cli_xdp_status(nowhere, false).is_err());
        assert!(run_cli_xdp_set(nowhere, "auto", false).is_err());
        assert!(run_cli_reload(nowhere, None, false).is_err());
        assert!(run_cli_config(nowhere, false).is_err());
        assert!(run_cli_fec_status(path, false).is_ok());
        assert!(run_cli_fec_status(path, true).is_ok());
        assert!(run_cli_fec_set(path, Some("hostile".into()), Some(30)).is_ok());
        assert!(run_cli_fec_set(path, Some("invalid_preset".into()), None).is_err());
        assert!(run_cli_daita_status(path, false).is_ok());
        assert!(run_cli_daita_status(path, true).is_ok());
        assert!(run_cli_daita_set(
            path,
            Some("balanced".into()),
            Some(vec![256, 512, 1024, 1420]),
            Some(500),
            Some(2),
            Some(2)
        )
        .is_ok());
        assert!(
            run_cli_daita_set(path, Some("invalid_preset".into()), None, None, None, None).is_err()
        );
        assert!(run_cli_routes(path, false).is_ok());
        assert!(run_cli_routes(path, true).is_ok());
        assert!(run_cli_topology(path, false).is_ok());
        assert!(run_cli_topology(path, true).is_ok());
        assert!(run_cli_split_status(path, false).is_ok());
        assert!(run_cli_split_status(path, true).is_ok());
        assert!(run_cli_split_set(
            path,
            Some(true),
            Some("exclude".into()),
            Some(vec!["10.0.0.0/8".into()]),
            Some(vec!["corp".into()]),
            Some(vec!["curl".into()])
        )
        .is_err());
        assert!(run_cli_split_set(
            path,
            Some(true),
            Some("exclude".into()),
            Some(vec!["10.0.0.0/8".into()]),
            None,
            None
        )
        .is_ok());
        assert!(
            run_cli_split_set(path, None, Some("invalid_mode".into()), None, None, None).is_err()
        );
        assert!(run_cli_split_set(
            path,
            None,
            None,
            Some(vec!["invalid_cidr".into()]),
            None,
            None
        )
        .is_err());
        assert!(run_cli_metrics(path, false).is_ok());
        assert!(run_cli_metrics(path, true).is_ok());
        assert!(run_cli_crypto_status(path, None, false).is_ok());
        assert!(run_cli_crypto_status(path, None, true).is_ok());
        assert!(run_cli_crypto_status(path, Some("nonexistent"), false).is_err());
        assert!(run_cli_trigger_rekey(path, "nonexistent", false).is_err());
        assert!(run_cli_trigger_rekey(path, "nonexistent", true).is_err());

        running.store(false, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_file(&sock_path);

        // Error path for non-existent socket
        assert!(client_query(
            Path::new("/tmp/nonexistent_socket_test.sock"),
            ControlCmd::Status
        )
        .is_err());
    }

    /// #522: `yipctl fec status` shows the repair overhead as repair over
    /// source symbols, and a dash rather than NaN before any were sent.
    #[test]
    fn fec_status_prints_the_adaptive_repair_overhead() {
        let render =
            |source: u64, repair: u64, proactive: bool, retransmitted: Option<u64>| -> String {
                let mut q = |_| {
                    Ok(ControlResponse::FecStatus {
                        ok: true,
                        preset: "adaptive".into(),
                        redundancy_pct: 12,
                        total_symbols_tx: source + repair,
                        recovered_symbols_rx: 0,
                        unrecoverable_burst_drops: 0,
                        loss_recovery_rate_pct: None,
                        adaptive: Some(yip_proto::control::FecAdaptiveStatus {
                            source_symbols_tx: source,
                            repair_symbols_tx: repair,
                            retransmits_tx: proactive.then_some(5),
                            bulk_raw_loss_pct: 1.5,
                            bulk_proactive: proactive,
                            retransmit_symbols_tx: retransmitted,
                        }),
                    })
                };
                let mut out = Vec::new();
                fec_status(&mut q, false, &mut out).unwrap();
                String::from_utf8(out).unwrap()
            };
        let text = render(8, 1, true, Some(3));
        assert!(
            text.contains(
                "Repair Overhead:     50.0% (1 repair + 3 retransmitted / 8 source symbols)"
            ),
            "{text}"
        );
        assert!(text.contains("Raw Loss (bulk):     1.50%"), "{text}");
        assert!(
            text.contains("Retransmitted:       3 symbols (ARQ)"),
            "{text}"
        );
        assert!(text.contains("Proactive Copies:    on"), "{text}");
        assert!(
            text.contains("ARQ Resends:         5 lost packets resent"),
            "{text}"
        );
        let text = render(0, 0, false, Some(3));
        // An older daemon does not report resends.
        assert!(text.contains("ARQ Resends:         unknown"), "{text}");
        assert!(
            text.contains("Repair Overhead:     — (0 repair + 3 retransmitted / 0 source symbols)"),
            "{text}"
        );
        assert!(!text.contains("NaN"), "{text}");
        assert!(text.contains("Proactive Copies:    off"), "{text}");
        // #560: nothing lost, nothing to recover: n/a, not 100%; no K/M.
        assert!(text.contains("Loss Recovery Rate:  n/a"), "{text}");
        assert!(!text.contains("100.0%"), "{text}");
        assert!(!text.contains("K/M"), "{text}");
        // A daemon that does not count the symbols: unknown, not 0.
        let text = render(8, 1, false, None);
        assert!(
            text.contains("Repair Overhead:     unknown (1 repair + unknown retransmitted"),
            "{text}"
        );
        assert!(text.contains("Retransmitted:       unknown"), "{text}");
    }

    #[test]
    fn test_fec_control_cmd_and_presets() {
        assert_eq!("off".parse::<FecPreset>().unwrap(), FecPreset::Off);
        assert_eq!("low".parse::<FecPreset>().unwrap(), FecPreset::Low);
        assert_eq!(
            "adaptive".parse::<FecPreset>().unwrap(),
            FecPreset::Adaptive
        );
        assert_eq!("hostile".parse::<FecPreset>().unwrap(), FecPreset::Hostile);
        assert_eq!("custom".parse::<FecPreset>().unwrap(), FecPreset::Custom);
        assert!("unknown".parse::<FecPreset>().is_err());

        let off_cfg = FecPreset::Off.default_config();
        assert_eq!(off_cfg.redundancy_pct, 0);

        let hostile_cfg = FecPreset::Hostile.default_config();
        assert_eq!(hostile_cfg.redundancy_pct, 30);

        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        // Initial FEC status query
        let resp = dispatch_cmd(&mut pm, ControlCmd::GetFecStatus, "yip0", start);
        match resp {
            ControlResponse::FecStatus {
                ok,
                preset,
                redundancy_pct,
                loss_recovery_rate_pct,
                ..
            } => {
                assert!(ok);
                assert_eq!(preset, "adaptive");
                assert_eq!(redundancy_pct, 12);
                // #560: nothing measured yet.
                assert_eq!(loss_recovery_rate_pct, None);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        // Set FEC config with valid preset
        let set_cmd = ControlCmd::SetFecConfig {
            preset: Some("hostile".into()),
            redundancy_pct: Some(30),
            data_shards: None,
            parity_shards: None,
        };
        let resp = dispatch_cmd(&mut pm, set_cmd, "yip0", start);
        assert!(matches!(resp, ControlResponse::Ack { ok: true, .. }));
        // #560: applied as asked; it used to become custom silently.
        assert_eq!(pm.fec_config().preset, FecPreset::Hostile);
        assert_eq!(pm.fec_config().redundancy_pct, 30);

        let fec_set = |pm: &mut PeerManager, preset: Option<&str>, pct: Option<u8>| {
            dispatch_cmd(
                pm,
                ControlCmd::SetFecConfig {
                    preset: preset.map(Into::into),
                    redundancy_pct: pct,
                    data_shards: None,
                    parity_shards: None,
                },
                "yip0",
                start,
            )
        };
        // A fixed preset with another percentage is refused, unchanged.
        let resp = fec_set(&mut pm, Some("hostile"), Some(25));
        assert!(
            err_text(&resp).is_some_and(|e| e.contains("use preset custom for 25%")),
            "{resp:?}"
        );
        assert_eq!(pm.fec_config().preset, FecPreset::Hostile);
        assert!(err_text(&fec_set(&mut pm, Some("adaptive"), Some(20))).is_some());
        assert!(
            err_text(&fec_set(&mut pm, None, None)).is_some(),
            "empty set"
        );
        // A percentage alone pins it: on the default preset it did nothing.
        pm.set_fec_config(FecPreset::Adaptive.default_config());
        let resp = fec_set(&mut pm, None, Some(12));
        assert!(
            matches!(&resp, ControlResponse::Ack { ok: true, message } if message.contains("preset=custom, redundancy=12%")),
            "{resp:?}"
        );
        assert_eq!(pm.fec_config().parity_floor_pct(), Some(12));
        let resp = fec_set(&mut pm, Some("adaptive"), None);
        assert!(
            matches!(&resp, ControlResponse::Ack { message, .. } if message.contains("redundancy=adaptive")),
            "{resp:?}"
        );

        // Set FEC config with bad preset
        let bad_preset = ControlCmd::SetFecConfig {
            preset: Some("bogus".into()),
            redundancy_pct: None,
            data_shards: None,
            parity_shards: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_preset, "yip0", start),
            ControlResponse::Err { .. }
        ));

        // Set FEC config with redundancy > 100
        let bad_redundancy = ControlCmd::SetFecConfig {
            preset: None,
            redundancy_pct: Some(150),
            data_shards: None,
            parity_shards: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_redundancy, "yip0", start),
            ControlResponse::Err { .. }
        ));
        // 100% is the edge, and allowed.
        let full_redundancy = ControlCmd::SetFecConfig {
            preset: None,
            redundancy_pct: Some(100),
            data_shards: None,
            parity_shards: None,
        };
        let resp = dispatch_cmd(&mut pm, full_redundancy, "yip0", start);
        assert!(
            !matches!(resp, ControlResponse::Err { .. }),
            "100% redundancy is allowed: {resp:?}"
        );

        // #560: k or m from an older client is refused, not echoed back
        // as applied, and leaves the preset alone.
        let before = pm.fec_config();
        for (k, m) in [(Some(10), None), (None, Some(4)), (Some(0), None)] {
            let km = ControlCmd::SetFecConfig {
                preset: None,
                redundancy_pct: None,
                data_shards: k,
                parity_shards: m,
            };
            let resp = dispatch_cmd(&mut pm, km, "yip0", start);
            assert!(
                err_text(&resp).is_some_and(|e| e.contains("not configurable")),
                "{resp:?}"
            );
            assert_eq!(pm.fec_config(), before);
        }
    }

    #[test]
    fn test_daita_control_cmd_and_presets() {
        assert_eq!("off".parse::<DaitaPreset>().unwrap(), DaitaPreset::Off);
        assert_eq!("low".parse::<DaitaPreset>().unwrap(), DaitaPreset::Low);
        assert_eq!(
            "balanced".parse::<DaitaPreset>().unwrap(),
            DaitaPreset::Balanced
        );
        assert_eq!("max".parse::<DaitaPreset>().unwrap(), DaitaPreset::Max);
        assert_eq!(
            "paranoid".parse::<DaitaPreset>().unwrap(),
            DaitaPreset::Paranoid
        );
        assert_eq!(
            "custom".parse::<DaitaPreset>().unwrap(),
            DaitaPreset::Custom
        );
        assert!("unknown".parse::<DaitaPreset>().is_err());

        let off_cfg = DaitaPreset::Off.to_defense_config();
        assert_eq!(off_cfg.preset, yip_obf::TrafficDefensePreset::Off);
        assert!(off_cfg.buckets.is_empty());
        assert_eq!(off_cfg.cover_interval_ms, None);

        let bal_cfg = DaitaPreset::Balanced.to_defense_config();
        assert_eq!(bal_cfg.preset, yip_obf::TrafficDefensePreset::Balanced);
        assert_eq!(bal_cfg.buckets, vec![256, 512, 1024, 1420]);
        assert_eq!(bal_cfg.cover_interval_ms, Some(500));

        let par_cfg = DaitaPreset::Paranoid.to_defense_config();
        assert_eq!(par_cfg.preset, yip_obf::TrafficDefensePreset::Paranoid);
        assert_eq!(par_cfg.buckets, vec![512, 1420]);
        assert_eq!(par_cfg.cover_interval_ms, Some(150));

        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        // Initial DAITA status query
        let resp = dispatch_cmd(&mut pm, ControlCmd::GetDaitaStatus, "yip0", start);
        match resp {
            ControlResponse::DaitaStatus {
                ok,
                preset,
                buckets,
                cover_interval_ms,
                cover_burst_max,
                jitter_max_ms,
                authentic_bytes_tx,
                padding_bytes_tx,
                decoy_packets_tx,
                decoy_bytes_tx,
                padding_ratio_pct,
                shard_note,
            } => {
                assert!(ok);
                assert_eq!(shard_note, None);
                assert_eq!(preset, "off");
                assert!(buckets.is_empty());
                assert_eq!(cover_interval_ms, None);
                assert_eq!(cover_burst_max, 1);
                assert_eq!(jitter_max_ms, 0);
                assert_eq!(authentic_bytes_tx, 0);
                assert_eq!(padding_bytes_tx, 0);
                assert_eq!(decoy_packets_tx, 0);
                assert_eq!(decoy_bytes_tx, 0);
                assert_eq!(padding_ratio_pct, 0.0);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        let paranoid = || ControlCmd::SetDaitaConfig {
            preset: Some("paranoid".into()),
            buckets: Some(vec![1420, 512]),
            cover_interval_ms: Some(100),
            cover_burst_max: Some(3),
            jitter_max_ms: Some(5),
        };
        // #559: without obf_psk nothing pads or sends cover traffic, so
        // the config file's check refuses it here too, changing nothing.
        let resp = dispatch_cmd(&mut pm, paranoid(), "yip0", start);
        assert!(
            err_text(&resp).is_some_and(|e| e.contains("requires obf_psk")),
            "{resp:?}"
        );
        assert_eq!(
            pm.traffic_defense,
            crate::config::TrafficDefenseConfig::default()
        );
        // `off` needs nothing.
        let off = ControlCmd::SetDaitaConfig {
            preset: Some("off".into()),
            buckets: None,
            cover_interval_ms: None,
            cover_burst_max: None,
            jitter_max_ms: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, off, "yip0", start),
            ControlResponse::Ack { ok: true, .. }
        ));
        pm.set_obf_psk(Some([0x11; 32]));
        // Buckets with `-p off` would pad nothing.
        let off_buckets = ControlCmd::SetDaitaConfig {
            preset: Some("off".into()),
            buckets: Some(vec![512]),
            cover_interval_ms: None,
            cover_burst_max: None,
            jitter_max_ms: None,
        };
        assert!(err_text(&dispatch_cmd(&mut pm, off_buckets, "yip0", start))
            .is_some_and(|e| e.contains("off preset")));
        // Buckets alone, with no defence running, pad only (#567), as in
        // the config file.
        let pad = ControlCmd::SetDaitaConfig {
            preset: None,
            buckets: Some(vec![512, 1024]),
            cover_interval_ms: None,
            cover_burst_max: None,
            jitter_max_ms: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, pad, "yip0", start),
            ControlResponse::Ack { ok: true, .. }
        ));
        assert_eq!(pm.traffic_defense.buckets, [512, 1024]);
        assert_eq!(pm.traffic_defense.cover_interval_ms, None);
        assert_eq!(pm.traffic_defense.daita_profile, yip_obf::DaitaProfile::Off);
        pm.set_traffic_defense(crate::config::TrafficDefenseConfig::default());
        // The config file's bucket range.
        let tiny = ControlCmd::SetDaitaConfig {
            preset: Some("balanced".into()),
            buckets: Some(vec![16]),
            cover_interval_ms: None,
            cover_burst_max: None,
            jitter_max_ms: None,
        };
        assert!(err_text(&dispatch_cmd(&mut pm, tiny, "yip0", start))
            .is_some_and(|e| e.contains("between 64 and 1420")));
        // No datagram is larger than 1420 bytes: a bigger bucket is unused.
        let daita = |preset: Option<&str>, buckets: Option<Vec<usize>>, burst, jitter| {
            ControlCmd::SetDaitaConfig {
                preset: preset.map(Into::into),
                buckets,
                cover_interval_ms: None,
                cover_burst_max: burst,
                jitter_max_ms: jitter,
            }
        };
        let resp = dispatch_cmd(
            &mut pm,
            daita(Some("balanced"), Some(vec![512, 1500]), None, None),
            "yip0",
            start,
        );
        assert!(
            err_text(&resp).is_some_and(|e| e.contains("1500")),
            "{resp:?}"
        );
        // Bursts and jitter are checked as the config file checks them.
        for (burst, jitter) in [(Some(1000), None), (None, Some(100_000))] {
            let resp = dispatch_cmd(&mut pm, daita(None, None, burst, jitter), "yip0", start);
            assert!(err_text(&resp).is_some(), "{burst:?} {jitter:?}: {resp:?}");
        }
        let resp = dispatch_cmd(&mut pm, daita(None, None, None, None), "yip0", start);
        assert!(
            err_text(&resp).is_some_and(|e| e.contains("nothing to change")),
            "{resp:?}"
        );
        assert_eq!(
            pm.traffic_defense,
            crate::config::TrafficDefenseConfig::default()
        );

        // Set DAITA config with valid preset
        let resp = dispatch_cmd(&mut pm, paranoid(), "yip0", start);
        assert!(matches!(resp, ControlResponse::Ack { ok: true, .. }));
        assert_eq!(
            pm.traffic_defense.preset,
            yip_obf::TrafficDefensePreset::Paranoid
        );
        assert_eq!(pm.traffic_defense.buckets, vec![512, 1420]); // Sorted
        assert_eq!(pm.traffic_defense.cover_interval_ms, Some(100));
        assert_eq!(pm.traffic_defense.cover_burst_max, 3);
        assert_eq!(pm.traffic_defense.jitter_max_ms, 5);

        // Set DAITA config with bad preset
        let bad_preset = ControlCmd::SetDaitaConfig {
            preset: Some("invalid".into()),
            buckets: None,
            cover_interval_ms: None,
            cover_burst_max: None,
            jitter_max_ms: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_preset, "yip0", start),
            ControlResponse::Err { .. }
        ));

        // Set DAITA config with burst == 0
        let bad_burst = ControlCmd::SetDaitaConfig {
            preset: None,
            buckets: None,
            cover_interval_ms: None,
            cover_burst_max: Some(0),
            jitter_max_ms: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_burst, "yip0", start),
            ControlResponse::Err { .. }
        ));
    }

    #[test]
    fn daita_set_is_refused_on_a_quic_or_tls_daemon() {
        // #559: as the config file refuses traffic_defense with them.
        for mode in [
            crate::config::TransportMode::Quic,
            crate::config::TransportMode::Tls,
        ] {
            let mut pm = crate::peer_manager::testutil::test_peer_manager();
            pm.set_transport_mode(mode);
            pm.set_obf_psk(Some([0x11; 32]));
            let cmd = ControlCmd::SetDaitaConfig {
                preset: Some("balanced".into()),
                buckets: None,
                cover_interval_ms: None,
                cover_burst_max: None,
                jitter_max_ms: None,
            };
            let resp = dispatch_cmd(&mut pm, cmd, "yip0", Instant::now());
            assert!(
                err_text(&resp).is_some_and(|e| e.contains("transport=quic")),
                "{mode:?}: {resp:?}"
            );
        }
    }

    #[test]
    fn topology_names_each_peers_own_kem() {
        // #559: it said ML-KEM-768 for every node and link.
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        pm.set_kem(yip_crypto::PqKemAlgorithm::MlKem1024);
        let cfg = PeerConfig {
            public_key: [0x0d; 32],
            endpoint: Some("192.0.2.13:51820".parse().unwrap()),
            alias: None,
            kem: Some(yip_crypto::PqKemAlgorithm::MlKem512),
            pq_public_key: None,
        };
        pm.add_peer(cfg).unwrap();
        let ControlResponse::Topology { topology, .. } =
            dispatch_cmd(&mut pm, ControlCmd::GetTopology, "yip0", Instant::now())
        else {
            panic!("expected topology");
        };
        let kems: Vec<&str> = topology.nodes.iter().map(|n| n.kem_algo.as_str()).collect();
        // Self, the default-KEM test peer, then the ML-KEM-512 one.
        assert_eq!(kems, ["ML-KEM-1024", "ML-KEM-1024", "ML-KEM-512"]);
    }

    #[test]
    fn config_shows_the_bound_listen_address() {
        // #560: it printed 0.0.0.0:<port> whatever the bind address.
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        pm.set_bound_listen_addr("192.0.2.7:8443".parse().unwrap());
        let ControlResponse::Config { config, .. } =
            dispatch_cmd(&mut pm, ControlCmd::GetConfig, "yip0", Instant::now())
        else {
            panic!("expected config");
        };
        assert_eq!(config.listen.as_deref(), Some("192.0.2.7:8443"));
    }

    #[test]
    fn xdp_set_is_refused_and_changes_nothing() {
        // #560: it rewrote the attach mode and invented offload queues
        // while nothing reattached the program.
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let before = pm.xdp_state.clone();
        for mode in ["native", "offload", "generic", "auto"] {
            let resp = dispatch_cmd(
                &mut pm,
                ControlCmd::SetXdpMode { mode: mode.into() },
                "yip0",
                Instant::now(),
            );
            // Offload never works, so no restart is advised for it.
            let want = match mode {
                "offload" => "not supported by any driver",
                _ => "cannot be changed at runtime",
            };
            assert!(
                err_text(&resp).is_some_and(|e| e.contains(want)),
                "{mode}: {resp:?}"
            );
            assert_eq!(pm.xdp_state, before, "{mode}");
        }
        let resp = dispatch_cmd(
            &mut pm,
            ControlCmd::SetXdpMode {
                mode: "bogus".into(),
            },
            "yip0",
            Instant::now(),
        );
        assert!(matches!(resp, ControlResponse::Err { .. }));
    }

    #[test]
    fn xdp_status_shows_unmeasured_values_as_unknown() {
        // #560: "Free Chunks: 0 (0.0% available)" on a healthy pool.
        let mut q = |_| {
            Ok(XdpState {
                interface: Some("eth0".into()),
                attached_mode: "native".into(),
                umem_total_chunks: 4096,
                ..XdpState::default()
            }
            .status())
        };
        let mut out = Vec::new();
        xdp_status(&mut q, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Free Chunks:             unknown"), "{text}");
        assert!(text.contains("native (prog id: unknown)"), "{text}");
        assert!(!text.contains("0.0% available"), "{text}");
    }

    #[test]
    fn control_protocol_routes_and_topology() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        // 1. GetRoutes
        let routes_resp = dispatch_cmd(&mut pm, ControlCmd::GetRoutes, "yip0", start);
        match routes_resp {
            ControlResponse::Routes { ok, routes } => {
                assert!(ok);
                assert_eq!(routes.len(), 1);
                assert_eq!(routes[0].mtu, 1420);
                // An endpoint but no session: no path yet (#558).
                assert_eq!(routes[0].margin, None);
                assert_eq!(routes[0].metric, None, "no RTT measured yet");
                assert!(!routes[0].direct && !routes[0].relayed);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        // 2. GetTopology
        let topo_resp = dispatch_cmd(&mut pm, ControlCmd::GetTopology, "yip0", start);
        match topo_resp {
            ControlResponse::Topology { ok, topology } => {
                assert!(ok);
                assert_eq!(topology.total_peers, 1);
                // No session: neither direct nor relayed (#558).
                assert_eq!(topology.direct_peers, 0);
                assert_eq!(topology.relay_peers, 0);
                assert_eq!(topology.nodes.len(), 2);
                assert!(topology.nodes[0].is_self);
                assert_eq!(topology.nodes[0].kem_algo, "ML-KEM-768");
                assert_eq!(topology.links.len(), 1);
                assert_eq!(topology.links[0].source, "node-self");
                assert!(!topology.links[0].direct && !topology.links[0].relayed);
                assert_eq!(topology.links[0].rtt_ms, None);
                assert_eq!(topology.links[0].latency_category, None);
                assert_eq!(topology.avg_rtt_ms, None);
            }
            other => panic!("unexpected response: {:?}", other),
        }
    }

    #[test]
    fn control_protocol_split_tunnel() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        // Initial default status
        let status_resp = dispatch_cmd(&mut pm, ControlCmd::GetSplitTunnelStatus, "yip0", start);
        match status_resp {
            ControlResponse::SplitTunnelStatus {
                ok,
                enabled,
                mode,
                cidrs,
                domains,
                apps,
                blocked_packets,
                blocked_bytes,
                overlay_packets,
                overlay_bytes,
            } => {
                assert!(ok);
                assert!(!enabled);
                assert_eq!(mode, "exclude");
                assert!(cidrs.is_empty());
                assert!(domains.is_empty());
                assert!(apps.is_empty());
                assert_eq!(blocked_packets, 0);
                assert_eq!(blocked_bytes, 0);
                assert_eq!(overlay_packets, 0);
                assert_eq!(overlay_bytes, 0);
            }
            other => panic!("unexpected response: {:?}", other),
        }

        let split = |enabled: Option<bool>,
                     mode: Option<&str>,
                     cidrs: Option<&[&str]>,
                     domains: Option<&[&str]>,
                     apps: Option<&[&str]>| {
            let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
            ControlCmd::SetSplitTunnelConfig {
                enabled,
                mode: mode.map(String::from),
                cidrs: cidrs.map(v),
                domains: domains.map(v),
                apps: apps.map(v),
            }
        };

        // #559: domain and application rules were stored and shown but
        // never matched. Refused, and nothing else in the request applied.
        for (domains, apps) in [(Some(&["local"][..]), None), (None, Some(&["curl"][..]))] {
            let resp = dispatch_cmd(
                &mut pm,
                split(
                    Some(true),
                    Some("exclude"),
                    Some(&["10.0.0.0/8"]),
                    domains,
                    apps,
                ),
                "yip0",
                start,
            );
            assert!(
                err_text(&resp).is_some_and(|e| e.contains("not supported yet")),
                "{resp:?}"
            );
            assert!(!pm.split_tunnel.enabled, "nothing applied");
            assert!(pm.split_tunnel.cidrs.is_empty(), "nothing applied");
        }

        // #559: an enabled include list with no CIDRs drops everything.
        // Refused whether it comes in one request or in two.
        let resp = dispatch_cmd(
            &mut pm,
            split(Some(true), Some("include"), None, None, None),
            "yip0",
            start,
        );
        assert!(
            err_text(&resp).is_some_and(|e| e.contains("would drop all traffic")),
            "{resp:?}"
        );
        assert!(!pm.split_tunnel.enabled);
        let resp = dispatch_cmd(
            &mut pm,
            split(None, Some("include"), None, None, None),
            "yip0",
            start,
        );
        assert!(
            matches!(resp, ControlResponse::Ack { ok: true, .. }),
            "disabled: fine"
        );
        let resp = dispatch_cmd(
            &mut pm,
            split(Some(true), None, None, None, None),
            "yip0",
            start,
        );
        assert!(err_text(&resp).is_some_and(|e| e.contains("would drop all traffic")));
        assert!(!pm.split_tunnel.enabled);

        // Set valid config: the ack says what happens to the traffic.
        let set_cmd = split(
            Some(true),
            Some("exclude"),
            Some(&["10.0.0.0/8", "192.168.1.0/24"]),
            Some(&[]),
            Some(&[]),
        );
        let resp = dispatch_cmd(&mut pm, set_cmd, "yip0", start);
        let ControlResponse::Ack { ok: true, message } = resp else {
            panic!("{resp:?}");
        };
        assert!(
            message.contains("dropped, not routed elsewhere"),
            "{message}"
        );
        assert!(pm.split_tunnel.enabled);
        assert_eq!(pm.split_tunnel.mode, SplitMode::Exclude);
        assert_eq!(pm.split_tunnel.cidrs.len(), 2);
        assert!(pm.split_tunnel.domains.is_empty());
        assert!(pm.split_tunnel.apps.is_empty());

        // A blocked packet is a drop (#559), in the node's drop counter too.
        let mut pkt = vec![0x45, 0x00, 0x00, 0x28];
        pkt.extend_from_slice(&[0u8; 12]);
        pkt.extend_from_slice(&[10, 42, 0, 1]);
        pkt.resize(40, 0);
        let dropped = pm.metrics().snapshot(&[]).traffic.dropped_packets;
        assert!(pm.on_tun(&pkt, 100).is_empty());
        assert_eq!(
            pm.metrics().snapshot(&[]).traffic.dropped_packets,
            dropped + 1
        );
        let ControlResponse::SplitTunnelStatus {
            blocked_packets, ..
        } = dispatch_cmd(&mut pm, ControlCmd::GetSplitTunnelStatus, "yip0", start)
        else {
            panic!("expected split status");
        };
        assert_eq!(blocked_packets, 1);

        // Set bad CIDR
        let bad_cidr = ControlCmd::SetSplitTunnelConfig {
            enabled: None,
            mode: None,
            cidrs: Some(vec!["invalid_cidr".into()]),
            domains: None,
            apps: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_cidr, "yip0", start),
            ControlResponse::Err { .. }
        ));

        // Set bad mode
        let bad_mode = ControlCmd::SetSplitTunnelConfig {
            enabled: None,
            mode: Some("bad_mode".into()),
            cidrs: None,
            domains: None,
            apps: None,
        };
        assert!(matches!(
            dispatch_cmd(&mut pm, bad_mode, "yip0", start),
            ControlResponse::Err { .. }
        ));
    }

    #[test]
    fn test_cidr_parsing_and_matching() {
        // IPv4 valid CIDRs
        let (ip, p) = parse_cidr("10.0.0.0/8").unwrap();
        assert_eq!(ip, "10.0.0.0".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(p, 8);
        assert!(ip_matches_cidr("10.42.1.99".parse().unwrap(), ip, p));
        assert!(!ip_matches_cidr("192.168.1.1".parse().unwrap(), ip, p));

        // Single IPv4 without prefix defaults to /32
        let (ip32, p32) = parse_cidr("192.168.1.50").unwrap();
        assert_eq!(p32, 32);
        assert!(ip_matches_cidr("192.168.1.50".parse().unwrap(), ip32, p32));
        assert!(!ip_matches_cidr("192.168.1.51".parse().unwrap(), ip32, p32));

        // IPv6 valid CIDRs
        let (v6_net, v6_p) = parse_cidr("fd00::/8").unwrap();
        assert_eq!(v6_p, 8);
        assert!(ip_matches_cidr(
            "fd00:7969:70::1".parse().unwrap(),
            v6_net,
            v6_p
        ));
        assert!(!ip_matches_cidr(
            "2001:db8::1".parse().unwrap(),
            v6_net,
            v6_p
        ));

        // IPv4 /0 matches everything IPv4
        let (zero_net, zero_p) = parse_cidr("0.0.0.0/0").unwrap();
        assert!(ip_matches_cidr(
            "1.2.3.4".parse().unwrap(),
            zero_net,
            zero_p
        ));

        // Error cases
        assert!(parse_cidr("not_an_ip/24").is_err());
        assert!(parse_cidr("10.0.0.1/33").is_err());
        assert!(parse_cidr("fd00::/129").is_err());
        assert!(parse_cidr("10.0.0.1/bad").is_err());
    }

    #[test]
    fn control_protocol_trace_path_and_ping_peer() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();

        // 1. Serialization / deserialization of TracePath command
        let trace_json = r#"{"cmd":"trace_path","peer_node_id":"0101010101010101"}"#;
        let trace_cmd: ControlCmd = serde_json::from_str(trace_json).unwrap();
        match &trace_cmd {
            ControlCmd::TracePath { peer_node_id } => {
                assert_eq!(peer_node_id, "0101010101010101");
            }
            _ => panic!("unexpected command variant"),
        }

        // 2. A trace probes the peer, from the event loop; a peer with an
        // endpoint but no session is unreachable, with no hops (#558).
        assert!(matches!(
            dispatch_cmd(&mut pm, trace_cmd, "yip0", start),
            ControlResponse::Err { ok: false, .. }
        ));
        let (tx, rx) = channel();
        pm.start_trace("0101010101010101", tx);
        match rx.try_recv().unwrap() {
            ControlResponse::TracePath {
                ok,
                target,
                reachable,
                hops,
                total_rtt_ms,
                hint,
            } => {
                assert!(ok);
                assert_eq!(target, "0101010101010101");
                assert!(!reachable);
                assert!(hops.is_empty());
                assert_eq!(total_rtt_ms, None);
                assert!(hint.unwrap().contains("no session"));
            }
            other => panic!("expected TracePath response, got: {other:?}"),
        }

        // 3. Serialization / deserialization of PingPeer command
        let ping_json =
            r#"{"cmd":"ping_peer","peer_node_id":"10.0.0.1","count":3,"timeout_ms":1500}"#;
        let ping_cmd: ControlCmd = serde_json::from_str(ping_json).unwrap();
        match &ping_cmd {
            ControlCmd::PingPeer {
                peer_node_id,
                count,
                timeout_ms,
            } => {
                assert_eq!(peer_node_id, "10.0.0.1");
                assert_eq!(*count, 3);
                assert_eq!(*timeout_ms, 1500);
            }
            _ => panic!("unexpected command variant"),
        }

        // 4. A ping is the event loop's (it answers later, from `tick`),
        // not dispatch_cmd's.
        assert!(matches!(
            dispatch_cmd(&mut pm, ping_cmd, "yip0", start),
            ControlResponse::Err { ok: false, .. }
        ));

        // 5. No session with the peer: an error, never numbers (#558).
        let (tx, rx) = channel();
        pm.start_ping("10.0.0.1", 3, 1500, tx);
        match rx.try_recv().unwrap() {
            ControlResponse::Err { error, .. } => assert!(error.contains("no session"), "{error}"),
            other => panic!("expected no session, got: {other:?}"),
        }

        // 6. Unknown peer.
        let (tx, rx) = channel();
        pm.start_ping("nonexistent", 2, 1000, tx);
        assert!(matches!(
            rx.try_recv().unwrap(),
            ControlResponse::Err { ok: false, .. }
        ));

        let (tx, rx) = channel();
        pm.start_trace("nonexistent", tx);
        match rx.try_recv().unwrap() {
            ControlResponse::TracePath {
                reachable, hops, ..
            } => {
                assert!(!reachable);
                assert!(hops.is_empty());
            }
            other => panic!("expected TracePath response, got: {other:?}"),
        }
    }

    #[test]
    fn test_control_protocol_get_metrics_serde() {
        let cmd = ControlCmd::GetMetrics {
            peer: Some("node1".into()),
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("\"cmd\":\"get_metrics\""));
        let parsed: ControlCmd = serde_json::from_str(&json).unwrap();
        match parsed {
            ControlCmd::GetMetrics { peer } => assert_eq!(peer.as_deref(), Some("node1")),
            _ => panic!("wrong variant"),
        }

        // Test omitting peer field
        let json_no_peer = r#"{"cmd":"get_metrics"}"#;
        let parsed_no_peer: ControlCmd = serde_json::from_str(json_no_peer).unwrap();
        match parsed_no_peer {
            ControlCmd::GetMetrics { peer } => assert_eq!(peer, None),
            _ => panic!("wrong variant"),
        }

        // Test ControlResponse::Metrics serde
        let reg = crate::metrics::MetricsRegistry::new();
        let snapshot = reg.snapshot(&[]);
        let prom_text = reg.render_prometheus(&[]);
        let resp = ControlResponse::Metrics {
            ok: true,
            metrics: snapshot.clone(),
            prometheus: prom_text.clone(),
        };
        let resp_json = serde_json::to_string(&resp).unwrap();
        let parsed_resp: ControlResponse = serde_json::from_str(&resp_json).unwrap();
        match parsed_resp {
            ControlResponse::Metrics {
                ok,
                metrics,
                prometheus,
            } => {
                assert!(ok);
                assert_eq!(metrics, snapshot);
                assert_eq!(prometheus, prom_text);
            }
            other => panic!("expected ControlResponse::Metrics, got: {other:?}"),
        }
    }

    #[test]
    fn test_run_cli_metrics_error_handling() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let sock_path = format!("/tmp/test_cli_metrics_err_{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);
        let handle = ControlHandle::bind(&sock_path).unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();
        let srv = std::thread::spawn(move || {
            while running_clone.load(Ordering::Relaxed) {
                if let Ok(req) = handle.try_recv() {
                    let resp = ControlResponse::err("internal daemon error");
                    let _ = req.responder.send(resp);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        let path = Path::new(&sock_path);

        let err = run_cli_metrics(path, false).unwrap_err();
        assert_eq!(err.to_string(), "internal daemon error");

        let err_json = run_cli_metrics(path, true).unwrap_err();
        assert_eq!(err_json.to_string(), "internal daemon error");

        running.store(false, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_file(&sock_path);

        // Non-existent socket error
        assert!(run_cli_metrics(Path::new("/tmp/nonexistent_metrics.sock"), false).is_err());
    }

    #[test]
    fn test_crypto_status_and_trigger_rekey_serde_and_dispatch() {
        let cmd = ControlCmd::GetCryptoStatus {
            peer: Some("node1".into()),
        };
        let json = serde_json::to_string(&cmd).unwrap();
        assert!(json.contains("\"cmd\":\"get_crypto_status\""));
        let parsed: ControlCmd = serde_json::from_str(&json).unwrap();
        match parsed {
            ControlCmd::GetCryptoStatus { peer } => assert_eq!(peer.as_deref(), Some("node1")),
            _ => panic!("wrong variant"),
        }

        let json_no_peer = r#"{"cmd":"get_crypto_status"}"#;
        let parsed_no_peer: ControlCmd = serde_json::from_str(json_no_peer).unwrap();
        match parsed_no_peer {
            ControlCmd::GetCryptoStatus { peer } => assert_eq!(peer, None),
            _ => panic!("wrong variant"),
        }

        let cmd_rekey = ControlCmd::TriggerRekey {
            peer: "node1".into(),
        };
        let json_rekey = serde_json::to_string(&cmd_rekey).unwrap();
        assert!(json_rekey.contains("\"cmd\":\"trigger_rekey\""));
        let parsed_rekey: ControlCmd = serde_json::from_str(&json_rekey).unwrap();
        match parsed_rekey {
            ControlCmd::TriggerRekey { peer } => assert_eq!(peer, "node1"),
            _ => panic!("wrong variant"),
        }

        let dummy_status = PeerCryptoStatus {
            peer: "01020304".into(),
            node_addr: "200:1::1".into(),
            endpoint: Some("127.0.0.1:51820".into()),
            session_state: "Established".into(),
            cipher_suite: "PQNoise_IKpsk2_25519_MLKEM512_ChaChaPoly_BLAKE3".into(),
            current_epoch: Some(1),
            current_epoch_age_secs: Some(10),
            next_epoch: None,
            previous_epoch: None,
            rekey_in_flight: false,
            send_counter: Some(42),
            replay_floor: Some(0),
            replay_latest: Some(41),
            last_accepted_init_tai64n: None,
        };
        let resp = ControlResponse::CryptoStatus {
            ok: true,
            sessions: vec![dummy_status.clone()],
        };
        let resp_json = serde_json::to_string(&resp).unwrap();
        let parsed_resp: ControlResponse = serde_json::from_str(&resp_json).unwrap();
        match parsed_resp {
            ControlResponse::CryptoStatus { ok, sessions } => {
                assert!(ok);
                assert_eq!(sessions.len(), 1);
                assert_eq!(sessions[0].peer, dummy_status.peer);
                assert_eq!(sessions[0].session_state, "Established");
                assert_eq!(sessions[0].current_epoch, Some(1));
                assert_eq!(sessions[0].send_counter, Some(42));
            }
            other => panic!("expected ControlResponse::CryptoStatus, got {other:?}"),
        }

        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start_time = Instant::now();

        let status_resp = dispatch_cmd(
            &mut pm,
            ControlCmd::GetCryptoStatus { peer: None },
            "test0",
            start_time,
        );
        match status_resp {
            ControlResponse::CryptoStatus { ok, sessions } => {
                assert!(ok);
                assert_eq!(sessions.len(), 1);
                assert_eq!(sessions[0].session_state, "Idle");
            }
            other => panic!("expected CryptoStatus, got: {other:?}"),
        }

        let rekey_resp = dispatch_cmd(
            &mut pm,
            ControlCmd::TriggerRekey {
                peer: "01010101".into(),
            },
            "test0",
            start_time,
        );
        match rekey_resp {
            ControlResponse::Err { ok, error, .. } => {
                assert!(!ok);
                assert!(error.contains("not established (state: Idle)"));
            }
            other => panic!("expected Err, got: {other:?}"),
        }

        let rekey_nf = dispatch_cmd(
            &mut pm,
            ControlCmd::TriggerRekey {
                peer: "nonexistent".into(),
            },
            "test0",
            start_time,
        );
        match rekey_nf {
            ControlResponse::Err { ok, error, .. } => {
                assert!(!ok);
                assert!(
                    error.contains("not found in mesh routing table"),
                    "actual error was: {error}"
                );
            }
            other => panic!("expected Err, got: {other:?}"),
        }
    }

    #[test]
    fn test_run_cli_crypto_status_and_rekey_error_handling() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let sock_path = format!("/tmp/test_cli_crypto_err_{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);
        let handle = ControlHandle::bind(&sock_path).unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();
        let srv = std::thread::spawn(move || {
            while running_clone.load(Ordering::Relaxed) {
                if let Ok(req) = handle.try_recv() {
                    let resp = ControlResponse::err("internal daemon error");
                    let _ = req.responder.send(resp);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        let path = Path::new(&sock_path);

        let err_status = run_cli_crypto_status(path, None, false).unwrap_err();
        assert_eq!(err_status.to_string(), "internal daemon error");

        let err_status_json = run_cli_crypto_status(path, None, true).unwrap_err();
        assert_eq!(err_status_json.to_string(), "internal daemon error");

        let err_rekey = run_cli_trigger_rekey(path, "peer1", false).unwrap_err();
        assert_eq!(err_rekey.to_string(), "internal daemon error");

        let err_rekey_json = run_cli_trigger_rekey(path, "peer1", true).unwrap_err();
        assert_eq!(err_rekey_json.to_string(), "internal daemon error");

        running.store(false, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_file(&sock_path);

        assert!(
            run_cli_crypto_status(Path::new("/tmp/nonexistent_crypto.sock"), None, false).is_err()
        );
        assert!(
            run_cli_trigger_rekey(Path::new("/tmp/nonexistent_crypto.sock"), "peer1", false)
                .is_err()
        );
    }

    #[test]
    fn test_xdp_mode_parsing_and_flags() {
        assert_eq!("auto".parse::<XdpMode>().unwrap(), XdpMode::Auto);
        assert_eq!("generic".parse::<XdpMode>().unwrap(), XdpMode::Generic);
        assert_eq!("skb".parse::<XdpMode>().unwrap(), XdpMode::Generic);
        assert_eq!("native".parse::<XdpMode>().unwrap(), XdpMode::Native);
        assert_eq!("drv".parse::<XdpMode>().unwrap(), XdpMode::Native);
        assert_eq!("driver".parse::<XdpMode>().unwrap(), XdpMode::Native);
        assert_eq!("offload".parse::<XdpMode>().unwrap(), XdpMode::Offload);
        assert_eq!("hw".parse::<XdpMode>().unwrap(), XdpMode::Offload);
        assert_eq!("hardware".parse::<XdpMode>().unwrap(), XdpMode::Offload);
        assert!("invalid_xyz".parse::<XdpMode>().is_err());

        assert_eq!(format!("{}", XdpMode::Auto), "auto");
        assert_eq!(format!("{}", XdpMode::Generic), "generic");
        assert_eq!(format!("{}", XdpMode::Native), "native");
        assert_eq!(format!("{}", XdpMode::Offload), "offload");

        assert_eq!(XdpMode::Auto.to_flags(), 0);
        assert_eq!(XdpMode::Generic.to_flags(), yip_io::bpf::XDP_FLAGS_SKB_MODE);
        assert_eq!(XdpMode::Native.to_flags(), yip_io::bpf::XDP_FLAGS_DRV_MODE);
        assert_eq!(XdpMode::Offload.to_flags(), yip_io::bpf::XDP_FLAGS_HW_MODE);
    }

    #[test]
    fn test_xdp_status_and_mode_serde_and_dispatch() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start_time = Instant::now();

        // 1. Serde test for GetXdpStatus
        let get_json = r#"{"cmd":"get_xdp_status"}"#;
        let get_cmd: ControlCmd = serde_json::from_str(get_json).unwrap();
        assert!(matches!(get_cmd, ControlCmd::GetXdpStatus));
        let get_serialized = serde_json::to_string(&ControlCmd::GetXdpStatus).unwrap();
        assert!(get_serialized.contains("\"get_xdp_status\""));

        // 2. Serde test for SetXdpMode
        let set_json = r#"{"cmd":"set_xdp_mode","mode":"native"}"#;
        let set_cmd: ControlCmd = serde_json::from_str(set_json).unwrap();
        match set_cmd {
            ControlCmd::SetXdpMode { mode } => assert_eq!(mode, "native"),
            _ => panic!("wrong variant"),
        }

        // 3. Dispatch GetXdpStatus on freshly initialized peer manager
        let resp_initial = dispatch_cmd(&mut pm, ControlCmd::GetXdpStatus, "yip0", start_time);
        match resp_initial {
            ControlResponse::XdpStatus {
                ok,
                interface,
                mode,
                bound_mode,
                attached_mode,
                zero_copy_supported,
                prog_id,
                inactive_reason,
                queues_count,
                hardware_offload_queues,
                umem_slabs,
                umem_chunk_size,
                umem_total_chunks,
                umem_free_chunks,
                fill_ring_drops,
                rx_ring_drops,
                tx_ring_drops,
                completion_ring_drops,
                rx_packets,
                tx_packets,
                rx_bytes,
                tx_bytes,
                path,
                zero_copy_refused,
            } => {
                assert!(ok);
                assert_eq!(path, Default::default());
                assert_eq!(zero_copy_refused, None);
                assert_eq!(interface, None);
                assert_eq!(mode, "auto");
                assert_eq!(bound_mode, "fallback-recvmmsg");
                assert_eq!(attached_mode, "none");
                assert!(!zero_copy_supported);
                assert_eq!(prog_id, None);
                assert_eq!(inactive_reason, None);
                assert_eq!(queues_count, 1);
                assert!(hardware_offload_queues.is_empty());
                assert_eq!(umem_slabs, 0);
                assert_eq!(umem_chunk_size, yip_io::af_xdp::UMEM_CHUNK_SIZE);
                assert_eq!(umem_total_chunks, 0);
                assert_eq!(umem_free_chunks, None, "not measured (#560)");
                assert_eq!(fill_ring_drops, 0);
                assert_eq!(rx_ring_drops, 0);
                assert_eq!(tx_ring_drops, 0);
                assert_eq!(completion_ring_drops, 0);
                assert_eq!(rx_packets, 0);
                assert_eq!(tx_packets, 0);
                assert_eq!(rx_bytes, 0);
                assert_eq!(tx_bytes, 0);
            }
            other => panic!("expected XdpStatus, got: {other:?}"),
        }

        // 4. SetXdpMode without a runtime switch is refused and changes
        // nothing (#560, #564).
        let before = pm.xdp_state.clone();
        for m in ["native", "offload", "generic"] {
            let resp = dispatch_cmd(
                &mut pm,
                ControlCmd::SetXdpMode { mode: m.into() },
                "yip0",
                start_time,
            );
            match resp {
                ControlResponse::Err { ok, error, .. } => {
                    assert!(!ok);
                    let want = match m {
                        "offload" => "not supported by any driver",
                        _ => "driver=xdp is not in use",
                    };
                    assert!(error.contains(want), "{error}");
                }
                other => panic!("expected Err, got: {other:?}"),
            }
            assert_eq!(pm.xdp_state, before, "{m}");
        }

        // 7. Dispatch SetXdpMode with invalid mode
        let set_bad = dispatch_cmd(
            &mut pm,
            ControlCmd::SetXdpMode {
                mode: "unsupported_mode".into(),
            },
            "yip0",
            start_time,
        );
        match set_bad {
            ControlResponse::Err { ok, error, .. } => {
                assert!(!ok);
                assert!(error.contains("invalid xdp mode"));
            }
            other => panic!("expected Err, got: {other:?}"),
        }
    }

    /// The Zero-Copy line of `yipctl xdp status` (#564): with nothing
    /// attached it says so, whatever the daemon says beside it; attached, it
    /// shows zero-copy support.
    #[test]
    fn xdp_status_zero_copy_line_follows_the_attachment() {
        let status = |attached: &str, inactive: Option<&str>| ControlResponse::XdpStatus {
            ok: true,
            interface: Some("a0".into()),
            mode: "generic".into(),
            bound_mode: "copy".into(),
            attached_mode: attached.into(),
            zero_copy_supported: true,
            prog_id: None,
            inactive_reason: inactive.map(Into::into),
            queues_count: 1,
            hardware_offload_queues: vec![],
            umem_slabs: 1,
            umem_chunk_size: 2048,
            umem_total_chunks: 4096,
            umem_free_chunks: None,
            fill_ring_drops: 0,
            rx_ring_drops: 0,
            tx_ring_drops: 0,
            completion_ring_drops: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            path: Default::default(),
            zero_copy_refused: None,
        };
        let line = |resp: ControlResponse, label: &str| {
            let mut q = |cmd: ControlCmd| {
                assert!(matches!(cmd, ControlCmd::GetXdpStatus));
                Ok(resp.clone())
            };
            let mut out = Vec::new();
            xdp_status(&mut q, false, &mut out).expect("human xdp_status");
            let text = String::from_utf8(out).unwrap();
            text.lines()
                .find(|l| l.contains(label))
                .unwrap_or_else(|| panic!("no {label} line in {text}"))
                .to_string()
        };
        let off = line(
            status("none", Some("a mode change is running")),
            "Zero-Copy:",
        );
        assert!(off.contains("not in use (nothing attached)"), "{off}");
        let on = line(status("skb", None), "Zero-Copy:");
        assert!(
            on.contains("supported (hardware zero-copy enabled)"),
            "{on}"
        );

        // The program id: `unknown` only for a program that is attached.
        let off = line(
            status("skb", Some("a mode change is running")),
            "Attached BPF Mode:",
        );
        assert!(!off.contains("prog id"), "{off}");
        assert!(
            off.contains("not attached: a mode change is running"),
            "{off}"
        );
        let on = line(status("skb", None), "Attached BPF Mode:");
        assert!(on.contains("(prog id: unknown)"), "{on}");

        // Free chunks: a share of the UMEM when its size is known, the bare
        // count when it is 0 (no division by it), `unknown` when not
        // reported yet.
        let with_free = |total: usize, free: Option<usize>| {
            let mut r = status("skb", None);
            if let ControlResponse::XdpStatus {
                umem_total_chunks,
                umem_free_chunks,
                ..
            } = &mut r
            {
                *umem_total_chunks = total;
                *umem_free_chunks = free;
            }
            line(r, "Free Chunks:")
        };
        let share = with_free(400, Some(300));
        assert!(share.ends_with("300 (75.0% available)"), "{share}");
        let bare = with_free(0, Some(5));
        assert!(bare.ends_with(" 5"), "{bare}");
        let unknown = with_free(400, None);
        assert!(unknown.ends_with(" unknown"), "{unknown}");
    }

    #[test]
    fn test_run_cli_xdp_status_and_set_mock_socket() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let sock_path = format!("/tmp/test_cli_xdp_mock_{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);
        let handle = ControlHandle::bind(&sock_path).unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();
        let srv = std::thread::spawn(move || {
            while running_clone.load(Ordering::Relaxed) {
                if let Ok(req) = handle.try_recv() {
                    let resp = match req.cmd {
                        ControlCmd::GetXdpStatus => ControlResponse::XdpStatus {
                            ok: true,
                            interface: Some("eth0".into()),
                            mode: "native".into(),
                            bound_mode: "zero-copy".into(),
                            attached_mode: "native".into(),
                            zero_copy_supported: true,
                            prog_id: Some(101),
                            inactive_reason: None,
                            queues_count: 2,
                            hardware_offload_queues: vec![0, 1],
                            umem_slabs: 2,
                            umem_chunk_size: 2048,
                            umem_total_chunks: 4096,
                            umem_free_chunks: Some(4000),
                            fill_ring_drops: 1,
                            rx_ring_drops: 2,
                            tx_ring_drops: 3,
                            completion_ring_drops: 4,
                            rx_packets: 100,
                            tx_packets: 200,
                            rx_bytes: 15000,
                            tx_bytes: 30000,
                            path: Default::default(),
                            zero_copy_refused: None,
                        },
                        ControlCmd::SetXdpMode { mode } => ControlResponse::Ack {
                            ok: true,
                            message: format!("XDP mode updated to '{mode}'"),
                        },
                        _ => ControlResponse::err("unexpected cmd in mock"),
                    };
                    let _ = req.responder.send(resp);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        let path = Path::new(&sock_path);

        // Test status ANSI
        let res_status = run_cli_xdp_status(path, false);
        assert!(res_status.is_ok());

        // Test status JSON
        let res_status_json = run_cli_xdp_status(path, true);
        assert!(res_status_json.is_ok());

        // Test set ANSI
        let res_set = run_cli_xdp_set(path, "generic", false);
        assert!(res_set.is_ok());

        // Test set JSON
        let res_set_json = run_cli_xdp_set(path, "generic", true);
        assert!(res_set_json.is_ok());

        running.store(false, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_file(&sock_path);

        // Nonexistent socket fails cleanly
        assert!(run_cli_xdp_status(Path::new("/tmp/nonexistent_xdp.sock"), false).is_err());
        assert!(run_cli_xdp_set(Path::new("/tmp/nonexistent_xdp.sock"), "native", false).is_err());
    }

    #[test]
    fn test_cli_reload_and_config() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let sock_path = format!("/tmp/test_cli_reload_config_{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);

        let handle = ControlHandle::bind(&sock_path).unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let r_clone = running.clone();

        let srv = std::thread::spawn(move || {
            while r_clone.load(Ordering::Relaxed) {
                if let Ok(req) = handle.try_recv() {
                    let resp = match req.cmd {
                        ControlCmd::GetConfig => ControlResponse::Config {
                            ok: true,
                            config: yip_proto::control::DaemonConfig {
                                device: "yip0".into(),
                                listen: Some("0.0.0.0:51820".into()),
                                public_key: Some("aa".repeat(32)),
                                rendezvous: Some("127.0.0.1:443".into()),
                                network_id: Some("01".repeat(16)),
                                peers: vec![yip_proto::control::PeerConfigEntry {
                                    public_key: "bb".repeat(32),
                                    endpoint: Some("10.0.0.2:51820".into()),
                                    alias: Some("peer-b".into()),
                                    transport: Some("raw".into()),
                                    kem: None,
                                    pq_public_key: None,
                                }],
                                fec: Some(yip_proto::control::FecConfig::default()),
                                daita: Some(yip_proto::control::DaitaConfig::default()),
                                split_tunnel: Some(yip_proto::control::SplitTunnelConfig::default()),
                                kem: None,
                            },
                        },
                        ControlCmd::Reload { path } => ControlResponse::Reload {
                            ok: true,
                            message: format!(
                                "configuration reloaded from {}: 1 peers added, 0 peers removed, 0 peers updated, 1 sessions preserved",
                                path.unwrap_or_else(|| "default.conf".into())
                            ),
                            reloaded: true,
                        },
                        _ => ControlResponse::err("unexpected cmd"),
                    };
                    let _ = req.responder.send(resp);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        let path = Path::new(&sock_path);

        // Test config ANSI
        let res_cfg_ansi = run_cli_config(path, false);
        assert!(res_cfg_ansi.is_ok());

        // Test config JSON
        let res_cfg_json = run_cli_config(path, true);
        assert!(res_cfg_json.is_ok());

        // Test reload ANSI
        let res_reload_ansi = run_cli_reload(path, Some("/etc/yip/yip0.conf"), false);
        assert!(res_reload_ansi.is_ok());

        // Test reload JSON
        let res_reload_json = run_cli_reload(path, None, true);
        assert!(res_reload_json.is_ok());

        running.store(false, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_file(&sock_path);

        // Nonexistent socket fails cleanly
        assert!(run_cli_config(Path::new("/tmp/nonexistent_cfg.sock"), false).is_err());
        assert!(run_cli_reload(Path::new("/tmp/nonexistent_cfg.sock"), None, false).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn test_control_socket_permissions_and_dos_hardening() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::remove_var("YIP_CONTROL_SOCKET_MODE");
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir();
        let sock_path = dir.join(format!(
            "secure_ctrl_{}_{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let _handle = ControlHandle::bind(&sock_path).unwrap();
        let metadata = std::fs::metadata(&sock_path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "socket permissions must default to 0600");

        // 2. Connect client and verify oversized line payload is rejected
        let mut client = UnixStream::connect(&sock_path).unwrap();
        let oversized = "a".repeat(MAX_REQUEST_LINE_BYTES + 10) + "\n";
        client.write_all(oversized.as_bytes()).unwrap();

        let mut reader = BufReader::new(client);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).unwrap();
        assert!(
            resp_line.contains("exceeds maximum size limit"),
            "oversized line must be rejected: {resp_line}"
        );
    }

    #[test]
    fn bert_control_formatting_dispatch_and_poll_budget() {
        // dispatch_cmd BertStart converts duration_secs * 1000
        let (mut pm, _local, peer_kp, _tag) = crate::peer_manager::testutil::established_direct_pm(
            100,
            "127.0.0.1:41234".parse().unwrap(),
        );
        let peer_hex: String = peer_kp.public.iter().map(|b| format!("{b:02x}")).collect();
        match dispatch_cmd(
            &mut pm,
            ControlCmd::BertStart {
                peer: peer_hex,
                pattern: None,
                transport: None,
                rate_kbps: Some(1_000),
                duration_secs: Some(3),
                payload_len: None,
            },
            "yip0",
            Instant::now(),
        ) {
            ControlResponse::Bert { bert, .. } => {
                assert_eq!(bert.params.duration_ms, 3_000);
            }
            other => panic!("expected Bert response, got {other:?}"),
        }

        // format_ber & format_bert_report guards (lines 2359, 2459)
        let mut r = yip_proto::bert::BertReport {
            params: yip_proto::bert::BertParams {
                pattern: yip_proto::bert::BertPattern::Prbs15,
                transport: yip_proto::bert::BertTransport::ZeroChecksum,
                rate_kbps: 1000,
                duration_ms: 1000,
                payload_len: 1200,
            },
            packets_sent: Some(10),
            sender_elapsed_ms: Some(1000),
            packets_send_errors: Some(0),
            packets_received: 10,
            packets_lost: 0,
            packets_errored: 1,
            packets_header_errored: 0,
            packets_duplicate: 0,
            packets_reordered: 0,
            bits_tested: 96_000,
            bit_errors: 1,
            ber: 1.0 / 96_000.0,
            ber_lower_95: 0.0,
            ber_upper_95: 1e-4,
            errors_per_packet: yip_proto::bert::BertErrorHistogram::default(),
            seconds: 1,
            errored_seconds: 1,
            severely_errored_seconds: 0,
            bursts: 1,
            max_burst_bits: 1,
            nic_counters_read: true,
            nic: Vec::new(),
        };
        let txt_single = format_bert_report(&r);
        assert!(!txt_single.contains("leaves out"), "{txt_single}");
        assert!(
            !txt_single.contains("errors come in bursts"),
            "{txt_single}"
        );
        r.packets_header_errored = 2;
        r.bit_errors = 3;
        let txt_burst = format_bert_report(&r);
        assert!(txt_burst.contains("leaves out 2 header-errored packets"));
        assert!(txt_burst.contains("errors come in bursts"));

        // bert() json mode omits banner (line 2525) and polls == duration_ms / 500 + 120 (line 2536)
        let running = yip_proto::bert::BertStatus {
            id: "0000000000000001".into(),
            peer: "00".repeat(32),
            phase: yip_proto::bert::BertPhase::Running,
            params: r.params,
            packets_sent: 0,
            error: None,
            report: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut pauses = 0u64;
        let res = bert(
            &mut |_| {
                Ok(ControlResponse::Bert {
                    ok: true,
                    bert: running.clone(),
                })
            },
            "peer-a",
            &BertRequest::default(),
            true,
            &mut out,
            &mut err,
            &mut |_| {
                pauses += 1;
                true
            },
        );
        assert!(res.is_err());
        assert_eq!(pauses, 1_000 / 500 + 120);
        assert!(
            !String::from_utf8_lossy(&out).contains("kbit/s for"),
            "json=true must not print banner"
        );

        // bert_stop prints and returns daemon ControlResponse::Err (line 3060)
        let mut stop_out = Vec::new();
        let mut stop_err = Vec::new();
        let stop_res = bert_stop(
            &mut |_| Ok(ControlResponse::err("none running")),
            None,
            &mut stop_out,
            &mut stop_err,
        );
        assert!(stop_res.unwrap_err().to_string().contains("none running"));
        assert!(String::from_utf8_lossy(&stop_err).contains("Error: none running"));
    }

    /// Each probe gets its own line, in order, lost ones included, and the
    /// daemon's hint follows the statistics (#558).
    #[test]
    fn ping_prints_every_probe_and_the_hint() {
        let mut query = |_cmd: ControlCmd| -> Result<ControlResponse, String> {
            Ok(ControlResponse::PingPeer {
                ok: true,
                target: "x".into(),
                endpoint: None,
                sent: 3,
                received: 2,
                packet_loss_pct: Some(100.0 / 3.0),
                min_rtt_ms: Some(1.5),
                avg_rtt_ms: Some(2.0),
                max_rtt_ms: Some(2.5),
                stddev_rtt_ms: Some(0.5),
                samples: vec![1.5, 2.5],
                replies: vec![Some(1.5), None, Some(2.5)],
                hint: Some("the session closed after 3 of 4 probes".into()),
            })
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        ping(&mut query, "x", 4, 1000, false, &mut out, &mut err).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(
                "reply from x: seq=1 time=1.500 ms\n\
                 Request timeout for seq 2\n\
                 reply from x: seq=3 time=2.500 ms\n"
            ),
            "{out}"
        );
        assert!(
            out.ends_with("note: the session closed after 3 of 4 probes\n"),
            "{out}"
        );
    }

    /// The client waits for a ping as long as its probes can take.
    #[test]
    fn client_waits_out_a_ping() {
        let ping = |count, timeout_ms| ControlCmd::PingPeer {
            peer_node_id: "x".into(),
            count,
            timeout_ms,
        };
        assert_eq!(client_wait(&ControlCmd::Status), Duration::from_secs(3));
        let trace = ControlCmd::TracePath {
            peer_node_id: "x".into(),
        };
        assert_eq!(client_wait(&trace), Duration::from_millis(3000 + 2000));
        assert_eq!(
            client_wait(&ping(4, 2000)),
            Duration::from_millis(3000 + 3 * 200 + 2000)
        );
        assert_eq!(
            client_wait(&ping(u32::MAX, u64::MAX)),
            Duration::from_millis(3000 + 19 * 200 + 10_000)
        );
    }

    /// Unmeasured RTTs, metrics and margins print as `--`, never a number
    /// (#558).
    #[test]
    fn unmeasured_values_print_as_dashes() {
        let mut routes = |_cmd: ControlCmd| -> Result<ControlResponse, String> {
            Ok(ControlResponse::Routes {
                ok: true,
                routes: vec![RouteEntry {
                    prefix: "fd00::2/128".into(),
                    next_hop: "--".into(),
                    peer_name: "pal".into(),
                    direct: false,
                    relayed: false,
                    mtu: 1420,
                    margin: None,
                    metric: None,
                }],
            })
        };
        let mut out = Vec::new();
        show_routes(&mut routes, false, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("1420   --       --"), "{out}");

        let mut topo = |_cmd: ControlCmd| -> Result<ControlResponse, String> {
            Ok(ControlResponse::Topology {
                ok: true,
                topology: MeshTopologyGraph {
                    nodes: vec![TopologyNode {
                        id: "node-pal".into(),
                        label: "pal".into(),
                        ip: "fd00::2".into(),
                        ..TopologyNode::default()
                    }],
                    links: vec![TopologyLink {
                        source: "node-self".into(),
                        target: "node-pal".into(),
                        ..TopologyLink::default()
                    }],
                    total_peers: 1,
                    ..MeshTopologyGraph::default()
                },
            })
        };
        let mut out = Vec::new();
        show_topology(&mut topo, false, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("avg -- RTT"), "{out}");
        assert!(out.contains("fd00::2"), "{out}");
        assert!(
            out.contains("node-self -> node-pal (no path, --, metric --, category: --)"),
            "{out}"
        );
        assert!(!out.contains("ms"), "{out}");

        let mut tr = |_cmd: ControlCmd| -> Result<ControlResponse, String> {
            Ok(ControlResponse::TracePath {
                ok: true,
                target: "pal".into(),
                reachable: false,
                hops: vec![],
                total_rtt_ms: None,
                hint: Some("no session with peer 'pal'".into()),
            })
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        // Not reachable: printed, then a failing exit status.
        let failed = trace(&mut tr, "pal", false, &mut out, &mut err).unwrap_err();
        assert!(matches!(failed, CliError::Failed(_)));
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("not probed"), "{out}");
        assert!(out.ends_with("note: no session with peer 'pal'\n"), "{out}");
    }

    /// With `--json`, a daemon error is printed as JSON and the command
    /// fails with the daemon's message, not a second "unexpected response".
    #[test]
    fn json_ping_and_trace_fail_with_the_daemons_error() {
        let mut refuse = |_cmd: ControlCmd| -> Result<ControlResponse, String> {
            Ok(ControlResponse::err("peer 'pal' is not known"))
        };
        let mut out = Vec::new();
        let failed =
            ping(&mut refuse, "pal", 1, 1000, true, &mut out, &mut Vec::new()).unwrap_err();
        assert!(
            matches!(&failed, CliError::Failed(e) if e == "peer 'pal' is not known"),
            "ping: {failed:?}"
        );
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("peer 'pal' is not known"));
        let mut out = Vec::new();
        let failed = trace(&mut refuse, "pal", true, &mut out, &mut Vec::new()).unwrap_err();
        assert!(
            matches!(&failed, CliError::Failed(e) if e == "peer 'pal' is not known"),
            "trace: {failed:?}"
        );
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("peer 'pal' is not known"));
    }

    #[test]
    fn test_rename_rbac_and_dispatch() {
        use super::{admit, dispatch_cmd, ControlCmd, ControlResponse, ErrorCode, Grant};
        use yip_proto::control::ControlTier::{Admin, Operate, Read};

        let rename_cmd = ControlCmd::Rename {
            name: "laptop".into(),
        };
        assert_eq!(rename_cmd.tier(), Admin);
        assert!(rename_cmd.is_privileged());

        let code = |r: Result<Option<&'static str>, (ErrorCode, String)>| r.map_err(|(c, _)| c);
        assert_eq!(
            code(admit(
                &rename_cmd,
                Grant {
                    tier: Read,
                    owner: false
                },
                1
            )),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            code(admit(
                &rename_cmd,
                Grant {
                    tier: Operate,
                    owner: false,
                },
                1
            )),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            code(admit(
                &rename_cmd,
                Grant {
                    tier: Admin,
                    owner: false,
                },
                1
            )),
            Ok(None)
        );

        // Dispatch: invalid reserved label ("wpad") fails.
        let (mut pm, start) = setup_test_peer_manager();
        let bad_resp = dispatch_cmd(
            &mut pm,
            ControlCmd::Rename {
                name: "wpad".into(),
            },
            "yip0",
            start,
        );
        assert!(
            matches!(bad_resp, ControlResponse::Err { ok: false, .. }),
            "expected error for reserved label 'wpad', got {bad_resp:?}"
        );

        // Dispatch: valid label succeeds and updates Status.device_name.
        let ok_resp = dispatch_cmd(&mut pm, rename_cmd, "yip0", start);
        // #559: the ack says the name is this node's only, and until restart.
        match &ok_resp {
            ControlResponse::Ack { ok: true, message } => assert!(
                message.contains("this node only") && message.contains("until restart"),
                "{message}"
            ),
            other => panic!("expected Ack for valid rename, got {other:?}"),
        }
        match dispatch_cmd(&mut pm, ControlCmd::Status, "yip0", start) {
            ControlResponse::Status {
                device_name,
                network_name,
                dns_suffix,
                dns_enabled,
                dns_served,
                ..
            } => {
                assert_eq!(device_name.as_deref(), Some("laptop"));
                assert_eq!(network_name.as_deref(), Some("yip"));
                assert_eq!(dns_suffix.as_deref(), Some("internal"));
                // #559: no resolver runs here, and status says so.
                assert_eq!(dns_served, Some(false));
                assert_eq!(dns_enabled, Some(false));
            }
            other => panic!("expected Status, got {other:?}"),
        }

        // Dispatch: CA-pinned node refuses local rename.
        use ed25519_dalek::Signer;
        let ca = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let local = yip_crypto::generate_keypair();
        let sign_sk = ed25519_dalek::SigningKey::from_bytes(&local.private);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut pinned_cert = yip_membership::Cert {
            version: 1,
            network_id: [0x11; 16],
            member_pubkey: local.public,
            member_sign_pubkey: sign_sk.verifying_key().to_bytes(),
            not_before: now - 60,
            not_after: now + 3600,
            tags: vec![(yip_membership::TAG_DEVICE_NAME, b"pinned-box".to_vec())],
            ca_sig: [0u8; 64],
        };
        let body = yip_membership::cert::cert_signing_body(&pinned_cert);
        pinned_cert.ca_sig = ca.sign(&body).to_bytes();
        let roots = yip_membership::RootSet {
            version: 0,
            roots: Vec::new(),
            pq_keys: Default::default(),
            ca_sig: [0u8; 64],
        };
        let membership = crate::membership::Membership::new(
            vec![ca.verifying_key().to_bytes()],
            [0x11; 16],
            pinned_cert,
            local.private,
            roots,
            Vec::new(),
        );
        let mut pm_pinned = crate::peer_manager::PeerManager::new(
            local.private,
            local.public,
            &[],
            crate::mode::TunnelMode::L3Tun,
            None,
            Some(membership),
            false,
        );
        let pinned_resp = dispatch_cmd(
            &mut pm_pinned,
            ControlCmd::Rename {
                name: "other".into(),
            },
            "yip0",
            start,
        );
        match pinned_resp {
            ControlResponse::Err {
                ok: false, error, ..
            } => {
                assert!(
                    error.contains("CA-pinned"),
                    "expected CA-pinned error, got: {error}"
                );
            }
            other => panic!("expected Err for CA-pinned rename, got {other:?}"),
        }
    }

    /// #559: the zone is marked unserved when DNS is off, and differently
    /// when it is on but not listening (its bind failed).
    #[test]
    fn the_dns_zone_says_whether_it_is_served() {
        assert_eq!(super::dns_zone_note(Some(true), Some(true)), "");
        assert_eq!(super::dns_zone_note(None, None), "");
        assert_eq!(
            super::dns_zone_note(Some(false), Some(false)),
            " (not served: DNS is off)"
        );
        assert!(super::dns_zone_note(Some(true), Some(false)).contains("on but not listening"));
    }

    #[test]
    fn test_dns_status_and_lookup_rbac_and_dispatch() {
        use super::{admit, dispatch_cmd, ControlCmd, ControlResponse, Grant};
        use yip_proto::control::ControlTier::Read;

        let status_cmd = ControlCmd::DnsStatus;
        let lookup_cmd = ControlCmd::DnsLookup {
            name: "laptop".into(),
        };
        assert_eq!(status_cmd.tier(), Read);
        assert_eq!(lookup_cmd.tier(), Read);
        assert!(!status_cmd.is_privileged());
        assert!(!lookup_cmd.is_privileged());

        let read_grant = Grant {
            tier: Read,
            owner: false,
        };
        assert_eq!(admit(&status_cmd, read_grant, 1), Ok(None));
        assert_eq!(admit(&lookup_cmd, read_grant, 1), Ok(None));

        // Dispatch without a running DnsHandle: enabled=false, lookup still queries NameTable.
        let (mut pm, start) = setup_test_peer_manager();
        let _ = pm.rename_local("laptop", 1_000).unwrap();

        match dispatch_cmd(&mut pm, ControlCmd::DnsStatus, "yip0", start) {
            ControlResponse::DnsStatus {
                ok: true,
                enabled: false,
                listen_addr: None,
                os_backend,
                mesh_domain,
                fallback_upstreams,
                split_rules,
            } => {
                assert_eq!(os_backend, "none");
                assert_eq!(mesh_domain, "yip.internal");
                assert!(fallback_upstreams.is_empty());
                assert!(split_rules.is_empty());
            }
            other => panic!("expected disabled DnsStatus, got {other:?}"),
        }

        match dispatch_cmd(
            &mut pm,
            ControlCmd::DnsLookup {
                name: "LAPTOP.yip.internal.".into(),
            },
            "yip0",
            start,
        ) {
            ControlResponse::DnsLookup {
                ok: true,
                found: true,
                canonical_name,
                fqdn,
                ipv6,
                source,
                ..
            } => {
                assert_eq!(canonical_name.as_deref(), Some("laptop"));
                assert_eq!(fqdn.as_deref(), Some("laptop.yip.internal"));
                assert!(ipv6.is_some());
                assert!(source.is_some());
            }
            other => panic!("expected found DnsLookup, got {other:?}"),
        }

        match dispatch_cmd(
            &mut pm,
            ControlCmd::DnsLookup {
                name: "no-such-host".into(),
            },
            "yip0",
            start,
        ) {
            ControlResponse::DnsLookup {
                ok: true,
                found: false,
                canonical_name: None,
                ..
            } => {}
            other => panic!("expected not-found DnsLookup, got {other:?}"),
        }
    }

    #[test]
    fn test_mdns_status_rbac_and_dispatch() {
        use super::{admit, dispatch_cmd, ControlCmd, ControlResponse, Grant};
        use yip_proto::control::ControlTier::Read;

        let cmd = ControlCmd::MdnsStatus;
        assert_eq!(cmd.tier(), Read);
        assert!(!cmd.is_privileged());

        let read_grant = Grant {
            tier: Read,
            owner: false,
        };
        assert_eq!(admit(&cmd, read_grant, 1), Ok(None));

        // Dispatch without a running MdnsHandle: enabled=false, empty lists.
        let (mut pm, start) = setup_test_peer_manager();
        match dispatch_cmd(&mut pm, ControlCmd::MdnsStatus, "yip0", start) {
            ControlResponse::MdnsStatus {
                ok: true,
                enabled: false,
                services,
                interfaces,
                reflected_services,
            } => {
                assert!(services.is_empty());
                assert!(interfaces.is_empty());
                assert!(reflected_services.is_empty());
            }
            other => panic!("expected disabled MdnsStatus, got {other:?}"),
        }
    }

    #[test]
    fn test_rename_cli_status_and_show_peers_formatting() {
        use super::{format_cli_status, show_peers, ControlResponse, PeerStats};

        let status = ControlResponse::Status {
            ok: true,
            version: "0.1.0".into(),
            node_addr: "fd00::1".parse().unwrap(),
            device: "yip0".into(),
            public_key: "aa".repeat(32),
            listen_port: 51820,
            network_id: "11".repeat(16),
            peers_count: 1,
            uptime_secs: 42,
            ca_status: None,
            spsc_queue_drops: 0,
            mesh_ipv4: None,
            relays: Vec::new(),
            netmap_key: None,
            device_name: Some("workstation".into()),
            network_name: Some("corp".into()),
            dns_suffix: Some("internal".into()),
            dns_enabled: Some(false),
            dns_served: Some(false),
            nat: None,
            exits: Vec::new(),
            routes_not_installed: Vec::new(),
            route_warnings: Vec::new(),
        };
        let rendered_status = format_cli_status(&status).expect("status should format");
        assert!(
            rendered_status.contains("Name:") && rendered_status.contains("workstation"),
            "status output missing device_name:\n{rendered_status}"
        );
        assert!(
            rendered_status.contains("DNS Zone:")
                && rendered_status.contains("corp.internal (not served: DNS is off)"),
            "status output missing network_name.dns_suffix:\n{rendered_status}"
        );

        let peers_resp = ControlResponse::ListPeers {
            ok: true,
            peers: vec![
                PeerStats {
                    public_key: [1u8; 32],
                    node_addr: "fd00::2".parse().unwrap(),
                    endpoint: Some("198.51.100.2:51820".parse().unwrap()),
                    alias: None,
                    controller_name: None,
                    name: Some("gateway-2".into()),
                    name_source: Some("gossip_hint".into()),
                    name_collision: true,
                    state: "established".into(),
                    rtt_ms: Some(12.0),
                    tx_bytes: 100,
                    rx_bytes: 200,
                    tx_packets: 1,
                    rx_packets: 2,
                    transport: "udp".into(),
                    cert_status: "valid".into(),
                    fec_ratio_pct: 0,
                    fec_recovered: 0,
                    last_activity_ms: 0,
                    allowed_ips: Vec::new(),
                    path: None,
                },
                PeerStats {
                    public_key: [2u8; 32],
                    node_addr: "fd00::3".parse().unwrap(),
                    endpoint: None,
                    alias: None,
                    controller_name: None,
                    name: Some("db".into()),
                    name_source: Some("ca_pinned".into()),
                    name_collision: false,
                    state: "idle".into(),
                    rtt_ms: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    tx_packets: 0,
                    rx_packets: 0,
                    transport: "udp".into(),
                    cert_status: "valid".into(),
                    fec_ratio_pct: 0,
                    fec_recovered: 0,
                    last_activity_ms: 0,
                    allowed_ips: Vec::new(),
                    path: None,
                },
                PeerStats {
                    public_key: [3u8; 32],
                    node_addr: "fd00::4".parse().unwrap(),
                    endpoint: None,
                    alias: Some("fallback-alias".into()),
                    controller_name: None,
                    name: Some(String::new()),
                    name_source: None,
                    name_collision: false,
                    state: "idle".into(),
                    rtt_ms: None,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    tx_packets: 0,
                    rx_packets: 0,
                    transport: "udp".into(),
                    cert_status: "valid".into(),
                    fec_ratio_pct: 0,
                    fec_recovered: 0,
                    last_activity_ms: 0,
                    allowed_ips: Vec::new(),
                    path: None,
                },
            ],
        };
        let mut query = |_: super::ControlCmd| Ok(peers_resp.clone());
        let mut buf = Vec::new();
        show_peers(&mut query, false, &mut buf).expect("show_peers should succeed");
        let rendered_peers = String::from_utf8(buf).unwrap();
        assert!(
            rendered_peers.contains("(gateway-2! [gossip_hint])"),
            "show_peers missing colliding peer name/source/marker:\n{rendered_peers}"
        );
        assert!(
            rendered_peers.contains("(db [ca_pinned])"),
            "show_peers missing non-colliding peer name/source:\n{rendered_peers}"
        );
        assert!(
            rendered_peers.contains("(fallback-alias)"),
            "show_peers should fall back to alias when name is empty:\n{rendered_peers}"
        );
        assert!(
            !rendered_peers.contains("()"),
            "show_peers must not render empty name parens:\n{rendered_peers}"
        );
    }

    #[test]
    fn test_cli_dns_lookup_found_not_found_and_error() {
        use super::{dns_lookup, ControlResponse};

        // Found case: ok=true, found=true renders full record.
        let found_resp = ControlResponse::DnsLookup {
            ok: true,
            query: "alice".into(),
            found: true,
            canonical_name: Some("alice".into()),
            fqdn: Some("alice.yip.internal".into()),
            ipv6: Some("fd00::2".into()),
            ipv4: Some("10.100.0.2".into()),
            source: Some("ca_pinned".into()),
        };
        let mut out = Vec::new();
        dns_lookup(&mut |_| Ok(found_resp.clone()), "alice", false, &mut out)
            .expect("found lookup should succeed");
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("DNS Lookup: alice"));
        assert!(rendered.contains("Name:   alice"));
        assert!(rendered.contains("FQDN:   alice.yip.internal"));
        assert!(rendered.contains("IPv6:   fd00::2"));
        assert!(rendered.contains("IPv4:   10.100.0.2"));
        assert!(rendered.contains("Source: ca_pinned"));
        assert!(!rendered.contains("(not found)"));

        // Not-found case: ok=true, found=false prints "(not found)".
        let missing_resp = ControlResponse::DnsLookup {
            ok: true,
            query: "ghost".into(),
            found: false,
            canonical_name: None,
            fqdn: None,
            ipv6: None,
            ipv4: None,
            source: None,
        };
        let mut out = Vec::new();
        dns_lookup(&mut |_| Ok(missing_resp.clone()), "ghost", false, &mut out)
            .expect("not-found lookup should succeed");
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("DNS Lookup: ghost (not found)"));

        // Failure case: ok=false returns an error.
        let failed_resp = ControlResponse::DnsLookup {
            ok: false,
            query: "alice".into(),
            found: false,
            canonical_name: None,
            fqdn: None,
            ipv6: None,
            ipv4: None,
            source: None,
        };
        let mut out = Vec::new();
        assert!(dns_lookup(&mut |_| Ok(failed_resp.clone()), "alice", false, &mut out).is_err());
    }

    #[test]
    fn mdns_status_renders_human_json_and_errors_when_not_ok() {
        let resp = super::ControlResponse::MdnsStatus {
            ok: true,
            enabled: true,
            services: vec!["_ssh._tcp".to_owned()],
            interfaces: vec!["eth0".to_owned()],
            reflected_services: vec![
                super::MdnsServiceInfo {
                    instance: "box._ssh._tcp.local".to_owned(),
                    service_type: "_ssh._tcp".to_owned(),
                    host: "box.local".to_owned(),
                    port: Some(22),
                    peer_node_id: "0102".to_owned(),
                },
                super::MdnsServiceInfo {
                    instance: "pr._ipp._tcp.local".to_owned(),
                    service_type: "_ipp._tcp".to_owned(),
                    host: String::new(),
                    port: None,
                    peer_node_id: "0304".to_owned(),
                },
            ],
        };
        let mut q = |cmd: super::ControlCmd| {
            assert_eq!(cmd, super::ControlCmd::MdnsStatus);
            Ok(resp.clone())
        };
        let mut out = Vec::new();
        mdns_status(&mut q, false, &mut out).expect("human mdns_status");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("mDNS Status:"));
        assert!(text.contains("yes"));
        assert!(text.contains("_ssh._tcp"));
        assert!(text.contains("eth0"));
        assert!(text.contains("box._ssh._tcp.local"));
        assert!(text.contains("-> box.local:22 "), "{text}");
        // #559: a port the record did not carry is unknown, not 0.
        assert!(text.contains("-> unknown:unknown [peer 0304]"), "{text}");

        let mut json_out = Vec::new();
        mdns_status(&mut q, true, &mut json_out).expect("json mdns_status");
        assert!(String::from_utf8(json_out)
            .unwrap()
            .contains("\"_ssh._tcp\""));

        let mut q_off = |_: super::ControlCmd| {
            Ok(super::ControlResponse::MdnsStatus {
                ok: true,
                enabled: false,
                services: Vec::new(),
                interfaces: Vec::new(),
                reflected_services: Vec::new(),
            })
        };
        let mut off = Vec::new();
        mdns_status(&mut q_off, false, &mut off).unwrap();
        let off = String::from_utf8(off).unwrap();
        assert!(
            off.contains("no\n") && off.contains("not ready yet"),
            "{off}"
        );

        let mut q_err = |_: super::ControlCmd| {
            Ok(super::ControlResponse::MdnsStatus {
                ok: false,
                enabled: false,
                services: Vec::new(),
                interfaces: Vec::new(),
                reflected_services: Vec::new(),
            })
        };
        let mut err_out = Vec::new();
        assert!(mdns_status(&mut q_err, false, &mut err_out).is_err());
    }

    #[test]
    fn get_status_omits_unavailable_nat_and_includes_available_nat() {
        let mut pm = crate::peer_manager::testutil::test_peer_manager();
        let start = Instant::now();
        match dispatch_cmd(&mut pm, ControlCmd::Status, "yip0", start) {
            ControlResponse::Status { nat, .. } => {
                assert!(nat.is_none(), "no relay -> unavailable -> nat must be None");
            }
            other => panic!("expected Status, got {other:?}"),
        }
        let kp = yip_crypto::generate_keypair();
        let mut pm_with_relay = PeerManager::new(
            kp.private,
            kp.public,
            &[],
            crate::mode::TunnelMode::L3Tun,
            Some(Box::new(
                crate::rendezvous::ConfiguredServerRendezvous::new(
                    "198.51.100.1:51821".parse().unwrap(),
                ),
            )),
            None,
            false,
        );
        <PeerManager as yip_io::poll::Dispatch>::tick(&mut pm_with_relay, 1_000, &mut Vec::new());
        match dispatch_cmd(&mut pm_with_relay, ControlCmd::Status, "yip0", start) {
            ControlResponse::Status { nat, .. } => {
                assert!(
                    nat.is_some(),
                    "with relay configured, nat status must be Some"
                );
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn nat_status_returns_daemon_error_message() {
        let mut out = Vec::new();
        let err = nat_status(
            &mut |_| Ok(ControlResponse::err("nat subsystem unavailable")),
            false,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "nat subsystem unavailable");
        assert!(run_cli_nat(Path::new("/nonexistent/yip-nat.sock"), false).is_err());
    }

    #[test]
    fn control_fec_labels_daita_buckets_and_split_status_mutants() {
        // 1. fec_redundancy_label: Adaptive with non-12% pinned floor vs Off.
        assert_eq!(
            fec_redundancy_label(&FecConfig {
                preset: FecPreset::Adaptive,
                redundancy_pct: 25,
            }),
            "25%"
        );
        assert_eq!(
            fec_redundancy_label(&FecConfig {
                preset: FecPreset::Off,
                redundancy_pct: 0,
            }),
            "off"
        );

        // 2. fec_status formatting for preset == "off".
        let mut out = Vec::new();
        fec_status(
            &mut |_| {
                Ok(ControlResponse::FecStatus {
                    ok: true,
                    preset: "off".into(),
                    redundancy_pct: 0,
                    total_symbols_tx: 0,
                    recovered_symbols_rx: 0,
                    unrecoverable_burst_drops: 0,
                    loss_recovery_rate_pct: None,
                    adaptive: None,
                })
            },
            false,
            &mut out,
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("off (no parity and no copies"), "{s}");

        // 3. split_status formatting when domains is empty but apps is non-empty.
        let mut out = Vec::new();
        split_status(
            &mut |_| {
                Ok(ControlResponse::SplitTunnelStatus {
                    ok: true,
                    enabled: true,
                    mode: "exclude".into(),
                    cidrs: vec!["10.0.0.0/8".into()],
                    domains: vec![],
                    apps: vec!["curl".into()],
                    blocked_packets: 0,
                    blocked_bytes: 0,
                    overlay_packets: 0,
                    overlay_bytes: 0,
                })
            },
            false,
            &mut out,
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("Domains/Apps:"), "{s}");

        // 4. dispatch_cmd SetDaita guard `!pm.traffic_defense.is_enabled() && over.buckets.is_some()`:
        //    4a. Already enabled (Paranoid) + buckets override must keep Paranoid (not reset to Balanced).
        let kp = yip_crypto::generate_keypair();
        let mut pm = crate::peer_manager::PeerManager::new(
            kp.private,
            kp.public,
            &[],
            crate::mode::TunnelMode::L3Tun,
            None,
            None,
            false,
        );
        pm.set_obf_psk(Some([0x42u8; 32]));
        pm.set_traffic_defense(crate::config::TrafficDefenseConfig {
            preset: yip_obf::TrafficDefensePreset::Paranoid,
            buckets: vec![256, 1024],
            cover_interval_ms: Some(250),
            cover_burst_max: 2,
            jitter_max_ms: 4,
            daita_profile: yip_obf::DaitaProfile::Paranoid,
        });
        let resp = dispatch_cmd(
            &mut pm,
            ControlCmd::SetDaitaConfig {
                preset: None,
                buckets: Some(vec![128, 512]),
                cover_interval_ms: None,
                cover_burst_max: None,
                jitter_max_ms: None,
            },
            "yip0",
            std::time::Instant::now(),
        );
        assert!(
            matches!(resp, ControlResponse::Ack { ok: true, .. }),
            "{resp:?}"
        );
        assert_eq!(
            pm.traffic_defense.preset,
            yip_obf::TrafficDefensePreset::Paranoid,
            "buckets override on an already-enabled defense must keep its preset"
        );

        //    4b. Disabled + jitter-only override (buckets == None) must NOT switch to Balanced padding_only_defense.
        pm.set_traffic_defense(crate::config::TrafficDefenseConfig::default());
        let resp = dispatch_cmd(
            &mut pm,
            ControlCmd::SetDaitaConfig {
                preset: None,
                buckets: None,
                cover_interval_ms: None,
                cover_burst_max: None,
                jitter_max_ms: Some(3),
            },
            "yip0",
            std::time::Instant::now(),
        );
        assert!(
            matches!(resp, ControlResponse::Err { .. }),
            "jitter-only on Off defense has empty buckets and must not silently enable Balanced: {resp:?}"
        );
    }
}
