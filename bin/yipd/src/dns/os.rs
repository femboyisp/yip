//! Systemd-free host OS DNS integration (`OsDnsManager`).
//!
//! Zero compile-time dependency on `libsystemd` or D-Bus. Persists runtime
//! state in `/run/yipd/dns-state.json` (in a `0700` directory) for crash
//! recovery and SIGHUP / `yipctl reload` reconciliation without tearing down
//! tunnels.
//!
//! Supported backends:
//! - `none` (default): never mutates host DNS configuration.
//! - `systemd-resolved`: per-link `resolvectl` configuration with explicit
//!   `default-route false`, `dnssec no`, and `dnsovertls no`.
//! - `resolvconf` (`openresolv`): harvests non-yip upstreams from
//!   `resolvconf -l` and `/etc/resolvconf.conf`, refuses takeover if zero
//!   valid non-looping upstreams exist, and registers `<dev>.yip`.
//! - `resolv-conf` (raw fallback): backs up `/etc/resolv.conf` to
//!   `/run/yipd/resolv.conf.orig`, writes via temp + `fsync` + atomic rename
//!   (falling back to in-place truncate write on `EBUSY` for container bind
//!   mounts), refreshes fallback upstreams on external DHCP overwrites, and
//!   restores the backup on graceful shutdown.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::config::DnsMode;
use crate::dns::filter_looping_upstreams;

/// Header marker identifying a `/etc/resolv.conf` (or `resolvconf` snippet)
/// managed by `yipd`.
pub const MANAGED_HEADER: &str = "# managed by yipd";

/// Default path to `/etc/resolv.conf`.
pub const DEFAULT_RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// Default path to `/etc/resolvconf.conf` (`openresolv`).
pub const DEFAULT_RESOLVCONF_CONF_PATH: &str = "/etc/resolvconf.conf";

/// Default runtime state directory (`0700`).
pub const DEFAULT_STATE_DIR: &str = "/run/yipd";

/// Filename for persisted OS DNS state inside the state directory.
pub const STATE_FILE_NAME: &str = "dns-state.json";

/// Filename for the original `/etc/resolv.conf` backup inside the state directory.
pub const BACKUP_FILE_NAME: &str = "resolv.conf.orig";

/// Active host OS DNS integration backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OsDnsBackend {
    #[default]
    None,
    SystemdResolved,
    Resolvconf,
    ResolvConf,
}

impl OsDnsBackend {
    /// Canonical lowercase backend name reported by `yipctl dns status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SystemdResolved => "systemd-resolved",
            Self::Resolvconf => "resolvconf",
            Self::ResolvConf => "resolv-conf",
        }
    }
}

impl std::fmt::Display for OsDnsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Desired OS DNS configuration derived from the current `DnsSnapshot` and TUN device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsDnsConfig {
    pub dev: String,
    pub listen_ip: IpAddr,
    pub mesh_domain: String,
    pub split_domains: Vec<String>,
    pub own_overlay_ipv6: Ipv6Addr,
}

/// Persisted OS DNS runtime state (`/run/yipd/dns-state.json`) for crash
/// recovery and live config reload reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsDnsState {
    pub backend: OsDnsBackend,
    pub dev: String,
    pub listen_ip: IpAddr,
    pub mesh_domain: String,
    pub split_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default)]
    pub fallback_upstreams: Vec<SocketAddr>,
}

/// Outcome of an [`OsDnsManager::apply`] or [`OsDnsManager::reconcile`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsDnsApplyResult {
    pub backend: OsDnsBackend,
    pub fallback_upstreams: Vec<SocketAddr>,
    pub active: bool,
}

/// Captured subprocess execution result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub success: bool,
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over OS commands and filesystem operations so every backend
/// adapter can be thoroughly unit-tested without root privileges.
pub trait OsDnsOps: Send + Sync {
    fn command_exists(&self, program: &str) -> bool;
    fn run_command(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&str>,
    ) -> io::Result<CmdOutput>;
    fn read_link(&self, path: &Path) -> io::Result<PathBuf>;
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    fn file_mtime(&self, path: &Path) -> io::Result<SystemTime>;
    fn create_dir_0700(&self, path: &Path) -> io::Result<()>;
    fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()>;
    fn write_atomic_with_fsync(&self, target: &Path, content: &str) -> io::Result<()>;
    fn write_in_place_truncate(&self, target: &Path, content: &str) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    fn path_exists(&self, path: &Path) -> bool;
}

/// Production [`OsDnsOps`] backed by real Linux filesystem and subprocess calls.
#[derive(Debug, Default)]
pub struct RealOsDnsOps;

impl RealOsDnsOps {
    fn is_executable_file(path: &Path) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
}

impl OsDnsOps for RealOsDnsOps {
    fn command_exists(&self, program: &str) -> bool {
        if program.contains('/') {
            return Self::is_executable_file(Path::new(program));
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                if Self::is_executable_file(&dir.join(program)) {
                    return true;
                }
            }
        }
        for fallback in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            if Self::is_executable_file(&Path::new(fallback).join(program)) {
                return true;
            }
        }
        false
    }

    fn run_command(
        &self,
        program: &str,
        args: &[&str],
        stdin_data: Option<&str>,
    ) -> io::Result<CmdOutput> {
        const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
        const POLL_INTERVAL: Duration = Duration::from_millis(10);

        let mut cmd = Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn()?;

        // Drain stdout and stderr concurrently on dedicated threads so the child
        // can never deadlock filling an OS pipe buffer while we wait.
        let stdout_handle = child.stdout.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                buf
            })
        });
        let stderr_handle = child.stderr.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                buf
            })
        });

        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(data.as_bytes());
            }
        }

        let deadline = Instant::now() + COMMAND_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("command `{program}` timed out after 5s"),
                ));
            }
            std::thread::sleep(POLL_INTERVAL);
        };

        let stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        Ok(CmdOutput {
            success: status.success(),
            status_code: status.code(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        fs::read_link(path)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn file_mtime(&self, path: &Path) -> io::Result<SystemTime> {
        fs::metadata(path)?.modified()
    }

    fn create_dir_0700(&self, path: &Path) -> io::Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to use symlinked state directory {}",
                        path.display()
                    ),
                ));
            }
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn write_atomic_with_fsync(&self, target: &Path, content: &str) -> io::Result<()> {
        let parent = target.parent().unwrap_or_else(|| Path::new("/"));
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("resolv.conf");
        let tmp_path = parent.join(format!(".{file_name}.yipd.tmp.{}", std::process::id()));

        let write_result = (|| -> io::Result<()> {
            let _ = fs::remove_file(&tmp_path);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o644))?;
            }
            fs::rename(&tmp_path, target)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    fn write_in_place_truncate(&self, target: &Path, content: &str) -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(target)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn path_exists(&self, path: &Path) -> bool {
        path.exists()
    }
}

/// Parse `nameserver <ip>` lines from `/etc/resolv.conf` (or `resolvconf -l`
/// snippets) into deduplicated `SocketAddr` entries on port 53.
#[must_use]
pub fn parse_resolv_conf_nameservers(content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in content.lines() {
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("nameserver") {
            continue;
        }
        let Some(ip_str) = parts.next() else {
            continue;
        };
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, 53);
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Parse `name_servers="..."` lines from `/etc/resolvconf.conf` (`openresolv`).
#[must_use]
pub fn parse_resolvconf_conf_nameservers(content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "name_servers" && key.trim() != "name_servers_append" {
            continue;
        }
        let unquoted = val.trim().trim_matches('"').trim_matches('\'');
        for token in unquoted.split_whitespace() {
            if let Ok(ip) = token.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, 53);
                if seen.insert(addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// Parse `resolvconf -l` output, skipping sections registered by `yipd`
/// (`# resolv.conf from <dev>.yip` or any `*.yip` interface).
#[must_use]
pub fn parse_resolvconf_list_non_yip(content: &str, own_iface: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut skip_section = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("# resolv.conf from ") {
            let iface = rest.trim();
            skip_section = iface == own_iface || iface.ends_with(".yip");
            continue;
        }
        if skip_section {
            continue;
        }
        for addr in parse_resolv_conf_nameservers(trimmed) {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    out
}

fn is_permission_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

fn is_ebusy_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EBUSY)
}

fn looks_like_permission_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("access denied")
        || lower.contains("not authorized")
        || lower.contains("interactive authentication required")
        || lower.contains("operation not permitted")
}

fn is_systemd_resolved_symlink(target: &Path) -> bool {
    let s = target.to_string_lossy();
    s.starts_with("/run/systemd/resolve/")
        || s.contains("/run/systemd/resolve/")
        || s.starts_with("run/systemd/resolve/")
}

fn render_managed_resolv_conf(listen_ip: IpAddr, mesh_domain: &str) -> String {
    if mesh_domain.is_empty() {
        format!("{MANAGED_HEADER}\nnameserver {listen_ip}\n")
    } else {
        format!("{MANAGED_HEADER}\nnameserver {listen_ip}\nsearch {mesh_domain}\n")
    }
}

fn write_resolv_conf_with_ebusy_fallback(
    ops: &dyn OsDnsOps,
    path: &Path,
    content: &str,
) -> io::Result<()> {
    match ops.write_atomic_with_fsync(path, content) {
        Ok(()) => Ok(()),
        Err(err) if is_ebusy_error(&err) => ops.write_in_place_truncate(path, content),
        Err(err) => Err(err),
    }
}

/// Manages host OS DNS integration across `systemd-resolved`, `openresolv`,
/// and raw `/etc/resolv.conf`.
pub struct OsDnsManager {
    ops: Arc<dyn OsDnsOps>,
    resolv_conf_path: PathBuf,
    resolvconf_conf_path: PathBuf,
    state_dir: PathBuf,
    active_backend: OsDnsBackend,
    active_config: Option<OsDnsConfig>,
    fallback_upstreams: Vec<SocketAddr>,
    last_resolv_mtime: Option<SystemTime>,
    permission_warned: bool,
}

impl std::fmt::Debug for OsDnsManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsDnsManager")
            .field("active_backend", &self.active_backend)
            .field("active_config", &self.active_config)
            .field("fallback_upstreams", &self.fallback_upstreams)
            .finish()
    }
}

impl OsDnsManager {
    /// Create a production `OsDnsManager` targeting `/etc/resolv.conf` and `/run/yipd`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_ops(Arc::new(RealOsDnsOps))
    }

    /// Create an `OsDnsManager` with a custom [`OsDnsOps`] implementation.
    #[must_use]
    pub fn with_ops(ops: Arc<dyn OsDnsOps>) -> Self {
        Self {
            ops,
            resolv_conf_path: PathBuf::from(DEFAULT_RESOLV_CONF_PATH),
            resolvconf_conf_path: PathBuf::from(DEFAULT_RESOLVCONF_CONF_PATH),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            active_backend: OsDnsBackend::None,
            active_config: None,
            fallback_upstreams: Vec::new(),
            last_resolv_mtime: None,
            permission_warned: false,
        }
    }

    /// Override filesystem paths (useful in tests).
    #[must_use]
    pub fn with_paths(
        mut self,
        resolv_conf_path: PathBuf,
        resolvconf_conf_path: PathBuf,
        state_dir: PathBuf,
    ) -> Self {
        self.resolv_conf_path = resolv_conf_path;
        self.resolvconf_conf_path = resolvconf_conf_path;
        self.state_dir = state_dir;
        self
    }

    /// Detect the appropriate [`OsDnsBackend`] for `mode`.
    ///
    /// For `DnsMode::Auto` (no brittle substring matching on `/etc/resolv.conf`):
    /// 1. `SystemdResolved`: only if `resolvectl` binary is available AND
    ///    `/etc/resolv.conf` symlinks into `/run/systemd/resolve/` (or
    ///    `resolvectl status` succeeds).
    /// 2. `Resolvconf`: if `resolvconf` binary is available.
    /// 3. `ResolvConf`: raw `/etc/resolv.conf` fallback.
    #[must_use]
    pub fn detect(mode: DnsMode, ops: &dyn OsDnsOps, resolv_conf_path: &Path) -> OsDnsBackend {
        match mode {
            DnsMode::None => OsDnsBackend::None,
            DnsMode::SystemdResolved => OsDnsBackend::SystemdResolved,
            DnsMode::Resolvconf => OsDnsBackend::Resolvconf,
            DnsMode::ResolvConf => OsDnsBackend::ResolvConf,
            DnsMode::Auto => {
                if ops.command_exists("resolvectl") {
                    let symlink_matches = ops
                        .read_link(resolv_conf_path)
                        .map(|target| is_systemd_resolved_symlink(&target))
                        .unwrap_or(false);
                    if symlink_matches {
                        return OsDnsBackend::SystemdResolved;
                    }
                    if let Ok(out) = ops.run_command("resolvectl", &["status"], None) {
                        if out.success {
                            return OsDnsBackend::SystemdResolved;
                        }
                    }
                }
                if ops.command_exists("resolvconf") {
                    return OsDnsBackend::Resolvconf;
                }
                OsDnsBackend::ResolvConf
            }
        }
    }

    /// Currently active OS DNS backend (`OsDnsBackend::None` when inactive).
    #[must_use]
    pub const fn active_backend(&self) -> OsDnsBackend {
        self.active_backend
    }

    /// Currently active fallback upstreams harvested from the host.
    #[must_use]
    pub fn fallback_upstreams(&self) -> &[SocketAddr] {
        &self.fallback_upstreams
    }

    /// Path to `/etc/resolv.conf` (or test override).
    #[must_use]
    pub fn resolv_conf_path(&self) -> &Path {
        &self.resolv_conf_path
    }

    fn state_file_path(&self) -> PathBuf {
        self.state_dir.join(STATE_FILE_NAME)
    }

    fn backup_file_path(&self) -> PathBuf {
        self.state_dir.join(BACKUP_FILE_NAME)
    }

    fn warn_permission_once(&mut self, context: &str, detail: &str) {
        if !self.permission_warned {
            self.permission_warned = true;
            eprintln!(
                "yipd: warning: insufficient permissions to configure host OS DNS ({context}: {detail}); \
                 continuing with local DNS stub resolver only"
            );
        }
    }

    fn persist_state(&self, state: &OsDnsState) {
        if let Err(e) = self.ops.create_dir_0700(&self.state_dir) {
            eprintln!(
                "yipd: warning: failed to create DNS state dir {}: {e}",
                self.state_dir.display()
            );
            return;
        }
        match serde_json::to_string_pretty(state) {
            Ok(json) => {
                if let Err(e) = self.ops.write_file_0600(&self.state_file_path(), &json) {
                    eprintln!(
                        "yipd: warning: failed to write DNS state file {}: {e}",
                        self.state_file_path().display()
                    );
                }
            }
            Err(e) => {
                eprintln!("yipd: warning: failed to serialize DNS state: {e}");
            }
        }
    }

    fn load_persisted_state(&self) -> Option<OsDnsState> {
        let raw = self.ops.read_to_string(&self.state_file_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn clear_persisted_state(&self) {
        let _ = self.ops.remove_file(&self.state_file_path());
    }

    /// Apply OS DNS integration for `mode` and `cfg`.
    ///
    /// Fail-soft: permission errors log one clear warning and leave the stub
    /// resolver running with `active_backend() == OsDnsBackend::None`.
    pub fn apply(&mut self, mode: DnsMode, cfg: OsDnsConfig) -> OsDnsApplyResult {
        let backend = Self::detect(mode, self.ops.as_ref(), &self.resolv_conf_path);
        if backend == OsDnsBackend::None {
            if self.active_backend != OsDnsBackend::None {
                self.restore();
            }
            return OsDnsApplyResult {
                backend: OsDnsBackend::None,
                fallback_upstreams: Vec::new(),
                active: false,
            };
        }

        // Crash recovery: if a previous run crashed with a different backend,
        // clean it up before applying the new one.
        if self.active_backend == OsDnsBackend::None {
            if let Some(prev) = self.load_persisted_state() {
                if prev.backend != backend && prev.backend != OsDnsBackend::None {
                    self.restore_state(&prev);
                }
            }
        }

        match backend {
            OsDnsBackend::None => OsDnsApplyResult {
                backend: OsDnsBackend::None,
                fallback_upstreams: Vec::new(),
                active: false,
            },
            OsDnsBackend::SystemdResolved => self.apply_systemd_resolved(cfg),
            OsDnsBackend::Resolvconf => self.apply_resolvconf(cfg),
            OsDnsBackend::ResolvConf => self.apply_raw_resolv_conf(cfg),
        }
    }

    /// Reconcile active OS DNS configuration after `reload_config`, controller
    /// netmap split-DNS updates, or `mesh_domain` changes.
    pub fn reconcile(&mut self, mode: DnsMode, cfg: OsDnsConfig) -> OsDnsApplyResult {
        let desired_backend = Self::detect(mode, self.ops.as_ref(), &self.resolv_conf_path);
        if desired_backend == OsDnsBackend::None {
            self.restore();
            return OsDnsApplyResult {
                backend: OsDnsBackend::None,
                fallback_upstreams: Vec::new(),
                active: false,
            };
        }

        if self.active_backend == desired_backend && self.active_config.as_ref() == Some(&cfg) {
            return OsDnsApplyResult {
                backend: self.active_backend,
                fallback_upstreams: self.fallback_upstreams.clone(),
                active: true,
            };
        }

        if self.active_backend != OsDnsBackend::None && self.active_backend != desired_backend {
            self.restore();
        }

        self.apply(mode, cfg)
    }

    /// Restore host OS DNS configuration to its pre-`yipd` state.
    pub fn restore(&mut self) {
        let backend = self.active_backend;
        let dev = self
            .active_config
            .as_ref()
            .map(|c| c.dev.clone())
            .or_else(|| self.load_persisted_state().map(|s| s.dev))
            .unwrap_or_default();

        match backend {
            OsDnsBackend::None => {}
            OsDnsBackend::SystemdResolved => {
                if !dev.is_empty() {
                    let _ = self.ops.run_command("resolvectl", &["revert", &dev], None);
                }
            }
            OsDnsBackend::Resolvconf => {
                if !dev.is_empty() {
                    let iface = format!("{dev}.yip");
                    let _ = self.ops.run_command("resolvconf", &["-d", &iface], None);
                }
            }
            OsDnsBackend::ResolvConf => {
                let backup = self.backup_file_path();
                if self.ops.path_exists(&backup) {
                    if let Ok(orig) = self.ops.read_to_string(&backup) {
                        if let Err(e) = write_resolv_conf_with_ebusy_fallback(
                            self.ops.as_ref(),
                            &self.resolv_conf_path,
                            &orig,
                        ) {
                            eprintln!(
                                "yipd: warning: failed to restore {}: {e}",
                                self.resolv_conf_path.display()
                            );
                        } else {
                            let _ = self.ops.remove_file(&backup);
                        }
                    }
                }
            }
        }

        self.clear_persisted_state();
        self.active_backend = OsDnsBackend::None;
        self.active_config = None;
        self.fallback_upstreams.clear();
        self.last_resolv_mtime = None;
    }

    fn restore_state(&self, state: &OsDnsState) {
        match state.backend {
            OsDnsBackend::None => {}
            OsDnsBackend::SystemdResolved => {
                if !state.dev.is_empty() {
                    let _ = self
                        .ops
                        .run_command("resolvectl", &["revert", &state.dev], None);
                }
            }
            OsDnsBackend::Resolvconf => {
                if !state.dev.is_empty() {
                    let iface = format!("{}.yip", state.dev);
                    let _ = self.ops.run_command("resolvconf", &["-d", &iface], None);
                }
            }
            OsDnsBackend::ResolvConf => {
                let backup = state
                    .backup_path
                    .as_deref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.backup_file_path());
                if self.ops.path_exists(&backup) {
                    if let Ok(orig) = self.ops.read_to_string(&backup) {
                        let _ = write_resolv_conf_with_ebusy_fallback(
                            self.ops.as_ref(),
                            &self.resolv_conf_path,
                            &orig,
                        );
                        let _ = self.ops.remove_file(&backup);
                    }
                }
            }
        }
    }

    fn apply_systemd_resolved(&mut self, cfg: OsDnsConfig) -> OsDnsApplyResult {
        let ip_str = cfg.listen_ip.to_string();
        let mut domain_args: Vec<String> = Vec::with_capacity(2 + cfg.split_domains.len());
        domain_args.push("domain".to_owned());
        domain_args.push(cfg.dev.clone());
        if !cfg.mesh_domain.is_empty() {
            domain_args.push(cfg.mesh_domain.clone());
        }
        let mut seen_domains = HashSet::new();
        seen_domains.insert(cfg.mesh_domain.to_ascii_lowercase());
        for d in &cfg.split_domains {
            let clean = d.trim().trim_start_matches('~').trim_end_matches('.');
            if clean.is_empty() {
                continue;
            }
            if seen_domains.insert(clean.to_ascii_lowercase()) {
                domain_args.push(format!("~{clean}"));
            }
        }
        let domain_arg_refs: Vec<&str> = domain_args.iter().map(String::as_str).collect();

        let steps: [(&str, &[&str]); 5] = [
            ("resolvectl dns", &["dns", &cfg.dev, &ip_str]),
            ("resolvectl domain", &domain_arg_refs),
            (
                "resolvectl default-route",
                &["default-route", &cfg.dev, "false"],
            ),
            ("resolvectl dnssec", &["dnssec", &cfg.dev, "no"]),
            ("resolvectl dnsovertls", &["dnsovertls", &cfg.dev, "no"]),
        ];

        for (label, args) in steps {
            match self.ops.run_command("resolvectl", args, None) {
                Ok(out) if out.success => {}
                Ok(out) => {
                    let detail = out.stderr.trim();
                    if looks_like_permission_stderr(detail) {
                        self.warn_permission_once(label, detail);
                    } else {
                        eprintln!(
                            "yipd: warning: {label} failed (exit {:?}): {detail}; \
                             continuing with local DNS stub resolver only",
                            out.status_code
                        );
                    }
                    let _ = self
                        .ops
                        .run_command("resolvectl", &["revert", &cfg.dev], None);
                    self.active_backend = OsDnsBackend::None;
                    self.active_config = None;
                    self.fallback_upstreams.clear();
                    return OsDnsApplyResult {
                        backend: OsDnsBackend::None,
                        fallback_upstreams: Vec::new(),
                        active: false,
                    };
                }
                Err(err) => {
                    if is_permission_error(&err) {
                        self.warn_permission_once(label, &err.to_string());
                    } else {
                        eprintln!(
                            "yipd: warning: failed to execute {label}: {err}; \
                             continuing with local DNS stub resolver only"
                        );
                    }
                    self.active_backend = OsDnsBackend::None;
                    self.active_config = None;
                    self.fallback_upstreams.clear();
                    return OsDnsApplyResult {
                        backend: OsDnsBackend::None,
                        fallback_upstreams: Vec::new(),
                        active: false,
                    };
                }
            }
        }

        let state = OsDnsState {
            backend: OsDnsBackend::SystemdResolved,
            dev: cfg.dev.clone(),
            listen_ip: cfg.listen_ip,
            mesh_domain: cfg.mesh_domain.clone(),
            split_domains: cfg.split_domains.clone(),
            backup_path: None,
            fallback_upstreams: Vec::new(),
        };
        self.persist_state(&state);
        self.active_backend = OsDnsBackend::SystemdResolved;
        self.active_config = Some(cfg);
        self.fallback_upstreams.clear();

        OsDnsApplyResult {
            backend: OsDnsBackend::SystemdResolved,
            fallback_upstreams: Vec::new(),
            active: true,
        }
    }

    fn apply_resolvconf(&mut self, cfg: OsDnsConfig) -> OsDnsApplyResult {
        let iface = format!("{}.yip", cfg.dev);
        let mut harvested = Vec::new();
        let mut seen = HashSet::new();

        match self.ops.run_command("resolvconf", &["-l"], None) {
            Ok(out) if out.success => {
                for addr in parse_resolvconf_list_non_yip(&out.stdout, &iface) {
                    if seen.insert(addr) {
                        harvested.push(addr);
                    }
                }
            }
            Ok(out) => {
                let detail = out.stderr.trim();
                if looks_like_permission_stderr(detail) {
                    self.warn_permission_once("resolvconf -l", detail);
                    return OsDnsApplyResult {
                        backend: OsDnsBackend::None,
                        fallback_upstreams: Vec::new(),
                        active: false,
                    };
                }
            }
            Err(err) => {
                if is_permission_error(&err) {
                    self.warn_permission_once("resolvconf -l", &err.to_string());
                } else {
                    eprintln!(
                        "yipd: warning: failed to execute resolvconf -l: {err}; \
                         continuing with local DNS stub resolver only"
                    );
                }
                return OsDnsApplyResult {
                    backend: OsDnsBackend::None,
                    fallback_upstreams: Vec::new(),
                    active: false,
                };
            }
        }

        if let Ok(conf_text) = self.ops.read_to_string(&self.resolvconf_conf_path) {
            for addr in parse_resolvconf_conf_nameservers(&conf_text) {
                if seen.insert(addr) {
                    harvested.push(addr);
                }
            }
        }

        let (filtered, _stripped) =
            filter_looping_upstreams(&harvested, cfg.listen_ip, cfg.own_overlay_ipv6);
        if filtered.is_empty() {
            eprintln!(
                "yipd: warning: openresolv backend found zero valid non-looping fallback upstreams; \
                 refusing host DNS takeover and leaving host DNS untouched"
            );
            return OsDnsApplyResult {
                backend: OsDnsBackend::None,
                fallback_upstreams: Vec::new(),
                active: false,
            };
        }

        let snippet = render_managed_resolv_conf(cfg.listen_ip, &cfg.mesh_domain);
        match self
            .ops
            .run_command("resolvconf", &["-a", &iface], Some(&snippet))
        {
            Ok(out) if out.success => {}
            Ok(out) => {
                let detail = out.stderr.trim();
                if looks_like_permission_stderr(detail) {
                    self.warn_permission_once("resolvconf -a", detail);
                } else {
                    eprintln!(
                        "yipd: warning: resolvconf -a {iface} failed (exit {:?}): {detail}; \
                         continuing with local DNS stub resolver only",
                        out.status_code
                    );
                }
                return OsDnsApplyResult {
                    backend: OsDnsBackend::None,
                    fallback_upstreams: Vec::new(),
                    active: false,
                };
            }
            Err(err) => {
                if is_permission_error(&err) {
                    self.warn_permission_once("resolvconf -a", &err.to_string());
                } else {
                    eprintln!(
                        "yipd: warning: failed to execute resolvconf -a {iface}: {err}; \
                         continuing with local DNS stub resolver only"
                    );
                }
                return OsDnsApplyResult {
                    backend: OsDnsBackend::None,
                    fallback_upstreams: Vec::new(),
                    active: false,
                };
            }
        }

        let state = OsDnsState {
            backend: OsDnsBackend::Resolvconf,
            dev: cfg.dev.clone(),
            listen_ip: cfg.listen_ip,
            mesh_domain: cfg.mesh_domain.clone(),
            split_domains: cfg.split_domains.clone(),
            backup_path: None,
            fallback_upstreams: filtered.clone(),
        };
        self.persist_state(&state);
        self.active_backend = OsDnsBackend::Resolvconf;
        self.active_config = Some(cfg);
        self.fallback_upstreams = filtered.clone();

        OsDnsApplyResult {
            backend: OsDnsBackend::Resolvconf,
            fallback_upstreams: filtered,
            active: true,
        }
    }

    fn apply_raw_resolv_conf(&mut self, cfg: OsDnsConfig) -> OsDnsApplyResult {
        let backup_path = self.backup_file_path();
        let current_text = match self.ops.read_to_string(&self.resolv_conf_path) {
            Ok(s) => s,
            Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
            Err(err) => {
                if is_permission_error(&err) {
                    self.warn_permission_once("read /etc/resolv.conf", &err.to_string());
                } else {
                    eprintln!(
                        "yipd: warning: failed to read {}: {err}; continuing with local DNS stub resolver only",
                        self.resolv_conf_path.display()
                    );
                }
                return OsDnsApplyResult {
                    backend: OsDnsBackend::None,
                    fallback_upstreams: Vec::new(),
                    active: false,
                };
            }
        };

        let raw_upstreams = if !current_text.starts_with(MANAGED_HEADER) {
            if let Err(err) = self.ops.create_dir_0700(&self.state_dir) {
                if is_permission_error(&err) {
                    self.warn_permission_once("create /run/yipd", &err.to_string());
                } else {
                    eprintln!(
                        "yipd: warning: failed to create {}: {err}",
                        self.state_dir.display()
                    );
                }
                return OsDnsApplyResult {
                    backend: OsDnsBackend::None,
                    fallback_upstreams: Vec::new(),
                    active: false,
                };
            }
            if let Err(err) = self.ops.write_file_0600(&backup_path, &current_text) {
                if is_permission_error(&err) {
                    self.warn_permission_once("backup resolv.conf", &err.to_string());
                } else {
                    eprintln!(
                        "yipd: warning: failed to write backup {}: {err}",
                        backup_path.display()
                    );
                }
                return OsDnsApplyResult {
                    backend: OsDnsBackend::None,
                    fallback_upstreams: Vec::new(),
                    active: false,
                };
            }
            parse_resolv_conf_nameservers(&current_text)
        } else if let Ok(orig_text) = self.ops.read_to_string(&backup_path) {
            parse_resolv_conf_nameservers(&orig_text)
        } else if let Some(prev) = self.load_persisted_state() {
            prev.fallback_upstreams
        } else {
            self.fallback_upstreams.clone()
        };

        let (filtered, _stripped) =
            filter_looping_upstreams(&raw_upstreams, cfg.listen_ip, cfg.own_overlay_ipv6);

        let rendered = render_managed_resolv_conf(cfg.listen_ip, &cfg.mesh_domain);
        if let Err(err) = write_resolv_conf_with_ebusy_fallback(
            self.ops.as_ref(),
            &self.resolv_conf_path,
            &rendered,
        ) {
            if is_permission_error(&err) {
                self.warn_permission_once("write /etc/resolv.conf", &err.to_string());
            } else {
                eprintln!(
                    "yipd: warning: failed to write {}: {err}; continuing with local DNS stub resolver only",
                    self.resolv_conf_path.display()
                );
            }
            return OsDnsApplyResult {
                backend: OsDnsBackend::None,
                fallback_upstreams: Vec::new(),
                active: false,
            };
        }

        self.last_resolv_mtime = self.ops.file_mtime(&self.resolv_conf_path).ok();

        let state = OsDnsState {
            backend: OsDnsBackend::ResolvConf,
            dev: cfg.dev.clone(),
            listen_ip: cfg.listen_ip,
            mesh_domain: cfg.mesh_domain.clone(),
            split_domains: cfg.split_domains.clone(),
            backup_path: Some(backup_path.to_string_lossy().into_owned()),
            fallback_upstreams: filtered.clone(),
        };
        self.persist_state(&state);
        self.active_backend = OsDnsBackend::ResolvConf;
        self.active_config = Some(cfg);
        self.fallback_upstreams = filtered.clone();

        OsDnsApplyResult {
            backend: OsDnsBackend::ResolvConf,
            fallback_upstreams: filtered,
            active: true,
        }
    }

    /// Lightweight check used by the debounced watcher to detect whether
    /// `/etc/resolv.conf` was externally overwritten (e.g., by `dhcpcd` or
    /// `dhclient`). Returns `true` when the file no longer starts with
    /// [`MANAGED_HEADER`].
    #[must_use]
    pub fn needs_external_overwrite_recovery(&self) -> bool {
        if self.active_backend != OsDnsBackend::ResolvConf {
            return false;
        }
        match self.ops.read_to_string(&self.resolv_conf_path) {
            Ok(content) => !content.starts_with(MANAGED_HEADER),
            Err(_) => false,
        }
    }

    /// Recover from an external `/etc/resolv.conf` overwrite (e.g. DHCP lease
    /// renewal): saves the new external file to `/run/yipd/resolv.conf.orig`,
    /// extracts and loop-filters the refreshed fallback upstreams, and
    /// re-applies `yipd`'s `# managed by yipd` header.
    ///
    /// Returns `Some(new_fallback_upstreams)` when an overwrite was handled so
    /// the caller (`DnsHandle`) can refresh its `DnsSnapshot`.
    pub fn check_and_handle_external_overwrite(&mut self) -> Option<Vec<SocketAddr>> {
        if self.active_backend != OsDnsBackend::ResolvConf {
            return None;
        }
        let cfg = self.active_config.clone()?;
        let current = self.ops.read_to_string(&self.resolv_conf_path).ok()?;
        if current.starts_with(MANAGED_HEADER) {
            self.last_resolv_mtime = self.ops.file_mtime(&self.resolv_conf_path).ok();
            return None;
        }

        // Update backup with the fresh external (DHCP) content so graceful
        // shutdown restores the latest host configuration.
        let backup_path = self.backup_file_path();
        let _ = self.ops.create_dir_0700(&self.state_dir);
        let _ = self.ops.write_file_0600(&backup_path, &current);

        let raw_upstreams = parse_resolv_conf_nameservers(&current);
        let (filtered, _stripped) =
            filter_looping_upstreams(&raw_upstreams, cfg.listen_ip, cfg.own_overlay_ipv6);

        let rendered = render_managed_resolv_conf(cfg.listen_ip, &cfg.mesh_domain);
        if let Err(err) = write_resolv_conf_with_ebusy_fallback(
            self.ops.as_ref(),
            &self.resolv_conf_path,
            &rendered,
        ) {
            if is_permission_error(&err) {
                self.warn_permission_once("re-apply /etc/resolv.conf", &err.to_string());
            } else {
                eprintln!(
                    "yipd: warning: failed to re-apply {} after external overwrite: {err}",
                    self.resolv_conf_path.display()
                );
            }
            return None;
        }

        self.last_resolv_mtime = self.ops.file_mtime(&self.resolv_conf_path).ok();
        self.fallback_upstreams = filtered.clone();

        let state = OsDnsState {
            backend: OsDnsBackend::ResolvConf,
            dev: cfg.dev,
            listen_ip: cfg.listen_ip,
            mesh_domain: cfg.mesh_domain,
            split_domains: cfg.split_domains,
            backup_path: Some(backup_path.to_string_lossy().into_owned()),
            fallback_upstreams: filtered.clone(),
        };
        self.persist_state(&state);

        Some(filtered)
    }
}

impl Default for OsDnsManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedCmd {
        program: String,
        args: Vec<String>,
        stdin: Option<String>,
    }

    #[derive(Default)]
    struct MockState {
        commands_present: HashSet<String>,
        cmd_responses: HashMap<(String, Vec<String>), io::Result<CmdOutput>>,
        default_cmd_ok: bool,
        recorded_cmds: Vec<RecordedCmd>,
        symlinks: HashMap<PathBuf, PathBuf>,
        files: HashMap<PathBuf, String>,
        dirs: HashSet<PathBuf>,
        simulate_ebusy_on_atomic: bool,
        simulate_atomic_permission_denied: bool,
        simulate_read_permission_denied: bool,
        simulate_permission_denied: bool,
        atomic_writes: usize,
        in_place_writes: usize,
    }

    struct MockOsDnsOps {
        state: Mutex<MockState>,
    }

    impl MockOsDnsOps {
        fn new() -> Self {
            Self {
                state: Mutex::new(MockState {
                    default_cmd_ok: true,
                    ..MockState::default()
                }),
            }
        }

        fn with_state<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&mut MockState) -> R,
        {
            f(&mut self.state.lock().unwrap())
        }
    }

    impl OsDnsOps for MockOsDnsOps {
        fn command_exists(&self, program: &str) -> bool {
            self.state
                .lock()
                .unwrap()
                .commands_present
                .contains(program)
        }

        fn run_command(
            &self,
            program: &str,
            args: &[&str],
            stdin: Option<&str>,
        ) -> io::Result<CmdOutput> {
            let mut st = self.state.lock().unwrap();
            let args_vec: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            st.recorded_cmds.push(RecordedCmd {
                program: program.to_owned(),
                args: args_vec.clone(),
                stdin: stdin.map(str::to_owned),
            });
            if st.simulate_permission_denied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            if let Some(res) = st.cmd_responses.remove(&(program.to_owned(), args_vec)) {
                return res;
            }
            if st.default_cmd_ok {
                Ok(CmdOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            } else {
                Ok(CmdOutput {
                    success: false,
                    status_code: Some(1),
                    stdout: String::new(),
                    stderr: "failed".to_owned(),
                })
            }
        }

        fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
            self.state
                .lock()
                .unwrap()
                .symlinks
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not a symlink"))
        }

        fn read_to_string(&self, path: &Path) -> io::Result<String> {
            let st = self.state.lock().unwrap();
            if st.simulate_permission_denied || st.simulate_read_permission_denied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            st.files
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
        }

        fn file_mtime(&self, path: &Path) -> io::Result<SystemTime> {
            if self.state.lock().unwrap().files.contains_key(path) {
                Ok(SystemTime::UNIX_EPOCH)
            } else {
                Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
            }
        }

        fn create_dir_0700(&self, path: &Path) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            if st.simulate_permission_denied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            st.dirs.insert(path.to_path_buf());
            Ok(())
        }

        fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            if st.simulate_permission_denied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            st.files.insert(path.to_path_buf(), content.to_owned());
            Ok(())
        }

        fn write_atomic_with_fsync(&self, target: &Path, content: &str) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            if st.simulate_permission_denied || st.simulate_atomic_permission_denied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            if st.simulate_ebusy_on_atomic {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            st.atomic_writes += 1;
            st.files.insert(target.to_path_buf(), content.to_owned());
            Ok(())
        }

        fn write_in_place_truncate(&self, target: &Path, content: &str) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            if st.simulate_permission_denied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            st.in_place_writes += 1;
            st.files.insert(target.to_path_buf(), content.to_owned());
            Ok(())
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.state.lock().unwrap().files.remove(path);
            Ok(())
        }

        fn path_exists(&self, path: &Path) -> bool {
            self.state.lock().unwrap().files.contains_key(path)
        }
    }

    fn sample_cfg() -> OsDnsConfig {
        OsDnsConfig {
            dev: "yip0".to_owned(),
            listen_ip: IpAddr::V6("fd12:3456:789a::1".parse().unwrap()),
            mesh_domain: "yip.internal".to_owned(),
            split_domains: vec!["corp.example".to_owned(), "lab.local".to_owned()],
            own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
        }
    }

    #[test]
    fn auto_detection_matrix_systemd_openresolv_and_raw_fallback() {
        let resolv = Path::new(DEFAULT_RESOLV_CONF_PATH);

        // 1. systemd-resolved via relative symlink + resolvectl present.
        let ops = MockOsDnsOps::new();
        ops.with_state(|st| {
            st.commands_present.insert("resolvectl".to_owned());
            st.commands_present.insert("resolvconf".to_owned());
            st.symlinks.insert(
                resolv.to_path_buf(),
                PathBuf::from("../run/systemd/resolve/stub-resolv.conf"),
            );
        });
        assert_eq!(
            OsDnsManager::detect(DnsMode::Auto, &ops, resolv),
            OsDnsBackend::SystemdResolved
        );

        // 2. systemd-resolved via `resolvectl status` succeeding even without symlink.
        let ops_status = MockOsDnsOps::new();
        ops_status.with_state(|st| {
            st.commands_present.insert("resolvectl".to_owned());
            st.default_cmd_ok = true;
        });
        assert_eq!(
            OsDnsManager::detect(DnsMode::Auto, &ops_status, resolv),
            OsDnsBackend::SystemdResolved
        );

        // 3. resolvectl exists but no symlink AND `resolvectl status` fails -> falls through to openresolv.
        let ops_openresolv = MockOsDnsOps::new();
        ops_openresolv.with_state(|st| {
            st.commands_present.insert("resolvectl".to_owned());
            st.commands_present.insert("resolvconf".to_owned());
            st.default_cmd_ok = false;
        });
        assert_eq!(
            OsDnsManager::detect(DnsMode::Auto, &ops_openresolv, resolv),
            OsDnsBackend::Resolvconf
        );

        // 4. Neither resolvectl nor resolvconf -> raw `/etc/resolv.conf`.
        let ops_raw = MockOsDnsOps::new();
        assert_eq!(
            OsDnsManager::detect(DnsMode::Auto, &ops_raw, resolv),
            OsDnsBackend::ResolvConf
        );

        // 5. Explicit `DnsMode::None` always returns `None`.
        assert_eq!(
            OsDnsManager::detect(DnsMode::None, &ops, resolv),
            OsDnsBackend::None
        );
    }

    #[test]
    fn systemd_resolved_invokes_exact_command_sequence_and_reverts() {
        let ops = Arc::new(MockOsDnsOps::new());
        ops.with_state(|st| {
            st.commands_present.insert("resolvectl".to_owned());
        });

        let mut mgr = OsDnsManager::with_ops(Arc::clone(&ops) as Arc<dyn OsDnsOps>);
        let res = mgr.apply(DnsMode::SystemdResolved, sample_cfg());
        assert!(res.active);
        assert_eq!(res.backend, OsDnsBackend::SystemdResolved);
        assert_eq!(mgr.active_backend(), OsDnsBackend::SystemdResolved);

        let cmds = ops.with_state(|st| st.recorded_cmds.clone());
        assert_eq!(
            cmds,
            vec![
                RecordedCmd {
                    program: "resolvectl".to_owned(),
                    args: vec![
                        "dns".to_owned(),
                        "yip0".to_owned(),
                        "fd12:3456:789a::1".to_owned(),
                    ],
                    stdin: None,
                },
                RecordedCmd {
                    program: "resolvectl".to_owned(),
                    args: vec![
                        "domain".to_owned(),
                        "yip0".to_owned(),
                        "yip.internal".to_owned(),
                        "~corp.example".to_owned(),
                        "~lab.local".to_owned(),
                    ],
                    stdin: None,
                },
                RecordedCmd {
                    program: "resolvectl".to_owned(),
                    args: vec![
                        "default-route".to_owned(),
                        "yip0".to_owned(),
                        "false".to_owned(),
                    ],
                    stdin: None,
                },
                RecordedCmd {
                    program: "resolvectl".to_owned(),
                    args: vec!["dnssec".to_owned(), "yip0".to_owned(), "no".to_owned()],
                    stdin: None,
                },
                RecordedCmd {
                    program: "resolvectl".to_owned(),
                    args: vec!["dnsovertls".to_owned(), "yip0".to_owned(), "no".to_owned()],
                    stdin: None,
                },
            ]
        );

        // State file persisted.
        assert!(ops.path_exists(&PathBuf::from("/run/yipd/dns-state.json")));

        // Restore calls `resolvectl revert yip0` and cleans up state file.
        mgr.restore();
        assert_eq!(mgr.active_backend(), OsDnsBackend::None);
        let last = ops.with_state(|st| st.recorded_cmds.last().cloned().unwrap());
        assert_eq!(
            last,
            RecordedCmd {
                program: "resolvectl".to_owned(),
                args: vec!["revert".to_owned(), "yip0".to_owned()],
                stdin: None,
            }
        );
        assert!(!ops.path_exists(&PathBuf::from("/run/yipd/dns-state.json")));
    }

    #[test]
    fn openresolv_harvests_upstreams_filters_loops_and_refuses_zero_upstreams() {
        // Case A: valid non-looping upstreams harvested from `resolvconf -l` and `/etc/resolvconf.conf`.
        let ops = Arc::new(MockOsDnsOps::new());
        ops.with_state(|st| {
            st.commands_present.insert("resolvconf".to_owned());
            st.cmd_responses.insert(
                ("resolvconf".to_owned(), vec!["-l".to_owned()]),
                Ok(CmdOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: "\
# resolv.conf from yip0.yip
nameserver fd12:3456:789a::1
# resolv.conf from eth0.dhcp
nameserver 127.0.0.53
nameserver 1.1.1.1
"
                    .to_owned(),
                    stderr: String::new(),
                }),
            );
            st.files.insert(
                PathBuf::from(DEFAULT_RESOLVCONF_CONF_PATH),
                "name_servers=\"9.9.9.9 127.0.0.54\"\n".to_owned(),
            );
        });

        let mut mgr = OsDnsManager::with_ops(Arc::clone(&ops) as Arc<dyn OsDnsOps>);
        let res = mgr.apply(DnsMode::Resolvconf, sample_cfg());
        assert!(res.active);
        assert_eq!(res.backend, OsDnsBackend::Resolvconf);
        assert_eq!(
            res.fallback_upstreams,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53),
            ]
        );

        let cmds = ops.with_state(|st| st.recorded_cmds.clone());
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[1].program, "resolvconf");
        assert_eq!(cmds[1].args, vec!["-a", "yip0.yip"]);
        assert_eq!(
            cmds[1].stdin.as_deref(),
            Some("# managed by yipd\nnameserver fd12:3456:789a::1\nsearch yip.internal\n")
        );

        mgr.restore();
        let last = ops.with_state(|st| st.recorded_cmds.last().cloned().unwrap());
        assert_eq!(last.args, vec!["-d", "yip0.yip"]);

        // Case B: zero valid non-looping upstreams -> refuses takeover and never calls `resolvconf -a`.
        let ops_empty = Arc::new(MockOsDnsOps::new());
        ops_empty.with_state(|st| {
            st.commands_present.insert("resolvconf".to_owned());
            st.cmd_responses.insert(
                ("resolvconf".to_owned(), vec!["-l".to_owned()]),
                Ok(CmdOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: "\
# resolv.conf from eth0
nameserver 127.0.0.53
nameserver fd12:3456:789a::1
"
                    .to_owned(),
                    stderr: String::new(),
                }),
            );
        });
        let mut mgr_empty = OsDnsManager::with_ops(Arc::clone(&ops_empty) as Arc<dyn OsDnsOps>);
        let res_empty = mgr_empty.apply(DnsMode::Resolvconf, sample_cfg());
        assert!(!res_empty.active);
        assert_eq!(res_empty.backend, OsDnsBackend::None);
        assert_eq!(mgr_empty.active_backend(), OsDnsBackend::None);
        let cmds_empty = ops_empty.with_state(|st| st.recorded_cmds.clone());
        assert_eq!(cmds_empty.len(), 1); // Only `resolvconf -l`, never `-a`!
    }

    #[test]
    fn raw_resolv_conf_backup_atomic_write_dhcp_overwrite_and_restore() {
        let ops = Arc::new(MockOsDnsOps::new());
        let orig_content = "# generated by dhcpcd\nnameserver 8.8.8.8\nnameserver 127.0.0.53\n";
        ops.with_state(|st| {
            st.files.insert(
                PathBuf::from(DEFAULT_RESOLV_CONF_PATH),
                orig_content.to_owned(),
            );
        });

        let mut mgr = OsDnsManager::with_ops(Arc::clone(&ops) as Arc<dyn OsDnsOps>);
        let res = mgr.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(res.active);
        assert_eq!(res.backend, OsDnsBackend::ResolvConf);
        assert_eq!(
            res.fallback_upstreams,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)]
        );

        // Original backed up to `/run/yipd/resolv.conf.orig`, atomic write used.
        ops.with_state(|st| {
            assert_eq!(
                st.files
                    .get(&PathBuf::from("/run/yipd/resolv.conf.orig"))
                    .map(String::as_str),
                Some(orig_content)
            );
            assert_eq!(st.atomic_writes, 1);
            assert_eq!(st.in_place_writes, 0);
            assert!(st
                .files
                .get(&PathBuf::from(DEFAULT_RESOLV_CONF_PATH))
                .unwrap()
                .starts_with(MANAGED_HEADER));
        });

        // Simulate DHCP lease renewal overwriting `/etc/resolv.conf`.
        let dhcp_new = "# dhcpcd lease renewal\nnameserver 1.1.1.1\nnameserver 8.8.4.4\n";
        ops.with_state(|st| {
            st.files
                .insert(PathBuf::from(DEFAULT_RESOLV_CONF_PATH), dhcp_new.to_owned());
        });
        assert!(mgr.needs_external_overwrite_recovery());
        let refreshed = mgr
            .check_and_handle_external_overwrite()
            .expect("should recover from DHCP overwrite");
        assert_eq!(
            refreshed,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), 53),
            ]
        );
        assert!(!mgr.needs_external_overwrite_recovery());

        // Graceful shutdown restores the latest DHCP backup.
        mgr.restore();
        ops.with_state(|st| {
            assert_eq!(
                st.files
                    .get(&PathBuf::from(DEFAULT_RESOLV_CONF_PATH))
                    .map(String::as_str),
                Some(dhcp_new)
            );
            assert!(!st
                .files
                .contains_key(&PathBuf::from("/run/yipd/resolv.conf.orig")));
        });
    }

    #[test]
    fn raw_resolv_conf_ebusy_falls_back_to_in_place_truncate_write() {
        let ops = Arc::new(MockOsDnsOps::new());
        ops.with_state(|st| {
            st.simulate_ebusy_on_atomic = true;
            st.files.insert(
                PathBuf::from(DEFAULT_RESOLV_CONF_PATH),
                "nameserver 1.1.1.1\n".to_owned(),
            );
        });

        let mut mgr = OsDnsManager::with_ops(Arc::clone(&ops) as Arc<dyn OsDnsOps>);
        let res = mgr.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(res.active);
        assert_eq!(res.backend, OsDnsBackend::ResolvConf);
        ops.with_state(|st| {
            assert_eq!(st.atomic_writes, 0);
            assert_eq!(st.in_place_writes, 1);
            assert!(st
                .files
                .get(&PathBuf::from(DEFAULT_RESOLV_CONF_PATH))
                .unwrap()
                .starts_with(MANAGED_HEADER));
        });

        // Restore also succeeds via in-place write when rename returns EBUSY.
        mgr.restore();
        ops.with_state(|st| {
            assert_eq!(st.in_place_writes, 2);
            assert_eq!(
                st.files
                    .get(&PathBuf::from(DEFAULT_RESOLV_CONF_PATH))
                    .map(String::as_str),
                Some("nameserver 1.1.1.1\n")
            );
        });
    }

    #[test]
    fn permission_denied_is_fail_soft_across_all_backends() {
        for mode in [
            DnsMode::SystemdResolved,
            DnsMode::Resolvconf,
            DnsMode::ResolvConf,
        ] {
            let ops = Arc::new(MockOsDnsOps::new());
            ops.with_state(|st| {
                st.simulate_permission_denied = true;
            });
            let mut mgr = OsDnsManager::with_ops(Arc::clone(&ops) as Arc<dyn OsDnsOps>);
            let res = mgr.apply(mode, sample_cfg());
            assert!(!res.active, "mode={mode:?} should fail-soft");
            assert_eq!(res.backend, OsDnsBackend::None);
            assert_eq!(mgr.active_backend(), OsDnsBackend::None);
        }
    }

    #[test]
    fn os_dns_helpers_display_predicates_and_in_place_nofollow() {
        assert_eq!(OsDnsBackend::None.to_string(), "none");
        assert_eq!(
            OsDnsBackend::SystemdResolved.to_string(),
            "systemd-resolved"
        );
        assert_eq!(OsDnsBackend::Resolvconf.to_string(), "resolvconf");
        assert_eq!(OsDnsBackend::ResolvConf.to_string(), "resolv-conf");

        assert!(is_permission_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
        assert!(!is_permission_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));
        assert!(!is_ebusy_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));

        assert!(looks_like_permission_stderr("Access denied"));
        assert!(looks_like_permission_stderr("Permission denied"));
        assert!(looks_like_permission_stderr(
            "Interactive authentication required"
        ));
        assert!(looks_like_permission_stderr("Not authorized"));
        assert!(looks_like_permission_stderr("Operation not permitted"));
        assert!(!looks_like_permission_stderr("unknown link yip0"));

        assert!(is_systemd_resolved_symlink(Path::new(
            "/run/systemd/resolve/stub-resolv.conf"
        )));
        assert!(is_systemd_resolved_symlink(Path::new(
            "../run/systemd/resolve/resolv.conf"
        )));
        assert!(is_systemd_resolved_symlink(Path::new(
            "run/systemd/resolve/stub-resolv.conf"
        )));
        assert!(!is_systemd_resolved_symlink(Path::new(
            "/var/run/NetworkManager/resolv.conf"
        )));

        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!(
                "yip-os-dns-nofollow-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            let target = dir.join("real.conf");
            let link = dir.join("link.conf");
            fs::write(&target, "original").unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();

            // `write_in_place_truncate` must refuse to follow symlinks (O_NOFOLLOW).
            let res = RealOsDnsOps.write_in_place_truncate(&link, "clobbered");
            assert!(res.is_err(), "O_NOFOLLOW should reject symlink");
            assert_eq!(fs::read_to_string(&target).unwrap(), "original");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn parsers_debug_paths_ebusy_and_command_failure_edge_cases() {
        // `parse_resolvconf_conf_nameservers` handles `name_servers_append` and ignores unrelated keys.
        let conf = "name_servers_append='8.8.8.8'\nother_key=\"9.9.9.9\"\n";
        assert_eq!(
            parse_resolvconf_conf_nameservers(conf),
            vec!["8.8.8.8:53".parse::<SocketAddr>().unwrap()]
        );

        // `parse_resolvconf_list_non_yip` skips both `own_iface` (even without `.yip`) and `*.yip`.
        let list = "\
# resolv.conf from yip0
nameserver 10.0.0.1
# resolv.conf from other.yip
nameserver 10.0.0.2
# resolv.conf from eth0
nameserver 1.1.1.1
";
        assert_eq!(
            parse_resolvconf_list_non_yip(list, "yip0"),
            vec!["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
        );

        // `write_resolv_conf_with_ebusy_fallback` must NOT fall back on non-EBUSY errors
        // even when `write_in_place_truncate` would succeed.
        let ops = Arc::new(MockOsDnsOps::new());
        ops.with_state(|st| {
            st.simulate_atomic_permission_denied = true;
        });
        let err = write_resolv_conf_with_ebusy_fallback(
            ops.as_ref(),
            Path::new("/etc/resolv.conf"),
            "nameserver 127.0.0.1\n",
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        ops.with_state(|st| {
            assert_eq!(st.in_place_writes, 0);
        });

        // `Debug`, `with_paths`, `fallback_upstreams`.
        let ops2 = Arc::new(MockOsDnsOps::new());
        let custom_resolv = PathBuf::from("/tmp/custom-resolv.conf");
        let custom_conf = PathBuf::from("/tmp/custom-resolvconf.conf");
        let custom_state = PathBuf::from("/tmp/custom-state");
        ops2.with_state(|st| {
            st.files
                .insert(custom_resolv.clone(), "nameserver 9.9.9.9\n".to_owned());
        });
        let mut mgr = OsDnsManager::with_ops(Arc::clone(&ops2) as Arc<dyn OsDnsOps>).with_paths(
            custom_resolv.clone(),
            custom_conf,
            custom_state,
        );
        assert_eq!(mgr.resolv_conf_path(), custom_resolv.as_path());
        assert!(format!("{mgr:?}").contains("OsDnsManager"));
        let res = mgr.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(res.active);
        assert_eq!(
            mgr.fallback_upstreams(),
            &["9.9.9.9:53".parse::<SocketAddr>().unwrap()]
        );

        // `apply(DnsMode::None)` restores active backend.
        let none_res = mgr.apply(DnsMode::None, sample_cfg());
        assert!(!none_res.active);
        assert_eq!(mgr.active_backend(), OsDnsBackend::None);
        assert!(mgr.fallback_upstreams().is_empty());

        // `apply_systemd_resolved`: non-zero command exit (`out.success == false`) fails soft.
        let ops_sd = Arc::new(MockOsDnsOps::new());
        ops_sd.with_state(|st| {
            st.default_cmd_ok = false;
        });
        let mut mgr_sd = OsDnsManager::with_ops(Arc::clone(&ops_sd) as Arc<dyn OsDnsOps>);
        let res_sd = mgr_sd.apply(DnsMode::SystemdResolved, sample_cfg());
        assert!(!res_sd.active);
        assert_eq!(res_sd.backend, OsDnsBackend::None);

        // `apply_resolvconf`: `resolvconf -l` with `success: false` + permission stderr fails soft.
        let ops_rc1 = Arc::new(MockOsDnsOps::new());
        ops_rc1.with_state(|st| {
            st.cmd_responses.insert(
                ("resolvconf".to_owned(), vec!["-l".to_owned()]),
                Ok(CmdOutput {
                    success: false,
                    status_code: Some(1),
                    stdout: "# resolv.conf from eth0\nnameserver 8.8.8.8\n".to_owned(),
                    stderr: "permission denied".to_owned(),
                }),
            );
        });
        let mut mgr_rc1 = OsDnsManager::with_ops(Arc::clone(&ops_rc1) as Arc<dyn OsDnsOps>);
        let res_rc1 = mgr_rc1.apply(DnsMode::Resolvconf, sample_cfg());
        assert!(!res_rc1.active);

        // `apply_resolvconf`: `resolvconf -a` with `success: false` fails soft.
        let ops_rc2 = Arc::new(MockOsDnsOps::new());
        ops_rc2.with_state(|st| {
            st.cmd_responses.insert(
                ("resolvconf".to_owned(), vec!["-l".to_owned()]),
                Ok(CmdOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: "# resolv.conf from eth0\nnameserver 8.8.8.8\n".to_owned(),
                    stderr: String::new(),
                }),
            );
            st.cmd_responses.insert(
                (
                    "resolvconf".to_owned(),
                    vec!["-a".to_owned(), "yip0.yip".to_owned()],
                ),
                Ok(CmdOutput {
                    success: false,
                    status_code: Some(1),
                    stdout: String::new(),
                    stderr: "failed".to_owned(),
                }),
            );
        });
        let mut mgr_rc2 = OsDnsManager::with_ops(Arc::clone(&ops_rc2) as Arc<dyn OsDnsOps>);
        let res_rc2 = mgr_rc2.apply(DnsMode::Resolvconf, sample_cfg());
        assert!(!res_rc2.active);

        // `apply_raw_resolv_conf`: missing `/etc/resolv.conf` (NotFound) succeeds with empty fallback.
        let ops_nf = Arc::new(MockOsDnsOps::new());
        let mut mgr_nf = OsDnsManager::with_ops(Arc::clone(&ops_nf) as Arc<dyn OsDnsOps>);
        let res_nf = mgr_nf.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(res_nf.active);
        assert!(res_nf.fallback_upstreams.is_empty());

        // `apply_raw_resolv_conf`: non-NotFound read error (PermissionDenied) must fail soft
        // even when directory creation and file writes would succeed.
        let ops_rd = Arc::new(MockOsDnsOps::new());
        ops_rd.with_state(|st| {
            st.simulate_read_permission_denied = true;
        });
        let mut mgr_rd = OsDnsManager::with_ops(Arc::clone(&ops_rd) as Arc<dyn OsDnsOps>);
        let res_rd = mgr_rd.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(!res_rd.active);
        assert_eq!(res_rd.backend, OsDnsBackend::None);
    }

    #[test]
    fn crash_recovery_and_reconcile_transitions() {
        let state_path = PathBuf::from(DEFAULT_STATE_DIR).join(STATE_FILE_NAME);

        // 1. Crash recovery from persisted SystemdResolved -> applying ResolvConf reverts link.
        let ops1 = Arc::new(MockOsDnsOps::new());
        let prev_sd = OsDnsState {
            backend: OsDnsBackend::SystemdResolved,
            dev: "yip0".to_owned(),
            listen_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            mesh_domain: "yip.internal".to_owned(),
            split_domains: Vec::new(),
            backup_path: None,
            fallback_upstreams: Vec::new(),
        };
        ops1.with_state(|st| {
            st.files
                .insert(state_path.clone(), serde_json::to_string(&prev_sd).unwrap());
            st.files.insert(
                PathBuf::from(DEFAULT_RESOLV_CONF_PATH),
                "nameserver 1.1.1.1\n".to_owned(),
            );
        });
        let mut mgr1 = OsDnsManager::with_ops(Arc::clone(&ops1) as Arc<dyn OsDnsOps>);
        let res1 = mgr1.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(res1.active);
        ops1.with_state(|st| {
            assert!(st
                .recorded_cmds
                .iter()
                .any(|c| c.program == "resolvectl" && c.args == ["revert", "yip0"]));
        });

        // 2. Persisted SystemdResolved -> applying SAME backend must NOT revert before apply.
        let ops2 = Arc::new(MockOsDnsOps::new());
        ops2.with_state(|st| {
            st.files
                .insert(state_path.clone(), serde_json::to_string(&prev_sd).unwrap());
        });
        let mut mgr2 = OsDnsManager::with_ops(Arc::clone(&ops2) as Arc<dyn OsDnsOps>);
        let res2 = mgr2.apply(DnsMode::SystemdResolved, sample_cfg());
        assert!(res2.active);
        ops2.with_state(|st| {
            assert!(!st
                .recorded_cmds
                .iter()
                .any(|c| c.program == "resolvectl" && c.args == ["revert", "yip0"]));
        });

        // 3. Crash recovery from persisted Resolvconf -> applying ResolvConf deletes old iface.
        let ops3 = Arc::new(MockOsDnsOps::new());
        let prev_rc = OsDnsState {
            backend: OsDnsBackend::Resolvconf,
            dev: "yip0".to_owned(),
            listen_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            mesh_domain: "yip.internal".to_owned(),
            split_domains: Vec::new(),
            backup_path: None,
            fallback_upstreams: Vec::new(),
        };
        ops3.with_state(|st| {
            st.files
                .insert(state_path.clone(), serde_json::to_string(&prev_rc).unwrap());
            st.files.insert(
                PathBuf::from(DEFAULT_RESOLV_CONF_PATH),
                "nameserver 1.1.1.1\n".to_owned(),
            );
        });
        let mut mgr3 = OsDnsManager::with_ops(Arc::clone(&ops3) as Arc<dyn OsDnsOps>);
        let res3 = mgr3.apply(DnsMode::ResolvConf, sample_cfg());
        assert!(res3.active);
        ops3.with_state(|st| {
            assert!(st
                .recorded_cmds
                .iter()
                .any(|c| c.program == "resolvconf" && c.args == ["-d", "yip0.yip"]));
        });

        // 4. `reconcile`: no-op on identical config, in-place update on same backend,
        //    and `restore()` before switching to a different backend.
        let ops4 = Arc::new(MockOsDnsOps::new());
        ops4.with_state(|st| {
            st.files.insert(
                PathBuf::from(DEFAULT_RESOLV_CONF_PATH),
                "nameserver 1.1.1.1\n".to_owned(),
            );
        });
        let mut mgr4 = OsDnsManager::with_ops(Arc::clone(&ops4) as Arc<dyn OsDnsOps>);
        let cfg1 = sample_cfg();
        assert!(mgr4.apply(DnsMode::SystemdResolved, cfg1.clone()).active);

        // Identical reconcile is a no-op (no commands run).
        ops4.with_state(|st| st.recorded_cmds.clear());
        let same = mgr4.reconcile(DnsMode::SystemdResolved, cfg1.clone());
        assert!(same.active);
        ops4.with_state(|st| assert!(st.recorded_cmds.is_empty()));

        // Same backend, changed config updates without calling `revert`.
        let mut cfg2 = cfg1.clone();
        cfg2.mesh_domain = "other.internal".to_owned();
        let updated = mgr4.reconcile(DnsMode::SystemdResolved, cfg2.clone());
        assert!(updated.active);
        ops4.with_state(|st| {
            assert!(!st
                .recorded_cmds
                .iter()
                .any(|c| c.program == "resolvectl" && c.args == ["revert", "yip0"]));
            assert!(
                st.recorded_cmds
                    .iter()
                    .any(|c| c.program == "resolvectl"
                        && c.args.iter().any(|a| a == "other.internal"))
            );
        });

        // Switching backend calls `restore()` (`resolvectl revert`) first.
        ops4.with_state(|st| st.recorded_cmds.clear());
        let switched = mgr4.reconcile(DnsMode::ResolvConf, cfg2);
        assert!(switched.active);
        assert_eq!(switched.backend, OsDnsBackend::ResolvConf);
        ops4.with_state(|st| {
            assert!(st
                .recorded_cmds
                .iter()
                .any(|c| c.program == "resolvectl" && c.args == ["revert", "yip0"]));
        });
    }
}
