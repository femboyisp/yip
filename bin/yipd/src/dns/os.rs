//! Systemd-free host OS DNS integration (`OsDnsManager`).
//!
//! Zero compile-time dependency on `libsystemd` or D-Bus.
//!
//! Supported backends:
//! - `none` (default): never mutates host DNS configuration.
//! - `systemd-resolved`: per-link `resolvectl` configuration with explicit
//!   `default-route false`, `dnssec no`, and `dnsovertls no`. The only
//!   backend that can use a stub on a port other than 53.
//! - `resolvconf` (`openresolv`): registers `<dev>.yip` as the exclusive
//!   resolver and hands the other interfaces' servers to the stub.
//! - `resolv-conf` (only when named, never by `auto`): edits a regular
//!   `/etc/resolv.conf`.
//!
//! What is done to the host is recorded in [`DEFAULT_STATE_DIR`] *before* it
//! is done, on storage that survives a reboot: [`recover_at_start`] undoes it
//! after a crash, whatever the configuration says by then. The record is
//! removed only once the host is known to be back as it was, and a file that
//! somebody else has written since is left alone.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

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

/// Where the original `/etc/resolv.conf` and the record of what was changed
/// are kept. Not under `/run`: a reboot would lose them. A directory of its
/// own, because it is made `0700`.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/yip/dns";

/// Filename for persisted OS DNS state inside the state directory.
pub const STATE_FILE_NAME: &str = "dns-state.json";

/// Filename for the original `/etc/resolv.conf` backup inside the state directory.
pub const BACKUP_FILE_NAME: &str = "resolv.conf.orig";

/// Held while a `yipd` process manages the host's DNS.
const LOCK_FILE_NAME: &str = "lock";

const DNS_PORT: u16 = 53;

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
    /// Where the stub answers over UDP.
    pub listen: SocketAddr,
    pub mesh_domain: String,
    pub split_domains: Vec<String>,
    pub own_overlay_ipv6: Ipv6Addr,
}

/// What `yipd` did, or was about to do, to the host's DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsDnsState {
    pub backend: OsDnsBackend,
    pub dev: String,
    pub listen_ip: IpAddr,
}

/// Outcome of an [`OsDnsManager::reconcile`] operation.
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

/// Released when dropped (or when the process ends, however it ends).
pub type HeldLock = Box<dyn Send + Sync>;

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
    fn create_dir_0700(&self, path: &Path) -> io::Result<()>;
    /// An exclusive lock on `path`, or `WouldBlock` if another process has it.
    fn try_lock(&self, path: &Path) -> io::Result<HeldLock>;
    /// Replaces `path` atomically, on disk before it returns.
    fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()>;
    /// Replaces `target` (`0644`) atomically, on disk before it returns.
    fn write_atomic_with_fsync(&self, target: &Path, content: &str) -> io::Result<()>;
    fn write_in_place_truncate(&self, target: &Path, content: &str) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    fn path_exists(&self, path: &Path) -> bool;
}

/// Production [`OsDnsOps`] backed by real Linux filesystem and subprocess calls.
#[derive(Debug, Default)]
pub struct RealOsDnsOps;

/// How long a resolver command may run. Shutdown waits for at most one that
/// is running and the ones that undo it.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);

/// How long to wait for the end of a finished command's output: a process it
/// left behind can hold the pipe open for ever.
const PIPE_GRACE: Duration = Duration::from_millis(500);

/// Most bytes kept of a command's output.
const MAX_COMMAND_OUTPUT: u64 = 1 << 20;

/// Collects `pipe` on its own thread, so that the command can't block on a
/// full pipe. The receiver fires at the end of the output; the buffer can be
/// read before that.
fn collect_pipe(
    pipe: Option<impl Read + Send + 'static>,
) -> (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel();
    if let Some(pipe) = pipe {
        let out = Arc::clone(&buf);
        std::thread::spawn(move || {
            let mut pipe = pipe.take(MAX_COMMAND_OUTPUT);
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut chunk) {
                if let Ok(mut out) = out.lock() {
                    out.extend_from_slice(&chunk[..n]);
                }
            }
            let _ = done_tx.send(());
        });
    }
    (buf, done_rx)
}

/// Writes `content` to a new file beside `target` and renames it over
/// `target`; the data, then the rename, are on disk before this returns.
fn replace_file(target: &Path, content: &str, mode: u32) -> io::Result<()> {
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
            opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The umask applied to the mode above.
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp_path, target)?;
        fs::File::open(parent)?.sync_all()
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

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
        const POLL_INTERVAL: Duration = Duration::from_millis(10);

        let mut cmd = Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + COMMAND_TIMEOUT;

        let (stdout, stdout_done) = collect_pipe(child.stdout.take());
        let (stderr, stderr_done) = collect_pipe(child.stderr.take());

        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let data = data.to_owned();
                // On its own thread: a command that doesn't read its input
                // must not hold this one.
                std::thread::spawn(move || {
                    let _ = stdin.write_all(data.as_bytes());
                });
            }
        }

        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out after {COMMAND_TIMEOUT:?}"),
                ));
            }
            std::thread::sleep(POLL_INTERVAL);
        };

        let grace = Instant::now() + PIPE_GRACE;
        let text = |buf: &Mutex<Vec<u8>>, done: &mpsc::Receiver<()>| {
            let _ = done.recv_timeout(grace.saturating_duration_since(Instant::now()));
            buf.lock()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        };
        Ok(CmdOutput {
            success: status.success(),
            status_code: status.code(),
            stdout: text(&stdout, &stdout_done),
            stderr: text(&stderr, &stderr_done),
        })
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        fs::read_link(path)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        fs::read_to_string(path)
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
        // The directory entries must survive a power loss as well as the
        // files: the two levels that may be new under /var/lib.
        for dir in path.ancestors().skip(1).take(2) {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    fn try_lock(&self, path: &Path) -> io::Result<HeldLock> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path)?;
        file.try_lock().map_err(io::Error::from)?;
        Ok(Box::new(file))
    }

    fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()> {
        replace_file(path, content, 0o600)
    }

    fn write_atomic_with_fsync(&self, target: &Path, content: &str) -> io::Result<()> {
        replace_file(target, content, 0o644)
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

/// The resolver settings in a `resolv.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ResolvConfText {
    /// `nameserver` lines, on port 53, without duplicates.
    nameservers: Vec<SocketAddr>,
    /// The search list: the last `search` or `domain` line, as in libc.
    search: Vec<String>,
    /// The words of all `options` lines, without duplicates.
    options: Vec<String>,
}

impl ResolvConfText {
    /// Parses `content`. `ops` gives the index of the interface that an
    /// address like `fe80::1%eth0` names.
    fn parse(ops: &dyn OsDnsOps, content: &str) -> Self {
        let mut out = Self::default();
        for raw_line in content.lines() {
            let line = raw_line.split(['#', ';']).next().unwrap_or("");
            let mut words = line.split_whitespace();
            let Some(keyword) = words.next() else {
                continue;
            };
            match keyword.to_ascii_lowercase().as_str() {
                "nameserver" => {
                    if let Some(addr) = words.next().and_then(|w| parse_nameserver(ops, w)) {
                        push_new(&mut out.nameservers, addr);
                    }
                }
                "search" | "domain" => out.search = words.map(str::to_owned).collect(),
                "options" => words.for_each(|w| push_new(&mut out.options, w.to_owned())),
                _ => {}
            }
        }
        out
    }

    /// Adds what `other` has and this one hasn't.
    fn merge(&mut self, other: Self) {
        for a in other.nameservers {
            push_new(&mut self.nameservers, a);
        }
        for s in other.search {
            push_new(&mut self.search, s);
        }
        for o in other.options {
            push_new(&mut self.options, o);
        }
    }
}

fn push_new<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// A nameserver address, with its scope if it has one. A link-local address
/// without a (known) scope can't be reached, so it is not one.
fn parse_nameserver(ops: &dyn OsDnsOps, word: &str) -> Option<SocketAddr> {
    if let Some((ip, scope)) = word.split_once('%') {
        let ip: Ipv6Addr = ip.parse().ok()?;
        let index = scope.parse().ok().or_else(|| if_index(ops, scope))?;
        return Some(SocketAddrV6::new(ip, DNS_PORT, 0, index).into());
    }
    match word.parse().ok()? {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => None,
        ip => Some(SocketAddr::new(ip, DNS_PORT)),
    }
}

/// The index of the network interface `name`.
fn if_index(ops: &dyn OsDnsOps, name: &str) -> Option<u32> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return None;
    }
    let path = Path::new("/sys/class/net").join(name).join("ifindex");
    ops.read_to_string(&path).ok()?.trim().parse().ok()
}

/// The servers in the `name_servers="..."` lines of `/etc/resolvconf.conf`
/// (`openresolv`).
fn parse_resolvconf_conf_nameservers(ops: &dyn OsDnsOps, content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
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
            if let Some(addr) = parse_nameserver(ops, token) {
                push_new(&mut out, addr);
            }
        }
    }
    out
}

/// Parses `resolvconf -l`: the settings of every interface that isn't
/// `yipd`'s (`*.yip`), and whether `own_iface` is among them.
fn parse_resolvconf_list(
    ops: &dyn OsDnsOps,
    content: &str,
    own_iface: &str,
) -> (ResolvConfText, bool) {
    let mut out = ResolvConfText::default();
    let mut has_own = false;
    let mut section = String::new();
    let mut skip = false;
    for line in content.lines() {
        if let Some(rest) = line.trim().strip_prefix("# resolv.conf from ") {
            out.merge(ResolvConfText::parse(ops, &std::mem::take(&mut section)));
            let iface = rest.trim();
            has_own |= iface == own_iface;
            skip = iface == own_iface || iface.ends_with(".yip");
        } else if !skip {
            section.push_str(line);
            section.push('\n');
        }
    }
    out.merge(ResolvConfText::parse(ops, &section));
    (out, has_own)
}

fn is_ebusy_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EBUSY)
}

fn is_systemd_resolved_symlink(target: &Path) -> bool {
    let s = target.to_string_lossy();
    s.contains("/run/systemd/resolve/") || s.starts_with("run/systemd/resolve/")
}

/// The managed `resolv.conf`: the stub as the only server, `host`'s search
/// list with the mesh domain after it (so that short names keep the meaning
/// they had), and `host`'s options.
fn render_managed_resolv_conf(
    listen_ip: IpAddr,
    mesh_domain: &str,
    host: &ResolvConfText,
) -> String {
    let mut out = format!("{MANAGED_HEADER}\nnameserver {listen_ip}\n");
    let mut search = host.search.clone();
    if !mesh_domain.is_empty() && !search.iter().any(|s| s.eq_ignore_ascii_case(mesh_domain)) {
        search.push(mesh_domain.to_owned());
    }
    if !search.is_empty() {
        out.push_str(&format!("search {}\n", search.join(" ")));
    }
    if !host.options.is_empty() {
        out.push_str(&format!("options {}\n", host.options.join(" ")));
    }
    out
}

fn write_resolv_conf_with_ebusy_fallback(
    ops: &dyn OsDnsOps,
    path: &Path,
    content: &str,
) -> io::Result<()> {
    match ops.write_atomic_with_fsync(path, content) {
        Ok(()) => Ok(()),
        // A bind mount (a container's resolv.conf) can't be renamed over.
        Err(err) if is_ebusy_error(&err) => ops.write_in_place_truncate(path, content),
        Err(err) => Err(err),
    }
}

/// Undoes what an earlier `yipd` left behind on this host (a crash, `kill
/// -9`, a power loss). Runs at every start, before the configuration is
/// looked at and before anything needs a name resolved. Does nothing, and
/// creates nothing, if nothing was left.
pub fn recover_at_start() {
    OsDnsManager::new().recover();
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
    /// What still has to be undone: also set when an attempt failed and
    /// couldn't be undone, with `active_backend` `None`.
    state: Option<OsDnsState>,
    lock: Option<HeldLock>,
    /// The `resolvconf` snippet last registered.
    snippet: String,
    /// The last thing that was logged, so that it isn't repeated.
    last_notice: Option<String>,
    /// Set once shutdown has begun: nothing is applied any more.
    stop: Arc<AtomicBool>,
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
    /// Create a production `OsDnsManager` for `/etc/resolv.conf` and [`DEFAULT_STATE_DIR`].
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
            state: None,
            lock: None,
            snippet: String::new(),
            last_notice: None,
            stop: Arc::new(AtomicBool::new(false)),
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
    ///
    /// Otherwise `None`: `/etc/resolv.conf` itself is only edited when that
    /// is asked for by name.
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
                OsDnsBackend::None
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

    /// Set it to make a running [`Self::reconcile`] stop at the next command.
    #[must_use]
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    fn state_file_path(&self) -> PathBuf {
        self.state_dir.join(STATE_FILE_NAME)
    }

    fn backup_file_path(&self) -> PathBuf {
        self.state_dir.join(BACKUP_FILE_NAME)
    }

    /// Logs `msg` unless it was the last thing logged.
    fn notice(&mut self, msg: String) {
        if self.last_notice.as_ref() != Some(&msg) {
            eprintln!("yipd: warning: {msg}");
            self.last_notice = Some(msg);
        }
    }

    fn current(&self) -> OsDnsApplyResult {
        OsDnsApplyResult {
            backend: self.active_backend,
            fallback_upstreams: self.fallback_upstreams.clone(),
            active: self.active_backend != OsDnsBackend::None,
        }
    }

    /// The record an earlier run left, if any.
    fn load_state(&self) -> io::Result<Option<OsDnsState>> {
        match self.ops.read_to_string(&self.state_file_path()) {
            Ok(raw) => serde_json::from_str(&raw).map(Some).map_err(Into::into),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `/etc/resolv.conf`, or `None` if it can't be one that `yipd` wrote: it
    /// is missing, a symlink, or not text.
    fn read_regular_resolv_conf(&self) -> io::Result<Option<String>> {
        if self.ops.read_link(&self.resolv_conf_path).is_ok() {
            return Ok(None);
        }
        match self.ops.read_to_string(&self.resolv_conf_path) {
            Ok(text) => Ok(Some(text)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// See [`recover_at_start`].
    pub fn recover(&mut self) {
        let undone = match self.load_state() {
            Ok(None) => {
                if matches!(self.read_regular_resolv_conf(),
                    Ok(Some(text)) if text.starts_with(MANAGED_HEADER))
                {
                    self.notice(format!(
                        "{} was written by yipd, but the original is not in {}; \
                         put your nameservers back into it by hand",
                        self.resolv_conf_path.display(),
                        self.state_dir.display()
                    ));
                }
                return;
            }
            // Not root: this process couldn't change the host either.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => Err(e.to_string()),
            Ok(Some(state)) => match self.take_lock() {
                // Another yipd is running and manages it.
                Ok(false) => return,
                Ok(true) => self.undo(&state).map(|()| state.backend),
                Err(e) => Err(e),
            },
        };
        self.lock = None;
        match undone {
            Ok(backend) => eprintln!(
                "yipd: undid the changes to the host's DNS settings ({backend}) that an earlier \
                 run left behind"
            ),
            Err(e) => self.notice(format!(
                "an earlier run changed the host's DNS settings and they could not be restored: \
                 {e} (the record stays in {}; yipd tries again at its next start)",
                self.state_dir.display()
            )),
        }
    }

    /// Takes the lock on the host's DNS; `false` if another process has it.
    fn take_lock(&mut self) -> Result<bool, String> {
        if self.lock.is_none() {
            let path = self.state_dir.join(LOCK_FILE_NAME);
            match self.ops.try_lock(&path) {
                Ok(lock) => self.lock = Some(lock),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(format!("could not lock {}: {e}", path.display())),
            }
        }
        Ok(true)
    }

    /// Before the first change: the state directory, the lock, and nothing
    /// left over from an earlier run.
    fn prepare(&mut self) -> Result<(), String> {
        self.ops.create_dir_0700(&self.state_dir).map_err(|e| {
            format!(
                "could not create {}, where the original settings are kept: {e}",
                self.state_dir.display()
            )
        })?;
        if !self.take_lock()? {
            return Err("another yipd on this host already manages its DNS settings".to_owned());
        }
        if self.state.is_none() {
            let left = self
                .load_state()
                .map_err(|e| format!("could not read {}: {e}", self.state_file_path().display()))?;
            if let Some(left) = left {
                self.undo(&left)
                    .map_err(|e| format!("changes by an earlier run could not be undone: {e}"))?;
            }
        }
        Ok(())
    }

    /// Records, on disk, that `backend` is about to change the host.
    fn record(&mut self, backend: OsDnsBackend, cfg: &OsDnsConfig) -> Result<(), String> {
        let state = OsDnsState {
            backend,
            dev: cfg.dev.clone(),
            listen_ip: cfg.listen.ip(),
        };
        if self.state.as_ref() == Some(&state) {
            return Ok(());
        }
        let path = self.state_file_path();
        serde_json::to_string_pretty(&state)
            .map_err(io::Error::from)
            .and_then(|json| self.ops.write_file_0600(&path, &json))
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        self.state = Some(state);
        Ok(())
    }

    fn command(&self, program: &str, args: &[&str], stdin: Option<&str>) -> Result<(), String> {
        let shown = || format!("`{program} {}`", args.join(" "));
        match self.ops.run_command(program, args, stdin) {
            Ok(out) if out.success => Ok(()),
            Ok(out) => Err(format!(
                "{} failed (exit {:?}): {}",
                shown(),
                out.status_code,
                out.stderr.trim()
            )),
            Err(e) => Err(format!("{}: {e}", shown())),
        }
    }

    /// Puts the host back as it was before `state`, and only then forgets
    /// about it. Safe to repeat, and right after a crash at any point.
    fn undo(&self, state: &OsDnsState) -> Result<(), String> {
        match state.backend {
            OsDnsBackend::None => {}
            OsDnsBackend::SystemdResolved => self.undo_systemd_resolved(&state.dev)?,
            OsDnsBackend::Resolvconf => self.undo_resolvconf(state)?,
            OsDnsBackend::ResolvConf => self.undo_raw_resolv_conf()?,
        }
        for path in [self.state_file_path(), self.backup_file_path()] {
            match self.ops.remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(format!("could not remove {}: {e}", path.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn undo_systemd_resolved(&self, dev: &str) -> Result<(), String> {
        // The settings belong to the link and go with it.
        let link = Path::new("/sys/class/net").join(dev);
        if dev.is_empty() || !self.ops.path_exists(&link) {
            return Ok(());
        }
        match self.command("resolvectl", &["revert", dev], None) {
            Err(_) if !self.ops.path_exists(&link) => Ok(()),
            res => res,
        }
    }

    fn undo_resolvconf(&self, state: &OsDnsState) -> Result<(), String> {
        let iface = format!("{}.yip", state.dev);
        // -f: after a reboot openresolv has forgotten the entry. The exit
        // status is not about the entry if openresolv refuses to write a
        // resolv.conf that isn't its own, so the list decides.
        let deleted = self.command("resolvconf", &["-f", "-d", &iface], None);
        let names_stub = matches!(self.read_regular_resolv_conf(), Ok(Some(text))
            if ResolvConfText::parse(self.ops.as_ref(), &text)
                .nameservers.iter().any(|a| a.ip() == state.listen_ip));
        if deleted.is_ok() && names_stub {
            // The entry is forgotten, but this is the file from before the
            // reboot.
            self.command("resolvconf", &["-u"], None)?;
        }
        let (_, still_there) = self.harvest_resolvconf(&iface)?;
        if still_there {
            return Err(deleted
                .err()
                .unwrap_or_else(|| format!("resolvconf still has the entry {iface}")));
        }
        Ok(())
    }

    fn undo_raw_resolv_conf(&self) -> Result<(), String> {
        let path = &self.resolv_conf_path;
        let current = self
            .read_regular_resolv_conf()
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        // Ours, or the empty (or barely begun) file that a crash leaves when
        // a bind-mounted resolv.conf is rewritten in place. Any other file
        // was put there by somebody since.
        let ours = current.is_some_and(|text| {
            text.starts_with(MANAGED_HEADER) || MANAGED_HEADER.starts_with(&text)
        });
        if !ours {
            return Ok(());
        }
        let backup_path = self.backup_file_path();
        let orig = self.ops.read_to_string(&backup_path).map_err(|e| {
            format!(
                "{} was written by yipd, but its original {} can't be read: {e}; \
                 put your nameservers back into it by hand",
                path.display(),
                backup_path.display()
            )
        })?;
        write_resolv_conf_with_ebusy_fallback(self.ops.as_ref(), path, &orig).map_err(|e| {
            format!(
                "could not write {}: {e}; its original is {}",
                path.display(),
                backup_path.display()
            )
        })
    }

    /// Makes the host's DNS match `mode` and `cfg`.
    ///
    /// Fail-soft: if it can't, one warning is logged and the host is put back
    /// as it was, with only the stub running. If even that fails, the result
    /// is still `active`, with the upstreams the stub needs to serve the host.
    pub fn reconcile(&mut self, mode: DnsMode, cfg: OsDnsConfig) -> OsDnsApplyResult {
        if self.stop.load(Ordering::Relaxed) {
            return self.current();
        }
        let desired = match (mode, self.active_backend) {
            // Already chosen: a failing `resolvectl status` changes nothing.
            (DnsMode::Auto, b @ (OsDnsBackend::SystemdResolved | OsDnsBackend::Resolvconf)) => b,
            _ => Self::detect(mode, self.ops.as_ref(), &self.resolv_conf_path),
        };
        if desired == OsDnsBackend::None {
            if mode == DnsMode::Auto {
                self.notice(
                    "dns_mode=auto found neither systemd-resolved nor openresolv; the host's DNS \
                     settings are left alone and only the DNS stub runs (set dns_mode=resolv-conf \
                     to let yipd edit /etc/resolv.conf itself)"
                        .to_owned(),
                );
            }
            self.restore();
            return self.current();
        }
        if self.active_backend == desired && self.active_config.as_ref() == Some(&cfg) {
            return self.current();
        }
        if self.active_backend != desired && !self.restore() {
            return self.current();
        }

        let applied = match desired {
            OsDnsBackend::None => return self.current(),
            OsDnsBackend::SystemdResolved => self.apply_systemd_resolved(&cfg),
            OsDnsBackend::Resolvconf => self.apply_resolvconf(&cfg),
            OsDnsBackend::ResolvConf => self.apply_raw_resolv_conf(&cfg),
        };
        match applied {
            Ok(upstreams) => {
                self.active_backend = desired;
                self.active_config = Some(cfg);
                self.fallback_upstreams = upstreams;
                self.last_notice = None;
            }
            Err(e) => {
                self.notice(format!(
                    "the host's DNS settings are left alone (dns_mode={mode}, {desired}): {e}; \
                     only the DNS stub runs",
                    mode = mode.as_str()
                ));
                self.restore();
            }
        }
        self.current()
    }

    /// Puts the host back as it was. On failure (`false`) the record is kept,
    /// and an active backend stays active: the host still uses the stub.
    pub fn restore(&mut self) -> bool {
        if let Some(state) = self.state.clone() {
            if let Err(e) = self.undo(&state) {
                self.notice(format!(
                    "could not restore the host's DNS settings: {e} (yipd tries again when it \
                     stops and at its next start)"
                ));
                return false;
            }
        }
        self.state = None;
        self.lock = None;
        self.active_backend = OsDnsBackend::None;
        self.active_config = None;
        self.fallback_upstreams.clear();
        true
    }

    /// [`Self::restore`], after which nothing is applied any more.
    pub fn shutdown(&mut self) -> bool {
        self.stop.store(true, Ordering::Relaxed);
        self.last_notice = None;
        self.restore()
    }

    /// resolv.conf has no port field.
    fn need_port_53(cfg: &OsDnsConfig) -> Result<(), String> {
        if cfg.listen.port() == DNS_PORT {
            return Ok(());
        }
        Err(format!(
            "the DNS stub answers on {}, and resolv.conf can only name servers on port 53; \
             port 53 needs CAP_NET_BIND_SERVICE, which the shipped systemd unit does not grant \
             (use systemd-resolved there)",
            cfg.listen
        ))
    }

    /// `servers` without the stub itself; an error if none is left.
    fn usable_upstreams(
        servers: &[SocketAddr],
        cfg: &OsDnsConfig,
        source: &str,
    ) -> Result<Vec<SocketAddr>, String> {
        let (usable, _) = filter_looping_upstreams(servers, cfg.listen.ip(), cfg.own_overlay_ipv6);
        if usable.is_empty() {
            return Err(format!(
                "{source} names no nameserver that the stub could forward other names to"
            ));
        }
        Ok(usable)
    }

    fn apply_systemd_resolved(&mut self, cfg: &OsDnsConfig) -> Result<Vec<SocketAddr>, String> {
        let server = if cfg.listen.port() == DNS_PORT {
            cfg.listen.ip().to_string()
        } else {
            cfg.listen.to_string()
        };
        let mut domains = Vec::with_capacity(1 + cfg.split_domains.len());
        if !cfg.mesh_domain.is_empty() {
            domains.push(cfg.mesh_domain.clone());
        }
        let mut seen: HashSet<String> = HashSet::from([cfg.mesh_domain.to_ascii_lowercase()]);
        for d in &cfg.split_domains {
            let clean = d.trim().trim_start_matches('~').trim_end_matches('.');
            if !clean.is_empty() && seen.insert(clean.to_ascii_lowercase()) {
                domains.push(format!("~{clean}"));
            }
        }
        let mut domain_args = vec!["domain", cfg.dev.as_str()];
        domain_args.extend(domains.iter().map(String::as_str));

        self.prepare()?;
        self.record(OsDnsBackend::SystemdResolved, cfg)?;
        let steps: [&[&str]; 5] = [
            &["dns", &cfg.dev, &server],
            &domain_args,
            &["default-route", &cfg.dev, "false"],
            &["dnssec", &cfg.dev, "no"],
            &["dnsovertls", &cfg.dev, "no"],
        ];
        for args in steps {
            if self.stop.load(Ordering::Relaxed) {
                return Err("yipd is stopping".to_owned());
            }
            self.command("resolvectl", args, None)?;
        }
        Ok(Vec::new())
    }

    /// The settings of the host's other interfaces, and whether `iface` is
    /// registered.
    fn harvest_resolvconf(&self, iface: &str) -> Result<(ResolvConfText, bool), String> {
        let out = self
            .ops
            .run_command("resolvconf", &["-l"], None)
            .map_err(|e| format!("`resolvconf -l`: {e}"))?;
        // Exit 2 and silence: there are no entries.
        if !out.success && !out.stderr.trim().is_empty() {
            return Err(format!(
                "`resolvconf -l` failed (exit {:?}): {} (this needs openresolv)",
                out.status_code,
                out.stderr.trim()
            ));
        }
        Ok(parse_resolvconf_list(self.ops.as_ref(), &out.stdout, iface))
    }

    /// The host's usable servers, the snippet to register, and whether
    /// `iface` is registered already.
    fn plan_resolvconf(
        &self,
        cfg: &OsDnsConfig,
        iface: &str,
    ) -> Result<(Vec<SocketAddr>, String, bool), String> {
        let (mut host, registered) = self.harvest_resolvconf(iface)?;
        if let Ok(conf) = self.ops.read_to_string(&self.resolvconf_conf_path) {
            for addr in parse_resolvconf_conf_nameservers(self.ops.as_ref(), &conf) {
                push_new(&mut host.nameservers, addr);
            }
        }
        let upstreams = Self::usable_upstreams(&host.nameservers, cfg, "openresolv")?;
        let snippet = render_managed_resolv_conf(cfg.listen.ip(), &cfg.mesh_domain, &host);
        Ok((upstreams, snippet, registered))
    }

    fn register_resolvconf(&mut self, iface: &str, snippet: String) -> Result<(), String> {
        // -x: without it the stub is listed after the other interfaces'
        // servers, and those answer first that a mesh name doesn't exist.
        self.command(
            "resolvconf",
            &["-m", "0", "-x", "-a", iface],
            Some(&snippet),
        )?;
        self.snippet = snippet;
        Ok(())
    }

    fn apply_resolvconf(&mut self, cfg: &OsDnsConfig) -> Result<Vec<SocketAddr>, String> {
        Self::need_port_53(cfg)?;
        let iface = format!("{}.yip", cfg.dev);
        self.prepare()?;
        let (upstreams, snippet, _) = self.plan_resolvconf(cfg, &iface)?;
        self.record(OsDnsBackend::Resolvconf, cfg)?;
        self.register_resolvconf(&iface, snippet)?;
        Ok(upstreams)
    }

    fn apply_raw_resolv_conf(&mut self, cfg: &OsDnsConfig) -> Result<Vec<SocketAddr>, String> {
        Self::need_port_53(cfg)?;
        let path = self.resolv_conf_path.clone();
        if let Ok(target) = self.ops.read_link(&path) {
            return Err(format!(
                "{} is a symlink to {}, which another program writes; use \
                 dns_mode=systemd-resolved or dns_mode=resolvconf if it is one of those, or \
                 replace the link by a regular file",
                path.display(),
                target.display()
            ));
        }
        self.prepare()?;

        let backup_path = self.backup_file_path();
        let current = self
            .ops
            .read_to_string(&path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        let managed = current.starts_with(MANAGED_HEADER);
        let orig = if managed {
            self.ops.read_to_string(&backup_path).map_err(|e| {
                format!(
                    "{} was written by yipd, but its original {} can't be read: {e}; \
                     put your nameservers back into it by hand",
                    path.display(),
                    backup_path.display()
                )
            })?
        } else {
            current
        };
        let host = ResolvConfText::parse(self.ops.as_ref(), &orig);
        let upstreams =
            Self::usable_upstreams(&host.nameservers, cfg, &path.display().to_string())?;

        if !managed {
            self.ops
                .write_file_0600(&backup_path, &orig)
                .map_err(|e| format!("could not write {}: {e}", backup_path.display()))?;
        }
        self.record(OsDnsBackend::ResolvConf, cfg)?;
        let rendered = render_managed_resolv_conf(cfg.listen.ip(), &cfg.mesh_domain, &host);
        write_resolv_conf_with_ebusy_fallback(self.ops.as_ref(), &path, &rendered)
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        Ok(upstreams)
    }

    /// Whether `/etc/resolv.conf` was overwritten (by `dhcpcd` or `dhclient`,
    /// say) and no longer starts with [`MANAGED_HEADER`]. Cheap: the watcher
    /// calls it every second.
    #[must_use]
    pub fn needs_external_overwrite_recovery(&self) -> bool {
        self.active_backend == OsDnsBackend::ResolvConf
            && matches!(self.ops.read_to_string(&self.resolv_conf_path),
                Ok(content) if !content.starts_with(MANAGED_HEADER))
    }

    /// Follows a change of the host's own DNS settings: a new
    /// `/etc/resolv.conf` (from a DHCP lease, say) becomes the original to
    /// restore and is taken over again; with openresolv, the other
    /// interfaces' servers are read again.
    ///
    /// Returns the stub's new upstreams if they changed. New settings without
    /// a usable server (the network went down) are left in place, and the
    /// stub keeps the upstreams it has.
    pub fn refresh(&mut self) -> Option<Vec<SocketAddr>> {
        if self.stop.load(Ordering::Relaxed) {
            return None;
        }
        let cfg = self.active_config.clone()?;
        let refreshed = match self.active_backend {
            OsDnsBackend::ResolvConf if self.needs_external_overwrite_recovery() => {
                self.apply_raw_resolv_conf(&cfg)
            }
            OsDnsBackend::Resolvconf => self.refresh_resolvconf(&cfg),
            _ => return None,
        };
        match refreshed {
            Ok(upstreams) => {
                self.last_notice = None;
                if upstreams == self.fallback_upstreams {
                    return None;
                }
                self.fallback_upstreams = upstreams.clone();
                Some(upstreams)
            }
            Err(e) => {
                self.notice(format!(
                    "the host's DNS settings changed and the new ones are not taken over: {e}"
                ));
                None
            }
        }
    }

    fn refresh_resolvconf(&mut self, cfg: &OsDnsConfig) -> Result<Vec<SocketAddr>, String> {
        let iface = format!("{}.yip", cfg.dev);
        let (upstreams, snippet, registered) = self.plan_resolvconf(cfg, &iface)?;
        if !registered || snippet != self.snippet {
            self.register_resolvconf(&iface, snippet)?;
        }
        Ok(upstreams)
    }
}

impl Default for OsDnsManager {
    fn default() -> Self {
        Self::new()
    }
}

/// A host for tests: files, symlinks, `systemd-resolved` links and
/// `openresolv` entries, all in memory.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    pub(crate) struct Host {
        pub files: BTreeMap<PathBuf, String>,
        pub links: BTreeMap<PathBuf, PathBuf>,
        /// Programs on the PATH.
        pub programs: BTreeSet<&'static str>,
        /// The settings of each link, in the order they were made.
        pub resolved: BTreeMap<String, Vec<Vec<String>>>,
        /// `openresolv` entries: name, text, exclusive.
        pub entries: Vec<(String, String, bool)>,
        pub commands: Vec<String>,
        /// `/etc/resolv.conf` is a bind mount.
        pub bind_mounted: bool,
        /// Commands that start with one of these fail.
        pub failing: BTreeSet<&'static str>,
        /// Paths that can't be written.
        pub read_only: BTreeSet<PathBuf>,
        pub dirs: BTreeSet<PathBuf>,
        /// Changes left before the process dies: from then on nothing works.
        pub dies_after: Option<usize>,
        pub writes: usize,
        locks: Arc<Mutex<BTreeSet<PathBuf>>>,
    }

    impl Host {
        /// One change to the host, unless the process is dead.
        fn change(&mut self) -> io::Result<()> {
            match &mut self.dies_after {
                Some(0) => Err(io::Error::other("the process is dead")),
                Some(n) => {
                    *n -= 1;
                    Ok(())
                }
                None => Ok(()),
            }
        }

        fn writable(&self, path: &Path) -> io::Result<()> {
            if self.read_only.iter().any(|p| path.starts_with(p)) {
                return Err(io::Error::from_raw_os_error(libc::EROFS));
            }
            Ok(())
        }

        pub fn resolv_conf(&self) -> &str {
            self.files
                .get(Path::new(DEFAULT_RESOLV_CONF_PATH))
                .map_or("(missing)", String::as_str)
        }

        pub fn set_resolv_conf(&mut self, text: &str) {
            self.files
                .insert(DEFAULT_RESOLV_CONF_PATH.into(), text.to_owned());
        }

        pub fn state_files(&self) -> Vec<&Path> {
            self.files
                .keys()
                .filter(|p| p.starts_with(DEFAULT_STATE_DIR))
                .map(PathBuf::as_path)
                .collect()
        }

        /// What openresolv does after a change of its entries.
        pub fn generate(&mut self) {
            let exclusive = self.entries.iter().any(|e| e.2);
            let mut text = "# Generated by resolvconf\n".to_owned();
            for (_, entry, x) in &self.entries {
                if *x == exclusive {
                    entry
                        .lines()
                        .filter(|l| !l.starts_with('#'))
                        .for_each(|l| text.push_str(&format!("{l}\n")));
                }
            }
            self.set_resolv_conf(&text);
        }

        pub fn add_link(&mut self, name: &str, index: u32) {
            let path = Path::new("/sys/class/net").join(name).join("ifindex");
            self.files.insert(path, format!("{index}\n"));
        }

        /// The machine is switched off and on: `/run` and the links are gone.
        pub fn reboot(&mut self) {
            self.files
                .retain(|p, _| !p.starts_with("/run") && !p.starts_with("/sys"));
            self.entries.clear();
            self.resolved.clear();
            self.process_ended();
        }

        /// The kernel drops the locks of a process that ended, however it did.
        pub fn process_ended(&mut self) {
            self.locks = Arc::default();
            self.dies_after = None;
        }
    }

    pub(crate) struct FakeHost(pub Mutex<Host>);

    impl FakeHost {
        pub fn new(set_up: impl FnOnce(&mut Host)) -> Arc<Self> {
            let mut host = Host::default();
            host.add_link("yip0", 7);
            set_up(&mut host);
            Arc::new(Self(Mutex::new(host)))
        }

        pub fn with<R>(&self, f: impl FnOnce(&mut Host) -> R) -> R {
            f(&mut self.0.lock().unwrap())
        }
    }

    struct Lock(PathBuf, Arc<Mutex<BTreeSet<PathBuf>>>);

    impl Drop for Lock {
        fn drop(&mut self) {
            self.1.lock().unwrap().remove(&self.0);
        }
    }

    fn exit(code: i32, stdout: String, stderr: &str) -> io::Result<CmdOutput> {
        Ok(CmdOutput {
            success: code == 0,
            status_code: Some(code),
            stdout,
            stderr: stderr.to_owned(),
        })
    }

    impl OsDnsOps for FakeHost {
        fn command_exists(&self, program: &str) -> bool {
            self.with(|h| h.programs.contains(program))
        }

        fn run_command(
            &self,
            program: &str,
            args: &[&str],
            stdin: Option<&str>,
        ) -> io::Result<CmdOutput> {
            self.with(|h| {
                let line = format!("{program} {}", args.join(" "));
                h.commands.push(line.clone());
                if !h.programs.contains(program) {
                    return Err(io::ErrorKind::NotFound.into());
                }
                if h.failing.iter().any(|f| line.starts_with(f)) {
                    return exit(1, String::new(), "refused");
                }
                match (program, args) {
                    ("resolvectl", ["status"]) => exit(0, String::new(), ""),
                    ("resolvectl", ["revert", dev]) => {
                        h.change()?;
                        h.resolved.remove(*dev);
                        exit(0, String::new(), "")
                    }
                    ("resolvectl", [what, dev, values @ ..]) => {
                        h.change()?;
                        let setting = [&[*what], values]
                            .concat()
                            .iter()
                            .map(|s| (*s).to_owned())
                            .collect();
                        h.resolved
                            .entry((*dev).to_owned())
                            .or_default()
                            .push(setting);
                        exit(0, String::new(), "")
                    }
                    ("resolvconf", ["-l"]) => {
                        let list: String = h
                            .entries
                            .iter()
                            .map(|(name, text, _)| format!("# resolv.conf from {name}\n{text}\n"))
                            .collect();
                        exit(if list.is_empty() { 2 } else { 0 }, list, "")
                    }
                    ("resolvconf", ["-m", "0", "-x", "-a", name]) => {
                        h.change()?;
                        h.entries.retain(|e| e.0 != *name);
                        let text = stdin.unwrap_or_default().to_owned();
                        h.entries.push(((*name).to_owned(), text, true));
                        h.generate();
                        exit(0, String::new(), "")
                    }
                    ("resolvconf", ["-f", "-d", name]) => {
                        h.change()?;
                        let before = h.entries.len();
                        h.entries.retain(|e| e.0 != *name);
                        if h.entries.len() != before {
                            h.generate();
                        }
                        exit(0, String::new(), "")
                    }
                    ("resolvconf", ["-u"]) => {
                        h.change()?;
                        h.generate();
                        exit(0, String::new(), "")
                    }
                    _ => panic!("unexpected command: {line}"),
                }
            })
        }

        fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
            self.with(|h| h.links.get(path).cloned())
                .ok_or_else(|| io::ErrorKind::InvalidInput.into())
        }

        fn read_to_string(&self, path: &Path) -> io::Result<String> {
            self.with(|h| {
                let path = h.links.get(path).map_or(path, PathBuf::as_path);
                h.files.get(path).cloned()
            })
            .ok_or_else(|| io::ErrorKind::NotFound.into())
        }

        fn create_dir_0700(&self, path: &Path) -> io::Result<()> {
            self.with(|h| {
                h.writable(path)?;
                h.change()?;
                h.dirs.insert(path.to_owned());
                Ok(())
            })
        }

        fn try_lock(&self, path: &Path) -> io::Result<HeldLock> {
            self.with(|h| {
                if !h.locks.lock().unwrap().insert(path.to_owned()) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(Box::new(Lock(path.to_owned(), Arc::clone(&h.locks))) as HeldLock)
            })
        }

        fn write_file_0600(&self, path: &Path, content: &str) -> io::Result<()> {
            self.with(|h| {
                h.writable(path)?;
                h.change()?;
                h.files.insert(path.to_owned(), content.to_owned());
                Ok(())
            })
        }

        fn write_atomic_with_fsync(&self, target: &Path, content: &str) -> io::Result<()> {
            self.with(|h| {
                if h.bind_mounted {
                    return Err(io::Error::from_raw_os_error(libc::EBUSY));
                }
                h.writable(target)?;
                h.change()?;
                h.writes += 1;
                h.links.remove(target);
                h.files.insert(target.to_owned(), content.to_owned());
                Ok(())
            })
        }

        fn write_in_place_truncate(&self, target: &Path, content: &str) -> io::Result<()> {
            self.with(|h| {
                h.writable(target)?;
                h.change()?;
                h.files.insert(target.to_owned(), String::new());
                h.change()?;
                h.writes += 1;
                h.files.insert(target.to_owned(), content.to_owned());
                Ok(())
            })
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.with(|h| {
                h.writable(path)?;
                h.change()?;
                h.files
                    .remove(path)
                    .map(drop)
                    .ok_or_else(|| io::ErrorKind::NotFound.into())
            })
        }

        fn path_exists(&self, path: &Path) -> bool {
            self.with(|h| h.files.keys().any(|p| p.starts_with(path)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{FakeHost, Host};
    use super::*;

    const HOST_CONF: &str = "# from the router\nsearch lan.example\noptions edns0 trust-ad\n\
                             nameserver 192.0.2.1\nnameserver 192.0.2.2\n";

    fn cfg() -> OsDnsConfig {
        OsDnsConfig {
            dev: "yip0".to_owned(),
            listen: "[fd12:3456:789a::1]:53".parse().unwrap(),
            mesh_domain: "yip.internal".to_owned(),
            split_domains: vec!["corp.example".to_owned(), "~lab.local.".to_owned()],
            own_overlay_ipv6: "fd12:3456:789a::1".parse().unwrap(),
        }
    }

    fn manager(host: &Arc<FakeHost>) -> OsDnsManager {
        OsDnsManager::with_ops(Arc::clone(host) as Arc<dyn OsDnsOps>)
    }

    fn servers(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    /// Changes a fake host before a test.
    type Setup = fn(&mut Host);

    /// The backends, and a host that each works on.
    fn backends() -> Vec<(&'static str, DnsMode, Setup)> {
        vec![
            ("resolved", DnsMode::SystemdResolved, |h| {
                h.programs.insert("resolvectl");
                h.set_resolv_conf("nameserver 127.0.0.53\n");
            }),
            ("openresolv", DnsMode::Resolvconf, |h| {
                h.programs.insert("resolvconf");
                h.entries.push(("eth0".into(), HOST_CONF.into(), false));
                h.generate();
            }),
            ("raw", DnsMode::ResolvConf, |h| h.set_resolv_conf(HOST_CONF)),
            ("raw, bind-mounted", DnsMode::ResolvConf, |h| {
                h.set_resolv_conf(HOST_CONF);
                h.bind_mounted = true;
            }),
        ]
    }

    /// All that a host's DNS consists of.
    fn dns_of(host: &FakeHost) -> impl PartialEq + std::fmt::Debug {
        host.with(|h| {
            (
                h.resolv_conf().to_owned(),
                h.entries.clone(),
                h.resolved.clone(),
            )
        })
    }

    #[test]
    fn a_stop_puts_every_backend_back() {
        for (name, mode, set_up) in backends() {
            let host = FakeHost::new(set_up);
            let before = dns_of(&host);
            let mut mgr = manager(&host);
            assert!(mgr.reconcile(mode, cfg()).active, "{name}");
            assert!(dns_of(&host) != before, "{name}");
            assert!(
                host.with(|h| h.files.contains_key(&mgr.state_file_path())),
                "{name}"
            );

            assert!(mgr.shutdown(), "{name}");
            assert_eq!(dns_of(&host), before, "{name}");
            assert_eq!(mgr.active_backend(), OsDnsBackend::None, "{name}");
            assert!(host.with(|h| h.state_files().is_empty()), "{name}");
            // Nothing is applied after that.
            assert!(!mgr.reconcile(mode, cfg()).active, "{name}");
            assert_eq!(dns_of(&host), before, "{name}");
        }
    }

    /// The process dies at each step of applying, or of restoring; the next
    /// start repairs the host, with DNS off (only `recover`) or on.
    #[test]
    fn a_crash_at_any_step_is_repaired_by_the_next_start() {
        for (name, mode, set_up) in backends() {
            for reboot in [false, true] {
                for dns_on in [false, true] {
                    for steps in 0..32 {
                        let at = format!("{name}, reboot={reboot}, dns_on={dns_on}, {steps}");
                        let host = FakeHost::new(set_up);
                        let before = dns_of(&host);
                        host.with(|h| h.dies_after = Some(steps));
                        let mut mgr = manager(&host);
                        mgr.reconcile(mode, cfg());
                        mgr.shutdown();
                        let died = host.with(|h| h.dies_after == Some(0));
                        std::mem::forget(mgr);
                        host.with(|h| {
                            h.process_ended();
                            if reboot {
                                h.reboot();
                                if mode == DnsMode::Resolvconf {
                                    // The network comes up after yipd.
                                    h.add_link("eth0", 2);
                                }
                            }
                        });

                        let mut next = manager(&host);
                        next.recover();
                        if reboot && mode == DnsMode::Resolvconf {
                            let stub = cfg().listen.ip().to_string();
                            assert!(!host.with(|h| h.resolv_conf().contains(&stub)), "{at}");
                            host.with(|h| {
                                h.entries.push(("eth0".into(), HOST_CONF.into(), false));
                                h.generate();
                            });
                        }
                        assert_eq!(dns_of(&host), before, "{at}");
                        // The record is gone. A copy of the original may be
                        // left, made just before the record or not yet
                        // removed after it: without a record it is not used,
                        // and the next apply replaces it.
                        let record = next.state_file_path();
                        assert!(!host.with(|h| h.files.contains_key(&record)), "{at}");

                        if dns_on {
                            host.with(|h| h.add_link("yip0", 9));
                            assert!(next.reconcile(mode, cfg()).active, "{at}");
                            assert!(next.shutdown(), "{at}");
                            assert_eq!(dns_of(&host), before, "{at}");
                            assert!(host.with(|h| h.state_files().is_empty()), "{at}");
                        }
                        if !died {
                            assert!(steps > 4, "{at}: covers applying and restoring");
                            break;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn kill_9_while_active_is_repaired_with_dns_off_and_by_the_next_apply() {
        for (name, mode, set_up) in backends() {
            for recover_first in [true, false] {
                let host = FakeHost::new(set_up);
                let before = dns_of(&host);
                let mut mgr = manager(&host);
                assert!(mgr.reconcile(mode, cfg()).active);
                std::mem::forget(mgr);
                host.with(Host::process_ended);

                let mut next = manager(&host);
                if recover_first {
                    next.recover();
                    assert_eq!(dns_of(&host), before, "{name}");
                    assert!(host.with(|h| h.state_files().is_empty()), "{name}");
                }
                assert!(next.reconcile(mode, cfg()).active, "{name}");
                assert!(next.shutdown());
                assert_eq!(dns_of(&host), before, "{name}");
            }
        }
    }

    #[test]
    fn recovery_leaves_a_file_that_was_repaired_since_alone() {
        for repaired in ["nameserver 9.9.9.9\n", "nameserver 192.0.2.1\n"] {
            let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
            let mut mgr = manager(&host);
            assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
            std::mem::forget(mgr);
            host.with(|h| {
                h.process_ended();
                h.set_resolv_conf(repaired);
            });
            manager(&host).recover();
            host.with(|h| {
                assert_eq!(h.resolv_conf(), repaired);
                assert!(h.state_files().is_empty());
            });
        }

        // Replaced by a link (to a file that happens to be ours, even).
        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut mgr = manager(&host);
        assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        let link = PathBuf::from("/run/other/resolv.conf");
        host.with(|h| {
            let text = h.resolv_conf().to_owned();
            h.files.insert(link.clone(), text);
            h.links.insert(DEFAULT_RESOLV_CONF_PATH.into(), link);
        });
        assert!(mgr.shutdown());
        assert_eq!(host.with(|h| h.links.len()), 1);
    }

    #[test]
    fn a_failed_restore_keeps_the_record_and_is_repeated() {
        for (name, mode, set_up) in backends() {
            let host = FakeHost::new(set_up);
            let before = dns_of(&host);
            let mut mgr = manager(&host);
            let active = mgr.reconcile(mode, cfg());
            let block = |on: bool| {
                host.with(|h| {
                    if on {
                        h.failing = ["resolvectl revert", "resolvconf -l"].into();
                        h.read_only = [PathBuf::from("/etc")].into();
                    } else {
                        h.failing.clear();
                        h.read_only.clear();
                    }
                });
            };
            block(true);
            assert!(!mgr.restore(), "{name}");
            // The host still uses the stub, so the stub keeps its upstreams.
            let kept = mgr.reconcile(DnsMode::None, cfg());
            assert_eq!(kept, active, "{name}");
            let files = host.with(|h| h.state_files().len());
            assert!(files >= 1, "{name}");

            std::mem::forget(mgr);
            host.with(|h| {
                h.dies_after = None;
            });
            block(true);
            host.with(Host::process_ended);
            manager(&host).recover();
            assert_eq!(host.with(|h| h.state_files().len()), files, "{name}");
            block(false);
            manager(&host).recover();
            assert_eq!(dns_of(&host), before, "{name}");
            assert!(host.with(|h| h.state_files().is_empty()), "{name}");
        }
    }

    #[test]
    fn recovery_with_nothing_left_touches_nothing() {
        for text in [HOST_CONF, "# managed by yipd\nnameserver fd00::1\n"] {
            let host = FakeHost::new(|h| h.set_resolv_conf(text));
            manager(&host).recover();
            host.with(|h| {
                assert_eq!(h.resolv_conf(), text);
                assert!(h.dirs.is_empty() && h.commands.is_empty());
                assert!(h.state_files().is_empty());
            });
        }
    }

    #[test]
    fn a_managed_file_without_its_original_is_refused() {
        let lost = "# managed by yipd\nnameserver fd00::1\n";
        let host = FakeHost::new(|h| h.set_resolv_conf(lost));
        let mut mgr = manager(&host);
        assert!(!mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), lost);
        assert!(mgr.last_notice.unwrap().contains("by hand"));

        // The same with a record but no backup: it is kept, and reported.
        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut mgr = manager(&host);
        assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        let backup = mgr.backup_file_path();
        std::mem::forget(mgr);
        host.with(|h| {
            h.process_ended();
            h.files.remove(&backup);
        });
        let mut next = manager(&host);
        next.recover();
        assert!(next.last_notice.as_ref().unwrap().contains("by hand"));
        assert!(!next.reconcile(DnsMode::ResolvConf, cfg()).active);
        assert_eq!(host.with(|h| h.state_files().len()), 1, "the record");
    }

    #[test]
    fn an_unreadable_record_is_not_ignored() {
        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut mgr = manager(&host);
        let path = mgr.state_file_path();
        host.with(|h| h.files.insert(path.clone(), "{".to_owned()));
        mgr.recover();
        assert!(mgr.last_notice.is_some());
        assert!(!mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        host.with(|h| {
            assert_eq!(h.resolv_conf(), HOST_CONF);
            assert!(h.files.contains_key(&path));
        });
    }

    #[test]
    fn nothing_changes_unless_the_record_can_be_written() {
        for (name, mode, set_up) in backends() {
            let host = FakeHost::new(set_up);
            let before = dns_of(&host);
            host.with(|h| h.read_only = [PathBuf::from("/var")].into());
            let mut mgr = manager(&host);
            assert!(!mgr.reconcile(mode, cfg()).active, "{name}");
            assert_eq!(dns_of(&host), before, "{name}");
            assert!(mgr.last_notice.unwrap().contains(DEFAULT_STATE_DIR));
        }
    }

    #[test]
    fn a_symlinked_resolv_conf_is_refused_by_the_raw_backend() {
        let target = PathBuf::from("/run/NetworkManager/resolv.conf");
        let host = FakeHost::new(|h| {
            h.files.insert(target.clone(), HOST_CONF.to_owned());
            h.links
                .insert(DEFAULT_RESOLV_CONF_PATH.into(), target.clone());
        });
        let mut mgr = manager(&host);
        assert!(!mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        let notice = mgr.last_notice.unwrap();
        assert!(notice.contains("symlink to /run/NetworkManager/resolv.conf"));
        host.with(|h| {
            assert_eq!(h.links[Path::new(DEFAULT_RESOLV_CONF_PATH)], target);
            assert_eq!(h.files[&target], HOST_CONF);
            assert!(h.state_files().is_empty());
        });
    }

    #[test]
    fn no_takeover_without_an_upstream() {
        type SetServer = fn(&mut Host, &str);
        // The stub itself, resolved's stubs, and an address that can't be
        // reached without a scope are none.
        let useless = "nameserver fd12:3456:789a::1\nnameserver 127.0.0.53\nnameserver fe80::1\n";
        let hosts: [(DnsMode, SetServer); 2] = [
            (DnsMode::ResolvConf, |h, text| h.set_resolv_conf(text)),
            (DnsMode::Resolvconf, |h, text| {
                h.programs.insert("resolvconf");
                if !text.is_empty() {
                    h.entries.push(("eth0".into(), text.into(), false));
                }
                h.generate();
            }),
        ];
        for (mode, set_up) in hosts {
            for text in [useless, ""] {
                let host = FakeHost::new(|h| set_up(h, text));
                let before = dns_of(&host);
                let mut mgr = manager(&host);
                assert!(!mgr.reconcile(mode, cfg()).active, "{mode:?}");
                assert_eq!(dns_of(&host), before, "{mode:?}");
                assert!(mgr.last_notice.unwrap().contains("no nameserver"));
            }
        }
        // No resolv.conf at all.
        let host = FakeHost::new(|_| ());
        assert!(!manager(&host).reconcile(DnsMode::ResolvConf, cfg()).active);
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), "(missing)");
    }

    #[test]
    fn only_resolved_can_use_another_port_than_53() {
        for (name, mode, set_up) in backends() {
            let host = FakeHost::new(set_up);
            let before = dns_of(&host);
            let mut mgr = manager(&host);
            let mut cfg = cfg();
            cfg.listen.set_port(5354);
            let active = mgr.reconcile(mode, cfg).active;
            if mode == DnsMode::SystemdResolved {
                assert!(active);
                host.with(|h| {
                    assert_eq!(h.resolved["yip0"][0], ["dns", "[fd12:3456:789a::1]:5354"]);
                });
            } else {
                assert!(!active, "{name}");
                assert_eq!(dns_of(&host), before, "{name}");
                assert!(mgr.last_notice.unwrap().contains("port 53"), "{name}");
            }
        }
    }

    #[test]
    fn auto_never_picks_the_raw_backend() {
        let resolv = Path::new(DEFAULT_RESOLV_CONF_PATH);
        let detect = |set_up: fn(&mut Host)| {
            let host = FakeHost::new(set_up);
            OsDnsManager::detect(DnsMode::Auto, host.as_ref(), resolv)
        };
        assert_eq!(
            detect(|h| {
                h.programs = ["resolvectl", "resolvconf"].into();
                h.failing = ["resolvectl status"].into();
                h.links.insert(
                    DEFAULT_RESOLV_CONF_PATH.into(),
                    "../run/systemd/resolve/stub-resolv.conf".into(),
                );
            }),
            OsDnsBackend::SystemdResolved
        );
        assert_eq!(
            detect(|h| h.programs = ["resolvectl", "resolvconf"].into()),
            OsDnsBackend::SystemdResolved
        );
        assert_eq!(
            detect(|h| {
                h.programs = ["resolvectl", "resolvconf"].into();
                h.failing = ["resolvectl status"].into();
            }),
            OsDnsBackend::Resolvconf
        );
        assert_eq!(detect(|h| h.set_resolv_conf(HOST_CONF)), OsDnsBackend::None);

        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut mgr = manager(&host);
        assert!(!mgr.reconcile(DnsMode::Auto, cfg()).active);
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), HOST_CONF);
        assert!(mgr.last_notice.unwrap().contains("dns_mode=resolv-conf"));
        assert_eq!(
            OsDnsManager::detect(DnsMode::None, host.as_ref(), resolv),
            OsDnsBackend::None
        );
    }

    #[test]
    fn auto_keeps_its_choice_when_the_service_is_briefly_away() {
        let host = FakeHost::new(|h| {
            h.programs = ["resolvectl"].into();
        });
        let mut mgr = manager(&host);
        assert!(mgr.reconcile(DnsMode::Auto, cfg()).active);
        host.with(|h| h.failing = ["resolvectl status"].into());
        let res = mgr.reconcile(DnsMode::Auto, cfg());
        assert_eq!(res.backend, OsDnsBackend::SystemdResolved);
    }

    #[test]
    fn resolved_gets_the_exact_settings_and_a_failed_step_is_reverted() {
        let host = FakeHost::new(|h| {
            h.programs = ["resolvectl"].into();
        });
        let mut mgr = manager(&host);
        assert!(mgr.reconcile(DnsMode::SystemdResolved, cfg()).active);
        let settings = host.with(|h| h.commands.clone());
        assert_eq!(
            settings,
            [
                "resolvectl dns yip0 fd12:3456:789a::1",
                "resolvectl domain yip0 yip.internal ~corp.example ~lab.local",
                "resolvectl default-route yip0 false",
                "resolvectl dnssec yip0 no",
                "resolvectl dnsovertls yip0 no",
            ]
        );
        // The same again does nothing; another domain is set in place.
        host.with(|h| h.commands.clear());
        assert!(mgr.reconcile(DnsMode::SystemdResolved, cfg()).active);
        assert!(host.with(|h| h.commands.is_empty()));
        let mut other = cfg();
        other.mesh_domain = "other.internal".to_owned();
        assert!(mgr.reconcile(DnsMode::SystemdResolved, other).active);
        host.with(|h| {
            assert!(!h.commands.iter().any(|c| c.contains("revert")));
            assert!(h.commands.iter().any(|c| c.contains("other.internal")));
        });

        let host = FakeHost::new(|h| {
            h.programs = ["resolvectl"].into();
            h.failing = ["resolvectl dnssec"].into();
        });
        let mut mgr = manager(&host);
        assert!(!mgr.reconcile(DnsMode::SystemdResolved, cfg()).active);
        host.with(|h| {
            assert!(h.resolved.is_empty(), "{:?}", h.resolved);
            assert!(h.state_files().is_empty());
        });
    }

    #[test]
    fn a_stop_interrupts_a_running_apply() {
        let host = FakeHost::new(|h| {
            h.programs = ["resolvectl"].into();
        });
        let mut mgr = manager(&host);
        mgr.stop_flag().store(true, Ordering::Relaxed);
        assert!(mgr.apply_systemd_resolved(&cfg()).is_err());
        assert!(host.with(|h| h.commands.is_empty()));
        assert!(mgr.refresh().is_none());
    }

    #[test]
    fn search_and_options_are_carried_over() {
        let managed = "# managed by yipd\nnameserver fd12:3456:789a::1\n\
                       search lan.example yip.internal\noptions edns0 trust-ad\n";
        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut mgr = manager(&host);
        let res = mgr.reconcile(DnsMode::ResolvConf, cfg());
        assert_eq!(
            res.fallback_upstreams,
            servers(&["192.0.2.1:53", "192.0.2.2:53"])
        );
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), managed);
        // Also when the mesh domain changes: from the original, not from the
        // file that is there now.
        let mut other = cfg();
        other.mesh_domain = "LAN.example".to_owned();
        assert!(mgr.reconcile(DnsMode::ResolvConf, other).active);
        assert!(host.with(|h| h.resolv_conf().contains("\nsearch lan.example\noptions")));

        let host = FakeHost::new(|h| {
            h.programs.insert("resolvconf");
            h.entries.push(("eth0".into(), HOST_CONF.into(), false));
        });
        assert!(manager(&host).reconcile(DnsMode::Resolvconf, cfg()).active);
        assert_eq!(host.with(|h| h.entries[1].1.clone()), managed);

        // Neither a mesh domain nor anything to carry over.
        assert_eq!(
            render_managed_resolv_conf(cfg().listen.ip(), "", &ResolvConfText::default()),
            "# managed by yipd\nnameserver fd12:3456:789a::1\n"
        );
    }

    #[test]
    fn parses_what_libc_does() {
        let host = FakeHost::new(|h| h.add_link("eth0", 3));
        let text = "domain old.example\nsearch a.example b.example # c\n; nameserver 192.0.2.9\n\
                    NAMESERVER 192.0.2.1\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\n\
                    nameserver fe80::2%4\nnameserver fe80::3%gone\nnameserver fe80::4\n\
                    nameserver fe80::5%../eth0\nnameserver nonsense\nnameserver\n\
                    options ndots:2\noptions ndots:2 rotate\nsortlist 192.0.2.0\n";
        let parsed = ResolvConfText::parse(host.as_ref(), text);
        assert_eq!(
            parsed.nameservers,
            servers(&["192.0.2.1:53", "[fe80::1%3]:53", "[fe80::2%4]:53"])
        );
        assert_eq!(parsed.search, ["a.example", "b.example"]);
        assert_eq!(parsed.options, ["ndots:2", "rotate"]);

        let conf = "name_servers_append='192.0.2.8'\nother=\"192.0.2.9\"\n\
                    name_servers=\"192.0.2.7 fe80::1%eth0\" # x\n";
        assert_eq!(
            parse_resolvconf_conf_nameservers(host.as_ref(), conf),
            servers(&["192.0.2.8:53", "192.0.2.7:53", "[fe80::1%3]:53"])
        );

        let list = "# resolv.conf from yip0.yip\nnameserver 192.0.2.1\n\
                    # resolv.conf from eth0\nsearch a.example\nnameserver 192.0.2.2\n\
                    # resolv.conf from other.yip\nnameserver 192.0.2.3\n\
                    # resolv.conf from wlan0\nsearch b.example\nnameserver 192.0.2.4\n";
        let (host_dns, own) = parse_resolvconf_list(host.as_ref(), list, "yip0.yip");
        assert!(own);
        assert_eq!(
            host_dns.nameservers,
            servers(&["192.0.2.2:53", "192.0.2.4:53"])
        );
        assert_eq!(host_dns.search, ["a.example", "b.example"]);
        assert!(!parse_resolvconf_list(host.as_ref(), list, "yip1.yip").1);
    }

    #[test]
    fn a_new_lease_is_taken_over_and_becomes_the_original() {
        for bind_mounted in [false, true] {
            let host = FakeHost::new(|h| {
                h.set_resolv_conf(HOST_CONF);
                h.bind_mounted = bind_mounted;
            });
            let mut mgr = manager(&host);
            assert!(!mgr.needs_external_overwrite_recovery());
            assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
            assert!(!mgr.needs_external_overwrite_recovery());
            assert_eq!(mgr.refresh(), None);

            // The network goes down: nothing to forward to. The file stays,
            // and the stub keeps what it has.
            host.with(|h| h.set_resolv_conf("# no lease\n"));
            assert!(mgr.needs_external_overwrite_recovery());
            assert_eq!(mgr.refresh(), None);
            assert_eq!(host.with(|h| h.resolv_conf().to_owned()), "# no lease\n");
            assert_eq!(mgr.fallback_upstreams().len(), 2);

            let lease = "nameserver 198.51.100.1\n";
            host.with(|h| h.set_resolv_conf(lease));
            assert_eq!(mgr.refresh(), Some(servers(&["198.51.100.1:53"])));
            assert!(!mgr.needs_external_overwrite_recovery());
            assert!(mgr.shutdown());
            assert_eq!(host.with(|h| h.resolv_conf().to_owned()), lease);
        }
    }

    #[test]
    fn openresolv_upstreams_follow_the_network() {
        let host = FakeHost::new(|h| {
            h.programs.insert("resolvconf");
            h.entries
                .push(("eth0".into(), "nameserver 192.0.2.1\n".into(), false));
            h.files.insert(
                DEFAULT_RESOLVCONF_CONF_PATH.into(),
                "name_servers=192.0.2.9\n".into(),
            );
        });
        let mut mgr = manager(&host);
        let res = mgr.reconcile(DnsMode::Resolvconf, cfg());
        assert_eq!(
            res.fallback_upstreams,
            servers(&["192.0.2.1:53", "192.0.2.9:53"])
        );
        let adds = |h: &mut Host| h.commands.iter().filter(|c| c.contains("-a")).count();
        assert_eq!(mgr.refresh(), None);
        assert_eq!(host.with(adds), 1);

        host.with(|h| h.entries[0].1 = "search new.example\nnameserver 192.0.2.5\n".into());
        assert_eq!(
            mgr.refresh(),
            Some(servers(&["192.0.2.5:53", "192.0.2.9:53"]))
        );
        assert!(host.with(|h| h.resolv_conf().contains("search new.example yip.internal")));

        // Nothing usable for a moment: keep what there is.
        host.with(|h| {
            h.files.clear();
            h.entries.retain(|e| e.0 == "yip0.yip");
        });
        assert_eq!(mgr.refresh(), None);
        assert_eq!(mgr.fallback_upstreams().len(), 2);

        // openresolv lost the entry: it is registered again.
        host.with(|h| h.entries = vec![("eth0".into(), "nameserver 192.0.2.5\n".into(), false)]);
        assert_eq!(mgr.refresh(), Some(servers(&["192.0.2.5:53"])));
        assert!(host.with(|h| h.entries.iter().any(|e| e.0 == "yip0.yip" && e.2)));
    }

    #[test]
    fn a_resolvconf_that_is_not_openresolv_is_refused() {
        let host = FakeHost::new(|h| {
            h.programs.insert("resolvconf");
            h.failing.insert("resolvconf -l");
            h.files.insert(
                DEFAULT_RESOLVCONF_CONF_PATH.into(),
                "name_servers=192.0.2.9\n".into(),
            );
        });
        let mut mgr = manager(&host);
        assert!(!mgr.reconcile(DnsMode::Resolvconf, cfg()).active);
        assert!(mgr.last_notice.unwrap().contains("needs openresolv"));
        assert!(!host.with(|h| h.commands.iter().any(|c| c.contains("-a"))));
    }

    #[test]
    fn a_failed_change_while_active_never_leaves_a_dead_stub() {
        let mut other = cfg();
        other.mesh_domain = "other.internal".to_owned();
        // Restoring works: the host is itself again.
        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut mgr = manager(&host);
        assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        let mut no_port = other.clone();
        no_port.listen.set_port(5354);
        assert!(!mgr.reconcile(DnsMode::ResolvConf, no_port).active);
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), HOST_CONF);

        // Restoring fails too: the stub stays the host's resolver.
        assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        host.with(|h| h.read_only = [PathBuf::from("/etc")].into());
        let res = mgr.reconcile(DnsMode::ResolvConf, other.clone());
        assert!(res.active);
        assert_eq!(res.fallback_upstreams.len(), 2);
        // Nor does a switch to another backend start from there.
        let res = mgr.reconcile(DnsMode::SystemdResolved, other);
        assert_eq!(res.backend, OsDnsBackend::ResolvConf);
        host.with(|h| h.read_only.clear());
        assert!(mgr.shutdown());
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), HOST_CONF);
    }

    #[test]
    fn switching_backends_puts_the_first_one_back() {
        let host = FakeHost::new(|h| {
            h.programs = ["resolvectl"].into();
            h.set_resolv_conf(HOST_CONF);
        });
        let mut mgr = manager(&host);
        assert!(mgr.reconcile(DnsMode::ResolvConf, cfg()).active);
        let res = mgr.reconcile(DnsMode::SystemdResolved, cfg());
        assert_eq!(res.backend, OsDnsBackend::SystemdResolved);
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), HOST_CONF);
        assert!(!mgr.reconcile(DnsMode::None, cfg()).active);
        assert!(host.with(|h| h.resolved.is_empty()));
    }

    #[test]
    fn a_second_yipd_keeps_its_hands_off() {
        let host = FakeHost::new(|h| h.set_resolv_conf(HOST_CONF));
        let mut first = manager(&host);
        assert!(first.reconcile(DnsMode::ResolvConf, cfg()).active);
        let managed = dns_of(&host);

        let mut second = manager(&host);
        second.recover();
        assert_eq!(dns_of(&host), managed);
        assert!(!second.reconcile(DnsMode::ResolvConf, cfg()).active);
        assert!(second.last_notice.as_ref().unwrap().contains("another"));
        assert!(second.shutdown());
        assert_eq!(dns_of(&host), managed);
        assert!(first.shutdown());
        assert_eq!(host.with(|h| h.resolv_conf().to_owned()), HOST_CONF);
        let mut third = manager(&host);
        assert!(third.reconcile(DnsMode::ResolvConf, cfg()).active);
        assert!(third.shutdown());
    }

    #[test]
    fn names_paths_and_debug() {
        assert_eq!(OsDnsBackend::None.to_string(), "none");
        assert_eq!(
            OsDnsBackend::SystemdResolved.to_string(),
            "systemd-resolved"
        );
        assert_eq!(OsDnsBackend::Resolvconf.to_string(), "resolvconf");
        assert_eq!(OsDnsBackend::ResolvConf.to_string(), "resolv-conf");
        for (target, resolved) in [
            ("/run/systemd/resolve/stub-resolv.conf", true),
            ("../run/systemd/resolve/resolv.conf", true),
            ("run/systemd/resolve/stub-resolv.conf", true),
            ("/run/NetworkManager/resolv.conf", false),
        ] {
            assert_eq!(is_systemd_resolved_symlink(Path::new(target)), resolved);
        }
        let mgr = OsDnsManager::default().with_paths("/a".into(), "/b".into(), "/c".into());
        assert_eq!(mgr.resolv_conf_path(), Path::new("/a"));
        assert_eq!(mgr.resolvconf_conf_path, Path::new("/b"));
        assert_eq!(mgr.backup_file_path(), Path::new("/c/resolv.conf.orig"));
        assert!(format!("{mgr:?}").contains("OsDnsManager"));
    }

    /// The real operations, in a directory of their own.
    #[cfg(unix)]
    #[test]
    fn real_files_are_replaced_with_their_modes_and_locks_exclude() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("yip-os-dns-files-{}", std::process::id()));
        let state = dir.join("yip/dns");
        let ops = RealOsDnsOps;
        fs::create_dir_all(&dir).unwrap();
        ops.create_dir_0700(&state).unwrap();
        ops.create_dir_0700(&state).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&state), 0o700);

        let file = state.join("f");
        assert!(!ops.path_exists(&file));
        for (text, want) in [("one", 0o600), ("two", 0o644), ("three", 0o600)] {
            if want == 0o600 {
                ops.write_file_0600(&file, text).unwrap();
            } else {
                ops.write_atomic_with_fsync(&file, text).unwrap();
            }
            assert_eq!(ops.read_to_string(&file).unwrap(), text);
            assert_eq!(mode(&file), want);
        }
        assert!(ops.path_exists(&file));
        assert_eq!(fs::read_dir(&state).unwrap().count(), 1, "no leftovers");
        ops.write_in_place_truncate(&file, "4").unwrap();
        assert_eq!(ops.read_to_string(&file).unwrap(), "4");

        // Neither the state directory nor a file written in place may be a
        // link to somewhere else.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(ops.write_in_place_truncate(&link, "x").is_err());
        assert!(ops.create_dir_0700(&link).is_err());
        assert_eq!(ops.read_link(&link).unwrap(), file);
        assert_eq!(ops.read_to_string(&file).unwrap(), "4");
        ops.remove_file(&link).unwrap();
        assert!(ops.read_link(&link).is_err());

        let lock = state.join("lock");
        let held = ops.try_lock(&lock).unwrap();
        let second = ops.try_lock(&lock).err().unwrap();
        assert_eq!(second.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        ops.try_lock(&lock).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn real_commands_are_bounded() {
        let ops = RealOsDnsOps;
        assert!(ops.command_exists("sh") && ops.command_exists("/bin/sh"));
        assert!(!ops.command_exists("yip-no-such-program") && !ops.command_exists("/etc"));

        let out = ops
            .run_command("sh", &["-c", "cat; echo err >&2; exit 3"], Some("in"))
            .unwrap();
        assert_eq!((out.success, out.status_code), (false, Some(3)));
        assert_eq!((out.stdout.as_str(), out.stderr.as_str()), ("in", "err\n"));

        // A process left behind keeps the pipes open.
        let start = Instant::now();
        let out = ops
            .run_command("sh", &["-c", "echo done; sleep 6 &"], None)
            .unwrap();
        assert_eq!((out.success, out.stdout.as_str()), (true, "done\n"));
        assert!(start.elapsed() < Duration::from_secs(3));

        // Neither input that isn't read nor a command that never ends holds
        // the caller.
        let start = Instant::now();
        let big = "x".repeat(1 << 20);
        let err = ops
            .run_command("sleep", &["6"], Some(&big))
            .expect_err("must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
