//! This node's kernel routes, applied off the packet loop (#370, #573).
//!
//! [`PeerManager`](crate::peer_manager::PeerManager) works out what it wants
//! from every source (static config, hot reload, the controller) and hands it
//! to a background thread ([`RouteSync::set`], non-blocking), which brings the
//! kernel to it. The thread looks again whenever the host's routes, addresses
//! or links change, and in any case every so often: what failed is retried,
//! and what vanished is put back.
//!
//! - Ordinary routes go into the main table. A route the host already has for
//!   a prefix is never replaced or deleted: ours stays out, and `yipctl
//!   status` says so. One that the host was handed by its network (DHCP, a
//!   router advertisement, an ICMP redirect) stays too, but ours goes in front
//!   of it: that network must not decide what is sent outside the tunnel.
//! - With an exit (routes that make a full tunnel, or most of one) the family
//!   is switched to policy routing: see [`plan`], [`steps`] and [`exit`].
//! - On FreeBSD and OpenBSD routes go in through `route(8)` ([`SysRoute`]),
//!   and exit routes (a `/0`, or either `/1` half) are refused before the set
//!   is built ([`refuse_exits`]).

pub mod exit;
pub mod plan;
pub mod steps;

use exit::{Listen, State, Stop, Switch};
use plan::{plan, Direct, Host, Plan, SplitState, Wanted};
use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use yip_proto::control::ExitStatus;

/// How often the route thread checks the kernel.
pub const REFRESH: Duration = Duration::from_secs(30);
/// The same while a family is switched, or should be: the longest that a
/// missed event can leave something wrong.
pub const EXIT_REFRESH: Duration = Duration::from_secs(5);
/// How often it looks for SIGTERM while there is something to take out.
const STOP_POLL: Duration = Duration::from_millis(100);
/// See [`Pace::gap`].
const EVENT_GAP: Duration = Duration::from_secs(3);

/// Said at start, so that nobody takes it for more than it is.
pub const REQUIRE_EXIT_LIMIT: &str =
    "require_exit blocks traffic only while yipd runs: while it is stopped or \
     restarting, and at boot before it starts, traffic leaves by this host's own routes";

/// [`REQUIRE_EXIT_LIMIT`], for the one shard that says so when a reload turns
/// `require_exit` on.
pub fn require_exit_news(now: bool, before: bool, shard: usize) -> Option<&'static str> {
    (now && !before && shard == 0).then_some(REQUIRE_EXIT_LIMIT)
}

/// What a wanted route that is not in means.
const OUTSIDE: &str = "traffic to it goes outside the tunnel";

/// One tunnel route, host bits masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Route {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Route::V4(ip, p) => write!(f, "{ip}/{p}"),
            Route::V6(ip, p) => write!(f, "{ip}/{p}"),
        }
    }
}

impl Route {
    pub fn v4(ip: Ipv4Addr, prefix: u8) -> Self {
        let p = prefix.min(32);
        let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
        Route::V4(Ipv4Addr::from(u32::from(ip) & mask), p)
    }

    pub fn v6(ip: Ipv6Addr, prefix: u8) -> Self {
        let p = prefix.min(128);
        let mask = u128::MAX.checked_shl(128 - u32::from(p)).unwrap_or(0);
        Route::V6(Ipv6Addr::from(u128::from(ip) & mask), p)
    }

    pub(crate) fn is_v4(&self) -> bool {
        matches!(self, Route::V4(..))
    }

    /// Whether every address of `other` is in this route.
    pub(crate) fn contains(&self, other: &Route) -> bool {
        match (*self, *other) {
            (Route::V4(_, p), Route::V4(ip, q)) => p <= q && Route::v4(ip, p) == *self,
            (Route::V6(_, p), Route::V6(ip, q)) => p <= q && Route::v6(ip, p) == *self,
            _ => false,
        }
    }

    /// Its size, in units of a `/32` (IPv6: of a `/128`).
    fn addresses(&self) -> u128 {
        let bits = match self {
            Route::V4(_, p) => 32 - u32::from(*p),
            Route::V6(_, p) => 128 - u32::from(*p),
        };
        1u128.checked_shl(bits).unwrap_or(u128::MAX)
    }

    fn overlaps(&self, other: &Route) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// The first field of a line of `ip route show`, which leaves the length
    /// off a host route.
    fn parse(word: &str, v4: bool) -> Option<Self> {
        let word = match word {
            "default" if v4 => "0.0.0.0/0",
            "default" => "::/0",
            w => w,
        };
        let (ip, p) = word.split_once('/').unwrap_or((word, ""));
        let len = |host: u8| {
            if p.is_empty() {
                Some(host)
            } else {
                p.parse().ok()
            }
        };
        if v4 {
            Some(Route::v4(ip.parse().ok()?, len(32)?))
        } else {
            Some(Route::v6(ip.parse().ok()?, len(128)?))
        }
    }
}

/// Ranges that never lead to the internet: private IPv4, carrier NAT's, and
/// private IPv6.
const PRIVATE: [Route; 5] = [
    Route::V4(Ipv4Addr::new(10, 0, 0, 0), 8),
    Route::V4(Ipv4Addr::new(172, 16, 0, 0), 12),
    Route::V4(Ipv4Addr::new(192, 168, 0, 0), 16),
    Route::V4(Ipv4Addr::new(100, 64, 0, 0), 10),
    Route::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// Behind NAT64, the whole IPv4 internet (RFC 6052).
const NAT64: Route = Route::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);

/// What a full tunnel can be made of. Each is judged by itself.
#[derive(Clone, Copy)]
enum Space {
    V4,
    V6,
    /// IPv4 by way of [`NAT64`].
    Nat64,
}

impl Space {
    const ALL: [Space; 3] = [Space::V4, Space::V6, Space::Nat64];

    /// How many of its addresses are in `r`.
    fn covered(self, r: &Route) -> u128 {
        match self {
            Space::V4 if r.is_v4() => r.addresses(),
            Space::V6 if !r.is_v4() => r.addresses(),
            Space::Nat64 if r.contains(&NAT64) => NAT64.addresses(),
            Space::Nat64 if NAT64.contains(r) => r.addresses(),
            _ => 0,
        }
    }

    /// From here on it is a full tunnel, or most of one: a `/7` of IPv4. Of
    /// IPv6 a `/12`, since all that is in use is about a quarter of a `/7`.
    fn limit(self) -> u128 {
        match self {
            Space::V4 | Space::Nat64 => 1 << (32 - 7),
            Space::V6 => 1 << (128 - 12),
        }
    }

    /// Moves out of `routes` what is too much together with `kept`.
    fn trim(self, routes: &mut BTreeSet<Route>, kept: &BTreeSet<Route>) -> BTreeSet<Route> {
        let mut out = BTreeSet::new();
        // Each round takes the widest that are left: one per prefix length is
        // the most there can be.
        for _ in 0..=128 {
            // In this order a route comes right before what it contains.
            let mut outermost: Vec<Route> = Vec::new();
            for r in routes.union(kept).filter(|r| self.covered(r) > 0) {
                if !outermost.last().is_some_and(|l| l.contains(r)) {
                    outermost.push(*r);
                }
            }
            let covered = outermost
                .iter()
                .fold(0u128, |n, r| n.saturating_add(self.covered(r)));
            if covered < self.limit() {
                break;
            }
            out.extend(outermost.into_iter().filter(|r| routes.remove(r)));
        }
        out
    }
}

/// The routes that make a full tunnel, or most of one, whichever peers they
/// belong to. They need policy routing: in the main table they would send
/// yipd's own packets into the tunnel too.
///
/// The *outermost* routes, those not inside another one, are all taken if
/// together they reach the limit of their address space: a `/7` of IPv4, a
/// `/12` of IPv6. So a single wide route is withheld; so are both halves of a
/// default route, and every piece of "everything except one host", which only
/// make sense together. Routes inside a withheld one name something in
/// particular and are judged again by themselves.
///
/// `configured` routes are judged first, and those `offered` by the
/// controller against what is left of them, so that no offer can take out a
/// configured route.
///
/// Always kept, and not counted: routes inside a [`PRIVATE`] range, and inside
/// `mesh`, the overlay's own IPv4 prefix.
pub fn withhold(
    configured: &BTreeSet<Route>,
    offered: &BTreeSet<Route>,
    mesh: Option<Route>,
) -> BTreeSet<Route> {
    let mesh = mesh.filter(|m| Space::ALL.iter().all(|s| s.covered(m) < s.limit()));
    let counted = |r: &&Route| !PRIVATE.iter().chain(&mesh).any(|p| p.contains(r));
    let mut own: BTreeSet<Route> = configured.iter().filter(counted).copied().collect();
    let mut theirs: BTreeSet<Route> = offered
        .difference(configured)
        .filter(counted)
        .copied()
        .collect();
    let mut out = BTreeSet::new();
    for space in Space::ALL {
        out.extend(space.trim(&mut own, &BTreeSet::new()));
    }
    for space in Space::ALL {
        out.extend(space.trim(&mut theirs, &own));
    }
    out
}

/// The smallest first: a subnet somebody named says more than the pieces of a
/// default route beside it.
pub fn smallest_first(routes: &BTreeSet<Route>) -> Vec<Route> {
    let mut l: Vec<Route> = routes.iter().copied().collect();
    l.sort_by_key(Route::addresses);
    l
}

/// `routes` for a message: the first few, and how many more.
pub fn list(routes: &BTreeSet<Route>) -> String {
    const SHOWN: usize = 4;
    let names: Vec<String> = smallest_first(routes)
        .iter()
        .map(Route::to_string)
        .collect();
    yip_proto::control::short_list(&names, SHOWN)
}

/// Whether the network handed the host this route (a line of `ip route show`),
/// and not its operator.
///
/// The kernel's own routes count too if it took them from a router
/// advertisement: those are IPv6 and expire. Not a `/64`, though: that is most
/// likely the LAN the host is on.
fn is_learned(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let proto = words.iter().position(|w| *w == "proto");
    match proto.and_then(|i| words.get(i + 1)) {
        Some(&("dhcp" | "ra" | "redirect")) => true,
        Some(&"kernel") => {
            words[0].contains(':') && words.contains(&"expires") && !words[0].ends_with("/64")
        }
        _ => false,
    }
}

/// A line of `ip route show` without the lifetime, which counts down.
fn without_expiry(line: &str) -> String {
    let mut words = line.split_whitespace();
    let mut kept = Vec::new();
    while let Some(w) = words.next() {
        if w == "expires" {
            words.next();
        } else {
            kept.push(w);
        }
    }
    kept.join(" ")
}

/// Why the lock on this host's exit routes could not be had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoLock {
    /// Another yipd has it.
    Taken(String),
    /// It could not be tried, which says nothing about another yipd.
    Failed(String),
}

impl std::fmt::Display for NoLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Taken(why) | Self::Failed(why)) = self;
        f.write_str(why)
    }
}

/// What the route thread does to the host; a seam for tests.
pub trait Ip: Send + 'static {
    /// Runs `ip`: its stdout, or why it failed.
    fn run(&mut self, args: &[&str]) -> Result<String, String>;
    /// Runs `program` (`ip` or `nft`) with `input` on its stdin.
    fn feed(&mut self, program: &str, args: &[&str], input: &str) -> Result<String, String>;
    /// The value of `/proc/sys/net/<key>`. `None`: there is no such key.
    fn sysctl(&mut self, key: &str) -> Result<Option<String>, String>;
    fn set_sysctl(&mut self, key: &str, value: &str) -> Result<(), String>;
    /// The interfaces `/proc/sys/net/<family>/conf` lists. Empty: the kernel
    /// does not have the family.
    fn interfaces(&mut self, family: &str) -> Result<Vec<String>, String>;
    /// Why an underlay socket is not marked, if one is not.
    fn mark_failure(&mut self) -> Option<String>;
    /// The controller and the relays, which must stay reachable.
    fn needed(&mut self) -> Vec<crate::known::Needed>;
    /// Takes the lock that only one yipd per network namespace can have, or
    /// makes sure it is still ours.
    fn lock(&mut self) -> Result<(), NoLock>;
    fn unlock(&mut self);
    /// Calls `event` when routes, addresses, links, rules or nexthops change,
    /// until the result is dropped.
    fn watch(&mut self, event: Box<dyn FnMut() + Send>) -> Option<Watcher>;
}

/// `ip monitor`, killed when dropped.
#[derive(Debug)]
pub struct Watcher(Child);

impl Watcher {
    fn is_running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The host yipd runs on.
#[derive(Debug, Default)]
pub struct IpCommand {
    lock: Option<std::fs::File>,
}

/// Where the lock is: one for each network namespace.
fn lock_path() -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let ns = std::fs::metadata("/proc/thread-self/ns/net")?.ino();
    Ok(format!("/run/yipd/exit-{ns}.lock").into())
}

/// Opens and locks `path`. `None`: another process has it. A path that was
/// replaced in between is tried again.
fn take_lock(path: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    for _ in 0..10 {
        match try_lock(path)? {
            Some(f) if is_at(&f, path) => return Ok(Some(f)),
            Some(_) => {}
            None => return Ok(None),
        }
    }
    Err(std::io::Error::other("it is replaced again and again"))
}

fn try_lock(path: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)?;
    }
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Whether `path` is still this file: systemd clears `/run/yipd` when a unit
/// stops.
fn is_at(f: &std::fs::File, path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    match (f.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(a), Ok(b)) => id(a) == id(b),
        _ => false,
    }
}

impl Ip for IpCommand {
    fn run(&mut self, args: &[&str]) -> Result<String, String> {
        self.feed("ip", args, "")
    }

    fn feed(&mut self, program: &str, args: &[&str], input: &str) -> Result<String, String> {
        let failed = |e: std::io::Error| format!("run {program}: {e}");
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(failed)?;
        let pipe = child.stdin.take();
        // On a thread: it may print more than a pipe holds before it has read
        // everything. If it does not read at all, stderr says why.
        let out = std::thread::scope(|s| {
            s.spawn(|| pipe.map(|mut p| p.write_all(input.as_bytes())));
            child.wait_with_output()
        })
        .map_err(failed)?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let said = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "`{program} {}`: {}",
            args.join(" "),
            said.trim().lines().next().unwrap_or("failed")
        ))
    }

    fn sysctl(&mut self, key: &str) -> Result<Option<String>, String> {
        match std::fs::read_to_string(format!("/proc/sys/net/{key}")) {
            Ok(v) => Ok(Some(v.trim().into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read net/{key}: {e}")),
        }
    }

    fn set_sysctl(&mut self, key: &str, value: &str) -> Result<(), String> {
        std::fs::write(format!("/proc/sys/net/{key}"), value)
            .map_err(|e| format!("write net/{key}: {e}"))
    }

    fn interfaces(&mut self, family: &str) -> Result<Vec<String>, String> {
        let failed = |e: std::io::Error| format!("read net/{family}/conf: {e}");
        let dir = match std::fs::read_dir(format!("/proc/sys/net/{family}/conf")) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(failed(e)),
        };
        dir.map(|e| {
            Ok(e.map_err(failed)?
                .file_name()
                .to_string_lossy()
                .into_owned())
        })
        .collect()
    }

    fn mark_failure(&mut self) -> Option<String> {
        yip_io::mark_failure().map(|e| e.to_string())
    }

    fn needed(&mut self) -> Vec<crate::known::Needed> {
        crate::known::needed()
    }

    fn lock(&mut self) -> Result<(), NoLock> {
        let path =
            lock_path().map_err(|e| NoLock::Failed(format!("this network namespace: {e}")))?;
        if self.lock.as_ref().is_some_and(|f| is_at(f, &path)) {
            return Ok(());
        }
        self.lock = take_lock(&path)
            .map_err(|e| NoLock::Failed(format!("lock {}: {e}", path.display())))?;
        match &self.lock {
            Some(_) => Ok(()),
            None => Err(NoLock::Taken(format!(
                "another yipd manages exit routes on this host ({} is locked)",
                path.display()
            ))),
        }
    }

    fn unlock(&mut self) {
        self.lock = None;
    }

    fn watch(&mut self, mut event: Box<dyn FnMut() + Send>) -> Option<Watcher> {
        use std::io::BufRead as _;
        let mut child = Command::new("ip")
            .args(["-rcvbuf", "1048576", "monitor"])
            .args(["route", "address", "link", "rule", "nexthop"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let lines = std::io::BufReader::new(child.stdout.take()?).split(b'\n');
        // Ends with the child.
        let spawned = std::thread::Builder::new()
            .name("yipd-ip-monitor".into())
            .spawn(move || {
                for _ in lines.map_while(Result::ok) {
                    event();
                }
            });
        let watcher = Watcher(child);
        spawned.is_ok().then_some(watcher)
    }
}

/// Wanted routes that are not in, and why.
type Refused = Vec<(String, String)>;

/// What the last look at the kernel showed.
#[derive(Clone, Debug, Default)]
struct Report {
    refused: Refused,
    /// Routes on the device that this process did not install and that make a
    /// full tunnel: left on a persistent device by an older version, or the
    /// operator's.
    leftover: BTreeSet<Route>,
    exits: Vec<ExitStatus>,
    notes: Vec<String>,
    split: Vec<(Route, SplitState)>,
    /// Why there is no exit although one is wanted.
    stopped: Option<String>,
    up: bool,
}

impl Report {
    /// What to log that `last` did not have: a retry does not repeat itself.
    fn news(&self, last: &Report, device: &str) -> Vec<String> {
        let refused = self.refused.iter().filter(|r| !last.refused.contains(r));
        let mut out: Vec<String> = refused
            .map(|(r, why)| format!("route {r} not installed: {why}"))
            .collect();
        if !self.leftover.is_empty() && self.leftover != last.leftover {
            let warning = leftover_warning(&self.leftover, device);
            out.push(format!("warning: {warning}"));
        }
        let said = |e: &&ExitStatus| {
            let same =
                |l: &ExitStatus| l.family == e.family && l.state == e.state && l.reason == e.reason;
            !last.exits.iter().any(same)
        };
        for e in self.exits.iter().filter(said) {
            out.push(format!("exit {}: {}", e.family, e.summary(now_unix())));
        }
        let notes = self.notes.iter().filter(|n| !last.notes.contains(n));
        out.extend(notes.map(|n| format!("routes: {n}")));
        out
    }
}

fn now_unix() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}

/// What was, for `yipctl status`: an exit that ended must not look like one
/// that never was.
#[derive(Clone, Debug, Default)]
struct Memory {
    active: bool,
    ended: Option<(u64, String)>,
}

/// Brings the kernel to what is wanted.
struct Router {
    ip: Box<dyn Ip>,
    device: String,
    /// Routes this process added to the main table. Only these are ever
    /// removed from it.
    added: BTreeSet<Route>,
    switch: Switch,
    memory: [Memory; 2],
    shared: Arc<Shared>,
}

/// What the thread tells [`RouteSync`].
#[derive(Debug, Default)]
struct Shared {
    report: Mutex<Report>,
    /// The generation of [`RouteSync::set`] the report is about.
    applied: AtomicU64,
    metrics: Arc<crate::metrics::MetricsRegistry>,
}

/// One pass's view of the host.
struct Seen {
    host: Host,
    up: bool,
    ipv6_off: bool,
}

impl Seen {
    fn plans(&self, wanted: &Wanted) -> [Plan; 2] {
        let mut out = [true, false].map(|v4| plan(v4, wanted, &self.host));
        if self.ipv6_off {
            // Only the mesh uses it, on our own device.
            let p = std::mem::take(&mut out[1]);
            let family = wanted.tunnel.iter().filter(|r| !r.is_v4());
            let gone = family.filter(|r| !p.fallback.contains(r));
            let gone = gone.map(|r| (*r, "IPv6 is switched off on this host".into()));
            out[1].report.left_out = gone.collect();
            out[1].main.clone_from(&p.fallback);
            out[1].fallback = p.fallback;
        }
        out
    }
}

/// What one pass came to, for [`Router::exits`].
struct Outcome {
    plans: [Plan; 2],
    /// Why the exit is not up, or what is wrong with it.
    trouble: Option<String>,
    /// In spite of `trouble`, what was in place still is.
    kept: bool,
    /// IPv4, IPv6: traffic can leave directly, whatever is in place.
    open: [bool; 2],
}

impl Outcome {
    fn kept(plans: [Plan; 2], trouble: String) -> Self {
        Self {
            plans,
            trouble: Some(trouble),
            kept: true,
            open: [false; 2],
        }
    }
}

impl Router {
    fn new(ip: Box<dyn Ip>, device: String, listen: Listen) -> Self {
        Self {
            ip,
            switch: Switch::new(device.clone(), listen),
            device,
            added: BTreeSet::new(),
            memory: Default::default(),
            shared: Arc::default(),
        }
    }

    fn apply(&mut self, wanted: &Wanted) {
        let mut now = Report::default();
        // Whether a family is switched does not depend on the host.
        let bare = [true, false].map(|v4| plan(v4, wanted, &Host::default()));
        let mut others = BTreeSet::new();
        let outcome = if bare.iter().any(|p| p.switched) {
            self.apply_switched(wanted, bare, &mut now, &mut others)
        } else {
            self.apply_plain(wanted, bare, &mut now, &mut others)
        };
        now.leftover = withhold(&others, &BTreeSet::new(), None);
        // While an exit is up, the plan's notes name all but a default route.
        if self.switch.state != State::Off {
            now.leftover
                .retain(|r| matches!(r, Route::V4(_, 0) | Route::V6(_, 0)));
        }
        for p in &outcome.plans {
            let left_out = p.report.left_out.iter();
            now.refused
                .extend(left_out.map(|(r, why)| (r.to_string(), why.clone())));
            now.notes.extend(by_reason(&p.report.ignored));
            now.notes.extend(p.report.notes.iter().cloned());
        }
        for (v4, p) in [true, false].into_iter().zip(&outcome.plans) {
            now.split.extend(p.split_states(v4, &wanted.split));
        }
        if self.switch.state != State::Up {
            if let Some(why) = &outcome.trouble {
                for (_, state) in &mut now.split {
                    *state = SplitState::NotActive(why.clone());
                }
            }
        }
        now.exits = self.exits(wanted, &outcome);
        now.up = self.switch.state == State::Up;
        now.stopped = outcome.trouble;
        self.shared
            .metrics
            .set_routes_not_installed(now.refused.len().try_into().unwrap_or(u64::MAX));
        let mut last = self
            .shared
            .report
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for line in now.news(&last, &self.device) {
            eprintln!("yipd: {line}");
        }
        *last = now;
    }

    /// Nothing to switch: every route goes into the main table.
    fn apply_plain(
        &mut self,
        wanted: &Wanted,
        bare: [Plan; 2],
        now: &mut Report,
        others: &mut BTreeSet<Route>,
    ) -> Outcome {
        let mut plans = bare;
        for (i, p) in plans.iter_mut().enumerate() {
            let v4 = i == 0;
            let single = if v4 { 32 } else { 128 };
            let len = |r: &Route| match r {
                Route::V4(_, p) | Route::V6(_, p) => *p,
            };
            // Only these can have a longer one of the network's inside them.
            if p.main.iter().any(|r| len(r) < single) {
                match self.pushed(v4) {
                    Ok(host) => *p = plan(v4, wanted, &host),
                    Err(e) => now.notes.push(format!("this host's routes: {e}")),
                }
            }
            others.extend(self.sync(v4, &p.main, &mut now.refused));
        }
        if let Err(e) = self.switch.withdraw(&mut *self.ip) {
            now.notes.push(format!("an earlier exit is still in: {e}"));
        }
        Outcome {
            plans,
            trouble: None,
            kept: false,
            open: [false; 2],
        }
    }

    /// The routes the host's network supplied. Not the whole table: it can be
    /// the internet's.
    fn pushed(&mut self, v4: bool) -> Result<Host, String> {
        let (family, protos): (_, &[&str]) = if v4 {
            ("-4", &["dhcp", "redirect"])
        } else {
            ("-6", &["dhcp", "ra", "redirect", "kernel"])
        };
        let mut host = Host {
            device: self.device.clone(),
            ..Host::default()
        };
        for proto in protos {
            let show = [
                family, "-j", "-d", "route", "show", "table", "main", "proto", proto,
            ];
            host.main
                .extend(steps::read_main(&self.ip.run(&show)?, v4)?);
        }
        Ok(host)
    }

    fn look(&mut self) -> Result<Seen, String> {
        let ipv6_off = exit::ipv6_is_off(&mut *self.ip, &self.device)?;
        let json = self.ip.run(&["-j", "addr", "show"])?;
        let mut host = Host {
            device: self.device.clone(),
            added: self.added.clone(),
            addrs: steps::read_addrs(&json)?,
            ..Host::default()
        };
        for v4 in [true, false] {
            if !v4 && ipv6_off {
                continue;
            }
            let family = if v4 { "-4" } else { "-6" };
            let show = [family, "-j", "-d", "route", "show", "table", "main"];
            host.main
                .extend(steps::read_main(&self.ip.run(&show)?, v4)?);
            let table = exit::read_table(&mut *self.ip, v4, &self.device)?;
            steps::thrown(&mut host, &table);
        }
        Ok(Seen {
            host,
            up: steps::is_up(&json, &self.device),
            ipv6_off,
        })
    }

    fn apply_switched(
        &mut self,
        wanted: &Wanted,
        bare: [Plan; 2],
        now: &mut Report,
        others: &mut BTreeSet<Route>,
    ) -> Outcome {
        let seen = match self.look() {
            Ok(s) => s,
            // Never out of an exit because of this.
            Err(e) if self.switch.state != State::Off => {
                return Outcome::kept(bare, format!("cannot read this host's routes: {e}"));
            }
            Err(e) => {
                return self.go_without(wanted, bare, Stop::unknown(e), None, now, others);
            }
        };
        let plans = seen.plans(wanted);
        if let Err(stop) = self
            .switch
            .check(&mut *self.ip, &plans, &seen.host, wanted, seen.up)
        {
            // What could not be read is no reason to end anything.
            if stop.unknown && self.switch.state != State::Off {
                return Outcome::kept(plans, stop.why);
            }
            return self.go_without(wanted, plans, stop, Some(&seen), now, others);
        }
        // A family that needs no switch, or not any more, has its routes in
        // main before its rule goes.
        for (i, p) in plans.iter().enumerate().filter(|(_, p)| !p.switched) {
            others.extend(self.sync(i == 0, &p.main, &mut now.refused));
        }
        let mut upkeep = Vec::new();
        if self.switch.state != State::Off {
            upkeep = self
                .switch
                .upkeep(&mut *self.ip, &seen.host, wanted, seen.up);
        }
        now.notes.append(&mut upkeep);
        let mut kept = false;
        let mut open = [false; 2];
        let trouble = match self.switch.install(&mut *self.ip, &plans, false) {
            Ok(missing) => {
                self.switch.state = State::Up;
                for r in missing.iter().flatten() {
                    let why =
                        "the kernel did not take its entry; it goes the way of what is around it";
                    now.notes.push(format!("{r}: {why}"));
                }
                None
            }
            // One that is up stays: what is missing goes nowhere at worst, or
            // comes back at the next pass.
            // So does the block, if this could not be read.
            Err(e)
                if self.switch.state == State::Up
                    || (e.unknown && self.switch.state != State::Off) =>
            {
                kept = e.unknown;
                open = e.open;
                Some(e.why)
            }
            Err(e) => {
                now.refused.clear();
                return self.go_without(wanted, plans, e, Some(&seen), now, others);
            }
        };
        for (i, _) in plans.iter().enumerate().filter(|(_, p)| p.switched) {
            others.extend(self.sync(i == 0, &BTreeSet::new(), &mut now.refused));
        }
        Outcome {
            plans,
            trouble,
            kept,
            open,
        }
    }

    /// There can be no exit: with `require_exit` everything it would carry is
    /// blocked, otherwise it leaves by the host's own routes. The mesh and
    /// ordinary subnets keep working.
    fn go_without(
        &mut self,
        wanted: &Wanted,
        plans: [Plan; 2],
        stop: Stop,
        seen: Option<&Seen>,
        now: &mut Report,
        others: &mut BTreeSet<Route>,
    ) -> Outcome {
        let mut why = stop.why;
        let mut unknown = stop.unknown;
        let mut blocked = None;
        if let (true, true, Some(seen)) = (stop.can_block, wanted.require_exit, seen) {
            let rest = plan::blocked(wanted, &plans);
            let p = seen.plans(&rest);
            let upkeep = self
                .switch
                .upkeep(&mut *self.ip, &seen.host, wanted, seen.up);
            now.notes.extend(upkeep);
            match self.switch.install(&mut *self.ip, &p, true) {
                Ok(_) => {
                    self.switch.state = State::Blocked;
                    blocked = Some(p);
                }
                Err(e) => {
                    why = format!("{why}; and blocking failed: {}", e.why);
                    // What is in blocks as well, or carries the exit.
                    if self.switch.state != State::Off {
                        return Outcome {
                            kept: e.unknown,
                            open: e.open,
                            ..Outcome::kept(p, why)
                        };
                    }
                    unknown = e.unknown;
                }
            }
        }
        for (i, p) in plans.iter().enumerate() {
            let v4 = i == 0;
            let switched = blocked.as_ref().is_some_and(|b| b[i].switched);
            let want = if switched {
                BTreeSet::new()
            } else {
                p.fallback.clone()
            };
            others.extend(self.sync(v4, &want, &mut now.refused));
            let left_out = |r: &&Route| p.report.left_out.iter().any(|(l, _)| l == *r);
            let family = wanted.tunnel.iter().filter(|r| r.is_v4() == v4);
            let out = family.filter(|r| !p.fallback.contains(r) && !left_out(r));
            let leads = if switched {
                "traffic to it is blocked"
            } else {
                OUTSIDE
            };
            let out: BTreeSet<Route> = out.copied().collect();
            for r in smallest_first(&out) {
                now.refused.push((r.to_string(), format!("{why}; {leads}")));
            }
        }
        // What an earlier yipd left stays until the host can be read: it may be
        // the block that `require_exit` asks for.
        if unknown {
            // This may last, and another yipd may do better.
            if self.switch.state == State::Off && !self.switch.has_ours() {
                self.ip.unlock();
            }
        } else if blocked.is_none() {
            if let Err(e) = self.switch.withdraw(&mut *self.ip) {
                now.notes.push(format!("an earlier exit is still in: {e}"));
            }
        }
        Outcome {
            plans: blocked.unwrap_or(plans),
            trouble: Some(why),
            kept: false,
            open: [false; 2],
        }
    }

    /// One line per family, whenever one of them has, had or requires an exit.
    fn exits(&mut self, wanted: &Wanted, outcome: &Outcome) -> Vec<ExitStatus> {
        let state = self.switch.state;
        let offered = [true, false].map(|v4| plan(v4, wanted, &Host::default()).report.exit);
        let mut out = Vec::new();
        for (i, p) in outcome.plans.iter().enumerate() {
            let mut e = ExitStatus {
                family: if i == 0 { "IPv4" } else { "IPv6" }.into(),
                required: wanted.require_exit,
                ..ExitStatus::default()
            };
            let memory = &mut self.memory[i];
            let active =
                offered[i] && state == State::Up && outcome.trouble.is_none() && p.switched;
            if active {
                memory.ended = None;
                e.state = if p.report.all_traffic() {
                    "active"
                } else {
                    "partial"
                }
                .into();
                let direct = p.report.direct.iter();
                e.direct = direct
                    .filter(|(_, d)| matches!(d, Direct::Host | Direct::Excluded))
                    .map(|(r, _)| r.to_string())
                    .collect();
                e.uncovered = p.report.uncovered.iter().map(Route::to_string).collect();
            } else if outcome.kept
                && offered[i]
                && state == State::Up
                && p.switched
                && !outcome.open[i]
            {
                e.state = "unchecked".into();
                e.reason.clone_from(&outcome.trouble);
            } else {
                let why = match (&outcome.trouble, offered[i]) {
                    (Some(why), true) => why.clone(),
                    (_, true) => "it is switched off on this host".into(),
                    (_, false) => "no peer routes this family".into(),
                };
                if memory.active {
                    memory.ended = Some((now_unix(), why.clone()));
                }
                let closed = state != State::Off && p.switched && !outcome.open[i];
                let blocked = wanted.require_exit && closed;
                e.state = if blocked {
                    "blocked"
                } else if wanted.require_exit && (offered[i] || outcome.trouble.is_some()) {
                    "not-blocked"
                } else if memory.ended.is_some() {
                    "ended"
                } else if offered[i] {
                    "inactive"
                } else {
                    "unused"
                }
                .into();
                e.since = memory.ended.as_ref().map(|(t, _)| *t);
                e.reason = Some(match &memory.ended {
                    Some((_, then)) if outcome.trouble.is_none() => then.clone(),
                    _ => why,
                });
            }
            memory.active = active || e.state == "unchecked";
            out.push(e);
        }
        let idle = |e: &ExitStatus| e.state == "unused";
        if out.iter().all(idle) {
            out.clear();
        }
        out
    }

    /// Whether to follow what changes on the host: with policy routing up, or
    /// with routes of ours in the main table that a longer one could undercut.
    fn needs_watch(&self) -> bool {
        self.switch.state != State::Off || !self.added.is_empty()
    }

    /// Takes an exit out before yipd ends. Ordinary routes go with the device.
    fn stop(&mut self) {
        // There is no next pass to do it better.
        for left in (0..3).rev() {
            match self.switch.withdraw(&mut *self.ip) {
                Ok(_) => return,
                Err(e) if left == 0 => eprintln!("yipd: taking the exit out: {e}"),
                Err(_) => std::thread::sleep(STOP_POLL),
            }
        }
    }

    /// One family. `refused` collects what could not go in; returned are the
    /// routes on the device that are none of ours.
    fn sync(
        &mut self,
        v4: bool,
        desired: &BTreeSet<Route>,
        refused: &mut Refused,
    ) -> BTreeSet<Route> {
        let family = if v4 { "-4" } else { "-6" };
        let want: Vec<Route> = desired
            .iter()
            .filter(|r| r.is_v4() == v4)
            .copied()
            .collect();
        let ours: Vec<Route> = self
            .added
            .iter()
            .filter(|r| r.is_v4() == v4)
            .copied()
            .collect();
        // Everything on our device, whoever put it there.
        let show = [
            family,
            "route",
            "show",
            "table",
            "main",
            "dev",
            &self.device,
        ];
        let there: BTreeSet<Route> = match self.ip.run(&show) {
            Ok(out) => out
                .lines()
                .filter_map(|l| Route::parse(l.split_whitespace().next()?, v4))
                .collect(),
            Err(e) => {
                refused.extend(want.iter().map(|r| (r.to_string(), e.clone())));
                return BTreeSet::new();
            }
        };
        let others = there
            .iter()
            .filter(|r| !self.added.contains(r))
            .copied()
            .collect();
        for r in ours {
            if !there.contains(&r) {
                self.added.remove(&r);
            } else if !want.contains(&r) {
                self.added.remove(&r);
                let p = r.to_string();
                let mut del = vec![family, "route", "del", &p, "dev", &self.device];
                del.extend(metric(v4));
                if let Err(e) = self.ip.run(&del) {
                    eprintln!("yipd: route removal: {e}");
                }
            }
        }
        for r in want {
            if there.contains(&r) {
                continue;
            }
            match self.add(v4, &r.to_string()) {
                Ok(()) => {
                    self.added.insert(r);
                }
                Err(why) => refused.push((r.to_string(), why)),
            }
        }
        others
    }

    /// Adds one route, unless the host has one for the prefix that its network
    /// did not hand it. `ip route add` alone would put ours in front of a
    /// route with a higher metric.
    fn add(&mut self, v4: bool, p: &str) -> Result<(), String> {
        let family = if v4 { "-4" } else { "-6" };
        let show = [family, "route", "show", "table", "main", "exact", p];
        let out = self.ip.run(&show)?;
        // An indented line is another path of the route above it.
        let there: Vec<&str> = out
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with(char::is_whitespace))
            .collect();
        if let Some(line) = there.iter().find(|l| !is_learned(l)) {
            return Err(format!(
                "this host already has one ({}); {OUTSIDE}",
                without_expiry(line)
            ));
        }
        // In front, should the other one have the lowest metric as well.
        let verb = if v4 && !there.is_empty() {
            "prepend"
        } else {
            "add"
        };
        let mut add = vec![family, "route", verb, p, "dev", &self.device];
        add.extend(metric(v4));
        let added = self.ip.run(&add);
        let Some(line) = there.first() else {
            return added.map(drop);
        };
        let line = without_expiry(line);
        match added {
            Ok(_) => {
                eprintln!("yipd: route {p} goes before the one from this host's network ({line})");
                Ok(())
            }
            Err(e) => Err(format!(
                "{e}; this host's network supplied one ({line}); {OUTSIDE}"
            )),
        }
    }
}

/// The lowest metric. IPv4 has it without asking; IPv6 would give 1024, and a
/// router advertisement's route could win.
fn metric(v4: bool) -> &'static [&'static str] {
    if v4 {
        &[]
    } else {
        &["metric", "1"]
    }
}

/// What the operator should know about [`RouteSync::leftover`] routes.
pub fn leftover_warning(routes: &BTreeSet<Route>, device: &str) -> String {
    format!(
        "{} on {device}, not installed by this yipd: this host's traffic, yipd's own packets \
         included, may go into the tunnel; delete it if an older version left it there",
        list(routes)
    )
}

/// `routes` in one line per reason.
fn by_reason(routes: &[(Route, String)]) -> Vec<String> {
    let mut reasons: Vec<(&str, BTreeSet<Route>)> = Vec::new();
    for (r, why) in routes {
        match reasons.iter_mut().find(|(w, _)| w == why) {
            Some((_, l)) => {
                l.insert(*r);
            }
            None => reasons.push((why, [*r].into())),
        }
    }
    reasons
        .iter()
        .map(|(why, l)| format!("{}: {why}", list(l)))
        .collect()
}

/// What will come of `wanted`, for the reply to a reload: the thread has not
/// seen it yet, so this goes by its last look at the host.
fn foresee(wanted: &Wanted, last: &Report) -> Option<String> {
    let plans = [true, false].map(|v4| plan(v4, wanted, &Host::default()));
    let mut out: Vec<(Route, String)> = Vec::new();
    for p in &plans {
        out.extend(p.report.left_out.iter().cloned());
    }
    let family = |r: &Route| &plans[usize::from(!r.is_v4())];
    let mut soon = false;
    for r in wanted.tunnel.iter().filter(|r| family(r).switched) {
        let p = family(r);
        if p.fallback.contains(r) || out.iter().any(|(o, _)| o == r) {
            continue;
        }
        match &last.stopped {
            Some(why) => out.push((*r, why.clone())),
            None => soon |= !last.up,
        }
    }
    let parse = |s: &str| Route::parse(s, !s.contains(':'));
    for (r, why) in last
        .refused
        .iter()
        .filter_map(|(r, w)| Some((parse(r)?, w)))
    {
        if wanted.tunnel.contains(&r) && !out.iter().any(|(o, _)| *o == r) {
            out.push((r, why.clone()));
        }
    }
    let mut lines: Vec<String> = by_reason(&out)
        .into_iter()
        .map(|l| format!("not routed: {l}"))
        .collect();
    if soon {
        lines.push("an exit route is being installed; `yipctl status` shows how it went".into());
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

enum Msg {
    Want(u64, Box<Wanted>),
    /// Something changed on the host.
    Event,
    Stop,
}

/// Takes out what an earlier yipd left of an exit on `device`. Returns whether
/// there was anything.
pub fn take_out_leftover(ip: &mut dyn Ip, device: &str) -> Result<bool, String> {
    let listen = Listen {
        tcp: false,
        port: 0,
    };
    Switch::new(device.into(), listen).withdraw(ip)
}

/// Whether what `wanted` routes makes an exit, in either family.
pub fn is_exit(wanted: &Wanted) -> bool {
    [true, false]
        .iter()
        .any(|v4| plan(*v4, wanted, &Host::default()).report.exit)
}

/// Handle to the background route thread (`yipd-ctrl-routes`).
#[derive(Debug)]
pub struct RouteSync {
    tx: mpsc::Sender<Msg>,
    sent: AtomicU64,
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RouteSync {
    /// Installs `wanted` on `device`, then starts the thread that keeps it.
    /// When the handle is dropped, the thread takes an exit out and ends.
    pub fn start(
        ip: Box<dyn Ip>,
        device: String,
        listen: Listen,
        wanted: Wanted,
        metrics: Arc<crate::metrics::MetricsRegistry>,
    ) -> Result<Self, String> {
        let mut router = Router::new(ip, device, listen);
        router.shared = Arc::new(Shared {
            metrics,
            ..Shared::default()
        });
        let pace = Pace {
            refresh: [REFRESH, EXIT_REFRESH],
            gap: EVENT_GAP,
        };
        Self::start_at_pace(router, wanted, pace)
    }

    fn start_at_pace(mut router: Router, wanted: Wanted, pace: Pace) -> Result<Self, String> {
        let shared = Arc::clone(&router.shared);
        let (tx, rx) = mpsc::channel::<Msg>();
        let events = tx.clone();
        router.apply(&wanted);
        let thread = std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                keep(router, &rx, &events, wanted, pace);
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self {
            tx,
            sent: AtomicU64::new(0),
            shared,
            thread: Some(thread),
        })
    }

    /// Hands what is wanted to the thread without blocking, and returns its
    /// generation for [`Self::applied`]. `None`: the thread is gone.
    pub fn set(&self, wanted: Wanted) -> Option<u64> {
        let generation = self.sent.fetch_add(1, Ordering::Relaxed) + 1;
        let sent = self.tx.send(Msg::Want(generation, Box::new(wanted)));
        sent.is_ok().then_some(generation)
    }

    /// The newest generation the kernel was brought to.
    pub fn applied(&self) -> u64 {
        self.shared.applied.load(Ordering::Acquire)
    }

    /// The routes that are not in the kernel, and why.
    pub fn refused(&self) -> Vec<(String, String)> {
        self.last().refused
    }

    /// Each family's exit, for `yipctl status`. Empty if there is none.
    pub fn exits(&self) -> Vec<ExitStatus> {
        self.last().exits
    }

    /// What the operator should know about the host's routes.
    pub fn notes(&self) -> Vec<String> {
        self.last().notes
    }

    /// What became of each prefix of the split rules.
    pub fn split_status(&self) -> Vec<(Route, SplitState)> {
        self.last().split
    }

    /// Routes on the device that make a full tunnel and that this process did
    /// not install.
    pub fn leftover(&self) -> BTreeSet<Route> {
        self.last().leftover
    }

    /// What of `wanted` will not go in, as far as can be told now.
    pub fn foresee(&self, wanted: &Wanted) -> Option<String> {
        foresee(wanted, &self.last())
    }

    fn last(&self) -> Report {
        self.shared
            .report
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for RouteSync {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// How often the route thread looks at the host.
#[derive(Clone, Copy, Debug)]
struct Pace {
    /// Without being told to: with no switch, and with one.
    refresh: [Duration; 2],
    /// Least time between two looks that events ask for, with no switch.
    gap: Duration,
}

/// The route thread.
fn keep(
    mut router: Router,
    rx: &mpsc::Receiver<Msg>,
    events: &mpsc::Sender<Msg>,
    mut wanted: Wanted,
    pace: Pace,
) {
    let mut watcher: Option<Watcher> = None;
    let mut checked = Instant::now();
    let mut took = Duration::ZERO;
    // An event has not been looked into yet.
    let mut event = false;
    loop {
        let on = router.switch.state != State::Off;
        if !router.needs_watch() {
            watcher = None;
        } else if !watcher.as_mut().is_some_and(Watcher::is_running) {
            let events = events.clone();
            watcher = router.ip.watch(Box::new(move || {
                let _ = events.send(Msg::Event);
            }));
        }
        let stopped = router.shared.report.lock();
        let trying = stopped.is_ok_and(|r| r.stopped.is_some());
        let mut every = pace.refresh[usize::from(on || trying)];
        // With an exit, at once if it was quiet, and no more than half the
        // time on a host whose routes never rest. Without one there is less
        // to lose.
        let gap = if on { took } else { pace.gap };
        if event {
            every = every.min(gap);
        }
        let mut wait = every.saturating_sub(checked.elapsed());
        if on {
            wait = wait.min(STOP_POLL);
        }
        let mut next = rx.recv_timeout(wait);
        let mut generation = None;
        // Only the latest set matters, and one look answers any number of
        // events.
        let end = loop {
            match next {
                Ok(Msg::Want(g, w)) => (wanted, generation) = (*w, Some(g)),
                Ok(Msg::Event) => event = true,
                Ok(Msg::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break true,
                Err(mpsc::RecvTimeoutError::Timeout) => break false,
            }
            next = rx.try_recv().map_err(|e| match e {
                mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                mpsc::TryRecvError::Disconnected => mpsc::RecvTimeoutError::Disconnected,
            });
        };
        if end || (on && yip_io::signal::stop_requested()) {
            router.stop();
            return;
        }
        if event {
            every = every.min(gap);
        }
        if checked.elapsed() < every && generation.is_none() {
            continue;
        }
        event = false;
        let start = Instant::now();
        router.apply(&wanted);
        checked = Instant::now();
        took = checked - start;
        if let Some(g) = generation {
            router.shared.applied.store(g, Ordering::Release);
        }
    }
}

/// Route management through `route(8)` on FreeBSD and OpenBSD (see
/// [`crate::netcfg`]), which never replaces or deletes a route that is not
/// the tunnel's. Exit routes never reach it: the BSDs refuse them before
/// the route set is built ([`refuse_exits`]).
pub struct SysRoute {
    device: String,
    os: crate::netcfg::Os,
}

impl SysRoute {
    pub(crate) fn new(device: impl Into<String>, os: crate::netcfg::Os) -> Self {
        Self {
            device: device.into(),
            os,
        }
    }

    pub(crate) fn replace(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let local = crate::netcfg::local_of(self.os, &self.device, net);
        crate::netcfg::install_route(self.os, &self.device, net, prefix, local)
    }

    /// Removes the prefix's route only if it is over the tunnel device.
    pub(crate) fn delete(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let local = crate::netcfg::local_of(self.os, &self.device, net);
        crate::netcfg::remove_route(self.os, &self.device, net, prefix, local)
    }
}

impl Route {
    /// The prefix this route covers.
    fn net_prefix(self) -> (std::net::IpAddr, u8) {
        match self {
            Route::V4(ip, p) => (std::net::IpAddr::V4(ip), p),
            Route::V6(ip, p) => (std::net::IpAddr::V6(ip), p),
        }
    }
}

/// Takes the exit routes (a `/0`, or either `/1` half) out of `routes`, for
/// a system that refuses them ([`crate::netcfg::REFUSES_EXITS`]): each is
/// logged once, and its `status` line returned. A `/2` or longer stays.
pub fn refuse_exits(routes: &mut BTreeSet<Route>) -> Vec<String> {
    let mut refused = Vec::new();
    routes.retain(|&r| {
        let (net, prefix) = r.net_prefix();
        let exit = crate::netcfg::is_exit(prefix);
        if exit {
            refused.push(crate::netcfg::refuse_exit(net, prefix));
        }
        !exit
    });
    refused
}

impl RouteSync {
    /// FreeBSD/OpenBSD route sync using `route(8)` via [`SysRoute`].
    pub(crate) fn start_bsd(
        device: String,
        os: crate::netcfg::Os,
        wanted: Wanted,
        metrics: Arc<crate::metrics::MetricsRegistry>,
    ) -> Result<Self, String> {
        let shared = Arc::new(Shared {
            metrics,
            ..Shared::default()
        });
        let (tx, rx) = mpsc::channel::<Msg>();
        let mut sys = SysRoute::new(device, os);
        let mut installed = BTreeSet::new();
        apply_bsd(&mut sys, &mut installed, &wanted.tunnel);
        let thread = std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let mut current = wanted;
                loop {
                    match rx.recv_timeout(REFRESH) {
                        Ok(Msg::Want(_gen, next)) => {
                            current = *next;
                            apply_bsd(&mut sys, &mut installed, &current.tunnel);
                        }
                        Ok(Msg::Event) | Err(mpsc::RecvTimeoutError::Timeout) => {
                            apply_bsd(&mut sys, &mut installed, &current.tunnel);
                        }
                        Ok(Msg::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                            for r in installed {
                                let _ = sys.delete(r);
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self {
            tx,
            sent: AtomicU64::new(0),
            shared,
            thread: Some(thread),
        })
    }
}

fn apply_bsd(sys: &mut SysRoute, installed: &mut BTreeSet<Route>, desired: &BTreeSet<Route>) {
    let stale: Vec<Route> = installed.difference(desired).copied().collect();
    for r in stale {
        if let Err(e) = sys.delete(r) {
            if crate::netcfg::first_refusal(&e) {
                eprintln!("yipd: ctrl route removal: {e}");
            }
        }
        installed.remove(&r);
    }
    for &r in desired {
        if installed.contains(&r) {
            continue;
        }
        match sys.replace(r) {
            Ok(()) => {
                installed.insert(r);
            }
            Err(e) => {
                if crate::netcfg::first_refusal(&e) {
                    eprintln!("yipd: ctrl route install: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod sys_route_tests {
    use super::*;

    /// An install that cannot be done says so, and touches nothing: with no
    /// address on the device OpenBSD has no gateway to route through, and
    /// where `route -n get` cannot be read (a non-BSD `route`) the lookup
    /// is refused first.
    #[test]
    fn a_bsd_install_reports_failure() {
        let mut r = SysRoute::new("yip-no-such-dev", crate::netcfg::Os::OpenBsd);
        let e = r
            .replace(Route::v4("10.255.0.0".parse().unwrap(), 16))
            .unwrap_err();
        assert!(e.contains("10.255.0.0"), "{e}");
    }

    /// Off a BSD, `route -n get` gives no answer a BSD lookup can read (no
    /// `route`, or Linux's own): a delete is refused instead of claiming
    /// there was nothing to remove.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_bsd_delete_with_an_unreadable_lookup_fails() {
        for os in [crate::netcfg::Os::FreeBsd, crate::netcfg::Os::OpenBsd] {
            let mut r = SysRoute::new("yip-no-such-dev", os);
            let e = r
                .delete(Route::v4("10.255.0.0".parse().unwrap(), 16))
                .unwrap_err();
            assert!(
                e.contains("not touching the route for 10.255.0.0/16"),
                "{e}"
            );
        }
    }

    #[test]
    fn routes_cover_their_prefix() {
        let v4 = Route::V4("10.1.0.0".parse().unwrap(), 16);
        assert_eq!(v4.net_prefix(), ("10.1.0.0".parse().unwrap(), 16));
        let v6 = Route::V6("fd00::".parse().unwrap(), 8);
        assert_eq!(v6.net_prefix(), ("fd00::".parse().unwrap(), 8));
    }

    /// Only a `/0` or a `/1` is an exit: each is taken out with its status
    /// line; a `/2` and a host route stay.
    #[test]
    fn refused_exits_are_the_0s_and_1s_only() {
        let mut routes: BTreeSet<Route> = [
            Route::v4(Ipv4Addr::UNSPECIFIED, 0),
            Route::v4(Ipv4Addr::new(128, 0, 0, 0), 1),
            Route::v6(Ipv6Addr::UNSPECIFIED, 1),
            Route::v4(Ipv4Addr::new(64, 0, 0, 0), 2),
            Route::v6("fd00::1".parse().unwrap(), 128),
        ]
        .into_iter()
        .collect();
        let refused = refuse_exits(&mut routes);
        assert_eq!(refused.len(), 3, "{refused:?}");
        for (line, cidr) in refused.iter().zip(["0.0.0.0/0", "128.0.0.0/1", "::/1"]) {
            assert!(line.starts_with(cidr), "{line}");
            assert!(line.ends_with(crate::netcfg::EXIT_NOT_ACTIVE), "{line}");
        }
        assert_eq!(routes.len(), 2, "{routes:?}");
        assert!(routes.contains(&Route::v4(Ipv4Addr::new(64, 0, 0, 0), 2)));
        assert!(refuse_exits(&mut routes).is_empty());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::steps::tests::Kernel;
    use super::*;
    use crate::known::{Needed, Role};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    const DEV: &str = "yip0";

    fn r(s: &str) -> Route {
        Route::parse(s, !s.contains(':')).unwrap()
    }

    fn set(routes: &[&str]) -> BTreeSet<Route> {
        routes.iter().map(|s| r(s)).collect()
    }

    /// `all` without `host`, as AllowedIPs calculators write it.
    fn all_but(all: &str, host: &str) -> BTreeSet<Route> {
        let host = r(host);
        let (start, bits) = match r(all) {
            Route::V4(_, p) => (p, 32),
            Route::V6(_, p) => (p, 128),
        };
        (start + 1..=bits)
            .map(|p| match host {
                Route::V4(ip, _) => Route::v4((u32::from(ip) ^ (1 << (32 - p))).into(), p),
                Route::V6(ip, _) => Route::v6((u128::from(ip) ^ (1 << (128 - p))).into(), p),
            })
            .collect()
    }

    #[test]
    fn routes_are_masked_parsed_and_printed() {
        for (given, want) in [
            ("192.168.1.77/24", "192.168.1.0/24"),
            ("10.1.2.3/0", "0.0.0.0/0"),
            ("10.1.2.3", "10.1.2.3/32"),
            ("fd00::77/64", "fd00::/64"),
            ("fd00::77/0", "::/0"),
            ("fd00::77", "fd00::77/128"),
        ] {
            assert_eq!(r(given).to_string(), want);
        }
        assert_eq!(Route::v4([1, 2, 3, 4].into(), 40), r("1.2.3.4/32"));
        assert_eq!(Route::v6("::1".parse().unwrap(), 200), r("::1/128"));
        assert_eq!(r("default"), r("0.0.0.0/0"));
        assert_eq!(Route::parse("default", false), Some(r("::/0")));
        assert_eq!(Route::parse("10.0.0.0/x", true), None);
    }

    /// What stays out of `l` as configured routes.
    fn out_of(l: &BTreeSet<Route>) -> BTreeSet<Route> {
        withhold(l, &set(&[]), None)
    }

    fn whole(l: &BTreeSet<Route>) {
        assert_eq!(out_of(l), *l, "{l:?}");
    }

    #[test]
    fn a_full_tunnel_is_withheld_however_it_is_written() {
        for l in [
            &["0.0.0.0/0"][..],
            &["::/0"],
            &["0.0.0.0/1", "128.0.0.0/1"],
            &["::/1", "8000::/1"],
            &["128.0.0.0/1"],
            &["2000::/3"],
            // More than the private ranges.
            &["fc00::/6"],
            &["10.0.0.0/7"],
            &["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3"],
            // Neither is short, together they are as much as a /7.
            &["11.0.0.0/8", "26.0.0.0/8"],
            // Something small beside the pieces is part of the same list.
            &["0.0.0.0/1", "192.0.2.0/24"],
        ] {
            whole(&set(l));
        }
        let but_one = all_but("0.0.0.0/0", "8.0.0.1/32");
        assert_eq!(but_one.len(), 32);
        assert!(but_one.contains(&r("128.0.0.0/1")) && but_one.contains(&r("8.0.0.0/32")));
        whole(&but_one);
        whole(&all_but("::/0", "2001:db8::1/128"));
        whole(&all_but("2000::/3", "2001:db8::1/128"));
        let eights = |l: &mut dyn Iterator<Item = u8>| -> BTreeSet<Route> {
            l.map(|a| Route::v4([a, 0, 0, 0].into(), 8)).collect()
        };
        whole(&eights(&mut (0..=255).filter(|a| *a != 10)));
        // Every other /8: no two are neighbours.
        whole(&eights(&mut (0..128).map(|a| a * 2 + 1)));
        // The same, cut into /16s.
        whole(
            &(0..=255)
                .flat_map(|b| (20..24).map(move |a| Route::v4([a, b, 0, 0].into(), 16)))
                .collect(),
        );
    }

    /// Everything the registries have handed out so far: far less than a `/7`,
    /// and all of the IPv6 internet.
    #[test]
    fn the_ipv6_internet_in_its_allocated_blocks_is_withheld() {
        let blocks = [
            "2001::/16",
            "2002::/16",
            "2003::/18",
            "2400::/12",
            "2410::/12",
            "2600::/12",
            "2610::/23",
            "2620::/23",
            "2630::/12",
            "2800::/12",
            "2a00::/12",
            "2a10::/12",
            "2c00::/12",
        ];
        whole(&set(&blocks));
        for b in blocks {
            let wide = b.ends_with("/12");
            assert_eq!(!out_of(&set(&[b])).is_empty(), wide, "{b}");
        }
        whole(&set(&["2a00::/13", "2a08::/13"]));
    }

    #[test]
    fn nat64_is_ipv4_and_judged_like_it() {
        for l in [
            &["64:ff9b::/96"][..],
            &["64:ff9b::/97", "64:ff9b::8000:0/97"],
            &["64:ff9b::/32"],
            &["64:ff9b::/103"],
        ] {
            whole(&set(l));
        }
        let l = set(&["64:ff9b::/96", "64:ff9b::808:808/128", "2001:db8::/32"]);
        assert_eq!(out_of(&l), set(&["64:ff9b::/96"]));
        assert_eq!(out_of(&set(&["64:ff9b::/104", "64:ff9a::/32"])), set(&[]));
    }

    #[test]
    fn ordinary_subnets_are_not_withheld() {
        for l in [
            &[][..],
            &["10.0.0.0/8"],
            &["fd00::/8"],
            &["fc00::/7"],
            &["fc00::/7", "2001:db8::/32", "fd00::/8", "fdcd::/16"],
            &["10.42.0.2/32"],
            // Private space is not counted.
            &[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
                "11.0.0.0/8",
            ],
            &["2001:db8::/32", "2606:4700::/32", "fdcd:edcb:d76f::/64"],
            // Overlaps are not counted twice.
            &["11.0.0.0/8", "11.0.0.0/9", "11.128.0.0/9", "11.42.0.0/16"],
        ] {
            assert_eq!(out_of(&set(l)), set(&[]), "{l:?}");
        }
        // The largest size that passes: one address short.
        for (all, one) in [
            ("8.0.0.0/7", "8.0.0.1/32"),
            ("2a00::/12", "2a00::1/128"),
            ("64:ff9b::/103", "64:ff9b::1/128"),
        ] {
            let mut l = all_but(all, one);
            assert_eq!(out_of(&l), set(&[]), "{all}");
            l.insert(r(one));
            whole(&l);
        }
    }

    /// Named beside "everything except private ranges", they were taken for
    /// pieces of it, and left in the clear.
    #[test]
    fn private_routes_stay_in_beside_a_full_tunnel() {
        let public: BTreeSet<Route> = [
            all_but("8.0.0.0/5", "10.0.0.0/8"),
            all_but("172.0.0.0/8", "172.16.0.0/12"),
            all_but("192.0.0.0/8", "192.168.0.0/16"),
            all_but("100.0.0.0/8", "100.64.0.0/10"),
            set(&["0.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3"]),
            set(&["::/1", "8000::/1"]),
        ]
        .into_iter()
        .flatten()
        // `all_but` goes on to the last bit; the range itself stays out.
        .filter(|r| !PRIVATE.iter().any(|p| p.contains(r)))
        .collect();
        whole(&public);
        for named in [
            "10.20.0.0/16",
            "10.42.0.2/32",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.7.0/24",
            "100.64.3.0/24",
            "fc00::/7",
            "fc00::/8",
            "fd12:3456::/32",
        ] {
            let mut l = public.clone();
            l.insert(r(named));
            assert_eq!(out_of(&l), public, "{named}");
            assert_eq!(withhold(&public, &set(&[named]), None), public, "{named}");
        }
    }

    #[test]
    fn what_a_withheld_route_contains_is_judged_by_itself() {
        let l = set(&["0.0.0.0/0", "192.0.2.0/24", "198.51.100.7/32"]);
        assert_eq!(out_of(&l), set(&["0.0.0.0/0"]));
        let l = set(&["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "192.0.2.0/24"]);
        assert_eq!(out_of(&l).len(), 3);
        let mut l: BTreeSet<Route> = (1..=9).map(|a| Route::v4([a, 0, 0, 0].into(), 8)).collect();
        l.insert(r("0.0.0.0/0"));
        whole(&l);
        // An overlay on public addresses stays up, unless it is itself wide.
        let l = set(&["128.0.0.0/1", "11.42.0.2/32"]);
        let mesh = |m| withhold(&l, &set(&[]), Some(r(m)));
        assert_eq!(mesh("11.42.0.0/16"), set(&["128.0.0.0/1"]));
        assert_eq!(mesh("fd00::/8"), l);
        assert_eq!(mesh("0.0.0.0/0"), l);
        assert_eq!(mesh("10.0.0.0/7"), l);
        // Neither family goes with the other.
        let l = set(&["::/0", "192.0.2.0/24"]);
        assert_eq!(out_of(&l), set(&["::/0"]));
        let l = set(&["0.0.0.0/0", "2001:db8::/32"]);
        assert_eq!(out_of(&l), set(&["0.0.0.0/0"]));
    }

    #[test]
    fn an_offer_cannot_take_out_a_configured_route() {
        let own = set(&["11.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"]);
        // Too much with the configured /8, though not by itself.
        let offer = set(&["12.0.0.0/8", "10.9.0.0/16"]);
        assert_eq!(withhold(&own, &offer, None), set(&["12.0.0.0/8"]));
        assert_eq!(withhold(&set(&[]), &offer, None), set(&[]));
        // Whatever it is made of, and if it repeats a configured one too.
        let offer = set(&["0.0.0.0/0", "11.0.0.0/8", "8.0.0.0/7", "2000::/3"]);
        assert_eq!(
            withhold(&own, &offer, None),
            set(&["0.0.0.0/0", "8.0.0.0/7", "2000::/3"])
        );
        // A withheld configured route does not count against an offer.
        let offer = set(&["203.0.113.0/24"]);
        assert_eq!(
            withhold(&set(&["0.0.0.0/1"]), &offer, None),
            set(&["0.0.0.0/1"])
        );
    }

    #[test]
    fn a_long_list_is_cut_short() {
        assert_eq!(list(&set(&["0.0.0.0/0"])), "0.0.0.0/0");
        let l = all_but("0.0.0.0/0", "10.0.0.1/32");
        let text = list(&l);
        assert!(text.ends_with(" and 28 more"), "{text}");
        assert!(text.starts_with("10.0.0.0/32, "), "{text}");
        let l = set(&["0.0.0.0/1", "2000::/3", "192.0.2.0/24"]);
        assert_eq!(list(&l), "192.0.2.0/24, 0.0.0.0/1, 2000::/3");
    }

    /// The main table as `ip` shows it: `(prefix, the rest of the line)`.
    #[derive(Clone, Default)]
    pub(crate) struct FakeIp(pub(crate) Arc<Mutex<Fake>>);

    /// A host, as far as the route thread sees it. IPv4 comes first in the
    /// pairs.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) main: Vec<(String, String)>,
        pub(crate) changes: Vec<String>,
        broken: Option<&'static str>,
        /// Table 31081.
        tables: [Kernel; 2],
        /// Whether our rule is there.
        rules: [bool; 2],
        /// More rules, as JSON.
        more_rules: Vec<serde_json::Value>,
        /// The device's addresses. `None`: it is down.
        addrs: Option<Vec<(IpAddr, u8)>>,
        nft: Option<String>,
        sysctls: BTreeMap<String, String>,
        marks_fail: bool,
        needed: Vec<Needed>,
        locked_by_another: bool,
        rule_add_fails: bool,
        /// Calls that still work before `broken` starts to count.
        works: usize,
        holds_lock: bool,
        /// How often somebody read what the network supplied.
        looks: usize,
        event: Option<Box<dyn FnMut() + Send>>,
    }

    const LISTEN: Listen = Listen {
        tcp: false,
        port: 51820,
    };

    impl Fake {
        fn ready(&mut self) {
            self.addrs = Some(vec![
                ("10.42.0.5".parse().unwrap(), 16),
                ("fd00::5".parse().unwrap(), 128),
            ]);
            for (k, v) in [
                ("ipv4/conf/eth0/rp_filter", "0"),
                ("ipv4/conf/all/rp_filter", "0"),
                ("ipv6/conf/eth0/disable_ipv6", "0"),
            ] {
                self.sysctls.insert(k.into(), v.into());
            }
            self.main = vec![
                row("default", "via 192.168.7.1 dev eth0 proto dhcp"),
                row("192.168.7.0/24", "dev eth0 proto kernel"),
                row("default", "via fe80::1 dev eth0 proto ra"),
            ];
            self.main[2].0 = "::/0".into();
        }

        /// One route of the main table as `ip -j -d` prints it.
        fn as_json(row: &(String, String)) -> serde_json::Value {
            let words: Vec<&str> = row.1.split_whitespace().collect();
            let after = |k: &str| {
                let i = words.iter().position(|w| *w == k)?;
                words.get(i + 1).copied()
            };
            let mut v = json!({"dst": row.0, "type": "unicast", "flags": []});
            v["protocol"] = after("proto").unwrap_or("boot").into();
            for (k, name) in [("dev", "dev"), ("via", "gateway")] {
                if let Some(x) = after(k) {
                    v[name] = x.into();
                }
            }
            if let Some(e) = after("expires") {
                v["expires"] = e.trim_end_matches("sec").parse::<i64>().unwrap().into();
            }
            v
        }

        fn table_json(&self, v6: bool) -> String {
            let mut rows = Vec::new();
            for (r, h) in &self.tables[usize::from(v6)].0.held {
                let dst = r.to_string();
                if h.throw {
                    rows.push(json!({"type": "throw", "dst": dst}));
                }
                if h.tunnel {
                    rows.push(json!({"type": "unicast", "dst": dst, "dev": DEV}));
                }
                if h.block {
                    rows.push(json!({"type": "unreachable", "dst": dst}));
                }
            }
            serde_json::to_string(&rows).unwrap()
        }

        /// Where a packet without the mark goes: our device, another one, or
        /// nowhere.
        fn way(&self, ip: &str) -> String {
            let to = r(ip);
            let i = usize::from(!to.is_v4());
            let held = &self.tables[i].0.held;
            let len = |r: &Route| match r {
                Route::V4(_, p) | Route::V6(_, p) => *p,
            };
            if self.rules[i] {
                let best = held.iter().filter(|(r, _)| r.contains(&to));
                match best.max_by_key(|(r, _)| len(r)) {
                    Some((_, h)) if h.throw => {}
                    Some((_, h)) if h.tunnel => return DEV.into(),
                    Some(_) => return "blocked".into(),
                    None => {}
                }
            }
            // The first of equals wins, as ours goes in front.
            let mut best: Option<(u8, &str)> = None;
            for (p, rest) in &self.main {
                let Some(p) = Route::parse(p, !p.contains(':') && to.is_v4()) else {
                    continue;
                };
                if p.contains(&to) && best.is_none_or(|(l, _)| len(&p) > l) {
                    let dev = rest.split(' ').skip_while(|w| *w != "dev").nth(1);
                    best = Some((len(&p), dev.unwrap_or("?")));
                }
            }
            best.map_or("nowhere".into(), |(_, d)| d.into())
        }
    }

    impl Ip for FakeIp {
        fn run(&mut self, args: &[&str]) -> Result<String, String> {
            let mut k = self.0.lock().unwrap();
            let line = args.join(" ");
            if k.broken.is_some_and(|b| line.contains(b)) {
                if k.works == 0 {
                    return Err("made to fail".into());
                }
                k.works -= 1;
            }
            let v6 = args[0] == "-6";
            let shown = |k: &Fake, f: &dyn Fn(&(String, String)) -> bool| {
                let rows = k.main.iter().filter(|e| e.0.contains(':') == v6 && f(e));
                rows.map(|(p, rest)| format!("{p} {rest} \n")).collect()
            };
            let i = usize::from(v6);
            let json = |k: &Fake, f: &dyn Fn(&(String, String)) -> bool| {
                let rows = k.main.iter().filter(|e| e.0.contains(':') == v6 && f(e));
                let rows: Vec<_> = rows.map(Fake::as_json).collect();
                serde_json::to_string(&rows).unwrap()
            };
            match args[1..] {
                ["-j", "-d", "route", "show", "table", "main"] => Ok(json(&k, &|_| true)),
                ["-j", "-d", "route", "show", "table", "main", "proto", p] => {
                    k.looks += usize::from(p == "dhcp" && !v6);
                    let p = format!("proto {p}");
                    Ok(json(&k, &|e| e.1.contains(&p)))
                }
                ["-j", "-d", "route", "show", "table", "31081"] => Ok(k.table_json(v6)),
                ["-j", "rule", "show"] => {
                    let mut rules = vec![json!({"priority": 0, "src": "all", "table": "local"})];
                    if k.rules[i] {
                        rules.push(json!({"priority": 30000, "not": null, "src": "all",
                            "fwmark": "0x790069", "table": "31081"}));
                    }
                    rules.extend(k.more_rules.iter().cloned());
                    Ok(serde_json::to_string(&rules).unwrap())
                }
                ["addr", "show"] => {
                    let addrs = k
                        .addrs
                        .iter()
                        .flatten()
                        .map(|(ip, len)| json!({"local": ip.to_string(), "prefixlen": len}));
                    let addrs: Vec<_> = addrs.collect();
                    let flags = if k.addrs.is_some() {
                        vec!["UP"]
                    } else {
                        vec![]
                    };
                    let eth0 = json!([{"local": "192.168.7.2", "prefixlen": 24}]);
                    let links = json!([
                        {"ifname": DEV, "flags": flags, "addr_info": addrs},
                        {"ifname": "eth0", "flags": ["UP"], "addr_info": eth0}]);
                    Ok(links.to_string())
                }
                ["addr", "add", a, "dev", DEV] | ["addr", "add", a, "dev", DEV, "nodad"] => {
                    let (ip, len) = a.split_once('/').unwrap();
                    let new = (ip.parse().unwrap(), len.parse().unwrap());
                    k.addrs.as_mut().ok_or("down")?.push(new);
                    k.changes.push(line);
                    Ok(String::new())
                }
                ["route", "flush", "table", "31081"] => {
                    k.changes.push(line);
                    k.tables[i] = Kernel::default();
                    Ok(String::new())
                }
                ["route", "show", "table", "main", "dev", d] => {
                    let d = format!("dev {d}");
                    Ok(shown(&k, &|e| e.1.contains(&d)))
                }
                ["route", "show", "table", "main", "exact", p] => Ok(shown(&k, &|e| e.0 == p)),
                ["route", "add", p, "dev", d, "metric", "1"] if v6 => {
                    k.changes.push(line);
                    k.main.push((p.into(), format!("dev {d} metric 1")));
                    Ok(String::new())
                }
                ["route", verb @ ("add" | "prepend"), p, "dev", d] if !v6 => {
                    let zero = |e: &(String, String)| e.0 == p && !e.1.contains("metric");
                    if verb == "add" && k.main.iter().any(zero) {
                        return Err("RTNETLINK answers: File exists".into());
                    }
                    k.changes.push(line);
                    k.main.insert(0, (p.into(), format!("dev {d} scope link")));
                    Ok(String::new())
                }
                ["route", "del", p, "dev", d] | ["route", "del", p, "dev", d, "metric", "1"]
                    if v6 == (args.len() == 8) =>
                {
                    k.changes.push(line);
                    let rest = format!("dev {d}");
                    k.main.retain(|e| !(e.0 == p && e.1.starts_with(&rest)));
                    Ok(String::new())
                }
                _ => panic!("ip {line}"),
            }
        }

        fn feed(&mut self, program: &str, args: &[&str], input: &str) -> Result<String, String> {
            let mut k = self.0.lock().unwrap();
            if k.broken == Some(program) {
                return Err("made to fail".into());
            }
            match (program, args) {
                ("nft", ["-f", "-"]) => k.nft = Some(input.into()),
                ("nft", ["list", "table", "inet", "yip_exit"]) => {
                    return k.nft.clone().ok_or_else(|| "No such file".into());
                }
                ("nft", ["delete", "table", "inet", "yip_exit"]) => k.nft = None,
                ("ip", ["-force", family, "-batch", "-"]) => {
                    let i = usize::from(*family == "-6");
                    let mut said = Ok(String::new());
                    for l in input.lines() {
                        let fails = k.broken.is_some_and(|b| l.contains(b))
                            || (k.rule_add_fails && l.starts_with("rule add"));
                        let no_dev = k.addrs.is_none() && l.contains("dev yip0");
                        let done = if fails || no_dev {
                            Err("made to fail".into())
                        } else if let Some(rule) = l.strip_prefix("rule ") {
                            if rule.contains("pref 30000 ") {
                                k.rules[i] = rule.starts_with("add ");
                            }
                            Ok(())
                        } else {
                            k.tables[i].run(l)
                        };
                        if let Err(e) = done {
                            said = Err(e);
                        }
                        k.changes.push(format!("{family} {l}"));
                    }
                    return said;
                }
                _ => panic!("{program} {args:?}"),
            }
            Ok(String::new())
        }

        fn sysctl(&mut self, key: &str) -> Result<Option<String>, String> {
            Ok(self.0.lock().unwrap().sysctls.get(key).cloned())
        }

        fn set_sysctl(&mut self, key: &str, value: &str) -> Result<(), String> {
            let mut k = self.0.lock().unwrap();
            k.sysctls.insert(key.into(), value.into());
            Ok(())
        }

        fn interfaces(&mut self, family: &str) -> Result<Vec<String>, String> {
            let k = self.0.lock().unwrap();
            if k.broken == Some("conf") {
                return Err("made to fail".into());
            }
            let prefix = format!("{family}/conf/");
            let names = k.sysctls.keys().filter_map(|k| k.strip_prefix(&prefix));
            let mut names: Vec<String> = names
                .map(|n| n.split('/').next().unwrap().to_string())
                .collect();
            names.dedup();
            Ok(names)
        }

        fn mark_failure(&mut self) -> Option<String> {
            let fails = self.0.lock().unwrap().marks_fail;
            fails.then(|| "not permitted".into())
        }

        fn needed(&mut self) -> Vec<Needed> {
            self.0.lock().unwrap().needed.clone()
        }

        fn lock(&mut self) -> Result<(), NoLock> {
            let mut k = self.0.lock().unwrap();
            if k.locked_by_another {
                return Err(NoLock::Taken("another yipd manages exit routes".into()));
            }
            if k.broken == Some("lock") {
                return Err(NoLock::Failed("made to fail".into()));
            }
            k.holds_lock = true;
            Ok(())
        }

        fn unlock(&mut self) {
            self.0.lock().unwrap().holds_lock = false;
        }

        fn watch(&mut self, event: Box<dyn FnMut() + Send>) -> Option<Watcher> {
            self.0.lock().unwrap().event = Some(event);
            None
        }
    }

    impl FakeIp {
        /// The device goes down, and takes its routes with it.
        fn device_down(&self) {
            let mut k = self.0.lock().unwrap();
            k.addrs = None;
            for t in &mut k.tables {
                t.0.held.values_mut().for_each(|h| h.tunnel = false);
                t.0.held.retain(|_, h| *h != steps::Held::default());
            }
        }

        pub(crate) fn has(&self, p: &str) -> bool {
            let k = self.0.lock().unwrap();
            k.main.iter().any(|e| e.0 == p && e.1.contains(DEV))
        }

        fn router(&self) -> Router {
            Router::new(Box::new(self.clone()), DEV.into(), LISTEN)
        }

        /// A host with a LAN, both families, and a TUN that is up.
        pub(crate) fn ready() -> Self {
            let ip = Self::default();
            ip.0.lock().unwrap().ready();
            ip
        }

        pub(crate) fn ways<const N: usize>(&self, ips: [&str; N]) -> [String; N] {
            let k = self.0.lock().unwrap();
            ips.map(|ip| k.way(ip))
        }

        fn start(&self, wanted: Wanted, refresh: [Duration; 2]) -> RouteSync {
            let gap = Duration::from_millis(20);
            RouteSync::start_at_pace(self.router(), wanted, Pace { refresh, gap }).unwrap()
        }
    }

    /// Configured routes and nothing else.
    fn only(routes: &BTreeSet<Route>) -> Wanted {
        Wanted {
            tunnel: routes.clone(),
            ..Wanted::default()
        }
    }

    /// A mesh and an exit for both families.
    fn exit() -> Wanted {
        Wanted {
            tunnel: set(&["0.0.0.0/0", "::/0", "10.42.0.2/32", "fd00::/8"]),
            overlay: set(&["10.42.0.2/32", "fd00::/8"]),
            mesh: vec![r("10.42.0.0/16")],
            own: vec![
                ("10.42.0.5".parse().unwrap(), 16),
                ("fd00::5".parse().unwrap(), 128),
            ],
            ..Wanted::default()
        }
    }

    fn no_exit() -> Wanted {
        let e = exit();
        Wanted {
            tunnel: e.overlay.clone(),
            ..e
        }
    }

    fn states(router: &Router) -> [String; 2] {
        let exits = router.shared.report.lock().unwrap().exits.clone();
        match exits.as_slice() {
            [a, b] => [a.state.clone(), b.state.clone()],
            _ => ["none".into(), "none".into()],
        }
    }

    const PLACES: [&str; 5] = [
        "8.8.8.8",
        "2001:db8::1",
        "192.168.7.9",
        "10.42.0.2",
        "fd00::2",
    ];
    const DIRECT: [&str; 5] = ["eth0", "eth0", "eth0", DEV, DEV];
    /// After an earlier yipd's leftover is out, before this one's routes are in.
    const CLEARED: [&str; 5] = ["eth0"; 5];
    const IN_EXIT: [&str; 5] = [DEV, DEV, "eth0", DEV, DEV];
    const BLOCKED: [&str; 5] = ["blocked", "blocked", "eth0", DEV, DEV];

    #[test]
    fn an_exit_goes_in_is_kept_and_comes_out_again() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&no_exit());
        assert_eq!(ip.ways(PLACES), DIRECT);
        assert_eq!(states(&router), ["none", "none"]);
        let main_before = ip.0.lock().unwrap().main.clone();

        router.apply(&exit());
        assert_eq!(ip.ways(PLACES), IN_EXIT);
        assert_eq!(states(&router), ["active", "active"]);
        {
            let mut k = ip.0.lock().unwrap();
            assert!(k.main.iter().all(|e| !e.1.contains(DEV)), "mesh is in ours");
            let nft = k.nft.clone().unwrap();
            assert!(nft.contains("udp dport 51820"), "{nft}");
            assert_eq!(k.sysctls["ipv4/conf/all/src_valid_mark"], "1");
            k.changes.clear();
        }
        router.apply(&exit());
        assert!(ip.0.lock().unwrap().changes.is_empty(), "settled");

        // Whatever is taken away comes back.
        let losses: [fn(&mut Fake); 5] = [
            |k| k.rules = [false; 2],
            |k| k.tables = Default::default(),
            |k| k.nft = None,
            |k| k.addrs = Some(vec![("10.42.0.5".parse().unwrap(), 16)]),
            |k| drop(k.sysctls.remove("ipv4/conf/all/src_valid_mark")),
        ];
        for lose in losses {
            lose(&mut ip.0.lock().unwrap());
            router.apply(&exit());
            assert_eq!(ip.ways(PLACES), IN_EXIT);
            let k = ip.0.lock().unwrap();
            assert!(k.nft.is_some() && k.addrs.as_ref().unwrap().len() == 2);
            assert_eq!(k.sysctls["ipv4/conf/all/src_valid_mark"], "1");
        }

        router.apply(&no_exit());
        assert_eq!(ip.ways(PLACES), DIRECT);
        assert_eq!(states(&router), ["ended", "ended"]);
        let k = ip.0.lock().unwrap();
        assert!(k.nft.is_none() && k.rules == [false; 2]);
        assert!(k.tables.iter().all(|t| t.0.held.is_empty()));
        let sorted = |mut m: Vec<(String, String)>| {
            m.sort();
            m
        };
        assert_eq!(sorted(k.main.clone()), sorted(main_before));
    }

    /// The rule, once in, sends traffic into the table: whatever is taken out
    /// or put in must be there on the other side first.
    #[test]
    fn switching_loses_neither_the_mesh_nor_the_exit_halfway() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&no_exit());
        router.apply(&exit());
        router.apply(&no_exit());
        let k = ip.0.lock().unwrap();
        let at = |what: &str| {
            let i = k.changes.iter().position(|c| c.contains(what));
            i.unwrap_or_else(|| panic!("{what}: {:?}", k.changes))
        };
        let last = |what: &str| k.changes.iter().rposition(|c| c.contains(what)).unwrap();
        assert!(at("0.0.0.0/0 dev yip0") < at("-4 rule add pref 30000"));
        assert!(at("-6 rule add pref 30000") < at("route del 10.42.0.2/32"));
        assert!(last("route add 10.42.0.2/32") < at("-4 rule del pref 30000"));
        assert!(at("-4 rule del pref 30000") < at("-4 route flush table"));
    }

    /// A reason to refuse an exit is no reason to end one.
    #[test]
    fn what_refuses_an_exit_does_not_end_one() {
        let rival = json!({"priority": 200, "not": null, "src": "all",
            "fwmark": "0xca6c", "table": "51820"});
        let foreign = json!({"priority": 200, "src": "192.168.7.0", "srclen": 24,
            "table": "31081"});
        type Break = Box<dyn Fn(&mut Fake)>;
        let relay = |ip: &str| Needed {
            role: Role::Relay,
            host: "relay.example".into(),
            addrs: ip.parse().ok().into_iter().collect(),
        };
        let controller = |ip: &str| Needed {
            role: Role::Controller,
            ..relay(ip)
        };
        // What breaks, in what words, whether a block is possible, and
        // whether it ends an exit.
        let needs = |n: Needed| -> Break { Box::new(move |k| k.needed = vec![n.clone()]) };
        let cases: Vec<(Break, &str, bool, bool)> = vec![
            (
                Box::new(|k| k.marks_fail = true),
                "CAP_NET_ADMIN",
                false,
                false,
            ),
            (
                Box::new(move |k| k.more_rules = vec![foreign.clone()]),
                "another program's rule",
                false,
                false,
            ),
            (needs(relay("")), "no address is known", false, false),
            (
                needs(relay("192.168.7.2")),
                "a relay on this host",
                true,
                false,
            ),
            (
                needs(controller("10.42.0.9")),
                "inside the mesh",
                true,
                false,
            ),
            (
                Box::new(|k| {
                    k.broken = Some("nft");
                    k.nft = None;
                    k.sysctls
                        .insert("ipv4/conf/eth0/rp_filter".into(), "1".into());
                }),
                "strict reverse-path",
                true,
                false,
            ),
            (
                Box::new(move |k| k.more_rules = vec![rival.clone()]),
                "another full tunnel",
                true,
                true,
            ),
        ];
        for (case, why, can_block, ends) in &cases {
            for require in [false, true] {
                let want = Wanted {
                    require_exit: require,
                    ..exit()
                };
                let without = match (require, can_block) {
                    (true, true) => BLOCKED,
                    _ => DIRECT,
                };
                let ip = FakeIp::ready();
                case(&mut ip.0.lock().unwrap());
                let mut router = ip.router();
                router.apply(&want);
                assert_eq!(ip.ways(PLACES), without, "{why} {require}");
                let last = router.shared.report.lock().unwrap().clone();
                let said = last.exits[0].reason.clone().unwrap();
                assert!(said.contains(why), "{said}");
                let state = match (require, can_block) {
                    (true, true) => "blocked",
                    (true, false) => "not-blocked",
                    (false, _) => "inactive",
                };
                assert_eq!(last.exits[0].state, state, "{why}");
                assert!(last.refused.iter().any(|(r, _)| r == "0.0.0.0/0"));

                let ip = FakeIp::ready();
                let mut router = ip.router();
                router.apply(&want);
                case(&mut ip.0.lock().unwrap());
                router.apply(&want);
                let with = if *ends { without } else { IN_EXIT };
                assert_eq!(ip.ways(PLACES), with, "up, then {why} {require}");
            }
        }
    }

    /// The host can fail to answer for a moment. That is no reason to end an
    /// exit, or the block in place of one, in either family.
    #[test]
    fn what_cannot_be_read_ends_nothing() {
        for broken in ["-j rule show", "31081", "conf", "lock"] {
            for (offer, require) in [(true, false), (true, true), (false, true)] {
                let want = Wanted {
                    require_exit: require,
                    ..if offer { exit() } else { no_exit() }
                };
                let ip = FakeIp::ready();
                let mut router = ip.router();
                router.apply(&want);
                let before = ip.ways(PLACES);
                assert_eq!(before, if offer { IN_EXIT } else { BLOCKED });
                ip.0.lock().unwrap().broken = Some(broken);
                router.apply(&want);
                assert_eq!(ip.ways(PLACES), before, "{broken} {offer} {require}");
                let last = router.shared.report.lock().unwrap().clone();
                if broken == "lock" {
                    // The exit is looked after all the same.
                    assert!(last.notes.iter().any(|n| n.contains("made to fail")));
                } else {
                    assert!(last.stopped.is_some(), "{broken}: retried soon");
                    let state = if offer { "unchecked" } else { "blocked" };
                    assert_eq!(states(&router), [state; 2], "{broken}");
                }
                ip.0.lock().unwrap().broken = None;
                router.apply(&want);
                assert_eq!(ip.ways(PLACES), before, "{broken}");
            }
        }
    }

    /// The same if it fails at any later point of a pass that has to change
    /// something: here the device is down.
    #[test]
    fn a_block_stays_wherever_a_read_fails() {
        let public = ["8.8.8.8", "2001:db8::1"];
        let want = Wanted {
            require_exit: true,
            ..exit()
        };
        for broken in ["-j rule show", "31081"] {
            for up_before in [true, false] {
                for works in 0..16 {
                    let ip = FakeIp::ready();
                    let mut router = ip.router();
                    if up_before {
                        router.apply(&want);
                    }
                    ip.device_down();
                    router.apply(&want);
                    assert_eq!(ip.ways(public), ["blocked"; 2]);
                    ip.0.lock().unwrap().broken = Some(broken);
                    ip.0.lock().unwrap().works = works;
                    router.apply(&want);
                    let at = format!("{broken} {works} {up_before}");
                    assert_eq!(ip.ways(public), ["blocked"; 2], "{at}");

                    // Nor does a new yipd open what one that was killed left.
                    ip.0.lock().unwrap().works = works;
                    ip.router().apply(&want);
                    assert_eq!(ip.ways(public), ["blocked"; 2], "restarted, {at}");
                }
            }
        }
    }

    /// A block that is seen not to be there is not called one.
    #[test]
    fn a_missing_rule_is_reported() {
        for offered in [true, false] {
            let want = Wanted {
                require_exit: true,
                ..if offered { exit() } else { no_exit() }
            };
            let ip = FakeIp::ready();
            let mut router = ip.router();
            router.apply(&want);
            ip.0.lock().unwrap().rules = Default::default();
            ip.0.lock().unwrap().broken = Some("rule add pref 30000");
            router.apply(&want);
            assert_eq!(ip.ways(PLACES)[0], "eth0");
            assert_eq!(states(&router), ["not-blocked"; 2], "{offered}");
            ip.0.lock().unwrap().broken = None;
            router.apply(&want);
            let way = if offered { IN_EXIT } else { BLOCKED };
            assert_eq!(ip.ways(PLACES), way);
        }

        // Also if the other family cannot be read by then.
        let want = Wanted {
            require_exit: true,
            ..exit()
        };
        let found = (0..16).any(|works| {
            let ip = FakeIp::ready();
            let mut router = ip.router();
            router.apply(&want);
            {
                let mut k = ip.0.lock().unwrap();
                k.rules[0] = false;
                k.rule_add_fails = true;
                k.broken = Some("-6 -j rule show");
                k.works = works;
            }
            router.apply(&want);
            assert_eq!(ip.ways(PLACES)[0], "eth0");
            states(&router) == ["not-blocked", "unchecked"]
        });
        assert!(found);
    }

    /// The lock is only held for what this yipd has put in, and that comes out
    /// without the lock as well.
    #[test]
    fn the_lock_follows_what_is_in() {
        let ip = FakeIp::ready();
        ip.0.lock().unwrap().broken = Some("-j rule show");
        let mut router = ip.router();
        router.apply(&exit());
        assert!(!ip.0.lock().unwrap().holds_lock, "nothing went in");

        // The rule is in when reading it back fails.
        let works = (0..16).find(|works| {
            let ip = FakeIp::ready();
            ip.0.lock().unwrap().broken = Some("-j rule show");
            ip.0.lock().unwrap().works = *works;
            let mut router = ip.router();
            router.apply(&exit());
            let half = router.switch.state == State::Off && ip.ways(PLACES) == IN_EXIT;
            if half {
                assert!(ip.0.lock().unwrap().holds_lock);
                ip.0.lock().unwrap().broken = Some("lock");
                ip.0.lock().unwrap().works = 0;
                router.stop();
                assert_eq!(ip.ways(PLACES), DIRECT);
            }
            half
        });
        assert!(works.is_some());
    }

    /// Until it has worked, it is tried again, also at the very end.
    #[test]
    fn a_teardown_that_failed_is_not_done() {
        for broken in ["-j rule show", "31081"] {
            let ip = FakeIp::ready();
            let mut router = ip.router();
            router.apply(&exit());
            assert!(ip.0.lock().unwrap().holds_lock);
            ip.0.lock().unwrap().broken = Some(broken);
            router.apply(&no_exit());
            assert_eq!(ip.ways(PLACES), IN_EXIT, "{broken}");
            router.stop();
            assert_eq!(router.switch.state, State::Up, "{broken}");
            assert!(ip.0.lock().unwrap().holds_lock);
            ip.0.lock().unwrap().broken = None;
            router.stop();
            assert_eq!(ip.ways(PLACES), DIRECT, "{broken}");
            assert_eq!(router.switch.state, State::Off);
            assert!(!ip.0.lock().unwrap().holds_lock);
        }
        // What this yipd put in comes out without the lock file as well.
        for broken in ["conf", "lock"] {
            let ip = FakeIp::ready();
            let mut router = ip.router();
            router.apply(&exit());
            ip.0.lock().unwrap().broken = Some(broken);
            router.apply(&no_exit());
            assert_eq!(ip.ways(PLACES), DIRECT, "{broken}");
            assert_eq!(router.switch.state, State::Off, "{broken}");
            assert!(ip.0.lock().unwrap().nft.is_none(), "{broken}");
        }
        // One family that cannot be read does not keep the other in, nor is
        // it trouble if this yipd put nothing there.
        let ip = FakeIp::ready();
        let mut router = ip.router();
        let mut v4 = exit();
        v4.tunnel.remove(&r("::/0"));
        router.apply(&v4);
        ip.0.lock().unwrap().broken = Some("-6 -j rule show");
        router.apply(&no_exit());
        assert_eq!(ip.ways(PLACES), DIRECT);
        assert_eq!(router.switch.state, State::Off);
        router.stop();
        assert!(router.shared.report.lock().unwrap().notes.is_empty());
        // What an earlier yipd left also goes at the end, with no pass since.
        let ip = FakeIp::ready();
        ip.router().apply(&exit());
        ip.router().stop();
        assert_eq!(ip.ways(PLACES), CLEARED);
    }

    /// A start that needs a lookup first clears the way for it.
    #[test]
    fn a_leftover_is_taken_out_once() {
        let mut ip = FakeIp::ready();
        ip.router().apply(&exit());
        assert_eq!(take_out_leftover(&mut ip, DEV), Ok(true));
        assert_eq!(ip.ways(PLACES), CLEARED);
        assert_eq!(take_out_leftover(&mut ip, DEV), Ok(false));
        // Not one that a running yipd holds.
        ip.router().apply(&exit());
        ip.0.lock().unwrap().locked_by_another = true;
        assert!(take_out_leftover(&mut ip, DEV).is_err());
        assert_eq!(ip.ways(PLACES), IN_EXIT);
    }

    /// Two at once would undo each other's work: hands off.
    #[test]
    fn another_yipd_with_the_lock_is_left_alone() {
        let ip = FakeIp::ready();
        let mut first = ip.router();
        first.apply(&exit());
        ip.0.lock().unwrap().locked_by_another = true;
        ip.0.lock().unwrap().changes.clear();
        for want in [exit(), no_exit()] {
            let mut second = ip.router();
            second.device = "yip1".into();
            second.apply(&want);
            assert_eq!(ip.ways(PLACES)[0], DEV);
            assert_eq!(second.switch.state, State::Off);
        }
        let k = ip.0.lock().unwrap();
        let ours = |c: &&String| c.contains("31081") || c.contains("rule");
        assert_eq!(k.changes.iter().filter(ours).count(), 0, "{:?}", k.changes);
    }

    /// Once another yipd has the lock, what is in is not ours to take out, also
    /// if the lock file cannot be used later.
    #[test]
    fn after_a_takeover_nothing_counts_as_ours() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&exit());
        ip.0.lock().unwrap().locked_by_another = true;
        router.apply(&exit());
        assert_eq!(router.switch.state, State::Off);
        ip.0.lock().unwrap().locked_by_another = false;
        ip.0.lock().unwrap().broken = Some("lock");
        router.stop();
        assert_eq!(ip.ways(PLACES)[0], DEV);
        assert!(ip.0.lock().unwrap().nft.is_some());
    }

    /// Whoever takes the exit away, traffic stays blocked where the operator
    /// asked for that.
    #[test]
    fn a_required_exit_that_ends_leaves_a_block() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        let require = |w: Wanted| Wanted {
            require_exit: true,
            ..w
        };
        router.apply(&require(no_exit()));
        assert_eq!(ip.ways(PLACES), BLOCKED, "never offered");
        assert_eq!(states(&router), ["blocked", "blocked"]);
        router.apply(&require(exit()));
        assert_eq!(ip.ways(PLACES), IN_EXIT);
        router.apply(&require(no_exit()));
        assert_eq!(ip.ways(PLACES), BLOCKED);
        assert!(router.shared.report.lock().unwrap().exits[0]
            .since
            .is_some());
        router.apply(&require(exit()));
        ip.device_down();
        router.apply(&require(exit()));
        assert_eq!(ip.ways(PLACES)[..3], BLOCKED[..3]);
        assert_eq!(states(&router), ["blocked", "blocked"]);
        ip.0.lock().unwrap().addrs = Some(Vec::new());
        router.apply(&require(exit()));
        assert_eq!(ip.ways(PLACES), IN_EXIT);
        // Without the key it opens.
        router.apply(&no_exit());
        assert_eq!(ip.ways(PLACES), DIRECT);
    }

    /// Any command may fail. Then either all of the exit is in, or none.
    #[test]
    fn an_exit_that_does_not_go_in_whole_is_taken_out() {
        for broken in ["0.0.0.0/0 dev", "::/0 dev", "rule add pref 30000"] {
            for require in [false, true] {
                let want = Wanted {
                    require_exit: require,
                    ..exit()
                };
                let ip = FakeIp::ready();
                ip.0.lock().unwrap().broken = Some(broken);
                let mut router = ip.router();
                router.apply(&want);
                let open = !require || broken.starts_with("rule");
                let way = if open { DIRECT } else { BLOCKED };
                assert_eq!(ip.ways(PLACES), way, "{broken} {require}");
                let why = router.shared.report.lock().unwrap().exits[0].reason.clone();
                assert!(why.unwrap().contains("not installed"), "{broken}");
                ip.0.lock().unwrap().broken = None;
                router.apply(&want);
                assert_eq!(ip.ways(PLACES), IN_EXIT, "{broken}");
            }
        }
        // A LAN route's throw is not that important, and status says so.
        let ip = FakeIp::ready();
        ip.0.lock().unwrap().broken = Some("throw 192.168.7.0/24");
        let mut router = ip.router();
        router.apply(&exit());
        assert_eq!(ip.ways(PLACES), [DEV; 5]);
        let notes = router.shared.report.lock().unwrap().notes.clone();
        assert!(
            notes.iter().any(|n| n.starts_with("192.168.7.0/24")),
            "{notes:?}"
        );
    }

    #[test]
    fn what_a_killed_yipd_left_is_taken_out_or_taken_over() {
        for want in [no_exit(), exit()] {
            let ip = FakeIp::ready();
            ip.router().apply(&exit());
            // Its device is gone, and the routes on it.
            for t in &mut ip.0.lock().unwrap().tables {
                t.0.held.retain(|_, h| h.throw);
            }
            assert_eq!(ip.ways(PLACES)[0], "eth0");
            ip.router().apply(&want);
            let all = if want == exit() { IN_EXIT } else { DIRECT };
            assert_eq!(ip.ways(PLACES), all);
            assert_eq!(ip.0.lock().unwrap().nft.is_some(), want == exit());
        }
    }

    /// The gateway or the network may change: the throws follow, and nothing
    /// of yipd's names a gateway.
    #[test]
    fn a_roam_moves_the_lan_and_nothing_else() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&exit());
        ip.0.lock().unwrap().main = vec![
            row("default", "via 172.20.5.1 dev wlan0 proto dhcp"),
            row("172.20.5.0/24", "dev wlan0 proto kernel"),
            // Public prefixes on the network the host is on.
            row("203.0.113.0/24", "dev wlan0 proto kernel"),
            row("8.8.8.0/24", "via 172.20.5.1 dev wlan0 proto dhcp"),
        ];
        assert_eq!(ip.ways(["192.168.7.9"]), ["wlan0"], "until it is noticed");
        router.apply(&exit());
        assert_eq!(
            ip.ways(["192.168.7.9", "172.20.5.7", "8.8.8.8", "9.9.9.9"]),
            [DEV, "wlan0", DEV, DEV]
        );
        assert_eq!(ip.ways(["203.0.113.9"]), [DEV]);
        let notes = router.shared.report.lock().unwrap().notes.clone();
        let named = |n: &String| n.starts_with("203.0.113.0/24: ") && n.contains("exit_local");
        assert!(notes.iter().any(named), "{notes:?}");
        let mut listed = exit();
        listed.exit_local = vec![r("203.0.113.0/24")];
        router.apply(&listed);
        assert_eq!(ip.ways(["203.0.113.9", "8.8.8.8"]), ["wlan0", DEV]);
        let k = ip.0.lock().unwrap();
        assert!(
            k.changes.iter().all(|c| !c.contains(" via ")),
            "{:?}",
            k.changes
        );
    }

    #[test]
    fn a_default_route_left_on_the_device_is_named_beside_an_exit() {
        let ip = FakeIp::ready();
        let left = row("default", "dev yip0 scope link metric 5000");
        ip.0.lock().unwrap().main.push(left.clone());
        let mut router = ip.router();
        router.apply(&exit());
        assert_eq!(states(&router)[0], "active");
        let last = router.shared.report.lock().unwrap().clone();
        assert_eq!(last.leftover, set(&["0.0.0.0/0"]));
        assert!(!last.notes.iter().any(|n| n.starts_with("0.0.0.0/0")));
        assert!(ip.0.lock().unwrap().main.contains(&left), "not ours");
    }

    #[test]
    fn a_host_without_ipv6_can_have_an_ipv4_exit() {
        let ip = FakeIp::ready();
        let off = |k: &mut Fake, v: &str| {
            k.sysctls
                .insert("ipv6/conf/eth0/disable_ipv6".into(), v.into());
        };
        off(&mut ip.0.lock().unwrap(), "1");
        let lan = row("fe80::/64", "dev eth0 proto kernel");
        ip.0.lock().unwrap().main.push(lan);
        let mut router = ip.router();
        router.apply(&exit());
        assert_eq!(
            ip.ways(["8.8.8.8", "2001:db8::1", "192.168.7.9"]),
            [DEV, "eth0", "eth0"]
        );
        assert_eq!(states(&router)[0], "active");
        off(&mut ip.0.lock().unwrap(), "0");
        router.apply(&exit());
        assert_eq!(ip.ways(PLACES), IN_EXIT, "once it is switched on");
        assert_eq!(ip.ways(["fe80::9"]), ["eth0"], "its LAN is read as well");
    }

    #[test]
    fn an_exit_for_one_family_says_so() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        let mut want = exit();
        want.tunnel.remove(&r("::/0"));
        router.apply(&want);
        assert_eq!(ip.ways(PLACES), [DEV, "eth0", "eth0", DEV, DEV]);
        assert_eq!(states(&router), ["active", "unused"]);
        // IPv6 joins, and leaves again.
        router.apply(&exit());
        assert_eq!(ip.ways(PLACES), IN_EXIT);
        router.apply(&want);
        assert_eq!(ip.ways(PLACES), [DEV, "eth0", "eth0", DEV, DEV]);
        assert_eq!(states(&router), ["active", "ended"]);
    }

    /// As #562 uses it.
    #[test]
    fn split_rules_are_reported_from_what_is_in_place() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        let mut want = exit();
        want.split = plan::Split::Exclude(set(&["203.0.113.0/24", "10.42.0.2/32"]));
        router.apply(&want);
        assert_eq!(
            ip.ways(["203.0.113.9", "8.8.8.8", "10.42.0.2"]),
            ["eth0", DEV, DEV]
        );
        let split = |router: &Router| router.shared.report.lock().unwrap().split.clone();
        let l = split(&router);
        assert!(matches!(&l[0], (x, SplitState::NotActive(_)) if *x == r("10.42.0.2/32")));
        assert_eq!(l[1], (r("203.0.113.0/24"), SplitState::Outside));
        want.split = plan::Split::Include(set(&["203.0.113.0/24"]));
        router.apply(&want);
        assert_eq!(
            ip.ways(["203.0.113.9", "8.8.8.8", "10.42.0.2"]),
            [DEV, "eth0", DEV]
        );
        assert_eq!(
            split(&router),
            [(r("203.0.113.0/24"), SplitState::Tunnelled)]
        );
        want.tunnel = want.overlay.clone();
        router.apply(&want);
        assert_eq!(
            split(&router),
            [(r("203.0.113.0/24"), SplitState::NoPeerRoute)]
        );
        want.tunnel = exit().tunnel;
        let ip = FakeIp::ready();
        ip.0.lock().unwrap().marks_fail = true;
        let mut router = ip.router();
        router.apply(&want);
        assert!(matches!(&split(&router)[0].1, SplitState::NotActive(w) if w.contains("mark")));
    }

    #[test]
    fn a_reload_hears_what_will_not_go_in() {
        let want = exit();
        let mut last = Report::default();
        let said = foresee(&want, &last).unwrap();
        assert!(said.contains("is being installed"), "{said}");
        assert!(!said.contains("not routed"), "{said}");
        last.up = true;
        assert_eq!(foresee(&want, &last), None);
        last.up = false;
        last.stopped = Some("no marks".into());
        let said = foresee(&want, &last).unwrap();
        assert_eq!(said, "not routed: 0.0.0.0/0, ::/0: no marks");
        last.stopped = None;
        last.refused = vec![
            ("10.42.0.2/32".into(), "taken".into()),
            ("10.99.0.0/16".into(), "not wanted any more".into()),
        ];
        let said = foresee(&no_exit(), &last).unwrap();
        assert_eq!(said, "not routed: 10.42.0.2/32: taken");
        last.refused.push(("fd00::/8".into(), "in use".into()));
        let said = foresee(&no_exit(), &last).unwrap();
        assert_eq!(said.lines().count(), 2, "{said}");
        assert_eq!(foresee(&no_exit(), &Report::default()), None);
    }

    /// The thread: at once on an event, after a while without one, and out
    /// of the way when yipd ends.
    #[test]
    fn the_thread_follows_events_and_takes_the_exit_out_at_the_end() {
        let ip = FakeIp::ready();
        let hour = Duration::from_secs(3600);
        let sync = ip.start(no_exit(), [hour; 2]);
        let generation = sync.set(exit()).unwrap();
        wait(&|| sync.applied() >= generation);
        assert_eq!(ip.ways(PLACES), IN_EXIT);
        assert_eq!(sync.exits().len(), 2);
        wait(&|| ip.0.lock().unwrap().event.is_some());
        let mut event = ip.0.lock().unwrap().event.take().unwrap();
        ip.0.lock().unwrap().rules = [false; 2];
        event();
        wait(&|| ip.ways(PLACES) == IN_EXIT);
        drop(sync);
        assert_eq!(ip.ways(["8.8.8.8", "2001:db8::1"]), ["eth0", "eth0"]);

        let sync = ip.start(exit(), [hour, Duration::from_millis(20)]);
        ip.0.lock().unwrap().rules = [false; 2];
        wait(&|| ip.ways(PLACES) == IN_EXIT);
        drop(sync);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_lock_for_one_holder_at_one_path() {
        let dir = std::env::temp_dir().join(format!("yip-exit-lock-{}", std::process::id()));
        let path = dir.join("exit-1.lock");
        let first = take_lock(&path).unwrap().unwrap();
        assert!(is_at(&first, &path));
        assert!(take_lock(&path).unwrap().is_none());
        // systemd cleared the directory: the old lock says nothing now.
        std::fs::remove_file(&path).unwrap();
        assert!(!is_at(&first, &path));
        let second = take_lock(&path).unwrap().unwrap();
        assert!(is_at(&second, &path));
        drop(second);
        assert!(take_lock(&path).unwrap().is_some());
        // Not somebody else's file through a link.
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        assert!(take_lock(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(lock_path().unwrap().starts_with("/run/yipd"));
    }

    fn wait(what: &dyn Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `prepend` only for IPv4 with a learned route there: IPv6 routes carry
    /// their own metric, so `add` never collides. A learned route's next
    /// hops do not count as routes of their own.
    #[test]
    fn add_prepends_only_an_ipv4_route_in_front_of_a_learned_one() {
        let cases = [
            (true, None, "-4 route add 10.50.0.0/16 dev yip0"),
            (
                true,
                Some("dev eth0 proto dhcp scope link"),
                "-4 route prepend 10.50.0.0/16 dev yip0",
            ),
            (
                false,
                None,
                "-6 route add 2001:db8:50::/48 dev yip0 metric 1",
            ),
            (
                false,
                Some("via fe80::1 dev eth0 proto ra metric 1024 pref medium"),
                "-6 route add 2001:db8:50::/48 dev yip0 metric 1",
            ),
        ];
        for (v4, learned, want) in cases.into_iter().chain([(
            // A multipath route: its next hops are indented lines that
            // belong to it, not routes of their own.
            true,
            Some("proto dhcp scope link \n\tnexthop via 192.0.2.1 dev eth0 weight 1"),
            "-4 route prepend 10.50.0.0/16 dev yip0",
        )]) {
            let p = if v4 {
                "10.50.0.0/16"
            } else {
                "2001:db8:50::/48"
            };
            let ip = FakeIp::default();
            if let Some(rest) = learned {
                ip.0.lock().unwrap().main.push(row(p, rest));
            }
            assert_eq!(ip.router().add(v4, p), Ok(()), "{want}");
            assert_eq!(ip.0.lock().unwrap().changes, [want]);
        }
    }

    #[test]
    fn routes_go_in_come_back_and_come_out() {
        let ip = FakeIp::default();
        let mut router = ip.router();
        let want = set(&["10.42.0.0/16", "fd00::2/128"]);
        router.apply(&only(&want));
        router.apply(&only(&want));
        assert_eq!(
            ip.0.lock().unwrap().changes,
            [
                "-4 route add 10.42.0.0/16 dev yip0",
                "-6 route add fd00::2/128 dev yip0 metric 1"
            ]
        );
        // Lost with a link flap.
        ip.0.lock().unwrap().main.clear();
        router.apply(&only(&want));
        assert!(ip.has("10.42.0.0/16") && ip.has("fd00::2/128"));
        // A reload took one away.
        router.apply(&only(&set(&["fd00::2/128"])));
        assert!(!ip.has("10.42.0.0/16") && ip.has("fd00::2/128"));
        assert!(router.shared.report.lock().unwrap().refused.is_empty());
    }

    /// At any metric, of any kind: `ip route replace` used to take it over.
    #[test]
    fn an_operators_route_is_neither_replaced_nor_deleted() {
        let theirs = vec![
            row("10.42.0.0/16", "via 192.0.2.9 dev eth1"),
            row("10.43.0.0/16", "via 192.0.2.9 dev eth1 metric 500"),
            // On the tunnel, but not put there by yipd.
            row("10.44.0.0/16", "dev yip0 scope link"),
        ];
        let ip = FakeIp::default();
        ip.0.lock().unwrap().main.clone_from(&theirs);
        let mut router = ip.router();
        let want = set(&[
            "10.42.0.0/16",
            "10.43.0.0/16",
            "10.44.0.0/16",
            "10.45.0.0/16",
        ]);
        router.apply(&only(&want));
        let refused = router.shared.report.lock().unwrap().refused.clone();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(refused[0].0, "10.42.0.0/16");
        assert!(refused[1]
            .1
            .contains("already has one (10.43.0.0/16 via 192.0.2.9 dev eth1 metric 500); traffic to it goes outside the tunnel"));
        assert!(ip.has("10.45.0.0/16"));
        router.apply(&only(&set(&[])));
        assert_eq!(ip.0.lock().unwrap().main, theirs);
        // Once theirs is gone, ours goes in.
        ip.0.lock().unwrap().main.remove(0);
        router.apply(&only(&want));
        assert!(ip.has("10.42.0.0/16"));
        assert_eq!(router.shared.report.lock().unwrap().refused.len(), 1);
    }

    fn row(p: &str, rest: &str) -> (String, String) {
        (p.to_string(), rest.to_string())
    }

    /// Routes supplied by the network do not change what the tunnel carries.
    #[test]
    fn a_route_from_the_network_does_not_keep_ours_out() {
        let theirs = vec![
            row("10.42.0.0/16", "via 192.0.2.9 dev eth1 proto dhcp"),
            row(
                "10.43.0.0/16",
                "via 192.0.2.9 dev eth1 proto dhcp metric 100",
            ),
            row("10.44.0.9", "via 192.0.2.9 dev eth1 proto redirect"),
            row(
                "2001:db8:5::/48",
                "via fe80::1 dev eth1 proto ra metric 100 expires 1797sec pref high",
            ),
        ];
        let ip = FakeIp::default();
        ip.0.lock().unwrap().main.clone_from(&theirs);
        let mut router = ip.router();
        let want = set(&["10.42.0.0/16", "10.43.0.0/16", "2001:db8:5::/48"]);
        router.apply(&only(&want));
        router.apply(&only(&want));
        assert_eq!(
            ip.0.lock().unwrap().changes,
            [
                "-4 route prepend 10.42.0.0/16 dev yip0",
                "-4 route prepend 10.43.0.0/16 dev yip0",
                "-6 route add 2001:db8:5::/48 dev yip0 metric 1",
            ]
        );
        assert!(router.shared.report.lock().unwrap().refused.is_empty());
        router.apply(&only(&set(&[])));
        assert_eq!(ip.0.lock().unwrap().main, theirs, "theirs are still there");
        // One from the operator beside it decides.
        let both = row("10.42.0.0/16", "via 192.0.2.8 dev eth1 metric 50");
        ip.0.lock().unwrap().main.push(both);
        router.apply(&only(&want));
        assert!(!ip.has("10.42.0.0/16") && ip.has("10.43.0.0/16"));
        // Ours could not go in: status says who has the prefix.
        ip.0.lock().unwrap().main.clone_from(&theirs);
        ip.0.lock().unwrap().broken = Some("prepend");
        router.apply(&only(&set(&["10.42.0.0/16"])));
        let why = router.shared.report.lock().unwrap().refused[0].1.clone();
        assert!(
            why.contains("made to fail") && why.contains("outside the tunnel"),
            "{why}"
        );
    }

    #[test]
    fn what_the_network_supplied_is_told_from_the_rest() {
        for l in [
            "10.0.0.0/8 via 192.0.2.1 dev e proto dhcp src 192.0.2.7 metric 100",
            "2001:db8::/48 via fe80::1 dev e proto ra metric 1024 pref medium",
            "10.0.0.9 via 192.0.2.1 dev e proto redirect",
            // An advertised on-link prefix, as the kernel installs it itself.
            "fd00::/8 dev e proto kernel metric 256 expires 1797sec pref medium",
            "fd00::2 dev e proto kernel metric 256 expires 1797sec pref medium",
        ] {
            assert!(is_learned(l), "{l}");
        }
        for l in [
            "10.0.0.0/8 via 192.0.2.1 dev e",
            "10.0.0.0/8 dev dhcp proto static",
            "10.0.0.0/8 dev e proto kernel scope link src 10.0.0.1",
            "10.0.0.0/8 proto bird dev ra",
            // Probably the LAN.
            "2001:db8::/64 dev e proto kernel metric 256 expires 1797sec pref medium",
            // From an address the operator set.
            "fd00::/8 dev e proto kernel metric 256 pref medium",
            "10.0.0.0/8 dev e proto kernel expires 1797sec",
            "fd00::/8 dev e proto static expires 1797sec",
        ] {
            assert!(!is_learned(l), "{l}");
        }
    }

    /// The lifetime counts down: the reason would be a new one at every look.
    #[test]
    fn a_route_that_expires_is_reported_once() {
        let ip = FakeIp::default();
        let mut router = ip.router();
        let mut said = Vec::new();
        for left in ["1797sec", "1767sec"] {
            ip.0.lock().unwrap().main = vec![row(
                "2001:db8:5::/64",
                &format!("dev eth1 proto kernel metric 256 expires {left} pref medium"),
            )];
            router.apply(&only(&set(&["2001:db8:5::/64"])));
            said.push(router.shared.report.lock().unwrap().refused.clone());
        }
        assert_eq!(said[0], said[1]);
        assert!(said[0][0].1.contains("metric 256 pref medium"), "{said:?}");
    }

    #[test]
    fn only_what_is_new_is_logged() {
        let refused = |l: &[(&str, &str)]| -> Refused {
            l.iter()
                .map(|(r, w)| (r.to_string(), w.to_string()))
                .collect()
        };
        let one = Report {
            refused: refused(&[("10.1.0.0/16", "a")]),
            leftover: set(&["0.0.0.0/0"]),
            ..Report::default()
        };
        let first = one.news(&Report::default(), DEV);
        assert_eq!(first.len(), 2, "{first:?}");
        assert_eq!(first[0], "route 10.1.0.0/16 not installed: a");
        assert!(
            first[1].starts_with("warning: 0.0.0.0/0 on yip0"),
            "{first:?}"
        );
        assert!(one.news(&one, DEV).is_empty());
        let two = Report {
            refused: refused(&[("10.1.0.0/16", "a"), ("10.2.0.0/16", "b")]),
            leftover: set(&["::/0"]),
            ..Report::default()
        };
        let then = two.news(&one, DEV);
        assert_eq!(then.len(), 2, "{then:?}");
        assert!(then[0].contains("10.2.0.0/16") && then[1].contains("::/0"));
        assert!(Report::default().news(&two, DEV).is_empty());
    }

    /// An older version's default route on a persistent device: it is not
    /// ours to delete, but status must not say the traffic goes elsewhere.
    #[test]
    fn a_full_tunnel_left_on_the_device_is_noticed() {
        for (rows, left) in [
            (&["default"][..], &["0.0.0.0/0"][..]),
            (&["0.0.0.0/1", "128.0.0.0/1"], &["0.0.0.0/1", "128.0.0.0/1"]),
            (&["203.0.113.9", "10.0.0.0/8"], &[]),
        ] {
            let ip = FakeIp::default();
            let on_dev = rows.iter().map(|p| row(p, "dev yip0 scope link"));
            ip.0.lock().unwrap().main = on_dev.collect();
            let sync = ip.start(Wanted::default(), [REFRESH; 2]);
            assert_eq!(sync.leftover(), set(left));
            assert!(ip.0.lock().unwrap().changes.is_empty());
        }
    }

    #[test]
    fn a_failure_is_reported_and_retried() {
        let ip = FakeIp::default();
        let mut router = ip.router();
        let want = set(&["10.42.0.0/16"]);
        for broken in ["route add", "exact", "dev"] {
            ip.0.lock().unwrap().broken = Some(broken);
            router.apply(&only(&want));
            let refused = router.shared.report.lock().unwrap().refused.clone();
            assert_eq!(
                refused,
                [("10.42.0.0/16".into(), "made to fail".into())],
                "{broken}"
            );
        }
        ip.0.lock().unwrap().broken = None;
        router.apply(&only(&want));
        assert!(ip.has("10.42.0.0/16") && router.shared.report.lock().unwrap().refused.is_empty());
    }

    #[test]
    fn the_thread_installs_first_then_follows_and_refreshes() {
        let ip = FakeIp::default();
        let every = Duration::from_millis(20);
        let sync = ip.start(only(&set(&["10.42.0.0/16"])), [every; 2]);
        assert!(ip.has("10.42.0.0/16"), "in before start returns");
        assert_eq!(sync.set(only(&set(&["10.43.0.0/16"]))), Some(1));
        wait(&|| ip.has("10.43.0.0/16") && !ip.has("10.42.0.0/16"));
        ip.0.lock().unwrap().main.clear();
        wait(&|| ip.has("10.43.0.0/16"));
        ip.0.lock().unwrap().main = vec![("10.43.0.0/16".into(), "dev eth0".into())];
        wait(&|| sync.refused().len() == 1);
    }

    #[test]
    fn ip_says_why_it_failed() {
        // Works without `ip` installed too.
        let e = IpCommand::default().run(&["no-such-object"]).unwrap_err();
        assert!(e.contains("ip"), "{e}");
    }

    #[test]
    fn stale_nft_guard_is_reinstalled_on_port_or_transport_change() {
        let stale = "\
table inet yip_exit {\n\
  chain pre {\n\
    type filter hook prerouting priority -175; policy accept;\n\
    ct mark 0x00790069 meta mark set 0x00790069\n\
    fib daddr type local udp dport 51820 meta mark set 0x00790069\n\
  }\n\
  chain post {\n\
    type filter hook postrouting priority -175; policy accept;\n\
    meta mark 0x00790069 ct mark set 0x00790069\n\
  }\n\
}\n";
        for (listen, expected) in [
            (
                Listen {
                    tcp: true,
                    port: 8443,
                },
                "tcp dport 8443 ",
            ),
            (
                Listen {
                    tcp: false,
                    port: 8443,
                },
                "udp dport 8443 ",
            ),
        ] {
            let ip = FakeIp::ready();
            ip.0.lock().unwrap().nft = Some(stale.to_string());
            let mut router = Router::new(Box::new(ip.clone()), DEV.into(), listen);
            router.apply(&exit());
            let nft = ip.0.lock().unwrap().nft.clone().unwrap_or_default();
            assert!(
                nft.contains(expected),
                "stale guard rules were not reinstalled for {listen:?}: {nft}"
            );
        }
    }

    #[test]
    fn withdraw_acquires_lock_before_deleting_nft_table_when_no_rules_exist() {
        let mut ip = FakeIp::default();
        ip.0.lock().unwrap().locked_by_another = true;
        ip.0.lock().unwrap().nft = Some("table inet yip_exit {}".into());
        let mut sw = Switch::new(DEV.into(), LISTEN);
        let res = sw.withdraw(&mut ip);
        assert!(
            res.is_err(),
            "withdraw must fail when another yipd holds the lock"
        );
        assert!(
            ip.0.lock().unwrap().nft.is_some(),
            "withdraw must not delete yip_exit without acquiring the lock"
        );
    }

    /// Without an exit, a host whose routes never rest costs one look per gap.
    #[test]
    fn events_without_an_exit_are_taken_together() {
        let ip = FakeIp::ready();
        let gap = Duration::from_millis(200);
        let pace = Pace {
            refresh: [REFRESH; 2],
            gap,
        };
        let start = Instant::now();
        let wanted = only(&set(&["10.42.0.0/16"]));
        let sync = RouteSync::start_at_pace(ip.router(), wanted, pace).unwrap();
        wait(&|| ip.0.lock().unwrap().event.is_some());
        let mut event = ip.0.lock().unwrap().event.take().unwrap();
        for _ in 0..100 {
            event();
            std::thread::sleep(Duration::from_millis(5));
        }
        // The last one is looked into as well.
        ip.0.lock().unwrap().main.clear();
        event();
        wait(&|| ip.has("10.42.0.0/16"));
        let most = 2 + start.elapsed().as_millis() / gap.as_millis();
        let looks = ip.0.lock().unwrap().looks as u128;
        assert!((2..=most).contains(&looks), "{looks} looks, at most {most}");
        drop(sync);
    }

    #[test]
    fn watcher_stays_active_for_split_tunnel_routes_and_stops_when_empty() {
        let ip = FakeIp::ready();
        let sync = ip.start(only(&set(&["10.42.0.0/16"])), [REFRESH; 2]);
        assert!(ip.has("10.42.0.0/16"));
        wait(&|| ip.0.lock().unwrap().event.is_some());
        // Pushing a DHCP route inside the split-tunnel subnet triggers immediate
        // coverage via the watcher without waiting for the 30 s REFRESH timer.
        ip.0.lock()
            .unwrap()
            .main
            .push(row("10.42.1.0/24", "via 192.168.7.1 dev eth0 proto dhcp"));
        {
            let mut k = ip.0.lock().unwrap();
            let cb = k.event.as_mut().expect("watcher must be active");
            cb();
        }
        wait(&|| ip.has("10.42.1.0/24"));
        drop(sync);

        // When no routes are managed in State::Off, the watcher is not started.
        let idle_ip = FakeIp::ready();
        let _idle = idle_ip.start(Wanted::default(), [Duration::from_millis(20); 2]);
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            idle_ip.0.lock().unwrap().event.is_none(),
            "watcher should stay off when no routes are managed"
        );
    }

    #[test]
    fn only_one_shard_says_what_require_exit_cannot_do_and_once() {
        let said = |now, before, shard| require_exit_news(now, before, shard).is_some();
        assert!(said(true, false, 0));
        for (now, before, shard) in [(false, false, 0), (true, true, 0), (true, false, 1)] {
            assert!(!said(now, before, shard), "{now} {before} {shard}");
        }
    }

    #[test]
    fn a_change_of_an_exits_state_is_logged_once() {
        let report = |family: &str, state: &str, reason: &str| Report {
            exits: vec![ExitStatus {
                family: family.into(),
                state: state.into(),
                reason: Some(reason.into()),
                ..ExitStatus::default()
            }],
            ..Report::default()
        };
        let was = report("IPv4", "ended", "a");
        assert!(was.news(&was, DEV).is_empty());
        for now in [
            report("IPv6", "ended", "a"),
            report("IPv4", "inactive", "a"),
            report("IPv4", "ended", "b"),
        ] {
            assert_eq!(now.news(&was, DEV).len(), 1, "{:?}", now.exits);
        }
        assert!(now_unix() > 1_700_000_000);
    }

    /// An exit that ended names what ended it, until something else is in the
    /// way of a new one.
    #[test]
    fn an_ended_exit_names_the_reason_that_counts() {
        let rival = json!({"priority": 200, "not": null, "src": "all",
            "fwmark": "0xca6c", "table": "51820"});
        let ip = FakeIp::ready();
        let mut router = ip.router();
        let reason = |router: &Router| {
            let e = router.shared.report.lock().unwrap().exits[0].clone();
            assert_eq!(e.state, "ended");
            e.reason.unwrap()
        };
        router.apply(&exit());
        ip.0.lock().unwrap().more_rules = vec![rival.clone()];
        router.apply(&exit());
        assert!(reason(&router).contains("another full tunnel"));
        router.apply(&no_exit());
        assert!(reason(&router).contains("another full tunnel"));

        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&exit());
        router.apply(&no_exit());
        assert_eq!(reason(&router), "no peer routes this family");
        ip.0.lock().unwrap().more_rules = vec![rival];
        router.apply(&exit());
        assert!(reason(&router).contains("another full tunnel"));
    }

    /// A block that goes in for one family only is not one for the other.
    #[test]
    fn each_family_says_whether_it_is_blocked() {
        let rival = json!({"priority": 200, "not": null, "src": "all",
            "fwmark": "0xca6c", "table": "51820"});
        let ip = FakeIp::ready();
        let mut router = ip.router();
        let want = Wanted {
            require_exit: true,
            ..exit()
        };
        router.apply(&want);
        {
            let mut k = ip.0.lock().unwrap();
            k.more_rules = vec![rival];
            k.rules[0] = false;
            k.broken = Some("rule add pref 30000");
        }
        router.apply(&want);
        assert_eq!(states(&router), ["not-blocked", "blocked"]);
        let exits = router.shared.report.lock().unwrap().exits.clone();
        assert_eq!([&*exits[0].family, &*exits[1].family], ["IPv4", "IPv6"]);
        assert!(exits.iter().all(|e| e.required));
    }

    #[test]
    fn the_mesh_works_on_a_host_that_cannot_be_read() {
        let ip = FakeIp::ready();
        ip.0.lock().unwrap().broken = Some("addr show");
        let mut router = ip.router();
        router.apply(&exit());
        assert!(ip.has("10.42.0.2/32"));
        assert_eq!(ip.ways(["8.8.8.8"]), ["eth0"]);
    }

    #[test]
    fn routes_of_our_own_are_not_reported_as_somebody_elses() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&no_exit());
        assert!(ip.has("10.42.0.2/32"));
        router.apply(&exit());
        let notes = router.shared.report.lock().unwrap().notes.clone();
        assert!(
            !notes.iter().any(|n| n.contains("not added by yipd")),
            "{notes:?}"
        );

        // Somebody else's is, also by the thread's handle.
        let ip = FakeIp::ready();
        let theirs = row("10.7.0.0/16", "dev yip0 proto boot");
        ip.0.lock().unwrap().main.push(theirs);
        let sync = ip.start(exit(), [REFRESH; 2]);
        let named = |n: &String| n.contains("10.7.0.0/16") && n.contains("not added by yipd");
        assert!(sync.notes().iter().any(named), "{:?}", sync.notes());
    }

    /// Nothing can be inside a single address.
    #[test]
    fn the_hosts_routes_are_read_only_for_a_prefix() {
        for (route, looks) in [("10.42.0.2/32", 0), ("10.42.0.0/16", 1)] {
            let ip = FakeIp::ready();
            ip.router().apply(&only(&set(&[route])));
            assert_eq!(ip.0.lock().unwrap().looks, looks, "{route}");
        }
    }

    #[test]
    fn an_exit_needs_an_address_of_its_family_on_our_device() {
        for (only, lacks) in [("10.42.0.5", "no IPv6 address"), ("fd00::5", "no IPv4")] {
            let ip = FakeIp::ready();
            ip.0.lock()
                .unwrap()
                .addrs
                .as_mut()
                .unwrap()
                .retain(|(a, _)| a.to_string() == only);
            let mut router = ip.router();
            router.apply(&exit());
            let why = router.shared.report.lock().unwrap().stopped.clone();
            assert!(why.as_ref().is_some_and(|w| w.contains(lacks)), "{why:?}");
        }
    }

    /// A connected IPv6 socket looks its route up again only when the rules
    /// change.
    #[test]
    fn a_change_of_the_ipv6_table_stirs_its_rules() {
        let ip = FakeIp::ready();
        let mut router = ip.router();
        router.apply(&exit());
        ip.0.lock().unwrap().tables = Default::default();
        ip.0.lock().unwrap().changes.clear();
        router.apply(&exit());
        let changes = ip.0.lock().unwrap().changes.clone();
        let rules: Vec<_> = changes.iter().filter(|c| c.contains(" rule ")).collect();
        assert_eq!(rules.len(), 2, "{rules:?}");
        assert!(rules[0].starts_with("-6 rule add pref 30001 "), "{rules:?}");
        assert!(rules[1].starts_with("-6 rule del pref 30001 "), "{rules:?}");
    }

    /// Not being able to ask about the nftables table is not the same as
    /// there being none.
    #[test]
    fn an_nft_table_that_could_not_be_asked_about_is_asked_about_again() {
        let mut ip = FakeIp::ready();
        ip.0.lock().unwrap().nft = Some("table inet yip_exit {}".into());
        ip.0.lock().unwrap().broken = Some("nft");
        let mut sw = Switch::new(DEV.into(), LISTEN);
        assert_eq!(sw.withdraw(&mut ip), Ok(false));
        ip.0.lock().unwrap().broken = None;
        assert_eq!(sw.withdraw(&mut ip), Ok(false));
        assert!(ip.0.lock().unwrap().nft.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_host_is_read_through_proc() {
        let mut ip = IpCommand::default();
        let on = ip.sysctl("ipv4/ip_forward").unwrap().unwrap();
        assert!(["0", "1"].contains(&on.as_str()), "{on:?}");
        assert_eq!(ip.sysctl("ipv4/no_such_key"), Ok(None));
        assert!(ip.sysctl("ipv4/conf").is_err(), "a directory");
        assert!(ip.set_sysctl("ipv4/no_such_key", "1").is_err());
        assert!(ip.interfaces("ipv4").unwrap().contains(&"lo".to_string()));
        assert_eq!(ip.interfaces("no_such_family"), Ok(vec![]));
        assert!(ip.interfaces("ipv4/ip_forward").is_err(), "a file");
        yip_io::mark_underlay(&-1);
        let why = ip.mark_failure().expect("no socket could be marked");
        assert!(why.contains("os error"), "{why}");
        crate::known::need(crate::known::Role::Relay, "read-through-proc.invalid");
        let known = ip.needed();
        assert!(known.iter().any(|n| n.host == "read-through-proc.invalid"));
        ip.lock = Some(std::fs::File::open("/dev/null").unwrap());
        ip.unlock();
        assert!(ip.lock.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_watcher_runs_until_its_child_ends() {
        // Also without `ip` installed.
        let there = Command::new("ip").arg("-V").output().is_ok();
        let watcher = IpCommand::default().watch(Box::new(|| {}));
        assert_eq!(watcher.is_some(), there);
        let mut watcher = Watcher(Command::new("sleep").arg("60").spawn().unwrap());
        assert!(watcher.is_running());
        watcher.0.kill().unwrap();
        watcher.0.wait().unwrap();
        assert!(!watcher.is_running());

        let watcher = Watcher(Command::new("sleep").arg("60").spawn().unwrap());
        let child = std::path::PathBuf::from(format!("/proc/{}", watcher.0.id()));
        assert!(child.exists());
        drop(watcher);
        assert!(!child.exists(), "it ends with its handle");
    }

    #[test]
    fn a_note_is_logged_once() {
        let noted = Report {
            notes: vec!["a".into()],
            ..Report::default()
        };
        assert_eq!(noted.news(&Report::default(), DEV), ["routes: a"]);
        assert!(noted.news(&noted, DEV).is_empty());
        for no in [
            NoLock::Taken("theirs".into()),
            NoLock::Failed("theirs".into()),
        ] {
            assert_eq!(no.to_string(), "theirs");
        }
    }

    #[test]
    fn an_exit_that_never_was_has_not_ended() {
        let ip = FakeIp::ready();
        ip.0.lock().unwrap().marks_fail = true;
        let mut router = ip.router();
        for _ in 0..2 {
            router.apply(&exit());
            assert_eq!(states(&router), ["inactive", "inactive"]);
        }
    }

    /// Without the lock no exit starts, and nothing says that another yipd
    /// has one.
    #[test]
    fn an_exit_does_not_start_without_the_lock() {
        let ip = FakeIp::ready();
        ip.0.lock().unwrap().broken = Some("lock");
        let mut router = ip.router();
        router.apply(&exit());
        assert_eq!(ip.ways(["8.8.8.8"]), ["eth0"]);
        assert_eq!(states(&router), ["inactive", "inactive"]);
    }

    /// Each of the three things an exit puts in shows by itself that there was
    /// one.
    #[test]
    fn any_part_of_an_exit_is_taken_out() {
        let stray = json!({"priority": 30001, "not": null, "src": "all",
            "fwmark": "0x790069", "table": "31081"});
        for part in ["rule", "stray", "route"] {
            let mut ip = FakeIp::ready();
            {
                let mut k = ip.0.lock().unwrap();
                match part {
                    "rule" => k.rules[0] = true,
                    "stray" => k.more_rules = vec![stray.clone()],
                    _ => k.tables[0]
                        .run("route add 0.0.0.0/0 dev yip0 scope global table 31081")
                        .unwrap(),
                }
            }
            let mut sw = Switch::new(DEV.into(), LISTEN);
            assert_eq!(sw.withdraw(&mut ip), Ok(true), "{part}");
        }
    }

    /// Once nothing is in, a later withdrawal leaves the host alone.
    #[test]
    fn what_is_known_to_be_out_is_not_looked_for_again() {
        let mut ip = FakeIp::ready();
        let mut sw = Switch::new(DEV.into(), LISTEN);
        assert_eq!(sw.withdraw(&mut ip), Ok(false));
        ip.0.lock().unwrap().nft = Some("table inet yip_exit {}".into());
        assert_eq!(sw.withdraw(&mut ip), Ok(false));
        assert!(ip.0.lock().unwrap().nft.is_some());
    }

    /// `ip` calls a table that nothing was ever put in an error.
    #[test]
    fn a_table_that_does_not_exist_is_empty() {
        struct Never(&'static str);
        impl Ip for Never {
            fn run(&mut self, _: &[&str]) -> Result<String, String> {
                Err(self.0.into())
            }
            fn feed(&mut self, _: &str, _: &[&str], _: &str) -> Result<String, String> {
                unreachable!()
            }
            fn sysctl(&mut self, _: &str) -> Result<Option<String>, String> {
                unreachable!()
            }
            fn set_sysctl(&mut self, _: &str, _: &str) -> Result<(), String> {
                unreachable!()
            }
            fn interfaces(&mut self, _: &str) -> Result<Vec<String>, String> {
                unreachable!()
            }
            fn mark_failure(&mut self) -> Option<String> {
                unreachable!()
            }
            fn needed(&mut self) -> Vec<Needed> {
                unreachable!()
            }
            fn lock(&mut self) -> Result<(), NoLock> {
                unreachable!()
            }
            fn unlock(&mut self) {}
            fn watch(&mut self, _: Box<dyn FnMut() + Send>) -> Option<Watcher> {
                None
            }
        }
        let never = &mut Never("Error: ipv4: FIB table does not exist.");
        let t = exit::read_table(never, true, DEV).unwrap();
        assert!(t.held.is_empty());
        assert!(exit::read_table(&mut Never("Permission denied"), true, DEV).is_err());
    }

    #[test]
    fn a_dhcp_route_on_our_own_device_is_not_the_hosts() {
        let ip = FakeIp::ready();
        let own = row("10.42.1.0/24", "via 10.42.0.9 dev yip0 proto dhcp");
        ip.0.lock().unwrap().main.push(own);
        let mut router = ip.router();
        router.apply(&only(&set(&["10.42.0.0/16"])));
        let changes = ip.0.lock().unwrap().changes.clone();
        assert!(!changes.is_empty());
        assert!(
            !changes.iter().any(|c| c.contains("10.42.1.0/24")),
            "{changes:?}"
        );
        // Nor is it reported as one of theirs.
        let notes = router.shared.report.lock().unwrap().notes.clone();
        assert!(
            !notes.iter().any(|n| n.contains("10.42.1.0/24")),
            "{notes:?}"
        );
    }

    #[test]
    fn the_handle_reports_the_split_rules_and_counts_what_is_missing() {
        let ip = FakeIp::ready();
        let mut want = exit();
        want.split = plan::Split::Exclude(set(&["203.0.113.0/24"]));
        let metrics = Arc::new(crate::metrics::MetricsRegistry::default());
        let boxed = Box::new(ip.clone());
        let sync = RouteSync::start(boxed, DEV.into(), LISTEN, want, Arc::clone(&metrics)).unwrap();
        assert_eq!(
            sync.split_status(),
            [(r("203.0.113.0/24"), SplitState::Outside)]
        );
        assert!(Arc::ptr_eq(&sync.shared.metrics, &metrics));
    }
}
