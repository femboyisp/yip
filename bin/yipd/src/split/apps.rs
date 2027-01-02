//! Split-tunnel application rules on Linux (#563): cgroup v2 + nftables
//! `socket cgroupv2` marks + an `ip rule` fwmark table.
//!
//! An app is the cgroup it runs in, never a process name (any process can
//! set its own): a systemd unit (`foo.service`, `foo.scope`, `foo.slice`),
//! whose cgroup systemd reports, or `cgroup:<path>` under the cgroup2 root.
//!
//! The kernel policy, for IPv4 and IPv6:
//! - nft table `inet yip_split`: a `type route hook output` chain marks
//!   packets from sockets in a listed cgroup with [`MARK`]/[`MASK`] (a route
//!   chain reroutes after the mark; a filter chain would not), and a
//!   `postrouting` NAT chain masquerades marked packets, because their
//!   source address was chosen by the unmarked lookup (the tunnel's address
//!   going out the underlay in exclude mode, the underlay's going into the
//!   tunnel in include mode). Conntrack un-NATs replies, so strict
//!   `rp_filter` is fine.
//! - `ip rule` priority [`PRIO`]: `fwmark MARK/MASK lookup TABLE`, and at
//!   `PRIO + 1`: `fwmark MARK/MASK unreachable`. That terminal rule is what
//!   fails closed: a marked packet the table has no route for is refused,
//!   never left to fall through to `main`, where an exit route's `/1`
//!   halves send everything into the tunnel.
//! - table [`TABLE`]: include mode, `default dev <tun>`; exclude mode, the
//!   main table's routes that do not use the tunnel device (the underlay
//!   default and connected routes), copied again at each refresh.
//!
//! Install order: table, rules (the `unreachable` one first), then the nft
//! table in one atomic `nft -f` transaction. Removal runs the other way. A
//! step that fails undoes what this call did and puts the previous policy
//! back, and the caller keeps its previous state.
//!
//! nft resolves a cgroup path to the cgroup's id when the rule is loaded,
//! so a unit restart leaves a rule matching nothing. [`AppKernel::refresh`]
//! (every [`CGROUP_POLL`]) reloads the nft table when an id changes or a
//! missing cgroup appears. Until then (at most one poll) the new cgroup's
//! sockets are not marked: documented as the one gap.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use yip_proto::control::SplitMode;

/// The fwmark bits yipd sets on an app's packets.
pub const MARK: u32 = 0x0597_0000;
/// The bits of the mark yipd owns.
pub const MASK: u32 = 0x0fff_0000;
/// Routing table for marked packets.
pub const TABLE: u32 = 5970;
/// `ip rule` priority of the lookup; the `unreachable` rule is `PRIO + 1`.
pub const PRIO: u32 = 5970;
/// nft table (family `inet`).
pub const NFT_TABLE: &str = "yip_split";
/// How often cgroups are checked for recreation.
pub const CGROUP_POLL: Duration = Duration::from_millis(500);
/// How often the exclude table is copied again from `main`.
pub const UNDERLAY_REFRESH: Duration = Duration::from_secs(5);
/// Most app rules one split config may hold.
pub const MAX_APP_RULES: usize = 64;

/// One app, by the cgroup it runs in.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AppId {
    /// A systemd unit: `foo.service`, `foo.scope` or `foo.slice`.
    Unit(String),
    /// A cgroup path relative to the cgroup2 root.
    Cgroup(String),
}

impl std::fmt::Display for AppId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unit(u) => f.write_str(u),
            Self::Cgroup(p) => write!(f, "cgroup:{p}"),
        }
    }
}

fn cgroup_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':')
}

/// Checks a cgroup path relative to the cgroup2 root.
pub fn check_cgroup_path(p: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("split-tunnel app `cgroup:{p}`: {why}"));
    if p.is_empty() || p.len() > 1024 {
        return bad("the path must be 1-1024 bytes");
    }
    if p.starts_with('/') {
        return bad("the path is relative to the cgroup2 root (no leading `/`)");
    }
    let parts: Vec<&str> = p.split('/').collect();
    if parts.len() > 32 {
        return bad("more than 32 levels");
    }
    for part in parts {
        if part.is_empty() || part == "." || part == ".." {
            return bad("empty, `.` and `..` components are refused");
        }
        if !part.chars().all(cgroup_char) {
            return bad("letters, digits and `-_.@:` only");
        }
    }
    Ok(())
}

/// Parses one `--apps` entry: see the module docs.
pub fn parse_app(s: &str) -> Result<AppId, String> {
    let s = s.trim();
    if let Some(p) = s.strip_prefix("cgroup:") {
        check_cgroup_path(p)?;
        return Ok(AppId::Cgroup(p.to_string()));
    }
    let unit = [".service", ".scope", ".slice"]
        .iter()
        .any(|sfx| s.len() > sfx.len() && s.ends_with(sfx));
    if unit && s.len() <= 255 && s.chars().all(cgroup_char) && !s.starts_with('-') {
        return Ok(AppId::Unit(s.to_string()));
    }
    Err(format!(
        "split-tunnel app `{s}`: apps are identified by systemd unit (`foo.service`, \
         `foo.scope`, `foo.slice`) or `cgroup:<path>`, not by process name (any process \
         can take any name)"
    ))
}

/// Parses every `--apps` entry, refusing duplicates silently and more than
/// [`MAX_APP_RULES`].
pub fn parse_apps(list: &[String]) -> Result<Vec<AppId>, String> {
    if list.len() > MAX_APP_RULES {
        return Err(format!(
            "at most {MAX_APP_RULES} split-tunnel apps (got {})",
            list.len()
        ));
    }
    let mut out: Vec<AppId> = Vec::new();
    for s in list {
        let a = parse_app(s)?;
        if !out.contains(&a) {
            out.push(a);
        }
    }
    Ok(out)
}

fn unsupported_platform(os: &str) -> String {
    format!(
        "split-tunnel app and domain rules need Linux with nftables and iproute2. This host runs {os}"
    )
}

/// Validate both kinds of kernel rules before accepting even a disabled policy.
pub(super) fn check_platform(apps: &[AppId], domains: bool, os: &str) -> Result<(), String> {
    if (apps.is_empty() && !domains) || os == "linux" {
        Ok(())
    } else {
        Err(unsupported_platform(os))
    }
}

/// The policy to put in the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPolicy {
    pub mode: SplitMode,
    pub apps: Vec<AppId>,
    /// App exclusions must leave addresses owned by the mesh on the tunnel.
    pub mesh: Vec<(IpAddr, u8)>,
    /// Exact host addresses from answers released by the DNS stub.
    pub hosts: BTreeSet<IpAddr>,
}

/// The two independently installed routing rules for each IP family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyRule {
    Unreachable,
    Lookup,
}

/// What the kernel policy works with. The real one runs `nft`, `ip` and
/// `systemctl`; tests use a fake.
pub trait AppOps: Send + Sync {
    /// Check routing support and, for app rules only, cgroup v2.
    fn preflight(&mut self, needs_cgroups: bool) -> Result<(), String>;
    /// Release the namespace reservation once all owned objects are gone.
    fn release(&mut self) {}
    /// The cgroup an app runs in, relative to the cgroup2 root; `None`
    /// while it does not exist (a unit not running).
    fn cgroup_of(&mut self, app: &AppId) -> Result<Option<String>, String>;
    /// The cgroup's id (its inode), `None` if it is gone.
    fn cgroup_id(&mut self, path: &str) -> Option<u64>;
    /// `main`'s routes of a family that do not use `device`, as `ip route`
    /// arguments.
    fn underlay_routes(&mut self, v6: bool, device: &str) -> Result<Vec<String>, String>;
    /// Reconcile one family. Record each successful step even on partial failure.
    fn set_table(
        &mut self,
        v6: bool,
        installed: &mut Vec<String>,
        routes: &[String],
    ) -> Result<(), String>;
    /// Empties [`TABLE`] for a family.
    fn flush_table(&mut self, v6: bool) -> Result<(), String>;
    /// Install or remove exactly one rule so rollback sees partial progress.
    fn set_rule(&mut self, v6: bool, rule: PolicyRule, present: bool) -> Result<(), String>;
    /// Loads an nft ruleset in one transaction.
    fn load_nft(&mut self, ruleset: &str) -> Result<(), String>;
    /// Deletes [`NFT_TABLE`]; `Ok` if it is not there.
    fn del_nft(&mut self) -> Result<(), String>;
}

/// The nft ruleset for `mode` marking `cgroups` (paths), replacing any
/// earlier yip_split table in the same transaction.
fn nft_ruleset(policy: &AppPolicy, device: &str, cgroups: &[String]) -> String {
    use std::fmt::Write;
    let mode = policy.mode;
    let keep = !MASK;
    let mut s = String::new();
    let _ = writeln!(s, "add table inet {NFT_TABLE}");
    let _ = writeln!(s, "delete table inet {NFT_TABLE}");
    let _ = writeln!(s, "table inet {NFT_TABLE} {{");
    let _ = writeln!(s, "\tchain split_mark {{");
    let _ = writeln!(
        s,
        "\t\ttype route hook output priority mangle; policy accept;"
    );
    // yipd marks its own underlay sockets before routing. Never route
    // its carriers back through the tunnel, even in a listed parent slice.
    let _ = writeln!(s, "\t\tmeta mark {} return", yip_io::UNDERLAY_MARK);
    // Leave local resolvers reachable. An excluded app must never divert
    // traffic to a mesh peer through the physical network.
    let _ = writeln!(s, "\t\toifname \"lo\" return");
    if mode == SplitMode::Exclude {
        for (net, prefix) in &policy.mesh {
            let family = if net.is_ipv4() { "ip" } else { "ip6" };
            let _ = writeln!(s, "\t\t{family} daddr {net}/{prefix} return");
        }
    }
    let mark = format!("meta mark set meta mark and {keep:#010x} or {MARK:#010x} ct mark set ct mark and {keep:#010x} or {MARK:#010x}");
    for p in cgroups {
        let level = p.split('/').count();
        let _ = writeln!(s, "\t\tsocket cgroupv2 level {level} \"{p}\" {mark}");
    }
    // One nft transaction installs the two address sets together. Both
    // destinations and cgroups use the same lookup and terminal rule.
    for (family, v4) in [("ip", true), ("ip6", false)] {
        let addrs = policy
            .hosts
            .iter()
            .filter(|ip| ip.is_ipv4() == v4)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if !addrs.is_empty() {
            let _ = writeln!(s, "\t\t{family} daddr {{ {} }} {mark}", addrs.join(", "));
        }
    }
    let _ = writeln!(s, "\t}}");
    // Replies carry the connection's mark, so a strict reverse-path check
    // (with `src_valid_mark`) looks them up in the app table too.
    let _ = writeln!(s, "\tchain split_restore {{");
    let _ = writeln!(
        s,
        "\t\ttype filter hook prerouting priority mangle; policy accept;"
    );
    let _ = writeln!(
        s,
        "\t\tct mark and {MASK:#010x} == {MARK:#010x} meta mark set meta mark and {keep:#010x} or {MARK:#010x}"
    );
    let _ = writeln!(s, "\t}}");
    // Even if another rule or host route beats the dedicated lookup,
    // a marked packet must not leave over the opposite interface.
    let wrong = match mode {
        SplitMode::Exclude => "==",
        SplitMode::Include => "!=",
    };
    let _ = writeln!(s, "\tchain split_guard {{");
    let _ = writeln!(
        s,
        "\t\ttype filter hook postrouting priority filter; policy accept;"
    );
    let _ = writeln!(
        s,
        "\t\tmeta mark and {MASK:#010x} == {MARK:#010x} oifname {wrong} \"{device}\" drop"
    );
    let _ = writeln!(s, "\t}}");
    let _ = writeln!(s, "\tchain split_nat {{");
    let _ = writeln!(
        s,
        "\t\ttype nat hook postrouting priority srcnat; policy accept;"
    );
    let op = match mode {
        SplitMode::Exclude => "!=",
        SplitMode::Include => "==",
    };
    let _ = writeln!(
        s,
        "\t\tmeta mark and {MASK:#010x} == {MARK:#010x} oifname {op} \"{device}\" masquerade"
    );
    let _ = writeln!(s, "\t}}");
    let _ = writeln!(s, "}}");
    s
}

/// [`TABLE`]'s routes of a family.
fn table_routes(
    ops: &mut dyn AppOps,
    mode: SplitMode,
    v6: bool,
    device: &str,
) -> Result<Vec<String>, String> {
    match mode {
        SplitMode::Include => Ok(vec![format!("default dev {device}")]),
        SplitMode::Exclude => ops.underlay_routes(v6, device),
    }
}

/// What yipd has in the kernel, step by step: each field changes only when
/// its step succeeded, so after a failure it still says what is there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct KState {
    /// [`TABLE`]'s routes, IPv4 then IPv6 (`None`: not yipd's yet).
    table: [Option<Vec<String>>; 2],
    /// Keep these separate. Either system command can fail independently.
    lookup: [bool; 2],
    unreachable: [bool; 2],
    /// The loaded nft ruleset: its mode and the (path, id) it marks.
    nft: Option<(SplitMode, Vec<(String, u64)>)>,
    mesh: Vec<(IpAddr, u8)>,
    hosts: BTreeSet<IpAddr>,
}

/// The app policy yipd keeps in the kernel.
///
/// A change goes table, rules, nft. nft loads in one transaction, so a
/// failed load leaves the previous ruleset; the rules are the same for both
/// modes and stay. Underlay refresh updates routes in place. A mode switch
/// empties both families before changing the marks. The terminal rule blocks
/// a lookup with no matching route. On a failed change the previous policy
/// is put back.
#[derive(Debug)]
pub struct AppKernel {
    device: String,
    /// The policy in force (the one the caller's state lists).
    policy: Option<AppPolicy>,
    k: KState,
    /// Apps whose cgroup does not exist (yet), for status.
    waiting: Vec<AppId>,
}

impl AppKernel {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            policy: None,
            k: KState::default(),
            waiting: Vec::new(),
        }
    }

    pub fn is_installed(&self) -> bool {
        self.policy.is_some()
    }

    /// Apps whose cgroup was missing at the last pass.
    pub fn waiting(&self) -> &[AppId] {
        &self.waiting
    }

    /// The marked cgroups and their ids.
    pub fn marked(&self) -> Vec<(String, u64)> {
        self.k
            .nft
            .as_ref()
            .map(|(_, c)| c.clone())
            .unwrap_or_default()
    }

    fn resolve(
        &mut self,
        ops: &mut dyn AppOps,
        apps: &[AppId],
    ) -> Result<Vec<(String, u64)>, String> {
        let mut out = Vec::new();
        self.waiting.clear();
        for a in apps {
            match ops.cgroup_of(a)? {
                Some(p) => match ops.cgroup_id(&p) {
                    Some(id) => {
                        if !out.iter().any(|(q, _)| q == &p) {
                            out.push((p, id));
                        }
                    }
                    None => self.waiting.push(a.clone()),
                },
                None => self.waiting.push(a.clone()),
            }
        }
        Ok(out)
    }

    /// Update changed routes without disrupting unrelated active routes.
    fn put_table(
        &mut self,
        ops: &mut dyn AppOps,
        v6: bool,
        routes: Vec<String>,
    ) -> Result<(), String> {
        let f = usize::from(v6);
        if self.k.table[f].as_ref() == Some(&routes) {
            return Ok(());
        }
        let installed = self.k.table[f].get_or_insert_with(Vec::new);
        ops.set_table(v6, installed, &routes)
    }

    /// Brings the kernel to `policy`, each step only if needed. `underlay`
    /// re-reads `main` for an exclude table.
    ///
    /// The table never holds one mode's routes while the other mode's
    /// ruleset is loaded: on a mode switch it is emptied first (marked
    /// packets are blocked meanwhile), then the ruleset is loaded, then the
    /// table filled. On a first install the table and rules go in before
    /// nft, so nothing is marked before its route is there.
    fn converge(
        &mut self,
        ops: &mut dyn AppOps,
        policy: &AppPolicy,
        underlay: bool,
    ) -> Result<(), String> {
        let cgroups = self.resolve(ops, &policy.apps)?;
        let dev = self.device.clone();
        let loaded_mode = self.k.nft.as_ref().map(|(m, _)| *m);
        if loaded_mode.is_some_and(|m| m != policy.mode) {
            for v6 in [false, true] {
                ops.flush_table(v6)?;
                self.k.table[usize::from(v6)] = Some(Vec::new());
            }
        }
        if loaded_mode.is_none() {
            self.fill_tables(ops, policy.mode, underlay)?;
        }
        for v6 in [false, true] {
            let f = usize::from(v6);
            if !self.k.unreachable[f] {
                ops.set_rule(v6, PolicyRule::Unreachable, true)?;
                self.k.unreachable[f] = true;
            }
            if !self.k.lookup[f] {
                ops.set_rule(v6, PolicyRule::Lookup, true)?;
                self.k.lookup[f] = true;
            }
        }
        let want = Some((policy.mode, cgroups));
        if self.k.nft != want || self.k.hosts != policy.hosts || self.k.mesh != policy.mesh {
            let paths: Vec<String> = want
                .as_ref()
                .map(|(_, c)| c.iter().map(|(p, _)| p.clone()).collect())
                .unwrap_or_default();
            ops.load_nft(&nft_ruleset(policy, &dev, &paths))?;
            self.k.mesh.clone_from(&policy.mesh);
            self.k.hosts.clone_from(&policy.hosts);
            self.k.nft = want;
        }
        if loaded_mode.is_some() {
            self.fill_tables(ops, policy.mode, underlay)?;
        }
        Ok(())
    }

    /// Fills both tables for `mode` where needed: include always (it is
    /// cheap), exclude when `underlay` asks or a table is empty.
    fn fill_tables(
        &mut self,
        ops: &mut dyn AppOps,
        mode: SplitMode,
        underlay: bool,
    ) -> Result<(), String> {
        let dev = self.device.clone();
        for v6 in [false, true] {
            let empty = self.k.table[usize::from(v6)]
                .as_ref()
                .is_none_or(Vec::is_empty);
            if mode == SplitMode::Include || underlay || empty {
                let routes = table_routes(ops, mode, v6, &dev)?;
                self.put_table(ops, v6, routes)?;
            }
        }
        Ok(())
    }

    /// Stop marking before removing either terminal rule. If nft
    /// refuses the transaction, leave all existing routes in place.
    fn teardown(&mut self, ops: &mut dyn AppOps) -> Result<(), String> {
        if self.k.nft.is_some() {
            ops.del_nft()?;
            self.k.nft = None;
            self.k.mesh.clear();
            self.k.hosts.clear();
        }
        for v6 in [false, true] {
            let f = usize::from(v6);
            if self.k.lookup[f] {
                ops.set_rule(v6, PolicyRule::Lookup, false)?;
                self.k.lookup[f] = false;
            }
            if self.k.unreachable[f] {
                ops.set_rule(v6, PolicyRule::Unreachable, false)?;
                self.k.unreachable[f] = false;
            }
        }
        for v6 in [false, true] {
            let table = &mut self.k.table[usize::from(v6)];
            if table.is_some() {
                ops.flush_table(v6)?;
                *table = None;
            }
        }
        ops.release();
        Ok(())
    }

    /// Puts `desired` in the kernel (`None`: takes the policy out). On an
    /// error the previous policy is put back (or everything taken out if
    /// there was none) and the error returned: the caller keeps its
    /// previous state.
    pub fn apply(
        &mut self,
        ops: &mut dyn AppOps,
        desired: Option<&AppPolicy>,
    ) -> Result<(), String> {
        let Some(policy) = desired else {
            if let Err(e) = self.teardown(ops) {
                if let Some(old) = self.policy.clone() {
                    self.converge(ops, &old, true)
                        .map_err(|why| format!("{e}; restore failed: {why}"))?;
                }
                return Err(e);
            }
            self.policy = None;
            self.waiting.clear();
            return Ok(());
        };
        if let Some(previous) = self.policy.as_ref() {
            if previous == policy {
                return self.refresh(ops, true);
            }
            // Avoid systemctl and route lookups on a DNS host update.
            // If a marked unit disappeared since the last poll, nft cannot
            // resolve its cached path. Retry just the nft transaction with
            // fresh cgroups, keeping the installed policy on any error.
            if previous.mode == policy.mode && previous.apps == policy.apps && self.k.nft.is_some()
            {
                let paths: Vec<_> = self.marked().into_iter().map(|(p, _)| p).collect();
                if let Err(error) = ops.load_nft(&nft_ruleset(policy, &self.device, &paths)) {
                    if paths.is_empty() {
                        return Err(error);
                    }
                    let prev_waiting = self.waiting.clone();
                    let cgroups = match self.resolve(ops, &policy.apps) {
                        Ok(c) => c,
                        Err(e) => {
                            self.waiting = prev_waiting;
                            return Err(e);
                        }
                    };
                    if self.k.nft.as_ref().is_some_and(|(_, old)| *old == cgroups) {
                        self.waiting = prev_waiting;
                        return Err(error);
                    }
                    let fresh: Vec<_> = cgroups.iter().map(|(path, _)| path.clone()).collect();
                    if let Err(e) = ops.load_nft(&nft_ruleset(policy, &self.device, &fresh)) {
                        self.waiting = prev_waiting;
                        return Err(e);
                    }
                    self.k.nft = Some((policy.mode, cgroups));
                }
                self.k.mesh.clone_from(&policy.mesh);
                self.k.hosts.clone_from(&policy.hosts);
                self.policy = Some(policy.clone());
                return Ok(());
            }
        }
        if self.device.is_empty()
            || self.device.len() > 15
            || !self
                .device
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        {
            return Err("split routes need a simple tunnel interface name".into());
        }
        ops.preflight(!policy.apps.is_empty())?;
        let r = self.converge(ops, policy, true);
        let Err(e) = r else {
            self.policy = Some(policy.clone());
            return Ok(());
        };
        match self.policy.clone() {
            Some(prev) => {
                if let Err(e2) = self.converge(ops, &prev, true) {
                    return Err(format!(
                        "{e}; the previous app policy did not all go back in ({e2}): its \
                         traffic is blocked until it does"
                    ));
                }
            }
            None => {
                let _ = self.teardown(ops);
            }
        }
        Err(e)
    }

    /// Reloads the nft table if a cgroup was recreated or appeared, and
    /// (with `underlay`) copies the exclude table again if `main` changed.
    /// Also retries any step a failure left undone.
    pub fn refresh(&mut self, ops: &mut dyn AppOps, underlay: bool) -> Result<(), String> {
        match self.policy.clone() {
            Some(p) => self.converge(ops, &p, underlay),
            None => Ok(()),
        }
    }
}

/// Handle to the thread keeping the app policy in the kernel
/// (`yipd-split-apps`). [`apply`](Self::apply) waits for the result; the
/// thread polls cgroups every [`CGROUP_POLL`]. Dropping it takes the policy
/// out and waits for that.
pub struct AppSync {
    tx: Option<std::sync::mpsc::Sender<Msg>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Tests: apply in the caller.
    inline: Option<std::sync::Mutex<(Box<dyn AppOps>, AppKernel)>>,
}

enum Msg {
    Apply(
        Option<AppPolicy>,
        std::sync::mpsc::Sender<Result<(), String>>,
    ),
    Waiting(std::sync::mpsc::Sender<Vec<AppId>>),
}

impl std::fmt::Debug for AppSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppSync")
    }
}

/// Reset a poll deadline only when it fires. A delayed worker catches up
/// once, without replaying every missed poll.
fn poll_due(last: &mut Instant, now: Instant, interval: Duration) -> bool {
    if now.duration_since(*last) < interval {
        return false;
    }
    *last = now;
    true
}

impl AppSync {
    pub fn spawn(mut ops: Box<dyn AppOps>, device: String) -> Result<Self, String> {
        let (tx, rx) = std::sync::mpsc::channel::<Msg>();
        let thread = std::thread::Builder::new()
            .name("yipd-split-apps".into())
            .spawn(move || {
                let mut k = AppKernel::new(device);
                let mut poll = Instant::now();
                let mut last_underlay = poll;
                loop {
                    match rx.recv_timeout(CGROUP_POLL.saturating_sub(poll.elapsed())) {
                        Ok(Msg::Apply(p, reply)) => {
                            let _ = reply.send(k.apply(ops.as_mut(), p.as_ref()));
                        }
                        Ok(Msg::Waiting(reply)) => {
                            let _ = reply.send(k.waiting().to_vec());
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    let now = Instant::now();
                    if poll_due(&mut poll, now, CGROUP_POLL) {
                        let underlay = poll_due(&mut last_underlay, now, UNDERLAY_REFRESH);
                        if let Err(e) = k.refresh(ops.as_mut(), underlay) {
                            eprintln!("yipd: split-tunnel app policy refresh: {e}");
                        }
                    }
                }
                if k.is_installed() {
                    if let Err(e) = k.apply(ops.as_mut(), None) {
                        eprintln!("yipd: removing the split-tunnel app policy: {e}");
                    }
                }
            })
            .map_err(|e| format!("cannot start the split-tunnel app thread: {e}"))?;
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
            inline: None,
        })
    }

    /// Tests: applies in the caller; [`refresh`](Self::refresh) runs a poll.
    pub fn inline(ops: Box<dyn AppOps>, device: &str) -> Self {
        Self {
            tx: None,
            thread: None,
            inline: Some(std::sync::Mutex::new((ops, AppKernel::new(device)))),
        }
    }

    /// Puts `policy` in the kernel (`None` takes it out) and waits.
    pub fn apply(&self, policy: Option<AppPolicy>) -> Result<(), String> {
        if let Some(m) = &self.inline {
            let mut g = m
                .lock()
                .map_err(|_| "app policy lock poisoned".to_string())?;
            let (ops, k) = &mut *g;
            return k.apply(ops.as_mut(), policy.as_ref());
        }
        let (rtx, rrx) = std::sync::mpsc::channel();
        self.tx
            .as_ref()
            .ok_or("the split-tunnel app thread is gone")?
            .send(Msg::Apply(policy, rtx))
            .map_err(|_| "the split-tunnel app thread is gone".to_string())?;
        // Never return an error while the worker could still install this
        // policy. The system commands enforce their own deadlines.
        rrx.recv()
            .map_err(|_| "the split-tunnel app thread stopped".to_string())?
    }

    /// Apps whose cgroup does not exist yet.
    pub fn waiting(&self) -> Vec<AppId> {
        if let Some(m) = &self.inline {
            return m.lock().map(|g| g.1.waiting().to_vec()).unwrap_or_default();
        }
        let (rtx, rrx) = std::sync::mpsc::channel();
        if let Some(tx) = &self.tx {
            if tx.send(Msg::Waiting(rtx)).is_ok() {
                return rrx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
            }
        }
        Vec::new()
    }

    /// Tests: one poll of an inline handle.
    pub fn refresh(&self, underlay: bool) -> Result<(), String> {
        match &self.inline {
            Some(m) => {
                let mut g = m
                    .lock()
                    .map_err(|_| "app policy lock poisoned".to_string())?;
                let (ops, k) = &mut *g;
                k.refresh(ops.as_mut(), underlay)
            }
            None => Ok(()),
        }
    }
}

impl Drop for AppSync {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(m) = self.inline.take() {
            if let Ok((mut ops, mut k)) = m.into_inner() {
                if k.is_installed() {
                    let _ = k.apply(ops.as_mut(), None);
                }
            }
        }
    }
}

// Keep Linux command execution separate from command construction. This
// also lets tests verify the exact policy without touching a live network.
#[cfg(target_os = "linux")]
type CommandRunner = dyn Fn(&str, &[&str], Option<&str>) -> Result<String, String> + Send + Sync;

/// The real [`AppOps`]: `nft`, `ip` and `systemctl`.
#[cfg(target_os = "linux")]
pub struct SysAppOps {
    pub cgroup_root: std::path::PathBuf,
    lock: Option<std::fs::File>,
    lock_dir: std::path::PathBuf,
    valid_mark: std::path::PathBuf,
    command: Box<CommandRunner>,
}

#[cfg(target_os = "linux")]
impl Default for SysAppOps {
    fn default() -> Self {
        Self {
            cgroup_root: "/sys/fs/cgroup".into(),
            lock: None,
            lock_dir: "/run/yipd".into(),
            valid_mark: "/proc/sys/net/ipv4/conf/all/src_valid_mark".into(),
            command: Box::new(run),
        }
    }
}

#[cfg(target_os = "linux")]
fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    use crate::dns::os::{OsDnsOps, RealOsDnsOps};
    let out = RealOsDnsOps
        .run_command(cmd, args, stdin, Duration::from_secs(3))
        .map_err(|e| format!("cannot run {cmd}: {e}"))?;
    if out.success {
        Ok(out.stdout)
    } else {
        Err(format!(
            "{cmd} {} failed: {}",
            args.join(" "),
            out.stderr.trim()
        ))
    }
}

/// Turns one line of `ip -o route show` into `ip route add` arguments: flags
/// `ip route add` does not take are dropped. `None` for a route that uses
/// `device` or that is not a unicast route.
pub fn underlay_route_args(line: &str, device: &str) -> Option<String> {
    let mut toks = line.split_whitespace().filter(|t| *t != "\\").peekable();
    let first = *toks.peek()?;
    if matches!(
        first,
        "unreachable"
            | "blackhole"
            | "prohibit"
            | "throw"
            | "local"
            | "broadcast"
            | "multicast"
            | "anycast"
            | "nat"
    ) {
        return None;
    }
    let mut out = Vec::new();
    let mut has_dev = false;
    while let Some(t) = toks.next() {
        match t {
            "linkdown" | "dead" | "offload" | "trap" | "offload_failed" | "rt_offload"
            | "rt_trap" | "rt_offload_failed" | "pervasive" | "notify" | "cache" => {}
            "expires" => {
                toks.next()?;
            }
            "dev" => {
                let d = toks.next()?;
                if d == device {
                    return None;
                }
                has_dev = true;
                out.push(t);
                out.push(d);
            }
            // A multipath route: copied only as its first hop's line would
            // be ambiguous; skip it (the default stays unreachable rather
            // than half-copied).
            "nexthop" => return None,
            _ => out.push(t),
        }
    }
    has_dev.then(|| out.join(" "))
}

/// Routes with these same selectors compete for one slot in the split
/// table. Keep the first underlay route in kernel order for each slot.
#[cfg(target_os = "linux")]
fn route_key(route: &str) -> (&str, &str, &str, &str) {
    let mut fields = route.split_whitespace();
    let prefix = fields.next().unwrap_or_default();
    let (mut source, mut tos, mut metric) = ("", "", "0");
    while let Some(field) = fields.next() {
        match field {
            "from" => source = fields.next().unwrap_or_default(),
            "tos" => tos = fields.next().unwrap_or_default(),
            "metric" => metric = fields.next().unwrap_or_default(),
            _ => {}
        }
    }
    (prefix, source, tos, metric)
}

#[cfg(target_os = "linux")]
impl SysAppOps {
    fn fam(v6: bool) -> &'static str {
        if v6 {
            "-6"
        } else {
            "-4"
        }
    }
}

#[cfg(target_os = "linux")]
impl AppOps for SysAppOps {
    fn preflight(&mut self, needs_cgroups: bool) -> Result<(), String> {
        if needs_cgroups && !self.cgroup_root.join("cgroup.controllers").exists() {
            return Err(format!(
                "split-tunnel app rules need cgroup v2 mounted at {}",
                self.cgroup_root.display()
            ));
        }
        if self.lock.is_some() {
            return Ok(());
        }
        use std::os::unix::fs::MetadataExt;
        let ns = std::fs::metadata("/proc/thread-self/ns/net")
            .map_err(|e| e.to_string())?
            .ino();
        let path = self.lock_dir.join(format!("split-{ns}.lock"));
        let lock = crate::ctrl_routes::take_lock(&path)
            .map_err(|e| e.to_string())?
            .ok_or("another yipd owns split routing in this network namespace")?;
        let tables = (self.command)("nft", &["list", "tables"], None)
            .map_err(|e| format!("split-tunnel rules need nftables: {e}"))?;
        if tables
            .lines()
            .any(|line| line.trim() == format!("table inet {NFT_TABLE}"))
        {
            return Err(format!("nft table inet {NFT_TABLE} is already in use"));
        }
        for family in ["-4", "-6"] {
            let rules = (self.command)("ip", &[family, "-o", "rule", "show"], None)?;
            if let Some(reason) = occupied_rule(&rules) {
                return Err(reason);
            }
            match (self.command)(
                "ip",
                &[family, "route", "show", "table", &TABLE.to_string()],
                None,
            ) {
                Ok(routes) if routes.trim().is_empty() => {}
                Err(e) if e.contains("does not exist") => {}
                Err(e) => return Err(e),
                Ok(_) => return Err(format!("routing table {TABLE} is already in use")),
            }
        }
        self.lock = Some(lock);
        Ok(())
    }

    fn release(&mut self) {
        self.lock = None;
    }

    fn cgroup_of(&mut self, app: &AppId) -> Result<Option<String>, String> {
        let path = match app {
            AppId::Cgroup(p) => p.clone(),
            AppId::Unit(u) => {
                let out = (self.command)(
                    "systemctl",
                    &["show", "--property=ControlGroup", "--value", "--", u],
                    None,
                )?;
                let p = out.trim().trim_start_matches('/').to_string();
                if p.is_empty() {
                    return Ok(None);
                }
                p
            }
        };
        check_cgroup_path(&path)?;
        Ok(self.cgroup_root.join(&path).is_dir().then_some(path))
    }

    fn cgroup_id(&mut self, path: &str) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(self.cgroup_root.join(path))
            .ok()
            .map(|m| m.ino())
    }

    fn underlay_routes(&mut self, v6: bool, device: &str) -> Result<Vec<String>, String> {
        let out = (self.command)(
            "ip",
            &[Self::fam(v6), "-o", "route", "show", "table", "main"],
            None,
        )?;
        let mut unique = BTreeSet::new();
        Ok(out
            .lines()
            .filter_map(|line| underlay_route_args(line, device).map(|route| (line, route)))
            .filter(|(line, _)| unique.insert(route_key(line)))
            .map(|(_, route)| route)
            .collect())
    }

    fn set_table(
        &mut self,
        v6: bool,
        installed: &mut Vec<String>,
        routes: &[String],
    ) -> Result<(), String> {
        let table = TABLE.to_string();
        let change = |verb: &str, route: &str| {
            let mut args = vec![Self::fam(v6), "route", verb];
            args.extend(route.split_whitespace());
            args.extend(["table", table.as_str()]);
            (self.command)("ip", &args, None)
        };
        // Replace changed destinations before retiring old ones. An error
        // leaves unrelated routes in place. Remember each successful update
        // so a retry can also remove a route that has since disappeared.
        let snapshot = installed.clone();
        let slots: std::collections::BTreeMap<_, _> = snapshot
            .iter()
            .enumerate()
            .map(|(i, route)| (route_key(route), i))
            .collect();
        let mut failure = None;
        for route in routes {
            let slot = slots.get(&route_key(route)).copied();
            if slot.is_some_and(|i| &installed[i] == route) {
                continue;
            }
            if let Err(error) = change("replace", route) {
                failure.get_or_insert(error);
                continue;
            }
            if let Some(i) = slot {
                installed[i].clone_from(route);
            } else {
                installed.push(route.clone());
            }
        }
        let keep: BTreeSet<_> = routes.iter().map(|r| route_key(r)).collect();
        for i in (0..installed.len()).rev() {
            if !keep.contains(&route_key(&installed[i])) {
                if let Err(e) = change("del", &installed[i]) {
                    // An interface disappearing also removes its routes.
                    if !e.contains("No such process") && !e.contains("Cannot find device") {
                        failure.get_or_insert(e);
                        continue;
                    }
                }
                installed.swap_remove(i);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        *installed = routes.to_vec();
        Ok(())
    }

    fn flush_table(&mut self, v6: bool) -> Result<(), String> {
        let table = TABLE.to_string();
        match (self.command)(
            "ip",
            &[Self::fam(v6), "route", "flush", "table", &table],
            None,
        ) {
            Ok(_) => Ok(()),
            // An empty table: nothing to flush.
            Err(e) if e.contains("FIB table does not exist") => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn set_rule(&mut self, v6: bool, rule: PolicyRule, present: bool) -> Result<(), String> {
        if present && !v6 && rule == PolicyRule::Unreachable {
            // Restore connection marks for the IPv4 reverse-path check.
            std::fs::write(&self.valid_mark, "1")
                .map_err(|e| format!("cannot set net.ipv4.conf.all.src_valid_mark: {e}"))?;
        }
        let fw = format!("{MARK:#x}/{MASK:#x}");
        let priority = match rule {
            PolicyRule::Lookup => PRIO,
            PolicyRule::Unreachable => PRIO + 1,
        }
        .to_string();
        let table = TABLE.to_string();
        let action = if present { "add" } else { "del" };
        // Always identify the exact rule on removal, including its mark.
        let mut args = vec![
            Self::fam(v6),
            "rule",
            action,
            "priority",
            &priority,
            "fwmark",
            &fw,
        ];
        match rule {
            PolicyRule::Lookup => args.extend(["lookup", &table]),
            PolicyRule::Unreachable => args.push("unreachable"),
        }
        match (self.command)("ip", &args, None) {
            Ok(_) => Ok(()),
            Err(e) if !present && (e.contains("No such file") || e.contains("not exist")) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn load_nft(&mut self, ruleset: &str) -> Result<(), String> {
        (self.command)("nft", &["-f", "-"], Some(ruleset)).map(|_| ())
    }

    fn del_nft(&mut self) -> Result<(), String> {
        match (self.command)("nft", &["delete", "table", "inet", NFT_TABLE], None) {
            Ok(_) => Ok(()),
            Err(e) if e.contains("No such file") => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Refuse priorities and table numbers already in use before any flush.
#[cfg(any(target_os = "linux", test))]
fn occupied_rule(rules: &str) -> Option<String> {
    let table = TABLE.to_string();
    for line in rules.lines() {
        let mut fields = line.split_whitespace();
        let priority = fields
            .next()
            .and_then(|v| v.trim_end_matches(':').parse::<u32>().ok());
        if priority.is_some_and(|p| p == PRIO || p == PRIO + 1)
            || fields
                .skip_while(|v| *v != "lookup")
                .nth(1)
                .is_some_and(|t| t == table)
        {
            return Some(format!("split routing conflicts with existing rule {line}"));
        }
    }
    None
}

/// The real ops for this platform, or why there are none.
pub fn system_app_ops() -> Result<Box<dyn AppOps>, String> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(SysAppOps::default()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(unsupported_platform(std::env::consts::OS))
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// A kernel model for app rules: cgroups with ids, the tables, the
    /// rules, the loaded nft ruleset, and a step to fail.
    #[derive(Debug, Default)]
    pub struct FakeKernel {
        /// cgroup path -> id.
        pub cgroups: BTreeMap<String, u64>,
        /// unit -> cgroup path.
        pub units: BTreeMap<String, String>,
        /// main's non-tunnel routes per family.
        pub main: [Vec<String>; 2],
        pub table: [Vec<String>; 2],
        pub rules: [bool; 2],
        pub terminal: [bool; 2],
        /// Cgroup ids the loaded nft ruleset marks (resolved at load).
        pub nft_marks: Option<Vec<u64>>,
        pub nft_text: String,
        pub nft_mode: Option<SplitMode>,
        pub fail: Option<&'static str>,
        pub no_cgroup2: bool,
        pub log: Vec<String>,
    }

    #[derive(Clone, Default)]
    pub struct FakeOps(pub Arc<Mutex<FakeKernel>>);

    impl FakeOps {
        fn step(
            &self,
            name: &'static str,
        ) -> Result<std::sync::MutexGuard<'_, FakeKernel>, String> {
            let mut k = self.0.lock().unwrap();
            k.log.push(name.into());
            if k.fail == Some(name) {
                return Err(format!("injected {name} failure"));
            }
            Ok(k)
        }
    }

    impl AppOps for FakeOps {
        fn preflight(&mut self, needs_cgroups: bool) -> Result<(), String> {
            let k = self.step("preflight")?;
            if needs_cgroups && k.no_cgroup2 {
                return Err("split-tunnel app rules need cgroup v2".into());
            }
            Ok(())
        }
        fn cgroup_of(&mut self, app: &AppId) -> Result<Option<String>, String> {
            let k = self.0.lock().unwrap();
            let p = match app {
                AppId::Cgroup(p) => p.clone(),
                AppId::Unit(u) => match k.units.get(u) {
                    Some(p) => p.clone(),
                    None => return Ok(None),
                },
            };
            Ok(k.cgroups.contains_key(&p).then_some(p))
        }
        fn cgroup_id(&mut self, path: &str) -> Option<u64> {
            self.0.lock().unwrap().cgroups.get(path).copied()
        }
        fn underlay_routes(&mut self, v6: bool, _device: &str) -> Result<Vec<String>, String> {
            let k = self.step("underlay")?;
            Ok(k.main[usize::from(v6)].clone())
        }
        fn set_table(
            &mut self,
            v6: bool,
            installed: &mut Vec<String>,
            routes: &[String],
        ) -> Result<(), String> {
            let mut k = self.step(if v6 { "table6" } else { "table4" })?;
            k.table[usize::from(v6)] = routes.to_vec();
            installed.clone_from(&k.table[usize::from(v6)]);
            Ok(())
        }
        fn flush_table(&mut self, v6: bool) -> Result<(), String> {
            let mut k = self.step("flush")?;
            k.table[usize::from(v6)].clear();
            Ok(())
        }
        fn set_rule(&mut self, v6: bool, rule: PolicyRule, present: bool) -> Result<(), String> {
            let name = match (rule, present, v6) {
                (PolicyRule::Unreachable, true, false) => "block4",
                (PolicyRule::Unreachable, true, true) => "block6",
                (PolicyRule::Lookup, true, false) => "rules4",
                (PolicyRule::Lookup, true, true) => "rules6",
                (PolicyRule::Lookup, false, _) => "delrules",
                (PolicyRule::Unreachable, false, false) => "delblock4",
                (PolicyRule::Unreachable, false, true) => "delblock6",
            };
            let mut k = self.step(name)?;
            let current = match rule {
                PolicyRule::Unreachable => &mut k.terminal,
                PolicyRule::Lookup => &mut k.rules,
            };
            let installed = &mut current[usize::from(v6)];
            assert_ne!(*installed, present, "duplicate step {name}");
            *installed = present;
            Ok(())
        }
        fn load_nft(&mut self, ruleset: &str) -> Result<(), String> {
            let mut k = self.step("nft")?;
            let mut ids = Vec::new();
            for line in ruleset.lines() {
                if let Some(rest) = line.trim().strip_prefix("socket cgroupv2 level ") {
                    let p = rest.split('"').nth(1).unwrap().to_string();
                    // nft resolves the path now; a missing one fails the load.
                    match k.cgroups.get(&p) {
                        Some(&id) => ids.push(id),
                        None => return Err(format!("cgroup {p} not found")),
                    }
                }
            }
            k.nft_mode = Some(
                if ruleset
                    .lines()
                    .any(|line| line.contains("oifname != ") && line.ends_with("masquerade"))
                {
                    SplitMode::Exclude
                } else {
                    SplitMode::Include
                },
            );
            k.nft_text = ruleset.into();
            k.nft_marks = Some(ids);
            Ok(())
        }
        fn del_nft(&mut self) -> Result<(), String> {
            let mut k = self.step("delnft")?;
            k.nft_text.clear();
            k.nft_marks = None;
            k.nft_mode = None;
            Ok(())
        }
    }

    /// Where the fake kernel sends a packet from a socket in cgroup `id`
    /// that is not listed by CIDR or domain, given that `main` sends it to
    /// `main_path`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Path {
        Tunnel,
        Outside,
        Blocked,
    }

    impl FakeKernel {
        pub fn route(&self, id: u64, v6: bool, main_path: Path) -> Path {
            let marked = self.nft_marks.as_ref().is_some_and(|m| m.contains(&id));
            let f = usize::from(v6);
            if !marked {
                return main_path;
            }
            if !self.rules[f] || self.table[f].is_empty() {
                return if self.terminal[f] {
                    Path::Blocked
                } else {
                    main_path
                };
            }
            match self.nft_mode {
                Some(SplitMode::Include) => Path::Tunnel,
                _ => Path::Outside,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{FakeKernel, FakeOps, Path};
    use super::*;

    fn kernel() -> FakeOps {
        let ops = FakeOps::default();
        {
            let mut k = ops.0.lock().unwrap();
            k.cgroups.insert("system.slice/a.service".into(), 100);
            k.cgroups.insert("user.slice/app-b.scope".into(), 200);
            k.units
                .insert("a.service".into(), "system.slice/a.service".into());
            k.main = [
                vec!["default via 192.0.2.1 dev eth0".into()],
                vec!["default via fe80::1 dev eth0".into()],
            ];
        }
        ops
    }

    fn policy(mode: SplitMode, apps: &[&str]) -> AppPolicy {
        AppPolicy {
            mode,
            apps: apps.iter().map(|a| parse_app(a).unwrap()).collect(),
            mesh: vec![
                ("fd00::".parse().unwrap(), 8),
                ("10.2.0.0".parse().unwrap(), 16),
            ],
            hosts: BTreeSet::new(),
        }
    }

    #[test]
    fn apps_are_units_or_cgroup_paths_never_process_names() {
        assert_eq!(
            parse_app("firefox.service"),
            Ok(AppId::Unit("firefox.service".into()))
        );
        assert_eq!(
            parse_app("app-x@1.scope"),
            Ok(AppId::Unit("app-x@1.scope".into()))
        );
        assert_eq!(
            parse_app("cgroup:user.slice/user-1000.slice/app.slice/app-ff.scope"),
            Ok(AppId::Cgroup(
                "user.slice/user-1000.slice/app.slice/app-ff.scope".into()
            ))
        );
        for bad in [
            "firefox",
            "curl",
            ".service",
            "/usr/bin/curl",
            "a b.service",
            "-x.service",
            r"my\app.service",
        ] {
            let e = parse_app(bad).unwrap_err();
            assert!(e.contains("not by process name"), "{bad}: {e}");
        }
        for bad in [
            "cgroup:",
            "cgroup:/system.slice",
            "cgroup:system.slice/../x",
            "cgroup:a//b",
            "cgroup:trailing\\",
            r"cgroup:system.slice/my\app.service",
            "cgroup:a/./b",
            "cgroup:a\"b",
            "cgroup:a\nb",
        ] {
            assert!(parse_app(bad).is_err(), "{bad}");
        }
        let many: Vec<String> = (0..=MAX_APP_RULES)
            .map(|i| format!("a{i}.service"))
            .collect();
        assert_eq!(
            parse_apps(&many[..MAX_APP_RULES]).unwrap().len(),
            MAX_APP_RULES
        );
        assert!(parse_apps(&many).is_err());
        assert_eq!(
            parse_apps(&["x.slice".into(), "x.slice".into()])
                .unwrap()
                .len(),
            1
        );
        assert!(check_cgroup_path(&"a".repeat(1024)).is_ok());
        assert!(check_cgroup_path(&"a".repeat(1025)).is_err());
        assert!(check_cgroup_path(&["x"; 32].join("/")).is_ok());
        assert!(check_cgroup_path(&["x"; 33].join("/")).is_err());
        assert!(parse_app(&format!("{}.scope", "x".repeat(249))).is_ok());
        assert!(parse_app(&format!("{}.scope", "x".repeat(250))).is_err());
    }

    #[test]
    fn the_platform_check_names_the_os() {
        let apps = [parse_app("a.service").unwrap()];
        check_platform(&apps, true, "linux").unwrap();
        check_platform(&[], true, "linux").unwrap();
        check_platform(&[], false, "freebsd").unwrap();
        assert!(check_platform(&[], true, "freebsd")
            .unwrap_err()
            .contains("domain rules"));
        let err = check_platform(&apps, false, "freebsd").unwrap_err();
        assert!(
            err.contains("need Linux") && err.contains("freebsd"),
            "{err}"
        );
    }

    #[test]
    fn the_ruleset_marks_routes_and_masquerades() {
        let s = nft_ruleset(
            &policy(SplitMode::Exclude, &["a.service"]),
            "yip0",
            &["system.slice/a.service".into()],
        );
        assert!(s.starts_with("add table inet yip_split\ndelete table inet yip_split\n"));
        assert!(s.contains("type route hook output priority mangle;"));
        assert!(s.contains(
            "socket cgroupv2 level 2 \"system.slice/a.service\" meta mark set meta mark and 0xf000ffff or 0x05970000 ct mark set ct mark and 0xf000ffff or 0x05970000"
        ));
        assert!(s.contains(
            "ct mark and 0x0fff0000 == 0x05970000 meta mark set meta mark and 0xf000ffff or 0x05970000"
        ));
        assert!(s.contains("meta mark and 0x0fff0000 == 0x05970000 oifname != \"yip0\" masquerade"));
        let before_app = s.split_once("socket cgroupv2").unwrap().0;
        assert!(before_app.contains(&format!("meta mark {} return", yip_io::UNDERLAY_MARK)));
        assert!(before_app.contains("ip6 daddr fd00::/8 return"));
        assert!(before_app.contains("ip daddr 10.2.0.0/16 return"));
        assert!(s.contains("oifname == \"yip0\" drop"));
        let s = nft_ruleset(&policy(SplitMode::Include, &[]), "yip0", &[]);
        assert!(s.contains("oifname \"lo\" return"));
        assert!(s.contains("oifname != \"yip0\" drop"));
        assert!(s.contains("oifname == \"yip0\" masquerade"));
        assert!(!s.contains("socket cgroupv2"));
    }

    #[test]
    fn refuse_conflicting_rules_and_non_interface_names_before_mutating() {
        for line in [
            "5970: from all lookup main",
            "5971: from all unreachable",
            "500: from all fwmark 0x1 lookup 5970",
        ] {
            let rules = format!("0: from all lookup local\n{line}\n32766: from all lookup main");
            assert!(occupied_rule(&rules).unwrap().contains(line));
        }
        assert!(occupied_rule("5969: from all lookup 15970\n5972: from all lookup 5971").is_none());
        let mut ops = kernel();
        for name in ["", "yip 0", "abc\"def", "abcdefghijklmnop"] {
            let mut k = AppKernel::new(name);
            let err = k
                .apply(&mut ops, Some(&policy(SplitMode::Include, &[])))
                .unwrap_err();
            assert!(err.contains("interface name"));
        }
        assert!(ops.0.lock().unwrap().log.is_empty());
        AppKernel::new("abcdefghijklmno")
            .apply(&mut ops, Some(&policy(SplitMode::Include, &[])))
            .unwrap();
    }

    #[test]
    fn failed_policy_removal_keeps_the_matching_route_and_terminal_rule() {
        let mut ops = kernel();
        let mut k = AppKernel::new("yip0");
        k.apply(&mut ops, Some(&policy(SplitMode::Exclude, &["a.service"])))
            .unwrap();
        ops.0.lock().unwrap().fail = Some("delnft");
        assert!(k.apply(&mut ops, None).is_err());
        assert!(k.is_installed());
        {
            let state = ops.0.lock().unwrap();
            assert_eq!(state.rules, [true, true]);
            assert_eq!(state.route(100, false, Path::Tunnel), Path::Outside);
            assert_eq!(state.route(100, true, Path::Tunnel), Path::Outside);
        }
        ops.0.lock().unwrap().fail = None;
        k.apply(&mut ops, None).unwrap();
        assert!(!k.is_installed());
    }

    #[test]
    fn failed_terminal_removal_restores_only_the_missing_rules() {
        for failure in ["delrules", "delblock4", "delblock6"] {
            let mut ops = kernel();
            let mut k = AppKernel::new("yip0");
            k.apply(&mut ops, Some(&policy(SplitMode::Include, &["a.service"])))
                .unwrap();
            ops.0.lock().unwrap().fail = Some(failure);
            assert!(k.apply(&mut ops, None).unwrap_err().contains(failure));
            {
                let state = ops.0.lock().unwrap();
                assert_eq!(state.rules, [true; 2]);
                assert_eq!(state.terminal, [true; 2]);
                for v6 in [false, true] {
                    assert_eq!(state.route(100, v6, Path::Outside), Path::Tunnel);
                }
            }
            ops.0.lock().unwrap().fail = None;
            k.apply(&mut ops, None).unwrap();
            let state = ops.0.lock().unwrap();
            assert_eq!(state.rules, [false; 2]);
            assert_eq!(state.terminal, [false; 2]);
        }
    }

    #[test]
    fn routes_from_main_are_copied_without_the_tunnels() {
        let f = |l| underlay_route_args(l, "yip0");
        assert_eq!(
            f("default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.5 metric 100 linkdown"),
            Some("default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.5 metric 100".into())
        );
        assert_eq!(f("0.0.0.0/1 dev yip0 scope link"), None);
        assert_eq!(f("unreachable 10.0.0.0/8"), None);
        assert_eq!(f("default dev"), None);
        assert_eq!(f("default dev eth0 expires"), None);
        assert_eq!(
            f("2001:db8::/64 dev eth0 proto ra metric 100 expires 86000sec pref medium"),
            Some("2001:db8::/64 dev eth0 proto ra metric 100 pref medium".into())
        );
        assert_eq!(
            f("default proto static metric 100 nexthop via 192.0.2.1 dev eth0 weight 1"),
            None
        );
    }

    #[test]
    fn install_order_is_table_rules_then_nft_and_removal_reverses_it() {
        let ops = kernel();
        let mut k = AppKernel::new("yip0");
        let mut o = ops.clone();
        k.apply(
            &mut o,
            Some(&policy(
                SplitMode::Exclude,
                &["a.service", "cgroup:x.slice"],
            )),
        )
        .unwrap();
        {
            let g = ops.0.lock().unwrap();
            let steps: Vec<&str> = g.log.iter().map(String::as_str).collect();
            assert_eq!(
                steps,
                [
                    "preflight",
                    "underlay",
                    "table4",
                    "underlay",
                    "table6",
                    "block4",
                    "rules4",
                    "block6",
                    "rules6",
                    "nft"
                ]
            );
            assert_eq!(g.nft_marks, Some(vec![100]));
            assert_eq!(
                g.table[0],
                vec!["default via 192.0.2.1 dev eth0".to_string()]
            );
        }
        assert_eq!(k.waiting(), &[AppId::Cgroup("x.slice".into())]);
        ops.0.lock().unwrap().log.clear();
        k.apply(&mut o, None).unwrap();
        let g = ops.0.lock().unwrap();
        assert_eq!(
            g.log,
            [
                "delnft",
                "delrules",
                "delblock4",
                "delrules",
                "delblock6",
                "flush",
                "flush"
            ]
        );
        assert!(g.nft_marks.is_none() && !g.rules[0] && g.table[0].is_empty());
    }

    /// Every step that can fail leaves the previous policy in place (or
    /// nothing, if there was none), and says why.
    #[test]
    fn a_failed_step_rolls_back_to_the_previous_policy() {
        for step in [
            "preflight",
            "underlay",
            "table4",
            "table6",
            "block4",
            "rules4",
            "block6",
            "rules6",
            "nft",
        ] {
            // Nothing before: nothing after.
            let ops = kernel();
            let mut o = ops.clone();
            ops.0.lock().unwrap().fail = Some(step);
            let mut k = AppKernel::new("yip0");
            let e = k.apply(&mut o, Some(&policy(SplitMode::Exclude, &["a.service"])));
            assert!(e.unwrap_err().contains(step), "{step}");
            {
                let g = ops.0.lock().unwrap();
                assert!(
                    g.nft_marks.is_none() && g.rules == [false; 2] && g.terminal == [false; 2],
                    "{step}"
                );
            }
            assert!(!k.is_installed());

            // An include policy before: after a failed switch to exclude,
            // the include ruleset is still the loaded one (nft never loads
            // half a change), the rules stay, and the table is include's
            // or empty (blocked), never exclude's.
            let ops = kernel();
            let mut o = ops.clone();
            let mut k = AppKernel::new("yip0");
            k.apply(&mut o, Some(&policy(SplitMode::Include, &["a.service"])))
                .unwrap();
            ops.0.lock().unwrap().fail = Some(step);
            let e = k.apply(&mut o, Some(&policy(SplitMode::Exclude, &["a.service"])));
            if step.starts_with("rules") || step.starts_with("block") {
                // The rules are the same for both modes: already in.
                assert!(e.is_ok(), "{step}");
                continue;
            }
            assert!(e.is_err(), "{step}");
            let g = ops.0.lock().unwrap();
            assert_eq!(g.nft_mode, Some(SplitMode::Include), "{step}");
            assert!(g.rules[0] && g.rules[1], "{step}");
            for t in &g.table {
                assert!(
                    t.is_empty() || t == &vec!["default dev yip0".to_string()],
                    "{step}: {t:?}"
                );
            }
            drop(g);
            assert!(k.is_installed());
            // Once the step works again, a refresh puts it all back.
            ops.0.lock().unwrap().fail = None;
            k.refresh(&mut o, true).unwrap();
            let g = ops.0.lock().unwrap();
            assert_eq!(g.table[0], vec!["default dev yip0".to_string()], "{step}");
            assert_eq!(g.route(100, false, Path::Outside), Path::Tunnel, "{step}");
        }
    }

    #[test]
    fn a_switch_that_fails_only_for_the_new_policy_keeps_the_old_one() {
        // underlay is only read in exclude mode: failing it fails only the
        // switch to exclude, and the include policy goes back in.
        let ops = kernel();
        let mut o = ops.clone();
        let mut k = AppKernel::new("yip0");
        k.apply(&mut o, Some(&policy(SplitMode::Include, &["a.service"])))
            .unwrap();
        ops.0.lock().unwrap().fail = Some("underlay");
        assert!(k
            .apply(&mut o, Some(&policy(SplitMode::Exclude, &["a.service"])))
            .is_err());
        let g = ops.0.lock().unwrap();
        assert_eq!(g.nft_mode, Some(SplitMode::Include));
        assert_eq!(g.nft_marks, Some(vec![100]));
        assert!(g.rules[0] && g.rules[1]);
        assert!(k.is_installed());
    }

    #[test]
    fn domain_policy_does_not_need_cgroups_but_adding_an_app_does() {
        let mut ops = kernel();
        ops.0.lock().unwrap().no_cgroup2 = true;
        let mut kernel = AppKernel::new("yip0");
        let mut domain = policy(SplitMode::Exclude, &[]);
        domain.hosts.insert("192.0.2.7".parse().unwrap());
        kernel.apply(&mut ops, Some(&domain)).unwrap();
        let mut mixed = domain.clone();
        mixed.apps.push(parse_app("a.service").unwrap());
        assert!(kernel
            .apply(&mut ops, Some(&mixed))
            .unwrap_err()
            .contains("cgroup v2"));
        assert_eq!(kernel.policy.as_ref(), Some(&domain));
        let state = ops.0.lock().unwrap();
        assert!(state.nft_text.contains("ip daddr { 192.0.2.7 }"));
        assert!(!state.nft_text.contains("socket cgroupv2"));
    }

    #[test]
    fn host_updates_refresh_disappeared_cgroups_without_touching_routes() {
        let mut ops = kernel();
        let mut kernel = AppKernel::new("yip0");
        let mut p = policy(SplitMode::Exclude, &["a.service"]);
        kernel.apply(&mut ops, Some(&p)).unwrap();
        {
            let mut state = ops.0.lock().unwrap();
            state.log.clear();
            state.cgroups.remove("system.slice/a.service");
        }
        p.hosts.insert("192.0.2.7".parse().unwrap());
        kernel.apply(&mut ops, Some(&p)).unwrap();
        assert!(kernel.marked().is_empty());
        assert_eq!(kernel.waiting(), &[parse_app("a.service").unwrap()]);
        {
            let mut state = ops.0.lock().unwrap();
            assert_eq!(state.log, ["nft", "nft"]);
            assert!(state.nft_text.contains("ip daddr { 192.0.2.7 }"));
            state.cgroups.insert("system.slice/a.service".into(), 201);
        }
        kernel.refresh(&mut ops, false).unwrap();
        assert_eq!(kernel.marked(), [("system.slice/a.service".into(), 201)]);
        {
            let mut state = ops.0.lock().unwrap();
            state.log.clear();
            state.cgroups.remove("system.slice/a.service");
            state
                .units
                .insert("a.service".into(), "new.slice/a.service".into());
            state.cgroups.insert("new.slice/a.service".into(), 202);
        }
        p.hosts.clear();
        kernel.apply(&mut ops, Some(&p)).unwrap();
        assert_eq!(kernel.marked(), [("new.slice/a.service".into(), 202)]);
        let state = ops.0.lock().unwrap();
        assert_eq!(state.log, ["nft", "nft"]);
        assert!(!state.nft_text.contains("192.0.2.7"));
    }

    #[test]
    fn no_cgroup2_is_refused_with_the_reason() {
        let ops = kernel();
        ops.0.lock().unwrap().no_cgroup2 = true;
        let mut o = ops.clone();
        let e = AppKernel::new("yip0")
            .apply(&mut o, Some(&policy(SplitMode::Exclude, &["a.service"])))
            .unwrap_err();
        assert!(e.contains("cgroup v2"), "{e}");
    }

    /// A unit restart gives its cgroup a new id: the old rule matches
    /// nothing until a poll reloads it (the documented gap), then the new
    /// cgroup is marked. A cgroup that appears later is picked up the same
    /// way.
    #[test]
    fn a_recreated_or_new_cgroup_is_marked_again_at_the_next_poll() {
        let ops = kernel();
        let mut o = ops.clone();
        let mut k = AppKernel::new("yip0");
        k.apply(
            &mut o,
            Some(&policy(
                SplitMode::Exclude,
                &["a.service", "cgroup:late.slice"],
            )),
        )
        .unwrap();
        let path = |g: &FakeKernel, id| g.route(id, false, Path::Tunnel);
        assert_eq!(path(&ops.0.lock().unwrap(), 100), Path::Outside);
        // Restart: new id 101.
        ops.0
            .lock()
            .unwrap()
            .cgroups
            .insert("system.slice/a.service".into(), 101);
        assert_eq!(path(&ops.0.lock().unwrap(), 101), Path::Tunnel, "the gap");
        k.refresh(&mut o, false).unwrap();
        assert_eq!(path(&ops.0.lock().unwrap(), 101), Path::Outside);
        // A cgroup that appears.
        ops.0
            .lock()
            .unwrap()
            .cgroups
            .insert("late.slice".into(), 300);
        k.refresh(&mut o, false).unwrap();
        assert_eq!(path(&ops.0.lock().unwrap(), 300), Path::Outside);
        assert!(k.waiting().is_empty());
        // Nothing changed: no reload.
        ops.0.lock().unwrap().log.clear();
        k.refresh(&mut o, false).unwrap();
        assert!(!ops.0.lock().unwrap().log.contains(&"nft".to_string()));
    }

    /// Exclude: with no underlay route in the table, a marked packet is
    /// refused by the terminal rule, never tunnelled. Include: the table
    /// holds the tunnel default; gone, the same rule refuses.
    #[test]
    fn an_empty_table_blocks_marked_traffic_in_both_modes() {
        for mode in [SplitMode::Exclude, SplitMode::Include] {
            let ops = kernel();
            let mut o = ops.clone();
            let mut k = AppKernel::new("yip0");
            k.apply(&mut o, Some(&policy(mode, &["a.service"])))
                .unwrap();
            let main_path = match mode {
                SplitMode::Exclude => Path::Tunnel,
                SplitMode::Include => Path::Outside,
            };
            ops.0.lock().unwrap().table[0].clear();
            assert_eq!(
                ops.0.lock().unwrap().route(100, false, main_path),
                Path::Blocked
            );
        }
        // And the exclude table is copied again when main changes.
        let ops = kernel();
        let mut o = ops.clone();
        let mut k = AppKernel::new("yip0");
        k.apply(&mut o, Some(&policy(SplitMode::Exclude, &["a.service"])))
            .unwrap();
        ops.0.lock().unwrap().main[0] = vec!["default via 192.0.2.254 dev wlan0".into()];
        k.refresh(&mut o, true).unwrap();
        assert_eq!(
            ops.0.lock().unwrap().table[0],
            vec!["default via 192.0.2.254 dev wlan0".to_string()]
        );
    }

    #[test]
    fn a_mode_switch_flushes_both_tables_before_switching_the_marks() {
        let mut ops = kernel();
        let mut k = AppKernel::new("yip0");
        let mut p = policy(SplitMode::Exclude, &["a.service"]);
        k.apply(&mut ops, Some(&p)).unwrap();
        ops.0.lock().unwrap().log.clear();
        p.mode = SplitMode::Include;
        k.apply(&mut ops, Some(&p)).unwrap();
        assert_eq!(
            ops.0.lock().unwrap().log,
            ["preflight", "flush", "flush", "nft", "table4", "table6"]
        );
    }

    #[test]
    fn learning_a_host_preserves_marks_and_skips_the_underlay() {
        let mut ops = kernel();
        let mut k = AppKernel::new("yip0");
        let mut p = policy(SplitMode::Exclude, &["a.service"]);
        p.mesh.clear();
        k.apply(&mut ops, Some(&p)).unwrap();
        assert_eq!(ops.0.lock().unwrap().nft_marks, Some(vec![100]));
        ops.0.lock().unwrap().log.clear();
        p.hosts.insert("192.0.2.4".parse().unwrap());
        k.apply(&mut ops, Some(&p)).unwrap();
        k.refresh(&mut ops, false).unwrap();
        let state = ops.0.lock().unwrap();
        assert_eq!(state.log, ["nft"]);
        assert_eq!(state.nft_marks, Some(vec![100]));
        assert!(state.nft_text.contains("ip daddr { 192.0.2.4 }"));
    }

    #[test]
    fn polling_waits_for_the_deadline_and_coalesces_missed_refreshes() {
        let start = Instant::now();
        let mut last = start;
        let due = start + UNDERLAY_REFRESH;
        assert!(!poll_due(
            &mut last,
            due - Duration::from_nanos(1),
            UNDERLAY_REFRESH
        ));
        assert_eq!(last, start);
        assert!(poll_due(&mut last, due, UNDERLAY_REFRESH));
        let late = due + 3 * UNDERLAY_REFRESH;
        assert!(poll_due(&mut last, late, UNDERLAY_REFRESH));
        assert!(!poll_due(&mut last, late, UNDERLAY_REFRESH));
        assert_eq!(last, late);
    }

    #[test]
    fn an_inline_handle_takes_the_policy_out_on_drop() {
        let ops = kernel();
        let sync = AppSync::inline(Box::new(ops.clone()), "yip0");
        assert_eq!(format!("{sync:?}"), "AppSync");
        sync.apply(Some(policy(SplitMode::Exclude, &["a.service"])))
            .unwrap();
        assert!(ops.0.lock().unwrap().nft_marks.is_some());
        drop(sync);
        let g = ops.0.lock().unwrap();
        assert!(g.nft_marks.is_none() && !g.rules[0]);
    }

    #[test]
    fn the_thread_applies_and_clears_on_drop() {
        let ops = kernel();
        let sync = AppSync::spawn(Box::new(ops.clone()), "yip0".into()).unwrap();
        sync.apply(Some(policy(
            SplitMode::Exclude,
            &["a.service", "cgroup:late.slice"],
        )))
        .unwrap();
        assert_eq!(sync.waiting(), vec![AppId::Cgroup("late.slice".into())]);
        ops.0.lock().unwrap().cgroups.insert("late.slice".into(), 9);
        let t0 = std::time::Instant::now();
        while ops.0.lock().unwrap().nft_marks.as_ref().map(Vec::len) != Some(2) {
            assert!(t0.elapsed() < Duration::from_secs(5), "not polled");
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(sync);
        assert!(ops.0.lock().unwrap().nft_marks.is_none());
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod linux_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::sync::{Arc, Mutex};

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("yip-split-{}", getrandom::u64().unwrap()));
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            std::fs::write(dir.join("cgroup.controllers"), "").unwrap();
            Self(dir)
        }

        fn ops(&self, command: Box<CommandRunner>) -> SysAppOps {
            SysAppOps {
                cgroup_root: self.0.clone(),
                lock: None,
                lock_dir: self.0.clone(),
                valid_mark: self.0.join("src_valid_mark"),
                command,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn preflight_checks_ownership_and_releases_the_namespace_lock() {
        let dir = Fixture::new();
        for (conflict, result) in [
            ("nft list tables", Ok("table inet yip_split")),
            ("ip -4 -o rule show", Ok("5971: from all lookup main")),
            ("ip -6 route show table 5970", Ok("default dev vpn")),
            ("ip -4 route show table 5970", Err("access denied")),
        ] {
            let mut ops = dir.ops(Box::new(move |program, args, _| {
                if format!("{program} {}", args.join(" ")) == conflict {
                    return result.map(str::to_owned).map_err(str::to_owned);
                }
                Ok(String::new())
            }));
            assert!(ops.preflight(true).is_err(), "{conflict}");
            assert!(ops.lock.is_none());
        }
        let mut first = dir.ops(Box::new(|program, args, _| match (program, args) {
            ("nft", ["list", "tables"]) => Ok("table inet existing".into()),
            ("ip", ["-4", "route", "show", "table", "5970"]) => {
                Err("FIB table does not exist".into())
            }
            _ => Ok(String::new()),
        }));
        let mut second = dir.ops(Box::new(|_, _, _| Ok(String::new())));
        first.preflight(true).unwrap();
        first.preflight(true).unwrap();
        assert!(second.preflight(true).unwrap_err().contains("another yipd"));
        first.release();
        second.preflight(true).unwrap();
        second.release();
        std::fs::remove_file(dir.0.join("cgroup.controllers")).unwrap();
        assert!(second.preflight(true).unwrap_err().contains("cgroup v2"));
        second.preflight(false).unwrap();
        // Adding the first app to a running domain policy still requires cgroups.
        assert!(second.preflight(true).unwrap_err().contains("cgroup v2"));
        second.release();
        let path = dir.0.clone();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn unit_and_cgroup_lookups_use_the_same_identifier() {
        let dir = Fixture::new();
        let path = "system.slice/app.service";
        let cg = dir.0.join(path);
        std::fs::create_dir_all(&cg).unwrap();
        let mut ops = dir.ops(Box::new(|program, args, _| {
            assert_eq!(program, "systemctl");
            assert_eq!(
                &args[..4],
                &["show", "--property=ControlGroup", "--value", "--"]
            );
            match args[4] {
                "app.service" => Ok("/system.slice/app.service\n".into()),
                "unknown.service" => Ok(String::new()),
                _ => Ok("/../other".into()),
            }
        }));
        for id in ["app.service", "cgroup:system.slice/app.service"] {
            assert_eq!(
                ops.cgroup_of(&parse_app(id).unwrap()).unwrap().as_deref(),
                Some(path)
            );
        }
        assert_eq!(
            ops.cgroup_id(path),
            Some(std::fs::metadata(cg).unwrap().ino())
        );
        assert_eq!(ops.cgroup_id("missing"), None);
        assert_eq!(
            ops.cgroup_of(&parse_app("unknown.service").unwrap())
                .unwrap(),
            None
        );
        assert!(ops.cgroup_of(&parse_app("bad.service").unwrap()).is_err());
    }

    #[test]
    fn linux_policy_writes_exact_routes_rules_and_nft_transaction() {
        let dir = Fixture::new();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let record = calls.clone();
        let mut ops = dir.ops(Box::new(move |program, args, stdin| {
            let line = format!("{program} {}", args.join(" "));
            if line == "ip -4 -o route show table main" {
                return Ok("default via 192.0.2.1 dev eth0\n0.0.0.0/1 dev yip0\n".into());
            }
            if line == "nft -f -" {
                assert_eq!(stdin, Some("table inet yip_split {}"));
            } else {
                assert!(stdin.is_none());
            }
            record.lock().unwrap().push(line);
            Ok(String::new())
        }));
        let routes = ops.underlay_routes(false, "yip0").unwrap();
        assert_eq!(routes, ["default via 192.0.2.1 dev eth0"]);
        ops.set_table(false, &mut Vec::new(), &routes).unwrap();
        ops.set_rule(true, PolicyRule::Unreachable, true).unwrap();
        ops.set_rule(true, PolicyRule::Lookup, true).unwrap();
        assert!(!ops.valid_mark.exists());
        ops.set_rule(false, PolicyRule::Unreachable, true).unwrap();
        ops.set_rule(false, PolicyRule::Lookup, true).unwrap();
        assert_eq!(std::fs::read_to_string(&ops.valid_mark).unwrap(), "1");
        ops.load_nft("table inet yip_split {}").unwrap();
        ops.del_nft().unwrap();
        ops.set_rule(true, PolicyRule::Lookup, false).unwrap();
        ops.set_rule(true, PolicyRule::Unreachable, false).unwrap();
        ops.set_rule(false, PolicyRule::Lookup, false).unwrap();
        ops.set_rule(false, PolicyRule::Unreachable, false).unwrap();
        ops.flush_table(true).unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            [
                "ip -4 route replace default via 192.0.2.1 dev eth0 table 5970",
                "ip -6 rule add priority 5971 fwmark 0x5970000/0xfff0000 unreachable",
                "ip -6 rule add priority 5970 fwmark 0x5970000/0xfff0000 lookup 5970",
                "ip -4 rule add priority 5971 fwmark 0x5970000/0xfff0000 unreachable",
                "ip -4 rule add priority 5970 fwmark 0x5970000/0xfff0000 lookup 5970",
                "nft -f -",
                "nft delete table inet yip_split",
                "ip -6 rule del priority 5970 fwmark 0x5970000/0xfff0000 lookup 5970",
                "ip -6 rule del priority 5971 fwmark 0x5970000/0xfff0000 unreachable",
                "ip -4 rule del priority 5970 fwmark 0x5970000/0xfff0000 lookup 5970",
                "ip -4 rule del priority 5971 fwmark 0x5970000/0xfff0000 unreachable",
                "ip -6 route flush table 5970",
            ]
        );
    }

    #[test]
    fn refresh_keeps_unaffected_routes_and_records_partial_progress() {
        let dir = Fixture::new();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let record = calls.clone();
        let mut ops = dir.ops(Box::new(move |_, args, _| {
            if args[1] == "-o" {
                return Ok("default via 10.0.0.1 dev eth0 metric 1\ndefault via 10.0.0.2 dev eth1 metric 1\ndefault via 10.0.0.3 dev eth2 metric 2\n".into());
            }
            let line = args.join(" ");
            record.lock().unwrap().push(line.clone());
            if line.contains("broken") {
                return Err("interface down".into());
            }
            Ok(String::new())
        }));
        let mut installed = ops.underlay_routes(false, "yip0").unwrap();
        assert_eq!(
            installed,
            [
                "default via 10.0.0.1 dev eth0 metric 1",
                "default via 10.0.0.3 dev eth2 metric 2"
            ]
        );
        installed.push("198.51.100.0/24 dev eth0".into());
        let mut desired = vec![
            installed[0].clone(),
            "default via 10.0.0.4 dev eth3 metric 2".into(),
            "192.0.2.0/24 dev broken".into(),
        ];
        assert!(ops.set_table(false, &mut installed, &desired).is_err());
        assert_eq!(installed, desired[..2]);
        desired.truncate(1);
        ops.set_table(false, &mut installed, &desired).unwrap();
        assert_eq!(installed, desired);
        assert_eq!(
            *calls.lock().unwrap(),
            [
                "-4 route replace default via 10.0.0.4 dev eth3 metric 2 table 5970",
                "-4 route replace 192.0.2.0/24 dev broken table 5970",
                "-4 route del 198.51.100.0/24 dev eth0 table 5970",
                "-4 route del default via 10.0.0.4 dev eth3 metric 2 table 5970",
            ]
        );
    }

    #[test]
    fn cleanup_tolerates_absent_objects_but_reports_other_failures() {
        let dir = Fixture::new();
        for err in ["No such file", "FIB table does not exist", "access denied"] {
            let mut ops = dir.ops(Box::new(move |_, _, _| Err(err.to_owned())));
            assert_eq!(
                ops.flush_table(true).is_ok(),
                err == "FIB table does not exist"
            );
            for rule in [PolicyRule::Lookup, PolicyRule::Unreachable] {
                assert_eq!(
                    ops.set_rule(false, rule, false).is_ok(),
                    err != "access denied"
                );
                assert!(ops.set_rule(false, rule, true).is_err());
            }
            assert_eq!(ops.del_nft().is_ok(), err == "No such file");
        }
        assert_eq!(run("echo", &["ok"], None).unwrap(), "ok\n");
        assert!(run("false", &[], None).unwrap_err().contains("failed"));
    }

    #[test]
    fn route_key_extracts_from_tos_and_metric() {
        assert_eq!(
            route_key("default from 10.0.0.1 tos 0x10 via 10.0.0.254 dev eth0 metric 100"),
            ("default", "10.0.0.1", "0x10", "100")
        );
    }

    #[test]
    fn set_table_tolerates_vanished_routes_and_set_rule_writes_valid_mark_only_for_unreachable() {
        let dir = Fixture::new();
        for (err, expect_ok) in [
            ("RTNETLINK answers: No such process", true),
            ("Cannot find device \"eth0\"", true),
            ("Operation not permitted", false),
        ] {
            let mut ops = dir.ops(Box::new(move |_, args, _| {
                if args.contains(&"del") {
                    Err(err.to_owned())
                } else {
                    Ok(String::new())
                }
            }));
            let mut installed = vec!["198.51.100.0/24 dev eth0".to_string()];
            assert_eq!(
                ops.set_table(false, &mut installed, &[]).is_ok(),
                expect_ok,
                "del error: {err}"
            );
        }

        let mut ops = dir.ops(Box::new(|_, _, _| Ok(String::new())));
        std::fs::write(&ops.valid_mark, "0").unwrap();
        ops.set_rule(false, PolicyRule::Lookup, true).unwrap();
        assert_eq!(std::fs::read_to_string(&ops.valid_mark).unwrap(), "0");
        ops.set_rule(false, PolicyRule::Unreachable, true).unwrap();
        assert_eq!(std::fs::read_to_string(&ops.valid_mark).unwrap(), "1");
    }

    #[test]
    fn converge_reloads_nft_when_only_mesh_changes() {
        let mut ops = fake::FakeOps::default();
        let mut kernel = AppKernel::new("yip0");
        let mut policy = AppPolicy {
            mode: SplitMode::Exclude,
            apps: vec![],
            mesh: vec![("10.0.0.1".parse().unwrap(), 32)],
            hosts: BTreeSet::new(),
        };
        kernel.apply(&mut ops, Some(&policy)).unwrap();
        assert!(ops.0.lock().unwrap().nft_text.contains("10.0.0.1/32"));

        policy.mesh = vec![("10.0.0.2".parse().unwrap(), 32)];
        // Exercise `converge` directly (not `apply`'s same-mode/same-apps fast path)
        // so changing only `policy.mesh` reloads nft when `nft` and `hosts` are unchanged.
        kernel.converge(&mut ops, &policy, false).unwrap();
        let nft = ops.0.lock().unwrap().nft_text.clone();
        assert!(nft.contains("10.0.0.2/32"), "{nft}");
        assert!(!nft.contains("10.0.0.1/32"), "{nft}");
    }
}
