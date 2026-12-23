//! Kernel routes for controller-managed peers, applied off the packet loop (#370).
//!
//! The packet loop hands the full desired route set to a background thread
//! ([`RouteSync::set`], non-blocking); the thread keeps only the latest set,
//! diffs it against what it installed, and runs `ip route` for the
//! difference alone. Routes it never installed (static config, mesh mode,
//! the operator's own) are never deleted, and a route for the same prefix
//! that is not over the tunnel is never replaced or deleted either: the
//! install is refused (see [`crate::netcfg`]).
//!
//! An exit route (`0.0.0.0/0`, `::/0`) is never installed as such: replacing
//! the host's default route would send yipd's own UDP, and its controller
//! connection, into the tunnel. [`for_kernel`] splits it into two `/1`
//! halves, which win over the default without replacing it, and asks for a
//! host route ("pin", [`Route::Bypass`]) for each underlay address: peer
//! endpoints and the controller. Each pin copies the address's current path
//! (`ip route get`; the default route when that already points into the
//! tunnel), so a LAN peer stays direct. A family's halves go in only once
//! all its pins are in, and come out before any pin does. The thread
//! re-applies everything every [`REFRESH`], which retries failed routes and
//! restores pins the kernel dropped when a link went down.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

/// The routing protocol number yipd tags its underlay pins with (`ip route
/// ... proto 149`, unassigned in iproute2's `rt_protos`), so a pin an
/// earlier yipd left (yipd does not remove its pins when it exits) is known
/// as yipd's, not an operator's. The tag does not say which yipd: two
/// instances on one host that both route an exit and pin the same address
/// share the pin, and the one that stops wanting it first removes it.
const PIN_PROTO: &str = "149";

/// How often the route thread re-applies the latest set.
pub const REFRESH: Duration = Duration::from_secs(30);

/// One kernel route, host bits masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Route {
    /// An IPv4 prefix on the tunnel device.
    V4(Ipv4Addr, u8),
    /// An IPv6 prefix on the tunnel device.
    V6(Ipv6Addr, u8),
    /// A host route keeping an underlay address out of an exit route.
    Bypass(IpAddr),
}

impl Route {
    pub fn v4(ip: Ipv4Addr, prefix: u8) -> Self {
        let p = prefix.min(32);
        let bits = if p == 0 {
            0
        } else {
            u32::from(ip) & (u32::MAX << (32 - p))
        };
        Route::V4(Ipv4Addr::from(bits), p)
    }

    pub fn v6(ip: Ipv6Addr, prefix: u8) -> Self {
        let p = prefix.min(128);
        let bits = if p == 0 {
            0
        } else {
            u128::from(ip) & (u128::MAX << (128 - p))
        };
        Route::V6(Ipv6Addr::from(bits), p)
    }

    fn family_and_arg(&self) -> (&'static str, String) {
        match self {
            Route::V4(ip, p) => ("-4", format!("{ip}/{p}")),
            Route::V6(ip, p) => ("-6", format!("{ip}/{p}")),
            Route::Bypass(IpAddr::V4(ip)) => ("-4", format!("{ip}/32")),
            Route::Bypass(IpAddr::V6(ip)) => ("-6", format!("{ip}/128")),
        }
    }

    /// `Some(is_v4)` for a `/1` half of an exit route.
    pub(crate) fn exit_half(&self) -> Option<bool> {
        match self {
            Route::V4(_, 1) => Some(true),
            Route::V6(_, 1) => Some(false),
            _ => None,
        }
    }
}

/// The routes to put in the kernel for `routes`: each `/0` becomes two `/1`
/// halves, and while a family has one (or both `/1` halves of its own),
/// each `underlay` address of that family gets a [`Route::Bypass`], unless the set already routes that very
/// address into the tunnel. Loopback, unspecified and multicast addresses
/// are skipped.
pub fn for_kernel(
    routes: &BTreeSet<Route>,
    underlay: impl IntoIterator<Item = IpAddr>,
) -> BTreeSet<Route> {
    let mut out = BTreeSet::new();
    let (mut exit_v4, mut exit_v6) = (false, false);
    for &r in routes {
        match r {
            Route::V4(_, 0) => {
                exit_v4 = true;
                out.insert(Route::V4(Ipv4Addr::UNSPECIFIED, 1));
                out.insert(Route::V4(Ipv4Addr::new(128, 0, 0, 0), 1));
            }
            Route::V6(_, 0) => {
                exit_v6 = true;
                out.insert(Route::V6(Ipv6Addr::UNSPECIFIED, 1));
                out.insert(Route::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1));
            }
            r => {
                out.insert(r);
            }
        }
    }
    // Both `/1` halves asked for as such make an exit too, pinned as for a
    // `/0`. One alone never goes in ([`exit_pair`]), so it pins nothing.
    exit_v4 |= pair_of(true).iter().all(|h| out.contains(h));
    exit_v6 |= pair_of(false).iter().all(|h| out.contains(h));
    for ip in underlay {
        let ip = ip.to_canonical();
        // An address the set also routes into the tunnel is still listed:
        // `apply` holds the family's exit back for it.
        let wanted = if ip.is_ipv4() { exit_v4 } else { exit_v6 };
        if wanted && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
            out.insert(Route::Bypass(ip));
        }
    }
    out
}

/// How an underlay address leaves the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub via: Option<IpAddr>,
    pub dev: String,
}

/// The outcome of adding a pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pinned {
    /// Added by yipd: it removes it again.
    Added,
    /// A host route for the address already exists (the operator's): left alone.
    Exists,
}

/// The `via` and `dev` of one route description (`... via [inet6] GW dev DEV ...`).
fn parse_via_dev(words: &[&str]) -> (Option<IpAddr>, Option<String>) {
    let (mut via, mut dev) = (None, None);
    let mut it = words.iter().copied();
    while let Some(w) = it.next() {
        match w {
            "via" => {
                let mut gw = it.next();
                if matches!(gw, Some("inet" | "inet6")) {
                    gw = it.next();
                }
                via = gw.and_then(|g| g.parse().ok());
            }
            "dev" => dev = it.next().map(String::from),
            _ => {}
        }
    }
    (via, dev)
}

/// The first usable path among the default routes in `ip route show
/// default` output, skipping `own_device`; multipath defaults list theirs
/// on `nexthop` lines.
fn parse_default_route(out: &str, own_device: &str) -> Option<Path> {
    let mut in_default = false;
    for line in out.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.first() {
            Some(&"default") => in_default = true,
            Some(&"nexthop") if in_default && line.starts_with(char::is_whitespace) => {}
            _ => {
                in_default = false;
                continue;
            }
        }
        if let (via, Some(dev)) = parse_via_dev(&words) {
            if dev != own_device {
                return Some(Path { via, dev });
            }
        }
    }
    None
}

/// The path in `ip route get` output, unless it goes into `own_device` or
/// is local (`lo`).
fn parse_route_get(out: &str, own_device: &str) -> Option<Path> {
    let words: Vec<&str> = out.lines().next()?.split_whitespace().collect();
    match parse_via_dev(&words) {
        (via, Some(dev)) if dev != own_device && dev != "lo" => Some(Path { via, dev }),
        _ => None,
    }
}

/// Applies routes to the kernel; a seam for tests.
pub trait RouteOps: Send + 'static {
    /// Installs a tunnel route (`V4`/`V6`) on the tunnel device.
    fn replace(&mut self, r: Route) -> Result<(), String>;
    /// Whether [`RouteOps::replace`] would install `r` now, or why not;
    /// changes nothing.
    fn check(&mut self, r: Route) -> Result<(), String>;
    /// Whether `r`'s prefix is routed over the tunnel alone now (`Err`:
    /// the lookup failed); changes nothing.
    fn is_ours(&mut self, r: Route) -> Result<bool, String>;
    /// Removes a tunnel route from the tunnel device.
    fn delete(&mut self, r: Route) -> Result<(), String>;
    /// How `ip` leaves the host now, outside the tunnel.
    fn underlay_path(&mut self, ip: IpAddr) -> Result<Path, String>;
    /// Adds the host route for `ip`, or, for a pin of ours (`ours`, the
    /// path it was added with), moves it to `path` while it is still ours.
    fn pin(&mut self, ip: IpAddr, path: &Path, ours: Option<&Path>) -> Result<Pinned, String>;
    /// Removes the host route for `ip` through exactly `path`.
    fn unpin(&mut self, ip: IpAddr, path: &Path) -> Result<(), String>;
    /// Whether this backend can pin at all (the BSD one cannot yet).
    fn can_pin(&self) -> bool {
        true
    }
}

/// [`RouteOps`] through `ip route` on one device.
pub struct IpRoute {
    device: String,
    /// `ip`; another program in tests.
    program: String,
    /// Arguments before the `ip` ones (a script path in tests).
    pre_args: Vec<String>,
}

impl IpRoute {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            program: "ip".into(),
            pre_args: Vec::new(),
        }
    }

    /// The host routes for exactly `ip` in the main table: each one's path
    /// and whether it carries yipd's [`PIN_PROTO`]. A multipath one has no
    /// single path (an empty `dev`) and is never yipd's.
    fn host_routes(&self, ip: IpAddr) -> Result<Vec<(Path, bool)>, String> {
        let (net, prefix) = Route::Bypass(ip).net_prefix();
        let cmd = crate::netcfg::lookup_cmd(crate::netcfg::Os::Linux, net, prefix);
        let out = self.output(&cmd[1..])?;
        if !out.status.success() {
            return Err(format!(
                "`{} {}` exited {}: {}",
                self.program,
                cmd[1..].join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let words: Vec<&str> = l
                    .split(|c: char| c.is_whitespace() || c == '\\')
                    .filter(|w| !w.is_empty())
                    .collect();
                if words.contains(&"nexthop") {
                    let none = Path {
                        via: None,
                        dev: String::new(),
                    };
                    return (none, false);
                }
                let (via, dev) = parse_via_dev(&words);
                let tagged = words.windows(2).any(|w| w == ["proto", PIN_PROTO]);
                let path = Path {
                    via,
                    dev: dev.unwrap_or_default(),
                };
                (path, tagged)
            })
            .collect())
    }

    /// The `ip` command that installs `r` given what is there now, or the
    /// refusal.
    fn install_cmd(&self, r: Route) -> Result<Vec<String>, String> {
        let (net, prefix) = r.net_prefix();
        let now = self.existing(r);
        crate::netcfg::install_cmd(
            crate::netcfg::Os::Linux,
            &self.device,
            net,
            prefix,
            None,
            &now,
        )
    }

    /// What is routed for exactly `r`'s prefix now (see [`crate::netcfg`]).
    fn existing(&self, r: Route) -> crate::netcfg::Existing {
        let (net, prefix) = r.net_prefix();
        let cmd = crate::netcfg::lookup_cmd(crate::netcfg::Os::Linux, net, prefix);
        let lookup = crate::netcfg::Lookup::of(self.output(&cmd[1..]));
        crate::netcfg::existing_ip(&lookup, &self.device)
    }

    /// The `ip` arguments for `verb` on the host route for `ip` via `path`.
    /// With an operator's host route for `ip` beside one tagged as yipd's
    /// (left by an earlier run), the operator's serves: remove yipd's, so a
    /// stale path is not left behind.
    fn drop_stale_pin(&self, ip: IpAddr, routes: &[(Path, bool)]) -> Result<(), String> {
        let mut tagged = routes.iter().filter(|(_, t)| *t);
        match (tagged.next(), tagged.next()) {
            (Some((path, _)), None) if routes.len() > 1 => {
                self.run(&Self::pin_argv("del", ip, path))
            }
            _ => Ok(()),
        }
    }

    fn pin_argv(verb: &str, ip: IpAddr, path: &Path) -> Vec<String> {
        let (fam, arg) = Route::Bypass(ip).family_and_arg();
        let mut v: Vec<String> = [fam, "route", verb, &arg].map(String::from).to_vec();
        if let Some(gw) = path.via {
            v.extend(["via".into(), gw.to_string()]);
        }
        v.extend(["dev".into(), path.dev.clone()]);
        v.extend(["proto".into(), PIN_PROTO.into()]);
        v
    }

    fn output(&self, argv: &[String]) -> Result<std::process::Output, String> {
        Command::new(&self.program)
            .args(&self.pre_args)
            .args(argv)
            .output()
            .map_err(|e| format!("run {}: {e}", self.program))
    }

    fn run(&self, argv: &[String]) -> Result<(), String> {
        let out = self.output(argv)?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "`{} {}` exited {}: {}",
                self.program,
                argv.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

impl RouteOps for IpRoute {
    /// Adds the route, or replaces the tunnel's own; refuses where another
    /// route for the prefix is there (an operator's) or the lookup fails.
    fn replace(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let cmd = self.install_cmd(r)?;
        self.run(&cmd[1..])?;
        crate::netcfg::installed(net, prefix);
        Ok(())
    }

    fn check(&mut self, r: Route) -> Result<(), String> {
        self.install_cmd(r).map(|_| ())
    }

    fn is_ours(&mut self, r: Route) -> Result<bool, String> {
        crate::netcfg::is_ours(&self.existing(r))
    }

    /// Removes the tunnel's route for the prefix, if it has one.
    fn delete(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let now = self.existing(r);
        match crate::netcfg::remove_cmd(
            crate::netcfg::Os::Linux,
            &self.device,
            net,
            prefix,
            None,
            &now,
        )? {
            Some(cmd) => self.run(&cmd[1..]),
            None => Ok(()),
        }
    }

    fn underlay_path(&mut self, ip: IpAddr) -> Result<Path, String> {
        let (fam, _) = Route::Bypass(ip).family_and_arg();
        let get = self.output(&[fam, "route", "get", &ip.to_string()].map(String::from))?;
        if let Some(p) = parse_route_get(&String::from_utf8_lossy(&get.stdout), &self.device) {
            return Ok(p);
        }
        // The lookup went into the tunnel (an exit half already in): take
        // the host's default route instead.
        let def = self.output(&[fam, "route", "show", "default"].map(String::from))?;
        parse_default_route(&String::from_utf8_lossy(&def.stdout), &self.device)
            .ok_or_else(|| format!("no {fam} route to {ip} outside {}", self.device))
    }

    /// A pin of ours is replaced only while the host route there is still
    /// one yipd added (tagged [`PIN_PROTO`]): gone, it is added again;
    /// anything else there, an untagged route on the very same path
    /// included, is the operator's now, left alone and no longer ours. An
    /// add that finds a tagged pin there (one an earlier yipd left: yipd
    /// does not remove its pins when it exits) takes it back.
    fn pin(&mut self, ip: IpAddr, path: &Path, ours: Option<&Path>) -> Result<Pinned, String> {
        let verb = match ours {
            None => "add",
            Some(_) => {
                let routes = self.host_routes(ip)?;
                match routes.as_slice() {
                    [] => "add",
                    [(_, true)] => "replace",
                    _ => {
                        self.drop_stale_pin(ip, &routes)?;
                        return Ok(Pinned::Exists);
                    }
                }
            }
        };
        let argv = Self::pin_argv(verb, ip, path);
        let out = self.output(&argv)?;
        if out.status.success() {
            return Ok(Pinned::Added);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if verb == "add" && err.contains("File exists") {
            let routes = self.host_routes(ip)?;
            if !matches!(routes.as_slice(), [(_, true)]) {
                self.drop_stale_pin(ip, &routes)?;
                return Ok(Pinned::Exists);
            }
            let argv = Self::pin_argv("replace", ip, path);
            return self.run(&argv).map(|()| Pinned::Added);
        }
        Err(format!(
            "`{} {}` exited {}: {}",
            self.program,
            argv.join(" "),
            out.status,
            err.trim()
        ))
    }

    fn unpin(&mut self, ip: IpAddr, path: &Path) -> Result<(), String> {
        match self.run(&Self::pin_argv("del", ip, path)) {
            Ok(()) => Ok(()),
            // Gone already (an operator removed it): nothing to retry.
            Err(e) => match self.host_routes(ip) {
                Ok(routes) if !routes.iter().any(|(p, ours)| *ours && p == path) => Ok(()),
                _ => Err(e),
            },
        }
    }
}

/// [`RouteOps`] through `route(8)` on FreeBSD and OpenBSD (see
/// [`crate::netcfg`]). Keeping an underlay address out of an exit route
/// needs a route lookup this does not do yet: pinning fails, so a family's
/// exit halves are held back (see [`apply`]) rather than installed without
/// the pin that keeps the tunnel's own packets off them.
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

    fn unsupported(ip: IpAddr) -> String {
        format!("pinning {ip} to the underlay is not supported on this system yet")
    }
}

impl Route {
    /// The prefix this route covers.
    fn net_prefix(self) -> (IpAddr, u8) {
        match self {
            Route::V4(ip, p) => (IpAddr::V4(ip), p),
            Route::V6(ip, p) => (IpAddr::V6(ip), p),
            Route::Bypass(ip @ IpAddr::V4(_)) => (ip, 32),
            Route::Bypass(ip @ IpAddr::V6(_)) => (ip, 128),
        }
    }
}

impl RouteOps for SysRoute {
    fn can_pin(&self) -> bool {
        false
    }

    fn replace(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let local = crate::netcfg::local_of(self.os, &self.device, net);
        crate::netcfg::install_route(self.os, &self.device, net, prefix, local)
    }

    fn check(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let local = crate::netcfg::local_of(self.os, &self.device, net);
        crate::netcfg::check_install(self.os, &self.device, net, prefix, local)
    }

    fn is_ours(&mut self, r: Route) -> Result<bool, String> {
        let (net, prefix) = r.net_prefix();
        crate::netcfg::is_ours(&crate::netcfg::lookup(self.os, &self.device, net, prefix))
    }

    /// Removes the prefix's route only if it is over the tunnel device.
    fn delete(&mut self, r: Route) -> Result<(), String> {
        let (net, prefix) = r.net_prefix();
        let local = crate::netcfg::local_of(self.os, &self.device, net);
        crate::netcfg::remove_route(self.os, &self.device, net, prefix, local)
    }

    fn underlay_path(&mut self, ip: IpAddr) -> Result<Path, String> {
        Err(Self::unsupported(ip))
    }

    fn pin(&mut self, ip: IpAddr, _path: &Path, _ours: Option<&Path>) -> Result<Pinned, String> {
        Err(Self::unsupported(ip))
    }

    fn unpin(&mut self, ip: IpAddr, _path: &Path) -> Result<(), String> {
        Err(Self::unsupported(ip))
    }
}

/// The [`RouteOps`] for this system's tools, on `device`.
pub fn system_route_ops(device: impl Into<String>) -> Box<dyn RouteOps> {
    match crate::netcfg::Os::HOST {
        crate::netcfg::Os::Linux => Box::new(IpRoute::new(device)),
        os => Box::new(SysRoute::new(device, os)),
    }
}

/// What the route thread put in the kernel.
#[derive(Debug, Default)]
pub struct Kernel {
    /// Tunnel routes it installed.
    routes: BTreeSet<Route>,
    /// Pinned addresses: `Some(path)` added by yipd, `None` an existing
    /// host route that was there first.
    pins: BTreeMap<IpAddr, Option<Path>>,
    /// Each family's exit (IPv4, IPv6) after the last pass.
    exits: [ExitState; 2],
}

impl Kernel {
    /// Records a family's exit state, logging each change once.
    fn note_exit(&mut self, v4: bool, state: ExitState) {
        let slot = &mut self.exits[usize::from(!v4)];
        if *slot == state {
            return;
        }
        match state.describe(v4) {
            Some(line) if matches!(state, ExitState::Held(_)) => {
                eprintln!("yipd: warning: {line}");
            }
            Some(line) => eprintln!("yipd: {line}"),
            None => {
                let fam = if v4 { "v4" } else { "v6" };
                eprintln!("yipd: exit {fam} off");
            }
        }
        *slot = state;
    }

    /// Each family's exit state after the last pass (IPv4, IPv6).
    pub fn exits(&self) -> &[ExitState; 2] {
        &self.exits
    }
}

/// Brings the kernel to `desired` through `ops`:
///
/// 1. tunnel routes no longer wanted go (exit halves before any pin);
/// 2. each wanted pin is added, or re-applied with the current path;
/// 3. missing tunnel routes go in. A family's two exit halves go in as a
///    pair or not at all: both are looked up first, and if either is
///    refused (an operator's route holds it) neither stays in, since one
///    half alone would send half the traffic outside the tunnel. Nor do
///    they go in while one of the family's pins failed;
/// 4. pins no longer wanted go, by exactly the path that was added, but
///    not while an exit half of their family is still in the kernel.
///
/// A route whose add fails stays out, so the next call retries it; one
/// whose delete fails stays recorded, so the next call retries that too.
pub fn apply(ops: &mut dyn RouteOps, k: &mut Kernel, desired: &BTreeSet<Route>) {
    apply_known(ops, k, desired, true);
}

/// [`apply`], told whether any underlay address (peer endpoint, relay,
/// controller) is known at all. With none known, exits are held back in
/// both families: nothing is known to keep out of them. A known address that
/// needs no pin (loopback, or another family's) does not hold an exit back;
/// a pin wanted in a family that failed holds back that family's exit only.
pub fn apply_known(
    ops: &mut dyn RouteOps,
    k: &mut Kernel,
    desired: &BTreeSet<Route>,
    underlay_known: bool,
) {
    let mut want_pins = BTreeSet::new();
    let mut want_routes = BTreeSet::new();
    for &r in desired {
        match r {
            Route::Bypass(ip) => want_pins.insert(ip),
            r => want_routes.insert(r),
        };
    }

    let stale: Vec<Route> = k.routes.difference(&want_routes).copied().collect();
    for r in stale {
        let key = format!("ctrl route removal of {r:?}: ");
        match ops.delete(r) {
            Ok(()) => {
                k.routes.remove(&r);
                crate::netcfg::forget_logged(&key);
            }
            Err(e) => {
                if crate::netcfg::note_once(&format!("{key}{e}")) {
                    eprintln!("yipd: {key}{e} (retried)");
                }
            }
        }
    }

    // Why each family's exit is held, if it is: the first transient
    // reason (a pin that failed, retried soon) wins over a lasting one.
    let mut hold: [Option<Hold>; 2] = [None, None];
    let mut note = |v4: bool, h: Hold| {
        let slot = &mut hold[usize::from(!v4)];
        if slot
            .as_ref()
            .is_none_or(|old| h.transient && !old.transient)
        {
            *slot = Some(h);
        }
    };
    for &ip in &want_pins {
        let ours = k.pins.get(&ip).cloned().flatten();
        let host = match ip {
            IpAddr::V4(a) => Route::V4(a, 32),
            IpAddr::V6(a) => Route::V6(a, 128),
        };
        if want_routes.contains(&host) {
            // The set routes this underlay address into the tunnel itself:
            // no pin can keep it out, so the family's exit stays out until
            // the routes change.
            note(
                ip.is_ipv4(),
                Hold::lasting(format!("{ip} is routed into the tunnel ({host:?})")),
            );
            continue;
        }
        if !ops.can_pin() {
            note(
                ip.is_ipv4(),
                Hold::lasting(format!("cannot pin {ip} outside the tunnel on this OS")),
            );
            continue;
        }
        let result = ops
            .underlay_path(ip)
            .and_then(|p| ops.pin(ip, &p, ours.as_ref()).map(|how| (how, p)));
        match result {
            Ok((how, p)) => {
                k.pins.insert(ip, (how == Pinned::Added).then_some(p));
            }
            Err(e) => note(
                ip.is_ipv4(),
                Hold::transient(format!("pin of {ip} failed: {e}")),
            ),
        }
    }
    if !underlay_known {
        for v4 in [true, false] {
            note(v4, Hold::lasting("no underlay address known yet".into()));
        }
    }

    let missing: Vec<Route> = want_routes
        .difference(&k.routes)
        .copied()
        .filter(|r| r.exit_half().is_none())
        .collect();
    for r in missing {
        // A failure is logged; the next apply retries it.
        let _ = install(ops, k, r);
    }
    let [hold4, hold6] = hold;
    let states = [
        exit_pair(ops, k, &want_routes, true, hold4),
        exit_pair(ops, k, &want_routes, false, hold6),
    ];
    for (v4, state) in [true, false].into_iter().zip(states) {
        k.note_exit(v4, state);
    }

    let unwanted: Vec<IpAddr> = k
        .pins
        .keys()
        .filter(|ip| !want_pins.contains(*ip))
        .copied()
        .collect();
    for ip in unwanted {
        let v4 = ip.is_ipv4();
        // A pin stays while a half of an exit no longer wanted is stuck in
        // (its delete failed): the pin may be what keeps the tunnel's own
        // traffic out of it. Under a wanted exit, an address no longer in
        // the underlay (a peer roamed, a relay left) goes.
        let half_in = k.routes.iter().any(|r| r.exit_half() == Some(v4));
        let exit_wanted = pair_of(v4).iter().all(|r| want_routes.contains(r));
        if half_in && !exit_wanted {
            continue;
        }
        match k.pins.get(&ip) {
            Some(Some(p)) => match ops.unpin(ip, p) {
                Ok(()) => {
                    k.pins.remove(&ip);
                }
                // Kept, so the next pass (or shutdown) retries it.
                Err(e) => {
                    if crate::netcfg::note_once(&format!("ctrl underlay unpin {ip}: {e}")) {
                        eprintln!("yipd: ctrl underlay unpin of {ip}: {e} (retried)");
                    }
                }
            },
            _ => {
                k.pins.remove(&ip);
            }
        }
    }
}

/// Install `r`, recording it; a failure is logged (a refusal once).
fn install(ops: &mut dyn RouteOps, k: &mut Kernel, r: Route) -> Result<(), String> {
    match ops.replace(r) {
        Ok(()) => {
            k.routes.insert(r);
            Ok(())
        }
        Err(e) => {
            if crate::netcfg::first_refusal(&e) {
                eprintln!("yipd: ctrl route install: {e}");
            }
            Err(e)
        }
    }
}

/// The family's exit pair: `0.0.0.0/1` + `128.0.0.0/1`, or `::/1` + `8000::/1`.
fn pair_of(v4: bool) -> [Route; 2] {
    if v4 {
        [
            Route::V4(Ipv4Addr::UNSPECIFIED, 1),
            Route::V4(Ipv4Addr::new(128, 0, 0, 0), 1),
        ]
    } else {
        [
            Route::V6(Ipv6Addr::UNSPECIFIED, 1),
            Route::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
        ]
    }
}

/// Step 3 for one family's exit (`v4`). The one place an exit half goes in
/// or comes out, by one rule (fail closed): the family's halves are in the
/// kernel only as the full pair, only while both are wanted, and only while
/// every underlay address the family needs is pinned (`hold` false: each
/// wanted pin of the family succeeded on this pass, and some underlay
/// address is known). Anything else takes both out.
///
/// A recorded half that is no longer the tunnel's alone (an operator
/// deleted, replaced or shares it) has the tunnel's own route for it
/// removed before it is forgotten; if that fails, or the lookup does, the
/// pair counts as broken and comes out. A half alone asked for (a
/// `/1` without its sibling) is never installed.
fn exit_pair(
    ops: &mut dyn RouteOps,
    k: &mut Kernel,
    want_routes: &BTreeSet<Route>,
    v4: bool,
    hold: Option<Hold>,
) -> ExitState {
    let pair = pair_of(v4);
    let wanted = pair.iter().all(|r| want_routes.contains(r));
    let mut stuck = None;
    for r in pair {
        if !k.routes.contains(&r) {
            continue;
        }
        match ops.is_ours(r) {
            Ok(true) => {}
            Ok(false) => match ops.delete(r) {
                Ok(()) => {
                    k.routes.remove(&r);
                }
                Err(e) => stuck = Some(format!("{r:?} could not be removed: {e}")),
            },
            // Not knowing whether the pair is still whole counts as broken.
            Err(e) => stuck = Some(format!("{r:?} could not be looked up: {e}")),
        }
    }
    let state = if !pair.iter().any(|r| want_routes.contains(r)) {
        ExitState::Off
    } else if !wanted {
        ExitState::Held(Hold::lasting("only one /1 half is asked for".into()))
    } else if let Some(e) = stuck {
        ExitState::Held(Hold::transient(e))
    } else if let Some(h) = hold {
        ExitState::Held(h)
    } else {
        let missing: Vec<Route> = pair
            .iter()
            .copied()
            .filter(|r| !k.routes.contains(r))
            .collect();
        // Look every missing half up before installing any. Refused (a
        // route of someone else's there) lasts until the routes change; a
        // failed install is retried soon.
        let refused = missing
            .iter()
            .find_map(|&r| ops.check(r).err().map(Hold::lasting))
            .or_else(|| {
                missing.iter().find_map(|&r| match ops.replace(r) {
                    Ok(()) => {
                        k.routes.insert(r);
                        None
                    }
                    Err(e) => Some(Hold::transient(format!("install of {r:?} failed: {e}"))),
                })
            });
        match refused {
            None => return ExitState::Up,
            Some(h) => ExitState::Held(h),
        }
    };
    // Not allowed in: both halves come out.
    for r in pair {
        if !k.routes.contains(&r) {
            continue;
        }
        match ops.delete(r) {
            Ok(()) => {
                k.routes.remove(&r);
            }
            Err(e) => {
                if crate::netcfg::note_once(&format!("ctrl exit half {r:?} removal: {e}")) {
                    eprintln!("yipd: warning: exit half {r:?} could not be removed (retried): {e}");
                }
            }
        }
    }
    state
}

/// Why a family's exit is held back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    pub reason: String,
    /// Clears by itself (a failed pin, lookup or install): retried within
    /// a second. Otherwise only a change to the underlay or the routes
    /// clears it, which brings a new set: retried at the refresh.
    pub transient: bool,
}

impl Hold {
    fn transient(reason: String) -> Self {
        Self {
            reason,
            transient: true,
        }
    }
    fn lasting(reason: String) -> Self {
        Self {
            reason,
            transient: false,
        }
    }
}

/// A family's exit, as the last pass left it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ExitState {
    /// No exit asked for.
    #[default]
    Off,
    /// Both halves in.
    Up,
    /// Asked for, not in: why.
    Held(Hold),
}

impl ExitState {
    /// For status and logs: `None` when no exit is asked for.
    pub fn describe(&self, v4: bool) -> Option<String> {
        let fam = if v4 { "v4" } else { "v6" };
        match self {
            ExitState::Off => None,
            ExitState::Up => Some(format!("exit {fam} up")),
            ExitState::Held(h) => Some(format!("exit {fam} held: {}", h.reason)),
        }
    }
}

/// The route thread's next early retry: none once every wanted exit half
/// is in, else 100 ms, doubling each time up to 1 s.
fn next_retry(prev: Option<Duration>, exit_missing: bool) -> Option<Duration> {
    exit_missing.then(|| {
        prev.map_or(Duration::from_millis(100), |d| {
            (d * 2).min(Duration::from_secs(1))
        })
    })
}

/// Passes over the empty set at shutdown before giving up (a delete that
/// fails is retried, and a pin comes out only once its family's exit has).
const SHUTDOWN_PASSES: usize = 3;

/// Takes every route and pin of yipd's out of the kernel.
fn clear(ops: &mut dyn RouteOps, k: &mut Kernel) {
    for pass in 0..SHUTDOWN_PASSES {
        apply_known(ops, k, &BTreeSet::new(), true);
        if k.routes.is_empty() && k.pins.is_empty() {
            return;
        }
        if pass + 1 < SHUTDOWN_PASSES {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    eprintln!(
        "yipd: ctrl routes left at shutdown: {:?}, pins {:?}",
        k.routes,
        k.pins.keys().collect::<Vec<_>>()
    );
}

/// Handle to the background route thread (`yipd-ctrl-routes`). Dropping it
/// stops the thread, which first takes every route and pin of yipd's out
/// of the kernel; the drop waits for that.
pub struct RouteSync {
    inner: Inner,
    /// Each family's exit after the thread's last pass, for status.
    exits: std::sync::Arc<std::sync::Mutex<[ExitState; 2]>>,
}

/// Tests: builds a route thread's [`RouteOps`] for a device.
#[cfg(test)]
pub(crate) type MakeOps = std::sync::Arc<dyn Fn(String) -> Box<dyn RouteOps> + Send + Sync>;

/// Tests: an inline handle's ops, kernel record, and last set.
#[cfg(test)]
type InlineState = (Box<dyn RouteOps>, Kernel, BTreeSet<Route>, bool);

enum Inner {
    Thread {
        tx: Option<mpsc::Sender<(BTreeSet<Route>, bool)>>,
        handle: Option<std::thread::JoinHandle<()>>,
    },
    /// Tests: applied in the caller, so a step's effect is seen at once.
    #[cfg(test)]
    Inline(std::sync::Mutex<InlineState>),
}

impl std::fmt::Debug for RouteSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteSync")
    }
}

/// Set by SIGTERM/SIGINT when the route thread took the signals (nothing
/// else in the process had): it clears the kernel, then ends the process
/// as the signal would have.
static TERM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How often a route thread that took the signals looks at [`TERM`].
const TERM_POLL: Duration = Duration::from_millis(200);

impl RouteSync {
    /// Starts the thread. If nothing else in the process handles SIGTERM
    /// and SIGINT, the thread does: on one it takes yipd's routes and pins
    /// out of the kernel, then ends the process as the signal would have.
    /// (Otherwise the process stops its shards on a signal, and dropping
    /// this handle clears the kernel.)
    pub fn spawn(ops: Box<dyn RouteOps>) -> Result<Self, String> {
        let watch = !yip_io::signal::stop_flag_installed()
            && match yip_io::signal::stop_on_term(&TERM) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("yipd: ctrl routes: cannot handle SIGTERM/SIGINT ({e}); a signal leaves pins in");
                    false
                }
            };
        Self::spawn_with_refresh(ops, REFRESH, watch.then_some(&TERM))
    }

    fn spawn_with_refresh(
        mut ops: Box<dyn RouteOps>,
        refresh: Duration,
        term: Option<&'static std::sync::atomic::AtomicBool>,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<(BTreeSet<Route>, bool)>();
        let exits = std::sync::Arc::new(std::sync::Mutex::new(<[ExitState; 2]>::default()));
        let shown = std::sync::Arc::clone(&exits);
        let handle = std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let mut kernel = Kernel::default();
                let mut desired = (BTreeSet::new(), false);
                // While a wanted exit half is not in, retry soon (from
                // 100 ms, doubling to 1 s) rather than at the next refresh.
                let mut retry = None::<Duration>;
                let mut due = std::time::Instant::now() + refresh;
                loop {
                    let now = std::time::Instant::now();
                    let mut wait = due.saturating_duration_since(now);
                    if term.is_some() {
                        wait = wait.min(TERM_POLL);
                    }
                    let pass = match rx.recv_timeout(wait) {
                        Ok(d) => {
                            desired = d;
                            true
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => std::time::Instant::now() >= due,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    if term.is_some_and(|t| t.load(std::sync::atomic::Ordering::Relaxed)) {
                        clear(ops.as_mut(), &mut kernel);
                        yip_io::signal::terminate();
                    }
                    if !pass {
                        continue;
                    }
                    // Only the latest set matters.
                    while let Ok(newer) = rx.try_recv() {
                        desired = newer;
                    }
                    apply_known(ops.as_mut(), &mut kernel, &desired.0, desired.1);
                    shown
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone_from(kernel.exits());
                    retry = next_retry(retry, exit_missing(&kernel, &desired.0));
                    due = std::time::Instant::now() + retry.unwrap_or(refresh).min(refresh);
                }
                clear(ops.as_mut(), &mut kernel);
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self {
            inner: Inner::Thread {
                tx: Some(tx),
                handle: Some(handle),
            },
            exits,
        })
    }

    /// Tests: a handle that applies each set (and each [`refresh`]) at once.
    ///
    /// [`refresh`]: Self::refresh
    #[cfg(test)]
    pub(crate) fn inline(ops: Box<dyn RouteOps>) -> Self {
        Self {
            inner: Inner::Inline(std::sync::Mutex::new((
                ops,
                Kernel::default(),
                BTreeSet::new(),
                false,
            ))),
            exits: std::sync::Arc::default(),
        }
    }

    /// Tests: one refresh pass of an inline handle, as the thread's timer.
    #[cfg(test)]
    pub(crate) fn refresh(&self) {
        if let Inner::Inline(m) = &self.inner {
            let (ops, k, d, known) = &mut *m.lock().unwrap();
            apply_known(ops.as_mut(), k, d, *known);
            self.exits.lock().unwrap().clone_from(k.exits());
        }
    }

    /// Each family's exit after the last pass, as status lines: why one
    /// asked for is not in, or that it is up.
    pub fn exit_status(&self) -> Vec<String> {
        let exits = self
            .exits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [true, false]
            .into_iter()
            .zip(exits.iter())
            .filter_map(|(v4, e)| e.describe(v4))
            .collect()
    }

    /// Hands the full desired set to the thread without blocking, with
    /// whether any underlay address is known ([`apply_known`]).
    pub fn set(&self, desired: BTreeSet<Route>, underlay_known: bool) {
        match &self.inner {
            Inner::Thread { tx, .. } => {
                if let Some(tx) = tx {
                    let _ = tx.send((desired, underlay_known));
                }
            }
            #[cfg(test)]
            Inner::Inline(m) => {
                let (ops, k, d, known) = &mut *m.lock().unwrap();
                *d = desired;
                *known = underlay_known;
                apply_known(ops.as_mut(), k, d, *known);
                self.exits.lock().unwrap().clone_from(k.exits());
            }
        }
    }
}

/// Whether the thread should pass again soon: a family's exit is held
/// for a transient reason, or a half of an exit no longer asked for is
/// still in (its removal failed). A lasting hold (nothing to pin with, a
/// covered host route, a lone `/1`, someone else's route) waits for the
/// refresh or the next set.
fn exit_missing(k: &Kernel, desired: &BTreeSet<Route>) -> bool {
    [true, false].into_iter().any(|v4| {
        let pair = pair_of(v4);
        let wanted = pair.iter().all(|r| desired.contains(r));
        let transient = matches!(
            &k.exits[usize::from(!v4)],
            ExitState::Held(Hold {
                transient: true,
                ..
            })
        );
        transient || (!wanted && pair.iter().any(|r| k.routes.contains(r)))
    })
}

impl Drop for RouteSync {
    fn drop(&mut self) {
        match &mut self.inner {
            Inner::Thread { tx, handle } => {
                drop(tx.take());
                if let Some(h) = handle.take() {
                    let _ = h.join();
                }
            }
            #[cfg(test)]
            Inner::Inline(m) => {
                let (ops, k, ..) = m
                    .get_mut()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                clear(ops.as_mut(), k);
            }
        }
    }
}

#[cfg(test)]
mod sys_route_tests {
    use super::*;

    /// A BSD cannot pin an underlay address yet: every pin step fails, so
    /// `apply` holds exit routes back instead of black-holing the tunnel.
    #[test]
    fn bsd_pins_fail_so_exit_routes_wait() {
        for os in [crate::netcfg::Os::FreeBsd, crate::netcfg::Os::OpenBsd] {
            let mut r = SysRoute::new("tun0", os);
            let ip: IpAddr = "192.0.2.7".parse().unwrap();
            let e = r.underlay_path(ip).unwrap_err();
            assert!(
                e.contains("192.0.2.7") && e.contains("not supported"),
                "{e}"
            );
            let p = Path {
                via: None,
                dev: "em0".into(),
            };
            assert!(r.pin(ip, &p, None).is_err());
            assert!(r.unpin(ip, &p).is_err());
        }
    }

    /// An install that cannot be done says so, and touches nothing: with no
    /// address on the device OpenBSD has no gateway to route through, and
    /// where `route -n get` cannot be read (a non-BSD `route`) the lookup
    /// fails closed first.
    #[test]
    fn a_bsd_install_reports_failure() {
        let mut r = SysRoute::new("yip-no-such-dev", crate::netcfg::Os::OpenBsd);
        let e = r
            .replace(Route::v4("10.255.0.0".parse().unwrap(), 16))
            .unwrap_err();
        assert!(e.contains("10.255.0.0"), "{e}");
    }

    /// Off a BSD, `route -n get` gives no answer a BSD lookup can read (no
    /// `route`, or Linux's own): a delete fails closed instead of claiming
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
            let c = r.check(Route::v4("10.255.0.0".parse().unwrap(), 16));
            assert!(c.unwrap_err().contains("not touching"));
            assert!(r
                .is_ours(Route::v4("10.255.0.0".parse().unwrap(), 16))
                .is_err());
        }
    }

    #[test]
    fn routes_cover_their_prefix() {
        let v4 = Route::V4("10.1.0.0".parse().unwrap(), 16);
        assert_eq!(v4.net_prefix(), ("10.1.0.0".parse().unwrap(), 16));
        let v6 = Route::V6("fd00::".parse().unwrap(), 8);
        assert_eq!(v6.net_prefix(), ("fd00::".parse().unwrap(), 8));
        let b4 = Route::Bypass("192.0.2.1".parse().unwrap());
        assert_eq!(b4.net_prefix().1, 32);
        let b6 = Route::Bypass("2001:db8::1".parse().unwrap());
        assert_eq!(b6.net_prefix().1, 128);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// An operator's route for a prefix is never replaced or deleted: the
    /// install is refused, and the removal leaves it; the tunnel's own is
    /// replaced and removed by device; a failed lookup touches nothing.
    #[cfg(unix)]
    #[test]
    fn ip_routes_are_looked_up_and_only_the_tunnels_are_touched() {
        let v4 = Route::v4("10.1.2.3".parse().unwrap(), 24);
        let v6 = Route::v6("fd00::1".parse().unwrap(), 128);
        let (mut ip, log) = fake_ip("lookup", "", "", "NEVER", "");
        let exact = log.with_file_name("exact");
        // Nothing there: added; nothing to delete.
        ip.replace(v6).unwrap();
        ip.delete(v6).unwrap();
        // The tunnel's own: replaced, then deleted by device.
        std::fs::write(&exact, "10.1.2.0/24 dev yip0 scope link\n").unwrap();
        assert_eq!(ip.is_ours(v4), Ok(true));
        ip.replace(v4).unwrap();
        ip.delete(v4).unwrap();
        // An operator's: refused and left alone.
        std::fs::write(&exact, "10.1.2.0/24 via 192.0.2.1 dev eth0 proto static\n").unwrap();
        assert_eq!(ip.is_ours(v4), Ok(false));
        let e = ip.replace(v4).unwrap_err();
        assert!(e.contains("10.1.2.0/24") && e.contains("eth0"), "{e}");
        assert_eq!(ip.check(v4), Err(e));
        ip.delete(v4).unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-6 route add fd00::1/128 dev yip0\n\
             -4 route replace 10.1.2.0/24 dev yip0\n\
             -4 route del 10.1.2.0/24 dev yip0\n"
        );
        // A lookup that fails touches nothing.
        std::fs::write(log.with_file_name("exact-fails"), "").unwrap();
        assert!(ip.is_ours(v4).is_err());
        assert!(ip.replace(v4).unwrap_err().contains("not touching"));
        assert!(ip.delete(v4).is_err());
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 3);
    }

    #[test]
    fn an_exit_route_is_split_and_pins_the_underlay_of_its_family() {
        let lan = Route::v4("10.1.0.0".parse().unwrap(), 16);
        let peer4: IpAddr = "198.51.100.7".parse().unwrap();
        let peer6: IpAddr = "2001:db8::7".parse().unwrap();
        // No exit route: nothing changes, nothing is pinned.
        assert_eq!(for_kernel(&set(&[lan]), [peer4, peer6]), set(&[lan]));

        let k = for_kernel(
            &set(&[lan, Route::v4(Ipv4Addr::UNSPECIFIED, 0)]),
            [peer4, peer6],
        );
        assert_eq!(
            k,
            set(&[
                lan,
                Route::V4(Ipv4Addr::UNSPECIFIED, 1),
                Route::V4("128.0.0.0".parse().unwrap(), 1),
                Route::Bypass(peer4),
            ])
        );
        let k = for_kernel(
            &set(&[Route::v6(Ipv6Addr::UNSPECIFIED, 0)]),
            [
                peer4,
                peer6,
                "::ffff:198.51.100.8".parse().unwrap(),
                "::1".parse().unwrap(),
                "ff02::1".parse().unwrap(),
                "::".parse().unwrap(),
            ],
        );
        assert_eq!(
            k,
            set(&[
                Route::V6(Ipv6Addr::UNSPECIFIED, 1),
                Route::V6("8000::".parse().unwrap(), 1),
                Route::Bypass(peer6),
            ]),
            "IPv4 (mapped too) is not pinned for an IPv6-only exit; junk never is"
        );
        let k = for_kernel(
            &set(&[Route::v4(Ipv4Addr::UNSPECIFIED, 0)]),
            [
                "::ffff:198.51.100.8".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
                "0.0.0.0".parse().unwrap(),
                "224.0.0.1".parse().unwrap(),
            ],
        );
        assert!(k.contains(&Route::Bypass("198.51.100.8".parse().unwrap())));
        assert_eq!(k.len(), 3, "{k:?}");
    }

    /// An underlay address the set also routes into the tunnel cannot be
    /// kept out of an exit: that family's exit stays out (fail closed).
    #[test]
    fn an_underlay_address_the_mesh_routes_itself_holds_the_exit_back() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let host = Route::v4("198.51.100.7".parse().unwrap(), 32);
        let k = for_kernel(&set(&[Route::v4(Ipv4Addr::UNSPECIFIED, 0), host]), [x]);
        assert!(k.contains(&Route::Bypass(x)), "{k:?}");
        let mut ops = Fake::default();
        let mut kernel = Kernel::default();
        apply(&mut ops, &mut kernel, &k);
        assert_eq!(kernel.routes, set(&[host]), "the exit stays out");
        assert!(kernel.pins.is_empty());
    }

    fn path(via: Option<&str>, dev: &str) -> Path {
        Path {
            via: via.map(|v| v.parse().unwrap()),
            dev: dev.into(),
        }
    }

    #[test]
    fn default_routes_are_parsed_off_the_tunnel_and_through_multipath() {
        let out = "default dev yip0 scope link\n\
                   default via 192.0.2.1 dev eth0 proto dhcp metric 100\n";
        assert_eq!(
            parse_default_route(out, "yip0"),
            Some(path(Some("192.0.2.1"), "eth0"))
        );
        assert_eq!(
            parse_default_route("default dev ppp0 scope link\n", "yip0"),
            Some(path(None, "ppp0"))
        );
        let multi = "default proto ra metric 1024 pref medium\n\
                     \tnexthop via inet6 fe80::1 dev yip0 weight 1\n\
                     \tnexthop via inet6 fe80::2 dev wlan0 weight 1\n";
        assert_eq!(
            parse_default_route(multi, "yip0"),
            Some(path(Some("fe80::2"), "wlan0"))
        );
        assert_eq!(
            parse_default_route("10.0.0.0/8 via 192.0.2.1 dev eth0\n", "yip0"),
            None
        );
        assert_eq!(
            parse_default_route(
                "10.0.0.0/8 dev eth0\n\tnexthop via 192.0.2.1 dev eth1\n",
                "yip0"
            ),
            None,
            "nexthops of another route do not count"
        );
        assert_eq!(parse_default_route("default via 192.0.2.1\n", "yip0"), None);
        assert_eq!(parse_default_route("", "yip0"), None);
    }

    #[test]
    fn route_get_gives_the_current_path_unless_it_is_the_tunnel_or_local() {
        assert_eq!(
            parse_route_get(
                "198.51.100.7 via 192.168.1.1 dev wlan0 src 192.168.1.50 uid 0\n    cache\n",
                "yip0"
            ),
            Some(path(Some("192.168.1.1"), "wlan0"))
        );
        assert_eq!(
            parse_route_get("192.168.1.5 dev wlan0 src 192.168.1.50 uid 0\n", "yip0"),
            Some(path(None, "wlan0")),
            "a LAN peer stays direct"
        );
        assert_eq!(
            parse_route_get("198.51.100.7 dev yip0 src 10.55.0.1\n", "yip0"),
            None
        );
        assert_eq!(
            parse_route_get("local 192.168.1.50 dev lo table local\n", "yip0"),
            None
        );
        assert_eq!(parse_route_get("", "yip0"), None);
    }

    #[test]
    fn pin_commands_carry_the_path() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            IpRoute::pin_argv("add", x, &path(Some("192.0.2.1"), "eth0")),
            [
                "-4",
                "route",
                "add",
                "198.51.100.7/32",
                "via",
                "192.0.2.1",
                "dev",
                "eth0",
                "proto",
                "149"
            ]
        );
        assert_eq!(
            IpRoute::pin_argv("del", "2001:db8::7".parse().unwrap(), &path(None, "ppp0")),
            [
                "-6",
                "route",
                "del",
                "2001:db8::7/128",
                "dev",
                "ppp0",
                "proto",
                "149"
            ]
        );
    }

    /// An `ip` stand-in run through `sh` (never exec'd itself, so no
    /// ETXTBSY race with other tests forking). `show default` and `route
    /// get` print `get_out`/`default_out`; other commands are logged, and
    /// fail with `fail_err` on stderr when the command contains `fail_on`.
    fn fake_ip(
        tag: &str,
        get_out: &str,
        default_out: &str,
        fail_on: &str,
        fail_err: &str,
    ) -> (IpRoute, std::path::PathBuf) {
        let dir = crate::ctrl_state::test_dir(&format!("fake-ip-{tag}"));
        let log = dir.join("log");
        let script = dir.join("ip.sh");
        std::fs::write(
            &script,
            format!(
                "case \"$*\" in\n\
                 *' get '*) printf '%s\\n' '{get_out}';;\n\
                 *'show default'*) printf '%s\\n' '{default_out}';;\n\
                 *'show exact'*) [ -e '{dir}/exact-fails' ] && {{ echo 'Error: boom' >&2; exit 1; }}\n\
                    cat '{dir}/exact' 2>/dev/null; exit 0;;\n\
                 *) echo \"$*\" >> '{log}'\n\
                    case \"$*\" in *'{fail_on}'*) echo '{fail_err}' >&2; exit 2;; esac;;\n\
                 esac\n",
                log = log.display(),
                dir = dir.display()
            ),
        )
        .unwrap();
        let ip = IpRoute {
            device: "yip0".into(),
            program: "sh".into(),
            pre_args: vec![script.to_str().unwrap().into()],
        };
        (ip, log)
    }

    #[cfg(unix)]
    #[test]
    fn pins_follow_the_current_path_and_respect_existing_routes() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        // route get points into the tunnel: fall back to the default route.
        let (mut ip, log) = fake_ip(
            "pin",
            "198.51.100.7 dev yip0 src 10.55.0.1",
            "default via 192.0.2.1 dev eth0",
            "NEVER",
            "",
        );
        let p = ip.underlay_path(x).unwrap();
        assert_eq!(p, path(Some("192.0.2.1"), "eth0"));
        let exact = log.with_file_name("exact");
        assert_eq!(ip.pin(x, &p, None), Ok(Pinned::Added));
        // Still the pin yipd added: replaced with the current path.
        std::fs::write(&exact, "198.51.100.7 via 192.0.2.1 dev eth0 proto 149\n").unwrap();
        assert_eq!(ip.pin(x, &p, Some(&p)), Ok(Pinned::Added));
        // Gone (a link went down): added again.
        std::fs::write(&exact, "").unwrap();
        assert_eq!(ip.pin(x, &p, Some(&p)), Ok(Pinned::Added));
        // Someone else's host route there now: left alone, no longer ours.
        for other in [
            "198.51.100.7 via 192.0.2.99 dev eth1 proto static\n",
            "198.51.100.7 via 192.0.2.1 dev eth0\n198.51.100.7 dev wg0 metric 5\n",
            "198.51.100.7 proto static \\\tnexthop via 192.0.2.1 dev eth0 weight 1\n",
        ] {
            std::fs::write(&exact, other).unwrap();
            assert_eq!(ip.pin(x, &p, Some(&p)), Ok(Pinned::Exists), "{other}");
        }
        ip.unpin(x, &p).unwrap();
        // The route is the tunnel's own: replaced, and deleted by device.
        std::fs::write(log.with_file_name("exact"), "10.0.0.0/8 dev yip0\n").unwrap();
        ip.replace(Route::v4("10.0.0.0".parse().unwrap(), 8))
            .unwrap();
        ip.delete(Route::v4("10.0.0.0".parse().unwrap(), 8))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-4 route add 198.51.100.7/32 via 192.0.2.1 dev eth0 proto 149\n\
             -4 route replace 198.51.100.7/32 via 192.0.2.1 dev eth0 proto 149\n\
             -4 route add 198.51.100.7/32 via 192.0.2.1 dev eth0 proto 149\n\
             -4 route del 198.51.100.7/32 via 192.0.2.1 dev eth0 proto 149\n\
             -4 route replace 10.0.0.0/8 dev yip0\n\
             -4 route del 10.0.0.0/8 dev yip0\n"
        );
        // A stale pin of ours beside an operator's host route: the
        // operator's serves, ours comes out.
        std::fs::write(
            &exact,
            "198.51.100.7 via 192.0.2.1 dev eth0 proto 149\n198.51.100.7 dev wg0 metric 5\n",
        )
        .unwrap();
        assert_eq!(ip.pin(x, &p, Some(&p)), Ok(Pinned::Exists));
        assert!(std::fs::read_to_string(&log)
            .unwrap()
            .ends_with("-4 route del 198.51.100.7/32 via 192.0.2.1 dev eth0 proto 149\n"));

        // A direct path is copied as is.
        let (mut ip, _) = fake_ip(
            "direct",
            "192.168.1.5 dev wlan0 src 192.168.1.50",
            "",
            "NEVER",
            "",
        );
        assert_eq!(ip.underlay_path(x).unwrap(), path(None, "wlan0"));

        // An existing host route is left alone; other errors are errors.
        let (mut ip, log) = fake_ip("exists", "", "", "add", "RTNETLINK answers: File exists");
        let eth0 = path(None, "eth0");
        assert_eq!(ip.pin(x, &eth0, None), Ok(Pinned::Exists));
        std::fs::write(
            log.with_file_name("exact"),
            "198.51.100.7 dev eth0 proto 149\n",
        )
        .unwrap();
        let err = ip.pin(x, &eth0, Some(&eth0)).err().unwrap_or_default();
        assert!(err.is_empty(), "replace does not contain 'add': {err}");
        // A pin of ours another path took over, still tagged: ours, moved;
        // untagged on our very path: the operator's.
        let eth1 = path(Some("192.0.2.9"), "eth1");
        let tagged = "198.51.100.7 via 192.0.2.9 dev eth1 proto 149\n";
        std::fs::write(log.with_file_name("exact"), tagged).unwrap();
        assert_eq!(ip.pin(x, &eth0, Some(&eth1)), Ok(Pinned::Added));
        std::fs::write(log.with_file_name("exact"), "198.51.100.7 dev eth0\n").unwrap();
        assert_eq!(ip.pin(x, &eth0, Some(&eth0)), Ok(Pinned::Exists));
        // An add that finds yipd's own pin there (tagged `proto 149`, left
        // by an earlier yipd) takes it back; an untagged
        // one with the same path is the operator's.
        std::fs::write(log.with_file_name("exact"), "198.51.100.7 dev eth0\n").unwrap();
        assert_eq!(ip.pin(x, &eth0, None), Ok(Pinned::Exists));
        let tagged = "198.51.100.7 via 192.0.2.9 dev eth1 proto 149\n";
        std::fs::write(log.with_file_name("exact"), tagged).unwrap();
        assert_eq!(ip.pin(x, &eth0, None), Ok(Pinned::Added));
        assert!(std::fs::read_to_string(&log)
            .unwrap()
            .ends_with("-4 route replace 198.51.100.7/32 dev eth0 proto 149\n"));
        // A lookup that fails leaves a pin of ours as it is.
        std::fs::write(log.with_file_name("exact-fails"), "").unwrap();
        assert!(ip.pin(x, &eth0, Some(&eth0)).unwrap_err().contains("boom"));
        let (mut ip, _) = fake_ip(
            "err",
            "",
            "",
            "route",
            "RTNETLINK answers: Network is unreachable",
        );
        let err = ip.pin(x, &path(None, "eth0"), None).unwrap_err();
        assert!(err.contains("Network is unreachable"), "{err}");
        let (mut ip, log) = fake_ip(
            "replace-exists",
            "",
            "",
            "replace",
            "RTNETLINK answers: File exists",
        );
        let eth0 = path(None, "eth0");
        std::fs::write(
            log.with_file_name("exact"),
            "198.51.100.7 dev eth0 proto 149\n",
        )
        .unwrap();
        assert!(
            ip.pin(x, &eth0, Some(&eth0)).is_err(),
            "only an add may find one there"
        );
        std::fs::write(log.with_file_name("exact"), "10.0.0.0/8 dev yip0\n").unwrap();
        assert!(ip
            .replace(Route::v4("10.0.0.0".parse().unwrap(), 8))
            .unwrap_err()
            .contains("File exists"));

        // No path at all.
        let (mut ip, _) = fake_ip("nopath", "", "", "NEVER", "");
        let err = ip.underlay_path(x).unwrap_err();
        assert!(
            err.contains("no -4 route to 198.51.100.7 outside yip0"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_ip_program_is_an_error() {
        let r = Route::v4("10.0.0.0".parse().unwrap(), 8);
        let mut missing = IpRoute {
            device: "d".into(),
            program: "/nonexistent/ip".into(),
            pre_args: Vec::new(),
        };
        assert!(missing
            .replace(r)
            .unwrap_err()
            .contains("run /nonexistent/ip"));
        assert!(missing.delete(r).is_err());
        assert!(missing.underlay_path("192.0.2.1".parse().unwrap()).is_err());
    }

    #[derive(Default, Clone)]
    struct Log(Arc<Mutex<Vec<String>>>);

    #[derive(Default)]
    struct Fake {
        log: Log,
        fail_add: Option<Route>,
        /// Routes refused as someone else's (by `check` and `replace`).
        refuse: BTreeSet<Route>,
        /// Routes whose removal fails.
        fail_delete: BTreeSet<Route>,
        /// Routes the lookup no longer finds the tunnel's alone.
        taken: BTreeSet<Route>,
        /// Pins that fail, and ones that find a route already there.
        fail_pin: BTreeSet<IpAddr>,
        exists: BTreeSet<IpAddr>,
        /// The path each lookup returns.
        via: String,
    }

    impl RouteOps for Fake {
        fn replace(&mut self, r: Route) -> Result<(), String> {
            self.log.0.lock().unwrap().push(format!("add {r:?}"));
            self.check(r)?;
            if self.fail_add == Some(r) {
                return Err("boom".into());
            }
            Ok(())
        }
        fn is_ours(&mut self, r: Route) -> Result<bool, String> {
            Ok(!self.taken.contains(&r))
        }
        fn check(&mut self, r: Route) -> Result<(), String> {
            if self.refuse.contains(&r) {
                return Err(format!(
                    "not touching the route for {r:?}: it goes over eth9"
                ));
            }
            Ok(())
        }
        fn delete(&mut self, r: Route) -> Result<(), String> {
            self.log.0.lock().unwrap().push(format!("del {r:?}"));
            if self.fail_delete.contains(&r) {
                return Err("route get failed".into());
            }
            Ok(())
        }
        fn underlay_path(&mut self, _ip: IpAddr) -> Result<Path, String> {
            Ok(Path {
                via: None,
                dev: if self.via.is_empty() {
                    "eth0".into()
                } else {
                    self.via.clone()
                },
            })
        }
        fn pin(&mut self, ip: IpAddr, path: &Path, ours: Option<&Path>) -> Result<Pinned, String> {
            let replace = ours.is_some();
            let verb = if replace { "repin" } else { "pin" };
            self.log
                .0
                .lock()
                .unwrap()
                .push(format!("{verb} {ip} {}", path.dev));
            if self.fail_pin.contains(&ip) {
                Err("no path".into())
            } else if self.exists.contains(&ip) && !replace {
                Ok(Pinned::Exists)
            } else {
                Ok(Pinned::Added)
            }
        }
        fn unpin(&mut self, ip: IpAddr, path: &Path) -> Result<(), String> {
            self.log
                .0
                .lock()
                .unwrap()
                .push(format!("unpin {ip} {}", path.dev));
            Ok(())
        }
    }

    fn set(routes: &[Route]) -> BTreeSet<Route> {
        routes.iter().copied().collect()
    }

    #[test]
    fn routes_are_masked() {
        assert_eq!(
            Route::v4("192.168.1.77".parse().unwrap(), 24),
            Route::V4("192.168.1.0".parse().unwrap(), 24)
        );
        assert_eq!(
            Route::v4("10.1.2.3".parse().unwrap(), 0),
            Route::V4(Ipv4Addr::UNSPECIFIED, 0)
        );
        assert_eq!(
            Route::v4("10.1.2.3".parse().unwrap(), 40),
            Route::V4("10.1.2.3".parse().unwrap(), 32)
        );
        assert_eq!(
            Route::v6("fd00::77".parse().unwrap(), 64),
            Route::V6("fd00::".parse().unwrap(), 64)
        );
        assert_eq!(
            Route::v6("fd00::77".parse().unwrap(), 0),
            Route::V6(Ipv6Addr::UNSPECIFIED, 0)
        );
        assert_eq!(
            Route::v6("fd00::77".parse().unwrap(), 200),
            Route::V6("fd00::77".parse().unwrap(), 128)
        );
    }

    #[test]
    fn only_the_difference_is_applied() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let b = Route::v4("10.0.0.3".parse().unwrap(), 32);
        let c = Route::v6("fd00::3".parse().unwrap(), 128);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[a, b]));
        assert_eq!(k.routes, set(&[a, b]));
        log.0.lock().unwrap().clear();

        // Same set again: nothing runs.
        apply(&mut ops, &mut k, &set(&[a, b]));
        assert!(log.0.lock().unwrap().is_empty());

        // b goes, c comes: one delete (forgotten even though it failed), one add.
        apply(&mut ops, &mut k, &set(&[a, c]));
        assert_eq!(k.routes, set(&[a, c]));
        assert_eq!(
            *log.0.lock().unwrap(),
            vec![format!("del {b:?}"), format!("add {c:?}")]
        );
    }

    #[test]
    fn a_failed_add_is_retried_by_the_next_apply() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            fail_add: Some(a),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[a]));
        assert!(k.routes.is_empty());
        ops.fail_add = None;
        apply(&mut ops, &mut k, &set(&[a]));
        assert_eq!(k.routes, set(&[a]));
        assert_eq!(log.0.lock().unwrap().len(), 2);
    }

    fn halves4() -> [Route; 2] {
        [
            Route::V4(Ipv4Addr::UNSPECIFIED, 1),
            Route::V4("128.0.0.0".parse().unwrap(), 1),
        ]
    }

    #[test]
    fn pins_go_in_before_the_halves_and_out_after_them() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = halves4();
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        assert_eq!(
            *log.0.lock().unwrap(),
            vec![
                format!("pin {x} eth0"),
                format!("add {h1:?}"),
                format!("add {h2:?}")
            ]
        );
        log.0.lock().unwrap().clear();

        // Each apply re-pins ours with the current path.
        ops.via = "wwan0".into();
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        assert_eq!(*log.0.lock().unwrap(), vec![format!("repin {x} wwan0")]);
        log.0.lock().unwrap().clear();

        apply(&mut ops, &mut k, &set(&[]));
        assert_eq!(
            *log.0.lock().unwrap(),
            vec![
                format!("del {h1:?}"),
                format!("del {h2:?}"),
                format!("unpin {x} wwan0")
            ],
            "removed by the path it was last pinned with"
        );
        assert!(k.pins.is_empty() && k.routes.is_empty());
    }

    /// The log without the pin re-application every refresh repeats.
    fn routes_only(log: &Log) -> Vec<String> {
        log.0
            .lock()
            .unwrap()
            .iter()
            .filter(|l| !l.contains("pin "))
            .cloned()
            .collect()
    }

    /// With no underlay address known at all, an exit stays out: nothing
    /// is known to keep out of it. Once one is known it goes in.
    #[test]
    fn an_exit_waits_until_an_underlay_address_is_known() {
        let [h1, h2] = halves4();
        let mut ops = Fake::default();
        let mut k = Kernel::default();
        apply_known(&mut ops, &mut k, &set(&[h1, h2]), false);
        assert!(k.routes.is_empty());
        let x: IpAddr = "192.0.2.50".parse().unwrap();
        apply_known(&mut ops, &mut k, &for_kernel(&set(&[h1, h2]), [x]), true);
        assert!(k.routes.contains(&h1) && k.routes.contains(&h2));
    }

    /// The other family's underlay (or a loopback one) needs no pin for an
    /// exit: it goes in, IPv6-only with an IPv4 underlay and the reverse.
    #[test]
    fn an_exit_with_only_the_other_familys_underlay_goes_in() {
        let v4: IpAddr = "192.0.2.50".parse().unwrap();
        let v6: IpAddr = "2001:db8::50".parse().unwrap();
        let all6 = Route::V6(Ipv6Addr::UNSPECIFIED, 0);
        let all4 = Route::V4(Ipv4Addr::UNSPECIFIED, 0);
        for (exit, ip) in [
            (all6, v4),
            (all4, v6),
            (all4, IpAddr::from(Ipv4Addr::LOCALHOST)),
        ] {
            let want = for_kernel(&set(&[exit]), [ip]);
            assert!(
                !want.iter().any(|r| matches!(r, Route::Bypass(_))),
                "{want:?}"
            );
            let mut ops = Fake::default();
            let mut k = Kernel::default();
            apply_known(&mut ops, &mut k, &want, true);
            assert_eq!(k.routes.len(), 2, "{exit:?} with {ip}: {:?}", k.routes);
        }
    }

    /// A half the tunnel holds that an operator's route comes to share
    /// (another next hop at another metric) comes out of the kernel with
    /// its sibling; a removal that fails keeps the record, so it is retried.
    #[test]
    fn a_shared_half_is_removed_not_just_forgotten() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = halves4();
        let want = set(&[h1, h2, Route::Bypass(x)]);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &want);
        assert!(k.routes.contains(&h1) && k.routes.contains(&h2));

        ops.taken = set(&[h1]);
        ops.refuse = set(&[h1]);
        ops.fail_delete = set(&[h1]);
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &want);
        assert!(k.routes.contains(&h1), "kept while its removal fails");
        assert!(!k.routes.contains(&h2), "its sibling is out");
        assert!(routes_only(&log).contains(&format!("del {h1:?}")));

        ops.fail_delete.clear();
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &want);
        assert!(k.routes.is_empty(), "{:?}", k.routes);
        assert!(routes_only(&log).contains(&format!("del {h1:?}")));
    }

    /// An operator's route for one exit half keeps both out: one half alone
    /// would send half the traffic outside the tunnel. Refused after the
    /// pair went in, the half still in comes out. The other family is not
    /// affected.
    #[test]
    fn exit_halves_go_in_as_a_pair_or_not_at_all() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = halves4();
        let v6 = [
            Route::V6(Ipv6Addr::UNSPECIFIED, 1),
            Route::V6("8000::".parse().unwrap(), 1),
        ];
        let want = set(&[h1, h2, v6[0], v6[1], Route::Bypass(x)]);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            refuse: set(&[h2]),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&v6), "no IPv4 half; IPv6 unaffected");
        assert!(
            !log.0.lock().unwrap().contains(&format!("add {h1:?}")),
            "the free half is not installed either"
        );

        // The operator's route goes: both halves go in.
        ops.refuse.clear();
        apply(&mut ops, &mut k, &want);
        assert_eq!(
            k.routes,
            want.iter()
                .copied()
                .filter(|r| r.exit_half().is_some())
                .collect()
        );

        // An operator replaces a half the tunnel held (yipd still records
        // both): the lookup says so, and the other half comes out too.
        ops.taken = set(&[h1]);
        ops.refuse = set(&[h1]);
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&v6));
        // The tunnel's own h1 route is deleted by device (`ip route del ...
        // dev yip0`), which leaves the operator's alone.
        assert_eq!(
            routes_only(&log),
            vec![format!("del {h1:?}"), format!("del {h2:?}")]
        );

        // An operator deletes a half instead: it is put back.
        ops.taken.clear();
        ops.refuse.clear();
        apply(&mut ops, &mut k, &want);
        ops.taken = set(&[h2]);
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &want);
        assert_eq!(
            routes_only(&log),
            vec![format!("del {h2:?}"), format!("add {h2:?}")]
        );
        assert!(k.routes.contains(&h1) && k.routes.contains(&h2));
    }

    /// One half goes in, its sibling's install fails and the lone half's
    /// removal fails too: it stays recorded and goes the next time, and
    /// the pair goes in once both can.
    #[test]
    fn a_partial_pair_whose_removal_fails_is_retried() {
        let [h1, h2] = halves4();
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let want = set(&[h1, h2, Route::Bypass(x)]);
        let mut ops = Fake {
            fail_add: Some(h2),
            fail_delete: set(&[h1]),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&[h1]), "lone half kept for a retry");
        ops.fail_delete.clear();
        apply(&mut ops, &mut k, &want);
        assert!(k.routes.is_empty(), "the lone half came out");
        ops.fail_add = None;
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&[h1, h2]));
    }

    /// While a family's pin fails, a lone half of it (its sibling lost)
    /// comes out rather than wait.
    #[test]
    fn a_lone_half_comes_out_while_the_pins_fail() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = halves4();
        let mut ops = Fake::default();
        let mut k = Kernel::default();
        let want = set(&[h1, h2, Route::Bypass(x)]);
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&[h1, h2]));
        ops.taken = set(&[h2]);
        ops.fail_pin = [x].into_iter().collect();
        apply(&mut ops, &mut k, &want);
        assert!(k.routes.is_empty());
    }

    /// Both `/1` halves asked for as such are pinned around like a `/0`.
    #[test]
    fn an_explicit_pair_gets_underlay_pins_and_a_lone_half_none() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = pair_of(true);
        assert_eq!(
            for_kernel(&set(&[h1, h2]), [x]),
            set(&[h1, h2, Route::Bypass(x)])
        );
        assert_eq!(for_kernel(&set(&[h1]), [x]), set(&[h1]));
        let [v1, v2] = pair_of(false);
        let y: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(
            for_kernel(&set(&[v1, v2]), [x, y]),
            set(&[v1, v2, Route::Bypass(y)])
        );
        // A lone half asked for is never installed.
        let mut ops = Fake::default();
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &for_kernel(&set(&[h1]), [x]));
        assert!(k.routes.is_empty());
    }

    /// A removal that fails stays recorded and is retried; the family's
    /// pins stay while its exit half is still in, so the tunnel's own
    /// traffic never falls into it.
    #[test]
    fn a_failed_removal_is_retried_and_keeps_the_pins() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = halves4();
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        ops.fail_delete = set(&[h1]);
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &set(&[]));
        assert_eq!(k.routes, set(&[h1]), "kept for a retry");
        assert!(k.pins.contains_key(&x), "pin kept while a half is in");
        assert!(!log.0.lock().unwrap().iter().any(|l| l.starts_with("unpin")));
        ops.fail_delete.clear();
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &set(&[]));
        assert!(k.routes.is_empty() && k.pins.is_empty());
        assert_eq!(
            *log.0.lock().unwrap(),
            vec![format!("del {h1:?}"), format!("unpin {x} eth0")]
        );
    }

    #[test]
    fn a_family_whose_pin_failed_gets_no_exit_halves_until_it_succeeds() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let y: IpAddr = "2001:db8::7".parse().unwrap();
        let [h1, h2] = halves4();
        let [v6h, v6h2] = pair_of(false);
        let lan = Route::v4("10.1.0.0".parse().unwrap(), 16);
        let mut ops = Fake {
            fail_pin: [x].into(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        let want = set(&[h1, h2, v6h, v6h2, lan, Route::Bypass(x), Route::Bypass(y)]);
        apply(&mut ops, &mut k, &want);
        assert_eq!(
            k.routes,
            set(&[v6h, v6h2, lan]),
            "IPv4 halves held back, the rest in"
        );
        assert!(!k.pins.contains_key(&x) && k.pins.contains_key(&y));
        ops.fail_pin.clear();
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&[h1, h2, v6h, v6h2, lan]));
    }

    #[test]
    fn a_failed_ipv6_pin_holds_back_only_the_ipv6_halves() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let y: IpAddr = "2001:db8::7".parse().unwrap();
        let [h1, h2] = halves4();
        let [v6h, v6h2] = pair_of(false);
        let mut ops = Fake {
            fail_pin: [y].into(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(
            &mut ops,
            &mut k,
            &set(&[h1, h2, v6h, v6h2, Route::Bypass(x), Route::Bypass(y)]),
        );
        assert_eq!(k.routes, set(&[h1, h2]));
    }

    #[test]
    fn via_and_dev_are_read_in_any_order() {
        assert_eq!(
            parse_via_dev(&["dev", "eth0", "proto", "x", "via", "inet6", "fe80::1"]),
            (Some("fe80::1".parse().unwrap()), Some("eth0".into()))
        );
        assert_eq!(
            parse_via_dev(&["via", "inet", "192.0.2.1"]),
            (Some("192.0.2.1".parse().unwrap()), None)
        );
        assert_eq!(parse_via_dev(&["via"]), (None, None));
        assert_eq!(parse_via_dev(&["via", "bogus", "dev"]), (None, None));
        assert_eq!(
            parse_via_dev(&["metric", "dev", "wg0", "via", "10.0.0.1"]),
            (Some("10.0.0.1".parse().unwrap()), Some("wg0".into()))
        );
    }

    #[test]
    fn an_existing_host_route_is_used_but_never_removed() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = halves4();
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            exists: [x].into(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        assert_eq!(k.pins.get(&x), Some(&None));
        assert_eq!(
            k.routes,
            set(&[h1, h2]),
            "the existing route keeps x out of the tunnel"
        );
        // Still there next time: still not ours. Then it goes away: ours.
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        assert_eq!(k.pins.get(&x), Some(&None));
        ops.exists.clear();
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        assert!(matches!(k.pins.get(&x), Some(Some(_))));
        log.0.lock().unwrap().clear();
        ops.exists = [x].into();
        apply(&mut ops, &mut k, &set(&[]));
        assert!(log.0.lock().unwrap().contains(&format!("unpin {x} eth0")));

        // One that was never ours is not unpinned.
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[Route::Bypass(x)]));
        log.0.lock().unwrap().clear();
        apply(&mut ops, &mut k, &set(&[]));
        assert!(
            log.0.lock().unwrap().is_empty(),
            "{:?}",
            log.0.lock().unwrap()
        );
        assert!(k.pins.is_empty());
    }

    /// A shared kernel for the real thread: tunnel routes, pins, and a
    /// count of installs to fail first.
    #[derive(Default)]
    struct Shared {
        tun: BTreeSet<Route>,
        pins: BTreeSet<IpAddr>,
        fail_adds: usize,
    }

    struct SharedOps(std::sync::Arc<Mutex<Shared>>);

    impl RouteOps for SharedOps {
        fn replace(&mut self, r: Route) -> Result<(), String> {
            let mut s = self.0.lock().unwrap();
            if s.fail_adds > 0 {
                s.fail_adds -= 1;
                return Err("injected".into());
            }
            s.tun.insert(r);
            Ok(())
        }
        fn check(&mut self, _r: Route) -> Result<(), String> {
            Ok(())
        }
        fn is_ours(&mut self, r: Route) -> Result<bool, String> {
            Ok(self.0.lock().unwrap().tun.contains(&r))
        }
        fn delete(&mut self, r: Route) -> Result<(), String> {
            self.0.lock().unwrap().tun.remove(&r);
            Ok(())
        }
        fn underlay_path(&mut self, _ip: IpAddr) -> Result<Path, String> {
            Ok(Path {
                via: None,
                dev: "eth0".into(),
            })
        }
        fn pin(&mut self, ip: IpAddr, _p: &Path, _o: Option<&Path>) -> Result<Pinned, String> {
            self.0.lock().unwrap().pins.insert(ip);
            Ok(Pinned::Added)
        }
        fn unpin(&mut self, ip: IpAddr, _p: &Path) -> Result<(), String> {
            self.0.lock().unwrap().pins.remove(&ip);
            Ok(())
        }
    }

    /// The real thread retries a failed exit install within about a
    /// second (not at its refresh, an hour here), and dropping the handle
    /// takes every route and pin out before the drop returns.
    #[test]
    fn the_thread_retries_a_failed_exit_soon_and_clears_on_drop() {
        let state = std::sync::Arc::new(Mutex::new(Shared {
            fail_adds: 2,
            ..Shared::default()
        }));
        let sync = RouteSync::spawn_with_refresh(
            Box::new(SharedOps(std::sync::Arc::clone(&state))),
            Duration::from_secs(3600),
            None,
        )
        .unwrap();
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let start = std::time::Instant::now();
        sync.set(
            for_kernel(&set(&[Route::v4(Ipv4Addr::UNSPECIFIED, 0)]), [x]),
            true,
        );
        while state.lock().unwrap().tun.len() < 2 {
            assert!(start.elapsed() < Duration::from_secs(5), "not retried soon");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(state.lock().unwrap().pins.contains(&x));
        drop(sync);
        let s = state.lock().unwrap();
        assert!(s.tun.is_empty() && s.pins.is_empty());
    }

    /// Each hold carries its reason and class: a transient one (a failed
    /// pin or install) is retried soon, a lasting one (no pins on this OS,
    /// a covered host route, a lone `/1`, someone else's route) waits.
    #[test]
    fn holds_are_classed_and_only_transient_ones_retry_soon() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let [h1, h2] = pair_of(true);
        let exit = for_kernel(&set(&[Route::v4(Ipv4Addr::UNSPECIFIED, 0)]), [x]);
        let held = |k: &Kernel| match &k.exits()[0] {
            ExitState::Held(h) => Some(h.clone()),
            _ => None,
        };

        let mut ops = Fake {
            fail_pin: [x].into(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &exit);
        let h = held(&k).unwrap();
        assert!(
            h.transient && h.reason.contains("pin of 198.51.100.7 failed"),
            "{h:?}"
        );
        assert!(exit_missing(&k, &exit));

        let mut ops = Fake {
            fail_add: Some(h2),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &exit);
        assert!(held(&k).unwrap().transient);

        for (why, want, mut ops) in [
            (
                "routed into the tunnel",
                {
                    let mut e = exit.clone();
                    e.insert(Route::v4("198.51.100.7".parse().unwrap(), 32));
                    e
                },
                Fake::default(),
            ),
            ("only one /1 half", set(&[h1]), Fake::default()),
            (
                "refused",
                exit.clone(),
                Fake {
                    refuse: [h1].into(),
                    ..Default::default()
                },
            ),
        ] {
            let mut k = Kernel::default();
            apply(&mut ops, &mut k, &want);
            let h = held(&k).unwrap_or_else(|| panic!("{why}: {:?}", k.exits()));
            assert!(!h.transient, "{why}: {h:?}");
            assert!(!exit_missing(&k, &want), "{why}: waits for the refresh");
        }

        let mut k = Kernel::default();
        apply_known(&mut Fake::default(), &mut k, &exit, false);
        let h = held(&k).unwrap();
        assert!(!h.transient && h.reason.contains("no underlay"), "{h:?}");

        let mut k = Kernel::default();
        apply(&mut Fake::default(), &mut k, &exit);
        assert_eq!(k.exits()[0], ExitState::Up);
        assert_eq!(k.exits()[1], ExitState::Off);
        assert!(!exit_missing(&k, &exit));
        assert_eq!(k.exits()[0].describe(true).unwrap(), "exit v4 up");
        assert_eq!(ExitState::Off.describe(false), None);
    }

    /// A pinless backend (the BSDs') holds an exit for a lasting reason.
    #[test]
    fn a_backend_that_cannot_pin_holds_the_exit_without_fast_retries() {
        struct NoPins(Fake);
        impl RouteOps for NoPins {
            fn replace(&mut self, r: Route) -> Result<(), String> {
                self.0.replace(r)
            }
            fn check(&mut self, r: Route) -> Result<(), String> {
                self.0.check(r)
            }
            fn is_ours(&mut self, r: Route) -> Result<bool, String> {
                self.0.is_ours(r)
            }
            fn delete(&mut self, r: Route) -> Result<(), String> {
                self.0.delete(r)
            }
            fn underlay_path(&mut self, ip: IpAddr) -> Result<Path, String> {
                self.0.underlay_path(ip)
            }
            fn pin(&mut self, ip: IpAddr, p: &Path, o: Option<&Path>) -> Result<Pinned, String> {
                self.0.pin(ip, p, o)
            }
            fn unpin(&mut self, ip: IpAddr, p: &Path) -> Result<(), String> {
                self.0.unpin(ip, p)
            }
            fn can_pin(&self) -> bool {
                false
            }
        }
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let exit = for_kernel(&set(&[Route::v4(Ipv4Addr::UNSPECIFIED, 0)]), [x]);
        let mut ops = NoPins(Fake::default());
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &exit);
        assert!(k.routes.is_empty() && k.pins.is_empty());
        match &k.exits()[0] {
            ExitState::Held(h) => assert!(!h.transient && h.reason.contains("cannot pin"), "{h:?}"),
            e => panic!("{e:?}"),
        }
        assert!(!exit_missing(&k, &exit));
        assert!(!SysRoute::new("tun0", crate::netcfg::Os::FreeBsd).can_pin());
    }

    /// The retry predicate also covers a half stuck in after its exit was
    /// dropped.
    #[test]
    fn a_half_stuck_in_is_retried_soon() {
        let [h1, h2] = pair_of(true);
        let mut k = Kernel::default();
        assert!(!exit_missing(&k, &set(&[])));
        k.routes.insert(h1);
        assert!(exit_missing(&k, &set(&[])), "a half stuck in");
        assert!(
            !exit_missing(&k, &set(&[h1, h2])),
            "wanted: up to its state"
        );
    }

    /// `clear` passes again while something is left, and stops once
    /// nothing is.
    #[test]
    fn clear_takes_everything_out() {
        let [h1, h2] = pair_of(true);
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let state = std::sync::Arc::new(Mutex::new(Shared::default()));
        let mut ops = SharedOps(std::sync::Arc::clone(&state));
        let mut k = Kernel::default();
        apply(&mut ops, &mut k, &set(&[h1, h2, Route::Bypass(x)]));
        assert_eq!(state.lock().unwrap().tun.len(), 2);
        clear(&mut ops, &mut k);
        let s = state.lock().unwrap();
        assert!(s.tun.is_empty() && s.pins.is_empty());
        assert!(k.routes.is_empty() && k.pins.is_empty());
    }

    #[test]
    fn a_missing_exit_half_is_retried_from_100ms_up_to_1s() {
        let ms = Duration::from_millis;
        assert_eq!(next_retry(None, false), None);
        assert_eq!(next_retry(Some(ms(400)), false), None);
        let mut d = None;
        let mut seen = Vec::new();
        for _ in 0..6 {
            d = next_retry(d, true);
            seen.push(d.unwrap());
        }
        assert_eq!(
            seen,
            [ms(100), ms(200), ms(400), ms(800), ms(1000), ms(1000)]
        );
    }

    #[test]
    fn the_thread_applies_the_latest_set_and_refreshes() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let log = Log::default();
        let sync = RouteSync::spawn_with_refresh(
            Box::new(Fake {
                log: log.clone(),
                ..Default::default()
            }),
            Duration::from_millis(20),
            None,
        )
        .unwrap();
        sync.set(set(&[a, Route::Bypass(x)]), true);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        // The refresh re-pins without a new set.
        while !log.0.lock().unwrap().contains(&format!("repin {x} eth0")) {
            assert!(
                std::time::Instant::now() < deadline,
                "{:?}",
                log.0.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let l = log.0.lock().unwrap();
        assert_eq!(l[..2], [format!("pin {x} eth0"), format!("add {a:?}")]);
        assert_eq!(
            l.iter().filter(|e| e.starts_with("add")).count(),
            1,
            "{l:?}"
        );
        assert_eq!(REFRESH, Duration::from_secs(30));
    }
}
