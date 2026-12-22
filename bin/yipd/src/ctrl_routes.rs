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
    fn exit_half(&self) -> Option<bool> {
        match self {
            Route::V4(_, 1) => Some(true),
            Route::V6(_, 1) => Some(false),
            _ => None,
        }
    }
}

/// The routes to put in the kernel for `routes`: each `/0` becomes two `/1`
/// halves, and while a family has one (or a `/1` of its own), each `underlay` address of that
/// family gets a [`Route::Bypass`], unless the set already routes that very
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
            // A `/1` asked for as such covers half the underlay too: pin it
            // as for a `/0`.
            Route::V4(_, 1) => {
                exit_v4 = true;
                out.insert(r);
            }
            Route::V6(_, 1) => {
                exit_v6 = true;
                out.insert(r);
            }
            r => {
                out.insert(r);
            }
        }
    }
    for ip in underlay {
        let ip = ip.to_canonical();
        let (wanted, host) = match ip {
            IpAddr::V4(a) => (exit_v4, Route::V4(a, 32)),
            IpAddr::V6(a) => (exit_v6, Route::V6(a, 128)),
        };
        if wanted
            && !routes.contains(&host)
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
        {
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
        self.run(&Self::pin_argv("del", ip, path))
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

    let (mut failed_v4, mut failed_v6) = (false, false);
    for &ip in &want_pins {
        let ours = k.pins.get(&ip).cloned().flatten();
        let result = ops
            .underlay_path(ip)
            .and_then(|p| ops.pin(ip, &p, ours.as_ref()).map(|how| (how, p)));
        let key = format!("ctrl underlay pin for {ip}: ");
        match result {
            Ok((how, p)) => {
                crate::netcfg::forget_logged(&key);
                k.pins.insert(ip, (how == Pinned::Added).then_some(p));
            }
            Err(e) => {
                if crate::netcfg::note_once(&format!("{key}{e}")) {
                    eprintln!("yipd: {key}{e}");
                }
                if ip.is_ipv4() {
                    failed_v4 = true;
                } else {
                    failed_v6 = true;
                }
            }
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
    for (v4, failed) in [(true, failed_v4), (false, failed_v6)] {
        exit_pair(ops, k, &want_routes, v4, failed || !underlay_known);
    }

    let unwanted: Vec<IpAddr> = k
        .pins
        .keys()
        .filter(|ip| !want_pins.contains(*ip))
        .copied()
        .collect();
    for ip in unwanted {
        // The underlay stays out of an exit half until the half is gone.
        if k.routes.iter().any(|r| r.exit_half() == Some(ip.is_ipv4())) {
            continue;
        }
        if let Some(Some(p)) = k.pins.remove(&ip) {
            if let Err(e) = ops.unpin(ip, &p) {
                eprintln!("yipd: ctrl underlay unpin: {e}");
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

/// Step 3 for one family's exit halves (`v4`): both in, or neither.
///
/// The halves yipd recorded are looked up first. One that is no longer the
/// tunnel's alone (an operator deleted, replaced or shares it) has the
/// tunnel's own route for it removed and is forgotten, so it is installed
/// again or, if refused, its sibling comes out. A lookup that fails changes
/// nothing.
fn exit_pair(
    ops: &mut dyn RouteOps,
    k: &mut Kernel,
    want_routes: &BTreeSet<Route>,
    v4: bool,
    pin_failed: bool,
) {
    let family = if v4 { "IPv4" } else { "IPv6" };
    let halves: Vec<Route> = want_routes
        .iter()
        .copied()
        .filter(|r| r.exit_half() == Some(v4))
        .collect();
    // A recorded half no longer the tunnel's alone: take out the tunnel's
    // own route for it (an operator's beside it, `Shared`, would otherwise
    // leave it in) and forget it only once that worked. If it cannot come
    // out, the pair is broken: its sibling comes out below, and the removal
    // is retried every refresh.
    let mut stuck = None;
    for &r in &halves {
        if k.routes.contains(&r) && ops.is_ours(r) == Ok(false) {
            match ops.delete(r) {
                Ok(()) => {
                    k.routes.remove(&r);
                }
                Err(e) => stuck = Some(format!("{r:?} could not be removed: {e}")),
            }
        }
    }
    let missing: Vec<Route> = halves
        .iter()
        .copied()
        .filter(|r| !k.routes.contains(r))
        .collect();
    if missing.is_empty() && stuck.is_none() {
        return;
    }
    let held = format!("ctrl exit routes for {family} held back");
    let off = format!("ctrl exit off for {family}: ");
    let why = if let Some(e) = stuck {
        Some(e)
    } else if pin_failed {
        if crate::netcfg::note_once(&held) {
            eprintln!("yipd: {held} until the underlay is pinned");
        }
        None
    } else {
        crate::netcfg::forget_logged(&held);
        // Look every missing half up before installing any.
        let refused = missing
            .iter()
            .find_map(|&r| ops.check(r).err())
            .or_else(|| {
                missing.iter().find_map(|&r| match ops.replace(r) {
                    Ok(()) => {
                        k.routes.insert(r);
                        None
                    }
                    Err(e) => Some(e),
                })
            });
        match refused {
            None => {
                crate::netcfg::forget_logged(&off);
                return;
            }
            Some(why) => Some(why),
        }
    };
    if let Some(why) = why {
        if crate::netcfg::note_once(&format!("{off}{why}")) {
            eprintln!("yipd: {off}{why} (both /1 halves or neither)");
        }
    }
    // A half alone would split the family's traffic: take it out too.
    for r in halves {
        if !k.routes.contains(&r) {
            continue;
        }
        match ops.delete(r) {
            Ok(()) => {
                k.routes.remove(&r);
            }
            Err(e) => {
                if crate::netcfg::note_once(&format!("ctrl exit half {r:?} removal: {e}")) {
                    eprintln!(
                        "yipd: ctrl exit half {r:?} left alone could not be removed (retried): {e}"
                    );
                }
            }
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

/// Handle to the background route thread (`yipd-ctrl-routes`).
#[derive(Debug)]
pub struct RouteSync {
    tx: mpsc::Sender<(BTreeSet<Route>, bool)>,
}

impl RouteSync {
    /// Starts the thread; it exits when the handle is dropped.
    pub fn spawn(ops: Box<dyn RouteOps>) -> Result<Self, String> {
        Self::spawn_with_refresh(ops, REFRESH)
    }

    fn spawn_with_refresh(mut ops: Box<dyn RouteOps>, refresh: Duration) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<(BTreeSet<Route>, bool)>();
        std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let mut kernel = Kernel::default();
                let mut desired = (BTreeSet::new(), false);
                // While a wanted exit half is not in, retry soon (from
                // 100 ms, doubling to 1 s) rather than at the next refresh:
                // until then the traffic it covers leaves outside the tunnel.
                let mut retry = None::<Duration>;
                loop {
                    match rx.recv_timeout(retry.unwrap_or(refresh).min(refresh)) {
                        Ok(d) => desired = d,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    // Only the latest set matters.
                    while let Ok(newer) = rx.try_recv() {
                        desired = newer;
                    }
                    apply_known(ops.as_mut(), &mut kernel, &desired.0, desired.1);
                    let exit_missing = desired
                        .0
                        .iter()
                        .any(|r| r.exit_half().is_some() && !kernel.routes.contains(r));
                    retry = next_retry(retry, exit_missing);
                }
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self { tx })
    }

    /// Hands the full desired set to the thread without blocking, with
    /// whether any underlay address is known ([`apply_known`]).
    pub fn set(&self, desired: BTreeSet<Route>, underlay_known: bool) {
        let _ = self.tx.send((desired, underlay_known));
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

    #[test]
    fn a_pin_is_skipped_for_an_address_the_mesh_routes_itself() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let k = for_kernel(
            &set(&[
                Route::v4(Ipv4Addr::UNSPECIFIED, 0),
                Route::v4("198.51.100.7".parse().unwrap(), 32),
            ]),
            [x],
        );
        assert!(!k.contains(&Route::Bypass(x)), "{k:?}");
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

    /// A `/1` asked for as such is pinned around like a `/0`'s halves.
    #[test]
    fn an_explicit_half_gets_underlay_pins() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let half = Route::V4(Ipv4Addr::UNSPECIFIED, 1);
        let out = for_kernel(&set(&[half]), [x]);
        assert_eq!(out, set(&[half, Route::Bypass(x)]));
        let v6 = Route::V6(Ipv6Addr::UNSPECIFIED, 1);
        let y: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(
            for_kernel(&set(&[v6]), [x, y]),
            set(&[v6, Route::Bypass(y)])
        );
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
        let v6h = Route::V6(Ipv6Addr::UNSPECIFIED, 1);
        let lan = Route::v4("10.1.0.0".parse().unwrap(), 16);
        let mut ops = Fake {
            fail_pin: [x].into(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        let want = set(&[h1, h2, v6h, lan, Route::Bypass(x), Route::Bypass(y)]);
        apply(&mut ops, &mut k, &want);
        assert_eq!(
            k.routes,
            set(&[v6h, lan]),
            "IPv4 halves held back, the rest in"
        );
        assert!(!k.pins.contains_key(&x) && k.pins.contains_key(&y));
        ops.fail_pin.clear();
        apply(&mut ops, &mut k, &want);
        assert_eq!(k.routes, set(&[h1, h2, v6h, lan]));
    }

    #[test]
    fn a_failed_ipv6_pin_holds_back_only_the_ipv6_halves() {
        let x: IpAddr = "198.51.100.7".parse().unwrap();
        let y: IpAddr = "2001:db8::7".parse().unwrap();
        let [h1, h2] = halves4();
        let v6h = Route::V6(Ipv6Addr::UNSPECIFIED, 1);
        let mut ops = Fake {
            fail_pin: [y].into(),
            ..Default::default()
        };
        let mut k = Kernel::default();
        apply(
            &mut ops,
            &mut k,
            &set(&[h1, h2, v6h, Route::Bypass(x), Route::Bypass(y)]),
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
