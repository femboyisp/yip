//! This node's kernel routes, applied off the packet loop (#370, #573).
//!
//! [`PeerManager`](crate::peer_manager::PeerManager) works out the full set
//! from every source (static config, hot reload, the controller) and hands it
//! to a background thread ([`RouteSync::set`], non-blocking), which brings the
//! kernel to it with `ip route`. The thread checks again every [`REFRESH`]:
//! a route that failed is retried, and one that vanished is put back.
//!
//! A route the host already has for a prefix is never replaced or deleted:
//! ours stays out, and `yipctl status` says so. One that the host was handed
//! by its network (DHCP, a router advertisement, an ICMP redirect) stays too,
//! but ours goes in front of it: that network must not decide what is sent
//! outside the tunnel.
//!
//! **Full tunnels are not supported yet.** A default route on the tunnel
//! device would send yipd's own packets into the tunnel too. [`withhold`]
//! keeps such routes out of the kernel, in whatever pieces they come; the
//! host's own routes then carry that traffic. #573 is the real thing.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::Duration;

/// How often the route thread checks the kernel.
pub const REFRESH: Duration = Duration::from_secs(30);

/// Why [`withhold`] keeps a route out.
pub const FULL_TUNNEL: &str = "a full tunnel is not supported yet; \
     traffic to it leaves by this host's own route";

/// [`FULL_TUNNEL`], where a route that somebody else put on the tunnel device
/// (see [`RouteSync::leftover`]) covers the withheld one.
pub const FULL_TUNNEL_BUT_ROUTED: &str = "a full tunnel is not supported yet, but a route \
     that this yipd did not install covers it; traffic to it may enter the tunnel";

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

    fn is_v4(&self) -> bool {
        matches!(self, Route::V4(..))
    }

    /// Whether every address of `other` is in this route.
    fn contains(&self, other: &Route) -> bool {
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

/// The routes that must stay out of the kernel because they make a full
/// tunnel, or most of one, whichever peers they belong to.
///
/// The *outermost* routes, those not inside another one, are all withheld if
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

/// Runs `ip`; a seam for tests.
pub trait Ip: Send + 'static {
    /// Its stdout, or why it failed.
    fn run(&mut self, args: &[&str]) -> Result<String, String>;
}

/// The real [`Ip`].
pub struct IpCommand;

impl Ip for IpCommand {
    fn run(&mut self, args: &[&str]) -> Result<String, String> {
        let out = Command::new("ip")
            .args(args)
            .output()
            .map_err(|e| format!("run ip: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        Err(format!(
            "`ip {}`: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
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
        out
    }
}

/// Brings the kernel's main table to the wanted routes.
struct Router {
    ip: Box<dyn Ip>,
    device: String,
    /// Routes this process added. Only these are ever removed.
    added: BTreeSet<Route>,
    report: Arc<Mutex<Report>>,
}

impl Router {
    fn new(ip: Box<dyn Ip>, device: String) -> Self {
        Self {
            ip,
            device,
            added: BTreeSet::new(),
            report: Arc::default(),
        }
    }

    fn apply(&mut self, desired: &BTreeSet<Route>) {
        let mut refused = Vec::new();
        let mut others = BTreeSet::new();
        for v4 in [true, false] {
            others.extend(self.sync(v4, desired, &mut refused));
        }
        let leftover = withhold(&others, &BTreeSet::new(), None);
        let now = Report { refused, leftover };
        let mut last = self.report.lock().unwrap_or_else(PoisonError::into_inner);
        for line in now.news(&last, &self.device) {
            eprintln!("yipd: {line}");
        }
        *last = now;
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
        const OUTSIDE: &str = "traffic to it goes outside the tunnel";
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

/// Handle to the background route thread (`yipd-ctrl-routes`).
#[derive(Debug)]
pub struct RouteSync {
    tx: mpsc::Sender<BTreeSet<Route>>,
    report: Arc<Mutex<Report>>,
}

impl RouteSync {
    /// Installs `desired` on `device`, then starts the thread that keeps it.
    /// The thread exits when the handle is dropped.
    pub fn start(
        ip: Box<dyn Ip>,
        device: String,
        desired: BTreeSet<Route>,
    ) -> Result<Self, String> {
        Self::start_with_refresh(ip, device, desired, REFRESH)
    }

    fn start_with_refresh(
        ip: Box<dyn Ip>,
        device: String,
        mut desired: BTreeSet<Route>,
        refresh: Duration,
    ) -> Result<Self, String> {
        let mut router = Router::new(ip, device);
        let report = Arc::clone(&router.report);
        let (tx, rx) = mpsc::channel::<BTreeSet<Route>>();
        router.apply(&desired);
        std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                loop {
                    match rx.recv_timeout(refresh) {
                        Ok(d) => desired = d,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    // Only the latest set matters.
                    while let Ok(newer) = rx.try_recv() {
                        desired = newer;
                    }
                    router.apply(&desired);
                }
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self { tx, report })
    }

    /// Hands the full desired set to the thread without blocking. `false`:
    /// the thread is gone.
    pub fn set(&self, desired: BTreeSet<Route>) -> bool {
        self.tx.send(desired).is_ok()
    }

    /// The routes that are not in the kernel, and why.
    pub fn refused(&self) -> Vec<(String, String)> {
        self.last().refused
    }

    /// Routes on the device that make a full tunnel and that this process did
    /// not install.
    pub fn leftover(&self) -> BTreeSet<Route> {
        self.last().leftover
    }

    /// Why `r`, which [`withhold`] kept out, is not in the kernel.
    pub fn why_withheld(&self, r: &Route) -> &'static str {
        if self.last().leftover.iter().any(|l| l.overlaps(r)) {
            FULL_TUNNEL_BUT_ROUTED
        } else {
            FULL_TUNNEL
        }
    }

    fn last(&self) -> Report {
        self.report
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Instant;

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

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) main: Vec<(String, String)>,
        pub(crate) changes: Vec<String>,
        broken: Option<&'static str>,
    }

    impl Ip for FakeIp {
        fn run(&mut self, args: &[&str]) -> Result<String, String> {
            let mut k = self.0.lock().unwrap();
            let line = args.join(" ");
            if k.broken.is_some_and(|b| line.contains(b)) {
                return Err("made to fail".into());
            }
            let v6 = args[0] == "-6";
            let shown = |k: &Fake, f: &dyn Fn(&(String, String)) -> bool| {
                let rows = k.main.iter().filter(|e| e.0.contains(':') == v6 && f(e));
                rows.map(|(p, rest)| format!("{p} {rest} \n")).collect()
            };
            match args[1..] {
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
    }

    impl FakeIp {
        pub(crate) fn has(&self, p: &str) -> bool {
            let k = self.0.lock().unwrap();
            k.main.iter().any(|e| e.0 == p && e.1.contains(DEV))
        }

        fn router(&self) -> Router {
            Router::new(Box::new(self.clone()), DEV.into())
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
        router.apply(&want);
        router.apply(&want);
        assert_eq!(
            ip.0.lock().unwrap().changes,
            [
                "-4 route add 10.42.0.0/16 dev yip0",
                "-6 route add fd00::2/128 dev yip0 metric 1"
            ]
        );
        // Lost with a link flap.
        ip.0.lock().unwrap().main.clear();
        router.apply(&want);
        assert!(ip.has("10.42.0.0/16") && ip.has("fd00::2/128"));
        // A reload took one away.
        router.apply(&set(&["fd00::2/128"]));
        assert!(!ip.has("10.42.0.0/16") && ip.has("fd00::2/128"));
        assert!(router.report.lock().unwrap().refused.is_empty());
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
        router.apply(&want);
        let refused = router.report.lock().unwrap().refused.clone();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(refused[0].0, "10.42.0.0/16");
        assert!(refused[1]
            .1
            .contains("already has one (10.43.0.0/16 via 192.0.2.9 dev eth1 metric 500); traffic to it goes outside the tunnel"));
        assert!(ip.has("10.45.0.0/16"));
        router.apply(&set(&[]));
        assert_eq!(ip.0.lock().unwrap().main, theirs);
        // Once theirs is gone, ours goes in.
        ip.0.lock().unwrap().main.remove(0);
        router.apply(&want);
        assert!(ip.has("10.42.0.0/16"));
        assert_eq!(router.report.lock().unwrap().refused.len(), 1);
    }

    fn row(p: &str, rest: &str) -> (String, String) {
        (p.to_string(), rest.to_string())
    }

    /// A hostile network could otherwise take a prefix out of the tunnel by
    /// handing the host a route for it.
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
        router.apply(&want);
        router.apply(&want);
        assert_eq!(
            ip.0.lock().unwrap().changes,
            [
                "-4 route prepend 10.42.0.0/16 dev yip0",
                "-4 route prepend 10.43.0.0/16 dev yip0",
                "-6 route add 2001:db8:5::/48 dev yip0 metric 1",
            ]
        );
        assert!(router.report.lock().unwrap().refused.is_empty());
        router.apply(&set(&[]));
        assert_eq!(ip.0.lock().unwrap().main, theirs, "theirs are still there");
        // One from the operator beside it decides.
        let both = row("10.42.0.0/16", "via 192.0.2.8 dev eth1 metric 50");
        ip.0.lock().unwrap().main.push(both);
        router.apply(&want);
        assert!(!ip.has("10.42.0.0/16") && ip.has("10.43.0.0/16"));
        // Ours could not go in: status says who has the prefix.
        ip.0.lock().unwrap().main.clone_from(&theirs);
        ip.0.lock().unwrap().broken = Some("prepend");
        router.apply(&set(&["10.42.0.0/16"]));
        let why = router.report.lock().unwrap().refused[0].1.clone();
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
            router.apply(&set(&["2001:db8:5::/64"]));
            said.push(router.report.lock().unwrap().refused.clone());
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
            let sync = RouteSync::start(Box::new(ip.clone()), DEV.into(), set(&[])).unwrap();
            assert_eq!(sync.leftover(), set(left));
            let why = sync.why_withheld(&r("0.0.0.0/0"));
            let covered = why == FULL_TUNNEL_BUT_ROUTED;
            assert_eq!(covered, !left.is_empty(), "{rows:?}");
            assert_eq!(sync.why_withheld(&r("::/0")), FULL_TUNNEL);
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
            router.apply(&want);
            let refused = router.report.lock().unwrap().refused.clone();
            assert_eq!(
                refused,
                [("10.42.0.0/16".into(), "made to fail".into())],
                "{broken}"
            );
        }
        ip.0.lock().unwrap().broken = None;
        router.apply(&want);
        assert!(ip.has("10.42.0.0/16") && router.report.lock().unwrap().refused.is_empty());
    }

    #[test]
    fn the_thread_installs_first_then_follows_and_refreshes() {
        let ip = FakeIp::default();
        let sync = RouteSync::start_with_refresh(
            Box::new(ip.clone()),
            DEV.into(),
            set(&["10.42.0.0/16"]),
            Duration::from_millis(20),
        )
        .unwrap();
        assert!(ip.has("10.42.0.0/16"), "in before start returns");
        let wait = |what: &dyn Fn() -> bool| {
            let end = Instant::now() + Duration::from_secs(10);
            while !what() {
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        assert!(sync.set(set(&["10.43.0.0/16"])));
        wait(&|| ip.has("10.43.0.0/16") && !ip.has("10.42.0.0/16"));
        ip.0.lock().unwrap().main.clear();
        wait(&|| ip.has("10.43.0.0/16"));
        ip.0.lock().unwrap().main = vec![("10.43.0.0/16".into(), "dev eth0".into())];
        wait(&|| sync.refused().len() == 1);
    }

    #[test]
    fn ip_says_why_it_failed() {
        // Works without `ip` installed too.
        let e = IpCommand.run(&["no-such-object"]).unwrap_err();
        assert!(e.contains("ip"), "{e}");
    }
}
