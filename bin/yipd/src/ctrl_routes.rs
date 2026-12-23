//! This node's kernel routes, applied off the packet loop (#370, #573).
//!
//! [`PeerManager`](crate::peer_manager::PeerManager) works out the full set
//! from every source (static config, hot reload, the controller) and hands it
//! to a background thread ([`RouteSync::set`], non-blocking), which brings the
//! kernel to it with `ip route`. The thread checks again every [`REFRESH`]:
//! a route that failed is retried, and one that vanished is put back.
//!
//! A route the host already has for a prefix is never replaced or deleted:
//! ours stays out, and `yipctl status` says so.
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

/// What to say when no peer's routes are a full tunnel, but those of all peers
/// together may be: they are installed, and the operator should know.
pub fn wide_in_total_warning(v4: bool) -> String {
    let family = if v4 { "IPv4" } else { "IPv6" };
    format!(
        "the {family} routes of all peers together cover as much as a /7 or more, and are installed; \
         a full tunnel is not supported yet, in pieces either: yipd's own packets may end up in it"
    )
}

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

    /// The first field of a line of `ip route show`; the kernel leaves the
    /// length off a host route.
    fn parse(word: &str, v4: bool) -> Option<Self> {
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

/// The routes of `list`, one peer's of one family, that must stay out of the
/// kernel because they make a full tunnel, or most of one.
///
/// The list's *outermost* routes, those not inside another of its routes, are
/// all withheld if together they cover at least as many addresses as a `/7`.
/// So a single route shorter than `/8` is withheld; so are both halves of a
/// default route, and every piece of "everything except one host", which only
/// make sense together. All the private IPv4 ranges at once stay below it.
/// Routes inside a withheld one name something in particular and are judged
/// again by themselves.
///
/// Always kept, and not counted: routes inside `mesh`, the overlay's own IPv4
/// prefix, and inside `fc00::/7`, IPv6's private range, which never leads to
/// the internet.
pub fn withhold(list: &BTreeSet<Route>, mesh: &[Route]) -> BTreeSet<Route> {
    let private_v6 = Route::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);
    let kept = |r: &Route| {
        private_v6.contains(r)
            || mesh
                .iter()
                .any(|m| m.contains(r) && !is_wide(m.addresses(), m.is_v4()))
    };
    let mut rest: BTreeSet<Route> = list.iter().filter(|r| !kept(r)).copied().collect();
    let mut out = BTreeSet::new();
    loop {
        // In this order a route comes right before what it contains.
        let mut outermost = BTreeSet::new();
        let mut last: Option<Route> = None;
        for r in &rest {
            if !last.is_some_and(|l| l.contains(r)) {
                outermost.insert(*r);
                last = Some(*r);
            }
        }
        let covered = outermost
            .iter()
            .fold(0u128, |n, r| n.saturating_add(r.addresses()));
        let v4 = outermost.first().is_none_or(Route::is_v4);
        if !is_wide(covered, v4) {
            return out;
        }
        rest.retain(|r| !outermost.contains(r));
        out.extend(outermost);
    }
}

/// At least as many addresses as a `/7` has.
fn is_wide(addresses: u128, v4: bool) -> bool {
    addresses >= 1 << (if v4 { 32 - 7 } else { 128 - 7 })
}

/// `routes` for a message: the first few, and how many more.
pub fn list(routes: &BTreeSet<Route>) -> String {
    const SHOWN: usize = 4;
    let names: Vec<String> = routes.iter().map(Route::to_string).collect();
    yip_proto::control::short_list(&names, SHOWN)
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

/// Brings the kernel's main table to the wanted routes.
struct Router {
    ip: Box<dyn Ip>,
    device: String,
    /// Routes this process added. Only these are ever removed.
    added: BTreeSet<Route>,
    refused: Arc<Mutex<Refused>>,
}

impl Router {
    fn new(ip: Box<dyn Ip>, device: String) -> Self {
        Self {
            ip,
            device,
            added: BTreeSet::new(),
            refused: Arc::default(),
        }
    }

    fn apply(&mut self, desired: &BTreeSet<Route>) {
        let mut refused = Vec::new();
        for v4 in [true, false] {
            self.sync(v4, desired, &mut refused);
        }
        let mut last = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        // A retry does not repeat what was said.
        for r in refused.iter().filter(|r| !last.contains(r)) {
            eprintln!("yipd: route {} not installed: {}", r.0, r.1);
        }
        *last = refused;
    }

    /// One family. `refused` collects what could not go in.
    fn sync(&mut self, v4: bool, desired: &BTreeSet<Route>, refused: &mut Refused) {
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
        if want.is_empty() && ours.is_empty() {
            return;
        }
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
                return;
            }
        };
        for r in ours {
            if !there.contains(&r) {
                self.added.remove(&r);
            } else if !want.contains(&r) {
                self.added.remove(&r);
                let p = r.to_string();
                let del = [family, "route", "del", &p, "dev", &self.device];
                if let Err(e) = self.ip.run(&del) {
                    eprintln!("yipd: route removal: {e}");
                }
            }
        }
        for r in want {
            if there.contains(&r) {
                continue;
            }
            match self.add(family, &r.to_string()) {
                Ok(()) => {
                    self.added.insert(r);
                }
                Err(why) => refused.push((r.to_string(), why)),
            }
        }
    }

    /// Adds one route, unless the prefix has one already. `ip route add`
    /// alone would put ours in front of a route with a higher metric.
    fn add(&mut self, family: &str, p: &str) -> Result<(), String> {
        let show = [family, "route", "show", "table", "main", "exact", p];
        if let Some(line) = self.ip.run(&show)?.lines().next() {
            return Err(format!("this host already has one ({})", line.trim()));
        }
        let add = [family, "route", "add", p, "dev", &self.device];
        self.ip.run(&add).map(drop)
    }
}

/// Handle to the background route thread (`yipd-ctrl-routes`).
#[derive(Debug)]
pub struct RouteSync {
    tx: mpsc::Sender<BTreeSet<Route>>,
    refused: Arc<Mutex<Refused>>,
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
        let refused = Arc::clone(&router.refused);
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
        Ok(Self { tx, refused })
    }

    /// Hands the full desired set to the thread without blocking. `false`:
    /// the thread is gone.
    pub fn set(&self, desired: BTreeSet<Route>) -> bool {
        self.tx.send(desired).is_ok()
    }

    /// The routes that are not in the kernel, and why.
    pub fn refused(&self) -> Vec<(String, String)> {
        self.refused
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
        assert_eq!(Route::parse("default", true), None);
        assert_eq!(Route::parse("10.0.0.0/x", true), None);
    }

    #[test]
    fn a_full_tunnel_is_withheld_however_it_is_written() {
        let whole = |l: BTreeSet<Route>| {
            assert_eq!(withhold(&l, &[]), l, "{l:?}");
        };
        for l in [
            &["0.0.0.0/0"][..],
            &["::/0"],
            &["0.0.0.0/1", "128.0.0.0/1"],
            &["::/1", "8000::/1"],
            &["128.0.0.0/1"],
            &["2000::/3"],
            // More than the private range.
            &["fc00::/6"],
            &["10.0.0.0/7"],
            &["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3"],
            // Neither is short, together they are as much as a /7.
            &["10.0.0.0/8", "26.0.0.0/8"],
            // Something small beside the pieces is part of the same list.
            &["0.0.0.0/1", "192.0.2.0/24"],
        ] {
            whole(set(l));
        }
        let but_one = all_but("0.0.0.0/0", "10.0.0.1/32");
        assert_eq!(but_one.len(), 32);
        assert!(but_one.contains(&r("128.0.0.0/1")) && but_one.contains(&r("10.0.0.0/32")));
        whole(but_one);
        whole(all_but("::/0", "2001:db8::1/128"));
        whole(all_but("2000::/3", "2001:db8::1/128"));
        whole(
            (0..=255)
                .filter(|a| *a != 10)
                .map(|a| Route::v4([a, 0, 0, 0].into(), 8))
                .collect(),
        );
        // Every other /8: no two are neighbours.
        whole(
            (0..128)
                .map(|a| Route::v4([a * 2, 0, 0, 0].into(), 8))
                .collect(),
        );
        // The same, cut into /16s.
        whole(
            (0..=255)
                .flat_map(|b| (20..24).map(move |a| Route::v4([a, b, 0, 0].into(), 16)))
                .collect(),
        );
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
            // All private space, and carrier NAT's.
            &[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.64.0.0/10",
            ],
            &["2001:db8::/32", "2606:4700::/32", "fdcd:edcb:d76f::/64"],
            // Overlaps are not counted twice.
            &["10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9", "10.42.0.0/16"],
        ] {
            assert_eq!(withhold(&set(l), &[]), set(&[]), "{l:?}");
        }
        // The largest size that passes: one address short of a /7.
        let mut l = all_but("10.0.0.0/7", "10.0.0.1/32");
        assert_eq!(withhold(&l, &[]), set(&[]));
        l.insert(r("10.0.0.1/32"));
        assert_eq!(withhold(&l, &[]), l);
    }

    /// IPv6's private range neither adds to a full tunnel nor goes with one.
    #[test]
    fn private_ipv6_routes_stay_in_beside_a_full_tunnel() {
        for private in ["fc00::/7", "fc00::/8", "fd12:3456::/32"] {
            let l = set(&["::/1", "8000::/1", private]);
            assert_eq!(withhold(&l, &[]), set(&["::/1", "8000::/1"]), "{private}");
        }
    }

    #[test]
    fn what_a_withheld_route_contains_is_judged_by_itself() {
        let l = set(&["0.0.0.0/0", "10.42.0.2/32", "192.168.7.0/24"]);
        assert_eq!(withhold(&l, &[]), set(&["0.0.0.0/0"]));
        let l = set(&["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "10.42.0.2/32"]);
        assert_eq!(withhold(&l, &[]).len(), 3);
        let mut l: BTreeSet<Route> = (1..=9).map(|a| Route::v4([a, 0, 0, 0].into(), 8)).collect();
        l.insert(r("0.0.0.0/0"));
        assert_eq!(withhold(&l, &[]), l, "nine /8s are too much as well");
        // The overlay stays up, unless it is itself that wide.
        let l = set(&["128.0.0.0/1", "10.42.0.2/32"]);
        assert_eq!(withhold(&l, &[r("10.42.0.0/16")]), set(&["128.0.0.0/1"]));
        assert_eq!(withhold(&l, &[r("fd00::/8")]), l);
        assert_eq!(withhold(&l, &[r("0.0.0.0/0")]), l);
    }

    #[test]
    fn a_long_list_is_cut_short() {
        assert_eq!(list(&set(&["0.0.0.0/0"])), "0.0.0.0/0");
        let l = all_but("0.0.0.0/0", "10.0.0.1/32");
        let text = list(&l);
        assert!(text.ends_with(" and 28 more"), "{text}");
        assert!(text.contains("0.0.0.0/5"), "{text}");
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
                ["route", "add", p, "dev", d] => {
                    k.changes.push(line);
                    k.main.push((p.into(), format!("dev {d} scope link")));
                    Ok(String::new())
                }
                ["route", "del", p, "dev", d] => {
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
                "-6 route add fd00::2/128 dev yip0"
            ]
        );
        // Lost with a link flap.
        ip.0.lock().unwrap().main.clear();
        router.apply(&want);
        assert!(ip.has("10.42.0.0/16") && ip.has("fd00::2/128"));
        // A reload took one away.
        router.apply(&set(&["fd00::2/128"]));
        assert!(!ip.has("10.42.0.0/16") && ip.has("fd00::2/128"));
        assert!(router.refused.lock().unwrap().is_empty());
    }

    /// At any metric, of any kind: `ip route replace` used to take it over.
    #[test]
    fn an_operators_route_is_neither_replaced_nor_deleted() {
        let row = |p: &str, rest: &str| (p.to_string(), rest.to_string());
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
        let refused = router.refused.lock().unwrap().clone();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(refused[0].0, "10.42.0.0/16");
        assert!(refused[1]
            .1
            .contains("already has one (10.43.0.0/16 via 192.0.2.9 dev eth1 metric 500)"));
        assert!(ip.has("10.45.0.0/16"));
        router.apply(&set(&[]));
        assert_eq!(ip.0.lock().unwrap().main, theirs);
        // Once theirs is gone, ours goes in.
        ip.0.lock().unwrap().main.remove(0);
        router.apply(&want);
        assert!(ip.has("10.42.0.0/16"));
        assert_eq!(router.refused.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_failure_is_reported_and_retried() {
        let ip = FakeIp::default();
        let mut router = ip.router();
        let want = set(&["10.42.0.0/16"]);
        for broken in ["route add", "exact", "dev"] {
            ip.0.lock().unwrap().broken = Some(broken);
            router.apply(&want);
            let refused = router.refused.lock().unwrap().clone();
            assert_eq!(
                refused,
                [("10.42.0.0/16".into(), "made to fail".into())],
                "{broken}"
            );
        }
        ip.0.lock().unwrap().broken = None;
        router.apply(&want);
        assert!(ip.has("10.42.0.0/16") && router.refused.lock().unwrap().is_empty());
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
