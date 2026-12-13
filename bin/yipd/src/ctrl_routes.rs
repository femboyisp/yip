//! Kernel routes for controller-managed peers, applied off the packet loop (#370).
//!
//! The packet loop hands the full desired route set to a background thread
//! ([`RouteSync::set`], non-blocking); the thread keeps only the latest set,
//! diffs it against what it installed, and runs `ip route replace` / `ip
//! route del` for the difference alone. Routes it never installed (static
//! config, mesh mode) are never deleted.
//!
//! An exit route (`0.0.0.0/0`, `::/0`) is never installed as such: replacing
//! the host's default route would send yipd's own UDP, and its controller
//! connection, into the tunnel. [`for_kernel`] splits it into two `/1`
//! halves, which win over the default without replacing it, and pins each
//! underlay address (peer endpoints, the controller) with a host route
//! through the default route's gateway ([`Route::Bypass`]).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::mpsc;

/// One kernel route on the tunnel device, host bits masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Route {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
    /// A host route to an underlay address through the host's default
    /// route, so it stays out of an exit route's `/1` halves.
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
}

/// The routes to put in the kernel for `routes`: each `/0` becomes two `/1`
/// halves, and while a family has one, each `underlay` address of that
/// family gets a [`Route::Bypass`]. Loopback, unspecified and multicast
/// addresses are skipped.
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
    for ip in underlay {
        let ip = ip.to_canonical();
        let wanted = match ip {
            IpAddr::V4(_) => exit_v4,
            IpAddr::V6(_) => exit_v6,
        };
        if wanted && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
            out.insert(Route::Bypass(ip));
        }
    }
    out
}

/// The gateway and device of the first default route in `ip route show
/// default` output that is not on `own_device`: `(Some(gw), dev)` for
/// `default via GW dev DEV ...`, `(None, dev)` for `default dev DEV ...`.
fn parse_default_route(out: &str, own_device: &str) -> Option<(Option<IpAddr>, String)> {
    out.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("default") {
            return None;
        }
        let (mut via, mut dev) = (None, None);
        while let Some(w) = words.next() {
            match w {
                "via" => via = words.next().and_then(|g| g.parse::<IpAddr>().ok()),
                "dev" => dev = words.next(),
                _ => {}
            }
        }
        let dev = dev.filter(|d| *d != own_device)?;
        Some((via, dev.to_string()))
    })
}

/// The routes to add and to delete to go from `installed` to `desired`.
pub fn diff(installed: &BTreeSet<Route>, desired: &BTreeSet<Route>) -> (Vec<Route>, Vec<Route>) {
    let add = desired.difference(installed).copied().collect();
    let del = installed.difference(desired).copied().collect();
    (add, del)
}

/// Applies routes to the kernel; a seam for tests.
pub trait RouteOps: Send + 'static {
    fn replace(&mut self, r: Route) -> Result<(), String>;
    fn delete(&mut self, r: Route) -> Result<(), String>;
}

/// [`RouteOps`] through `ip route` on one device.
pub struct IpRoute {
    device: String,
    /// `ip`; another program in tests.
    program: String,
}

impl IpRoute {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            program: "ip".into(),
        }
    }

    /// The `ip` arguments for `verb` (`replace`, `del`) on a tunnel route.
    fn argv(&self, verb: &str, r: Route) -> Vec<String> {
        let (fam, arg) = r.family_and_arg();
        [fam, "route", verb, &arg, "dev", &self.device]
            .map(String::from)
            .to_vec()
    }

    /// The `ip` arguments to pin a bypass host route through `via`/`dev`.
    fn bypass_argv(r: Route, via: Option<IpAddr>, dev: &str) -> Vec<String> {
        let (fam, arg) = r.family_and_arg();
        let mut v: Vec<String> = [fam, "route", "replace", &arg].map(String::from).to_vec();
        if let Some(gw) = via {
            v.extend(["via".into(), gw.to_string()]);
        }
        v.extend(["dev".into(), dev.to_string()]);
        v
    }

    /// The host's default route for `r`'s family, away from the tunnel.
    fn default_route(&self, r: Route) -> Result<(Option<IpAddr>, String), String> {
        let (fam, _) = r.family_and_arg();
        let out = Command::new(&self.program)
            .args([fam, "route", "show", "default"])
            .output()
            .map_err(|e| format!("run {}: {e}", self.program))?;
        parse_default_route(&String::from_utf8_lossy(&out.stdout), &self.device).ok_or_else(|| {
            format!(
                "no {fam} default route outside {} to pin {r:?} to",
                self.device
            )
        })
    }

    fn run(&self, verb: &str, r: Route) -> Result<(), String> {
        let argv = match (r, verb) {
            (Route::Bypass(_), "replace") => {
                let (via, dev) = self.default_route(r)?;
                Self::bypass_argv(r, via, &dev)
            }
            (Route::Bypass(_), _) => {
                let (fam, arg) = r.family_and_arg();
                [fam, "route", verb, &arg].map(String::from).to_vec()
            }
            _ => self.argv(verb, r),
        };
        let status = Command::new(&self.program)
            .args(&argv)
            .status()
            .map_err(|e| format!("run {}: {e}", self.program))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "`{} {}` exited {status}",
                self.program,
                argv.join(" ")
            ))
        }
    }
}

impl RouteOps for IpRoute {
    fn replace(&mut self, r: Route) -> Result<(), String> {
        self.run("replace", r)
    }
    fn delete(&mut self, r: Route) -> Result<(), String> {
        self.run("del", r)
    }
}

/// Brings `installed` to `desired` through `ops`: deletes first, then adds.
/// A route whose add fails stays out of `installed`, so the next set retries
/// it; a route whose delete fails is forgotten (it was most likely gone).
pub fn apply(ops: &mut dyn RouteOps, installed: &mut BTreeSet<Route>, desired: &BTreeSet<Route>) {
    let (add, del) = diff(installed, desired);
    for r in del {
        if let Err(e) = ops.delete(r) {
            eprintln!("yipd: ctrl route removal: {e}");
        }
        installed.remove(&r);
    }
    for r in add {
        match ops.replace(r) {
            Ok(()) => {
                installed.insert(r);
            }
            Err(e) => eprintln!("yipd: ctrl route install: {e}"),
        }
    }
}

/// Handle to the background route thread (`yipd-ctrl-routes`).
#[derive(Debug)]
pub struct RouteSync {
    tx: mpsc::Sender<BTreeSet<Route>>,
}

impl RouteSync {
    /// Starts the thread; it exits when the handle is dropped.
    pub fn spawn(mut ops: Box<dyn RouteOps>) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<BTreeSet<Route>>();
        std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let mut installed = BTreeSet::new();
                while let Ok(mut desired) = rx.recv() {
                    // Only the latest set matters.
                    while let Ok(newer) = rx.try_recv() {
                        desired = newer;
                    }
                    apply(ops.as_mut(), &mut installed, &desired);
                }
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self { tx })
    }

    /// Hands the full desired set to the thread without blocking.
    pub fn set(&self, desired: BTreeSet<Route>) {
        let _ = self.tx.send(desired);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn ip_route_commands_name_the_family_prefix_and_device() {
        let ip = IpRoute::new("yip7");
        assert_eq!(
            ip.argv("replace", Route::v4("10.1.2.3".parse().unwrap(), 24)),
            ["-4", "route", "replace", "10.1.2.0/24", "dev", "yip7"]
        );
        assert_eq!(
            ip.argv("del", Route::v6("fd00::1".parse().unwrap(), 128)),
            ["-6", "route", "del", "fd00::1/128", "dev", "yip7"]
        );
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
    fn the_default_route_off_the_tunnel_is_found() {
        let out = "default dev yip0 scope link\n\
                   default via 192.0.2.1 dev eth0 proto dhcp metric 100\n";
        assert_eq!(
            parse_default_route(out, "yip0"),
            Some((Some("192.0.2.1".parse().unwrap()), "eth0".into()))
        );
        assert_eq!(
            parse_default_route("default dev ppp0 scope link\n", "yip0"),
            Some((None, "ppp0".into()))
        );
        assert_eq!(
            parse_default_route("10.0.0.0/8 via 192.0.2.1 dev eth0\n", "yip0"),
            None
        );
        assert_eq!(parse_default_route("default via 192.0.2.1\n", "yip0"), None);
        assert_eq!(parse_default_route("", "yip0"), None);
        assert_eq!(
            IpRoute::bypass_argv(
                Route::Bypass("198.51.100.7".parse().unwrap()),
                Some("192.0.2.1".parse().unwrap()),
                "eth0"
            ),
            [
                "-4",
                "route",
                "replace",
                "198.51.100.7/32",
                "via",
                "192.0.2.1",
                "dev",
                "eth0"
            ]
        );
        assert_eq!(
            IpRoute::bypass_argv(Route::Bypass("2001:db8::7".parse().unwrap()), None, "ppp0"),
            ["-6", "route", "replace", "2001:db8::7/128", "dev", "ppp0"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_bypass_is_pinned_through_the_default_route() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-bypass-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("log");
        let fake = dir.join("ip");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\ncase \"$*\" in *show*) echo 'default via 192.0.2.1 dev eth0';; \
                 *) echo \"$*\" >> {};; esac\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut ip = IpRoute {
            device: "yip0".into(),
            program: fake.to_str().unwrap().into(),
        };
        let r = Route::Bypass("198.51.100.7".parse().unwrap());
        ip.replace(r).unwrap();
        ip.delete(r).unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "-4 route replace 198.51.100.7/32 via 192.0.2.1 dev eth0\n-4 route del 198.51.100.7/32\n"
        );
        // No default route outside the tunnel: an error, nothing installed.
        let mut none = IpRoute {
            device: "eth0".into(),
            program: fake.to_str().unwrap().into(),
        };
        assert!(none.replace(r).unwrap_err().contains("no -4 default route"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_failing_ip_command_is_an_error() {
        let r = Route::v4("10.0.0.0".parse().unwrap(), 8);
        let mut ok = IpRoute {
            device: "d".into(),
            program: "true".into(),
        };
        assert_eq!(ok.replace(r), Ok(()));
        assert_eq!(ok.delete(r), Ok(()));
        let mut bad = IpRoute {
            device: "d".into(),
            program: "false".into(),
        };
        let err = bad.replace(r).unwrap_err();
        assert!(
            err.contains("false -4 route replace 10.0.0.0/8 dev d"),
            "{err}"
        );
        let err = bad.delete(r).unwrap_err();
        assert!(err.contains("route del"), "{err}");
        let mut missing = IpRoute {
            device: "d".into(),
            program: "/nonexistent/ip".into(),
        };
        assert!(missing
            .replace(r)
            .unwrap_err()
            .contains("run /nonexistent/ip"));
    }

    #[derive(Default, Clone)]
    struct Log(Arc<Mutex<Vec<String>>>);

    struct Fake {
        log: Log,
        fail_add: Option<Route>,
    }

    impl RouteOps for Fake {
        fn replace(&mut self, r: Route) -> Result<(), String> {
            self.log.0.lock().unwrap().push(format!("add {r:?}"));
            if self.fail_add == Some(r) {
                return Err("boom".into());
            }
            Ok(())
        }
        fn delete(&mut self, r: Route) -> Result<(), String> {
            self.log.0.lock().unwrap().push(format!("del {r:?}"));
            Err("gone".into())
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
            fail_add: None,
        };
        let mut installed = BTreeSet::new();
        apply(&mut ops, &mut installed, &set(&[a, b]));
        assert_eq!(installed, set(&[a, b]));
        log.0.lock().unwrap().clear();

        // Same set again: nothing runs.
        apply(&mut ops, &mut installed, &set(&[a, b]));
        assert!(log.0.lock().unwrap().is_empty());

        // b goes, c comes: one delete (forgotten even though it failed), one add.
        apply(&mut ops, &mut installed, &set(&[a, c]));
        assert_eq!(installed, set(&[a, c]));
        assert_eq!(
            *log.0.lock().unwrap(),
            vec![format!("del {b:?}"), format!("add {c:?}")]
        );
    }

    #[test]
    fn a_failed_add_is_retried_with_the_next_set() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            fail_add: Some(a),
        };
        let mut installed = BTreeSet::new();
        apply(&mut ops, &mut installed, &set(&[a]));
        assert!(installed.is_empty());
        ops.fail_add = None;
        apply(&mut ops, &mut installed, &set(&[a]));
        assert_eq!(installed, set(&[a]));
        assert_eq!(log.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn the_thread_applies_the_latest_set() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let log = Log::default();
        let sync = RouteSync::spawn(Box::new(Fake {
            log: log.clone(),
            fail_add: None,
        }))
        .unwrap();
        sync.set(set(&[a]));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while log.0.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(*log.0.lock().unwrap(), vec![format!("add {a:?}")]);
    }
}
