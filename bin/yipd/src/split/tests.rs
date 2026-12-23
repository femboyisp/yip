//! The split-tunnel route invariant, driven step by step through domain and
//! app changes (#563): after every step, traffic a rule lists is never
//! outside the tunnel in include mode, and never in it in exclude mode.
//!
//! The kernel is modelled: `main` (an exit route into the TUN in exclude
//! mode, only listed routes into it in include mode, as #562 installs
//! them), the domain route sink, and the app policy's fake nft/ip state.
//! The decisions are the real ones: [`domains::DomainSplit::on_answer`],
//! [`apps::AppKernel`] and [`SplitTunnelState::should_bypass`].

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use yip_proto::control::SplitMode;

use super::apps::fake::{FakeOps, Path};
use super::apps::{self, AppKernel, AppPolicy};
use super::dns_answer::{self, build_reply, Rdata};
use super::domains::{self, DomainRoutes, DomainSplit, Limits, Verdict};
use crate::control::SplitTunnelState;

/// The domain route sink: the kernel routes for learned addresses.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<(HashSet<IpAddr>, bool)>>);

impl DomainRoutes for Sink {
    fn add(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        let mut g = self.0.lock().unwrap();
        if g.1 {
            return Err("injected".into());
        }
        g.0.extend(ips.iter().copied());
        Ok(())
    }
    fn remove(&mut self, ips: &[IpAddr]) {
        let mut g = self.0.lock().unwrap();
        for ip in ips {
            g.0.remove(ip);
        }
    }
}

struct World {
    mode: SplitMode,
    st: SplitTunnelState,
    dom: DomainSplit,
    sink: Sink,
    ops: FakeOps,
    k: AppKernel,
    now: Instant,
    /// What the client learned from released answers, until the TTL it was
    /// told.
    client: HashMap<IpAddr, Instant>,
}

const STATIC_LISTED: &str = "203.0.113.5";
const UNLISTED: &str = "192.0.2.200";
const POOL: [&str; 8] = [
    "198.51.100.1",
    "198.51.100.2",
    "198.51.100.3",
    "198.51.100.4",
    "2001:db8::1",
    "2001:db8::2",
    "2001:db8::3",
    "198.51.100.8",
];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

impl World {
    fn new(mode: SplitMode) -> Self {
        let mut st = SplitTunnelState {
            enabled: true,
            mode,
            cidrs: vec!["203.0.113.0/24".into()],
            domains: vec!["example.com".into()],
            apps: vec!["a.service".into()],
            ..SplitTunnelState::default()
        };
        st.parsed_cidrs = vec![(ip("203.0.113.0"), 24)];
        let sink = Sink::default();
        let dom = DomainSplit::new(
            domains::DomainRules::parse(&st.domains).unwrap(),
            Limits {
                max_entries: 5,
                max_per_answer: 3,
                ..Limits::default()
            },
            Arc::clone(&st.learned),
            Box::new(sink.clone()),
        );
        let ops = FakeOps::default();
        {
            let mut g = ops.0.lock().unwrap();
            g.cgroups.insert("system.slice/a.service".into(), 100);
            g.cgroups.insert("user.slice/b.scope".into(), 200);
            g.units
                .insert("a.service".into(), "system.slice/a.service".into());
            g.main = [
                vec!["default via 192.0.2.1 dev eth0".into()],
                vec!["default via fe80::1 dev eth0".into()],
            ];
        }
        let mut k = AppKernel::new("yip0");
        let mut o = ops.clone();
        k.apply(&mut o, Some(&Self::policy(mode, &st.apps)))
            .unwrap();
        Self {
            mode,
            st,
            dom,
            sink,
            ops,
            k,
            now: Instant::now(),
            client: HashMap::new(),
        }
    }

    fn policy(mode: SplitMode, apps: &[String]) -> AppPolicy {
        AppPolicy {
            mode,
            apps: apps::parse_apps(apps).unwrap(),
        }
    }

    /// Where `main` sends `dst` (#562's routes).
    fn main_path(&self, dst: IpAddr) -> Path {
        let routed = self.sink.0.lock().unwrap().0.contains(&dst) || self.st.matches_ip(dst);
        match (self.mode, routed) {
            // A bypass route, or the exit route into the TUN.
            (SplitMode::Exclude, true) => Path::Outside,
            (SplitMode::Exclude, false) => Path::Tunnel,
            // A listed route into the TUN, or the host's default.
            (SplitMode::Include, true) => Path::Tunnel,
            (SplitMode::Include, false) => Path::Outside,
        }
    }

    /// The path of a packet to `dst` from a socket in cgroup `id`.
    fn path(&self, dst: IpAddr, id: u64) -> Path {
        let g = self.ops.0.lock().unwrap();
        match g.route(id, dst.is_ipv6(), self.main_path(dst)) {
            // It reached the TUN: the TUN-side check has the last word.
            Path::Tunnel if self.st.should_bypass(dst) => Path::Blocked,
            p => p,
        }
    }

    fn listed_app_ids(&self) -> HashSet<u64> {
        let g = self.ops.0.lock().unwrap();
        self.st
            .apps
            .iter()
            .filter_map(|a| match apps::parse_app(a).unwrap() {
                apps::AppId::Unit(u) => g.units.get(&u).cloned(),
                apps::AppId::Cgroup(p) => Some(p),
            })
            .filter_map(|p| g.cgroups.get(&p).copied())
            .collect()
    }

    fn check(&self, step: &str) {
        let app_ids = self.listed_app_ids();
        let mut dsts: Vec<IpAddr> = POOL.iter().map(|s| ip(s)).collect();
        dsts.extend([ip(STATIC_LISTED), ip(UNLISTED), ip("2001:db8::99")]);
        let mut ids: Vec<u64> = vec![100, 200, 999];
        ids.extend(app_ids.iter().copied());
        ids.extend(self.ops.0.lock().unwrap().cgroups.values().copied());
        for &dst in &dsts {
            for &id in &ids {
                let by_dst = self.client.contains_key(&dst) || self.st.matches_ip(dst);
                let listed = by_dst || app_ids.contains(&id);
                if !listed {
                    continue;
                }
                let p = self.path(dst, id);
                let bad = match self.mode {
                    SplitMode::Include => p == Path::Outside,
                    SplitMode::Exclude => p == Path::Tunnel,
                };
                assert!(
                    !bad,
                    "{:?} after `{step}`: {dst} from cgroup {id} went {p:?}",
                    self.mode
                );
            }
        }
    }

    fn answer(&mut self, name: &str, ips: &[IpAddr], ttl: u32) {
        let recs: Vec<(&str, u32, Rdata)> = ips
            .iter()
            .map(|i| match i {
                IpAddr::V4(a) => (name, ttl, Rdata::A(*a)),
                IpAddr::V6(a) => (name, ttl, Rdata::Aaaa(*a)),
            })
            .collect();
        let mut reply = build_reply(name, &recs);
        // Only a rule's names list their addresses (other.net is released
        // untouched and not listed).
        let ruled = name == "example.com" || name.ends_with(".example.com");
        if self.dom.on_answer(&mut reply, self.now) == Verdict::Release && ruled {
            let told = dns_answer::parse(&reply).unwrap();
            if let Some(t) = told.ttl {
                let until = self.now + Duration::from_secs(u64::from(t));
                for a in told.addrs {
                    let e = self.client.entry(a).or_insert(until);
                    *e = (*e).max(until);
                }
            }
        }
    }

    fn advance(&mut self, secs: u64) {
        self.now += Duration::from_secs(secs);
        let now = self.now;
        self.client.retain(|_, until| *until > now);
        self.dom.sweep(now);
    }

    fn set_apps(&mut self, apps: Vec<String>) {
        let mut o = self.ops.clone();
        if self
            .k
            .apply(&mut o, Some(&Self::policy(self.mode, &apps)))
            .is_ok()
        {
            self.st.apps = apps;
        }
    }
}

/// The step-driven invariant, over both modes and a long deterministic
/// random walk of domain and app steps.
#[test]
fn listed_traffic_never_takes_the_wrong_path_whatever_the_steps() {
    for mode in [SplitMode::Exclude, SplitMode::Include] {
        let mut w = World::new(mode);
        w.check("start");
        let mut x: u64 = 0x2545_F491_4F6C_DD1D ^ (mode as u64);
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut next_id = 101;
        for _ in 0..3000 {
            let step = next() % 9;
            let label = match step {
                0..=2 => {
                    let n = 1 + (next() % 3) as usize;
                    let ips: Vec<IpAddr> =
                        (0..n).map(|_| ip(POOL[(next() % 8) as usize])).collect();
                    let name = [
                        "www.example.com",
                        "cdn.example.com",
                        "example.com",
                        "other.net",
                    ][(next() % 4) as usize];
                    let ttl = [0, 5, 60, 900, 7200][(next() % 5) as usize];
                    w.answer(name, &ips, ttl);
                    "answer"
                }
                3 => {
                    w.advance([1, 30, 90, 400][(next() % 4) as usize]);
                    "advance"
                }
                4 => {
                    let mut g = w.sink.0.lock().unwrap();
                    g.1 = !g.1;
                    "route failure toggled"
                }
                5 => {
                    let fail = w.ops.0.lock().unwrap().fail.take();
                    if fail.is_none() {
                        w.ops.0.lock().unwrap().fail =
                            Some(["nft", "table4", "rules6", "underlay"][(next() % 4) as usize]);
                    }
                    let apps = if w.st.apps.len() == 1 {
                        vec!["a.service".into(), "cgroup:user.slice/b.scope".into()]
                    } else {
                        vec!["a.service".into()]
                    };
                    w.set_apps(apps);
                    "apps changed (maybe failing)"
                }
                6 => {
                    // A restart gives a.service a new cgroup id; the next
                    // poll reloads the rule. Not covered here, by design:
                    // the gap between the two (tested on its own in
                    // apps.rs), and an nft that cannot load at that poll
                    // (the recreated cgroup stays unmarked; logged).
                    let fail = {
                        let mut g = w.ops.0.lock().unwrap();
                        g.cgroups.insert("system.slice/a.service".into(), next_id);
                        g.fail.take()
                    };
                    next_id += 1;
                    let mut o = w.ops.clone();
                    let r = w.k.refresh(&mut o, false);
                    assert!(r.is_ok(), "{r:?}");
                    w.ops.0.lock().unwrap().fail = fail;
                    "cgroup recreated"
                }
                7 => {
                    // The device or the underlay default went away.
                    let f = (next() % 2) as usize;
                    w.ops.0.lock().unwrap().table[f].clear();
                    "app table emptied"
                }
                _ => {
                    let mut o = w.ops.clone();
                    let _ = w.k.refresh(&mut o, true);
                    "refresh"
                }
            };
            w.check(label);
        }
    }
}

/// Without domain rules nothing learned is matched, and turning the rules
/// off empties the shared set.
#[test]
fn turning_domain_rules_off_empties_the_learned_set() {
    let mut rt = super::SplitRuntime {
        dns_stub: true,
        ..Default::default()
    };
    let cur = SplitTunnelState::default();
    let mut next = cur.clone();
    next.enabled = true;
    next.domains = vec!["example.com".into()];
    rt.apply(&cur, &next).unwrap();
    let hook = rt.dns_hook().unwrap();
    let mut r = build_reply(
        "example.com",
        &[("example.com", 60, Rdata::A("192.0.2.9".parse().unwrap()))],
    );
    assert_eq!(hook.on_answer(&mut r, Instant::now()), Verdict::Release);
    assert!(next.is_listed(ip("192.0.2.9")));
    let mut off = next.clone();
    off.domains.clear();
    rt.apply(&next, &off).unwrap();
    assert!(rt.dns_hook().is_none());
    assert!(!off.is_listed(ip("192.0.2.9")));
    assert!(off.learned.is_empty());
}

#[test]
fn domains_without_the_dns_stub_and_apps_off_linux_are_refused() {
    let mut rt = super::SplitRuntime::default();
    let cur = SplitTunnelState::default();
    let mut next = cur.clone();
    next.domains = vec!["example.com".into()];
    let e = rt.apply(&cur, &next).unwrap_err();
    assert!(e.contains("DNS stub"), "{e}");
    let mut next = cur.clone();
    next.enabled = true;
    next.apps = vec!["a.service".into()];
    rt.app_ops = Some(Box::new(FakeOps::default()));
    let r = rt.apply(&cur, &next);
    if cfg!(target_os = "linux") {
        // The fake has no a.service cgroup yet: in, and waiting.
        r.unwrap();
        assert_eq!(rt.waiting_apps(), vec!["a.service".to_string()]);
    } else {
        assert!(r.unwrap_err().contains("need Linux"));
    }
}
