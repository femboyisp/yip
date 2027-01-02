//! The split-tunnel route invariant, driven step by step through domain and
//! app changes (#563): after every step, traffic a rule lists is never
//! outside the tunnel in include mode, and never in it in exclude mode.
//!
//! The kernel is modelled: `main` (an exit route into the TUN in exclude
//! mode, only listed routes into it in include mode, as #562 installs
//! them), the domain route sink, and the app policy's fake nft/ip state.
//! The decisions are the real ones: [`domains::DomainSplit::on_answer`],
//! [`apps::AppKernel`] and [`SplitTunnelState::should_block`].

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
    fn remove(&mut self, ips: &[IpAddr]) -> Result<(), String> {
        let mut g = self.0.lock().unwrap();
        for ip in ips {
            g.0.remove(ip);
        }
        Ok(())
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
            mesh: Vec::new(),
            hosts: Default::default(),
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
            Path::Tunnel if self.st.should_block(dst) => Path::Blocked,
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
        let mut x: u64 = 0x2545_F491_4F6C_DD1D ^ u64::from(mode == SplitMode::Include);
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
                    let n = 1 + usize::try_from(next() % 3).unwrap();
                    let ips: Vec<IpAddr> = (0..n)
                        .map(|_| ip(POOL[usize::try_from(next() % 8).unwrap()]))
                        .collect();
                    let name = [
                        "www.example.com",
                        "cdn.example.com",
                        "example.com",
                        "other.net",
                    ][usize::try_from(next() % 4).unwrap()];
                    let ttl = [0, 5, 60, 900, 7200][usize::try_from(next() % 5).unwrap()];
                    w.answer(name, &ips, ttl);
                    "answer"
                }
                3 => {
                    w.advance([1, 30, 90, 400][usize::try_from(next() % 4).unwrap()]);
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
                        w.ops.0.lock().unwrap().fail = Some(
                            ["nft", "table4", "rules6", "underlay"]
                                [usize::try_from(next() % 4).unwrap()],
                        );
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
                    let f = usize::try_from(next() % 2).unwrap();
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
#[cfg(target_os = "linux")]
#[test]
fn turning_domain_rules_off_empties_the_learned_set() {
    let mut rt = super::SplitRuntime {
        dns_stub: true,
        app_ops: Some(Box::new(apps::fake::FakeOps::default())),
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

#[cfg(target_os = "linux")]
#[test]
fn changing_mode_preserves_hosts_and_switches_both_families_together() {
    let ops = FakeOps::default();
    let mut runtime = super::SplitRuntime {
        dns_stub: true,
        app_ops: Some(Box::new(ops.clone())),
        ..Default::default()
    };
    let base = SplitTunnelState::default();
    let old = base
        .with_changes(
            Some(true),
            Some(SplitMode::Exclude),
            None,
            Some(vec!["example.test".into()]),
            None,
        )
        .unwrap();
    runtime.apply(&base, &old).unwrap();
    let hook = runtime.dns_hook().unwrap();
    let now = Instant::now();
    let mut reply = build_reply(
        "example.test",
        &[
            ("example.test", 30, Rdata::A("192.0.2.4".parse().unwrap())),
            (
                "example.test",
                30,
                Rdata::Aaaa("2001:db8::5".parse().unwrap()),
            ),
        ],
    );
    assert_eq!(hook.on_answer(&mut reply, now), Verdict::Release);
    assert_eq!(hook.status(), (2, 0, None));
    assert!(runtime.tick(999).is_none());
    assert!(Arc::ptr_eq(&runtime.tick(1000).unwrap(), &hook));
    assert!(runtime.tick(1999).is_none());
    assert!(runtime.tick(2000).is_some());
    assert!(old.bypasses_exit());
    let updated = old
        .with_changes(None, Some(SplitMode::Include), None, None, None)
        .unwrap();
    assert!(!updated.bypasses_exit());
    assert_eq!(*old.learned, *updated.learned);
    assert_ne!(*old.learned, *base.learned);
    ops.0.lock().unwrap().fail = Some("nft");
    assert!(runtime.apply(&old, &updated).is_err());
    assert!(Arc::ptr_eq(&runtime.dns_hook().unwrap(), &hook));
    assert_eq!(ops.0.lock().unwrap().nft_mode, Some(SplitMode::Exclude));
    ops.0.lock().unwrap().fail = None;
    runtime.apply(&old, &updated).unwrap();
    assert!(Arc::ptr_eq(&runtime.dns_hook().unwrap(), &hook));
    assert!(!updated.should_block(ip("192.0.2.4")));
    assert!(updated.should_block(ip("192.0.2.7")));
    {
        let kernel = ops.0.lock().unwrap();
        assert_eq!(kernel.nft_mode, Some(SplitMode::Include));
        assert!(kernel.nft_text.contains("192.0.2.4"));
        assert!(kernel.nft_text.contains("2001:db8::5"));
    }
    hook.sweep(now + Duration::from_secs(150));
    assert!(updated.should_block(ip("192.0.2.4")));
    let kernel = ops.0.lock().unwrap();
    assert_eq!(kernel.nft_mode, Some(SplitMode::Include));
    assert!(!kernel.nft_text.contains("daddr {"));
}

#[test]
fn domains_without_the_dns_stub_and_apps_off_linux_are_refused() {
    let mut rt = super::SplitRuntime::default();
    let cur = SplitTunnelState::default();
    let mut next = cur.clone();
    next.domains = vec!["example.com".into()];
    assert!(format!("{rt:?}").contains("dns_stub: false"));
    let e = rt.apply(&cur, &next).unwrap_err();
    assert!(e.contains("DNS stub"), "{e}");
    if !cfg!(target_os = "linux") {
        rt.dns_stub = true;
        assert!(rt.apply(&cur, &next).unwrap_err().contains("need Linux"));
    }
    let mut next = cur.clone();
    next.enabled = true;
    next.apps = vec!["a.service".into()];
    let ops = FakeOps::default();
    rt.app_ops = Some(Box::new(ops.clone()));
    let r = rt.apply(&cur, &next);
    if cfg!(target_os = "linux") {
        // The fake has no a.service cgroup yet: in, and waiting.
        r.unwrap();
        assert!(
            rt.sweeper.is_none(),
            "app-only split policy must not spawn the domain expiry sweeper"
        );
        assert_eq!(rt.waiting_apps(), vec!["a.service".to_string()]);
        {
            let mut k = ops.0.lock().unwrap();
            k.units
                .insert("a.service".into(), "system.slice/a.service".into());
            k.cgroups.insert("system.slice/a.service".into(), 100);
        }
        rt.refresh_apps(false).unwrap();
        assert!(rt.waiting_apps().is_empty());
        assert_eq!(ops.0.lock().unwrap().nft_marks, Some(vec![100]));
    } else {
        assert!(r.unwrap_err().contains("need Linux"));
    }
}

#[test]
fn packet_ticks_progress_during_blocked_dns_install_and_expiry() {
    use std::sync::mpsc;

    struct DelayedRoutes {
        started: mpsc::Sender<&'static str>,
        resume: mpsc::Receiver<()>,
    }

    impl DelayedRoutes {
        fn wait(&self, operation: &'static str) -> Result<(), String> {
            self.started.send(operation).unwrap();
            self.resume
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "packet loop waited for kernel update".to_owned())
        }
    }

    impl DomainRoutes for DelayedRoutes {
        fn add(&mut self, _: &[IpAddr]) -> Result<(), String> {
            self.wait("install")
        }
        fn remove(&mut self, _: &[IpAddr]) -> Result<(), String> {
            self.wait("remove")
        }
    }

    let (started, pending) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let hook = Arc::new(DomainSplit::new(
        domains::DomainRules::parse(&["x.test".into()]).unwrap(),
        Limits {
            min_ttl: Duration::ZERO,
            grace: Duration::ZERO,
            ..Limits::default()
        },
        Arc::default(),
        Box::new(DelayedRoutes { started, resume }),
    ));
    let mut runtime = super::SplitRuntime {
        domains: Some(hook.clone()),
        sweeper: Some(super::DomainSweeper::spawn().unwrap()),
        ..Default::default()
    };
    let packet_tick = |rt: &mut super::SplitRuntime, ms| {
        let active = rt.tick(ms).unwrap();
        active.set_refused(Vec::new(), HashSet::from([ip("192.0.2.8")]));
        // Never expose the entry to the wrong path, even while nft is busy.
        assert!(active.learned().contains(ip("192.0.2.7")));
        assert!(!active.learned().contains(ip("192.0.2.8")));
    };
    let worker = hook.clone();
    let install = std::thread::spawn(move || {
        let mut reply = build_reply(
            "x.test",
            &[("x.test", 0, Rdata::A("192.0.2.7".parse().unwrap()))],
        );
        worker.on_answer(&mut reply, Instant::now())
    });
    let deadline = Duration::from_secs(5);
    assert_eq!(pending.recv_timeout(deadline).unwrap(), "install");
    packet_tick(&mut runtime, 1000);
    release.send(()).unwrap();
    assert_eq!(install.join().unwrap(), Verdict::Release);

    assert_eq!(pending.recv_timeout(deadline).unwrap(), "remove");
    // Repeated ticks while the transaction is pending cannot queue indefinitely.
    for tick in 2..=10 {
        packet_tick(&mut runtime, tick * 1000);
    }
    release.send(()).unwrap();
    assert_eq!(hook.status(), (0, 0, None));
    assert!(hook.learned().is_empty());
    let mut refused = build_reply(
        "x.test",
        &[("x.test", 60, Rdata::A("192.0.2.8".parse().unwrap()))],
    );
    assert!(matches!(
        hook.on_answer(&mut refused, Instant::now()),
        Verdict::ServFail(why) if why.contains("underlay")
    ));
}

#[test]
fn dropping_the_domain_sweeper_waits_for_its_worker() {
    use std::sync::mpsc;

    /// Blocks in `remove` so the sweeper's worker is still inside `sweep`.
    struct BlockingRemove {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    impl DomainRoutes for BlockingRemove {
        fn add(&mut self, _: &[IpAddr]) -> Result<(), String> {
            Ok(())
        }
        fn remove(&mut self, _: &[IpAddr]) -> Result<(), String> {
            self.entered
                .send(())
                .map_err(|_| "sweeper test ended".to_owned())?;
            let _ = self.release.recv_timeout(Duration::from_secs(5));
            Ok(())
        }
    }

    let (entered_tx, entered) = mpsc::channel();
    let (release_tx, release) = mpsc::channel();
    let hook = Arc::new(DomainSplit::new(
        domains::DomainRules::parse(&["x.test".into()]).unwrap(),
        Limits {
            min_ttl: Duration::ZERO,
            grace: Duration::ZERO,
            ..Limits::default()
        },
        Arc::default(),
        Box::new(BlockingRemove {
            entered: entered_tx,
            release,
        }),
    ));
    let mut runtime = super::SplitRuntime {
        domains: Some(hook.clone()),
        sweeper: Some(super::DomainSweeper::spawn().unwrap()),
        ..Default::default()
    };
    let mut reply = build_reply(
        "x.test",
        &[("x.test", 60, Rdata::A("192.0.2.7".parse().unwrap()))],
    );
    assert_eq!(hook.on_answer(&mut reply, Instant::now()), Verdict::Release);
    hook.set_refused(Vec::new(), HashSet::from([ip("192.0.2.7")]));
    assert!(runtime.tick(1000).is_some());
    entered.recv_timeout(Duration::from_secs(5)).unwrap();

    let sweeper = runtime.sweeper.take().unwrap();
    let (finished_tx, finished) = mpsc::channel();
    std::thread::spawn(move || {
        drop(sweeper);
        finished_tx.send(()).unwrap();
    });
    assert!(
        finished.recv_timeout(Duration::from_secs(2)).is_err(),
        "dropping the sweeper returned while its worker was still updating routes"
    );
    release_tx.send(()).unwrap();
    finished.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_sweep_that_already_holds_the_old_policy_cannot_reinstall_it() {
    let ops = FakeOps::default();
    let mut runtime = super::SplitRuntime {
        dns_stub: true,
        app_ops: Some(Box::new(ops.clone())),
        ..Default::default()
    };
    let original = SplitTunnelState {
        enabled: true,
        domains: vec!["old.test".into()],
        ..Default::default()
    };
    runtime.apply(&Default::default(), &original).unwrap();
    let hook = runtime.dns_hook().unwrap();
    let now = Instant::now();
    let mut reply = build_reply(
        "old.test",
        &[("old.test", 30, Rdata::A("192.0.2.1".parse().unwrap()))],
    );
    assert_eq!(hook.on_answer(&mut reply, now), Verdict::Release);
    // Model a worker that upgraded its Weak just before reconfiguration.
    let held = runtime.applied.clone().unwrap();
    let replacement = original
        .with_changes(None, None, None, Some(vec!["new.test".into()]), None)
        .unwrap();
    runtime.apply(&original, &replacement).unwrap();
    let fresh = runtime.dns_hook().unwrap();
    let mut reply = build_reply(
        "new.test",
        &[("new.test", 30, Rdata::A("192.0.2.2".parse().unwrap()))],
    );
    assert_eq!(fresh.on_answer(&mut reply, now), Verdict::Release);
    hook.sweep(now + Duration::from_secs(151));
    assert!(held.lock().unwrap().is_none());
    assert!(ops.0.lock().unwrap().nft_text.contains("192.0.2.2"));
    assert!(fresh.learned().contains(ip("192.0.2.2")));
}
