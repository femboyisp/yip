//! The exit-route invariant (#415, #549), driven through a whole
//! [`PeerManager`] over a simulated kernel: seeded random sequences of
//! config, underlay and kernel events, with the invariant checked after
//! every step:
//!
//! 1. a family's exit pair is in the kernel whole or not at all;
//! 2. while it is in, every underlay address of that family is pinned
//!    (yipd's pin or the operator's host route);
//! 3. yipd keeps no route it does not want or own: no exit pair unless an
//!    exit is wanted for that family, no pin of a family whose exit is
//!    neither wanted nor in, nothing at all from a worker shard;
//! 4. when nothing blocks it, the pair is in after a refresh (so a set that
//!    never reached the route thread shows up);
//! 5. after shutdown, nothing of yipd's is left.

use super::testutil::*;
use super::*;
use crate::ctrl_routes::{Path, Pinned, Route, RouteOps};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// What an operator did to an exit half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    /// Their route beside the tunnel's (`Shared`).
    Shared,
    /// Theirs instead of the tunnel's (`Elsewhere`).
    Elsewhere,
}

#[derive(Debug, Default)]
struct Sim {
    /// yipd's routes on the tunnel device.
    tun: BTreeSet<Route>,
    /// Operator routes on exit-half prefixes.
    operator: BTreeMap<Route, Op>,
    /// yipd's host routes (pins).
    pins: BTreeSet<IpAddr>,
    /// Operator host routes, there before yipd.
    op_hosts: BTreeSet<IpAddr>,
    /// Underlay addresses on-link (no gateway).
    onlink: BTreeSet<IpAddr>,
    /// Addresses whose path lookup fails.
    fail_pin: BTreeSet<IpAddr>,
    /// The next install of each of these fails, once.
    fail_replace_once: BTreeSet<Route>,
    /// `is_ours` lookups fail (Unknown).
    lookup_unknown: bool,
    /// Deletes of tunnel routes fail.
    fail_delete: bool,
    /// Adding a pin fails (after a good path lookup).
    fail_pin_add: bool,
    /// Removing a pin fails.
    fail_unpin: bool,
    /// Every call, for "a worker never touches the kernel".
    calls: usize,
}

struct SimOps(Arc<Mutex<Sim>>);

impl RouteOps for SimOps {
    fn replace(&mut self, r: Route) -> Result<(), String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.fail_replace_once.remove(&r) {
            return Err(format!("{r:?}: injected failure"));
        }
        if s.operator.contains_key(&r) {
            return Err(format!("{r:?}: the operator's"));
        }
        s.tun.insert(r);
        Ok(())
    }
    fn check(&mut self, r: Route) -> Result<(), String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.lookup_unknown {
            return Err("lookup failed".into());
        }
        match s.operator.contains_key(&r) {
            true => Err(format!("{r:?}: the operator's")),
            false => Ok(()),
        }
    }
    fn is_ours(&mut self, r: Route) -> Result<bool, String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.lookup_unknown {
            return Err("lookup failed".into());
        }
        Ok(s.tun.contains(&r) && !s.operator.contains_key(&r))
    }
    fn delete(&mut self, r: Route) -> Result<(), String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.fail_delete {
            return Err(format!("{r:?}: delete failed"));
        }
        s.tun.remove(&r);
        Ok(())
    }
    fn underlay_path(&mut self, ip: IpAddr) -> Result<Path, String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.fail_pin.contains(&ip) {
            return Err(format!("{ip}: no path"));
        }
        let via = (!s.onlink.contains(&ip)).then(|| match ip {
            IpAddr::V4(_) => "192.0.2.254".parse().unwrap(),
            IpAddr::V6(_) => "fe80::1".parse().unwrap(),
        });
        Ok(Path {
            via,
            dev: "eth0".into(),
        })
    }
    fn pin(&mut self, ip: IpAddr, _path: &Path, _ours: Option<&Path>) -> Result<Pinned, String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.fail_pin_add {
            return Err(format!("{ip}: pin add failed"));
        }
        if s.op_hosts.contains(&ip) {
            // As `IpRoute::pin`: an operator's host route there too, so a
            // pin of ours beside it is dropped and theirs is used.
            s.pins.remove(&ip);
            return Ok(Pinned::Exists);
        }
        s.pins.insert(ip);
        Ok(Pinned::Added)
    }
    fn unpin(&mut self, ip: IpAddr, _path: &Path) -> Result<(), String> {
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.calls += 1;
        if s.fail_unpin {
            return Err(format!("{ip}: unpin failed"));
        }
        s.pins.remove(&ip);
        Ok(())
    }
}

/// A relay that only names its address.
struct AddrRdv(std::net::SocketAddr);

impl crate::rendezvous::Rendezvous for AddrRdv {
    fn register(
        &mut self,
        _node: yip_rendezvous::NodeId,
        _signed: Option<yip_membership::Record>,
    ) -> Option<yip_io::poll::EgressDatagram> {
        None
    }
    fn lookup(&mut self, _node: yip_rendezvous::NodeId) -> yip_io::poll::EgressDatagram {
        yip_io::poll::EgressDatagram {
            fate: 0,
            dst: self.0,
            bytes: Vec::new(),
            df_clear: false,
        }
    }
    fn relay(
        &mut self,
        _src: yip_rendezvous::NodeId,
        _dst: yip_rendezvous::NodeId,
        _payload: &[u8],
    ) -> yip_io::poll::EgressDatagram {
        self.lookup(_src)
    }
    fn parse(&self, _dg: &[u8]) -> crate::rendezvous::RdvEvent {
        crate::rendezvous::RdvEvent::Ignored
    }
    fn server_addr(&self) -> std::net::SocketAddr {
        self.0
    }
}

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

/// The underlay pool: v4 and v6, a loopback, some on-link.
fn pool() -> Vec<IpAddr> {
    [
        "198.51.100.1",
        "198.51.100.2",
        "203.0.113.9",
        "127.0.0.1",
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8:5::9",
        "::1",
    ]
    .iter()
    .map(|a| a.parse().unwrap())
    .collect()
}

fn pair(v4: bool) -> [Route; 2] {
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

/// The test's own model of what the manager was told.
#[derive(Default)]
struct World {
    static4: bool,
    /// A lone `0.0.0.0/1` asked for: never installed (a half alone).
    half4: bool,
    static6: bool,
    ctrl4: bool,
    ctrl6: bool,
    /// Peer tag -> endpoint (tag 1 is `test_peer_manager`'s own peer).
    peers: BTreeMap<u8, IpAddr>,
    /// The relay addresses the manager was given, as it keeps them.
    relays: Vec<IpAddr>,
    controller: Vec<IpAddr>,
    /// A controller host route into the tunnel (a peer's endpoint, say).
    ctrl_host: Option<IpAddr>,
}

impl World {
    /// Every underlay address, from the test's own record of its inputs.
    fn underlay(&self) -> BTreeSet<IpAddr> {
        self.peers
            .values()
            .chain(&self.relays)
            .chain(&self.controller)
            .map(|ip| ip.to_canonical())
            .collect()
    }
    fn exit_wanted(&self, v4: bool) -> bool {
        if v4 {
            self.static4 || self.ctrl4
        } else {
            self.static6 || self.ctrl6
        }
    }
}

const EXIT_KEY: [u8; 32] = [0xe1; 32];
const CTRL_KEY: [u8; 32] = [0xe2; 32];

fn push_static(pm: &mut PeerManager, w: &World) {
    let mut v4: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>> = HashMap::new();
    if w.static4 {
        v4.entry(EXIT_KEY)
            .or_default()
            .push((Ipv4Addr::UNSPECIFIED, 0));
    }
    if w.half4 {
        v4.entry([0xe3; 32])
            .or_default()
            .push((Ipv4Addr::UNSPECIFIED, 1));
    }
    let v6: HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>> = if w.static6 {
        [(EXIT_KEY, vec![(Ipv6Addr::UNSPECIFIED, 0)])].into()
    } else {
        HashMap::new()
    };
    pm.set_peer_allowed_ips(v4);
    pm.set_peer_allowed_ips_v6(v6);
}

fn push_ctrl(pm: &mut PeerManager, w: &World) {
    pm.ctrl_routes_v4.clear();
    pm.ctrl_routes_v6.clear();
    if w.ctrl4 {
        pm.ctrl_routes_v4
            .insert(CTRL_KEY, vec![(Ipv4Addr::UNSPECIFIED, 0)]);
    }
    if w.ctrl6 {
        pm.ctrl_routes_v6
            .insert(CTRL_KEY, vec![(Ipv6Addr::UNSPECIFIED, 0)]);
    }
    match w.ctrl_host {
        Some(IpAddr::V4(a)) => pm.ctrl_routes_v4.entry(CTRL_KEY).or_default().push((a, 32)),
        Some(IpAddr::V6(a)) => pm
            .ctrl_routes_v6
            .entry(CTRL_KEY)
            .or_default()
            .push((a, 128)),
        None => {}
    }
    // As a netmap delta does.
    pm.sync_ctrl_kernel_routes();
}

/// The manager's periodic work that reaches the route thread.
fn tick(pm: &mut PeerManager) {
    pm.poll_ctrl_sync();
}

fn needs_pin(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

fn check(sim: &Sim, w: &World, underlay: &BTreeSet<IpAddr>, worker: bool, ctx: &str) {
    if worker {
        assert_eq!(sim.calls, 0, "{ctx}: a worker shard touched the kernel");
        return;
    }
    for v4 in [true, false] {
        let p = pair(v4);
        let n = p.iter().filter(|r| sim.tun.contains(r)).count();
        assert_ne!(n, 1, "{ctx}: one exit half alone (v4={v4}): {sim:?}");
        if n == 2 {
            assert!(
                w.exit_wanted(v4),
                "{ctx}: an exit pair nobody wants (v4={v4})"
            );
            assert!(
                !underlay.is_empty(),
                "{ctx}: an exit with no underlay known"
            );
            if let Some(h) = w.ctrl_host.filter(|h| h.is_ipv4() == v4 && needs_pin(*h)) {
                assert!(
                    !underlay.contains(&h),
                    "{ctx}: exit in (v4={v4}) while the set routes underlay {h} into the tunnel"
                );
            }
            for ip in underlay.iter().filter(|ip| ip.is_ipv4() == v4) {
                if needs_pin(*ip) {
                    assert!(
                        sim.pins.contains(ip) || sim.op_hosts.contains(ip),
                        "{ctx}: exit in (v4={v4}) with {ip} unpinned: {sim:?}"
                    );
                }
            }
        }
    }
    for ip in &sim.pins {
        let v4 = ip.is_ipv4();
        let exit_in = pair(v4).iter().any(|r| sim.tun.contains(r));
        assert!(
            if w.exit_wanted(v4) {
                underlay.contains(ip)
            } else {
                exit_in
            },
            "{ctx}: a pin of {ip} nothing needs: {sim:?}"
        );
    }
    for r in &sim.tun {
        let host = match w.ctrl_host {
            Some(IpAddr::V4(a)) => Some(Route::V4(a, 32)),
            Some(IpAddr::V6(a)) => Some(Route::V6(a, 128)),
            None => None,
        };
        assert!(
            r.exit_half().is_some() || Some(*r) == host,
            "{ctx}: a route the test never asked for: {r:?}"
        );
    }
}

/// With nothing in the way, the pair is in after the route thread's next
/// passes: one, plus one per injected install failure (the thread retries
/// those within a second).
fn check_live(pm: &PeerManager, sim: &Arc<Mutex<Sim>>, w: &World, ctx: &str) {
    let Some(rs) = &pm.ctrl_route_sync else {
        return;
    };
    let underlay = w.underlay();
    let blocked: Vec<bool> = {
        let s = sim.lock().unwrap();
        [true, false]
            .into_iter()
            .map(|v4| {
                !w.exit_wanted(v4)
                    || underlay.is_empty()
                    || s.lookup_unknown
                    || pair(v4).iter().any(|r| s.operator.contains_key(r))
                    || w.ctrl_host
                        .is_some_and(|h| h.is_ipv4() == v4 && needs_pin(h) && underlay.contains(&h))
                    || underlay
                        .iter()
                        .any(|ip| ip.is_ipv4() == v4 && needs_pin(*ip) && s.fail_pin.contains(ip))
            })
            .collect()
    };
    let passes = 1 + sim.lock().unwrap().fail_replace_once.len();
    for _ in 0..passes {
        rs.refresh();
    }
    let s = sim.lock().unwrap();
    for (v4, blocked) in [true, false].into_iter().zip(blocked) {
        if !blocked {
            assert!(
                pair(v4).iter().all(|r| s.tun.contains(r)),
                "{ctx}: exit (v4={v4}) not in with nothing blocking it: {s:?}; desired {:?}, delivered {:?}",
                pm.ctrl_desired_routes(),
                pm.ctrl_delivered_routes()
            );
        }
    }
}

fn run_sequence(seed: u64, steps: usize) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let sim = Arc::new(Mutex::new(Sim::default()));
    let pool = pool();
    for ip in &pool {
        if rng.chance(30) {
            sim.lock().unwrap().onlink.insert(*ip);
        }
    }
    let worker = rng.chance(10);
    let mut pm = test_peer_manager();
    if worker {
        pm.set_shard_id(1);
    }
    let make_sim = Arc::clone(&sim);
    pm.test_route_ops = Some(Arc::new(move |_dev| {
        Box::new(SimOps(Arc::clone(&make_sim))) as Box<dyn RouteOps>
    }));
    pm.set_ctrl_route_device(Some("yip0".into()));
    let mut w = World::default();
    // `test_peer_manager`'s own peer.
    w.peers.insert(1, "10.0.0.1".parse().unwrap());
    if rng.chance(50) {
        pm.start_route_sync();
    }
    for step in 0..steps {
        let what = rng.below(21);
        let ctx = format!("seed {seed} step {step} action {what}");
        match what {
            0 => {
                w.static4 = !w.static4;
                push_static(&mut pm, &w);
            }
            1 => {
                w.static6 = !w.static6;
                push_static(&mut pm, &w);
            }
            2 => {
                w.ctrl4 = !w.ctrl4;
                push_ctrl(&mut pm, &w);
            }
            3 => {
                w.ctrl6 = !w.ctrl6;
                push_ctrl(&mut pm, &w);
            }
            4 => {
                // A peer comes or goes.
                let tag = 0x40 + u8::try_from(rng.below(4)).unwrap();
                if w.peers.remove(&tag).is_some() {
                    pm.remove_peer(&[tag; 32]).unwrap();
                } else {
                    let ip = pool[usize::try_from(rng.below(8)).unwrap()];
                    let ep = std::net::SocketAddr::new(ip, 51820);
                    pm.add_peer(peer_cfg(tag, &ep.to_string())).unwrap();
                    w.peers.insert(tag, ip);
                }
            }
            5 => {
                // A peer roams.
                if let Some((&tag, _)) = w.peers.iter().nth(usize::try_from(rng.below(4)).unwrap())
                {
                    let ip = pool[usize::try_from(rng.below(8)).unwrap()];
                    let idx = pm.by_node[&node_id(&[tag; 32])];
                    pm.set_endpoint(idx, Some(std::net::SocketAddr::new(ip, 51820)));
                    w.peers.insert(tag, ip);
                }
            }
            6 => {
                // The relay list changes (one or two), by each path a
                // relay list reaches a manager.
                let n = 1 + rng.below(2);
                let list: Vec<IpAddr> = (0..n)
                    .map(|_| pool[usize::try_from(rng.below(8)).unwrap()])
                    .collect();
                let socks: Vec<std::net::SocketAddr> = list
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, 443))
                    .collect();
                match rng.below(3) {
                    // A worker shard's copy (shard 0's list).
                    0 => {
                        pm.set_rdv_server_addrs(socks.clone());
                    }
                    // `rendezvous_secondary` at startup (room for one).
                    1 if pm.relays.addrs().len() < crate::relay_set::MAX_RELAYS => {
                        let a = socks[0];
                        pm.add_relay(a.to_string(), Box::new(AddrRdv(a)));
                    }
                    // The controller's list.
                    _ => {
                        pm.replace_relays(
                            socks
                                .iter()
                                .map(|a| {
                                    (
                                        a.to_string(),
                                        Box::new(AddrRdv(*a))
                                            as Box<dyn crate::rendezvous::Rendezvous>,
                                    )
                                })
                                .collect(),
                        );
                    }
                }
                // What the manager keeps (an empty list leaves it alone).
                w.relays = pm.rdv_server_addrs.iter().map(|a| a.ip()).collect();
            }
            7 => {
                // The controller moves (as `poll_ctrl_sync` learns it).
                let list: Vec<IpAddr> = if rng.chance(30) {
                    Vec::new()
                } else {
                    vec![pool[usize::try_from(rng.below(8)).unwrap()]]
                };
                pm.ctrl_controller_ips.clone_from(&list);
                w.controller = list;
                pm.ctrl_underlay_dirty = true;
            }
            8 => {
                let ip = pool[usize::try_from(rng.below(8)).unwrap()];
                let mut s = sim.lock().unwrap();
                if !s.fail_pin.remove(&ip) {
                    s.fail_pin.insert(ip);
                }
            }
            9 => {
                // An operator takes, shares or gives back an exit half.
                let r = pair(rng.chance(50))[usize::try_from(rng.below(2)).unwrap()];
                let mut s = sim.lock().unwrap();
                match rng.below(3) {
                    0 => {
                        s.operator.insert(r, Op::Shared);
                    }
                    1 => {
                        s.operator.insert(r, Op::Elsewhere);
                        s.tun.remove(&r);
                    }
                    _ => {
                        s.operator.remove(&r);
                    }
                }
            }
            10 => {
                let mut s = sim.lock().unwrap();
                s.lookup_unknown = !s.lookup_unknown;
            }
            11 => {
                let r = pair(rng.chance(50))[usize::try_from(rng.below(2)).unwrap()];
                sim.lock().unwrap().fail_replace_once.insert(r);
            }
            12 => {
                // The device has its addresses: the route thread may start
                // (late, after any of the above).
                pm.start_route_sync();
            }
            16 => {
                let mut s = sim.lock().unwrap();
                s.fail_delete = !s.fail_delete;
            }
            17 => {
                let mut s = sim.lock().unwrap();
                s.fail_pin_add = !s.fail_pin_add;
            }
            18 => {
                let mut s = sim.lock().unwrap();
                s.fail_unpin = !s.fail_unpin;
            }
            19 => {
                // Every peer roams at once.
                let tags: Vec<u8> = w.peers.keys().copied().collect();
                for tag in tags {
                    let ip = pool[usize::try_from(rng.below(8)).unwrap()];
                    let idx = pm.by_node[&node_id(&[tag; 32])];
                    pm.set_endpoint(idx, Some(std::net::SocketAddr::new(ip, 51820)));
                    w.peers.insert(tag, ip);
                }
            }
            20 => {
                w.ctrl_host = match w.ctrl_host {
                    Some(_) => None,
                    None => Some(pool[usize::try_from(rng.below(8)).unwrap()]),
                };
                push_ctrl(&mut pm, &w);
            }
            15 => {
                w.half4 = !w.half4;
                push_static(&mut pm, &w);
            }
            13 => {
                if let Some(rs) = &pm.ctrl_route_sync {
                    rs.refresh();
                }
            }
            _ => {
                let ip = pool[usize::try_from(rng.below(8)).unwrap()];
                let mut s = sim.lock().unwrap();
                if !s.op_hosts.remove(&ip) {
                    s.op_hosts.insert(ip);
                }
            }
        }
        tick(&mut pm);
        assert!(
            !worker || pm.ctrl_route_sync.is_none(),
            "{ctx}: a worker shard started a route thread"
        );
        // An operator's change to the kernel is seen at the thread's next
        // pass (its refresh), not before: check after that pass.
        if matches!(what, 9 | 14) {
            if let Some(rs) = &pm.ctrl_route_sync {
                rs.refresh();
            }
        }
        // A delete or unpin the kernel refuses can leave a half or a pin
        // in until it works again: while one is injected, only convergence
        // after it clears is checked (below).
        let faulty = {
            let s = sim.lock().unwrap();
            s.fail_delete || s.fail_unpin
        };
        if faulty {
            if worker {
                check(&sim.lock().unwrap(), &w, &w.underlay(), worker, &ctx);
            }
            continue;
        }
        if let Some(rs) = &pm.ctrl_route_sync {
            if matches!(what, 16 | 18) {
                // The fault just cleared: the thread's next pass retries.
                rs.refresh();
            }
        }
        check(&sim.lock().unwrap(), &w, &w.underlay(), worker, &ctx);
        if !worker && step % 4 == 3 && !sim.lock().unwrap().fail_pin_add {
            check_live(&pm, &sim, &w, &ctx);
            check(&sim.lock().unwrap(), &w, &w.underlay(), worker, &ctx);
        }
    }
    {
        let mut s = sim.lock().unwrap();
        s.fail_delete = false;
        s.fail_unpin = false;
    }
    pm.stop_route_sync();
    let s = sim.lock().unwrap();
    assert!(
        s.tun.is_empty() && s.pins.is_empty(),
        "seed {seed}: left at shutdown: {s:?}"
    );
}

#[test]
fn exit_routes_hold_the_invariant_over_random_sequences() {
    let seeds: u64 = std::env::var("YIPD_ROUTE_SEQUENCES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let first = std::env::var("YIPD_ROUTE_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    for seed in first..first + seeds {
        run_sequence(seed, 40);
    }
}

/// The cases earlier reviews found, as fixed sequences.
#[test]
fn a_static_exit_with_only_a_relay_goes_in_pinned_and_comes_out_at_shutdown() {
    let sim = Arc::new(Mutex::new(Sim::default()));
    let mut pm = test_peer_manager();
    let make_sim = Arc::clone(&sim);
    pm.test_route_ops = Some(Arc::new(move |_dev| {
        Box::new(SimOps(Arc::clone(&make_sim))) as Box<dyn RouteOps>
    }));
    pm.set_ctrl_route_device(Some("yip0".into()));
    let relay: IpAddr = "198.51.100.1".parse().unwrap();
    pm.set_rdv_server_addrs(vec![std::net::SocketAddr::new(relay, 443)]);
    let w = World {
        static4: true,
        ..World::default()
    };
    // Exit configured before the device is up: nothing yet.
    push_static(&mut pm, &w);
    assert!(sim.lock().unwrap().tun.is_empty());
    pm.start_route_sync();
    tick(&mut pm);
    {
        let s = sim.lock().unwrap();
        assert!(s.pins.contains(&relay), "{s:?}");
        assert!(pair(true).iter().all(|r| s.tun.contains(r)), "{s:?}");
    }
    // The pin breaks: the pair comes out (fail closed).
    sim.lock().unwrap().fail_pin.insert(relay);
    pm.ctrl_route_sync.as_ref().unwrap().refresh();
    assert!(sim.lock().unwrap().tun.is_empty());
    sim.lock().unwrap().fail_pin.clear();
    pm.ctrl_route_sync.as_ref().unwrap().refresh();
    assert_eq!(sim.lock().unwrap().tun.len(), 2);
    drop(pm);
    let s = sim.lock().unwrap();
    assert!(s.tun.is_empty() && s.pins.is_empty(), "{s:?}");
}
