//! What the kernel's routing should be, worked out from what yipd wants and
//! what the host has (#573, #562). [`plan`] is a pure function: it runs no
//! command and keeps no state, so every rule about what may leave outside the
//! tunnel is here and tested here. The route thread carries the result out.
//!
//! While a family is *switched*, its tunnel routes are in table [`TABLE`] and
//! one rule sends every packet without [`yip_io::UNDERLAY_MARK`] there first:
//!
//! ```text
//! pref 30000: not fwmark 0x790069 lookup 31081
//! ```
//!
//! A `throw P` in the table ends the lookup there, and P goes wherever the
//! main table sends it. That is how the LAN stays reachable, and how an
//! excluded prefix (#562) leaves the tunnel. What earns a throw matters:
//! routes supplied by the network, by DHCP or router advertisements, do not
//! change what the exit carries.
//!
//! Other users of policy routing in yipd (#563): app marks are
//! `0x59000000/0xff000000`, table and preferences 5970 and 5971. Those bits
//! are zero in the underlay mark, and those rules come before ours.

use super::{withhold, Route};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The routing table for tunnel routes while a family is switched.
pub const TABLE: u32 = 31081;
/// The preference of the rule that leads there.
pub const PREF: u32 = 30_000;

/// Most throws for the operator's routes in main, and beside them for those a
/// network may have caused by DHCP or router advertisements.
const MAX_THROWS: usize = 4096;
const MAX_LEARNED_THROWS: usize = 256;
/// Most covers inside one thrown prefix, and in all.
const MAX_COVERS_IN_ONE: usize = 256;
const MAX_COVERS: usize = 4096;

/// The split-tunnel rules (#562), with every learned address of a domain rule
/// (#563) already in the set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Split {
    #[default]
    Off,
    /// These leave by the host's own route.
    Exclude(BTreeSet<Route>),
    /// Only these go into the tunnel, where a peer has a route for them.
    Include(BTreeSet<Route>),
}

/// What yipd wants, of both families.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// Every peer's routes: configured, reloaded and the controller's, after
    /// vetting.
    pub tunnel: BTreeSet<Route>,
    /// Those of `tunnel` that only the controller named. When there can be no
    /// exit they are the first to stay out.
    pub offered: BTreeSet<Route>,
    /// The mesh itself: the peers' own addresses, and `fd00::/8` when it is
    /// routed. In the tunnel whatever `split` says.
    pub overlay: BTreeSet<Route>,
    /// This node's mesh prefixes. Routes inside them do not count towards a
    /// full tunnel.
    pub mesh: Vec<Route>,
    /// Routes already left out, and why (a wide list that vetting cut).
    pub left_out: Vec<(Route, String)>,
    pub split: Split,
    /// `exit_local=`: main's routes inside these are the operator's LAN, at
    /// any width and from any source.
    pub exit_local: Vec<Route>,
    /// `require_exit=`: what no tunnel route carries is blocked, not
    /// released.
    pub require_exit: bool,
    /// This node's own addresses on the device, put back while a family is
    /// switched if a link flap took them.
    pub own: Vec<(IpAddr, u8)>,
}

/// One route of the host's main table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRoute {
    pub to: Route,
    /// `blackhole`, `unreachable` or `prohibit`.
    pub error: bool,
    pub dev: Option<String>,
    /// It has a gateway, or several nexthops.
    pub gateway: bool,
    /// As `ip` names it: `kernel`, `dhcp`, `ra`, `static`, `boot`, ...
    pub proto: String,
    pub metric: u32,
    /// It has a lifetime.
    pub expires: bool,
    /// Expired, `dead` or `linkdown`: listed, but no use to the kernel.
    pub gone: bool,
}

/// One address of the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAddr {
    pub dev: String,
    pub ip: IpAddr,
    /// The prefix it is in.
    pub net: Route,
    /// It has a lifetime: DHCP's or a router's. Not having one proves
    /// nothing, an infinite lease has none either.
    pub dynamic: bool,
}

/// The host as last read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Host {
    /// yipd's own device.
    pub device: String,
    pub main: Vec<HostRoute>,
    pub addrs: Vec<HostAddr>,
    /// Main's routes that have a throw now: the first to keep at a limit.
    pub thrown: BTreeSet<Route>,
    /// Routes in main that yipd added itself.
    pub added: BTreeSet<Route>,
}

/// Why a prefix goes outside the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direct {
    /// The operator excluded it (#562).
    Excluded,
    /// The host's main table has a route for it.
    Host,
    /// The host refuses it (`blackhole` and the like): it goes nowhere.
    Refused,
    /// Printers, casting and the like (IPv4).
    LanDiscovery,
}

/// What [`TABLE`] holds for one prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `throw P scope link`.
    Throw(Direct),
    /// `P dev <tun> scope global`, `unreachable P metric 4294967295`, or
    /// both. The second takes over when the first goes.
    In { tunnel: bool, block: bool },
}

/// What became of one listed prefix of the split rules, for `split status`:
/// from what was read back from the kernel, not from what was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitState {
    /// Excluded, with its throw in [`TABLE`].
    Outside,
    /// Excluded, and no tunnel route covers it: nothing had to be done.
    NotTunnelled,
    /// Included, and in the tunnel.
    Tunnelled,
    /// Included, but no peer has a route for all of it.
    NoPeerRoute,
    /// The rules are not in force, and why. Tunnel routes that would break
    /// them are out ([`Plan::fallback`]).
    NotActive(String),
}

/// What one family's routing should be.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The rule is wanted, and the tunnel routes go into `table`, not `main`.
    pub switched: bool,
    /// The switch may not be made. `fallback` applies.
    pub refused: Option<String>,
    /// Tunnel routes for the main table when not switched, and a second one
    /// for each route inside them that the host's network supplied
    /// ([`with_covers`]). They go in front of such a route.
    pub main: BTreeSet<Route>,
    /// [`TABLE`], when switched.
    pub table: BTreeMap<Route, Entry>,
    /// The main table when the switch is refused or fails: nothing that would
    /// loop yipd's own packets or carry excluded traffic.
    pub fallback: BTreeSet<Route>,
    pub report: Report,
}

/// What `yipctl status` says about one family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The tunnel routes make a full tunnel, or most of one.
    pub exit: bool,
    /// What goes outside the tunnel although a tunnel route covers it.
    pub direct: BTreeMap<Route, Direct>,
    /// Public space no tunnel route covers, in as few prefixes as possible.
    pub uncovered: Vec<Route>,
    /// Wanted routes that are not in, and why.
    pub left_out: Vec<(Route, String)>,
    /// The host's routes that are ignored, and why.
    pub ignored: Vec<(Route, String)>,
    pub notes: Vec<String>,
}

impl Report {
    /// Nothing public goes outside the tunnel.
    pub fn all_traffic(&self) -> bool {
        self.uncovered.is_empty()
            && !self
                .direct
                .iter()
                .any(|(r, d)| matches!(d, Direct::Excluded | Direct::Host) && is_public(r))
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Route {
    Route::V4(Ipv4Addr::new(a, b, c, d), len)
}

fn v6(first: u16, len: u8) -> Route {
    Route::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0), len)
}

fn len(r: &Route) -> u8 {
    match r {
        Route::V4(_, p) | Route::V6(_, p) => *p,
    }
}

/// The prefix of length `p` around `r`.
fn widen(r: &Route, p: u8) -> Route {
    match *r {
        Route::V4(ip, _) => Route::v4(ip, p),
        Route::V6(ip, _) => Route::v6(ip, p),
    }
}

fn default_route(is_v4: bool) -> Route {
    if is_v4 {
        v4(0, 0, 0, 0, 0)
    } else {
        v6(0, 0)
    }
}

/// Inside a range that is private to a site or a link.
fn is_private(r: &Route) -> bool {
    [
        v4(10, 0, 0, 0, 8),
        v4(172, 16, 0, 0, 12),
        v4(192, 168, 0, 0, 16),
        v4(100, 64, 0, 0, 10),
        v4(169, 254, 0, 0, 16),
        v6(0xfc00, 7),
        v6(0xfe80, 10),
    ]
    .iter()
    .any(|p| p.contains(r))
}

/// Not private, and not a range that never leaves the host or is not unicast.
fn is_public(r: &Route) -> bool {
    !is_private(r)
        && ![
            v4(0, 0, 0, 0, 8),
            v4(127, 0, 0, 0, 8),
            v4(224, 0, 0, 0, 3),
            v6(0xff00, 8),
            Route::V6(Ipv6Addr::LOCALHOST, 128),
        ]
        .iter()
        .any(|p| p.contains(r))
}

/// The longest prefix in `table` that contains `r` and is not `r` itself.
fn parent<'a>(table: &'a BTreeMap<Route, Entry>, r: &Route) -> Option<(Route, &'a Entry)> {
    (0..len(r))
        .rev()
        .find_map(|p| table.get_key_value(&widen(r, p)))
        .map(|(r, e)| (*r, e))
}

/// What stays in place of an exit that cannot be. The mesh, and
/// the routes that need no switch; everything else is blocked.
pub fn blocked(wanted: &Wanted, plans: &[Plan; 2]) -> Wanted {
    Wanted {
        tunnel: plans.iter().flat_map(|p| &p.fallback).copied().collect(),
        offered: BTreeSet::new(),
        left_out: Vec::new(),
        require_exit: true,
        ..wanted.clone()
    }
}

/// Whether a prefix of `set` contains `r`, itself included.
fn within(set: &BTreeSet<Route>, r: &Route) -> bool {
    (0..=len(r)).any(|p| set.contains(&widen(r, p)))
}

/// The network supplied it, and it is not a LAN's own route, for which
/// [`verdict`] or the longest prefix decides.
fn is_pushed(r: &HostRoute) -> bool {
    r.gateway && matches!(r.proto.as_str(), "dhcp" | "ra" | "redirect") || is_advertised(r)
}

/// An on-link prefix from a router advertisement that is no ordinary LAN: a
/// LAN's is a `/64`. The kernel marks those it installs itself `proto kernel`,
/// and they expire.
fn is_advertised(r: &HostRoute) -> bool {
    let ra = r.proto == "ra" || r.proto == "kernel" && r.expires;
    ra && !r.gateway && !r.to.is_v4() && len(&r.to) != 64
}

/// The main table's route for each prefix, our device's aside: the one with
/// the lowest metric that is not gone, or else one that is.
fn winners(is_v4: bool, host: &Host) -> BTreeMap<Route, &HostRoute> {
    let mut out: BTreeMap<Route, &HostRoute> = BTreeMap::new();
    let theirs = |r: &&HostRoute| r.to.is_v4() == is_v4 && r.dev.as_ref() != Some(&host.device);
    for r in host.main.iter().filter(theirs) {
        let best = out.entry(r.to).or_insert(r);
        if (r.gone, r.metric) < (best.gone, best.metric) {
            *best = r;
        }
    }
    out
}

/// `routes`, for the main table, with one more for each longer prefix inside
/// them that the host's network supplied a route for, which would win
/// otherwise. One that is gone counts, it may come back before we hear of it.
/// A route of the operator's in between keeps what is inside it.
fn with_covers(
    routes: BTreeSet<Route>,
    winners: &BTreeMap<Route, &HostRoute>,
    report: &mut Report,
) -> BTreeSet<Route> {
    let pushed = |r: &Route| winners.get(r).map(|w| is_pushed(w));
    let covers: Vec<Route> = winners
        .keys()
        .filter(|q| pushed(q) == Some(true) && !routes.contains(q))
        .filter(|q| {
            (0..len(q))
                .rev()
                .map(|p| widen(q, p))
                .find(|p| routes.contains(p) || pushed(p) == Some(false))
                .is_some_and(|p| routes.contains(&p))
        })
        .copied()
        .collect();
    if covers.len() > MAX_COVERS {
        report.notes.push(format!(
            "this host's network supplied {} routes inside tunnel routes; \
             only the first {MAX_COVERS} are kept in the tunnel",
            covers.len()
        ));
    }
    let mut out = routes;
    for q in covers.into_iter().take(MAX_COVERS) {
        let why = "from this host's network, inside a tunnel route: it stays in the tunnel";
        report.ignored.push((q, why.into()));
        out.insert(q);
    }
    out
}

/// What a route of the host's main table means for an exit.
enum Verdict {
    /// It keeps its way. `learned`: a network may have caused it.
    Throw { learned: bool },
    /// It does not. With a reason if the operator should hear of it.
    No(Option<&'static str>),
}

/// A LAN with public addresses. Routes supplied by the network do not change
/// what the exit carries, so only the operator can say that it is one.
const PUBLIC_LAN: &str = "a public prefix on this host's network: it goes through the exit; \
     to reach it directly, list it in exit_local";

fn verdict(r: &HostRoute, host: &Host, local: &[Route]) -> Verdict {
    let (to, p) = (&r.to, len(&r.to));
    if p == 0 {
        return Verdict::No(None);
    }
    if r.error || local.iter().any(|l| l.contains(to)) {
        return Verdict::Throw { learned: false };
    }
    let private = is_private(to);
    if is_advertised(r) {
        return Verdict::No((!private).then_some(PUBLIC_LAN));
    }
    let addr = host
        .addrs
        .iter()
        .filter(|a| Some(&a.dev) == r.dev.as_ref() && a.net == *to);
    let on_addr = addr.clone().next().is_some();
    if !r.gateway && (r.proto == "kernel" || r.proto == "ra" || on_addr) {
        if !private {
            return Verdict::No(Some(PUBLIC_LAN));
        }
        let learned = r.proto != "kernel" || addr.clone().any(|a| a.dynamic) || !on_addr;
        return if p >= 8 {
            Verdict::Throw { learned }
        } else {
            Verdict::No(Some("too wide for a LAN; set exit_local if it is one"))
        };
    }
    match r.proto.as_str() {
        "dhcp" | "ra" | "redirect" => Verdict::No(None),
        "static" | "boot" if !private => Verdict::No(Some(
            "a public prefix may be the network's doing; set exit_local to keep it direct",
        )),
        _ if p >= 8 || v6(0xfc00, 7).contains(to) => Verdict::Throw { learned: false },
        _ => Verdict::No(Some("too wide, ignored while the exit is up")),
    }
}

/// The part of `space` that nothing in `routes` covers, in as few prefixes as
/// possible.
fn gaps(space: Route, routes: &[Route], out: &mut Vec<Route>) {
    if routes.iter().any(|r| r.contains(&space)) {
        return;
    }
    let inside: Vec<Route> = routes
        .iter()
        .filter(|r| space.contains(r))
        .copied()
        .collect();
    if inside.is_empty() {
        out.push(space);
        return;
    }
    let p = len(&space) + 1;
    let (low, high) = match space {
        Route::V4(ip, _) => (
            Route::V4(ip, p),
            Route::V4((u32::from(ip) | 1 << (32 - p)).into(), p),
        ),
        Route::V6(ip, _) => (
            Route::V6(ip, p),
            Route::V6((u128::from(ip) | 1 << (128 - p)).into(), p),
        ),
    };
    gaps(low, &inside, out);
    gaps(high, &inside, out);
}

/// What one family's routing should be.
pub fn plan(is_v4: bool, wanted: &Wanted, host: &Host) -> Plan {
    let family = |s: &BTreeSet<Route>| -> BTreeSet<Route> {
        s.iter().filter(|r| r.is_v4() == is_v4).copied().collect()
    };
    let overlay = family(&wanted.overlay);
    let peers = family(&wanted.tunnel);
    let mut report = Report {
        left_out: wanted
            .left_out
            .iter()
            .filter(|(r, _)| r.is_v4() == is_v4)
            .cloned()
            .collect(),
        ..Report::default()
    };

    // The split rules decide which tunnel routes there are.
    let mut excluded = BTreeSet::new();
    let mut included = None;
    let mut tunnel = overlay.clone();
    match &wanted.split {
        Split::Off => tunnel.extend(&peers),
        Split::Exclude(x) => {
            // The mesh only makes sense in the tunnel. Such a rule is refused
            // when it is set, but the node's own prefix can change later.
            let meshes =
                |x: &Route| within(&overlay, x) || wanted.mesh.iter().any(|m| m.contains(x));
            excluded = family(x);
            for x in excluded.iter().filter(|x| meshes(x)) {
                let why = "not excluded: it is part of the mesh";
                report.left_out.push((*x, why.into()));
            }
            excluded.retain(|x| !meshes(x));
            for r in peers.difference(&overlay) {
                if within(&excluded, r) {
                    report
                        .left_out
                        .push((*r, "excluded by the split rules".into()));
                } else {
                    tunnel.insert(*r);
                }
            }
        }
        Split::Include(x) => {
            let listed = family(x);
            for x in &listed {
                if within(&peers, x) {
                    tunnel.insert(*x);
                }
                tunnel.extend(peers.iter().filter(|r| x.contains(r)));
            }
            included = Some(listed);
        }
    }

    let (offered, own): (BTreeSet<Route>, BTreeSet<Route>) =
        tunnel.iter().partition(|r| wanted.offered.contains(r));
    let mesh = wanted.mesh.iter().find(|m| m.is_v4() == is_v4);
    let wide = withhold(&own, &offered, mesh.copied());
    let winners = winners(is_v4, host);
    report.exit = included.is_none() && !wide.is_empty();
    // What `require_exit` keeps from the host's own route.
    let blocks: BTreeSet<Route> = match (&included, wanted.require_exit) {
        (_, false) => BTreeSet::new(),
        (Some(listed), true) => listed.clone(),
        (None, true) => [default_route(is_v4)].into(),
    };
    let split_a_route = excluded.iter().any(|x| within(&tunnel, x))
        || included.as_ref().is_some_and(|l| {
            l.iter().any(|x| {
                tunnel.contains(x) || tunnel.iter().any(|r| x.contains(r) && !overlay.contains(r))
            })
        });
    if wide.is_empty() && blocks.is_empty() && !split_a_route {
        let main = with_covers(tunnel, &winners, &mut report);
        return Plan {
            main: main.clone(),
            fallback: main,
            report,
            ..Plan::default()
        };
    }

    let fallback = if included.is_some() {
        overlay
    } else {
        tunnel
            .iter()
            .filter(|r| {
                overlay.contains(r)
                    || (!wide.contains(r)
                        && !excluded.iter().any(|x| r.contains(x) || x.contains(r)))
            })
            .copied()
            .collect()
    };
    // Only `fallback` has these: they are not news while the exit is up.
    let fallback = with_covers(fallback, &winners, &mut Report::default());
    let mut out = Plan {
        switched: true,
        fallback,
        report,
        ..Plan::default()
    };
    out.fill_table(
        is_v4, wanted, host, &winners, &tunnel, &wide, &blocks, &excluded,
    );
    if out.report.exit {
        let space = if is_v4 {
            default_route(true)
        } else {
            v6(0x2000, 3)
        };
        let carried: Vec<Route> = tunnel.difference(&wanted.overlay).copied().collect();
        gaps(space, &carried, &mut out.report.uncovered);
        out.report.uncovered.retain(is_public);
    }
    out
}

impl Plan {
    #[expect(clippy::too_many_arguments)]
    fn fill_table(
        &mut self,
        is_v4: bool,
        wanted: &Wanted,
        host: &Host,
        winners: &BTreeMap<Route, &HostRoute>,
        tunnel: &BTreeSet<Route>,
        wide: &BTreeSet<Route>,
        blocks: &BTreeSet<Route>,
        excluded: &BTreeSet<Route>,
    ) {
        let carried = |r: &Route| within(tunnel, r) || within(blocks, r);
        let entry = |r: &Route| Entry::In {
            tunnel: within(tunnel, r),
            block: within(blocks, r),
        };
        let mut base: BTreeMap<Route, Entry> = BTreeMap::new();
        for r in tunnel.union(blocks) {
            base.insert(*r, entry(r));
        }
        if is_v4 {
            for r in [
                v4(224, 0, 0, 0, 24),
                v4(239, 255, 0, 0, 16),
                v4(255, 255, 255, 255, 32),
            ] {
                if carried(&r) {
                    base.insert(r, Entry::Throw(Direct::LanDiscovery));
                }
            }
        }
        for x in excluded {
            base.insert(*x, Entry::Throw(Direct::Excluded));
        }

        for r in host.main.iter().filter(|r| r.to.is_v4() == is_v4) {
            // The kernel's own come with the device's addresses. A default
            // route has its own warning (`leftover_warning`).
            if r.dev.as_ref() == Some(&host.device)
                && r.proto != "kernel"
                && len(&r.to) != 0
                && !host.added.contains(&r.to)
            {
                let own = "on the tunnel device, but not added by yipd";
                self.report.ignored.push((r.to, own.into()));
            }
        }

        // Which of them keep their way.
        let mut operators: BTreeSet<Route> = BTreeSet::new();
        let mut learned: Vec<Route> = Vec::new();
        let mut on_link: Vec<(&Route, &HostRoute)> = Vec::new();
        for (to, r) in winners.iter().filter(|(_, r)| !r.gone) {
            // One that is gone wins nothing, but it still gets its cover.
            if !carried(to) || within(excluded, to) {
                continue;
            }
            match verdict(r, host, &wanted.exit_local) {
                Verdict::Throw { learned: false } => {
                    operators.insert(*to);
                }
                Verdict::Throw { learned: true } => learned.push(*to),
                Verdict::No(why) => {
                    if !r.gateway && matches!(r.proto.as_str(), "dhcp" | "ra") {
                        on_link.push((to, *r));
                    }
                    if let Some(why) = why {
                        self.report.ignored.push((*to, why.into()));
                    }
                }
            }
        }
        // DHCP's route to the gateway, inside the LAN it is on.
        let lans: Vec<Route> = operators.iter().chain(&learned).copied().collect();
        for (to, r) in on_link {
            let same_lan = |l: &Route| {
                l.contains(to) && winners.get(l).is_some_and(|w| !w.gateway && w.dev == r.dev)
            };
            if lans.iter().any(same_lan) {
                learned.push(*to);
            }
        }
        // Too many of these refuse a switch, but never end one: a network
        // could cause that. Then the LANs and what is in already stay.
        let mut over: Vec<Route> = Vec::new();
        if operators.len() > MAX_THROWS {
            self.refused = Some(format!(
                "this host has {} routes of its own, more than {MAX_THROWS}",
                operators.len()
            ));
            let mut all: Vec<Route> = operators.into_iter().collect();
            all.sort_by_key(|r| {
                let on_link = winners.get(r).is_some_and(|w| !w.gateway && !w.error);
                (!on_link, !host.thrown.contains(r), *r)
            });
            over = all.split_off(MAX_THROWS);
            operators = all.into_iter().collect();
        }
        // At a limit, those already in stay.
        learned.sort_by_key(|r| (!host.thrown.contains(r), *r));
        over.extend(learned.split_off(MAX_LEARNED_THROWS.min(learned.len())));
        let mut throws: BTreeSet<Route> = operators;
        throws.extend(learned);

        // A route that keeps no way of its own, inside one that does, would
        // win in main: it gets a route here. Leaving out a throw can call for
        // more of those, so again until nothing changes; throws only go.
        loop {
            let mut table = base.clone();
            for r in &throws {
                let why = match winners.get(r) {
                    Some(w) if w.error => Direct::Refused,
                    _ => Direct::Host,
                };
                table.insert(*r, Entry::Throw(why));
            }
            let mut covers: BTreeMap<Route, Vec<Route>> = BTreeMap::new();
            for q in winners.keys().filter(|q| !table.contains_key(q)) {
                if let Some((p, Entry::Throw(Direct::Host | Direct::Refused))) = parent(&table, q) {
                    covers.entry(p).or_default().push(*q);
                }
            }
            let total: usize = covers.values().map(Vec::len).sum();
            let most = covers.iter().max_by_key(|(_, c)| c.len());
            if let Some((p, c)) = most {
                if c.len() > MAX_COVERS_IN_ONE || total > MAX_COVERS {
                    let p = *p;
                    throws.remove(&p);
                    over.push(p);
                    continue;
                }
            }
            for q in covers.into_values().flatten() {
                table.insert(q, entry(&q));
            }
            self.table = table;
            break;
        }
        for r in over {
            let why = "over the limit of routes kept outside the tunnel";
            self.report.ignored.push((r, why.into()));
        }

        for (r, e) in &self.table {
            if let Entry::Throw(why) = e {
                self.report.direct.insert(*r, *why);
                let hosts = matches!(why, Direct::Host | Direct::Refused);
                if hosts && tunnel.contains(r) {
                    let why = "this host already has a route for it";
                    self.report.left_out.push((*r, why.into()));
                }
                // Named in the config, and yet not in the tunnel.
                let named = tunnel
                    .iter()
                    .find(|t| t.contains(r) && *t != r && !wide.contains(t));
                let part_of = if wanted.mesh.iter().any(|m| m.contains(r)) {
                    Some("the mesh".to_string())
                } else {
                    named.map(|t| format!("the tunnel route {t}"))
                };
                if let (Direct::Host, Some(part_of)) = (why, part_of) {
                    let note =
                        format!("{r} goes by this host's own route, and is part of {part_of}");
                    self.report.notes.push(note);
                }
            }
        }
    }

    /// What becomes of each listed prefix of `split` in this family, if the
    /// kernel holds what the plan asks for.
    pub fn split_states(&self, is_v4: bool, split: &Split) -> Vec<(Route, SplitState)> {
        let carried: Vec<Route> = if self.switched {
            let tunnel = |e: &Entry| matches!(e, Entry::In { tunnel: true, .. });
            let held = self.table.iter().filter(|(_, e)| tunnel(e));
            held.map(|(r, _)| *r).collect()
        } else {
            self.main.iter().copied().collect()
        };
        let state = |x: &Route| match split {
            Split::Include(_) => {
                let mut rest = Vec::new();
                gaps(*x, &carried, &mut rest);
                if rest.is_empty() {
                    SplitState::Tunnelled
                } else {
                    SplitState::NoPeerRoute
                }
            }
            _ if self.table.get(x) == Some(&Entry::Throw(Direct::Excluded))
                && parent(&self.table, x).is_some() =>
            {
                SplitState::Outside
            }
            _ => match self.report.left_out.iter().find(|(r, _)| r == x) {
                Some((_, why)) => SplitState::NotActive(why.clone()),
                None => SplitState::NotTunnelled,
            },
        };
        let listed = match split {
            Split::Off => return Vec::new(),
            Split::Exclude(l) | Split::Include(l) => l,
        };
        let family = listed.iter().filter(|x| x.is_v4() == is_v4);
        family.map(|x| (*x, state(x))).collect()
    }

    /// The entry that decides for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<(Route, Entry)> {
        let host = match ip {
            IpAddr::V4(ip) => Route::V4(ip, 32),
            IpAddr::V6(ip) => Route::V6(ip, 128),
        };
        if let Some(e) = self.table.get(&host) {
            return Some((host, *e));
        }
        parent(&self.table, &host).map(|(r, e)| (r, *e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: &str = "yip0";
    const IN: Entry = Entry::In {
        tunnel: true,
        block: false,
    };
    const HOST: Entry = Entry::Throw(Direct::Host);

    fn r(s: &str) -> Route {
        Route::parse(s, !s.contains(':')).unwrap()
    }

    fn set(l: &[&str]) -> BTreeSet<Route> {
        l.iter().map(|s| r(s)).collect()
    }

    fn wanted(tunnel: &[&str]) -> Wanted {
        Wanted {
            tunnel: set(tunnel),
            overlay: set(&["10.42.0.2/32", "fd00::2/128"]),
            mesh: vec![r("10.42.0.0/16")],
            ..Wanted::default()
        }
    }

    /// `10.0.0.0/8 dev eth0 proto kernel metric 5`; `via` for a gateway.
    fn route(line: &str) -> HostRoute {
        let w: Vec<&str> = line.split_whitespace().collect();
        let after = |k: &str| {
            let at = w.iter().position(|x| *x == k)?;
            w.get(at + 1).map(|s| s.to_string())
        };
        HostRoute {
            to: r(w[0]),
            error: w.contains(&"blackhole"),
            dev: after("dev"),
            gateway: w.contains(&"via"),
            proto: after("proto").unwrap_or("boot".into()),
            metric: after("metric").map_or(0, |m| m.parse().unwrap()),
            expires: w.contains(&"expires"),
            gone: w.contains(&"gone"),
        }
    }

    /// A laptop on 192.168.1.0/24, with `more` in its main table.
    fn host(more: &[&str]) -> Host {
        let own = [
            "0.0.0.0/0 via dev eth0 proto dhcp",
            "192.168.1.0/24 dev eth0 proto kernel",
            "::/0 via dev eth0 proto ra",
            "2001:db8:1::/64 dev eth0 proto kernel",
            "fe80::/64 dev eth0 proto kernel",
        ];
        Host {
            device: DEV.into(),
            main: own.iter().chain(more).map(|l| route(l)).collect(),
            addrs: vec![HostAddr {
                dev: "eth0".into(),
                ip: "192.168.1.7".parse().unwrap(),
                net: r("192.168.1.0/24"),
                dynamic: true,
            }],
            ..Host::default()
        }
    }

    /// `all` without `holes`.
    fn without(all: Route, holes: &[Route], out: &mut Vec<Route>) {
        if holes.iter().any(|h| h.contains(&all)) {
            return;
        }
        if !holes.iter().any(|h| all.contains(h)) {
            return out.push(all);
        }
        let Route::V4(ip, p) = all else { return };
        let high = Ipv4Addr::from(u32::from(ip) | 1 << (31 - p));
        without(Route::V4(ip, p + 1), holes, out);
        without(Route::V4(high, p + 1), holes, out);
    }

    fn at(p: &Plan, ip: &str) -> Option<Entry> {
        p.lookup(ip.parse().unwrap()).map(|(_, e)| e)
    }

    #[test]
    fn plain_subnet_routes_stay_in_main() {
        let w = wanted(&["192.168.7.0/24", "fc00::/7"]);
        for v4 in [true, false] {
            let p = plan(v4, &w, &host(&[]));
            assert!(!p.switched && p.table.is_empty() && !p.report.exit);
            assert_eq!(p.main, p.fallback);
            assert_eq!(p.main.len(), 2);
        }
    }

    #[test]
    fn an_exit_takes_everything_but_the_lan() {
        let p = plan(true, &wanted(&["0.0.0.0/0", "192.168.7.0/24"]), &host(&[]));
        assert!(p.switched && p.main.is_empty() && p.report.exit);
        assert_eq!(p.fallback, set(&["10.42.0.2/32", "192.168.7.0/24"]));
        for (ip, e) in [
            ("8.8.8.8", IN),
            ("192.168.1.9", HOST),
            ("192.168.7.1", IN),
            ("10.42.0.2", IN),
            ("224.0.0.251", Entry::Throw(Direct::LanDiscovery)),
            ("239.255.255.250", Entry::Throw(Direct::LanDiscovery)),
            ("255.255.255.255", Entry::Throw(Direct::LanDiscovery)),
            ("224.0.1.129", IN),
        ] {
            assert_eq!(at(&p, ip), Some(e), "{ip}");
        }
        assert!(p.report.all_traffic(), "{:?}", p.report);
        let p = plan(false, &wanted(&["::/0"]), &host(&[]));
        assert_eq!(at(&p, "2001:db8:1::9"), Some(IN));
        assert_eq!(at(&p, "fe80::1"), Some(HOST));
        assert_eq!(at(&p, "2606:4700::1"), Some(IN));
        assert!(p.report.all_traffic(), "{:?}", p.report);
        let named = [(r("2001:db8:1::/64"), PUBLIC_LAN.to_string())];
        assert_eq!(p.report.ignored, named);
        // The operator says that it is the LAN.
        let mut w = wanted(&["::/0"]);
        w.exit_local = vec![r("2001:db8:1::/64")];
        let p = plan(false, &w, &host(&[]));
        assert_eq!(at(&p, "2001:db8:1::9"), Some(HOST));
        assert!(!p.report.all_traffic() && p.report.ignored.is_empty());
    }

    #[test]
    fn the_total_of_all_peers_switches_the_family() {
        let eights: Vec<String> = (20..23).map(|a| format!("{a}.0.0.0/8")).collect();
        let eights: Vec<&str> = eights.iter().map(String::as_str).collect();
        assert!(!plan(true, &wanted(&eights[..1]), &host(&[])).switched);
        let p = plan(true, &wanted(&eights), &host(&[]));
        assert!(p.switched && !p.report.all_traffic());
        assert!(!p.report.uncovered.is_empty());
    }

    #[test]
    fn what_an_exit_does_not_cover_is_reported() {
        let p = plan(true, &wanted(&["128.0.0.0/1"]), &host(&[]));
        assert_eq!(p.report.uncovered, [r("0.0.0.0/1")]);
        // All but private space is all public space.
        let private = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map(r);
        let mut public = Vec::new();
        without(r("0.0.0.0/0"), &private, &mut public);
        let mut w = wanted(&[]);
        w.tunnel = public.into_iter().collect();
        let p = plan(true, &w, &host(&[]));
        assert!(p.report.exit && p.report.all_traffic(), "{:?}", p.report);
        let p = plan(false, &wanted(&["2000::/3"]), &host(&[]));
        assert!(p.report.uncovered.is_empty(), "all public IPv6");
    }

    #[test]
    fn a_private_subnet_beside_a_wide_list_is_in_the_tunnel_either_way() {
        let private = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map(r);
        let mut public = Vec::new();
        without(r("0.0.0.0/0"), &private, &mut public);
        let mut w = wanted(&["10.20.0.0/16"]);
        w.mesh.clear();
        w.tunnel.extend(public);
        let p = plan(true, &w, &host(&[]));
        assert_eq!(at(&p, "10.20.0.1"), Some(IN));
        assert_eq!(p.fallback, set(&["10.20.0.0/16", "10.42.0.2/32"]));
    }

    #[test]
    fn the_ipv6_internet_and_nat64_make_an_exit() {
        for l in [&["2a00::/12"][..], &["64:ff9b::/96"]] {
            let p = plan(false, &wanted(l), &host(&[]));
            assert!(p.switched && p.report.exit, "{l:?}");
            assert_eq!(p.fallback, set(&["fd00::2/128"]));
        }
        assert!(!plan(false, &wanted(&["2a00:1::/32"]), &host(&[])).switched);
    }

    /// If there can be no exit, the controller's routes stay out first.
    #[test]
    fn an_offer_evicts_no_configured_route() {
        let mut w = wanted(&["11.0.0.0/8", "12.0.0.0/8"]);
        w.offered = set(&["12.0.0.0/8"]);
        let p = plan(true, &w, &host(&[]));
        assert!(p.switched);
        assert_eq!(p.fallback, set(&["11.0.0.0/8", "10.42.0.2/32"]));
    }

    /// Without an exit the longest prefix in main wins, whoever put it there.
    #[test]
    fn a_pushed_route_takes_no_part_of_a_subnet_route() {
        let w = wanted(&["10.0.0.0/8"]);
        let more = [
            "10.0.0.0/8 via dev eth0 proto dhcp",
            "10.1.2.0/24 via dev eth0 proto dhcp",
            "10.1.2.3/32 via dev eth0 proto redirect",
            "10.1.3.0/24 via dev eth0 proto dhcp gone",
            // The operator's, and what is inside it.
            "10.5.0.0/16 via dev eth0 proto static",
            "10.5.1.0/24 via dev eth0 proto dhcp",
            // LANs, and one outside the tunnel route.
            "10.6.0.0/24 dev eth1 proto kernel",
            "10.6.0.1/32 dev eth1 proto dhcp",
            "172.16.0.0/24 via dev eth0 proto dhcp",
        ];
        let p = plan(true, &w, &host(&more));
        assert!(!p.switched);
        let covers = ["10.1.2.0/24", "10.1.2.3/32", "10.1.3.0/24"];
        let mut all = set(&covers);
        assert_eq!(p.report.ignored.len(), covers.len());
        all.extend(set(&["10.0.0.0/8", "10.42.0.2/32"]));
        assert_eq!((&p.main, &p.fallback), (&all, &all));
        let v6 = wanted(&["2001:db8:5::/48"]);
        let ra = host(&["2001:db8:5:1::/64 via dev eth0 proto ra"]);
        assert!(plan(false, &v6, &ra).main.contains(&r("2001:db8:5:1::/64")));
        // As the kernel installs an advertised prefix; a /64 is a LAN.
        let ula = wanted(&["fd12::/32"]);
        let ra = [
            "fd12:0:1::/48 dev eth0 proto kernel expires",
            "fd12:0:2::/64 dev eth0 proto kernel expires",
            "fd12:0:3::/48 dev eth1 proto kernel",
        ];
        let p = plan(false, &ula, &host(&ra));
        assert_eq!(p.main, set(&["fd00::2/128", "fd12::/32", "fd12:0:1::/48"]));
        let p = plan(false, &wanted(&["::/0"]), &host(&ra));
        assert_eq!(at(&p, "fd12:0:1::1"), Some(IN));
        assert_eq!(at(&p, "fd12:0:2::1"), Some(HOST));
        assert_eq!(at(&p, "fd12:0:3::1"), Some(HOST));
        // With an exit the table has no throw for them.
        let p = plan(true, &wanted(&["0.0.0.0/0", "10.0.0.0/8"]), &host(&more));
        for ip in ["10.1.2.1", "10.1.2.3", "10.1.3.1", "10.9.0.1"] {
            assert_eq!(at(&p, ip), Some(IN), "{ip}");
        }
        for ip in ["10.5.0.1", "10.6.0.9"] {
            assert_eq!(at(&p, ip), Some(HOST), "{ip}");
        }
        assert!(p
            .report
            .notes
            .iter()
            .any(|n| n.contains("10.6.0.0/24") && n.contains("the tunnel route 10.0.0.0/8")));
        assert!(p.fallback.contains(&r("10.1.2.0/24")));
    }

    /// Routes supplied by the network do not change what the exit carries.
    #[test]
    fn routes_from_the_network_leave_public_traffic_in_the_exit() {
        let p = plan(
            true,
            &wanted(&["0.0.0.0/0"]),
            &host(&[
                // An infinite lease has no `dynamic` flag.
                "200.0.0.0/1 dev eth0 proto kernel",
                "8.8.0.0/5 dev eth0 proto kernel",
                // Of the size of a LAN.
                "13.32.0.0/16 dev eth0 proto kernel",
                "13.33.5.0/24 dev eth0 proto kernel",
                // Classless routes, and as OpenWrt's netifd installs them.
                "1.1.1.0/24 via dev eth0 proto dhcp",
                "9.9.9.0/24 via dev eth0 proto static",
                "9.9.8.0/24 via dev eth0 proto boot",
                "5.0.0.0/8 via dev eth0 proto static",
                "11.0.0.0/24 dev eth0 proto dhcp",
            ]),
        );
        for ip in [
            "200.1.1.1",
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "9.9.8.1",
            "5.5.5.5",
            "11.0.0.1",
            "13.32.1.1",
            "13.33.5.1",
        ] {
            assert_eq!(at(&p, ip), Some(IN), "{ip}");
        }
        assert!(p.report.all_traffic());
        assert_eq!(p.report.ignored.len(), 7, "{:?}", p.report.ignored);
        let p = plan(
            false,
            &wanted(&["::/0"]),
            &host(&[
                "2000::/3 dev eth0 proto kernel",
                "2606:4700::/48 dev eth0 proto ra",
                "2606:4700:0:5::/64 dev eth0 proto kernel expires",
            ]),
        );
        assert_eq!(at(&p, "2606:4700:0:5::1"), Some(IN));
        assert_eq!(at(&p, "2606:4700::1"), Some(IN));
    }

    #[test]
    fn what_the_operator_set_up_keeps_its_way() {
        let more = [
            "10.8.0.0/16 via dev eth0 proto static",
            "172.16.0.0/12 dev docker0 proto kernel",
            "172.20.0.0/16 blackhole",
            "6.0.0.0/8 blackhole",
            "10.9.0.0/16 via dev eth0 proto bird",
            "44.1.0.0/24 via dev eth0 proto bird",
            "192.168.1.254/32 dev eth0 proto dhcp",
        ];
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        for ip in ["172.20.0.1", "6.1.1.1"] {
            assert_eq!(at(&p, ip), Some(Entry::Throw(Direct::Refused)), "{ip}");
        }
        for ip in [
            "10.8.1.1",
            "172.17.0.1",
            "10.9.1.1",
            "44.1.0.1",
            "192.168.1.254",
        ] {
            assert_eq!(at(&p, ip), Some(HOST), "{ip}");
        }
        assert!(!p.report.all_traffic(), "44.1.0.0/24 is public");
        // A wider LAN, or a public static route, on request.
        let mut w = wanted(&["0.0.0.0/0"]);
        w.exit_local = vec![r("44.0.0.0/9"), r("9.9.9.0/24")];
        let h = host(&[
            "44.0.0.0/9 dev eth0 proto kernel",
            "9.9.9.0/24 via dev eth0 proto static",
        ]);
        let p = plan(true, &w, &h);
        assert_eq!(at(&p, "44.1.1.1"), Some(HOST));
        assert_eq!(at(&p, "9.9.9.9"), Some(HOST));
        assert!(p.report.ignored.is_empty());
    }

    #[test]
    fn a_pushed_route_inside_the_lan_is_covered() {
        let more = [
            "172.16.0.0/12 via dev eth0 proto static",
            "172.16.5.0/24 via dev eth1 proto dhcp",
            "172.16.6.0/24 via dev eth1 proto dhcp gone",
        ];
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        assert_eq!(at(&p, "172.16.4.1"), Some(HOST));
        assert_eq!(at(&p, "172.16.5.1"), Some(IN));
        assert_eq!(at(&p, "172.16.6.1"), Some(IN), "gone, but may come back");
        // Under a tunnel route of its own it needs none.
        let p = plan(true, &wanted(&["0.0.0.0/0", "172.16.0.0/16"]), &host(&more));
        assert!(!p.table.contains_key(&r("172.16.5.0/24")));
        assert_eq!(at(&p, "172.16.5.1"), Some(IN));
    }

    #[test]
    fn a_route_that_is_gone_or_beaten_keeps_nothing() {
        let more = [
            "10.8.0.0/16 via dev eth0 proto static gone",
            "10.9.0.0/16 via dev eth0 proto static metric 100",
            "10.9.0.0/16 via dev eth1 proto dhcp metric 50",
        ];
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        assert_eq!(at(&p, "10.8.0.1"), Some(IN));
        assert_eq!(at(&p, "10.9.0.1"), Some(IN));
    }

    #[test]
    fn the_hosts_route_wins_over_a_tunnel_route_for_the_same_prefix() {
        let w = wanted(&["0.0.0.0/0", "10.8.0.0/16", "10.42.0.0/16"]);
        let more = [
            "10.8.0.0/16 via dev eth0 proto static",
            "10.42.0.0/24 dev eth0 proto kernel",
        ];
        let p = plan(true, &w, &host(&more));
        assert_eq!(at(&p, "10.8.0.1"), Some(HOST));
        assert!(p
            .report
            .left_out
            .iter()
            .any(|(x, _)| *x == r("10.8.0.0/16")));
        assert_eq!(p.report.notes.len(), 1, "a LAN inside the mesh");
    }

    #[test]
    fn routes_on_our_own_device_are_reported_unless_ours() {
        let mut h = host(&[
            "10.42.0.0/16 dev yip0 proto boot",
            "10.7.0.0/16 dev yip0 proto boot",
            "10.44.0.0/16 dev yip0 proto kernel",
        ]);
        h.added = set(&["10.42.0.0/16"]);
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &h);
        assert_eq!(p.report.ignored.len(), 1);
        assert_eq!(p.report.ignored[0].0, r("10.7.0.0/16"));
        assert_eq!(at(&p, "10.7.0.1"), Some(IN));
    }

    #[test]
    fn a_required_exit_blocks_when_there_is_none() {
        let blocked = Entry::In {
            tunnel: false,
            block: true,
        };
        let both = Entry::In {
            tunnel: true,
            block: true,
        };
        let more = [
            "172.16.0.0/12 via dev eth0 proto static",
            "172.16.5.0/24 via dev eth0 proto dhcp",
        ];
        let mut w = wanted(&[]);
        w.require_exit = true;
        for v4 in [true, false] {
            let p = plan(v4, &w, &host(&more));
            assert!(p.switched && !p.report.exit);
            assert_eq!(
                at(&p, if v4 { "8.8.8.8" } else { "2606::1" }),
                Some(blocked)
            );
            assert_eq!(
                at(&p, if v4 { "192.168.1.9" } else { "fe80::1" }),
                Some(HOST)
            );
            assert_eq!(at(&p, if v4 { "10.42.0.2" } else { "fd00::2" }), Some(both));
        }
        // The cover holds when the device and its routes are gone.
        assert_eq!(
            at(&plan(true, &w, &host(&more)), "172.16.5.1"),
            Some(blocked)
        );
        w.tunnel = set(&["0.0.0.0/0"]);
        let p = plan(true, &w, &host(&more));
        assert_eq!(at(&p, "8.8.8.8"), Some(both));
        assert_eq!(at(&p, "172.16.5.1"), Some(both));
    }

    #[test]
    fn an_exclusion_goes_by_the_hosts_route_whatever_that_is() {
        let mut w = wanted(&["0.0.0.0/0", "10.5.1.0/24"]);
        w.split = Split::Exclude(set(&["10.5.0.0/16", "9.9.9.9/32"]));
        let more = ["10.5.7.0/24 via dev eth0 proto dhcp"];
        let p = plan(true, &w, &host(&more));
        let x = Some(Entry::Throw(Direct::Excluded));
        for ip in ["10.5.0.1", "10.5.1.1", "10.5.7.1", "9.9.9.9"] {
            assert_eq!(at(&p, ip), x, "{ip}");
        }
        assert_eq!(at(&p, "9.9.9.8"), Some(IN));
        assert_eq!(p.report.left_out[0].0, r("10.5.1.0/24"));
        assert!(!p.report.all_traffic());
        assert_eq!(p.fallback, set(&["10.42.0.2/32"]));
        // The mesh stays in, whichever way round the prefixes lie.
        let mut mesh = wanted(&["0.0.0.0/0"]);
        let inside = ["10.42.0.0/16", "10.42.0.2/32", "10.42.9.0/24"];
        mesh.split = Split::Exclude(set(&inside));
        let p = plan(true, &mesh, &host(&[]));
        assert_eq!(p.report.left_out.len(), 3);
        for ip in ["10.42.0.2", "10.42.9.1"] {
            assert_eq!(at(&p, ip), Some(IN), "{ip}");
        }
        mesh.split = Split::Exclude(set(&["10.0.0.0/8"]));
        let p = plan(true, &mesh, &host(&[]));
        assert_eq!(at(&p, "10.42.0.2"), Some(IN), "an address inside it");
        assert_eq!(at(&p, "10.7.0.1"), x);
        // Without an exit: only if it cuts into a tunnel route.
        w.tunnel = set(&["10.0.0.0/8"]);
        let p = plan(true, &w, &host(&[]));
        assert!(p.switched && !p.report.exit);
        assert_eq!(at(&p, "10.6.0.1"), Some(IN));
        assert_eq!(p.fallback, set(&["10.42.0.2/32"]), "not the /8 around it");
        w.tunnel = set(&["192.168.7.0/24"]);
        assert!(!plan(true, &w, &host(&[])).switched);
        assert!(!plan(false, &w, &host(&[])).switched);
    }

    #[test]
    fn include_mode_takes_only_what_is_listed_and_the_mesh() {
        let mut w = wanted(&["0.0.0.0/0"]);
        w.split = Split::Include(set(&["10.0.0.0/8", "9.9.9.9/32"]));
        let p = plan(true, &w, &host(&["10.8.0.0/16 via dev eth0 proto static"]));
        assert!(p.switched && !p.report.exit);
        assert_eq!(at(&p, "10.6.0.1"), Some(IN));
        assert_eq!(at(&p, "10.8.0.1"), Some(HOST), "the LAN inside it");
        assert_eq!(at(&p, "10.42.0.2"), Some(IN));
        assert_eq!(at(&p, "8.8.8.8"), None);
        assert_eq!(p.fallback, set(&["10.42.0.2/32"]));
        // Also when it is a peer's route exactly: a peer's endpoint may be in
        // it, and in main yipd's own packets would follow it.
        let mut same = wanted(&["198.51.100.0/24"]);
        same.split = Split::Include(set(&["198.51.100.0/24"]));
        assert!(plan(true, &same, &host(&[])).switched);
        // A listed prefix no peer has a route for stays out.
        w.tunnel = set(&["10.5.0.0/16"]);
        let p = plan(true, &w, &host(&[]));
        assert_eq!(at(&p, "10.5.0.1"), Some(IN));
        assert_eq!(at(&p, "10.6.0.1"), None);
        // Unless the exit is required: then it is blocked, and only it.
        w.require_exit = true;
        let p = plan(true, &w, &host(&[]));
        assert!(matches!(
            at(&p, "10.6.0.1"),
            Some(Entry::In {
                tunnel: false,
                block: true
            })
        ));
        assert_eq!(at(&p, "8.8.8.8"), None);
    }

    #[test]
    fn a_network_cannot_flood_the_table() {
        let lan = |a: usize, b: usize| format!("10.{a}.{b}.0/24 dev eth0 proto kernel");
        let more: Vec<String> = (0..300).map(|i| lan(100 + i / 256, i % 256)).collect();
        let more: Vec<&str> = more.iter().map(String::as_str).collect();
        let mut h = host(&more);
        let last = r("10.101.43.0/24");
        h.thrown = [last].into();
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &h);
        assert_eq!(
            p.table.values().filter(|e| **e == HOST).count(),
            MAX_LEARNED_THROWS
        );
        assert_eq!(p.table.get(&last), Some(&HOST), "the one already in stays");

        // More pushed routes inside a LAN prefix than it may have covers: the
        // prefix goes into the tunnel with them.
        let mut more = vec!["10.0.0.0/8 via dev eth0 proto static".to_string()];
        more.extend(
            (0..300).map(|i| format!("10.{}.{}.0/24 via dev eth0 proto dhcp", i / 256, i % 256)),
        );
        let more: Vec<&str> = more.iter().map(String::as_str).collect();
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        assert_eq!(at(&p, "10.0.7.1"), Some(IN));
        assert_eq!(at(&p, "10.200.0.1"), Some(IN));
        assert!(p.report.ignored.iter().any(|(x, _)| *x == r("10.0.0.0/8")));
    }

    #[test]
    fn a_host_with_a_full_table_is_refused() {
        let more: Vec<String> = (0..=MAX_THROWS)
            .map(|i| format!("44.{}.{}.0/24 via dev eth0 proto bird", i / 256, i % 256))
            .collect();
        let more: Vec<&str> = more.iter().map(String::as_str).collect();
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        assert!(p.refused.as_ref().unwrap().contains("4097"));
        // An exit that is up stays: what is over the limit goes into it, and
        // the LAN is not among that.
        let throws = p
            .table
            .values()
            .filter(|e| matches!(e, Entry::Throw(Direct::Host)));
        assert_eq!(throws.count(), MAX_THROWS + 1);
        assert_eq!(at(&p, "192.168.1.1"), Some(Entry::Throw(Direct::Host)));
        assert_eq!(p.report.ignored.len(), 1);
    }

    /// The invariant everything else serves: under an exit, a prefix the
    /// kernel would send by a route that keeps no way of its own is never
    /// left to the main table.
    #[test]
    fn no_route_without_a_throw_of_its_own_is_reached_through_a_wider_one() {
        let protos = ["kernel", "dhcp", "ra", "static", "boot", "bird"];
        let mut seed = 7u32;
        let mut next = |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) % n
        };
        for _ in 0..300 {
            let more: Vec<String> = (0..12)
                .map(|_| {
                    let (a, b) = ([10, 172, 8, 44][next(4) as usize], next(4) * 16);
                    let via = if next(2) == 0 { "via" } else { "" };
                    let gone = if next(5) == 0 { "gone" } else { "" };
                    let proto = protos[next(6) as usize];
                    let p = [4, 8, 12, 16, 24][next(5) as usize];
                    format!("{a}.{b}.0.0/{p} {via} dev eth0 proto {proto} {gone}")
                })
                .collect();
            let more: Vec<&str> = more.iter().map(String::as_str).collect();
            let h = host(&more);
            let p = plan(true, &wanted(&["0.0.0.0/0"]), &h);
            for m in h.main.iter().filter(|m| m.to.is_v4()) {
                if p.table.get(&m.to) == Some(&HOST) {
                    continue;
                }
                let Route::V4(ip, _) = m.to else { continue };
                if let Some((hit, Entry::Throw(Direct::Host))) = p.lookup(ip.into()) {
                    // The address may be in a longer route that has a throw;
                    // the route's own prefix may not fall to a wider one.
                    assert!(len(&hit) > len(&m.to), "{} by {hit}: {more:?}", m.to);
                }
            }
        }
    }

    /// What a verdict says: whether the route keeps its way and may be the
    /// network's doing, or that it does not and whether that is worth a word.
    fn said(line: &str, h: &Host) -> Result<bool, bool> {
        match verdict(&route(line), h, &[]) {
            Verdict::Throw { learned } => Ok(learned),
            Verdict::No(why) => Err(why.is_some()),
        }
    }

    #[test]
    fn who_put_a_route_there_decides_whether_it_keeps_its_way() {
        let leased = host(&[]);
        let mut fixed = host(&[]);
        fixed.addrs[0].dynamic = false;
        for (line, by_lease, by_operator) in [
            // The LAN of the host's own address.
            ("192.168.1.0/24 dev eth0 proto kernel", Ok(true), Ok(false)),
            ("192.168.1.0/24 dev eth0 proto dhcp", Ok(true), Ok(true)),
            // Without an address of the host's in it.
            ("192.168.2.0/24 dev eth0 proto kernel", Ok(true), Ok(true)),
            ("fd12:0:9::/64 dev eth0 proto ra", Ok(true), Ok(true)),
            ("192.168.2.0/24 dev eth0 proto dhcp", Err(false), Err(false)),
            // An advertised prefix is named only if it is public.
            ("fd12:0:1::/48 dev eth0 proto ra", Err(false), Err(false)),
            ("2606:4700::/48 dev eth0 proto ra", Err(true), Err(true)),
            // By width.
            ("16.0.0.0/8 via dev eth0 proto bird", Ok(false), Ok(false)),
            ("16.0.0.0/7 via dev eth0 proto bird", Err(true), Err(true)),
            ("fc00::/7 via dev eth0 proto static", Ok(false), Ok(false)),
        ] {
            assert_eq!(said(line, &leased), by_lease, "{line}");
            assert_eq!(said(line, &fixed), by_operator, "{line}");
        }
    }

    #[test]
    fn a_blocked_exit_offers_nothing() {
        let mut w = wanted(&["0.0.0.0/0"]);
        w.offered = set(&["0.0.0.0/0"]);
        w.left_out = vec![(r("10.9.0.0/16"), "a".into())];
        let plans = [true, false].map(|v4| plan(v4, &w, &host(&[])));
        // Each is told of its own family.
        assert_eq!(plans.each_ref().map(|p| p.report.left_out.len()), [1, 0]);
        let b = blocked(&w, &plans);
        assert!(b.offered.is_empty() && b.left_out.is_empty() && b.require_exit);
    }

    #[test]
    fn gaps_are_found_in_ipv6_too() {
        let mut out = Vec::new();
        gaps(r("2000::/3"), &[r("2000::/4"), r("3000::/5")], &mut out);
        assert_eq!(out, [r("3800::/5")]);
    }

    /// `10.<a>.<b>.0/24`, `n` of them, 256 in each `10.<a>.0.0/16`.
    fn pushed(n: usize) -> Vec<String> {
        let one = |i| format!("10.{}.{}.0/24 via dev eth0 proto dhcp", i / 256, i % 256);
        (0..n).map(one).collect()
    }

    #[test]
    fn covers_in_main_stop_at_their_limit() {
        for (n, notes) in [(MAX_COVERS, 0), (MAX_COVERS + 1, 1)] {
            let more = pushed(n);
            let more: Vec<&str> = more.iter().map(String::as_str).collect();
            let p = plan(true, &wanted(&["10.0.0.0/8"]), &host(&more));
            assert_eq!(p.report.notes.len(), notes, "{n}");
            // Beside the /8 and the peer's address.
            assert_eq!(p.main.len(), MAX_COVERS + 2, "{n}");
        }
    }

    #[test]
    fn covers_in_the_table_stop_at_their_limit() {
        for (n, over) in [(MAX_COVERS, 0), (MAX_COVERS + 1, 1)] {
            let mut more = pushed(n);
            let lans = n.div_ceil(256);
            more.extend((0..lans).map(|a| format!("10.{a}.0.0/16 via dev eth0 proto static")));
            let more: Vec<&str> = more.iter().map(String::as_str).collect();
            let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
            let lan = |x: &&Route| r("10.0.0.0/8").contains(x) && len(x) == 16;
            let kept = p.table.iter().filter(|(_, e)| **e == HOST);
            assert_eq!(kept.filter(|(x, _)| lan(x)).count(), lans - over, "{n}");
            assert_eq!(p.report.ignored.len(), over, "{n}");
        }
    }

    #[test]
    fn at_the_limit_of_routes_the_lan_stays() {
        let bird = |n: usize| -> Vec<String> {
            let one = |i| format!("44.{}.{}.0/24 via dev eth0 proto bird", i / 256, i % 256);
            (0..n).map(one).collect()
        };
        let more = bird(MAX_THROWS);
        let mut more: Vec<&str> = more.iter().map(String::as_str).collect();
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        assert_eq!(p.refused, None);
        // The LAN of a fixed address counts as the operator's, and one more
        // is refused by the host.
        more.push("172.20.0.0/16 blackhole");
        let mut h = host(&more);
        h.addrs[0].dynamic = false;
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &h);
        assert!(p.refused.is_some());
        assert_eq!(at(&p, "192.168.1.9"), Some(HOST));
        assert_eq!(at(&p, "172.20.0.1"), Some(IN), "over the limit");
        // What is in already stays, too.
        assert_eq!(at(&p, "44.15.255.1"), Some(IN));
        h.thrown = [r("44.15.255.0/24")].into();
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &h);
        assert_eq!(at(&p, "44.15.255.1"), Some(HOST));
        assert_eq!(at(&p, "44.15.254.1"), Some(IN));
    }

    #[test]
    fn a_dhcp_route_inside_a_lan_goes_with_it_only_on_the_same_link() {
        let more = [
            "10.6.0.0/24 dev eth1 proto kernel",
            "10.6.0.1/32 dev eth1 proto dhcp",
            // Another device's, and one with a gateway.
            "10.6.0.9/32 dev eth0 proto dhcp",
            "10.6.0.128/25 via dev eth1 proto dhcp",
        ];
        let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
        for (ip, e) in [
            ("10.6.0.2", HOST),
            ("10.6.0.1", HOST),
            ("10.6.0.9", IN),
            ("10.6.0.200", IN),
        ] {
            assert_eq!(at(&p, ip), Some(e), "{ip}");
        }
    }

    /// The mesh is in the tunnel anyway: a listed prefix around it alone asks
    /// for no switch.
    #[test]
    fn including_only_the_mesh_switches_nothing() {
        let mut w = wanted(&[]);
        w.split = Split::Include(set(&["10.0.0.0/8"]));
        assert!(!plan(true, &w, &host(&[])).switched);
    }

    #[test]
    fn of_two_equal_routes_the_first_decides() {
        let (a, b) = (
            "44.0.0.0/8 via dev eth0 proto bird",
            "44.0.0.0/8 via dev eth1 proto dhcp",
        );
        for (more, e) in [([a, b], HOST), ([b, a], IN)] {
            let p = plan(true, &wanted(&["0.0.0.0/0"]), &host(&more));
            assert_eq!(at(&p, "44.1.0.1"), Some(e), "{more:?}");
        }
    }

    /// The mesh's own prefix is no part of a full tunnel, whatever it is.
    #[test]
    fn a_public_mesh_does_not_count_towards_an_exit() {
        let mut w = wanted(&["20.0.0.0/8", "21.0.0.0/8"]);
        assert!(plan(true, &w, &host(&[])).switched);
        w.mesh = vec![r("fd00::/8"), r("20.0.0.0/8")];
        assert!(!plan(true, &w, &host(&[])).switched);
    }

    #[test]
    fn a_host_route_outside_the_exit_is_left_alone() {
        let more = ["44.1.0.0/16 via dev eth0 proto bird"];
        let p = plan(true, &wanted(&["128.0.0.0/1"]), &host(&more));
        assert!(p.switched);
        assert_eq!(at(&p, "44.1.0.1"), None);
    }
}
