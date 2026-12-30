//! From what the kernel holds to what a [`Plan`] wants (#573): reading `ip`'s
//! JSON, and the commands in an order that leaks nothing on the way.
//!
//! The commands go to `ip -force -batch -` in two lots with a look at the
//! kernel between them:
//!
//! 1. [`open`]: whatever leads into the tunnel or blocks goes in, and throws
//!    no longer wanted come out;
//! 2. [`close`]: throws go in, each only if everything inside it that must
//!    not follow it is there, and whatever is left over comes out.
//!
//! `-force` goes on after the kernel refuses a line, but a line `ip` cannot
//! parse ends the batch, so its exit status says little: what counts is what
//! is read back.

use super::plan::{Direct, Entry, Host, HostAddr, HostRoute, Plan, PREF, TABLE};
use super::Route;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// The metric of a route that blocks: the last to be used.
const LAST: u32 = u32::MAX;

/// What [`TABLE`] holds for one prefix. All three can be there at once; the
/// throw or the tunnel route is used before the block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub throw: bool,
    pub tunnel: bool,
    pub block: bool,
}

impl Held {
    /// Whether it does what `want` asks for, extras aside.
    fn does(&self, want: &Entry) -> bool {
        match *want {
            Entry::Throw(_) => self.throw,
            Entry::In { tunnel, block } => {
                !self.throw && self.tunnel >= tunnel && self.block >= block
            }
        }
    }
}

/// [`TABLE`] as last read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub held: BTreeMap<Route, Held>,
    /// A live device other than ours that has routes here: another yipd's.
    pub another: Option<String>,
}

fn prefix(v: &Value, is_v4: bool) -> Option<Route> {
    match (v.get("dst")?.as_str()?, is_v4) {
        ("default", true) => Route::parse("0.0.0.0/0", true),
        ("default", false) => Route::parse("::/0", false),
        (dst, _) => Route::parse(dst, is_v4),
    }
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.as_str().map(String::from)
}

fn has_flag(v: &Value, flag: &str) -> bool {
    let flags = v.get("flags").and_then(Value::as_array);
    flags.is_some_and(|f| f.iter().any(|x| x == flag))
}

fn rows(json: &str) -> Result<Vec<Value>, String> {
    // `ip` prints nothing at all for an empty list on some versions.
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(json).map_err(|e| format!("ip's JSON: {e}"))
}

/// `ip -j -d route show table main`.
pub fn read_main(json: &str, is_v4: bool) -> Result<Vec<HostRoute>, String> {
    let one = |v: &Value| {
        let kind = text(v, "type").unwrap_or_default();
        let expires = v.get("expires").and_then(Value::as_i64);
        Some(HostRoute {
            to: prefix(v, is_v4)?,
            error: matches!(kind.as_str(), "blackhole" | "unreachable" | "prohibit"),
            dev: text(v, "dev"),
            gateway: ["gateway", "via", "nexthops"]
                .iter()
                .any(|k| v.get(k).is_some()),
            proto: text(v, "protocol").unwrap_or_default(),
            metric: v
                .get("metric")
                .and_then(Value::as_u64)
                .and_then(|m| m.try_into().ok())
                .unwrap_or(0),
            expires: expires.is_some(),
            // An expired IPv6 route stays listed for a while, at -1.
            gone: expires.is_some_and(|e| e <= 0) || has_flag(v, "dead") || has_flag(v, "linkdown"),
        })
    };
    Ok(rows(json)?.iter().filter_map(one).collect())
}

/// The seconds until the first of main's routes expires.
pub fn next_expiry(json: &str) -> Option<u64> {
    let rows = rows(json).ok()?;
    rows.iter()
        .filter_map(|v| v.get("expires")?.as_u64())
        .filter(|e| *e > 0)
        .min()
}

/// `ip -j addr show`.
pub fn read_addrs(json: &str) -> Result<Vec<HostAddr>, String> {
    let mut out = Vec::new();
    for link in rows(json)? {
        let Some(dev) = text(&link, "ifname") else {
            continue;
        };
        let infos = link.get("addr_info").and_then(Value::as_array);
        for a in infos.into_iter().flatten() {
            let len = a.get("prefixlen").and_then(Value::as_u64);
            // A point-to-point address: its route is to the far end.
            let ip = text(a, "address").or_else(|| text(a, "local"));
            let own: Option<IpAddr> = text(a, "local").and_then(|l| l.parse().ok());
            let (Some(len), Some(ip), Some(own)) = (len, ip, own) else {
                continue;
            };
            if let Some(net) = Route::parse(&format!("{ip}/{len}"), !ip.contains(':')) {
                out.push(HostAddr {
                    dev: dev.clone(),
                    ip: own,
                    net,
                    dynamic: a.get("dynamic") == Some(&Value::Bool(true)),
                });
            }
        }
    }
    Ok(out)
}

/// Whether `ip -j addr show` has `device`, and it is up.
pub fn is_up(json: &str, device: &str) -> bool {
    let links = rows(json).unwrap_or_default();
    let ours = links
        .iter()
        .find(|l| text(l, "ifname").as_deref() == Some(device));
    ours.is_some_and(|l| has_flag(l, "UP"))
}

/// The policy rules, as far as they matter to ours.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// [`PREF`] sends everything without the mark to [`TABLE`].
    pub ours: bool,
    /// The same rule at other preferences: a refresh that was cut short.
    pub strays: Vec<u32>,
    /// `lookup local` comes after ours: loopback would go into the tunnel.
    pub local_is_late: bool,
    /// Another full tunnel of the same make (`wg-quick`).
    pub rival: Option<String>,
    /// Somebody else's rule that looks our table up.
    pub foreign: Option<String>,
}

/// `ip -j rule show`.
pub fn read_rules(json: &str) -> Result<Rules, String> {
    let mark = format!("{:#x}", yip_io::UNDERLAY_MARK);
    let mut out = Rules {
        local_is_late: true,
        ..Rules::default()
    };
    for v in rows(json)? {
        let Some(pref) = v.get("priority").and_then(Value::as_u64) else {
            continue;
        };
        let table = text(&v, "table").unwrap_or_default();
        let not = v.get("not").is_some();
        let fwmark = text(&v, "fwmark");
        let all = text(&v, "src").as_deref() == Some("all");
        if table == "local" && all && pref < u64::from(PREF) {
            out.local_is_late = false;
        }
        if table == TABLE.to_string() {
            let same = not && all && v.get("fwmask").is_none() && fwmark == Some(mark.clone());
            match u32::try_from(pref) {
                Ok(PREF) if same => out.ours = true,
                Ok(p) if same => out.strays.push(p),
                _ => out.foreign = Some(format!("pref {pref}")),
            }
        } else if not && fwmark.is_some() && !["main", "local", "default"].contains(&&*table) {
            out.rival = Some(format!("pref {pref} lookup {table}"));
        }
    }
    Ok(out)
}

/// `ip -j -d route show table 31081`.
pub fn read_table(json: &str, is_v4: bool, device: &str) -> Result<Table, String> {
    let mut table = Table::default();
    for v in rows(json)? {
        let Some(to) = prefix(&v, is_v4) else {
            continue;
        };
        let held = table.held.entry(to).or_default();
        match text(&v, "type").as_deref() {
            Some("throw") => held.throw = true,
            Some("unreachable") => held.block = true,
            _ => {
                let dev = text(&v, "dev");
                if dev.as_deref() == Some(device) {
                    // One the kernel skips does nothing for us.
                    held.tunnel |= !has_flag(&v, "dead");
                } else if !has_flag(&v, "linkdown") {
                    table.another = dev.or(Some("several devices".into()));
                }
            }
        }
    }
    table.held.retain(|_, h| *h != Held::default());
    Ok(table)
}

fn len(r: &Route) -> u8 {
    match r {
        Route::V4(_, p) | Route::V6(_, p) => *p,
    }
}

/// The nearest prefix around `r` that `f` accepts, `r` itself left out.
fn around<T>(r: &Route, mut f: impl FnMut(&Route) -> Option<T>) -> Option<T> {
    let wider = |p: u8| match *r {
        Route::V4(ip, _) => Route::v4(ip, p),
        Route::V6(ip, _) => Route::v6(ip, p),
    };
    (0..len(r)).rev().find_map(|p| f(&wider(p)))
}

/// The commands for one prefix, in the words of `ip -batch`.
struct Words<'a> {
    device: &'a str,
}

impl Words<'_> {
    /// IPv4 looks a gateway up at link scope: a throw must be there to be
    /// found, a tunnel route must not.
    fn throw(&self, verb: &str, r: &Route) -> String {
        let scope = if r.is_v4() { " scope link" } else { "" };
        format!("route {verb} throw {r}{scope} table {TABLE}")
    }

    fn tunnel(&self, verb: &str, r: &Route) -> String {
        let scope = if r.is_v4() { " scope global" } else { "" };
        format!("route {verb} {r} dev {}{scope} table {TABLE}", self.device)
    }

    fn block(&self, verb: &str, r: &Route) -> String {
        format!("route {verb} unreachable {r} metric {LAST} table {TABLE}")
    }
}

/// The first lot.
pub fn open(plan: &Plan, now: &Table, device: &str) -> Vec<String> {
    let w = Words { device };
    let held = |r: &Route| now.held.get(r).copied().unwrap_or_default();
    let mut out = Vec::new();
    // Blocks first: from here on nothing falls through.
    for (r, e) in &plan.table {
        if matches!(e, Entry::In { block: true, .. }) && !held(r).block {
            out.push(w.block("add", r));
        }
    }
    let mut routes: Vec<(&Route, &Entry)> = plan.table.iter().collect();
    routes.sort_by_key(|(r, _)| len(r));
    for (r, e) in routes {
        let h = held(r);
        if let Entry::In { tunnel, .. } = e {
            match (*tunnel && !h.tunnel, h.throw) {
                // `add` would find the throw in its way.
                (true, true) => out.push(w.tunnel("replace", r)),
                (true, false) => out.push(w.tunnel("add", r)),
                (false, true) => out.push(w.throw("del", r)),
                (false, false) => {}
            }
        }
    }
    for (r, h) in &now.held {
        if h.throw && !plan.table.contains_key(r) {
            out.push(w.throw("del", r));
        }
    }
    out
}

/// The second lot, from the table as it is after the first. Also the throws
/// that have to wait, because something inside them did not go in.
pub fn close(plan: &Plan, now: &Table, device: &str) -> (Vec<String>, Vec<Route>) {
    let w = Words { device };
    let held = |r: &Route| now.held.get(r).copied().unwrap_or_default();
    let mut waiting: Vec<Route> = Vec::new();
    for (r, e) in &plan.table {
        if matches!(e, Entry::Throw(_)) || held(r).does(e) {
            continue;
        }
        // Every throw that would now decide for it, or would next.
        around(r, |p| {
            match plan.table.get(p) {
                Some(Entry::Throw(_)) => waiting.push(*p),
                Some(e @ Entry::In { .. }) if held(p).does(e) => return Some(()),
                _ => {}
            }
            None
        });
    }
    waiting.sort();
    waiting.dedup();

    let mut out = Vec::new();
    for (r, e) in &plan.table {
        let h = held(r);
        if matches!(e, Entry::Throw(_)) && !waiting.contains(r) {
            match (h.throw, h.tunnel) {
                (false, true) => out.push(w.throw("replace", r)),
                (false, false) => out.push(w.throw("add", r)),
                _ => {}
            }
            if h.block {
                out.push(w.block("del", r));
            }
        }
    }
    // The longest first, so that what is around a prefix takes over from it.
    let mut left: Vec<(&Route, &Held)> = now.held.iter().collect();
    left.sort_by_key(|(r, _)| std::cmp::Reverse(len(r)));
    for (r, h) in left {
        let (tunnel, block) = match plan.table.get(r) {
            Some(Entry::Throw(_)) => continue,
            Some(Entry::In { tunnel, block }) => (*tunnel, *block),
            None => (false, false),
        };
        // It may be what keeps a throw that would not go from taking `r`.
        let stuck =
            around(r, |p| now.held.get(p).map(|h| (*p, h.throw))).is_some_and(|(p, throw)| {
                throw && !matches!(plan.table.get(&p), Some(Entry::Throw(_)))
            });
        // What was to take over from it did not go in: it stays until it does.
        let unfinished = |p: &Route| match plan.table.get(p) {
            Some(e @ Entry::In { .. }) => Some(!held(p).does(e)),
            _ => None,
        };
        let inside = plan.table.keys().filter(|p| r.contains(p));
        if stuck || inside.filter_map(unfinished).any(|u| u) || around(r, unfinished) == Some(true)
        {
            continue;
        }
        if h.tunnel && !tunnel {
            out.push(w.tunnel("del", r));
        }
        if h.block && !block {
            out.push(w.block("del", r));
        }
    }
    (out, waiting)
}

/// Which of `plan`'s entries the kernel does not hold: those without which the
/// plan does not keep its word, and those that only cost a detour. With
/// `blocks_only` its word is that nothing it should carry leaves in the clear.
pub fn shortfall(plan: &Plan, now: &Table, blocks_only: bool) -> (Vec<Route>, Vec<Route>) {
    let held = |r: &Route| now.held.get(r).copied().unwrap_or_default();
    let missing = plan.table.iter().filter(|(r, e)| !held(r).does(e));
    let (bad, bearable): (Vec<_>, Vec<_>) = missing.partition(|(r, e)| match e {
        Entry::Throw(why) => *why == Direct::Excluded && !blocks_only,
        // It has a block or a route of its own, or what is around it has.
        Entry::In { .. } if blocks_only => {
            let holds = |h: Held| h.tunnel || h.block;
            let next = around(r, |p| now.held.get(p).copied());
            held(r).throw || !(holds(held(r)) || next.is_some_and(holds))
        }
        // What is around it may carry it all the same.
        Entry::In { tunnel, .. } => {
            let next = around(r, |p| now.held.get(p).copied());
            held(r).throw || !next.is_some_and(|h| h.tunnel || (h.block && !tunnel))
        }
    });
    let routes = |l: Vec<(&Route, &Entry)>| l.into_iter().map(|(r, _)| *r).collect();
    (routes(bad), routes(bearable))
}

/// Whether the table does all of `plan` and nothing else.
pub fn matches(plan: &Plan, now: &Table) -> bool {
    plan.table.len() == now.held.len()
        && plan
            .table
            .iter()
            .all(|(r, e)| now.held.get(r) == Some(&exactly(e)))
}

fn exactly(e: &Entry) -> Held {
    match *e {
        Entry::Throw(_) => Held {
            throw: true,
            ..Held::default()
        },
        Entry::In { tunnel, block } => Held {
            throw: false,
            tunnel,
            block,
        },
    }
}

/// The throws in `now` that stand for main's routes, for [`Host::thrown`].
pub fn thrown(host: &mut Host, now: &Table) {
    let throws = now.held.iter().filter(|(_, h)| h.throw);
    host.thrown.extend(throws.map(|(r, _)| *r));
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const DEV: &str = "yip0";

    fn r(s: &str) -> Route {
        Route::parse(s, !s.contains(':')).unwrap()
    }

    /// Printed by iproute2 6.x on Linux 6.18.
    #[test]
    fn the_hosts_routes_are_read_from_ips_json() {
        let main = read_main(
            r#"[{"type":"unicast","dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"dhcp","scope":"global","metric":7,"flags":[]},
            {"type":"unicast","dst":"10.8.0.0/16","protocol":"boot","scope":"global","flags":[],"nexthops":[{"gateway":"192.0.2.3","dev":"eth0","weight":1,"flags":[]}]},
            {"type":"blackhole","dst":"10.9.0.0/16","protocol":"boot","scope":"global","flags":[]},
            {"type":"unicast","dst":"192.0.2.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"192.0.2.2","flags":["linkdown"]},
            {"type":"unicast","dst":"192.0.2.77","dev":"eth0","protocol":"static","scope":"link","flags":[]}]"#,
            true,
        )
        .unwrap();
        assert_eq!(main.len(), 5);
        assert_eq!((main[0].to, main[0].metric), (r("0.0.0.0/0"), 7));
        assert!(main[0].gateway && main[0].proto == "dhcp" && !main[0].gone);
        assert!(main[1].gateway && main[1].dev.is_none());
        assert!(main[2].error && !main[2].gateway);
        assert!(main[3].gone && !main[3].gateway);
        assert_eq!(main[4].to, r("192.0.2.77/32"));

        let json = r#"[{"type":"unicast","dst":"2001:db8:9::/48","gateway":"fe80::1","dev":"eth0","protocol":"ra","metric":1024,"flags":[],"expires":59},
            {"type":"unicast","dst":"2001:db8:8::/48","gateway":"fe80::1","dev":"eth0","protocol":"ra","metric":1024,"flags":[],"expires":-1}]"#;
        let main = read_main(json, false).unwrap();
        assert_eq!([main[0].gone, main[1].gone], [false, true]);
        assert!(main[0].expires);
        assert_eq!(next_expiry(json), Some(59));
        assert_eq!(next_expiry("[]"), None);
        assert_eq!(next_expiry(r#"[{"expires":0},{"expires":5}]"#), Some(5));
        assert!(read_main("", true).unwrap().is_empty());
        assert!(read_main("Error", true).is_err());
    }

    #[test]
    fn addresses_are_read_from_ips_json() {
        let json = r#"[{"ifname":"eth0","addr_info":[
            {"family":"inet","local":"192.0.2.2","prefixlen":24,"valid_life_time":4294967295},
            {"family":"inet","local":"198.51.100.9","prefixlen":24,"dynamic":true},
            {"family":"inet","local":"10.0.0.1","address":"10.0.0.2","prefixlen":32},
            {"family":"inet6","local":"2001:db8:1::2","prefixlen":64}]},{"ifname":"lo"}]"#;
        let a = read_addrs(json).unwrap();
        let nets: Vec<Route> = a.iter().map(|a| a.net).collect();
        let want = [
            "192.0.2.0/24",
            "198.51.100.0/24",
            "10.0.0.2/32",
            "2001:db8:1::/64",
        ]
        .map(r);
        assert_eq!(nets, want);
        assert!(a[1].dynamic && !a[0].dynamic && a[0].dev == "eth0");
    }

    #[test]
    fn the_table_is_read_from_ips_json() {
        let json = r#"[{"type":"unicast","dst":"default","dev":"yip0","protocol":"boot","scope":"global","flags":[]},
            {"type":"unreachable","dst":"default","protocol":"boot","metric":4294967295,"flags":[]},
            {"type":"throw","dst":"192.0.2.0/24","protocol":"boot","scope":"link","flags":[]},
            {"type":"unicast","dst":"10.0.0.0/8","dev":"yip7","flags":["linkdown"]}]"#;
        let t = read_table(json, true, DEV).unwrap();
        assert_eq!(t.another, None, "a dead yipd's");
        assert_eq!(t.held.len(), 2);
        let all = t.held[&r("0.0.0.0/0")];
        assert!(all.tunnel && all.block && !all.throw);
        assert!(t.held[&r("192.0.2.0/24")].throw);
        let t = read_table(&json.replace("linkdown", ""), true, DEV).unwrap();
        assert_eq!(t.another.as_deref(), Some("yip7"));
    }

    /// The kernel's side of one family's table.
    #[derive(Clone, Default)]
    pub(crate) struct Kernel(pub(crate) Table);

    impl Kernel {
        /// Runs one line as the kernel would. `Err` as `-force` ignores it.
        pub(crate) fn run(&mut self, line: &str) -> Result<(), String> {
            let w: Vec<&str> = line.split(' ').collect();
            let ["route", verb, rest @ ..] = w.as_slice() else {
                panic!("{line}");
            };
            let (kind, to) = match rest {
                ["throw", to, ..] => (0, r(to)),
                ["unreachable", to, ..] => (2, r(to)),
                [to, "dev", DEV, ..] => (1, r(to)),
                _ => panic!("{line}"),
            };
            assert!(line.ends_with(" table 31081"), "{line}");
            let h = self.0.held.entry(to).or_default();
            // The throw and the tunnel route have one metric.
            let taken = if kind == 2 {
                h.block
            } else {
                h.throw || h.tunnel
            };
            let there = [h.throw, h.tunnel, h.block][kind];
            let result = match *verb {
                "add" if taken => Err(format!("File exists: {line}")),
                "del" if !there => Err(format!("No such process: {line}")),
                "add" | "replace" => {
                    if kind != 2 {
                        (h.throw, h.tunnel) = (false, false);
                    }
                    *[&mut h.throw, &mut h.tunnel, &mut h.block][kind] = true;
                    Ok(())
                }
                "del" => {
                    *[&mut h.throw, &mut h.tunnel, &mut h.block][kind] = false;
                    Ok(())
                }
                _ => panic!("{line}"),
            };
            self.0.held.retain(|_, h| *h != Held::default());
            result
        }

        /// Whether `ip` is left to the main table.
        pub(crate) fn leaves(&self, ip: &Route) -> bool {
            let decides = |p: &Route| self.0.held.get(p).map(|h| h.throw);
            decides(ip).or_else(|| around(ip, decides)).unwrap_or(true)
        }
    }

    fn plan_leaves(p: &Plan, ip: &Route) -> bool {
        let decides = |r: &Route| p.table.get(r).map(|e| matches!(e, Entry::Throw(_)));
        decides(ip).or_else(|| around(ip, decides)).unwrap_or(true)
    }

    /// Runs one pass. After every command, nothing may leave that leaves
    /// neither before nor after it. `broken`: that command fails.
    fn pass(
        k: &mut Kernel,
        from: &Plan,
        to: &Plan,
        probes: &[Route],
        broken: Option<usize>,
    ) -> usize {
        let mut n = 0;
        let allowed: Vec<bool> = probes
            .iter()
            .map(|ip| k.leaves(ip) || plan_leaves(from, ip) || plan_leaves(to, ip))
            .collect();
        for lot in [0, 1] {
            let lines = if lot == 0 {
                open(to, &k.0, DEV)
            } else {
                close(to, &k.0, DEV).0
            };
            for line in lines {
                if Some(n) != broken {
                    if let Err(e) = k.run(&line) {
                        assert!(broken.is_some(), "{e}");
                    }
                }
                n += 1;
                for (ip, ok) in probes.iter().zip(&allowed) {
                    assert!(
                        *ok || !k.leaves(ip),
                        "{ip} leaves after `{line}` ({broken:?})"
                    );
                }
            }
        }
        n
    }

    fn table(entries: &[(&str, Entry)]) -> Plan {
        Plan {
            switched: true,
            table: entries.iter().map(|(s, e)| (r(s), *e)).collect(),
            ..Plan::default()
        }
    }

    const IN: Entry = Entry::In {
        tunnel: true,
        block: false,
    };
    const BOTH: Entry = Entry::In {
        tunnel: true,
        block: true,
    };
    const BLOCK: Entry = Entry::In {
        tunnel: false,
        block: true,
    };
    const HOST: Entry = Entry::Throw(Direct::Host);
    const OUT: Entry = Entry::Throw(Direct::Excluded);

    /// Every way from one of these to another, with every command failing in
    /// turn, and then a second pass that puts it right.
    #[test]
    fn nothing_leaks_between_two_plans_whatever_fails() {
        let plans = [
            table(&[("0.0.0.0/0", IN), ("192.168.1.0/24", HOST)]),
            table(&[("0.0.0.0/0", BOTH), ("192.168.1.0/24", HOST)]),
            table(&[
                ("0.0.0.0/0", BLOCK),
                ("10.42.0.2/32", BOTH),
                ("192.168.1.0/24", HOST),
            ]),
            // A LAN route with a pushed one inside it, and a mesh route.
            table(&[
                ("0.0.0.0/0", IN),
                ("10.0.0.0/8", HOST),
                ("10.5.0.0/16", IN),
                ("10.42.0.0/16", IN),
            ]),
            table(&[
                ("0.0.0.0/0", BOTH),
                ("10.0.0.0/8", HOST),
                ("10.5.0.0/16", BLOCK),
                ("10.5.9.0/24", HOST),
            ]),
            // The same prefixes the other way round.
            table(&[
                ("0.0.0.0/1", IN),
                ("128.0.0.0/1", IN),
                ("10.0.0.0/8", IN),
                ("10.5.0.0/16", HOST),
            ]),
            table(&[("0.0.0.0/0", IN), ("10.0.0.0/8", OUT), ("10.42.0.2/32", IN)]),
        ];
        let probes: Vec<Route> = [
            "8.8.8.8",
            "200.1.1.1",
            "10.1.1.1",
            "10.5.1.1",
            "10.5.9.1",
            "10.42.0.2",
            "10.42.7.7",
            "192.168.1.9",
        ]
        .map(r)
        .into();
        for from in &plans {
            for to in &plans {
                let mut start = Kernel::default();
                let empty = Plan::default();
                pass(&mut start, &empty, from, &probes, None);
                assert!(matches(from, &start.0), "{from:?}\n{:?}", start.0);
                let mut k = start.clone();
                let steps = pass(&mut k, from, to, &probes, None);
                assert!(matches(to, &k.0), "{to:?}\n{:?}", k.0);
                assert!(open(to, &k.0, DEV).is_empty());
                assert_eq!(close(to, &k.0, DEV), (vec![], vec![]), "settled");
                for broken in 0..steps {
                    let mut k = start.clone();
                    pass(&mut k, from, to, &probes, Some(broken));
                    let was: BTreeSet<Route> =
                        probes.iter().filter(|p| k.leaves(p)).copied().collect();
                    let allowed = |p: &Route| plan_leaves(from, p) || plan_leaves(to, p);
                    assert!(was.iter().all(allowed), "{was:?}");
                    pass(&mut k, from, to, &probes, None);
                    pass(&mut k, from, to, &probes, None);
                    assert!(matches(to, &k.0), "put right later: {to:?}\n{:?}", k.0);
                }
            }
        }
    }

    /// An exit may come back in other pieces. If one of them does not go in,
    /// the route it was to replace stays.
    #[test]
    fn an_exit_route_waits_for_what_replaces_it() {
        let halves = table(&[("0.0.0.0/1", IN), ("128.0.0.0/1", IN)]);
        let mut k = Kernel::default();
        for l in ["0.0.0.0/0", "128.0.0.0/1"] {
            k.run(&format!("route add {l} dev yip0 scope global table 31081"))
                .unwrap();
        }
        assert!(close(&halves, &k.0, DEV).0.is_empty());
        k.run("route add 0.0.0.0/1 dev yip0 scope global table 31081")
            .unwrap();
        assert_eq!(
            close(&halves, &k.0, DEV).0,
            ["route del 0.0.0.0/0 dev yip0 scope global table 31081"]
        );
    }

    #[test]
    fn a_throw_waits_for_its_covers() {
        let p = table(&[("0.0.0.0/0", IN), ("10.0.0.0/8", HOST), ("10.5.0.0/16", IN)]);
        let mut k = Kernel::default();
        k.run("route add 0.0.0.0/0 dev yip0 scope global table 31081")
            .unwrap();
        let (lines, waiting) = close(&p, &k.0, DEV);
        assert_eq!((lines, waiting), (vec![], vec![r("10.0.0.0/8")]));
    }

    #[test]
    fn a_route_that_did_not_go_in_matters_only_if_nothing_carries_it() {
        let p = table(&[
            ("0.0.0.0/0", BOTH),
            ("10.42.0.0/16", IN),
            ("10.0.0.0/8", HOST),
            ("192.0.2.0/24", OUT),
        ]);
        let all = |l: &[&str]| l.iter().map(|s| r(s)).collect::<Vec<_>>();
        let mut k = Kernel::default();
        assert_eq!(
            shortfall(&p, &k.0, false),
            (
                all(&["0.0.0.0/0", "10.42.0.0/16", "192.0.2.0/24"]),
                all(&["10.0.0.0/8"])
            )
        );
        k.run("route add unreachable 0.0.0.0/0 metric 4294967295 table 31081")
            .unwrap();
        assert!(shortfall(&p, &k.0, false).0.contains(&r("10.42.0.0/16")));
        // As a block it is enough: nothing leaves in the clear.
        assert!(shortfall(&p, &k.0, true).0.is_empty());
        let mut open = k.clone();
        open.0.held.remove(&r("0.0.0.0/0"));
        assert!(!shortfall(&p, &open.0, true).0.is_empty());
        k.run("route add 0.0.0.0/0 dev yip0 scope global table 31081")
            .unwrap();
        assert_eq!(
            shortfall(&p, &k.0, false),
            (all(&["192.0.2.0/24"]), all(&["10.0.0.0/8", "10.42.0.0/16"]))
        );
    }

    /// Printed by iproute2 on Linux 6.18.
    #[test]
    fn the_rules_are_read_from_ips_json() {
        let json = r#"[{"priority":0,"src":"all","table":"local"},
            {"priority":200,"src":"all","fwmark":"0x59000000","fwmask":"0xff000000","table":"5970"},
            {"priority":30000,"not":null,"src":"all","fwmark":"0x790069","table":"31081"},
            {"priority":32766,"src":"all","table":"main"}]"#;
        let want = Rules {
            ours: true,
            ..Rules::default()
        };
        assert_eq!(read_rules(json).unwrap(), want);
        let with = |from: &str, to: &str| read_rules(&json.replace(from, to)).unwrap();
        assert_eq!(with("30000", "30001").strays, [30001]);
        assert!(!with("30000", "30001").ours);
        assert!(with(r#""priority":0"#, r#""priority":32000"#).local_is_late);
        assert!(with(r#""priority":0"#, r#""priority":30000"#).local_is_late);
        let masked = with(
            r#""fwmark":"0x790069""#,
            r#""fwmark":"0x790069","fwmask":"0xffff""#,
        );
        assert_eq!(masked.foreign.as_deref(), Some("pref 30000"));
        let wg = with(
            r#""fwmark":"0x790069","table":"31081""#,
            r#""fwmark":"0xca6c","table":"51820""#,
        );
        assert_eq!(wg.rival.as_deref(), Some("pref 30000 lookup 51820"));
        assert!(!wg.ours && wg.foreign.is_none());
    }

    #[test]
    fn the_words_are_right_for_both_families() {
        let w = Words { device: DEV };
        let lines = [
            w.throw("add", &r("10.0.0.0/8")),
            w.throw("replace", &r("2001:db8::/32")),
            w.tunnel("add", &r("0.0.0.0/0")),
            w.tunnel("del", &r("::/0")),
            w.block("add", &r("::/0")),
        ];
        assert_eq!(
            lines,
            [
                "route add throw 10.0.0.0/8 scope link table 31081",
                "route replace throw 2001:db8::/32 table 31081",
                "route add 0.0.0.0/0 dev yip0 scope global table 31081",
                "route del ::/0 dev yip0 table 31081",
                "route add unreachable ::/0 metric 4294967295 table 31081",
            ]
        );
    }

    #[test]
    fn a_device_is_up_by_its_own_flag() {
        let json = r#"[{"ifname":"eth0","flags":["UP"]},{"ifname":"yip0","flags":["NOARP"]}]"#;
        assert!(is_up(json, "eth0"));
        assert!(!is_up(json, DEV) && !is_up(json, "yip1") && !is_up("", DEV));
    }

    #[test]
    fn a_table_matches_only_with_every_entry() {
        let p = table(&[("0.0.0.0/0", BOTH), ("10.0.0.0/8", HOST)]);
        let mut k = Kernel::default();
        assert!(!matches(&p, &k.0));
        for l in [
            "route add 0.0.0.0/0 dev yip0 scope global table 31081",
            "route add throw 10.0.0.0/8 scope link table 31081",
        ] {
            k.run(l).unwrap();
            assert!(!matches(&p, &k.0), "{l}");
        }
        k.run("route add unreachable 0.0.0.0/0 metric 4294967295 table 31081")
            .unwrap();
        assert!(matches(&p, &k.0));
        let mut host = Host::default();
        thrown(&mut host, &k.0);
        assert_eq!(host.thrown, [r("10.0.0.0/8")].into());
    }

    /// What is around a missing route and is in keeps it: no throw further out
    /// has to wait.
    #[test]
    fn a_throw_does_not_wait_for_what_something_nearer_carries() {
        let p = table(&[
            ("10.0.0.0/8", HOST),
            ("10.5.0.0/16", IN),
            ("10.5.1.0/24", IN),
        ]);
        let mut k = Kernel::default();
        k.run("route add 10.5.0.0/16 dev yip0 scope global table 31081")
            .unwrap();
        let (lines, waiting) = close(&p, &k.0, DEV);
        assert_eq!(waiting, []);
        assert_eq!(lines, ["route add throw 10.0.0.0/8 scope link table 31081"]);
    }
}
