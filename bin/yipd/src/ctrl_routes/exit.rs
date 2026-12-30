//! Switching a family to policy routing and back (#573): the rule, the table,
//! and what has to be right on the host around them. [`super::plan`] says what
//! the table holds, [`super::steps`] in what order it changes.
//!
//! Many things refuse to *start* an exit ([`Switch::check`]). Only the reasons
//! listed here end one that is up: it is not wanted any more, another full
//! tunnel appears, yipd stops, or the lock or the table is somebody else's.

use super::plan::{Direct, Entry, Host, Plan, Wanted, PREF, TABLE};
use super::steps::{self, Rules, Table};
use super::{Ip, NoLock, Route};
use crate::known::Role;
use std::net::IpAddr;

/// The nftables table of [`guard`].
const NFT_TABLE: &str = "yip_exit";

/// The port peers send to, for [`guard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listen {
    pub tcp: bool,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum State {
    #[default]
    Off,
    /// `require_exit` without an exit: only the block and the mesh are in.
    Blocked,
    Up,
}

/// Why there can be no exit now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Stop {
    pub why: String,
    /// Traffic can still be blocked, if `require_exit` asks for it.
    pub can_block: bool,
    /// The host could not be read. That starts no exit, and ends none.
    pub unknown: bool,
    /// IPv4, IPv6: seen to be missing so much that traffic can leave directly.
    pub open: [bool; 2],
}

impl Stop {
    pub fn refused(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            can_block: true,
            unknown: false,
            open: [false; 2],
        }
    }

    /// Not even a block is possible.
    pub fn hopeless(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            can_block: false,
            unknown: false,
            open: [false; 2],
        }
    }

    pub fn unknown(why: impl Into<String>) -> Self {
        Self {
            unknown: true,
            ..Self::hopeless(why)
        }
    }
}

fn family(v4: bool) -> &'static str {
    if v4 {
        "-4"
    } else {
        "-6"
    }
}

fn rule(verb: &str, pref: u32) -> String {
    let mark = yip_io::UNDERLAY_MARK;
    format!("rule {verb} pref {pref} not fwmark {mark:#x} lookup {TABLE}")
}

pub(super) fn read_rules(ip: &mut dyn Ip, v4: bool) -> Result<Rules, String> {
    steps::read_rules(&ip.run(&[family(v4), "-j", "rule", "show"])?)
}

pub(super) fn read_table(ip: &mut dyn Ip, v4: bool, device: &str) -> Result<Table, String> {
    let table = TABLE.to_string();
    let show = [family(v4), "-j", "-d", "route", "show", "table", &table];
    match ip.run(&show) {
        Ok(json) => steps::read_table(&json, v4, device),
        // Nothing was ever in it.
        Err(e) if e.contains("does not exist") => Ok(Table::default()),
        Err(e) => Err(e),
    }
}

/// Runs route and rule lines. What went in is read back, so an error is only
/// good for a message.
fn batch(ip: &mut dyn Ip, v4: bool, lines: &[String]) -> Option<String> {
    if lines.is_empty() {
        return None;
    }
    let input = lines.join("\n") + "\n";
    ip.feed("ip", &["-force", family(v4), "-batch", "-"], &input)
        .err()
}

/// Whether no interface but `lo` and ours has IPv6.
pub(super) fn ipv6_is_off(ip: &mut dyn Ip, device: &str) -> Result<bool, String> {
    let theirs = |i: &String| !["all", "default", "lo", device].contains(&i.as_str());
    for i in ip.interfaces("ipv6")?.into_iter().filter(theirs) {
        let off = ip.sysctl(&format!("ipv6/conf/{i}/disable_ipv6"))?;
        if off.as_deref() == Some("0") {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The nftables rules that put the mark on what comes in for yipd. A strict
/// reverse-path check (`rp_filter=1`, or a firewall's own) looks up the way
/// back to a packet's source. Without the mark that way is the tunnel, and the
/// packet is dropped. The first rule covers answers to what yipd sent, the
/// second peers that call in on its port.
fn guard_rules(listen: Listen) -> String {
    let mark = yip_io::UNDERLAY_MARK;
    let proto = if listen.tcp { "tcp" } else { "udp" };
    let port = listen.port;
    format!(
        "add table inet {NFT_TABLE}\n\
         delete table inet {NFT_TABLE}\n\
         table inet {NFT_TABLE} {{\n\
         chain pre {{\n\
         type filter hook prerouting priority -175; policy accept;\n\
         ct mark {mark:#x} meta mark set {mark:#x}\n\
         fib daddr type local {proto} dport {port} meta mark set {mark:#x}\n\
         }}\n\
         chain post {{\n\
         type filter hook postrouting priority -175; policy accept;\n\
         meta mark {mark:#x} ct mark set {mark:#x}\n\
         }}\n\
         }}\n"
    )
}

/// Whether `listing` (from `nft list table inet yip_exit`) matches `listen`
/// and [`yip_io::UNDERLAY_MARK`].
fn guard_matches(listing: &str, listen: Listen) -> bool {
    let proto = if listen.tcp { "tcp" } else { "udp" };
    let dport = format!("{proto} dport {} ", listen.port);
    let mark_short = format!("{:#x}", yip_io::UNDERLAY_MARK);
    let mark_full = format!("{:#010x}", yip_io::UNDERLAY_MARK);
    let has_mark = |line: &str| line.contains(&mark_short) || line.contains(&mark_full);
    let mark_lines: Vec<&str> = listing
        .lines()
        .filter(|line| line.contains(" mark set ") && has_mark(line))
        .collect();
    mark_lines.len() == 3 && mark_lines.iter().any(|line| line.contains(&dport))
}

/// Puts [`guard_rules`] and the settings around them in place. `Err` only if
/// that failed on a host known to filter strictly.
fn guard(ip: &mut dyn Ip, device: &str, listen: Listen) -> Result<(), String> {
    // Skip our routes when nobody holds a persistent device any more.
    for f in ["ipv4", "ipv6"] {
        let _ = set(
            ip,
            &format!("{f}/conf/{device}/ignore_routes_with_linkdown"),
        );
    }
    let there = ip.feed("nft", &["list", "table", "inet", NFT_TABLE], "");
    let marked = match there.ok().filter(|l| guard_matches(l, listen)) {
        Some(_) => Ok(()),
        None => ip.feed("nft", &["-f", "-"], &guard_rules(listen)).map(drop),
    };
    // Makes the reverse-path check look at the mark. Left set at the end, as
    // `wg-quick` leaves it.
    let valid = set(ip, "ipv4/conf/all/src_valid_mark");
    let Err(e) = marked.and(valid) else {
        return Ok(());
    };
    // The kernel uses the higher of the two: 1 is strict, 2 is loose.
    let filter = |ip: &mut dyn Ip, i: &str| -> u8 {
        let v = ip.sysctl(&format!("ipv4/conf/{i}/rp_filter"));
        v.ok().flatten().and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    let all = filter(ip, "all");
    let theirs = |i: &String| !["all", "default", "lo", device].contains(&i.as_str());
    let mut strict = Vec::new();
    let ifaces = ip.interfaces("ipv4").unwrap_or_default();
    for i in ifaces.into_iter().filter(theirs) {
        if filter(ip, &i).max(all) == 1 {
            strict.push(i);
        }
    }
    match strict.first() {
        None => Ok(()),
        Some(i) => Err(format!(
            "{i} has strict reverse-path filtering (rp_filter=1), which would drop \
             what peers send, and marking it failed: {e}"
        )),
    }
}

fn set(ip: &mut dyn Ip, key: &str) -> Result<(), String> {
    if ip.sysctl(key)?.as_deref() == Some("1") {
        return Ok(());
    }
    ip.set_sysctl(key, "1")
}

/// What is in place, and the only code that changes it.
#[derive(Debug)]
pub(super) struct Switch {
    device: String,
    listen: Listen,
    pub state: State,
    /// What may be in the kernel, family by family.
    left: [Left; 2],
    /// The same for the nftables table.
    nft: Left,
    /// The log has said that an earlier exit cannot be looked for.
    said: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    Nothing,
    /// At first: an earlier yipd may have been killed.
    Unknown,
    /// This yipd put it in.
    Ours,
}

impl Switch {
    pub fn new(device: String, listen: Listen) -> Self {
        Self {
            device,
            listen,
            state: State::Off,
            left: [Left::Unknown; 2],
            nft: Left::Unknown,
            said: false,
        }
    }

    /// Whether `plans` can be put in place. While an exit is up, only what
    /// must end it is a reason.
    pub fn check(
        &mut self,
        ip: &mut dyn Ip,
        plans: &[Plan; 2],
        host: &Host,
        wanted: &Wanted,
        up: bool,
    ) -> Result<(), Stop> {
        match ip.lock() {
            Err(NoLock::Taken(why)) => return Err(Stop::hopeless(why)),
            Err(NoLock::Failed(why)) if self.state == State::Off => {
                return Err(Stop::unknown(why));
            }
            // What is in stays under control without it: see `upkeep`.
            _ => {}
        }
        let mut rules = Vec::new();
        for (v4, p) in [true, false].into_iter().zip(plans) {
            if !p.switched {
                continue;
            }
            let table = read_table(ip, v4, &self.device).map_err(Stop::unknown)?;
            if let Some(dev) = table.another {
                let why = format!("another yipd has an exit up ({dev} is in table {TABLE})");
                return Err(Stop::hopeless(why));
            }
            rules.push((v4, read_rules(ip, v4).map_err(Stop::unknown)?));
        }
        if self.state == State::Off {
            if let Some(e) = ip.mark_failure() {
                let why = format!("yipd cannot mark its own packets (CAP_NET_ADMIN): {e}");
                return Err(Stop::hopeless(why));
            }
            for (_, r) in &rules {
                if let Some(f) = &r.foreign {
                    let why = format!("another program's rule uses table {TABLE} ({f})");
                    return Err(Stop::hopeless(why));
                }
                if r.local_is_late {
                    let why = "the rule for the local table does not come first";
                    return Err(Stop::hopeless(why));
                }
            }
            if let Some(n) = ip.needed().iter().find(|n| n.addrs.is_empty()) {
                let why = format!("no address is known yet for {}", n.host);
                return Err(Stop::hopeless(why));
            }
        }
        for (_, r) in &rules {
            if let Some(rival) = &r.rival {
                let why = format!("another full tunnel is up on this host ({rival})");
                return Err(Stop::refused(why));
            }
        }
        if self.state == State::Up {
            return Ok(());
        }
        if !up {
            return Err(Stop::refused(format!("{} is down", self.device)));
        }
        for (v4, p) in [true, false].into_iter().zip(plans) {
            if let Some(why) = &p.refused {
                return Err(Stop::refused(why.clone()));
            }
            let link_local =
                |ip: IpAddr| matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
            let own = |a: &&super::plan::HostAddr| {
                a.dev == self.device && a.ip.is_ipv4() == v4 && !link_local(a.ip)
            };
            if p.report.exit && !host.addrs.iter().any(|a| own(&a)) {
                let ipv = if v4 { "IPv4" } else { "IPv6" };
                let why = format!(
                    "{} has no {ipv} address, so no peer would answer",
                    self.device
                );
                return Err(Stop::refused(why));
            }
        }
        for n in ip.needed() {
            for a in &n.addrs {
                if let Some(why) = out_of_reach(n.role, *a, plans, host, wanted) {
                    return Err(Stop::refused(format!("{} {why}", n.host)));
                }
            }
        }
        self.nft = Left::Ours;
        guard(ip, &self.device, self.listen).map_err(Stop::refused)
    }

    /// Brings the tables and rules to `plans`, and says what of them is not
    /// in, family by family. `Err`: something is missing that they cannot do
    /// without. With `blocks_only` that is only what would leave in the clear: a
    /// mesh route cannot go in while the device is down, and the block must
    /// stay all the same. The caller decides whether to take the rest out.
    pub fn install(
        &mut self,
        ip: &mut dyn Ip,
        plans: &[Plan; 2],
        blocks_only: bool,
    ) -> Result<[Vec<Route>; 2], Stop> {
        self.nft = Left::Ours;
        for (left, _) in self.left.iter_mut().zip(plans).filter(|(_, p)| p.switched) {
            *left = Left::Ours;
        }
        let mut changed = [false; 2];
        let mut said = None;
        let mut missing: [Vec<Route>; 2] = Default::default();
        for (i, plan) in plans.iter().enumerate().filter(|(_, p)| p.switched) {
            let v4 = i == 0;
            let mut now = read_table(ip, v4, &self.device).map_err(Stop::unknown)?;
            let lines = steps::open(plan, &now, &self.device);
            if !lines.is_empty() {
                changed[i] = true;
                said = said.or(batch(ip, v4, &lines));
                now = read_table(ip, v4, &self.device).map_err(Stop::unknown)?;
            }
            let (lines, _) = steps::close(plan, &now, &self.device);
            if !lines.is_empty() {
                changed[i] = true;
                said = said.or(batch(ip, v4, &lines));
            }
        }
        for (i, plan) in plans.iter().enumerate() {
            let v4 = i == 0;
            let rules = read_rules(ip, v4);
            if !plan.switched {
                // One family alone went back. Its routes are in main by now.
                if rules.is_ok_and(|r| r.ours) {
                    self.withdraw_family(ip, v4).map_err(Stop::unknown)?;
                }
                continue;
            }
            let rules = rules.map_err(Stop::unknown)?;
            let mut lines = Vec::new();
            if !rules.ours {
                lines.push(rule("add", PREF));
            } else if changed[i] && !v4 {
                // A connected IPv6 socket keeps the route it has until the
                // rules change.
                lines.extend([rule("add", PREF + 1), rule("del", PREF + 1)]);
            }
            lines.extend(rules.strays.iter().map(|p| rule("del", *p)));
            said = said.or(batch(ip, v4, &lines));
        }
        let mut bad = Vec::new();
        let mut open = [false; 2];
        let mut unread = None;
        for (i, plan) in plans.iter().enumerate().filter(|(_, p)| p.switched) {
            let v4 = i == 0;
            let (rules, now) = match (read_rules(ip, v4), read_table(ip, v4, &self.device)) {
                (Ok(r), Ok(t)) => (r, t),
                // The other family may be seen to be open.
                (Err(e), _) | (_, Err(e)) => {
                    unread = Some(e);
                    continue;
                }
            };
            if !rules.ours {
                bad.push(format!("the {} rule", if v4 { "IPv4" } else { "IPv6" }));
                open[i] = true;
            }
            open[i] |= !steps::shortfall(plan, &now, true).0.is_empty();
            let (needed, bearable) = steps::shortfall(plan, &now, blocks_only);
            let needed: Vec<String> = needed.iter().map(Route::to_string).collect();
            if !needed.is_empty() {
                bad.push(yip_proto::control::short_list(&needed, 4));
            }
            missing[i] = bearable;
        }
        if let Some(e) = unread {
            return Err(Stop {
                open,
                ..Stop::unknown(e)
            });
        }
        if bad.is_empty() {
            return Ok(missing);
        }
        let said = said.map(|s| format!(" ({s})")).unwrap_or_default();
        let why = format!("not installed: {}{said}", bad.join(", "));
        Err(Stop {
            open,
            ..Stop::refused(why)
        })
    }

    /// Another yipd has taken over: nothing that is in counts as ours.
    fn disown(&mut self) {
        for left in self.left.iter_mut().chain([&mut self.nft]) {
            if *left == Left::Ours {
                *left = Left::Unknown;
            }
        }
    }

    /// Whether this yipd has put anything in.
    pub fn has_ours(&self) -> bool {
        self.nft == Left::Ours || self.left.contains(&Left::Ours)
    }

    /// What must be kept right while an exit is up. Problems are returned,
    /// they do not end it.
    pub fn upkeep(&self, ip: &mut dyn Ip, host: &Host, wanted: &Wanted, up: bool) -> Vec<String> {
        let mut notes = Vec::new();
        if let Err(e) = guard(ip, &self.device, self.listen) {
            notes.push(format!("{e}; the tunnel may stall"));
        }
        if let Err(NoLock::Failed(e)) = ip.lock() {
            notes.push(format!("{e}; another yipd could start an exit too"));
        }
        // A link that went down and up again has lost its IPv6 address.
        for (a, len) in wanted.own.iter().filter(|_| up) {
            if host
                .addrs
                .iter()
                .any(|h| h.dev == self.device && h.ip == *a)
            {
                continue;
            }
            let addr = format!("{a}/{len}");
            let mut args = vec![
                family(a.is_ipv4()),
                "addr",
                "add",
                &addr,
                "dev",
                &self.device,
            ];
            if a.is_ipv6() {
                args.push("nodad");
            }
            if let Err(e) = ip.run(&args) {
                notes.push(format!("this node's address {addr} is gone: {e}"));
            }
        }
        notes
    }

    fn withdraw_family(&self, ip: &mut dyn Ip, v4: bool) -> Result<(), String> {
        let rules = read_rules(ip, v4)?;
        let ours = rules.ours.then_some(PREF);
        let prefs = rules.strays.iter().copied().chain(ours);
        let del: Vec<String> = prefs.map(|p| rule("del", p)).collect();
        let table = read_table(ip, v4, &self.device)?;
        if !del.is_empty() {
            batch(ip, v4, &del);
        }
        // The rule first: what is in the table without it does nothing.
        if read_rules(ip, v4)?.ours {
            return Err(format!("the rule at {PREF} would not go"));
        }
        if !table.held.is_empty() {
            let table = TABLE.to_string();
            ip.run(&[family(v4), "route", "flush", "table", &table])?;
        }
        Ok(())
    }

    /// Takes everything out, also what an earlier yipd left, and says whether
    /// there was a rule or a route. The main table's routes must be back by
    /// now. What this yipd put in and cannot take out is an error: it is tried
    /// again at the next pass, and until it has worked the exit counts as up.
    pub fn withdraw(&mut self, ip: &mut dyn Ip) -> Result<bool, String> {
        let there = self.take_out(ip)?;
        self.state = State::Off;
        // Also one that a refused start took.
        ip.unlock();
        Ok(there)
    }

    fn take_out(&mut self, ip: &mut dyn Ip) -> Result<bool, String> {
        if self.left == [Left::Nothing; 2] && self.nft == Left::Nothing {
            return Ok(false);
        }
        // As it is now: what goes first must not decide about the rest.
        let ours = self.has_ours();
        // A kernel without IPv6 cannot list its rules.
        if ip.interfaces("ipv6").is_ok_and(|i| i.is_empty()) {
            self.left[1] = Left::Nothing;
        }
        // Each family by itself: one that cannot be read is no reason to leave
        // the other in.
        let mut there = [false; 2];
        let mut failed = None;
        let mut unsure = None;
        for (i, v4) in [true, false].into_iter().enumerate() {
            if self.left[i] == Left::Nothing {
                continue;
            }
            match self.read_family(ip, v4) {
                // Another yipd's by now.
                Ok(None) => {
                    self.disown();
                    return Ok(false);
                }
                Ok(Some(true)) => there[i] = true,
                Ok(Some(false)) => self.left[i] = Left::Nothing,
                Err(e) if self.left[i] == Left::Ours => failed = failed.or(Some(e)),
                Err(e) => unsure = Some(e),
            }
        }
        if there != [false; 2] {
            self.lock_to_clear(ip, ours)?;
        }
        for (i, v4) in [true, false].into_iter().enumerate() {
            if !there[i] {
                continue;
            }
            match self.withdraw_family(ip, v4) {
                Ok(()) => self.left[i] = Left::Nothing,
                Err(e) => failed = failed.or(Some(e)),
            }
        }
        if self.nft != Left::Nothing {
            match ip.feed("nft", &["list", "table", "inet", NFT_TABLE], "") {
                Ok(_) => {
                    self.lock_to_clear(ip, ours)?;
                    match ip.feed("nft", &["delete", "table", "inet", NFT_TABLE], "") {
                        Ok(_) => self.nft = Left::Nothing,
                        Err(e) => failed = failed.or(Some(e)),
                    }
                }
                // No such table, or no `nft` on this host.
                Err(e) if e.contains("No such file") => self.nft = Left::Nothing,
                // It only marks packets, and is asked about again.
                Err(e) => unsure = unsure.or(Some(e)),
            }
        }
        if let (Some(e), false) = (unsure, self.said) {
            self.said = true;
            eprintln!("yipd: cannot check whether an earlier yipd left an exit: {e}");
        }
        failed.map_or(Ok(there != [false; 2]), Err)
    }

    /// Whether anything of ours is in for this family. `None`: another yipd's
    /// exit is.
    fn read_family(&self, ip: &mut dyn Ip, v4: bool) -> Result<Option<bool>, String> {
        let rules = read_rules(ip, v4)?;
        let table = read_table(ip, v4, &self.device)?;
        let there = rules.ours || !rules.strays.is_empty() || !table.held.is_empty();
        Ok(table.another.is_none().then_some(there))
    }

    fn lock_to_clear(&mut self, ip: &mut dyn Ip, ours: bool) -> Result<(), String> {
        match ip.lock() {
            Err(NoLock::Taken(e)) => {
                // What is in is theirs now.
                self.state = State::Off;
                self.disown();
                Err(e)
            }
            Err(NoLock::Failed(e)) if !ours => Err(e),
            // It is ours to take out, with or without the lock file.
            _ => Ok(()),
        }
    }
}

/// Why yipd would lose this controller or relay with an exit up.
fn out_of_reach(
    role: Role,
    a: IpAddr,
    plans: &[Plan; 2],
    host: &Host,
    wanted: &Wanted,
) -> Option<&'static str> {
    let own = host.addrs.iter().any(|h| h.ip == a && !h.dynamic);
    if role == Role::Relay && (own || a.is_loopback()) {
        return Some("is a relay on this host: its answers to other nodes would go into the exit");
    }
    let to = match a {
        IpAddr::V4(ip) => Route::v4(ip, 32),
        IpAddr::V6(ip) => Route::v6(ip, 128),
    };
    let meshes = wanted.mesh.iter().chain(&wanted.overlay);
    let in_mesh = meshes.into_iter().any(|m| m.contains(&to));
    let plan = &plans[usize::from(!a.is_ipv4())];
    let direct = matches!(plan.lookup(a), Some((_, Entry::Throw(d))) if d != Direct::Refused);
    (in_mesh && !own && !direct && !a.is_loopback())
        .then_some("is an address inside the mesh: yipd's own packets go outside the tunnel")
}

#[cfg(test)]
mod tests {
    use super::super::plan::HostAddr;
    use super::*;

    fn r(s: &str) -> Route {
        Route::parse(s, !s.contains(':')).unwrap()
    }

    #[test]
    fn a_guard_is_known_by_its_port_its_protocol_and_the_mark() {
        let udp = |port| Listen { tcp: false, port };
        let ours = guard_rules(udp(51820));
        assert!(guard_matches(&ours, udp(51820)));
        // As `nft` prints the mark.
        let printed = ours.replace("0x790069", "0x00790069");
        assert_ne!(printed, ours);
        assert!(guard_matches(&printed, udp(51820)));
        assert!(!guard_matches(&ours, udp(5182)));
        let tcp = Listen {
            tcp: true,
            port: 51820,
        };
        assert!(!guard_matches(&ours, tcp));
        assert!(!guard_matches(
            &ours.replace("0x790069", "0x790068"),
            udp(51820)
        ));
        assert!(!guard_matches(
            &ours.replacen(" mark set ", " ", 1),
            udp(51820)
        ));
        assert!(!guard_matches("", udp(51820)));
    }

    #[test]
    fn what_yipd_needs_must_not_be_inside_the_mesh() {
        let wanted = Wanted {
            mesh: vec![r("10.42.0.0/16")],
            overlay: [r("fd00::/8")].into(),
            ..Wanted::default()
        };
        let addr = |ip: &str, dynamic| HostAddr {
            dev: "eth0".into(),
            ip: ip.parse().unwrap(),
            net: r(&format!("{ip}/{}", if ip.contains(':') { 128 } else { 32 })),
            dynamic,
        };
        let host = Host {
            addrs: vec![addr("10.42.0.5", false), addr("192.0.2.5", true)],
            ..Host::default()
        };
        let table = |l: &[(&str, Direct)]| Plan {
            table: l.iter().map(|(p, d)| (r(p), Entry::Throw(*d))).collect(),
            ..Plan::default()
        };
        let plans = [
            table(&[
                ("10.42.9.0/24", Direct::Host),
                ("10.42.8.0/24", Direct::Refused),
            ]),
            table(&[("fd00:9::/32", Direct::Host)]),
        ];
        let why = |role, ip: &str| out_of_reach(role, ip.parse().unwrap(), &plans, &host, &wanted);
        for (ip, controller, relay) in [
            // Outside the mesh.
            ("203.0.113.1", true, true),
            ("192.0.2.5", true, true),
            // Inside it, and without a way of its own.
            ("10.42.7.1", false, false),
            ("10.42.8.1", false, false),
            ("fd00::1", false, false),
            ("10.42.9.1", true, true),
            ("fd00:9::1", true, true),
            // This host itself.
            ("10.42.0.5", true, false),
            ("127.0.0.1", true, false),
        ] {
            assert_eq!(why(Role::Controller, ip).is_none(), controller, "{ip}");
            assert_eq!(why(Role::Relay, ip).is_none(), relay, "relay {ip}");
        }
    }

    #[test]
    fn a_routing_change_or_the_nft_table_alone_counts_as_ours() {
        let udp = Listen {
            tcp: false,
            port: 51820,
        };
        let mut sw = Switch::new("yip0".into(), udp);
        assert!(!sw.has_ours());
        sw.nft = Left::Ours;
        assert!(sw.has_ours());
        sw.nft = Left::Nothing;
        sw.left[1] = Left::Ours;
        assert!(sw.has_ours());
    }
}
