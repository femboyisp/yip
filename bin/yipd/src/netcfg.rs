//! Addresses and routes on the tunnel device, through the system's own
//! tools, so this `forbid(unsafe_code)` binary holds no netlink or routing
//! socket code: `ip` on Linux, `ifconfig` and `route` on FreeBSD and
//! OpenBSD.
//!
//! A BSD `tun(4)` interface is point-to-point: an address on it installs no
//! route for its subnet, so an IPv4 `addr/prefix` is assigned as a host
//! address and its subnet routed over the device explicitly
//! ([`subnet_route`]), where Linux's `ip addr add` does both.
//!
//! On Linux a route goes in by `ip route replace`, as it always has. On a
//! BSD a route never takes over one that is not the tunnel's: before it
//! goes in or out, the prefix is looked up (`route -n get`):
//! - no route for exactly that prefix (perhaps a wider one, which stays):
//!   it is added;
//! - only the tunnel's: it is changed, or deleted, naming the tunnel
//!   (`-interface <dev>` on FreeBSD, `-iface <addr>` on OpenBSD);
//! - one over another interface, or with no interface shown: left alone,
//!   and the install fails saying so;
//! - an answer that cannot be read (the tool would not run, failed, or
//!   printed something else): nothing is touched.
//!
//! A refusal is logged once per prefix ([`first_refusal`]), and again if
//! the prefix was installed in between.
//!
//! The lookup and the change are two commands, not one transaction: a
//! route someone adds for the prefix between them (in that instant) is
//! still changed when the lookup had found only the tunnel's, or makes the
//! `add` fail when it had found nothing. The next refresh looks again and
//! leaves it alone.
//!
//! The BSDs refuse exit routes (a `/0`, or either `/1` half;
//! [`REFUSES_EXITS`]): keeping the tunnel's own packets out of one needs an
//! underlay pin they do not have yet. The rest of the config still works.
//!
//! The argument lists and the decisions are pure functions of their input
//! for any [`Os`], so the BSD ones are tested on Linux too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

/// Which system's tools to drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Os {
    Linux,
    FreeBsd,
    OpenBsd,
    Darwin,
}

impl Os {
    /// The system this is built for.
    pub(crate) const HOST: Os = if cfg!(target_os = "freebsd") {
        Os::FreeBsd
    } else if cfg!(target_os = "openbsd") {
        Os::OpenBsd
    } else if cfg!(target_os = "macos") {
        Os::Darwin
    } else {
        Os::Linux
    };
}

/// One command: the program, then its arguments.
pub(crate) type Cmd = Vec<String>;

fn argv(parts: &[&str]) -> Cmd {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

/// `net` with the bits past `prefix` cleared.
pub(crate) fn masked(net: IpAddr, prefix: u8) -> IpAddr {
    match net {
        IpAddr::V4(a) => {
            let p = u32::from(prefix.min(32));
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let p = u32::from(prefix.min(128));
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

fn ip_family(a: IpAddr) -> &'static str {
    if a.is_ipv4() {
        "-4"
    } else {
        "-6"
    }
}

fn route_family(a: IpAddr) -> &'static str {
    if a.is_ipv4() {
        "-inet"
    } else {
        "-inet6"
    }
}

fn host_len(a: IpAddr) -> u8 {
    if a.is_ipv4() {
        32
    } else {
        128
    }
}

/// The commands that assign `addr/prefix` to `dev`. On a BSD an IPv4
/// address goes on as a host address (the point-to-point far end is itself);
/// [`subnet_route`] says what to route besides.
pub(crate) fn add_addr(os: Os, dev: &str, addr: IpAddr, prefix: u8) -> Vec<Cmd> {
    let cidr = format!("{addr}/{prefix}");
    match (os, addr) {
        (Os::Linux, _) => vec![argv(&[
            "ip",
            ip_family(addr),
            "addr",
            "add",
            &cidr,
            "dev",
            dev,
        ])],
        (_, IpAddr::V6(_)) => vec![argv(&["ifconfig", dev, "inet6", &cidr, "alias"])],
        (Os::Darwin, IpAddr::V4(_)) => {
            let a = addr.to_string();
            vec![argv(&[
                "ifconfig",
                dev,
                "inet",
                &a,
                &a,
                "netmask",
                "255.255.255.255",
                "alias",
            ])]
        }
        (_, IpAddr::V4(_)) => {
            let host = format!("{addr}/32");
            let a = addr.to_string();
            vec![argv(&["ifconfig", dev, "inet", &host, &a, "alias"])]
        }
    }
}

/// The subnet route an address of `addr/prefix` needs besides, on a BSD's
/// point-to-point tun: its IPv4 subnet. None on Linux (`ip addr add`
/// installs it), for IPv6 (the mesh addresses are routed explicitly) and
/// for a host address.
pub(crate) fn subnet_route(os: Os, addr: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    (os != Os::Linux && addr.is_ipv4() && prefix < 32).then(|| (masked(addr, prefix), prefix))
}

/// What a BSD `route` command takes as the gateway of a route over `dev`:
/// FreeBSD the interface itself; OpenBSD an address of the interface
/// (`local`, of the route's family).
fn bsd_gateway(os: Os, dev: &str, net: IpAddr, local: Option<IpAddr>) -> Result<Cmd, String> {
    match os {
        Os::OpenBsd => match local {
            Some(l) if l.is_ipv4() == net.is_ipv4() => Ok(argv(&["-iface", &l.to_string()])),
            _ => Err(format!(
                "no {} address on {dev} to route {net} through",
                if net.is_ipv4() { "IPv4" } else { "IPv6" }
            )),
        },
        _ => Ok(argv(&["-interface", dev])),
    }
}

/// The BSD lookup for exactly `net/prefix`: `route -n get`.
pub(crate) fn lookup_cmd(net: IpAddr, prefix: u8) -> Cmd {
    let cidr = format!("{net}/{prefix}");
    argv(&["route", "-n", "get", route_family(net), &cidr])
}

/// What is routed for exactly a prefix now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Existing {
    /// No route for exactly this prefix (perhaps a wider one, which stays).
    Nothing,
    /// A route over the tunnel device: ours to change or remove.
    OnDevice,
    /// A route over another interface (or one whose interface is not
    /// shown): not ours, left alone.
    Elsewhere(String),
    /// The lookup failed or could not be read: touch nothing.
    Unknown(String),
}

/// What `route -n get` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    /// It could not be run.
    NotRun(String),
    /// It ran: whether it succeeded, and what it printed.
    Ran {
        ok: bool,
        stdout: String,
        stderr: String,
    },
}

impl Lookup {
    /// What running a lookup gave.
    pub(crate) fn of(out: Result<std::process::Output, String>) -> Self {
        match out {
            Ok(o) => Lookup::Ran {
                ok: o.status.success(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            },
            Err(e) => Lookup::NotRun(e),
        }
    }
}

/// A prefix length from a `route get` mask: `default` is 0, an address
/// counts its leading ones.
fn mask_len(mask: &str, family_of: IpAddr) -> Option<u8> {
    if mask == "default" {
        return Some(0);
    }
    let bits = match (mask.parse::<IpAddr>().ok()?, family_of) {
        (IpAddr::V4(m), IpAddr::V4(_)) => u32::from(m).leading_ones(),
        (IpAddr::V6(m), IpAddr::V6(_)) => u128::from(m).leading_ones(),
        _ => return None,
    };
    u8::try_from(bits).ok()
}

/// Whether a failed `route -n get` said only that there is no route: FreeBSD
/// "route has not been found", OpenBSD "not in table" (`ESRCH`).
fn says_no_route(stderr: &str) -> bool {
    ["not been found", "not in table", "No such process"]
        .iter()
        .any(|m| stderr.contains(m))
}

/// Read `route -n get`'s answer for `net/prefix`. `route get` answers with
/// the best match, which may be a wider route or the default: only a route
/// for exactly that prefix counts. Anything that is neither "no route" nor
/// a readable route is [`Existing::Unknown`].
pub(crate) fn existing(lookup: &Lookup, net: IpAddr, prefix: u8, dev: &str) -> Existing {
    let out = match lookup {
        Lookup::NotRun(e) => return Existing::Unknown(format!("could not run route: {e}")),
        Lookup::Ran {
            ok: false, stderr, ..
        } if says_no_route(stderr) => return Existing::Nothing,
        Lookup::Ran {
            ok: false, stderr, ..
        } => return Existing::Unknown(format!("route get failed: {}", stderr.trim())),
        Lookup::Ran { stdout, .. } => stdout,
    };
    let field = |name: &str| {
        out.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == name).then(|| v.trim().to_owned())
        })
    };
    let unreadable = || Existing::Unknown("route get printed no route it could be read as".into());
    let Some(dest) = field("destination") else {
        return unreadable();
    };
    let dest_ip = if dest == "default" {
        masked(net, 0)
    } else {
        // An IPv6 destination may carry a `%scope`.
        match dest
            .split('%')
            .next()
            .and_then(|d| d.parse::<IpAddr>().ok())
        {
            Some(ip) => ip,
            None => return unreadable(),
        }
    };
    let len = match field("mask") {
        Some(m) => match mask_len(&m, net) {
            Some(l) => l,
            None => return unreadable(),
        },
        // No mask: a host route.
        None if dest == "default" => 0,
        None => host_len(net),
    };
    if len != prefix || dest_ip != masked(net, prefix) {
        return Existing::Nothing;
    }
    match field("interface") {
        Some(i) if i == dev => Existing::OnDevice,
        Some(i) => Existing::Elsewhere(i),
        None => Existing::Elsewhere("an unknown interface".to_owned()),
    }
}

/// The start of every refusal (see [`first_refusal`]).
const REFUSAL: &str = "not touching the route for ";

/// The BSD command that routes `net/prefix` over `dev` given what is there
/// now, or why not: `add` where there is nothing, `change` (of the tunnel's
/// next hop) where the route is the tunnel's own, and a refusal where
/// another route is there or it is unknown. `local` is an address of `dev`
/// in `net`'s family, which OpenBSD needs.
pub(crate) fn install_cmd(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
    now: &Existing,
) -> Result<Cmd, String> {
    let cidr = format!("{net}/{prefix}");
    let verb = match now {
        Existing::Nothing => "add",
        Existing::OnDevice => "change",
        Existing::Elsewhere(other) => {
            return Err(format!("{REFUSAL}{cidr}: it goes over {other}, not {dev}"))
        }
        Existing::Unknown(why) => return Err(format!("{REFUSAL}{cidr}: {why}")),
    };
    let mut cmd = argv(&["route", "-n", "-q", verb, route_family(net), &cidr]);
    cmd.extend(bsd_gateway(os, dev, net, local)?);
    Ok(cmd)
}

/// The BSD command that removes the tunnel's route for `net/prefix`, given
/// what is there now: `None` (nothing to do) unless the tunnel has a route
/// there, and then only the tunnel's next hop; a refusal if that cannot be
/// told.
pub(crate) fn remove_cmd(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
    now: &Existing,
) -> Result<Option<Cmd>, String> {
    let cidr = format!("{net}/{prefix}");
    match now {
        Existing::OnDevice => {
            let mut cmd = argv(&["route", "-n", "-q", "delete", route_family(net), &cidr]);
            cmd.extend(bsd_gateway(os, dev, net, local)?);
            Ok(Some(cmd))
        }
        Existing::Unknown(why) => Err(format!("{REFUSAL}{cidr}: {why}")),
        Existing::Nothing | Existing::Elsewhere(_) => Ok(None),
    }
}

/// The Linux command for a route over `dev`, as before the BSD port:
/// `ip route replace`, whatever is there.
fn ip_replace_cmd(dev: &str, net: IpAddr, prefix: u8) -> Cmd {
    let cidr = format!("{net}/{prefix}");
    argv(&["ip", ip_family(net), "route", "replace", &cidr, "dev", dev])
}

/// Look up what a BSD routes for exactly `net/prefix`.
fn look_up(dev: &str, net: IpAddr, prefix: u8) -> Existing {
    let cmd = lookup_cmd(net, prefix);
    let lookup = Lookup::of(
        Command::new(&cmd[0])
            .args(&cmd[1..])
            .output()
            .map_err(|e| e.to_string()),
    );
    existing(&lookup, net, prefix, dev)
}

/// Route `net/prefix` over `dev`: on Linux by `ip route replace`, as
/// before; on a BSD changing the tunnel's own route but never another
/// interface's (see the module docs).
pub(crate) fn install_route(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
) -> Result<(), String> {
    if os == Os::Linux {
        return run(&[ip_replace_cmd(dev, net, prefix)]);
    }
    let now = look_up(dev, net, prefix);
    run(&[install_cmd(os, dev, net, prefix, local, &now)?])?;
    installed(net, prefix);
    Ok(())
}

/// `net/prefix` is routed over the tunnel now: a later refusal of it is
/// news, and logged again.
pub(crate) fn installed(net: IpAddr, prefix: u8) {
    forget_logged(&format!("{REFUSAL}{net}/{prefix}:"));
}

/// Remove a BSD tunnel's route for `net/prefix`, if it is there.
pub(crate) fn remove_route(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
) -> Result<(), String> {
    let now = look_up(dev, net, prefix);
    match remove_cmd(os, dev, net, prefix, local, &now)? {
        Some(cmd) => run(&[cmd]),
        None => Ok(()),
    }
}

/// Whether `err` should be logged: always, unless it is a refusal (another
/// interface's route, or an unreadable lookup) already logged once. The
/// route stays refused, and is looked at again, every time; the log says
/// so once.
pub(crate) fn first_refusal(err: &str) -> bool {
    !err.starts_with(REFUSAL) || note_once(err)
}

/// Whether this system refuses exit routes: FreeBSD and OpenBSD, where
/// nothing keeps the tunnel's own packets out of one yet. Linux does not.
pub(crate) const REFUSES_EXITS: bool = !matches!(Os::HOST, Os::Linux);

/// What the log and `yipctl status` say of a refused exit route.
pub(crate) const EXIT_NOT_ACTIVE: &str =
    "exit is NOT active; traffic leaves by the normal route, outside the tunnel.";

/// Whether a route of `prefix` is an exit: a `/0`, or a `/1` half of one.
/// A `/2` or longer is not.
pub(crate) fn is_exit(prefix: u8) -> bool {
    prefix <= 1
}

/// Refuse the exit route `net/prefix`: logged once, and its `status` line
/// returned.
pub(crate) fn refuse_exit(net: IpAddr, prefix: u8) -> String {
    let line = format!(
        "{}/{prefix} refused on this system: {EXIT_NOT_ACTIVE}",
        masked(net, prefix)
    );
    if note_once(&line) {
        eprintln!("yipd: exit route {line}");
    }
    line
}

/// Messages logged once, until [`forget_logged`].
static LOGGED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// At most this many messages are remembered; past it the memory starts
/// over (a message may then be logged once more).
const LOGGED_MAX: usize = 1024;

/// Whether `msg` is new (and should be logged): true once, until
/// [`forget_logged`] clears it.
pub(crate) fn note_once(msg: &str) -> bool {
    remember(
        &mut LOGGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        msg,
    )
}

/// [`note_once`] on `logged`, kept to [`LOGGED_MAX`] messages.
fn remember(logged: &mut std::collections::BTreeSet<String>, msg: &str) -> bool {
    if logged.len() >= LOGGED_MAX && !logged.contains(msg) {
        logged.clear();
    }
    logged.insert(msg.to_owned())
}

/// Forget every logged message that starts with `prefix`: the condition
/// ended, so its return is logged again.
pub(crate) fn forget_logged(prefix: &str) {
    LOGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|m| !m.starts_with(prefix));
}

/// Run `cmds` in order, each with this process's stdout and stderr (as a
/// lone `ip` always did), stopping at the first that fails.
pub(crate) fn run(cmds: &[Cmd]) -> Result<(), String> {
    for cmd in cmds {
        let Some((prog, args)) = cmd.split_first() else {
            continue;
        };
        match Command::new(prog).args(args).status() {
            Ok(s) if s.success() => {}
            Ok(s) => return Err(format!("`{}` exited {s}", cmd.join(" "))),
            Err(e) => return Err(format!("could not run {prog}: {e}")),
        }
    }
    Ok(())
}

/// [`run`], logging a failure as `yipd: <what>: <why>`: best effort.
pub(crate) fn run_logged(cmds: &[Cmd], what: &str) {
    if let Err(e) = run(cmds) {
        eprintln!("yipd: {what}: {e}");
    }
}

/// An address of `dev` in `family_of`'s family, for OpenBSD's route
/// gateways; `None` elsewhere, where none is needed.
pub(crate) fn local_of(os: Os, dev: &str, family_of: IpAddr) -> Option<IpAddr> {
    if os != Os::OpenBsd {
        return None;
    }
    pick_local(yip_io::interface_addrs(dev).ok()?, family_of)
}

/// The first of `addrs` in `family_of`'s family that is not link-local.
fn pick_local(addrs: impl IntoIterator<Item = IpAddr>, family_of: IpAddr) -> Option<IpAddr> {
    addrs
        .into_iter()
        .find(|a| a.is_ipv4() == family_of.is_ipv4() && !is_link_local(*a))
}

fn is_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_gateway_is_a_routable_address_of_the_same_family() {
        let a = |s: &str| s.parse::<IpAddr>().unwrap();
        let addrs = [a("fe80::1"), a("169.254.0.9"), a("10.0.0.1"), a("fd00::1")];
        assert_eq!(pick_local(addrs, a("192.0.2.1")), Some(a("10.0.0.1")));
        assert_eq!(pick_local(addrs, a("2001:db8::1")), Some(a("fd00::1")));
        assert_eq!(pick_local([a("10.0.0.1")], a("2001:db8::1")), None);
        assert_eq!(pick_local([a("fe80::1")], a("2001:db8::1")), None);
    }

    #[test]
    fn run_logged_runs_every_command() {
        let dir = crate::ctrl_state::test_dir("run-logged");
        let mark = dir.join("ran");
        let sh = |c: String| -> Cmd { vec!["sh".into(), "-c".into(), c] };
        run_logged(
            &[
                sh(format!("echo 1 >> '{}'", mark.display())),
                sh(format!("echo 2 >> '{}'", mark.display())),
            ],
            "test",
        );
        assert_eq!(std::fs::read_to_string(&mark).unwrap(), "1\n2\n");
        // A failure is logged, not returned, and stops the rest.
        run_logged(
            &[
                sh("exit 3".into()),
                sh(format!("echo 3 >> '{}'", mark.display())),
            ],
            "test",
        );
        assert_eq!(std::fs::read_to_string(&mark).unwrap(), "1\n2\n");
    }

    fn line(v: &[String]) -> String {
        v.join(" ")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const V6: &str = "fd12::1";

    /// `route -n get` as FreeBSD prints it.
    const FREEBSD_GET: &str = "   route to: 10.88.0.0
destination: 10.88.0.0
       mask: 255.255.255.0
        fib: 0
  interface: lo0
      flags: <UP,DONE,STATIC>
 recvpipe  sendpipe  ssthresh  rtt,msec    mtu        weight    expire
       0         0         0         0     16384         1         0
";

    /// `route -n get` as OpenBSD prints it.
    const OPENBSD_GET: &str = "   route to: fd00::
destination: fd00::
       mask: ff00::
  interface: tun90
 if address: fd12::1
   priority: 8 (static)
      flags: <UP,DONE,STATIC>
";

    #[test]
    fn linux_uses_ip_as_before() {
        let s = add_addr(Os::Linux, "yip0", ip(V6), 128);
        assert_eq!(line(&s[0]), "ip -6 addr add fd12::1/128 dev yip0");
        assert_eq!(
            line(&add_addr(Os::Linux, "yip0", ip("10.1.2.3"), 24)[0]),
            "ip -4 addr add 10.1.2.3/24 dev yip0"
        );
        assert_eq!(subnet_route(Os::Linux, ip("10.1.2.3"), 24), None);
        // A route replaces whatever is there, with no lookup.
        assert_eq!(
            line(&ip_replace_cmd("yip0", ip("fd00::"), 8)),
            "ip -6 route replace fd00::/8 dev yip0"
        );
        assert_eq!(
            line(&ip_replace_cmd("yip0", ip("0.0.0.0"), 0)),
            "ip -4 route replace 0.0.0.0/0 dev yip0"
        );
    }

    #[test]
    fn a_new_bsd_route_is_added() {
        let r = install_cmd(
            Os::FreeBsd,
            "yip0",
            ip("fd00::"),
            8,
            None,
            &Existing::Nothing,
        );
        assert_eq!(
            line(&r.unwrap()),
            "route -n -q add -inet6 fd00::/8 -interface yip0"
        );
        let o = install_cmd(
            Os::OpenBsd,
            "tun0",
            ip("10.1.2.0"),
            24,
            Some(ip("10.1.2.3")),
            &Existing::Nothing,
        );
        assert_eq!(
            line(&o.unwrap()),
            "route -n -q add -inet 10.1.2.0/24 -iface 10.1.2.3"
        );
    }

    #[test]
    fn the_tunnels_own_route_is_changed_through_the_tunnel() {
        let r = install_cmd(
            Os::FreeBsd,
            "yip0",
            ip("fd00::"),
            8,
            None,
            &Existing::OnDevice,
        );
        assert_eq!(
            line(&r.unwrap()),
            "route -n -q change -inet6 fd00::/8 -interface yip0"
        );
        let o = install_cmd(
            Os::OpenBsd,
            "tun0",
            ip("fd00::"),
            8,
            Some(ip(V6)),
            &Existing::OnDevice,
        );
        assert_eq!(
            line(&o.unwrap()),
            "route -n -q change -inet6 fd00::/8 -iface fd12::1"
        );
    }

    #[test]
    fn another_interfaces_or_an_unknown_route_is_never_touched() {
        for os in [Os::FreeBsd, Os::OpenBsd] {
            let local = Some(ip("10.1.2.3"));
            let net = ip("10.88.0.0");
            let now = Existing::Elsewhere("em0".into());
            let e = install_cmd(os, "tun0", net, 24, local, &now).unwrap_err();
            assert!(e.contains("10.88.0.0/24") && e.contains("em0"), "{e}");
            let unknown = Existing::Unknown("route get failed: boom".into());
            let e = install_cmd(os, "tun0", net, 24, local, &unknown).unwrap_err();
            assert!(e.contains("boom"), "{e}");
            let e = remove_cmd(os, "tun0", net, 24, local, &unknown).unwrap_err();
            assert!(e.contains("boom"), "{e}");
        }
    }

    #[test]
    fn a_delete_removes_only_the_tunnels_next_hop() {
        let net = ip("10.9.0.0");
        let on = Existing::OnDevice;
        assert_eq!(
            line(
                &remove_cmd(Os::FreeBsd, "tun0", net, 16, None, &on)
                    .unwrap()
                    .unwrap()
            ),
            "route -n -q delete -inet 10.9.0.0/16 -interface tun0"
        );
        let local = Some(ip("10.1.2.3"));
        assert_eq!(
            line(
                &remove_cmd(Os::OpenBsd, "tun0", net, 16, local, &on)
                    .unwrap()
                    .unwrap()
            ),
            "route -n -q delete -inet 10.9.0.0/16 -iface 10.1.2.3"
        );
        for os in [Os::FreeBsd, Os::OpenBsd] {
            let none = remove_cmd(os, "tun0", net, 16, local, &Existing::Nothing);
            assert_eq!(none, Ok(None));
            let other = Existing::Elsewhere("em0".into());
            assert_eq!(remove_cmd(os, "tun0", net, 16, local, &other), Ok(None));
        }
    }

    fn ran(stdout: &str) -> Lookup {
        Lookup::Ran {
            ok: true,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    fn failed(stderr: &str) -> Lookup {
        Lookup::Ran {
            ok: false,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn route_get_is_read_for_the_exact_prefix_only() {
        let net = ip("10.88.0.0");
        // FreeBSD: the prefix is on lo0, not the tunnel.
        let fb = ran(FREEBSD_GET);
        assert_eq!(
            existing(&fb, net, 24, "tun0"),
            Existing::Elsewhere("lo0".into())
        );
        assert_eq!(existing(&fb, net, 24, "lo0"), Existing::OnDevice);
        // The same answer for a narrower or wider question is a best match,
        // not the prefix asked for: nothing to replace.
        assert_eq!(existing(&fb, net, 25, "tun0"), Existing::Nothing);
        assert_eq!(
            existing(&fb, ip("10.88.1.0"), 24, "tun0"),
            Existing::Nothing
        );
        // OpenBSD, IPv6.
        let ob = ran(OPENBSD_GET);
        let v6 = ip("fd00::");
        assert_eq!(existing(&ob, v6, 8, "tun90"), Existing::OnDevice);
        assert_eq!(
            existing(&ob, v6, 8, "tun0"),
            Existing::Elsewhere("tun90".into())
        );
    }

    #[test]
    fn only_no_route_found_counts_as_nothing() {
        let net = ip("10.88.0.0");
        // What each system says when there is no route.
        let freebsd = failed("route: route has not been found\n");
        let openbsd = failed("route: writing to routing socket: No such process\n");
        let openbsd2 = failed("route: 10.88.0.0/24: not in table\n");
        for l in [freebsd, openbsd, openbsd2] {
            assert_eq!(existing(&l, net, 24, "tun0"), Existing::Nothing);
        }
        // Anything else is unknown: nothing is touched.
        let unknown = |l: &Lookup| matches!(existing(l, net, 24, "tun0"), Existing::Unknown(_));
        assert!(unknown(&failed("route: permission denied")));
        assert!(unknown(&Lookup::NotRun("No such file or directory".into())));
        assert!(unknown(&ran("garbage")));
        assert!(unknown(&ran("destination: nonsense\n  interface: em0\n")));
        assert!(unknown(&ran(
            "destination: 10.88.0.0\n       mask: bogus\n  interface: em0\n"
        )));
    }

    #[test]
    fn route_get_reads_defaults_host_routes_and_hidden_interfaces() {
        let default = ran("destination: default\n       mask: default\n  interface: em0\n");
        // The default route answers a lookup it does not match exactly.
        assert_eq!(
            existing(&default, ip("10.88.0.0"), 24, "tun0"),
            Existing::Nothing
        );
        assert_eq!(
            existing(&default, ip("0.0.0.0"), 0, "tun0"),
            Existing::Elsewhere("em0".into())
        );
        let bare_default = ran("destination: default\n  interface: em0\n");
        assert_eq!(
            existing(&bare_default, ip("0.0.0.0"), 0, "tun0"),
            Existing::Elsewhere("em0".into())
        );
        let host = ran("destination: fd12::2\n  interface: tun0\n");
        assert_eq!(
            existing(&host, ip("fd12::2"), 128, "tun0"),
            Existing::OnDevice
        );
        assert_eq!(
            existing(&host, ip("fd12::2"), 64, "tun0"),
            Existing::Nothing
        );
        let scoped = ran("destination: fe80::%em0\n       mask: ffff:ffff:ffff:ffff::\n");
        assert_eq!(
            existing(&scoped, ip("fe80::"), 64, "tun0"),
            Existing::Elsewhere("an unknown interface".into())
        );
    }

    #[test]
    fn a_refusal_is_logged_once_and_other_errors_always() {
        let refusal = install_cmd(
            Os::FreeBsd,
            "tun0",
            ip("10.77.12.0"),
            24,
            None,
            &Existing::Elsewhere("em0".into()),
        )
        .unwrap_err();
        assert!(first_refusal(&refusal));
        assert!(!first_refusal(&refusal));
        // Installed in between: refused again is news.
        installed(ip("10.77.12.0"), 24);
        assert!(first_refusal(&refusal));
        assert!(!first_refusal(&refusal));
        // Only that prefix is forgotten.
        let other = refusal.replace("10.77.12.0/24", "10.77.13.0/24");
        assert!(first_refusal(&other));
        installed(ip("10.77.12.0"), 24);
        assert!(!first_refusal(&other));
        // The memory is bounded: full, it starts over.
        let mut set = std::collections::BTreeSet::new();
        for i in 0..LOGGED_MAX {
            assert!(remember(&mut set, &format!("m{i}")));
        }
        assert!(!remember(&mut set, "m0"), "a known one, full: still known");
        assert!(remember(&mut set, "new"));
        assert_eq!(set.len(), 1, "started over");
        assert!(first_refusal("`ip -4 route replace` exited 2"));
        assert!(first_refusal("`ip -4 route replace` exited 2"));
    }

    #[test]
    fn a_bsd_v4_address_is_a_host_address_plus_its_subnet() {
        let a = ip("10.1.2.3");
        let s = add_addr(Os::FreeBsd, "tun0", a, 24);
        assert_eq!(line(&s[0]), "ifconfig tun0 inet 10.1.2.3/32 10.1.2.3 alias");
        assert_eq!(subnet_route(Os::FreeBsd, a, 24), Some((ip("10.1.2.0"), 24)));
        assert_eq!(subnet_route(Os::OpenBsd, a, 32), None);
        assert_eq!(subnet_route(Os::OpenBsd, ip(V6), 64), None);
        assert_eq!(
            line(&add_addr(Os::OpenBsd, "tun0", ip(V6), 128)[0]),
            "ifconfig tun0 inet6 fd12::1/128 alias"
        );
    }

    #[test]
    fn openbsd_needs_a_local_address_of_the_family() {
        let net = ip("fd00::");
        let now = Existing::Nothing;
        assert!(install_cmd(Os::OpenBsd, "tun0", net, 8, None, &now).is_err());
        assert!(install_cmd(Os::OpenBsd, "tun0", net, 8, Some(ip("10.1.2.3")), &now).is_err());
        let ok = install_cmd(Os::OpenBsd, "tun0", net, 8, Some(ip(V6)), &now).unwrap();
        assert_eq!(line(&ok), "route -n -q add -inet6 fd00::/8 -iface fd12::1");
        // FreeBSD names the interface instead.
        assert!(install_cmd(Os::FreeBsd, "tun0", net, 8, None, &now).is_ok());
        assert_eq!(line(&lookup_cmd(net, 8)), "route -n get -inet6 fd00::/8");
    }

    #[test]
    fn only_a_0_or_a_1_is_an_exit_and_the_bsds_refuse_them() {
        assert!(is_exit(0) && is_exit(1));
        assert!(!is_exit(2) && !is_exit(32) && !is_exit(128));
        assert_eq!(REFUSES_EXITS, Os::HOST != Os::Linux);
        let line = refuse_exit(ip("10.77.0.9"), 0);
        assert_eq!(
            line,
            "0.0.0.0/0 refused on this system: exit is NOT active; traffic leaves by the normal route, outside the tunnel."
        );
        assert!(!note_once(&line), "logged once");
        assert_eq!(refuse_exit(ip("10.77.0.9"), 0), line);
        assert!(refuse_exit(ip("8000::1"), 1).starts_with("8000::/1 refused"));
    }

    #[test]
    fn masking_clears_host_bits() {
        assert_eq!(masked(ip("10.1.2.3"), 24), ip("10.1.2.0"));
        assert_eq!(masked(ip("10.1.2.3"), 0), ip("0.0.0.0"));
        assert_eq!(masked(ip("fd12:3456::1"), 8), ip("fd00::"));
        assert_eq!(masked(ip("fd12::1"), 128), ip("fd12::1"));
        assert_eq!(mask_len("255.255.255.0", ip("10.0.0.0")), Some(24));
        assert_eq!(mask_len("ff00::", ip("fd00::")), Some(8));
        assert_eq!(mask_len("ff00::", ip("10.0.0.0")), None);
        assert_eq!(mask_len("default", ip("10.0.0.0")), Some(0));
    }

    #[test]
    fn run_stops_at_the_first_failure() {
        assert!(run(&[argv(&["true"]), argv(&["true"])]).is_ok());
        let e = run(&[argv(&["false"]), argv(&["true"])]).unwrap_err();
        assert!(e.contains("`false` exited"), "{e}");
        assert!(run(&[argv(&["/nonexistent/yip-tool"])])
            .unwrap_err()
            .contains("could not run"));
        if cfg!(target_os = "linux") {
            // `ip` refuses a route over a device that does not exist.
            let dev = "yip-no-such-dev";
            let e = install_route(Os::Linux, dev, ip("10.255.254.0"), 24, None).unwrap_err();
            assert!(e.contains("ip -4 route replace 10.255.254.0/24 dev"), "{e}");
        }
    }

    #[test]
    fn only_openbsd_looks_up_a_local_address() {
        let a = ip(V6);
        assert_eq!(local_of(Os::Linux, "lo", a), None);
        assert_eq!(local_of(Os::FreeBsd, "lo0", a), None);
        let lo = if cfg!(target_os = "linux") {
            "lo"
        } else {
            "lo0"
        };
        assert_eq!(
            local_of(Os::OpenBsd, lo, ip("10.0.0.0")),
            Some(ip("127.0.0.1"))
        );
        assert!(is_link_local(ip("fe80::1")));
        assert!(!is_link_local(a));
    }

    #[test]
    fn macos_addr_and_route_commands() {
        assert_eq!(
            add_addr(Os::Darwin, "utun4", ip("10.99.0.1"), 24),
            vec![argv(&[
                "ifconfig",
                "utun4",
                "inet",
                "10.99.0.1",
                "10.99.0.1",
                "netmask",
                "255.255.255.255",
                "alias",
            ])]
        );
        assert_eq!(
            add_addr(Os::Darwin, "utun4", ip(V6), 64),
            vec![argv(&[
                "ifconfig",
                "utun4",
                "inet6",
                &format!("{V6}/64"),
                "alias",
            ])]
        );
        assert_eq!(
            subnet_route(Os::Darwin, ip("10.99.0.1"), 24),
            Some((ip("10.99.0.0"), 24))
        );
        assert_eq!(
            install_cmd(
                Os::Darwin,
                "utun4",
                ip("10.99.0.0"),
                24,
                None,
                &Existing::Nothing
            ),
            Ok(argv(&[
                "route",
                "-n",
                "-q",
                "add",
                "-inet",
                "10.99.0.0/24",
                "-interface",
                "utun4",
            ]))
        );
        assert_eq!(
            remove_cmd(
                Os::Darwin,
                "utun4",
                ip("10.99.0.0"),
                24,
                None,
                &Existing::OnDevice
            ),
            Ok(Some(argv(&[
                "route",
                "-n",
                "-q",
                "delete",
                "-inet",
                "10.99.0.0/24",
                "-interface",
                "utun4",
            ])))
        );
        assert_eq!(local_of(Os::Darwin, "lo0", ip(V6)), None);
    }
}
