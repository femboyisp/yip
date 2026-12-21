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
//! Routes on a BSD never take over one that is not the tunnel's. Before a
//! route goes in, `route -n get` looks the prefix up: no route for exactly
//! that prefix, and it is added; one over the tunnel device, and it is
//! changed; one over any other interface (an operator's), and it is left
//! alone and the install fails with a message saying so. A delete removes
//! the prefix's route only when it is over the tunnel device. (Linux keeps
//! `ip route replace` / `ip route del ... dev <tun>`.)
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
}

impl Os {
    /// The system this is built for.
    pub(crate) const HOST: Os = if cfg!(target_os = "freebsd") {
        Os::FreeBsd
    } else if cfg!(target_os = "openbsd") {
        Os::OpenBsd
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

/// `route -n get` for `net/prefix` (BSD).
pub(crate) fn lookup_cmd(net: IpAddr, prefix: u8) -> Cmd {
    argv(&[
        "route",
        "-n",
        "get",
        route_family(net),
        &format!("{net}/{prefix}"),
    ])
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

/// Read `route -n get`'s answer (`stdout`, or `None` when it found no route)
/// for `net/prefix`: [`Existing::Nothing`] unless it describes a route for
/// exactly that prefix (`route get` answers with the best match, which may
/// be a wider route or the default).
pub(crate) fn existing(stdout: Option<&str>, net: IpAddr, prefix: u8, dev: &str) -> Existing {
    let Some(out) = stdout else {
        return Existing::Nothing;
    };
    let field = |name: &str| {
        out.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == name).then(|| v.trim().to_owned())
        })
    };
    let Some(dest) = field("destination") else {
        return Existing::Nothing;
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
            None => return Existing::Nothing,
        }
    };
    let len = match field("mask") {
        Some(m) => mask_len(&m, net),
        // No mask: a host route.
        None if dest == "default" => Some(0),
        None => Some(host_len(net)),
    };
    if len != Some(prefix) || dest_ip != masked(net, prefix) {
        return Existing::Nothing;
    }
    match field("interface") {
        Some(i) if i == dev => Existing::OnDevice,
        Some(i) => Existing::Elsewhere(i),
        None => Existing::Elsewhere("an unknown interface".to_owned()),
    }
}

/// The command that routes `net/prefix` over `dev` given what is there now,
/// or why not: `add` where there is nothing, `change` where the route is
/// the tunnel's own, and a refusal where it is another interface's.
/// `local` is an address of `dev` in `net`'s family, which OpenBSD needs.
pub(crate) fn install_cmd(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
    now: &Existing,
) -> Result<Cmd, String> {
    let cidr = format!("{net}/{prefix}");
    if os == Os::Linux {
        return Ok(argv(&[
            "ip",
            ip_family(net),
            "route",
            "replace",
            &cidr,
            "dev",
            dev,
        ]));
    }
    let verb = match now {
        Existing::Nothing => "add",
        Existing::OnDevice => "change",
        Existing::Elsewhere(other) => {
            return Err(format!(
                "{cidr} is already routed over {other}; not replacing a route that is not {dev}'s"
            ))
        }
    };
    let mut cmd = argv(&["route", "-n", "-q", verb, route_family(net), &cidr]);
    cmd.extend(bsd_gateway(os, dev, net, local)?);
    Ok(cmd)
}

/// The command that removes the tunnel's route for `net/prefix`, given what
/// is there now: `None` (nothing to do) unless the route is over `dev`.
/// Linux names the device, so `ip` removes only the tunnel's.
pub(crate) fn remove_cmd(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    now: &Existing,
) -> Option<Cmd> {
    let cidr = format!("{net}/{prefix}");
    match (os, now) {
        (Os::Linux, _) => Some(argv(&[
            "ip",
            ip_family(net),
            "route",
            "del",
            &cidr,
            "dev",
            dev,
        ])),
        (_, Existing::OnDevice) => Some(argv(&[
            "route",
            "-n",
            "-q",
            "delete",
            route_family(net),
            &cidr,
        ])),
        _ => None,
    }
}

/// Look up what is routed for exactly `net/prefix` (BSD; Linux never asks).
fn look_up(os: Os, dev: &str, net: IpAddr, prefix: u8) -> Existing {
    if os == Os::Linux {
        return Existing::Nothing;
    }
    let cmd = lookup_cmd(net, prefix);
    let out = Command::new(&cmd[0])
        .args(&cmd[1..])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    existing(out.as_deref(), net, prefix, dev)
}

/// Route `net/prefix` over `dev`, changing the tunnel's own route but never
/// another interface's (see the module docs).
pub(crate) fn install_route(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
) -> Result<(), String> {
    let now = look_up(os, dev, net, prefix);
    run(&[install_cmd(os, dev, net, prefix, local, &now)?])
}

/// Remove the tunnel's route for `net/prefix`, if it is there.
pub(crate) fn remove_route(os: Os, dev: &str, net: IpAddr, prefix: u8) -> Result<(), String> {
    let now = look_up(os, dev, net, prefix);
    match remove_cmd(os, dev, net, prefix, &now) {
        Some(cmd) => run(&[cmd]),
        None => Ok(()),
    }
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
    yip_io::interface_addrs(dev)
        .ok()?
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
        // Linux never looks up, and replaces as it always did.
        let r = install_cmd(Os::Linux, "yip0", ip("fd00::"), 8, None, &Existing::Nothing);
        assert_eq!(line(&r.unwrap()), "ip -6 route replace fd00::/8 dev yip0");
        let d = remove_cmd(Os::Linux, "yip0", ip("10.9.0.0"), 16, &Existing::Nothing);
        assert_eq!(line(&d.unwrap()), "ip -4 route del 10.9.0.0/16 dev yip0");
        assert_eq!(subnet_route(Os::Linux, ip("10.1.2.3"), 24), None);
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
    fn the_tunnels_own_route_is_changed() {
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
    }

    #[test]
    fn another_interfaces_route_is_never_replaced() {
        for os in [Os::FreeBsd, Os::OpenBsd] {
            let now = Existing::Elsewhere("em0".into());
            let e = install_cmd(os, "tun0", ip("10.88.0.0"), 24, Some(ip("10.1.2.3")), &now)
                .unwrap_err();
            assert!(e.contains("10.88.0.0/24") && e.contains("em0"), "{e}");
        }
    }

    #[test]
    fn a_delete_removes_only_the_tunnels_route() {
        for os in [Os::FreeBsd, Os::OpenBsd] {
            let net = ip("10.9.0.0");
            assert_eq!(
                line(&remove_cmd(os, "tun0", net, 16, &Existing::OnDevice).unwrap()),
                "route -n -q delete -inet 10.9.0.0/16"
            );
            assert_eq!(remove_cmd(os, "tun0", net, 16, &Existing::Nothing), None);
            let other = Existing::Elsewhere("em0".into());
            assert_eq!(remove_cmd(os, "tun0", net, 16, &other), None);
        }
    }

    #[test]
    fn route_get_is_read_for_the_exact_prefix_only() {
        let net = ip("10.88.0.0");
        // FreeBSD: the prefix is on lo0, not the tunnel.
        assert_eq!(
            existing(Some(FREEBSD_GET), net, 24, "tun0"),
            Existing::Elsewhere("lo0".into())
        );
        assert_eq!(
            existing(Some(FREEBSD_GET), net, 24, "lo0"),
            Existing::OnDevice
        );
        // The same answer for a narrower or wider question is a best match,
        // not the prefix asked for: nothing to replace.
        assert_eq!(
            existing(Some(FREEBSD_GET), net, 25, "tun0"),
            Existing::Nothing
        );
        assert_eq!(
            existing(Some(FREEBSD_GET), ip("10.88.1.0"), 24, "tun0"),
            Existing::Nothing
        );
        // OpenBSD, IPv6.
        let v6 = ip("fd00::");
        assert_eq!(
            existing(Some(OPENBSD_GET), v6, 8, "tun90"),
            Existing::OnDevice
        );
        assert_eq!(
            existing(Some(OPENBSD_GET), v6, 8, "tun0"),
            Existing::Elsewhere("tun90".into())
        );
        // No route at all, or an unreadable answer.
        assert_eq!(existing(None, net, 24, "tun0"), Existing::Nothing);
        assert_eq!(
            existing(Some("garbage"), net, 24, "tun0"),
            Existing::Nothing
        );
    }

    #[test]
    fn route_get_reads_defaults_host_routes_and_hidden_interfaces() {
        let default = "destination: default\n       mask: default\n  interface: em0\n";
        // The default route answers a lookup it does not match exactly.
        assert_eq!(
            existing(Some(default), ip("10.88.0.0"), 24, "tun0"),
            Existing::Nothing
        );
        assert_eq!(
            existing(Some(default), ip("0.0.0.0"), 0, "tun0"),
            Existing::Elsewhere("em0".into())
        );
        let host = "destination: fd12::2\n  interface: tun0\n";
        assert_eq!(
            existing(Some(host), ip("fd12::2"), 128, "tun0"),
            Existing::OnDevice
        );
        assert_eq!(
            existing(Some(host), ip("fd12::2"), 64, "tun0"),
            Existing::Nothing
        );
        let scoped = "destination: fe80::%em0\n       mask: ffff:ffff:ffff:ffff::\n";
        assert_eq!(
            existing(Some(scoped), ip("fe80::"), 64, "tun0"),
            Existing::Elsewhere("an unknown interface".into())
        );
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
        // Linux never looks a route up; a BSD removal with nothing there
        // runs nothing.
        assert_eq!(
            look_up(Os::Linux, "lo", ip("10.0.0.0"), 8),
            Existing::Nothing
        );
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
}
