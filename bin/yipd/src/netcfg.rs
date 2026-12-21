//! Addresses and routes on the tunnel device, through the system's own
//! tools, so this `forbid(unsafe_code)` binary holds no netlink or routing
//! socket code: `ip` on Linux, `ifconfig` and `route` on FreeBSD and
//! OpenBSD.
//!
//! A BSD `tun(4)` interface is point-to-point: an address on it installs no
//! route for its subnet, so an IPv4 `addr/prefix` is assigned as a host
//! address and its subnet routed over the device explicitly, where Linux's
//! `ip addr add` does both. BSD `route add` fails on a route that is there,
//! where `ip route replace` does not, so a route is added, or else changed.
//!
//! The argument lists are built for any [`Os`], so the BSD ones are tested
//! on Linux too.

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

/// One change: commands to try in order until one succeeds (`route add`,
/// then `route change` for a route already there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    pub(crate) tries: Vec<Vec<String>>,
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

fn one(parts: &[&str]) -> Step {
    Step {
        tries: vec![argv(parts)],
    }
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

/// Assign `addr/prefix` to `dev`. On a BSD, `local` is not needed: the
/// address itself is the route's gateway.
pub(crate) fn add_addr(os: Os, dev: &str, addr: IpAddr, prefix: u8) -> Vec<Step> {
    let cidr = format!("{addr}/{prefix}");
    match (os, addr) {
        (Os::Linux, _) => vec![one(&[
            "ip",
            ip_family(addr),
            "addr",
            "add",
            &cidr,
            "dev",
            dev,
        ])],
        (_, IpAddr::V6(_)) => vec![one(&["ifconfig", dev, "inet6", &cidr, "alias"])],
        (_, IpAddr::V4(_)) => {
            // Point-to-point: the address as a host address with itself as
            // the far end, then its subnet over the device.
            let host = format!("{addr}/32");
            let a = addr.to_string();
            let mut steps = vec![one(&["ifconfig", dev, "inet", &host, &a, "alias"])];
            if prefix < 32 {
                steps.extend(
                    replace_route(os, dev, masked(addr, prefix), prefix, Some(addr))
                        .unwrap_or_default(),
                );
            }
            steps
        }
    }
}

/// What a BSD `route` command takes as the gateway of a route over `dev`:
/// FreeBSD the interface itself; OpenBSD an address of the interface
/// (`local`, of the route's family).
fn bsd_gateway(
    os: Os,
    dev: &str,
    net: IpAddr,
    local: Option<IpAddr>,
) -> Result<Vec<String>, String> {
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

/// Route `net/prefix` over `dev`, replacing a route that is there. `local`
/// is an address of `dev` in `net`'s family, which OpenBSD needs.
pub(crate) fn replace_route(
    os: Os,
    dev: &str,
    net: IpAddr,
    prefix: u8,
    local: Option<IpAddr>,
) -> Result<Vec<Step>, String> {
    let cidr = format!("{net}/{prefix}");
    if os == Os::Linux {
        return Ok(vec![one(&[
            "ip",
            ip_family(net),
            "route",
            "replace",
            &cidr,
            "dev",
            dev,
        ])]);
    }
    let gw = bsd_gateway(os, dev, net, local)?;
    let tries = ["add", "change"]
        .iter()
        .map(|verb| {
            let mut v = argv(&["route", "-n", "-q", verb, route_family(net), &cidr]);
            v.extend(gw.iter().cloned());
            v
        })
        .collect();
    Ok(vec![Step { tries }])
}

/// Remove the route for `net/prefix` over `dev`.
pub(crate) fn delete_route(os: Os, dev: &str, net: IpAddr, prefix: u8) -> Vec<Step> {
    let cidr = format!("{net}/{prefix}");
    match os {
        Os::Linux => vec![one(&[
            "ip",
            ip_family(net),
            "route",
            "del",
            &cidr,
            "dev",
            dev,
        ])],
        _ => vec![one(&[
            "route",
            "-n",
            "-q",
            "delete",
            route_family(net),
            &cidr,
        ])],
    }
}

/// Run `steps` in order, each until one of its commands succeeds. The last
/// command of a step runs with this process's stdout and stderr, as a lone
/// `ip` always did; the ones before it (a `route add` that may find the
/// route there) quietly. Stops at the first step that fails.
pub(crate) fn run(steps: &[Step]) -> Result<(), String> {
    for step in steps {
        let mut result = Err("nothing to run".to_owned());
        for (i, cmd) in step.tries.iter().enumerate() {
            let Some((prog, args)) = cmd.split_first() else {
                continue;
            };
            let mut c = Command::new(prog);
            c.args(args);
            let last = i + 1 == step.tries.len();
            let status = if last {
                c.status()
            } else {
                c.output().map(|o| o.status)
            };
            result = match status {
                Ok(s) if s.success() => Ok(()),
                Ok(s) => Err(format!("`{}` exited {s}", cmd.join(" "))),
                Err(e) => Err(format!("could not run {prog}: {e}")),
            };
            if result.is_ok() {
                break;
            }
        }
        result?;
    }
    Ok(())
}

/// [`run`], logging a failure as `yipd: <what>: <why>`: best effort.
pub(crate) fn run_logged(steps: &[Step], what: &str) {
    if let Err(e) = run(steps) {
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

    fn cmds(steps: &[Step]) -> Vec<Vec<String>> {
        steps.iter().flat_map(|s| s.tries.clone()).collect()
    }

    fn line(v: &[String]) -> String {
        v.join(" ")
    }

    const V6: &str = "fd12::1";

    #[test]
    fn linux_uses_ip_as_before() {
        let a: IpAddr = V6.parse().unwrap();
        let s = add_addr(Os::Linux, "yip0", a, 128);
        assert_eq!(
            cmds(&s).iter().map(|v| line(v)).collect::<Vec<_>>(),
            ["ip -6 addr add fd12::1/128 dev yip0"]
        );
        let v4: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(
            line(&cmds(&add_addr(Os::Linux, "yip0", v4, 24))[0]),
            "ip -4 addr add 10.1.2.3/24 dev yip0"
        );
        let r = replace_route(Os::Linux, "yip0", "fd00::".parse().unwrap(), 8, None).unwrap();
        assert_eq!(line(&cmds(&r)[0]), "ip -6 route replace fd00::/8 dev yip0");
        let d = delete_route(Os::Linux, "yip0", "10.9.0.0".parse().unwrap(), 16);
        assert_eq!(line(&cmds(&d)[0]), "ip -4 route del 10.9.0.0/16 dev yip0");
    }

    #[test]
    fn freebsd_routes_over_the_interface() {
        let a: IpAddr = V6.parse().unwrap();
        assert_eq!(
            line(&cmds(&add_addr(Os::FreeBsd, "yip0", a, 128))[0]),
            "ifconfig yip0 inet6 fd12::1/128 alias"
        );
        let r = replace_route(Os::FreeBsd, "yip0", "fd00::".parse().unwrap(), 8, None).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(
            r[0].tries.iter().map(|v| line(v)).collect::<Vec<_>>(),
            [
                "route -n -q add -inet6 fd00::/8 -interface yip0",
                "route -n -q change -inet6 fd00::/8 -interface yip0"
            ]
        );
        assert_eq!(
            line(
                &cmds(&delete_route(
                    Os::FreeBsd,
                    "yip0",
                    "10.9.0.0".parse().unwrap(),
                    16
                ))[0]
            ),
            "route -n -q delete -inet 10.9.0.0/16"
        );
    }

    #[test]
    fn a_bsd_v4_address_is_a_host_address_plus_its_subnet() {
        let a: IpAddr = "10.1.2.3".parse().unwrap();
        let s = add_addr(Os::FreeBsd, "tun0", a, 24);
        assert_eq!(s.len(), 2);
        assert_eq!(
            line(&s[0].tries[0]),
            "ifconfig tun0 inet 10.1.2.3/32 10.1.2.3 alias"
        );
        assert_eq!(
            line(&s[1].tries[0]),
            "route -n -q add -inet 10.1.2.0/24 -interface tun0"
        );
        // A /32 has no subnet to route.
        assert_eq!(add_addr(Os::FreeBsd, "tun0", a, 32).len(), 1);
        // OpenBSD routes the subnet through the address itself.
        let o = add_addr(Os::OpenBsd, "tun0", a, 24);
        assert_eq!(
            line(&o[1].tries[1]),
            "route -n -q change -inet 10.1.2.0/24 -iface 10.1.2.3"
        );
    }

    #[test]
    fn openbsd_needs_a_local_address_of_the_family() {
        let net: IpAddr = "fd00::".parse().unwrap();
        let v6: IpAddr = V6.parse().unwrap();
        let v4: IpAddr = "10.1.2.3".parse().unwrap();
        let r = replace_route(Os::OpenBsd, "tun0", net, 8, Some(v6)).unwrap();
        assert_eq!(
            line(&r[0].tries[0]),
            "route -n -q add -inet6 fd00::/8 -iface fd12::1"
        );
        assert!(replace_route(Os::OpenBsd, "tun0", net, 8, None).is_err());
        assert!(replace_route(Os::OpenBsd, "tun0", net, 8, Some(v4)).is_err());
        // FreeBSD ignores it.
        assert!(replace_route(Os::FreeBsd, "tun0", net, 8, None).is_ok());
    }

    #[test]
    fn masking_clears_host_bits() {
        assert_eq!(
            masked("10.1.2.3".parse().unwrap(), 24),
            "10.1.2.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            masked("10.1.2.3".parse().unwrap(), 0),
            "0.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            masked("fd12:3456::1".parse().unwrap(), 8),
            "fd00::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            masked("fd12::1".parse().unwrap(), 128),
            "fd12::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn run_tries_until_one_succeeds_and_stops_at_a_failed_step() {
        let ok = Step {
            tries: vec![argv(&["false"]), argv(&["true"])],
        };
        assert!(run(std::slice::from_ref(&ok)).is_ok());
        let bad = Step {
            tries: vec![argv(&["true", "x"]), argv(&["false"])],
        };
        // The first try succeeds: done.
        assert!(run(std::slice::from_ref(&bad)).is_ok());
        let fails = one(&["false"]);
        let e = run(&[fails, ok]).unwrap_err();
        assert!(e.contains("`false` exited"), "{e}");
        let missing = one(&["/nonexistent/yip-tool"]);
        assert!(run(&[missing]).unwrap_err().contains("could not run"));
    }

    #[test]
    fn only_openbsd_looks_up_a_local_address() {
        let a: IpAddr = V6.parse().unwrap();
        assert_eq!(local_of(Os::Linux, "lo", a), None);
        assert_eq!(local_of(Os::FreeBsd, "lo0", a), None);
        let lo = if cfg!(target_os = "linux") {
            "lo"
        } else {
            "lo0"
        };
        assert_eq!(
            local_of(Os::OpenBsd, lo, "10.0.0.0".parse().unwrap()),
            Some("127.0.0.1".parse().unwrap())
        );
        assert!(is_link_local("fe80::1".parse().unwrap()));
        assert!(!is_link_local(a));
    }
}
