//! Multicast socket hygiene and RFC 6762 §11 link-local source validation
//! for the opt-in mDNS / DNS-SD mesh reflector (#383).
//!
//! Zero `unsafe`: uses `socket2` / `std::net` and `yip_io::local_interfaces()`.
#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};

use socket2::{Domain, Protocol, Socket, Type};

/// Standard mDNS UDP port (RFC 6762).
pub const MDNS_PORT: u16 = 5353;

/// IPv4 link-local mDNS multicast group (`224.0.0.251`, RFC 6762 §5.1).
pub const MDNS_IPV4_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// IPv6 link-local mDNS multicast group (`ff02::fb`, RFC 6762 §5.1).
pub const MDNS_IPV6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

/// Bound local LAN interface metadata used for multicast membership and
/// RFC 6762 §11 / Avahi #203 link-local source validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterface {
    pub name: String,
    /// Local IPv4 address and subnet mask `(addr, netmask)` on this interface.
    pub ipv4: Option<(Ipv4Addr, Ipv4Addr)>,
    /// Link-local IPv6 address (`fe80::/10`) on this interface.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// OS interface index (`if_nametoindex`).
    pub index: u32,
}

/// Discover local LAN interfaces suitable for mDNS reflection and collect all
/// local host IP addresses (for collision-safe self-hosted service rewriting).
///
/// - When `configured` (`mdns_interfaces`) is non-empty, selects matching UP
///   interfaces by name.
/// - When `configured` is empty, selects UP, non-loopback, non-point-to-point,
///   multicast-capable interfaces (excluding `exclude_dev`, e.g. the `yip` TUN
///   interface).
#[must_use]
pub fn discover_local_interfaces(
    configured: &[String],
    exclude_dev: Option<&str>,
) -> (Vec<LocalInterface>, Vec<IpAddr>) {
    let Ok(ifaces) = yip_io::local_interfaces() else {
        let host_ips = yip_io::local_interface_addrs().unwrap_or_default();
        return (Vec::new(), host_ips);
    };
    select_local_interfaces(ifaces, configured, exclude_dev)
}

fn select_local_interfaces(
    ifaces: Vec<yip_io::LocalInterfaceInfo>,
    configured: &[String],
    exclude_dev: Option<&str>,
) -> (Vec<LocalInterface>, Vec<IpAddr>) {
    let mut host_ips = Vec::new();
    let mut selected = Vec::new();

    for info in ifaces {
        for &ip in &info.all_addrs {
            if !host_ips.contains(&ip) {
                host_ips.push(ip);
            }
        }

        if !info.is_up {
            continue;
        }
        if exclude_dev.is_some_and(|dev| dev == info.name) {
            continue;
        }

        let include = if !configured.is_empty() {
            configured.iter().any(|wanted| wanted == &info.name)
        } else {
            !info.is_loopback && !info.is_point_to_point && info.supports_multicast
        };

        if include {
            selected.push(LocalInterface {
                name: info.name,
                ipv4: info.ipv4,
                ipv6_link_local: info.ipv6_link_local,
                index: info.index,
            });
        }
    }

    (selected, host_ips)
}

/// RFC 6762 §11 / Avahi #203 link-local & local-subnet source validator.
///
/// Accepts:
/// - IPv6 link-local unicast addresses (`fe80::/10`, `is_unicast_link_local()`)
///   ONLY when `SocketAddrV6::scope_id()` is non-zero AND matches one of the
///   bound LAN interfaces' `index` (preventing remote `fe80::` traffic arriving
///   on `yip0` or any non-configured interface from being treated as LAN).
/// - IPv4 addresses (including IPv4 link-local `169.254.0.0/16`, RFC 3927)
///   belonging to any bound interface's local IPv4 subnet
///   (`(src & netmask) == (iface_ip & netmask)` with non-zero netmask).
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) whose IPv4 address passes
///   the IPv4 subnet check above, AND for `::ffff:169.254.0.0/16` additionally
///   require a non-zero `scope_id` matching a bound interface.
///
/// Rejects remote/WAN IPv4 and IPv6 sources (e.g. `8.8.8.8`, `2001:db8::1`,
/// `fd00::1`) to block WAN amplification attacks (Avahi #203).
#[must_use]
pub fn is_valid_mdns_source(src: SocketAddr, ifaces: &[LocalInterface]) -> bool {
    match src {
        SocketAddr::V4(v4) => is_valid_mdns_ipv4_source(*v4.ip(), ifaces),
        SocketAddr::V6(v6) => {
            let ip = *v6.ip();
            if let Some(mapped) = ip.to_ipv4_mapped() {
                if mapped.is_link_local() {
                    let scope = v6.scope_id();
                    if scope == 0 {
                        return false;
                    }
                    return ifaces.iter().any(|iface| {
                        iface.index != 0
                            && iface.index == scope
                            && is_valid_mdns_ipv4_source(mapped, std::slice::from_ref(iface))
                    });
                }
                return is_valid_mdns_ipv4_source(mapped, ifaces);
            }
            if !ip.is_unicast_link_local() {
                return false;
            }
            let scope = v6.scope_id();
            scope != 0
                && ifaces
                    .iter()
                    .any(|iface| iface.index != 0 && iface.index == scope)
        }
    }
}

fn is_valid_mdns_ipv4_source(v4: Ipv4Addr, ifaces: &[LocalInterface]) -> bool {
    let src_bits = u32::from(v4);
    ifaces.iter().any(|iface| {
        iface.ipv4.is_some_and(|(iface_ip, mask)| {
            let mask_bits = u32::from(mask);
            mask_bits != 0 && (src_bits & mask_bits) == (u32::from(iface_ip) & mask_bits)
        })
    })
}

fn log_bind_error(family: &str, err: &io::Error) {
    if err.kind() == io::ErrorKind::AddrInUse {
        eprintln!(
            "yipd: warning: failed to bind mDNS {family} multicast socket on port {MDNS_PORT}: \
             address already in use (EADDRINUSE). If avahi-daemon is running with \
             `disallow-other-stacks=yes` in /etc/avahi/avahi-daemon.conf, set \
             `disallow-other-stacks=no` and restart avahi-daemon — or use yip's \
             unicast DNS-SD (`_services._dns-sd._udp.<mesh_domain>`) via the DNS stub \
             resolver with zero port-5353 conflicts."
        );
    } else {
        eprintln!(
            "yipd: warning: failed to bind mDNS {family} multicast socket on port {MDNS_PORT}: {err}"
        );
    }
}

/// Bind and configure the IPv4 mDNS multicast UDP socket (`224.0.0.251:5353`).
///
/// Socket hygiene:
/// - Linux (`#[cfg(target_os = "linux")]`): sets **`SO_REUSEADDR` ONLY** (never
///   `SO_REUSEPORT`, which causes Linux to load-balance unicast `QU` packets
///   across competing stacks and drop replies).
/// - macOS/BSD (`#[cfg(not(target_os = "linux"))]`): sets `SO_REUSEADDR` and
///   `SO_REUSEPORT`.
/// - Sets `IP_MULTICAST_LOOP = true`, `IP_MULTICAST_TTL = 255`, `IP_TTL = 255`,
///   and non-blocking mode.
/// - Fail-soft on `EADDRINUSE` or permission errors, logging an actionable
///   diagnostic and returning `None`.
#[must_use]
pub fn bind_mdns_ipv4(ifaces: &[LocalInterface]) -> Option<UdpSocket> {
    let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("yipd: warning: failed to create mDNS IPv4 socket: {e}");
            return None;
        }
    };

    if let Err(e) = sock.set_reuse_address(true) {
        eprintln!("yipd: warning: mDNS IPv4 SO_REUSEADDR failed: {e}");
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if let Err(e) = sock.set_reuse_port(true) {
            eprintln!("yipd: warning: mDNS IPv4 SO_REUSEPORT failed: {e}");
        }
    }

    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
    if let Err(e) = sock.bind(&bind_addr.into()) {
        log_bind_error("IPv4", &e);
        return None;
    }

    if let Err(e) = sock.set_multicast_loop_v4(true) {
        eprintln!("yipd: warning: mDNS IP_MULTICAST_LOOP failed: {e}");
    }
    if let Err(e) = sock.set_multicast_ttl_v4(255) {
        eprintln!("yipd: warning: mDNS IP_MULTICAST_TTL=255 failed: {e}");
    }
    if let Err(e) = sock.set_ttl(255) {
        eprintln!("yipd: warning: mDNS IP_TTL=255 failed: {e}");
    }
    if let Err(e) = sock.set_nonblocking(true) {
        eprintln!("yipd: warning: mDNS IPv4 set_nonblocking failed: {e}");
        return None;
    }

    let mut joined_any = false;
    for iface in ifaces {
        if let Some((ip, _)) = iface.ipv4 {
            if let Err(e) = sock.join_multicast_v4(&MDNS_IPV4_GROUP, &ip) {
                eprintln!(
                    "yipd: warning: mDNS IPv4 join_multicast_v4({MDNS_IPV4_GROUP}, {} on {}) failed: {e}",
                    ip, iface.name
                );
            } else {
                joined_any = true;
            }
        }
    }
    if !joined_any {
        if let Err(e) = sock.join_multicast_v4(&MDNS_IPV4_GROUP, &Ipv4Addr::UNSPECIFIED) {
            eprintln!("yipd: warning: mDNS IPv4 default join_multicast_v4 failed: {e}");
        }
    }

    Some(sock.into())
}

/// Bind and configure the IPv6 mDNS multicast UDP socket (`[ff02::fb]:5353`).
///
/// Socket hygiene:
/// - Sets `IPV6_V6ONLY = true` so IPv4 and IPv6 sockets bind cleanly together.
/// - Linux (`#[cfg(target_os = "linux")]`): sets **`SO_REUSEADDR` ONLY** (never
///   `SO_REUSEPORT`).
/// - macOS/BSD (`#[cfg(not(target_os = "linux"))]`): sets `SO_REUSEADDR` and
///   `SO_REUSEPORT`.
/// - Sets `IPV6_MULTICAST_LOOP = true`, `IPV6_MULTICAST_HOPS = 255`,
///   `IPV6_UNICAST_HOPS = 255`, and non-blocking mode.
/// - Fail-soft on `EADDRINUSE` or permission errors, logging an actionable
///   diagnostic and returning `None`.
#[must_use]
pub fn bind_mdns_ipv6(ifaces: &[LocalInterface]) -> Option<UdpSocket> {
    let sock = match Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("yipd: warning: failed to create mDNS IPv6 socket: {e}");
            return None;
        }
    };

    if let Err(e) = sock.set_only_v6(true) {
        eprintln!("yipd: warning: mDNS IPV6_V6ONLY failed: {e}");
    }
    if let Err(e) = sock.set_reuse_address(true) {
        eprintln!("yipd: warning: mDNS IPv6 SO_REUSEADDR failed: {e}");
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if let Err(e) = sock.set_reuse_port(true) {
            eprintln!("yipd: warning: mDNS IPv6 SO_REUSEPORT failed: {e}");
        }
    }

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0);
    if let Err(e) = sock.bind(&bind_addr.into()) {
        log_bind_error("IPv6", &e);
        return None;
    }

    if let Err(e) = sock.set_multicast_loop_v6(true) {
        eprintln!("yipd: warning: mDNS IPV6_MULTICAST_LOOP failed: {e}");
    }
    if let Err(e) = sock.set_multicast_hops_v6(255) {
        eprintln!("yipd: warning: mDNS IPV6_MULTICAST_HOPS=255 failed: {e}");
    }
    if let Err(e) = sock.set_unicast_hops_v6(255) {
        eprintln!("yipd: warning: mDNS IPV6_UNICAST_HOPS=255 failed: {e}");
    }
    if let Err(e) = sock.set_nonblocking(true) {
        eprintln!("yipd: warning: mDNS IPv6 set_nonblocking failed: {e}");
        return None;
    }

    let mut joined_any = false;
    for iface in ifaces {
        if iface.index > 0 {
            if let Err(e) = sock.join_multicast_v6(&MDNS_IPV6_GROUP, iface.index) {
                eprintln!(
                    "yipd: warning: mDNS IPv6 join_multicast_v6({MDNS_IPV6_GROUP}, ifindex={} on {}) failed: {e}",
                    iface.index, iface.name
                );
            } else {
                joined_any = true;
            }
        }
    }
    if !joined_any {
        if let Err(e) = sock.join_multicast_v6(&MDNS_IPV6_GROUP, 0) {
            eprintln!("yipd: warning: mDNS IPv6 default join_multicast_v6 failed: {e}");
        }
    }

    Some(sock.into())
}

/// Send an IPv4 mDNS multicast datagram out every bound interface with an IPv4
/// address (via `IP_MULTICAST_IF`), falling back to a single default `send_to`
/// only when no bound IPv4 interface is present.
pub fn send_multicast_v4(sock: &UdpSocket, wire: &[u8], bound_interfaces: &[LocalInterface]) {
    let dst = SocketAddrV4::new(MDNS_IPV4_GROUP, MDNS_PORT);
    let sock_ref = socket2::SockRef::from(sock);
    let mut sent_any = false;
    for iface in bound_interfaces {
        if let Some((iface_ipv4, _)) = iface.ipv4 {
            let _ = sock_ref.set_multicast_if_v4(&iface_ipv4);
            let _ = sock.send_to(wire, dst);
            sent_any = true;
        }
    }
    if !sent_any {
        let _ = sock.send_to(wire, dst);
    }
}

/// Send an IPv6 mDNS multicast datagram out every bound interface with a
/// non-zero interface index (via `IPV6_MULTICAST_IF` and scoped destination
/// `ff02::fb%ifindex`), falling back to a single default `send_to` only when no
/// bound IPv6 interface is present.
pub fn send_multicast_v6(sock: &UdpSocket, wire: &[u8], bound_interfaces: &[LocalInterface]) {
    let sock_ref = socket2::SockRef::from(sock);
    let mut sent_any = false;
    for iface in bound_interfaces {
        if iface.index != 0 {
            let _ = sock_ref.set_multicast_if_v6(iface.index);
            let dst = SocketAddrV6::new(MDNS_IPV6_GROUP, MDNS_PORT, 0, iface.index);
            let _ = sock.send_to(wire, dst);
            sent_any = true;
        }
    }
    if !sent_any {
        let dst = SocketAddrV6::new(MDNS_IPV6_GROUP, MDNS_PORT, 0, 0);
        let _ = sock.send_to(wire, dst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ifaces() -> Vec<LocalInterface> {
        vec![
            LocalInterface {
                name: "eth0".to_owned(),
                ipv4: Some((
                    Ipv4Addr::new(192, 168, 10, 5),
                    Ipv4Addr::new(255, 255, 255, 0),
                )),
                ipv6_link_local: Some("fe80::1".parse().unwrap()),
                index: 2,
            },
            LocalInterface {
                name: "wlan0".to_owned(),
                ipv4: Some((Ipv4Addr::new(10, 20, 0, 1), Ipv4Addr::new(255, 255, 0, 0))),
                ipv6_link_local: Some("fe80::2".parse().unwrap()),
                index: 3,
            },
        ]
    }

    #[test]
    fn valid_mdns_source_accepts_local_subnets_and_link_local_and_rejects_wan() {
        let ifaces = sample_ifaces();
        let v4 = |ip: Ipv4Addr| SocketAddr::V4(SocketAddrV4::new(ip, MDNS_PORT));
        let v6 = |ip: &str, scope: u32| {
            SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), MDNS_PORT, 0, scope))
        };

        // Allowed: local IPv4 subnets
        assert!(is_valid_mdns_source(
            v4(Ipv4Addr::new(192, 168, 10, 42)),
            &ifaces
        ));
        assert!(is_valid_mdns_source(
            v4(Ipv4Addr::new(10, 20, 99, 7)),
            &ifaces
        ));

        // IPv4 link-local (169.254.0.0/16) requires a bound interface on that subnet
        assert!(!is_valid_mdns_source(
            v4(Ipv4Addr::new(169, 254, 1, 2)),
            &[]
        ));
        let ll_iface = [LocalInterface {
            name: "eth1".to_owned(),
            ipv4: Some((Ipv4Addr::new(169, 254, 5, 1), Ipv4Addr::new(255, 255, 0, 0))),
            ipv6_link_local: None,
            index: 4,
        }];
        assert!(is_valid_mdns_source(
            v4(Ipv4Addr::new(169, 254, 1, 2)),
            &ll_iface
        ));

        // Allowed: IPv6 link-local (fe80::/10) ONLY with scope_id matching a bound interface
        assert!(is_valid_mdns_source(v6("fe80::1", 2), &ifaces));
        assert!(is_valid_mdns_source(v6("febf:1234::abcd", 3), &ifaces));

        // Rejected: IPv6 link-local with scope_id == 0, unbound interface, or empty ifaces
        assert!(!is_valid_mdns_source(v6("fe80::1", 0), &ifaces));
        assert!(!is_valid_mdns_source(v6("fe80::1", 99), &ifaces));
        assert!(!is_valid_mdns_source(v6("febf:1234::abcd", 2), &[]));

        // Allowed: IPv4-mapped IPv6 on local subnet
        assert!(is_valid_mdns_source(v6("::ffff:192.168.10.99", 0), &ifaces));

        // Rejected (Avahi #203 WAN amplification protection):
        assert!(!is_valid_mdns_source(
            v4(Ipv4Addr::new(8, 8, 8, 8)),
            &ifaces
        ));
        assert!(!is_valid_mdns_source(
            v4(Ipv4Addr::new(192, 168, 11, 5)),
            &ifaces
        ));
        assert!(!is_valid_mdns_source(v6("2001:db8::1", 2), &ifaces));
        assert!(!is_valid_mdns_source(v6("fd00::1", 2), &ifaces));
        assert!(!is_valid_mdns_source(v6("::ffff:8.8.8.8", 0), &ifaces));
    }

    #[test]
    fn mdns_ipv4_link_local_rejected_without_bound_link_local_interface_and_mapped_unscoped() {
        let ifaces = sample_ifaces();
        let v4 = |ip: Ipv4Addr| SocketAddr::V4(SocketAddrV4::new(ip, MDNS_PORT));
        let v6 = |ip: &str, scope: u32| {
            SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), MDNS_PORT, 0, scope))
        };

        // Rejected when no bound interface has a 169.254.0.0/16 address (or ifaces is empty).
        assert!(!is_valid_mdns_source(
            v4(Ipv4Addr::new(169, 254, 1, 2)),
            &[]
        ));
        assert!(!is_valid_mdns_source(
            v4(Ipv4Addr::new(169, 254, 1, 2)),
            &ifaces
        ));
        assert!(!is_valid_mdns_source(v6("::ffff:169.254.1.2", 0), &ifaces));
        assert!(!is_valid_mdns_source(v6("::ffff:169.254.1.2", 2), &ifaces));

        // Allowed only when a bound interface actually holds a 169.254.0.0/16 subnet,
        // and for IPv4-mapped IPv6 link-local only when scope_id also matches a bound interface.
        let mut ifaces_with_ll = ifaces;
        ifaces_with_ll.push(LocalInterface {
            name: "eth1".to_owned(),
            ipv4: Some((
                Ipv4Addr::new(169, 254, 10, 5),
                Ipv4Addr::new(255, 255, 0, 0),
            )),
            ipv6_link_local: None,
            index: 7,
        });
        assert!(is_valid_mdns_source(
            v4(Ipv4Addr::new(169, 254, 1, 2)),
            &ifaces_with_ll
        ));
        assert!(!is_valid_mdns_source(
            v6("::ffff:169.254.1.2", 0),
            &ifaces_with_ll
        ));
        assert!(!is_valid_mdns_source(
            v6("::ffff:169.254.1.2", 99),
            &ifaces_with_ll
        ));
        assert!(is_valid_mdns_source(
            v6("::ffff:169.254.1.2", 7),
            &ifaces_with_ll
        ));
    }

    #[test]
    fn discover_and_select_local_interfaces_filters_flags_excludes_and_dedups_ips() {
        // Real host enumeration must at least return loopback IP in host_ips.
        let (_, host_ips) = discover_local_interfaces(&[], Some("yip0"));
        assert!(host_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let mk = |name: &str, up: bool, lo: bool, p2p: bool, mc: bool, addrs: Vec<IpAddr>| {
            yip_io::LocalInterfaceInfo {
                name: name.to_owned(),
                index: 1,
                is_up: up,
                is_loopback: lo,
                is_point_to_point: p2p,
                supports_multicast: mc,
                ipv4: None,
                ipv6_link_local: None,
                all_addrs: addrs,
            }
        };
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let synthetic = vec![
            mk("eth0", true, false, false, true, vec![ip1, ip1]),
            mk("down0", false, false, false, true, vec![ip2]),
            mk(
                "lo",
                true,
                true,
                false,
                true,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ),
            mk("tun0", true, false, true, true, vec![]),
            mk("nomc0", true, false, false, false, vec![]),
            mk("yip0", true, false, false, true, vec![]),
        ];

        // Default auto-selection: only UP, non-excluded, non-loopback, non-p2p, multicast -> eth0.
        let (auto_sel, ips) = select_local_interfaces(synthetic.clone(), &[], Some("yip0"));
        assert_eq!(
            auto_sel.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["eth0"]
        );
        // Duplicate ip1 must appear only once in host_ips.
        assert_eq!(ips.iter().filter(|&&ip| ip == ip1).count(), 1);
        assert!(ips.contains(&ip2));

        // Explicit configured list selects matching UP interface (even loopback/p2p) while skipping down/excluded.
        let (cfg_sel, _) = select_local_interfaces(
            synthetic,
            &["lo".to_owned(), "down0".to_owned(), "yip0".to_owned()],
            Some("yip0"),
        );
        assert_eq!(
            cfg_sel.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["lo"]
        );
    }
}
