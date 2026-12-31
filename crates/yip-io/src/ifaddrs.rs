//! The host's interface addresses (#467), so `yipd` (which is
//! `#![forbid(unsafe_code)]`) can tell whether an address is its own when it
//! is bound to a wildcard address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Metadata for a host network interface, enumerated via `getifaddrs(3)` so
/// `#![forbid(unsafe_code)]` crates like `yipd` can bind mDNS sockets and
/// validate link-local / subnet sources safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterfaceInfo {
    /// OS interface name (e.g. `"eth0"`, `"wlan0"`).
    pub name: String,
    /// OS interface index (`if_nametoindex`), or `0` if unavailable.
    pub index: u32,
    /// `IFF_UP` flag is set.
    pub is_up: bool,
    /// `IFF_LOOPBACK` flag is set.
    pub is_loopback: bool,
    /// `IFF_POINTOPOINT` flag is set (e.g. TUN/VPN interfaces).
    pub is_point_to_point: bool,
    /// `IFF_MULTICAST` flag is set.
    pub supports_multicast: bool,
    /// Primary IPv4 address and netmask assigned to this interface, if any.
    pub ipv4: Option<(Ipv4Addr, Ipv4Addr)>,
    /// Link-local IPv6 address (`fe80::/10`) assigned to this interface, if any.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// All IPv4 and IPv6 addresses assigned to this interface.
    pub all_addrs: Vec<IpAddr>,
}

/// Enumerate the host's network interfaces with their flags, indices, IPv4
/// addresses/netmasks, and IPv6 link-local addresses.
///
/// # Errors
///
/// Returns the error from `getifaddrs`, or [`io::ErrorKind::Unsupported`] off Unix.
pub fn local_interfaces() -> io::Result<Vec<LocalInterfaceInfo>> {
    #[cfg(unix)]
    {
        getifaddrs_interfaces()
    }
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "listing interfaces is only supported on Unix",
        ))
    }
}

/// Every IPv4 and IPv6 address on the host's interfaces (loopback included,
/// down interfaces included, duplicates kept), in the order the system lists
/// them. IPv6 scope ids are dropped.
///
/// # Errors
///
/// The error from `getifaddrs`, or [`io::ErrorKind::Unsupported`] off Unix.
pub fn local_interface_addrs() -> io::Result<Vec<IpAddr>> {
    #[cfg(unix)]
    {
        getifaddrs_ips(None)
    }
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "listing interface addresses is only supported on Unix",
        ))
    }
}

/// The IPv4 and IPv6 addresses on interface `name`, in the order the system
/// lists them (scope ids dropped); empty if it has none or does not exist.
///
/// # Errors
///
/// The error from `getifaddrs`, or [`io::ErrorKind::Unsupported`] off Unix.
pub fn interface_addrs(name: &str) -> io::Result<Vec<IpAddr>> {
    #[cfg(unix)]
    {
        getifaddrs_ips(Some(name))
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "listing interface addresses is only supported on Unix",
        ))
    }
}

/// Every address `getifaddrs` lists, or those of interface `only`.
#[cfg(unix)]
fn apply_ifaddr_entry(
    out: &mut Vec<LocalInterfaceInfo>,
    by_name: &mut std::collections::HashMap<String, usize>,
    name: String,
    if_index: u32,
    flags: libc::c_uint,
    addr: Option<IpAddr>,
    netmask: Option<IpAddr>,
) {
    let idx = *by_name.entry(name.clone()).or_insert_with(|| {
        let pos = out.len();
        out.push(LocalInterfaceInfo {
            name,
            index: if_index,
            is_up: (flags & (libc::IFF_UP as libc::c_uint)) != 0,
            is_loopback: (flags & (libc::IFF_LOOPBACK as libc::c_uint)) != 0,
            is_point_to_point: (flags & (libc::IFF_POINTOPOINT as libc::c_uint)) != 0,
            supports_multicast: (flags & (libc::IFF_MULTICAST as libc::c_uint)) != 0,
            ipv4: None,
            ipv6_link_local: None,
            all_addrs: Vec::new(),
        });
        pos
    });

    let entry = &mut out[idx];
    if let Some(ip) = addr {
        if !entry.all_addrs.contains(&ip) {
            entry.all_addrs.push(ip);
        }
        match ip {
            IpAddr::V4(v4) => {
                if entry.ipv4.is_none() {
                    let mask = match netmask {
                        Some(IpAddr::V4(m)) => m,
                        _ => Ipv4Addr::new(255, 255, 255, 255),
                    };
                    entry.ipv4 = Some((v4, mask));
                }
            }
            IpAddr::V6(v6) => {
                if entry.ipv6_link_local.is_none() && v6.is_unicast_link_local() {
                    entry.ipv6_link_local = Some(v6);
                }
            }
        }
    }
}

#[cfg(unix)]
fn getifaddrs_interfaces() -> io::Result<Vec<LocalInterfaceInfo>> {
    use std::collections::HashMap;
    use std::ffi::CStr;

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; on success it holds a list
    // that is freed below before returning.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if head.is_null() {
        return Ok(Vec::new());
    }

    let mut out: Vec<LocalInterfaceInfo> = Vec::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut cur = head;

    while !cur.is_null() {
        // SAFETY: `cur` is a valid non-null node in the list returned by
        // `getifaddrs`; the list is not freed until after this loop.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a non-null NUL-terminated interface name
        // owned by the `getifaddrs` list, valid until `freeifaddrs`.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        if name.is_empty() {
            continue;
        }

        let if_index = if by_name.contains_key(&name) {
            0
        } else {
            // SAFETY: `ifa_name` is a valid NUL-terminated C string.
            unsafe { libc::if_nametoindex(ifa.ifa_name) }
        };

        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            name,
            if_index,
            ifa.ifa_flags,
            sockaddr_ip(ifa.ifa_addr),
            sockaddr_ip(ifa.ifa_netmask),
        );
    }

    // SAFETY: `head` is the non-null list returned by `getifaddrs`, freed once
    // here; nothing borrowed from it escapes.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

#[cfg(unix)]
fn getifaddrs_ips(only: Option<&str>) -> io::Result<Vec<IpAddr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; on success it holds a list
    // that is freed below.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if head.is_null() {
        // No interfaces: an empty list, nothing to free.
        return Ok(Vec::new());
    }
    // Nothing between here and `freeifaddrs` returns early or unwinds
    // (`sockaddr_ip` does not panic; a failed allocation aborts), so the list
    // is freed on every path.
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node of the list, which is not freed
        // until after the loop; the reference does not outlive this pass.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if let Some(name) = only {
            // SAFETY: a node's `ifa_name` is null or a NUL-terminated string
            // in the list, which outlives this pass.
            let this = (!ifa.ifa_name.is_null())
                .then(|| unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) });
            if this.is_none_or(|n| n.to_bytes() != name.as_bytes()) {
                continue;
            }
        }
        if let Some(ip) = sockaddr_ip(ifa.ifa_addr) {
            out.push(ip);
        }
    }
    // SAFETY: `head` is the non-null list `getifaddrs` returned, freed once,
    // here; nothing borrowed from it is used after this.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// The IP in an interface's `ifa_addr`: `None` when it is null or of another
/// family than IPv4 or IPv6 (a link-layer address, say).
#[cfg(unix)]
pub(crate) fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: a non-null `ifa_addr` points at a sockaddr that starts with its
    // family; `read_unaligned` reads just that field. (The BSDs' `sa_len` is
    // not consulted: the family alone fixes the length of an AF_INET or
    // AF_INET6 address, and the kernel always fills it whole.)
    let family_ptr = unsafe { &raw const (*sa).sa_family };
    // SAFETY: `family_ptr` points at the readable family field; `read_unaligned`
    // needs no alignment.
    let family = i32::from(unsafe { std::ptr::read_unaligned(family_ptr) });
    let len = match family {
        libc::AF_INET => std::mem::size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => std::mem::size_of::<libc::sockaddr_in6>(),
        _ => return None,
    };
    // SAFETY: zeroed `sockaddr_storage` is a valid value (plain integers).
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    // SAFETY: the family says `sa` is a whole `sockaddr_in` or `sockaddr_in6`,
    // `len` bytes, all readable; `storage` is larger than either and does
    // not overlap it.
    unsafe {
        std::ptr::copy_nonoverlapping(
            sa.cast::<u8>(),
            std::ptr::from_mut(&mut storage).cast::<u8>(),
            len,
        );
    }
    let len = libc::socklen_t::try_from(len).ok()?;
    crate::addr::sockaddr_to_std(&storage, len)
        .ok()
        .map(|a| a.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_interface_lists_only_its_own() {
        let lo = if cfg!(target_os = "linux") {
            "lo"
        } else {
            "lo0"
        };
        let addrs = interface_addrs(lo).unwrap();
        assert!(addrs.contains(&IpAddr::from([127, 0, 0, 1])), "{addrs:?}");
        // Loopback, and the BSDs' `fe80::1` on `lo0`: nothing of another
        // interface.
        let own = |a: &IpAddr| {
            a.is_loopback() || matches!(a, IpAddr::V6(v6) if v6.segments()[0] == 0xfe80)
        };
        assert!(addrs.iter().all(own), "{addrs:?}");
        assert!(interface_addrs("yip-no-such-if").unwrap().is_empty());
    }

    #[test]
    fn the_list_has_loopback() {
        let addrs = local_interface_addrs().unwrap();
        assert!(addrs.contains(&IpAddr::from([127, 0, 0, 1])), "{addrs:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_list_has_loopback_and_every_ipv6_address_the_kernel_lists() {
        let v6_of = |addrs: &[IpAddr]| {
            let mut v: Vec<IpAddr> = addrs.iter().copied().filter(IpAddr::is_ipv6).collect();
            v.sort();
            v.dedup();
            v
        };
        // /proc/net/if_inet6 lists the IPv6 addresses (none with IPv6 off).
        let kernel_v6 = || {
            let mut v: Vec<IpAddr> = std::fs::read_to_string("/proc/net/if_inet6")
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(|hex| IpAddr::from(u128::from_str_radix(hex, 16).unwrap().to_be_bytes()))
                .collect();
            v.sort();
            v.dedup();
            v
        };
        // Addresses can change between the two reads (SLAAC, DHCPv6,
        // privacy addresses): one retry.
        let mut addrs = local_interface_addrs().unwrap();
        let mut want = kernel_v6();
        if v6_of(&addrs) != want {
            addrs = local_interface_addrs().unwrap();
            want = kernel_v6();
        }
        assert!(
            addrs.contains(&IpAddr::from([127, 0, 0, 1])),
            "no 127.0.0.1 in {addrs:?}"
        );
        assert_eq!(v6_of(&addrs), want);
    }

    #[cfg(unix)]
    #[test]
    fn local_interfaces_lists_loopback_with_ipv4_and_flags() {
        let ifaces = local_interfaces().expect("local_interfaces succeeds on Unix");
        assert!(!ifaces.is_empty(), "expected at least one interface");
        let lo = ifaces
            .iter()
            .find(|i| i.is_loopback)
            .expect("expected loopback interface");
        assert!(lo.is_up, "loopback should be up");
        assert!(
            !lo.is_point_to_point,
            "loopback should not be point-to-point"
        );
        assert!(
            lo.all_addrs.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "loopback should include 127.0.0.1: {lo:?}"
        );
        #[cfg(target_os = "openbsd")]
        assert_eq!(lo.ipv4, Some((Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST)));
        #[cfg(not(target_os = "openbsd"))]
        assert_eq!(
            lo.ipv4,
            Some((Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)))
        );
    }

    #[cfg(unix)]
    #[test]
    fn apply_ifaddr_entry_parses_flags_dedups_addrs_and_tracks_v4_v6() {
        use std::collections::HashMap;

        let mut out = Vec::new();
        let mut by_name = HashMap::new();

        // 1. Each flag bit tested individually with all others cleared (kills &, |, ^, != mutations).
        let up = libc::IFF_UP as libc::c_uint;
        let lo = libc::IFF_LOOPBACK as libc::c_uint;
        let p2p = libc::IFF_POINTOPOINT as libc::c_uint;
        let mc = libc::IFF_MULTICAST as libc::c_uint;

        apply_ifaddr_entry(&mut out, &mut by_name, "none".into(), 1, 0, None, None);
        apply_ifaddr_entry(&mut out, &mut by_name, "up".into(), 2, up, None, None);
        apply_ifaddr_entry(&mut out, &mut by_name, "lo".into(), 3, lo, None, None);
        apply_ifaddr_entry(&mut out, &mut by_name, "p2p".into(), 4, p2p, None, None);
        apply_ifaddr_entry(&mut out, &mut by_name, "mc".into(), 5, mc, None, None);

        assert!(
            !out[0].is_up
                && !out[0].is_loopback
                && !out[0].is_point_to_point
                && !out[0].supports_multicast
        );
        assert!(
            out[1].is_up
                && !out[1].is_loopback
                && !out[1].is_point_to_point
                && !out[1].supports_multicast
        );
        assert!(
            !out[2].is_up
                && out[2].is_loopback
                && !out[2].is_point_to_point
                && !out[2].supports_multicast
        );
        assert!(
            !out[3].is_up
                && !out[3].is_loopback
                && out[3].is_point_to_point
                && !out[3].supports_multicast
        );
        assert!(
            !out[4].is_up
                && !out[4].is_loopback
                && !out[4].is_point_to_point
                && out[4].supports_multicast
        );

        // 2. IPv4 with explicit netmask, duplicate IP deduplication, and IPv6 link-local vs global.
        let v4_a = Ipv4Addr::new(192, 168, 1, 10);
        let mask_a = Ipv4Addr::new(255, 255, 255, 0);
        let v6_global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let v6_ll1 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let v6_ll2 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            "eth0".into(),
            6,
            up | mc,
            Some(IpAddr::V4(v4_a)),
            Some(IpAddr::V4(mask_a)),
        );
        // Duplicate IPv4 must not duplicate in all_addrs.
        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            "eth0".into(),
            6,
            up | mc,
            Some(IpAddr::V4(v4_a)),
            Some(IpAddr::V4(mask_a)),
        );
        // Global IPv6 must NOT populate ipv6_link_local.
        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            "eth0".into(),
            6,
            up | mc,
            Some(IpAddr::V6(v6_global)),
            None,
        );
        assert_eq!(out[5].ipv6_link_local, None);
        // First link-local IPv6 populates ipv6_link_local.
        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            "eth0".into(),
            6,
            up | mc,
            Some(IpAddr::V6(v6_ll1)),
            None,
        );
        // Second link-local IPv6 must NOT overwrite the first.
        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            "eth0".into(),
            6,
            up | mc,
            Some(IpAddr::V6(v6_ll2)),
            None,
        );

        let eth0 = &out[5];
        assert_eq!(eth0.ipv4, Some((v4_a, mask_a)));
        assert_eq!(eth0.ipv6_link_local, Some(v6_ll1));
        assert_eq!(
            eth0.all_addrs,
            vec![
                IpAddr::V4(v4_a),
                IpAddr::V6(v6_global),
                IpAddr::V6(v6_ll1),
                IpAddr::V6(v6_ll2),
            ]
        );

        // 3. IPv4 with missing netmask defaults to /32 (255.255.255.255).
        apply_ifaddr_entry(
            &mut out,
            &mut by_name,
            "tun0".into(),
            7,
            up | p2p,
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))),
            None,
        );
        assert_eq!(
            out[6].ipv4,
            Some((
                Ipv4Addr::new(100, 64, 0, 1),
                Ipv4Addr::new(255, 255, 255, 255)
            ))
        );
    }
}
