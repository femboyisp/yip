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
        getifaddrs_ips()
    }
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "listing interface addresses is only supported on Unix",
        ))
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

        let flags = ifa.ifa_flags;
        let idx = *by_name.entry(name.clone()).or_insert_with(|| {
            // SAFETY: `ifa_name` is a valid NUL-terminated C string.
            let if_index = unsafe { libc::if_nametoindex(ifa.ifa_name) };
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
        if let Some(ip) = sockaddr_ip(ifa.ifa_addr) {
            if !entry.all_addrs.contains(&ip) {
                entry.all_addrs.push(ip);
            }
            match ip {
                IpAddr::V4(v4) => {
                    if entry.ipv4.is_none() {
                        let mask = match sockaddr_ip(ifa.ifa_netmask) {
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

    // SAFETY: `head` is the non-null list returned by `getifaddrs`, freed once
    // here; nothing borrowed from it escapes.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

#[cfg(unix)]
fn getifaddrs_ips() -> io::Result<Vec<IpAddr>> {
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
}
