//! The host's interface addresses (#467), so `yipd` (which is
//! `#![forbid(unsafe_code)]`) can tell whether an address is its own when it
//! is bound to a wildcard address.

use std::io;
use std::net::IpAddr;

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
}
