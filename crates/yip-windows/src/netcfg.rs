//! Windows interface address, MTU, and route configuration via `netsh`.
//!
//! Pure argument builders live outside `#[cfg(windows)]` so they are unit-tested
//! on every platform.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

/// Convert an IPv4 prefix length (`0..=32`) to a dotted subnet mask.
pub fn v4_mask(prefix: u8) -> Ipv4Addr {
    let bits = prefix.min(32);
    let mask = if bits == 0 {
        0u32
    } else {
        u32::MAX << (32 - u32::from(bits))
    };
    Ipv4Addr::from(mask)
}

/// Mask `ip` down to its network address for `prefix`.
pub fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let p = prefix.min(32);
            let mask = if p == 0 {
                0u32
            } else {
                u32::MAX << (32 - u32::from(p))
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let p = prefix.min(128);
            let mask = if p == 0 {
                0u128
            } else {
                u128::MAX << (128 - u32::from(p))
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// `netsh` arguments to set an interface's MTU for IPv4 or IPv6.
pub fn set_mtu_args(if_index: u32, mtu: u16, ipv6: bool) -> Vec<String> {
    let family = if ipv6 { "ipv6" } else { "ipv4" };
    vec![
        "interface".into(),
        family.into(),
        "set".into(),
        "subinterface".into(),
        if_index.to_string(),
        format!("mtu={mtu}"),
        "store=active".into(),
    ]
}

/// `netsh` arguments to assign an IPv4 or IPv6 address to `if_index`.
pub fn add_addr_args(if_index: u32, addr: IpAddr, prefix: u8) -> Vec<String> {
    match addr {
        IpAddr::V6(v6) => vec![
            "interface".into(),
            "ipv6".into(),
            "add".into(),
            "address".into(),
            format!("interface={if_index}"),
            format!("address={v6}/{}", prefix.min(128)),
            "store=active".into(),
        ],
        IpAddr::V4(v4) => vec![
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "address".into(),
            format!("name={if_index}"),
            "source=static".into(),
            format!("address={v4}"),
            format!("mask={}", v4_mask(prefix)),
            "store=active".into(),
        ],
    }
}

/// `netsh` arguments to add a route for `net/prefix` over `if_index`.
pub fn add_route_args(if_index: u32, net: IpAddr, prefix: u8) -> Vec<String> {
    let family = if net.is_ipv6() { "ipv6" } else { "ipv4" };
    let masked = mask_ip(net, prefix);
    let max_p = if net.is_ipv6() { 128 } else { 32 };
    vec![
        "interface".into(),
        family.into(),
        "add".into(),
        "route".into(),
        format!("prefix={masked}/{}", prefix.min(max_p)),
        format!("interface={if_index}"),
        "store=active".into(),
    ]
}

/// `netsh` arguments to delete a route for `net/prefix` over `if_index`.
pub fn delete_route_args(if_index: u32, net: IpAddr, prefix: u8) -> Vec<String> {
    let family = if net.is_ipv6() { "ipv6" } else { "ipv4" };
    let masked = mask_ip(net, prefix);
    let max_p = if net.is_ipv6() { 128 } else { 32 };
    vec![
        "interface".into(),
        family.into(),
        "delete".into(),
        "route".into(),
        format!("prefix={masked}/{}", prefix.min(max_p)),
        format!("interface={if_index}"),
        "store=active".into(),
    ]
}

#[cfg(windows)]
fn netsh_path() -> io::Result<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buf = [0u16; 260];
    // SAFETY: `buf` is a live writable UTF-16 buffer of `buf.len()` code units.
    let n =
        unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(260)) };
    if n == 0 || usize::try_from(n).unwrap_or(usize::MAX) >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    let dir = OsString::from_wide(&buf[..n as usize]);
    Ok(std::path::PathBuf::from(dir).join("netsh.exe"))
}

#[cfg(not(windows))]
fn netsh_path() -> io::Result<std::path::PathBuf> {
    Ok(std::path::PathBuf::from("netsh"))
}

fn run_netsh(args: &[String]) -> io::Result<()> {
    let exe = netsh_path()?;
    let out = Command::new(&exe).args(args).output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(io::Error::other(format!(
        "netsh {} failed ({}): {detail}",
        args.join(" "),
        out.status
    )))
}

/// Assign MTU, mesh IPv6 `/128`, optional mesh IPv4, and static/mesh routes
/// to Wintun adapter `if_index`. Primary address assignment failures are
/// returned; non-fatal MTU or duplicate-route warnings are logged.
pub fn configure_adapter(
    if_index: u32,
    mtu: u16,
    v6: Ipv6Addr,
    v4: Option<(Ipv4Addr, u8)>,
    routes: &[(IpAddr, u8)],
) -> io::Result<()> {
    for ipv6 in [true, false] {
        if let Err(e) = run_netsh(&set_mtu_args(if_index, mtu, ipv6)) {
            eprintln!("yipd: warning: {e}");
        }
    }
    run_netsh(&add_addr_args(if_index, IpAddr::V6(v6), 128))?;
    if let Some((ip, pfx)) = v4 {
        run_netsh(&add_addr_args(if_index, IpAddr::V4(ip), pfx))?;
    }
    for &(net, pfx) in routes {
        if let Err(e) = run_netsh(&add_route_args(if_index, net, pfx)) {
            eprintln!("yipd: warning: {e}");
        }
    }
    Ok(())
}

/// Add a single route over `if_index`.
pub fn install_route(if_index: u32, net: IpAddr, prefix: u8) -> io::Result<()> {
    run_netsh(&add_route_args(if_index, net, prefix))
}

/// Remove a single route over `if_index`.
pub fn remove_route(if_index: u32, net: IpAddr, prefix: u8) -> io::Result<()> {
    run_netsh(&delete_route_args(if_index, net, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_mask_computes_expected_netmasks() {
        assert_eq!(v4_mask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(v4_mask(8), Ipv4Addr::new(255, 0, 0, 0));
        assert_eq!(v4_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(v4_mask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(v4_mask(99), Ipv4Addr::new(255, 255, 255, 255));
    }

    #[test]
    fn netsh_arg_builders_format_valid_commands() {
        assert_eq!(
            set_mtu_args(7, 1420, true),
            vec![
                "interface",
                "ipv6",
                "set",
                "subinterface",
                "7",
                "mtu=1420",
                "store=active"
            ]
        );
        assert_eq!(
            add_addr_args(7, "fd00::1".parse().unwrap(), 128),
            vec![
                "interface",
                "ipv6",
                "add",
                "address",
                "interface=7",
                "address=fd00::1/128",
                "store=active"
            ]
        );
        assert_eq!(
            add_addr_args(7, "10.42.0.1".parse().unwrap(), 24),
            vec![
                "interface",
                "ipv4",
                "set",
                "address",
                "name=7",
                "source=static",
                "address=10.42.0.1",
                "mask=255.255.255.0",
                "store=active"
            ]
        );
        assert_eq!(
            add_route_args(7, "10.42.0.5".parse().unwrap(), 24),
            vec![
                "interface",
                "ipv4",
                "add",
                "route",
                "prefix=10.42.0.0/24",
                "interface=7",
                "store=active"
            ]
        );
        assert_eq!(
            delete_route_args(7, "fd00::1234".parse().unwrap(), 8),
            vec![
                "interface",
                "ipv6",
                "delete",
                "route",
                "prefix=fd00::/8",
                "interface=7",
                "store=active"
            ]
        );
    }
}
