//! Whose address is it, for limits on connections from strangers.

use std::net::{IpAddr, Ipv6Addr};

/// The addresses one host may well hold: an IPv4 address alone, or an IPv6
/// address's whole /64.
pub(crate) fn net_group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_64_is_one_group_and_an_ipv4_address_another() {
        let g = |s: &str| net_group(s.parse().unwrap());
        assert_eq!(g("2001:db8:0:1::5"), g("2001:db8:0:1:ffff::9"));
        assert_ne!(g("2001:db8:0:1::5"), g("2001:db8:0:2::5"));
        assert_ne!(g("192.0.2.1"), g("192.0.2.2"));
        assert_eq!(g("::ffff:192.0.2.1"), g("192.0.2.1"));
        assert_ne!(g("::ffff:192.0.2.1"), g("::ffff:192.0.2.2"));
    }
}
