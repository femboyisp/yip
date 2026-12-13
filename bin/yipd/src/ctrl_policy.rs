//! What a node accepts from `yip-ctrl` (#370).
//!
//! The controller is a convenience, not an authority: a compromised or
//! impersonated controller must not be able to steer this node's traffic.
//! Every route it hands out passes these checks before it reaches the route
//! table or the kernel:
//!
//! - `0.0.0.0/0` and `::/0` only with `control_allow_exit=true`;
//! - never a prefix that covers this node's own overlay address;
//! - in a CA-backed mesh, only what the peer's CA certificate grants (its
//!   address and advertised IPv4 routes; IPv6 limited to ULA host routes);
//! - otherwise, only prefixes inside this node's mesh pool (its leased
//!   `ip/prefix`), a ULA `/128`, or `control_accept_routes=`, unless
//!   `control_allow_exit=true`: so a default route split into halves
//!   (`0.0.0.0/1` + `128.0.0.0/1`, `::/1`), or a prefix over the host's LAN,
//!   is refused like `/0`; and never a prefix overlapping one another peer
//!   already holds.

use std::net::{Ipv4Addr, Ipv6Addr};

pub type V4 = (Ipv4Addr, u8);
pub type V6 = (Ipv6Addr, u8);

/// The node-wide limits on controller routes.
#[derive(Clone, Debug, Default)]
pub struct RouteLimits {
    /// Accept default routes (exit nodes).
    pub allow_exit: bool,
    /// This node's overlay IPv4 address.
    pub own_v4: Option<Ipv4Addr>,
    /// This node's overlay IPv6 addresses.
    pub own_v6: Vec<Ipv6Addr>,
    /// The mesh's IPv4 pool, as leased to this node (`10.42.0.5/16` gives
    /// `10.42.0.0/16`).
    pub pool_v4: Option<V4>,
    /// Further prefixes the operator accepts from the controller
    /// (`control_accept_routes=`).
    pub accept_v4: Vec<V4>,
    pub accept_v6: Vec<V6>,
}

impl RouteLimits {
    fn in_scope_v4(&self, net: V4) -> bool {
        self.allow_exit
            || self.pool_v4.is_some_and(|p| v4_covers(p, net))
            || self.accept_v4.iter().any(|&a| v4_covers(a, net))
    }

    fn in_scope_v6(&self, net: V6) -> bool {
        const ULA: V6 = (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);
        self.allow_exit
            || (net.1 == 128 && v6_covers(ULA, net))
            || self.accept_v6.iter().any(|&a| v6_covers(a, net))
    }
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> u32 {
    match prefix.min(32) {
        0 => 0,
        p => u32::from(ip) & (u32::MAX << (32 - p)),
    }
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> u128 {
    match prefix.min(128) {
        0 => 0,
        p => u128::from(ip) & (u128::MAX << (128 - p)),
    }
}

/// Whether `outer` contains all of `inner`.
pub fn v4_covers(outer: V4, inner: V4) -> bool {
    outer.1 <= inner.1 && mask_v4(outer.0, outer.1) == mask_v4(inner.0, outer.1)
}

/// Whether `outer` contains all of `inner`.
pub fn v6_covers(outer: V6, inner: V6) -> bool {
    outer.1 <= inner.1 && mask_v6(outer.0, outer.1) == mask_v6(inner.0, outer.1)
}

/// Whether two prefixes share any address.
pub fn v4_overlaps(a: V4, b: V4) -> bool {
    v4_covers(a, b) || v4_covers(b, a)
}

/// Whether two prefixes share any address.
pub fn v6_overlaps(a: V6, b: V6) -> bool {
    v6_covers(a, b) || v6_covers(b, a)
}

/// The IPv4 prefixes a CA certificate lets its holder claim: its address
/// as a host route, and its advertised routes.
pub fn cert_grants_v4(cert: &yip_membership::Cert) -> Vec<V4> {
    let mut out = Vec::new();
    if let Some((ip, _)) = cert.node_ipv4() {
        out.push((ip, 32));
    }
    out.extend(cert.advertised_routes_v4());
    out
}

/// Keeps the IPv4 prefixes a peer may claim; returns the kept prefixes and
/// why each other one was dropped.
///
/// `granted` is the peer's certificate grant in a CA-backed mesh (`None`
/// otherwise); `held` is every prefix other peers (and static config) hold,
/// checked for overlap only when there is no certificate.
pub fn filter_v4(
    claimed: &[V4],
    granted: Option<&[V4]>,
    held: &[V4],
    limits: &RouteLimits,
) -> (Vec<V4>, Vec<String>) {
    let mut kept: Vec<V4> = Vec::new();
    let mut dropped = Vec::new();
    for &r in claimed {
        let net = (Ipv4Addr::from(mask_v4(r.0, r.1)), r.1);
        if kept.contains(&net) {
            continue;
        }
        let why = if net.1 == 0 && !limits.allow_exit {
            Some("a default route needs control_allow_exit=true")
        } else if net.1 != 0 && limits.own_v4.is_some_and(|own| v4_covers(net, (own, 32))) {
            Some("it covers this node's own address")
        } else if let Some(g) = granted {
            (!g.iter().any(|&a| v4_covers(a, net)))
                .then_some("the peer's CA certificate does not grant it")
        } else if !limits.in_scope_v4(net) {
            Some("it is outside the mesh pool; list it in control_accept_routes or set control_allow_exit=true")
        } else if net.1 != 0 && held.iter().any(|&h| h.1 != 0 && v4_overlaps(h, net)) {
            Some("it overlaps another peer's prefix")
        } else {
            None
        };
        match why {
            Some(w) => dropped.push(format!("{}/{}: {w}", net.0, net.1)),
            None => kept.push(net),
        }
    }
    (kept, dropped)
}

/// IPv6 counterpart of [`filter_v4`]. Certificates grant no IPv6 prefixes,
/// so in a CA-backed mesh (`ca_mesh`) only ULA host routes (`fc00::/7`,
/// `/128`) are accepted, still checked for overlap.
pub fn filter_v6(
    claimed: &[V6],
    ca_mesh: bool,
    held: &[V6],
    limits: &RouteLimits,
) -> (Vec<V6>, Vec<String>) {
    const ULA: V6 = (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);
    let mut kept: Vec<V6> = Vec::new();
    let mut dropped = Vec::new();
    for &r in claimed {
        let net = (Ipv6Addr::from(mask_v6(r.0, r.1)), r.1);
        if kept.contains(&net) {
            continue;
        }
        let why = if net.1 == 0 && !limits.allow_exit {
            Some("a default route needs control_allow_exit=true")
        } else if net.1 != 0 && limits.own_v6.iter().any(|&own| v6_covers(net, (own, 128))) {
            Some("it covers this node's own address")
        } else if ca_mesh && !(net.1 == 128 && v6_covers(ULA, net)) {
            Some("a CA-backed mesh accepts only ULA /128 addresses over IPv6")
        } else if !ca_mesh && !limits.in_scope_v6(net) {
            Some("only ULA /128 addresses are accepted over IPv6; list it in control_accept_routes or set control_allow_exit=true")
        } else if net.1 != 0 && held.iter().any(|&h| h.1 != 0 && v6_overlaps(h, net)) {
            Some("it overlaps another peer's prefix")
        } else {
            None
        };
        match why {
            Some(w) => dropped.push(format!("{}/{}: {w}", net.0, net.1)),
            None => kept.push(net),
        }
    }
    (kept, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> V4 {
        let (ip, p) = s.split_once('/').unwrap();
        (ip.parse().unwrap(), p.parse().unwrap())
    }

    fn v6(s: &str) -> V6 {
        let (ip, p) = s.split_once('/').unwrap();
        (ip.parse().unwrap(), p.parse().unwrap())
    }

    fn limits(own: &str) -> RouteLimits {
        RouteLimits {
            allow_exit: false,
            own_v4: Some(own.parse().unwrap()),
            own_v6: vec!["fd00::1".parse().unwrap()],
            pool_v4: None,
            // Most tests here are about other rules: accept everything
            // except a default route.
            accept_v4: vec![v4("0.0.0.0/1"), v4("128.0.0.0/1")],
            accept_v6: vec![v6("::/1"), v6("8000::/1")],
        }
    }

    #[test]
    fn without_a_ca_routes_stay_inside_the_pool_or_the_accept_list() {
        let mut l = RouteLimits {
            own_v4: Some("10.42.0.5".parse().unwrap()),
            own_v6: vec!["fd00::1".parse().unwrap()],
            pool_v4: Some(v4("10.42.0.0/16")),
            ..Default::default()
        };
        // A default route split into halves (or quarters) is refused like /0.
        let split = [
            v4("0.0.0.0/1"),
            v4("128.0.0.0/1"),
            v4("64.0.0.0/2"),
            v4("192.168.1.0/24"),
        ];
        let (kept, dropped) = filter_v4(&split, None, &[], &l);
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(dropped.len(), 4);
        let (kept, _) = filter_v4(&[v4("10.42.7.0/24"), v4("10.42.0.9/32")], None, &[], &l);
        assert_eq!(kept, vec![v4("10.42.7.0/24"), v4("10.42.0.9/32")]);

        let (kept, dropped) = filter_v6(
            &[
                v6("::/1"),
                v6("2000::/3"),
                v6("fd12::/64"),
                v6("fd12::5/128"),
            ],
            false,
            &[],
            &l,
        );
        assert_eq!(kept, vec![v6("fd12::5/128")]);
        assert_eq!(dropped.len(), 3);

        // The operator can widen it.
        l.accept_v4 = vec![v4("192.168.0.0/16")];
        l.accept_v6 = vec![v6("fd12::/48")];
        let (kept, _) = filter_v4(&split, None, &[], &l);
        assert_eq!(kept, vec![v4("192.168.1.0/24")]);
        let (kept, _) = filter_v6(&[v6("fd12::/64"), v6("::/1")], false, &[], &l);
        assert_eq!(kept, vec![v6("fd12::/64")]);

        // allow_exit lifts the scope (still not over the node's own address).
        l.allow_exit = true;
        let (kept, _) = filter_v4(&split, None, &[], &l);
        assert_eq!(
            kept,
            vec![v4("128.0.0.0/1"), v4("64.0.0.0/2"), v4("192.168.1.0/24")]
        );
    }

    #[test]
    fn masks_clamp_out_of_range_prefixes() {
        let ip: Ipv4Addr = "10.1.2.3".parse().unwrap();
        assert_eq!(mask_v4(ip, 32), u32::from(ip));
        assert_eq!(mask_v4(ip, 40), u32::from(ip));
        assert_eq!(mask_v4(ip, 8), 0x0a00_0000);
        assert_eq!(mask_v4(ip, 0), 0);
        let ip6: Ipv6Addr = "fd00::1".parse().unwrap();
        assert_eq!(mask_v6(ip6, 128), u128::from(ip6));
        assert_eq!(mask_v6(ip6, 200), u128::from(ip6));
        assert_eq!(mask_v6(ip6, 8), 0xfd << 120);
        assert_eq!(mask_v6(ip6, 0), 0);
    }

    #[test]
    fn covers_and_overlaps_at_the_boundaries() {
        assert!(v4_covers(v4("10.0.0.0/8"), v4("10.255.255.255/32")));
        assert!(!v4_covers(v4("10.0.0.0/8"), v4("11.0.0.0/32")));
        assert!(v4_covers(v4("10.0.0.0/31"), v4("10.0.0.1/32")));
        assert!(!v4_covers(v4("10.0.0.0/31"), v4("10.0.0.2/32")));
        assert!(v4_covers(v4("10.0.0.5/32"), v4("10.0.0.5/32")));
        assert!(
            !v4_covers(v4("10.0.0.5/32"), v4("10.0.0.4/31")),
            "inner wider"
        );
        assert!(v4_covers(v4("0.0.0.0/0"), v4("203.0.113.1/32")));
        assert!(v4_overlaps(v4("10.0.0.4/31"), v4("10.0.0.5/32")));
        assert!(v4_overlaps(v4("10.0.0.5/32"), v4("10.0.0.4/31")));
        assert!(!v4_overlaps(v4("10.0.0.4/31"), v4("10.0.0.6/31")));

        assert!(v6_covers(v6("fd00::/8"), v6("fdff::1/128")));
        assert!(!v6_covers(v6("fd00::/8"), v6("fe00::1/128")));
        assert!(v6_covers(v6("::/0"), v6("2001:db8::1/128")));
        assert!(v6_covers(v6("fd00::/127"), v6("fd00::1/128")));
        assert!(!v6_covers(v6("fd00::/127"), v6("fd00::2/128")));
        assert!(!v6_covers(v6("fd00::1/128"), v6("fd00::/127")));
        assert!(v6_overlaps(v6("fd00::1/128"), v6("fd00::/127")));
        assert!(!v6_overlaps(v6("fd00::/127"), v6("fd00::2/127")));
    }

    #[test]
    fn default_routes_need_allow_exit() {
        let mut l = limits("10.0.0.1");
        let (kept, dropped) = filter_v4(&[v4("0.0.0.0/0")], None, &[], &l);
        assert!(kept.is_empty());
        assert!(dropped[0].contains("control_allow_exit"), "{dropped:?}");
        l.allow_exit = true;
        // With allow_exit a default route is kept even though it covers the
        // node's own address and another peer's prefix.
        let (kept, _) = filter_v4(&[v4("0.0.0.0/0")], None, &[v4("10.0.0.2/32")], &l);
        assert_eq!(kept, vec![v4("0.0.0.0/0")]);
        // ... and does not block other peers' prefixes.
        let (kept, _) = filter_v4(&[v4("10.0.0.3/32")], None, &[v4("0.0.0.0/0")], &l);
        assert_eq!(kept, vec![v4("10.0.0.3/32")]);

        let mut l = limits("10.0.0.1");
        let (kept, _) = filter_v6(&[v6("::/0")], false, &[], &l);
        assert!(kept.is_empty());
        l.allow_exit = true;
        let (kept, _) = filter_v6(&[v6("::/0")], false, &[v6("fd00::2/128")], &l);
        assert_eq!(kept, vec![v6("::/0")]);
        let (kept, _) = filter_v6(&[v6("fd00::3/128")], false, &[v6("::/0")], &l);
        assert_eq!(kept, vec![v6("fd00::3/128")]);
    }

    #[test]
    fn a_prefix_over_the_nodes_own_address_is_dropped() {
        let l = limits("10.0.0.1");
        let (kept, dropped) = filter_v4(
            &[
                v4("10.0.0.0/24"),
                v4("10.0.0.1/32"),
                v4("10.0.0.0/31"),
                v4("10.0.0.2/31"),
            ],
            None,
            &[],
            &l,
        );
        assert_eq!(kept, vec![v4("10.0.0.2/31")]);
        assert_eq!(dropped.len(), 3);
        assert!(
            dropped.iter().all(|d| d.contains("own address")),
            "{dropped:?}"
        );

        let (kept, dropped) = filter_v6(&[v6("fd00::/127"), v6("fd00::2/127")], false, &[], &l);
        assert_eq!(kept, vec![v6("fd00::2/127")]);
        assert!(dropped[0].contains("own address"));
    }

    #[test]
    fn without_a_ca_a_peer_cannot_take_another_peers_prefix() {
        let l = limits("10.0.0.1");
        let held = [v4("10.0.0.2/32"), v4("192.168.1.0/24")];
        let (kept, dropped) = filter_v4(
            &[
                v4("10.0.0.2/32"),
                v4("192.168.1.128/25"),
                v4("192.168.0.0/16"),
                v4("10.0.0.3/32"),
            ],
            None,
            &held,
            &l,
        );
        assert_eq!(kept, vec![v4("10.0.0.3/32")]);
        assert_eq!(dropped.len(), 3);
        assert!(
            dropped.iter().all(|d| d.contains("overlaps")),
            "{dropped:?}"
        );

        let (kept, _) = filter_v6(
            &[v6("fd00::2/128"), v6("fd00::3/128")],
            false,
            &[v6("fd00::2/128")],
            &l,
        );
        assert_eq!(kept, vec![v6("fd00::3/128")]);
    }

    #[test]
    fn with_a_ca_only_the_certificate_grant_is_kept() {
        let l = limits("10.0.0.1");
        let granted = [v4("10.0.0.5/32"), v4("192.168.7.0/24")];
        let (kept, dropped) = filter_v4(
            &[
                v4("10.0.0.5/32"),
                v4("192.168.7.128/25"),
                v4("192.168.0.0/16"),
                v4("10.0.0.6/32"),
            ],
            Some(&granted),
            // The CA decides; overlap with others is not checked.
            &[v4("192.168.7.0/24")],
            &l,
        );
        assert_eq!(kept, vec![v4("10.0.0.5/32"), v4("192.168.7.128/25")]);
        assert_eq!(dropped.len(), 2);
        assert!(
            dropped.iter().all(|d| d.contains("certificate")),
            "{dropped:?}"
        );

        // A grant does not override the node's own address or allow_exit.
        let wide = [v4("0.0.0.0/0")];
        let (kept, _) = filter_v4(&[v4("0.0.0.0/0"), v4("10.0.0.0/30")], Some(&wide), &[], &l);
        assert!(kept.is_empty());

        // IPv6 in a CA mesh: ULA /128 only.
        let (kept, dropped) = filter_v6(
            &[v6("fd12::5/128"), v6("fd12::/64"), v6("2001:db8::5/128")],
            true,
            &[],
            &l,
        );
        assert_eq!(kept, vec![v6("fd12::5/128")]);
        assert_eq!(dropped.len(), 2);
    }

    #[test]
    fn host_bits_are_masked_and_duplicates_collapsed() {
        let l = limits("10.0.0.1");
        let (kept, dropped) = filter_v4(
            &[v4("192.168.1.77/24"), v4("192.168.1.0/24")],
            None,
            &[],
            &l,
        );
        assert_eq!(kept, vec![v4("192.168.1.0/24")]);
        assert!(dropped.is_empty());
        let (kept, _) = filter_v6(&[v6("fd12::77/64"), v6("fd12::/64")], false, &[], &l);
        assert_eq!(kept, vec![v6("fd12::/64")]);
    }

    #[test]
    fn a_certificate_grants_its_address_and_advertised_routes() {
        let mut cert = yip_membership::Cert {
            version: 1,
            network_id: [0; 16],
            member_pubkey: [1; 32],
            member_sign_pubkey: [2; 32],
            not_before: 0,
            not_after: 1,
            tags: Vec::new(),
            ca_sig: [0; 64],
        };
        assert!(cert_grants_v4(&cert).is_empty());
        cert.set_node_ipv4("10.0.0.5".parse().unwrap(), 24);
        cert.set_advertised_routes_v4(&[v4("192.168.7.0/24")]);
        assert_eq!(
            cert_grants_v4(&cert),
            vec![v4("10.0.0.5/32"), v4("192.168.7.0/24")]
        );
    }
}
