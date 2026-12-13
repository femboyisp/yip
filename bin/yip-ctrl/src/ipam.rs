//! Dual-stack overlay IPAM for `yip-ctrl` (#370).
//!
//! Allocates IPv4 addresses from a mesh's `ipv4_cidr` pool (skipping network and
//! broadcast addresses for prefixes `< 31`) and IPv6 addresses either from the
//! node's cryptographic `fd00::/8` identity (`yip_proto::node_addr`) or from an
//! optional mesh `ipv6_cidr` ULA pool.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Parsed IPv4 CIDR pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Pool {
    pub network: u32,
    pub prefix: u8,
    pub mask: u32,
}

impl Ipv4Pool {
    pub fn parse(cidr: &str) -> Result<Self, String> {
        let (ip_str, p_str) = cidr
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid IPv4 CIDR '{cidr}': missing /prefix"))?;
        let ip: Ipv4Addr = ip_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv4 address '{ip_str}': {e}"))?;
        let prefix: u8 = p_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv4 prefix '{p_str}': {e}"))?;
        if prefix > 32 {
            return Err(format!("IPv4 prefix length {prefix} exceeds 32"));
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = u32::from(ip) & mask;
        Ok(Self {
            network,
            prefix,
            mask,
        })
    }

    /// Allocates the first unused host address in the pool (avoiding network
    /// and broadcast for prefixes `< 31`).
    pub fn allocate(&self, used: &HashSet<Ipv4Addr>) -> Result<Ipv4Addr, String> {
        let host_bits = 32 - u32::from(self.prefix);
        let total: u64 = 1u64 << host_bits;
        let (start, end) = if self.prefix <= 30 {
            (1u64, total.saturating_sub(1))
        } else {
            (0u64, total)
        };
        for offset in start..end {
            let candidate = Ipv4Addr::from(self.network.wrapping_add(offset as u32));
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(format!(
            "IPv4 pool {}/{} exhausted",
            Ipv4Addr::from(self.network),
            self.prefix
        ))
    }
}

/// Parsed IPv6 CIDR pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Pool {
    pub network: u128,
    pub prefix: u8,
    pub mask: u128,
}

impl Ipv6Pool {
    pub fn parse(cidr: &str) -> Result<Self, String> {
        let (ip_str, p_str) = cidr
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid IPv6 CIDR '{cidr}': missing /prefix"))?;
        let ip: Ipv6Addr = ip_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv6 address '{ip_str}': {e}"))?;
        let prefix: u8 = p_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv6 prefix '{p_str}': {e}"))?;
        if prefix > 128 {
            return Err(format!("IPv6 prefix length {prefix} exceeds 128"));
        }
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        let network = u128::from(ip) & mask;
        Ok(Self {
            network,
            prefix,
            mask,
        })
    }

    /// Allocates the first unused `/128` host address in the pool (starting at
    /// offset 1 for prefixes `< 128`).
    pub fn allocate(&self, used: &HashSet<Ipv6Addr>) -> Result<Ipv6Addr, String> {
        let host_bits = 128 - u32::from(self.prefix);
        let max_scan: u128 = if host_bits >= 64 {
            1u128 << 20
        } else {
            1u128 << host_bits
        };
        let start = if self.prefix < 128 { 1u128 } else { 0u128 };
        for offset in start..max_scan {
            let candidate = Ipv6Addr::from(self.network.wrapping_add(offset));
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(format!(
            "IPv6 pool {}/{} exhausted",
            Ipv6Addr::from(self.network),
            self.prefix
        ))
    }
}

/// Allocates a node's overlay IPv6 address: from `pool` if configured, otherwise
/// the node's cryptographic self-certifying `fd00::/8` address.
pub fn allocate_ipv6(
    pool: Option<&Ipv6Pool>,
    node_pubkey: &[u8; 32],
    used: &HashSet<Ipv6Addr>,
) -> Result<Ipv6Addr, String> {
    match pool {
        Some(p) => p.allocate(used),
        None => Ok(yip_proto::node_addr(node_pubkey)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_pool_allocates_skips_network_broadcast_and_exhausts() {
        let pool = Ipv4Pool::parse("10.42.0.0/30").unwrap();
        let mut used = HashSet::new();
        let a1 = pool.allocate(&used).unwrap();
        assert_eq!(a1, Ipv4Addr::new(10, 42, 0, 1));
        used.insert(a1);
        let a2 = pool.allocate(&used).unwrap();
        assert_eq!(a2, Ipv4Addr::new(10, 42, 0, 2));
        used.insert(a2);
        assert!(pool.allocate(&used).is_err(), "/30 only has 2 usable hosts");
        // Releasing a1 allows reuse.
        used.remove(&a1);
        assert_eq!(pool.allocate(&used).unwrap(), a1);
    }

    #[test]
    fn ipv6_pool_and_crypto_fallback() {
        let pool = Ipv6Pool::parse("fd42:1234:5678::/126").unwrap();
        let mut used = HashSet::new();
        let v1 = allocate_ipv6(Some(&pool), &[1u8; 32], &used).unwrap();
        assert_eq!(v1, "fd42:1234:5678::1".parse::<Ipv6Addr>().unwrap());
        used.insert(v1);
        let v2 = allocate_ipv6(Some(&pool), &[2u8; 32], &used).unwrap();
        assert_eq!(v2, "fd42:1234:5678::2".parse::<Ipv6Addr>().unwrap());

        let crypto = allocate_ipv6(None, &[3u8; 32], &HashSet::new()).unwrap();
        assert_eq!(crypto, yip_proto::node_addr(&[3u8; 32]));
    }
}
