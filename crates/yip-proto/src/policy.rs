//! Administrative grants shared by the controller, edge and policy CLI.
//!
//! Only the mesh administrator binds users, groups and tags to immutable
//! controller node IDs. Peer-supplied display names never confer access.
//! An installed policy starts empty and grants are additive and directional.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    identities: BTreeMap<String, Identity>,
    grants: Vec<Grant>,
    #[serde(default)]
    tests: Vec<Assertion>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    src: Vec<String>,
    dst: Vec<String>,
    #[serde(default)]
    ip: Vec<String>,
    /// Also grant TCP to port 22 on the destination node.
    #[serde(default)]
    ssh: bool,
    /// Extend this grant to the destination's advertised subnets.
    #[serde(default)]
    route_via: bool,
    /// An edge route matching this grant also requires OIDC.
    #[serde(default)]
    oidc: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assertion {
    src: String,
    dst: String,
    ip: String,
    allow: bool,
    #[serde(default)]
    oidc: Option<bool>,
}

/// An IP address and prefix length. Rules use a host prefix for a node's
/// own addresses and the narrowest permitted prefix for a routed subnet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub address: IpAddr,
    pub bits: u8,
}

impl FromStr for Network {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let invalid = || format!("invalid subnet {s:?}");
        let (ip, bits) = s.split_once('/').ok_or_else(invalid)?;
        let address = ip.parse().map_err(|_| invalid())?;
        let bits = bits.parse().map_err(|_| invalid())?;
        if bits > Self::host(address).bits {
            return Err(invalid());
        }
        Ok(Self { address, bits })
    }
}

impl Network {
    pub fn host(address: IpAddr) -> Self {
        Self {
            address,
            bits: if address.is_ipv4() { 32 } else { 128 },
        }
    }

    pub fn contains(self, other: IpAddr) -> bool {
        let common = match (self.address, other) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return false,
        };
        common >= u32::from(self.bits)
    }

    fn intersect(self, other: Self) -> Option<Self> {
        let (wide, narrow) = if self.bits < other.bits {
            (self, other)
        } else {
            (other, self)
        };
        wide.contains(narrow.address).then_some(narrow)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmp6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub protocol: Protocol,
    pub first: u16,
    pub last: u16,
}

impl FromStr for Service {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let invalid = || format!("invalid protocol or port range {s:?}");
        let protocol = match s {
            "*" => Protocol::Any,
            "icmp" => Protocol::Icmp,
            "icmp6" => Protocol::Icmp6,
            _ => {
                let (proto, ports) = s.split_once(':').ok_or_else(invalid)?;
                let protocol = match proto {
                    "tcp" => Protocol::Tcp,
                    "udp" => Protocol::Udp,
                    _ => return Err(invalid()),
                };
                let (first, last) = if ports == "*" {
                    (1, u16::MAX)
                } else {
                    let (a, b) = ports.split_once('-').unwrap_or((ports, ports));
                    (
                        a.parse().map_err(|_| invalid())?,
                        b.parse().map_err(|_| invalid())?,
                    )
                };
                if first == 0 || first > last {
                    return Err(invalid());
                }
                return Ok(Self {
                    protocol,
                    first,
                    last,
                });
            }
        };
        Ok(Self {
            protocol,
            first: 0,
            last: u16::MAX,
        })
    }
}

impl Service {
    const SSH: Self = Self {
        protocol: Protocol::Tcp,
        first: 22,
        last: 22,
    };

    pub fn includes(self, protocol: Protocol, port: u16) -> bool {
        (self.protocol == Protocol::Any || self.protocol == protocol)
            && (self.first..=self.last).contains(&port)
    }
}

/// A resolved destination and protocol for one authenticated source.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRule {
    pub source: [u8; 32],
    pub destination: Network,
    pub service: Service,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['*', ':', '/']) && !name.chars().any(char::is_whitespace)
}

fn subnet(selector: &str) -> Option<Network> {
    selector
        .strip_prefix("subnet:")
        .unwrap_or(selector)
        .parse()
        .ok()
}

impl Grant {
    fn services(&self) -> impl Iterator<Item = Service> + '_ {
        self.ip
            .iter()
            .filter_map(|s| s.parse().ok())
            .chain(self.ssh.then_some(Service::SSH))
    }

    fn check(&self) -> Result<(), String> {
        if self.src.is_empty() || self.dst.is_empty() || (self.ip.is_empty() && !self.ssh) {
            return Err("each grant needs src, dst and at least one service".into());
        }
        for s in &self.ip {
            s.parse::<Service>()?;
        }
        for s in &self.src {
            if s != "*"
                && !matches!(s.split_once(':'), Some(("node" | "user" | "group" | "tag", name)) if valid_name(name))
            {
                return Err(format!("invalid source selector {s:?}"));
            }
        }
        for s in &self.dst {
            if s != "*"
                && !matches!(s.split_once(':'), Some(("node" | "tag", name)) if valid_name(name))
                && subnet(s).is_none()
            {
                return Err(format!("invalid destination selector {s:?}"));
            }
        }
        Ok(())
    }
}

impl Policy {
    /// Parse, validate and run every embedded assertion before installation.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let policy: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), String> {
        for (node, id) in &self.identities {
            if !valid_name(node)
                || id
                    .user
                    .iter()
                    .chain(&id.groups)
                    .chain(&id.tags)
                    .any(|s| !valid_name(s))
            {
                return Err(format!("invalid identity for node {node:?}"));
            }
        }
        for grant in &self.grants {
            grant.check()?;
        }
        for (index, assertion) in self.tests.iter().enumerate() {
            self.check_assertion(assertion)
                .map_err(|e| format!("assertion {} failed: {e}", index + 1))?;
        }
        Ok(())
    }

    pub fn test_count(&self) -> usize {
        self.tests.len()
    }

    fn matches(&self, node: &str, selector: &str) -> bool {
        let id = self.identities.get(node);
        match selector.split_once(':') {
            Some(("node", name)) => name == node,
            Some(("user", name)) => id.and_then(|i| i.user.as_deref()) == Some(name),
            Some(("group", name)) => id.is_some_and(|i| i.groups.iter().any(|g| g == name)),
            Some(("tag", name)) => id.is_some_and(|i| i.tags.iter().any(|t| t == name)),
            _ => selector == "*",
        }
    }

    fn sourced<'a>(&'a self, src: &'a str) -> impl Iterator<Item = &'a Grant> {
        self.grants
            .iter()
            .filter(move |g| g.src.iter().any(|s| self.matches(src, s)))
    }

    /// Return the OIDC requirement when an edge is allowed to reach an
    /// origin. A separate administrative route grant is always required.
    pub fn edge_access(&self, edge: &str, origin: &str, port: u16) -> Option<bool> {
        self.sourced(edge)
            .filter(|g| g.dst.iter().any(|s| self.matches(origin, s)))
            .filter(|g| g.services().any(|s| s.includes(Protocol::Tcp, port)))
            .map(|g| g.oidc)
            .reduce(|a, b| a || b)
    }

    fn check_assertion(&self, test: &Assertion) -> Result<(), String> {
        let src = test.src.strip_prefix("node:").unwrap_or(&test.src);
        let dst = test.dst.strip_prefix("node:").unwrap_or(&test.dst);
        let address = test.dst.parse::<IpAddr>().ok();
        if !valid_name(src) || (address.is_none() && !valid_name(dst)) {
            return Err("expected node IDs, or an IP address for dst".into());
        }
        let requested = match test.ip.as_str() {
            "ssh" => Service::SSH,
            _ => test.ip.parse()?,
        };
        if requested.protocol == Protocol::Any
            || (matches!(requested.protocol, Protocol::Tcp | Protocol::Udp)
                && requested.first != requested.last)
        {
            return Err("specify one protocol and one concrete destination port".into());
        }
        let outcome = self
            .sourced(src)
            .filter(|g| {
                g.dst.iter().any(|s| match address {
                    Some(ip) => subnet(s).is_some_and(|n| n.contains(ip)),
                    None => self.matches(dst, s),
                })
            })
            .filter(|g| {
                g.services()
                    .any(|s| s.includes(requested.protocol, requested.first))
            })
            .map(|g| g.oidc)
            .reduce(|a, b| a || b);
        if test.allow != outcome.is_some() || test.oidc.is_some_and(|v| Some(v) != outcome) {
            return Err(format!(
                "{} -> {} {} expected allow={}, got {}",
                test.src,
                test.dst,
                test.ip,
                test.allow,
                outcome.is_some()
            ));
        }
        Ok(())
    }

    /// Resolve one directed edge. A routed subnet can never grant more
    /// than the intersection with the destination's approved routes.
    pub fn rules(
        &self,
        source: [u8; 32],
        src: &str,
        dst: &str,
        hosts: &[IpAddr],
        routes: &[Network],
    ) -> Vec<IngressRule> {
        let mut out = Vec::new();
        for grant in self.sourced(src) {
            for selector in &grant.dst {
                let node = self.matches(dst, selector);
                let prefix = subnet(selector);
                let hosts = hosts
                    .iter()
                    .copied()
                    .filter(|ip| node || prefix.is_some_and(|p| p.contains(*ip)))
                    .map(Network::host);
                let routes = routes
                    .iter()
                    .copied()
                    .filter(|_| grant.route_via)
                    .filter_map(|r| if node { Some(r) } else { prefix?.intersect(r) });
                for destination in hosts.chain(routes) {
                    out.extend(grant.services().map(|service| IngressRule {
                        source,
                        destination,
                        service,
                    }));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"{
        "identities":{
            "a":{"user":"alice","groups":["dev"],"tags":["client"]},
            "b":{"user":"bob","tags":["db"]}
        },
        "grants":[
            {"src":["user:alice"],"dst":["tag:db"],"ip":["tcp:440-445"],"oidc":true},
            {"src":["group:dev"],"dst":["node:b"],"ip":["tcp:443","udp:53"],"ssh":true},
            {"src":["tag:client"],"dst":["10.10.2.0/24"],"ip":["icmp"],"route_via":true}
        ],
        "tests":[
            {"src":"node:a","dst":"b","ip":"tcp:443","allow":true,"oidc":true},
            {"src":"a","dst":"b","ip":"ssh","allow":true},
            {"src":"b","dst":"a","ip":"ssh","allow":false},
            {"src":"a","dst":"b","ip":"udp:53","allow":true},
            {"src":"a","dst":"10.10.2.1","ip":"icmp","allow":true}
        ]
    }"#;

    #[test]
    fn identities_are_admin_assigned_and_oidc_requirements_add() {
        let p = Policy::parse(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(p.test_count(), 5);
        assert_eq!(p.edge_access("a", "b", 443), Some(true));
        assert_eq!(p.edge_access("a", "b", 22), Some(false));
        assert_eq!(p.edge_access("a", "b", 53), None);
        assert_eq!(p.edge_access("b", "a", 443), None);
        assert_eq!(p.edge_access("alice", "b", 443), None);
        for (port, allowed) in [(439, false), (440, true), (445, true), (446, false)] {
            assert_eq!(p.edge_access("a", "b", port).is_some(), allowed);
        }
    }

    #[test]
    fn validation_rejects_ambiguous_or_untrue_policies() {
        for (from, to) in [
            ("tcp:440-445", "tcp:0"),
            ("tcp:440-445", "tcp:20-10"),
            ("tcp:440-445", "udp:65536"),
            ("tcp:440-445", "xyz:80"),
            ("user:alice", "role:alice"),
            ("node:b", "user:b"),
            ("10.10.2.0/24", "10.10.2.0/33"),
            ("\"allow\":false", "\"allow\":true"),
            ("\"oidc\":true", "\"oidcc\":true"),
            ("\"groups\"", "\"group\""),
        ] {
            assert!(
                Policy::parse(EXAMPLE.replace(from, to).as_bytes()).is_err(),
                "{to}"
            );
        }
    }

    #[test]
    fn node_grants_and_routes_resolve_to_distinct_addresses() {
        let p = Policy::parse(EXAMPLE.as_bytes()).unwrap();
        let host: IpAddr = "fd00::2".parse().unwrap();
        let local = "10.10.0.0/16".parse().unwrap();
        let rules = p.rules([1; 32], "a", "b", &[host], &[local]);
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0].destination, Network::host(host));
        assert_eq!(rules[0].source, [1; 32]);
        let rule = &rules[4];
        assert_eq!(rule.destination, "10.10.2.0/24".parse().unwrap());
        assert!(rule.service.includes(Protocol::Icmp, 0));
        assert!(!rule.service.includes(Protocol::Icmp6, 0));
        assert!(!rule.destination.contains("10.10.3.1".parse().unwrap()));
        let small = "10.10.2.0/28".parse().unwrap();
        assert_eq!(
            p.rules([1; 32], "a", "b", &[], &[small])[0].destination,
            small
        );
        assert!(p.rules([1; 32], "b", "a", &[host], &[local]).is_empty());
        let no_route = Policy::parse(
            EXAMPLE
                .replace("\"route_via\":true", "\"route_via\":false")
                .as_bytes(),
        )
        .unwrap();
        assert!(no_route.rules([1; 32], "a", "b", &[], &[small]).is_empty());
    }
}
