//! Administrative grants shared by the controller, edge and policy CLI.
//!
//! Only the mesh administrator binds users, groups and tags to immutable
//! controller node IDs. Peer-supplied display names never confer access.
//! An installed policy starts empty and grants are additive and directional.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

mod filter;
pub use filter::IngressFilter;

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
    #[serde(default)]
    route_via: bool,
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
        let host_bits = Self::host(address)
            .bits
            .checked_sub(bits)
            .ok_or_else(invalid)?;
        // A /0 consumes the entire width, so its mask is zero.
        let shift = u32::from(host_bits);
        let address = match address {
            IpAddr::V4(ip) => {
                IpAddr::V4((ip.to_bits() & u32::MAX.checked_shl(shift).unwrap_or(0)).into())
            }
            IpAddr::V6(ip) => {
                IpAddr::V6((ip.to_bits() & u128::MAX.checked_shl(shift).unwrap_or(0)).into())
            }
        };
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

    #[inline]
    pub fn contains(self, other: IpAddr) -> bool {
        let common = match (self.address, other) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return false,
        };
        common >= u32::from(self.bits)
    }

    fn intersect(self, other: Self) -> Option<Self> {
        use std::cmp::Ordering;
        match self.bits.cmp(&other.bits) {
            Ordering::Less => self.contains(other.address).then_some(other),
            Ordering::Equal | Ordering::Greater => other.contains(self.address).then_some(self),
        }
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

    #[inline]
    pub fn includes(self, protocol: Protocol, port: u16) -> bool {
        // Zero represents a portless ICMP message, never a destination
        // allowed by the TCP or UDP wildcard.
        if port == 0 && matches!(protocol, Protocol::Tcp | Protocol::Udp) {
            return false;
        }
        (self.protocol == Protocol::Any || self.protocol == protocol)
            && (self.first..=self.last).contains(&port)
    }
}

/// Maximum number of ingress rules in a single projection.
pub const MAX_INGRESS_RULES: usize = 16_384;

/// Trusted address inventory used to bound the size of each snapshot.
pub struct PolicyNode {
    pub id: String,
    pub hosts: Vec<IpAddr>,
    pub routes: Vec<Network>,
}

/// Counts used to bound signed snapshot sizes without enumerating all pairs.
#[derive(Clone, Copy, Default, Debug)]
pub struct ProjectionCounts {
    pub ingress: usize,
    pub advertised_routes: usize,
    /// Upper bound on distinct peers visible in either direction.
    pub peers: usize,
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
            .filter(|g| !test.route_via || g.route_via)
            .filter(|g| {
                g.dst.iter().any(|s| match address {
                    Some(ip) => s == "*" || subnet(s).is_some_and(|n| n.contains(ip)),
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
                "{} -> {} {} expected allow={} oidc={:?}, got allow={} oidc={outcome:?}",
                test.src,
                test.dst,
                test.ip,
                test.allow,
                test.oidc,
                outcome.is_some()
            ));
        }
        Ok(())
    }

    fn destinations<'a>(
        &'a self,
        grant: &'a Grant,
        dst: &'a str,
        hosts: &'a [IpAddr],
        routes: &'a [Network],
    ) -> impl Iterator<Item = Network> + 'a {
        grant.dst.iter().flat_map(move |selector| {
            let node = self.matches(dst, selector);
            let prefix = subnet(selector);
            let hosts = hosts
                .iter()
                .copied()
                .filter(move |ip| node || prefix.is_some_and(|p| p.contains(*ip)))
                .map(Network::host);
            let routes = routes
                .iter()
                .copied()
                .filter(move |_| grant.route_via)
                .filter_map(move |r| if node { Some(r) } else { prefix?.intersect(r) });
            hosts.chain(routes)
        })
    }

    /// Check the whole mesh once per administration change, before the
    /// transaction commits. Count senders per grant instead of expanding
    /// every pair. Reserve room even for peers hidden by visibility ACLs.
    pub fn check_capacity(&self, nodes: &[PolicyNode]) -> Result<(), String> {
        self.projection_counts(nodes).map(|_| ())
    }

    /// For each receiver, count inbound rules and the maximum number of
    /// routed prefixes it can advertise to any one peer. A subnet grant
    /// may split one administrative route into several narrower prefixes.
    pub fn projection_counts(&self, nodes: &[PolicyNode]) -> Result<Vec<ProjectionCounts>, String> {
        let mut totals = vec![ProjectionCounts::default(); nodes.len()];
        for grant in &self.grants {
            let matches = |node: &PolicyNode| grant.src.iter().any(|s| self.matches(&node.id, s));
            let senders = nodes.iter().filter(|node| matches(node)).count();
            let services = grant.services().count();
            let mut receiving = 0_usize;
            for (node, total) in nodes.iter().zip(&mut totals) {
                let others = senders.saturating_sub(usize::from(matches(node)));
                if others == 0 {
                    continue;
                }
                let hosts = self.destinations(grant, &node.id, &node.hosts, &[]).count();
                let routes = self
                    .destinations(grant, &node.id, &[], &node.routes)
                    .count();
                total.advertised_routes = total.advertised_routes.saturating_add(routes);
                let destinations = hosts.saturating_add(routes);
                if destinations != 0 {
                    receiving += 1;
                    total.peers = total.peers.saturating_add(others);
                }
                total.ingress = total
                    .ingress
                    .saturating_add(others.saturating_mul(services).saturating_mul(destinations));
                if total.ingress > MAX_INGRESS_RULES {
                    return Err(format!("too many ingress rules for {}", node.id));
                }
            }
            for (node, total) in nodes.iter().zip(&mut totals) {
                if matches(node) {
                    total.peers = total.peers.saturating_add(receiving);
                }
            }
        }
        Ok(totals)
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
    ) -> Result<Vec<IngressRule>, String> {
        let mut out = Vec::new();
        for grant in self.sourced(src) {
            for destination in self.destinations(grant, dst, hosts, routes) {
                for service in grant.services() {
                    if out.len() == MAX_INGRESS_RULES {
                        return Err("too many ingress rules".into());
                    }
                    out.push(IngressRule {
                        source,
                        destination,
                        service,
                    });
                }
            }
        }
        Ok(out)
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
    fn invalid_ports_fail_before_any_assertions_are_evaluated() {
        for input in [
            "tcp:0",
            "udp:0-1",
            "tcp:10-9",
            "udp:65536",
            "tcp:",
            "ip:80",
            "80",
        ] {
            assert!(input.parse::<Service>().is_err(), "{input}");
        }
        assert_eq!("tcp:22".parse::<Service>().unwrap(), Service::SSH);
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
    fn invalid_selectors_and_identities_fail_even_without_assertions() {
        for name in ["", "a*b", "a:b", "a/b", "a b", " "] {
            assert!(!valid_name(name), "{name:?}");
        }
        assert!(valid_name("alice@example.org"));
        for invalid in [
            r#"{"identities":{"":{"user":"alice"}},"grants":[]}"#,
            r#"{"identities":{"a":{"groups":["*"]}},"grants":[]}"#,
            r#"{"grants":[{"src":[],"dst":["*"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":[],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":["*"]}]}"#,
            r#"{"grants":[{"src":["user:*"],"dst":["*"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["role:root"],"dst":["*"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":["tag:"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":["group:g"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":["10.0.0.0/33"],"ip":["*"]}]}"#,
            r#"{"grants":[{"src":["*"],"dst":["*"],"ip":["bogus"]}]}"#,
        ] {
            assert!(Policy::parse(invalid.as_bytes()).is_err(), "{invalid}");
        }
    }

    #[test]
    fn malformed_assertions_cannot_succeed_by_expected_denial() {
        for (src, dst, ip) in [
            ("user:alice", "b", "ssh"),
            ("a", "group:g", "ssh"),
            ("a", "b", "*"),
            ("a", "b", "tcp:1-2"),
            ("a", "b", "udp:*"),
        ] {
            let bad = serde_json::json!({"grants":[],"tests":[{"src":src,"dst":dst,"ip":ip,"allow":false}]});
            assert!(Policy::parse(bad.to_string().as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn validation_rejects_empty_grants_and_bad_bindings_and_assertions() {
        for (from, to) in [
            (r#""a":{"user":"alice""#, r#""":{"user":"alice""#),
            (r#""a":{"user":"alice""#, r#""a":{"user":"a b""#),
            ("\"user:alice\"", ""),
            ("\"tag:db\"", ""),
            ("\"tcp:440-445\"", ""),
            ("user:alice", "user:*"),
            ("user:alice", "user:"),
            ("node:b", "node:*"),
            ("node:b", "node:"),
            ("\"src\":\"node:a\"", "\"src\":\"user:alice\""),
            ("\"dst\":\"b\"", "\"dst\":\"tag:db\""),
            ("\"ip\":\"tcp:443\"", "\"ip\":\"tcp:443-444\""),
            ("\"ip\":\"tcp:443\"", "\"ip\":\"*\""),
            (
                "\"allow\":true,\"oidc\":true",
                "\"allow\":true,\"oidc\":false",
            ),
        ] {
            assert!(EXAMPLE.contains(from));
            assert!(
                Policy::parse(EXAMPLE.replace(from, to).as_bytes()).is_err(),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn projection_counts_split_routes_and_both_directions_of_visibility() {
        let p = Policy::parse(
            br#"{"grants":[{
            "src":["node:a"],"dst":["10.2.0.0/24","10.3.0.0/24"],
            "ip":["tcp:443","udp:53"],"route_via":true
        }]}"#,
        )
        .unwrap();
        let mut nodes = ["a", "b", "c"].map(|id| PolicyNode {
            id: id.into(),
            hosts: vec![],
            routes: vec![],
        });
        nodes[1].routes.push("10.0.0.0/8".parse().unwrap());
        let counts = p.projection_counts(&nodes).unwrap();
        let summary: Vec<_> = counts
            .iter()
            .map(|c| (c.peers, c.ingress, c.advertised_routes))
            .collect();
        assert_eq!(summary, [(1, 0, 0), (1, 4, 2), (0, 0, 0)]);
    }

    #[test]
    fn projection_capacity_counts_matching_senders_only_and_excludes_self() {
        let mut p =
            Policy::parse(br#"{"grants":[{"src":["*"],"dst":["*"],"ip":["tcp:443"]}]}"#).unwrap();
        let mut nodes = vec![
            PolicyNode {
                id: "a".into(),
                hosts: vec!["10.0.0.1".parse().unwrap()],
                routes: vec![],
            },
            PolicyNode {
                id: "b".into(),
                hosts: vec!["10.0.0.2".parse().unwrap()],
                routes: vec![],
            },
        ];
        p.grants[0].ip = vec!["tcp:443".into(); MAX_INGRESS_RULES];
        assert!(p.check_capacity(&nodes).is_ok());
        p.grants[0].ip.push("udp:80".into());
        assert!(p.check_capacity(&nodes).is_err());
        assert!(p.rules([0; 32], "a", "b", &nodes[1].hosts, &[]).is_err());
        nodes.pop();
        assert!(p.check_capacity(&nodes).is_ok());
    }

    #[test]
    fn wildcards_ssh_and_single_protocol_grants_are_distinct() {
        let p = Policy::parse(
            br#"{"grants":[
            {"src":["*"],"dst":["node:a"],"ip":["tcp:*","icmp6"]},
            {"src":["node:f"],"dst":["*"],"ssh":true},
            {"src":["node:w"],"dst":["node:c"],"ip":["*"]}
        ],"tests":[
            {"src":"x","dst":"a","ip":"tcp:1","allow":true},
            {"src":"x","dst":"a","ip":"tcp:65535","allow":true},
            {"src":"x","dst":"a","ip":"icmp6","allow":true},
            {"src":"x","dst":"a","ip":"icmp","allow":false},
            {"src":"f","dst":"b","ip":"ssh","allow":true},
            {"src":"f","dst":"b","ip":"udp:22","allow":false},
            {"src":"w","dst":"c","ip":"udp:22","allow":true},
            {"src":"w","dst":"c","ip":"udp:22","allow":false,"route_via":true},
            {"src":"f","dst":"10.0.0.4","ip":"ssh","allow":true},
            {"src":"x","dst":"10.0.0.4","ip":"tcp:80","allow":false}
        ]}"#,
        )
        .unwrap();
        assert_eq!(p.edge_access("x", "a", 0), None);
        assert_eq!(p.edge_access("w", "c", 0), None);
        assert_eq!(p.edge_access("w", "c", 1), Some(false));
        assert_eq!(p.edge_access("f", "b", 22), Some(false));
        assert_eq!(p.edge_access("f", "b", 23), None);
    }

    #[test]
    fn cidrs_clear_only_host_bits_in_both_address_families() {
        for (cidr, expected) in [
            ("192.0.2.255/0", "0.0.0.0"),
            ("192.0.2.255/25", "192.0.2.128"),
            ("192.0.2.255/32", "192.0.2.255"),
            ("ffff::1/0", "::"),
            (
                "fd00:1234:5678:9abc:ffff::1/65",
                "fd00:1234:5678:9abc:8000::",
            ),
            ("fd00::1/128", "fd00::1"),
        ] {
            let network = cidr.parse::<Network>().unwrap();
            assert_eq!(
                network.address,
                expected.parse::<IpAddr>().unwrap(),
                "{cidr}"
            );
        }
    }

    #[test]
    fn subnet_intersections_never_span_address_families_or_change_equal_prefixes() {
        let a: Network = "10.0.0.0/24".parse().unwrap();
        let b: Network = "10.0.0.12/24".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.intersect(b), Some(a));
        assert_eq!(b.intersect(a), Some(a));
        assert_eq!(a.intersect("10.0.1.0/24".parse().unwrap()), None);
        assert!(a.contains("10.0.0.128".parse().unwrap()));
        assert!(!a.contains("10.0.1.0".parse().unwrap()));
        let v6: Network = "fd00::/8".parse().unwrap();
        assert!(v6.contains("fdff::1".parse().unwrap()));
        assert!(!v6.contains("fe00::1".parse().unwrap()));
        assert!(v6.intersect(a).is_none());
        assert!("::/129".parse::<Network>().is_err());
    }

    #[test]
    fn node_grants_and_routes_resolve_to_distinct_addresses() {
        let p = Policy::parse(EXAMPLE.as_bytes()).unwrap();
        let host: IpAddr = "fd00::2".parse().unwrap();
        let local = "10.10.0.0/16".parse().unwrap();
        let rules = p.rules([1; 32], "a", "b", &[host], &[local]).unwrap();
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
            p.rules([1; 32], "a", "b", &[], &[small]).unwrap()[0].destination,
            small
        );
        assert!(p
            .rules([1; 32], "b", "a", &[host], &[local])
            .unwrap()
            .is_empty());
        let no_route = Policy::parse(
            EXAMPLE
                .replace("\"route_via\":true", "\"route_via\":false")
                .as_bytes(),
        )
        .unwrap();
        assert!(no_route
            .rules([1; 32], "a", "b", &[], &[small])
            .unwrap()
            .is_empty());
    }
}
