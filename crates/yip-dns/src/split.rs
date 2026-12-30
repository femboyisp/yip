//! Split-DNS domain/upstream validation and longest-suffix routing table.
//!
//! Pure, zero-I/O table merging local and controller-supplied split-DNS rules
//! with deterministic longest-suffix, label-boundary matching.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

/// Maximum number of split-DNS rules retained in a [`SplitDnsTable`].
pub const MAX_SPLIT_DNS_RULES: usize = 64;
/// Maximum number of upstream resolvers retained per split-DNS rule.
pub const MAX_SPLIT_DNS_UPSTREAMS: usize = 4;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const DEFAULT_DNS_PORT: u16 = 53;

/// Provenance of a [`SplitDnsRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOrigin {
    /// Configured locally on this node (takes precedence over controller rules).
    Local,
    /// Distributed via signed controller `NetmapDelta`.
    Controller,
}

/// A single domain-suffix forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitDnsRule {
    pub domain: String,
    pub upstreams: Vec<SocketAddr>,
    pub origin: RuleOrigin,
}

/// Validate and normalize a split-DNS domain name.
///
/// Strips an optional single trailing `.`, folds ASCII to lowercase, and
/// enforces RFC 1035 bounds: non-empty, total length ≤ 253 bytes, each
/// dot-separated label 1..=63 bytes of `[a-z0-9-]` with no leading or trailing
/// `'-'`.
pub fn validate_domain(domain: &str) -> Result<String, String> {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() {
        return Err("split-DNS domain must not be empty".to_owned());
    }
    if trimmed.len() > MAX_DOMAIN_LEN {
        return Err(format!(
            "split-DNS domain exceeds maximum length of {MAX_DOMAIN_LEN} bytes"
        ));
    }
    if !trimmed.contains('.') {
        return Err("split-DNS domain must have at least two labels".to_owned());
    }

    let mut normalized = String::with_capacity(trimmed.len());
    for (idx, label) in trimmed.split('.').enumerate() {
        if label.is_empty() {
            return Err("split-DNS domain contains an empty label".to_owned());
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(format!(
                "split-DNS label exceeds maximum length of {MAX_LABEL_LEN} bytes"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("split-DNS label must not start or end with '-'".to_owned());
        }
        if idx > 0 {
            normalized.push('.');
        }
        for byte in label.bytes() {
            let lower = byte.to_ascii_lowercase();
            match lower {
                b'a'..=b'z' | b'0'..=b'9' | b'-' => normalized.push(lower as char),
                _ => {
                    return Err(
                        "split-DNS label may only contain ASCII letters, digits, and '-'"
                            .to_owned(),
                    );
                }
            }
        }
    }

    Ok(normalized)
}

/// Parse and validate a split-DNS upstream address.
///
/// Accepts either a `SocketAddr` (`ip:port` or `[ipv6]:port`) or a bare
/// `IpAddr` (defaulting to port 53). Rejects port `0`, unspecified addresses
/// (`0.0.0.0`, `::`), multicast addresses, and any IP present in `self_ips`.
pub fn parse_and_validate_upstream(raw: &str, self_ips: &[IpAddr]) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    let addr = if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        sock
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        SocketAddr::new(ip, DEFAULT_DNS_PORT)
    } else {
        return Err(format!("invalid split-DNS upstream address: {raw:?}"));
    };

    if addr.port() == 0 {
        return Err("split-DNS upstream port must not be 0".to_owned());
    }
    let canonical_ip = match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    if addr.ip().is_unspecified() || canonical_ip.is_unspecified() {
        return Err(format!(
            "split-DNS upstream must not be unspecified: {}",
            addr.ip()
        ));
    }
    if addr.ip().is_multicast() || canonical_ip.is_multicast() {
        return Err(format!(
            "split-DNS upstream must not be multicast: {}",
            addr.ip()
        ));
    }
    if self_ips.contains(&addr.ip()) || self_ips.contains(&canonical_ip) {
        return Err(format!(
            "split-DNS upstream must not target self IP: {}",
            addr.ip()
        ));
    }

    Ok(addr)
}

/// Merged, bounded, longest-suffix-ordered split-DNS routing table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitDnsTable {
    rules: Vec<SplitDnsRule>,
}

fn cap_dedup_upstreams(upstreams: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(upstreams.len().min(MAX_SPLIT_DNS_UPSTREAMS));
    for &addr in upstreams {
        if out.len() >= MAX_SPLIT_DNS_UPSTREAMS {
            break;
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Check whether `qname` equals `domain` or is a strict subdomain of `domain`
/// on a DNS label boundary (ASCII case-insensitive).
#[must_use]
pub fn is_subdomain_or_equal(qname: &str, domain: &str) -> bool {
    if qname.is_empty() || domain.is_empty() {
        return false;
    }
    if qname.len() == domain.len() {
        return qname.eq_ignore_ascii_case(domain);
    }
    if qname.len() > domain.len() {
        let split_at = qname.len() - domain.len();
        return qname.as_bytes()[split_at - 1] == b'.'
            && qname[split_at..].eq_ignore_ascii_case(domain);
    }
    false
}

impl SplitDnsTable {
    /// Build a [`SplitDnsTable`] from local and controller rules.
    ///
    /// - Domains are normalized via [`validate_domain`]; invalid domains or
    ///   rules with zero upstreams are skipped.
    /// - Local rules win: a controller rule for a local rule's domain, or for
    ///   a name under it, is dropped, and local rules come first when
    ///   enforcing [`MAX_SPLIT_DNS_RULES`].
    /// - Upstreams per rule are deduplicated and capped at
    ///   [`MAX_SPLIT_DNS_UPSTREAMS`].
    /// - Rules are ordered deterministically by descending domain length (then
    ///   lexicographically) so the first match is always the longest suffix.
    #[must_use]
    pub fn build(local: &[SplitDnsRule], ctrl: &[SplitDnsRule]) -> Self {
        let mut merged: BTreeMap<String, SplitDnsRule> = BTreeMap::new();

        for rule in local {
            let Ok(domain) = validate_domain(&rule.domain) else {
                continue;
            };
            let upstreams = cap_dedup_upstreams(&rule.upstreams);
            if upstreams.is_empty() {
                continue;
            }
            if merged.len() < MAX_SPLIT_DNS_RULES || merged.contains_key(&domain) {
                merged.insert(
                    domain.clone(),
                    SplitDnsRule {
                        domain,
                        upstreams,
                        origin: RuleOrigin::Local,
                    },
                );
            }
        }

        for rule in ctrl {
            let Ok(domain) = validate_domain(&rule.domain) else {
                continue;
            };
            let taken = |r: &SplitDnsRule| match r.origin {
                RuleOrigin::Local => is_subdomain_or_equal(&domain, &r.domain),
                RuleOrigin::Controller => domain == r.domain,
            };
            if merged.values().any(taken) {
                continue;
            }
            if merged.len() >= MAX_SPLIT_DNS_RULES {
                break;
            }
            let upstreams = cap_dedup_upstreams(&rule.upstreams);
            if upstreams.is_empty() {
                continue;
            }
            merged.insert(
                domain.clone(),
                SplitDnsRule {
                    domain,
                    upstreams,
                    origin: RuleOrigin::Controller,
                },
            );
        }

        let mut rules: Vec<SplitDnsRule> = merged.into_values().collect();
        rules.sort_by(|a, b| {
            b.domain
                .len()
                .cmp(&a.domain.len())
                .then_with(|| a.domain.cmp(&b.domain))
        });

        Self { rules }
    }

    /// Find the longest label-boundary suffix rule matching `qname_lower`.
    #[must_use]
    pub fn match_domain(&self, qname_lower: &str) -> Option<&SplitDnsRule> {
        let q = qname_lower.strip_suffix('.').unwrap_or(qname_lower);
        if q.is_empty() {
            return None;
        }
        self.rules
            .iter()
            .find(|rule| is_subdomain_or_equal(q, &rule.domain))
    }

    /// Return all merged rules in deterministic longest-suffix order.
    #[must_use]
    pub fn rules(&self) -> &[SplitDnsRule] {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn a_local_rule_wins_over_more_specific_controller_rules() {
        let rule = |domain: &str, upstream: &str, origin| SplitDnsRule {
            domain: domain.to_owned(),
            upstreams: vec![upstream.parse().unwrap()],
            origin,
        };
        let local = [
            rule("corp.example", "10.0.0.1:53", RuleOrigin::Local),
            rule("a.b.other.example", "10.0.0.2:53", RuleOrigin::Local),
        ];
        let ctrl = [
            rule("db.corp.example", "192.0.2.1:53", RuleOrigin::Controller),
            rule("CORP.example", "192.0.2.1:53", RuleOrigin::Controller),
            rule("notcorp.example", "192.0.2.1:53", RuleOrigin::Controller),
            rule("b.other.example", "192.0.2.1:53", RuleOrigin::Controller),
            rule("c.b.other.example", "192.0.2.2:53", RuleOrigin::Controller),
        ];
        let table = SplitDnsTable::build(&local, &ctrl);
        let of = |name: &str| table.match_domain(name).unwrap().domain.as_str();
        assert_eq!(of("x.db.corp.example"), "corp.example");
        assert_eq!(of("notcorp.example"), "notcorp.example");
        // A controller rule above a local one keeps the rest of its names,
        // and one above another controller rule changes nothing.
        assert_eq!(of("x.a.b.other.example"), "a.b.other.example");
        assert_eq!(of("x.b.other.example"), "b.other.example");
        assert_eq!(of("c.b.other.example"), "c.b.other.example");
        assert_eq!(table.rules().len(), 5);
    }

    fn rule(domain: &str, upstreams: &[SocketAddr], origin: RuleOrigin) -> SplitDnsRule {
        SplitDnsRule {
            domain: domain.to_owned(),
            upstreams: upstreams.to_vec(),
            origin,
        }
    }

    #[test]
    fn validate_domain_normalization_and_boundaries() {
        assert_eq!(
            validate_domain("Corp.Example.COM.").unwrap(),
            "corp.example.com"
        );
        assert_eq!(validate_domain("a-1.b-2").unwrap(), "a-1.b-2");
        assert!(validate_domain("single").is_err());

        // Exact 63-byte label and exact 253-byte domain succeed.
        let label63 = "a".repeat(63);
        let two_label = format!("{label63}.com");
        assert_eq!(validate_domain(&two_label).unwrap(), two_label);

        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes
        let max253 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(61));
        assert_eq!(max253.len(), 253);
        assert_eq!(validate_domain(&max253).unwrap(), max253);
        assert_eq!(validate_domain(&format!("{max253}.")).unwrap(), max253);

        // 254 bytes rejected.
        let over254 = format!("{label63}.{label63}.{label63}.{}", "b".repeat(62));
        assert_eq!(over254.len(), 254);
        assert!(validate_domain(&over254).is_err());

        // 64-byte label rejected.
        assert!(validate_domain(&"a".repeat(64)).is_err());
    }

    #[test]
    fn validate_domain_rejects_invalid_inputs() {
        for bad in [
            "",
            ".",
            "..",
            ".example.com",
            "example..com",
            "example.com..",
            "-leading.example",
            "trailing-.example",
            "bad_char.example",
            "space label.example",
            "café.example",
        ] {
            assert!(
                validate_domain(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn parse_and_validate_upstream_valid_and_invalid() {
        let self_ips = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        ];

        assert_eq!(
            parse_and_validate_upstream("10.0.0.53", &self_ips).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53)), 53)
        );
        assert_eq!(
            parse_and_validate_upstream("10.0.0.53:5353", &self_ips).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53)), 5353)
        );
        assert_eq!(
            parse_and_validate_upstream("2001:db8::53", &self_ips).unwrap(),
            SocketAddr::new(IpAddr::V6("2001:db8::53".parse().unwrap()), 53)
        );
        assert_eq!(
            parse_and_validate_upstream("[2001:db8::53]:8053", &self_ips).unwrap(),
            SocketAddr::new(IpAddr::V6("2001:db8::53".parse().unwrap()), 8053)
        );

        // Reject port 0, unspecified, multicast, self IPs, and unparseable strings.
        for bad in [
            "10.0.0.53:0",
            "[2001:db8::1]:0",
            "0.0.0.0",
            "0.0.0.0:53",
            "::",
            "[::]:53",
            "224.0.0.251",
            "224.0.0.251:5353",
            "ff02::fb",
            "127.0.0.1",
            "127.0.0.1:5353",
            "fd00::1",
            "[fd00::1]:53",
            "not-an-ip",
            "",
        ] {
            assert!(
                parse_and_validate_upstream(bad, &self_ips).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn build_local_overrides_ctrl_and_caps_rules_and_upstreams() {
        let local_ip: SocketAddr = "10.0.0.1:53".parse().unwrap();
        let ctrl_ip: SocketAddr = "10.0.0.2:53".parse().unwrap();
        let many_upstreams: Vec<SocketAddr> = (1..=8)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, i)), 53))
            .collect();

        let local = vec![
            rule("Corp.Example.", &many_upstreams, RuleOrigin::Local),
            rule("invalid..domain", &[local_ip], RuleOrigin::Local),
            rule("empty.example", &[], RuleOrigin::Local),
        ];
        let ctrl = vec![
            rule("corp.example", &[ctrl_ip], RuleOrigin::Controller),
            rule("eng.corp.example", &[ctrl_ip], RuleOrigin::Controller),
            rule("other.dept.example", &[ctrl_ip], RuleOrigin::Controller),
        ];

        let table = SplitDnsTable::build(&local, &ctrl);
        assert_eq!(table.rules().len(), 2);

        // Longest domain comes first.
        assert_eq!(table.rules()[0].domain, "other.dept.example");
        assert_eq!(table.rules()[0].origin, RuleOrigin::Controller);
        assert_eq!(table.rules()[1].domain, "corp.example");
        assert_eq!(table.rules()[1].origin, RuleOrigin::Local);
        assert_eq!(table.rules()[1].upstreams.len(), MAX_SPLIT_DNS_UPSTREAMS);
        assert_eq!(table.rules()[1].upstreams, many_upstreams[..4]);

        // Cap total rules to MAX_SPLIT_DNS_RULES (64), prioritizing local over controller.
        let local_many: Vec<SplitDnsRule> = (0..40)
            .map(|i| rule(&format!("l{i}.example"), &[local_ip], RuleOrigin::Local))
            .collect();
        let ctrl_many: Vec<SplitDnsRule> = (0..40)
            .map(|i| rule(&format!("c{i}.example"), &[ctrl_ip], RuleOrigin::Controller))
            .collect();
        let capped = SplitDnsTable::build(&local_many, &ctrl_many);
        assert_eq!(capped.rules().len(), MAX_SPLIT_DNS_RULES);
        assert_eq!(
            capped
                .rules()
                .iter()
                .filter(|r| r.origin == RuleOrigin::Local)
                .count(),
            40
        );
        assert_eq!(
            capped
                .rules()
                .iter()
                .filter(|r| r.origin == RuleOrigin::Controller)
                .count(),
            24
        );
    }

    #[test]
    fn match_domain_longest_suffix_and_label_boundary() {
        let up_root: SocketAddr = "10.0.0.1:53".parse().unwrap();
        let up_sub: SocketAddr = "10.0.0.2:53".parse().unwrap();

        let table = SplitDnsTable::build(
            &[
                rule("corp.example", &[up_root], RuleOrigin::Local),
                rule("a.corp.example", &[up_sub], RuleOrigin::Local),
            ],
            &[],
        );

        // Exact matches.
        assert_eq!(
            table.match_domain("corp.example").unwrap().upstreams,
            vec![up_root]
        );
        assert_eq!(
            table.match_domain("a.corp.example").unwrap().upstreams,
            vec![up_sub]
        );

        // Longest-suffix match wins for subdomains of a.corp.example.
        assert_eq!(
            table.match_domain("db.a.corp.example").unwrap().domain,
            "a.corp.example"
        );
        assert_eq!(
            table.match_domain("b.corp.example").unwrap().domain,
            "corp.example"
        );
        // Trailing dot and uppercase handled cleanly.
        assert_eq!(
            table.match_domain("DB.A.CORP.EXAMPLE.").unwrap().domain,
            "a.corp.example"
        );

        // Label-boundary safety: `notcorp.example` must NOT match `corp.example`.
        assert!(table.match_domain("notcorp.example").is_none());
        assert!(table.match_domain("nota.corp.example").unwrap().domain == "corp.example");
        assert!(table.match_domain("").is_none());
        assert!(table.match_domain(".").is_none());
        assert!(table.match_domain("example").is_none());
        // Kills `||` -> `&&` in `is_subdomain_or_equal`: empty domain with trailing dot qname.
        assert!(!is_subdomain_or_equal("a.", ""));
        assert!(!is_subdomain_or_equal("", "corp.example"));
    }

    #[test]
    fn upstream_ipv4_mapped_and_exact_rule_cap_boundaries() {
        let self_v4 = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1));
        // IPv4-mapped IPv6 unspecified, multicast, and self IP must be rejected
        // (kills `||` -> `&&` in `parse_and_validate_upstream`).
        assert!(parse_and_validate_upstream("[::ffff:0.0.0.0]:53", &[]).is_err());
        assert!(parse_and_validate_upstream("[::ffff:224.0.0.1]:53", &[]).is_err());
        assert!(parse_and_validate_upstream("[::ffff:10.99.0.1]:53", &[self_v4]).is_err());

        // Building with 65 distinct local rules must cap strictly at MAX_SPLIT_DNS_RULES (64)
        // (kills `<` -> `<=` in `SplitDnsTable::build`).
        let up: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let local_rules: Vec<SplitDnsRule> = (0..=MAX_SPLIT_DNS_RULES)
            .map(|i| rule(&format!("d{i}.example"), &[up], RuleOrigin::Local))
            .collect();
        let table = SplitDnsTable::build(&local_rules, &[]);
        assert_eq!(table.rules().len(), MAX_SPLIT_DNS_RULES);
    }
}
