//! Pure, zero-I/O DNS query router against [`NameTable`] and [`SplitDnsTable`].
//!
//! Implements Track 2 §2 routing semantics: authoritative mesh forward/reverse
//! lookups, RFC 2308 synthetic `SOA` for `NODATA`/`NXDOMAIN`, optional Track 3
//! unicast DNS-SD hook, longest-suffix split-DNS forwarding, and fallback/
//! `REFUSED` (`EDE 18`) handling.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use yip_membership::names::{NameTable, ResolvedName};

use crate::split::{is_subdomain_or_equal, SplitDnsTable};
use crate::wire::{DnsQuery, DnsResponse, EdeCode, QType, RData, Rcode, ResourceRecord};

const CLASS_IN: u16 = 1;
const POSITIVE_TTL_SECS: u32 = 60;
const NEGATIVE_TTL_SECS: u32 = 15;

/// Extension hook for Track 3 unicast DNS-SD service discovery under `mesh_domain`.
pub trait ServiceCatalog {
    /// Resolve a unicast DNS-SD query under `mesh_domain`.
    ///
    /// Returns `Some(records)` when the name is known to the service catalog
    /// (an empty `Vec` produces an authoritative `NODATA` response with a
    /// synthetic `SOA`), or `None` to fall through to normal mesh handling.
    fn resolve_unicast_sd(
        &self,
        qname_lower: &str,
        qtype: u16,
        mesh_domain: &str,
    ) -> Option<Vec<ResourceRecord>>;
}

/// Routing decision returned by [`resolve_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAction {
    /// Reply locally with an encoded DNS response.
    Respond(DnsResponse),
    /// Forward the query to the matched split-DNS rule's upstream resolvers.
    ForwardSplit {
        upstreams: Vec<SocketAddr>,
        domain: String,
    },
    /// Forward the query to configured fallback upstream resolvers.
    ForwardFallback,
}

/// Parse an `ip6.arpa` reverse DNS name (32 reversed hex nibble labels) into an [`Ipv6Addr`].
#[must_use]
pub fn parse_reverse_ipv6(qname_lower: &str) -> Option<Ipv6Addr> {
    let trimmed = qname_lower.strip_suffix('.').unwrap_or(qname_lower);
    let suffix = ".ip6.arpa";
    if trimmed.len() <= suffix.len() {
        return None;
    }
    let split_at = trimmed.len() - suffix.len();
    if !trimmed.as_bytes()[split_at..].eq_ignore_ascii_case(suffix.as_bytes()) {
        return None;
    }
    let prefix = &trimmed[..split_at];

    let mut nibbles = [0u8; 32];
    let mut count = 0usize;
    for label in prefix.split('.') {
        if count >= 32 || label.len() != 1 {
            return None;
        }
        let b = label.as_bytes()[0];
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        nibbles[count] = val;
        count += 1;
    }
    if count != 32 {
        return None;
    }

    let mut octets = [0u8; 16];
    for (i, byte) in octets.iter_mut().enumerate() {
        let hi = nibbles[31 - 2 * i];
        let lo = nibbles[30 - 2 * i];
        *byte = (hi << 4) | lo;
    }
    Some(Ipv6Addr::from(octets))
}

/// Parse an `in-addr.arpa` reverse DNS name (4 reversed decimal octet labels) into an [`Ipv4Addr`].
#[must_use]
pub fn parse_reverse_ipv4(qname_lower: &str) -> Option<Ipv4Addr> {
    let trimmed = qname_lower.strip_suffix('.').unwrap_or(qname_lower);
    let suffix = ".in-addr.arpa";
    if trimmed.len() <= suffix.len() {
        return None;
    }
    let split_at = trimmed.len() - suffix.len();
    if !trimmed.as_bytes()[split_at..].eq_ignore_ascii_case(suffix.as_bytes()) {
        return None;
    }
    let prefix = &trimmed[..split_at];

    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for label in prefix.split('.') {
        if count >= 4 || label.is_empty() {
            return None;
        }
        if label.len() > 1 && label.starts_with('0') {
            return None;
        }
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        octets[count] = label.parse::<u8>().ok()?;
        count += 1;
    }
    if count != 4 {
        return None;
    }

    Some(Ipv4Addr::new(octets[3], octets[2], octets[1], octets[0]))
}

/// Route a decoded [`DnsQuery`] against the mesh [`NameTable`], optional
/// [`ServiceCatalog`], and [`SplitDnsTable`].
#[must_use]
pub fn resolve_query(
    query: &DnsQuery,
    names: &NameTable,
    mesh_domain: &str,
    mesh_ipv4_cidr: Option<(Ipv4Addr, u8)>,
    split: &SplitDnsTable,
    has_fallback: bool,
    services: Option<&dyn ServiceCatalog>,
) -> DnsAction {
    if query.qclass != CLASS_IN {
        return DnsAction::Respond(refused_response(query, has_fallback));
    }

    let mesh_domain = mesh_domain
        .strip_suffix('.')
        .unwrap_or(mesh_domain)
        .to_ascii_lowercase();
    let qname_lower = query.qname_labels_lower.join(".");

    // 1. Queries under `mesh_domain` (device forward lookup + unicast DNS-SD + zone apex).
    if !mesh_domain.is_empty() && is_subdomain_or_equal(&qname_lower, &mesh_domain) {
        // Exact single-label device under `.<mesh_domain>` found in `NameTable`.
        if let Some(prefix) = strip_domain_suffix(&qname_lower, &mesh_domain) {
            if !prefix.contains('.') {
                if let Some(entry) = names.by_name(prefix) {
                    return DnsAction::Respond(respond_mesh_device(
                        query,
                        &qname_lower,
                        entry,
                        &mesh_domain,
                        has_fallback,
                    ));
                }
            }
        }

        // Unicast DNS-SD hook (Track 3).
        if let Some(catalog) = services {
            if let Some(rrs) = catalog.resolve_unicast_sd(&qname_lower, query.qtype, &mesh_domain) {
                return DnsAction::Respond(if rrs.is_empty() {
                    nodata_response(query, &mesh_domain, has_fallback)
                } else {
                    authoritative_answer(query, rrs, has_fallback)
                });
            }
        }

        // Zone apex (`<mesh_domain>` itself): answer SOA or NODATA.
        if qname_lower == mesh_domain {
            if query.qtype == QType::Soa.to_u16() {
                return DnsAction::Respond(authoritative_answer(
                    query,
                    vec![synthetic_soa(&mesh_domain)],
                    has_fallback,
                ));
            }
            return DnsAction::Respond(nodata_response(query, &mesh_domain, has_fallback));
        }

        // Unknown name under `.<mesh_domain>` → authoritative NXDOMAIN + synthetic SOA.
        return DnsAction::Respond(nxdomain_response(query, &mesh_domain, has_fallback));
    }

    // 2. Bare single-label mesh forward lookup (`<device>`).
    if query.qname_labels_lower.len() == 1 {
        if let Some(entry) = names.by_name(&qname_lower) {
            return DnsAction::Respond(respond_mesh_device(
                query,
                &qname_lower,
                entry,
                &mesh_domain,
                has_fallback,
            ));
        }
        return if has_fallback {
            DnsAction::ForwardFallback
        } else {
            DnsAction::Respond(nxdomain_response(query, &mesh_domain, has_fallback))
        };
    }

    // 3. Mesh reverse lookup (`QTYPE == PTR`). An address that no device has
    // may still belong to a network with a split-DNS rule (a site's own ULA
    // prefix, say), so a rule comes before the NXDOMAIN.
    let split_rule = split.match_domain(&qname_lower);
    if query.qtype == QType::Ptr.to_u16() {
        if let Some(ip6) = parse_reverse_ipv6(&qname_lower) {
            if let Some(device) = names.by_ipv6(&ip6) {
                let rr = ResourceRecord {
                    name: format!("{qname_lower}."),
                    ttl: POSITIVE_TTL_SECS,
                    rdata: RData::Ptr(format!("{device}.{mesh_domain}.")),
                };
                return DnsAction::Respond(authoritative_answer(query, vec![rr], has_fallback));
            }
            if split_rule.is_none() && is_mesh_ipv6(ip6) {
                return DnsAction::Respond(nxdomain_response(query, &mesh_domain, has_fallback));
            }
        } else if let Some(ip4) = parse_reverse_ipv4(&qname_lower) {
            if let Some(device) = names.by_ipv4(&ip4) {
                let rr = ResourceRecord {
                    name: format!("{qname_lower}."),
                    ttl: POSITIVE_TTL_SECS,
                    rdata: RData::Ptr(format!("{device}.{mesh_domain}.")),
                };
                return DnsAction::Respond(authoritative_answer(query, vec![rr], has_fallback));
            }
            if split_rule.is_none()
                && mesh_ipv4_cidr.is_some_and(|(net, prefix)| ipv4_in_cidr(ip4, net, prefix))
            {
                return DnsAction::Respond(nxdomain_response(query, &mesh_domain, has_fallback));
            }
        }
    }

    // 4. Split-DNS longest-suffix match.
    if let Some(rule) = split_rule {
        return DnsAction::ForwardSplit {
            upstreams: rule.upstreams.clone(),
            domain: rule.domain.clone(),
        };
    }

    // 5. Unmatched external domain.
    if has_fallback {
        DnsAction::ForwardFallback
    } else {
        DnsAction::Respond(refused_response(query, has_fallback))
    }
}

fn strip_domain_suffix<'a>(qname_lower: &'a str, domain: &str) -> Option<&'a str> {
    if qname_lower.len() <= domain.len() {
        return None;
    }
    let split_at = qname_lower.len() - domain.len();
    if qname_lower.as_bytes()[split_at - 1] == b'.' && &qname_lower[split_at..] == domain {
        Some(&qname_lower[..split_at - 1])
    } else {
        None
    }
}

fn is_mesh_ipv6(ip: Ipv6Addr) -> bool {
    ip.octets()[0] == 0xfd
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 32 {
        return ip == net;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn synthetic_soa(mesh_domain: &str) -> ResourceRecord {
    ResourceRecord {
        name: format!("{mesh_domain}."),
        ttl: NEGATIVE_TTL_SECS,
        rdata: RData::Soa {
            mname: format!("ns.{mesh_domain}."),
            rname: format!("hostmaster.{mesh_domain}."),
            serial: 1,
            refresh: 60,
            retry: NEGATIVE_TTL_SECS,
            expire: 3600,
            minimum: NEGATIVE_TTL_SECS,
        },
    }
}

fn respond_mesh_device(
    query: &DnsQuery,
    qname_lower: &str,
    entry: &ResolvedName,
    mesh_domain: &str,
    has_fallback: bool,
) -> DnsResponse {
    match QType::from_u16(query.qtype) {
        QType::Aaaa => authoritative_answer(
            query,
            vec![ResourceRecord {
                name: format!("{qname_lower}."),
                ttl: POSITIVE_TTL_SECS,
                rdata: RData::Aaaa(entry.ipv6),
            }],
            has_fallback,
        ),
        QType::A => match entry.ipv4 {
            Some(ip4) => authoritative_answer(
                query,
                vec![ResourceRecord {
                    name: format!("{qname_lower}."),
                    ttl: POSITIVE_TTL_SECS,
                    rdata: RData::A(ip4),
                }],
                has_fallback,
            ),
            None => nodata_response(query, mesh_domain, has_fallback),
        },
        _ => nodata_response(query, mesh_domain, has_fallback),
    }
}

fn authoritative_answer(
    query: &DnsQuery,
    answers: Vec<ResourceRecord>,
    has_fallback: bool,
) -> DnsResponse {
    DnsResponse {
        id: query.id,
        rd: query.rd,
        ra: has_fallback,
        aa: true,
        rcode: Rcode::NoError,
        qname_raw: query.qname_raw.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
        answers,
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns_client_max: query.edns.map(|e| e.udp_payload_size),
        ede: None,
    }
}

fn nodata_response(query: &DnsQuery, mesh_domain: &str, has_fallback: bool) -> DnsResponse {
    DnsResponse {
        id: query.id,
        rd: query.rd,
        ra: has_fallback,
        aa: true,
        rcode: Rcode::NoError,
        qname_raw: query.qname_raw.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
        answers: Vec::new(),
        authorities: vec![synthetic_soa(mesh_domain)],
        additionals: Vec::new(),
        edns_client_max: query.edns.map(|e| e.udp_payload_size),
        ede: None,
    }
}

fn nxdomain_response(query: &DnsQuery, mesh_domain: &str, has_fallback: bool) -> DnsResponse {
    DnsResponse {
        id: query.id,
        rd: query.rd,
        ra: has_fallback,
        aa: true,
        rcode: Rcode::NxDomain,
        qname_raw: query.qname_raw.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
        answers: Vec::new(),
        authorities: vec![synthetic_soa(mesh_domain)],
        additionals: Vec::new(),
        edns_client_max: query.edns.map(|e| e.udp_payload_size),
        ede: None,
    }
}

fn refused_response(query: &DnsQuery, has_fallback: bool) -> DnsResponse {
    DnsResponse {
        id: query.id,
        rd: query.rd,
        ra: has_fallback,
        aa: false,
        rcode: Rcode::Refused,
        qname_raw: query.qname_raw.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns_client_max: query.edns.map(|e| e.udp_payload_size),
        ede: Some(EdeCode::Prohibited),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split::{RuleOrigin, SplitDnsRule};
    use crate::wire::Edns0;
    use yip_membership::names::{NameClaim, NameSource};

    const MESH: &str = "yip.internal";

    fn make_query(labels: &[&str], qtype: QType, qclass: u16) -> DnsQuery {
        let mut qname_raw = Vec::new();
        for l in labels {
            qname_raw.push(l.len() as u8);
            qname_raw.extend_from_slice(l.as_bytes());
        }
        qname_raw.push(0);
        DnsQuery {
            id: 0x1234,
            rd: true,
            opcode: 0,
            qname_raw,
            qname_labels_lower: labels.iter().map(|s| s.to_ascii_lowercase()).collect(),
            qtype: qtype.to_u16(),
            qclass,
            edns: Some(Edns0 {
                udp_payload_size: 1232,
                version: 0,
                dnssec_ok: false,
            }),
        }
    }

    fn sample_names() -> NameTable {
        NameTable::build([
            NameClaim {
                node_id: [1; 16],
                base_name: "laptop".to_owned(),
                is_ca_pinned: true,
                first_issued_at: 100,
                source: NameSource::CaPinned,
                ipv6: Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 1),
                ipv4: Some(Ipv4Addr::new(100, 64, 0, 1)),
            },
            NameClaim {
                node_id: [2; 16],
                base_name: "v6only".to_owned(),
                is_ca_pinned: true,
                first_issued_at: 200,
                source: NameSource::CaPinned,
                ipv6: Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2),
                ipv4: None,
            },
        ])
    }

    fn sample_split() -> SplitDnsTable {
        SplitDnsTable::build(
            &[
                SplitDnsRule {
                    domain: "corp.example".to_owned(),
                    upstreams: vec!["10.0.0.53:53".parse().unwrap()],
                    origin: RuleOrigin::Local,
                },
                SplitDnsRule {
                    domain: "a.corp.example".to_owned(),
                    upstreams: vec!["10.0.1.53:53".parse().unwrap()],
                    origin: RuleOrigin::Local,
                },
            ],
            &[],
        )
    }

    struct MockCatalog;
    impl ServiceCatalog for MockCatalog {
        fn resolve_unicast_sd(
            &self,
            qname_lower: &str,
            qtype: u16,
            mesh_domain: &str,
        ) -> Option<Vec<ResourceRecord>> {
            if qname_lower == format!("_services._dns-sd._udp.{mesh_domain}")
                && qtype == QType::Ptr.to_u16()
            {
                return Some(vec![ResourceRecord {
                    name: format!("{qname_lower}."),
                    ttl: 60,
                    rdata: RData::Ptr(format!("_ssh._tcp.{mesh_domain}.")),
                }]);
            }
            if qname_lower == format!("_empty._tcp.{mesh_domain}") {
                return Some(Vec::new());
            }
            None
        }
    }

    #[test]
    fn non_in_class_is_refused_with_ede_prohibited() {
        let names = sample_names();
        let split = sample_split();
        let q = make_query(&["laptop", "yip", "internal"], QType::Aaaa, 3); // CH class
        match resolve_query(&q, &names, MESH, None, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::Refused);
                assert!(!resp.aa);
                assert_eq!(resp.ede, Some(EdeCode::Prohibited));
            }
            other => panic!("expected Respond(Refused), got {other:?}"),
        }
    }

    #[test]
    fn mesh_forward_lookup_aaaa_a_nodata_and_case_insensitivity() {
        let names = sample_names();
        let split = sample_split();

        // AAAA hit on FQDN with mixed case (RFC 4343 raw bytes preserved).
        let q_aaaa = make_query(&["LaPtOp", "YiP", "InTeRnAl"], QType::Aaaa, 1);
        match resolve_query(&q_aaaa, &names, MESH, None, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert_eq!(resp.qname_raw, q_aaaa.qname_raw);
                assert_eq!(resp.answers.len(), 1);
                assert_eq!(resp.answers[0].name, "laptop.yip.internal.");
                assert_eq!(resp.answers[0].ttl, 60);
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Aaaa(Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 1))
                );
            }
            other => panic!("expected AAAA answer, got {other:?}"),
        }

        // Bare single-label A hit.
        let q_a = make_query(&["laptop"], QType::A, 1);
        match resolve_query(&q_a, &names, MESH, None, &split, false, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert_eq!(resp.answers.len(), 1);
                assert_eq!(resp.answers[0].name, "laptop.");
                assert_eq!(resp.answers[0].ttl, 60);
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::A(Ipv4Addr::new(100, 64, 0, 1))
                );
            }
            other => panic!("expected A answer, got {other:?}"),
        }

        // A query on IPv6-only node → NOERROR (AA=1) + synthetic SOA (NODATA, TTL 15s).
        let q_v6only_a = make_query(&["v6only", "yip", "internal"], QType::A, 1);
        match resolve_query(&q_v6only_a, &names, MESH, None, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert!(resp.answers.is_empty());
                assert_eq!(resp.authorities.len(), 1);
                assert_eq!(resp.authorities[0].ttl, 15);
                assert!(matches!(
                    resp.authorities[0].rdata,
                    RData::Soa { minimum: 15, .. }
                ));
            }
            other => panic!("expected NODATA + SOA, got {other:?}"),
        }

        // Other QTYPEs (HTTPS, SVCB, TXT, MX) on known mesh node → NOERROR + SOA (never NXDOMAIN).
        for qt in [QType::Https, QType::Svcb, QType::Txt, QType::Mx, QType::Srv] {
            let q = make_query(&["laptop", "yip", "internal"], qt, 1);
            match resolve_query(&q, &names, MESH, None, &split, true, None) {
                DnsAction::Respond(resp) => {
                    assert_eq!(resp.rcode, Rcode::NoError, "qtype {qt:?} must not NXDOMAIN");
                    assert!(resp.aa);
                    assert!(resp.answers.is_empty());
                    assert_eq!(resp.authorities.len(), 1);
                    assert_eq!(resp.authorities[0].ttl, 15);
                }
                other => panic!("expected NODATA for {qt:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn mesh_forward_unknown_fqdn_and_bare_single_label() {
        let names = sample_names();
        let split = sample_split();

        // Unknown `.<mesh_domain>` → NXDOMAIN (AA=1) + synthetic SOA (TTL 15s), even with fallback.
        let q_unknown_fqdn = make_query(&["ghost", "yip", "internal"], QType::Aaaa, 1);
        match resolve_query(&q_unknown_fqdn, &names, MESH, None, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NxDomain);
                assert!(resp.aa);
                assert!(resp.answers.is_empty());
                assert_eq!(resp.authorities.len(), 1);
                assert_eq!(resp.authorities[0].ttl, 15);
                assert!(matches!(resp.authorities[0].rdata, RData::Soa { .. }));
            }
            other => panic!("expected NXDOMAIN + SOA, got {other:?}"),
        }

        // Unknown bare single-label with fallback → ForwardFallback.
        let q_bare = make_query(&["printer"], QType::A, 1);
        assert_eq!(
            resolve_query(&q_bare, &names, MESH, None, &split, true, None),
            DnsAction::ForwardFallback
        );

        // Unknown bare single-label without fallback → NXDOMAIN + synthetic SOA.
        match resolve_query(&q_bare, &names, MESH, None, &split, false, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NxDomain);
                assert!(resp.aa);
                assert_eq!(resp.authorities.len(), 1);
                assert_eq!(resp.authorities[0].ttl, 15);
            }
            other => panic!("expected NXDOMAIN + SOA, got {other:?}"),
        }
    }

    #[test]
    fn parse_reverse_ipv6_and_ipv4_valid_and_invalid() {
        let v6_name = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa";
        assert_eq!(
            parse_reverse_ipv6(v6_name),
            Some(Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 1))
        );
        // Trailing dot and uppercase hex accepted.
        assert_eq!(
            parse_reverse_ipv6(&format!("{}.", v6_name.to_ascii_uppercase())),
            Some(Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 1))
        );
        // Invalid counts, non-hex, multi-char nibble, wrong suffix.
        assert_eq!(parse_reverse_ipv6("1.0.ip6.arpa"), None);
        assert_eq!(parse_reverse_ipv6("ip6.arpa"), None);
        assert_eq!(
            parse_reverse_ipv6(
                "g.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa"
            ),
            None
        );
        assert_eq!(
            parse_reverse_ipv6(
                "10.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa"
            ),
            None
        );

        assert_eq!(
            parse_reverse_ipv4("1.0.64.100.in-addr.arpa"),
            Some(Ipv4Addr::new(100, 64, 0, 1))
        );
        assert_eq!(
            parse_reverse_ipv4("0.0.0.0.IN-ADDR.ARPA."),
            Some(Ipv4Addr::new(0, 0, 0, 0))
        );
        assert_eq!(parse_reverse_ipv4("256.0.64.100.in-addr.arpa"), None);
        assert_eq!(parse_reverse_ipv4("01.0.64.100.in-addr.arpa"), None);
        assert_eq!(parse_reverse_ipv4("+1.0.64.100.in-addr.arpa"), None);
        assert_eq!(parse_reverse_ipv4("1.64.100.in-addr.arpa"), None);
        assert_eq!(parse_reverse_ipv4("1.2.3.4.5.in-addr.arpa"), None);
        assert_eq!(parse_reverse_ipv4("in-addr.arpa"), None);
    }

    #[test]
    fn reverse_ptr_hit_in_mesh_miss_and_out_of_mesh_fallthrough() {
        let names = sample_names();
        let split = sample_split();
        let cidr = Some((Ipv4Addr::new(100, 64, 0, 0), 10));

        // IPv6 PTR hit.
        let v6_hit_labels: Vec<&str> =
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa"
                .split('.')
                .collect();
        let q_v6_hit = make_query(&v6_hit_labels, QType::Ptr, 1);
        match resolve_query(&q_v6_hit, &names, MESH, cidr, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert_eq!(resp.answers.len(), 1);
                assert_eq!(resp.answers[0].ttl, 60);
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Ptr("laptop.yip.internal.".to_owned())
                );
            }
            other => panic!("expected PTR hit, got {other:?}"),
        }

        // IPv6 PTR miss inside fd00::/8 → NXDOMAIN + SOA.
        let v6_miss_labels: Vec<&str> =
            "9.9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa"
                .split('.')
                .collect();
        let q_v6_miss = make_query(&v6_miss_labels, QType::Ptr, 1);
        match resolve_query(&q_v6_miss, &names, MESH, cidr, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NxDomain);
                assert!(resp.aa);
                assert_eq!(resp.authorities.len(), 1);
            }
            other => panic!("expected NXDOMAIN for fd00::/8 miss, got {other:?}"),
        }

        // IPv6 PTR outside fd00::/8 → falls through to ForwardFallback.
        let v6_ext_labels: Vec<&str> =
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
                .split('.')
                .collect();
        let q_v6_ext = make_query(&v6_ext_labels, QType::Ptr, 1);
        assert_eq!(
            resolve_query(&q_v6_ext, &names, MESH, cidr, &split, true, None),
            DnsAction::ForwardFallback
        );

        // IPv4 PTR hit.
        let q_v4_hit = make_query(&["1", "0", "64", "100", "in-addr", "arpa"], QType::Ptr, 1);
        match resolve_query(&q_v4_hit, &names, MESH, cidr, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Ptr("laptop.yip.internal.".to_owned())
                );
            }
            other => panic!("expected IPv4 PTR hit, got {other:?}"),
        }

        // IPv4 PTR miss inside mesh CIDR (100.64.0.0/10) → NXDOMAIN + SOA.
        let q_v4_miss = make_query(&["99", "0", "64", "100", "in-addr", "arpa"], QType::Ptr, 1);
        match resolve_query(&q_v4_miss, &names, MESH, cidr, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NxDomain);
                assert!(resp.aa);
                assert_eq!(resp.authorities.len(), 1);
            }
            other => panic!("expected NXDOMAIN for in-mesh IPv4 miss, got {other:?}"),
        }

        // IPv4 PTR outside mesh CIDR → falls through to ForwardFallback (or REFUSED without fallback).
        let q_v4_ext = make_query(&["8", "8", "8", "8", "in-addr", "arpa"], QType::Ptr, 1);
        assert_eq!(
            resolve_query(&q_v4_ext, &names, MESH, cidr, &split, true, None),
            DnsAction::ForwardFallback
        );
    }

    #[test]
    fn unicast_dns_sd_hook_and_zone_apex() {
        let names = sample_names();
        let split = sample_split();
        let catalog = MockCatalog;

        let q_sd = make_query(
            &["_services", "_dns-sd", "_udp", "yip", "internal"],
            QType::Ptr,
            1,
        );
        match resolve_query(&q_sd, &names, MESH, None, &split, true, Some(&catalog)) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert_eq!(resp.answers.len(), 1);
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Ptr("_ssh._tcp.yip.internal.".to_owned())
                );
            }
            other => panic!("expected DNS-SD answer, got {other:?}"),
        }

        // Empty Vec from catalog → authoritative NODATA + synthetic SOA.
        let q_empty = make_query(&["_empty", "_tcp", "yip", "internal"], QType::Ptr, 1);
        match resolve_query(&q_empty, &names, MESH, None, &split, true, Some(&catalog)) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert!(resp.answers.is_empty());
                assert_eq!(resp.authorities.len(), 1);
            }
            other => panic!("expected DNS-SD NODATA, got {other:?}"),
        }

        // Zone apex SOA returns synthetic SOA in answers; other qtype returns NODATA.
        let q_soa = make_query(&["yip", "internal"], QType::Soa, 1);
        match resolve_query(&q_soa, &names, MESH, None, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert_eq!(resp.answers.len(), 1);
                assert!(matches!(resp.answers[0].rdata, RData::Soa { .. }));
            }
            other => panic!("expected apex SOA answer, got {other:?}"),
        }

        let q_apex_a = make_query(&["yip", "internal"], QType::A, 1);
        match resolve_query(&q_apex_a, &names, MESH, None, &split, true, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::NoError);
                assert!(resp.aa);
                assert!(resp.answers.is_empty());
                assert_eq!(resp.authorities.len(), 1);
            }
            other => panic!("expected apex NODATA, got {other:?}"),
        }
    }

    #[test]
    fn split_dns_forwarding_and_unmatched_external() {
        let names = sample_names();
        let split = sample_split();

        let q_split = make_query(&["db", "a", "corp", "example"], QType::A, 1);
        assert_eq!(
            resolve_query(&q_split, &names, MESH, None, &split, false, None),
            DnsAction::ForwardSplit {
                upstreams: vec!["10.0.1.53:53".parse().unwrap()],
                domain: "a.corp.example".to_owned(),
            }
        );

        let q_ext = make_query(&["example", "org"], QType::Aaaa, 1);
        assert_eq!(
            resolve_query(&q_ext, &names, MESH, None, &split, true, None),
            DnsAction::ForwardFallback
        );

        match resolve_query(&q_ext, &names, MESH, None, &split, false, None) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.rcode, Rcode::Refused);
                assert!(!resp.aa);
                assert_eq!(resp.ede, Some(EdeCode::Prohibited));
            }
            other => panic!("expected Respond(Refused), got {other:?}"),
        }
    }

    #[test]
    fn reverse_parsers_never_panic_on_non_ascii_utf8_and_cidr_edge_cases() {
        // Multi-byte UTF-8 where `len - suffix.len()` lands inside a char.
        assert_eq!(parse_reverse_ipv6("ééééa.é"), None);
        assert_eq!(parse_reverse_ipv4("ééééééa.é"), None);

        // /0 matches every IPv4; /32 matches only the exact host.
        assert!(ipv4_in_cidr(
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::UNSPECIFIED,
            0
        ));
        assert!(ipv4_in_cidr(
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            32
        ));
        assert!(!ipv4_in_cidr(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(100, 64, 0, 1),
            32
        ));

        // Kills `&&` -> `||` in `strip_domain_suffix`: dot at `split_at - 1`
        // with a different suffix of the same length must return `None`.
        assert_eq!(strip_domain_suffix("a.abc.defghijk", "yip.internal"), None);
        // Matching suffix without preceding dot must also return `None`.
        assert_eq!(strip_domain_suffix("notyip.internal", "yip.internal"), None);
        assert_eq!(
            strip_domain_suffix("laptop.yip.internal", "yip.internal"),
            Some("laptop")
        );
    }

    #[test]
    fn a_split_rule_for_a_reverse_zone_beats_the_mesh_nxdomain() {
        let v6 = "9.9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa";
        let v4 = "9.0.99.10.in-addr.arpa";
        let rule = |domain: &str| SplitDnsRule {
            domain: domain.to_owned(),
            upstreams: vec!["192.0.2.1:53".parse().unwrap()],
            origin: RuleOrigin::Local,
        };
        let split = SplitDnsTable::build(
            &[rule("d.c.b.a.0.0.d.f.ip6.arpa"), rule("99.10.in-addr.arpa")],
            &[],
        );
        let cidr = Some((Ipv4Addr::new(10, 99, 0, 0), 24));
        for (name, with_rules) in [(v6, true), (v4, true), (v6, false), (v4, false)] {
            let labels: Vec<&str> = name.split('.').collect();
            let query = make_query(&labels, QType::Ptr, 1);
            let table = if with_rules {
                split.clone()
            } else {
                SplitDnsTable::default()
            };
            let names = NameTable::default();
            let action = resolve_query(&query, &names, "yip.internal", cidr, &table, true, None);
            assert_eq!(
                matches!(action, DnsAction::ForwardSplit { .. }),
                with_rules,
                "{name}"
            );
            if let DnsAction::Respond(r) = action {
                assert_eq!(r.rcode, Rcode::NxDomain);
            }
        }
    }
}
