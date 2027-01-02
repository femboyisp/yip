//! Pure, zero-I/O mDNS / DNS-SD wire codec, RFC 6762 / RFC 6763 hygiene,
//! collision-safe rewriter, packet splitter, and bounded [`PeerServiceCatalog`].
//!
//! Implements Track 3 §3–§4 pure protocol logic:
//! - Panic-free mDNS packet parsing (`PTR`, `SRV`, `TXT`, `A`, `AAAA`, `NSEC`,
//!   gracefully skipping unknown RR types).
//! - RFC 6762 §18.14 uncompressed `NSEC` Next Domain Name encoding and
//!   `0x8000` cache-flush discipline (never set on `PTR` or legacy unicast).
//! - Cross-mesh query sanitization (allowlist filtering, `QU` clearing,
//!   Known-Answer stripping) and RFC 6762 §7.1 Known-Answer Suppression.
//! - Allowlist response filtering, self-hosted collision-safe `SRV.target` +
//!   `A`/`AAAA` rewriting, and `fe80::/10` stripping for LAN-behind-node services.
//! - Response splitting to `<= MDNS_MAX_MESH_PAYLOAD` (1232 B).
//! - `<device>.local` synthesis from Track 1's [`NameTable`].
//! - Bounded [`PeerServiceCatalog`] enforcing per-peer quotas, `TTL=0` goodbye
//!   eviction (excluding `NSEC`), and Track 2 [`ServiceCatalog`] unicast DNS-SD.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use yip_membership::ids::NodeId;
use yip_membership::names::NameTable;

use crate::resolver::ServiceCatalog;
use crate::wire::{try_encode_domain_name, QType, RData, ResourceRecord};

/// Maximum mDNS payload carried inside a single mesh `EncryptedControl` frame.
pub const MDNS_MAX_MESH_PAYLOAD: usize = 1232;
/// Maximum TTL (in seconds) accepted on reflected records from remote mesh peers.
pub const MDNS_MAX_INBOUND_TTL_SECS: u32 = 120;
/// RFC 6762 hard ceiling for a single resource record.
pub const MDNS_MAX_SINGLE_RR: usize = 9000;
/// RFC 6762 §10.2 cache-flush bit in the RR class field.
pub const MDNS_CACHE_FLUSH_BIT: u16 = 0x8000;
/// RFC 6762 §5.4 unicast-response (`QU`) bit in the question class field.
pub const MDNS_QU_BIT: u16 = 0x8000;
/// Maximum reflected service instances cached per mesh peer.
pub const MDNS_MAX_INSTANCES_PER_PEER: usize = 16;
/// Maximum byte length of a single reflected `TXT` record.
pub const MDNS_MAX_TXT_BYTES: usize = 512;
/// Maximum total cached catalog bytes retained per mesh peer.
pub const MDNS_MAX_CATALOG_BYTES_PER_PEER: usize = 4096;
/// DNS RR type code for `NSEC` (RFC 4034).
pub const MDNS_TYPE_NSEC: u16 = 47;

const DNS_HEADER_LEN: usize = 12;
const MAX_LABEL_LEN: usize = 63;
const MAX_NAME_WIRE_LEN: usize = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;
const LOCAL_NAME_TTL_SECS: u32 = 60;
const UNICAST_SD_TTL_SECS: u32 = 60;
const SERVICES_ENUM_LOCAL: &str = "_services._dns-sd._udp.local";

/// Validate and canonicalize a DNS-SD service type string.
///
/// Accepts `_<service>._(tcp|udp)` with an optional trailing `.local` or
/// `.local.` suffix (case-insensitive) and returns canonical lowercase
/// `_<service>._(tcp|udp)`.
pub fn validate_service_type(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("mDNS service type must not be empty".to_owned());
    }
    if !trimmed.is_ascii() {
        return Err("mDNS service type must be ASCII".to_owned());
    }

    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let lower = no_dot.to_ascii_lowercase();
    let base = lower.strip_suffix(".local").unwrap_or(&lower);

    let mut parts = base.split('.');
    let Some(service) = parts.next() else {
        return Err("mDNS service type must be _<service>._(tcp|udp)".to_owned());
    };
    let Some(proto) = parts.next() else {
        return Err("mDNS service type must be _<service>._(tcp|udp)".to_owned());
    };
    if parts.next().is_some() {
        return Err(
            "mDNS service type must have exactly two labels: _<service>._(tcp|udp)".to_owned(),
        );
    }

    if proto != "_tcp" && proto != "_udp" {
        return Err(format!(
            "mDNS service protocol must be _tcp or _udp, got {proto:?}"
        ));
    }

    let Some(svc_name) = service.strip_prefix('_') else {
        return Err("mDNS service label must start with '_'".to_owned());
    };
    if svc_name.is_empty() {
        return Err("mDNS service name must not be empty".to_owned());
    }
    if service.len() > MAX_LABEL_LEN {
        return Err(format!(
            "mDNS service label exceeds maximum length of {MAX_LABEL_LEN} bytes"
        ));
    }
    if svc_name.starts_with('-') || svc_name.ends_with('-') {
        return Err("mDNS service name must not start or end with '-'".to_owned());
    }
    if !svc_name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err("mDNS service name may only contain ASCII letters, digits, and '-'".to_owned());
    }

    Ok(format!("{service}.{proto}"))
}

/// Decoded mDNS question entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub qu: bool,
}

/// Decoded mDNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsRecord {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub cache_flush: bool,
    pub ttl: u32,
    pub rdata: MdnsRData,
}

/// Supported mDNS / DNS-SD resource record payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsRData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    Txt(Vec<Vec<u8>>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Nsec {
        next_domain: String,
        types: Vec<u16>,
    },
}

impl MdnsRData {
    /// Return the DNS RR type code corresponding to this payload variant.
    #[must_use]
    pub const fn rtype(&self) -> u16 {
        match self {
            Self::A(_) => QType::A.to_u16(),
            Self::Aaaa(_) => QType::Aaaa.to_u16(),
            Self::Ptr(_) => QType::Ptr.to_u16(),
            Self::Txt(_) => QType::Txt.to_u16(),
            Self::Srv { .. } => QType::Srv.to_u16(),
            Self::Nsec { .. } => MDNS_TYPE_NSEC,
        }
    }
}

/// Decoded mDNS packet (query or response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsPacket {
    pub id: u16,
    pub is_response: bool,
    pub questions: Vec<MdnsQuestion>,
    pub answers: Vec<MdnsRecord>,
    pub additionals: Vec<MdnsRecord>,
}

/// Parse a raw mDNS UDP payload into an [`MdnsPacket`].
///
/// Panic-free and bounds-checked. Supports `A`, `AAAA`, `PTR`, `TXT`, `SRV`,
/// and `NSEC`; unknown RR types are validated for bounds and gracefully skipped
/// so real Avahi/Bonjour packets parse cleanly.
#[must_use]
pub fn parse_mdns_packet(buf: &[u8]) -> Option<MdnsPacket> {
    if buf.len() < DNS_HEADER_LEN {
        return None;
    }

    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags >> 15) != 0;
    let opcode = (flags >> 11) & 0x0F;
    let rcode = flags & 0x0F;

    // RFC 6762 §18.3 / §18.11: ignore non-zero OPCODE or RCODE.
    if opcode != 0 || rcode != 0 {
        return None;
    }

    let qdcount = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    let ancount = usize::from(u16::from_be_bytes([buf[6], buf[7]]));
    let nscount = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    let arcount = usize::from(u16::from_be_bytes([buf[10], buf[11]]));

    let mut offset = DNS_HEADER_LEN;

    let mut questions = Vec::with_capacity(qdcount.min(32));
    for _ in 0..qdcount {
        let (name, next) = parse_mdns_name(buf, offset)?;
        if next + 4 > buf.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let raw_qclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        questions.push(MdnsQuestion {
            name,
            qtype,
            qclass: raw_qclass & !MDNS_QU_BIT,
            qu: (raw_qclass & MDNS_QU_BIT) != 0,
        });
        offset = next + 4;
    }

    let mut answers = Vec::with_capacity(ancount.min(32));
    for _ in 0..ancount {
        let (rec, next) = parse_mdns_rr(buf, offset)?;
        if let Some(r) = rec {
            answers.push(r);
        }
        offset = next;
    }

    // Skip Authority section (e.g., tie-breaking records in probes) while
    // still verifying wire bounds.
    for _ in 0..nscount {
        let (_, next) = parse_mdns_rr(buf, offset)?;
        offset = next;
    }

    let mut additionals = Vec::with_capacity(arcount.min(32));
    for _ in 0..arcount {
        let (rec, next) = parse_mdns_rr(buf, offset)?;
        if let Some(r) = rec {
            additionals.push(r);
        }
        offset = next;
    }

    Some(MdnsPacket {
        id,
        is_response,
        questions,
        answers,
        additionals,
    })
}

/// Encode an [`MdnsPacket`] into wire format.
///
/// Enforces:
/// - RFC 6762 §18.14: `NSEC` Next Domain Name is ALWAYS encoded uncompressed.
/// - RFC 6762 §10.2: `0x8000` cache-flush bit is set on unique records (`A`,
///   `AAAA`, `SRV`, `TXT`, `NSEC`) ONLY when `rec.cache_flush && !legacy_unicast`;
///   NEVER on `PTR` records or when `legacy_unicast == true`.
#[must_use]
pub fn encode_mdns_packet(pkt: &MdnsPacket, legacy_unicast: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.resize(DNS_HEADER_LEN, 0);

    let flags: u16 = if pkt.is_response {
        0x8400 // QR = 1, AA = 1 (RFC 6762 §18.2, §18.4)
    } else {
        0x0000
    };

    out[0..2].copy_from_slice(&pkt.id.to_be_bytes());
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[4..6].copy_from_slice(
        &u16::try_from(pkt.questions.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out[6..8].copy_from_slice(
        &u16::try_from(pkt.answers.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(
        &u16::try_from(pkt.additionals.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );

    let mut qdcount = 0u16;
    for q in &pkt.questions {
        let q_start = out.len();
        if !try_encode_domain_name(&q.name, &mut out) {
            out.truncate(q_start);
            continue;
        }
        out.extend_from_slice(&q.qtype.to_be_bytes());
        let wire_qclass = (q.qclass & !MDNS_QU_BIT) | if q.qu { MDNS_QU_BIT } else { 0 };
        out.extend_from_slice(&wire_qclass.to_be_bytes());
        qdcount = qdcount.saturating_add(1);
    }

    let mut ancount = 0u16;
    for rec in &pkt.answers {
        if encode_mdns_rr(rec, legacy_unicast, &mut out) {
            ancount = ancount.saturating_add(1);
        }
    }
    let mut arcount = 0u16;
    for rec in &pkt.additionals {
        if encode_mdns_rr(rec, legacy_unicast, &mut out) {
            arcount = arcount.saturating_add(1);
        }
    }

    out[4..6].copy_from_slice(&qdcount.to_be_bytes());
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out[10..12].copy_from_slice(&arcount.to_be_bytes());

    out
}

/// Sanitize a local mDNS query before reflecting it across the mesh.
///
/// - Filters questions to allowlisted service types (exact `<svc>.local` or
///   instance `<inst>.<svc>.local`) plus `_services._dns-sd._udp.local` when
///   `allowlist` is non-empty.
/// - Clears `QU` (`qu = false`) so remote LAN responders reply via multicast.
/// - Strips Known-Answers and Additionals (`answers.clear()`, `additionals.clear()`).
/// - Returns `None` if `pkt.is_response`, `allowlist.is_empty()`, or no
///   questions survive.
#[must_use]
pub fn sanitize_cross_mesh_query(pkt: &MdnsPacket, allowlist: &[String]) -> Option<MdnsPacket> {
    if pkt.is_response || allowlist.is_empty() {
        return None;
    }

    let normalized_allowlist = normalize_allowlist(allowlist);
    if normalized_allowlist.is_empty() {
        return None;
    }

    let mut kept = Vec::new();
    let mut seen_questions: BTreeSet<(String, u16, u16)> = BTreeSet::new();
    for q in &pkt.questions {
        if !is_valid_mdns_name(&q.name) {
            continue;
        }
        let qname = normalize_name(&q.name);
        let allowed = qname == SERVICES_ENUM_LOCAL
            || normalized_allowlist.iter().any(|svc| {
                let svc_local = format!("{svc}.local");
                qname == svc_local || is_instance_of_service(&qname, &svc_local)
            });
        let clean_qclass = q.qclass & !MDNS_QU_BIT;
        if allowed && seen_questions.insert((qname, q.qtype, clean_qclass)) {
            kept.push(MdnsQuestion {
                name: q.name.clone(),
                qtype: q.qtype,
                qclass: clean_qclass,
                qu: false,
            });
        }
    }

    if kept.is_empty() {
        return None;
    }

    Some(MdnsPacket {
        id: 0,
        is_response: false,
        questions: kept,
        answers: Vec::new(),
        additionals: Vec::new(),
    })
}

/// Apply RFC 6762 §7.1 Known-Answer Suppression.
///
/// Skips any answer in `answers` (with `ttl > 0`) that matches a record in
/// `known_answers` (case-insensitive owner name, RR type, class, and RDATA)
/// whose TTL is at least half of the answer's TTL
/// (`u64::from(ka.ttl) * 2 >= u64::from(ans.ttl)`).
#[must_use]
pub fn apply_known_answer_suppression(
    answers: Vec<MdnsRecord>,
    known_answers: &[MdnsRecord],
) -> Vec<MdnsRecord> {
    if known_answers.is_empty() {
        return answers;
    }

    answers
        .into_iter()
        .filter(|ans| {
            if ans.ttl == 0 {
                return true;
            }
            !known_answers.iter().any(|ka| {
                records_match_for_suppression(ans, ka)
                    && u64::from(ka.ttl) * 2 >= u64::from(ans.ttl)
            })
        })
        .collect()
}

/// Filter an incoming LAN mDNS response against `allowlist` and apply
/// collision-safe rewriting for self-hosted services.
///
/// - Drops all records not belonging to an allowlisted `_<service>._(tcp|udp).local`
///   service (or `_services._dns-sd._udp.local` PTR pointing to one) and drops
///   `A`/`AAAA` records not referenced by an allowlisted `SRV.target`.
/// - **Self-hosted collision-safe rewriting:** if any `A`/`AAAA` for an
///   allowlisted `SRV.target` matches an IP in `local_host_ips`, rewrites
///   `SRV.target` and the accompanying `A`/`AAAA` owner names to
///   `<resolved_node_name>.local` and replaces their IPs with `overlay_ipv6`
///   (and `overlay_ipv4` if `Some`).
/// - **LAN-behind-node services:** strips unroutable `fe80::/10` link-local
///   IPv6 addresses (`is_unicast_link_local()`) while preserving routable LAN IPs.
#[must_use]
pub fn filter_and_rewrite_response(
    pkt: &MdnsPacket,
    allowlist: &[String],
    local_host_ips: &[IpAddr],
    resolved_node_name: &str,
    overlay_ipv6: Ipv6Addr,
    overlay_ipv4: Option<Ipv4Addr>,
) -> Vec<MdnsRecord> {
    if !pkt.is_response {
        return Vec::new();
    }

    let normalized_allowlist = normalize_allowlist(allowlist);
    if normalized_allowlist.is_empty() {
        return Vec::new();
    }

    let all_records: Vec<&MdnsRecord> = pkt.answers.iter().chain(pkt.additionals.iter()).collect();

    // First pass: collect allowed PTR/TXT/SRV records and referenced SRV targets.
    let mut kept_non_addr: Vec<MdnsRecord> = Vec::new();
    let mut srv_targets: BTreeSet<String> = BTreeSet::new();

    for rec in &all_records {
        let owner_norm = normalize_name(&rec.name);
        match &rec.rdata {
            MdnsRData::Ptr(target) => {
                let target_norm = normalize_name(target);
                let is_enum_ptr = owner_norm == SERVICES_ENUM_LOCAL
                    && normalized_allowlist
                        .iter()
                        .any(|svc| target_norm == format!("{svc}.local"));
                let is_service_ptr = normalized_allowlist
                    .iter()
                    .any(|svc| owner_norm == format!("{svc}.local"));
                if is_enum_ptr || is_service_ptr {
                    let mut cloned = (*rec).clone();
                    cloned.cache_flush = false;
                    kept_non_addr.push(cloned);
                }
            }
            MdnsRData::Txt(_) => {
                let allowed = normalized_allowlist
                    .iter()
                    .any(|svc| is_instance_of_service(&owner_norm, &format!("{svc}.local")));
                if allowed {
                    kept_non_addr.push((*rec).clone());
                }
            }
            MdnsRData::Srv { target, .. } => {
                let allowed = normalized_allowlist
                    .iter()
                    .any(|svc| is_instance_of_service(&owner_norm, &format!("{svc}.local")));
                if allowed {
                    srv_targets.insert(normalize_name(target));
                    kept_non_addr.push((*rec).clone());
                }
            }
            MdnsRData::A(_) | MdnsRData::Aaaa(_) | MdnsRData::Nsec { .. } => {}
        }
    }

    // Second pass: inspect A/AAAA records for referenced SRV targets to detect
    // self-hosted targets (any IP matching `local_host_ips`).
    let mut self_hosted_targets: BTreeSet<String> = BTreeSet::new();
    let mut self_hosted_ttl: Option<u32> = None;
    let mut lan_addr_records: Vec<MdnsRecord> = Vec::new();

    for rec in &all_records {
        let owner_norm = normalize_name(&rec.name);
        if !srv_targets.contains(&owner_norm) {
            continue;
        }
        match rec.rdata {
            MdnsRData::A(v4) if local_host_ips.contains(&IpAddr::V4(v4)) => {
                self_hosted_targets.insert(owner_norm);
                self_hosted_ttl = Some(self_hosted_ttl.map_or(rec.ttl, |t| t.max(rec.ttl)));
            }
            MdnsRData::Aaaa(v6) if local_host_ips.contains(&IpAddr::V6(v6)) => {
                self_hosted_targets.insert(owner_norm);
                self_hosted_ttl = Some(self_hosted_ttl.map_or(rec.ttl, |t| t.max(rec.ttl)));
            }
            _ => {}
        }
    }

    let base_node_name = resolved_node_name
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let base_node_name = base_node_name
        .strip_suffix(".local")
        .unwrap_or(&base_node_name);
    let rewritten_host = format!("{base_node_name}.local");

    // Rewrite SRV targets for self-hosted services.
    for rec in &mut kept_non_addr {
        if let MdnsRData::Srv { target, .. } = &mut rec.rdata {
            if self_hosted_targets.contains(&normalize_name(target)) {
                *target = rewritten_host.clone();
            }
        }
    }

    // Collect non-self-hosted LAN address records (stripping fe80::/10).
    for rec in &all_records {
        let owner_norm = normalize_name(&rec.name);
        if !srv_targets.contains(&owner_norm) || self_hosted_targets.contains(&owner_norm) {
            continue;
        }
        match rec.rdata {
            MdnsRData::A(_) => lan_addr_records.push((*rec).clone()),
            MdnsRData::Aaaa(v6) if !v6.is_unicast_link_local() => {
                lan_addr_records.push((*rec).clone());
            }
            _ => {}
        }
    }

    let mut out = kept_non_addr;

    // Emit rewritten overlay AAAA (and optional A) once for self-hosted services.
    if !self_hosted_targets.is_empty() {
        let ttl = self_hosted_ttl.unwrap_or(LOCAL_NAME_TTL_SECS);
        out.push(MdnsRecord {
            name: rewritten_host.clone(),
            rtype: QType::Aaaa.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl,
            rdata: MdnsRData::Aaaa(overlay_ipv6),
        });
        if let Some(v4) = overlay_ipv4 {
            out.push(MdnsRecord {
                name: rewritten_host,
                rtype: QType::A.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl,
                rdata: MdnsRData::A(v4),
            });
        }
    }

    out.extend(lan_addr_records);
    out
}

/// Split a slice of [`MdnsRecord`]s into compliant mDNS response packets each
/// `<= MDNS_MAX_MESH_PAYLOAD` (1232 bytes).
///
/// Any single RR that alone exceeds `MDNS_MAX_MESH_PAYLOAD` (or
/// `MDNS_MAX_SINGLE_RR`) is dropped and counted in the returned
/// `oversized_dropped_count`.
#[must_use]
pub fn split_response_packets(records: &[MdnsRecord]) -> (Vec<Vec<u8>>, usize) {
    if records.is_empty() {
        return (Vec::new(), 0);
    }

    let mut packets = Vec::new();
    let mut oversized_dropped = 0usize;
    let mut current_batch: Vec<MdnsRecord> = Vec::new();
    let mut current_len = DNS_HEADER_LEN;
    let mut scratch = Vec::with_capacity(128);

    for rec in records {
        scratch.clear();
        if !encode_mdns_rr(rec, false, &mut scratch) {
            oversized_dropped += 1;
            continue;
        }
        let rr_len = scratch.len();

        if rr_len > MDNS_MAX_SINGLE_RR || DNS_HEADER_LEN + rr_len > MDNS_MAX_MESH_PAYLOAD {
            oversized_dropped += 1;
            continue;
        }

        if !current_batch.is_empty() && current_len + rr_len > MDNS_MAX_MESH_PAYLOAD {
            let pkt = MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: std::mem::take(&mut current_batch),
                additionals: Vec::new(),
            };
            packets.push(encode_mdns_packet(&pkt, false));
            current_len = DNS_HEADER_LEN;
        }

        current_batch.push(rec.clone());
        current_len += rr_len;
    }

    if !current_batch.is_empty() {
        let pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: current_batch,
            additionals: Vec::new(),
        };
        packets.push(encode_mdns_packet(&pkt, false));
    }

    (packets, oversized_dropped)
}

/// Answer `<device>.local` `A`/`AAAA`/`ANY` queries directly from Track 1's
/// [`NameTable`] (TTL 60s, `cache_flush = !legacy_unicast`, honoring
/// Known-Answer Suppression).
#[must_use]
pub fn synthesize_local_name_response(
    query: &MdnsPacket,
    names: &NameTable,
    legacy_unicast: bool,
) -> Option<Vec<u8>> {
    if query.is_response {
        return None;
    }

    let mut answers = Vec::new();
    let mut seen_questions: BTreeSet<(String, u16)> = BTreeSet::new();
    let mut seen_answers: BTreeSet<(String, u16)> = BTreeSet::new();
    for q in &query.questions {
        if q.qclass != CLASS_IN && q.qclass != CLASS_ANY {
            continue;
        }
        let qname = normalize_name(&q.name);
        if !seen_questions.insert((qname.clone(), q.qtype)) {
            continue;
        }
        let Some(device) = qname.strip_suffix(".local") else {
            continue;
        };
        if device.is_empty() || device.contains('.') {
            continue;
        }
        let Some(entry) = names.by_name(device) else {
            continue;
        };

        let owner = format!("{}.local", entry.name);
        let want_aaaa = q.qtype == QType::Aaaa.to_u16() || q.qtype == QType::Any.to_u16();
        let want_a = q.qtype == QType::A.to_u16() || q.qtype == QType::Any.to_u16();

        if want_aaaa && seen_answers.insert((owner.clone(), QType::Aaaa.to_u16())) {
            answers.push(MdnsRecord {
                name: owner.clone(),
                rtype: QType::Aaaa.to_u16(),
                class: CLASS_IN,
                cache_flush: !legacy_unicast,
                ttl: LOCAL_NAME_TTL_SECS,
                rdata: MdnsRData::Aaaa(entry.ipv6),
            });
        }
        if want_a {
            if let Some(v4) = entry.ipv4 {
                if seen_answers.insert((owner.clone(), QType::A.to_u16())) {
                    answers.push(MdnsRecord {
                        name: owner,
                        rtype: QType::A.to_u16(),
                        class: CLASS_IN,
                        cache_flush: !legacy_unicast,
                        ttl: LOCAL_NAME_TTL_SECS,
                        rdata: MdnsRData::A(v4),
                    });
                }
            }
        }
    }

    let answers = apply_known_answer_suppression(answers, &query.answers);
    if answers.is_empty() {
        return None;
    }

    let resp = MdnsPacket {
        id: if legacy_unicast { query.id } else { 0 },
        is_response: true,
        questions: if legacy_unicast {
            query.questions.clone()
        } else {
            Vec::new()
        },
        answers,
        additionals: Vec::new(),
    };

    Some(encode_mdns_packet(&resp, legacy_unicast))
}

/// Compute a deterministic 32-byte SHA-256 fingerprint over a normalized,
/// order-independent RRset for the 2-second reflection dedupe cache.
///
/// Distinguishes `ttl == 0` (goodbye) from `ttl > 0` (live) while ignoring
/// small positive TTL differences so identical live RRsets deduplicate cleanly.
#[must_use]
pub fn rrset_fingerprint(records: &[MdnsRecord]) -> [u8; 32] {
    let mut canonical: Vec<Vec<u8>> = records.iter().map(canonical_record_bytes).collect();
    canonical.sort();
    canonical.dedup();

    let mut payload = Vec::new();
    payload.extend_from_slice(
        &u32::try_from(canonical.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for item in &canonical {
        payload.extend_from_slice(&u32::try_from(item.len()).unwrap_or(u32::MAX).to_be_bytes());
        payload.extend_from_slice(item);
    }

    sha256(&payload)
}

/// Errors returned when a peer's reflected records violate [`PeerServiceCatalog`] quotas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogQuotaError {
    /// Peer exceeded [`MDNS_MAX_INSTANCES_PER_PEER`].
    TooManyInstances { peer: NodeId, limit: usize },
    /// A single `TXT` record exceeded [`MDNS_MAX_TXT_BYTES`].
    TxtTooLarge { len: usize, limit: usize },
    /// Peer exceeded [`MDNS_MAX_CATALOG_BYTES_PER_PEER`].
    CatalogBytesExceeded {
        peer: NodeId,
        bytes: usize,
        limit: usize,
    },
}

impl fmt::Display for CatalogQuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyInstances { limit, .. } => {
                write!(f, "peer exceeded max mDNS service instances ({limit})")
            }
            Self::TxtTooLarge { len, limit } => {
                write!(f, "mDNS TXT record ({len} B) exceeds limit ({limit} B)")
            }
            Self::CatalogBytesExceeded { bytes, limit, .. } => {
                write!(f, "peer mDNS catalog ({bytes} B) exceeds limit ({limit} B)")
            }
        }
    }
}

impl std::error::Error for CatalogQuotaError {}

/// Summary of a reflected service instance stored in [`PeerServiceCatalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectedServiceInfo {
    pub peer: NodeId,
    pub service_type: String,
    pub instance_name: String,
    pub target: Option<String>,
    pub port: Option<u16>,
    pub txt: Vec<Vec<u8>>,
    pub addresses: Vec<IpAddr>,
}

/// Bounded per-peer reflected DNS-SD service catalog.
///
/// Enforces per-peer quotas (`16` instances, `512 B` TXT, `4 KiB` total bytes),
/// emits `TTL = 0` goodbye records (excluding `NSEC`) on peer eviction, and
/// implements Track 2's [`ServiceCatalog`] for unicast DNS-SD resolution.
#[derive(Debug, Default, Clone)]
pub struct PeerServiceCatalog {
    peers: BTreeMap<NodeId, Vec<MdnsRecord>>,
}

impl PeerServiceCatalog {
    /// Create an empty [`PeerServiceCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest reflected mDNS records received from `peer`.
    ///
    /// Enforces [`MDNS_MAX_TXT_BYTES`], [`MDNS_MAX_INSTANCES_PER_PEER`], and
    /// [`MDNS_MAX_CATALOG_BYTES_PER_PEER`] atomically (the peer's catalog is
    /// unchanged if a quota check fails). Records with `ttl == 0` remove
    /// matching entries from the peer's catalog.
    ///
    /// Returns the number of records processed.
    pub fn ingest_peer_records(
        &mut self,
        peer: NodeId,
        records: &[MdnsRecord],
    ) -> Result<usize, CatalogQuotaError> {
        let deduped = deduplicate_mdns_records(records);
        for rec in &deduped {
            if let MdnsRData::Txt(chunks) = &rec.rdata {
                let txt_len = txt_wire_len(chunks);
                if txt_len > MDNS_MAX_TXT_BYTES {
                    return Err(CatalogQuotaError::TxtTooLarge {
                        len: txt_len,
                        limit: MDNS_MAX_TXT_BYTES,
                    });
                }
            }
        }

        let mut candidate = self.peers.get(&peer).cloned().unwrap_or_default();
        for rec in &deduped {
            if rec.ttl == 0 {
                candidate.retain(|existing| !records_match_for_suppression(existing, rec));
                continue;
            }
            match &rec.rdata {
                // Unique-per-owner RRsets: replace existing record of same owner+type.
                MdnsRData::Srv { .. } | MdnsRData::Txt(_) | MdnsRData::Nsec { .. } => {
                    let owner_norm = normalize_name(&rec.name);
                    let rtype = rec.rdata.rtype();
                    candidate.retain(|existing| {
                        !(normalize_name(&existing.name) == owner_norm
                            && existing.rdata.rtype() == rtype)
                    });
                    candidate.push(rec.clone());
                }
                // Shared / multi-valued RRsets: deduplicate by (owner, type, rdata).
                MdnsRData::Ptr(_) | MdnsRData::A(_) | MdnsRData::Aaaa(_) => {
                    candidate.retain(|existing| !records_match_for_suppression(existing, rec));
                    candidate.push(rec.clone());
                }
            }
        }

        let instances = count_peer_instances(&candidate);
        if instances > MDNS_MAX_INSTANCES_PER_PEER {
            return Err(CatalogQuotaError::TooManyInstances {
                peer,
                limit: MDNS_MAX_INSTANCES_PER_PEER,
            });
        }

        let total_bytes = estimate_catalog_bytes(&candidate);
        if total_bytes > MDNS_MAX_CATALOG_BYTES_PER_PEER {
            return Err(CatalogQuotaError::CatalogBytesExceeded {
                peer,
                bytes: total_bytes,
                limit: MDNS_MAX_CATALOG_BYTES_PER_PEER,
            });
        }

        if candidate.is_empty() {
            self.peers.remove(&peer);
        } else {
            self.peers.insert(peer, candidate);
        }

        Ok(deduped.len())
    }

    /// Return `true` if `peer` currently owns a cached record matching `rec`
    /// (case-insensitive owner, RR type, class, and RDATA). Used to authorize
    /// inbound `TTL = 0` Goodbye records so a peer cannot evict another peer's
    /// or LAN host's records.
    #[must_use]
    pub fn peer_owns_record(&self, peer: &NodeId, rec: &MdnsRecord) -> bool {
        self.peers.get(peer).is_some_and(|records| {
            records
                .iter()
                .any(|existing| records_match_for_suppression(existing, rec))
        })
    }

    /// Return `true` if any peer other than `exclude_peer` currently owns a
    /// cached record matching `rec` (case-insensitive owner, RR type, class,
    /// and RDATA). Used to suppress LAN `TTL = 0` Goodbyes for records still
    /// advertised by another peer.
    #[must_use]
    pub fn any_other_peer_owns_record(&self, exclude_peer: &NodeId, rec: &MdnsRecord) -> bool {
        self.peers.iter().any(|(peer, records)| {
            peer != exclude_peer
                && records
                    .iter()
                    .any(|existing| records_match_for_suppression(existing, rec))
        })
    }

    /// Return the deduplicated, lowercased normalized `SRV.target` hostnames
    /// currently cached for `peer`.
    #[must_use]
    pub fn peer_srv_targets(&self, peer: &NodeId) -> Vec<String> {
        let Some(records) = self.peers.get(peer) else {
            return Vec::new();
        };
        let mut targets = BTreeSet::new();
        for rec in records {
            if let MdnsRData::Srv { target, .. } = &rec.rdata {
                targets.insert(normalize_name(target));
            }
        }
        targets.into_iter().collect()
    }

    /// Remove `peer` from the catalog and return RFC 6762 `TTL = 0` goodbye
    /// records for all previously cached records (excluding `NSEC`).
    pub fn evict_peer(&mut self, peer: &NodeId) -> Vec<MdnsRecord> {
        let Some(records) = self.peers.remove(peer) else {
            return Vec::new();
        };

        records
            .into_iter()
            .filter(|rec| !matches!(rec.rdata, MdnsRData::Nsec { .. }))
            .map(|mut rec| {
                rec.ttl = 0;
                // RFC 6762 §10.1: goodbye packets must clear the cache-flush bit.
                rec.cache_flush = false;
                rec
            })
            .collect()
    }

    /// Remove every peer from the catalog and return RFC 6762 `TTL = 0` goodbye
    /// records for all previously cached records (excluding `NSEC`).
    pub fn evict_all(&mut self) -> Vec<MdnsRecord> {
        let peers = std::mem::take(&mut self.peers);
        peers
            .into_values()
            .flatten()
            .filter(|rec| !matches!(rec.rdata, MdnsRData::Nsec { .. }))
            .map(|mut rec| {
                rec.ttl = 0;
                // RFC 6762 §10.1: goodbye packets must clear the cache-flush bit.
                rec.cache_flush = false;
                rec
            })
            .collect()
    }

    /// List all reflected service instances across all peers in deterministic order.
    #[must_use]
    pub fn list_services(&self) -> Vec<ReflectedServiceInfo> {
        let mut out = Vec::new();

        for (&peer, records) in &self.peers {
            let mut instances: BTreeMap<String, (String, String)> = BTreeMap::new();
            let mut srv_map: BTreeMap<String, (String, u16)> = BTreeMap::new();
            let mut txt_map: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
            let mut addr_map: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();

            for rec in records {
                let owner_norm = normalize_name(&rec.name);
                match &rec.rdata {
                    MdnsRData::Ptr(target) => {
                        if let Some(svc) = extract_service_type_from_local(&owner_norm) {
                            let target_norm = normalize_name(target);
                            instances
                                .entry(target_norm)
                                .or_insert_with(|| (svc, target.trim_end_matches('.').to_owned()));
                        }
                    }
                    MdnsRData::Srv { port, target, .. } => {
                        if let Some((_, svc)) = split_instance_and_service(&owner_norm) {
                            instances.entry(owner_norm.clone()).or_insert_with(|| {
                                (svc, rec.name.trim_end_matches('.').to_owned())
                            });
                            srv_map.insert(
                                owner_norm,
                                (target.trim_end_matches('.').to_owned(), *port),
                            );
                        }
                    }
                    MdnsRData::Txt(chunks) => {
                        if let Some((_, svc)) = split_instance_and_service(&owner_norm) {
                            instances.entry(owner_norm.clone()).or_insert_with(|| {
                                (svc, rec.name.trim_end_matches('.').to_owned())
                            });
                            txt_map.insert(owner_norm, chunks.clone());
                        }
                    }
                    MdnsRData::A(v4) => {
                        addr_map
                            .entry(owner_norm)
                            .or_default()
                            .insert(IpAddr::V4(*v4));
                    }
                    MdnsRData::Aaaa(v6) => {
                        addr_map
                            .entry(owner_norm)
                            .or_default()
                            .insert(IpAddr::V6(*v6));
                    }
                    MdnsRData::Nsec { .. } => {}
                }
            }

            for (inst_norm, (service_type, instance_name)) in instances {
                let (target, port) = match srv_map.get(&inst_norm) {
                    Some((t, p)) => (Some(t.clone()), Some(*p)),
                    None => (None, None),
                };
                let addresses = target
                    .as_deref()
                    .map(normalize_name)
                    .and_then(|t| addr_map.get(&t))
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                let txt = txt_map.get(&inst_norm).cloned().unwrap_or_default();

                out.push(ReflectedServiceInfo {
                    peer,
                    service_type,
                    instance_name,
                    target,
                    port,
                    txt,
                    addresses,
                });
            }
        }

        out
    }
}

impl ServiceCatalog for PeerServiceCatalog {
    fn resolve_unicast_sd(
        &self,
        qname_lower: &str,
        qtype: u16,
        mesh_domain: &str,
    ) -> Option<Vec<ResourceRecord>> {
        let domain = normalize_name(mesh_domain);
        if domain.is_empty() {
            return None;
        }
        let qname = normalize_name(qname_lower);
        let want_ptr = qtype == QType::Ptr.to_u16() || qtype == QType::Any.to_u16();
        let want_srv = qtype == QType::Srv.to_u16() || qtype == QType::Any.to_u16();
        let want_txt = qtype == QType::Txt.to_u16() || qtype == QType::Any.to_u16();
        let want_a = qtype == QType::A.to_u16() || qtype == QType::Any.to_u16();
        let want_aaaa = qtype == QType::Aaaa.to_u16() || qtype == QType::Any.to_u16();

        // 1. RFC 6763 §11 browse domain enumeration: `b._dns-sd._udp.<mesh_domain>`
        //    and `lb._dns-sd._udp.<mesh_domain>`.
        let b_name = format!("b._dns-sd._udp.{domain}");
        let lb_name = format!("lb._dns-sd._udp.{domain}");
        if qname == b_name || qname == lb_name {
            if want_ptr {
                return Some(vec![ResourceRecord {
                    name: format!("{qname}."),
                    ttl: UNICAST_SD_TTL_SECS,
                    rdata: RData::Ptr(format!("{domain}.")),
                }]);
            }
            return Some(Vec::new());
        }

        // 2. Service type enumeration: `_services._dns-sd._udp.<mesh_domain>`.
        let services_enum = format!("_services._dns-sd._udp.{domain}");
        if qname == services_enum {
            if !want_ptr {
                return Some(Vec::new());
            }
            let mut service_types: BTreeSet<String> = BTreeSet::new();
            for records in self.peers.values() {
                for rec in records {
                    let owner_norm = normalize_name(&rec.name);
                    if let MdnsRData::Ptr(target) = &rec.rdata {
                        if owner_norm == SERVICES_ENUM_LOCAL {
                            if let Some(svc) =
                                extract_service_type_from_local(&normalize_name(target))
                            {
                                service_types.insert(svc);
                            }
                        } else if let Some(svc) = extract_service_type_from_local(&owner_norm) {
                            service_types.insert(svc);
                        }
                    } else if let MdnsRData::Srv { .. } | MdnsRData::Txt(_) = &rec.rdata {
                        if let Some((_, svc)) = split_instance_and_service(&owner_norm) {
                            service_types.insert(svc);
                        }
                    }
                }
            }
            let rrs = service_types
                .into_iter()
                .map(|svc| ResourceRecord {
                    name: format!("{qname}."),
                    ttl: UNICAST_SD_TTL_SECS,
                    rdata: RData::Ptr(format!("{svc}.{domain}.")),
                })
                .collect();
            return Some(rrs);
        }

        // Must be a subdomain of `<mesh_domain>`.
        let suffix = format!(".{domain}");
        let prefix = qname.strip_suffix(&suffix)?;

        // 3. Service type PTR query: `_<svc>._(tcp|udp).<mesh_domain>`.
        if let Ok(svc) = validate_service_type(prefix) {
            let svc_local = format!("{svc}.local");
            let mut instances: BTreeSet<String> = BTreeSet::new();
            for records in self.peers.values() {
                for rec in records {
                    let owner_norm = normalize_name(&rec.name);
                    match &rec.rdata {
                        MdnsRData::Ptr(target) if owner_norm == svc_local => {
                            if let Some(inst_prefix) = normalize_name(target).strip_suffix(".local")
                            {
                                instances.insert(inst_prefix.to_owned());
                            }
                        }
                        MdnsRData::Srv { .. } | MdnsRData::Txt(_)
                            if is_instance_of_service(&owner_norm, &svc_local) =>
                        {
                            if let Some(inst_prefix) = owner_norm.strip_suffix(".local") {
                                instances.insert(inst_prefix.to_owned());
                            }
                        }
                        _ => {}
                    }
                }
            }
            if instances.is_empty() {
                return None;
            }
            if !want_ptr {
                return Some(Vec::new());
            }
            let rrs = instances
                .into_iter()
                .map(|inst_prefix| ResourceRecord {
                    name: format!("{qname}."),
                    ttl: UNICAST_SD_TTL_SECS,
                    rdata: RData::Ptr(format!("{inst_prefix}.{domain}.")),
                })
                .collect();
            return Some(rrs);
        }

        // 4. Service instance SRV / TXT query (`<instance>._<svc>._(tcp|udp).<mesh_domain>`)
        //    or cached LAN-behind-node host A / AAAA target (`<host>.<mesh_domain>`).
        let local_name = format!("{prefix}.local");
        let is_service_instance = split_instance_and_service(&local_name).is_some();
        if !is_service_instance && is_hazardous_hostname(prefix) {
            return None;
        }
        let mut found_owner = false;
        let mut out = Vec::new();
        let mut seen_v4: BTreeSet<Ipv4Addr> = BTreeSet::new();
        let mut seen_v6: BTreeSet<Ipv6Addr> = BTreeSet::new();
        for records in self.peers.values() {
            for rec in records {
                if normalize_name(&rec.name) != local_name {
                    continue;
                }
                match &rec.rdata {
                    MdnsRData::Srv {
                        priority,
                        weight,
                        port,
                        target,
                    } => {
                        if is_hazardous_hostname(target) {
                            continue;
                        }
                        found_owner = true;
                        if want_srv {
                            let rewritten_target = rewrite_local_to_mesh(target, &domain);
                            out.push(ResourceRecord {
                                name: format!("{qname}."),
                                ttl: rec.ttl.clamp(1, UNICAST_SD_TTL_SECS),
                                rdata: RData::Srv {
                                    priority: *priority,
                                    weight: *weight,
                                    port: *port,
                                    target: rewritten_target,
                                },
                            });
                        }
                    }
                    MdnsRData::Txt(chunks) => {
                        found_owner = true;
                        if want_txt {
                            out.push(ResourceRecord {
                                name: format!("{qname}."),
                                ttl: rec.ttl.clamp(1, UNICAST_SD_TTL_SECS),
                                rdata: RData::Txt(chunks.clone()),
                            });
                        }
                    }
                    MdnsRData::A(v4) => {
                        if is_hazardous_hostname(prefix) {
                            continue;
                        }
                        found_owner = true;
                        if want_a && seen_v4.insert(*v4) {
                            out.push(ResourceRecord {
                                name: format!("{qname}."),
                                ttl: rec.ttl.clamp(1, UNICAST_SD_TTL_SECS),
                                rdata: RData::A(*v4),
                            });
                        }
                    }
                    MdnsRData::Aaaa(v6) => {
                        if is_hazardous_hostname(prefix) {
                            continue;
                        }
                        found_owner = true;
                        if want_aaaa && seen_v6.insert(*v6) {
                            out.push(ResourceRecord {
                                name: format!("{qname}."),
                                ttl: rec.ttl.clamp(1, UNICAST_SD_TTL_SECS),
                                rdata: RData::Aaaa(*v6),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }

        if found_owner {
            Some(out)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Internal wire parsing & encoding helpers
// ---------------------------------------------------------------------------

/// Parse a DNS name with strict RFC 1035 compression pointer loop protection
/// (max 16 jumps, backward-only `>= 12`, label ≤ 63 B, total wire name ≤ 255 B),
/// preserving original UTF-8 label casing.
fn parse_mdns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    let mut labels = Vec::new();

    loop {
        let len_byte = *buf.get(pos)?;
        let tag = len_byte & 0xC0;

        if tag == 0xC0 {
            let low = *buf.get(pos + 1)?;
            let pos_u16 = u16::try_from(pos).ok()?;
            let jumps_u8 = u8::try_from(jumps).ok()?;
            let ptr = usize::from(crate::name_ptr::checked_compression_target(
                len_byte, low, pos_u16, jumps_u8,
            ));
            if ptr == 0 {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            jumps += 1;
            pos = ptr;
            continue;
        }

        if tag != 0 {
            return None;
        }

        let label_len = usize::from(len_byte);
        if label_len == 0 {
            let next = end_offset.unwrap_or(pos + 1);
            return Some((labels.join("."), next));
        }

        let label_start = pos + 1;
        let label_end = label_start.checked_add(label_len)?;
        let label_bytes = buf.get(label_start..label_end)?;

        if wire_len + 1 + label_len + 1 > MAX_NAME_WIRE_LEN {
            return None;
        }
        wire_len += 1 + label_len;

        let label_str = std::str::from_utf8(label_bytes).ok()?;
        // Reject labels containing '.' or NUL so wire labels can never create
        // empty/split labels (e.g. `\x08.desktop\x05local\x00` -> `.desktop.local`)
        // that bypass NameTable ownership checks and collapse on re-encode.
        // Note: RFC 6763 literal `.` in instance labels is intentionally rejected
        // until names carry full `\.` escaping.
        if label_bytes.contains(&b'.') || label_bytes.contains(&b'\0') {
            return None;
        }
        labels.push(label_str.to_owned());
        pos = label_end;
    }
}

/// Parse a single resource record. Returns `Some((Some(rec), next))` for
/// supported RR types, `Some((None, next))` for unknown RR types (gracefully
/// skipped), or `None` if malformed / truncated.
fn parse_mdns_rr(buf: &[u8], offset: usize) -> Option<(Option<MdnsRecord>, usize)> {
    let (name, pos) = parse_mdns_name(buf, offset)?;
    if pos + 10 > buf.len() {
        return None;
    }

    let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let raw_class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
    let rdlength = usize::from(u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]));
    let rdata_start = pos + 10;
    let rdata_end = rdata_start.checked_add(rdlength)?;
    if rdata_end > buf.len() {
        return None;
    }

    let class = raw_class & !MDNS_CACHE_FLUSH_BIT;
    let cache_flush = (raw_class & MDNS_CACHE_FLUSH_BIT) != 0;

    let rdata = match rtype {
        1 => {
            if rdlength != 4 {
                return None;
            }
            let octets: [u8; 4] = buf[rdata_start..rdata_end].try_into().ok()?;
            MdnsRData::A(Ipv4Addr::from(octets))
        }
        28 => {
            if rdlength != 16 {
                return None;
            }
            let octets: [u8; 16] = buf[rdata_start..rdata_end].try_into().ok()?;
            MdnsRData::Aaaa(Ipv6Addr::from(octets))
        }
        12 => {
            let (target, next) = parse_mdns_name(buf, rdata_start)?;
            if next != rdata_end {
                return None;
            }
            MdnsRData::Ptr(target)
        }
        16 => {
            let chunks = parse_txt_rdata(&buf[rdata_start..rdata_end])?;
            MdnsRData::Txt(chunks)
        }
        33 => {
            if rdlength < 6 {
                return None;
            }
            let priority = u16::from_be_bytes([buf[rdata_start], buf[rdata_start + 1]]);
            let weight = u16::from_be_bytes([buf[rdata_start + 2], buf[rdata_start + 3]]);
            let port = u16::from_be_bytes([buf[rdata_start + 4], buf[rdata_start + 5]]);
            let (target, next) = parse_mdns_name(buf, rdata_start + 6)?;
            if next != rdata_end {
                return None;
            }
            MdnsRData::Srv {
                priority,
                weight,
                port,
                target,
            }
        }
        MDNS_TYPE_NSEC => {
            let (next_domain, bitmap_start) = parse_mdns_name(buf, rdata_start)?;
            if bitmap_start > rdata_end {
                return None;
            }
            let types = parse_nsec_type_bitmaps(&buf[bitmap_start..rdata_end])?;
            MdnsRData::Nsec { next_domain, types }
        }
        _ => {
            // Unknown RR type (e.g., OPT, HINFO, A6): skip gracefully.
            return Some((None, rdata_end));
        }
    };

    Some((
        Some(MdnsRecord {
            name,
            rtype,
            class,
            cache_flush,
            ttl,
            rdata,
        }),
        rdata_end,
    ))
}

fn parse_txt_rdata(rdata: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        let end = pos.checked_add(len)?;
        if end > rdata.len() {
            return None;
        }
        chunks.push(rdata[pos..end].to_vec());
        pos = end;
    }
    Some(chunks)
}

fn parse_nsec_type_bitmaps(mut data: &[u8]) -> Option<Vec<u16>> {
    let mut types = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 {
            return None;
        }
        let window = u16::from(data[0]);
        let bitmap_len = usize::from(data[1]);
        if bitmap_len == 0 || bitmap_len > 32 || data.len() < 2 + bitmap_len {
            return None;
        }
        let bitmap = &data[2..2 + bitmap_len];
        for (byte_idx, &byte) in bitmap.iter().enumerate() {
            if byte == 0 {
                continue;
            }
            for bit in 0..8u16 {
                if (byte & (0x80 >> bit)) != 0 {
                    types.push((window << 8) | (u16::try_from(byte_idx).unwrap_or(0) * 8 + bit));
                }
            }
        }
        data = &data[2 + bitmap_len..];
    }
    Some(types)
}

fn encode_mdns_rr(rec: &MdnsRecord, legacy_unicast: bool, out: &mut Vec<u8>) -> bool {
    let rr_start = out.len();
    if !try_encode_domain_name(&rec.name, out) {
        out.truncate(rr_start);
        return false;
    }

    let rtype = rec.rdata.rtype();
    let set_flush = rec.cache_flush && !legacy_unicast && !matches!(rec.rdata, MdnsRData::Ptr(_));
    let wire_class =
        (rec.class & !MDNS_CACHE_FLUSH_BIT) | if set_flush { MDNS_CACHE_FLUSH_BIT } else { 0 };

    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&wire_class.to_be_bytes());
    out.extend_from_slice(&rec.ttl.to_be_bytes());

    let rdlen_pos = out.len();
    out.extend_from_slice(&0u16.to_be_bytes());
    let rdata_start = out.len();

    match &rec.rdata {
        MdnsRData::A(ip) => out.extend_from_slice(&ip.octets()),
        MdnsRData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
        MdnsRData::Ptr(target) => {
            if !try_encode_domain_name(target, out) {
                out.truncate(rr_start);
                return false;
            }
        }
        MdnsRData::Txt(chunks) => {
            if chunks.is_empty() {
                out.push(0);
            } else {
                for chunk in chunks {
                    if chunk.is_empty() {
                        out.push(0);
                    } else {
                        for part in chunk.chunks(255) {
                            out.push(u8::try_from(part.len()).unwrap_or(u8::MAX));
                            out.extend_from_slice(part);
                        }
                    }
                }
            }
        }
        MdnsRData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            if !try_encode_domain_name(target, out) {
                out.truncate(rr_start);
                return false;
            }
        }
        MdnsRData::Nsec { next_domain, types } => {
            // RFC 6762 §18.14: Next Domain Name MUST NOT be compressed.
            if !try_encode_domain_name(next_domain, out) {
                out.truncate(rr_start);
                return false;
            }
            encode_nsec_type_bitmaps(types, out);
        }
    }

    let Ok(rdlen) = u16::try_from(out.len() - rdata_start) else {
        out.truncate(rr_start);
        return false;
    };
    out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
    true
}

fn encode_nsec_type_bitmaps(types: &[u16], out: &mut Vec<u8>) {
    let mut windows: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    for &t in types {
        let win = (t >> 8) as u8;
        let low = (t & 0xFF) as usize;
        let entry = windows.entry(win).or_insert([0u8; 32]);
        entry[low / 8] |= 0x80 >> (low % 8);
    }

    for (win, bitmap) in windows {
        if let Some(last_nonzero) = bitmap.iter().rposition(|&b| b != 0) {
            let len = last_nonzero + 1;
            out.push(win);
            out.push(u8::try_from(len).unwrap_or(u8::MAX));
            out.extend_from_slice(&bitmap[..len]);
        }
    }
}

// ---------------------------------------------------------------------------
// Normalization, matching, quota & hashing helpers
// ---------------------------------------------------------------------------

/// Return `true` iff `name` is a well-formed non-empty mDNS domain name with
/// no empty leading/interior/duplicate-trailing labels, no NUL/control bytes,
/// label length `1..=63`, and wire length `<= 255`.
#[must_use]
pub fn is_valid_mdns_name(name: &str) -> bool {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return false;
    }
    let mut wire_len = 0usize;
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
            return false;
        }
        if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return false;
        }
        wire_len += 1 + bytes.len();
        if wire_len + 1 > MAX_NAME_WIRE_LEN {
            return false;
        }
    }
    true
}

/// Return `true` if `name` targets a reserved or security-hazardous hostname
/// (such as `wpad`, `isatap`, `localhost`, etc.) that remote peers must never
/// inject into `.local` mDNS or `<mesh_domain>` unicast DNS-SD.
#[must_use]
pub fn is_hazardous_hostname(name: &str) -> bool {
    let norm = normalize_name(name.trim());
    let base = norm.strip_suffix(".local").unwrap_or(&norm);
    base.split('.').any(|label| {
        matches!(
            label.trim(),
            "wpad"
                | "isatap"
                | "localhost"
                | "localdomain"
                | "broadcasthost"
                | "ip6-localhost"
                | "ip6-loopback"
                | "autodiscover"
                | "_msdcs"
        )
    })
}

/// Deduplicate a slice of [`MdnsRecord`]s so duplicate `SRV`/`TXT`/`NSEC` or
/// repeated `PTR`/`A`/`AAAA` entries cannot bypass quotas or amplify outbound
/// LAN packets.
#[must_use]
pub fn deduplicate_mdns_records(records: &[MdnsRecord]) -> Vec<MdnsRecord> {
    let mut out: Vec<MdnsRecord> = Vec::with_capacity(records.len());
    for rec in records {
        if rec.ttl == 0 {
            if !out
                .iter()
                .any(|existing| existing.ttl == 0 && records_match_for_suppression(existing, rec))
            {
                out.push(rec.clone());
            }
            continue;
        }
        match &rec.rdata {
            MdnsRData::Srv { .. } | MdnsRData::Txt(_) | MdnsRData::Nsec { .. } => {
                let owner_norm = normalize_name(&rec.name);
                let rtype = rec.rdata.rtype();
                out.retain(|existing| {
                    !(existing.ttl > 0
                        && normalize_name(&existing.name) == owner_norm
                        && existing.rdata.rtype() == rtype)
                });
                out.push(rec.clone());
            }
            MdnsRData::Ptr(_) | MdnsRData::A(_) | MdnsRData::Aaaa(_) => {
                out.retain(|existing| {
                    !(existing.ttl > 0 && records_match_for_suppression(existing, rec))
                });
                out.push(rec.clone());
            }
        }
    }
    out
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_allowlist(allowlist: &[String]) -> Vec<String> {
    allowlist
        .iter()
        .filter_map(|s| validate_service_type(s).ok())
        .collect()
}

fn is_instance_of_service(name_lower: &str, svc_local: &str) -> bool {
    let suffix = format!(".{svc_local}");
    name_lower
        .strip_suffix(&suffix)
        .is_some_and(|prefix| !prefix.is_empty())
}

fn extract_service_type_from_local(name_lower: &str) -> Option<String> {
    let prefix = name_lower.strip_suffix(".local")?;
    validate_service_type(prefix).ok()
}

fn split_instance_and_service(name_lower: &str) -> Option<(String, String)> {
    let without_local = name_lower.strip_suffix(".local")?;
    let mut iter = without_local.rsplitn(3, '.');
    let proto = iter.next()?;
    let service = iter.next()?;
    let instance = iter.next()?;
    if instance.is_empty() {
        return None;
    }
    let svc = validate_service_type(&format!("{service}.{proto}")).ok()?;
    Some((instance.to_owned(), svc))
}

fn rewrite_local_to_mesh(target: &str, mesh_domain: &str) -> String {
    let norm = normalize_name(target);
    if let Some(prefix) = norm.strip_suffix(".local") {
        format!("{prefix}.{mesh_domain}.")
    } else {
        format!("{norm}.")
    }
}

fn records_match_for_suppression(a: &MdnsRecord, b: &MdnsRecord) -> bool {
    if normalize_name(&a.name) != normalize_name(&b.name) {
        return false;
    }
    if a.rdata.rtype() != b.rdata.rtype() || (a.class & 0x7FFF) != (b.class & 0x7FFF) {
        return false;
    }
    match (&a.rdata, &b.rdata) {
        (MdnsRData::A(x), MdnsRData::A(y)) => x == y,
        (MdnsRData::Aaaa(x), MdnsRData::Aaaa(y)) => x == y,
        (MdnsRData::Ptr(x), MdnsRData::Ptr(y)) => normalize_name(x) == normalize_name(y),
        (MdnsRData::Txt(x), MdnsRData::Txt(y)) => x == y,
        (
            MdnsRData::Srv {
                priority: p1,
                weight: w1,
                port: pt1,
                target: t1,
            },
            MdnsRData::Srv {
                priority: p2,
                weight: w2,
                port: pt2,
                target: t2,
            },
        ) => p1 == p2 && w1 == w2 && pt1 == pt2 && normalize_name(t1) == normalize_name(t2),
        (
            MdnsRData::Nsec {
                next_domain: n1,
                types: t1,
            },
            MdnsRData::Nsec {
                next_domain: n2,
                types: t2,
            },
        ) => {
            if normalize_name(n1) != normalize_name(n2) {
                return false;
            }
            let s1: BTreeSet<u16> = t1.iter().copied().collect();
            let s2: BTreeSet<u16> = t2.iter().copied().collect();
            s1 == s2
        }
        _ => false,
    }
}

fn txt_wire_len(chunks: &[Vec<u8>]) -> usize {
    if chunks.is_empty() {
        return 1;
    }
    chunks
        .iter()
        .map(|c| {
            if c.is_empty() {
                1
            } else {
                let parts = c.len().div_ceil(255);
                c.len() + parts
            }
        })
        .sum()
}

fn count_peer_instances(records: &[MdnsRecord]) -> usize {
    let mut instances: BTreeSet<String> = BTreeSet::new();
    for rec in records {
        let owner_norm = normalize_name(&rec.name);
        match &rec.rdata {
            MdnsRData::Ptr(target) => {
                if extract_service_type_from_local(&owner_norm).is_some() {
                    instances.insert(normalize_name(target));
                }
            }
            MdnsRData::Srv { .. } | MdnsRData::Txt(_) => {
                if split_instance_and_service(&owner_norm).is_some() {
                    instances.insert(owner_norm);
                }
            }
            MdnsRData::A(_) | MdnsRData::Aaaa(_) | MdnsRData::Nsec { .. } => {}
        }
    }
    instances.len()
}

fn estimate_catalog_bytes(records: &[MdnsRecord]) -> usize {
    let mut scratch = Vec::with_capacity(128);
    let mut total = 0usize;
    for rec in records {
        scratch.clear();
        if encode_mdns_rr(rec, false, &mut scratch) {
            total = total.saturating_add(scratch.len());
        } else {
            total = total.saturating_add(usize::from(u16::MAX) + 1);
        }
    }
    total
}

fn canonical_record_bytes(rec: &MdnsRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let owner = normalize_name(&rec.name);
    out.extend_from_slice(&u16::try_from(owner.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(owner.as_bytes());
    out.extend_from_slice(&rec.rdata.rtype().to_be_bytes());
    out.extend_from_slice(&(rec.class & 0x7FFF).to_be_bytes());
    out.push(u8::from(rec.ttl == 0));

    match &rec.rdata {
        MdnsRData::A(ip) => out.extend_from_slice(&ip.octets()),
        MdnsRData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
        MdnsRData::Ptr(target) => {
            let t = normalize_name(target);
            out.extend_from_slice(&u16::try_from(t.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(t.as_bytes());
        }
        MdnsRData::Txt(chunks) => {
            out.extend_from_slice(
                &u32::try_from(chunks.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            for chunk in chunks {
                out.extend_from_slice(
                    &u32::try_from(chunk.len()).unwrap_or(u32::MAX).to_be_bytes(),
                );
                out.extend_from_slice(chunk);
            }
        }
        MdnsRData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            let t = normalize_name(target);
            out.extend_from_slice(&u16::try_from(t.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(t.as_bytes());
        }
        MdnsRData::Nsec { next_domain, types } => {
            let n = normalize_name(next_domain);
            out.extend_from_slice(&u16::try_from(n.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(n.as_bytes());
            let mut sorted: Vec<u16> = types.clone();
            sorted.sort_unstable();
            sorted.dedup();
            out.extend_from_slice(
                &u32::try_from(sorted.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            for t in sorted {
                out.extend_from_slice(&t.to_be_bytes());
            }
        }
    }

    out
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crate dependencies).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    let zero_pad = (56 + 64 - (padded.len() % 64)) % 64;
    padded.resize(padded.len() + zero_pad, 0x00);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::{resolve_query, DnsAction};
    use crate::split::SplitDnsTable;
    use crate::wire::DnsQuery;
    use proptest::prelude::*;
    use yip_membership::names::{NameClaim, NameSource};

    fn plain(name: &str, ttl: u32, rdata: MdnsRData) -> MdnsRecord {
        MdnsRecord {
            name: name.into(),
            rtype: rdata.rtype(),
            class: 1,
            cache_flush: false,
            ttl,
            rdata,
        }
    }

    #[test]
    fn a_name_is_valid_up_to_its_longest_and_no_further() {
        // 255 bytes on the wire, the most there may be; then one more.
        let label = |n: usize| "a".repeat(n);
        let longest = [label(63), label(63), label(63), label(61)].join(".");
        let too_long = [label(63), label(63), label(63), label(62)].join(".");
        // The same with many labels, so that each one's length byte counts.
        let many = vec!["a"; 127].join(".");
        let too_many = vec!["a"; 128].join(".");
        for name in [&longest, &many, &label(63)] {
            assert!(is_valid_mdns_name(name), "{name}");
        }
        for name in [&too_long, &too_many, &label(64)] {
            assert!(!is_valid_mdns_name(name), "{name}");
        }
        assert!(is_valid_mdns_name("my printer._http._tcp.local"));
        for c in ['\0', '\x1f', '\x7f'] {
            assert!(!is_valid_mdns_name(&format!("a{c}b.local")), "{c:?}");
        }
    }

    /// A goodbye is only a repeat of the same goodbye, and stays beside a live
    /// record.
    #[test]
    fn goodbyes_are_kept_apart_from_each_other_and_from_live_records() {
        let ptr = |n: &str, ttl| plain("_http._tcp.local", ttl, MdnsRData::Ptr(n.into()));
        let txt = |ttl| {
            plain(
                "x._http._tcp.local",
                ttl,
                MdnsRData::Txt(vec![b"a".to_vec()]),
            )
        };
        let two = [ptr("x._http._tcp.local", 0), ptr("y._http._tcp.local", 0)];
        assert_eq!(deduplicate_mdns_records(&two), two);
        let again = [two[0].clone(), two[0].clone()];
        assert_eq!(deduplicate_mdns_records(&again), again[..1]);
        for pair in [
            [ptr("x._http._tcp.local", 0), ptr("x._http._tcp.local", 120)],
            [txt(0), txt(120)],
        ] {
            assert_eq!(deduplicate_mdns_records(&pair), pair);
        }
        // Of the same live record twice, one is left: the later.
        for (first, later) in [
            (
                ptr("x._http._tcp.local", 60),
                ptr("x._http._tcp.local", 120),
            ),
            (txt(60), txt(120)),
        ] {
            let kept = deduplicate_mdns_records(&[first, later.clone()]);
            assert_eq!(kept, [later]);
        }
    }

    #[test]
    fn another_peer_owns_a_record_only_if_it_has_that_record() {
        let ptr = |n: &str| plain("_http._tcp.local", 120, MdnsRData::Ptr(n.into()));
        let (x, y) = (ptr("x._http._tcp.local"), ptr("y._http._tcp.local"));
        let (a, b): (NodeId, NodeId) = ([1; 16], [2; 16]);
        let mut catalog = PeerServiceCatalog::new();
        catalog
            .ingest_peer_records(a, std::slice::from_ref(&x))
            .unwrap();
        catalog
            .ingest_peer_records(b, std::slice::from_ref(&y))
            .unwrap();
        assert!(catalog.peer_owns_record(&a, &x));
        assert!(!catalog.peer_owns_record(&a, &y));
        assert!(!catalog.peer_owns_record(&[3; 16], &x));
        assert!(!catalog.any_other_peer_owns_record(&a, &x));
        assert!(catalog.any_other_peer_owns_record(&a, &y));
        assert!(catalog.any_other_peer_owns_record(&b, &x));
        assert!(!catalog.any_other_peer_owns_record(&b, &y));
    }

    /// The refused names are those of hosts: a service may be called the same.
    #[test]
    fn a_service_instance_may_have_a_refused_hosts_name() {
        let srv = MdnsRData::Srv {
            priority: 0,
            weight: 0,
            port: 80,
            target: "box.local".into(),
        };
        let mut catalog = PeerServiceCatalog::new();
        catalog
            .ingest_peer_records([1; 16], &[plain("wpad._http._tcp.local", 120, srv)])
            .unwrap();
        let ask = |name| catalog.resolve_unicast_sd(name, QType::Srv.to_u16(), "yip.internal");
        assert_eq!(ask("wpad._http._tcp.yip.internal").unwrap().len(), 1);
        assert!(ask("wpad.yip.internal").is_none());
    }

    fn sample_names() -> NameTable {
        NameTable::build([
            NameClaim {
                node_id: [1; 16],
                base_name: "desktop".to_owned(),
                is_ca_pinned: true,
                first_issued_at: 100,
                source: NameSource::CaPinned,
                ipv6: Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 1),
                ipv4: Some(Ipv4Addr::new(100, 64, 0, 1)),
            },
            NameClaim {
                node_id: [2; 16],
                base_name: "desktop".to_owned(),
                is_ca_pinned: false,
                first_issued_at: 200,
                source: NameSource::GossipHint,
                ipv6: Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2),
                ipv4: None,
            },
        ])
    }

    #[test]
    fn validate_service_type_valid_and_invalid() {
        assert_eq!(validate_service_type("_ssh._tcp").unwrap(), "_ssh._tcp");
        assert_eq!(
            validate_service_type("_HTTP._TCP.LOCAL.").unwrap(),
            "_http._tcp"
        );
        assert_eq!(
            validate_service_type("  _ipp-tls._udp.local  ").unwrap(),
            "_ipp-tls._udp"
        );
        assert_eq!(validate_service_type("_smb._tcp.").unwrap(), "_smb._tcp");

        for bad in [
            "",
            "   ",
            "ssh._tcp",
            "_ssh.tcp",
            "_ssh._sctp",
            "_._tcp",
            "_-bad._tcp",
            "_bad-._tcp",
            "_bad_char._tcp",
            "_a._b._tcp",
            "_ssh._tcp.example.com",
            "_ssh._tcp.local..",
            "_unicodé._tcp",
        ] {
            assert!(
                validate_service_type(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn roundtrip_all_rr_types_and_cache_flush_discipline() {
        let pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: vec![MdnsQuestion {
                name: "_ssh._tcp.local".to_owned(),
                qtype: QType::Ptr.to_u16(),
                qclass: CLASS_IN,
                qu: true,
            }],
            answers: vec![
                MdnsRecord {
                    name: "_ssh._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true, // MUST be cleared on wire for PTR!
                    ttl: 120,
                    rdata: MdnsRData::Ptr("My Host._ssh._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "My Host._ssh._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "desktop-2.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "My Host._ssh._tcp.local".to_owned(),
                    rtype: QType::Txt.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Txt(vec![b"path=/".to_vec(), b"v=1".to_vec()]),
                },
                MdnsRecord {
                    name: "desktop-2.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::A(Ipv4Addr::new(100, 64, 0, 2)),
                },
                MdnsRecord {
                    name: "desktop-2.local".to_owned(),
                    rtype: QType::Aaaa.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Aaaa(Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2)),
                },
            ],
            additionals: vec![MdnsRecord {
                name: "desktop-2.local".to_owned(),
                rtype: MDNS_TYPE_NSEC,
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Nsec {
                    next_domain: "desktop-2.local".to_owned(),
                    types: vec![QType::A.to_u16(), QType::Aaaa.to_u16()],
                },
            }],
        };

        // Multicast encoding: 0x8000 set on unique RRs, NEVER on PTR.
        let wire = encode_mdns_packet(&pkt, false);
        let decoded = parse_mdns_packet(&wire).expect("valid encoded mDNS packet");
        assert!(decoded.is_response);
        assert!(decoded.questions[0].qu);
        assert!(!decoded.answers[0].cache_flush, "PTR must never set 0x8000");
        assert!(decoded.answers[1].cache_flush, "SRV must set 0x8000");
        assert!(decoded.answers[2].cache_flush, "TXT must set 0x8000");
        assert!(decoded.answers[3].cache_flush, "A must set 0x8000");
        assert!(decoded.answers[4].cache_flush, "AAAA must set 0x8000");
        assert!(decoded.additionals[0].cache_flush, "NSEC must set 0x8000");
        assert_eq!(decoded.answers[0].rdata, pkt.answers[0].rdata);
        assert_eq!(decoded.answers[1].rdata, pkt.answers[1].rdata);
        assert_eq!(decoded.answers[2].rdata, pkt.answers[2].rdata);
        assert_eq!(decoded.additionals[0].rdata, pkt.additionals[0].rdata);

        // Legacy unicast encoding: 0x8000 MUST be cleared on ALL records.
        let wire_legacy = encode_mdns_packet(&pkt, true);
        let decoded_legacy = parse_mdns_packet(&wire_legacy).expect("valid legacy packet");
        for rec in decoded_legacy
            .answers
            .iter()
            .chain(decoded_legacy.additionals.iter())
        {
            assert!(
                !rec.cache_flush,
                "legacy unicast must never set 0x8000 on {:?}",
                rec.rdata
            );
        }
    }

    #[test]
    fn nsec_next_domain_is_always_uncompressed() {
        let pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![MdnsRecord {
                name: "desktop.local".to_owned(),
                rtype: MDNS_TYPE_NSEC,
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Nsec {
                    next_domain: "desktop.local".to_owned(),
                    types: vec![1, 28, 33],
                },
            }],
            additionals: Vec::new(),
        };

        let wire = encode_mdns_packet(&pkt, false);
        // Header (12) + owner ("\x07desktop\x05local\x00" = 15) + fixed RR header (10) = 37
        let rdata_start = 12 + 15 + 10;
        // RFC 6762 §18.14: Next Domain Name must start with label length 7, not 0xC0 pointer.
        assert_eq!(wire[rdata_start], 7);
        assert_eq!(&wire[rdata_start + 1..rdata_start + 8], b"desktop");
        assert_eq!(wire[rdata_start + 8], 5);
        assert_eq!(&wire[rdata_start + 9..rdata_start + 14], b"local");
        assert_eq!(wire[rdata_start + 14], 0);
    }

    #[test]
    fn parser_skips_unknown_rr_types_and_rejects_pointer_loops() {
        // Packet with an OPT (41) additional record alongside a valid A answer.
        let mut wire = encode_mdns_packet(
            &MdnsPacket {
                id: 0,
                is_response: true,
                questions: Vec::new(),
                answers: vec![MdnsRecord {
                    name: "box.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::A(Ipv4Addr::new(10, 0, 0, 5)),
                }],
                additionals: Vec::new(),
            },
            false,
        );
        // Set ARCOUNT = 1 and append an OPT record (type 41).
        wire[10..12].copy_from_slice(&1u16.to_be_bytes());
        wire.push(0x00); // root
        wire.extend_from_slice(&41u16.to_be_bytes());
        wire.extend_from_slice(&1440u16.to_be_bytes());
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());

        let parsed = parse_mdns_packet(&wire).expect("unknown OPT RR should be skipped");
        assert_eq!(parsed.answers.len(), 1);
        assert!(parsed.additionals.is_empty());

        // Self-referential compression pointer at offset 12.
        let mut loop_pkt = vec![0u8; 18];
        loop_pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C; // points to self (offset 12)
        assert_eq!(parse_mdns_packet(&loop_pkt), None);

        // Pointer into header (offset 4).
        let mut hdr_ptr = vec![0u8; 18];
        hdr_ptr[4..6].copy_from_slice(&1u16.to_be_bytes());
        hdr_ptr[12] = 0xC0;
        hdr_ptr[13] = 0x04;
        assert_eq!(parse_mdns_packet(&hdr_ptr), None);
    }

    #[test]
    fn sanitize_cross_mesh_query_filters_clears_qu_and_strips_known_answers() {
        let query = MdnsPacket {
            id: 42,
            is_response: false,
            questions: vec![
                MdnsQuestion {
                    name: "_ssh._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: CLASS_IN,
                    qu: true,
                },
                MdnsQuestion {
                    name: "_printer._tcp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: CLASS_IN,
                    qu: true,
                },
                MdnsQuestion {
                    name: "_services._dns-sd._udp.local".to_owned(),
                    qtype: QType::Ptr.to_u16(),
                    qclass: CLASS_IN,
                    qu: true,
                },
            ],
            answers: vec![MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: CLASS_IN,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Ptr("old._ssh._tcp.local".to_owned()),
            }],
            additionals: Vec::new(),
        };

        let sanitized = sanitize_cross_mesh_query(&query, &["_ssh._tcp".to_owned()])
            .expect("should keep _ssh._tcp and _services");
        assert_eq!(sanitized.id, 0);
        assert_eq!(sanitized.questions.len(), 2);
        assert!(sanitized.questions.iter().all(|q| !q.qu));
        assert!(sanitized.answers.is_empty());
        assert!(sanitized.additionals.is_empty());

        // Empty allowlist returns None.
        assert_eq!(sanitize_cross_mesh_query(&query, &[]), None);
    }

    #[test]
    fn known_answer_suppression_honors_half_ttl_threshold() {
        let ans = MdnsRecord {
            name: "desktop.local".to_owned(),
            rtype: QType::Aaaa.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 60,
            rdata: MdnsRData::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        };

        // KA TTL = 30 (>= 60 / 2) -> suppressed (case-insensitive owner match).
        let mut ka_half = ans.clone();
        ka_half.name = "DESKTOP.LOCAL.".to_owned();
        ka_half.ttl = 30;
        assert!(apply_known_answer_suppression(vec![ans.clone()], &[ka_half]).is_empty());

        // KA TTL = 29 (< 60 / 2) -> NOT suppressed.
        let mut ka_low = ans.clone();
        ka_low.ttl = 29;
        assert_eq!(
            apply_known_answer_suppression(vec![ans.clone()], &[ka_low]).len(),
            1
        );

        // Goodbye (TTL=0) is never suppressed.
        let mut goodbye = ans.clone();
        goodbye.ttl = 0;
        assert_eq!(
            apply_known_answer_suppression(vec![goodbye], &[ans]).len(),
            1
        );
    }

    #[test]
    fn filter_and_rewrite_self_hosted_and_lan_behind_node() {
        let pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![
                // Self-hosted _ssh._tcp on Node B (whose local hostname collides as "desktop.local")
                MdnsRecord {
                    name: "_ssh._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("desktop._ssh._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "desktop._ssh._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "desktop.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "desktop.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 1, 50)),
                },
                // LAN-behind-node _http._tcp device (not in local_host_ips)
                MdnsRecord {
                    name: "_http._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("nas._http._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "nas._http._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 80,
                        target: "nas.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "nas.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 1, 99)),
                },
                MdnsRecord {
                    name: "nas.local".to_owned(),
                    rtype: QType::Aaaa.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 99)),
                },
                MdnsRecord {
                    name: "nas.local".to_owned(),
                    rtype: QType::Aaaa.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 99)),
                },
                // Non-allowlisted _printer._tcp
                MdnsRecord {
                    name: "_printer._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("hp._printer._tcp.local".to_owned()),
                },
            ],
            additionals: Vec::new(),
        };

        let local_ips = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))];
        let overlay_v6 = Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2);
        let overlay_v4 = Some(Ipv4Addr::new(100, 64, 0, 2));

        let filtered = filter_and_rewrite_response(
            &pkt,
            &["_ssh._tcp".to_owned(), "_http._tcp".to_owned()],
            &local_ips,
            "desktop-2",
            overlay_v6,
            overlay_v4,
        );

        // Self-hosted SRV target rewritten to desktop-2.local, with overlay IPs.
        assert!(filtered.iter().any(|r| matches!(
            &r.rdata,
            MdnsRData::Srv { target, port: 22, .. } if target == "desktop-2.local"
        )));
        assert!(filtered
            .iter()
            .any(|r| r.name == "desktop-2.local" && r.rdata == MdnsRData::Aaaa(overlay_v6)));
        assert!(filtered.iter().any(|r| r.name == "desktop-2.local"
            && r.rdata == MdnsRData::A(Ipv4Addr::new(100, 64, 0, 2))));
        // Original colliding host IP must NOT leak.
        assert!(!filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::A(Ipv4Addr::new(192, 168, 1, 50))));

        // LAN-behind-node keeps routable IPv4 + IPv6, strips fe80::/10.
        assert!(filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::A(Ipv4Addr::new(192, 168, 1, 99))));
        assert!(filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 99))));
        assert!(!filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 99))));

        // Non-allowlisted _printer._tcp dropped.
        assert!(!filtered.iter().any(|r| r.name.contains("_printer")));
    }

    #[test]
    fn split_response_packets_respects_1232_cap_and_counts_oversized() {
        let mut recs = Vec::new();
        for i in 0..20u16 {
            recs.push(MdnsRecord {
                name: format!("svc-{i}._http._tcp.local"),
                rtype: QType::Txt.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Txt(vec![vec![b'x'; 180]]),
            });
        }
        // Add one oversized single RR (> 1232 B).
        recs.push(MdnsRecord {
            name: "huge._http._tcp.local".to_owned(),
            rtype: QType::Txt.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::Txt(vec![vec![b'z'; 200]; 7]),
        });

        let (packets, dropped) = split_response_packets(&recs);
        assert_eq!(dropped, 1);
        assert!(packets.len() >= 3);
        let mut total_decoded = 0usize;
        for pkt_bytes in &packets {
            assert!(pkt_bytes.len() <= MDNS_MAX_MESH_PAYLOAD);
            let parsed = parse_mdns_packet(pkt_bytes).expect("split packet must parse");
            total_decoded += parsed.answers.len();
        }
        assert_eq!(total_decoded, 20);
    }

    #[test]
    fn synthesize_local_name_response_handles_multicast_legacy_and_kas() {
        let names = sample_names();
        let query = MdnsPacket {
            id: 0x1234,
            is_response: false,
            questions: vec![MdnsQuestion {
                name: "desktop.local".to_owned(),
                qtype: QType::Any.to_u16(),
                qclass: CLASS_IN,
                qu: false,
            }],
            answers: Vec::new(),
            additionals: Vec::new(),
        };

        // Multicast response: id=0, cache_flush=true, TTL=60, both A and AAAA.
        let wire = synthesize_local_name_response(&query, &names, false).expect("should answer");
        let resp = parse_mdns_packet(&wire).unwrap();
        assert_eq!(resp.id, 0);
        assert!(resp.questions.is_empty());
        assert_eq!(resp.answers.len(), 2);
        assert!(resp.answers.iter().all(|r| r.cache_flush && r.ttl == 60));

        // Legacy unicast response: echoes query id + question, cache_flush=false.
        let wire_leg =
            synthesize_local_name_response(&query, &names, true).expect("should answer legacy");
        let resp_leg = parse_mdns_packet(&wire_leg).unwrap();
        assert_eq!(resp_leg.id, 0x1234);
        assert_eq!(resp_leg.questions.len(), 1);
        assert!(resp_leg.answers.iter().all(|r| !r.cache_flush));

        // Known-Answer Suppression suppresses all answers when querier already has >= 30s TTL.
        let mut query_with_ka = query.clone();
        query_with_ka.answers = resp.answers;
        assert_eq!(
            synthesize_local_name_response(&query_with_ka, &names, false),
            None
        );
    }

    #[test]
    fn rrset_fingerprint_is_order_independent_and_separates_goodbyes() {
        let r1 = MdnsRecord {
            name: "Desktop.Local".to_owned(),
            rtype: QType::A.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 60,
            rdata: MdnsRData::A(Ipv4Addr::new(100, 64, 0, 1)),
        };
        let r2 = MdnsRecord {
            name: "desktop.local.".to_owned(),
            rtype: QType::Aaaa.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 58,
            rdata: MdnsRData::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        };

        assert_eq!(
            rrset_fingerprint(&[r1.clone(), r2.clone()]),
            rrset_fingerprint(&[r2.clone(), r1.clone()])
        );

        let mut goodbye = r1.clone();
        goodbye.ttl = 0;
        assert_ne!(rrset_fingerprint(&[r1]), rrset_fingerprint(&[goodbye]));
    }

    #[test]
    fn peer_service_catalog_quotas_eviction_and_unicast_sd() {
        let mut catalog = PeerServiceCatalog::new();
        let peer_a: NodeId = [0xAA; 16];
        let peer_b: NodeId = [0xBB; 16];

        // 1. TXT > 512 B rejected.
        let big_txt = MdnsRecord {
            name: "big._ssh._tcp.local".to_owned(),
            rtype: QType::Txt.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 120,
            rdata: MdnsRData::Txt(vec![vec![b'a'; 250], vec![b'b'; 250], vec![b'c'; 20]]),
        };
        assert!(matches!(
            catalog.ingest_peer_records(peer_a, &[big_txt]),
            Err(CatalogQuotaError::TxtTooLarge { .. })
        ));

        // 2. > 16 instances rejected atomically.
        let mut seventeen = Vec::new();
        for i in 0..17 {
            seventeen.push(MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: CLASS_IN,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Ptr(format!("h{i}._ssh._tcp.local")),
            });
        }
        assert!(matches!(
            catalog.ingest_peer_records(peer_a, &seventeen),
            Err(CatalogQuotaError::TooManyInstances { .. })
        ));
        assert!(catalog.list_services().is_empty());

        // 3. > 4096 B per peer rejected atomically.
        let mut heavy = Vec::new();
        for i in 0..12 {
            heavy.push(MdnsRecord {
                name: format!("h{i}._http._tcp.local"),
                rtype: QType::Txt.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Txt(vec![vec![b'a'; 200], vec![b'b'; 200]]),
            });
        }
        assert!(matches!(
            catalog.ingest_peer_records(peer_a, &heavy),
            Err(CatalogQuotaError::CatalogBytesExceeded { .. })
        ));

        // 4. Valid ingestion + NSEC record (excluded on goodbye eviction).
        let records = vec![
            MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: CLASS_IN,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Ptr("desktop-2._ssh._tcp.local".to_owned()),
            },
            MdnsRecord {
                name: "desktop-2._ssh._tcp.local".to_owned(),
                rtype: QType::Srv.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Srv {
                    priority: 0,
                    weight: 0,
                    port: 22,
                    target: "desktop-2.local".to_owned(),
                },
            },
            MdnsRecord {
                name: "desktop-2._ssh._tcp.local".to_owned(),
                rtype: QType::Txt.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Txt(vec![b"user=root".to_vec()]),
            },
            MdnsRecord {
                name: "desktop-2.local".to_owned(),
                rtype: QType::Aaaa.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 60,
                rdata: MdnsRData::Aaaa(Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2)),
            },
            MdnsRecord {
                name: "desktop-2.local".to_owned(),
                rtype: MDNS_TYPE_NSEC,
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Nsec {
                    next_domain: "desktop-2.local".to_owned(),
                    types: vec![28],
                },
            },
        ];
        assert_eq!(catalog.ingest_peer_records(peer_b, &records).unwrap(), 5);

        let listed = catalog.list_services();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].service_type, "_ssh._tcp");
        assert_eq!(listed[0].target.as_deref(), Some("desktop-2.local"));
        assert_eq!(listed[0].port, Some(22));
        assert_eq!(
            listed[0].addresses,
            vec![IpAddr::V6(Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2))]
        );

        // 5. Unicast DNS-SD queries via Track 2 ServiceCatalog + resolve_query.
        let names = sample_names();
        let split = SplitDnsTable::default();
        let make_q = |labels: &[&str], qtype: QType| -> DnsQuery {
            let mut qname_raw = Vec::new();
            for l in labels {
                qname_raw.push(l.len() as u8);
                qname_raw.extend_from_slice(l.as_bytes());
            }
            qname_raw.push(0);
            DnsQuery {
                id: 1,
                rd: true,
                opcode: 0,
                qname_raw,
                qname_labels_lower: labels.iter().map(|s| s.to_ascii_lowercase()).collect(),
                qtype: qtype.to_u16(),
                qclass: CLASS_IN,
                edns: None,
            }
        };

        // b._dns-sd._udp.yip.internal -> yip.internal.
        let q_b = make_q(&["b", "_dns-sd", "_udp", "yip", "internal"], QType::Ptr);
        match resolve_query(
            &q_b,
            &names,
            "yip.internal",
            None,
            &split,
            false,
            Some(&catalog),
        ) {
            DnsAction::Respond(resp) => {
                assert_eq!(resp.answers.len(), 1);
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Ptr("yip.internal.".to_owned())
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        // _services._dns-sd._udp.yip.internal -> _ssh._tcp.yip.internal.
        let q_enum = make_q(
            &["_services", "_dns-sd", "_udp", "yip", "internal"],
            QType::Ptr,
        );
        match resolve_query(
            &q_enum,
            &names,
            "yip.internal",
            None,
            &split,
            false,
            Some(&catalog),
        ) {
            DnsAction::Respond(resp) => {
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Ptr("_ssh._tcp.yip.internal.".to_owned())
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        // _ssh._tcp.yip.internal PTR -> desktop-2._ssh._tcp.yip.internal.
        let q_svc = make_q(&["_ssh", "_tcp", "yip", "internal"], QType::Ptr);
        match resolve_query(
            &q_svc,
            &names,
            "yip.internal",
            None,
            &split,
            false,
            Some(&catalog),
        ) {
            DnsAction::Respond(resp) => {
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Ptr("desktop-2._ssh._tcp.yip.internal.".to_owned())
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        // desktop-2._ssh._tcp.yip.internal SRV -> target rewritten to desktop-2.yip.internal.
        let q_srv = make_q(
            &["desktop-2", "_ssh", "_tcp", "yip", "internal"],
            QType::Srv,
        );
        match resolve_query(
            &q_srv,
            &names,
            "yip.internal",
            None,
            &split,
            false,
            Some(&catalog),
        ) {
            DnsAction::Respond(resp) => {
                assert_eq!(
                    resp.answers[0].rdata,
                    RData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "desktop-2.yip.internal.".to_owned(),
                    }
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        // 6. Evict peer: returns TTL=0 goodbyes, excluding NSEC, with cache_flush cleared (RFC 6762 §10.1)!
        let goodbyes = catalog.evict_peer(&peer_b);
        assert_eq!(goodbyes.len(), 4);
        assert!(goodbyes.iter().all(|r| r.ttl == 0 && !r.cache_flush));
        assert!(!goodbyes
            .iter()
            .any(|r| matches!(r.rdata, MdnsRData::Nsec { .. })));
        assert!(catalog.list_services().is_empty());
    }

    #[test]
    fn filter_and_rewrite_rejects_queries_and_strips_trailing_local() {
        let query_with_known_answers = MdnsPacket {
            id: 0,
            is_response: false,
            questions: vec![MdnsQuestion {
                name: "_ssh._tcp.local".to_owned(),
                qtype: QType::Ptr.to_u16(),
                qclass: CLASS_IN,
                qu: false,
            }],
            answers: vec![MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: CLASS_IN,
                cache_flush: false,
                ttl: 120,
                rdata: MdnsRData::Ptr("host._ssh._tcp.local".to_owned()),
            }],
            additionals: Vec::new(),
        };
        let filtered = filter_and_rewrite_response(
            &query_with_known_answers,
            &["_ssh._tcp".to_owned()],
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            "desktop-2.local",
            Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2),
            None,
        );
        assert!(
            filtered.is_empty(),
            "queries carrying Known-Answers must never be reflected as responses"
        );

        let resp = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![
                MdnsRecord {
                    name: "host._ssh._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "host.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "host.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 1, 10)),
                },
            ],
            additionals: Vec::new(),
        };
        let rewritten = filter_and_rewrite_response(
            &resp,
            &["_ssh._tcp".to_owned()],
            &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            "desktop-2.local.",
            Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 2),
            None,
        );
        assert!(rewritten.iter().any(|r| matches!(
            &r.rdata,
            MdnsRData::Srv { target, .. } if target == "desktop-2.local"
        )));
        assert!(rewritten
            .iter()
            .any(|r| r.name == "desktop-2.local" && matches!(r.rdata, MdnsRData::Aaaa(_))));
    }

    #[test]
    fn known_answer_suppression_handles_odd_ttl_without_truncation() {
        let ans = MdnsRecord {
            name: "box.local".to_owned(),
            rtype: QType::A.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 11,
            rdata: MdnsRData::A(Ipv4Addr::new(10, 0, 0, 1)),
        };

        let mut ka_below = ans.clone();
        ka_below.ttl = 5; // 5 * 2 = 10 < 11 -> must NOT suppress
        let kept = apply_known_answer_suppression(vec![ans.clone()], &[ka_below]);
        assert_eq!(kept.len(), 1);

        let mut ka_at_or_above = ans.clone();
        ka_at_or_above.ttl = 6; // 6 * 2 = 12 >= 11 -> must suppress
        let suppressed = apply_known_answer_suppression(vec![ans], &[ka_at_or_above]);
        assert!(suppressed.is_empty());
    }

    #[test]
    fn unicast_sd_resolves_cached_lan_behind_node_a_and_aaaa() {
        let mut catalog = PeerServiceCatalog::new();
        let peer = [0x33u8; 16];
        let lan_v4 = Ipv4Addr::new(192, 168, 50, 20);
        let lan_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);
        catalog
            .ingest_peer_records(
                peer,
                &[
                    MdnsRecord {
                        name: "printer._ipp._tcp.local".to_owned(),
                        rtype: QType::Srv.to_u16(),
                        class: CLASS_IN,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 631,
                            target: "printer-lan.local".to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: "printer-lan.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: CLASS_IN,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(lan_v4),
                    },
                    MdnsRecord {
                        name: "printer-lan.local".to_owned(),
                        rtype: QType::Aaaa.to_u16(),
                        class: CLASS_IN,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::Aaaa(lan_v6),
                    },
                    MdnsRecord {
                        name: "v4only.local".to_owned(),
                        rtype: QType::A.to_u16(),
                        class: CLASS_IN,
                        cache_flush: true,
                        ttl: 120,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 50, 21)),
                    },
                ],
            )
            .unwrap();

        let a_rrs = catalog
            .resolve_unicast_sd(
                "printer-lan.yip.internal",
                QType::A.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert_eq!(a_rrs.len(), 1);
        assert_eq!(a_rrs[0].rdata, RData::A(lan_v4));

        let aaaa_rrs = catalog
            .resolve_unicast_sd(
                "printer-lan.yip.internal",
                QType::Aaaa.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert_eq!(aaaa_rrs.len(), 1);
        assert_eq!(aaaa_rrs[0].rdata, RData::Aaaa(lan_v6));

        // NODATA (Some(vec![])) for AAAA on an A-only cached LAN host.
        let nodata = catalog
            .resolve_unicast_sd("v4only.yip.internal", QType::Aaaa.to_u16(), "yip.internal")
            .unwrap();
        assert!(nodata.is_empty());

        // Unknown host returns None (NXDOMAIN).
        assert!(catalog
            .resolve_unicast_sd("unknown.yip.internal", QType::A.to_u16(), "yip.internal")
            .is_none());
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let hex =
            |bytes: [u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // 55-byte (zero_pad == 0) and 63-byte (padded.len() % 64 == 0) padding boundaries.
        assert_eq!(
            hex(sha256(&[b'a'; 55])),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            hex(sha256(&[b'a'; 63])),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
        );
    }

    #[test]
    fn validate_service_type_label_length_boundaries() {
        // Exact 63-byte service label ('_' + 62 'a's) is valid.
        let ok_63 = format!("_{}._tcp", "a".repeat(62));
        assert_eq!(validate_service_type(&ok_63).unwrap(), ok_63);
        // 64-byte and 65-byte service labels must be rejected.
        let bad_64 = format!("_{}._tcp", "a".repeat(63));
        assert!(validate_service_type(&bad_64).is_err());
        let bad_65 = format!("_{}._tcp", "a".repeat(64));
        assert!(validate_service_type(&bad_65).is_err());
    }

    #[test]
    fn parse_and_encode_mdns_packet_edge_cases() {
        // Exact 12-byte empty header parses cleanly.
        let empty = parse_mdns_packet(&[0u8; 12]).expect("12-byte header is valid");
        assert!(!empty.is_response);
        assert!(empty.questions.is_empty());

        // Non-zero OPCODE (opcode=1, rcode=0) rejected.
        let mut bad_opcode = [0u8; 12];
        bad_opcode[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(parse_mdns_packet(&bad_opcode), None);

        // Non-zero RCODE (opcode=0, rcode=3) rejected.
        let mut bad_rcode = [0u8; 12];
        bad_rcode[2..4].copy_from_slice(&0x0003u16.to_be_bytes());
        assert_eq!(parse_mdns_packet(&bad_rcode), None);

        // Exact-length single-question packet with QU=false and dirty qclass bit 15,
        // plus a second question with QU=true.
        let q_pkt = MdnsPacket {
            id: 7,
            is_response: false,
            questions: vec![
                MdnsQuestion {
                    name: "a.local".to_owned(),
                    qtype: 0x0102,
                    qclass: CLASS_IN | MDNS_QU_BIT, // bit 15 must be masked when qu=false
                    qu: false,
                },
                MdnsQuestion {
                    name: "b.local".to_owned(),
                    qtype: QType::Srv.to_u16(),
                    qclass: CLASS_IN,
                    qu: true,
                },
            ],
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        let wire = encode_mdns_packet(&q_pkt, false);
        let decoded = parse_mdns_packet(&wire).expect("encoded query parses");
        assert_eq!(decoded.questions.len(), 2);
        assert_eq!(decoded.questions[0].qtype, 0x0102);
        assert_eq!(decoded.questions[0].qclass, CLASS_IN);
        assert!(!decoded.questions[0].qu);
        assert_eq!(decoded.questions[1].qtype, QType::Srv.to_u16());
        assert_eq!(decoded.questions[1].qclass, CLASS_IN);
        assert!(decoded.questions[1].qu);

        // Truncated question (missing 1 byte and missing 2 bytes) rejected.
        assert_eq!(parse_mdns_packet(&wire[..wire.len() - 1]), None);
        assert_eq!(parse_mdns_packet(&wire[..wire.len() - 2]), None);

        // Truncated RR fixed header (< 10 bytes after name) rejected.
        let mut trunc_rr = vec![0u8; 12];
        trunc_rr[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        trunc_rr.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1, 0]); // only 5 bytes after name
        assert_eq!(parse_mdns_packet(&trunc_rr), None);

        // SRV with distinct non-zero priority, weight, port roundtrips accurately.
        let srv_pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![MdnsRecord {
                name: "inst._ssh._tcp.local".to_owned(),
                rtype: QType::Srv.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Srv {
                    priority: 0x1234,
                    weight: 0x5678,
                    port: 0x9ABC,
                    target: "host.local".to_owned(),
                },
            }],
            additionals: Vec::new(),
        };
        let srv_wire = encode_mdns_packet(&srv_pkt, false);
        let srv_dec = parse_mdns_packet(&srv_wire).unwrap();
        assert_eq!(srv_dec.answers[0].rdata, srv_pkt.answers[0].rdata);

        // Malformed SRV with rdlength == 5 (exact end-of-packet, no trailing bytes) rejected.
        let mut bad_srv = vec![0u8; 12];
        bad_srv[6..8].copy_from_slice(&1u16.to_be_bytes());
        bad_srv.extend_from_slice(&[1, b'a', 0]); // name
        bad_srv.extend_from_slice(&33u16.to_be_bytes()); // SRV
        bad_srv.extend_from_slice(&1u16.to_be_bytes()); // IN
        bad_srv.extend_from_slice(&60u32.to_be_bytes()); // TTL
        bad_srv.extend_from_slice(&5u16.to_be_bytes()); // rdlength = 5 (< 6)
        bad_srv.extend_from_slice(&[0; 5]); // exact 5 bytes -> bounds-checked
        assert_eq!(parse_mdns_packet(&bad_srv), None);
    }

    #[test]
    fn parse_mdns_name_compression_pointers_and_wire_length_limits() {
        // 1. Valid compression pointer to exact offset 12 (DNS_HEADER_LEN) and
        //    pointer to offset >= 256 (exercising high bits of pointer).
        let mut buf = vec![0u8; 12];
        // Offset 12: "\x05local\x00" (7 bytes -> offset 19)
        buf.extend_from_slice(&[5, b'l', b'o', b'c', b'a', b'l', 0]);
        // Pad up to offset 260 with a dummy label "\x03box\x00" at 260.
        buf.resize(260, 0);
        buf.extend_from_slice(&[3, b'b', b'o', b'x', 0xC0, 12]); // "box.local" at 260
        let ptr_260_pos = buf.len();
        buf.extend_from_slice(&[3, b'w', b'w', b'w', 0xC1, 0x04]); // pointer to 260 (0x0104)
        let after_ptr = buf.len();
        buf.push(0xAA); // sentinel byte after name

        let (name, next) = parse_mdns_name(&buf, ptr_260_pos).expect("valid compression chain");
        assert_eq!(name, "www.box.local");
        assert_eq!(next, after_ptr);

        // 2. Forward pointer (ptr > pos) must be rejected.
        let mut fwd = vec![0u8; 12];
        fwd.extend_from_slice(&[0xC0, 14, 1, b'a', 0]); // pos=12 points forward to 14
        assert_eq!(parse_mdns_name(&fwd, 12), None);

        // 3. Pointer chain of exact length 16 succeeds; 17 and 18 fail.
        let build_chain = |jumps: usize| -> (Vec<u8>, usize) {
            let mut b = vec![0u8; 12];
            let mut prev = b.len();
            b.extend_from_slice(&[1, b'a', 0]); // offset 12
            for _ in 0..jumps {
                let cur = b.len();
                b.push(0xC0 | ((prev >> 8) as u8));
                b.push((prev & 0xFF) as u8);
                prev = cur;
            }
            (b, prev)
        };
        let (b16, start16) = build_chain(16);
        assert_eq!(
            parse_mdns_name(&b16, start16),
            Some(("a".to_owned(), start16 + 2))
        );
        let (b17, start17) = build_chain(17);
        assert_eq!(parse_mdns_name(&b17, start17), None);
        let (b18, start18) = build_chain(18);
        assert_eq!(parse_mdns_name(&b18, start18), None);

        // 4. Exact 255-byte wire name succeeds; 256 and 257 fail.
        let make_name_buf = |last_label_len: usize| -> Vec<u8> {
            let mut b = vec![0u8; 12];
            for _ in 0..3 {
                b.push(63);
                b.extend_from_slice(&[b'a'; 63]);
            }
            // 3 * 64 = 192 bytes so far; + (1 + last_label_len) + 1 = 194 + last_label_len
            b.push(last_label_len as u8);
            b.extend(std::iter::repeat_n(b'b', last_label_len));
            b.push(0);
            b
        };
        // 194 + 61 = 255 -> valid
        assert!(parse_mdns_name(&make_name_buf(61), 12).is_some());
        // 194 + 62 = 256 -> too long
        assert_eq!(parse_mdns_name(&make_name_buf(62), 12), None);
        // 194 + 63 = 257 -> too long
        assert_eq!(parse_mdns_name(&make_name_buf(63), 12), None);
    }

    #[test]
    fn nsec_bitmap_edge_cases_and_multi_window_roundtrip() {
        // Multi-window encode/decode (window 0 type 1, window 1 type 257).
        let mut encoded = Vec::new();
        encode_nsec_type_bitmaps(&[1, 257], &mut encoded);
        // Window 0: [0, 1, 0x40]; Window 1: [1, 1, 0x40] (each length 1, not 32).
        assert_eq!(encoded, vec![0, 1, 0x40, 1, 1, 0x40]);
        assert_eq!(parse_nsec_type_bitmaps(&encoded), Some(vec![1, 257]));

        // Exact 32-byte bitmap (type 255) succeeds.
        let mut b32 = vec![0u8, 32u8];
        b32.extend_from_slice(&[0u8; 31]);
        b32.push(0x01); // bit 7 of byte 31 = type 255
        assert_eq!(parse_nsec_type_bitmaps(&b32), Some(vec![255]));

        // Invalid bitmaps rejected: 1-byte truncated, bitmap_len=0, bitmap_len=33, bitmap_len=34, truncated payload.
        assert_eq!(parse_nsec_type_bitmaps(&[0]), None);
        assert_eq!(parse_nsec_type_bitmaps(&[0, 0, 0]), None);
        let mut b33 = vec![0u8, 33u8];
        b33.extend_from_slice(&[0u8; 33]);
        assert_eq!(parse_nsec_type_bitmaps(&b33), None);
        let mut b34 = vec![0u8, 34u8];
        b34.extend_from_slice(&[0u8; 34]);
        assert_eq!(parse_nsec_type_bitmaps(&b34), None);
        assert_eq!(parse_nsec_type_bitmaps(&[0, 4, 0x40]), None);

        // NSEC with empty bitmap (bitmap_start == rdata_end) parses cleanly.
        let nsec_empty = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![MdnsRecord {
                name: "x.local".to_owned(),
                rtype: MDNS_TYPE_NSEC,
                class: CLASS_IN,
                cache_flush: true,
                ttl: 60,
                rdata: MdnsRData::Nsec {
                    next_domain: "x.local".to_owned(),
                    types: Vec::new(),
                },
            }],
            additionals: Vec::new(),
        };
        let wire = encode_mdns_packet(&nsec_empty, false);
        let parsed = parse_mdns_packet(&wire).expect("empty NSEC bitmap is valid");
        assert_eq!(parsed.answers[0].rdata, nsec_empty.answers[0].rdata);

        // NSEC whose next_domain overruns rdata_end (bitmap_start > rdata_end) rejected.
        let mut bad_nsec = vec![0u8; 12];
        bad_nsec[6..8].copy_from_slice(&1u16.to_be_bytes());
        bad_nsec.extend_from_slice(&[1, b'x', 0]); // owner
        bad_nsec.extend_from_slice(&MDNS_TYPE_NSEC.to_be_bytes());
        bad_nsec.extend_from_slice(&1u16.to_be_bytes());
        bad_nsec.extend_from_slice(&60u32.to_be_bytes());
        bad_nsec.extend_from_slice(&2u16.to_be_bytes()); // rdlength = 2, but next_domain is 3 bytes
        bad_nsec.extend_from_slice(&[1, b'x', 0, 0]);
        assert_eq!(parse_mdns_packet(&bad_nsec), None);
    }

    #[test]
    fn sanitize_filter_split_and_synthesize_edge_cases() {
        // sanitize_cross_mesh_query: response rejected even with non-empty allowlist;
        // disallowed-only query rejected; instance query kept and dirty qclass bit 15 cleared.
        let resp = MdnsPacket {
            id: 0,
            is_response: true,
            questions: vec![MdnsQuestion {
                name: "_ssh._tcp.local".to_owned(),
                qtype: QType::Ptr.to_u16(),
                qclass: CLASS_IN,
                qu: false,
            }],
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        assert_eq!(
            sanitize_cross_mesh_query(&resp, &["_ssh._tcp".to_owned()]),
            None
        );

        let disallowed_q = MdnsPacket {
            id: 0,
            is_response: false,
            questions: vec![MdnsQuestion {
                name: "_printer._tcp.local".to_owned(),
                qtype: QType::Ptr.to_u16(),
                qclass: CLASS_IN,
                qu: false,
            }],
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        assert_eq!(
            sanitize_cross_mesh_query(&disallowed_q, &["_ssh._tcp".to_owned()]),
            None
        );

        let inst_q = MdnsPacket {
            id: 1,
            is_response: false,
            questions: vec![MdnsQuestion {
                name: "mybox._ssh._tcp.local".to_owned(),
                qtype: QType::Srv.to_u16(),
                qclass: CLASS_IN | MDNS_QU_BIT,
                qu: true,
            }],
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        let san = sanitize_cross_mesh_query(&inst_q, &["_ssh._tcp".to_owned()]).unwrap();
        assert_eq!(san.questions.len(), 1);
        assert_eq!(san.questions[0].qclass, CLASS_IN);
        assert!(!san.questions[0].qu);

        // filter_and_rewrite_response: enum PTR allowlisted vs disallowed, and IPv6-only self-hosted match.
        let local_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        let overlay_v6 = Ipv6Addr::new(0xfd00, 0xabcd, 0, 0, 0, 0, 0, 9);
        let pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![
                MdnsRecord {
                    name: SERVICES_ENUM_LOCAL.to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("_ssh._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: SERVICES_ENUM_LOCAL.to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: false,
                    ttl: 120,
                    rdata: MdnsRData::Ptr("_printer._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "v6host._ssh._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "v6host.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "v6host.local".to_owned(),
                    rtype: QType::Aaaa.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 120,
                    rdata: MdnsRData::Aaaa(local_v6),
                },
            ],
            additionals: Vec::new(),
        };
        let filtered = filter_and_rewrite_response(
            &pkt,
            &["_ssh._tcp".to_owned()],
            &[IpAddr::V6(local_v6)],
            "node9",
            overlay_v6,
            None,
        );
        assert!(filtered.iter().any(|r| r.name == SERVICES_ENUM_LOCAL
            && r.rdata == MdnsRData::Ptr("_ssh._tcp.local".to_owned())));
        assert!(!filtered
            .iter()
            .any(|r| r.rdata == MdnsRData::Ptr("_printer._tcp.local".to_owned())));
        assert!(filtered.iter().any(|r| matches!(
            &r.rdata,
            MdnsRData::Srv { target, .. } if target == "node9.local"
        )));
        assert!(filtered
            .iter()
            .any(|r| r.name == "node9.local" && r.rdata == MdnsRData::Aaaa(overlay_v6)));

        // split_response_packets: exact 1232-byte single RR, exact 1232-byte two-RR batch,
        // 3 small records stay in 1 packet, and >65535 RDATA counted as dropped.
        let make_txt_of_wire_len = |target_rr_len: usize| -> MdnsRecord {
            // name "a.local" = 9 bytes + 10 bytes RR header = 19 bytes overhead.
            // 1 chunk of N bytes (N <= 255) adds N+1 bytes; multiple chunks of 255 add 256 each.
            let mut rem = target_rr_len - 19;
            let mut chunks = Vec::new();
            while rem > 256 {
                chunks.push(vec![b'x'; 255]);
                rem -= 256;
            }
            chunks.push(vec![b'x'; rem - 1]);
            MdnsRecord {
                name: "a.local".to_owned(),
                rtype: QType::Txt.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 60,
                rdata: MdnsRData::Txt(chunks),
            }
        };
        // Single RR of exact length 1232 - 12 = 1220 -> fits in 1 packet of exact length 1232.
        let exact_one = make_txt_of_wire_len(MDNS_MAX_MESH_PAYLOAD - DNS_HEADER_LEN);
        let (pkts, dropped) = split_response_packets(&[exact_one]);
        assert_eq!(dropped, 0);
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].len(), MDNS_MAX_MESH_PAYLOAD);

        // Two RRs summing to exact 1220 bytes -> fit in 1 packet of exact length 1232.
        let half_a = make_txt_of_wire_len(610);
        let half_b = make_txt_of_wire_len(610);
        let (pkts2, dropped2) = split_response_packets(&[half_a, half_b]);
        assert_eq!(dropped2, 0);
        assert_eq!(pkts2.len(), 1);
        assert_eq!(pkts2[0].len(), MDNS_MAX_MESH_PAYLOAD);

        // Three small RRs stay in 1 packet.
        let small = make_txt_of_wire_len(40);
        let (pkts3, dropped3) = split_response_packets(&[small.clone(), small.clone(), small]);
        assert_eq!(dropped3, 0);
        assert_eq!(pkts3.len(), 1);

        // Two unencodable RRs (RDATA > 65535 B) increment oversized_dropped to 2.
        let huge = MdnsRecord {
            name: "a.local".to_owned(),
            rtype: QType::Txt.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 60,
            rdata: MdnsRData::Txt(vec![vec![b'a'; 255]; 260]),
        };
        let (pkts_huge, dropped_huge) = split_response_packets(&[huge.clone(), huge]);
        assert!(pkts_huge.is_empty());
        assert_eq!(dropped_huge, 2);

        // synthesize_local_name_response: CLASS_ANY, invalid class, empty/dotted device, A-only & AAAA-only.
        let names = sample_names();
        let make_local_q = |name: &str, qtype: QType, qclass: u16| MdnsPacket {
            id: 1,
            is_response: false,
            questions: vec![MdnsQuestion {
                name: name.to_owned(),
                qtype: qtype.to_u16(),
                qclass,
                qu: false,
            }],
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        assert!(synthesize_local_name_response(
            &make_local_q("desktop.local", QType::A, CLASS_ANY),
            &names,
            false
        )
        .is_some());
        assert!(synthesize_local_name_response(
            &make_local_q("desktop.local", QType::A, 3),
            &names,
            false
        )
        .is_none());
        assert!(synthesize_local_name_response(
            &make_local_q(".local", QType::A, CLASS_IN),
            &names,
            false
        )
        .is_none());
        assert!(synthesize_local_name_response(
            &make_local_q("sub.desktop.local", QType::A, CLASS_IN),
            &names,
            false
        )
        .is_none());

        let a_only = parse_mdns_packet(
            &synthesize_local_name_response(
                &make_local_q("desktop.local", QType::A, CLASS_IN),
                &names,
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(a_only.answers.len(), 1);
        assert!(matches!(a_only.answers[0].rdata, MdnsRData::A(_)));

        let aaaa_only = parse_mdns_packet(
            &synthesize_local_name_response(
                &make_local_q("desktop.local", QType::Aaaa, CLASS_IN),
                &names,
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(aaaa_only.answers.len(), 1);
        assert!(matches!(aaaa_only.answers[0].rdata, MdnsRData::Aaaa(_)));
    }

    #[test]
    fn catalog_boundaries_helpers_and_unicast_sd_branches() {
        // CatalogQuotaError Display formatting.
        let p: NodeId = [1; 16];
        assert!(CatalogQuotaError::TooManyInstances { peer: p, limit: 16 }
            .to_string()
            .contains("16"));
        assert!(CatalogQuotaError::TxtTooLarge {
            len: 600,
            limit: 512
        }
        .to_string()
        .contains("600"));
        assert!(CatalogQuotaError::CatalogBytesExceeded {
            peer: p,
            bytes: 5000,
            limit: 4096,
        }
        .to_string()
        .contains("4096"));

        // Exact TXT limit (512 wire bytes = 2 chunks of 255), exact 16 instances, and TTL=0 selective removal.
        let mut cat = PeerServiceCatalog::new();
        let exact_txt = MdnsRecord {
            name: "i0._ssh._tcp.local".to_owned(),
            rtype: QType::Txt.to_u16(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 60,
            rdata: MdnsRData::Txt(vec![vec![b'a'; 255], vec![b'b'; 255]]),
        };
        assert_eq!(cat.ingest_peer_records(p, &[exact_txt]).unwrap(), 1);

        let mut sixteen = Vec::new();
        for i in 0..16 {
            sixteen.push(MdnsRecord {
                name: "_ssh._tcp.local".to_owned(),
                rtype: QType::Ptr.to_u16(),
                class: CLASS_IN,
                cache_flush: false,
                ttl: 60,
                rdata: MdnsRData::Ptr(format!("i{i}._ssh._tcp.local")),
            });
        }
        assert_eq!(cat.ingest_peer_records(p, &sixteen).unwrap(), 16);

        // Goodbye removes only the matching record, keeping the other 15.
        let mut bye = sixteen[1].clone();
        bye.ttl = 0;
        cat.ingest_peer_records(p, &[bye]).unwrap();
        assert_eq!(cat.list_services().len(), 15);

        // Exact 4096 catalog bytes succeeds.
        let p_exact: NodeId = [2; 16];
        // Build 8 TXT records of exact 512 encoded RR bytes each (8 * 512 = 4096).
        // Name "x0._a._tcp.local" = 18 bytes + 10 RR header = 28 bytes; 512 - 28 = 484 TXT wire bytes
        // = 256 (chunk 255) + 228 (chunk 227).
        let exact_4096: Vec<MdnsRecord> = (0..8)
            .map(|i| MdnsRecord {
                name: format!("x{i}._a._tcp.local"),
                rtype: QType::Txt.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 60,
                rdata: MdnsRData::Txt(vec![vec![b'a'; 255], vec![b'b'; 227]]),
            })
            .collect();
        assert_eq!(
            estimate_catalog_bytes(&exact_4096),
            MDNS_MAX_CATALOG_BYTES_PER_PEER
        );
        assert_eq!(cat.ingest_peer_records(p_exact, &exact_4096).unwrap(), 8);

        // peer_srv_targets & evict_all (excluding NSEC).
        let p3: NodeId = [3; 16];
        let p4: NodeId = [4; 16];
        cat.ingest_peer_records(
            p3,
            &[
                MdnsRecord {
                    name: "s1._ssh._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 22,
                        target: "BoxA.local.".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "s1._ssh._tcp.local".to_owned(),
                    rtype: QType::Txt.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Txt(vec![b"k=v".to_vec()]),
                },
                MdnsRecord {
                    name: "_services._dns-sd._udp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: false,
                    ttl: 60,
                    rdata: MdnsRData::Ptr("_ipp._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "boxa.local".to_owned(),
                    rtype: MDNS_TYPE_NSEC,
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Nsec {
                        next_domain: "boxa.local".to_owned(),
                        types: vec![28],
                    },
                },
            ],
        )
        .unwrap();
        cat.ingest_peer_records(
            p4,
            &[
                MdnsRecord {
                    name: "_http._tcp.local".to_owned(),
                    rtype: QType::Ptr.to_u16(),
                    class: CLASS_IN,
                    cache_flush: false,
                    ttl: 60,
                    rdata: MdnsRData::Ptr("ptr-only._http._tcp.local".to_owned()),
                },
                MdnsRecord {
                    name: "web._http._tcp.local".to_owned(),
                    rtype: QType::Srv.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 80,
                        target: "web.local".to_owned(),
                    },
                },
                MdnsRecord {
                    name: "web.local".to_owned(),
                    rtype: QType::A.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::A(Ipv4Addr::new(10, 0, 0, 2)),
                },
                MdnsRecord {
                    name: "web.local".to_owned(),
                    rtype: QType::Aaaa.to_u16(),
                    class: CLASS_IN,
                    cache_flush: true,
                    ttl: 60,
                    rdata: MdnsRData::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
                },
            ],
        )
        .unwrap();

        assert_eq!(cat.peer_srv_targets(&p3), vec!["boxa.local".to_owned()]);
        assert!(cat.peer_srv_targets(&[9; 16]).is_empty());

        // Service enumeration includes enum-only _ipp._tcp alongside _ssh._tcp and _http._tcp.
        let enum_rrs = cat
            .resolve_unicast_sd(
                "_services._dns-sd._udp.yip.internal",
                QType::Ptr.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert!(enum_rrs
            .iter()
            .any(|r| r.rdata == RData::Ptr("_ipp._tcp.yip.internal.".to_owned())));
        assert!(enum_rrs
            .iter()
            .any(|r| r.rdata == RData::Ptr("_http._tcp.yip.internal.".to_owned())));

        // Service PTR query for _http._tcp returns BOTH ptr-only and web (SRV-only),
        // and NOT _ssh._tcp; non-PTR/non-ANY query returns NODATA (Some(vec![])).
        let http_ptrs = cat
            .resolve_unicast_sd(
                "_http._tcp.yip.internal",
                QType::Ptr.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert_eq!(http_ptrs.len(), 2);
        assert!(http_ptrs
            .iter()
            .any(|r| r.rdata == RData::Ptr("ptr-only._http._tcp.yip.internal.".to_owned())));
        assert!(http_ptrs
            .iter()
            .any(|r| r.rdata == RData::Ptr("web._http._tcp.yip.internal.".to_owned())));
        let http_nodata = cat
            .resolve_unicast_sd("_http._tcp.yip.internal", QType::A.to_u16(), "yip.internal")
            .unwrap();
        assert!(http_nodata.is_empty());

        // Instance TXT, SRV, and ANY queries.
        let txt_rrs = cat
            .resolve_unicast_sd(
                "s1._ssh._tcp.yip.internal",
                QType::Txt.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert_eq!(txt_rrs.len(), 1);
        assert_eq!(txt_rrs[0].rdata, RData::Txt(vec![b"k=v".to_vec()]));

        let srv_rrs = cat
            .resolve_unicast_sd(
                "s1._ssh._tcp.yip.internal",
                QType::Srv.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert_eq!(srv_rrs.len(), 1);
        assert!(matches!(srv_rrs[0].rdata, RData::Srv { .. }));

        let any_inst = cat
            .resolve_unicast_sd(
                "s1._ssh._tcp.yip.internal",
                QType::Any.to_u16(),
                "yip.internal",
            )
            .unwrap();
        assert_eq!(any_inst.len(), 2);

        // Host A, AAAA, and ANY queries.
        let any_host = cat
            .resolve_unicast_sd("web.yip.internal", QType::Any.to_u16(), "yip.internal")
            .unwrap();
        assert_eq!(any_host.len(), 2);

        // evict_all returns all non-NSEC records with ttl=0, cache_flush=false, and empties catalog.
        let all_byes = cat.evict_all();
        assert!(!all_byes.is_empty());
        assert!(all_byes.iter().all(|r| r.ttl == 0 && !r.cache_flush));
        assert!(!all_byes
            .iter()
            .any(|r| matches!(r.rdata, MdnsRData::Nsec { .. })));
        assert!(cat.list_services().is_empty());

        // Helper unit checks: split_instance_and_service, records_match_for_suppression,
        // txt_wire_len, estimate_catalog_bytes overflow, canonical_record_bytes.
        assert_eq!(
            split_instance_and_service("myhost._ssh._tcp.local"),
            Some(("myhost".to_owned(), "_ssh._tcp".to_owned()))
        );
        assert_eq!(split_instance_and_service("_ssh._tcp.local"), None);

        let mk = |name: &str, class: u16, ttl: u32, rdata: MdnsRData| MdnsRecord {
            name: name.to_owned(),
            rtype: rdata.rtype(),
            class,
            cache_flush: false,
            ttl,
            rdata,
        };
        let ptr1 = mk(
            "_ssh._tcp.local",
            CLASS_IN,
            60,
            MdnsRData::Ptr("A._ssh._tcp.local".to_owned()),
        );
        let ptr2 = mk(
            "_ssh._tcp.local",
            CLASS_IN,
            60,
            MdnsRData::Ptr("a._ssh._tcp.local".to_owned()),
        );
        let ptr_diff_class = mk(
            "_ssh._tcp.local",
            3,
            60,
            MdnsRData::Ptr("a._ssh._tcp.local".to_owned()),
        );
        assert!(records_match_for_suppression(&ptr1, &ptr2));
        assert!(!records_match_for_suppression(&ptr1, &ptr_diff_class));

        let txt1 = mk(
            "a._ssh._tcp.local",
            CLASS_IN,
            60,
            MdnsRData::Txt(vec![b"x=1".to_vec()]),
        );
        let txt2 = mk(
            "a._ssh._tcp.local",
            CLASS_IN,
            60,
            MdnsRData::Txt(vec![b"x=2".to_vec()]),
        );
        assert!(records_match_for_suppression(&txt1, &txt1));
        assert!(!records_match_for_suppression(&txt1, &txt2));

        let srv_base = mk(
            "a._ssh._tcp.local",
            CLASS_IN,
            60,
            MdnsRData::Srv {
                priority: 1,
                weight: 2,
                port: 3,
                target: "h.local".to_owned(),
            },
        );
        assert!(records_match_for_suppression(&srv_base, &srv_base));
        assert!(!records_match_for_suppression(
            &srv_base,
            &mk(
                "a._ssh._tcp.local",
                CLASS_IN,
                60,
                MdnsRData::Srv {
                    priority: 9,
                    weight: 2,
                    port: 3,
                    target: "h.local".to_owned()
                }
            )
        ));
        assert!(!records_match_for_suppression(
            &srv_base,
            &mk(
                "a._ssh._tcp.local",
                CLASS_IN,
                60,
                MdnsRData::Srv {
                    priority: 1,
                    weight: 9,
                    port: 3,
                    target: "h.local".to_owned()
                }
            )
        ));
        assert!(!records_match_for_suppression(
            &srv_base,
            &mk(
                "a._ssh._tcp.local",
                CLASS_IN,
                60,
                MdnsRData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 9,
                    target: "h.local".to_owned()
                }
            )
        ));
        assert!(!records_match_for_suppression(
            &srv_base,
            &mk(
                "a._ssh._tcp.local",
                CLASS_IN,
                60,
                MdnsRData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 3,
                    target: "other.local".to_owned()
                }
            )
        ));

        let nsec1 = mk(
            "h.local",
            CLASS_IN,
            60,
            MdnsRData::Nsec {
                next_domain: "H.local".to_owned(),
                types: vec![28, 1],
            },
        );
        let nsec2 = mk(
            "h.local",
            CLASS_IN,
            60,
            MdnsRData::Nsec {
                next_domain: "h.local".to_owned(),
                types: vec![1, 28],
            },
        );
        let nsec_diff_next = mk(
            "h.local",
            CLASS_IN,
            60,
            MdnsRData::Nsec {
                next_domain: "z.local".to_owned(),
                types: vec![1, 28],
            },
        );
        let nsec_diff_types = mk(
            "h.local",
            CLASS_IN,
            60,
            MdnsRData::Nsec {
                next_domain: "h.local".to_owned(),
                types: vec![1],
            },
        );
        assert!(records_match_for_suppression(&nsec1, &nsec2));
        assert!(!records_match_for_suppression(&nsec1, &nsec_diff_next));
        assert!(!records_match_for_suppression(&nsec1, &nsec_diff_types));

        assert_eq!(txt_wire_len(&[]), 1);
        assert_eq!(txt_wire_len(&[vec![]]), 1);
        assert_eq!(txt_wire_len(&[vec![b'a'; 10]]), 11);
        assert_eq!(txt_wire_len(&[vec![b'a'; 300]]), 302);

        let unencodable = mk(
            "a.local",
            CLASS_IN,
            60,
            MdnsRData::Txt(vec![vec![b'a'; 255]; 260]),
        );
        assert_eq!(
            estimate_catalog_bytes(&[unencodable]),
            usize::from(u16::MAX) + 1
        );

        let live_rec = mk("a.local", CLASS_IN, 60, MdnsRData::A(Ipv4Addr::LOCALHOST));
        let flush_rec = mk(
            "a.local",
            CLASS_IN | MDNS_CACHE_FLUSH_BIT,
            60,
            MdnsRData::A(Ipv4Addr::LOCALHOST),
        );
        let bye_rec = mk("a.local", CLASS_IN, 0, MdnsRData::A(Ipv4Addr::LOCALHOST));
        assert_eq!(
            canonical_record_bytes(&live_rec),
            canonical_record_bytes(&flush_rec)
        );
        let live_bytes = canonical_record_bytes(&live_rec);
        let bye_bytes = canonical_record_bytes(&bye_rec);
        // Header in canonical_record_bytes: 2 (len) + 7 ("a.local") + 2 (rtype) + 2 (class) = 13 -> byte 13 is ttl==0 flag.
        assert_eq!(live_bytes[13], 0);
        assert_eq!(bye_bytes[13], 1);
    }

    #[test]
    fn mdns_rejects_empty_and_dotted_labels_in_parse_and_encode() {
        // Wire packet with a single label ".desktop" followed by "local":
        // \x08.desktop\x05local\x00
        let mut wire = vec![
            0x00, 0x00, // ID
            0x84, 0x00, // QR=1, AA=1
            0x00, 0x00, // QDCOUNT=0
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        wire.push(8);
        wire.extend_from_slice(b".desktop");
        wire.push(5);
        wire.extend_from_slice(b"local");
        wire.push(0);
        wire.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
        wire.extend_from_slice(&0x8001u16.to_be_bytes()); // CLASS=IN + cache-flush
        wire.extend_from_slice(&120u32.to_be_bytes()); // TTL
        wire.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        wire.extend_from_slice(&[10, 99, 0, 66]); // RDATA

        assert!(
            parse_mdns_packet(&wire).is_none(),
            "parse_mdns_packet must reject labels containing '.' (e.g. '.desktop')"
        );

        // Even if constructed in memory, encode_mdns_packet must never silently
        // collapse empty labels (".desktop.local" -> "desktop.local").
        let pkt = MdnsPacket {
            id: 0,
            is_response: true,
            questions: Vec::new(),
            answers: vec![MdnsRecord {
                name: ".desktop.local".to_owned(),
                rtype: QType::A.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::A(Ipv4Addr::new(10, 99, 0, 66)),
            }],
            additionals: Vec::new(),
        };
        let encoded = encode_mdns_packet(&pkt, false);
        let reparsed = parse_mdns_packet(&encoded).expect("header must remain valid");
        assert!(
            reparsed.answers.is_empty(),
            "encode_mdns_packet must not collapse '.desktop.local' into 'desktop.local'"
        );
    }

    #[test]
    fn mdns_unicast_sd_rejects_hazardous_hostnames() {
        let peer: NodeId = [0x22u8; 16];
        let mut catalog = PeerServiceCatalog::new();
        for host in [
            "wpad.local",
            "isatap.local",
            "localhost.local",
            "sub.wpad.local",
            "sub.localhost.local",
            "gc._msdcs.local",
            " wpad.local",
        ] {
            assert!(
                is_hazardous_hostname(host),
                "is_hazardous_hostname must flag {host:?}"
            );
            let _ = catalog.ingest_peer_records(
                peer,
                &[
                    MdnsRecord {
                        name: format!("svc-{}._http._tcp.local", host.trim()),
                        rtype: QType::Srv.to_u16(),
                        class: CLASS_IN,
                        cache_flush: false,
                        ttl: 60,
                        rdata: MdnsRData::Srv {
                            priority: 0,
                            weight: 0,
                            port: 80,
                            target: host.to_owned(),
                        },
                    },
                    MdnsRecord {
                        name: host.to_owned(),
                        rtype: QType::A.to_u16(),
                        class: CLASS_IN,
                        cache_flush: false,
                        ttl: 60,
                        rdata: MdnsRData::A(Ipv4Addr::new(192, 168, 1, 99)),
                    },
                ],
            );
        }

        for qname in [
            "wpad.yip.internal",
            "isatap.yip.internal",
            "localhost.yip.internal",
            "sub.wpad.yip.internal",
            "sub.localhost.yip.internal",
            "gc._msdcs.yip.internal",
        ] {
            assert!(
                catalog
                    .resolve_unicast_sd(qname, QType::A.to_u16(), "yip.internal")
                    .is_none(),
                "resolve_unicast_sd must reject hazardous hostname {qname}"
            );
        }
    }

    #[test]
    fn legitimate_router_gateway_proxy_hostnames_are_allowed_while_wpad_blocked() {
        for allowed in ["router.local", "gateway.local", "proxy.local"] {
            assert!(
                !is_hazardous_hostname(allowed),
                "legitimate node hostname {allowed:?} must not be blocked"
            );
        }
        for blocked in [
            "wpad.local",
            "isatap.local",
            "localhost.local",
            "localdomain.local",
            "broadcasthost.local",
            "ip6-localhost.local",
            "ip6-loopback.local",
            "autodiscover.local",
            "_msdcs.local",
            "sub.wpad.local",
        ] {
            assert!(
                is_hazardous_hostname(blocked),
                "hazardous hostname {blocked:?} must remain blocked"
            );
        }
    }

    #[test]
    fn synthesize_local_name_response_deduplicates_repeated_questions() {
        let names = sample_names();

        let questions = (0..50)
            .map(|_| MdnsQuestion {
                name: "desktop.local".to_owned(),
                qtype: QType::A.to_u16(),
                qclass: CLASS_IN,
                qu: false,
            })
            .collect();

        let query = MdnsPacket {
            id: 0,
            is_response: false,
            questions,
            answers: Vec::new(),
            additionals: Vec::new(),
        };

        let wire = synthesize_local_name_response(&query, &names, false)
            .expect("expected synthesized response for desktop.local");
        let parsed = parse_mdns_packet(&wire).expect("valid response packet");
        assert_eq!(
            parsed.answers.len(),
            1,
            "50 repeated questions for (desktop.local, A) must emit only 1 answer"
        );
    }

    proptest! {
        #[test]
        fn parse_mdns_packet_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_mdns_packet(&data);
        }

        #[test]
        fn split_packets_always_within_mesh_payload_limit(
            count in 0usize..25,
            txt_len in 0usize..300,
        ) {
            let recs: Vec<MdnsRecord> = (0..count).map(|i| MdnsRecord {
                name: format!("inst{i}._ssh._tcp.local"),
                rtype: QType::Txt.to_u16(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: 120,
                rdata: MdnsRData::Txt(vec![vec![b'a'; txt_len]]),
            }).collect();

            let (packets, dropped) = split_response_packets(&recs);
            prop_assert_eq!(dropped, 0);
            let mut decoded_count = 0usize;
            for p in packets {
                prop_assert!(p.len() <= MDNS_MAX_MESH_PAYLOAD);
                let parsed = parse_mdns_packet(&p).unwrap();
                decoded_count += parsed.answers.len();
            }
            prop_assert_eq!(decoded_count, count);
        }
    }
}
