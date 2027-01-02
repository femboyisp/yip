//! Pure, zero-I/O DNS wire-format parser and encoder (RFC 1035, RFC 4343,
//! RFC 6891, RFC 8914).

use std::net::{Ipv4Addr, Ipv6Addr};

/// Standard UDP DNS payload ceiling without EDNS0 (RFC 1035 §4.2.1).
pub const MAX_DNS_UDP_STANDARD: usize = 512;
/// EDNS0 UDP payload ceiling (DNS Flag Day 2020 — avoids IPv6/IPv4 fragmentation).
pub const MAX_DNS_UDP_EDNS0: usize = 1232;
/// Maximum accepted TCP DNS message size (4 KiB).
pub const MAX_DNS_TCP_MSG: usize = 4096;

const DNS_HEADER_LEN: usize = 12;
const MAX_LABEL_LEN: usize = 63;
const MAX_NAME_WIRE_LEN: usize = 255;
const CLASS_IN: u16 = 1;
const EDNS_OPT_EDE: u16 = 15;

/// DNS response codes (RFC 1035 §4.1.1, RFC 6891 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Rcode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
    BadVers = 16,
}

impl Rcode {
    /// Low 4 bits stored in the DNS header flags field.
    #[must_use]
    pub const fn header_bits(self) -> u16 {
        (self as u16) & 0x000F
    }

    /// Upper 8 bits stored in the EDNS0 OPT extended-RCODE field.
    #[must_use]
    pub const fn extended_bits(self) -> u8 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Rcode is <= 12 bits so >> 4 fits u8"
        )]
        let hi = ((self as u16) >> 4) as u8;
        hi
    }
}

/// RFC 8914 Extended DNS Error (EDE) info-codes emitted on error paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum EdeCode {
    NotReady = 14,
    Prohibited = 18,
    NotAuthoritative = 20,
    NoReachableAuthority = 22,
    NetworkError = 23,
}

/// DNS query / resource record type codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QType {
    A,
    Ns,
    Cname,
    Soa,
    Ptr,
    Mx,
    Txt,
    Aaaa,
    Srv,
    Opt,
    Svcb,
    Https,
    Any,
    Other(u16),
}

impl QType {
    /// Decode a wire `u16` RR type into [`QType`].
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        match value {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            41 => Self::Opt,
            64 => Self::Svcb,
            65 => Self::Https,
            255 => Self::Any,
            other => Self::Other(other),
        }
    }

    /// Encode this [`QType`] into its wire `u16` value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Opt => 41,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Any => 255,
            Self::Other(other) => other,
        }
    }
}

impl From<u16> for QType {
    fn from(value: u16) -> Self {
        Self::from_u16(value)
    }
}

impl From<QType> for u16 {
    fn from(value: QType) -> Self {
        value.to_u16()
    }
}

/// Parsed EDNS0 `OPT` pseudo-record metadata (RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns0 {
    pub udp_payload_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
}

/// Decoded single-question DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub rd: bool,
    pub opcode: u8,
    /// Exact original wire-format QNAME bytes (RFC 4343 `0x20` case preservation).
    pub qname_raw: Vec<u8>,
    /// ASCII-lowercased domain labels (root `.` has an empty `Vec`).
    pub qname_labels_lower: Vec<String>,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: Option<Edns0>,
}

/// Failure modes returned by [`parse_query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireParseError {
    /// Fewer than 12 bytes — cannot form a DNS response header; drop silently.
    TooShort,
    /// A response (`QR = 1`), not a query — drop silently: answering one lets
    /// a forged packet start two servers (or one with itself) on an endless
    /// exchange of errors.
    NotAQuery,
    /// Malformed header, question, name, or additional section → `FORMERR`.
    Malformed { id: u16, rd: bool },
    /// Non-`QUERY` opcode → `NOTIMP`.
    NotImp { id: u16, rd: bool },
    /// EDNS version > 0 → `BADVERS` (extended RCODE 16) with `OPT`.
    BadVers { id: u16, rd: bool },
}

/// Resource record payload variants supported by the encoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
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
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
}

/// A DNS resource record to encode into a response section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    pub name: String,
    pub ttl: u32,
    pub rdata: RData,
}

/// Structured DNS response ready for wire encoding via [`encode_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub rd: bool,
    pub ra: bool,
    pub aa: bool,
    pub rcode: Rcode,
    /// Original wire-format QNAME bytes echoed verbatim in the Question section.
    /// When empty, `QDCOUNT` is encoded as `0` (used for header-only error replies).
    pub qname_raw: Vec<u8>,
    pub qtype: u16,
    pub qclass: u16,
    pub answers: Vec<ResourceRecord>,
    pub authorities: Vec<ResourceRecord>,
    pub additionals: Vec<ResourceRecord>,
    /// Client's advertised EDNS0 UDP payload size (`Some` triggers `OPT` emission).
    pub edns_client_max: Option<u16>,
    /// Optional RFC 8914 Extended DNS Error code (emitted only when `OPT` is present).
    pub ede: Option<EdeCode>,
}

/// Parse a raw DNS query packet.
///
/// Enforces RFC 1035 label (≤ 63 B) and name (≤ 255 B) bounds, guards against
/// compression-pointer loops and forward pointers (max 16 jumps), preserves
/// exact original wire bytes in `qname_raw` (RFC 4343), and extracts optional
/// EDNS0 `OPT` metadata (RFC 6891).
pub fn parse_query(buf: &[u8]) -> Result<DnsQuery, WireParseError> {
    if buf.len() < DNS_HEADER_LEN {
        return Err(WireParseError::TooShort);
    }

    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qr = (flags >> 15) & 1;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rd = ((flags >> 8) & 1) != 0;

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let nscount = u16::from_be_bytes([buf[8], buf[9]]);
    let arcount = u16::from_be_bytes([buf[10], buf[11]]);

    if qr != 0 {
        return Err(WireParseError::NotAQuery);
    }
    if opcode != 0 {
        return Err(WireParseError::NotImp { id, rd });
    }
    if qdcount != 1 {
        return Err(WireParseError::Malformed { id, rd });
    }

    let (qname_raw, qname_labels_lower, mut offset) =
        parse_name(buf, DNS_HEADER_LEN).ok_or(WireParseError::Malformed { id, rd })?;

    if offset + 4 > buf.len() {
        return Err(WireParseError::Malformed { id, rd });
    }
    let qtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    let qclass = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
    offset += 4;

    // Skip Answer and Authority sections if any are present.
    for _ in 0..(usize::from(ancount) + usize::from(nscount)) {
        let (_, _, _, _, _, next) =
            parse_rr_header(buf, offset).ok_or(WireParseError::Malformed { id, rd })?;
        offset = next;
    }

    // Inspect Additional section for optional EDNS0 OPT record (type 41).
    let mut edns: Option<Edns0> = None;
    for _ in 0..usize::from(arcount) {
        let (labels_empty, rtype, rclass, ttl, rdata_range, next) =
            parse_rr_header(buf, offset).ok_or(WireParseError::Malformed { id, rd })?;
        offset = next;

        if rtype == QType::Opt.to_u16() {
            // RFC 6891 §6.1.1 / §6.1.2: at most one OPT RR, owner name MUST be root.
            if edns.is_some() || !labels_empty {
                return Err(WireParseError::Malformed { id, rd });
            }
            let version = ((ttl >> 16) & 0xFF) as u8;
            if version > 0 {
                return Err(WireParseError::BadVers { id, rd });
            }
            // Validate EDNS0 option TLV framing within RDATA.
            if !validate_opt_rdata(&buf[rdata_range]) {
                return Err(WireParseError::Malformed { id, rd });
            }
            let dnssec_ok = (ttl & 0x8000) != 0;
            edns = Some(Edns0 {
                udp_payload_size: rclass,
                version,
                dnssec_ok,
            });
        }
    }

    Ok(DnsQuery {
        id,
        rd,
        opcode,
        qname_raw,
        qname_labels_lower,
        qtype,
        qclass,
        edns,
    })
}

/// Encode a [`DnsResponse`] into wire format.
///
/// - Echoes `resp.qname_raw` verbatim in the Question section (RFC 4343).
/// - Appends an EDNS0 `OPT` RR (payload `1232`, `DO=0`, extended RCODE high
///   bits, and optional RFC 8914 EDE Option 15) whenever `edns_client_max` is
///   `Some` or `rcode == Rcode::BadVers`.
/// - When `!is_tcp`, enforces the UDP payload ceiling
///   (`edns_client_max.clamp(512, 1232)` or `512` without EDNS0), dropping
///   trailing RRs and setting `TC=1` if the encoded message would exceed it.
#[must_use]
pub fn encode_response(resp: &DnsResponse, is_tcp: bool) -> Vec<u8> {
    let emit_opt = resp.edns_client_max.is_some() || resp.rcode == Rcode::BadVers;
    let opt_bytes = if emit_opt {
        encode_opt_rr(resp.rcode, resp.ede)
    } else {
        Vec::new()
    };

    let udp_max = resp.edns_client_max.map_or(MAX_DNS_UDP_STANDARD, |m| {
        usize::from(m).clamp(MAX_DNS_UDP_STANDARD, MAX_DNS_UDP_EDNS0)
    });
    let rr_budget = udp_max.saturating_sub(opt_bytes.len());

    let mut out = Vec::with_capacity(if is_tcp { 256 } else { udp_max.min(512) });
    // Placeholder 12-byte header.
    out.resize(DNS_HEADER_LEN, 0);

    let qdcount: u16 = if resp.qname_raw.is_empty() {
        0
    } else {
        out.extend_from_slice(&resp.qname_raw);
        out.extend_from_slice(&resp.qtype.to_be_bytes());
        out.extend_from_slice(&resp.qclass.to_be_bytes());
        1
    };

    let mut ancount: u16 = 0;
    let mut nscount: u16 = 0;
    let mut arcount: u16 = 0;
    let mut truncated = false;

    let mut rr_scratch = Vec::with_capacity(64);
    for (section, counter) in [
        (&resp.answers, &mut ancount),
        (&resp.authorities, &mut nscount),
        (&resp.additionals, &mut arcount),
    ] {
        if truncated {
            break;
        }
        for rr in section {
            rr_scratch.clear();
            encode_rr(rr, &mut rr_scratch);
            if !is_tcp && out.len() + rr_scratch.len() > rr_budget {
                truncated = true;
                break;
            }
            out.extend_from_slice(&rr_scratch);
            *counter = counter.saturating_add(1);
        }
    }

    if !opt_bytes.is_empty() && (is_tcp || out.len() + opt_bytes.len() <= udp_max) {
        out.extend_from_slice(&opt_bytes);
        arcount = arcount.saturating_add(1);
    }

    let mut flags: u16 = 1 << 15; // QR = 1 (response)
    if resp.aa {
        flags |= 1 << 10;
    }
    if truncated {
        flags |= 1 << 9;
    }
    if resp.rd {
        flags |= 1 << 8;
    }
    if resp.ra {
        flags |= 1 << 7;
    }
    flags |= resp.rcode.header_bits();

    out[0..2].copy_from_slice(&resp.id.to_be_bytes());
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[4..6].copy_from_slice(&qdcount.to_be_bytes());
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out[8..10].copy_from_slice(&nscount.to_be_bytes());
    out[10..12].copy_from_slice(&arcount.to_be_bytes());

    out
}

/// Encode an error response for a [`WireParseError`].
///
/// Returns `None` for [`WireParseError::TooShort`] (caller drops the packet),
/// `FORMERR` for [`WireParseError::Malformed`], `NOTIMP` for
/// [`WireParseError::NotImp`], and `BADVERS` (with `OPT`) for
/// [`WireParseError::BadVers`].
#[must_use]
pub fn encode_error_response(err: &WireParseError) -> Option<Vec<u8>> {
    let (id, rd, rcode, edns_client_max) = match *err {
        WireParseError::TooShort | WireParseError::NotAQuery => return None,
        WireParseError::Malformed { id, rd } => (id, rd, Rcode::FormErr, None),
        WireParseError::NotImp { id, rd } => (id, rd, Rcode::NotImp, None),
        WireParseError::BadVers { id, rd } => (
            id,
            rd,
            Rcode::BadVers,
            u16::try_from(MAX_DNS_UDP_EDNS0).ok(),
        ),
    };

    Some(encode_response(
        &DnsResponse {
            id,
            rd,
            ra: false,
            aa: false,
            rcode,
            qname_raw: Vec::new(),
            qtype: 0,
            qclass: 0,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns_client_max,
            ede: None,
        },
        false,
    ))
}

/// Whether `reply` answers the question in `query`: the same name (in any
/// case), type and class. A reply without a question section is accepted if
/// it has no answers either: some servers send errors that way.
#[must_use]
pub fn answers_question(query: &[u8], reply: &[u8]) -> bool {
    let question = |msg: &[u8]| {
        let (_, labels, next) = parse_name(msg, DNS_HEADER_LEN)?;
        let type_and_class: [u8; 4] = msg.get(next..next + 4)?.try_into().ok()?;
        Some((labels, type_and_class))
    };
    match reply.get(4..8) {
        Some([0, 0, 0, 0]) => reply.len() >= DNS_HEADER_LEN,
        Some([0, 1, ..]) => question(reply).is_some_and(|q| question(query) == Some(q)),
        _ => false,
    }
}

/// Truncate a forwarded raw UDP response if it exceeds the client's UDP ceiling.
///
/// When `client_edns_max` is `None`, the ceiling is `512` bytes; when `Some(m)`,
/// the ceiling is `m.clamp(512, 1232)`. If `raw_upstream` exceeds the ceiling,
/// it is truncated to Header + Question (when parseable and within the ceiling)
/// with `ANCOUNT = NSCOUNT = ARCOUNT = 0`, or to the 12-byte Header alone with
/// `QDCOUNT = ANCOUNT = NSCOUNT = ARCOUNT = 0` when the Question section is
/// malformed or exceeds the ceiling. In all truncated cases, `TC=1` is set so
/// the client retries over TCP.
#[must_use]
pub fn truncate_udp_response_if_needed(
    raw_upstream: &[u8],
    client_edns_max: Option<u16>,
) -> Vec<u8> {
    let limit = client_edns_max.map_or(MAX_DNS_UDP_STANDARD, |m| {
        usize::from(m).clamp(MAX_DNS_UDP_STANDARD, MAX_DNS_UDP_EDNS0)
    });
    if raw_upstream.len() <= limit {
        return raw_upstream.to_vec();
    }

    let qdcount = u16::from_be_bytes([raw_upstream[4], raw_upstream[5]]);
    let mut offset = DNS_HEADER_LEN;
    let mut questions_ok = true;
    for _ in 0..usize::from(qdcount) {
        match parse_name(raw_upstream, offset) {
            Some((_, _, next)) => {
                offset = next.saturating_add(4);
            }
            None => {
                questions_ok = false;
                break;
            }
        }
    }

    if questions_ok && offset <= limit {
        let mut out = raw_upstream[..offset].to_vec();
        // Set TC = 1 (bit 1 of header byte 2).
        out[2] |= 0x02;
        // Zero ANCOUNT, NSCOUNT, ARCOUNT.
        out[6..12].fill(0);
        out
    } else {
        let mut out = raw_upstream[..DNS_HEADER_LEN].to_vec();
        // Set TC = 1 (bit 1 of header byte 2).
        out[2] |= 0x02;
        // Zero QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT so the frame is syntactically valid.
        out[4..12].fill(0);
        out
    }
}

/// Parse a DNS domain name starting at `start` in `buf`.
///
/// Returns `(raw_uncompressed_wire_bytes, lowercased_labels, next_offset)` on
/// success. Rejects labels > 63 B, total wire names > 255 B, reserved label
/// types (`01`/`10`), non-UTF-8 label octets, forward/self compression
/// pointers, pointer loops, and > 16 pointer jumps.
fn parse_name(buf: &[u8], start: usize) -> Option<(Vec<u8>, Vec<String>, usize)> {
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps: usize = 0;

    let mut raw = Vec::new();
    let mut labels = Vec::new();

    loop {
        let len_byte = *buf.get(pos)?;
        let tag = len_byte & 0xC0;

        if tag == 0xC0 {
            let low = *buf.get(pos + 1)?;
            let pos_u16 = u16::try_from(pos).ok()?;
            let jumps_u8 = u8::try_from(jumps).ok()?;
            // Reject pointers into the 12-byte DNS header, self-referential,
            // forward pointers, or > MAX_POINTER_JUMPS via the formally verified helper.
            // Because `pos < buf.len()` holds from `buf.get(pos)?`, `ptr < pos`
            // also guarantees `ptr < buf.len()`.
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
            // Reserved extended label types (0x40 / 0x80) or length > 63.
            return None;
        }

        // `tag == 0` guarantees `label_len <= MAX_LABEL_LEN` (63).
        let label_len = usize::from(len_byte);
        if label_len == 0 {
            raw.push(0);
            let next = end_offset.unwrap_or(pos + 1);
            return Some((raw, labels, next));
        }

        let label_start = pos + 1;
        let label_end = label_start.checked_add(label_len)?;
        let label_bytes = buf.get(label_start..label_end)?;

        // Must leave room for this length byte, label bytes, and final 0x00 terminator.
        if raw.len() + 1 + label_len + 1 > MAX_NAME_WIRE_LEN {
            return None;
        }

        let label_str = std::str::from_utf8(label_bytes).ok()?;
        raw.push(len_byte);
        raw.extend_from_slice(label_bytes);
        labels.push(label_str.to_ascii_lowercase());

        pos = label_end;
    }
}

/// Parse a resource record's header and validate its RDATA bounds.
///
/// Returns `(owner_is_root, rtype, rclass, ttl, rdata_range, next_offset)`.
fn parse_rr_header(
    buf: &[u8],
    offset: usize,
) -> Option<(bool, u16, u16, u32, std::ops::Range<usize>, usize)> {
    let (_, labels, pos) = parse_name(buf, offset)?;
    if pos + 10 > buf.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
    let rdlength = usize::from(u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]));
    let rdata_start = pos + 10;
    let rdata_end = rdata_start.checked_add(rdlength)?;
    if rdata_end > buf.len() {
        return None;
    }
    Some((
        labels.is_empty(),
        rtype,
        rclass,
        ttl,
        rdata_start..rdata_end,
        rdata_end,
    ))
}

/// Validate RFC 6891 §6.1.2 `{OPTION-CODE (2B), OPTION-LENGTH (2B), DATA}*` framing.
fn validate_opt_rdata(mut rdata: &[u8]) -> bool {
    while !rdata.is_empty() {
        let Some((hdr, tail)) = rdata.split_at_checked(4) else {
            return false;
        };
        let opt_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let Some((_, next)) = tail.split_at_checked(opt_len) else {
            return false;
        };
        rdata = next;
    }
    true
}

/// Encode an EDNS0 `OPT` pseudo-record (RFC 6891) with optional RFC 8914 EDE Option 15.
fn encode_opt_rr(rcode: Rcode, ede: Option<EdeCode>) -> Vec<u8> {
    let mut opt = Vec::with_capacity(if ede.is_some() { 17 } else { 11 });
    opt.push(0x00); // Owner name: root (.)
    opt.extend_from_slice(&QType::Opt.to_u16().to_be_bytes());
    opt.extend_from_slice(
        &u16::try_from(MAX_DNS_UDP_EDNS0)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    // TTL: [extended-RCODE, version=0, Z=0x0000 (DO=0)]
    opt.push(rcode.extended_bits());
    opt.push(0);
    opt.extend_from_slice(&0u16.to_be_bytes());

    if let Some(code) = ede {
        opt.extend_from_slice(&6u16.to_be_bytes()); // RDLENGTH
        opt.extend_from_slice(&EDNS_OPT_EDE.to_be_bytes()); // Option-Code = 15 (EDE)
        opt.extend_from_slice(&2u16.to_be_bytes()); // Option-Length = 2
        opt.extend_from_slice(&(code as u16).to_be_bytes()); // Info-Code
    } else {
        opt.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
    }
    opt
}

/// Encode a single [`ResourceRecord`] into `out`.
fn encode_rr(rr: &ResourceRecord, out: &mut Vec<u8>) {
    encode_domain_name(&rr.name, out);

    let rtype: u16 = match &rr.rdata {
        RData::A(_) => QType::A.to_u16(),
        RData::Aaaa(_) => QType::Aaaa.to_u16(),
        RData::Ptr(_) => QType::Ptr.to_u16(),
        RData::Txt(_) => QType::Txt.to_u16(),
        RData::Srv { .. } => QType::Srv.to_u16(),
        RData::Soa { .. } => QType::Soa.to_u16(),
    };
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());

    let rdlen_pos = out.len();
    out.extend_from_slice(&0u16.to_be_bytes());
    let rdata_start = out.len();

    match &rr.rdata {
        RData::A(ip) => out.extend_from_slice(&ip.octets()),
        RData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
        RData::Ptr(target) => encode_domain_name(target, out),
        RData::Txt(chunks) => {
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
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            encode_domain_name(target, out);
        }
        RData::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            encode_domain_name(mname, out);
            encode_domain_name(rname, out);
            out.extend_from_slice(&serial.to_be_bytes());
            out.extend_from_slice(&refresh.to_be_bytes());
            out.extend_from_slice(&retry.to_be_bytes());
            out.extend_from_slice(&expire.to_be_bytes());
            out.extend_from_slice(&minimum.to_be_bytes());
        }
    }

    let rdlen = u16::try_from(out.len().saturating_sub(rdata_start)).unwrap_or(u16::MAX);
    out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
}

/// Encode a dotted domain name (with or without trailing `.`) into uncompressed
/// DNS wire labels terminated by `0x00`.
pub(crate) fn encode_domain_name(name: &str, out: &mut Vec<u8>) {
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if !label.is_empty() {
                let bytes = label.as_bytes();
                let len = bytes.len().min(MAX_LABEL_LEN);
                out.push(u8::try_from(len).unwrap_or(u8::MAX));
                out.extend_from_slice(&bytes[..len]);
            }
        }
    }
    out.push(0);
}

/// Strictly encode a dotted domain name into uncompressed DNS wire labels
/// terminated by `0x00`.
///
/// Rejects empty leading/interior/duplicate-trailing labels (e.g. `.desktop.local`,
/// `a..local`), labels exceeding `MAX_LABEL_LEN` (63 B), or names exceeding 255 B
/// on the wire. On failure, `out` is restored to its original length and `false`
/// is returned.
pub(crate) fn try_encode_domain_name(name: &str, out: &mut Vec<u8>) -> bool {
    if name.is_empty() || name == "." {
        out.push(0);
        return true;
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return false;
    }
    let start = out.len();
    let mut wire_len = 0usize;
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN || bytes.contains(&0) {
            out.truncate(start);
            return false;
        }
        wire_len += 1 + bytes.len();
        if wire_len + 1 > 255 {
            out.truncate(start);
            return false;
        }
        out.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(bytes);
    }
    out.push(0);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_name_is_encoded_up_to_its_longest_and_no_further() {
        // 255 bytes on the wire, the most there may be; then one more.
        let label = |n: usize| "a".repeat(n);
        let longest = [label(63), label(63), label(63), label(61)].join(".");
        let too_long = [label(63), label(63), label(63), label(62)].join(".");
        // The same with many labels, so that each one's length byte counts.
        let many = vec!["a"; 127].join(".");
        let too_many = vec!["a"; 128].join(".");
        for (name, wire_len) in [(&longest, 255), (&many, 255), (&label(63), 65)] {
            let mut out = vec![7];
            assert!(try_encode_domain_name(name, &mut out), "{name}");
            assert_eq!(out.len(), 1 + wire_len, "{name}");
        }
        for root in ["", "."] {
            let mut out = vec![7];
            assert!(try_encode_domain_name(root, &mut out));
            assert_eq!(out, [7, 0], "the root is one empty label");
        }
        for name in [&too_long, &too_many, &label(64)] {
            let mut out = vec![7];
            assert!(!try_encode_domain_name(name, &mut out), "{name}");
            assert_eq!(out, [7], "nothing of it is left: {name}");
        }
    }

    fn build_query(
        id: u16,
        flags: u16,
        qname: &[u8],
        qtype: u16,
        qclass: u16,
        edns: Option<(u16, u8, bool)>,
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        pkt.extend_from_slice(&(if edns.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
        pkt.extend_from_slice(qname);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
        if let Some((payload_size, version, dnssec_ok)) = edns {
            pkt.push(0x00); // root
            pkt.extend_from_slice(&41u16.to_be_bytes()); // OPT
            pkt.extend_from_slice(&payload_size.to_be_bytes());
            let mut ttl: u32 = u32::from(version) << 16;
            if dnssec_ok {
                ttl |= 0x8000;
            }
            pkt.extend_from_slice(&ttl.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
        }
        pkt
    }

    fn wire_name(labels: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in labels {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn qtype_roundtrip_all_variants() {
        let cases = [
            (1, QType::A),
            (2, QType::Ns),
            (5, QType::Cname),
            (6, QType::Soa),
            (12, QType::Ptr),
            (15, QType::Mx),
            (16, QType::Txt),
            (28, QType::Aaaa),
            (33, QType::Srv),
            (41, QType::Opt),
            (64, QType::Svcb),
            (65, QType::Https),
            (255, QType::Any),
            (999, QType::Other(999)),
        ];
        for (raw, qt) in cases {
            assert_eq!(QType::from(raw), qt);
            assert_eq!(u16::from(qt), raw);
        }
    }

    #[test]
    fn too_short_packets_dropped() {
        for len in 0..12 {
            let buf = vec![0u8; len];
            let err = parse_query(&buf).unwrap_err();
            assert_eq!(err, WireParseError::TooShort);
            assert_eq!(encode_error_response(&err), None);
        }
    }

    #[test]
    fn bad_qdcount_returns_formerr() {
        // QDCOUNT = 0, RD = 1
        let mut pkt = build_query(
            0x1234,
            0x0100,
            &wire_name(&["a", "yip", "internal"]),
            28,
            1,
            None,
        );
        pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
        let err = parse_query(&pkt).unwrap_err();
        assert_eq!(
            err,
            WireParseError::Malformed {
                id: 0x1234,
                rd: true
            }
        );
        let resp = encode_error_response(&err).unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0x8000, 0x8000); // QR=1
        assert_eq!(flags & 0x0100, 0x0100); // RD=1
        assert_eq!(flags & 0x000F, Rcode::FormErr as u16);

        pkt[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
        // QDCOUNT = 2
        pkt[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            parse_query(&pkt).unwrap_err(),
            WireParseError::Malformed {
                id: 0x1234,
                rd: false
            }
        );
    }

    #[test]
    fn non_query_opcode_returns_notimp() {
        // OPCODE = 5 (UPDATE), RD = 1
        let pkt = build_query(
            0xBEEF,
            (5u16 << 11) | 0x0100,
            &wire_name(&["host", "yip", "internal"]),
            1,
            1,
            None,
        );
        let err = parse_query(&pkt).unwrap_err();
        assert_eq!(
            err,
            WireParseError::NotImp {
                id: 0xBEEF,
                rd: true
            }
        );
        let resp = encode_error_response(&err).unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xBEEF);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0x000F, Rcode::NotImp as u16);
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0); // QDCOUNT=0
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0); // ARCOUNT=0
    }

    #[test]
    fn cyclic_and_forward_compression_pointers_rejected() {
        // Self-loop 0xC0 0x0C right at offset 12.
        let mut pkt = vec![0u8; 12];
        pkt[0..2].copy_from_slice(&0x4242u16.to_be_bytes());
        pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_query(&pkt).unwrap_err(),
            WireParseError::Malformed {
                id: 0x4242,
                rd: false
            }
        );

        // Indirect cycle: label "a" at offset 12 followed by pointer back to 12.
        let mut pkt2 = vec![0u8; 12];
        pkt2[0..2].copy_from_slice(&0x4243u16.to_be_bytes());
        pkt2[4..6].copy_from_slice(&1u16.to_be_bytes());
        pkt2.extend_from_slice(&[1, b'a', 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_query(&pkt2).unwrap_err(),
            WireParseError::Malformed {
                id: 0x4243,
                rd: false
            }
        );

        // Forward pointer at offset 12 pointing to offset 14.
        let mut pkt3 = vec![0u8; 12];
        pkt3[0..2].copy_from_slice(&0x4244u16.to_be_bytes());
        pkt3[4..6].copy_from_slice(&1u16.to_be_bytes());
        pkt3.extend_from_slice(&[0xC0, 0x0E, 1, b'a', 0, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_query(&pkt3).unwrap_err(),
            WireParseError::Malformed {
                id: 0x4244,
                rd: false
            }
        );
    }

    #[test]
    fn pointer_jump_limit_enforced_at_16() {
        // Construct a packet where an Additional RR's owner name chains pointers backward:
        // offset 12: QNAME = [1, 'a', 0], QTYPE=1, QCLASS=1 -> ends at offset 19.
        // Then chain of 17 backward pointers in padding/RRs:
        // We test `parse_name` directly for exact boundary 16 (ok) vs 17 (rejected).
        let build_chain = |jumps: usize| -> (Vec<u8>, usize) {
            let mut buf = vec![0u8; 12];
            // Root terminator at offset 12.
            buf.push(0);
            let mut prev_off = 12usize;
            for _ in 0..jumps {
                let cur = buf.len();
                buf.push(0xC0 | ((prev_off >> 8) as u8));
                buf.push((prev_off & 0xFF) as u8);
                prev_off = cur;
            }
            (buf, prev_off)
        };

        let (buf16, start16) = build_chain(16);
        assert!(parse_name(&buf16, start16).is_some());

        let (buf17, start17) = build_chain(17);
        assert!(parse_name(&buf17, start17).is_none());
    }

    #[test]
    fn label_and_name_length_boundaries() {
        // 63-byte label is valid.
        let l63 = "a".repeat(63);
        let pkt_ok = build_query(1, 0x0100, &wire_name(&[&l63]), 1, 1, None);
        let q = parse_query(&pkt_ok).unwrap();
        assert_eq!(q.qname_labels_lower, vec![l63.clone()]);

        // 64-byte label (0x40 length byte) is rejected.
        let mut bad_label = vec![64u8];
        bad_label.extend_from_slice(&[b'a'; 64]);
        bad_label.push(0);
        let pkt_bad_label = build_query(2, 0x0100, &bad_label, 1, 1, None);
        assert_eq!(
            parse_query(&pkt_bad_label).unwrap_err(),
            WireParseError::Malformed { id: 2, rd: true }
        );

        // 255-byte total wire name: 3 * (1+63) + (1+61) + 1 = 192 + 62 + 1 = 255 -> valid.
        let l61 = "b".repeat(61);
        let name255 = wire_name(&[&l63, &l63, &l63, &l61]);
        assert_eq!(name255.len(), 255);
        let pkt255 = build_query(3, 0x0100, &name255, 28, 1, None);
        assert!(parse_query(&pkt255).is_ok());

        // 256-byte total wire name: 3 * (1+63) + (1+62) + 1 = 256 -> rejected.
        let l62 = "b".repeat(62);
        let name256 = wire_name(&[&l63, &l63, &l63, &l62]);
        assert_eq!(name256.len(), 256);
        let pkt256 = build_query(4, 0x0100, &name256, 28, 1, None);
        assert_eq!(
            parse_query(&pkt256).unwrap_err(),
            WireParseError::Malformed { id: 4, rd: true }
        );
    }

    #[test]
    fn rfc4343_mixed_case_0x20_preserved_verbatim() {
        let mixed = wire_name(&["LaPtOp", "YiP", "InTeRnAl"]);
        let pkt = build_query(0x9999, 0x0100, &mixed, QType::Aaaa.to_u16(), 1, None);
        let q = parse_query(&pkt).unwrap();
        assert_eq!(q.qname_raw, mixed);
        assert_eq!(q.qname_labels_lower, vec!["laptop", "yip", "internal"]);

        let resp_wire = encode_response(
            &DnsResponse {
                id: q.id,
                rd: q.rd,
                ra: true,
                aa: true,
                rcode: Rcode::NoError,
                qname_raw: q.qname_raw.clone(),
                qtype: q.qtype,
                qclass: q.qclass,
                answers: vec![ResourceRecord {
                    name: "laptop.yip.internal.".to_owned(),
                    ttl: 60,
                    rdata: RData::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
                }],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: None,
                ede: None,
            },
            false,
        );

        // Question starts at offset 12 and MUST match `mixed` byte-for-byte.
        assert_eq!(&resp_wire[12..12 + mixed.len()], mixed.as_slice());
    }

    #[test]
    fn edns0_opt_parsing_badvers_and_ede_attachment() {
        // EDNS0 version 0, payload 4096, DO=1
        let qname = wire_name(&["srv", "yip", "internal"]);
        let pkt = build_query(0x1001, 0x0100, &qname, 28, 1, Some((4096, 0, true)));
        let q = parse_query(&pkt).unwrap();
        assert_eq!(
            q.edns,
            Some(Edns0 {
                udp_payload_size: 4096,
                version: 0,
                dnssec_ok: true,
            })
        );

        // EDNS version 1 -> BadVers + OPT with extended RCODE=1, version=0
        let pkt_v1 = build_query(0x1002, 0x0100, &qname, 28, 1, Some((1232, 1, false)));
        let err = parse_query(&pkt_v1).unwrap_err();
        assert_eq!(
            err,
            WireParseError::BadVers {
                id: 0x1002,
                rd: true
            }
        );
        let badvers_wire = encode_error_response(&err).unwrap();
        // Header RCODE low 4 bits = 0, ARCOUNT = 1
        assert_eq!(
            u16::from_be_bytes([badvers_wire[2], badvers_wire[3]]) & 0x000F,
            0
        );
        assert_eq!(u16::from_be_bytes([badvers_wire[10], badvers_wire[11]]), 1);
        // OPT RR starts at offset 12 (QDCOUNT=0): [0, 0, 41, 0x04, 0xD0, 1, 0, 0, 0, 0, 0]
        assert_eq!(badvers_wire[12], 0x00);
        assert_eq!(u16::from_be_bytes([badvers_wire[13], badvers_wire[14]]), 41);
        assert_eq!(
            u16::from_be_bytes([badvers_wire[15], badvers_wire[16]]),
            MAX_DNS_UDP_EDNS0 as u16
        );
        assert_eq!(badvers_wire[17], 1); // Extended RCODE = 1 (=> 16 = BADVERS)
        assert_eq!(badvers_wire[18], 0); // Version = 0
        assert_eq!(u16::from_be_bytes([badvers_wire[19], badvers_wire[20]]), 0); // DO = 0

        // EDE Option 15 attached when edns_client_max is Some, omitted when None.
        let with_ede = encode_response(
            &DnsResponse {
                id: 0x2001,
                rd: true,
                ra: false,
                aa: false,
                rcode: Rcode::Refused,
                qname_raw: qname.clone(),
                qtype: 1,
                qclass: 1,
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: Some(1232),
                ede: Some(EdeCode::Prohibited),
            },
            false,
        );
        assert_eq!(u16::from_be_bytes([with_ede[10], with_ede[11]]), 1); // ARCOUNT=1
        let opt_start = 12 + qname.len() + 4;
        assert_eq!(
            u16::from_be_bytes([with_ede[opt_start + 1], with_ede[opt_start + 2]]),
            41
        );
        assert_eq!(
            u16::from_be_bytes([with_ede[opt_start + 9], with_ede[opt_start + 10]]),
            6
        ); // RDLEN
        assert_eq!(
            u16::from_be_bytes([with_ede[opt_start + 11], with_ede[opt_start + 12]]),
            15
        ); // EDE
        assert_eq!(
            u16::from_be_bytes([with_ede[opt_start + 13], with_ede[opt_start + 14]]),
            2
        ); // OPT LEN
        assert_eq!(
            u16::from_be_bytes([with_ede[opt_start + 15], with_ede[opt_start + 16]]),
            EdeCode::Prohibited as u16
        );

        let without_edns = encode_response(
            &DnsResponse {
                id: 0x2002,
                rd: true,
                ra: false,
                aa: false,
                rcode: Rcode::Refused,
                qname_raw: qname.clone(),
                qtype: 1,
                qclass: 1,
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: None,
                ede: Some(EdeCode::Prohibited),
            },
            false,
        );
        // No OPT RR emitted when client did not send EDNS0.
        assert_eq!(u16::from_be_bytes([without_edns[10], without_edns[11]]), 0);
        assert_eq!(without_edns.len(), 12 + qname.len() + 4);
    }

    #[test]
    fn duplicate_opt_or_non_root_opt_rejected() {
        let qname = wire_name(&["a", "yip", "internal"]);
        let mut pkt = build_query(0x3001, 0x0100, &qname, 1, 1, Some((1232, 0, false)));
        // Append a second OPT RR and set ARCOUNT = 2.
        pkt[10..12].copy_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            parse_query(&pkt).unwrap_err(),
            WireParseError::Malformed {
                id: 0x3001,
                rd: true
            }
        );

        // Non-root OPT owner name.
        let mut pkt2 = build_query(0x3002, 0x0100, &qname, 1, 1, None);
        pkt2[10..12].copy_from_slice(&1u16.to_be_bytes());
        pkt2.extend_from_slice(&[1, b'x', 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            parse_query(&pkt2).unwrap_err(),
            WireParseError::Malformed {
                id: 0x3002,
                rd: true
            }
        );
    }

    #[test]
    fn udp_truncation_sets_tc_and_respects_512_and_edns0_limits() {
        let qname = wire_name(&["big", "yip", "internal"]);
        let many_records: Vec<ResourceRecord> = (0..40)
            .map(|i| ResourceRecord {
                name: format!("node-{i}.yip.internal."),
                ttl: 60,
                rdata: RData::Aaaa(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i as u16 + 1)),
            })
            .collect();

        let resp_no_edns = DnsResponse {
            id: 0x5555,
            rd: true,
            ra: true,
            aa: true,
            rcode: Rcode::NoError,
            qname_raw: qname.clone(),
            qtype: QType::Aaaa.to_u16(),
            qclass: 1,
            answers: many_records.clone(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns_client_max: None,
            ede: None,
        };

        let udp_512 = encode_response(&resp_no_edns, false);
        assert!(udp_512.len() <= MAX_DNS_UDP_STANDARD);
        let flags = u16::from_be_bytes([udp_512[2], udp_512[3]]);
        assert_ne!(flags & (1 << 9), 0, "TC bit must be set on UDP truncation");
        let ancount = u16::from_be_bytes([udp_512[6], udp_512[7]]);
        assert!(ancount > 0 && ancount < 40);

        // TCP does not truncate at 512 bytes.
        let tcp_full = encode_response(&resp_no_edns, true);
        assert!(tcp_full.len() > MAX_DNS_UDP_STANDARD);
        let tcp_flags = u16::from_be_bytes([tcp_full[2], tcp_full[3]]);
        assert_eq!(tcp_flags & (1 << 9), 0, "TC bit must NOT be set on TCP");
        assert_eq!(u16::from_be_bytes([tcp_full[6], tcp_full[7]]), 40);

        // EDNS0 client advertising 4096 is capped at 1232 bytes.
        let mut resp_edns = resp_no_edns;
        resp_edns.edns_client_max = Some(4096);
        let udp_1232 = encode_response(&resp_edns, false);
        assert!(udp_1232.len() <= MAX_DNS_UDP_EDNS0);
        assert!(udp_1232.len() > MAX_DNS_UDP_STANDARD);
        let edns_flags = u16::from_be_bytes([udp_1232[2], udp_1232[3]]);
        assert_ne!(edns_flags & (1 << 9), 0);
        assert_eq!(u16::from_be_bytes([udp_1232[10], udp_1232[11]]), 1); // OPT preserved
    }

    #[test]
    fn encode_all_rdata_variants() {
        let qname = wire_name(&["all", "yip", "internal"]);
        let resp = DnsResponse {
            id: 0x7777,
            rd: true,
            ra: true,
            aa: true,
            rcode: Rcode::NoError,
            qname_raw: qname,
            qtype: QType::Any.to_u16(),
            qclass: 1,
            answers: vec![
                ResourceRecord {
                    name: "a.yip.internal.".to_owned(),
                    ttl: 60,
                    rdata: RData::A(Ipv4Addr::new(100, 64, 0, 1)),
                },
                ResourceRecord {
                    name: "aaaa.yip.internal.".to_owned(),
                    ttl: 60,
                    rdata: RData::Aaaa(Ipv6Addr::new(0xfd00, 1, 2, 3, 4, 5, 6, 7)),
                },
                ResourceRecord {
                    name: "1.0.64.100.in-addr.arpa.".to_owned(),
                    ttl: 60,
                    rdata: RData::Ptr("a.yip.internal.".to_owned()),
                },
                ResourceRecord {
                    name: "txt.yip.internal.".to_owned(),
                    ttl: 30,
                    rdata: RData::Txt(vec![b"k=v".to_vec(), b"foo=bar".to_vec()]),
                },
                ResourceRecord {
                    name: "_http._tcp.yip.internal.".to_owned(),
                    ttl: 30,
                    rdata: RData::Srv {
                        priority: 10,
                        weight: 20,
                        port: 8080,
                        target: "a.yip.internal.".to_owned(),
                    },
                },
            ],
            authorities: vec![ResourceRecord {
                name: "yip.internal.".to_owned(),
                ttl: 15,
                rdata: RData::Soa {
                    mname: "ns.yip.internal.".to_owned(),
                    rname: "hostmaster.yip.internal.".to_owned(),
                    serial: 1,
                    refresh: 60,
                    retry: 15,
                    expire: 3600,
                    minimum: 15,
                },
            }],
            additionals: Vec::new(),
            edns_client_max: Some(1232),
            ede: None,
        };

        let wire = encode_response(&resp, true);
        assert_eq!(u16::from_be_bytes([wire[6], wire[7]]), 5); // ANCOUNT
        assert_eq!(u16::from_be_bytes([wire[8], wire[9]]), 1); // NSCOUNT
        assert_eq!(u16::from_be_bytes([wire[10], wire[11]]), 1); // ARCOUNT (OPT)

        // Walk all RRs back out using parse_rr_header to prove valid wire framing.
        let (_, _, mut pos) = parse_name(&wire, 12).unwrap();
        pos += 4;
        let expected_types = [1u16, 28, 12, 16, 33, 6, 41];
        for expected in expected_types {
            let (_, rtype, _, _, _, next) = parse_rr_header(&wire, pos).unwrap();
            assert_eq!(rtype, expected);
            pos = next;
        }
        assert_eq!(pos, wire.len());
    }

    #[test]
    fn truncate_udp_response_handles_parseable_and_unparseable_upstream() {
        let qname = wire_name(&["large", "example", "com"]);
        let big = encode_response(
            &DnsResponse {
                id: 0xABCD,
                rd: true,
                ra: true,
                aa: false,
                rcode: Rcode::NoError,
                qname_raw: qname.clone(),
                qtype: 16,
                qclass: 1,
                answers: (0..20)
                    .map(|_| ResourceRecord {
                        name: "large.example.com.".to_owned(),
                        ttl: 60,
                        rdata: RData::Txt(vec![vec![b'x'; 40]]),
                    })
                    .collect(),
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: None,
                ede: None,
            },
            true,
        );
        assert!(big.len() > 512);

        // Non-EDNS0 client: truncated cleanly to Header + Question with TC=1 and 0 RRs.
        let trunc = truncate_udp_response_if_needed(&big, None);
        assert_eq!(trunc.len(), 12 + qname.len() + 4);
        assert!(trunc.len() <= MAX_DNS_UDP_STANDARD);
        assert_ne!(trunc[2] & 0x02, 0); // TC=1
        assert_eq!(&trunc[6..12], &[0, 0, 0, 0, 0, 0]);

        // EDNS0 client with large enough buffer: untouched.
        let pass = truncate_udp_response_if_needed(&big, Some(1232));
        if big.len() <= 1232 {
            assert_eq!(pass, big);
        }

        // Unparseable oversized packet (broken QNAME pointer loop): truncated to 12B header with TC=1 and all counts zeroed.
        let mut garbage = vec![0u8; 600];
        garbage[4..6].copy_from_slice(&1u16.to_be_bytes());
        garbage[12] = 0xC0;
        garbage[13] = 0x0C;
        let trunc_garbage = truncate_udp_response_if_needed(&garbage, None);
        assert_eq!(trunc_garbage.len(), DNS_HEADER_LEN);
        assert_ne!(trunc_garbage[2] & 0x02, 0);
        assert_eq!(&trunc_garbage[4..12], &[0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn parse_name_rejects_compression_pointer_into_dns_header() {
        for header_offset in 0u8..12 {
            let mut pkt = vec![0u8; 12];
            pkt[0..2].copy_from_slice(&0xBEEFu16.to_be_bytes());
            pkt[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD=1
            pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                                                            // QNAME points into header byte `header_offset`
            pkt.extend_from_slice(&[0xC0, header_offset, 0x00, 0x01, 0x00, 0x01]);
            assert_eq!(
                parse_query(&pkt).unwrap_err(),
                WireParseError::Malformed {
                    id: 0xBEEF,
                    rd: true
                },
                "expected pointer into header offset {header_offset} to be rejected"
            );
        }
    }

    #[test]
    fn truncate_udp_response_oversized_question_falls_back_to_header_only() {
        // Construct a packet with 3 long questions whose total Question section > 512 bytes.
        let mut pkt = vec![0u8; 12];
        pkt[0..2].copy_from_slice(&0xCAFEu16.to_be_bytes());
        pkt[4..6].copy_from_slice(&3u16.to_be_bytes()); // QDCOUNT=3
        let long_name = wire_name(&[&"a".repeat(60), &"b".repeat(60), &"c".repeat(60)]);
        for _ in 0..3 {
            pkt.extend_from_slice(&long_name);
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
        }
        assert!(pkt.len() > MAX_DNS_UDP_STANDARD);

        let trunc = truncate_udp_response_if_needed(&pkt, None);
        assert_eq!(trunc.len(), DNS_HEADER_LEN);
        assert_eq!(&trunc[0..2], &0xCAFEu16.to_be_bytes());
        assert_ne!(trunc[2] & 0x02, 0); // TC=1
        assert_eq!(&trunc[4..12], &[0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn root_query_and_truncated_question_and_invalid_labels() {
        // Root domain "." query
        let root_pkt = build_query(0x0101, 0x0000, &[0x00], QType::Ns.to_u16(), 1, None);
        let q = parse_query(&root_pkt).unwrap();
        assert_eq!(q.qname_raw, vec![0x00]);
        assert!(q.qname_labels_lower.is_empty());
        assert!(!q.rd);
        assert_eq!(q.opcode, 0);
        assert_eq!(q.qtype, 2);
        assert_eq!(q.qclass, 1);

        // Truncated question (missing qtype/qclass bytes)
        let mut short_q = root_pkt.clone();
        short_q.pop();
        assert_eq!(
            parse_query(&short_q).unwrap_err(),
            WireParseError::Malformed {
                id: 0x0101,
                rd: false
            }
        );

        // Reserved label type 0x80
        let mut res_pkt = vec![0u8; 12];
        res_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        res_pkt.extend_from_slice(&[0x80, 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(matches!(
            parse_query(&res_pkt),
            Err(WireParseError::Malformed { .. })
        ));

        // Truncated compression pointer (single 0xC0 byte at EOF)
        let mut trunc_ptr = vec![0u8; 12];
        trunc_ptr[4..6].copy_from_slice(&1u16.to_be_bytes());
        trunc_ptr.push(0xC0);
        assert!(matches!(
            parse_query(&trunc_ptr),
            Err(WireParseError::Malformed { .. })
        ));

        // Non-UTF-8 label byte
        let bad_utf8 = build_query(0x0102, 0, &[1, 0xFF, 0], 1, 1, None);
        assert_eq!(
            parse_query(&bad_utf8).unwrap_err(),
            WireParseError::Malformed {
                id: 0x0102,
                rd: false
            }
        );
    }

    #[test]
    fn query_with_answer_authority_non_opt_additional_and_opt_options() {
        let qname = wire_name(&["host", "yip", "internal"]);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x8888u16.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // NSCOUNT=1
        pkt.extend_from_slice(&2u16.to_be_bytes()); // ARCOUNT=2 (non-OPT + OPT)
        pkt.extend_from_slice(&qname);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());

        // Helper A record (pointer to offset 12, type=1, class=1, ttl=60, rdlen=4, 1.2.3.4)
        let dummy_a = [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];
        pkt.extend_from_slice(&dummy_a); // AN
        pkt.extend_from_slice(&dummy_a); // NS
        pkt.extend_from_slice(&dummy_a); // AR[0] non-OPT

        // AR[1]: OPT RR with valid 6-byte option (code=10 cookie, len=2, data=0xAA,0xBB), DO=false
        pkt.push(0x00);
        pkt.extend_from_slice(&41u16.to_be_bytes());
        pkt.extend_from_slice(&1400u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // version=0, DO=0
        pkt.extend_from_slice(&6u16.to_be_bytes()); // RDLENGTH=6
        pkt.extend_from_slice(&10u16.to_be_bytes()); // option code
        pkt.extend_from_slice(&2u16.to_be_bytes()); // option len
        pkt.extend_from_slice(&[0xAA, 0xBB]);

        let q = parse_query(&pkt).unwrap();
        assert_eq!(
            q.edns,
            Some(Edns0 {
                udp_payload_size: 1400,
                version: 0,
                dnssec_ok: false,
            })
        );

        // Truncating 1 byte off the OPT option RDATA makes it malformed.
        let mut bad_opt = pkt.clone();
        bad_opt.pop();
        assert_eq!(
            parse_query(&bad_opt).unwrap_err(),
            WireParseError::Malformed {
                id: 0x8888,
                rd: true
            }
        );

        // OPT with invalid inner option length (claims 4 bytes but only 2 available).
        let mut bad_opt_tlv = pkt;
        let len_pos = bad_opt_tlv.len() - 4;
        bad_opt_tlv[len_pos..len_pos + 2].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(
            parse_query(&bad_opt_tlv).unwrap_err(),
            WireParseError::Malformed {
                id: 0x8888,
                rd: true
            }
        );
    }

    #[test]
    fn encode_response_flags_txt_edge_cases_and_section_truncation() {
        let qname = wire_name(&["t", "yip", "internal"]);
        // Verify AA=0, RD=0, RA=0 and TXT empty / >255B chunking + domain name without trailing dot.
        let long_txt = vec![b'z'; 300];
        let resp = DnsResponse {
            id: 0x0042,
            rd: false,
            ra: false,
            aa: false,
            rcode: Rcode::NxDomain,
            qname_raw: qname.clone(),
            qtype: QType::Txt.to_u16(),
            qclass: 1,
            answers: vec![
                ResourceRecord {
                    name: ".".to_owned(),
                    ttl: 0,
                    rdata: RData::Txt(vec![]),
                },
                ResourceRecord {
                    name: "t.yip.internal".to_owned(),
                    ttl: 10,
                    rdata: RData::Txt(vec![vec![], long_txt]),
                },
            ],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns_client_max: Some(300), // clamps up to 512
            ede: Some(EdeCode::NotAuthoritative),
        };
        let wire = encode_response(&resp, false);
        assert!(wire.len() <= MAX_DNS_UDP_STANDARD);
        let flags = u16::from_be_bytes([wire[2], wire[3]]);
        assert_eq!(flags & 0x8000, 0x8000); // QR=1
        assert_eq!(flags & (1 << 10), 0); // AA=0
        assert_eq!(flags & (1 << 9), 0); // TC=0 (fits within clamped 512B!)
        assert_eq!(flags & (1 << 8), 0); // RD=0
        assert_eq!(flags & (1 << 7), 0); // RA=0
        assert_eq!(flags & 0x000F, Rcode::NxDomain as u16);
        assert_eq!(u16::from_be_bytes([wire[6], wire[7]]), 2);
        assert_eq!(u16::from_be_bytes([wire[10], wire[11]]), 1); // OPT with EDE

        // Truncation occurring in Authority section stops Additional section too.
        let resp_auth_trunc = DnsResponse {
            id: 0x0043,
            rd: true,
            ra: true,
            aa: true,
            rcode: Rcode::NoError,
            qname_raw: qname,
            qtype: 1,
            qclass: 1,
            answers: vec![ResourceRecord {
                name: "a.yip.internal.".to_owned(),
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(10, 0, 0, 1)),
            }],
            authorities: (0..12)
                .map(|i| ResourceRecord {
                    name: format!("ns{i}.yip.internal."),
                    ttl: 60,
                    rdata: RData::Ptr(format!("ns{i}.long-authority-zone.yip.internal.")),
                })
                .collect(),
            additionals: vec![ResourceRecord {
                name: "extra.yip.internal.".to_owned(),
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(10, 0, 0, 2)),
            }],
            edns_client_max: None,
            ede: None,
        };
        let trunc_wire = encode_response(&resp_auth_trunc, false);
        assert!(trunc_wire.len() <= MAX_DNS_UDP_STANDARD);
        let tflags = u16::from_be_bytes([trunc_wire[2], trunc_wire[3]]);
        assert_ne!(tflags & (1 << 9), 0); // TC=1
        assert_eq!(u16::from_be_bytes([trunc_wire[6], trunc_wire[7]]), 1); // ANCOUNT=1
        assert!(u16::from_be_bytes([trunc_wire[8], trunc_wire[9]]) < 12);
        assert_eq!(u16::from_be_bytes([trunc_wire[10], trunc_wire[11]]), 0); // ARCOUNT=0 (skipped)
    }

    #[test]
    fn truncate_udp_exact_boundary_512_and_1232() {
        let mut exact_512 = vec![0u8; MAX_DNS_UDP_STANDARD];
        exact_512[0..2].copy_from_slice(&0x1111u16.to_be_bytes());
        assert_eq!(truncate_udp_response_if_needed(&exact_512, None), exact_512);
        assert_eq!(
            truncate_udp_response_if_needed(&exact_512, Some(256)),
            exact_512
        );

        let mut over_512 = vec![0u8; MAX_DNS_UDP_STANDARD + 1];
        over_512[4..6].copy_from_slice(&0u16.to_be_bytes());
        let trunc_513 = truncate_udp_response_if_needed(&over_512, None);
        assert_eq!(trunc_513.len(), 12); // Header + 0 questions
        assert_ne!(trunc_513[2] & 0x02, 0);

        let exact_1232 = vec![0u8; MAX_DNS_UDP_EDNS0];
        assert_eq!(
            truncate_udp_response_if_needed(&exact_1232, Some(4096)),
            exact_1232
        );

        let over_1232 = vec![0u8; MAX_DNS_UDP_EDNS0 + 1];
        let trunc_1233 = truncate_udp_response_if_needed(&over_1232, Some(4096));
        assert!(trunc_1233.len() <= MAX_DNS_UDP_EDNS0);
        assert_ne!(trunc_1233[2] & 0x02, 0);
    }

    proptest! {
        #[test]
        fn parse_query_never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..1024)) {
            let res = parse_query(&data);
            if let Err(err) = res {
                let encoded = encode_error_response(&err);
                if data.len() < 12 || data[2] & 0x80 != 0 {
                    prop_assert!(encoded.is_none());
                } else {
                    prop_assert!(encoded.is_some());
                }
            }
        }

        #[test]
        fn rfc4343_case_roundtrip_proptest(
            id in any::<u16>(),
            rd in any::<bool>(),
            labels in prop::collection::vec("[A-Za-z0-9-]{1,15}", 1..5),
            qtype in any::<u16>(),
        ) {
            let mut qname = Vec::new();
            for l in &labels {
                qname.push(l.len() as u8);
                qname.extend_from_slice(l.as_bytes());
            }
            qname.push(0);
            let flags = if rd { 0x0100 } else { 0x0000 };
            let pkt = build_query(id, flags, &qname, qtype, 1, Some((1232, 0, false)));
            let parsed = parse_query(&pkt).unwrap();
            prop_assert_eq!(parsed.id, id);
            prop_assert_eq!(parsed.rd, rd);
            prop_assert_eq!(parsed.qname_raw, qname);
            let expected_lower: Vec<String> = labels.iter().map(|s| s.to_ascii_lowercase()).collect();
            prop_assert_eq!(parsed.qname_labels_lower, expected_lower);
            prop_assert_eq!(parsed.qtype, qtype);
        }

        #[test]
        fn truncate_udp_never_exceeds_limit_and_never_panics(
            data in prop::collection::vec(any::<u8>(), 0..2048),
            client_max in prop::option::of(any::<u16>()),
        ) {
            let out = truncate_udp_response_if_needed(&data, client_max);
            let limit = client_max.map_or(MAX_DNS_UDP_STANDARD, |m| {
                usize::from(m).clamp(MAX_DNS_UDP_STANDARD, MAX_DNS_UDP_EDNS0)
            });
            prop_assert!(out.len() <= limit);
            if data.len() > limit {
                prop_assert_ne!(out[2] & 0x02, 0);
                prop_assert_eq!(&out[6..12], &[0, 0, 0, 0, 0, 0]);
            } else {
                prop_assert_eq!(out, data);
            }
        }
    }

    #[test]
    fn rcode_extended_bits_and_response_header_flags() {
        assert_eq!(Rcode::NoError.extended_bits(), 0);
        assert_eq!(Rcode::FormErr.extended_bits(), 0);
        assert_eq!(Rcode::ServFail.extended_bits(), 0);
        assert_eq!(Rcode::NxDomain.extended_bits(), 0);
        assert_eq!(Rcode::NotImp.extended_bits(), 0);
        assert_eq!(Rcode::Refused.extended_bits(), 0);
        assert_eq!(Rcode::BadVers.extended_bits(), 1);

        let qname_raw = b"\x04host\x03yip\x08internal\x00".to_vec();
        // Verify AA=1, RA=1, RD=1, QR=1, and NOERROR OPT extended-RCODE == 0.
        let resp = encode_response(
            &DnsResponse {
                id: 0x4242,
                rd: true,
                ra: true,
                aa: true,
                rcode: Rcode::NoError,
                qname_raw: qname_raw.clone(),
                qtype: QType::A.to_u16(),
                qclass: CLASS_IN,
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: Some(1232),
                ede: None,
            },
            false,
        );
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_ne!(flags & (1 << 15), 0, "QR must be 1");
        assert_ne!(flags & (1 << 10), 0, "AA must be 1");
        assert_ne!(flags & (1 << 8), 0, "RD must be 1");
        assert_ne!(flags & (1 << 7), 0, "RA must be 1");
        // OPT RR is the last 11 bytes: [0x00, 0,41, 4,208, ext_rcode, ver, 0,0, 0,0]
        assert_eq!(resp[resp.len() - 6], 0, "NOERROR extended RCODE must be 0");

        // Exact-fit UDP response (out.len() + rr_len == rr_budget) must NOT truncate (kills `>` -> `>=`).
        // Header (12) + qname_raw (19) + qtype/qclass (4) = 35 bytes.
        // Without OPT, rr_budget = 512. Remaining = 477 bytes.
        // An A RR for a 22-byte name? Easier: construct a single TXT-like? We have A/AAAA/PTR/SOA.
        // An A RR for name "a.b" (5 wire bytes) has wire len = 5 + 10 + 4 = 19 bytes.
        // 35 + 25 * 19 = 35 + 475 = 510; use a 21-byte qname_raw so 12 + 21 + 4 = 37, 37 + 25 * 19 = 512!
        let exact_qname = b"\x06exact1\x03yip\x08internal\x00".to_vec(); // 7 + 4 + 9 + 1 = 21 bytes
        let answers: Vec<ResourceRecord> = (0..25)
            .map(|i| ResourceRecord {
                name: "a.b".to_owned(), // 2 + 2 + 1 = 5 bytes -> RR = 19 bytes
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(10, 0, 0, i as u8)),
            })
            .collect();
        let exact_resp = encode_response(
            &DnsResponse {
                id: 0x5151,
                rd: true,
                ra: false,
                aa: true,
                rcode: Rcode::NoError,
                qname_raw: exact_qname,
                qtype: QType::A.to_u16(),
                qclass: CLASS_IN,
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: None,
                ede: None,
            },
            false,
        );
        assert_eq!(exact_resp.len(), 512);
        assert_eq!(
            exact_resp[2] & 0x02,
            0,
            "exact 512B UDP fit must not set TC=1"
        );
        assert_eq!(u16::from_be_bytes([exact_resp[6], exact_resp[7]]), 25);

        // OPT overflow guard (kills `out.len() + opt_bytes.len() <= udp_max` `+` -> `-`):
        // With edns_client_max = Some(512) and a 500-byte qname_raw (oversized synthetic
        // raw question), out.len() = 12 + 500 + 4 = 516 > 512, so OPT (11B) must NOT be appended.
        let mut oversized_qname = vec![0x01; 500];
        oversized_qname[499] = 0;
        let opt_overflow = encode_response(
            &DnsResponse {
                id: 0x5252,
                rd: false,
                ra: false,
                aa: false,
                rcode: Rcode::NoError,
                qname_raw: oversized_qname,
                qtype: QType::A.to_u16(),
                qclass: CLASS_IN,
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns_client_max: Some(512),
                ede: None,
            },
            false,
        );
        assert_eq!(
            u16::from_be_bytes([opt_overflow[10], opt_overflow[11]]),
            0,
            "OPT must not be appended when out.len() + opt_bytes.len() > udp_max"
        );
    }

    #[test]
    fn parse_query_skips_answer_and_authority_sections_and_parses_opt() {
        // ANCOUNT=1, NSCOUNT=1, ARCOUNT=1 (OPT). Kills `ancount + nscount` `+` -> `-`.
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // NSCOUNT=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
                                                    // Question: `a.b.` (non-zero ASCII bytes precede OPT to catch `pos - 5` TTL bug)
        pkt.extend_from_slice(b"\x01a\x01b\x00");
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
                                                    // 1 Answer RR (root, type A, class IN, ttl 60, rdlen 4)
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[1, 2, 3, 4]);
        // 1 Authority RR (root, type NS, class IN, ttl 60, rdlen 1)
        pkt.push(0);
        pkt.extend_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.push(0);
        // 1 Additional OPT RR (version=0, udp_size=1232)
        pkt.push(0);
        pkt.extend_from_slice(&41u16.to_be_bytes());
        pkt.extend_from_slice(&1232u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        let parsed = parse_query(&pkt).expect("query with AN+NS+OPT should parse");
        assert_eq!(parsed.qclass, CLASS_IN);
        assert_eq!(parsed.edns.unwrap().udp_payload_size, 1232);

        // Exact 12-byte DNS header must return Malformed (not TooShort; kills `<` -> `<=`).
        let header_only = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_query(&header_only),
            Err(WireParseError::Malformed {
                id: 0x1234,
                rd: true
            })
        );
    }

    #[test]
    fn parse_name_compression_pointer_at_offset_ge_256() {
        // Place a valid target name at offset 260 (0x0104) and a pointer to it at offset 270.
        // Kills `<<` -> `>>` in `parse_name` pointer decoding.
        let mut buf = vec![0u8; 275];
        buf[260..269].copy_from_slice(b"\x03foo\x03bar\x00");
        buf[270] = 0xC0 | 0x01; // high 6 bits = 1 -> 0x0100
        buf[271] = 0x04; // low 8 bits = 4 -> 0x0104 = 260
        let (raw, labels, next) = parse_name(&buf, 270).expect("pointer >= 256 must resolve");
        assert_eq!(raw, b"\x03foo\x03bar\x00");
        assert_eq!(labels, vec!["foo", "bar"]);
        assert_eq!(next, 272);
    }

    #[test]
    fn parse_rr_header_and_validate_opt_rdata_boundaries() {
        // Exact TTL byte extraction (kills `pos + 5` -> `pos - 5` and `pos + 7` -> `pos - 7`).
        let mut rr = vec![0xAAu8; 16]; // non-zero prefix before offset 16
        rr.push(0); // root owner name at offset 16 -> pos = 17
        rr.extend_from_slice(&41u16.to_be_bytes()); // rtype
        rr.extend_from_slice(&1232u16.to_be_bytes()); // rclass
        rr.extend_from_slice(&0x0102_0304u32.to_be_bytes()); // ttl
        rr.extend_from_slice(&2u16.to_be_bytes()); // rdlen
        rr.extend_from_slice(&[0xDE, 0xAD]); // rdata
        let (is_root, rtype, rclass, ttl, range, next) =
            parse_rr_header(&rr, 16).expect("valid RR header");
        assert!(is_root);
        assert_eq!(rtype, 41);
        assert_eq!(rclass, 1232);
        assert_eq!(ttl, 0x0102_0304);
        assert_eq!(&rr[range], &[0xDE, 0xAD]);
        assert_eq!(next, rr.len());

        // Truncated RR header (only 8 bytes after owner name, < 10) must return None
        // (kills `pos + 10 > buf.len()` `+` -> `-`).
        assert!(parse_rr_header(&rr[..25], 16).is_none());

        // `validate_opt_rdata` boundaries:
        // - Empty is valid.
        assert!(validate_opt_rdata(&[]));
        // - Exact 4-byte option with 0-length data (kills `>` -> `>=` and `>` -> `==`).
        assert!(validate_opt_rdata(&[0, 10, 0, 0]));
        // - Truncated header (< 4 bytes) is invalid.
        assert!(!validate_opt_rdata(&[0, 10, 0]));
        // - Two consecutive options: at second option pos=6, 6+4=10 <= 12 while 6*4=24 > 12
        //   (kills `+` -> `*` and `+=` -> `*=`).
        assert!(validate_opt_rdata(&[
            0, 10, 0, 2, 0x11, 0x22, 0, 15, 0, 2, 0x33, 0x44
        ]));
        // - Truncated payload on second option is invalid.
        assert!(!validate_opt_rdata(&[
            0, 10, 0, 2, 0x11, 0x22, 0, 15, 0, 2, 0x33
        ]));
    }

    #[test]
    fn truncate_udp_response_question_length_boundaries() {
        // 1) Valid 520-byte response whose question ends at offset 150 (150 + 4 <= 520,
        //    whereas 150 * 4 = 600 > 520): must preserve QDCOUNT=1 (kills `+` -> `*`).
        let mut big = Vec::new();
        big.extend_from_slice(&0x7777u16.to_be_bytes());
        big.extend_from_slice(&0x8180u16.to_be_bytes());
        big.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        big.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        big.extend_from_slice(&0u16.to_be_bytes());
        big.extend_from_slice(&0u16.to_be_bytes());
        // Three 45-byte labels -> 3 * 46 + 1 = 139 bytes -> next = 12 + 139 = 151.
        for _ in 0..3 {
            big.push(45);
            big.extend_from_slice(&[b'a'; 45]);
        }
        big.push(0);
        big.extend_from_slice(&1u16.to_be_bytes()); // QTYPE
        big.extend_from_slice(&1u16.to_be_bytes()); // QCLASS
        big.resize(520, 0);
        let trunc = truncate_udp_response_if_needed(&big, None);
        assert_eq!(trunc.len(), 155);
        assert_eq!(u16::from_be_bytes([trunc[4], trunc[5]]), 1);
        assert_ne!(trunc[2] & 0x02, 0);

        // 2) Oversized response (520B) with QDCOUNT=2 where question 2 ends at offset 518
        //    (518 + 4 > 520, whereas 518 - 4 <= 520): must fall back to 12-byte header with QDCOUNT=0
        //    (kills match guard -> `true` and `+` -> `-`).
        let mut malformed_q2 = vec![0u8; 520];
        malformed_q2[4..6].copy_from_slice(&2u16.to_be_bytes()); // QDCOUNT=2
                                                                 // Question 1: 4 labels of 60 bytes -> 4*61 + 1 = 245B, + 4B = 249B -> offset 12 + 249 = 261
        let mut p = 12;
        for _ in 0..4 {
            malformed_q2[p] = 60;
            malformed_q2[p + 1..p + 61].fill(b'a');
            p += 61;
        }
        malformed_q2[p] = 0;
        p += 5; // root + qtype/qclass -> p = 261
                // Question 2: 4 labels of 63 bytes -> 4*64 + 1 = 257B -> next = 261 + 257 = 518!
        for _ in 0..4 {
            malformed_q2[p] = 63;
            malformed_q2[p + 1..p + 64].fill(b'b');
            p += 64;
        }
        malformed_q2[p] = 0; // next = 518, only 2 bytes left (< 4)!
        let trunc2 = truncate_udp_response_if_needed(&malformed_q2, None);
        assert_eq!(trunc2.len(), 12);
        assert_eq!(u16::from_be_bytes([trunc2[4], trunc2[5]]), 0);
        assert_ne!(trunc2[2] & 0x02, 0);
    }

    #[test]
    fn replies_are_matched_with_their_question() {
        let msg = |counts: [u8; 4], name: &[u8], rest: [u8; 4]| {
            let mut m = vec![0u8; 4];
            m.extend_from_slice(&counts);
            m.extend_from_slice(&[0; 4]);
            m.extend_from_slice(name);
            m.extend_from_slice(&rest);
            m
        };
        let name = b"\x01a\x07example\x00";
        let query = msg([0, 1, 0, 0], name, [0, 1, 0, 1]);
        assert!(answers_question(&query, &query));
        let upper = msg([0, 1, 0, 1], b"\x01A\x07EXAMPLE\x00", [0, 1, 0, 1]);
        assert!(answers_question(&query, &upper));
        for other in [
            msg([0, 1, 0, 1], b"\x01b\x07example\x00", [0, 1, 0, 1]),
            msg([0, 1, 0, 1], name, [0, 28, 0, 1]),
            msg([0, 1, 0, 1], name, [0, 1, 0, 3]),
            msg([0, 2, 0, 1], name, [0, 1, 0, 1]),
            msg([1, 1, 0, 1], name, [0, 1, 0, 1]),
            msg([0, 0, 0, 1], name, [0, 1, 0, 1]),
        ] {
            assert!(!answers_question(&query, &other), "{other:?}");
        }
        // Without a question section: only without answers.
        assert!(answers_question(&query, &[0; 12]));
        assert!(!answers_question(&query, &[0; 11]));
        // Cut off, also in the query itself.
        assert!(!answers_question(&query, &query[..query.len() - 1]));
        assert!(!answers_question(&query[..12], &query[..12]));
        assert!(!answers_question(&query, &[]));

        // A response is not a query, and gets no answer.
        let mut response = query.clone();
        response[2] = 0x80;
        assert_eq!(parse_query(&response), Err(WireParseError::NotAQuery));
        assert_eq!(encode_error_response(&WireParseError::NotAQuery), None);
    }
}
