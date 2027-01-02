//! Reads the addresses out of a DNS reply for split-tunnel domain rules (#563).
//!
//! [`parse`] takes a reply as it comes back from an upstream: one question,
//! then the answer section. It follows the CNAME chain from the queried name
//! (at most [`MAX_CNAME_HOPS`], loops refused) and keeps the `A`/`AAAA`
//! records owned by the chain's end, with the smallest TTL of every record
//! the chain used. Authority and additional sections are never read, so a
//! glue record cannot add an address.
//!
//! [`clamp_ttls`] rewrites every answer TTL in place, so a client's cache
//! never outlives the entry yipd keeps for it.
//!
//! Nothing here panics on hostile input: every read is bounds-checked, and
//! a name may follow at most [`MAX_POINTER_JUMPS`] compression pointers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Compression pointers followed per name before the reply is refused.
pub const MAX_POINTER_JUMPS: usize = 16;
/// CNAME records followed from the queried name.
pub const MAX_CNAME_HOPS: usize = 8;
/// Answer records read; a longer answer section is refused.
pub const MAX_ANSWERS: usize = 64;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// Why a reply could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerError {
    /// Shorter than its header or a record says.
    Truncated,
    /// Not a reply (QR clear), or not exactly one question.
    NotAReply,
    /// A name that is too long, loops or jumps too often.
    BadName,
    /// The CNAME chain loops or is longer than [`MAX_CNAME_HOPS`].
    CnameChain,
    /// More than [`MAX_ANSWERS`] answer records.
    TooManyAnswers,
    /// An `A`/`AAAA` record whose data has the wrong length.
    BadRecord,
}

impl std::fmt::Display for AnswerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated DNS reply",
            Self::NotAReply => "not a DNS reply with one question",
            Self::BadName => "malformed name in DNS reply",
            Self::CnameChain => "CNAME chain loops or is too long",
            Self::TooManyAnswers => "too many answer records",
            Self::BadRecord => "malformed address record",
        })
    }
}

/// The addresses a reply gives for its question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The queried name: lowercase, no trailing dot.
    pub qname: String,
    /// The DNS RCODE (0 is NOERROR).
    pub rcode: u8,
    /// Distinct canonical `A`/`AAAA` addresses owned by the end of the CNAME chain.
    pub addrs: Vec<IpAddr>,
    /// The smallest TTL of the records the chain used (seconds); `None`
    /// when there is no address.
    pub ttl: Option<u32>,
}

struct Rr {
    name: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    ttl_at: usize,
    rdata_at: usize,
    rdlen: usize,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, AnswerError> {
    let s = b.get(at..at + 2).ok_or(AnswerError::Truncated)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, AnswerError> {
    let s = b.get(at..at + 4).ok_or(AnswerError::Truncated)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads the (possibly compressed) name at `at`: the name, lowercase with
/// no trailing dot, and the offset just past it in the record.
fn read_name(b: &[u8], mut at: usize) -> Result<(String, usize), AnswerError> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = usize::from(*b.get(at).ok_or(AnswerError::Truncated)?);
        match len & 0xC0 {
            0x00 if len == 0 => {
                return Ok((name, end.unwrap_or(at + 1)));
            }
            0x00 => {
                let label = b.get(at + 1..at + 1 + len).ok_or(AnswerError::Truncated)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &c in label {
                    // Names with dots or bytes outside printable ASCII
                    // inside a label match no rule: refuse them.
                    if c == b'.' || !c.is_ascii_graphic() {
                        return Err(AnswerError::BadName);
                    }
                    name.push(char::from(c.to_ascii_lowercase()));
                }
                if name.len() > 253 {
                    return Err(AnswerError::BadName);
                }
                at += 1 + len;
            }
            0xC0 => {
                let ptr = usize::from(u16_at(b, at)? & 0x3FFF);
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS || ptr >= b.len() {
                    return Err(AnswerError::BadName);
                }
                end.get_or_insert(at + 2);
                at = ptr;
            }
            _ => return Err(AnswerError::BadName),
        }
    }
}

fn read_rr(b: &[u8], at: usize) -> Result<(Rr, usize), AnswerError> {
    let (name, p) = read_name(b, at)?;
    let rtype = u16_at(b, p)?;
    let class = u16_at(b, p + 2)?;
    let ttl = u32_at(b, p + 4)?;
    let rdlen = usize::from(u16_at(b, p + 8)?);
    let rdata_at = p + 10;
    if b.len() < rdata_at + rdlen {
        return Err(AnswerError::Truncated);
    }
    Ok((
        Rr {
            name,
            rtype,
            class,
            ttl,
            ttl_at: p + 4,
            rdata_at,
            rdlen,
        },
        rdata_at + rdlen,
    ))
}

/// Check the question before applying the split table's answer limits.
/// Upstream forwarding already verified that this is the original question.
pub(super) fn question(b: &[u8]) -> Result<(String, usize), AnswerError> {
    if b.len() < 12 {
        return Err(AnswerError::Truncated);
    }
    let flags = u16_at(b, 2)?;
    let qd = u16_at(b, 4)?;
    if flags & 0x8000 == 0 || qd != 1 {
        return Err(AnswerError::NotAReply);
    }
    let (qname, p) = read_name(b, 12)?;
    let p = p + 4; // qtype, qclass
    if b.len() < p {
        return Err(AnswerError::Truncated);
    }
    Ok((qname, p))
}

/// The answer section's records and where the section starts.
fn answers(b: &[u8]) -> Result<(String, u8, Vec<Rr>), AnswerError> {
    let (qname, mut p) = question(b)?;
    let an = usize::from(u16_at(b, 6)?);
    if an > MAX_ANSWERS {
        return Err(AnswerError::TooManyAnswers);
    }
    let rcode = b[3] & 0x0f;
    let mut rrs = Vec::with_capacity(an);
    for _ in 0..an {
        let (rr, next) = read_rr(b, p)?;
        rrs.push(rr);
        p = next;
    }
    Ok((qname, rcode, rrs))
}

/// Reads `reply`: see the module docs.
pub fn parse(reply: &[u8]) -> Result<Answer, AnswerError> {
    let (qname, rcode, rrs) = answers(reply)?;
    let mut owner = qname.clone();
    let mut seen = vec![owner.clone()];
    let mut ttl: Option<u32> = None;
    let min = |t: Option<u32>, v: u32| Some(t.map_or(v, |t| t.min(v)));
    // Follow the chain: each hop is the CNAME owned by the current name.
    while let Some(c) = rrs
        .iter()
        .find(|r| r.class == CLASS_IN && r.rtype == TYPE_CNAME && r.name == owner)
    {
        if seen.len() > MAX_CNAME_HOPS {
            return Err(AnswerError::CnameChain);
        }
        let (target, end) = read_name(reply, c.rdata_at)?;
        if end != c.rdata_at + c.rdlen
            || rrs.iter().any(|r| {
                r.class == CLASS_IN
                    && r.name == owner
                    && r.rtype == TYPE_CNAME
                    && r.rdata_at != c.rdata_at
            })
        {
            return Err(AnswerError::BadRecord);
        }
        if seen.contains(&target) {
            return Err(AnswerError::CnameChain);
        }
        ttl = min(ttl, c.ttl);
        seen.push(target.clone());
        owner = target;
    }
    let mut addrs = Vec::new();
    for r in rrs
        .iter()
        .filter(|r| r.class == CLASS_IN && r.name == owner)
    {
        let data = &reply[r.rdata_at..r.rdata_at + r.rdlen];
        let ip = match r.rtype {
            TYPE_A => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(data).map_err(|_| AnswerError::BadRecord)?,
            )),
            TYPE_AAAA => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(data).map_err(|_| AnswerError::BadRecord)?,
            )),
            _ => continue,
        };
        ttl = min(ttl, r.ttl);
        // A and IPv4-mapped AAAA records can describe the same host route.
        let ip = ip.to_canonical();
        if !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    Ok(Answer {
        qname,
        rcode,
        ttl: if addrs.is_empty() { None } else { ttl },
        addrs,
    })
}

/// Lowers every answer TTL above `max` to `max`, in place. The reply must
/// already have passed [`parse`].
pub fn clamp_ttls(reply: &mut [u8], max: u32) -> Result<(), AnswerError> {
    let (_, _, rrs) = answers(reply)?;
    for r in rrs {
        reply[r.ttl_at..r.ttl_at + 4].copy_from_slice(&r.ttl.min(max).to_be_bytes());
    }
    Ok(())
}

/// Test and fake-resolver helper: builds a reply to `qname` whose answer
/// section holds `records` (owner, TTL, data) in order. Names are written
/// uncompressed, except that an owner equal to `qname` points at the
/// question.
#[cfg(test)]
pub fn build_reply(qname: &str, records: &[(&str, u32, Rdata)]) -> Vec<u8> {
    fn put_name(out: &mut Vec<u8>, name: &str) {
        for l in name
            .trim_end_matches('.')
            .split('.')
            .filter(|l| !l.is_empty())
        {
            out.push(u8::try_from(l.len()).unwrap());
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
    }
    let mut out = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    out[6..8].copy_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
    put_name(&mut out, qname);
    out.extend_from_slice(&[0, 1, 0, 1]);
    for (owner, ttl, data) in records {
        if owner.eq_ignore_ascii_case(qname) {
            out.extend_from_slice(&[0xC0, 12]);
        } else {
            put_name(&mut out, owner);
        }
        let (t, rd) = match data {
            Rdata::A(a) => (TYPE_A, a.octets().to_vec()),
            Rdata::Aaaa(a) => (TYPE_AAAA, a.octets().to_vec()),
            Rdata::Cname(n) => {
                let mut v = Vec::new();
                put_name(&mut v, n);
                (TYPE_CNAME, v)
            }
        };
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(rd.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&rd);
    }
    out
}

/// Record data for [`build_reply`].
#[cfg(test)]
#[derive(Debug, Clone)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Rdata {
        Rdata::A(s.parse().unwrap())
    }

    #[test]
    fn a_and_aaaa_of_the_queried_name_with_the_smallest_ttl() {
        let r = build_reply(
            "Example.COM",
            &[
                ("example.com", 300, a("192.0.2.1")),
                (
                    "example.com",
                    60,
                    Rdata::Aaaa("2001:db8::1".parse().unwrap()),
                ),
                ("example.com", 300, a("192.0.2.1")),
            ],
        );
        let ans = parse(&r).unwrap();
        assert_eq!(ans.qname, "example.com");
        assert_eq!(ans.rcode, 0);
        assert_eq!(
            ans.addrs,
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap()
            ]
        );
        assert_eq!(ans.ttl, Some(60));
    }

    #[test]
    fn mapped_and_native_ipv4_share_a_route_and_use_the_shorter_ttl() {
        let r = build_reply(
            "x.test",
            &[
                (
                    "x.test",
                    300,
                    Rdata::Aaaa("::ffff:192.0.2.1".parse().unwrap()),
                ),
                ("x.test", 30, a("192.0.2.1")),
            ],
        );
        let ans = parse(&r).unwrap();
        assert_eq!(ans.addrs, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(ans.ttl, Some(30));
    }

    #[test]
    fn a_cname_chain_is_followed_and_its_ttls_count() {
        let r = build_reply(
            "www.example.com",
            &[
                ("www.example.com", 3600, Rdata::Cname("edge.cdn.net".into())),
                ("edge.cdn.net", 20, Rdata::Cname("e1.cdn.net".into())),
                ("e1.cdn.net", 600, a("198.51.100.4")),
                // Not owned by the chain's end: ignored.
                ("www.example.com", 600, a("203.0.113.9")),
                ("other.net", 600, a("203.0.113.10")),
            ],
        );
        let ans = parse(&r).unwrap();
        assert_eq!(ans.addrs, vec!["198.51.100.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(ans.ttl, Some(20));
    }

    #[test]
    fn a_cname_requires_a_single_target_and_exact_record_length() {
        let cname = ("a.test", 30, Rdata::Cname("b.test".into()));
        let mut r = build_reply("a.test", std::slice::from_ref(&cname));
        let (_, _, records) = answers(&r).unwrap();
        let len = records[0].rdata_at - 1;
        r[len] -= 1;
        assert_eq!(parse(&r), Err(AnswerError::BadRecord));
        r[len] += 2;
        r.push(0);
        assert_eq!(parse(&r), Err(AnswerError::BadRecord));
        let r = build_reply(
            "a.test",
            &[cname, ("a.test", 30, Rdata::Cname("c.test".into()))],
        );
        assert_eq!(parse(&r), Err(AnswerError::BadRecord));
    }

    #[test]
    fn cname_loops_and_long_chains_are_refused() {
        let r = build_reply(
            "a.test",
            &[
                ("a.test", 60, Rdata::Cname("b.test".into())),
                ("b.test", 60, Rdata::Cname("a.test".into())),
            ],
        );
        assert_eq!(parse(&r), Err(AnswerError::CnameChain));

        let names: Vec<String> = (0..=MAX_CNAME_HOPS + 1)
            .map(|i| format!("n{i}.test"))
            .collect();
        let recs: Vec<(&str, u32, Rdata)> = names
            .windows(2)
            .map(|w| (w[0].as_str(), 60, Rdata::Cname(w[1].clone())))
            .collect();
        assert_eq!(
            parse(&build_reply("n0.test", &recs)),
            Err(AnswerError::CnameChain)
        );
        // Exactly MAX_CNAME_HOPS hops is fine.
        let ok: Vec<(&str, u32, Rdata)> = recs[..MAX_CNAME_HOPS].to_vec();
        assert!(parse(&build_reply("n0.test", &ok)).is_ok());
    }

    #[test]
    fn nxdomain_and_empty_answers_have_no_addresses() {
        let mut r = build_reply("gone.test", &[]);
        r[3] |= 3;
        let ans = parse(&r).unwrap();
        assert_eq!(ans.rcode, 3);
        assert!(ans.addrs.is_empty());
        assert_eq!(ans.ttl, None);
    }

    #[test]
    fn queries_bad_lengths_and_pointer_loops_are_refused() {
        let mut q = build_reply("x.test", &[("x.test", 1, a("192.0.2.1"))]);
        q[2] &= 0x7F;
        assert_eq!(parse(&q), Err(AnswerError::NotAReply));

        let mut bad = build_reply("x.test", &[("x.test", 1, a("192.0.2.1"))]);
        let n = bad.len();
        bad[n - 6] = 0;
        bad[n - 5] = 3; // rdlen 3 for an A record
        bad.truncate(n - 1);
        assert_eq!(parse(&bad), Err(AnswerError::BadRecord));

        // A question name that points at itself.
        let mut lp = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        lp.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert_eq!(parse(&lp), Err(AnswerError::BadName));

        for cut in 0..q.len() {
            let full = build_reply("x.test", &[("x.test", 1, a("192.0.2.1"))]);
            assert!(parse(&full[..cut]).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn names_have_bounded_lengths_pointer_hops_and_printable_labels() {
        let label = "x".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "z".repeat(61));
        let reply = build_reply(&longest, &[]);
        assert_eq!(parse(&reply).unwrap().qname, longest);
        assert_eq!(
            parse(&build_reply(&(longest + "x"), &[])),
            Err(AnswerError::BadName)
        );
        for byte in [b'.', b' ', 0, 0x7f, 0x80] {
            let mut invalid = build_reply("x.test", &[]);
            invalid[13] = byte;
            assert_eq!(parse(&invalid), Err(AnswerError::BadName));
        }
        // A chain of backward pointers starting at the previous name.
        let mut chain = vec![1, b'X', 0];
        let mut pos = 0;
        for _ in 0..MAX_POINTER_JUMPS {
            let next = chain.len();
            chain.extend_from_slice(&(0xc000 | u16::try_from(pos).unwrap()).to_be_bytes());
            pos = next;
        }
        assert_eq!(read_name(&chain, pos).unwrap(), ("x".into(), chain.len()));
        let start = chain.len();
        chain.extend_from_slice(&(0xc000 | u16::try_from(pos).unwrap()).to_be_bytes());
        assert_eq!(read_name(&chain, start), Err(AnswerError::BadName));
        assert_eq!(read_name(&[0xc0, 0x02], 0), Err(AnswerError::BadName));
    }

    #[test]
    fn answer_count_question_and_record_class_are_enforced() {
        let records = vec![("x.test", 60, a("192.0.2.1")); MAX_ANSWERS + 1];
        assert_eq!(
            parse(&build_reply("x.test", &records)),
            Err(AnswerError::TooManyAnswers)
        );
        let exact = build_reply("x.test", &records[..MAX_ANSWERS]);
        assert_eq!(parse(&exact).unwrap().addrs.len(), 1);
        let mut reply = build_reply("x.test", &records[..1]);
        let (_, _, rrs) = answers(&reply).unwrap();
        reply[rrs[0].ttl_at - 1] = 3;
        assert!(parse(&reply).unwrap().addrs.is_empty());
        reply[5] = 2;
        assert_eq!(parse(&reply), Err(AnswerError::NotAReply));
        let mut header = [0u8; 12];
        header[2] = 0x80;
        assert_eq!(parse(&header), Err(AnswerError::NotAReply));
        assert_eq!(
            AnswerError::BadRecord.to_string(),
            "malformed address record"
        );
    }

    #[test]
    fn ttls_are_clamped_in_place() {
        let mut r = build_reply(
            "x.test",
            &[
                ("x.test", 7200, Rdata::Cname("y.test".into())),
                ("y.test", 30, a("192.0.2.1")),
            ],
        );
        clamp_ttls(&mut r, 600).unwrap();
        let ans = parse(&r).unwrap();
        assert_eq!(ans.ttl, Some(30));
        let (_, _, rrs) = answers(&r).unwrap();
        assert_eq!(rrs.iter().map(|r| r.ttl).collect::<Vec<_>>(), vec![600, 30]);
    }

    /// Random bytes, and a valid reply with random bytes flipped, never
    /// panic the parser (xorshift: deterministic, no extra crate).
    #[test]
    fn random_and_mutated_bytes_never_panic() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let len = usize::try_from(next() % 300).unwrap();
            let mut b: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
            if b.len() > 5 {
                b[2] |= 0x80;
                b[4] = 0;
                b[5] = 1;
            }
            let _ = parse(&b);
            let _ = clamp_ttls(&mut b, 60);
        }
        let base = build_reply(
            "www.example.com",
            &[
                ("www.example.com", 60, Rdata::Cname("e.cdn.net".into())),
                ("e.cdn.net", 60, a("192.0.2.1")),
            ],
        );
        for _ in 0..20_000 {
            let mut r = base.clone();
            for _ in 0..1 + next() % 3 {
                let i = usize::try_from(next() % u64::try_from(r.len()).unwrap()).unwrap();
                r[i] = next().to_le_bytes()[0];
            }
            let _ = parse(&r);
            let _ = clamp_ttls(&mut r, 60);
        }
    }
}
