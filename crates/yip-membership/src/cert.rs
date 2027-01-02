//! CA-signed member certificates and the signed root set.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ed25519_dalek::{Signature, VerifyingKey};

use crate::names::{validate_label, NameError};

/// A CA-issued certificate binding a member's data-plane key
/// (`member_pubkey`) and record-signing key (`member_sign_pubkey`) to a
/// network for a validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub version: u8,
    pub member_pubkey: [u8; 32],
    pub member_sign_pubkey: [u8; 32],
    pub network_id: [u8; 16],
    pub not_before: u64,
    pub not_after: u64,
    pub tags: Vec<(u8, Vec<u8>)>,
    pub ca_sig: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertError {
    BadSig,
    Expired,
    NotYetValid,
    WrongNetwork,
    WrongMember,
    MalformedTag,
    NameMismatch,
}

/// Canonical bytes the CA signs: every `Cert` field except `ca_sig`, in
/// declared order, with `tags` length-prefixed (`u16` count, then each
/// `(u8 tag, u16 len, bytes)`).
#[expect(
    clippy::expect_used,
    reason = "cert tags and tag values are bounded by MAX_CERT_TAGS/u16::MAX"
)]
pub fn cert_signing_body(c: &Cert) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(c.version);
    out.extend_from_slice(&c.member_pubkey);
    out.extend_from_slice(&c.member_sign_pubkey);
    out.extend_from_slice(&c.network_id);
    out.extend_from_slice(&c.not_before.to_be_bytes());
    out.extend_from_slice(&c.not_after.to_be_bytes());
    let tag_count = u16::try_from(c.tags.len()).expect("tags fit in u16");
    out.extend_from_slice(&tag_count.to_be_bytes());
    for (tag, bytes) in &c.tags {
        out.push(*tag);
        let len = u16::try_from(bytes.len()).expect("tag value fits in u16");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

/// Certificate tag carrying a member's post-quantum encapsulation public key (ML-KEM).
pub const TAG_PQ_ENCAPS_KEY: u8 = 1;

/// Certificate tag carrying a member's optional IPv4 overlay address and prefix length
/// (`[ipv4_octets(4), prefix_len(1)]`).
pub const TAG_NODE_IPV4: u8 = 2;

/// Certificate tag carrying a member's optional advertised IPv4 CIDRs
/// (`[count(1), (ipv4_octets(4), prefix_len(1)) * count]`).
pub const TAG_ADVERTISED_ROUTES_V4: u8 = 3;

/// Tag ID for when the CA leased the member its `node_ipv4`: Unix seconds,
/// 8 bytes big-endian. A bootstrap-token enrolment sets it to the token's
/// issue time (so enrolling again with the same token leases nothing new),
/// `yip-ca sign-cert` to the cert's `not_before` or `--leased-at`; a renewal
/// keeps every tag, so it carries the original lease time on and cannot make
/// an old holder's claim look newer.
pub const TAG_V4_LEASED_AT: u8 = 4;

/// Certificate tag carrying a member's CA-pinned canonical lowercase DNS device label (`1..=63` ASCII bytes).
pub const TAG_DEVICE_NAME: u8 = 5;

/// Certificate tag carrying the 8-byte big-endian `u64` Unix timestamp of initial certificate issuance.
pub const TAG_FIRST_ISSUED: u8 = 6;

/// Reserved certificate tag ID for future hybrid Ed25519 + ML-DSA-65
/// post-quantum credentials (#493, #504). Unknown/reserved tags are
/// preserved and covered by the canonical signing body for forward
/// compatibility. Note: `yip-ca` currently enforces `MAX_TAG_LEN = 4096`
/// bytes per tag, whereas ML-DSA-65 pubkey (1,952 B) + signature (3,309 B)
/// = 5,261 B, so #504 must either raise `MAX_TAG_LEN` or split the fields.
pub const TAG_HYBRID_MLDSA65_CREDENTIAL: u8 = 7;

impl Cert {
    /// Retrieve the member's post-quantum encapsulation key from `tags` if present.
    pub fn pq_encaps_key(&self) -> Option<&[u8]> {
        self.tags
            .iter()
            .find(|(tag, _)| *tag == TAG_PQ_ENCAPS_KEY)
            .map(|(_, val)| val.as_slice())
    }

    /// Retrieve the member's optional IPv4 overlay address and prefix length from `tags`.
    pub fn node_ipv4(&self) -> Option<(Ipv4Addr, u8)> {
        let (_, val) = self.tags.iter().find(|(tag, _)| *tag == TAG_NODE_IPV4)?;
        if val.len() != 5 || val[4] > 32 {
            return None;
        }
        Some((Ipv4Addr::new(val[0], val[1], val[2], val[3]), val[4]))
    }

    /// Set (or replace) the member's optional IPv4 overlay address and prefix length in `tags`.
    pub fn set_node_ipv4(&mut self, addr: Ipv4Addr, prefix: u8) {
        self.tags.retain(|(tag, _)| *tag != TAG_NODE_IPV4);
        if prefix <= 32 {
            let o = addr.octets();
            self.tags
                .push((TAG_NODE_IPV4, vec![o[0], o[1], o[2], o[3], prefix]));
        }
    }

    /// When the CA leased this cert's `node_ipv4` ([`TAG_V4_LEASED_AT`]),
    /// if the cert says (a malformed value counts as absent).
    pub fn v4_leased_at(&self) -> Option<u64> {
        let (_, val) = self.tags.iter().find(|(tag, _)| *tag == TAG_V4_LEASED_AT)?;
        Some(u64::from_be_bytes(val.as_slice().try_into().ok()?))
    }

    /// Set (or replace) [`TAG_V4_LEASED_AT`].
    pub fn set_v4_leased_at(&mut self, at: u64) {
        self.tags.retain(|(tag, _)| *tag != TAG_V4_LEASED_AT);
        self.tags
            .push((TAG_V4_LEASED_AT, at.to_be_bytes().to_vec()));
    }

    /// Who wins a mesh IPv4 that several valid certs claim: the larger key.
    /// A cert with a lease time beats one without (a holder from before
    /// lease times, whose renewals cannot add one); between two, the later
    /// lease wins; between two without, the later `not_before`. A lease
    /// after the cert's own start is not one the CA signs and counts as
    /// none, so no cert can rank above the moment it was issued.
    pub fn v4_claim_rank(&self) -> (bool, u64) {
        match self.v4_leased_at() {
            Some(at) if at <= self.not_before => (true, at),
            _ => (false, self.not_before),
        }
    }

    /// Retrieve the member's advertised IPv4 CIDRs from `tags`.
    pub fn advertised_routes_v4(&self) -> Vec<(Ipv4Addr, u8)> {
        let Some((_, val)) = self
            .tags
            .iter()
            .find(|(tag, _)| *tag == TAG_ADVERTISED_ROUTES_V4)
        else {
            return Vec::new();
        };
        let Some((&count, rest)) = val.split_first() else {
            return Vec::new();
        };
        let count = usize::from(count);
        if rest.len() != count * 5 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count);
        for &chunk in rest.as_chunks::<5>().0 {
            if chunk[4] > 32 {
                return Vec::new();
            }
            out.push((
                Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]),
                chunk[4],
            ));
        }
        out
    }

    /// Set (or replace) the member's advertised IPv4 CIDRs in `tags` (max 255 routes, prefix <= 32).
    pub fn set_advertised_routes_v4(&mut self, routes: &[(Ipv4Addr, u8)]) {
        self.tags
            .retain(|(tag, _)| *tag != TAG_ADVERTISED_ROUTES_V4);
        let valid: Vec<(Ipv4Addr, u8)> = routes
            .iter()
            .copied()
            .filter(|(_, p)| *p <= 32)
            .take(usize::from(u8::MAX))
            .collect();
        if valid.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(1 + valid.len() * 5);
        buf.push(u8::try_from(valid.len()).unwrap_or(u8::MAX));
        for (addr, prefix) in valid {
            buf.extend_from_slice(&addr.octets());
            buf.push(prefix);
        }
        self.tags.push((TAG_ADVERTISED_ROUTES_V4, buf));
    }

    /// Retrieve the member's CA-pinned device name if a single canonical lowercase `TAG_DEVICE_NAME` tag is present.
    pub fn device_name(&self) -> Option<&str> {
        let mut matches = self.tags.iter().filter(|(tag, _)| *tag == TAG_DEVICE_NAME);
        let (_, val) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let s = std::str::from_utf8(val).ok()?;
        match validate_label(s) {
            Ok(normalized) if normalized == s => Some(s),
            _ => None,
        }
    }

    /// Validate `name` as a non-reserved DNS label and set (or replace) `TAG_DEVICE_NAME`.
    pub fn set_device_name(&mut self, name: &str) -> Result<(), NameError> {
        let label = validate_label(name)?;
        self.tags.retain(|(tag, _)| *tag != TAG_DEVICE_NAME);
        self.tags.push((TAG_DEVICE_NAME, label.into_bytes()));
        Ok(())
    }

    /// Retrieve the initial issuance Unix timestamp if a single 8-byte `TAG_FIRST_ISSUED` tag is present.
    pub fn first_issued(&self) -> Option<u64> {
        let mut matches = self.tags.iter().filter(|(tag, _)| *tag == TAG_FIRST_ISSUED);
        let (_, val) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let bytes: [u8; 8] = val.as_slice().try_into().ok()?;
        Some(u64::from_be_bytes(bytes))
    }

    /// This cert's rank for a contested device name: the smaller wins. The
    /// first issue time, which an online renewal keeps and an offline
    /// re-issue keeps only with `yip-ca sign-cert --first-issued`;
    /// `u64::MAX` for a cert without one, since its `not_before` moves with
    /// every renewal and would hand its name to another node.
    pub fn name_seniority(&self) -> u64 {
        self.first_issued().unwrap_or(u64::MAX)
    }

    /// Set (or replace) `TAG_FIRST_ISSUED` with the 8-byte big-endian Unix timestamp.
    pub fn set_first_issued(&mut self, ts: u64) {
        self.tags.retain(|(tag, _)| *tag != TAG_FIRST_ISSUED);
        self.tags
            .push((TAG_FIRST_ISSUED, ts.to_be_bytes().to_vec()));
    }

    /// Serialize `self` onto `out` (appends; caller clears if reusing):
    /// the signing body followed by the 64-byte `ca_sig`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&cert_signing_body(self));
        out.extend_from_slice(&self.ca_sig);
    }

    /// Parse a full certificate (body + `ca_sig`), or `None` if
    /// malformed/truncated/has trailing bytes.
    pub fn decode(buf: &[u8]) -> Option<Cert> {
        match Self::decode_prefix(buf)? {
            (cert, used) if used == buf.len() => Some(cert),
            _ => None,
        }
    }

    /// Parse a certificate at the start of `buf` and return it with the
    /// number of bytes it took, ignoring whatever follows. `None` if `buf`
    /// does not start with a whole certificate.
    pub fn decode_prefix(buf: &[u8]) -> Option<(Cert, usize)> {
        let mut pos = 0usize;
        let version = *buf.get(pos)?;
        pos += 1;
        let member_pubkey: [u8; 32] = buf.get(pos..pos + 32)?.try_into().ok()?;
        pos += 32;
        let member_sign_pubkey: [u8; 32] = buf.get(pos..pos + 32)?.try_into().ok()?;
        pos += 32;
        let network_id: [u8; 16] = buf.get(pos..pos + 16)?.try_into().ok()?;
        pos += 16;
        let not_before = u64::from_be_bytes(buf.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let not_after = u64::from_be_bytes(buf.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let tag_count = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        let mut tags = Vec::with_capacity(usize::from(tag_count));
        for _ in 0..tag_count {
            let tag = *buf.get(pos)?;
            pos += 1;
            let len = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
            pos += 2;
            let len = usize::from(len);
            let bytes = buf.get(pos..pos + len)?.to_vec();
            pos += len;
            tags.push((tag, bytes));
        }
        let ca_sig: [u8; 64] = buf.get(pos..pos + 64)?.try_into().ok()?;
        pos += 64;
        Some((
            Cert {
                version,
                member_pubkey,
                member_sign_pubkey,
                network_id,
                not_before,
                not_after,
                tags,
                ca_sig,
            },
            pos,
        ))
    }
}

fn verify_any(body: &[u8], sig_bytes: &[u8; 64], ca_pubkeys: &[[u8; 32]]) -> bool {
    let sig = Signature::from_bytes(sig_bytes);
    ca_pubkeys.iter().any(|pk| {
        VerifyingKey::from_bytes(pk)
            .map(|vk| vk.verify_strict(body, &sig).is_ok())
            .unwrap_or(false)
    })
}

/// Verify `c` against any of `ca_pubkeys`: Ed25519 signature over
/// `cert_signing_body`, that the cert covers `member_pubkey`, matches
/// `network_id`, and is within its validity window widened by `skew` on
/// both ends.
pub fn verify_cert(
    c: &Cert,
    ca_pubkeys: &[[u8; 32]],
    network_id: &[u8; 16],
    member_pubkey: &[u8; 32],
    now: u64,
    skew: u64,
) -> Result<(), CertError> {
    let body = cert_signing_body(c);
    if !verify_any(&body, &c.ca_sig, ca_pubkeys) {
        return Err(CertError::BadSig);
    }
    check_cert_fields(c, network_id, member_pubkey, now, skew)
}

/// Everything [`verify_cert`] checks except the CA signature: member,
/// network and validity window. For a cert whose signature the caller has
/// already verified (an identical cert, under the same roots).
pub fn check_cert_fields(
    c: &Cert,
    network_id: &[u8; 16],
    member_pubkey: &[u8; 32],
    now: u64,
    skew: u64,
) -> Result<(), CertError> {
    if &c.member_pubkey != member_pubkey {
        return Err(CertError::WrongMember);
    }
    if &c.network_id != network_id {
        return Err(CertError::WrongNetwork);
    }
    if c.not_before > now.saturating_add(skew) {
        return Err(CertError::NotYetValid);
    }
    if now >= c.not_after.saturating_add(skew) {
        return Err(CertError::Expired);
    }

    let mut device_name_count = 0usize;
    let mut first_issued_count = 0usize;
    for (tag, val) in &c.tags {
        match *tag {
            TAG_DEVICE_NAME => {
                device_name_count += 1;
                if device_name_count > 1 {
                    return Err(CertError::MalformedTag);
                }
                let Ok(s) = std::str::from_utf8(val) else {
                    return Err(CertError::MalformedTag);
                };
                match validate_label(s) {
                    Ok(normalized) if normalized == s => {}
                    _ => return Err(CertError::MalformedTag),
                }
            }
            TAG_FIRST_ISSUED => {
                first_issued_count += 1;
                if first_issued_count > 1 || val.len() != 8 {
                    return Err(CertError::MalformedTag);
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// A CA-signed set of bootstrap root nodes (pubkey + reachable address),
/// optionally with each root's ML-KEM encapsulation key (#513).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSet {
    pub roots: Vec<([u8; 32], SocketAddr)>,
    pub version: u64,
    pub ca_sig: [u8; 64],
    /// ML-KEM encapsulation keys of roots, by root pubkey. A member's first
    /// handshake to a root needs it: the PQNoise initiator encapsulates to
    /// the responder's static ML-KEM key, and the root's certificate is only
    /// learned through gossip over that first tunnel. Keys for pubkeys not
    /// in `roots` are not encoded.
    pub pq_keys: std::collections::BTreeMap<[u8; 32], Vec<u8>>,
}

/// First bytes of a root set that carries ML-KEM keys (#513). They are part of
/// the signed body, so a v2 signature never verifies as a v1 set. A v1 set
/// starts with its big-endian version, which would have to exceed 6.4e18 to
/// match.
pub const ROOTSET_V2_MAGIC: &[u8; 4] = b"YRS\x02";

impl RootSet {
    /// The ML-KEM encapsulation key the CA signed for root `pubkey`, if any.
    pub fn pq_key(&self, pubkey: &[u8; 32]) -> Option<&[u8]> {
        if !self.roots.iter().any(|(pk, _)| pk == pubkey) {
            return None;
        }
        self.pq_keys.get(pubkey).map(Vec::as_slice)
    }

    fn has_pq_keys(&self) -> bool {
        self.roots
            .iter()
            .any(|(pk, _)| self.pq_keys.contains_key(pk))
    }
}

/// Append `addr` as `family (4|6) || ip || port (BE)`: 7 or 19 bytes. The
/// encoding records and root sets use.
pub fn put_addr(out: &mut Vec<u8>, addr: &SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

/// Read a [`put_addr`] address from the start of `buf`, with the bytes it took.
pub fn take_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    let (&fam, rest) = buf.split_first()?;
    let (ip, used): (IpAddr, usize) = match fam {
        4 => {
            let o: [u8; 4] = rest.get(..4)?.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(o)), 4)
        }
        6 => {
            let o: [u8; 16] = rest.get(..16)?.try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(o)), 16)
        }
        _ => return None,
    };
    let port_bytes: [u8; 2] = rest.get(used..used + 2)?.try_into().ok()?;
    let port = u16::from_be_bytes(port_bytes);
    Some((SocketAddr::new(ip, port), 1 + used + 2))
}

/// The ML-KEM public key lengths a root may carry: ML-KEM-512, -768, -1024.
pub const PQ_KEY_LENS: [usize; 3] = [800, 1184, 1568];

/// Canonical bytes the CA signs for a `RootSet`: `version`, then each
/// root's `(pubkey, encoded SocketAddr)`.
///
/// # Panics
///
/// With more than `u16::MAX` roots, or an ML-KEM key whose length is not in
/// [`PQ_KEY_LENS`], neither of which a decoded set has;
/// [`try_rootset_signing_body`] returns `None` instead.
#[expect(
    clippy::expect_used,
    reason = "documented panicking convenience wrapper around try_rootset_signing_body"
)]
pub fn rootset_signing_body(r: &RootSet) -> Vec<u8> {
    try_rootset_signing_body(r).expect("roots fit in u16")
}

/// [`rootset_signing_body`], or `None` for a set with more than
/// `u16::MAX` roots or an ML-KEM key whose length is not in [`PQ_KEY_LENS`].
///
/// A set with any ML-KEM key uses the v2 body: [`ROOTSET_V2_MAGIC`], then the
/// same fields, each root followed by a flag byte (0, or 1 with a `u16`
/// length and the key). A set without one keeps the v1 body.
pub fn try_rootset_signing_body(r: &RootSet) -> Option<Vec<u8>> {
    let count = u16::try_from(r.roots.len()).ok()?;
    let v2 = r.has_pq_keys();
    let mut out = Vec::new();
    if v2 {
        out.extend_from_slice(ROOTSET_V2_MAGIC);
    }
    out.extend_from_slice(&r.version.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for (pk, addr) in &r.roots {
        out.extend_from_slice(pk);
        put_addr(&mut out, addr);
        if v2 {
            match r.pq_keys.get(pk) {
                None => out.push(0),
                Some(key) => {
                    if !PQ_KEY_LENS.contains(&key.len()) {
                        return None;
                    }
                    out.push(1);
                    out.extend_from_slice(&u16::try_from(key.len()).ok()?.to_be_bytes());
                    out.extend_from_slice(key);
                }
            }
        }
    }
    Some(out)
}

impl RootSet {
    /// Serialize `self` onto `out`: the signing body followed by the
    /// 64-byte `ca_sig`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&rootset_signing_body(self));
        out.extend_from_slice(&self.ca_sig);
    }

    /// Parse a full root set (body + `ca_sig`), or `None` if
    /// malformed/truncated/has trailing bytes.
    pub fn decode(buf: &[u8]) -> Option<RootSet> {
        let v2 = buf.starts_with(ROOTSET_V2_MAGIC);
        let mut pos = if v2 { ROOTSET_V2_MAGIC.len() } else { 0 };
        let mut pq_keys = std::collections::BTreeMap::new();
        let version = u64::from_be_bytes(buf.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let count = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        let mut roots = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let pk: [u8; 32] = buf.get(pos..pos + 32)?.try_into().ok()?;
            pos += 32;
            let (addr, used) = take_addr(buf.get(pos..)?)?;
            pos += used;
            if v2 {
                match *buf.get(pos)? {
                    0 => pos += 1,
                    1 => {
                        let len = usize::from(u16::from_be_bytes(
                            buf.get(pos + 1..pos + 3)?.try_into().ok()?,
                        ));
                        pos += 3;
                        if !PQ_KEY_LENS.contains(&len) {
                            return None;
                        }
                        pq_keys.insert(pk, buf.get(pos..pos + len)?.to_vec());
                        pos += len;
                    }
                    _ => return None,
                }
            }
            roots.push((pk, addr));
        }
        let ca_sig: [u8; 64] = buf.get(pos..pos + 64)?.try_into().ok()?;
        pos += 64;
        if pos != buf.len() {
            return None;
        }
        // A v2 set with no keys would re-encode as v1, under a different
        // signed body; refuse it rather than carry two encodings of one set.
        if v2 && pq_keys.is_empty() {
            return None;
        }
        Some(RootSet {
            roots,
            version,
            ca_sig,
            pq_keys,
        })
    }

    /// Verify `ca_sig` over `rootset_signing_body` against any of
    /// `ca_pubkeys`.
    ///
    /// A set too large to encode (over `u16::MAX` roots) never verifies.
    pub fn verify_rootset(&self, ca_pubkeys: &[[u8; 32]]) -> bool {
        try_rootset_signing_body(self)
            .is_some_and(|body| verify_any(&body, &self.ca_sig, ca_pubkeys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// The lease time round-trips; a malformed value counts as none; and a
    /// claim with a lease time outranks one without, whatever the dates.
    #[test]
    fn a_lease_time_ranks_a_mesh_ipv4_claim() {
        let mut c = Cert {
            version: 1,
            member_pubkey: [1; 32],
            member_sign_pubkey: [2; 32],
            network_id: [3; 16],
            not_before: 500,
            not_after: 900,
            tags: vec![],
            ca_sig: [0; 64],
        };
        assert_eq!(c.v4_leased_at(), None);
        assert_eq!(c.v4_claim_rank(), (false, 500));
        c.set_v4_leased_at(100);
        c.set_v4_leased_at(120);
        assert_eq!(c.v4_leased_at(), Some(120), "replaced, not added");
        assert_eq!(
            c.tags
                .iter()
                .filter(|(t, _)| *t == TAG_V4_LEASED_AT)
                .count(),
            1
        );
        assert_eq!(c.v4_claim_rank(), (true, 120));
        let mut buf = Vec::new();
        c.encode(&mut buf);
        assert_eq!(Cert::decode(&buf).unwrap().v4_leased_at(), Some(120));
        assert!((true, 1) > (false, u64::MAX), "a lease beats none");
        c.set_v4_leased_at(500);
        assert_eq!(c.v4_claim_rank(), (true, 500), "leased at the start");
        c.set_v4_leased_at(501);
        assert_eq!(c.v4_claim_rank(), (false, 500), "leased after it: ignored");
        c.tags = vec![(TAG_V4_LEASED_AT, vec![0; 7])];
        assert_eq!(c.v4_leased_at(), None, "malformed");
    }
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    fn ca() -> SigningKey {
        SigningKey::generate(&mut UnwrapErr(SysRng))
    }

    fn signed(k: &SigningKey, mut rs: RootSet) -> RootSet {
        rs.ca_sig = k.sign(&rootset_signing_body(&rs)).to_bytes();
        rs
    }

    #[test]
    fn decode_prefix_reports_where_the_cert_ends() {
        // #527: a handshake payload carries fields after the cert.
        let cert = Cert {
            version: 1,
            member_pubkey: [1u8; 32],
            member_sign_pubkey: [2u8; 32],
            network_id: [3u8; 16],
            not_before: 4,
            not_after: 5,
            tags: vec![(TAG_NODE_IPV4, vec![10, 0, 0, 1, 24])],
            ca_sig: [6u8; 64],
        };
        let mut buf = Vec::new();
        cert.encode(&mut buf);
        let len = buf.len();
        assert_eq!(Cert::decode_prefix(&buf), Some((cert.clone(), len)));
        buf.extend_from_slice(&[9, 9, 9]);
        assert_eq!(Cert::decode_prefix(&buf), Some((cert.clone(), len)));
        assert_eq!(Cert::decode(&buf), None, "decode still refuses extra bytes");
        assert_eq!(Cert::decode_prefix(&buf[..len - 1]), None);
        assert_eq!(Cert::decode_prefix(&[]), None);
    }

    #[test]
    fn the_address_codec_round_trips_both_families() {
        for a in ["198.51.100.7:443", "[2001:db8::7]:65535"] {
            let addr: SocketAddr = a.parse().unwrap();
            let mut out = vec![0xee];
            put_addr(&mut out, &addr);
            assert_eq!(out.len(), 1 + if addr.is_ipv4() { 7 } else { 19 });
            assert_eq!(take_addr(&out[1..]), Some((addr, out.len() - 1)));
            assert_eq!(take_addr(&out[1..out.len() - 1]), None, "truncated");
        }
        assert_eq!(take_addr(&[5, 1, 2, 3, 4, 0, 1]), None, "unknown family");
    }

    #[test]
    fn a_root_set_without_pq_keys_keeps_the_v1_encoding() {
        // #513: sets signed before roots carried ML-KEM keys must still decode
        // and verify, and a set without any is encoded exactly as before.
        let k = ca();
        let addr: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let rs = signed(
            &k,
            RootSet {
                roots: vec![([1u8; 32], addr)],
                version: 3,
                ca_sig: [0u8; 64],
                pq_keys: Default::default(),
            },
        );
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        assert_eq!(&buf[..8], &3u64.to_be_bytes(), "v1 starts with the version");
        let back = RootSet::decode(&buf).expect("decodes");
        assert_eq!(back, rs);
        assert!(back.verify_rootset(&[k.verifying_key().to_bytes()]));
    }

    #[test]
    fn a_root_set_carries_each_roots_pq_key_under_the_signature() {
        let k = ca();
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let b: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut pq = std::collections::BTreeMap::new();
        pq.insert([2u8; 32], vec![7u8; 1184]);
        let rs = signed(
            &k,
            RootSet {
                roots: vec![([1u8; 32], a), ([2u8; 32], b)],
                version: 9,
                ca_sig: [0u8; 64],
                pq_keys: pq,
            },
        );
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        assert_eq!(&buf[..4], ROOTSET_V2_MAGIC);
        let back = RootSet::decode(&buf).expect("decodes");
        assert_eq!(back, rs);
        assert_eq!(back.pq_key(&[2u8; 32]), Some(&[7u8; 1184][..]));
        assert_eq!(back.pq_key(&[1u8; 32]), None);
        assert!(back.verify_rootset(&[k.verifying_key().to_bytes()]));
        // the PQ key is signed: changing a byte breaks the signature
        let mut tampered = back.clone();
        tampered.pq_keys.insert([2u8; 32], vec![8u8; 1184]);
        assert!(!tampered.verify_rootset(&[k.verifying_key().to_bytes()]));
        // and a v2 signature never verifies as the v1 body of the same roots
        let mut stripped = back;
        stripped.pq_keys.clear();
        assert!(!stripped.verify_rootset(&[k.verifying_key().to_bytes()]));
    }

    /// A root's ML-KEM key must be one of the ML-KEM sizes: decoding refuses
    /// any other length, and such a hand-built set has no signing body.
    #[test]
    fn a_pq_key_of_no_ml_kem_size_is_refused() {
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        for len in PQ_KEY_LENS {
            let mut pq = std::collections::BTreeMap::new();
            pq.insert([1u8; 32], vec![7u8; len]);
            let rs = RootSet {
                roots: vec![([1u8; 32], a)],
                version: 1,
                ca_sig: [0u8; 64],
                pq_keys: pq,
            };
            let mut buf = Vec::new();
            rs.encode(&mut buf);
            assert_eq!(RootSet::decode(&buf), Some(rs.clone()), "{len} bytes");
            // The same set with a key one byte short.
            let at = buf
                .windows(3)
                .position(|w| w == [1, (len >> 8) as u8, len as u8])
                .expect("key header");
            let short = len - 1;
            buf[at + 1..at + 3].copy_from_slice(&(short as u16).to_be_bytes());
            buf.remove(at + 3);
            assert_eq!(RootSet::decode(&buf), None, "{short} bytes");
            let mut odd = rs;
            odd.pq_keys.insert([1u8; 32], vec![7u8; short]);
            assert_eq!(try_rootset_signing_body(&odd), None, "{short} bytes");
        }
    }

    #[test]
    fn a_pq_key_for_a_pubkey_not_in_the_set_is_not_encoded() {
        let k = ca();
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let mut pq = std::collections::BTreeMap::new();
        pq.insert([9u8; 32], vec![7u8; 800]);
        let rs = signed(
            &k,
            RootSet {
                roots: vec![([1u8; 32], a)],
                version: 1,
                ca_sig: [0u8; 64],
                pq_keys: pq,
            },
        );
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        assert_eq!(RootSet::decode(&buf).unwrap().pq_keys.len(), 0);
    }

    #[test]
    fn pq_key_answers_only_for_roots_in_the_set() {
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let mut pq = std::collections::BTreeMap::new();
        pq.insert([1u8; 32], vec![7u8; 800]);
        pq.insert([9u8; 32], vec![8u8; 800]);
        let rs = RootSet {
            roots: vec![([1u8; 32], a)],
            version: 1,
            ca_sig: [0u8; 64],
            pq_keys: pq.clone(),
        };
        assert_eq!(rs.pq_key(&[1u8; 32]), Some(&[7u8; 800][..]));
        assert_eq!(rs.pq_key(&[9u8; 32]), None, "9 is not a root of this set");
        let two = RootSet {
            roots: vec![([1u8; 32], a), ([2u8; 32], a)],
            pq_keys: pq,
            ..rs
        };
        assert_eq!(
            two.pq_key(&[9u8; 32]),
            None,
            "a key for a non-root is ignored"
        );
    }

    #[test]
    fn malformed_v2_root_sets_are_rejected() {
        let k = ca();
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let mut pq = std::collections::BTreeMap::new();
        pq.insert([1u8; 32], vec![7u8; 800]);
        let rs = signed(
            &k,
            RootSet {
                roots: vec![([1u8; 32], a)],
                version: 1,
                ca_sig: [0u8; 64],
                pq_keys: pq,
            },
        );
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        for cut in [5, 20, buf.len() - 65, buf.len() - 1] {
            assert!(RootSet::decode(&buf[..cut]).is_none(), "truncated at {cut}");
        }
        let mut extra = buf.clone();
        extra.push(0);
        assert!(RootSet::decode(&extra).is_none(), "trailing byte");
    }

    #[test]
    fn a_root_set_too_large_to_encode_never_verifies_and_never_panics() {
        // #456: more than u16::MAX roots.
        let k = ca();
        let addr: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let rs = RootSet {
            pq_keys: Default::default(),
            roots: vec![(k.verifying_key().to_bytes(), addr); usize::from(u16::MAX) + 1],
            version: 1,
            ca_sig: [0u8; 64],
        };
        assert!(try_rootset_signing_body(&rs).is_none());
        assert!(!rs.verify_rootset(&[k.verifying_key().to_bytes()]));
        let mut ok = rs.clone();
        ok.roots.truncate(usize::from(u16::MAX));
        assert!(try_rootset_signing_body(&ok).is_some());
    }

    fn make_cert(ca: &SigningKey, member: [u8; 32], net: [u8; 16], nb: u64, na: u64) -> Cert {
        let mut c = Cert {
            version: 1,
            member_pubkey: member,
            member_sign_pubkey: [9u8; 32],
            network_id: net,
            not_before: nb,
            not_after: na,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        let sig = ca.sign(&cert_signing_body(&c));
        c.ca_sig = sig.to_bytes();
        c
    }

    #[test]
    fn cert_roundtrips() {
        let c = make_cert(&ca(), [1u8; 32], [7u8; 16], 100, 200);
        let mut buf = Vec::new();
        c.encode(&mut buf);
        assert_eq!(Cert::decode(&buf), Some(c));
    }

    #[test]
    fn cert_with_multiple_tags_roundtrips() {
        let ca = ca();
        let mut c = make_cert(&ca, [1u8; 32], [7u8; 16], 100, 200);
        c.tags = vec![
            (1, vec![10, 11, 12]),
            (2, vec![]),
            (3, vec![20, 21, 22, 23, 24]),
        ];
        let sig = ca.sign(&cert_signing_body(&c));
        c.ca_sig = sig.to_bytes();

        let mut buf = Vec::new();
        c.encode(&mut buf);
        let decoded = Cert::decode(&buf).expect("decodes cert with tags");
        assert_eq!(decoded, c);
    }

    #[test]
    fn cert_validity_boundaries() {
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let member = [1u8; 32];
        let net = [7u8; 16];
        let c = make_cert(&ca, member, net, 100, 200);

        // Exact boundary at not_before (now == 100)
        assert!(verify_cert(&c, &[ca_pub], &net, &member, 100, 0).is_ok());

        // Exact boundary with skew: not_before=100, now=90, skew=10 -> 90 + 10 == 100
        assert!(verify_cert(&c, &[ca_pub], &net, &member, 90, 10).is_ok());

        // Just before not_before: now=99, skew=0 -> NotYetValid
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, 99, 0),
            Err(CertError::NotYetValid)
        );

        // Exact boundary at not_after (now == 200) -> Expired
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, 200, 0),
            Err(CertError::Expired)
        );

        // Just before not_after (now == 199) -> Ok
        assert!(verify_cert(&c, &[ca_pub], &net, &member, 199, 0).is_ok());

        // Boundary with skew: not_after=200, skew=10 -> valid up to 209, expired at 210
        assert!(verify_cert(&c, &[ca_pub], &net, &member, 209, 10).is_ok());
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, 210, 10),
            Err(CertError::Expired)
        );
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, 211, 10),
            Err(CertError::Expired)
        );
    }

    #[test]
    fn verify_cert_must_reject_certificates_past_not_after_plus_skew() {
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let member = [1u8; 32];
        let net = [7u8; 16];
        let not_before = 1_000;
        let not_after = 2_000;
        let skew = 60;
        let c = make_cert(&ca, member, net, not_before, not_after);

        // Within window extended by skew: now < not_after + skew
        assert!(verify_cert(&c, &[ca_pub], &net, &member, not_after + skew - 1, skew).is_ok());

        // At boundary: now == not_after + skew -> Expired
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, not_after + skew, skew),
            Err(CertError::Expired)
        );

        // Strictly past not_after + skew: now > not_after + skew -> Expired
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, not_after + skew + 1, skew),
            Err(CertError::Expired)
        );
        assert_eq!(
            verify_cert(
                &c,
                &[ca_pub],
                &net,
                &member,
                not_after + skew + 10_000,
                skew
            ),
            Err(CertError::Expired)
        );
    }

    #[test]
    fn valid_cert_verifies_and_matrix_of_failures() {
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let member = [1u8; 32];
        let net = [7u8; 16];
        let c = make_cert(&ca, member, net, 100, 200);
        // valid at now=150
        assert!(verify_cert(&c, &[ca_pub], &net, &member, 150, 0).is_ok());
        // expired
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, 250, 0),
            Err(CertError::Expired)
        );
        // not yet valid
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &member, 50, 0),
            Err(CertError::NotYetValid)
        );
        // skew lets a just-expired cert pass within tolerance
        assert!(verify_cert(&c, &[ca_pub], &net, &member, 205, 10).is_ok());
        // wrong network
        assert_eq!(
            verify_cert(&c, &[ca_pub], &[8u8; 16], &member, 150, 0),
            Err(CertError::WrongNetwork)
        );
        // cert doesn't cover the presented key
        assert_eq!(
            verify_cert(&c, &[ca_pub], &net, &[2u8; 32], 150, 0),
            Err(CertError::WrongMember)
        );
        // wrong CA
        let other = SigningKey::generate(&mut UnwrapErr(SysRng))
            .verifying_key()
            .to_bytes();
        assert_eq!(
            verify_cert(&c, &[other], &net, &member, 150, 0),
            Err(CertError::BadSig)
        );
        // tampered body
        let mut t = c.clone();
        t.not_after = 9999;
        assert_eq!(
            verify_cert(&t, &[ca_pub], &net, &member, 150, 0),
            Err(CertError::BadSig)
        );
    }

    #[test]
    fn rootset_roundtrips() {
        let ca = ca();
        let root1_pk = [1u8; 32];
        let root1_addr = "192.0.2.1:8080".parse::<SocketAddr>().unwrap();
        let root2_pk = [2u8; 32];
        let root2_addr = "[2001:db8::1]:9090".parse::<SocketAddr>().unwrap();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root1_pk, root1_addr), (root2_pk, root2_addr)],
            version: 42,
            ca_sig: [0u8; 64],
        };
        let sig = ca.sign(&rootset_signing_body(&rs));
        rs.ca_sig = sig.to_bytes();
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        assert_eq!(RootSet::decode(&buf), Some(rs));
    }

    #[test]
    fn rootset_verifies_and_rejects_wrong_ca_and_tampering() {
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let root_pk = [3u8; 32];
        let root_addr = "192.0.2.100:5000".parse::<SocketAddr>().unwrap();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root_pk, root_addr)],
            version: 7,
            ca_sig: [0u8; 64],
        };
        let sig = ca.sign(&rootset_signing_body(&rs));
        rs.ca_sig = sig.to_bytes();

        // valid CA signs and verifies
        assert!(rs.verify_rootset(&[ca_pub]));

        // wrong CA rejects
        let other_ca = SigningKey::generate(&mut UnwrapErr(SysRng))
            .verifying_key()
            .to_bytes();
        assert!(!rs.verify_rootset(&[other_ca]));

        // tampered version rejects
        let mut tampered = rs.clone();
        tampered.version = 999;
        assert!(!tampered.verify_rootset(&[ca_pub]));

        // tampered root pk rejects
        let mut tampered = rs.clone();
        tampered.roots[0].0 = [99u8; 32];
        assert!(!tampered.verify_rootset(&[ca_pub]));

        // tampered root addr rejects
        let mut tampered = rs.clone();
        tampered.roots[0].1 = "192.0.2.200:6000".parse::<SocketAddr>().unwrap();
        assert!(!tampered.verify_rootset(&[ca_pub]));
    }

    #[test]
    fn test_cert_pq_encaps_key_retrieval() {
        let mut cert = make_cert(&ca(), [1u8; 32], [2u8; 16], 0, 100);
        assert_eq!(cert.pq_encaps_key(), None);
        cert.tags.push((99, vec![1, 2, 3]));
        assert_eq!(cert.pq_encaps_key(), None);
        cert.tags.push((TAG_PQ_ENCAPS_KEY, vec![0x42; 800]));
        assert_eq!(cert.pq_encaps_key(), Some(&[0x42; 800][..]));
        cert.tags.retain(|(tag, _)| *tag != TAG_PQ_ENCAPS_KEY);
        assert_eq!(cert.pq_encaps_key(), None);
    }

    #[test]
    fn test_cert_ipv4_and_advertised_routes_roundtrip() {
        let ca_key = ca();
        let mut cert = make_cert(&ca_key, [1u8; 32], [2u8; 16], 0, 100);
        assert_eq!(cert.node_ipv4(), None);
        assert!(cert.advertised_routes_v4().is_empty());

        cert.set_node_ipv4(Ipv4Addr::new(10, 99, 0, 2), 24);
        cert.set_advertised_routes_v4(&[
            (Ipv4Addr::new(192, 168, 50, 0), 24),
            (Ipv4Addr::new(10, 10, 0, 0), 16),
        ]);

        // Re-sign with updated tags
        let sig = ca_key.sign(&cert_signing_body(&cert));
        cert.ca_sig = sig.to_bytes();

        let mut encoded = Vec::new();
        cert.encode(&mut encoded);
        let decoded = Cert::decode(&encoded).expect("decode cert with ipv4 tags");
        assert_eq!(decoded.node_ipv4(), Some((Ipv4Addr::new(10, 99, 0, 2), 24)));
        assert_eq!(
            decoded.advertised_routes_v4(),
            vec![
                (Ipv4Addr::new(192, 168, 50, 0), 24),
                (Ipv4Addr::new(10, 10, 0, 0), 16),
            ]
        );

        let ca_pub = ca_key.verifying_key().to_bytes();
        assert!(verify_cert(&decoded, &[ca_pub], &[2u8; 16], &[1u8; 32], 50, 0).is_ok());

        // Malformed prefix (> 32) is rejected, while boundary prefix == 32 is accepted
        let mut bad = cert.clone();
        bad.tags.retain(|(t, _)| *t != TAG_NODE_IPV4);
        bad.tags.push((TAG_NODE_IPV4, vec![10, 0, 0, 1, 33]));
        assert_eq!(bad.node_ipv4(), None);

        // Calling set_node_ipv4 again replaces the existing tag (prefix 32 boundary)
        bad.set_node_ipv4(Ipv4Addr::new(10, 99, 0, 5), 32);
        assert_eq!(
            bad.tags.iter().filter(|(t, _)| *t == TAG_NODE_IPV4).count(),
            1
        );
        assert_eq!(bad.node_ipv4(), Some((Ipv4Addr::new(10, 99, 0, 5), 32)));

        // advertised_routes_v4 accepts prefix == 32 and rejects prefix > 32
        bad.tags.retain(|(t, _)| *t != TAG_ADVERTISED_ROUTES_V4);
        bad.tags
            .push((TAG_ADVERTISED_ROUTES_V4, vec![1, 10, 0, 0, 1, 32]));
        assert_eq!(
            bad.advertised_routes_v4(),
            vec![(Ipv4Addr::new(10, 0, 0, 1), 32)]
        );
        bad.tags.retain(|(t, _)| *t != TAG_ADVERTISED_ROUTES_V4);
        bad.tags
            .push((TAG_ADVERTISED_ROUTES_V4, vec![1, 10, 0, 0, 2, 33]));
        assert!(bad.advertised_routes_v4().is_empty());
    }

    #[test]
    fn device_name_and_first_issued_roundtrip_and_verify() {
        let ca_key = ca();
        let ca_pub = ca_key.verifying_key().to_bytes();
        let member = [1u8; 32];
        let net = [2u8; 16];
        let mut cert = make_cert(&ca_key, member, net, 100, 500);
        assert_eq!(cert.device_name(), None);
        assert_eq!(cert.first_issued(), None);
        assert_eq!(cert.name_seniority(), u64::MAX);

        cert.set_device_name("Web-01").unwrap();
        cert.set_first_issued(1_700_000_123);
        // Replacing existing tags preserves singletons.
        cert.set_device_name("Core-GW").unwrap();
        cert.set_first_issued(1_700_000_456);
        // Failed set_device_name leaves existing tag intact.
        assert_eq!(cert.set_device_name("wpad"), Err(NameError::ReservedLabel));
        assert_eq!(cert.device_name(), Some("core-gw"));

        cert.ca_sig = ca_key.sign(&cert_signing_body(&cert)).to_bytes();

        let mut encoded = Vec::new();
        cert.encode(&mut encoded);
        let decoded = Cert::decode(&encoded).expect("decodes cert with naming tags");
        assert_eq!(decoded, cert);
        assert_eq!(decoded.device_name(), Some("core-gw"));
        assert_eq!(decoded.first_issued(), Some(1_700_000_456));
        assert_eq!(decoded.name_seniority(), 1_700_000_456);
        assert!(verify_cert(&decoded, &[ca_pub], &net, &member, 200, 0).is_ok());

        // Unknown tag IDs remain forward-compatible.
        let mut with_unknown = decoded;
        with_unknown.tags.push((99, vec![1, 2, 3, 4]));
        with_unknown.ca_sig = ca_key.sign(&cert_signing_body(&with_unknown)).to_bytes();
        assert!(verify_cert(&with_unknown, &[ca_pub], &net, &member, 200, 0).is_ok());
    }

    #[test]
    fn check_cert_fields_rejects_malformed_device_name_and_first_issued_tags() {
        let ca_key = ca();
        let ca_pub = ca_key.verifying_key().to_bytes();
        let member = [1u8; 32];
        let net = [2u8; 16];

        let sign = |tags: Vec<(u8, Vec<u8>)>| {
            let mut c = make_cert(&ca_key, member, net, 100, 500);
            c.tags = tags;
            c.ca_sig = ca_key.sign(&cert_signing_body(&c)).to_bytes();
            c
        };

        // Non-canonical uppercase on wire
        let upper = sign(vec![(TAG_DEVICE_NAME, b"Web01".to_vec())]);
        assert_eq!(upper.device_name(), None);
        assert_eq!(
            verify_cert(&upper, &[ca_pub], &net, &member, 200, 0),
            Err(CertError::MalformedTag)
        );

        // Invalid label syntax & non-UTF8
        for bad in [
            b"bad_name".to_vec(),
            b"-leading".to_vec(),
            b"".to_vec(),
            vec![b'a'; 64],
            vec![0xff, 0xfe],
        ] {
            let cert = sign(vec![(TAG_DEVICE_NAME, bad)]);
            assert_eq!(cert.device_name(), None);
            assert_eq!(
                verify_cert(&cert, &[ca_pub], &net, &member, 200, 0),
                Err(CertError::MalformedTag)
            );
        }

        // Reserved label
        let reserved = sign(vec![(TAG_DEVICE_NAME, b"wpad".to_vec())]);
        assert_eq!(reserved.device_name(), None);
        assert_eq!(
            verify_cert(&reserved, &[ca_pub], &net, &member, 200, 0),
            Err(CertError::MalformedTag)
        );

        // Duplicate TAG_DEVICE_NAME
        let dup_name = sign(vec![
            (TAG_DEVICE_NAME, b"node1".to_vec()),
            (TAG_DEVICE_NAME, b"node2".to_vec()),
        ]);
        assert_eq!(dup_name.device_name(), None);
        assert_eq!(
            verify_cert(&dup_name, &[ca_pub], &net, &member, 200, 0),
            Err(CertError::MalformedTag)
        );

        // TAG_FIRST_ISSUED wrong lengths (0, 7, 9)
        for bad_len in [0usize, 7, 9] {
            let cert = sign(vec![(TAG_FIRST_ISSUED, vec![0u8; bad_len])]);
            assert_eq!(cert.first_issued(), None);
            assert_eq!(
                verify_cert(&cert, &[ca_pub], &net, &member, 200, 0),
                Err(CertError::MalformedTag)
            );
        }

        // Duplicate TAG_FIRST_ISSUED
        let ts = 123u64.to_be_bytes().to_vec();
        let dup_ts = sign(vec![(TAG_FIRST_ISSUED, ts.clone()), (TAG_FIRST_ISSUED, ts)]);
        assert_eq!(dup_ts.first_issued(), None);
        assert_eq!(
            verify_cert(&dup_ts, &[ca_pub], &net, &member, 200, 0),
            Err(CertError::MalformedTag)
        );
    }

    #[test]
    fn reserved_hybrid_mldsa65_tag_roundtrips_and_verifies() {
        let ca = SigningKey::from_bytes(&[42u8; 32]);
        let ca_pub = ca.verifying_key().to_bytes();
        let net = [7u8; 16];
        let member = [9u8; 32];
        let mut cert = Cert {
            version: 1,
            member_pubkey: member,
            member_sign_pubkey: [11u8; 32],
            network_id: net,
            not_before: 100,
            not_after: 500,
            tags: vec![(TAG_HYBRID_MLDSA65_CREDENTIAL, vec![0xA5, 0x5A, 0x01])],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        let mut wire = Vec::new();
        cert.encode(&mut wire);
        let decoded = Cert::decode(&wire).expect("decode cert with reserved tag");
        assert_eq!(
            decoded.tags,
            vec![(TAG_HYBRID_MLDSA65_CREDENTIAL, vec![0xA5, 0x5A, 0x01])]
        );
        verify_cert(&decoded, &[ca_pub], &net, &member, 200, 0)
            .expect("reserved tag covered by CA signature verifies");
    }
}
