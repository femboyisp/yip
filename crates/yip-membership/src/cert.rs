//! CA-signed member certificates and the signed root set.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ed25519_dalek::{Signature, VerifyingKey};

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
}

/// Canonical bytes the CA signs: every `Cert` field except `ca_sig`, in
/// declared order, with `tags` length-prefixed (`u16` count, then each
/// `(u8 tag, u16 len, bytes)`).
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

    /// Serialize `self` onto `out` (appends; caller clears if reusing):
    /// the signing body followed by the 64-byte `ca_sig`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&cert_signing_body(self));
        out.extend_from_slice(&self.ca_sig);
    }

    /// Parse a full certificate (body + `ca_sig`), or `None` if
    /// malformed/truncated/has trailing bytes.
    pub fn decode(buf: &[u8]) -> Option<Cert> {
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
        if pos != buf.len() {
            return None;
        }
        Some(Cert {
            version,
            member_pubkey,
            member_sign_pubkey,
            network_id,
            not_before,
            not_after,
            tags,
            ca_sig,
        })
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
    Ok(())
}

/// A CA-signed set of bootstrap root nodes (pubkey + reachable address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSet {
    pub roots: Vec<([u8; 32], SocketAddr)>,
    pub version: u64,
    pub ca_sig: [u8; 64],
}

pub(crate) fn put_addr(out: &mut Vec<u8>, addr: &SocketAddr) {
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

pub(crate) fn take_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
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

/// Canonical bytes the CA signs for a `RootSet`: `version`, then each
/// root's `(pubkey, encoded SocketAddr)`.
///
/// # Panics
///
/// With more than `u16::MAX` roots, which no encoding holds (a decoded set
/// never has them); [`try_rootset_signing_body`] returns `None` instead.
pub fn rootset_signing_body(r: &RootSet) -> Vec<u8> {
    try_rootset_signing_body(r).expect("roots fit in u16")
}

/// [`rootset_signing_body`], or `None` for a set with more than
/// `u16::MAX` roots.
pub fn try_rootset_signing_body(r: &RootSet) -> Option<Vec<u8>> {
    let count = u16::try_from(r.roots.len()).ok()?;
    let mut out = Vec::new();
    out.extend_from_slice(&r.version.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for (pk, addr) in &r.roots {
        out.extend_from_slice(pk);
        put_addr(&mut out, addr);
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
        let mut pos = 0usize;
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
            roots.push((pk, addr));
        }
        let ca_sig: [u8; 64] = buf.get(pos..pos + 64)?.try_into().ok()?;
        pos += 64;
        if pos != buf.len() {
            return None;
        }
        Some(RootSet {
            roots,
            version,
            ca_sig,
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
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    fn ca() -> SigningKey {
        SigningKey::generate(&mut UnwrapErr(SysRng))
    }

    #[test]
    fn a_root_set_too_large_to_encode_never_verifies_and_never_panics() {
        // #456: more than u16::MAX roots.
        let k = ca();
        let addr: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let rs = RootSet {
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
}
