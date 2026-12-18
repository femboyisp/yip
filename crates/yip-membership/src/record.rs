//! Member-signed directory record: a node's cert, current endpoints, and a
//! sequence number, signed by the member's record-signing key
//! (`cert.member_sign_pubkey`). This is what gets gossiped between members
//! during anti-entropy.
use std::net::SocketAddr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::cert::{put_addr, take_addr, verify_cert, Cert, CertError};
use crate::ids::{node_id, NodeId};
use crate::names::{validate_label, NameError};

/// Wire extension version marker for v2 `Record` bodies carrying TLV tags.
pub const RECORD_EXT_VERSION_2: u8 = 2;

/// Record tag carrying the member's self-asserted canonical lowercase DNS device label.
pub const REC_TAG_DEVICE_NAME: u8 = 1;

/// Maximum number of TLV tags permitted in a v2 `Record`.
pub const MAX_RECORD_TAGS: usize = 16;

/// Maximum byte length of a single TLV tag value in a v2 `Record`.
pub const MAX_RECORD_TAG_LEN: usize = 256;

/// A member-signed directory entry: identity (`node_id`), the CA-issued
/// `cert` proving membership, the node's currently-known reachable
/// `endpoints`, a monotonic `seq` for anti-entropy freshness comparison,
/// optional forward-compatible v2 TLV `tags`, and the member's `sig` over
/// everything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub node_id: NodeId,
    pub cert: Cert,
    pub endpoints: Vec<SocketAddr>,
    pub seq: u64,
    pub tags: Vec<(u8, Vec<u8>)>,
    pub sig: [u8; 64],
}

/// Canonical bytes the member signs: `node_id`, then the embedded `cert`
/// (length-prefixed with a big-endian `u16`, since `Cert::decode` requires
/// an exact slice), then `endpoints` (`u16` count, then each address via
/// the shared family-tagged codec), then `seq`. When `r.tags` is non-empty,
/// appends the v2 extension block `[RECORD_EXT_VERSION_2(1) | tag_count(u16 BE)
/// | (tag(1) | len(u16 BE) | val)*]`; when `r.tags` is empty, the output is
/// byte-identical to v1.
pub fn record_signing_body(r: &Record) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&r.node_id);

    let mut cert_bytes = Vec::new();
    r.cert.encode(&mut cert_bytes);
    let cert_len = u16::try_from(cert_bytes.len()).expect("cert fits in u16");
    out.extend_from_slice(&cert_len.to_be_bytes());
    out.extend_from_slice(&cert_bytes);

    let endpoint_count = u16::try_from(r.endpoints.len()).expect("endpoints fit in u16");
    out.extend_from_slice(&endpoint_count.to_be_bytes());
    for addr in &r.endpoints {
        put_addr(&mut out, addr);
    }

    out.extend_from_slice(&r.seq.to_be_bytes());

    if !r.tags.is_empty() {
        out.push(RECORD_EXT_VERSION_2);
        let tag_count = u16::try_from(r.tags.len()).expect("record tags fit in u16");
        out.extend_from_slice(&tag_count.to_be_bytes());
        for (tag, val) in &r.tags {
            out.push(*tag);
            let len = u16::try_from(val.len()).expect("record tag value fits in u16");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(val);
        }
    }

    out
}

/// Ed25519-sign `body` (expected to be `record_signing_body` of the record
/// being minted) with the member's record-signing private key.
pub fn sign(body: &[u8], member_sign_priv: &[u8; 32]) -> [u8; 64] {
    SigningKey::from_bytes(member_sign_priv)
        .sign(body)
        .to_bytes()
}

impl Record {
    /// Serialize `self` onto `out`: `record_signing_body` followed by the
    /// 64-byte `sig`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&record_signing_body(self));
        out.extend_from_slice(&self.sig);
    }

    /// Parse a full record (body + `sig`), or `None` if
    /// malformed/truncated/has trailing bytes.
    pub fn decode(buf: &[u8]) -> Option<Record> {
        let mut pos = 0usize;
        let node_id: NodeId = buf.get(pos..pos + 16)?.try_into().ok()?;
        pos += 16;

        let cert_len = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        let cert_len = usize::from(cert_len);
        let cert_bytes = buf.get(pos..pos + cert_len)?;
        let cert = Cert::decode(cert_bytes)?;
        pos += cert_len;

        let endpoint_count = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        let mut endpoints = Vec::with_capacity(usize::from(endpoint_count));
        for _ in 0..endpoint_count {
            let (addr, used) = take_addr(buf.get(pos..)?)?;
            pos += used;
            endpoints.push(addr);
        }

        let seq = u64::from_be_bytes(buf.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;

        let remaining = buf.len() - pos;
        let tags = if remaining == 64 {
            Vec::new()
        } else if remaining > 64 {
            let ext_ver = *buf.get(pos)?;
            pos += 1;
            if ext_ver != RECORD_EXT_VERSION_2 {
                return None;
            }
            let tag_count = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
            pos += 2;
            let tag_count = usize::from(tag_count);
            if tag_count == 0 || tag_count > MAX_RECORD_TAGS {
                return None;
            }
            let mut tags = Vec::with_capacity(tag_count);
            let mut prev_tag: Option<u8> = None;
            for _ in 0..tag_count {
                let tag = *buf.get(pos)?;
                pos += 1;
                if let Some(prev) = prev_tag {
                    if tag <= prev {
                        return None;
                    }
                }
                prev_tag = Some(tag);

                let len = u16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                let len = usize::from(len);
                if len > MAX_RECORD_TAG_LEN {
                    return None;
                }
                let val = buf.get(pos..pos + len)?.to_vec();
                pos += len;
                tags.push((tag, val));
            }
            tags
        } else {
            return None;
        };

        let sig: [u8; 64] = buf.get(pos..pos + 64)?.try_into().ok()?;
        pos += 64;

        if pos != buf.len() {
            return None;
        }

        Some(Record {
            node_id,
            cert,
            endpoints,
            seq,
            tags,
            sig,
        })
    }

    /// Retrieve the member's self-asserted device name if a single canonical
    /// lowercase `REC_TAG_DEVICE_NAME` tag is present and valid.
    pub fn device_name(&self) -> Option<&str> {
        let mut matches = self
            .tags
            .iter()
            .filter(|(tag, _)| *tag == REC_TAG_DEVICE_NAME);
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

    /// Validate `name` as a non-reserved DNS label, set (or replace)
    /// `REC_TAG_DEVICE_NAME`, and keep `self.tags` sorted by tag ID.
    pub fn set_device_name(&mut self, name: &str) -> Result<(), NameError> {
        let label = validate_label(name)?;
        self.tags.retain(|(tag, _)| *tag != REC_TAG_DEVICE_NAME);
        self.tags.push((REC_TAG_DEVICE_NAME, label.into_bytes()));
        self.tags.sort_by_key(|(t, _)| *t);
        Ok(())
    }

    /// Resolve the effective device name and whether it is CA-pinned.
    ///
    /// Returns `Some((pinned, true))` when the embedded `cert` pins a
    /// `TAG_DEVICE_NAME`, otherwise falls back to `self.device_name()` with
    /// `false`.
    pub fn effective_device_name(&self) -> Option<(&str, bool)> {
        if let Some(pinned) = self.cert.device_name() {
            Some((pinned, true))
        } else {
            self.device_name().map(|n| (n, false))
        }
    }

    /// Verify record authenticity: (1) the embedded `cert` is a valid,
    /// in-window CA-issued cert for `cert.member_pubkey`; (2) `sig` is a
    /// valid Ed25519 signature over `record_signing_body` under
    /// `cert.member_sign_pubkey`; (3) `self.node_id` matches
    /// `node_id(&cert.member_pubkey)` (the record isn't claiming someone
    /// else's identity).
    pub fn verify(
        &self,
        ca_pubkeys: &[[u8; 32]],
        network_id: &[u8; 16],
        now: u64,
        skew: u64,
    ) -> Result<(), CertError> {
        verify_cert(
            &self.cert,
            ca_pubkeys,
            network_id,
            &self.cert.member_pubkey,
            now,
            skew,
        )?;
        self.verify_member_signature()
    }

    /// [`verify`](Self::verify) for a record whose `cert` the caller has
    /// already verified against the current CA keys (it compared the cert
    /// byte for byte, CA signature included, with one that passed `verify`
    /// under the same roots). Skips only the CA signature check: network,
    /// validity window, node-id binding and the record signature are still
    /// checked.
    pub fn verify_with_known_cert(
        &self,
        network_id: &[u8; 16],
        now: u64,
        skew: u64,
    ) -> Result<(), CertError> {
        crate::cert::check_cert_fields(
            &self.cert,
            network_id,
            &self.cert.member_pubkey,
            now,
            skew,
        )?;
        self.verify_member_signature()
    }

    fn verify_member_signature(&self) -> Result<(), CertError> {
        if self.tags.len() > usize::from(u16::MAX)
            || self
                .tags
                .iter()
                .any(|(_, val)| val.len() > usize::from(u16::MAX))
        {
            return Err(CertError::MalformedTag);
        }

        let vk = VerifyingKey::from_bytes(&self.cert.member_sign_pubkey)
            .map_err(|_| CertError::BadSig)?;
        let sig = Signature::from_bytes(&self.sig);
        vk.verify_strict(&record_signing_body(self), &sig)
            .map_err(|_| CertError::BadSig)?;

        if self.node_id != node_id(&self.cert.member_pubkey) {
            return Err(CertError::WrongMember);
        }

        if !self.tags.is_empty() {
            if self.tags.len() > MAX_RECORD_TAGS {
                return Err(CertError::MalformedTag);
            }
            let mut prev_tag: Option<u8> = None;
            for (tag, val) in &self.tags {
                if val.len() > MAX_RECORD_TAG_LEN {
                    return Err(CertError::MalformedTag);
                }
                if let Some(prev) = prev_tag {
                    if *tag <= prev {
                        return Err(CertError::MalformedTag);
                    }
                }
                prev_tag = Some(*tag);

                if *tag == REC_TAG_DEVICE_NAME {
                    let Ok(s) = std::str::from_utf8(val) else {
                        return Err(CertError::MalformedTag);
                    };
                    match validate_label(s) {
                        Ok(norm) if norm == s => {}
                        _ => return Err(CertError::MalformedTag),
                    }
                }
            }
        }

        if let (Some(pinned), Some(claimed)) = (self.cert.device_name(), self.device_name()) {
            if claimed != pinned {
                return Err(CertError::NameMismatch);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as MemberSigningKey;
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    fn ca() -> SigningKey {
        SigningKey::generate(&mut UnwrapErr(SysRng))
    }

    /// Mint a CA-signed cert whose `member_sign_pubkey` is `member_sign_pub`.
    fn make_cert(
        ca: &SigningKey,
        member_pubkey: [u8; 32],
        member_sign_pub: [u8; 32],
        net: [u8; 16],
        nb: u64,
        na: u64,
    ) -> Cert {
        let mut c = Cert {
            version: 1,
            member_pubkey,
            member_sign_pubkey: member_sign_pub,
            network_id: net,
            not_before: nb,
            not_after: na,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        let sig = ca.sign(&crate::cert::cert_signing_body(&c));
        c.ca_sig = sig.to_bytes();
        c
    }

    fn addrs() -> Vec<SocketAddr> {
        vec![
            "192.0.2.1:8080".parse().unwrap(),
            "[2001:db8::1]:9090".parse().unwrap(),
        ]
    }

    /// Build and sign a fresh, valid `Record`; returns it along with the
    /// pieces needed to verify it (`ca_pub`, `network_id`).
    fn make_signed_record() -> (Record, [u8; 32], [u8; 16]) {
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let member = [1u8; 32];
        let member_sign_key = MemberSigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let net = [7u8; 16];

        let cert = make_cert(&ca, member, member_sign_pub, net, 100, 200);

        let mut r = Record {
            node_id: node_id(&member),
            cert,
            endpoints: addrs(),
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = record_signing_body(&r);
        r.sig = sign(
            &body,
            member_sign_key.to_bytes().as_ref().try_into().unwrap(),
        );

        (r, ca_pub, net)
    }

    #[test]
    fn verify_with_known_cert_skips_only_the_ca_signature() {
        let (r, _, net) = make_signed_record();
        assert_eq!(r.verify_with_known_cert(&net, 150, 0), Ok(()));
        // The record signature covers the whole cert, CA signature included,
        // so even here a cert altered after the member signed fails.
        let mut altered = r.clone();
        altered.cert.ca_sig = [0u8; 64];
        assert_eq!(
            altered.verify_with_known_cert(&net, 150, 0),
            Err(CertError::BadSig)
        );
        assert_eq!(
            r.verify_with_known_cert(&[8u8; 16], 150, 0),
            Err(CertError::WrongNetwork)
        );
        assert_eq!(
            r.verify_with_known_cert(&net, 99, 0),
            Err(CertError::NotYetValid)
        );
        assert_eq!(
            r.verify_with_known_cert(&net, 200, 0),
            Err(CertError::Expired)
        );
        assert_eq!(
            r.verify_with_known_cert(&net, 200, 1),
            Ok(()),
            "skew widens the window"
        );
        let mut bad_sig = r.clone();
        bad_sig.sig[0] ^= 1;
        assert_eq!(
            bad_sig.verify_with_known_cert(&net, 150, 0),
            Err(CertError::BadSig)
        );
        let mut tampered = r.clone();
        tampered.seq += 1;
        assert_eq!(
            tampered.verify_with_known_cert(&net, 150, 0),
            Err(CertError::BadSig)
        );
        let mut squat = r.clone();
        squat.node_id = [9u8; 16];
        assert!(squat.verify_with_known_cert(&net, 150, 0).is_err());
        let mut bad_key = r;
        bad_key.cert.member_sign_pubkey = [0xffu8; 32];
        assert_eq!(
            bad_key.verify_with_known_cert(&net, 150, 0),
            Err(CertError::BadSig)
        );
    }

    #[test]
    fn check_cert_fields_checks_member_network_and_window() {
        let (r, _, net) = make_signed_record();
        let member = r.cert.member_pubkey;
        let check = |n: &[u8; 16], m: &[u8; 32], now, skew| {
            crate::cert::check_cert_fields(&r.cert, n, m, now, skew)
        };
        assert_eq!(check(&net, &member, 150, 0), Ok(()));
        assert_eq!(check(&net, &[2u8; 32], 150, 0), Err(CertError::WrongMember));
        assert_eq!(
            check(&[0u8; 16], &member, 150, 0),
            Err(CertError::WrongNetwork)
        );
        assert_eq!(
            check(&net, &member, 100, 0),
            Ok(()),
            "not_before is inclusive"
        );
        assert_eq!(check(&net, &member, 99, 1), Ok(()));
        assert_eq!(check(&net, &member, 98, 1), Err(CertError::NotYetValid));
        assert_eq!(check(&net, &member, 199, 0), Ok(()));
        assert_eq!(check(&net, &member, 200, 0), Err(CertError::Expired));
    }

    #[test]
    fn valid_record_verifies() {
        let (r, ca_pub, net) = make_signed_record();
        assert!(r.verify(&[ca_pub], &net, 150, 0).is_ok());
    }

    #[test]
    fn tampered_endpoints_fail_verify() {
        let (mut r, ca_pub, net) = make_signed_record();
        r.endpoints[0] = "192.0.2.200:1234".parse().unwrap();
        assert_eq!(r.verify(&[ca_pub], &net, 150, 0), Err(CertError::BadSig));
    }

    #[test]
    fn wrong_member_sign_key_fails_verify() {
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let member = [1u8; 32];
        let member_sign_key = MemberSigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let net = [7u8; 16];
        let cert = make_cert(&ca, member, member_sign_pub, net, 100, 200);

        let mut r = Record {
            node_id: node_id(&member),
            cert,
            endpoints: addrs(),
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = record_signing_body(&r);
        // Sign with a DIFFERENT key than cert.member_sign_pubkey.
        let other_key = MemberSigningKey::generate(&mut UnwrapErr(SysRng));
        r.sig = sign(&body, other_key.to_bytes().as_ref().try_into().unwrap());

        assert_eq!(r.verify(&[ca_pub], &net, 150, 0), Err(CertError::BadSig));
    }

    #[test]
    fn wrong_node_id_fails_verify() {
        // The claimed node_id doesn't match node_id(&cert.member_pubkey),
        // but the record is otherwise legitimately signed over that wrong
        // node_id — isolates check (3) (the sig itself is valid).
        let ca = ca();
        let ca_pub = ca.verifying_key().to_bytes();
        let member = [1u8; 32];
        let member_sign_key = MemberSigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let net = [7u8; 16];
        let cert = make_cert(&ca, member, member_sign_pub, net, 100, 200);

        let mut r = Record {
            node_id: [0xffu8; 16], // wrong: doesn't derive from `member`
            cert,
            endpoints: addrs(),
            seq: 1,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = record_signing_body(&r);
        r.sig = sign(
            &body,
            member_sign_key.to_bytes().as_ref().try_into().unwrap(),
        );

        assert_eq!(
            r.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::WrongMember)
        );
    }

    #[test]
    fn record_roundtrips() {
        let (r, _ca_pub, _net) = make_signed_record();
        let mut buf = Vec::new();
        r.encode(&mut buf);
        assert_eq!(Record::decode(&buf), Some(r));
    }

    fn make_signed_record_with(
        cert_name: Option<&str>,
        tags: Vec<(u8, Vec<u8>)>,
    ) -> (Record, [u8; 32], [u8; 16], MemberSigningKey) {
        let ca_key = ca();
        let ca_pub = ca_key.verifying_key().to_bytes();
        let member = [1u8; 32];
        let member_sign_key = MemberSigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let net = [7u8; 16];

        let mut cert = make_cert(&ca_key, member, member_sign_pub, net, 100, 200);
        if let Some(name) = cert_name {
            cert.set_device_name(name).unwrap();
            cert.ca_sig = ca_key
                .sign(&crate::cert::cert_signing_body(&cert))
                .to_bytes();
        }

        let mut r = Record {
            node_id: node_id(&member),
            cert,
            endpoints: addrs(),
            seq: 1,
            tags,
            sig: [0u8; 64],
        };
        let body = record_signing_body(&r);
        r.sig = sign(
            &body,
            member_sign_key.to_bytes().as_ref().try_into().unwrap(),
        );
        (r, ca_pub, net, member_sign_key)
    }

    fn resign_record(r: &mut Record, member_sign_key: &MemberSigningKey) {
        let body = record_signing_body(r);
        r.sig = sign(
            &body,
            member_sign_key.to_bytes().as_ref().try_into().unwrap(),
        );
    }

    #[test]
    fn v1_wire_layout_is_byte_identical_when_tags_empty() {
        let (r, ca_pub, net) = make_signed_record();
        assert!(r.tags.is_empty());

        let mut expected_body = Vec::new();
        expected_body.extend_from_slice(&r.node_id);
        let mut cert_bytes = Vec::new();
        r.cert.encode(&mut cert_bytes);
        expected_body.extend_from_slice(&(cert_bytes.len() as u16).to_be_bytes());
        expected_body.extend_from_slice(&cert_bytes);
        expected_body.extend_from_slice(&(r.endpoints.len() as u16).to_be_bytes());
        for ep in &r.endpoints {
            put_addr(&mut expected_body, ep);
        }
        expected_body.extend_from_slice(&r.seq.to_be_bytes());

        assert_eq!(record_signing_body(&r), expected_body);

        let mut expected_wire = expected_body;
        expected_wire.extend_from_slice(&r.sig);

        let mut encoded = Vec::new();
        r.encode(&mut encoded);
        assert_eq!(encoded, expected_wire);

        let decoded = Record::decode(&encoded).expect("v1 record decodes");
        assert_eq!(decoded, r);
        assert!(decoded.verify(&[ca_pub], &net, 150, 0).is_ok());
        assert_eq!(decoded.device_name(), None);
        assert_eq!(decoded.effective_device_name(), None);
    }

    #[test]
    fn v2_device_name_roundtrips_and_tampering_or_stripping_fails_verify() {
        let (mut r, ca_pub, net, sign_key) = make_signed_record_with(None, Vec::new());
        r.set_device_name("Web-01").unwrap();
        resign_record(&mut r, &sign_key);

        let mut wire = Vec::new();
        r.encode(&mut wire);
        let decoded = Record::decode(&wire).expect("v2 record decodes");
        assert_eq!(decoded, r);
        assert_eq!(decoded.device_name(), Some("web-01"));
        assert_eq!(decoded.effective_device_name(), Some(("web-01", false)));
        assert!(decoded.verify(&[ca_pub], &net, 150, 0).is_ok());

        // Stripping v2 extension bytes (leaving a v1-shaped buffer with v2 signature) fails verify.
        let mut stripped = decoded.clone();
        stripped.tags.clear();
        assert_eq!(
            stripped.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::BadSig)
        );
        let mut stripped_wire = Vec::new();
        stripped.encode(&mut stripped_wire);
        let stripped_decoded = Record::decode(&stripped_wire).expect("v1 wire shape decodes");
        assert_eq!(
            stripped_decoded.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::BadSig)
        );

        // Tampering v2 extension bytes on the wire fails verify after decode.
        let mut tampered_wire = wire.clone();
        let tag_val_idx = tampered_wire.len() - 64 - 1;
        tampered_wire[tag_val_idx] ^= 0x01;
        // Decodes only if still valid TLV; even simpler: replace '1' -> '2' in "web-01".
        let tampered_decoded =
            Record::decode(&tampered_wire).expect("tampered ASCII label still decodes");
        assert_eq!(
            tampered_decoded.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::BadSig)
        );
    }

    #[test]
    fn decode_rejects_malformed_v2_and_short_records() {
        let (r_v1, _, _) = make_signed_record();
        let mut v1_wire = Vec::new();
        r_v1.encode(&mut v1_wire);
        let body_len = v1_wire.len() - 64;

        // Helper to assemble body + custom extension + 64-byte sig.
        let with_ext = |ext: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(body_len + ext.len() + 64);
            out.extend_from_slice(&v1_wire[..body_len]);
            out.extend_from_slice(ext);
            out.extend_from_slice(&[0u8; 64]);
            out
        };

        // remaining < 64
        assert_eq!(Record::decode(&v1_wire[..v1_wire.len() - 1]), None);

        // trailing bytes after v2 sig
        let (mut r_v2, _, _, sign_key) = make_signed_record_with(None, Vec::new());
        r_v2.set_device_name("app-1").unwrap();
        resign_record(&mut r_v2, &sign_key);
        let mut v2_wire = Vec::new();
        r_v2.encode(&mut v2_wire);
        let mut extra_trailing = v2_wire.clone();
        extra_trailing.push(0);
        assert_eq!(Record::decode(&extra_trailing), None);

        // non-canonical v2: tag_count == 0
        assert_eq!(
            Record::decode(&with_ext(&[RECORD_EXT_VERSION_2, 0, 0])),
            None
        );

        // unknown ext_version (3)
        assert_eq!(
            Record::decode(&with_ext(&[3, 0, 1, REC_TAG_DEVICE_NAME, 0, 1, b'a'])),
            None
        );

        // tag_count > MAX_RECORD_TAGS (17 tags, ascending IDs 1..=17)
        let mut too_many = vec![RECORD_EXT_VERSION_2];
        too_many.extend_from_slice(&((MAX_RECORD_TAGS + 1) as u16).to_be_bytes());
        for t in 1..=(MAX_RECORD_TAGS + 1) as u8 {
            too_many.push(t);
            too_many.extend_from_slice(&1u16.to_be_bytes());
            too_many.push(b'x');
        }
        assert_eq!(Record::decode(&with_ext(&too_many)), None);

        // tag_len > MAX_RECORD_TAG_LEN (257)
        let mut too_long = vec![RECORD_EXT_VERSION_2, 0, 1, 10];
        too_long.extend_from_slice(&((MAX_RECORD_TAG_LEN + 1) as u16).to_be_bytes());
        too_long.extend(std::iter::repeat_n(b'a', MAX_RECORD_TAG_LEN + 1));
        assert_eq!(Record::decode(&with_ext(&too_long)), None);

        // unsorted tag IDs [(2, ..), (1, ..)]
        let unsorted = [RECORD_EXT_VERSION_2, 0, 2, 2, 0, 1, b'a', 1, 0, 1, b'b'];
        assert_eq!(Record::decode(&with_ext(&unsorted)), None);

        // duplicate tag IDs [(1, ..), (1, ..)]
        let duplicate = [RECORD_EXT_VERSION_2, 0, 2, 1, 0, 1, b'a', 1, 0, 1, b'b'];
        assert_eq!(Record::decode(&with_ext(&duplicate)), None);

        // truncated v2 (declared len 10, only 3 bytes before sig? No, total remaining > 64,
        // so let's ensure declared tag length runs past end of buffer).
        let mut truncated = v1_wire[..body_len].to_vec();
        truncated.extend_from_slice(&[RECORD_EXT_VERSION_2, 0, 1, 1, 0, 80, b'a', b'b']);
        truncated.extend_from_slice(&[0u8; 10]); // remaining > 64, but < 3 + 3 + 80 + 64
        assert_eq!(Record::decode(&truncated), None);
    }

    #[test]
    fn forward_compatible_unknown_tags_preserve_and_verify() {
        let (mut r, ca_pub, net, sign_key) =
            make_signed_record_with(None, vec![(42, vec![1, 2, 3, 4])]);
        // set_device_name keeps tags sorted (1 before 42) and leaves unknown tags intact.
        r.set_device_name("Edge-01").unwrap();
        assert_eq!(r.tags[0].0, REC_TAG_DEVICE_NAME);
        assert_eq!(r.tags[1], (42, vec![1, 2, 3, 4]));
        // Invalid set_device_name preserves existing tags.
        assert_eq!(
            r.set_device_name("localhost"),
            Err(NameError::ReservedLabel)
        );
        assert_eq!(r.device_name(), Some("edge-01"));

        resign_record(&mut r, &sign_key);

        let mut wire = Vec::new();
        r.encode(&mut wire);
        let decoded = Record::decode(&wire).expect("decodes with unknown tag 42");
        assert_eq!(decoded, r);
        assert_eq!(decoded.device_name(), Some("edge-01"));
        assert_eq!(decoded.effective_device_name(), Some(("edge-01", false)));
        assert!(decoded.verify(&[ca_pub], &net, 150, 0).is_ok());
    }

    #[test]
    fn ca_pin_enforcement_accepts_empty_or_matching_and_rejects_mismatch() {
        // CA-pinned "db-1", record has no REC_TAG_DEVICE_NAME -> passes, effective is ("db-1", true).
        let (r_none, ca_pub, net, _) = make_signed_record_with(Some("db-1"), Vec::new());
        assert_eq!(r_none.device_name(), None);
        assert_eq!(r_none.effective_device_name(), Some(("db-1", true)));
        assert!(r_none.verify(&[ca_pub], &net, 150, 0).is_ok());

        // CA-pinned "db-1", record claims matching "db-1" -> passes, effective is ("db-1", true).
        let (mut r_match, ca_pub, net, sign_key) =
            make_signed_record_with(Some("db-1"), Vec::new());
        r_match.set_device_name("db-1").unwrap();
        resign_record(&mut r_match, &sign_key);
        assert_eq!(r_match.device_name(), Some("db-1"));
        assert_eq!(r_match.effective_device_name(), Some(("db-1", true)));
        assert!(r_match.verify(&[ca_pub], &net, 150, 0).is_ok());

        // CA-pinned "db-1", record claims conflicting "web-1" -> fails with NameMismatch.
        let (mut r_mismatch, ca_pub, net, sign_key) =
            make_signed_record_with(Some("db-1"), Vec::new());
        r_mismatch.set_device_name("web-1").unwrap();
        resign_record(&mut r_mismatch, &sign_key);
        assert_eq!(
            r_mismatch.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::NameMismatch)
        );
    }

    #[test]
    fn malformed_reserved_uppercase_or_invalid_structure_fails_verify() {
        for bad_val in [
            b"Web-01".to_vec(),        // uppercase (non-canonical)
            b"localhost".to_vec(),     // reserved
            b"wpad".to_vec(),          // reserved
            b"xn--bcher-kva".to_vec(), // punycode prefix
            b"_ssh".to_vec(),          // underscore prefix
            b"-bad".to_vec(),          // leading hyphen
            b"".to_vec(),              // empty
            vec![0xff, 0xfe],          // invalid UTF-8
        ] {
            let (r, ca_pub, net, _) =
                make_signed_record_with(None, vec![(REC_TAG_DEVICE_NAME, bad_val)]);
            assert_eq!(r.device_name(), None);
            assert_eq!(
                r.verify(&[ca_pub], &net, 150, 0),
                Err(CertError::MalformedTag)
            );
        }

        // Duplicate/unsorted/oversized tags also fail verify with MalformedTag even if signed.
        let (r_dup, ca_pub, net, _) = make_signed_record_with(
            None,
            vec![
                (REC_TAG_DEVICE_NAME, b"a".to_vec()),
                (REC_TAG_DEVICE_NAME, b"b".to_vec()),
            ],
        );
        assert_eq!(r_dup.device_name(), None);
        assert_eq!(
            r_dup.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::MalformedTag)
        );

        let (r_unsorted, ca_pub, net, _) =
            make_signed_record_with(None, vec![(2, vec![1]), (1, b"web-1".to_vec())]);
        assert_eq!(
            r_unsorted.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::MalformedTag)
        );

        let too_many_tags: Vec<(u8, Vec<u8>)> = (1..=(MAX_RECORD_TAGS + 1) as u8)
            .map(|t| (t, vec![b'a']))
            .collect();
        let (r_too_many, ca_pub, net, _) = make_signed_record_with(None, too_many_tags);
        assert_eq!(
            r_too_many.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::MalformedTag)
        );

        let (r_too_long, ca_pub, net, _) =
            make_signed_record_with(None, vec![(42, vec![0u8; MAX_RECORD_TAG_LEN + 1])]);
        assert_eq!(
            r_too_long.verify(&[ca_pub], &net, 150, 0),
            Err(CertError::MalformedTag)
        );
    }

    #[test]
    fn v2_record_exact_tag_and_length_boundaries_and_replace_device_name() {
        // Build exactly MAX_RECORD_TAGS (16) tags including an unknown tag of length
        // MAX_RECORD_TAG_LEN (256), and replace REC_TAG_DEVICE_NAME twice.
        let mut tags: Vec<(u8, Vec<u8>)> = (2..=(MAX_RECORD_TAGS as u8))
            .map(|t| {
                let len = if t == 2 { MAX_RECORD_TAG_LEN } else { 4 };
                (t, vec![t; len])
            })
            .collect();
        tags.insert(0, (REC_TAG_DEVICE_NAME, b"initial".to_vec()));
        assert_eq!(tags.len(), MAX_RECORD_TAGS);

        let (mut r, ca_pub, net, sign_key) = make_signed_record_with(None, tags);
        r.set_device_name("First-Name").unwrap();
        r.set_device_name("Second-Name").unwrap();
        assert_eq!(r.tags.len(), MAX_RECORD_TAGS);
        assert_eq!(r.device_name(), Some("second-name"));
        assert_eq!(r.tags[0], (REC_TAG_DEVICE_NAME, b"second-name".to_vec()));
        assert_eq!(r.tags[1], (2, vec![2u8; MAX_RECORD_TAG_LEN]));

        resign_record(&mut r, &sign_key);

        let mut wire = Vec::new();
        r.encode(&mut wire);
        let decoded = Record::decode(&wire).expect("decodes at exact MAX_RECORD_TAGS/LEN");
        assert_eq!(decoded, r);
        assert_eq!(decoded.device_name(), Some("second-name"));
        assert!(decoded.verify(&[ca_pub], &net, 150, 0).is_ok());
    }
}
