//! Who may get a certificate from the online CA, and with what in it.
//!
//! The coordinator runs [`authorize`] before it starts a signing round, and
//! every signer runs it again before it releases a signature share, so a
//! coordinator alone cannot get a certificate signed.
//!
//! A request carries one of two credentials:
//! - a [`BootstrapToken`] signed by the administrator key, for a node's first
//!   certificate. The token fixes the node key, its signing key, the network
//!   and the overlay IPv4 address; the request may add only its own
//!   post-quantum key.
//! - an existing certificate from this CA ([`EnrollmentCredential::RenewalCert`]),
//!   still valid, for the same keys and network. The new certificate keeps
//!   exactly the old one's tags, so a renewal cannot change the address or
//!   the advertised routes.
//!
//! Every request also needs a proof of possession by the certificate's
//! signing key, and a validity window that starts now and is no longer
//! than the policy allows.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use yip_membership::cert::{
    verify_cert, Cert, TAG_FIRST_ISSUED, TAG_NODE_IPV4, TAG_PQ_ENCAPS_KEY, TAG_V4_LEASED_AT,
};

use crate::rpc::{
    serde_bytes_64, verify_enrollment_pop, CertTbs, EnrollmentCredential, SignedPolicy,
};

/// Domain separation for the administrator's signature over a bootstrap token.
pub const BOOTSTRAP_TOKEN_CONTEXT: &[u8] = b"YIP-CA-BOOTSTRAP-TOKEN-V2";

/// Domain separation for a renewing node's signature over its old certificate
/// and the new request.
pub const RENEWAL_CONTEXT: &[u8] = b"YIP-CA-RENEWAL-V1";

/// Domain separation for the CA's group signature over its published
/// `max_ttl_secs` policy in enrollment challenges (#433).
pub const CA_POLICY_CONTEXT: &[u8] = b"YIP-CA-POLICY-V1";

/// How long a CA-signed policy statement stays valid.
pub const POLICY_LIFETIME_SECS: u64 = 3_600;

/// Refresh a cached signed policy when fewer than this many seconds remain.
pub const POLICY_REFRESH_MARGIN_SECS: u64 = 300;

/// Canonical bytes signed by the CA group key for a [`SignedPolicy`].
pub fn policy_signing_bytes(max_ttl_secs: u64, valid_until_unix: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(CA_POLICY_CONTEXT.len() + 16);
    out.extend_from_slice(CA_POLICY_CONTEXT);
    out.extend_from_slice(&max_ttl_secs.to_le_bytes());
    out.extend_from_slice(&valid_until_unix.to_le_bytes());
    out
}

/// Verifies a [`SignedPolicy`] against `ca_pubkey` and checks that it has not
/// expired at `now_unix`.
pub fn verify_signed_policy(
    ca_pubkey: &[u8; 32],
    policy: &SignedPolicy,
    now_unix: u64,
) -> Result<(), String> {
    if policy.valid_until_unix <= now_unix {
        return Err("CA challenge policy has expired".into());
    }
    let vk = VerifyingKey::from_bytes(ca_pubkey)
        .map_err(|_| "invalid CA public key for policy verification".to_string())?;
    let sig = Signature::from_bytes(&policy.signature);
    let msg = policy_signing_bytes(policy.max_ttl_secs, policy.valid_until_unix);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| "CA challenge policy signature failed verification".to_string())
}

/// How far a request's `not_before` may sit from the CA's clock, and how much
/// clock skew an old certificate's expiry is allowed.
pub const CLOCK_SKEW_SECS: u64 = 300;

/// How much stricter the coordinator's time checks are than a signer's, so a
/// request the coordinator accepts does not cross a signer's boundary a
/// moment later.
pub const COORDINATOR_MARGIN_SECS: u64 = 60;

/// Most tags a request may carry, and the longest tag value: far above what a
/// real certificate holds (an ML-KEM-1024 key is 1568 bytes), and well inside
/// what the canonical encoding can represent.
pub const MAX_TAGS: usize = 16;
pub const MAX_TAG_LEN: usize = 4096;

/// Encapsulation-key lengths of ML-KEM-512, -768 and -1024: the only post-
/// quantum keys yipd can use (`yip_crypto::MLKEM*_ENCAPS_KEY_LEN`; a test
/// checks they match).
pub const PQ_KEY_LENS: [usize; 3] = [800, 1184, 1568];

/// The only certificate format version the CA signs.
pub const CERT_VERSION: u8 = 1;

/// An administrator's permission for one node to get its first certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapToken {
    /// Random id, so two tokens for the same node differ.
    pub token_id: [u8; 16],
    /// The network the certificate is for.
    pub network_id: [u8; 16],
    /// The node's static public key (`Cert::member_pubkey`).
    pub node_id: [u8; 32],
    /// The node's certificate signing key (`Cert::member_sign_pubkey`), so a
    /// leaked token cannot enrol the node under someone else's signing key.
    pub node_sign_pubkey: [u8; 32],
    /// The overlay IPv4 address and prefix length the certificate must carry,
    /// or `None` for a certificate without one.
    pub node_ipv4: Option<([u8; 4], u8)>,
    /// Unix time the administrator issued the token: the lease time
    /// ([`TAG_V4_LEASED_AT`]) of its IPv4 address. Enrolling with the same
    /// token again yields the same lease, so a token issued later for the
    /// same address always outranks it.
    pub issued_at_unix: u64,
    /// Unix time after which the token is no longer accepted.
    pub not_after_unix: u64,
    /// Administrator's Ed25519 signature over [`BootstrapToken::signing_bytes`].
    #[serde(with = "serde_bytes_64")]
    pub admin_signature: [u8; 64],
}

impl BootstrapToken {
    /// The bytes the administrator signs: context, then every field but the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BOOTSTRAP_TOKEN_CONTEXT.len() + 112);
        out.extend_from_slice(BOOTSTRAP_TOKEN_CONTEXT);
        out.extend_from_slice(&self.token_id);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.node_id);
        out.extend_from_slice(&self.node_sign_pubkey);
        match self.node_ipv4 {
            Some((octets, prefix)) => {
                out.push(1);
                out.extend_from_slice(&octets);
                out.push(prefix);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.not_after_unix.to_be_bytes());
        out
    }

    /// The token's wire form, as `yip-ca issue-token` prints it (hex, after
    /// `token=`) and as `yip-ca enroll --token` and a controller ticket's
    /// `--bootstrap-token` carry it: postcard.
    #[expect(
        clippy::expect_used,
        reason = "BootstrapToken contains only primitive/Vec fields that always serialize"
    )]
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("a bootstrap token always encodes")
    }

    /// Reads [`encode`](Self::encode)'s output, and nothing after it. The
    /// error says to re-issue the token: one from an older `yip-ca` has
    /// another format.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let reissue = |why: String| {
            format!(
                "not a bootstrap token ({why}); a token from an older yip-ca has another \
                 format: re-issue it with the current `yip-ca issue-token`"
            )
        };
        let (token, rest) =
            postcard::take_from_bytes::<Self>(bytes).map_err(|e| reissue(e.to_string()))?;
        if !rest.is_empty() {
            return Err(reissue(format!("{} bytes after the token", rest.len())));
        }
        Ok(token)
    }

    /// Reads a token as `yip-ca issue-token` prints it: hex, optionally
    /// after `token=`, surrounding whitespace ignored. What `yipd` does with
    /// a controller ticket's token and `yip-ca enroll` with `--token`.
    pub fn from_hex(text: &str) -> Result<Self, String> {
        let hex = text.trim();
        let hex = hex.strip_prefix("token=").unwrap_or(hex);
        // `from_str_radix` takes a leading sign (`+f`): require hex digits.
        if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bootstrap token is not hex".into());
        }
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| "bootstrap token is not hex".to_string())?;
        Self::decode(&bytes)
    }

    /// Signs the token with the administrator key.
    pub fn sign(&mut self, admin_key: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        self.admin_signature = admin_key.sign(&self.signing_bytes()).to_bytes();
    }
}

/// Seconds since the Unix epoch on this host's clock (0 if the clock is
/// before 1970, which every window check then refuses).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The message a renewing node signs with its certificate's signing key.
pub fn renewal_signing_bytes(
    challenge_nonce: &[u8; 32],
    existing_cert_bytes: &[u8],
    csr_tbs: &CertTbs,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(RENEWAL_CONTEXT);
    out.extend_from_slice(challenge_nonce);
    let len = u32::try_from(existing_cert_bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(existing_cert_bytes);
    out.extend_from_slice(&csr_tbs.to_canonical_bytes());
    out
}

/// What the CA will sign.
#[derive(Clone, Debug)]
pub struct EnrollmentPolicy {
    /// The CA's group public key: an old certificate must verify under it.
    pub ca_pubkey: [u8; 32],
    /// The key that signs bootstrap tokens. `None` refuses every first enrolment.
    pub admin_pubkey: Option<VerifyingKey>,
    /// Longest validity window, in seconds.
    pub max_ttl_secs: u64,
    /// Seconds by which the time checks are tightened: 0 for a signer,
    /// [`COORDINATOR_MARGIN_SECS`] for the coordinator.
    pub margin_secs: u64,
}

/// Refuses a request too big for the canonical encoding (or for any real
/// certificate), before anything encodes it.
pub fn check_size(tbs: &CertTbs) -> Result<(), String> {
    if tbs.tags.len() > MAX_TAGS {
        return Err(format!("more than {MAX_TAGS} certificate tags"));
    }
    if tbs.tags.iter().any(|(_, v)| v.len() > MAX_TAG_LEN) {
        return Err(format!(
            "a certificate tag is longer than {MAX_TAG_LEN} bytes"
        ));
    }
    Ok(())
}

/// A signing request, as the coordinator and the signers see it.
pub struct EnrollmentRequest<'a> {
    pub csr_tbs: &'a CertTbs,
    pub credential: &'a EnrollmentCredential,
    pub challenge_nonce: &'a [u8; 32],
    pub pop_signature: &'a [u8; 64],
}

/// Checks that `req` may be signed under `policy` at unix time `now`.
/// The error says why not, for the rejection sent to the client.
pub fn authorize(
    policy: &EnrollmentPolicy,
    req: &EnrollmentRequest<'_>,
    now: u64,
) -> Result<(), String> {
    let tbs = req.csr_tbs;
    check_size(tbs)?;
    if tbs.version != CERT_VERSION {
        return Err(format!("unsupported certificate version {}", tbs.version));
    }
    check_window(policy, tbs, now).map_err(|e| match req.credential {
        // The client starts a token's cert no earlier than the token's issue
        // time, so an issuing machine with a fast clock lands here.
        EnrollmentCredential::BootstrapToken(token) if token.issued_at_unix > now => format!(
            "{e}: the bootstrap token was issued {} s ahead of the CA's clock; check the \
             clock of the machine that ran `yip-ca issue-token` and re-issue the token",
            token.issued_at_unix - now
        ),
        _ => e,
    })?;
    verify_enrollment_pop(
        req.pop_signature,
        &tbs.member_sign_pubkey,
        req.challenge_nonce,
        tbs,
    )
    .map_err(|e| format!("PoP verification failed: {e}"))?;

    match req.credential {
        EnrollmentCredential::BootstrapToken(token) => check_token(policy, token, tbs, now),
        EnrollmentCredential::RenewalCert {
            existing_cert_bytes,
            renewal_signature,
        } => check_renewal(
            policy,
            existing_cert_bytes,
            renewal_signature,
            req.challenge_nonce,
            tbs,
            now,
        ),
    }
}

fn check_window(policy: &EnrollmentPolicy, tbs: &CertTbs, now: u64) -> Result<(), String> {
    if tbs.not_after <= tbs.not_before {
        return Err("certificate validity window is empty".into());
    }
    if tbs.not_after - tbs.not_before > policy.max_ttl_secs {
        return Err(format!(
            "certificate validity exceeds the CA maximum of {} s",
            policy.max_ttl_secs
        ));
    }
    if tbs.not_before.abs_diff(now) > CLOCK_SKEW_SECS.saturating_sub(policy.margin_secs) {
        return Err("certificate must start now (not_before too far from the CA clock)".into());
    }
    Ok(())
}

fn check_token(
    policy: &EnrollmentPolicy,
    token: &BootstrapToken,
    tbs: &CertTbs,
    now: u64,
) -> Result<(), String> {
    let admin = policy
        .admin_pubkey
        .ok_or("first enrolment is disabled: the CA has no administrator key")?;
    admin
        .verify_strict(
            &token.signing_bytes(),
            &Signature::from_bytes(&token.admin_signature),
        )
        .map_err(|_| {
            "bootstrap token signature is invalid (a token from an older yip-ca? \
             re-issue it with the current `yip-ca issue-token`)"
        })?;
    if now.saturating_add(policy.margin_secs) >= token.not_after_unix {
        return Err("bootstrap token has expired".into());
    }
    // The cert starts no earlier than its address's lease (which mesh peers
    // ignore otherwise), and, since it starts now, the token is not from
    // the future, where it would outrank every token issued until then.
    if token.issued_at_unix > tbs.not_before {
        return Err("bootstrap token is issued after the certificate starts".into());
    }
    if token.node_id != tbs.member_pubkey {
        return Err("bootstrap token is for a different node".into());
    }
    if token.node_sign_pubkey != tbs.member_sign_pubkey {
        return Err("bootstrap token is for a different signing key".into());
    }
    if token.network_id != tbs.network_id {
        return Err("bootstrap token is for a different network".into());
    }
    check_token_tags(token, &tbs.tags)
}

/// A token-enrolled certificate may carry the node's own post-quantum key
/// (once) and the token's IPv4 address (exactly, and only if the token has
/// one) with its lease time, which must be the token's `issued_at_unix`:
/// mesh peers give a contested address to the latest lease, a renewal keeps
/// the tag, and enrolling again with the same token leases at the same time,
/// so only a newer token can move an address. It must carry its first issue
/// time ([`TAG_FIRST_ISSUED`]), also the token's: mesh peers give a contested
/// device name to the oldest, and the administrator signed that time, where
/// a client could shift `not_before` within the allowed clock skew. Anything
/// else, advertised routes included, needs an offline `yip-ca sign-cert`.
fn check_token_tags(token: &BootstrapToken, tags: &[(u8, Vec<u8>)]) -> Result<(), String> {
    let mut seen_pq = false;
    let mut seen_ipv4 = false;
    let mut seen_lease = false;
    let mut seen_first_issued = false;
    for (tag, value) in tags {
        match *tag {
            TAG_PQ_ENCAPS_KEY if !seen_pq => {
                seen_pq = true;
                if !PQ_KEY_LENS.contains(&value.len()) {
                    return Err(format!(
                        "post-quantum key is {} bytes, not an ML-KEM-512/768/1024 key",
                        value.len()
                    ));
                }
            }
            TAG_NODE_IPV4 if !seen_ipv4 => {
                seen_ipv4 = true;
                let Some((octets, prefix)) = token.node_ipv4 else {
                    return Err("bootstrap token assigns no IPv4 address".into());
                };
                let mut expected = octets.to_vec();
                expected.push(prefix);
                if *value != expected {
                    return Err("IPv4 address differs from the bootstrap token's".into());
                }
            }
            TAG_V4_LEASED_AT if !seen_lease => {
                seen_lease = true;
                if token.node_ipv4.is_none() {
                    return Err("bootstrap token assigns no IPv4 address to lease".into());
                }
                if *value != token.issued_at_unix.to_be_bytes() {
                    return Err("IPv4 lease time is not the bootstrap token's issue time".into());
                }
            }
            TAG_FIRST_ISSUED if !seen_first_issued => {
                seen_first_issued = true;
                if *value != token.issued_at_unix.to_be_bytes() {
                    return Err("first issue time is not the bootstrap token's issue time".into());
                }
            }
            TAG_PQ_ENCAPS_KEY | TAG_NODE_IPV4 | TAG_V4_LEASED_AT | TAG_FIRST_ISSUED => {
                return Err(format!("certificate tag {tag} appears twice"));
            }
            other => {
                return Err(format!(
                    "certificate tag {other} is not allowed with a bootstrap token"
                ));
            }
        }
    }
    if token.node_ipv4.is_some() && !seen_ipv4 {
        return Err("certificate is missing the bootstrap token's IPv4 address".into());
    }
    if token.node_ipv4.is_some() && !seen_lease {
        return Err("certificate is missing the IPv4 address's lease time".into());
    }
    if !seen_first_issued {
        return Err("certificate is missing its first issue time (upgrade the client)".into());
    }
    Ok(())
}

fn check_renewal(
    policy: &EnrollmentPolicy,
    existing_cert_bytes: &[u8],
    renewal_signature: &[u8; 64],
    challenge_nonce: &[u8; 32],
    tbs: &CertTbs,
    now: u64,
) -> Result<(), String> {
    let existing = Cert::decode(existing_cert_bytes).ok_or("existing certificate is malformed")?;
    verify_cert(
        &existing,
        &[policy.ca_pubkey],
        &tbs.network_id,
        &tbs.member_pubkey,
        now,
        CLOCK_SKEW_SECS,
    )
    .map_err(|e| format!("existing certificate is not valid: {e:?}"))?;
    if now.saturating_add(policy.margin_secs) >= existing.not_after.saturating_add(CLOCK_SKEW_SECS)
    {
        return Err("existing certificate expires too soon to renew".into());
    }
    if existing.member_sign_pubkey != tbs.member_sign_pubkey {
        return Err("signing key differs from the existing certificate's".into());
    }
    if existing.tags != tbs.tags {
        return Err("a renewal must keep the existing certificate's tags".into());
    }
    // Mesh peers ignore a lease after the cert's start, so such a renewal
    // would silently lose its address to any leased claimant.
    if existing
        .v4_leased_at()
        .is_some_and(|at| tbs.not_before < at)
    {
        return Err(
            "a renewal must not start before its IPv4 lease time (upgrade the client)".into(),
        );
    }
    let signer = VerifyingKey::from_bytes(&existing.member_sign_pubkey)
        .map_err(|_| "existing certificate's signing key is invalid")?;
    signer
        .verify_strict(
            &renewal_signing_bytes(challenge_nonce, existing_cert_bytes, tbs),
            &Signature::from_bytes(renewal_signature),
        )
        .map_err(|_| "renewal signature is invalid".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::ENROLL_POP_CONTEXT;
    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::cert::{cert_signing_body, TAG_ADVERTISED_ROUTES_V4, TAG_DEVICE_NAME};

    const NOW: u64 = 1_800_000_000;
    /// When the fixture's tokens were issued: the lease time of their address.
    const ISSUED: u64 = NOW - 7_200;
    const NET: [u8; 16] = [0x42; 16];
    const NONCE: [u8; 32] = [0x07; 32];

    struct Fixture {
        ca: SigningKey,
        admin: SigningKey,
        node_sign: SigningKey,
        node_id: [u8; 32],
    }

    fn fixture() -> Fixture {
        Fixture {
            ca: SigningKey::from_bytes(&[1; 32]),
            admin: SigningKey::from_bytes(&[2; 32]),
            node_sign: SigningKey::from_bytes(&[3; 32]),
            node_id: [0x44; 32],
        }
    }

    impl Fixture {
        fn policy(&self) -> EnrollmentPolicy {
            EnrollmentPolicy {
                ca_pubkey: self.ca.verifying_key().to_bytes(),
                admin_pubkey: Some(self.admin.verifying_key()),
                max_ttl_secs: 86_400,
                margin_secs: 0,
            }
        }

        fn token(&self, node_ipv4: Option<([u8; 4], u8)>) -> BootstrapToken {
            let mut t = BootstrapToken {
                token_id: [9; 16],
                network_id: NET,
                node_id: self.node_id,
                node_sign_pubkey: self.node_sign.verifying_key().to_bytes(),
                node_ipv4,
                issued_at_unix: ISSUED,
                not_after_unix: NOW + 3_600,
                admin_signature: [0; 64],
            };
            t.sign(&self.admin);
            t
        }

        fn tbs(&self, tags: Vec<(u8, Vec<u8>)>) -> CertTbs {
            CertTbs {
                version: CERT_VERSION,
                member_pubkey: self.node_id,
                member_sign_pubkey: self.node_sign.verifying_key().to_bytes(),
                network_id: NET,
                not_before: NOW - 60,
                not_after: NOW - 60 + 3_600,
                tags,
            }
        }

        /// [`Self::tbs`] with the first issue time the fixture's tokens want.
        fn token_tbs(&self, mut tags: Vec<(u8, Vec<u8>)>) -> CertTbs {
            tags.push(first_issued_tag(ISSUED));
            self.tbs(tags)
        }

        /// A cert for this node signed by `ca`, valid around NOW.
        fn cert(&self, ca: &SigningKey, tags: Vec<(u8, Vec<u8>)>, not_after: u64) -> Vec<u8> {
            let mut c = Cert {
                version: 1,
                member_pubkey: self.node_id,
                member_sign_pubkey: self.node_sign.verifying_key().to_bytes(),
                network_id: NET,
                not_before: NOW - 1_000,
                not_after,
                tags,
                ca_sig: [0; 64],
            };
            c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
            let mut out = Vec::new();
            c.encode(&mut out);
            out
        }

        fn renewal(&self, cert: Vec<u8>, tbs: &CertTbs) -> EnrollmentCredential {
            let sig = self
                .node_sign
                .sign(&renewal_signing_bytes(&NONCE, &cert, tbs))
                .to_bytes();
            EnrollmentCredential::RenewalCert {
                existing_cert_bytes: cert,
                renewal_signature: sig,
            }
        }
    }

    fn pop(key: &SigningKey, tbs: &CertTbs) -> [u8; 64] {
        let mut msg = ENROLL_POP_CONTEXT.to_vec();
        msg.extend_from_slice(&NONCE);
        msg.extend_from_slice(&tbs.to_canonical_bytes());
        key.sign(&msg).to_bytes()
    }

    fn check(
        f: &Fixture,
        policy: &EnrollmentPolicy,
        tbs: &CertTbs,
        cred: &EnrollmentCredential,
    ) -> Result<(), String> {
        let pop = pop(&f.node_sign, tbs);
        authorize(
            policy,
            &EnrollmentRequest {
                csr_tbs: tbs,
                credential: cred,
                challenge_nonce: &NONCE,
                pop_signature: &pop,
            },
            NOW,
        )
    }

    fn ipv4_tag(octets: [u8; 4], prefix: u8) -> (u8, Vec<u8>) {
        let mut v = octets.to_vec();
        v.push(prefix);
        (TAG_NODE_IPV4, v)
    }

    /// An IPv4 address's lease time.
    fn lease_tag(at: u64) -> (u8, Vec<u8>) {
        (TAG_V4_LEASED_AT, at.to_be_bytes().to_vec())
    }

    fn first_issued_tag(at: u64) -> (u8, Vec<u8>) {
        (TAG_FIRST_ISSUED, at.to_be_bytes().to_vec())
    }

    fn refused(r: Result<(), String>, why: &str) {
        let err = r.expect_err("request must be refused");
        assert!(err.contains(why), "refused for {err:?}, expected {why:?}");
    }

    // --- the hole: a placeholder credential ---------------------------------

    #[test]
    fn a_placeholder_renewal_is_refused() {
        let f = fixture();
        let tbs = f.tbs(vec![ipv4_tag([10, 0, 0, 9], 24)]);
        let cred = EnrollmentCredential::RenewalCert {
            existing_cert_bytes: Vec::new(),
            renewal_signature: [0; 64],
        };
        refused(check(&f, &f.policy(), &tbs, &cred), "malformed");
    }

    // --- bootstrap tokens ---------------------------------------------------

    #[test]
    fn a_token_enrols_the_node_it_names() {
        let f = fixture();
        let token = f.token(Some(([10, 0, 0, 5], 24)));
        let tbs = f.token_tbs(vec![
            (TAG_PQ_ENCAPS_KEY, vec![0xaa; 1184]),
            ipv4_tag([10, 0, 0, 5], 24),
            lease_tag(ISSUED),
        ]);
        check(
            &f,
            &f.policy(),
            &tbs,
            &EnrollmentCredential::BootstrapToken(token),
        )
        .unwrap();
    }

    #[test]
    fn a_token_without_an_address_enrols_with_or_without_a_pq_key() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        check(&f, &f.policy(), &f.token_tbs(vec![]), &cred).unwrap();
        let tbs = f.token_tbs(vec![(TAG_PQ_ENCAPS_KEY, vec![1; 800])]);
        check(&f, &f.policy(), &tbs, &cred).unwrap();
    }

    #[test]
    fn without_an_admin_key_no_token_is_accepted() {
        let f = fixture();
        let mut policy = f.policy();
        policy.admin_pubkey = None;
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        refused(check(&f, &policy, &f.tbs(vec![]), &cred), "disabled");
    }

    #[test]
    fn a_token_signed_by_another_key_is_refused() {
        let f = fixture();
        let mut token = f.token(None);
        token.sign(&SigningKey::from_bytes(&[8; 32]));
        let cred = EnrollmentCredential::BootstrapToken(token);
        refused(check(&f, &f.policy(), &f.tbs(vec![]), &cred), "signature");
    }

    #[test]
    fn the_token_signature_covers_every_field() {
        let f = fixture();
        let base = f.token(Some(([10, 0, 0, 5], 24)));
        let edits: [fn(&mut BootstrapToken); 9] = [
            |t| t.token_id[0] ^= 1,
            |t| t.network_id[0] ^= 1,
            |t| t.node_id[0] ^= 1,
            |t| t.node_sign_pubkey[0] ^= 1,
            |t| t.node_ipv4 = Some(([10, 0, 0, 6], 24)),
            |t| t.node_ipv4 = Some(([10, 0, 0, 5], 25)),
            |t| t.node_ipv4 = None,
            |t| t.issued_at_unix += 1,
            |t| t.not_after_unix += 1,
        ];
        for edit in edits {
            let mut t = base.clone();
            edit(&mut t);
            assert_ne!(t.signing_bytes(), base.signing_bytes());
            let ok = f.admin.verifying_key().verify_strict(
                &t.signing_bytes(),
                &Signature::from_bytes(&t.admin_signature),
            );
            assert!(ok.is_err(), "an edited token must not verify");
        }
        assert!(base.signing_bytes().starts_with(BOOTSTRAP_TOKEN_CONTEXT));
    }

    #[test]
    fn an_expired_token_is_refused() {
        let f = fixture();
        let mut token = f.token(None);
        token.not_after_unix = NOW;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token.clone());
        refused(check(&f, &f.policy(), &f.tbs(vec![]), &cred), "expired");
        token.not_after_unix = NOW + 1;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token);
        check(&f, &f.policy(), &f.token_tbs(vec![]), &cred).unwrap();
    }

    #[test]
    fn a_token_is_only_for_its_node_and_network() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let mut tbs = f.tbs(vec![]);
        tbs.member_pubkey = [0x45; 32];
        refused(check(&f, &f.policy(), &tbs, &cred), "different node");
        let mut tbs = f.tbs(vec![]);
        tbs.network_id = [0x43; 16];
        refused(check(&f, &f.policy(), &tbs, &cred), "different network");
    }

    #[test]
    fn a_token_is_only_for_its_signing_key() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        // Someone else holding the token, with their own signing key: their
        // request and proof of possession are self-consistent.
        let thief = Fixture {
            node_sign: SigningKey::from_bytes(&[6; 32]),
            ..fixture()
        };
        refused(
            check(&thief, &thief.policy(), &thief.tbs(vec![]), &cred),
            "different signing key",
        );
    }

    #[test]
    fn a_token_fixes_the_address() {
        let f = fixture();
        let with = EnrollmentCredential::BootstrapToken(f.token(Some(([10, 0, 0, 5], 24))));
        let without = EnrollmentCredential::BootstrapToken(f.token(None));
        let other_ip = f.tbs(vec![ipv4_tag([10, 0, 0, 6], 24)]);
        refused(check(&f, &f.policy(), &other_ip, &with), "differs");
        let other_prefix = f.tbs(vec![ipv4_tag([10, 0, 0, 5], 16)]);
        refused(check(&f, &f.policy(), &other_prefix, &with), "differs");
        refused(check(&f, &f.policy(), &f.tbs(vec![]), &with), "missing");
        let some_ip = f.tbs(vec![ipv4_tag([10, 0, 0, 5], 24)]);
        refused(
            check(&f, &f.policy(), &some_ip, &without),
            "assigns no IPv4",
        );
    }

    /// The address's lease time is the token's issue time, given once, and
    /// only with the token's address: a renewal keeps it, and a token used
    /// again leases at the same time, so only a newer token can make a mesh
    /// peer give a reassigned address to this node.
    #[test]
    fn a_tokens_address_carries_its_lease_time() {
        let f = fixture();
        let with = EnrollmentCredential::BootstrapToken(f.token(Some(([10, 0, 0, 5], 24))));
        let without = EnrollmentCredential::BootstrapToken(f.token(None));
        let ip = ipv4_tag([10, 0, 0, 5], 24);
        check(
            &f,
            &f.policy(),
            &f.token_tbs(vec![ip.clone(), lease_tag(ISSUED)]),
            &with,
        )
        .unwrap();
        refused(
            check(&f, &f.policy(), &f.tbs(vec![ip.clone()]), &with),
            "lease time",
        );
        // Not the certificate's start either: enrolling again with the same
        // token must not lease the address anew.
        let nb = f.tbs(vec![]).not_before;
        for wrong in [ISSUED - 1, ISSUED + 1, nb, 0] {
            refused(
                check(
                    &f,
                    &f.policy(),
                    &f.tbs(vec![ip.clone(), lease_tag(wrong)]),
                    &with,
                ),
                "not the bootstrap token's issue time",
            );
        }
        let short = f.tbs(vec![ip.clone(), (TAG_V4_LEASED_AT, vec![0; 4])]);
        refused(
            check(&f, &f.policy(), &short, &with),
            "not the bootstrap token's issue time",
        );
        refused(
            check(&f, &f.policy(), &f.tbs(vec![lease_tag(ISSUED)]), &without),
            "no IPv4 address to lease",
        );
        let twice = f.tbs(vec![ip, lease_tag(ISSUED), lease_tag(ISSUED)]);
        refused(check(&f, &f.policy(), &twice, &with), "twice");
    }

    /// The first issue time ranks nodes for a contested device name: the
    /// token's issue time, exactly once, so a client cannot claim to be
    /// older than the administrator said, nor leave it out.
    #[test]
    fn a_tokens_cert_says_when_it_was_first_issued() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let nb = f.tbs(vec![]).not_before;
        for wrong in [0, ISSUED - 1, ISSUED + 1, nb, u64::MAX] {
            refused(
                check(
                    &f,
                    &f.policy(),
                    &f.tbs(vec![first_issued_tag(wrong)]),
                    &cred,
                ),
                "first issue time is not",
            );
        }
        let short = f.tbs(vec![(TAG_FIRST_ISSUED, vec![0; 4])]);
        refused(check(&f, &f.policy(), &short, &cred), "first issue time");
        refused(
            check(&f, &f.policy(), &f.tbs(vec![]), &cred),
            "missing its first issue time",
        );
        let twice = f.token_tbs(vec![first_issued_tag(ISSUED)]);
        refused(check(&f, &f.policy(), &twice, &cred), "twice");
        check(&f, &f.policy(), &f.token_tbs(vec![]), &cred).unwrap();
    }

    /// A token issued after the cert starts would lease its address past the
    /// cert's start (which peers ignore), or from the future, ahead of every
    /// token issued until then.
    #[test]
    fn a_token_issued_after_the_cert_starts_is_refused() {
        let f = fixture();
        let nb = f.tbs(vec![]).not_before;
        let mut token = f.token(None);
        token.issued_at_unix = nb + 1;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token.clone());
        refused(
            check(&f, &f.policy(), &f.tbs(vec![]), &cred),
            "issued after the certificate starts",
        );
        token.issued_at_unix = nb;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token);
        check(&f, &f.policy(), &f.tbs(vec![first_issued_tag(nb)]), &cred).unwrap();
    }

    /// The admin's clock runs ahead: the client starts the cert at the
    /// token's issue time, past the CA's window, and the error says why.
    #[test]
    fn a_token_from_a_fast_clock_says_to_check_it() {
        let f = fixture();
        let mut token = f.token(None);
        token.issued_at_unix = NOW + 1_000;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token);
        let mut tbs = f.tbs(vec![]);
        tbs.not_before = NOW + 1_000;
        tbs.not_after = NOW + 2_000;
        refused(
            check(&f, &f.policy(), &tbs, &cred),
            "issued 1000 s ahead of the CA's clock",
        );
        // Issued at the CA's own second: not ahead, so no clock hint.
        let mut now_token = f.token(None);
        now_token.issued_at_unix = NOW;
        now_token.sign(&f.admin);
        let err = check(
            &f,
            &f.policy(),
            &tbs,
            &EnrollmentCredential::BootstrapToken(now_token),
        )
        .unwrap_err();
        assert!(err.contains("start now") && !err.contains("ahead"), "{err}");
        // A window miss with a token from the past gets no clock hint.
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let err = check(&f, &f.policy(), &tbs, &cred).unwrap_err();
        assert!(err.contains("start now") && !err.contains("ahead"), "{err}");
        check(&f, &f.policy(), &f.token_tbs(vec![]), &cred).unwrap();
    }

    #[test]
    fn a_token_round_trips_and_junk_says_to_reissue() {
        let token = fixture().token(Some(([10, 0, 0, 5], 24)));
        assert_eq!(BootstrapToken::decode(&token.encode()), Ok(token.clone()));
        let err = BootstrapToken::decode(&[0; 5]).unwrap_err();
        assert!(err.contains("re-issue it"), "{err}");
        let mut long = token.encode();
        long.push(0);
        let err = BootstrapToken::decode(&long).unwrap_err();
        assert!(
            err.contains("1 bytes after the token") && err.contains("re-issue it"),
            "{err}"
        );

        let hex: String = token.encode().iter().map(|b| format!("{b:02x}")).collect();
        for text in [
            hex.clone(),
            format!("token={hex}"),
            format!("  token={hex}\n"),
        ] {
            assert_eq!(
                BootstrapToken::from_hex(&text).as_ref(),
                Ok(&token),
                "{text:?}"
            );
        }
        let signed = format!("+{}", &hex[1..]);
        for bad in [&hex[1..], "token=zz", "\u{e9}\u{e9}", "+f", &signed] {
            assert!(
                BootstrapToken::from_hex(bad)
                    .unwrap_err()
                    .contains("not hex"),
                "{bad:?}"
            );
        }
        assert!(BootstrapToken::from_hex("0000")
            .unwrap_err()
            .contains("re-issue it"));
    }

    #[test]
    fn a_token_cannot_add_routes_unknown_tags_or_duplicates() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(Some(([10, 0, 0, 5], 24))));
        let ip = ipv4_tag([10, 0, 0, 5], 24);
        let routes = f.tbs(vec![
            ip.clone(),
            (TAG_ADVERTISED_ROUTES_V4, vec![1, 0, 0, 0, 0, 0]),
        ]);
        refused(check(&f, &f.policy(), &routes, &cred), "not allowed");
        let unknown = f.tbs(vec![ip.clone(), (99, vec![])]);
        refused(check(&f, &f.policy(), &unknown, &cred), "not allowed");
        let two_ips = f.tbs(vec![ip.clone(), ip.clone()]);
        refused(check(&f, &f.policy(), &two_ips, &cred), "twice");
        let two_pq = f.tbs(vec![
            ip,
            (TAG_PQ_ENCAPS_KEY, vec![1; 800]),
            (TAG_PQ_ENCAPS_KEY, vec![2; 800]),
        ]);
        refused(check(&f, &f.policy(), &two_pq, &cred), "twice");
    }

    // --- renewals -----------------------------------------------------------

    #[test]
    fn a_valid_cert_renews_with_the_same_tags() {
        let f = fixture();
        let tags = vec![
            ipv4_tag([10, 0, 0, 5], 24),
            (TAG_ADVERTISED_ROUTES_V4, vec![0]),
        ];
        let cert = f.cert(&f.ca, tags.clone(), NOW + 1_000);
        let tbs = f.tbs(tags);
        check(&f, &f.policy(), &tbs, &f.renewal(cert, &tbs)).unwrap();
    }

    #[test]
    fn renewal_preserves_device_name_and_first_issued_and_rejects_tampering() {
        let f = fixture();
        let first_issued = NOW - 10_000;
        let orig_tags = vec![
            ipv4_tag([10, 0, 0, 5], 24),
            (TAG_DEVICE_NAME, b"edge-gw".to_vec()),
            (TAG_FIRST_ISSUED, first_issued.to_be_bytes().to_vec()),
        ];
        let cert = f.cert(&f.ca, orig_tags.clone(), NOW + 1_000);

        // Verbatim preservation succeeds.
        let valid_tbs = f.tbs(orig_tags);
        check(
            &f,
            &f.policy(),
            &valid_tbs,
            &f.renewal(cert.clone(), &valid_tbs),
        )
        .unwrap();

        // Stripping or altering either tag is rejected.
        let tampered_tag_sets = [
            // Strip TAG_DEVICE_NAME
            vec![
                ipv4_tag([10, 0, 0, 5], 24),
                (TAG_FIRST_ISSUED, first_issued.to_be_bytes().to_vec()),
            ],
            // Strip TAG_FIRST_ISSUED
            vec![
                ipv4_tag([10, 0, 0, 5], 24),
                (TAG_DEVICE_NAME, b"edge-gw".to_vec()),
            ],
            // Strip both
            vec![ipv4_tag([10, 0, 0, 5], 24)],
            // Alter TAG_DEVICE_NAME value
            vec![
                ipv4_tag([10, 0, 0, 5], 24),
                (TAG_DEVICE_NAME, b"other-gw".to_vec()),
                (TAG_FIRST_ISSUED, first_issued.to_be_bytes().to_vec()),
            ],
            // Alter TAG_DEVICE_NAME casing
            vec![
                ipv4_tag([10, 0, 0, 5], 24),
                (TAG_DEVICE_NAME, b"Edge-GW".to_vec()),
                (TAG_FIRST_ISSUED, first_issued.to_be_bytes().to_vec()),
            ],
            // Alter TAG_FIRST_ISSUED timestamp
            vec![
                ipv4_tag([10, 0, 0, 5], 24),
                (TAG_DEVICE_NAME, b"edge-gw".to_vec()),
                (TAG_FIRST_ISSUED, (first_issued + 1).to_be_bytes().to_vec()),
            ],
        ];

        for tampered in tampered_tag_sets {
            let tbs = f.tbs(tampered);
            refused(
                check(&f, &f.policy(), &tbs, &f.renewal(cert.clone(), &tbs)),
                "keep",
            );
        }
    }

    #[test]
    fn a_renewal_cannot_change_the_tags() {
        let f = fixture();
        let cert = f.cert(&f.ca, vec![ipv4_tag([10, 0, 0, 5], 24)], NOW + 1_000);
        for tags in [
            vec![ipv4_tag([10, 0, 0, 6], 24)],
            vec![],
            vec![
                ipv4_tag([10, 0, 0, 5], 24),
                (TAG_ADVERTISED_ROUTES_V4, vec![0]),
            ],
        ] {
            let tbs = f.tbs(tags);
            refused(
                check(&f, &f.policy(), &tbs, &f.renewal(cert.clone(), &tbs)),
                "keep",
            );
        }
    }

    /// A renewal keeps the lease time it was issued with, however much later
    /// it starts, and cannot refresh it (or drop it).
    #[test]
    fn a_renewal_keeps_the_original_lease_time() {
        let f = fixture();
        let leased = vec![ipv4_tag([10, 0, 0, 5], 24), lease_tag(NOW - 5_000)];
        let cert = f.cert(&f.ca, leased.clone(), NOW + 1_000);
        let tbs = f.tbs(leased);
        check(&f, &f.policy(), &tbs, &f.renewal(cert.clone(), &tbs)).unwrap();
        let nb = tbs.not_before;
        for tags in [
            vec![ipv4_tag([10, 0, 0, 5], 24), lease_tag(nb)],
            vec![ipv4_tag([10, 0, 0, 5], 24)],
        ] {
            let tbs = f.tbs(tags);
            refused(
                check(&f, &f.policy(), &tbs, &f.renewal(cert.clone(), &tbs)),
                "keep",
            );
        }
    }

    /// A renewal of a cert leased at `at` may not start before `at`: peers
    /// would ignore its lease (an older client starts it a minute back).
    #[test]
    fn a_renewal_does_not_start_before_its_lease() {
        let f = fixture();
        let nb = f.tbs(vec![]).not_before;
        for (at, ok) in [(nb, true), (nb + 1, false)] {
            let leased = vec![ipv4_tag([10, 0, 0, 5], 24), lease_tag(at)];
            let cert = f.cert(&f.ca, leased.clone(), NOW + 1_000);
            let tbs = f.tbs(leased);
            let r = check(&f, &f.policy(), &tbs, &f.renewal(cert, &tbs));
            if ok {
                r.unwrap();
            } else {
                refused(r, "before its IPv4 lease time");
            }
        }
    }

    #[test]
    fn a_cert_from_another_ca_does_not_renew() {
        let f = fixture();
        let cert = f.cert(&SigningKey::from_bytes(&[5; 32]), vec![], NOW + 1_000);
        let tbs = f.tbs(vec![]);
        refused(
            check(&f, &f.policy(), &tbs, &f.renewal(cert, &tbs)),
            "BadSig",
        );
    }

    #[test]
    fn an_expired_cert_does_not_renew() {
        let f = fixture();
        let tbs = f.tbs(vec![]);
        let stale = f.cert(&f.ca, vec![], NOW - CLOCK_SKEW_SECS);
        refused(
            check(&f, &f.policy(), &tbs, &f.renewal(stale, &tbs)),
            "Expired",
        );
        let just_in_skew = f.cert(&f.ca, vec![], NOW - CLOCK_SKEW_SECS + 1);
        check(&f, &f.policy(), &tbs, &f.renewal(just_in_skew, &tbs)).unwrap();
    }

    #[test]
    fn a_cert_renews_only_its_own_node_network_and_key() {
        let f = fixture();
        let cert = f.cert(&f.ca, vec![], NOW + 1_000);
        let mut tbs = f.tbs(vec![]);
        tbs.member_pubkey = [0x45; 32];
        refused(
            check(&f, &f.policy(), &tbs, &f.renewal(cert.clone(), &tbs)),
            "WrongMember",
        );
        let mut tbs = f.tbs(vec![]);
        tbs.network_id = [0x43; 16];
        refused(
            check(&f, &f.policy(), &tbs, &f.renewal(cert.clone(), &tbs)),
            "WrongNetwork",
        );

        // A different signing key: the PoP and renewal signature are made with it.
        let other = Fixture {
            node_sign: SigningKey::from_bytes(&[6; 32]),
            ..fixture()
        };
        let tbs = other.tbs(vec![]);
        refused(
            check(&other, &other.policy(), &tbs, &other.renewal(cert, &tbs)),
            "signing key differs",
        );
    }

    #[test]
    fn the_renewal_signature_must_cover_this_request() {
        let f = fixture();
        let cert = f.cert(&f.ca, vec![], NOW + 1_000);
        let tbs = f.tbs(vec![]);
        let mut other = tbs.clone();
        other.not_after -= 1;
        // Signed over a different request.
        let cred = f.renewal(cert.clone(), &other);
        refused(check(&f, &f.policy(), &tbs, &cred), "renewal signature");
        // Not signed at all.
        let cred = EnrollmentCredential::RenewalCert {
            existing_cert_bytes: cert,
            renewal_signature: [0; 64],
        };
        refused(check(&f, &f.policy(), &tbs, &cred), "renewal signature");
    }

    #[test]
    fn the_renewal_message_binds_nonce_cert_and_request() {
        let f = fixture();
        let tbs = f.tbs(vec![]);
        let base = renewal_signing_bytes(&NONCE, b"cert", &tbs);
        assert!(base.starts_with(RENEWAL_CONTEXT));
        assert_ne!(base, renewal_signing_bytes(&[8; 32], b"cert", &tbs));
        assert_ne!(base, renewal_signing_bytes(&NONCE, b"cerT", &tbs));
        let mut other = tbs.clone();
        other.not_after += 1;
        assert_ne!(base, renewal_signing_bytes(&NONCE, b"cert", &other));
        // The cert's length is part of the message, so bytes cannot slide
        // from the cert into the request.
        assert_eq!(
            &base[RENEWAL_CONTEXT.len() + 32..][..4],
            &4u32.to_be_bytes()
        );
    }

    // --- every request ------------------------------------------------------

    #[test]
    fn the_validity_window_starts_now_and_is_capped() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let with = |nb: u64, na: u64| {
            let mut t = f.token_tbs(vec![]);
            t.not_before = nb;
            t.not_after = na;
            t
        };
        check(&f, &f.policy(), &with(NOW, NOW + 86_400), &cred).unwrap();
        refused(
            check(&f, &f.policy(), &with(NOW, NOW + 86_401), &cred),
            "maximum",
        );
        refused(check(&f, &f.policy(), &with(NOW, NOW), &cred), "empty");
        refused(check(&f, &f.policy(), &with(NOW + 10, NOW), &cred), "empty");
        check(
            &f,
            &f.policy(),
            &with(NOW - CLOCK_SKEW_SECS, NOW + 10),
            &cred,
        )
        .unwrap();
        check(
            &f,
            &f.policy(),
            &with(NOW + CLOCK_SKEW_SECS, NOW + 400),
            &cred,
        )
        .unwrap();
        refused(
            check(
                &f,
                &f.policy(),
                &with(NOW - CLOCK_SKEW_SECS - 1, NOW + 10),
                &cred,
            ),
            "start now",
        );
        refused(
            check(
                &f,
                &f.policy(),
                &with(NOW + CLOCK_SKEW_SECS + 1, NOW + 400),
                &cred,
            ),
            "start now",
        );
    }

    #[test]
    fn a_request_needs_the_signing_keys_proof_and_version_1() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let tbs = f.tbs(vec![]);
        let bad_pop = pop(&SigningKey::from_bytes(&[7; 32]), &tbs);
        let r = authorize(
            &f.policy(),
            &EnrollmentRequest {
                csr_tbs: &tbs,
                credential: &cred,
                challenge_nonce: &NONCE,
                pop_signature: &bad_pop,
            },
            NOW,
        );
        refused(r, "PoP");
        let mut v2 = tbs;
        v2.version = 2;
        refused(check(&f, &f.policy(), &v2, &cred), "version");
    }

    #[test]
    fn the_coordinator_margin_tightens_every_time_check() {
        let f = fixture();
        let strict = EnrollmentPolicy {
            margin_secs: COORDINATOR_MARGIN_SECS,
            ..f.policy()
        };
        let edge = CLOCK_SKEW_SECS - COORDINATOR_MARGIN_SECS;

        // not_before: inside the margin for both, past it only for a signer.
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let mut tbs = f.token_tbs(vec![]);
        tbs.not_before = NOW - edge;
        tbs.not_after = NOW + 10;
        check(&f, &strict, &tbs, &cred).unwrap();
        tbs.not_before = NOW - edge - 1;
        refused(check(&f, &strict, &tbs, &cred), "start now");
        check(&f, &f.policy(), &tbs, &cred).unwrap();

        // A token that a signer still accepts, but that expires within the margin.
        let mut token = f.token(None);
        token.not_after_unix = NOW + COORDINATOR_MARGIN_SECS;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token.clone());
        refused(check(&f, &strict, &f.token_tbs(vec![]), &cred), "expired");
        check(&f, &f.policy(), &f.token_tbs(vec![]), &cred).unwrap();
        token.not_after_unix += 1;
        token.sign(&f.admin);
        let cred = EnrollmentCredential::BootstrapToken(token);
        check(&f, &strict, &f.token_tbs(vec![]), &cred).unwrap();

        // A cert that a signer still renews, but that expires within the margin.
        let tbs = f.tbs(vec![]);
        let cert = f.cert(
            &f.ca,
            vec![],
            NOW - CLOCK_SKEW_SECS + COORDINATOR_MARGIN_SECS,
        );
        refused(
            check(&f, &strict, &tbs, &f.renewal(cert.clone(), &tbs)),
            "too soon",
        );
        check(&f, &f.policy(), &tbs, &f.renewal(cert, &tbs)).unwrap();
        let cert = f.cert(
            &f.ca,
            vec![],
            NOW - CLOCK_SKEW_SECS + COORDINATOR_MARGIN_SECS + 1,
        );
        check(&f, &strict, &tbs, &f.renewal(cert, &tbs)).unwrap();
    }

    #[test]
    fn an_oversized_request_is_refused_before_it_is_encoded() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        let many = f.tbs(vec![(99, vec![]); MAX_TAGS + 1]);
        refused(check_size(&many).map(|_| ()), "more than");
        let long = f.tbs(vec![(TAG_PQ_ENCAPS_KEY, vec![0; MAX_TAG_LEN + 1])]);
        refused(check_size(&long), "longer than");
        // Past what the encoding can hold: refused, not a panic.
        let huge = f.tbs(vec![(TAG_PQ_ENCAPS_KEY, vec![0; 70_000])]);
        let pop = [0u8; 64];
        let r = authorize(
            &f.policy(),
            &EnrollmentRequest {
                csr_tbs: &huge,
                credential: &cred,
                challenge_nonce: &NONCE,
                pop_signature: &pop,
            },
            NOW,
        );
        refused(r, "longer than");
        check_size(&f.tbs(vec![(TAG_PQ_ENCAPS_KEY, vec![0; MAX_TAG_LEN])])).unwrap();
        check_size(&f.tbs(vec![(99, vec![]); MAX_TAGS])).unwrap();
    }

    #[test]
    fn a_token_enrolment_takes_only_an_ml_kem_sized_pq_key() {
        let f = fixture();
        let cred = EnrollmentCredential::BootstrapToken(f.token(None));
        for len in PQ_KEY_LENS {
            check(
                &f,
                &f.policy(),
                &f.token_tbs(vec![(TAG_PQ_ENCAPS_KEY, vec![7; len])]),
                &cred,
            )
            .unwrap();
        }
        for len in [0, 32, 799, 801, 1183, 1185, 1569, MAX_TAG_LEN] {
            refused(
                check(
                    &f,
                    &f.policy(),
                    &f.tbs(vec![(TAG_PQ_ENCAPS_KEY, vec![7; len])]),
                    &cred,
                ),
                "not an ML-KEM",
            );
        }
    }

    #[test]
    fn pq_key_lens_match_the_kem_yipd_uses() {
        assert_eq!(
            PQ_KEY_LENS,
            [
                yip_crypto::MLKEM512_ENCAPS_KEY_LEN,
                yip_crypto::MLKEM768_ENCAPS_KEY_LEN,
                yip_crypto::MLKEM1024_ENCAPS_KEY_LEN,
            ]
        );
    }

    #[test]
    fn now_unix_reads_the_clock() {
        let a = now_unix();
        assert!(a > 1_700_000_000);
        assert!(now_unix() >= a);
    }
}
