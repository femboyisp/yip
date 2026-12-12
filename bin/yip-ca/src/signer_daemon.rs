use std::collections::BTreeMap;
use std::sync::Mutex;

use frost_ed25519 as frost;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::policy::{
    authorize, check_size, now_unix, policy_signing_bytes, EnrollmentPolicy, EnrollmentRequest,
    CLOCK_SKEW_SECS, POLICY_LIFETIME_SECS,
};
use crate::rpc::{
    NonceSlotId, QuorumRpcMessage, SignCertRequestPayload, SignCertResponsePayload,
    SignPolicyRequestPayload,
};

/// Policy rules enforced independently by each signer before computing partial signatures.
#[derive(Clone, Debug)]
pub struct SignerPolicy {
    pub max_ttl_secs: u64,
    pub admin_provisioning_pubkey: Option<ed25519_dalek::VerifyingKey>,
    pub ipv4_network_mask: Option<(u32, u32)>,
}

impl SignerPolicy {
    /// The enrollment rules for a CA whose group public key is `ca_pubkey`.
    pub fn enrollment_policy(&self, ca_pubkey: [u8; 32]) -> EnrollmentPolicy {
        EnrollmentPolicy {
            ca_pubkey,
            admin_pubkey: self.admin_provisioning_pubkey,
            max_ttl_secs: self.max_ttl_secs,
            margin_secs: 0,
        }
    }
}

/// The group public key of `pubkey_package`, as certificates are verified against.
pub fn group_pubkey(pubkey_package: &frost::keys::PublicKeyPackage) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(bytes) = pubkey_package.verifying_key().serialize() {
        if bytes.len() == 32 {
            out.copy_from_slice(&bytes);
        }
    }
    out
}

impl Default for SignerPolicy {
    fn default() -> Self {
        Self {
            max_ttl_secs: 7 * 86_400, // 7 days max TTL
            admin_provisioning_pubkey: None,
            ipv4_network_mask: None,
        }
    }
}

/// Ephemeral, in-memory vault for single-use FROST signing nonces.
/// Bound to a CSPRNG-generated `boot_epoch_id` to guarantee rollback immunity.
pub struct EphemeralNonceVault {
    boot_epoch_id: u128,
    next_gen_idx: u64,
    active_nonces: BTreeMap<NonceSlotId, frost::round1::SigningNonces>,
}

impl EphemeralNonceVault {
    /// Creates a fresh vault instance with a unique 128-bit boot epoch ID.
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        Self {
            boot_epoch_id: u128::from_le_bytes(bytes),
            next_gen_idx: 1,
            active_nonces: BTreeMap::new(),
        }
    }

    /// The 128-bit boot epoch identifier for this vault instance.
    pub fn boot_epoch_id(&self) -> u128 {
        self.boot_epoch_id
    }

    /// Generates `count` fresh nonces and returns public commitments for the Coordinator.
    pub fn preprocess_batch(
        &mut self,
        signing_share: &frost::keys::SigningShare,
        count: usize,
    ) -> Vec<(NonceSlotId, frost::round1::SigningCommitments)> {
        let mut out = Vec::with_capacity(count);
        let mut rng = OsRng;
        for _ in 0..count {
            let seq = self.next_gen_idx;
            self.next_gen_idx = self
                .next_gen_idx
                .checked_add(1)
                .expect("nonce counter overflow");
            let (nonces, commitments) = frost::round1::commit(signing_share, &mut rng);
            let slot = NonceSlotId {
                boot_epoch_id: self.boot_epoch_id,
                sequence_idx: seq,
            };
            self.active_nonces.insert(slot, nonces);
            out.push((slot, commitments));
        }
        out
    }

    /// Atomically removes and returns the secret SigningNonces for `slot`.
    /// Enforces the single-use invariant: once taken, subsequent calls return None.
    pub fn take_once(&mut self, slot: &NonceSlotId) -> Option<frost::round1::SigningNonces> {
        if slot.boot_epoch_id != self.boot_epoch_id {
            return None;
        }
        self.active_nonces.remove(slot)
    }

    /// Count of active unconsumed nonces.
    pub fn len(&self) -> usize {
        self.active_nonces.len()
    }

    /// Checks if the vault is empty.
    pub fn is_empty(&self) -> bool {
        self.active_nonces.is_empty()
    }
}

impl Default for EphemeralNonceVault {
    fn default() -> Self {
        Self::new()
    }
}

/// Signer daemon state holding the KeyPackage share and policy.
pub struct SignerState {
    pub key_package: frost::keys::KeyPackage,
    pub pubkey_package: frost::keys::PublicKeyPackage,
    pub policy: SignerPolicy,
    pub vault: Mutex<EphemeralNonceVault>,
}

impl SignerState {
    pub fn new(
        key_package: frost::keys::KeyPackage,
        pubkey_package: frost::keys::PublicKeyPackage,
        policy: SignerPolicy,
    ) -> Self {
        Self {
            key_package,
            pubkey_package,
            policy,
            vault: Mutex::new(EphemeralNonceVault::new()),
        }
    }

    /// Handles a sign request from the Coordinator: validates payload and policy,
    /// atomically consumes the nonce, generates a replenishment commitment, and emits the share.
    pub fn handle_sign_request(&self, req: &SignCertRequestPayload) -> QuorumRpcMessage {
        if let Err(reason) = self.check_request(req) {
            return self.refuse_slot(req.session_id, &req.slot_id, reason);
        }
        self.sign_with_slot(req.session_id, &req.slot_id, &req.signing_package)
    }

    /// Handles a policy-signing request from the Coordinator (#433): verifies
    /// that `max_ttl_secs` matches this signer's own policy, `valid_until_unix`
    /// is bounded, and the signing package matches `policy_signing_bytes`.
    pub fn handle_sign_policy_request(&self, req: &SignPolicyRequestPayload) -> QuorumRpcMessage {
        if let Err(reason) = self.check_policy_request(req, now_unix()) {
            return self.refuse_slot(req.session_id, &req.slot_id, reason);
        }
        self.sign_with_slot(req.session_id, &req.slot_id, &req.signing_package)
    }

    fn check_policy_request(&self, req: &SignPolicyRequestPayload, now: u64) -> Result<(), String> {
        if req.max_ttl_secs != self.policy.max_ttl_secs {
            return Err(format!(
                "policy max_ttl_secs {} does not match signer policy {}",
                req.max_ttl_secs, self.policy.max_ttl_secs
            ));
        }
        let max_valid_until = now
            .saturating_add(POLICY_LIFETIME_SECS)
            .saturating_add(CLOCK_SKEW_SECS);
        if req.valid_until_unix <= now || req.valid_until_unix > max_valid_until {
            return Err("policy valid_until_unix out of range".into());
        }
        let expected = policy_signing_bytes(req.max_ttl_secs, req.valid_until_unix);
        if req.signing_package.message() != expected.as_slice() {
            return Err("SigningPackage payload mismatch with policy statement".into());
        }
        Ok(())
    }

    fn sign_with_slot(
        &self,
        session_id: u128,
        slot_id: &NonceSlotId,
        signing_package: &frost::SigningPackage,
    ) -> QuorumRpcMessage {
        let signer_id = *self.key_package.identifier();
        // Atomically consume the one-time nonce under mutex lock and generate 1 replenishment
        let (nonces, replenish) = {
            let mut vault = match self.vault.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let Some(n) = vault.take_once(slot_id) else {
                return QuorumRpcMessage::SignCertReject {
                    session_id,
                    signer_id,
                    reason: "NonceSlotId not found, already consumed, or stale boot epoch".into(),
                    replenish_commitment: None,
                };
            };
            let rep = vault
                .preprocess_batch(self.key_package.signing_share(), 1)
                .pop();
            (n, rep)
        };

        // Compute FROST Round 2 partial signature; nonces auto-zeroized on drop
        match frost::round2::sign(signing_package, &nonces, &self.key_package) {
            Ok(signature_share) => {
                QuorumRpcMessage::SignCertResponse(Box::new(SignCertResponsePayload {
                    session_id,
                    signer_id,
                    signature_share,
                    replenish_commitment: replenish,
                }))
            }
            Err(e) => QuorumRpcMessage::SignCertReject {
                session_id,
                signer_id,
                reason: format!("FROST round2 sign error: {e}"),
                replenish_commitment: replenish.map(Box::new),
            },
        }
    }

    /// Everything checked before a nonce is spent: size, that the signing
    /// package is this cert's canonical bytes, and (independently of the
    /// coordinator) that the request may be signed at all.
    fn check_request(&self, req: &SignCertRequestPayload) -> Result<(), String> {
        check_size(&req.cert_tbs)?;
        if req.signing_package.message() != req.cert_tbs.to_canonical_bytes().as_slice() {
            return Err("SigningPackage payload mismatch with CertTbs".into());
        }
        let policy = self
            .policy
            .enrollment_policy(group_pubkey(&self.pubkey_package));
        let request = EnrollmentRequest {
            csr_tbs: &req.cert_tbs,
            credential: &req.credential,
            challenge_nonce: &req.challenge_nonce,
            pop_signature: &req.pop_signature,
        };
        authorize(&policy, &request, now_unix())
    }

    /// Refuses a signing request: discards the nonce it named, unused, and offers one
    /// fresh commitment in its place. Only a nonce actually discarded is
    /// replaced, so a coordinator cannot grow the vault with bogus slots.
    fn refuse_slot(
        &self,
        session_id: u128,
        slot_id: &NonceSlotId,
        reason: String,
    ) -> QuorumRpcMessage {
        let replenish_commitment = {
            let mut vault = match self.vault.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            vault.take_once(slot_id).and_then(|_| {
                vault
                    .preprocess_batch(self.key_package.signing_share(), 1)
                    .pop()
                    .map(Box::new)
            })
        };
        QuorumRpcMessage::SignCertReject {
            session_id,
            signer_id: *self.key_package.identifier(),
            reason,
            replenish_commitment,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threshold::dealer_generate;

    #[test]
    fn check_policy_request_validates_ttl_window_and_message() {
        let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
        let kp = key_packages.values().next().unwrap().clone();
        let policy = SignerPolicy {
            max_ttl_secs: 3_600,
            ..SignerPolicy::default()
        };
        let signer = SignerState::new(kp, pubkey_package, policy);
        let now = 10_000;
        let max_valid = now + POLICY_LIFETIME_SECS + CLOCK_SKEW_SECS;

        let mk_req = |ttl: u64, valid_until: u64, msg: Vec<u8>| {
            let pkg = frost::SigningPackage::new(BTreeMap::new(), &msg);
            SignPolicyRequestPayload {
                session_id: 1,
                slot_id: NonceSlotId {
                    boot_epoch_id: 1,
                    sequence_idx: 1,
                },
                signing_package: pkg,
                max_ttl_secs: ttl,
                valid_until_unix: valid_until,
            }
        };

        // Valid at exact upper bound.
        let ok_req = mk_req(3_600, max_valid, policy_signing_bytes(3_600, max_valid));
        assert!(signer.check_policy_request(&ok_req, now).is_ok());

        // Exceeds upper bound by 1 s.
        let too_long = mk_req(
            3_600,
            max_valid + 1,
            policy_signing_bytes(3_600, max_valid + 1),
        );
        assert!(signer.check_policy_request(&too_long, now).is_err());

        // Already expired (`valid_until == now`).
        let expired = mk_req(3_600, now, policy_signing_bytes(3_600, now));
        assert!(signer.check_policy_request(&expired, now).is_err());

        // Wrong max_ttl_secs.
        let wrong_ttl = mk_req(60, max_valid, policy_signing_bytes(60, max_valid));
        assert!(signer.check_policy_request(&wrong_ttl, now).is_err());

        // Message does not match policy_signing_bytes.
        let wrong_msg = mk_req(3_600, max_valid, b"not-a-policy".to_vec());
        assert!(signer.check_policy_request(&wrong_msg, now).is_err());

        // handle_sign_policy_request must refuse invalid requests, consume the slot,
        // and return a replenishment commitment (kills deleting check_policy_request guard).
        let (slot_id, _comm) = signer
            .vault
            .lock()
            .unwrap()
            .preprocess_batch(signer.key_package.signing_share(), 1)
            .pop()
            .unwrap();
        let bad_valid = now_unix() + POLICY_LIFETIME_SECS;
        let bad_pkg =
            frost::SigningPackage::new(BTreeMap::new(), &policy_signing_bytes(60, bad_valid));
        let bad_req = SignPolicyRequestPayload {
            session_id: 7,
            slot_id,
            signing_package: bad_pkg,
            max_ttl_secs: 60,
            valid_until_unix: bad_valid,
        };
        match signer.handle_sign_policy_request(&bad_req) {
            QuorumRpcMessage::SignCertReject {
                session_id,
                reason,
                replenish_commitment,
                ..
            } => {
                assert_eq!(session_id, 7);
                assert!(reason.contains("does not match signer policy"), "{reason}");
                assert!(replenish_commitment.is_some());
            }
            other => panic!("expected SignCertReject, got {other:?}"),
        }
        assert!(signer.vault.lock().unwrap().take_once(&slot_id).is_none());
    }
}
