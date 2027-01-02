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
    /// Run with the nonce vault unlocked when its memory cannot be locked
    /// (`--allow-unlocked-memory`), instead of refusing to start.
    pub allow_unlocked_memory: bool,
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
            allow_unlocked_memory: false,
        }
    }
}

/// Most nonces a vault holds at once. A signer publishes 16 and replaces
/// each one it spends, so it never holds more than that; the rest is
/// headroom. Small enough (a few pages) to fit a default `RLIMIT_MEMLOCK`.
pub const VAULT_CAPACITY: usize = 32;

/// Why a vault could not be created or filled.
#[derive(Debug)]
pub enum VaultError {
    /// Its memory could not be mapped, or locked when locking is required.
    Memory(crate::locked_mem::LockError),
    /// Every slot already holds a nonce.
    Full,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::Memory(e) => e.fmt(f),
            VaultError::Full => write!(f, "the nonce vault is full ({VAULT_CAPACITY} nonces)"),
        }
    }
}

impl std::error::Error for VaultError {}

/// Ephemeral, in-memory vault for single-use FROST signing nonces.
/// Bound to a CSPRNG-generated `boot_epoch_id`, so a nonce slot named under
/// another run of the signer is refused.
///
/// The secret nonces live in a `LockedSlab` (`crate::locked_mem`):
/// their own pages, locked into RAM, left out of core dumps, and zeroed as
/// each nonce is taken and when the vault is dropped. Only slot indices are
/// kept in ordinary heap memory.
pub struct EphemeralNonceVault {
    boot_epoch_id: u128,
    next_gen_idx: u64,
    slots: BTreeMap<NonceSlotId, usize>,
    nonces: crate::locked_mem::LockedSlab<frost::round1::SigningNonces>,
}

impl EphemeralNonceVault {
    /// Creates a vault with a fresh 128-bit boot epoch ID, its nonce memory
    /// locked. Fails closed if the memory cannot be locked, unless
    /// `allow_unlocked_memory`, in which case it warns and goes on unlocked.
    pub fn new(allow_unlocked_memory: bool) -> Result<Self, VaultError> {
        Self::with_lock(allow_unlocked_memory, crate::locked_mem::os_lock)
    }

    pub(crate) fn with_lock(
        allow_unlocked_memory: bool,
        lock: crate::locked_mem::LockFn,
    ) -> Result<Self, VaultError> {
        let nonces =
            crate::locked_mem::LockedSlab::new(VAULT_CAPACITY, allow_unlocked_memory, lock)
                .map_err(VaultError::Memory)?;
        if let Some(reason) = nonces.unlock_reason() {
            eprintln!(
                "yip-ca: WARNING: the nonce vault's {} bytes are not locked in memory ({reason}): \
                 nonces may be swapped out or written to a core dump (`--allow-unlocked-memory true`). \
                 Raise RLIMIT_MEMLOCK or grant CAP_IPC_LOCK to lock them.",
                nonces.mapped_len()
            );
        }
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        Ok(Self {
            boot_epoch_id: u128::from_le_bytes(bytes),
            next_gen_idx: 1,
            slots: BTreeMap::new(),
            nonces,
        })
    }

    /// Whether the nonce memory is locked and kept out of core dumps.
    pub fn is_locked(&self) -> bool {
        self.nonces.is_locked()
    }

    /// The 128-bit boot epoch identifier for this vault instance.
    pub fn boot_epoch_id(&self) -> u128 {
        self.boot_epoch_id
    }

    /// Generates `count` fresh nonces and returns public commitments for the
    /// Coordinator. Fails, keeping the nonces made so far, once the vault is
    /// full.
    pub fn preprocess_batch(
        &mut self,
        signing_share: &frost::keys::SigningShare,
        count: usize,
    ) -> Result<Vec<(NonceSlotId, frost::round1::SigningCommitments)>, VaultError> {
        let mut out = Vec::with_capacity(count);
        let mut rng = OsRng;
        for _ in 0..count {
            if self.slots.len() >= VAULT_CAPACITY {
                return Err(VaultError::Full);
            }
            let seq = self.next_gen_idx;
            #[expect(
                clippy::expect_used,
                reason = "u64 nonce counter cannot overflow in process lifetime"
            )]
            let next = self
                .next_gen_idx
                .checked_add(1)
                .expect("nonce counter overflow");
            self.next_gen_idx = next;
            let (nonces, commitments) = frost::round1::commit(signing_share, &mut rng);
            let slot = NonceSlotId {
                boot_epoch_id: self.boot_epoch_id,
                sequence_idx: seq,
            };
            // Dropping a nonce handed back zeroizes it (ZeroizeOnDrop).
            let idx = self.nonces.insert(nonces).map_err(|_| VaultError::Full)?;
            self.slots.insert(slot, idx);
            out.push((slot, commitments));
        }
        Ok(out)
    }

    /// Atomically removes and returns the secret SigningNonces for `slot`,
    /// zeroing the memory it was kept in.
    /// Enforces the single-use invariant: once taken, subsequent calls return None.
    pub fn take_once(&mut self, slot: &NonceSlotId) -> Option<frost::round1::SigningNonces> {
        if slot.boot_epoch_id != self.boot_epoch_id {
            return None;
        }
        let idx = self.slots.remove(slot)?;
        self.nonces.take(idx)
    }

    /// Count of active unconsumed nonces.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Checks if the vault is empty.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Atomically removes and zeroes every unspent nonce and rotates to a fresh
    /// CSPRNG `boot_epoch_id`, preventing any pre-refresh commitment from being
    /// spent after a proactive share refresh (#493).
    pub fn clear_and_rotate_epoch(&mut self) {
        self.slots.clear();
        self.nonces.wipe_all();
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        self.boot_epoch_id = u128::from_le_bytes(bytes);
        self.next_gen_idx = 1;
    }
}

/// Signer daemon state holding the KeyPackage share and policy.
pub struct SignerState {
    pub key_package: frost::keys::KeyPackage,
    pub pubkey_package: frost::keys::PublicKeyPackage,
    pub policy: SignerPolicy,
    pub vault: Mutex<EphemeralNonceVault>,
    /// Current proactive share-refresh epoch (#493). Requests carrying a
    /// different epoch are refused before touching any nonce slot.
    pub refresh_epoch: u64,
}

impl SignerState {
    /// A signer with an empty nonce vault, locked as `policy` requires
    /// (see [`EphemeralNonceVault::new`]).
    pub fn new(
        key_package: frost::keys::KeyPackage,
        pubkey_package: frost::keys::PublicKeyPackage,
        policy: SignerPolicy,
    ) -> Result<Self, VaultError> {
        let vault = EphemeralNonceVault::new(policy.allow_unlocked_memory)?;
        Ok(Self {
            key_package,
            pubkey_package,
            policy,
            vault: Mutex::new(vault),
            refresh_epoch: 0,
        })
    }

    /// Installs a proactively refreshed key share for `new_epoch`, draining
    /// and zeroing all pre-refresh nonces before accepting post-refresh signing
    /// requests (#493). Fails closed if the epoch does not advance by 1, the
    /// group verifying key changes, or the threshold changes (CVE-2025-58359).
    pub fn apply_refresh_epoch(
        &mut self,
        new_epoch: u64,
        new_key_package: frost::keys::KeyPackage,
        new_pubkey_package: frost::keys::PublicKeyPackage,
    ) -> Result<(), &'static str> {
        if Some(new_epoch) != self.refresh_epoch.checked_add(1) {
            return Err("refresh_epoch must advance monotonically by 1");
        }
        let expected_group = self.pubkey_package.verifying_key();
        if new_pubkey_package.verifying_key() != expected_group {
            return Err("refreshed public key package changed group verifying key");
        }
        if new_key_package.verifying_key() != expected_group {
            return Err("refreshed key package changed group verifying key");
        }
        if new_key_package.identifier() != self.key_package.identifier() {
            return Err("refreshed key package changed signer identifier");
        }
        if new_pubkey_package
            .verifying_shares()
            .get(new_key_package.identifier())
            != Some(new_key_package.verifying_share())
        {
            return Err("refreshed key package verifying share mismatch");
        }
        let expected_threshold = *self.key_package.min_signers();
        if *new_key_package.min_signers() != expected_threshold {
            return Err("refreshed key package changed threshold (CVE-2025-58359 guard)");
        }
        if new_pubkey_package.min_signers() != Some(expected_threshold) {
            return Err("refreshed public key package changed threshold (CVE-2025-58359 guard)");
        }
        {
            let mut vault = match self.vault.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            vault.clear_and_rotate_epoch();
        }
        self.key_package = new_key_package;
        self.pubkey_package = new_pubkey_package;
        self.refresh_epoch = new_epoch;
        Ok(())
    }

    /// Handles a sign request from the Coordinator: validates epoch, payload
    /// and policy, atomically consumes the nonce, generates a replenishment
    /// commitment, and emits the share.
    pub fn handle_sign_request(&self, req: &SignCertRequestPayload) -> QuorumRpcMessage {
        if req.refresh_epoch != self.refresh_epoch {
            return QuorumRpcMessage::SignCertReject {
                session_id: req.session_id,
                signer_id: *self.key_package.identifier(),
                reason: "stale or mismatched refresh_epoch".into(),
                replenish_commitment: None,
            };
        }
        if let Err(reason) = self.check_request(req) {
            return self.refuse_slot(req.session_id, &req.slot_id, reason);
        }
        self.sign_with_slot(req.session_id, &req.slot_id, &req.signing_package)
    }

    /// Handles a policy-signing request from the Coordinator (#433): verifies
    /// epoch, that `max_ttl_secs` matches this signer's own policy,
    /// `valid_until_unix` is bounded, and the signing package matches
    /// `policy_signing_bytes`.
    pub fn handle_sign_policy_request(&self, req: &SignPolicyRequestPayload) -> QuorumRpcMessage {
        if req.refresh_epoch != self.refresh_epoch {
            return QuorumRpcMessage::SignCertReject {
                session_id: req.session_id,
                signer_id: *self.key_package.identifier(),
                reason: "stale or mismatched refresh_epoch".into(),
                replenish_commitment: None,
            };
        }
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
                .ok()
                .and_then(|mut v| v.pop());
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
                    .ok()
                    .and_then(|mut v| v.pop())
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
    use crate::locked_mem::LockedSlab;
    use crate::threshold::dealer_generate;

    fn refuse_lock(_: *mut u8, _: usize) -> Result<(), (&'static str, std::io::Error)> {
        Err(("mlock", std::io::Error::from_raw_os_error(libc::EPERM)))
    }

    fn fake_lock(_: *mut u8, _: usize) -> Result<(), (&'static str, std::io::Error)> {
        Ok(())
    }

    #[test]
    fn vault_fails_closed_when_its_memory_cannot_be_locked() {
        let err = EphemeralNonceVault::with_lock(false, refuse_lock)
            .err()
            .expect("an unlockable vault must be refused");
        let msg = err.to_string();
        assert!(msg.contains("RLIMIT_MEMLOCK"), "{msg}");
        assert!(matches!(err, VaultError::Memory(_)));

        // Told to go on anyway, it does, and says it is unlocked.
        let vault = EphemeralNonceVault::with_lock(true, refuse_lock).unwrap();
        assert!(!vault.is_locked());
        let vault = EphemeralNonceVault::with_lock(false, fake_lock).unwrap();
        assert!(vault.is_locked());
    }

    #[test]
    fn signer_refuses_to_start_without_locked_nonce_memory() {
        let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
        let kp = key_packages.values().next().unwrap().clone();
        // A real lock attempt: it either locks or, refused, the signer is
        // refused with the RLIMIT_MEMLOCK hint. It is never silently unlocked.
        match SignerState::new(kp, pubkey_package, SignerPolicy::default()) {
            Ok(s) => assert!(s.vault.lock().unwrap().is_locked()),
            Err(e) => assert!(e.to_string().contains("RLIMIT_MEMLOCK"), "{e}"),
        }
    }

    #[test]
    fn a_vault_is_empty_until_filled_and_again_once_every_nonce_is_taken() {
        let (_pk, key_packages) = dealer_generate(2, 3).unwrap();
        let kp = key_packages.values().next().unwrap();
        let mut vault = EphemeralNonceVault::with_lock(false, fake_lock).unwrap();
        assert!(vault.is_empty());
        let batch = vault.preprocess_batch(kp.signing_share(), 2).unwrap();
        for (slot, _) in &batch {
            assert!(!vault.is_empty());
            assert!(vault.take_once(slot).is_some());
        }
        assert!(vault.is_empty());
    }

    #[test]
    fn taking_a_nonce_zeroes_the_memory_it_was_kept_in() {
        let (_pk, key_packages) = dealer_generate(2, 3).unwrap();
        let kp = key_packages.values().next().unwrap();
        let mut vault = EphemeralNonceVault::with_lock(false, fake_lock).unwrap();
        let batch = vault.preprocess_batch(kp.signing_share(), 2).unwrap();
        let (slot0, _) = batch[0];
        let (slot1, _) = batch[1];
        let idx0 = vault.slots[&slot0];
        let idx1 = vault.slots[&slot1];
        type Slab = LockedSlab<frost::round1::SigningNonces>;
        let held = |v: &EphemeralNonceVault, idx| {
            v.nonces.raw_bytes()[Slab::slot_range(idx)]
                .iter()
                .any(|b| *b != 0)
        };
        assert!(held(&vault, idx0) && held(&vault, idx1));

        let nonces = vault.take_once(&slot0).unwrap();
        assert!(!held(&vault, idx0), "a taken nonce's slot must be zeroed");
        assert!(held(&vault, idx1), "other nonces stay");
        drop(nonces);

        // What drop does before unmapping: every remaining nonce is wiped.
        vault.nonces.wipe_all();
        assert!(vault.nonces.raw_bytes().iter().all(|b| *b == 0));
    }

    #[test]
    fn check_policy_request_validates_ttl_window_and_message() {
        let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
        let kp = key_packages.values().next().unwrap().clone();
        let policy = SignerPolicy {
            max_ttl_secs: 3_600,
            ..SignerPolicy::default()
        };
        let policy = SignerPolicy {
            allow_unlocked_memory: true,
            ..policy
        };
        let signer = SignerState::new(kp, pubkey_package, policy).unwrap();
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
                refresh_epoch: 0,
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
            .unwrap()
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
            refresh_epoch: 0,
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

    #[test]
    fn apply_refresh_epoch_rotates_vault_and_rejects_stale_or_invalid_epochs() {
        let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
        let (id, kp) = key_packages.iter().next().unwrap();
        let policy = SignerPolicy {
            allow_unlocked_memory: true,
            ..SignerPolicy::default()
        };
        let mut signer = SignerState::new(kp.clone(), pubkey_package.clone(), policy).unwrap();
        let old_epoch_id = signer.vault.lock().unwrap().boot_epoch_id();
        let (old_slot, _) = signer
            .vault
            .lock()
            .unwrap()
            .preprocess_batch(signer.key_package.signing_share(), 1)
            .unwrap()
            .pop()
            .unwrap();

        // Non-monotonic epoch rejected without mutating state.
        assert!(signer
            .apply_refresh_epoch(2, kp.clone(), pubkey_package.clone())
            .is_err());
        assert_eq!(signer.refresh_epoch, 0);
        assert_eq!(signer.vault.lock().unwrap().len(), 1);

        // Changed group verifying key rejected without mutating state.
        let (other_pkp, other_kps) = dealer_generate(2, 3).unwrap();
        let other_kp = other_kps.values().next().unwrap().clone();
        assert!(signer.apply_refresh_epoch(1, other_kp, other_pkp).is_err());
        assert_eq!(signer.refresh_epoch, 0);
        assert_eq!(signer.vault.lock().unwrap().len(), 1);

        // Valid proactive refresh advances epoch, zeroes vault, rotates boot_epoch_id.
        let refreshed_kps = crate::threshold::refresh::proactive_refresh(&key_packages, 2).unwrap();
        let mut verifying_shares = BTreeMap::new();
        for (rid, rkp) in &refreshed_kps {
            verifying_shares.insert(*rid, *rkp.verifying_share());
        }
        let refreshed_pkp = frost::keys::PublicKeyPackage::new(
            verifying_shares,
            *pubkey_package.verifying_key(),
            Some(2),
        );

        // Threshold mismatch (CVE-2025-58359 guard), identifier mismatch, and
        // verifying-share mismatch are rejected without mutating state.
        let bad_t_kp = frost::keys::KeyPackage::new(
            *id,
            *refreshed_kps[id].signing_share(),
            *refreshed_kps[id].verifying_share(),
            *pubkey_package.verifying_key(),
            3,
        );
        assert!(signer
            .apply_refresh_epoch(1, bad_t_kp, refreshed_pkp.clone())
            .is_err());
        let other_id = *refreshed_kps.keys().find(|k| *k != id).unwrap();
        assert!(signer
            .apply_refresh_epoch(1, refreshed_kps[&other_id].clone(), refreshed_pkp.clone())
            .is_err());
        let bad_vs_kp = frost::keys::KeyPackage::new(
            *id,
            *refreshed_kps[id].signing_share(),
            *refreshed_kps[&other_id].verifying_share(),
            *pubkey_package.verifying_key(),
            2,
        );
        assert!(signer
            .apply_refresh_epoch(1, bad_vs_kp, refreshed_pkp.clone())
            .is_err());
        assert_eq!(signer.refresh_epoch, 0);
        assert_eq!(signer.vault.lock().unwrap().len(), 1);

        signer
            .apply_refresh_epoch(1, refreshed_kps[id].clone(), refreshed_pkp)
            .unwrap();
        assert_eq!(signer.refresh_epoch, 1);
        {
            let vault = signer.vault.lock().unwrap();
            assert!(vault.is_empty());
            assert!(vault.nonces.raw_bytes().iter().all(|&b| b == 0));
            assert_ne!(vault.boot_epoch_id(), old_epoch_id);
        }
        assert!(signer.vault.lock().unwrap().take_once(&old_slot).is_none());

        // Stale refresh_epoch request is rejected without burning any nonce.
        let (fresh_slot, _) = signer
            .vault
            .lock()
            .unwrap()
            .preprocess_batch(signer.key_package.signing_share(), 1)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(fresh_slot.sequence_idx, 1);
        let valid_until = now_unix() + POLICY_LIFETIME_SECS;
        let stale_req = SignPolicyRequestPayload {
            session_id: 9,
            slot_id: fresh_slot,
            signing_package: frost::SigningPackage::new(
                BTreeMap::new(),
                &policy_signing_bytes(signer.policy.max_ttl_secs, valid_until),
            ),
            max_ttl_secs: signer.policy.max_ttl_secs,
            valid_until_unix: valid_until,
            refresh_epoch: 0,
        };
        match signer.handle_sign_policy_request(&stale_req) {
            QuorumRpcMessage::SignCertReject {
                reason,
                replenish_commitment,
                ..
            } => {
                assert!(reason.contains("refresh_epoch"), "{reason}");
                assert!(replenish_commitment.is_none());
            }
            other => panic!("expected SignCertReject, got {other:?}"),
        }
        let stale_cert_req = SignCertRequestPayload {
            session_id: 10,
            slot_id: fresh_slot,
            signing_package: frost::SigningPackage::new(BTreeMap::new(), b"tbs"),
            cert_tbs: crate::rpc::CertTbs {
                version: 1,
                member_pubkey: [1; 32],
                member_sign_pubkey: [2; 32],
                network_id: [3; 16],
                not_before: now_unix(),
                not_after: now_unix() + 60,
                tags: Vec::new(),
            },
            credential: crate::rpc::EnrollmentCredential::BootstrapToken(
                crate::policy::BootstrapToken {
                    token_id: [4; 16],
                    network_id: [3; 16],
                    node_id: [1; 32],
                    node_sign_pubkey: [2; 32],
                    node_ipv4: None,
                    issued_at_unix: now_unix(),
                    not_after_unix: now_unix() + 60,
                    admin_signature: [0; 64],
                },
            ),
            challenge_nonce: [5; 32],
            pop_signature: [6; 64],
            refresh_epoch: 0,
        };
        match signer.handle_sign_request(&stale_cert_req) {
            QuorumRpcMessage::SignCertReject {
                reason,
                replenish_commitment,
                ..
            } => {
                assert!(reason.contains("refresh_epoch"), "{reason}");
                assert!(replenish_commitment.is_none());
            }
            other => panic!("expected SignCertReject, got {other:?}"),
        }
        assert!(signer
            .vault
            .lock()
            .unwrap()
            .take_once(&fresh_slot)
            .is_some());
    }
}
