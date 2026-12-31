use yip_ca::rpc::{CertTbs, EnrollmentCredential, QuorumRpcMessage, SignCertRequestPayload};
use yip_ca::signer_daemon::{EphemeralNonceVault, SignerPolicy, SignerState};
use yip_ca::threshold::dealer_generate;

#[test]
fn test_ephemeral_nonce_vault_single_use() {
    let (_pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let kp = key_packages.values().next().unwrap();

    let mut vault = EphemeralNonceVault::new(true).unwrap();
    let batch = vault.preprocess_batch(kp.signing_share(), 5).unwrap();
    assert_eq!(batch.len(), 5);

    let (slot_0, _comm_0) = &batch[0];

    // First take_once must succeed
    let nonce_opt = vault.take_once(slot_0);
    assert!(nonce_opt.is_some(), "first nonce take_once must succeed");

    // Second take_once of the same slot MUST fail (single-use invariant)
    let second_opt = vault.take_once(slot_0);
    assert!(
        second_opt.is_none(),
        "re-taking consumed nonce must return None!"
    );
}

#[test]
fn test_ephemeral_nonce_vault_epoch_rejection() {
    let (_pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let kp = key_packages.values().next().unwrap();

    let mut vault1 = EphemeralNonceVault::new(true).unwrap();
    let batch = vault1.preprocess_batch(kp.signing_share(), 2).unwrap();
    let (slot, _) = batch[0];

    // Simulate reboot: new vault instance with different boot_epoch_id
    let mut vault2 = EphemeralNonceVault::new(true).unwrap();
    assert_ne!(vault1.boot_epoch_id(), vault2.boot_epoch_id());

    // Presenting slot from vault1's epoch to vault2 must be rejected
    let take_res = vault2.take_once(&slot);
    assert!(
        take_res.is_none(),
        "slot from old boot_epoch_id must be rejected"
    );
}

/// A sign request for `cert_tbs` with `credential`, as a coordinator would
/// send it, using one fresh commitment from `signer` and one from `kp2`.
fn sign_request(
    signer: &SignerState,
    kp: &frost_ed25519::keys::KeyPackage,
    kp2: &frost_ed25519::keys::KeyPackage,
    cert_tbs: CertTbs,
    credential: EnrollmentCredential,
    pop_key: &ed25519_dalek::SigningKey,
) -> SignCertRequestPayload {
    use ed25519_dalek::Signer;

    let (slot, commitments) = {
        let mut vault = signer.vault.lock().unwrap();
        vault
            .preprocess_batch(kp.signing_share(), 1)
            .unwrap()
            .pop()
            .unwrap()
    };
    let mut rng = rand::rngs::OsRng;
    let (_nonces2, commitments2) = frost_ed25519::round1::commit(kp2.signing_share(), &mut rng);
    let msg = cert_tbs.to_canonical_bytes();
    let mut commitments_map = std::collections::BTreeMap::new();
    commitments_map.insert(*kp.identifier(), commitments);
    commitments_map.insert(*kp2.identifier(), commitments2);
    let signing_package = frost_ed25519::SigningPackage::new(commitments_map, &msg);

    let challenge_nonce = [0x5a; 32];
    let mut pop_msg = yip_ca::rpc::ENROLL_POP_CONTEXT.to_vec();
    pop_msg.extend_from_slice(&challenge_nonce);
    pop_msg.extend_from_slice(&msg);
    SignCertRequestPayload {
        session_id: 100,
        slot_id: slot,
        signing_package,
        cert_tbs,
        credential,
        challenge_nonce,
        pop_signature: pop_key.sign(&pop_msg).to_bytes(),
    }
}

fn tbs_for(node_sign: &ed25519_dalek::SigningKey) -> CertTbs {
    let now = yip_ca::policy::now_unix();
    CertTbs {
        version: 1,
        member_pubkey: [0x30; 32],
        member_sign_pubkey: node_sign.verifying_key().to_bytes(),
        network_id: [0x10; 16],
        not_before: now,
        not_after: now + 86_400,
        tags: Vec::new(),
    }
}

fn test_signer_policy() -> SignerPolicy {
    SignerPolicy {
        allow_unlocked_memory: cfg!(target_os = "macos"),
        ..SignerPolicy::default()
    }
}

#[test]
fn a_signer_signs_a_request_with_a_valid_token() {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let mut kp_iter = key_packages.values();
    let kp = kp_iter.next().unwrap().clone();
    let kp2 = kp_iter.next().unwrap().clone();
    let admin = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
    let policy = SignerPolicy {
        admin_provisioning_pubkey: Some(admin.verifying_key()),
        ..test_signer_policy()
    };
    let signer = SignerState::new(kp.clone(), pubkey_package, policy).unwrap();
    let node_sign = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);

    let mut token = yip_ca::policy::BootstrapToken {
        token_id: [1; 16],
        network_id: [0x10; 16],
        node_id: [0x30; 32],
        node_sign_pubkey: node_sign.verifying_key().to_bytes(),
        node_ipv4: None,
        issued_at_unix: yip_ca::policy::now_unix() - 600,
        not_after_unix: yip_ca::policy::now_unix() + 600,
        admin_signature: [0; 64],
    };
    token.sign(&admin);
    let mut tbs = tbs_for(&node_sign);
    tbs.tags = vec![(
        yip_membership::TAG_FIRST_ISSUED,
        token.issued_at_unix.to_be_bytes().to_vec(),
    )];
    let req = sign_request(
        &signer,
        &kp,
        &kp2,
        tbs,
        EnrollmentCredential::BootstrapToken(token),
        &node_sign,
    );
    match signer.handle_sign_request(&req) {
        QuorumRpcMessage::SignCertResponse(payload) => {
            assert_eq!(payload.session_id, 100);
            assert_eq!(payload.signer_id, *kp.identifier());
            assert!(payload.replenish_commitment.is_some());
        }
        QuorumRpcMessage::SignCertReject { reason, .. } => {
            panic!("sign request rejected unexpectedly: {reason}");
        }
        _ => panic!("unexpected response variant"),
    }
}

/// A signer checks the credential itself: a coordinator that forwards a
/// request with a placeholder credential gets no signature share, and the
/// signer's nonce is not spent.
#[test]
fn a_signer_refuses_a_placeholder_credential() {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let mut kp_iter = key_packages.values();
    let kp = kp_iter.next().unwrap().clone();
    let kp2 = kp_iter.next().unwrap().clone();
    let signer = SignerState::new(kp.clone(), pubkey_package, test_signer_policy()).unwrap();
    let node_sign = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);

    let req = sign_request(
        &signer,
        &kp,
        &kp2,
        tbs_for(&node_sign),
        EnrollmentCredential::RenewalCert {
            existing_cert_bytes: vec![1, 2, 3],
            renewal_signature: [0u8; 64],
        },
        &node_sign,
    );
    match signer.handle_sign_request(&req) {
        QuorumRpcMessage::SignCertReject {
            reason,
            replenish_commitment,
            ..
        } => {
            assert!(reason.contains("existing certificate"), "{reason}");
            let (fresh, _) = *replenish_commitment.expect("a refusal replaces the nonce");
            assert_ne!(fresh, req.slot_id);
            let mut vault = signer.vault.lock().unwrap();
            assert_eq!(vault.len(), 1, "the named nonce is discarded and replaced");
            assert!(
                vault.take_once(&req.slot_id).is_none(),
                "the named nonce is gone"
            );
        }
        _ => panic!("a placeholder credential must be refused"),
    }
    // Refusing the same (now unknown) slot again adds nothing to the vault.
    match signer.handle_sign_request(&req) {
        QuorumRpcMessage::SignCertReject {
            replenish_commitment,
            ..
        } => assert!(replenish_commitment.is_none()),
        _ => panic!("still refused"),
    }
    assert_eq!(signer.vault.lock().unwrap().len(), 1);
}

/// A coordinator that wrongly lets through a token signed by another key, or
/// a request too big to encode, still gets no share.
#[test]
fn a_signer_refuses_a_forged_token_and_an_oversized_request() {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let mut kp_iter = key_packages.values();
    let kp = kp_iter.next().unwrap().clone();
    let kp2 = kp_iter.next().unwrap().clone();
    let admin = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
    let policy = SignerPolicy {
        admin_provisioning_pubkey: Some(admin.verifying_key()),
        ..test_signer_policy()
    };
    let signer = SignerState::new(kp.clone(), pubkey_package, policy).unwrap();
    let node_sign = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);

    let mut token = yip_ca::policy::BootstrapToken {
        token_id: [1; 16],
        network_id: [0x10; 16],
        node_id: [0x30; 32],
        node_sign_pubkey: node_sign.verifying_key().to_bytes(),
        node_ipv4: None,
        issued_at_unix: yip_ca::policy::now_unix() - 600,
        not_after_unix: yip_ca::policy::now_unix() + 600,
        admin_signature: [0; 64],
    };
    token.sign(&ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]));
    let req = sign_request(
        &signer,
        &kp,
        &kp2,
        tbs_for(&node_sign),
        EnrollmentCredential::BootstrapToken(token.clone()),
        &node_sign,
    );
    match signer.handle_sign_request(&req) {
        QuorumRpcMessage::SignCertReject { reason, .. } => {
            assert!(reason.contains("token signature"), "{reason}");
        }
        _ => panic!("a forged token must be refused"),
    }

    // Too big to encode: refused before the signer encodes it (no panic).
    let mut req = req;
    req.cert_tbs.tags = vec![(1, vec![0; 70_000])];
    match signer.handle_sign_request(&req) {
        QuorumRpcMessage::SignCertReject { reason, .. } => {
            assert!(reason.contains("longer than"), "{reason}");
        }
        _ => panic!("an oversized request must be refused"),
    }
}

#[test]
fn vault_refuses_more_nonces_than_it_has_slots() {
    use yip_ca::signer_daemon::{VaultError, VAULT_CAPACITY};
    let (_pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let kp = key_packages.values().next().unwrap();
    let mut vault = EphemeralNonceVault::new(true).unwrap();
    let batch = vault
        .preprocess_batch(kp.signing_share(), VAULT_CAPACITY)
        .unwrap();
    assert!(matches!(
        vault.preprocess_batch(kp.signing_share(), 1),
        Err(VaultError::Full)
    ));
    // Spending one frees its slot for the replacement.
    assert!(vault.take_once(&batch[0].0).is_some());
    assert_eq!(
        vault.preprocess_batch(kp.signing_share(), 1).unwrap().len(),
        1
    );
    assert_eq!(vault.len(), VAULT_CAPACITY);
}
