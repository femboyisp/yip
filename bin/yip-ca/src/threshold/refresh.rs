use std::collections::BTreeMap;

use frost::keys::{KeyPackage, PublicKeyPackage};
use frost::Identifier;
use frost_ed25519 as frost;

use crate::threshold::ThresholdError;

/// Domain-separated transcript for post-refresh share consistency checks.
const REFRESH_SELF_CHECK_MSG: &[u8] = b"YIP-CA-REFRESH-SELF-CHECK-V1";

/// Verifies every refreshed `KeyPackage` against the expected group key,
/// threshold, and its own verifying share using an in-memory round-2 signature
/// share self-check. Returns `ThresholdError::VerifiableAbort` identifying
/// the exact culprit participant on any mismatch (#493).
pub fn verify_refreshed_shares(
    refreshed_key_packages: &BTreeMap<Identifier, KeyPackage>,
    expected_group_key: &frost::VerifyingKey,
    expected_threshold: u16,
) -> Result<(), ThresholdError> {
    if refreshed_key_packages.is_empty() {
        return Err(ThresholdError::InvalidParams("empty key package set"));
    }
    let mut verifying_shares = BTreeMap::new();
    for (&id, kp) in refreshed_key_packages {
        if kp.verifying_key() != expected_group_key {
            return Err(ThresholdError::VerifiableAbort {
                culprit: id,
                reason: "refreshed key package changed group verifying key",
            });
        }
        if *kp.min_signers() != expected_threshold {
            return Err(ThresholdError::VerifiableAbort {
                culprit: id,
                reason: "refreshed key package changed threshold (CVE-2025-58359 guard)",
            });
        }
        verifying_shares.insert(id, *kp.verifying_share());
    }
    let mut rng = rand::rngs::OsRng;
    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for (&id, kp) in refreshed_key_packages {
        let (nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rng);
        nonces_map.insert(id, nonces);
        commitments_map.insert(id, commitments);
    }
    let signing_package = frost::SigningPackage::new(commitments_map, REFRESH_SELF_CHECK_MSG);
    for (&id, kp) in refreshed_key_packages {
        let Some(nonces) = nonces_map.remove(&id) else {
            return Err(ThresholdError::VerifiableAbort {
                culprit: id,
                reason: "missing self-check nonce",
            });
        };
        let share = frost::round2::sign(&signing_package, &nonces, kp).map_err(|_| {
            ThresholdError::VerifiableAbort {
                culprit: id,
                reason: "round2 self-check signing failed",
            }
        })?;
        let verifying_share = &verifying_shares[&id];
        frost_core::verify_signature_share(
            id,
            verifying_share,
            &share,
            &signing_package,
            expected_group_key,
        )
        .map_err(|_| ThresholdError::VerifiableAbort {
            culprit: id,
            reason: "signature share failed verification against refreshed verifying share",
        })?;
    }
    Ok(())
}

/// Performs a proactive share refresh across all signers while preserving the exact same
/// group verifying key, returning a verifiable abort naming the culprit on any
/// inconsistent refreshed share (#493).
///
/// **CVE-2025-58359 Hardening**: Explicitly enforces that `requested_threshold == current.min_signers()`.
/// Any change to the threshold MUST be performed through a full resharing/DKG ceremony, not an in-place refresh.
pub fn proactive_refresh(
    current_key_packages: &BTreeMap<Identifier, KeyPackage>,
    requested_threshold: u16,
) -> Result<BTreeMap<Identifier, KeyPackage>, ThresholdError> {
    let Some(first_kp) = current_key_packages.values().next() else {
        return Err(ThresholdError::InvalidParams("empty key package set"));
    };
    if requested_threshold != *first_kp.min_signers() {
        return Err(ThresholdError::InvalidParams(
            "requested threshold does not match active key package threshold (CVE-2025-58359 guard)",
        ));
    }

    let identifiers: Vec<Identifier> = current_key_packages.keys().copied().collect();
    let mut verifying_shares = BTreeMap::new();
    for (id, kp) in current_key_packages {
        verifying_shares.insert(*id, *kp.verifying_share());
    }

    let pub_key_package = PublicKeyPackage::new(
        verifying_shares,
        *first_kp.verifying_key(),
        Some(requested_threshold),
    );

    let mut rng = rand::rngs::OsRng;
    let (refreshing_shares, refreshed_pub_key_package) =
        frost::keys::refresh::compute_refreshing_shares(pub_key_package, &identifiers, &mut rng)?;

    let mut refreshed_key_packages = BTreeMap::new();
    for (id, secret_share) in identifiers.into_iter().zip(refreshing_shares) {
        let current_kp = &current_key_packages[&id];
        let refreshed_kp = frost::keys::refresh::refresh_share(secret_share, current_kp)?;
        // `frost-core::keys::refresh::refresh_share` updates `signing_share`
        // without updating `verifying_share`; take the updated verifying share
        // from `refreshed_pub_key_package`.
        let Some(&verifying_share) = refreshed_pub_key_package.verifying_shares().get(&id) else {
            return Err(ThresholdError::InvalidParams(
                "missing refreshed verifying share",
            ));
        };
        let refreshed_kp = KeyPackage::new(
            id,
            *refreshed_kp.signing_share(),
            verifying_share,
            *refreshed_kp.verifying_key(),
            *refreshed_kp.min_signers(),
        );
        refreshed_key_packages.insert(id, refreshed_kp);
    }

    verify_refreshed_shares(
        &refreshed_key_packages,
        first_kp.verifying_key(),
        requested_threshold,
    )?;

    Ok(refreshed_key_packages)
}

/// Collaborative lost share reconstruction: allows a threshold subset of surviving signers
/// to reconstruct a lost participant's `KeyPackage` without ever reconstructing the group secret.
pub fn repair_lost_share(
    lost_participant: Identifier,
    helpers: &[(Identifier, KeyPackage)],
    pubkey_package: &PublicKeyPackage,
) -> Result<KeyPackage, ThresholdError> {
    let helper_ids: Vec<Identifier> = helpers.iter().map(|(id, _)| *id).collect();
    let mut rng = rand::rngs::OsRng;

    // Part 1: Each helper computes delta shares for all helpers
    let mut deltas_by_recipient: BTreeMap<Identifier, Vec<frost::keys::repairable::Delta>> =
        BTreeMap::new();

    for (_id, kp) in helpers {
        let deltas = frost::keys::repairable::repair_share_part1::<frost_ed25519::Ed25519Sha512, _>(
            &helper_ids,
            kp,
            &mut rng,
            lost_participant,
        )?;
        for (recipient, delta) in deltas {
            deltas_by_recipient
                .entry(recipient)
                .or_default()
                .push(delta);
        }
    }

    // Part 2: Each helper sums its received deltas to produce a sigma
    let mut sigmas = Vec::new();
    for id in &helper_ids {
        let deltas = deltas_by_recipient
            .remove(id)
            .ok_or(ThresholdError::InvalidParams("missing helper delta"))?;
        let sigma = frost::keys::repairable::repair_share_part2(&deltas);
        sigmas.push(sigma);
    }

    // Part 3: The recovering participant combines sigmas into its KeyPackage
    let repaired_kp =
        frost::keys::repairable::repair_share_part3(&sigmas, lost_participant, pubkey_package)?;

    Ok(repaired_kp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threshold::dealer_generate;

    #[test]
    fn proactive_refresh_preserves_group_key_and_rejects_threshold_change() {
        let (pkp, kps) = dealer_generate(2, 3).unwrap();
        // CVE-2025-58359 guard: changing threshold during refresh is refused.
        assert!(matches!(
            proactive_refresh(&kps, 3),
            Err(ThresholdError::InvalidParams(_))
        ));

        let refreshed = proactive_refresh(&kps, 2).unwrap();
        assert_eq!(refreshed.len(), 3);
        for (&id, rkp) in &refreshed {
            assert_eq!(rkp.verifying_key(), pkp.verifying_key());
            assert_eq!(*rkp.min_signers(), 2);
            assert_ne!(rkp.signing_share(), kps[&id].signing_share());
        }
    }

    #[test]
    fn verify_refreshed_shares_identifies_culprit_on_tampered_share() {
        let (pkp, kps) = dealer_generate(2, 3).unwrap();
        let mut refreshed = proactive_refresh(&kps, 2).unwrap();
        let mut ids = refreshed.keys().copied();
        let first_id = ids.next().unwrap();
        let culprit_id = ids.next().unwrap();
        // Swap culprit's verifying share with first_id's to simulate a dishonest/corrupted share.
        let wrong_kp = KeyPackage::new(
            culprit_id,
            *refreshed[&culprit_id].signing_share(),
            *refreshed[&first_id].verifying_share(),
            *pkp.verifying_key(),
            2,
        );
        refreshed.insert(culprit_id, wrong_kp);

        match verify_refreshed_shares(&refreshed, pkp.verifying_key(), 2) {
            Err(ThresholdError::VerifiableAbort { culprit, .. }) => {
                assert_eq!(culprit, culprit_id);
            }
            other => panic!("expected VerifiableAbort for {culprit_id:?}, got {other:?}"),
        }
    }
}
