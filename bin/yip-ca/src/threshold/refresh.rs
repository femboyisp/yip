use std::collections::BTreeMap;

use frost::keys::{KeyPackage, PublicKeyPackage};
use frost::Identifier;
use frost_ed25519 as frost;

use crate::threshold::ThresholdError;

/// Domain-separated transcript for post-refresh share consistency checks.
const REFRESH_SELF_CHECK_MSG: &[u8] = b"YIP-CA-REFRESH-SELF-CHECK-V1";

/// Runs round-1/round-2 + `frost::aggregate` over `subset` and verifies the
/// resulting signature against `expected_group_key`.
fn verify_subset_aggregates(
    subset: &[Identifier],
    kps: &BTreeMap<Identifier, KeyPackage>,
    pkp: &PublicKeyPackage,
    expected_group_key: &frost::VerifyingKey,
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
) -> bool {
    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for &id in subset {
        let Some(kp) = kps.get(&id) else {
            return false;
        };
        let (nonces, commitments) = frost::round1::commit(kp.signing_share(), rng);
        nonces_map.insert(id, nonces);
        commitments_map.insert(id, commitments);
    }
    let signing_package = frost::SigningPackage::new(commitments_map, REFRESH_SELF_CHECK_MSG);
    let mut shares = BTreeMap::new();
    for &id in subset {
        let (Some(nonces), Some(kp)) = (nonces_map.remove(&id), kps.get(&id)) else {
            return false;
        };
        let Ok(share) = frost::round2::sign(&signing_package, &nonces, kp) else {
            return false;
        };
        shares.insert(id, share);
    }
    let Ok(sig) = frost::aggregate(&signing_package, &shares, pkp) else {
        return false;
    };
    expected_group_key
        .verify(REFRESH_SELF_CHECK_MSG, &sig)
        .is_ok()
}

/// Verifies every refreshed `KeyPackage` against the expected group key,
/// threshold, its own verifying share (round-2 signature-share self-check),
/// and degree-`(t-1)` polynomial consistency + group-key preservation across
/// `n - t + 1` subsets of size `t`. Returns `ThresholdError::VerifiableAbort`
/// identifying the culprit participant on any mismatch (#493).
pub fn verify_refreshed_shares(
    refreshed_key_packages: &BTreeMap<Identifier, KeyPackage>,
    expected_group_key: &frost::VerifyingKey,
    expected_threshold: u16,
) -> Result<(), ThresholdError> {
    let t = usize::from(expected_threshold);
    if expected_threshold == 0 || refreshed_key_packages.len() < t {
        return Err(ThresholdError::InvalidParams(
            "refreshed key package set smaller than expected threshold",
        ));
    }
    let mut verifying_shares = BTreeMap::new();
    for (&id, kp) in refreshed_key_packages {
        if *kp.identifier() != id {
            return Err(ThresholdError::VerifiableAbort {
                culprit: id,
                reason: "refreshed key package identifier does not match map key",
            });
        }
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

    // Verify all n refreshed shares lie on one degree-(t-1) polynomial whose
    // constant term reconstructs `expected_group_key`: checking base subset S0
    // and each swap S_k = (S0 \ {S0[0]}) U {k} for k not in S0 is necessary
    // and sufficient (two degree-(t-1) polynomials agreeing at t points agree
    // everywhere).
    let refreshed_pkp = PublicKeyPackage::new(
        verifying_shares,
        *expected_group_key,
        Some(expected_threshold),
    );
    let all_ids: Vec<Identifier> = refreshed_key_packages.keys().copied().collect();
    let s0 = &all_ids[..t];
    if verify_subset_aggregates(
        s0,
        refreshed_key_packages,
        &refreshed_pkp,
        expected_group_key,
        &mut rng,
    ) {
        for &k in &all_ids[t..] {
            let mut s_k = Vec::with_capacity(t);
            s_k.extend_from_slice(&s0[1..]);
            s_k.push(k);
            if !verify_subset_aggregates(
                &s_k,
                refreshed_key_packages,
                &refreshed_pkp,
                expected_group_key,
                &mut rng,
            ) {
                return Err(ThresholdError::VerifiableAbort {
                    culprit: k,
                    reason: "refreshed share inconsistent with group key polynomial",
                });
            }
        }
        return Ok(());
    }
    if let Some(&replacement) = all_ids.get(t) {
        for j in 0..t {
            let mut alt = s0.to_vec();
            alt[j] = replacement;
            if verify_subset_aggregates(
                &alt,
                refreshed_key_packages,
                &refreshed_pkp,
                expected_group_key,
                &mut rng,
            ) {
                return Err(ThresholdError::VerifiableAbort {
                    culprit: s0[j],
                    reason: "refreshed share inconsistent with group key polynomial",
                });
            }
        }
    }
    Err(ThresholdError::VerifiableAbort {
        culprit: s0[0],
        reason: "refreshed shares do not reconstruct expected group key",
    })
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
    let expected_group_key = *first_kp.verifying_key();
    for (&id, kp) in current_key_packages {
        if *kp.identifier() != id
            || kp.verifying_key() != &expected_group_key
            || *kp.min_signers() != requested_threshold
        {
            return Err(ThresholdError::InvalidParams(
                "inconsistent input key package metadata",
            ));
        }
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

    #[test]
    fn verify_refreshed_shares_rejects_off_polynomial_and_wrong_secret_shares() {
        let (pkp, kps) = dealer_generate(2, 3).unwrap();
        let (other_pkp, other_kps) = dealer_generate(2, 3).unwrap();

        // Empty and below-threshold sets return InvalidParams.
        let empty = BTreeMap::new();
        assert!(matches!(
            verify_refreshed_shares(&empty, pkp.verifying_key(), 2),
            Err(ThresholdError::InvalidParams(_))
        ));
        let mut single = BTreeMap::new();
        let (&only_id, only_kp) = kps.iter().next().unwrap();
        single.insert(only_id, only_kp.clone());
        assert!(matches!(
            verify_refreshed_shares(&single, pkp.verifying_key(), 2),
            Err(ThresholdError::InvalidParams(_))
        ));

        // Changed group verifying key metadata returns VerifiableAbort.
        let (&id0, kp0) = kps.iter().next().unwrap();
        let mut bad_vk = kps.clone();
        let forged_vk_kp = KeyPackage::new(
            id0,
            *kp0.signing_share(),
            *kp0.verifying_share(),
            *other_pkp.verifying_key(),
            2,
        );
        bad_vk.insert(id0, forged_vk_kp);
        assert!(matches!(
            verify_refreshed_shares(&bad_vk, pkp.verifying_key(), 2),
            Err(ThresholdError::VerifiableAbort { culprit, .. }) if culprit == id0
        ));

        // Changed min_signers metadata returns VerifiableAbort.
        let mut bad_t = kps.clone();
        let forged_t_kp = KeyPackage::new(
            id0,
            *kp0.signing_share(),
            *kp0.verifying_share(),
            *pkp.verifying_key(),
            3,
        );
        bad_t.insert(id0, forged_t_kp);
        assert!(matches!(
            verify_refreshed_shares(&bad_t, pkp.verifying_key(), 2),
            Err(ThresholdError::VerifiableAbort { culprit, .. }) if culprit == id0
        ));

        // Self-consistent (s'_k, s'_k * G) from a different polynomial must blame culprit_id.
        let mut off_poly = proactive_refresh(&kps, 2).unwrap();
        let culprit_id = *off_poly.keys().nth(2).unwrap();
        let foreign = &other_kps[&culprit_id];
        off_poly.insert(
            culprit_id,
            KeyPackage::new(
                culprit_id,
                *foreign.signing_share(),
                *foreign.verifying_share(),
                *pkp.verifying_key(),
                2,
            ),
        );
        assert!(matches!(
            verify_refreshed_shares(&off_poly, pkp.verifying_key(), 2),
            Err(ThresholdError::VerifiableAbort { culprit, .. }) if culprit == culprit_id
        ));

        // All shares from a different group secret with forged verifying_key must fail.
        let mut wrong_secret = BTreeMap::new();
        for (&id, okp) in &other_kps {
            wrong_secret.insert(
                id,
                KeyPackage::new(
                    id,
                    *okp.signing_share(),
                    *okp.verifying_share(),
                    *pkp.verifying_key(),
                    2,
                ),
            );
        }
        assert!(matches!(
            verify_refreshed_shares(&wrong_secret, pkp.verifying_key(), 2),
            Err(ThresholdError::VerifiableAbort { .. })
        ));

        // Valid and wrong-secret 2-of-2 (len == threshold) cases.
        let (pkp_22, kps_22) = dealer_generate(2, 2).unwrap();
        let refreshed_22 = proactive_refresh(&kps_22, 2).unwrap();
        assert!(verify_refreshed_shares(&refreshed_22, pkp_22.verifying_key(), 2).is_ok());
        let (_other_pkp_22, other_kps_22) = dealer_generate(2, 2).unwrap();
        let wrong_22: BTreeMap<Identifier, KeyPackage> = other_kps_22
            .iter()
            .map(|(&id, okp)| {
                (
                    id,
                    KeyPackage::new(
                        id,
                        *okp.signing_share(),
                        *okp.verifying_share(),
                        *pkp_22.verifying_key(),
                        2,
                    ),
                )
            })
            .collect();
        assert!(matches!(
            verify_refreshed_shares(&wrong_22, pkp_22.verifying_key(), 2),
            Err(ThresholdError::VerifiableAbort { .. })
        ));

        // Off-polynomial culprit inside s0 (index 1 of 2-of-3) blames s0[1].
        let mut off_s0 = proactive_refresh(&kps, 2).unwrap();
        let culprit_s0 = *off_s0.keys().nth(1).unwrap();
        let foreign_s0 = &other_kps[&culprit_s0];
        off_s0.insert(
            culprit_s0,
            KeyPackage::new(
                culprit_s0,
                *foreign_s0.signing_share(),
                *foreign_s0.verifying_share(),
                *pkp.verifying_key(),
                2,
            ),
        );
        assert!(matches!(
            verify_refreshed_shares(&off_s0, pkp.verifying_key(), 2),
            Err(ThresholdError::VerifiableAbort { culprit, .. }) if culprit == culprit_s0
        ));

        // Single-field metadata mismatches on a non-first entry in proactive_refresh.
        let id1 = *kps.keys().nth(1).unwrap();
        let kp1 = &kps[&id1];
        let mut bad_in_id = kps.clone();
        bad_in_id.insert(
            id1,
            KeyPackage::new(
                id0,
                *kp1.signing_share(),
                *kp1.verifying_share(),
                *pkp.verifying_key(),
                2,
            ),
        );
        assert!(matches!(
            proactive_refresh(&bad_in_id, 2),
            Err(ThresholdError::InvalidParams(_))
        ));

        let mut bad_in_vk = kps.clone();
        bad_in_vk.insert(
            id1,
            KeyPackage::new(
                id1,
                *kp1.signing_share(),
                *kp1.verifying_share(),
                *other_pkp.verifying_key(),
                2,
            ),
        );
        assert!(matches!(
            proactive_refresh(&bad_in_vk, 2),
            Err(ThresholdError::InvalidParams(_))
        ));

        let mut bad_in_t = kps.clone();
        bad_in_t.insert(
            id1,
            KeyPackage::new(
                id1,
                *kp1.signing_share(),
                *kp1.verifying_share(),
                *pkp.verifying_key(),
                3,
            ),
        );
        assert!(matches!(
            proactive_refresh(&bad_in_t, 2),
            Err(ThresholdError::InvalidParams(_))
        ));
    }
}
