use frost_ed25519 as frost;
use yip_ca::roast_coordinator::RoastCoordinator;
use yip_ca::rpc::NonceSlotId;
use yip_ca::threshold::dealer_generate;

#[test]
fn test_roast_coordinator_byzantine_resilience() {
    let threshold = 3;
    let max_signers = 5;
    let (pubkey_package, key_packages) = dealer_generate(threshold, max_signers).unwrap();

    let ids: Vec<_> = key_packages.keys().copied().collect();
    let msg = b"ROAST Byzantine Resilience Verification Payload";

    let mut coordinator =
        RoastCoordinator::new(threshold as usize, pubkey_package.clone(), msg.to_vec());

    let mut rng = rand::rngs::OsRng;
    let mut signer_nonces = std::collections::BTreeMap::new();

    // Register 2 preprocessed commitments per signer
    for (i, id) in ids.iter().enumerate() {
        let kp = &key_packages[id];
        let mut comms = Vec::new();
        for seq in 1..=2 {
            let slot = NonceSlotId {
                boot_epoch_id: 1,
                sequence_idx: (i as u64 * 10) + seq,
            };
            let (nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rng);
            signer_nonces.insert((slot, *id), nonces);
            comms.push((slot, commitments));
        }
        coordinator.register_commitments(*id, comms);
    }

    // Spawn first session S1: should pick 3 signers (say P1, P2, P3)
    let (s1_id, pkg1, slots1) = coordinator
        .try_spawn_session()
        .expect("should spawn initial session S1");
    assert_eq!(slots1.len(), 3);

    let s1_signers: Vec<_> = slots1.keys().copied().collect();
    let p1 = s1_signers[0];
    let _p2 = s1_signers[1];
    let _p3 = s1_signers[2];

    // P1 replies honestly
    let nonces1 = signer_nonces.remove(&(slots1[&p1], p1)).unwrap();
    let share1 = frost::round2::sign(&pkg1, &nonces1, &key_packages[&p1]).unwrap();
    let res1 = coordinator.receive_share(s1_id, p1, share1, None).unwrap();
    assert!(res1.is_none(), "1 of 3 shares cannot finish signing");

    // P2 and P3 are Byzantine / unresponsive in S1.
    // Meanwhile, signers P4 and P5 are idle and available, plus P1 was returned to responsive pool!
    // Now {P1, P4, P5} are responsive (3 signers), so coordinator can spawn session S2!
    let (s2_id, pkg2, slots2) = coordinator.try_spawn_session().expect(
        "ROAST should spawn parallel session S2 with {P1, P4, P5} without waiting on stalled P2/P3",
    );
    assert_eq!(slots2.len(), 3);

    // All 3 signers in S2 reply honestly
    let mut final_sig = None;
    for (id, slot) in slots2 {
        let nonces = signer_nonces.remove(&(slot, id)).unwrap();
        let share = frost::round2::sign(&pkg2, &nonces, &key_packages[&id]).unwrap();
        if let Some(sig) = coordinator.receive_share(s2_id, id, share, None).unwrap() {
            final_sig = Some(sig);
        }
    }

    // Verify S2 completed successfully
    assert!(
        final_sig.is_some(),
        "S2 must complete signature aggregation"
    );
    let sig_bytes = final_sig.unwrap().serialize().unwrap();
    assert_eq!(sig_bytes.len(), 64);

    // Verify against pubkey_package verifying key
    let vk = pubkey_package.verifying_key();
    let ed_vk =
        ed25519_dalek::VerifyingKey::from_bytes(&vk.serialize().unwrap().try_into().unwrap())
            .unwrap();
    let ed_sig = ed25519_dalek::Signature::from_bytes(&sig_bytes.try_into().unwrap());
    assert!(ed_vk.verify_strict(msg, &ed_sig).is_ok());
}

fn coordinator_with_commitments(per_signer: u64) -> (RoastCoordinator, Vec<frost::Identifier>) {
    let (pubkey_package, key_packages) = dealer_generate(2, 3).unwrap();
    let ids: Vec<_> = key_packages.keys().copied().collect();
    let mut coordinator = RoastCoordinator::new(2, pubkey_package, b"msg".to_vec());
    let mut rng = rand::rngs::OsRng;
    for (i, id) in ids.iter().enumerate() {
        let comms = (1..=per_signer)
            .map(|seq| {
                let slot = NonceSlotId {
                    boot_epoch_id: 1,
                    sequence_idx: i as u64 * 100 + seq,
                };
                let (_, c) = frost::round1::commit(key_packages[id].signing_share(), &mut rng);
                (slot, c)
            })
            .collect();
        coordinator.register_commitments(*id, comms);
    }
    (coordinator, ids)
}

/// A refusal ends the session with its reason and leaves the signer in the
/// quorum: one rejected request must not shrink it.
#[test]
fn a_refusal_marks_the_session_and_keeps_the_signer() {
    let (mut c, _) = coordinator_with_commitments(3);
    let (sid, _, slots) = c.try_spawn_session().unwrap();
    let refuser = *slots.keys().next().unwrap();
    assert!(!c.responsive_signers.contains(&refuser));

    c.receive_refusal(sid, refuser, "policy says no".into(), None);
    assert_eq!(
        c.active_sessions[&sid].refusal.as_deref(),
        Some("policy says no")
    );
    assert!(c.responsive_signers.contains(&refuser));
    assert!(!c.signer_to_session.contains_key(&refuser));
    // A second refusal keeps the first reason.
    let other = *slots.keys().nth(1).unwrap();
    c.receive_refusal(sid, other, "later".into(), None);
    assert_eq!(
        c.active_sessions[&sid].refusal.as_deref(),
        Some("policy says no")
    );
    // The quorum can sign again.
    assert!(c.try_spawn_session().is_some());
}

#[test]
fn a_refusal_for_another_session_or_signer_changes_nothing() {
    let (mut c, ids) = coordinator_with_commitments(3);
    let (sid, _, slots) = c.try_spawn_session().unwrap();
    let outsider = *ids.iter().find(|id| !slots.contains_key(id)).unwrap();
    c.receive_refusal(sid, outsider, "not a participant".into(), None);
    c.receive_refusal(
        sid + 1,
        *slots.keys().next().unwrap(),
        "no such session".into(),
        None,
    );
    assert!(c.active_sessions[&sid].refusal.is_none());
    for id in slots.keys() {
        assert_eq!(c.signer_to_session.get(id), Some(&sid));
    }
}

/// A signer that disconnects mid-session rejoins with fresh commitments:
/// its stale ones are gone and it is responsive again on reconnect.
#[test]
fn a_disconnected_signer_rejoins_cleanly() {
    let (mut c, _) = coordinator_with_commitments(3);
    let (_, _, slots) = c.try_spawn_session().unwrap();
    let gone = *slots.keys().next().unwrap();
    c.signer_disconnected(gone);
    assert!(!c.signer_to_session.contains_key(&gone));
    assert!(!c.responsive_signers.contains(&gone));
    assert!(!c.commitment_queues.contains_key(&gone));

    let (_, kps) = dealer_generate(2, 3).unwrap();
    let kp = kps.values().next().unwrap();
    let (_, comm) = frost::round1::commit(kp.signing_share(), &mut rand::rngs::OsRng);
    let fresh = NonceSlotId {
        boot_epoch_id: 2,
        sequence_idx: 1,
    };
    c.register_commitments(gone, vec![(fresh, comm)]);
    assert!(c.responsive_signers.contains(&gone));
    assert_eq!(
        c.commitment_queues[&gone].front().map(|(s, _)| *s),
        Some(fresh)
    );
}

/// Replies that arrive after the session ended (the client already has its
/// answer) free their signers and keep their replacement commitments.
#[test]
fn ending_a_session_frees_its_signers() {
    let (mut c, _) = coordinator_with_commitments(3);
    let (sid, _, slots) = c.try_spawn_session().unwrap();
    let first = *slots.keys().next().unwrap();
    let before = c.commitment_queues[&first].len();
    c.end_session(sid);
    assert!(c.active_sessions.is_empty());
    for id in slots.keys() {
        assert!(c.responsive_signers.contains(id));
        assert!(!c.signer_to_session.contains_key(id));
    }
    // A late refusal still hands back its replacement commitment.
    let (_, kps) = dealer_generate(2, 3).unwrap();
    let (_, comm) = frost::round1::commit(
        kps.values().next().unwrap().signing_share(),
        &mut rand::rngs::OsRng,
    );
    let slot = NonceSlotId {
        boot_epoch_id: 1,
        sequence_idx: 999,
    };
    c.receive_refusal(sid, first, "late".into(), Some((slot, comm)));
    assert_eq!(c.commitment_queues[&first].len(), before + 1);
}
