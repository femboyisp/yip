use std::collections::{BTreeMap, BTreeSet, VecDeque};

use frost_ed25519 as frost;

use crate::rpc::NonceSlotId;

/// Active concurrent FROST signing session.
pub struct RoastSession {
    pub session_id: u128,
    pub participants: BTreeSet<frost::Identifier>,
    pub signing_package: frost::SigningPackage,
    pub collected_shares: BTreeMap<frost::Identifier, frost::round2::SignatureShare>,
    /// Why a participant refused to sign; the session cannot complete then.
    pub refusal: Option<String>,
}

/// ROAST Coordinator (Ruffing et al., CCS 2022) wrapping preprocessed FROST(Ed25519, SHA-512).
/// Automatically spawns parallel sessions with available signers so up to n-t stalling or
/// malicious signers cannot delay certificate issuance.
pub struct RoastCoordinator {
    pub threshold: usize,
    pub pubkey_package: frost::keys::PublicKeyPackage,
    pub message: Vec<u8>,
    /// Signers currently available (not busy in an in-flight session).
    pub responsive_signers: BTreeSet<frost::Identifier>,
    /// Preprocessed commitments per signer.
    pub commitment_queues:
        BTreeMap<frost::Identifier, VecDeque<(NonceSlotId, frost::round1::SigningCommitments)>>,
    /// Active concurrent sessions.
    pub active_sessions: BTreeMap<u128, RoastSession>,
    /// Maps a busy signer to the session_id it is currently serving.
    pub signer_to_session: BTreeMap<frost::Identifier, u128>,
    /// Malicious signers detected via verify_signature_share failure.
    pub banished_signers: BTreeSet<frost::Identifier>,
    /// Current proactive share-refresh epoch (#493).
    pub refresh_epoch: u64,
    /// When true, new ROAST sessions and commitment registrations are fenced
    /// while a proactive share refresh is completing.
    refresh_in_progress: bool,
    /// Minimum session ID belonging to the current `refresh_epoch` (#493).
    /// Replies for earlier sessions drop any `replenish` commitments so stale
    /// pre-refresh slots cannot re-enter the post-refresh pool.
    min_epoch_session_id: u128,
    next_session_id: u128,
}

impl RoastCoordinator {
    /// Creates a fresh ROAST coordinator for a target message buffer.
    pub fn new(
        threshold: usize,
        pubkey_package: frost::keys::PublicKeyPackage,
        message: Vec<u8>,
    ) -> Self {
        Self {
            threshold,
            pubkey_package,
            message,
            responsive_signers: BTreeSet::new(),
            commitment_queues: BTreeMap::new(),
            active_sessions: BTreeMap::new(),
            signer_to_session: BTreeMap::new(),
            banished_signers: BTreeSet::new(),
            refresh_epoch: 0,
            refresh_in_progress: false,
            min_epoch_session_id: 0,
            next_session_id: 1,
        }
    }

    /// Fences the coordinator before a proactive share refresh (#493).
    /// Refuses while any ROAST session is still active.
    pub fn begin_refresh(&mut self) -> Result<(), &'static str> {
        if self.refresh_in_progress {
            return Err("refresh already in progress");
        }
        if !self.active_sessions.is_empty() {
            return Err("cannot begin refresh while ROAST sessions are active");
        }
        self.refresh_in_progress = true;
        Ok(())
    }

    /// Clears the refresh fence without advancing the epoch (e.g. after an
    /// aborted refresh ceremony).
    pub fn abort_refresh(&mut self) {
        self.refresh_in_progress = false;
    }

    /// Installs the refreshed `PublicKeyPackage` for `new_epoch`, clearing all
    /// pre-refresh commitments so commitments can never be mixed across epochs (#493).
    pub fn complete_refresh(
        &mut self,
        new_epoch: u64,
        new_pubkey_package: frost::keys::PublicKeyPackage,
    ) -> Result<(), &'static str> {
        if !self.refresh_in_progress {
            return Err("no refresh in progress");
        }
        if !self.active_sessions.is_empty() {
            return Err("cannot complete refresh while ROAST sessions are active");
        }
        if Some(new_epoch) != self.refresh_epoch.checked_add(1) {
            return Err("refresh_epoch must advance monotonically by 1");
        }
        if new_pubkey_package.verifying_key() != self.pubkey_package.verifying_key() {
            return Err("refreshed public key package changed group verifying key");
        }
        if new_pubkey_package.min_signers()
            != Some(u16::try_from(self.threshold).unwrap_or(u16::MAX))
        {
            return Err("refreshed public key package changed threshold (CVE-2025-58359 guard)");
        }
        self.pubkey_package = new_pubkey_package;
        self.refresh_epoch = new_epoch;
        self.min_epoch_session_id = self.next_session_id;
        self.commitment_queues.clear();
        self.responsive_signers.clear();
        self.signer_to_session.clear();
        self.refresh_in_progress = false;
        Ok(())
    }

    /// Registers a batch of preprocessed commitments from a signer and marks it responsive.
    pub fn register_commitments(
        &mut self,
        signer_id: frost::Identifier,
        commitments: Vec<(NonceSlotId, frost::round1::SigningCommitments)>,
    ) {
        if self.refresh_in_progress || self.banished_signers.contains(&signer_id) {
            return;
        }
        let queue = self.commitment_queues.entry(signer_id).or_default();
        queue.extend(commitments);
        if !self.signer_to_session.contains_key(&signer_id) {
            self.responsive_signers.insert(signer_id);
        }
    }

    /// Attempts to spawn a new parallel FROST session if `responsive_signers` has at least `threshold`
    /// signers with available preprocessed commitments.
    pub fn try_spawn_session(
        &mut self,
    ) -> Option<(
        u128,
        frost::SigningPackage,
        BTreeMap<frost::Identifier, NonceSlotId>,
    )> {
        if self.refresh_in_progress {
            return None;
        }
        let eligible: Vec<frost::Identifier> = self
            .responsive_signers
            .iter()
            .copied()
            .filter(|id| {
                !self.banished_signers.contains(id)
                    && self
                        .commitment_queues
                        .get(id)
                        .is_some_and(|q| !q.is_empty())
            })
            .take(self.threshold)
            .collect();

        if eligible.len() < self.threshold {
            return None;
        }

        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.checked_add(1)?;

        let mut commitments_map = BTreeMap::new();
        let mut slot_map = BTreeMap::new();
        let mut participants = BTreeSet::new();

        for id in eligible {
            self.responsive_signers.remove(&id);
            self.signer_to_session.insert(id, session_id);
            let (slot_id, comm) = self
                .commitment_queues
                .get_mut(&id)
                .and_then(|q| q.pop_front())?;
            commitments_map.insert(id, comm);
            slot_map.insert(id, slot_id);
            participants.insert(id);
        }

        let signing_package = frost::SigningPackage::new(commitments_map, &self.message);

        self.active_sessions.insert(
            session_id,
            RoastSession {
                session_id,
                participants,
                signing_package: signing_package.clone(),
                collected_shares: BTreeMap::new(),
                refusal: None,
            },
        );

        Some((session_id, signing_package, slot_map))
    }

    fn enqueue_replenish(
        &mut self,
        signer_id: frost::Identifier,
        session_id: u128,
        replenish: Option<(NonceSlotId, frost::round1::SigningCommitments)>,
    ) {
        if let Some(rep) = replenish {
            if !self.refresh_in_progress
                && !self.banished_signers.contains(&signer_id)
                && session_id >= self.min_epoch_session_id
            {
                self.commitment_queues
                    .entry(signer_id)
                    .or_default()
                    .push_back(rep);
            }
        }
    }

    /// Receives and verifies a partial SignatureShare from `signer_id`.
    /// Immediately isolates culprits via `verify_signature_share`, returns honest signers
    /// to the responsive pool, and completes signing as soon as any session gathers `threshold` shares.
    pub fn receive_share(
        &mut self,
        session_id: u128,
        signer_id: frost::Identifier,
        share: frost::round2::SignatureShare,
        replenish: Option<(NonceSlotId, frost::round1::SigningCommitments)>,
    ) -> Result<Option<frost::Signature>, frost::Error> {
        let session = match self.active_sessions.get_mut(&session_id) {
            Some(s) => s,
            None => {
                // The session ended first; keep the signer's pool full unless
                // fenced, banished, or replying to a pre-refresh session.
                self.enqueue_replenish(signer_id, session_id, replenish);
                return Ok(None);
            }
        };

        if !session.participants.contains(&signer_id) {
            return Ok(None);
        }

        let verifying_share = self
            .pubkey_package
            .verifying_shares()
            .get(&signer_id)
            .ok_or(frost::Error::UnknownIdentifier)?;

        // Identifiable abort: verify this individual signer's share
        if let Err(err) = frost_core::verify_signature_share(
            signer_id,
            verifying_share,
            &share,
            &session.signing_package,
            self.pubkey_package.verifying_key(),
        ) {
            self.banished_signers.insert(signer_id);
            self.signer_to_session.remove(&signer_id);
            return Err(err);
        }

        // Record share and aggregate once threshold is reached, then release
        // the `session` borrow before mutating coordinator queues.
        session.collected_shares.insert(signer_id, share);

        let final_sig = if session.collected_shares.len() == self.threshold {
            Some(frost::aggregate(
                &session.signing_package,
                &session.collected_shares,
                &self.pubkey_package,
            )?)
        } else {
            None
        };

        // Replenish commitment and return signer to responsive set.
        self.enqueue_replenish(signer_id, session_id, replenish);
        self.signer_to_session.remove(&signer_id);
        self.responsive_signers.insert(signer_id);

        Ok(final_sig)
    }

    /// A participant refused to sign session `session_id` (its policy check
    /// failed, or its nonce was gone). The session is marked refused, and the
    /// signer goes back to the responsive pool: a refusal is an answer, not a
    /// fault, and must not take the signer out of the quorum.
    pub fn receive_refusal(
        &mut self,
        session_id: u128,
        signer_id: frost::Identifier,
        reason: String,
        replenish: Option<(NonceSlotId, frost::round1::SigningCommitments)>,
    ) {
        self.enqueue_replenish(signer_id, session_id, replenish);
        if let Some(session) = self.active_sessions.get_mut(&session_id) {
            if session.participants.contains(&signer_id) {
                session.refusal.get_or_insert(reason);
            }
        }
        self.release(signer_id, session_id);
    }

    /// Ends session `session_id`: drops it and returns every participant
    /// still marked busy with it to the pool, so a reply that arrives after
    /// the client got its answer does not leave its signer stuck.
    pub fn end_session(&mut self, session_id: u128) {
        if let Some(session) = self.active_sessions.remove(&session_id) {
            for id in session.participants {
                self.release(id, session_id);
            }
        }
    }

    /// Frees `signer_id` if it is busy with `session_id`.
    fn release(&mut self, signer_id: frost::Identifier, session_id: u128) {
        if self.signer_to_session.get(&signer_id) == Some(&session_id) {
            self.signer_to_session.remove(&signer_id);
            if !self.banished_signers.contains(&signer_id) {
                self.responsive_signers.insert(signer_id);
            }
        }
    }

    /// A signer's connection closed: forget its state, so it rejoins cleanly
    /// (with fresh commitments from its new boot epoch) when it reconnects.
    pub fn signer_disconnected(&mut self, signer_id: frost::Identifier) {
        self.responsive_signers.remove(&signer_id);
        self.signer_to_session.remove(&signer_id);
        self.commitment_queues.remove(&signer_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threshold::{dealer_generate, refresh::proactive_refresh};

    #[test]
    fn refresh_epoch_fences_active_sessions_and_drains_pre_refresh_commitments() {
        let (pkp, kps) = dealer_generate(2, 3).unwrap();
        let mut coord = RoastCoordinator::new(2, pkp.clone(), b"cert-tbs".to_vec());
        let mut rng = rand::rngs::OsRng;

        for (seq, (&id, kp)) in kps.iter().enumerate() {
            let (_, comm) = frost::round1::commit(kp.signing_share(), &mut rng);
            let slot = NonceSlotId {
                boot_epoch_id: 1,
                sequence_idx: seq as u64,
            };
            coord.register_commitments(id, vec![(slot, comm)]);
        }

        // Spawn an active session; begin_refresh must refuse while active.
        let (sid, _pkg, _slots) = coord.try_spawn_session().expect("spawn session");
        assert!(coord.begin_refresh().is_err());

        // End active session; now begin_refresh succeeds and fences spawning & registration.
        coord.end_session(sid);
        coord.begin_refresh().unwrap();
        assert!(coord.try_spawn_session().is_none());
        let (&first_id, first_kp) = kps.iter().next().unwrap();
        let (_, late_comm) = frost::round1::commit(first_kp.signing_share(), &mut rng);
        coord.register_commitments(
            first_id,
            vec![(
                NonceSlotId {
                    boot_epoch_id: 1,
                    sequence_idx: 99,
                },
                late_comm,
            )],
        );
        assert!(coord
            .commitment_queues
            .get(&first_id)
            .is_none_or(VecDeque::is_empty));

        // Duplicate begin_refresh fails; abort_refresh clears the fence without advancing epoch.
        assert!(coord.begin_refresh().is_err());
        coord.abort_refresh();
        assert_eq!(coord.refresh_epoch, 0);
        // complete_refresh requires an in-progress refresh.
        assert!(coord.complete_refresh(1, pkp.clone()).is_err());

        // Perform a proactive refresh and complete epoch 1.
        coord.begin_refresh().unwrap();
        let refreshed = proactive_refresh(&kps, 2).unwrap();
        let mut verifying_shares = BTreeMap::new();
        for (&id, kp) in &refreshed {
            verifying_shares.insert(id, *kp.verifying_share());
        }
        let refreshed_pkp =
            frost::keys::PublicKeyPackage::new(verifying_shares, *pkp.verifying_key(), Some(2));
        // Reject non-monotonic epoch, changed group key, and changed threshold.
        assert!(coord.complete_refresh(2, refreshed_pkp.clone()).is_err());
        let (other_pkp, _) = dealer_generate(2, 3).unwrap();
        assert!(coord.complete_refresh(1, other_pkp).is_err());
        let bad_threshold_pkp = frost::keys::PublicKeyPackage::new(
            refreshed_pkp.verifying_shares().clone(),
            *pkp.verifying_key(),
            Some(3),
        );
        assert!(coord.complete_refresh(1, bad_threshold_pkp).is_err());

        coord.complete_refresh(1, refreshed_pkp).unwrap();
        assert_eq!(coord.refresh_epoch, 1);
        assert!(coord.commitment_queues.is_empty());
        assert!(coord.responsive_signers.is_empty());

        // Late replenish commitments from pre-refresh sessions must be dropped.
        let (_, stale_rep) = frost::round1::commit(first_kp.signing_share(), &mut rng);
        let stale_slot = NonceSlotId {
            boot_epoch_id: 1,
            sequence_idx: 200,
        };
        let dummy_share = frost::round2::SignatureShare::deserialize(&[0u8; 32]).unwrap();
        let _ = coord.receive_share(sid, first_id, dummy_share, Some((stale_slot, stale_rep)));
        assert!(coord.commitment_queues.is_empty());
        coord.receive_refusal(sid, first_id, "late".into(), Some((stale_slot, stale_rep)));
        assert!(coord.commitment_queues.is_empty());

        // Post-refresh commitments and ROAST signing complete cleanly.
        let mut nonces = BTreeMap::new();
        for (seq, (&id, kp)) in refreshed.iter().enumerate() {
            let (n, comm) = frost::round1::commit(kp.signing_share(), &mut rng);
            nonces.insert(id, n);
            coord.register_commitments(
                id,
                vec![(
                    NonceSlotId {
                        boot_epoch_id: 2,
                        sequence_idx: seq as u64,
                    },
                    comm,
                )],
            );
        }
        let (sid2, pkg2, slots2) = coord.try_spawn_session().expect("post-refresh spawn");
        assert_eq!(sid2, coord.min_epoch_session_id);
        let mut sig = None;
        for (rep_seq, id) in slots2.keys().enumerate() {
            let n = nonces.remove(id).unwrap();
            let share = frost::round2::sign(&pkg2, &n, &refreshed[id]).unwrap();
            let (_, rep_comm) = frost::round1::commit(refreshed[id].signing_share(), &mut rng);
            let rep_slot = NonceSlotId {
                boot_epoch_id: 2,
                sequence_idx: 100 + rep_seq as u64,
            };
            sig = coord
                .receive_share(sid2, *id, share, Some((rep_slot, rep_comm)))
                .unwrap();
            assert_eq!(coord.commitment_queues.get(id).map(VecDeque::len), Some(1));
        }
        assert!(sig.is_some());

        // Replenish commitments for current epoch are dropped while fenced or banished.
        coord.end_session(sid2);
        coord.commitment_queues.clear();
        let (_, fresh_rep) = frost::round1::commit(refreshed[&first_id].signing_share(), &mut rng);
        let fresh_slot = NonceSlotId {
            boot_epoch_id: 2,
            sequence_idx: 300,
        };
        coord.begin_refresh().unwrap();
        coord.receive_refusal(
            sid2,
            first_id,
            "fenced".into(),
            Some((fresh_slot, fresh_rep)),
        );
        assert!(coord.commitment_queues.is_empty());
        coord.abort_refresh();

        coord.banished_signers.insert(first_id);
        coord.receive_refusal(
            sid2,
            first_id,
            "banished".into(),
            Some((fresh_slot, fresh_rep)),
        );
        assert!(coord.commitment_queues.is_empty());
    }
}
