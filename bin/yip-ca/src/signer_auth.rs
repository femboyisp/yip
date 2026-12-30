//! Proof that a connection claiming to be signer *i* holds signer *i*'s share.
//!
//! The coordinator sends a fresh challenge, and the signer signs it, together
//! with the nonce commitments it publishes, with its FROST signing share. The
//! coordinator checks that against the signer's verifying share, which is in
//! the public key package. Without this, anyone who can reach the coordinator
//! could take a signer's place, receive the requests meant for it, and get it
//! banished by answering with a bad share.
//!
//! This authenticates the start of the connection, not the channel: whoever
//! controls the network between a signer and the coordinator can still
//! interfere with it.

use frost_ed25519 as frost;
use rand::rngs::OsRng;
use zeroize::Zeroize;

use crate::rpc::NonceSlotId;

/// Domain separation: no certificate, policy or token body starts like this,
/// so a coordinator cannot use the challenge to get anything else signed.
pub const SIGNER_HELLO_CONTEXT: &[u8] = b"YIP-CA-SIGNER-HELLO-V1";

/// Preprocessed nonce commitments, as a signer publishes them.
pub type Commitments = [(NonceSlotId, frost::round1::SigningCommitments)];

fn signing_bytes(
    group: &frost::keys::PublicKeyPackage,
    challenge: &[u8; 32],
    signer_id: &frost::Identifier,
    boot_epoch_id: u128,
    commitments: &Commitments,
) -> Result<Vec<u8>, String> {
    let mut out = SIGNER_HELLO_CONTEXT.to_vec();
    out.extend(
        group
            .verifying_key()
            .serialize()
            .map_err(|e| format!("group key: {e}"))?,
    );
    out.extend_from_slice(challenge);
    out.extend(
        postcard::to_allocvec(&(signer_id, boot_epoch_id, commitments))
            .map_err(|e| format!("encode commitments: {e}"))?,
    );
    Ok(out)
}

/// Signs `challenge` and `commitments` with the share in `key_package`.
pub fn prove(
    key_package: &frost::keys::KeyPackage,
    group: &frost::keys::PublicKeyPackage,
    challenge: &[u8; 32],
    boot_epoch_id: u128,
    commitments: &Commitments,
) -> Result<[u8; 64], String> {
    let id = key_package.identifier();
    let msg = signing_bytes(group, challenge, id, boot_epoch_id, commitments)?;
    let mut share = key_package.signing_share().serialize();
    let key = frost::SigningKey::deserialize(&share);
    share.zeroize();
    key.map_err(|e| format!("signing share: {e}"))?
        .sign(OsRng, &msg)
        .serialize()
        .map_err(|e| format!("encode proof: {e}"))?
        .try_into()
        .map_err(|_| "proof is not 64 bytes".to_string())
}

/// Checks a [`prove`] result for `signer_id`, which must be in `group`.
pub fn verify(
    group: &frost::keys::PublicKeyPackage,
    challenge: &[u8; 32],
    signer_id: &frost::Identifier,
    boot_epoch_id: u128,
    commitments: &Commitments,
    proof: &[u8; 64],
) -> Result<(), String> {
    let share = group
        .verifying_shares()
        .get(signer_id)
        .ok_or("not a signer of this CA")?
        .serialize()
        .map_err(|e| format!("verifying share: {e}"))?;
    let msg = signing_bytes(group, challenge, signer_id, boot_epoch_id, commitments)?;
    let sig = frost::Signature::deserialize(proof).map_err(|_| "malformed signer proof")?;
    frost::VerifyingKey::deserialize(&share)
        .map_err(|e| format!("verifying share: {e}"))?
        .verify(&msg, &sig)
        .map_err(|_| "signer proof does not match its key share".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer_daemon::EphemeralNonceVault;
    use crate::threshold::dealer_generate;

    #[test]
    fn only_the_share_holder_can_prove_and_only_what_it_signed() {
        let (group, keys) = dealer_generate(2, 3).unwrap();
        let mut keys = keys.into_values();
        let (one, two) = (keys.next().unwrap(), keys.next().unwrap());
        let mut vault = EphemeralNonceVault::new(true).unwrap();
        let comms = vault.preprocess_batch(one.signing_share(), 2).unwrap();
        let (epoch, nonce) = (vault.boot_epoch_id(), [7; 32]);
        let proof = prove(&one, &group, &nonce, epoch, &comms).unwrap();
        let id = one.identifier();

        verify(&group, &nonce, id, epoch, &comms, &proof).unwrap();
        // Another signer's id, challenge, epoch or commitments.
        let other = two.identifier();
        assert!(verify(&group, &nonce, other, epoch, &comms, &proof).is_err());
        assert!(verify(&group, &[8; 32], id, epoch, &comms, &proof).is_err());
        assert!(verify(&group, &nonce, id, epoch ^ 1, &comms, &proof).is_err());
        assert!(verify(&group, &nonce, id, epoch, &comms[..1], &proof).is_err());
        assert!(verify(&group, &nonce, id, epoch, &comms, &[0; 64]).is_err());

        // The same id in an unrelated CA, and an id outside this one.
        let (_, foreign) = dealer_generate(2, 3).unwrap();
        let impostor = foreign.into_values().next().unwrap();
        assert_eq!(impostor.identifier(), id);
        let forged = prove(&impostor, &group, &nonce, epoch, &comms).unwrap();
        assert!(verify(&group, &nonce, id, epoch, &comms, &forged).is_err());
        let outside = frost::Identifier::try_from(9u16).unwrap();
        let err = verify(&group, &nonce, &outside, epoch, &comms, &proof).unwrap_err();
        assert!(err.contains("not a signer"), "{err}");
    }
}
