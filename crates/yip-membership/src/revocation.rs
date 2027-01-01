//! Mesh-scoped revocations (#372). Each notice carries a short-lived
//! delegation from the CA. A receiver needs only its existing CA pin.
//!
//! The cutoff applies to the original grant, so a renewal does not undo
//! a revocation. A later administrator-issued grant can readmit the node.

use crate::Cert;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;

const GRANT: &[u8] = b"yip/revocation-delegation/v1\0";
const NOTICE: &[u8] = b"yip/revocation/v1\0";
/// Same five-minute wall clock tolerance as the CA, controller and daemon
/// use for certificates. Signed times and stored receipt times stay exact.
pub const CLOCK_SKEW_SECS: u64 = 300;
pub const MAX_DELEGATION_SECS: u64 = 86_400;
pub const MAX_REVOCATIONS: usize = 4096;
pub const DELEGATION_LEN: usize = 16 + 32 + 8 + 8 + 64;
pub const NOTICE_LEN: usize = DELEGATION_LEN + 32 + 32 + 8 + 64;
pub const MAX_JOURNAL_BYTES: usize = MAX_REVOCATIONS * (8 + NOTICE_LEN);

type Key = [u8; 32];
type Mesh = [u8; 16];

fn verifies(key: &Key, message: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    })
}

/// The CA authorizes exactly one key to issue notices for a single mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub network: Mesh,
    pub delegate: Key,
    pub valid_from: u64,
    pub valid_until: u64,
    pub signature: [u8; 64],
}

impl Delegation {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DELEGATION_LEN);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.delegate);
        out.extend_from_slice(&self.valid_from.to_be_bytes());
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; DELEGATION_LEN] = bytes.try_into().ok()?;
        Some(Self {
            network: b[..16].try_into().ok()?,
            delegate: b[16..48].try_into().ok()?,
            valid_from: u64::from_be_bytes(b[48..56].try_into().ok()?),
            valid_until: u64::from_be_bytes(b[56..64].try_into().ok()?),
            signature: b[64..].try_into().ok()?,
        })
    }

    /// Both the threshold signers and a development CA sign these bytes.
    pub fn signing_bytes(&self) -> Vec<u8> {
        [GRANT, &self.encode()[..64]].concat()
    }

    /// The signed interval must be nonempty and bounded before accounting
    /// for clock differences. Its upper edge remains exclusive.
    pub fn valid_at(&self, now: u64) -> bool {
        self.valid_from < self.valid_until
            && self.valid_until - self.valid_from <= MAX_DELEGATION_SECS
            && self.valid_from <= now.saturating_add(CLOCK_SKEW_SECS)
            && now.saturating_sub(CLOCK_SKEW_SECS) < self.valid_until
            && VerifyingKey::from_bytes(&self.delegate).is_ok_and(|k| !k.is_weak())
    }

    pub fn verify(&self, roots: &[Key], network: &Mesh, now: u64) -> bool {
        if network != &self.network || !self.valid_at(now) {
            return false;
        }
        let message = self.signing_bytes();
        roots
            .iter()
            .any(|key| verifies(key, &message, &self.signature))
    }
}

/// Either public key identifies the original enrolment. The signature also
/// covers the entire grant so a notice cannot change networks or delegates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub grant: Delegation,
    pub member: Key,
    pub signing: Key,
    pub cutoff: u64,
    signature: [u8; 64],
}

impl Revocation {
    pub fn issue(
        grant: Delegation,
        key: &SigningKey,
        member: Key,
        signing: Key,
        cutoff: u64,
        now: u64,
    ) -> Option<Self> {
        // A controller behind the CA can use a freshly delivered grant.
        // Do not use a receiver's late-delivery tolerance to mint new notices.
        if grant.delegate != key.verifying_key().to_bytes()
            || !grant.valid_at(now)
            || now >= grant.valid_until
            || cutoff > now
        {
            return None;
        }
        let mut entry = Self {
            grant,
            member,
            signing,
            cutoff,
            signature: [0; 64],
        };
        entry.signature = key.sign(&entry.signing_bytes()).to_bytes();
        Some(entry)
    }

    fn signing_bytes(&self) -> Vec<u8> {
        [NOTICE, &self.encode()[..DELEGATION_LEN + 72]].concat()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NOTICE_LEN);
        out.extend_from_slice(&self.grant.encode());
        out.extend_from_slice(&self.member);
        out.extend_from_slice(&self.signing);
        out.extend_from_slice(&self.cutoff.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; NOTICE_LEN] = bytes.try_into().ok()?;
        let (grant, tail) = b.split_at(DELEGATION_LEN);
        Some(Self {
            grant: Delegation::decode(grant)?,
            member: tail[..32].try_into().ok()?,
            signing: tail[32..64].try_into().ok()?,
            cutoff: u64::from_be_bytes(tail[64..72].try_into().ok()?),
            signature: tail[72..].try_into().ok()?,
        })
    }

    /// Check delegation freshness at receipt. Once accepted, the identity
    /// cutoff survives a controller restart and expiration of the signing key.
    pub fn verify(&self, roots: &[Key], network: &Mesh, received_at: u64) -> bool {
        self.cutoff < self.grant.valid_until
            && self.cutoff <= received_at.saturating_add(CLOCK_SKEW_SECS)
            && self.grant.verify(roots, network, received_at)
            && verifies(&self.grant.delegate, &self.signing_bytes(), &self.signature)
    }
}

/// Bounded, monotonic per-network index. A full set refuses new entries
/// instead of evicting a live revocation. New attestations may extend the
/// forwarding lifetime of an existing cutoff after delegate rotation.
#[derive(Clone, Debug, Default)]
pub struct Revocations {
    records: BTreeMap<(Key, Key), (Revocation, u64)>,
    members: BTreeMap<Key, u64>,
    signers: BTreeMap<Key, u64>,
}

impl Revocations {
    pub fn get(&self, member: Key, signing: Key) -> Option<&Revocation> {
        self.records
            .get(&(member, signing))
            .map(|(notice, _)| notice)
    }

    pub fn records(&self) -> impl Iterator<Item = &Revocation> {
        self.records.values().map(|(r, _)| r)
    }

    pub fn apply(
        &mut self,
        notice: Revocation,
        roots: &[Key],
        network: &Mesh,
        received_at: u64,
    ) -> Result<bool, &'static str> {
        let id = (notice.member, notice.signing);
        if let Some((old, _)) = self.records.get(&id) {
            if (notice.cutoff, notice.grant.valid_until) <= (old.cutoff, old.grant.valid_until) {
                return Ok(false);
            }
        } else if self.records.len() >= MAX_REVOCATIONS {
            return Err("revocation log full");
        }
        if !notice.verify(roots, network, received_at) {
            return Err("invalid or expired revocation");
        }
        let cutoff = notice.cutoff;
        for (map, key) in [
            (&mut self.members, notice.member),
            (&mut self.signers, notice.signing),
        ] {
            map.entry(key)
                .and_modify(|old| *old = (*old).max(cutoff))
                .or_insert(cutoff);
        }
        self.records.insert(id, (notice, received_at));
        Ok(true)
    }

    /// For a trusted local snapshot only. A network peer must never choose
    /// the time at which a delegation was accepted.
    pub fn journal(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (notice, received) in self.records.values() {
            out.extend_from_slice(&received.to_be_bytes());
            out.extend_from_slice(&notice.encode());
        }
        out
    }

    /// Bound the read as well as the number of decoded notices. The extra
    /// byte distinguishes a full journal from a truncated oversized input.
    pub fn read_journal(reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
        use std::io::Read;
        let mut bytes = Vec::new();
        // 4096 notices, well below 2^32, so the widening cast cannot truncate.
        let limit = MAX_JOURNAL_BYTES as u64;
        reader
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oversized revocation journal",
            ));
        }
        Ok(bytes)
    }

    pub fn restore(
        bytes: &[u8],
        roots: &[Key],
        network: &Mesh,
        now: u64,
    ) -> Result<Self, &'static str> {
        let mut restored = Self::default();
        let (rows, tail) = bytes.as_chunks::<{ 8 + NOTICE_LEN }>();
        if !tail.is_empty() || bytes.len() > MAX_JOURNAL_BYTES {
            return Err("invalid revocation journal length");
        }
        for row in rows {
            let Ok(seen_bytes) = <[u8; 8]>::try_from(&row[..8]) else {
                return Err("invalid revocation journal receipt");
            };
            let seen = u64::from_be_bytes(seen_bytes);
            let entry = Revocation::decode(&row[8..]).ok_or("invalid revocation entry")?;
            // Receipt may be on another host. Bound all future timestamps
            // against this clock too, so the grant and cutoff cannot gain
            // a second skew interval through a later receipt. Validate
            // expiry at the original receipt, even after the grant lapses.
            if seen.max(entry.cutoff).max(entry.grant.valid_from)
                > now.saturating_add(CLOCK_SKEW_SECS)
                || !restored.apply(entry, roots, network, seen)?
            {
                return Err("invalid revocation journal receipt");
            }
        }
        Ok(restored)
    }

    pub fn denies(&self, member: &Key, signing: &Key, issued: u64) -> bool {
        self.members
            .get(member)
            .is_some_and(|&cutoff| issued <= cutoff)
            || self
                .signers
                .get(signing)
                .is_some_and(|&cutoff| issued <= cutoff)
    }

    pub fn denies_cert(&self, cert: &Cert) -> bool {
        self.denies(
            &cert.member_pubkey,
            &cert.member_sign_pubkey,
            cert.first_issued().unwrap_or(cert.not_before),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESH: Mesh = [8; 16];

    fn signed() -> (Key, SigningKey, Revocation) {
        signed_at(10, 20, 11)
    }

    fn signed_at(valid_from: u64, valid_until: u64, cutoff: u64) -> (Key, SigningKey, Revocation) {
        let root = SigningKey::from_bytes(&[7; 32]);
        let key = SigningKey::from_bytes(&[6; 32]);
        let mut grant = Delegation {
            network: MESH,
            delegate: key.verifying_key().to_bytes(),
            valid_from,
            valid_until,
            signature: [0; 64],
        };
        grant.signature = root.sign(&grant.signing_bytes()).to_bytes();
        let notice = Revocation::issue(grant, &key, [1; 32], [2; 32], cutoff, cutoff).unwrap();
        (root.verifying_key().to_bytes(), key, notice)
    }

    #[test]
    fn signed_lifetimes_and_mesh_are_checked_on_receipt() {
        let (ca, key, notice) = signed();
        let mut grant = notice.grant.clone();
        assert!(grant.valid_at(10));
        assert!(grant.valid_at(9));
        assert!(notice.verify(&[ca], &MESH, 11));
        assert!(notice.verify(&[ca], &MESH, 10));
        assert!(!notice.verify(&[ca], &MESH, 20 + CLOCK_SKEW_SECS));
        assert!(!notice.verify(&[ca], &[9; 16], 11));
        assert!(!notice.verify(&[key.verifying_key().to_bytes()], &MESH, 11));
        assert!(Revocation::issue(grant.clone(), &key, [0; 32], [2; 32], 12, 11).is_none());
        assert!(Revocation::issue(grant.clone(), &key, [0; 32], [2; 32], 12, 20).is_none());
        assert!(Revocation::issue(
            grant.clone(),
            &SigningKey::from_bytes(&[2; 32]),
            [0; 32],
            [2; 32],
            12,
            12
        )
        .is_none());
        grant.valid_until = 10 + MAX_DELEGATION_SECS;
        assert!(grant.valid_at(10));
        grant.valid_until += 1;
        assert!(!grant.valid_at(10));
        let mut bytes = notice.encode();
        assert_eq!(Revocation::decode(&bytes), Some(notice));
        assert!(Revocation::decode(&bytes[1..]).is_none());
        for i in [0, 16, 55, 63, 64, 128, 160, 199, 200] {
            bytes[i] ^= 1;
            assert!(!Revocation::decode(&bytes).unwrap().verify(&[ca], &MESH, 12));
            bytes[i] ^= 1;
        }
    }

    #[test]
    fn revocation_crosses_clocks_without_moving_the_cutoff() {
        assert_eq!(CLOCK_SKEW_SECS, 300);
        let (ca, key, entry) = signed_at(1_000, 2_000, 1_010);
        let grant = &entry.grant;
        assert!(!grant.valid_at(699));
        assert!(grant.valid_at(700));
        assert!(grant.valid_at(2_299));
        assert!(!grant.valid_at(2_300));
        // A newly issued CA delegation reaches a controller whose clock
        // is slow. A signer cannot use the delivery grace after expiry.
        let issue = |now| Revocation::issue(grant.clone(), &key, [1; 32], [2; 32], now, now);
        assert!(issue(699).is_none());
        let slow = issue(700).unwrap();
        assert!(slow.verify(&[ca], &MESH, 1_000));
        assert!(issue(2_000).is_none());
        assert!(!entry.verify(&[ca], &MESH, 709));
        assert!(entry.verify(&[ca], &MESH, 710));
        assert!(entry.verify(&[ca], &MESH, 2_299));
        assert!(!entry.verify(&[ca], &MESH, 2_300));

        let mut set = Revocations::default();
        assert_eq!(set.apply(entry.clone(), &[ca], &MESH, 710), Ok(true));
        assert!(set.denies(&entry.member, &entry.signing, 1_010));
        assert!(!set.denies(&entry.member, &entry.signing, 1_011));
        assert_eq!(set.get(entry.member, entry.signing), Some(&entry));

        // A notice signed for a cutoff at expiry is invalid even though
        // a receiver can still process an earlier one at that time.
        let mut late = entry;
        late.cutoff = late.grant.valid_until;
        late.signature = key.sign(&late.signing_bytes()).to_bytes();
        assert!(!late.verify(&[ca], &MESH, 2_000));
    }

    #[test]
    fn journal_skew_is_bounded_once_across_hosts() {
        let (ca, key, entry) = signed_at(1_000, 2_000, 1_010);
        let journal = |notice, seen| {
            let mut set = Revocations::default();
            assert_eq!(set.apply(notice, &[ca], &MESH, seen), Ok(true));
            set.journal()
        };
        let restore = |bytes: &[u8], now| Revocations::restore(bytes, &[ca], &MESH, now);
        let bytes = journal(entry.clone(), 1_300);
        assert_eq!(restore(&bytes, 1_000).unwrap().journal(), bytes);
        assert!(restore(&bytes, 999).is_err());
        // The receipt can be in the future by up to 300 s, but neither
        // a controller's cutoff nor the CA's start can add another 300 s.
        let bytes = journal(entry.clone(), 710);
        assert_eq!(restore(&bytes, 710).unwrap().journal(), bytes);
        assert!(restore(&bytes, 709).is_err());
        let slow = Revocation::issue(entry.grant, &key, [1; 32], [2; 32], 700, 700).unwrap();
        let bytes = journal(slow, 700);
        assert_eq!(restore(&bytes, 700).unwrap().journal(), bytes);
        assert!(restore(&bytes, 699).is_err());
        // Restore checks the exact original receipt, even after expiry.
        assert_eq!(restore(&bytes, u64::MAX).unwrap().journal(), bytes);
        let mut expired = bytes;
        expired[..8].copy_from_slice(&2_300u64.to_be_bytes());
        assert!(restore(&expired, u64::MAX).is_err());
    }

    #[test]
    fn skew_never_repairs_empty_or_inverted_lifetimes_or_wraps_the_clock() {
        let (ca, _, entry) = signed_at(u64::MAX - 10, u64::MAX, u64::MAX - 1);
        assert!(entry.verify(&[ca], &MESH, u64::MAX));
        let mut grant = entry.grant;
        grant.valid_until = grant.valid_from;
        assert!(!grant.valid_at(grant.valid_from));
        grant.valid_until -= 1;
        assert!(!grant.valid_at(grant.valid_from));
    }

    #[test]
    fn both_identities_keep_the_highest_cutoff_after_restart() {
        let (ca, key, entry) = signed();
        let mut set = Revocations::default();
        assert_eq!(set.apply(entry.clone(), &[ca], &MESH, 11), Ok(true));
        assert_eq!(set.apply(entry.clone(), &[ca], &MESH, 11), Ok(false));
        let new = Revocation::issue(
            entry.grant.clone(),
            &key,
            entry.member,
            entry.signing,
            15,
            15,
        )
        .unwrap();
        assert_eq!(set.apply(new, &[ca], &MESH, 15), Ok(true));
        assert_eq!(set.apply(entry.clone(), &[ca], &MESH, 16), Ok(false));
        let bytes = set.journal();
        assert_eq!(bytes.len(), NOTICE_LEN + 8);
        assert!(Revocations::restore(&bytes[1..], &[ca], &MESH, 30).is_err());
        assert!(Revocations::restore(&bytes, &[ca], &MESH, 14).is_ok());
        let restored = Revocations::restore(&bytes, &[ca], &MESH, 30 + CLOCK_SKEW_SECS).unwrap();
        assert!(restored.denies(&entry.member, &[0; 32], 15));
        assert!(restored.denies(&[0; 32], &entry.signing, 15));
        assert!(!restored.denies(&entry.member, &entry.signing, 16));
        assert!(!restored.denies(&[0; 32], &[0; 32], 0));
    }

    #[test]
    fn revocation_messages_and_journal_have_exact_lengths() {
        use crate::GossipMsg;
        let (ca, _, notice) = signed();
        let mut grant_body = b"yip/revocation-delegation/v1\0".to_vec();
        grant_body.extend_from_slice(&notice.grant.encode()[..64]);
        assert_eq!(notice.grant.signing_bytes(), grant_body);
        let mut notice_body = b"yip/revocation/v1\0".to_vec();
        notice_body.extend_from_slice(&notice.encode()[..200]);
        assert_eq!(notice.signing_bytes(), notice_body);
        let member = notice.member;
        let signing = notice.signing;
        let mut set = Revocations::default();
        assert_eq!(
            set.apply(notice.clone(), &[ca], &MESH, 20 + CLOCK_SKEW_SECS),
            Err("invalid or expired revocation")
        );
        assert_eq!(set.apply(notice.clone(), &[ca], &MESH, 11), Ok(true));
        let mut cert = Cert {
            version: 1,
            member_pubkey: member,
            member_sign_pubkey: signing,
            network_id: MESH,
            not_before: 12,
            not_after: 25,
            tags: Vec::new(),
            ca_sig: [0; 64],
        };
        assert!(!set.denies_cert(&cert));
        cert.set_first_issued(11);
        assert!(set.denies_cert(&cert));
        assert_eq!(set.get(member, signing), Some(&notice));
        assert_eq!(set.records().collect::<Vec<_>>(), vec![&notice]);
        for msg in [
            GossipMsg::Revocation(Box::new(notice)),
            GossipMsg::RevocationDigest {
                member,
                signing,
                cutoff: 11,
                valid_until: 20,
            },
            GossipMsg::RevocationPull { member, signing },
        ] {
            let mut bytes = Vec::new();
            msg.encode(&mut bytes);
            assert_eq!(GossipMsg::decode(&bytes), Some(msg));
            bytes.push(0);
            assert!(GossipMsg::decode(&bytes).is_none());
        }
        assert_eq!(MAX_JOURNAL_BYTES, 4096 * (8 + 264));
        let bytes = vec![1; MAX_JOURNAL_BYTES + 1];
        assert_eq!(
            Revocations::read_journal(&bytes[..MAX_JOURNAL_BYTES])
                .unwrap()
                .len(),
            MAX_JOURNAL_BYTES
        );
        assert!(Revocations::read_journal(&bytes[..]).is_err());
        assert!(Revocations::restore(&bytes, &[ca], &MESH, 11).is_err());
        // A full journal reaches signature validation. One row more must
        // fail the size check before any signature work.
        let oversized = vec![0; MAX_JOURNAL_BYTES + 8 + NOTICE_LEN];
        assert_eq!(
            Revocations::restore(&oversized, &[ca], &MESH, 11).unwrap_err(),
            "invalid revocation journal length"
        );
        assert_eq!(
            Revocations::restore(&oversized[..MAX_JOURNAL_BYTES], &[ca], &MESH, 11).unwrap_err(),
            "invalid or expired revocation"
        );
        assert!(Revocations::restore(&set.journal(), &[ca], &MESH, 11).is_ok());
        let mut duplicate = set.journal();
        duplicate.extend_from_slice(&set.journal());
        assert!(Revocations::restore(&duplicate, &[ca], &MESH, 11).is_err());
    }

    #[test]
    fn full_journal_keeps_existing_cutoffs_and_refuses_a_new_identity() {
        let (ca, _, entry) = signed();
        let mut set = Revocations::default();
        for i in 0..MAX_REVOCATIONS {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            set.records
                .insert((key, entry.signing), (entry.clone(), 11));
        }
        assert_eq!(
            set.apply(entry.clone(), &[ca], &MESH, 11),
            Err("revocation log full")
        );
        set.records.pop_first();
        assert_eq!(set.apply(entry.clone(), &[ca], &MESH, 11), Ok(true));
        assert_eq!(set.apply(entry, &[ca], &MESH, 11), Ok(false));
        assert_eq!(set.journal().len(), MAX_JOURNAL_BYTES);
    }
}
