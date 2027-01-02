//! A signer approves only the delegate and mesh explicitly configured
//! on that signer. The coordinator never selects a key on its behalf.

use crate::rpc::{CertTbs, EnrollmentCredential};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use yip_membership::revocation::{Delegation, Revocations};
use yip_membership::Cert;

pub const GRANT_SECS: u64 = 6 * 60 * 60;
pub const REFRESH_SECS: u64 = GRANT_SECS / 2;

#[derive(Debug, Clone)]
pub struct RevocationPolicy {
    pub network: [u8; 16],
    pub delegate: [u8; 32],
    /// The CA publishes delegation.bin. All signers read the controller's
    /// atomically replaced revoked.bin from this trusted state directory.
    pub directory: PathBuf,
}

impl RevocationPolicy {
    pub fn grant(&self, valid_from: u64) -> Delegation {
        Delegation {
            network: self.network,
            delegate: self.delegate,
            valid_from,
            valid_until: valid_from.saturating_add(GRANT_SECS),
            signature: [0; 64],
        }
    }

    pub(crate) fn approves(&self, message: &[u8], start: u64, now: u64, skew: u64) -> bool {
        let grant = self.grant(start);
        now.abs_diff(start) <= skew && grant.valid_at(start) && message == grant.signing_bytes()
    }

    pub fn check(
        &self,
        ca: [u8; 32],
        tbs: &CertTbs,
        credential: &EnrollmentCredential,
        now: u64,
    ) -> Result<(), String> {
        let who = self.subject(tbs, credential)?;
        self.check_journal(ca, who, now, &mut None)
    }

    fn subject(&self, tbs: &CertTbs, credential: &EnrollmentCredential) -> Result<Subject, String> {
        if tbs.network_id != self.network {
            return Err("certificate is for another revocation network".into());
        }
        let issued = match credential {
            EnrollmentCredential::BootstrapToken(token) => token.issued_at_unix,
            EnrollmentCredential::RenewalCert {
                existing_cert_bytes,
                ..
            } => {
                let cert =
                    Cert::decode(existing_cert_bytes).ok_or("invalid renewal certificate")?;
                cert.first_issued().unwrap_or(cert.not_before)
            }
        };
        Ok(Subject {
            member: tbs.member_pubkey,
            signing: tbs.member_sign_pubkey,
            issued,
        })
    }

    fn check_journal(
        &self,
        ca: [u8; 32],
        who: Subject,
        now: u64,
        cache: &mut Option<Verified>,
    ) -> Result<(), String> {
        // Reopen every time. The current file must be readable even on a cache
        // hit. A replacement may have the same length and modification time.
        let bytes = std::fs::File::open(self.directory.join("revoked.bin"))
            .and_then(Revocations::read_journal)
            .map_err(|e| format!("cannot read revocations: {e}"))?;
        let verified = match cache {
            Some(old)
                if old.ca == ca
                    && old.network == self.network
                    && old.bytes == bytes
                    && now >= old.verified_at =>
            {
                old
            }
            _ => {
                // Restoration checks upper bounds against the local clock.
                // Recheck those bounds after a backward clock adjustment.
                let set = Revocations::restore(&bytes, &[ca], &self.network, now)?;
                cache.insert(Verified {
                    ca,
                    network: self.network,
                    bytes,
                    verified_at: now,
                    set,
                })
            }
        };
        if verified.set.denies(&who.member, &who.signing, who.issued) {
            return Err("revoked enrolment".into());
        }
        Ok(())
    }

    pub(crate) async fn publish(&self, grant: Delegation) -> io::Result<()> {
        let directory = self.directory.clone();
        tokio::task::spawn_blocking(move || {
            publish_delegation(&directory, &grant, || {
                #[cfg(unix)]
                std::fs::File::open(&directory)?.sync_all()?;
                Ok(())
            })
        })
        .await
        .map_err(io::Error::other)?
    }
}

struct Subject {
    member: [u8; 32],
    signing: [u8; 32],
    issued: u64,
}

struct Verified {
    ca: [u8; 32],
    network: [u8; 16],
    bytes: Vec<u8>,
    verified_at: u64,
    set: Revocations,
}

/// One verified snapshot per coordinator or signer. Acquire the permit
/// asynchronously so a slow journal occupies only one blocking worker.
/// No signer state or signing material moves into that worker.
#[derive(Clone, Default)]
pub(crate) struct JournalCache(Arc<tokio::sync::Mutex<Option<Verified>>>);

impl JournalCache {
    pub(crate) async fn check(
        &self,
        policy: &RevocationPolicy,
        ca: [u8; 32],
        tbs: &CertTbs,
        credential: &EnrollmentCredential,
        now: u64,
    ) -> Result<(), String> {
        let who = policy.subject(tbs, credential)?;
        let policy = policy.clone();
        let mut cache = Arc::clone(&self.0).lock_owned().await;
        tokio::task::spawn_blocking(move || policy.check_journal(ca, who, now, &mut cache))
            .await
            .map_err(|e| format!("revocation journal worker failed: {e}"))?
    }
}

fn publish_delegation(
    directory: &Path,
    grant: &Delegation,
    sync_directory: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let tmp = directory.join("delegation.tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(&grant.encode())?;
    file.sync_all()?;
    std::fs::rename(tmp, directory.join("delegation.bin"))?;
    sync_directory()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::revocation::Revocation;

    #[tokio::test]
    async fn revocation_policy_binds_the_delegate_and_refuses_old_bootstrap_tokens() {
        let directory =
            std::env::temp_dir().join(format!("yip-grant-policy-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let delegate = SigningKey::from_bytes(&[2; 32]);
        let issuer = SigningKey::from_bytes(&[3; 32]);
        let ca = issuer.verifying_key().to_bytes();
        let policy = RevocationPolicy {
            directory: directory.clone(),
            network: [4; 16],
            delegate: delegate.verifying_key().to_bytes(),
        };
        let mut grant = policy.grant(100);
        assert_eq!(grant.valid_until, 21_700);
        assert_eq!(REFRESH_SECS, 10_800);
        let msg = grant.signing_bytes();
        assert!(policy.approves(&msg, 100, 110, 10));
        assert!(!policy.approves(&msg, 100, 111, 10));
        assert!(!policy.approves(&msg, 101, 101, 10));
        assert!(!policy.approves(&[], 100, 100, 10));
        grant.signature = issuer.sign(&msg).to_bytes();
        let tbs = CertTbs {
            version: 1,
            member_pubkey: [5; 32],
            member_sign_pubkey: [6; 32],
            network_id: policy.network,
            not_before: 150,
            not_after: 500,
            tags: Vec::new(),
        };
        let token = |issued_at_unix| {
            EnrollmentCredential::BootstrapToken(crate::policy::BootstrapToken {
                token_id: [7; 16],
                network_id: tbs.network_id,
                node_id: tbs.member_pubkey,
                node_sign_pubkey: tbs.member_sign_pubkey,
                node_ipv4: None,
                issued_at_unix,
                not_after_unix: 500,
                admin_signature: [0; 64],
            })
        };
        let path = directory.join("revoked.bin");
        assert!(policy.check(ca, &tbs, &token(150), 150).is_err());
        std::fs::write(&path, [1]).unwrap();
        assert!(policy.check(ca, &tbs, &token(150), 150).is_err());
        let entry = Revocation::issue(
            grant.clone(),
            &delegate,
            tbs.member_pubkey,
            tbs.member_sign_pubkey,
            149,
            149,
        )
        .unwrap();
        let mut set = Revocations::default();
        assert_eq!(set.apply(entry, &[ca], &policy.network, 149), Ok(true));
        std::fs::write(&path, set.journal()).unwrap();
        assert!(policy
            .check(ca, &tbs, &token(149), 150)
            .unwrap_err()
            .contains("revoked"));
        assert!(policy.check(ca, &tbs, &token(150), 150).is_ok());
        let other = CertTbs {
            network_id: [0; 16],
            ..tbs.clone()
        };
        assert!(policy.check(ca, &other, &token(150), 150).is_err());
        // Both enrolments use the same verified contents. The decision
        // remains specific to the credential, issuer and mesh.
        let cache = JournalCache::default();
        assert_eq!(
            cache
                .check(&policy, ca, &tbs, &token(149), 150)
                .await
                .unwrap_err(),
            "revoked enrolment"
        );
        cache
            .check(&policy, ca, &tbs, &token(150), 151)
            .await
            .unwrap();
        assert_eq!(cache.0.lock().await.as_ref().unwrap().verified_at, 150);
        assert!(cache
            .check(&policy, [0; 32], &tbs, &token(150), 151)
            .await
            .is_err());
        let other_policy = RevocationPolicy {
            network: other.network_id,
            ..policy.clone()
        };
        assert!(cache
            .check(&other_policy, ca, &other, &token(150), 151)
            .await
            .is_err());

        // An atomic replacement of identical length changes the cutoff.
        let seen = 150 + yip_membership::revocation::CLOCK_SKEW_SECS;
        let entry = Revocation::issue(
            grant,
            &delegate,
            tbs.member_pubkey,
            tbs.member_sign_pubkey,
            150,
            seen,
        )
        .unwrap();
        assert_eq!(set.apply(entry, &[ca], &policy.network, seen), Ok(true));
        let next = directory.join("next");
        std::fs::write(&next, set.journal()).unwrap();
        std::fs::rename(next, &path).unwrap();
        assert_eq!(
            cache
                .check(&policy, ca, &tbs, &token(150), 150)
                .await
                .unwrap_err(),
            "revoked enrolment"
        );
        // A backward clock adjustment puts the receipt outside tolerated skew.
        assert_eq!(
            cache
                .check(&policy, ca, &tbs, &token(151), 149)
                .await
                .unwrap_err(),
            "invalid revocation journal receipt"
        );
        std::fs::remove_file(path).unwrap();
        assert!(cache
            .check(&policy, ca, &tbs, &token(151), 151)
            .await
            .unwrap_err()
            .contains("cannot read revocations"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn delegation_publication_reports_failures_before_and_after_rename() {
        let directory = std::env::temp_dir().join(format!(
            "yip-grant-publish-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        let policy = RevocationPolicy {
            network: [1; 16],
            delegate: [2; 32],
            directory: directory.clone(),
        };
        let grant = policy.grant(200);
        let path = directory.join("delegation.bin");
        let tmp = directory.join("delegation.tmp");
        std::fs::write(&path, b"previous").unwrap();
        std::fs::create_dir(&tmp).unwrap();
        assert!(policy.publish(grant.clone()).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        std::fs::remove_dir(&tmp).unwrap();

        let err = publish_delegation(&directory, &grant, || {
            assert_eq!(std::fs::read(&path).unwrap(), grant.encode());
            assert!(!tmp.exists());
            Err(io::Error::other("directory sync failed"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "directory sync failed");
        policy.publish(grant.clone()).await.unwrap();
        assert_eq!(
            Delegation::decode(&std::fs::read(&path).unwrap()),
            Some(grant)
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}
