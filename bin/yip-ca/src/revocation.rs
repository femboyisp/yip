//! A signer approves only the delegate and mesh explicitly configured
//! on that signer. The coordinator never selects a key on its behalf.

use crate::rpc::{CertTbs, EnrollmentCredential};
use std::path::PathBuf;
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
        if tbs.network_id != self.network {
            return Err("certificate is for another revocation network".into());
        }
        let path = self.directory.join("revoked.bin");
        let bytes = std::fs::File::open(path)
            .and_then(Revocations::read_journal)
            .map_err(|e| format!("cannot read revocations: {e}"))?;
        let set = Revocations::restore(&bytes, &[ca], &self.network, now)?;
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
        if set.denies(&tbs.member_pubkey, &tbs.member_sign_pubkey, issued) {
            return Err("revoked enrolment".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::revocation::Revocation;

    #[test]
    fn revocation_policy_binds_the_delegate_and_refuses_old_bootstrap_tokens() {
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
            grant,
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
        std::fs::remove_dir_all(directory).unwrap();
    }
}
