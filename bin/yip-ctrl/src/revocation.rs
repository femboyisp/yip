//! Administrator-requested, CA-delegated revocations. A notice and its
//! receipt time are committed to the local journal before removal is sent.

use crate::relay_http::read_signing_key;
use crate::store::{decode_hex, decode_hex_32, hex_encode, now_unix, StoreError};
use ed25519_dalek::SigningKey;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use yip_membership::revocation::{Delegation, Revocation, Revocations};
use yip_membership::Cert;

pub struct Authority {
    mesh: String,
    directory: PathBuf,
    ca: [u8; 32],
    key: SigningKey,
    network: [u8; 16],
    state: Mutex<Revocations>,
}

impl Authority {
    pub fn open(mesh: String, directory: PathBuf, key: &Path, ca: &str) -> Result<Self, String> {
        let ca = decode_hex_32(ca)?;
        let grant = read_grant(&directory)?;
        let now = now_unix();
        let key = read_signing_key(key, "revocation")?;
        if mesh.is_empty()
            || !grant.verify(&[ca], &grant.network, now)
            || grant.delegate != key.verifying_key().to_bytes()
        {
            return Err("expected a live CA delegation for the configured revocation key".into());
        }
        let bytes = std::fs::File::open(directory.join("revoked.bin"))
            .and_then(Revocations::read_journal)
            .map_err(|e| format!("read revocation journal: {e}"))?;
        let state = Revocations::restore(&bytes, &[ca], &grant.network, now)?;
        Ok(Self {
            mesh,
            directory,
            ca,
            key,
            network: grant.network,
            state: Mutex::new(state),
        })
    }

    /// Only called by the single store writer. The administrator names a
    /// registered node, never supplies either public key to revoke.
    pub(crate) fn revoke(&self, mesh: &str, certificate: &str) -> Result<(), StoreError> {
        if self.mesh != mesh {
            return Err(StoreError::NotFound(
                "mesh has no revocation delegate".into(),
            ));
        }
        let cert = Cert::decode(&decode_hex(certificate).map_err(StoreError::Internal)?)
            .ok_or_else(|| StoreError::BadRequest("expected a member certificate".into()))?;
        let now = now_unix();
        yip_membership::verify_cert(
            &cert,
            &[self.ca],
            &self.network,
            &cert.member_pubkey,
            now,
            0,
        )
        .map_err(|_| {
            StoreError::BadRequest("expected a current certificate from this mesh".into())
        })?;
        let grant = read_grant(&self.directory).map_err(StoreError::Internal)?;
        let entry = Revocation::issue(
            grant,
            &self.key,
            cert.member_pubkey,
            cert.member_sign_pubkey,
            now,
            now,
        )
        .ok_or_else(|| StoreError::Conflict("no current revocation delegation".into()))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| StoreError::Internal("revocation state unavailable".into()))?;
        let mut next = state.clone();
        next.apply(entry, &[self.ca], &self.network, now)
            .map_err(|e| StoreError::Internal(e.into()))?;
        publish(&self.directory, &mut state, next, |_directory| {
            #[cfg(unix)]
            std::fs::File::open(_directory)?.sync_all()?;
            Ok(())
        })
        .map_err(|e| StoreError::Internal(format!("write revocation journal: {e}")))
    }

    /// Re-attest old cutoffs under the current delegation on reconnect.
    /// A new grant never advances the time of a revocation.
    pub(crate) fn notices(&self, mesh: &str) -> Vec<String> {
        if self.mesh != mesh {
            return Vec::new();
        }
        let state = self.state.lock().expect("revocation journal");
        let now = now_unix();
        let grant = read_grant(&self.directory)
            .ok()
            .filter(|g| g.verify(&[self.ca], &self.network, now));
        state
            .records()
            .map(|entry| {
                let refreshed = grant
                    .as_ref()
                    .filter(|g| g.valid_until > entry.grant.valid_until)
                    .and_then(|g| {
                        Revocation::issue(
                            g.clone(),
                            &self.key,
                            entry.member,
                            entry.signing,
                            entry.cutoff,
                            now,
                        )
                    });
                hex_encode(&refreshed.as_ref().unwrap_or(entry).encode())
            })
            .collect()
    }
}

/// Rename publishes the journal to the CA. Even if the directory sync
/// fails, future updates must include every cutoff the CA can already see.
/// The caller still gets the error and can retry before removing the node.
fn publish(
    directory: &Path,
    state: &mut Revocations,
    next: Revocations,
    sync_directory: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let tmp = directory.join("revoked.tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(&next.journal())?;
    file.sync_all()?;
    std::fs::rename(tmp, directory.join("revoked.bin"))?;
    *state = next;
    sync_directory(directory)
}

fn read_grant(dir: &Path) -> Result<Delegation, String> {
    let bytes = std::fs::read(dir.join("delegation.bin"))
        .map_err(|e| format!("read revocation delegation: {e}"))?;
    Delegation::decode(&bytes).ok_or_else(|| "malformed revocation delegation".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn published_cutoffs_survive_directory_sync_failure_and_the_next_write() {
        let directory =
            std::env::temp_dir().join(format!("yip-ctrl-sync-failure-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let key = SigningKey::from_bytes(&[2; 32]);
        let issuer = SigningKey::from_bytes(&[3; 32]);
        let roots = [issuer.verifying_key().to_bytes()];
        let network = [4; 16];
        let mut grant = Delegation {
            network,
            delegate: key.verifying_key().to_bytes(),
            valid_from: 1,
            valid_until: 100,
            signature: [0; 64],
        };
        grant.signature = issuer.sign(&grant.signing_bytes()).to_bytes();
        let add = |state: &Revocations, id| {
            let mut next = state.clone();
            let notice =
                Revocation::issue(grant.clone(), &key, [id; 32], [id; 32], 10, 10).unwrap();
            assert!(next.apply(notice, &roots, &network, 10).unwrap());
            next
        };
        let mut state = Revocations::default();
        let first = add(&state, 1);
        // Failure before publication must leave the old state alone.
        let tmp = directory.join("revoked.tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert!(publish(&directory, &mut state, first.clone(), |_| Ok(())).is_err());
        assert!(state.journal().is_empty());
        std::fs::remove_dir(tmp).unwrap();

        let failed = publish(&directory, &mut state, first, |_| {
            Err(std::io::Error::other("directory sync failed"))
        });
        assert_eq!(failed.unwrap_err().to_string(), "directory sync failed");
        let file = directory.join("revoked.bin");
        assert_eq!(state.journal(), std::fs::read(&file).unwrap());
        let second = add(&state, 2);
        publish(&directory, &mut state, second, |_| Ok(())).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        let reopened = Revocations::restore(&bytes, &roots, &network, 101).unwrap();
        for id in [1, 2] {
            assert!(reopened.denies(&[id; 32], &[id; 32], 10));
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reopening_a_journal_keeps_cutoffs_and_only_refreshes_a_longer_grant() {
        let dir = std::env::temp_dir().join(format!("yip-ctrl-revocations-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = SigningKey::from_bytes(&[2; 32]);
        let issuer = SigningKey::from_bytes(&[3; 32]);
        let ca = issuer.verifying_key().to_bytes();
        let network = [4; 16];
        let now = now_unix();
        let delegate = key.verifying_key().to_bytes();
        let grant = |valid_from, valid_until| {
            let mut grant = Delegation {
                network,
                delegate,
                valid_from,
                valid_until,
                signature: [0; 64],
            };
            grant.signature = issuer.sign(&grant.signing_bytes()).to_bytes();
            grant
        };
        let key_path = dir.join("key");
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options
            .write(true)
            .create_new(true)
            .open(&key_path)
            .unwrap();
        writeln!(file, "{}", hex_encode(&key.to_bytes())).unwrap();
        drop(file);

        let original = grant(now - 120, now + 600);
        let entry =
            Revocation::issue(original.clone(), &key, [5; 32], [6; 32], now - 60, now).unwrap();
        let mut records = Revocations::default();
        records.apply(entry.clone(), &[ca], &network, now).unwrap();
        std::fs::write(dir.join("revoked.bin"), records.journal()).unwrap();
        let publish =
            |g: Delegation| std::fs::write(dir.join("delegation.bin"), g.encode()).unwrap();
        publish(original);
        let open = |mesh: &str, ca: &[u8]| {
            Authority::open(mesh.into(), dir.clone(), &key_path, &hex_encode(ca))
        };
        assert!(open("", &ca).is_err());
        assert!(open("mesh", &[0; 32]).is_err());
        let authority = open("mesh", &ca).unwrap();
        assert!(authority.notices("other").is_empty());
        assert!(matches!(
            authority.revoke("other", ""),
            Err(StoreError::NotFound(_))
        ));
        for expires in [now + 300, now + 600] {
            publish(grant(now, expires));
            assert_eq!(authority.notices("mesh"), [hex_encode(&entry.encode())]);
        }
        let renewed = grant(now, now + 1200);
        publish(renewed.clone());
        let notices = authority.notices("mesh");
        assert_eq!(notices.len(), 1);
        let fresh = Revocation::decode(&decode_hex(&notices[0]).unwrap()).unwrap();
        assert_eq!(fresh.grant, renewed);
        assert_eq!(
            (fresh.member, fresh.signing, fresh.cutoff),
            (entry.member, entry.signing, entry.cutoff)
        );
        assert!(fresh.verify(&[ca], &network, now));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
