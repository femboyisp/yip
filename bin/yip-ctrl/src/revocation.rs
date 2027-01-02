//! Administrator-requested, CA-delegated revocations. A notice and its
//! receipt time are committed to the local journal before removal is sent.

use crate::relay_http::read_signing_key;
use crate::store::{decode_hex, decode_hex_32, hex_encode, now_unix, StoreError};
use ed25519_dalek::SigningKey;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use yip_membership::revocation::{Delegation, Revocation, Revocations};
use yip_membership::Cert;

pub struct Authority {
    mesh: String,
    directory: PathBuf,
    ca: [u8; 32],
    key: SigningKey,
    network: [u8; 16],
    state: Mutex<State>,
    // Serialize refreshes before entering the blocking pool. A large fan-out
    // must not tie up a blocking worker for every subscriber.
    refresh: tokio::sync::Mutex<()>,
}

struct State {
    records: Revocations,
    cache: Option<NoticeCache>,
}

struct NoticeCache {
    grant: Option<Delegation>,
    checked: Instant,
    notices: Arc<Vec<String>>,
}

impl State {
    fn cached(&self, requested: Instant, check_grant: bool) -> Option<Arc<Vec<String>>> {
        self.cached_at(Instant::now(), requested, check_grant)
    }

    fn cached_at(
        &self,
        now: Instant,
        requested: Instant,
        check_grant: bool,
    ) -> Option<Arc<Vec<String>>> {
        let cache = self.cache.as_ref()?;
        // A new connection or snapshot must see an already published grant.
        // Batch the reads for concurrent requests and removal broadcasts.
        (cache.checked >= requested
            || (!check_grant
                && now.saturating_duration_since(cache.checked) < Duration::from_secs(1)))
        .then(|| Arc::clone(&cache.notices))
    }
}

impl Authority {
    pub fn open(mesh: String, directory: PathBuf, key: &Path, ca: &str) -> Result<Self, String> {
        let ca = decode_hex_32(ca)?;
        let grant = read_grant(&directory)?;
        let now = now_unix();
        let key = read_signing_key(key, "revocation")?;
        if mesh.is_empty()
            || now >= grant.valid_until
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
            state: Mutex::new(State {
                records: state,
                cache: None,
            }),
            refresh: tokio::sync::Mutex::new(()),
        })
    }

    /// Only called by the single store writer. The administrator names a
    /// registered node, never supplies either public key to revoke.
    pub(crate) fn revoke(
        &self,
        mesh: &str,
        certificate: &str,
        member: [u8; 32],
        signing: [u8; 32],
    ) -> Result<(), StoreError> {
        if self.mesh != mesh {
            return Err(StoreError::NotFound(
                "mesh has no revocation delegate".into(),
            ));
        }
        let cert = Cert::decode(&decode_hex(certificate).map_err(StoreError::Internal)?)
            .ok_or_else(|| StoreError::BadRequest("expected a member certificate".into()))?;
        let now = now_unix();
        // Historical proof of the registered identity is enough to revoke
        // it. Check *all* fields at the last valid second if expired. Neither
        // a malformed interval nor a future certificate can pass this check.
        let at = now.min(cert.not_after.saturating_sub(1));
        if cert.member_sign_pubkey != signing
            || yip_membership::verify_cert(&cert, &[self.ca], &self.network, &member, at, 0)
                .is_err()
        {
            return Err(StoreError::BadRequest(
                "expected a certificate for this registered mesh member".into(),
            ));
        }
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
        let mut next = state.records.clone();
        next.apply(entry, &[self.ca], &self.network, now)
            .map_err(|e| StoreError::Internal(e.into()))?;
        // A directory sync error can leave the rename published. Invalidate
        // even on that path so no subscriber can miss the new cutoff.
        state.cache = None;
        publish(&self.directory, &mut state.records, next, |_directory| {
            #[cfg(unix)]
            std::fs::File::open(_directory)?.sync_all()?;
            Ok(())
        })
        .map_err(|e| StoreError::Internal(format!("write revocation journal: {e}")))
    }

    pub(crate) fn serves(&self, mesh: &str) -> bool {
        self.mesh == mesh
    }

    /// Load the shared notices without waiting on the journal or signing
    /// refreshed notices on a Tokio runtime thread.
    pub(crate) async fn notices(
        self: &Arc<Self>,
        check_grant: bool,
    ) -> std::io::Result<Arc<Vec<String>>> {
        let requested = Instant::now();
        let _refresh = self.refresh.lock().await;
        if let Ok(state) = self.state.try_lock() {
            if let Some(notices) = state.cached(requested, check_grant) {
                return Ok(notices);
            }
        }
        let authority = Arc::clone(self);
        tokio::task::spawn_blocking(move || authority.refresh_notices())
            .await
            .map_err(std::io::Error::other)?
    }

    fn grant_usable(&self, g: &Delegation, now: u64) -> bool {
        g.verify(&[self.ca], &self.network, now)
            && g.delegate == self.key.verifying_key().to_bytes()
            && now < g.valid_until
    }

    /// Re-attest old cutoffs once per grant and journal version. A new
    /// grant never advances the time of a revocation.
    fn refresh_notices(&self) -> std::io::Result<Arc<Vec<String>>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| std::io::Error::other("revocation state unavailable"))?;
        let checked = Instant::now();
        let now = now_unix();
        let grant = read_grant(&self.directory)
            .ok()
            .filter(|g| self.grant_usable(g, now));
        if let Some(cache) = &mut state.cache {
            if cache.grant == grant {
                cache.checked = checked;
                return Ok(Arc::clone(&cache.notices));
            }
        }
        let notices = Arc::new(
            state
                .records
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
                .collect(),
        );
        state.cache = Some(NoticeCache {
            grant,
            checked,
            notices: Arc::clone(&notices),
        });
        Ok(notices)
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

    #[tokio::test]
    async fn reopening_a_journal_keeps_cutoffs_and_only_refreshes_a_longer_grant() {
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
        // The late-delivery allowance for receivers never permits a
        // controller to start issuing with an expired delegation.
        publish(grant(now - 120, now));
        assert!(open("mesh", &ca).is_err());
        publish(grant(now - 120, now + 600));
        let authority = Arc::new(open("mesh", &ca).unwrap());
        assert!(!authority.serves("other"));
        assert!(matches!(
            authority.revoke("other", "", [0; 32], [0; 32]),
            Err(StoreError::NotFound(_))
        ));
        for expires in [now + 300, now + 600] {
            publish(grant(now, expires));
            assert_eq!(
                *authority.notices(true).await.unwrap(),
                [hex_encode(&entry.encode())]
            );
        }
        let renewed = grant(now, now + 1200);
        publish(renewed.clone());
        let notices = authority.notices(true).await.unwrap();
        // Even sequential reconnects reuse the attestations. The broadcast
        // path reuses the same bytes without rereading the delegation.
        assert!(Arc::ptr_eq(
            &notices,
            &authority.notices(true).await.unwrap()
        ));
        assert!(Arc::ptr_eq(
            &notices,
            &authority.notices(false).await.unwrap()
        ));
        assert_eq!(notices.len(), 1);
        let fresh = Revocation::decode(&decode_hex(&notices[0]).unwrap()).unwrap();
        assert_eq!(fresh.grant, renewed);
        assert_eq!(
            (fresh.member, fresh.signing, fresh.cutoff),
            (entry.member, entry.signing, entry.cutoff)
        );
        assert!(fresh.verify(&[ca], &network, now));
        std::fs::remove_file(dir.join("delegation.bin")).unwrap();
        assert_eq!(
            *authority.notices(true).await.unwrap(),
            [hex_encode(&entry.encode())]
        );
        let poison = Arc::clone(&authority);
        let _ = std::thread::spawn(move || {
            let _lock = poison.state.lock().unwrap();
            panic!("simulate a failed writer");
        })
        .join();
        assert!(authority.notices(true).await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn state_cache_and_grant_usability_boundaries() {
        let checked = Instant::now();
        let notices = Arc::new(vec!["aa".to_string()]);
        let state = State {
            records: Revocations::default(),
            cache: Some(NoticeCache {
                grant: None,
                checked,
                notices: Arc::clone(&notices),
            }),
        };
        // `State::cached` uses `Instant::now()` and must return the cached `Arc`
        // when `checked >= requested` (or within the 1s window when `!check_grant`).
        assert!(Arc::ptr_eq(
            &notices,
            &state.cached(checked, true).expect("cached hit at checked")
        ));
        assert!(Arc::ptr_eq(
            &notices,
            &state
                .cached(checked, false)
                .expect("cached hit within window")
        ));
        // A refresh that completed at or after `requested` satisfies even `check_grant = true`.
        assert!(state.cached_at(checked, checked, true).is_some());
        // A newer request with `check_grant = true` must bypass the 1s batch window.
        let later = checked + Duration::from_millis(10);
        assert!(state.cached_at(later, later, true).is_none());
        // With `check_grant = false`, the batch window is strictly `< 1s`.
        let just_under = checked + Duration::from_millis(999);
        let exact = checked + Duration::from_secs(1);
        let over = checked + Duration::from_millis(1001);
        assert!(state.cached_at(just_under, just_under, false).is_some());
        assert!(state.cached_at(exact, exact, false).is_none());
        assert!(state.cached_at(over, over, false).is_none());

        // `grant_usable` must require valid CA sig, matching delegate, and `now < valid_until`.
        let key = SigningKey::from_bytes(&[7; 32]);
        let other_key = SigningKey::from_bytes(&[8; 32]);
        let issuer = SigningKey::from_bytes(&[9; 32]);
        let wrong_ca = SigningKey::from_bytes(&[10; 32]);
        let ca = issuer.verifying_key().to_bytes();
        let network = [11; 16];
        let now = 1_000_000u64;
        let auth = Authority {
            mesh: "m".into(),
            directory: PathBuf::new(),
            ca,
            key: key.clone(),
            network,
            state: Mutex::new(State {
                records: Revocations::default(),
                cache: None,
            }),
            refresh: tokio::sync::Mutex::new(()),
        };
        let sign = |signer: &SigningKey, delegate: [u8; 32], valid_until: u64| {
            let mut g = Delegation {
                network,
                delegate,
                valid_from: now - 60,
                valid_until,
                signature: [0; 64],
            };
            g.signature = signer.sign(&g.signing_bytes()).to_bytes();
            g
        };
        assert!(auth.grant_usable(&sign(&issuer, key.verifying_key().to_bytes(), now + 1), now));
        assert!(!auth.grant_usable(&sign(&issuer, key.verifying_key().to_bytes(), now), now));
        assert!(!auth.grant_usable(
            &sign(&wrong_ca, key.verifying_key().to_bytes(), now + 60),
            now
        ));
        assert!(!auth.grant_usable(
            &sign(&issuer, other_key.verifying_key().to_bytes(), now + 60),
            now
        ));
    }
}
