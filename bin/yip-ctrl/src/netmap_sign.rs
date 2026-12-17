//! Signs the network map frames sent to nodes (#464).
//!
//! Every frame of a node's sync stream is signed over
//! [`netmap_signing_bytes`], which binds the mesh, the node, the node's
//! request nonce, the frame's place in the stream (`seq`) and the revision
//! it was built on (`base_rev`). A node pins the public key at enrolment.

use ed25519_dalek::{Signer, SigningKey};
use yip_proto::ctrl::{
    netmap_signing_bytes, rotation_signing_bytes, CtrlKeyRotation, NetmapDelta, NetmapFrame,
};

use std::path::{Path, PathBuf};

use crate::relay_http::{load_or_create_signing_key, read_signing_key};
use crate::store::hex_encode;

/// The controller's network map key, and the statement handing over from
/// the previous key, if there is one.
pub struct NetmapSigner {
    key: SigningKey,
    rotation: Option<CtrlKeyRotation>,
}

impl std::fmt::Debug for NetmapSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetmapSigner")
            .field("public", &self.public_hex())
            .finish_non_exhaustive()
    }
}

impl NetmapSigner {
    /// Signs with `key`; with `previous`, every stream also carries
    /// `previous`'s statement that `key` replaces it, so nodes pinned to
    /// `previous` move to `key`. Refuses a `previous` equal to `key`.
    pub fn new(key: SigningKey, previous: Option<&SigningKey>) -> Result<Self, String> {
        let rotation = match previous {
            None => None,
            Some(old) => {
                let from = old.verifying_key().to_bytes();
                let to = key.verifying_key().to_bytes();
                if from == to {
                    return Err("the previous netmap key is the current one".into());
                }
                let sig = old.sign(&rotation_signing_bytes(&from, &to)).to_bytes();
                Some(CtrlKeyRotation {
                    from: hex_encode(&from),
                    to: hex_encode(&to),
                    sig: hex_encode(&sig),
                })
            }
        };
        Ok(Self { key, rotation })
    }

    /// The public key nodes pin (64 hex chars).
    pub fn public_hex(&self) -> String {
        hex_encode(&self.key.verifying_key().to_bytes())
    }
}

/// Where the key is kept without `--netmap-signing-key`: beside the
/// database, `<db>.netmap-key`.
pub fn default_key_path(db: &Path) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(".netmap-key");
    PathBuf::from(s)
}

/// Loads the key at `key` (created if missing) and, if given, the previous
/// key at `previous` (which must exist), for [`NetmapSigner::new`].
pub fn load_netmap_signer(key: &Path, previous: Option<&Path>) -> Result<NetmapSigner, String> {
    let current = load_or_create_signing_key(key, "netmap signing key")?;
    let previous = previous
        .map(|p| read_signing_key(p, "previous netmap key"))
        .transpose()?;
    NetmapSigner::new(current, previous.as_ref())
}

/// [`load_netmap_signer`], checked against the key recorded in the
/// database at `db`, which its enrolled nodes pinned: a key file that is
/// missing or holds another key is refused (it would cut every node off
/// with no way to rotate), unless `previous` is that recorded key (a
/// rotation) or `new_key` is set (start over). `new_key` with the recorded
/// key itself is refused: there is nothing to start over from.
///
/// Nothing is recorded here: the key used is recorded by
/// [`KeyRecord::commit`], once the controller is about to serve (#478),
/// so a start that fails before then leaves the record as it was.
pub fn load_checked_netmap_signer(
    db: &Path,
    key: &Path,
    previous: Option<&Path>,
    new_key: bool,
) -> Result<(NetmapSigner, KeyRecord), String> {
    let (recorded, nodes) = crate::store::netmap_key_record(db).map_err(|e| e.to_string())?;
    let pinned = match &recorded {
        Some(k) if nodes > 0 && !new_key => Some(k.as_str()),
        _ => None,
    };
    if let Some(k) = pinned {
        // A missing key file is created only for a hand-over from the key
        // the nodes pinned; otherwise it is refused before any file is made.
        if std::fs::symlink_metadata(key).is_err() {
            let from = previous
                .map(|p| read_signing_key(p, "previous netmap key"))
                .transpose()?
                .map(|old| hex_encode(&old.verifying_key().to_bytes()));
            if from.as_deref() != Some(k) {
                return Err(lost_key(key, "is missing", k, nodes));
            }
        }
    }
    let signer = load_netmap_signer(key, previous)?;
    let current = signer.public_hex();
    if let Some(k) = pinned {
        let handed_over = signer.rotation.as_ref().map(|r| r.from.as_str());
        if k != current && Some(k) != handed_over {
            return Err(format!(
                "{}. If a key rotation was attempted, the recorded key may be its new key: \
                 pass that key's file as --netmap-previous-key to hand over from it",
                lost_key(key, "holds another key", k, nodes)
            ));
        }
    }
    if new_key && recorded.as_deref() == Some(current.as_str()) {
        return Err(format!(
            "--netmap-new-key: the network map key {} is the key already recorded ({current}), \
             so there is nothing to start over from; remove --netmap-new-key",
            key.display()
        ));
    }
    let record = KeyRecord {
        db: db.to_path_buf(),
        changed: recorded.as_deref() != Some(current.as_str()),
        started_over: new_key && recorded.is_some(),
        was: recorded,
        now: current,
    };
    Ok((signer, record))
}

/// The key a start is to record, once it serves ([`load_checked_netmap_signer`]).
#[derive(Debug)]
pub struct KeyRecord {
    db: PathBuf,
    /// The key recorded before, if any.
    was: Option<String>,
    now: String,
    /// `now` is not the recorded key.
    changed: bool,
    /// `--netmap-new-key` replaced a recorded key.
    started_over: bool,
}

impl KeyRecord {
    /// The line to log at start when `--netmap-new-key` replaced the
    /// recorded key: left in place, the flag would let a lost key file be
    /// replaced without a word at a later restart.
    pub fn warning(&self) -> Option<String> {
        self.started_over.then(|| {
            format!(
                "warning: --netmap-new-key: starting over with the network map key {}; \
                 remove --netmap-new-key before the next restart, or a lost key file will be \
                 replaced without a check",
                self.now
            )
        })
    }

    /// Records the key in the database; returns the line to log when it
    /// replaced another.
    pub fn commit(self) -> Result<Option<String>, String> {
        if !self.changed {
            return Ok(None);
        }
        crate::store::record_netmap_key(&self.db, &self.now).map_err(|e| e.to_string())?;
        Ok(self.was.map(|old| {
            let current = &self.now;
            format!(
                "yip-ctrl: the network map key is now {current} (it was {old}); nodes pinned \
                 to {old} follow only with --netmap-previous-key, others need \
                 control_public={current}"
            )
        }))
    }
}

fn lost_key(key: &Path, what: &str, recorded: &str, nodes: u64) -> String {
    format!(
        "the network map key {} {what}, but this database's {nodes} enrolled node(s) pinned \
         {recorded}: restore that key file from backup (back it up with the database); or pass \
         --netmap-previous-key <the old key file> to rotate to a new key; or --netmap-new-key to \
         start over, after which every node must be re-pinned with control_public=<the new key>",
        key.display()
    )
}

/// Numbers and signs the frames of one sync stream.
pub struct StreamSigner<'a> {
    signer: Option<&'a NetmapSigner>,
    mesh_id: String,
    node_id: String,
    nonce: String,
    seq: u64,
    base_rev: u64,
}

impl<'a> StreamSigner<'a> {
    /// A stream for `node_id` in `mesh_id`, opened with the request nonce
    /// `nonce` and `since`. Without a signer, frames go out unsigned (a
    /// controller older than #464, in tests).
    pub fn new(
        signer: Option<&'a NetmapSigner>,
        mesh_id: &str,
        node_id: &str,
        nonce: &str,
        since: u64,
    ) -> Self {
        Self {
            signer,
            mesh_id: mesh_id.to_string(),
            node_id: node_id.to_string(),
            nonce: nonce.to_string(),
            seq: 0,
            base_rev: since,
        }
    }

    /// The next frame: `delta`, numbered, on the revision of the frame
    /// before, signed.
    pub fn frame(&mut self, delta: NetmapDelta) -> NetmapFrame {
        let mut f = NetmapFrame {
            delta,
            seq: self.seq,
            base_rev: self.base_rev,
            sig: None,
            rotate: None,
        };
        if let Some(s) = self.signer {
            if self.seq == 0 {
                f.rotate = s.rotation.clone();
            }
            let msg = netmap_signing_bytes(&self.mesh_id, &self.node_id, &self.nonce, &f);
            f.sig = Some(hex_encode(&s.key.sign(&msg).to_bytes()));
        }
        self.seq += 1;
        self.base_rev = f.delta.rev;
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};

    fn delta(rev: u64, full: bool) -> NetmapDelta {
        NetmapDelta {
            rev,
            full_snapshot: full,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![],
            remove_peers: vec![],
            keepalive: false,
            relays: None,
        }
    }

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    fn verifies(pk: &VerifyingKey, msg: &[u8], sig_hex: &str) -> bool {
        pk.verify_strict(msg, &Signature::from_bytes(&unhex::<64>(sig_hex)))
            .is_ok()
    }

    #[test]
    fn frames_are_numbered_chained_and_signed_for_their_stream() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = key.verifying_key();
        let signer = NetmapSigner::new(key, None).unwrap();
        assert_eq!(signer.public_hex(), hex_encode(&pk.to_bytes()));
        let mut s = StreamSigner::new(Some(&signer), "m", "n", "nonce", 5);
        let f0 = s.frame(delta(9, true));
        let f1 = s.frame(delta(9, false));
        let f2 = s.frame(delta(12, false));
        assert_eq!((f0.seq, f0.base_rev), (0, 5));
        assert_eq!((f1.seq, f1.base_rev), (1, 9));
        assert_eq!((f2.seq, f2.base_rev), (2, 9));
        for f in [&f0, &f1, &f2] {
            assert_eq!(f.rotate, None);
            let sig = f.sig.as_deref().unwrap();
            assert!(verifies(
                &pk,
                &netmap_signing_bytes("m", "n", "nonce", f),
                sig
            ));
            assert!(!verifies(
                &pk,
                &netmap_signing_bytes("m", "n", "other", f),
                sig
            ));
            assert!(!verifies(
                &pk,
                &netmap_signing_bytes("m2", "n", "nonce", f),
                sig
            ));
        }
    }

    #[test]
    fn without_a_key_frames_go_out_unsigned_but_numbered() {
        let mut s = StreamSigner::new(None, "m", "n", "x", 3);
        let f = s.frame(delta(4, false));
        assert_eq!((f.seq, f.base_rev, f.sig, f.rotate), (0, 3, None, None));
        assert_eq!(s.frame(delta(4, false)).seq, 1);
    }

    #[test]
    fn a_rotation_rides_the_first_frame_signed_by_the_previous_key() {
        let old = SigningKey::from_bytes(&[1; 32]);
        let new = SigningKey::from_bytes(&[2; 32]);
        let (old_pk, new_pk) = (old.verifying_key(), new.verifying_key());
        let signer = NetmapSigner::new(new, Some(&old)).unwrap();
        let mut s = StreamSigner::new(Some(&signer), "m", "n", "x", 0);
        let f0 = s.frame(delta(1, true));
        let r = f0.rotate.clone().unwrap();
        assert_eq!(r.from, hex_encode(&old_pk.to_bytes()));
        assert_eq!(r.to, hex_encode(&new_pk.to_bytes()));
        let stmt = rotation_signing_bytes(&old_pk.to_bytes(), &new_pk.to_bytes());
        assert!(verifies(&old_pk, &stmt, &r.sig));
        // The frame itself is the new key's.
        let msg = netmap_signing_bytes("m", "n", "x", &f0);
        assert!(verifies(&new_pk, &msg, f0.sig.as_deref().unwrap()));
        assert_eq!(s.frame(delta(1, false)).rotate, None);
    }

    #[test]
    fn the_previous_key_cannot_be_the_current_one() {
        let k = SigningKey::from_bytes(&[1; 32]);
        assert!(NetmapSigner::new(k.clone(), Some(&k)).is_err());
    }

    #[test]
    fn the_key_defaults_to_beside_the_database() {
        assert_eq!(
            default_key_path(Path::new("/var/lib/yip/ctrl.db")),
            PathBuf::from("/var/lib/yip/ctrl.db.netmap-key")
        );
    }

    #[test]
    fn the_key_is_created_once_and_a_previous_key_must_exist() {
        let dir = std::env::temp_dir().join(format!("yip-ctrl-netmap-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("k");
        let first = load_netmap_signer(&key, None).unwrap();
        assert!(key.exists());
        assert_eq!(
            load_netmap_signer(&key, None).unwrap().public_hex(),
            first.public_hex()
        );
        assert_eq!(first.rotation, None);

        let old = dir.join("old");
        let err = load_netmap_signer(&key, Some(&old)).unwrap_err();
        assert!(err.contains("previous netmap key"), "{err}");
        assert!(!old.exists(), "a missing previous key is not created");

        let made = load_netmap_signer(&old, None).unwrap();
        let rotating = load_netmap_signer(&key, Some(&old)).unwrap();
        let r = rotating.rotation.clone().unwrap();
        assert_eq!((r.from, r.to), (made.public_hex(), first.public_hex()));
        assert!(load_netmap_signer(&key, Some(&key)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A database with `nodes` enrolled nodes.
    fn db_with_nodes(dir: &Path, nodes: usize) -> PathBuf {
        let db = dir.join("ctrl.db");
        crate::store::netmap_key_record(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO meshes (id, name, created_at) VALUES ('m', 'm', 0)",
            [],
        )
        .unwrap();
        for i in 0..nodes {
            conn.execute(
                "INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
                 VALUES ('m', ?1, '', '', '', 0)",
                [format!("n{i}")],
            )
            .unwrap();
        }
        db
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yip-ctrl-netmap-check-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Loads and, as a start that got as far as serving does, records.
    fn start(db: &Path, key: &Path, previous: Option<&Path>, new_key: bool) -> NetmapSigner {
        let (signer, record) = load_checked_netmap_signer(db, key, previous, new_key).unwrap();
        record.commit().unwrap();
        signer
    }

    fn recorded_key(db: &Path) -> Option<String> {
        crate::store::netmap_key_record(db).unwrap().0
    }

    #[test]
    fn the_key_nodes_pinned_is_recorded_and_a_lost_one_is_refused() {
        let dir = test_dir("lost");
        let db = db_with_nodes(&dir, 2);
        let key = dir.join("k");
        let first = start(&db, &key, None, false);
        let recorded = crate::store::netmap_key_record(&db).unwrap();
        assert_eq!(recorded, (Some(first.public_hex()), 2));
        // Restarts with the same key are fine, and have nothing to record.
        let (again, record) = load_checked_netmap_signer(&db, &key, None, false).unwrap();
        assert_eq!(again.public_hex(), first.public_hex());
        assert_eq!(record.warning(), None);
        assert_eq!(record.commit().unwrap(), None);

        // The key file lost (a restored database, a fresh volume): refused,
        // and no new key is made in its place.
        std::fs::remove_file(&key).unwrap();
        let err = load_checked_netmap_signer(&db, &key, None, false).unwrap_err();
        assert!(err.contains("is missing"), "{err}");
        assert!(err.contains("restore that key file from backup"), "{err}");
        assert!(err.contains(&first.public_hex()), "{err}");
        assert!(err.contains("2 enrolled"), "{err}");
        assert!(!key.exists());

        // Another key in its place: refused too, saying how to recover if
        // the recorded key came from a rotation.
        let other = load_netmap_signer(&key, None).unwrap();
        let err = load_checked_netmap_signer(&db, &key, None, false).unwrap_err();
        assert!(err.contains("holds another key"), "{err}");
        assert!(
            err.contains("If a key rotation was attempted")
                && err.contains("pass that key's file as --netmap-previous-key"),
            "{err}"
        );
        assert_eq!(
            recorded_key(&db),
            Some(first.public_hex()),
            "the record is kept"
        );

        // --netmap-new-key starts over with it, warns to drop the flag,
        // and records it once serving.
        let (fresh, record) = load_checked_netmap_signer(&db, &key, None, true).unwrap();
        assert_eq!(fresh.public_hex(), other.public_hex());
        let warning = record.warning().unwrap();
        assert!(warning.starts_with("warning: "), "{warning}");
        assert!(
            warning.contains("remove --netmap-new-key before the next restart"),
            "{warning}"
        );
        assert_eq!(recorded_key(&db), Some(first.public_hex()));
        let line = record.commit().unwrap().unwrap();
        assert!(line.contains(&other.public_hex()), "{line}");
        assert!(line.contains(&first.public_hex()), "{line}");
        assert_eq!(recorded_key(&db), Some(other.public_hex()));

        // The flag left in place: there is nothing to start over from.
        let err = load_checked_netmap_signer(&db, &key, None, true).unwrap_err();
        assert!(err.contains("nothing to start over from"), "{err}");
        assert!(err.contains("remove --netmap-new-key"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_new_key_flag_is_refused_on_the_recorded_key_even_without_nodes() {
        let dir = test_dir("new-key-same");
        let db = db_with_nodes(&dir, 0);
        let key = dir.join("k");
        // Nothing recorded yet: the flag has nothing to refuse.
        let k = start(&db, &key, None, true);
        assert_eq!(recorded_key(&db), Some(k.public_hex()));
        let err = load_checked_netmap_signer(&db, &key, None, true).unwrap_err();
        assert!(err.contains("nothing to start over from"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_start_that_fails_before_serving_records_nothing() {
        let dir = test_dir("unrecorded");
        let db = db_with_nodes(&dir, 1);
        let old = dir.join("old");
        let first = start(&db, &old, None, false);
        // A rotation that stops before serving (port in use): its record
        // is dropped, not committed.
        let key = dir.join("new");
        let (rotating, record) = load_checked_netmap_signer(&db, &key, Some(&old), false).unwrap();
        assert_eq!(record.warning(), None);
        drop(record);
        assert_ne!(rotating.public_hex(), first.public_hex());
        assert_eq!(recorded_key(&db), Some(first.public_hex()));
        // So the old key still starts on its own.
        let back = start(&db, &old, None, false);
        assert_eq!(back.public_hex(), first.public_hex());
        // And a start over that fails is not recorded either.
        let (_, record) = load_checked_netmap_signer(&db, &key, None, true).unwrap();
        drop(record);
        assert_eq!(recorded_key(&db), Some(first.public_hex()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rotation_from_the_recorded_key_is_accepted_and_recorded() {
        let dir = test_dir("rotate");
        let db = db_with_nodes(&dir, 1);
        let old = dir.join("old");
        let first = start(&db, &old, None, false);
        // A new key file, with the recorded one as --netmap-previous-key.
        let key = dir.join("new");
        let rotating = start(&db, &key, Some(&old), false);
        let r = rotating.rotation.clone().unwrap();
        assert_eq!(r.from, first.public_hex());
        assert_eq!(recorded_key(&db), Some(rotating.public_hex()));
        // Handing over from a key the nodes never pinned is refused.
        let stray = dir.join("stray");
        load_netmap_signer(&stray, None).unwrap();
        let third = dir.join("third");
        let err = load_checked_netmap_signer(&db, &third, Some(&stray), false).unwrap_err();
        assert!(err.contains("is missing"), "{err}");
        assert!(!third.exists(), "refused before the new key file is made");
        // With the new key file already there, it is refused the same.
        load_netmap_signer(&third, None).unwrap();
        let err = load_checked_netmap_signer(&db, &third, Some(&stray), false).unwrap_err();
        assert!(err.contains("holds another key"), "{err}");
        // Going back to the old key: refused, and the hint recovers it.
        assert!(load_checked_netmap_signer(&db, &old, None, false).is_err());
        let back = start(&db, &old, Some(&key), false);
        assert_eq!(back.public_hex(), first.public_hex());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_enrolled_nodes_or_a_record_any_key_is_taken() {
        // No node has pinned anything: a new key is just recorded.
        let dir = test_dir("empty");
        let db = db_with_nodes(&dir, 0);
        let key = dir.join("k");
        let first = start(&db, &key, None, false);
        std::fs::remove_file(&key).unwrap();
        let (second, record) = load_checked_netmap_signer(&db, &key, None, false).unwrap();
        assert_ne!(second.public_hex(), first.public_hex());
        assert_eq!(
            record.warning(),
            None,
            "not a start over: no node pinned it"
        );
        record.commit().unwrap();
        assert_eq!(recorded_key(&db), Some(second.public_hex()));
        let _ = std::fs::remove_dir_all(&dir);

        // A database from before #464 (nodes, no record): they pinned
        // nothing, so the key is created and recorded, without a line
        // about a key it replaces.
        let dir = test_dir("legacy");
        let db = db_with_nodes(&dir, 3);
        let key = dir.join("k");
        let (k, record) = load_checked_netmap_signer(&db, &key, None, false).unwrap();
        assert_eq!(crate::store::netmap_key_record(&db).unwrap(), (None, 3));
        assert_eq!(record.commit().unwrap(), None);
        assert_eq!(
            crate::store::netmap_key_record(&db).unwrap(),
            (Some(k.public_hex()), 3)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_signer_debugs_without_its_key() {
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[1; 32]), None).unwrap();
        let shown = format!("{signer:?}");
        assert!(shown.contains(&signer.public_hex()), "{shown}");
        assert!(!shown.contains(&hex_encode(&[1; 32])), "{shown}");
    }
}
