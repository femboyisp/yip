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

    #[test]
    fn a_signer_debugs_without_its_key() {
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[1; 32]), None).unwrap();
        let shown = format!("{signer:?}");
        assert!(shown.contains(&signer.public_hex()), "{shown}");
        assert!(!shown.contains(&hex_encode(&[1; 32])), "{shown}");
    }
}
