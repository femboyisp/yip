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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::relay_http::{load_or_create_signing_key, read_signing_key};
use crate::store::{hex_encode, StoreHandle};

/// The controller's network map key, and the statement handing over from
/// the previous key, if there is one.
pub struct NetmapSigner {
    pub revocations: Option<Arc<crate::revocation::Authority>>,
    key: SigningKey,
    rotation: Option<CtrlKeyRotation>,
    /// While a rotation is served, which nodes were sent the hand-over
    /// since this start (#478).
    progress: Option<Mutex<RotationProgress>>,
}

/// A node by its mesh and id.
type NodeRef = (String, String);

/// The enrolled nodes, as last read (`None` until read), those that were
/// sent a stream's first frame (`seen`), and how many enrolled nodes were
/// not, kept as it goes so a reconnecting fleet costs no set difference
/// per stream.
#[derive(Debug, Default)]
struct RotationProgress {
    enrolled: Option<BTreeSet<NodeRef>>,
    seen: BTreeSet<NodeRef>,
    unseen: usize,
}

/// Most unseen nodes named in one rotation summary.
const MAX_LISTED: usize = 20;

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
        let progress = rotation.is_some().then(Mutex::default);
        Ok(Self {
            revocations: None,
            key,
            rotation,
            progress,
        })
    }

    fn progress(&self) -> Option<std::sync::MutexGuard<'_, RotationProgress>> {
        self.progress
            .as_ref()
            .map(|p| p.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// While rotating, replaces the list of enrolled nodes counted.
    pub fn set_enrolled(&self, nodes: impl IntoIterator<Item = NodeRef>) {
        if let Some(mut p) = self.progress() {
            let enrolled: BTreeSet<NodeRef> = nodes.into_iter().collect();
            p.unseen = enrolled.iter().filter(|n| !p.seen.contains(*n)).count();
            p.enrolled = Some(enrolled);
        }
    }

    /// Whether a previous key's hand-over is served.
    pub fn is_rotating(&self) -> bool {
        self.progress.is_some()
    }

    /// While rotating, notes that `node` of `mesh` was sent a stream's
    /// first frame, which carries the hand-over: the line to log, the
    /// first time only. Until the enrolled nodes are read
    /// ([`Self::set_enrolled`]) it counts nothing.
    pub fn stream_opened(&self, mesh: &str, node: &str) -> Option<String> {
        let mut p = self.progress()?;
        let n = (mesh.to_string(), node.to_string());
        if !p.seen.insert(n.clone()) {
            return None;
        }
        if p.enrolled.as_ref().is_some_and(|e| e.contains(&n)) {
            p.unseen -= 1;
        }
        let mut line =
            format!("yip-ctrl: sent the network map key hand-over to node {node} in mesh {mesh}");
        if p.enrolled.is_some() {
            let left = p.unseen;
            line.push_str(&format!("; {left} enrolled node(s) not yet sent it"));
            if left == 0 {
                line.push_str(": --netmap-previous-key can be removed");
            }
        }
        Some(line)
    }

    /// While rotating, which enrolled nodes have not been sent the
    /// hand-over since this start, so whether `--netmap-previous-key` can
    /// go. `None` without a rotation or until the enrolled nodes are read.
    pub fn rotation_summary(&self) -> Option<String> {
        let p = self.progress()?;
        let enrolled = p.enrolled.as_ref()?;
        let total = enrolled.len();
        let unseen: Vec<String> = enrolled
            .difference(&p.seen)
            .map(|(m, n)| format!("{m}/{n}"))
            .collect();
        if unseen.is_empty() {
            return Some(format!(
                "yip-ctrl: network map key rotation: every enrolled node ({total}) has been \
                 sent the hand-over since this start; --netmap-previous-key can be removed"
            ));
        }
        let mut line = format!(
            "yip-ctrl: network map key rotation: {} of {total} enrolled node(s) not yet sent \
             the hand-over since this start, keep --netmap-previous-key: {}",
            unseen.len(),
            unseen[..unseen.len().min(MAX_LISTED)].join(", ")
        );
        if unseen.len() > MAX_LISTED {
            line.push_str(&format!(" and {} more", unseen.len() - MAX_LISTED));
        }
        Some(line)
    }

    /// The public key nodes pin (64 hex chars).
    pub fn public_hex(&self) -> String {
        hex_encode(&self.key.verifying_key().to_bytes())
    }
}

/// While `signer` hands over from a previous key, reads the enrolled
/// nodes through the serving `store` and summarises which have not been
/// sent the hand-over since this start ([`NetmapSigner::rotation_summary`]).
pub async fn rotation_report(
    store: &StoreHandle,
    signer: &NetmapSigner,
) -> Result<Option<String>, String> {
    if !signer.is_rotating() {
        return Ok(None);
    }
    let nodes = store.enrolled_nodes().await.map_err(|e| e.to_string())?;
    signer.set_enrolled(nodes);
    Ok(signer.rotation_summary())
}

/// While `signer` hands over from a previous key, logs through `log`
/// every `every`, from one `every` on, which enrolled nodes have not been
/// sent the hand-over since this start ([`rotation_report`]; `serve` reports
/// once itself before serving). Without a rotation the task ends.
pub fn spawn_rotation_reports(
    store: StoreHandle,
    signer: Arc<NetmapSigner>,
    every: Duration,
    log: impl Fn(String) + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        loop {
            tick.tick().await;
            match rotation_report(&store, &signer).await {
                Ok(Some(line)) => log(line),
                Ok(None) => return,
                Err(e) => log(format!("warning: network map key rotation report: {e}")),
            }
        }
    })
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
/// database `store` serves, which its enrolled nodes pinned: a key file that is
/// missing or holds another key is refused (it would cut every node off
/// with no way to rotate), unless `previous` is that recorded key (a
/// rotation) or `new_key` is set (start over). `new_key` with the recorded
/// key itself is refused: there is nothing to start over from.
///
/// Nothing is recorded here: the key used is recorded by
/// [`KeyRecord::commit`], once the controller is about to serve (#478),
/// so a start that fails before then leaves the record as it was.
pub async fn load_checked_netmap_signer(
    store: &StoreHandle,
    key: &Path,
    previous: Option<&Path>,
    new_key: bool,
) -> Result<(NetmapSigner, KeyRecord), String> {
    let (recorded, nodes) = store.netmap_key_record().await.map_err(|e| e.to_string())?;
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
    /// The key recorded before, if any.
    was: Option<String>,
    now: String,
    /// `now` is not the recorded key.
    changed: bool,
    /// `--netmap-new-key` replaced a recorded key.
    started_over: bool,
}

impl KeyRecord {
    /// Records the key through the serving `store` (never on a second
    /// connection to its database). Returns the lines to log: the key it
    /// replaced, and when `--netmap-new-key` started over, a warning to
    /// remove the flag, logged only once the new key is recorded.
    pub async fn commit(self, store: &StoreHandle) -> Result<Vec<String>, String> {
        if !self.changed {
            return Ok(Vec::new());
        }
        store
            .record_netmap_key(self.now.clone())
            .await
            .map_err(|e| e.to_string())?;
        let current = &self.now;
        let mut lines = Vec::new();
        if let Some(old) = &self.was {
            lines.push(format!(
                "yip-ctrl: the network map key is now {current} (it was {old}); nodes pinned \
                 to {old} follow only with --netmap-previous-key, others need \
                 control_public={current}"
            ));
        }
        if self.started_over {
            lines.push(format!(
                "warning: --netmap-new-key: started over with the network map key {current}; \
                 remove --netmap-new-key: while it stays set, the next start is refused \
                 (there is nothing to start over from), and a lost key file is replaced \
                 without a check"
            ));
        }
        Ok(lines)
    }
}

/// Binds `listen`, and only then records the key ([`KeyRecord::commit`]):
/// a start that cannot bind records nothing (#478). Returns the listener
/// and the lines to log.
pub async fn bind_then_record(
    listen: &str,
    store: &StoreHandle,
    record: KeyRecord,
) -> Result<(tokio::net::TcpListener, Vec<String>), String> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("failed to bind {listen}: {e}"))?;
    let lines = record
        .commit(store)
        .await
        .map_err(|e| format!("recording the network map key: {e}"))?;
    Ok((listener, lines))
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

    /// After `frame` was sent: on a stream's first frame, which carries a
    /// rotation's hand-over, notes the node ([`NetmapSigner::stream_opened`]).
    pub fn sent(&self, frame: &NetmapFrame) -> Option<String> {
        if frame.seq != 0 {
            return None;
        }
        self.signer?.stream_opened(&self.mesh_id, &self.node_id)
    }

    fn authority(&self) -> Option<&Arc<crate::revocation::Authority>> {
        self.signer?
            .revocations
            .as_ref()
            .filter(|authority| authority.serves(&self.mesh_id))
    }

    pub(crate) fn announce_on_resume(&self) -> bool {
        self.signer.is_some_and(NetmapSigner::is_rotating) || self.authority().is_some()
    }

    /// The next frame: `delta`, numbered, on the revision of the frame
    /// before, signed.
    pub async fn frame(&mut self, delta: NetmapDelta) -> std::io::Result<NetmapFrame> {
        let mut f = NetmapFrame {
            delta,
            seq: self.seq,
            base_rev: self.base_rev,
            sig: None,
            rotate: None,
        };
        if let Some(s) = self.signer {
            if self.seq == 0
                || (!f.delta.keepalive
                    && (f.delta.full_snapshot || !f.delta.remove_peers.is_empty()))
            {
                if let Some(authority) = self.authority() {
                    f.delta.revocations = (*authority
                        .notices(self.seq == 0 || f.delta.full_snapshot)
                        .await?)
                        .clone();
                    // A current resume starts with a keepalive. Turn it into
                    // a same-revision delta so the node applies and caches
                    // the new attestations. Ordinary heartbeats stay empty.
                    if !f.delta.revocations.is_empty() {
                        f.delta.keepalive = false;
                    }
                }
            }
            if self.seq == 0 {
                f.rotate = s.rotation.clone();
            }
            let msg = netmap_signing_bytes(&self.mesh_id, &self.node_id, &self.nonce, &f);
            f.sig = Some(hex_encode(&s.key.sign(&msg).to_bytes()));
        }
        self.seq += 1;
        self.base_rev = f.delta.rev;
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};

    fn delta(rev: u64, full: bool) -> NetmapDelta {
        NetmapDelta {
            rev,
            revocations: Vec::new(),
            full_snapshot: full,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![],
            remove_peers: vec![],
            keepalive: false,
            relays: None,
            dns: None,
            ingress: None,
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

    #[tokio::test]
    async fn notices_follow_snapshots_removals_and_new_delegations() {
        use crate::revocation::Authority;
        use crate::store::now_unix;
        use yip_membership::revocation::{Delegation, Revocation, Revocations};
        let dir = test_dir("revocations");
        let path = dir.join("delegate");
        let key = load_or_create_signing_key(&path, "delegate").unwrap();
        let ca = SigningKey::from_bytes(&[32; 32]);
        let pin = ca.verifying_key().to_bytes();
        let now = now_unix();
        let network = [3; 16];
        let publish = |start, end| {
            let mut grant = Delegation {
                network,
                delegate: key.verifying_key().to_bytes(),
                valid_from: start,
                valid_until: end,
                signature: [0; 64],
            };
            grant.signature = ca.sign(&grant.signing_bytes()).to_bytes();
            std::fs::write(dir.join("delegation.bin"), grant.encode()).unwrap();
            grant
        };
        let grant = publish(now - 120, now + 300);
        let entry = Revocation::issue(grant, &key, [1; 32], [2; 32], now - 60, now).unwrap();
        let mut set = Revocations::default();
        assert!(set.apply(entry.clone(), &[pin], &network, now).unwrap());
        std::fs::write(dir.join("revoked.bin"), set.journal()).unwrap();
        let open = |mesh: &str, pin: &[u8]| {
            Authority::open(mesh.to_owned(), dir.clone(), &path, &hex_encode(pin))
        };
        assert!(open("", &pin).is_err());
        assert!(open("mesh", &key.verifying_key().to_bytes()).is_err());
        let wrong = dir.join("other");
        load_or_create_signing_key(&wrong, "other").unwrap();
        assert!(Authority::open("mesh".into(), dir.clone(), &wrong, &hex_encode(&pin)).is_err());
        let authority = open("mesh", &pin).unwrap();
        assert!(!authority.serves("other"));
        let expected = vec![hex_encode(&entry.encode())];
        publish(now - 100, now + 300);
        let mut signer = NetmapSigner::new(SigningKey::from_bytes(&[15; 32]), None).unwrap();
        signer.revocations = Some(Arc::new(authority));
        let mut stream = StreamSigner::new(Some(&signer), "mesh", "node", "nonce", 0);
        assert_eq!(
            stream
                .frame(delta(1, false))
                .await
                .unwrap()
                .delta
                .revocations,
            expected
        );
        assert!(stream
            .frame(delta(2, false))
            .await
            .unwrap()
            .delta
            .revocations
            .is_empty());
        let mut idle = delta(2, true);
        idle.keepalive = true;
        assert!(stream
            .frame(idle)
            .await
            .unwrap()
            .delta
            .revocations
            .is_empty());
        let mut remove = delta(3, false);
        remove.remove_peers.push("peer".into());
        assert_eq!(
            stream.frame(remove).await.unwrap().delta.revocations,
            expected
        );
        let latest = publish(now, now + 600);
        let fresh = stream
            .frame(delta(4, true))
            .await
            .unwrap()
            .delta
            .revocations;
        let mut resumed = StreamSigner::new(Some(&signer), "mesh", "node", "resume", 4);
        let mut idle = delta(4, false);
        idle.keepalive = true;
        assert!(resumed.announce_on_resume());
        let refresh = resumed.frame(idle.clone()).await.unwrap();
        assert_eq!(
            (refresh.seq, refresh.base_rev, refresh.delta.rev),
            (0, 4, 4)
        );
        assert!(!refresh.delta.full_snapshot && !refresh.delta.keepalive);
        assert_eq!(refresh.delta.revocations, fresh);
        assert!(verifies(
            &signer.key.verifying_key(),
            &netmap_signing_bytes("mesh", "node", "resume", &refresh),
            refresh.sig.as_deref().unwrap()
        ));
        assert_eq!(resumed.frame(idle.clone()).await.unwrap().delta, idle);
        let mut other = StreamSigner::new(Some(&signer), "other", "node", "resume", 4);
        assert!(!other.announce_on_resume());
        assert_eq!(other.frame(idle.clone()).await.unwrap().delta, idle);
        let notice = Revocation::decode(&crate::store::decode_hex(&fresh[0]).unwrap()).unwrap();
        assert!(notice.verify(&[pin], &network, now));
        assert_eq!(notice.grant, latest);
        assert_eq!(notice.cutoff, entry.cutoff);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn frames_are_numbered_chained_and_signed_for_their_stream() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let pk = key.verifying_key();
        let signer = NetmapSigner::new(key, None).unwrap();
        assert_eq!(signer.public_hex(), hex_encode(&pk.to_bytes()));
        let mut s = StreamSigner::new(Some(&signer), "m", "n", "nonce", 5);
        let f0 = s.frame(delta(9, true)).await.unwrap();
        let f1 = s.frame(delta(9, false)).await.unwrap();
        let f2 = s.frame(delta(12, false)).await.unwrap();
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

    #[tokio::test]
    async fn without_a_key_frames_go_out_unsigned_but_numbered() {
        let mut s = StreamSigner::new(None, "m", "n", "x", 3);
        let f = s.frame(delta(4, false)).await.unwrap();
        assert_eq!((f.seq, f.base_rev, f.sig, f.rotate), (0, 3, None, None));
        assert_eq!(s.frame(delta(4, false)).await.unwrap().seq, 1);
    }

    #[tokio::test]
    async fn a_rotation_rides_the_first_frame_signed_by_the_previous_key() {
        let old = SigningKey::from_bytes(&[1; 32]);
        let new = SigningKey::from_bytes(&[2; 32]);
        let (old_pk, new_pk) = (old.verifying_key(), new.verifying_key());
        let signer = NetmapSigner::new(new, Some(&old)).unwrap();
        let mut s = StreamSigner::new(Some(&signer), "m", "n", "x", 0);
        let f0 = s.frame(delta(1, true)).await.unwrap();
        let r = f0.rotate.clone().unwrap();
        assert_eq!(r.from, hex_encode(&old_pk.to_bytes()));
        assert_eq!(r.to, hex_encode(&new_pk.to_bytes()));
        let stmt = rotation_signing_bytes(&old_pk.to_bytes(), &new_pk.to_bytes());
        assert!(verifies(&old_pk, &stmt, &r.sig));
        // The frame itself is the new key's.
        let msg = netmap_signing_bytes("m", "n", "x", &f0);
        assert!(verifies(&new_pk, &msg, f0.sig.as_deref().unwrap()));
        assert_eq!(s.frame(delta(1, false)).await.unwrap().rotate, None);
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

    /// A database with `nodes` enrolled nodes, written before the store
    /// opens it, and that store: each test opens its database once, as
    /// `serve` does (#478).
    fn db_with_nodes(dir: &Path, nodes: usize) -> StoreHandle {
        let db = dir.join("ctrl.db");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            crate::store::init_schema(&conn).unwrap();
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
        }
        StoreHandle::open(
            &db,
            Arc::new(crate::presence::PresenceHub::new()),
            Arc::new(crate::relay_hub::RelayHub::new()),
        )
        .unwrap()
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

    async fn load(
        store: &StoreHandle,
        key: &Path,
        previous: Option<&Path>,
        new_key: bool,
    ) -> Result<(NetmapSigner, KeyRecord), String> {
        load_checked_netmap_signer(store, key, previous, new_key).await
    }

    /// Loads and, as a start that got as far as serving does, records.
    async fn start(
        store: &StoreHandle,
        key: &Path,
        previous: Option<&Path>,
        new_key: bool,
    ) -> NetmapSigner {
        let (signer, record) = load(store, key, previous, new_key).await.unwrap();
        record.commit(store).await.unwrap();
        signer
    }

    async fn recorded_key(store: &StoreHandle) -> Option<String> {
        store.netmap_key_record().await.unwrap().0
    }

    #[tokio::test]
    async fn the_key_nodes_pinned_is_recorded_and_a_lost_one_is_refused() {
        let dir = test_dir("lost");
        let db = db_with_nodes(&dir, 2);
        let key = dir.join("k");
        let first = start(&db, &key, None, false).await;
        let recorded = db.netmap_key_record().await.unwrap();
        assert_eq!(recorded, (Some(first.public_hex()), 2));
        // Restarts with the same key are fine, and have nothing to record.
        let (again, record) = load(&db, &key, None, false).await.unwrap();
        assert_eq!(again.public_hex(), first.public_hex());
        assert_eq!(record.commit(&db).await.unwrap(), Vec::<String>::new());

        // The key file lost (a restored database, a fresh volume): refused,
        // and no new key is made in its place.
        std::fs::remove_file(&key).unwrap();
        let err = load(&db, &key, None, false).await.unwrap_err();
        assert!(err.contains("is missing"), "{err}");
        assert!(err.contains("restore that key file from backup"), "{err}");
        assert!(err.contains(&first.public_hex()), "{err}");
        assert!(err.contains("2 enrolled"), "{err}");
        assert!(!key.exists());

        // Another key in its place: refused too, saying how to recover if
        // the recorded key came from a rotation.
        let other = load_netmap_signer(&key, None).unwrap();
        let err = load(&db, &key, None, false).await.unwrap_err();
        assert!(err.contains("holds another key"), "{err}");
        assert!(
            err.contains("If a key rotation was attempted")
                && err.contains("pass that key's file as --netmap-previous-key"),
            "{err}"
        );
        assert_eq!(
            recorded_key(&db).await,
            Some(first.public_hex()),
            "the record is kept"
        );

        // --netmap-new-key starts over with it, records it once serving,
        // and only then warns to drop the flag.
        let (fresh, record) = load(&db, &key, None, true).await.unwrap();
        assert_eq!(fresh.public_hex(), other.public_hex());
        assert_eq!(recorded_key(&db).await, Some(first.public_hex()));
        let lines = record.commit(&db).await.unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(&other.public_hex()), "{lines:?}");
        assert!(lines[0].contains(&first.public_hex()), "{lines:?}");
        assert!(lines[1].starts_with("warning: "), "{lines:?}");
        assert!(
            lines[1].contains("remove --netmap-new-key")
                && lines[1].contains("the next start is refused")
                && lines[1].contains("a lost key file is replaced without a check"),
            "{lines:?}"
        );
        assert_eq!(recorded_key(&db).await, Some(other.public_hex()));

        // The flag left in place: there is nothing to start over from.
        let err = load(&db, &key, None, true).await.unwrap_err();
        assert!(err.contains("nothing to start over from"), "{err}");
        assert!(err.contains("remove --netmap-new-key"), "{err}");
        // But with the key file lost too, a new key is made unchecked, as
        // the warning says.
        std::fs::remove_file(&key).unwrap();
        let (replaced, _) = load(&db, &key, None, true).await.unwrap();
        assert_ne!(replaced.public_hex(), other.public_hex());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_new_key_flag_is_refused_on_the_recorded_key_even_without_nodes() {
        let dir = test_dir("new-key-same");
        let db = db_with_nodes(&dir, 0);
        let key = dir.join("k");
        // Nothing recorded yet: the flag has nothing to refuse, nor replaces.
        let (k, record) = load(&db, &key, None, true).await.unwrap();
        assert_eq!(record.commit(&db).await.unwrap(), Vec::<String>::new());
        assert_eq!(recorded_key(&db).await, Some(k.public_hex()));
        let err = load(&db, &key, None, true).await.unwrap_err();
        assert!(err.contains("nothing to start over from"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_start_that_fails_before_serving_records_nothing() {
        let dir = test_dir("unrecorded");
        let db = db_with_nodes(&dir, 1);
        let old = dir.join("old");
        let first = start(&db, &old, None, false).await;
        // A rotation that cannot bind (port in use): nothing is recorded.
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap().to_string();
        let key = dir.join("new");
        let (rotating, record) = load(&db, &key, Some(&old), false).await.unwrap();
        let err = bind_then_record(&addr, &db, record).await.unwrap_err();
        assert!(err.contains("failed to bind"), "{err}");
        assert_ne!(rotating.public_hex(), first.public_hex());
        assert_eq!(recorded_key(&db).await, Some(first.public_hex()));
        // So the old key still starts on its own.
        let back = start(&db, &old, None, false).await;
        assert_eq!(back.public_hex(), first.public_hex());
        // And a start over that fails is not recorded either.
        let (_, record) = load(&db, &key, None, true).await.unwrap();
        assert!(bind_then_record(&addr, &db, record).await.is_err());
        assert_eq!(recorded_key(&db).await, Some(first.public_hex()));
        // Once the port is free the start binds, then records.
        drop(taken);
        let (_, record) = load(&db, &key, Some(&old), false).await.unwrap();
        let (listener, lines) = bind_then_record(&addr, &db, record).await.unwrap();
        assert_eq!(listener.local_addr().unwrap().to_string(), addr);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(recorded_key(&db).await, Some(rotating.public_hex()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_rotation_from_the_recorded_key_is_accepted_and_recorded() {
        let dir = test_dir("rotate");
        let db = db_with_nodes(&dir, 1);
        let old = dir.join("old");
        let first = start(&db, &old, None, false).await;
        // A new key file, with the recorded one as --netmap-previous-key.
        let key = dir.join("new");
        let rotating = start(&db, &key, Some(&old), false).await;
        let r = rotating.rotation.clone().unwrap();
        assert_eq!(r.from, first.public_hex());
        assert_eq!(recorded_key(&db).await, Some(rotating.public_hex()));
        // Handing over from a key the nodes never pinned is refused.
        let stray = dir.join("stray");
        load_netmap_signer(&stray, None).unwrap();
        let third = dir.join("third");
        let err = load(&db, &third, Some(&stray), false).await.unwrap_err();
        assert!(err.contains("is missing"), "{err}");
        assert!(!third.exists(), "refused before the new key file is made");
        // With the new key file already there, it is refused the same.
        load_netmap_signer(&third, None).unwrap();
        let err = load(&db, &third, Some(&stray), false).await.unwrap_err();
        assert!(err.contains("holds another key"), "{err}");
        // Going back to the old key: refused, and the hint recovers it.
        assert!(load(&db, &old, None, false).await.is_err());
        let back = start(&db, &old, Some(&key), false).await;
        assert_eq!(back.public_hex(), first.public_hex());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn without_enrolled_nodes_or_a_record_any_key_is_taken() {
        // No node has pinned anything: a new key is just recorded.
        let dir = test_dir("empty");
        let db = db_with_nodes(&dir, 0);
        let key = dir.join("k");
        let first = start(&db, &key, None, false).await;
        std::fs::remove_file(&key).unwrap();
        let (second, record) = load(&db, &key, None, false).await.unwrap();
        assert_ne!(second.public_hex(), first.public_hex());
        let lines = record.commit(&db).await.unwrap();
        assert_eq!(lines.len(), 1, "not a start over: {lines:?}");
        assert_eq!(recorded_key(&db).await, Some(second.public_hex()));
        let _ = std::fs::remove_dir_all(&dir);

        // A database from before #464 (nodes, no record): they pinned
        // nothing, so the key is created and recorded, without a line
        // about a key it replaces.
        let dir = test_dir("legacy");
        let db = db_with_nodes(&dir, 3);
        let key = dir.join("k");
        let (k, record) = load(&db, &key, None, false).await.unwrap();
        assert_eq!(db.netmap_key_record().await.unwrap(), (None, 3));
        assert_eq!(record.commit(&db).await.unwrap(), Vec::<String>::new());
        assert_eq!(
            db.netmap_key_record().await.unwrap(),
            (Some(k.public_hex()), 3)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ids(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(m, n)| (m.to_string(), n.to_string()))
            .collect()
    }

    #[test]
    fn without_a_rotation_no_progress_is_kept() {
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[1; 32]), None).unwrap();
        signer.set_enrolled(ids(&[("m", "a")]));
        assert_eq!(signer.stream_opened("m", "a"), None);
        assert_eq!(signer.rotation_summary(), None);
    }

    #[test]
    fn a_rotation_logs_each_node_once_and_says_when_the_previous_key_can_go() {
        let old = SigningKey::from_bytes(&[1; 32]);
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[2; 32]), Some(&old)).unwrap();
        // Until the enrolled nodes are read, nothing is counted and
        // nothing says the previous key can go.
        assert_eq!(signer.rotation_summary(), None);
        let line = signer.stream_opened("m", "z").unwrap();
        assert!(line.contains("sent the network map key hand-over to node z in mesh m"));
        assert!(!line.contains("not yet sent"), "{line}");
        assert!(!line.contains("can be removed"), "{line}");
        signer.set_enrolled(ids(&[("m", "a"), ("m", "b"), ("m2", "a")]));
        let s = signer.rotation_summary().unwrap();
        assert!(
            s.contains("3 of 3 enrolled node(s) not yet sent the hand-over"),
            "{s}"
        );
        assert!(s.contains("keep --netmap-previous-key"), "{s}");
        assert!(s.contains("m/a, m/b, m2/a"), "{s}");

        let line = signer.stream_opened("m", "b").unwrap();
        assert!(line.contains("node b in mesh m"), "{line}");
        assert!(
            line.contains("2 enrolled node(s) not yet sent it"),
            "{line}"
        );
        assert_eq!(signer.stream_opened("m", "b"), None, "once per node");
        let s = signer.rotation_summary().unwrap();
        assert!(s.contains("2 of 3 enrolled node(s)"), "{s}");
        assert!(s.contains("m/a, m2/a"), "{s}");
        assert!(!s.contains("m/b"), "{s}");

        // A node enrolled since the list was read pins the new key: it is
        // logged, and counts for nothing.
        let line = signer.stream_opened("m", "c").unwrap();
        assert!(
            line.contains("2 enrolled node(s) not yet sent it"),
            "{line}"
        );
        // A refreshed list drops a deleted node and counts one sent before.
        signer.set_enrolled(ids(&[("m", "a"), ("m", "b"), ("m", "c")]));
        let s = signer.rotation_summary().unwrap();
        assert!(s.contains("1 of 3 enrolled node(s)"), "{s}");
        // Also one sent before the list was first read.
        signer.set_enrolled(ids(&[("m", "a"), ("m", "b"), ("m", "c"), ("m", "z")]));
        let line = signer.stream_opened("m", "a").unwrap();
        assert!(
            line.contains("0 enrolled node(s) not yet sent it"),
            "{line}"
        );
        assert!(
            line.contains("--netmap-previous-key can be removed"),
            "{line}"
        );
        let s = signer.rotation_summary().unwrap();
        assert!(
            s.contains("every enrolled node (4) has been sent the hand-over"),
            "{s}"
        );
        assert!(s.contains("--netmap-previous-key can be removed"), "{s}");
    }

    #[test]
    fn a_long_list_of_unseen_nodes_is_cut_short() {
        let old = SigningKey::from_bytes(&[1; 32]);
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[2; 32]), Some(&old)).unwrap();
        let many: Vec<(String, String)> =
            (0..25).map(|i| ("m".into(), format!("n{i:02}"))).collect();
        signer.set_enrolled(many);
        let s = signer.rotation_summary().unwrap();
        assert!(s.contains("25 of 25"), "{s}");
        assert!(s.contains("m/n19"), "{s}");
        assert!(!s.contains("m/n20"), "{s}");
        assert!(s.ends_with("and 5 more"), "{s}");
        signer.set_enrolled((0..20).map(|i| ("m".into(), format!("n{i:02}"))));
        let s = signer.rotation_summary().unwrap();
        assert!(s.ends_with("m/n19"), "{s}");
    }

    #[tokio::test]
    async fn a_stream_counts_only_once_its_first_frame_is_sent() {
        let old = SigningKey::from_bytes(&[1; 32]);
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[2; 32]), Some(&old)).unwrap();
        assert!(signer.is_rotating());
        signer.set_enrolled(ids(&[("m", "n")]));
        let mut s = StreamSigner::new(Some(&signer), "m", "n", "x", 0);
        let f0 = s.frame(delta(1, true)).await.unwrap();
        let f1 = s.frame(delta(1, false)).await.unwrap();
        // A later frame, or a frame never sent, counts for nothing.
        assert_eq!(s.sent(&f1), None);
        assert!(signer.rotation_summary().unwrap().contains("1 of 1"));
        let line = s.sent(&f0).unwrap();
        assert!(line.contains("can be removed"), "{line}");
        assert_eq!(s.sent(&f0), None, "once per node");

        let plain = NetmapSigner::new(SigningKey::from_bytes(&[2; 32]), None).unwrap();
        assert!(!plain.is_rotating());
        let mut s = StreamSigner::new(Some(&plain), "m", "n", "x", 0);
        let f0 = s.frame(delta(1, true)).await.unwrap();
        assert_eq!(s.sent(&f0), None);
        let mut s = StreamSigner::new(None, "m", "n", "x", 0);
        let f0 = s.frame(delta(1, true)).await.unwrap();
        assert_eq!(s.sent(&f0), None);
    }

    #[tokio::test]
    async fn the_rotation_report_reads_the_enrolled_nodes() {
        let dir = test_dir("report");
        let db = db_with_nodes(&dir, 2);
        let old = dir.join("old");
        start(&db, &old, None, false).await;
        let rotating = start(&db, &dir.join("new"), Some(&old), false).await;
        let plain = start(&db, &dir.join("new"), None, false).await;
        let s = rotation_report(&db, &rotating).await.unwrap().unwrap();
        assert!(s.contains("2 of 2"), "{s}");
        assert!(s.contains("m/n0, m/n1"), "{s}");
        assert_eq!(rotation_report(&db, &plain).await.unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rotation_reports_are_logged_every_interval() {
        let dir = test_dir("reports");
        let db = db_with_nodes(&dir, 1);
        let old = dir.join("old");
        start(&db, &old, None, false).await;
        let rotating = Arc::new(start(&db, &dir.join("new"), Some(&old), false).await);
        let plain = Arc::new(NetmapSigner::new(SigningKey::from_bytes(&[1; 32]), None).unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let task = spawn_rotation_reports(
            db.clone(),
            rotating.clone(),
            Duration::from_millis(200),
            move |l| {
                let _ = tx.send(l);
            },
        );
        // `serve` reports once itself before serving, so the first report
        // here comes only after one interval.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "nothing before the first interval"
        );
        let first = rx.recv().await.unwrap();
        assert!(first.contains("1 of 1"), "{first}");
        rotating.stream_opened("m", "n0");
        // A later report, read again from the database (bounded, so a
        // report that never says so fails rather than hangs).
        let later = async {
            loop {
                let line = rx.recv().await.unwrap();
                if line.contains("every enrolled node (1)") {
                    break;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), later)
            .await
            .expect("a report says every enrolled node was sent the hand-over");
        assert!(!task.is_finished());
        task.abort();

        // Without a rotation the task ends without a word.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        spawn_rotation_reports(db, plain, Duration::from_millis(1), move |l| {
            let _ = tx.send(l);
        })
        .await
        .unwrap();
        assert_eq!(rx.recv().await, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_signer_debugs_without_its_key() {
        let signer = NetmapSigner::new(SigningKey::from_bytes(&[1; 32]), None).unwrap();
        let shown = format!("{signer:?}");
        assert!(shown.contains(&signer.public_hex()), "{shown}");
        assert!(!shown.contains(&hex_encode(&[1; 32])), "{shown}");
    }

    #[tokio::test]
    async fn seq_zero_keepalive_checks_for_fresh_delegation_grant() {
        use yip_membership::revocation::{Delegation, Revocation, Revocations};

        let dir = test_dir("seq0-grant");
        let key = SigningKey::from_bytes(&[21; 32]);
        let issuer = SigningKey::from_bytes(&[22; 32]);
        let ca = issuer.verifying_key().to_bytes();
        let network = [23; 16];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let make_grant = |valid_until| {
            let mut g = Delegation {
                network,
                delegate: key.verifying_key().to_bytes(),
                valid_from: now - 60,
                valid_until,
                signature: [0; 64],
            };
            g.signature = issuer.sign(&g.signing_bytes()).to_bytes();
            g
        };
        let key_path = dir.join("rev.key");
        let mut opts = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        std::io::Write::write_all(
            &mut opts.write(true).create_new(true).open(&key_path).unwrap(),
            hex_encode(&key.to_bytes()).as_bytes(),
        )
        .unwrap();

        let g1 = make_grant(now + 600);
        let entry = Revocation::issue(g1.clone(), &key, [24; 32], [25; 32], now - 30, now).unwrap();
        let mut records = Revocations::default();
        records.apply(entry, &[ca], &network, now).unwrap();
        std::fs::write(dir.join("revoked.bin"), records.journal()).unwrap();
        std::fs::write(dir.join("delegation.bin"), g1.encode()).unwrap();

        let authority = Arc::new(
            crate::revocation::Authority::open(
                "m".into(),
                dir.clone(),
                &key_path,
                &hex_encode(&ca),
            )
            .unwrap(),
        );
        // Prime the notice cache with g1.
        let initial = authority.notices(true).await.unwrap();
        assert_eq!(initial.len(), 1);

        // Immediately publish a longer delegation g2 within the 1s batch window.
        let g2 = make_grant(now + 1200);
        std::fs::write(dir.join("delegation.bin"), g2.encode()).unwrap();

        let mut signer = NetmapSigner::new(SigningKey::from_bytes(&[26; 32]), None).unwrap();
        signer.revocations = Some(authority);
        let mut stream = StreamSigner::new(Some(&signer), "m", "n0", "nonce", 1);
        let mut keepalive = delta(1, false);
        keepalive.keepalive = true;
        // `seq == 0` with `full_snapshot == false` must still pass `check_grant = true`
        // so the fresh g2 attestation is picked up immediately.
        let frame = stream.frame(keepalive).await.unwrap();
        assert!(!frame.delta.keepalive);
        assert_eq!(frame.delta.revocations.len(), 1);
        assert_ne!(frame.delta.revocations[0], initial[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
