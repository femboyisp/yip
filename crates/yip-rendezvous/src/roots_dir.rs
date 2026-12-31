//! A directory of per-network root sets for a multi-network relay (#382, #385).
//!
//! The directory holds one file per network, named `<network-id-hex32>.roots`
//! and containing the hex-encoded signed `RootSet` (the same artifact as
//! `--roots`). A network pinned in `.pins/` (by
//! [`crate::ctrl_pull::apply_manifest`]) loads only its exact pinned set;
//! any other network's set must be signed by one of its own keys. [`RootsDir::scan`] reports what
//! changed since the last scan,
//! cheaply enough to run every few seconds with 100,000 networks:
//!
//! - an unchanged directory (same directory mtime/size/inode) costs one
//!   `stat` and no file reads, except on every [`RootsDir::full_every`]-th
//!   scan, which re-stats every file as a backstop;
//! - otherwise each file is `stat`ed, and only files whose size, mtime or
//!   inode changed are read and verified;
//! - a file that no longer parses KEEPS its network's previously applied
//!   roots (a half-written or corrupt file never evicts a live network);
//! - only a deleted file removes its network.
//!
//! Writers must create the file under a temporary name and `rename(2)` it into
//! place, which both changes the directory's mtime and gives the file a new
//! inode. Dotfiles and any name that is not exactly `<hex32>.roots` are
//! ignored.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use yip_membership::RootSet;

/// File suffix the scanner accepts.
pub const ROOTS_SUFFIX: &str = ".roots";

/// Trusted CA public keys per network ID.
pub type NetworkRoots = HashMap<[u8; 16], Vec<[u8; 32]>>;

/// The network ID encoded in `file_name`, if it is exactly `<hex32>.roots`.
pub fn network_id_from_file_name(file_name: &str) -> Option<[u8; 16]> {
    if file_name.starts_with('.') {
        return None;
    }
    let stem = file_name.strip_suffix(ROOTS_SUFFIX)?;
    let bytes = decode_hex(stem)?;
    bytes.try_into().ok()
}

/// Decode a root-set file: hex `RootSet::encode` bytes whose signature
/// verifies against its own CA keys. Returns those CA keys.
pub fn parse_roots_file(contents: &str) -> Result<Vec<[u8; 32]>, String> {
    let (_, roots) = decode_roots_file(contents)?;
    let ca_pubkeys: Vec<[u8; 32]> = roots.roots.iter().map(|(pk, _)| *pk).collect();
    if !roots.verify_rootset(&ca_pubkeys) {
        return Err("root set signature does not verify against its own CA keys".to_string());
    }
    Ok(ca_pubkeys)
}

/// Parse `network_id`'s root-set file against its pin in `pins_dir`.
///
/// With a pin (`.pins/<id>`, written by [`crate::ctrl_pull::apply_manifest`]
/// after verifying the chain), only the exact pinned set is accepted: its
/// bytes must hash to the pin's `h`. That admits a CA rotation link (not
/// signed by its own keys) and refuses any other set, self-signed or not,
/// so an older file left on disk cannot roll the network back. A corrupt or
/// unreadable pin refuses. Without a pin this is [`parse_roots_file`].
pub fn parse_roots_file_with_pin(
    contents: &str,
    pins_dir: &Path,
    network_id: &[u8; 16],
) -> Result<Vec<[u8; 32]>, String> {
    let Some(pinned) = crate::ctrl_pull::pinned_set_hash(pins_dir, network_id)? else {
        return parse_roots_file(contents);
    };
    let (bytes, roots) = decode_roots_file(contents)?;
    if *blake3::hash(&bytes).as_bytes() != pinned {
        return Err("root set is not the pinned set".to_string());
    }
    Ok(roots.roots.iter().map(|(pk, _)| *pk).collect())
}

fn decode_roots_file(contents: &str) -> Result<(Vec<u8>, RootSet), String> {
    let bytes = decode_hex(contents.trim()).ok_or_else(|| "not a hex root set".to_string())?;
    let roots = RootSet::decode(&bytes).ok_or_else(|| "failed to decode root set".to_string())?;
    Ok((bytes, roots))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = char::from(pair[0]).to_digit(16)?;
            let lo = char::from(pair[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// Lowercase hex of a network ID, for logs.
pub fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// What changed since the last applied state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RootsDiff {
    /// Networks to add, or whose CA keys changed.
    pub upsert: Vec<([u8; 16], Vec<[u8; 32]>)>,
    /// Networks whose file was deleted.
    pub remove: Vec<[u8; 16]>,
    /// Per-network obfuscation keys (`<network_id>.obf-psk`) to add or update (#628).
    pub obf_upsert: Vec<([u8; 16], Vec<[u8; 16]>)>,
    /// Per-network obfuscation keys whose `.obf-psk` file was deleted (#628).
    pub obf_remove: Vec<[u8; 16]>,
    /// Every file that currently fails to parse; those networks keep their
    /// applied keys.
    pub errors: Vec<String>,
}

/// Work done by one scan, for logs and benchmarks.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanStats {
    /// The directory itself was unchanged, so no file was looked at.
    pub dir_unchanged: bool,
    /// Candidate files seen.
    pub files: usize,
    /// Files read and verified (new or changed since the last scan).
    pub parsed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    inode: u64,
    #[cfg(unix)]
    mode: u32,
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(meta);
        #[cfg(not(unix))]
        let inode = 0;
        #[cfg(unix)]
        let mode = std::os::unix::fs::MetadataExt::mode(meta);
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            inode,
            #[cfg(unix)]
            mode,
        }
    }
}

struct FileState {
    stamp: Stamp,
    parsed: Result<Vec<[u8; 32]>, String>,
}

struct ObfFileState {
    stamp: Stamp,
    parsed: Result<Vec<[u8; 16]>, String>,
}

/// Incremental scanner for one roots directory. Not tied to a server: the
/// caller applies each [`RootsDiff`] and reports back with
/// [`commit`](Self::commit).
pub struct RootsDir {
    dir: PathBuf,
    files: HashMap<[u8; 16], FileState>,
    applied: NetworkRoots,
    /// Networks whose file parses to keys that differ from `applied`.
    pending_upsert: BTreeSet<[u8; 16]>,
    /// Applied networks whose file is gone.
    pending_remove: BTreeSet<[u8; 16]>,
    /// Files that currently fail to parse.
    errors: BTreeMap<[u8; 16], String>,
    /// Per-network `.obf-psk` files (#628).
    obf_files: HashMap<[u8; 16], ObfFileState>,
    applied_obf: HashMap<[u8; 16], Vec<[u8; 16]>>,
    pending_obf_upsert: BTreeSet<[u8; 16]>,
    pending_obf_remove: BTreeSet<[u8; 16]>,
    obf_errors: BTreeMap<[u8; 16], String>,
    dir_stamp: Option<Stamp>,
    scans_since_full: u32,
    /// Every this many scans, every file is re-`stat`ed even if the directory
    /// looks unchanged (catches in-place edits that skip the rename).
    pub full_every: u32,
}

impl RootsDir {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            files: HashMap::new(),
            applied: HashMap::new(),
            pending_upsert: BTreeSet::new(),
            pending_remove: BTreeSet::new(),
            errors: BTreeMap::new(),
            obf_files: HashMap::new(),
            applied_obf: HashMap::new(),
            pending_obf_upsert: BTreeSet::new(),
            pending_obf_remove: BTreeSet::new(),
            obf_errors: BTreeMap::new(),
            dir_stamp: None,
            scans_since_full: 0,
            full_every: 6,
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Networks currently applied (as last reported via `commit`).
    pub fn applied(&self) -> &NetworkRoots {
        &self.applied
    }

    /// Scan the directory with the production parser: a self-signed set,
    /// or the exact set pinned in `.pins/` (see
    /// [`parse_roots_file_with_pin`]).
    pub fn scan(&mut self) -> std::io::Result<(RootsDiff, ScanStats)> {
        let pins_dir = self.dir.join(crate::ctrl_pull::PINS_DIR);
        self.scan_with(|contents, id| parse_roots_file_with_pin(contents, &pins_dir, id))
    }

    /// Scan with a custom parser (`parse(contents, network_id)`), for tests.
    pub fn scan_with(
        &mut self,
        parse: impl Fn(&str, &[u8; 16]) -> Result<Vec<[u8; 32]>, String>,
    ) -> std::io::Result<(RootsDiff, ScanStats)> {
        let dir_stamp = Stamp::of(&std::fs::metadata(&self.dir)?);
        let full_due = self.scans_since_full + 1 >= self.full_every;
        if self.dir_stamp == Some(dir_stamp) && !full_due {
            self.scans_since_full += 1;
            let stats = ScanStats {
                dir_unchanged: true,
                files: self.files.len() + self.obf_files.len(),
                parsed: 0,
            };
            return Ok((self.diff(), stats));
        }

        let mut stats = ScanStats::default();
        let mut seen = HashSet::new();
        let mut seen_obf = HashSet::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(network_id) = network_id_from_file_name(name) {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                stats.files += 1;
                seen.insert(network_id);
                let stamp = Stamp::of(&meta);
                if self
                    .files
                    .get(&network_id)
                    .is_some_and(|f| f.stamp == stamp)
                {
                    continue;
                }
                stats.parsed += 1;
                let parsed = std::fs::read_to_string(entry.path())
                    .map_err(|e| format!("{name}: {e}"))
                    .and_then(|contents| {
                        parse(&contents, &network_id).map_err(|e| format!("{name}: {e}"))
                    });
                self.files.insert(network_id, FileState { stamp, parsed });
                self.refresh_status(network_id);
            } else if let Some(network_id) = crate::obf_keys::obf_network_id_from_file_name(name) {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                stats.files += 1;
                seen_obf.insert(network_id);
                let stamp = Stamp::of(&meta);
                if self
                    .obf_files
                    .get(&network_id)
                    .is_some_and(|f| f.stamp == stamp)
                {
                    continue;
                }
                stats.parsed += 1;
                let parsed = crate::obf_keys::read_obf_psk_file(&entry.path())
                    .map_err(|e| format!("{name}: {e}"));
                self.obf_files
                    .insert(network_id, ObfFileState { stamp, parsed });
                self.refresh_obf_status(network_id);
            }
        }
        let gone: Vec<[u8; 16]> = self
            .files
            .keys()
            .filter(|id| !seen.contains(*id))
            .copied()
            .collect();
        for network_id in gone {
            self.files.remove(&network_id);
            self.refresh_status(network_id);
        }
        let gone_obf: Vec<[u8; 16]> = self
            .obf_files
            .keys()
            .filter(|id| !seen_obf.contains(*id))
            .copied()
            .collect();
        for network_id in gone_obf {
            self.obf_files.remove(&network_id);
            self.refresh_obf_status(network_id);
        }
        self.dir_stamp = Some(dir_stamp);
        self.scans_since_full = 0;
        Ok((self.diff(), stats))
    }

    fn refresh_obf_status(&mut self, network_id: [u8; 16]) {
        self.pending_obf_upsert.remove(&network_id);
        self.pending_obf_remove.remove(&network_id);
        self.obf_errors.remove(&network_id);
        match self.obf_files.get(&network_id).map(|f| &f.parsed) {
            Some(Ok(keys)) => {
                if self.applied_obf.get(&network_id) != Some(keys) {
                    self.pending_obf_upsert.insert(network_id);
                }
            }
            Some(Err(e)) => {
                self.obf_errors.insert(network_id, e.clone());
            }
            None => {
                if self.applied_obf.contains_key(&network_id) {
                    self.pending_obf_remove.insert(network_id);
                }
            }
        }
    }

    /// Re-derive `network_id`'s pending state from its file and what is
    /// applied. Keeps every scan's cost proportional to what changed.
    fn refresh_status(&mut self, network_id: [u8; 16]) {
        self.pending_upsert.remove(&network_id);
        self.pending_remove.remove(&network_id);
        self.errors.remove(&network_id);
        match self.files.get(&network_id).map(|f| &f.parsed) {
            Some(Ok(keys)) => {
                if self.applied.get(&network_id) != Some(keys) {
                    self.pending_upsert.insert(network_id);
                }
            }
            Some(Err(e)) => {
                self.errors.insert(network_id, e.clone());
            }
            None => {
                if self.applied.contains_key(&network_id) {
                    self.pending_remove.insert(network_id);
                }
            }
        }
    }

    fn diff(&self) -> RootsDiff {
        let mut errors: Vec<String> = self.errors.values().cloned().collect();
        errors.extend(self.obf_errors.values().cloned());
        RootsDiff {
            upsert: self
                .pending_upsert
                .iter()
                .filter_map(|id| match self.files.get(id).map(|f| &f.parsed) {
                    Some(Ok(keys)) => Some((*id, keys.clone())),
                    _ => None,
                })
                .collect(),
            remove: self.pending_remove.iter().copied().collect(),
            obf_upsert: self
                .pending_obf_upsert
                .iter()
                .filter_map(|id| match self.obf_files.get(id).map(|f| &f.parsed) {
                    Some(Ok(keys)) => Some((*id, keys.clone())),
                    _ => None,
                })
                .collect(),
            obf_remove: self.pending_obf_remove.iter().copied().collect(),
            errors,
        }
    }

    /// Record which parts of `diff` the caller applied. Upserts in `refused`
    /// (for example over a network limit) stay pending and are offered again.
    pub fn commit(&mut self, diff: &RootsDiff, refused: &HashSet<[u8; 16]>) {
        for (network_id, keys) in &diff.upsert {
            if !refused.contains(network_id) {
                self.applied.insert(*network_id, keys.clone());
                self.refresh_status(*network_id);
            }
        }
        for network_id in &diff.remove {
            self.applied.remove(network_id);
            self.refresh_status(*network_id);
            self.applied_obf.remove(network_id);
            self.refresh_obf_status(*network_id);
        }
        for (network_id, keys) in &diff.obf_upsert {
            if !refused.contains(network_id) {
                self.applied_obf.insert(*network_id, keys.clone());
                self.refresh_obf_status(*network_id);
            }
        }
        for network_id in &diff.obf_remove {
            self.applied_obf.remove(network_id);
            self.refresh_obf_status(*network_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// The file holds one hex byte that becomes the CA key's fill value;
    /// anything else is corrupt.
    fn fake_parse(contents: &str, _id: &[u8; 16]) -> Result<Vec<[u8; 32]>, String> {
        u8::from_str_radix(contents.trim(), 16)
            .map(|b| vec![[b; 32]])
            .map_err(|_| "corrupt root set".to_string())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yip-rdv-roots-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write `name` the way operators must: temp file, then rename.
    fn put(dir: &Path, name: &str, contents: &str) {
        // OpenBSD FFS updates directory mtime at hz=100 (10 ms) granularity.
        #[cfg(target_os = "openbsd")]
        std::thread::sleep(std::time::Duration::from_millis(15));
        let tmp = dir.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, contents).unwrap();
        std::fs::rename(&tmp, dir.join(name)).unwrap();
    }

    fn scan_commit(rd: &mut RootsDir) -> (RootsDiff, ScanStats) {
        let (d, st) = rd.scan_with(fake_parse).unwrap();
        rd.commit(&d, &HashSet::new());
        (d, st)
    }

    #[test]
    fn only_exact_hex32_roots_names_are_considered() {
        assert_eq!(
            network_id_from_file_name(&format!("{A}.roots")),
            Some([0xaa; 16])
        );
        assert_eq!(
            network_id_from_file_name(&format!("{}.roots", A.to_uppercase())),
            Some([0xaa; 16])
        );
        for name in [
            format!(".{A}.roots"),
            format!("{A}.roots.tmp"),
            format!("{A}.roots~"),
            format!("{A}.txt"),
            "short.roots".to_string(),
            format!("{}.roots", "g".repeat(32)),
            format!("{}.roots", "a".repeat(31)),
            ".roots".to_string(),
        ] {
            assert_eq!(network_id_from_file_name(&name), None, "{name}");
        }
    }

    #[test]
    fn parse_roots_file_rejects_garbage() {
        assert!(parse_roots_file("not hex").is_err());
        assert!(parse_roots_file("abc").is_err(), "odd length");
        assert!(parse_roots_file("deadbeef").unwrap_err().contains("decode"));
    }

    #[test]
    fn scan_adds_skips_unchanged_reparses_changed_and_removes_deleted() {
        let dir = temp_dir("incr");
        put(&dir, &format!("{A}.roots"), "01");
        put(&dir, &format!("{B}.roots"), "02");
        std::fs::write(dir.join(format!(".{A}.roots.tmp")), "09").unwrap();
        let mut rd = RootsDir::new(&dir);

        let (d, st) = scan_commit(&mut rd);
        assert_eq!(st.parsed, 2);
        assert_eq!(st.files, 2);
        assert_eq!(
            d.upsert,
            vec![([0xaa; 16], vec![[1u8; 32]]), ([0xbb; 16], vec![[2u8; 32]])]
        );

        // Unchanged directory: nothing read, nothing to do.
        let (d, st) = scan_commit(&mut rd);
        assert!(st.dir_unchanged);
        assert_eq!(st.parsed, 0);
        assert_eq!(d, RootsDiff::default());

        // Replace B (new inode via rename): only B is re-read.
        put(&dir, &format!("{B}.roots"), "07");
        let (d, st) = scan_commit(&mut rd);
        assert!(!st.dir_unchanged);
        assert_eq!(st.parsed, 1);
        assert_eq!(d.upsert, vec![([0xbb; 16], vec![[7u8; 32]])]);

        // Delete A: removed.
        std::fs::remove_file(dir.join(format!("{A}.roots"))).unwrap();
        let (d, _) = scan_commit(&mut rd);
        assert_eq!(d.remove, vec![[0xaa; 16]]);
        assert_eq!(rd.applied().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_file_keeps_the_applied_network_and_is_reported_each_scan() {
        let dir = temp_dir("corrupt");
        put(&dir, &format!("{A}.roots"), "01");
        let mut rd = RootsDir::new(&dir);
        scan_commit(&mut rd);
        put(&dir, &format!("{A}.roots"), "zz");
        let (d, _) = scan_commit(&mut rd);
        assert!(d.upsert.is_empty() && d.remove.is_empty());
        assert_eq!(d.errors.len(), 1);
        assert_eq!(rd.applied().get(&[0xaa; 16]), Some(&vec![[1u8; 32]]));
        // Still reported while the directory is unchanged.
        let (d, st) = scan_commit(&mut rd);
        assert!(st.dir_unchanged);
        assert_eq!(d.errors.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refused_upserts_stay_pending_and_full_scans_catch_in_place_edits() {
        let dir = temp_dir("refused");
        put(&dir, &format!("{A}.roots"), "01");
        let mut rd = RootsDir::new(&dir);
        rd.full_every = 3;
        let (d, _) = rd.scan_with(fake_parse).unwrap();
        rd.commit(&d, &HashSet::from([[0xaa; 16]]));
        assert!(rd.applied().is_empty());
        let (d, st) = rd.scan_with(fake_parse).unwrap();
        assert!(st.dir_unchanged);
        assert_eq!(d.upsert.len(), 1, "a refused network is offered again");
        rd.commit(&d, &HashSet::new());

        // An in-place edit (no rename) leaves the directory stamp alone; the
        // periodic full scan still picks it up.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(dir.join(format!("{A}.roots")), "0a").unwrap();
        let mut found = None;
        for _ in 0..3 {
            let (d, st) = rd.scan_with(fake_parse).unwrap();
            if !d.upsert.is_empty() {
                found = Some(st);
                rd.commit(&d, &HashSet::new());
                break;
            }
        }
        assert!(found.is_some_and(|st| !st.dir_unchanged && st.parsed == 1));
        assert_eq!(rd.applied().get(&[0xaa; 16]), Some(&vec![[0x0a; 32]]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A real root set signed by `ca_seed`, hex-encoded; optionally with
    /// its signature corrupted.
    fn signed_root_set_hex(ca_seed: u8, corrupt: bool) -> (String, [u8; 32]) {
        use ed25519_dalek::{Signer, SigningKey};
        let ca = SigningKey::from_bytes(&[ca_seed; 32]);
        let ca_pub = ca.verifying_key().to_bytes();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: vec![(ca_pub, "192.0.2.1:443".parse().unwrap())],
            version: 1,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = ca
            .sign(&yip_membership::cert::rootset_signing_body(&rs))
            .to_bytes();
        if corrupt {
            rs.ca_sig[0] ^= 1;
        }
        let mut out = Vec::new();
        rs.encode(&mut out);
        (out.iter().map(|b| format!("{b:02x}")).collect(), ca_pub)
    }

    #[test]
    fn parse_roots_file_accepts_a_signed_root_set_and_rejects_a_forged_one() {
        let (good, ca_pub) = signed_root_set_hex(3, false);
        assert_eq!(parse_roots_file(&format!("{good}\n")), Ok(vec![ca_pub]));
        let (bad, _) = signed_root_set_hex(3, true);
        assert!(parse_roots_file(&bad).unwrap_err().contains("signature"));
    }

    #[test]
    fn production_scan_reads_real_root_sets() {
        let dir = temp_dir("prod");
        let (good, ca_pub) = signed_root_set_hex(4, false);
        let (bad, _) = signed_root_set_hex(5, true);
        put(&dir, &format!("{A}.roots"), &good);
        put(&dir, &format!("{B}.roots"), &bad);
        let mut rd = RootsDir::new(&dir);
        let (d, st) = rd.scan().unwrap();
        assert_eq!(st.parsed, 2);
        assert_eq!(d.upsert, vec![([0xaa; 16], vec![ca_pub])]);
        assert_eq!(d.errors.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_sixth_scan_is_a_full_one_by_default() {
        let dir = temp_dir("sixth");
        put(&dir, &format!("{A}.roots"), "01");
        let mut rd = RootsDir::new(&dir);
        assert_eq!(rd.full_every, 6);
        scan_commit(&mut rd);
        for i in 1..6 {
            let (_, st) = scan_commit(&mut rd);
            assert!(st.dir_unchanged, "scan {i} after a full one is cheap");
        }
        let (_, st) = scan_commit(&mut rd);
        assert!(!st.dir_unchanged, "the 6th re-stats every file");
        assert_eq!(st.files, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hex16_is_lowercase() {
        assert_eq!(hex16(&[0xab; 16]), "ab".repeat(16));
    }

    #[test]
    fn obf_psk_files_load_rotate_and_remove_alongside_roots() {
        let dir = temp_dir("obf-psk");
        put(&dir, &format!("{A}.roots"), "01");
        let obf_path = dir.join(format!("{A}.obf-psk"));
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        std::fs::write(&obf_path, format!("{k1}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&obf_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut rd = RootsDir::new(&dir);
        let (d, st) = scan_commit(&mut rd);
        assert_eq!(st.files, 2);
        assert_eq!(st.parsed, 2);
        assert_eq!(
            d.obf_upsert,
            vec![([0xaa; 16], vec![yip_obf::derive_key(&[0x11; 32])])]
        );
        assert!(d.obf_remove.is_empty());
        assert!(d.errors.is_empty());

        // Unchanged directory fast path reports both .roots and .obf-psk files.
        let (d_same, st_same) = scan_commit(&mut rd);
        assert!(st_same.dir_unchanged);
        assert_eq!(st_same.files, 2);
        assert_eq!(st_same.parsed, 0);
        assert!(d_same.upsert.is_empty() && d_same.obf_upsert.is_empty());

        // Rotate to primary=k2, grace=k1 via atomic rename.
        let tmp = dir.join(format!(".{A}.obf-psk.tmp"));
        std::fs::write(&tmp, format!("{k2}\n{k1}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::rename(&tmp, &obf_path).unwrap();
        let (d2, _) = scan_commit(&mut rd);
        assert_eq!(
            d2.obf_upsert,
            vec![(
                [0xaa; 16],
                vec![
                    yip_obf::derive_key(&[0x22; 32]),
                    yip_obf::derive_key(&[0x11; 32])
                ]
            )]
        );

        // Corrupt file keeps applied keys and reports an error.
        let tmp2 = dir.join(format!(".{A}.obf-psk.tmp2"));
        std::fs::write(&tmp2, "not-a-valid-psk\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp2, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::rename(&tmp2, &obf_path).unwrap();
        let (d3, _) = scan_commit(&mut rd);
        assert!(d3.obf_upsert.is_empty());
        assert!(d3.obf_remove.is_empty());
        assert_eq!(d3.errors.len(), 1);

        // Deleting the file emits obf_remove.
        std::fs::remove_file(&obf_path).unwrap();
        let (d4, _) = scan_commit(&mut rd);
        assert_eq!(d4.obf_remove, vec![[0xaa; 16]]);
        assert!(d4.errors.is_empty());

        // Fixing overly-broad permissions via chmod 600 (same inode/len/mtime)
        // must change the file Stamp and reload on the next full scan.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&obf_path, format!("{k1}\n")).unwrap();
            std::fs::set_permissions(&obf_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let (d5, _) = scan_commit(&mut rd);
            assert!(d5.obf_upsert.is_empty());
            assert_eq!(d5.errors.len(), 1);

            std::fs::set_permissions(&obf_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            rd.full_every = 1;
            let (d6, _) = scan_commit(&mut rd);
            assert!(d6.errors.is_empty());
            assert_eq!(
                d6.obf_upsert,
                vec![([0xaa; 16], vec![yip_obf::derive_key(&[0x11; 32])])]
            );
        }

        // Removing .roots while .obf-psk remains clears applied_obf so a
        // later re-add of .roots re-emits obf_upsert (#628).
        std::fs::remove_file(dir.join(format!("{A}.roots"))).unwrap();
        let (d7, _) = scan_commit(&mut rd);
        assert_eq!(d7.remove, vec![[0xaa; 16]]);
        std::fs::write(dir.join(format!("{A}.roots")), "01").unwrap();
        let (d8, _) = scan_commit(&mut rd);
        assert_eq!(d8.upsert.len(), 1);
        assert_eq!(
            d8.obf_upsert,
            vec![([0xaa; 16], vec![yip_obf::derive_key(&[0x11; 32])])]
        );

        // If obf_upsert is refused (e.g. .obf-psk arrived before .roots),
        // it stays pending until the next scan commits it.
        let obf_b = dir.join(format!("{B}.obf-psk"));
        std::fs::write(&obf_b, format!("{k2}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&obf_b, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (d9, _) = rd.scan_with(fake_parse).unwrap();
        assert_eq!(d9.obf_upsert.len(), 1);
        assert_eq!(d9.obf_upsert[0].0, [0xbb; 16]);
        let refused_b = HashSet::from([[0xbb; 16]]);
        rd.commit(&d9, &refused_b);
        let (d10, _) = rd.scan_with(fake_parse).unwrap();
        assert_eq!(d10.obf_upsert.len(), 1);
        assert_eq!(d10.obf_upsert[0].0, [0xbb; 16]);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
