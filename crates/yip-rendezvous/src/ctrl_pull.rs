//! Relay side of controller-pulled roots (#386): verify a signed relay
//! manifest, judge each network's root set chain against what this relay
//! already trusts, and write the result into the roots directory.
//!
//! The controller key only authenticates *delivery*. Which CA a network
//! trusts is decided here:
//!
//! - a **self-certifying** id (first byte `0x59`) is accepted only with a
//!   chain that verifies from the genesis key the id commits to, so a
//!   compromised controller cannot plant another CA, even on a relay that has
//!   never seen the network;
//! - a **legacy** id is pinned on first sight.
//!
//! Once a network is pinned, a chain for either kind must pass through the
//! pin (contain the pinned set, or a newer link signed by a pinned key), so
//! a key rotated out before the pin cannot fork the chain.
//!
//! Every accepted network (both kinds) is pinned in `<dir>/.pins/<id>`:
//! `v <version>`, `h <BLAKE3 hex of the encoded set>`, then one hex CA key
//! per line. A new effective set with a lower version than the pin, or the
//! same version and other bytes, is refused (anti-rollback). Pins survive
//! removals and full snapshots; [`unpin`] drops one.
//!
//! All writes go to a fresh dotfile temp name, are fsynced and renamed into place,
//! so [`crate::roots_dir::RootsDir`] never parses a half-written file.
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use yip_membership::network_id::{continues, verify_root_chain, MAX_ROOT_CHAIN};
use yip_membership::RootSet;
use yip_proto::ctrl::{
    is_rev_tag, manifest_signing_bytes, RelayManifest, RootsEntry, SignedRelayManifest,
    MAX_REPORTED_FAILURES,
};

use crate::roots_dir::{hex16, network_id_from_file_name, ROOTS_SUFFIX};
use crate::server::RendezvousServer;

/// Subdirectory of the roots directory holding pins.
pub const PINS_DIR: &str = ".pins";
/// Dotfile in the roots directory holding the last applied manifest rev.
pub const REV_FILE: &str = ".ctrl-rev";

/// Why a pulled manifest was refused as a whole.
#[derive(Debug)]
pub enum PullError {
    /// The signature is missing, malformed or does not verify under the
    /// controller key.
    BadSignature,
    /// A field is wider than the signing encoding's length prefix, so the
    /// signed bytes would be ambiguous. Checked before any signature work.
    Malformed(&'static str),
    /// The manifest is for another relay.
    WrongRelay,
    /// The manifest is older than the one already applied.
    Replay {
        got: u64,
        have: u64,
    },
    Io(io::Error),
}

impl std::fmt::Display for PullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PullError::BadSignature => write!(f, "manifest signature does not verify"),
            PullError::Malformed(what) => write!(f, "malformed manifest: {what}"),
            PullError::WrongRelay => write!(f, "manifest is for another relay"),
            PullError::Replay { got, have } => {
                write!(f, "manifest rev {got} is older than applied rev {have}")
            }
            PullError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PullError {}

impl From<io::Error> for PullError {
    fn from(e: io::Error) -> Self {
        PullError::Io(e)
    }
}

/// Verdict on one manifest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryVerdict {
    /// The entry is trusted; this is its effective (last) root set.
    Accept(RootSet),
    /// The entry is refused, with the reason (for logs).
    Refuse(String),
}

/// What [`apply_manifest`] changed, for the caller to apply in-process
/// (`set_network_roots` / `remove_network`) and log.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Applied {
    pub upserted: Vec<([u8; 16], Vec<[u8; 32]>)>,
    pub removed: Vec<[u8; 16]>,
    /// `(network id as received, reason)` for each refused entry.
    pub refused: Vec<(String, String)>,
}

/// Longest hex a single root set can need: a `u16` count of roots, each a
/// 32-byte key and an IPv6 address, plus the version, count and signature.
/// Longer links are refused before they are decoded.
const MAX_ROOT_SET_HEX: usize = 2 * (8 + 2 + (u16::MAX as usize) * (32 + 1 + 16 + 2) + 64);

/// Longest network id kept verbatim in [`Applied::refused`] (log hygiene).
const MAX_LOGGED_ID: usize = 64;

/// Check `s` against the controller key `ctrl_pub` and this relay's
/// `relay_id` and last applied `have_rev`, and return its manifest.
///
/// Fields wider than the signing encoding's length prefixes (ids over
/// `u16::MAX` bytes, more than `u16::MAX` chain links, counts or links over
/// `u32::MAX`) are [`PullError::Malformed`], refused before the signing bytes
/// are built. The signature is checked with `verify_strict`. An equal `rev`
/// is a re-delivery and is accepted; a lower one is [`PullError::Replay`].
pub fn verify_manifest<'a>(
    s: &'a SignedRelayManifest,
    ctrl_pub: &[u8; 32],
    relay_id: &str,
    have_rev: u64,
) -> Result<&'a RelayManifest, PullError> {
    let m = &s.manifest;
    check_widths(m)?;
    let sig: [u8; 64] = decode_hex(&s.sig_hex)
        .and_then(|b| b.try_into().ok())
        .ok_or(PullError::BadSignature)?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(ctrl_pub).map_err(|_| PullError::BadSignature)?;
    key.verify_strict(
        &manifest_signing_bytes(m),
        &ed25519_dalek::Signature::from_bytes(&sig),
    )
    .map_err(|_| PullError::BadSignature)?;
    if m.relay_id != relay_id {
        return Err(PullError::WrongRelay);
    }
    if m.rev < have_rev {
        return Err(PullError::Replay {
            got: m.rev,
            have: have_rev,
        });
    }
    Ok(m)
}

fn check_widths(m: &RelayManifest) -> Result<(), PullError> {
    let fits_u16 = |n: usize| u16::try_from(n).is_ok();
    let fits_u32 = |n: usize| u32::try_from(n).is_ok();
    if !fits_u16(m.relay_id.len()) {
        return Err(PullError::Malformed("relay id longer than 65535 bytes"));
    }
    // The tag goes back to the controller verbatim in the next request
    // line: only the exact form it issues passes.
    if !(m.rev_tag.is_empty() || is_rev_tag(&m.rev_tag)) {
        return Err(PullError::Malformed(
            "rev tag is not 32 lowercase hex digits",
        ));
    }
    if !fits_u32(m.upserts.len()) {
        return Err(PullError::Malformed("too many upserts"));
    }
    for u in &m.upserts {
        if !fits_u16(u.network_id.len()) {
            return Err(PullError::Malformed("network id longer than 65535 bytes"));
        }
        if !fits_u16(u.chain_hex.len()) {
            return Err(PullError::Malformed("chain longer than 65535 links"));
        }
        if !u.chain_hex.iter().all(|l| fits_u32(l.len())) {
            return Err(PullError::Malformed(
                "chain link longer than u32::MAX bytes",
            ));
        }
    }
    if !fits_u32(m.removals.len()) {
        return Err(PullError::Malformed("too many removals"));
    }
    if !m.removals.iter().all(|r| fits_u16(r.len())) {
        return Err(PullError::Malformed("removal id longer than 65535 bytes"));
    }
    Ok(())
}

/// Parse a network id: exactly 32 hex digits, either case. Nothing else
/// may ever reach a file name.
fn parse_network_id(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    decode_hex(s)?.try_into().ok()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = char::from(*pair.first()?).to_digit(16)?;
            let lo = char::from(*pair.get(1)?).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn keys_of(rs: &RootSet) -> Vec<[u8; 32]> {
    rs.roots.iter().map(|(k, _)| *k).collect()
}

/// A pin: the last effective root set accepted for a network.
struct Pin {
    version: u64,
    /// BLAKE3 of the encoded set.
    hash: [u8; 32],
    keys: Vec<[u8; 32]>,
}

/// BLAKE3 of `rs`'s encoding: identifies the exact pinned set.
fn set_hash(rs: &RootSet) -> [u8; 32] {
    let mut bytes = Vec::new();
    rs.encode(&mut bytes);
    *blake3::hash(&bytes).as_bytes()
}

/// `v <version>`, `h <blake3 hex of the encoded set>`, then one hex key
/// per line.
fn encode_pin(rs: &RootSet) -> String {
    let mut out = format!("v {}\nh {}\n", rs.version, hex(&set_hash(rs)));
    for k in keys_of(rs) {
        out.push_str(&hex(&k));
        out.push('\n');
    }
    out
}

fn parse_pin(contents: &str) -> Option<Pin> {
    let mut lines = contents.lines();
    let version = lines.next()?.strip_prefix("v ")?.parse().ok()?;
    let hash = decode_hex(lines.next()?.strip_prefix("h ")?)?
        .try_into()
        .ok()?;
    let keys = lines
        .map(|l| decode_hex(l)?.try_into().ok())
        .collect::<Option<Vec<[u8; 32]>>>()?;
    if keys.is_empty() {
        return None;
    }
    Some(Pin {
        version,
        hash,
        keys,
    })
}

/// `Ok(None)` only when there is no pin file; an unreadable or corrupt pin
/// is an error, never "first sight".
fn read_pin(pins_dir: &Path, id_hex: &str) -> Result<Option<Pin>, String> {
    match fs::read_to_string(pins_dir.join(id_hex)) {
        Ok(contents) => parse_pin(&contents)
            .map(Some)
            .ok_or_else(|| "pin file is corrupt".to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read pin: {e}")),
    }
}

/// The hash of the root set pinned for `id` in `pins_dir`: `Ok(None)` if
/// there is no pin, `Err` if the pin is unreadable or corrupt. The roots
/// scanner loads a pinned network only from exactly this set.
pub(crate) fn pinned_set_hash(pins_dir: &Path, id: &[u8; 16]) -> Result<Option<[u8; 32]>, String> {
    Ok(read_pin(pins_dir, &hex16(id))?.map(|p| p.hash))
}

/// Judge one manifest entry against the pins in `pins_dir` (the `.pins`
/// subdirectory of the roots directory).
///
/// The id must be 32 hex digits and the chain at most `MAX_ROOT_CHAIN`
/// links of decodable root sets that pass `verify_root_chain` (for a tagged
/// id that means from the genesis key the id commits to), and the effective
/// set must list at least one key. Then, if a pin exists:
///
/// - at the pinned version, the effective set must be byte-identical to
///   the pinned one (same hash); anything else is a fork;
/// - a lower version is a rollback;
/// - a higher version must come from a chain that passes through the pin:
///   some link is the pinned set itself, or has a higher version than the
///   pin and is signed by a pinned key. Every later link is already
///   verified under its predecessor by `verify_root_chain`.
///
/// The last rule holds for tagged ids too: their chain verifies from the
/// genesis key, but a key rotated out before the pin could otherwise fork
/// the chain below the pin at a higher version. The controller ships the
/// whole chain from genesis, so the pinned set is in any honest chain.
pub fn judge_entry(entry: &RootsEntry, pins_dir: &Path) -> EntryVerdict {
    match judge(entry, pins_dir) {
        Ok(rs) => EntryVerdict::Accept(rs),
        Err(why) => EntryVerdict::Refuse(why),
    }
}

fn judge(entry: &RootsEntry, pins_dir: &Path) -> Result<RootSet, String> {
    let id = parse_network_id(&entry.network_id)
        .ok_or_else(|| "network id is not 32 hex digits".to_string())?;
    // Bound the work before decoding anything.
    if entry.chain_hex.len() > MAX_ROOT_CHAIN {
        return Err(format!(
            "root set chain is longer than {MAX_ROOT_CHAIN} links"
        ));
    }
    let chain = entry
        .chain_hex
        .iter()
        .enumerate()
        .map(|(i, link)| {
            if link.len() > MAX_ROOT_SET_HEX {
                return Err(format!("root set {i} is too large"));
            }
            decode_hex(link)
                .as_deref()
                .and_then(RootSet::decode)
                .ok_or_else(|| format!("root set {i} does not decode"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let effective = verify_root_chain(&id, &chain)
        .map_err(|e| e.to_string())?
        .clone();
    if effective.roots.is_empty() {
        return Err("effective root set lists no CA keys".to_string());
    }
    let Some(pin) = read_pin(pins_dir, &hex16(&id))? else {
        return Ok(effective);
    };
    if effective.version == pin.version {
        if set_hash(&effective) == pin.hash {
            return Ok(effective);
        }
        return Err(format!(
            "root set version {} differs from the pinned set of the same version",
            effective.version
        ));
    }
    if effective.version < pin.version {
        return Err(format!(
            "root set version {} is older than pinned version {}",
            effective.version, pin.version
        ));
    }
    let through_pin = |link: &RootSet| {
        set_hash(link) == pin.hash || (link.version > pin.version && continues(&pin.keys, link))
    };
    if !chain.iter().any(through_pin) {
        return Err("root set chain does not pass through the pinned set".to_string());
    }
    Ok(effective)
}

/// A temp-file suffix unique within this host: process id, time and a
/// counter, hashed.
fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = blake3::Hasher::new();
    h.update(&std::process::id().to_le_bytes());
    h.update(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(&nanos.to_le_bytes());
    hex(h.finalize().as_bytes().get(..8).unwrap_or_default())
}

/// Write `contents` to `dir/name` through a fresh dotfile temp name: create
/// it with `create_new`, write, fsync, rename. Skips the write when `name`
/// is already a regular file holding `contents`. Returns whether it wrote.
/// The caller fsyncs `dir` afterwards.
///
/// `create_new` is `O_CREAT | O_EXCL`, which fails on any existing path,
/// a symlink included (POSIX: the link is not followed), so a pre-placed
/// symlink cannot redirect the write; `rename` replaces a symlink at `name`
/// itself rather than its target. (`O_NOFOLLOW` would add nothing on top of
/// `O_EXCL`, and its value is not portable without `libc`.)
fn write_atomic(dir: &Path, name: &str, contents: &str) -> io::Result<bool> {
    let path = dir.join(name);
    let is_file = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file());
    if is_file && fs::read(&path).is_ok_and(|old| old == contents.as_bytes()) {
        return Ok(false);
    }
    let tmp = dir.join(format!(".{name}.{}.tmp", unique_suffix()));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = (|| {
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &path)
    })();
    drop(f);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| true)
}

/// Best-effort fsync of a directory, so renames and unlinks are durable.
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn remove_if_present(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn logged_id(s: &str) -> String {
    if s.len() <= MAX_LOGGED_ID {
        return s.to_string();
    }
    // The last char boundary at or before MAX_LOGGED_ID: a bounded search
    // (0 is always a boundary), never a loop that could fail to end.
    let end = (0..=MAX_LOGGED_ID)
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0);
    format!("{}...", s.get(..end).unwrap_or_default())
}

/// Apply a verified manifest to the roots directory `dir`.
///
/// Each accepted upsert is pinned in `.pins/<id>` and then written to
/// `<id>.roots` (hex of its effective root set and a newline), both through
/// a fresh dotfile temp name, fsync and rename. A refused entry is reported and
/// skipped; its existing file (if any) stays. Removals unlink `<id>.roots`
/// and never touch pins. A `full_snapshot` also unlinks every
/// `<hex32>.roots` whose network the snapshot does not list (a listed but
/// refused network keeps its file), and an accepted network's file under
/// another-case name; other names and `.pins/` are left alone. The caller
/// applies the returned changes in-process.
pub fn apply_manifest(dir: &Path, m: &RelayManifest) -> io::Result<Applied> {
    let pins_dir = dir.join(PINS_DIR);
    fs::create_dir_all(&pins_dir)?;
    let mut applied = Applied::default();
    let mut listed = HashSet::new();
    let mut accepted = HashSet::new();
    for entry in &m.upserts {
        let Some(id) = parse_network_id(&entry.network_id) else {
            applied.refused.push((
                logged_id(&entry.network_id),
                "network id is not 32 hex digits".to_string(),
            ));
            continue;
        };
        listed.insert(id);
        match judge_entry(entry, &pins_dir) {
            EntryVerdict::Accept(rs) => {
                let id_hex = hex16(&id);
                let mut bytes = Vec::new();
                rs.encode(&mut bytes);
                // Pin first: if the roots write then fails, the old file
                // stays and the next pull repairs it.
                write_atomic(&pins_dir, &id_hex, &encode_pin(&rs))?;
                write_atomic(
                    dir,
                    &format!("{id_hex}{ROOTS_SUFFIX}"),
                    &format!("{}\n", hex(&bytes)),
                )?;
                accepted.insert(id);
                applied.upserted.push((id, keys_of(&rs)));
            }
            EntryVerdict::Refuse(why) => {
                applied.refused.push((logged_id(&entry.network_id), why));
            }
        }
    }
    for removal in &m.removals {
        let Some(id) = parse_network_id(removal) else {
            applied.refused.push((
                logged_id(removal),
                "network id is not 32 hex digits".to_string(),
            ));
            continue;
        };
        remove_if_present(&dir.join(format!("{}{ROOTS_SUFFIX}", hex16(&id))))?;
        if !applied.removed.contains(&id) {
            applied.removed.push(id);
        }
    }
    if m.full_snapshot {
        for dirent in fs::read_dir(dir)? {
            let dirent = dirent?;
            let name = dirent.file_name();
            let Some(id) = name.to_str().and_then(network_id_from_file_name) else {
                continue;
            };
            if !dirent.file_type()?.is_file() {
                continue;
            }
            if listed.contains(&id) {
                // One file per network: an accepted network's other-case
                // file goes; its lowercase file was just written.
                let canonical = format!("{}{ROOTS_SUFFIX}", hex16(&id));
                if accepted.contains(&id) && name.to_str() != Some(canonical.as_str()) {
                    remove_if_present(&dirent.path())?;
                }
                continue;
            }
            remove_if_present(&dirent.path())?;
            if !applied.removed.contains(&id) {
                applied.removed.push(id);
            }
        }
    }
    sync_dir(&pins_dir);
    sync_dir(dir);
    Ok(applied)
}

/// The manifest rev last applied for `relay_id` (from `<dir>/.ctrl-rev`);
/// 0 if missing, unreadable, malformed or written for another relay.
pub fn load_rev(dir: &Path, relay_id: &str) -> u64 {
    load_saved(dir, relay_id).0
}

/// The manifest rev last applied for `relay_id` and its rev tag
/// ([`RelayManifest::rev_tag`]), from `<dir>/.ctrl-rev`: `(0, None)` if
/// missing, unreadable, malformed or written for another relay; no tag
/// for a file written without one (rev only, as before tags).
///
/// The line is `"<relay_id> <rev>[ <tag>]\n"`. A relay id may contain
/// spaces, so the tag is recognised by its form (32 lowercase hex); a
/// decimal `u64` is at most 20 digits, so a rev is never taken for one.
pub fn load_saved(dir: &Path, relay_id: &str) -> (u64, Option<String>) {
    let Ok(contents) = fs::read_to_string(dir.join(REV_FILE)) else {
        return (0, None);
    };
    let parse = |line: &str| -> Option<(u64, Option<String>)> {
        let (rest, last) = line.rsplit_once(' ')?;
        let (rest, rev, tag) = if is_rev_tag(last) {
            let (rest, rev) = rest.rsplit_once(' ')?;
            (rest, rev, Some(last.to_string()))
        } else {
            (rest, last, None)
        };
        (rest == relay_id).then_some(())?;
        // Digits only: `u64::from_str` would also take a leading `+`.
        if !rev.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((rev.parse().ok()?, tag))
    };
    contents
        .strip_suffix('\n')
        .and_then(parse)
        .unwrap_or((0, None))
}

/// Persist `rev` (and its tag, if the manifest carried one) as applied for
/// `relay_id` (`"<relay_id> <rev>[ <tag>]\n"` in `<dir>/.ctrl-rev`,
/// atomically). A tag that is not [`is_rev_tag`] is not written.
pub fn save_rev(dir: &Path, relay_id: &str, rev: u64, tag: Option<&str>) -> io::Result<()> {
    let line = match tag.filter(|t| is_rev_tag(t)) {
        Some(tag) => format!("{relay_id} {rev} {tag}\n"),
        None => format!("{relay_id} {rev}\n"),
    };
    write_atomic(dir, REV_FILE, &line)?;
    sync_dir(dir);
    Ok(())
}

/// The tag a relay sends back with `since = m.rev`: the manifest's
/// [`RelayManifest::rev_tag`], if it has one.
pub fn manifest_tag(m: &RelayManifest) -> Option<String> {
    is_rev_tag(&m.rev_tag).then(|| m.rev_tag.clone())
}

/// Drop the pin of `network_id` (32 hex digits, either case) so its next
/// entry is trusted on first sight again. Returns whether a pin existed.
pub fn unpin(dir: &Path, network_id: &str) -> io::Result<bool> {
    let id = parse_network_id(network_id).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "network id is not 32 hex digits",
        )
    })?;
    let pins_dir = dir.join(PINS_DIR);
    let existed = remove_if_present(&pins_dir.join(hex16(&id)))?;
    if existed {
        sync_dir(&pins_dir);
    }
    Ok(existed)
}

/// Why a pulled network is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Its chain was refused (pin conflict, bad chain).
    Refused,
    /// Accepted, but `--max-networks` was reached; retried with these keys
    /// when a removal makes room.
    NotLoaded(Vec<[u8; 32]>),
}

/// What [`PullState::apply`] changed in the running server, for the caller
/// to log.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServerChanges {
    /// Networks loaded for the first time.
    pub added: Vec<[u8; 16]>,
    /// Networks whose CA keys changed.
    pub updated: Vec<[u8; 16]>,
    /// Networks removed, each with the registrations it evicted.
    pub removed: Vec<([u8; 16], usize)>,
    /// Upserts left unloaded because `--max-networks` was reached.
    pub over_limit: usize,
}

/// The relay's side of the pull protocol, without I/O: the rev to ask
/// from, and the networks this relay's manifest lists that it refused or
/// could not load, reported on every request (`&failed=<id>,…`) until they
/// apply or leave the manifest, so the controller never counts an ack as
/// serving them.
///
/// Per pull: [`query`](Self::query) for the request (`since=N&tag=T`,
/// then the failure report), then (after [`verify_manifest`] and
/// [`apply_manifest`])
/// [`apply`](Self::apply) to the server, then, once the rev is saved,
/// [`set_since`](Self::set_since); on a refused replay,
/// [`refused_replay`](Self::refused_replay).
#[derive(Debug, Default)]
pub struct PullState {
    /// The rev to ask from: 0 after every start, then the last applied rev.
    since: u64,
    /// The controller's tag for `since` (`None` at 0, or when the manifest
    /// carried none). The controller takes `since` as an acknowledgement
    /// only with the tag it drew for that rev, so a controller restored
    /// from a backup, whose rev for this relay has caught up with `since`
    /// on another timeline, answers with a full snapshot instead of the
    /// changes after `since`.
    tag: Option<String>,
    failed: BTreeMap<[u8; 16], Failure>,
    /// The last id of the previous truncated report: the next one starts
    /// after it.
    report_after: Option<[u8; 16]>,
}

impl PullState {
    /// A fresh state: the first request asks from 0 (a full snapshot).
    pub fn new() -> Self {
        Self::default()
    }

    /// The rev the next request asks from.
    pub fn since(&self) -> u64 {
        self.since
    }

    /// The tag sent with [`since`](Self::since).
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Ask from `rev`, with its manifest's tag ([`manifest_tag`]), next:
    /// call once it has been applied and saved.
    pub fn set_since(&mut self, rev: u64, tag: Option<String>) {
        self.since = rev;
        self.tag = tag.filter(|t| rev != 0 && is_rev_tag(t));
    }

    /// The query string of the next request:
    /// `since=N[&tag=T][&failed=…[&failed_more=1]]` (see
    /// [`next_failed_query`](Self::next_failed_query)).
    pub fn query(&mut self) -> String {
        let tag = self
            .tag
            .as_deref()
            .map(|t| format!("&tag={t}"))
            .unwrap_or_default();
        let failed = self.next_failed_query();
        format!("since={}{tag}{failed}", self.since)
    }

    /// A manifest was refused as a replay ([`PullError::Replay`]): ask for
    /// full snapshots (`since=0`) until one applies. A `since` at the saved
    /// rev would count as an ack once a restored controller's rev caught
    /// up, and it would then send only its rows after that rev, silently
    /// losing its earlier changes; a `since=0` request never acks, and the
    /// first full snapshot at or past the saved rev applies whole.
    pub fn refused_replay(&mut self) {
        self.since = 0;
        self.tag = None;
    }

    /// The networks currently reported as failed, and why.
    pub fn failed(&self) -> &BTreeMap<[u8; 16], Failure> {
        &self.failed
    }

    /// The `&failed=…` query suffix for the next request: empty for
    /// `since=0` (nothing applied yet) or when nothing failed. With more
    /// than [`MAX_REPORTED_FAILURES`] failures the report is truncated
    /// (`failed_more=1`) and each call reports the next window after the
    /// last id reported, wrapping, so the controller's records eventually
    /// cover every failure.
    pub fn next_failed_query(&mut self) -> String {
        if self.since == 0 || self.failed.is_empty() {
            self.report_after = None;
            return String::new();
        }
        if self.failed.len() <= MAX_REPORTED_FAILURES {
            self.report_after = None;
            let ids: Vec<String> = self.failed.keys().map(hex16).collect();
            return format!("&failed={}", ids.join(","));
        }
        let window: Vec<[u8; 16]> = match self.report_after {
            Some(after) => self
                .failed
                .range((Bound::Excluded(after), Bound::Unbounded))
                .chain(self.failed.range(..=after))
                .map(|(id, _)| *id)
                .take(MAX_REPORTED_FAILURES)
                .collect(),
            None => self
                .failed
                .keys()
                .copied()
                .take(MAX_REPORTED_FAILURES)
                .collect(),
        };
        self.report_after = window.last().copied();
        let ids: Vec<String> = window.iter().map(hex16).collect();
        format!("&failed={}&failed_more=1", ids.join(","))
    }

    /// Apply what [`apply_manifest`] changed to the running server:
    /// upserts with their effective root set, removals. Tracks what failed
    /// for the next request's report: refused entries, and upserts over
    /// `--max-networks` (retried once removals have made room, or loaded
    /// meanwhile by the `--roots-dir` rescan). `listed` is the set of
    /// networks a full snapshot lists (`None` for an incremental
    /// manifest): failures of networks it does not list are dropped.
    pub fn apply(
        &mut self,
        srv: &mut RendezvousServer,
        applied: &Applied,
        listed: Option<&HashSet<[u8; 16]>>,
    ) -> ServerChanges {
        let mut changes = ServerChanges::default();
        for (id, keys) in &applied.upserted {
            let current = srv.network_roots(id);
            if current == Some(keys.as_slice()) {
                self.failed.remove(id);
                continue;
            }
            let existed = current.is_some();
            if srv.set_network_roots(*id, keys.clone()) {
                if existed {
                    changes.updated.push(*id);
                } else {
                    changes.added.push(*id);
                }
                self.failed.remove(id);
            } else {
                changes.over_limit += 1;
                self.failed.insert(*id, Failure::NotLoaded(keys.clone()));
            }
        }
        for id in &applied.removed {
            self.failed.remove(id);
            if srv.network_roots(id).is_none() {
                continue;
            }
            let evicted = srv.remove_network(id);
            changes.removed.push((*id, evicted));
        }
        // Removals may have made room for networks that did not fit;
        // and the --roots-dir rescan may have loaded some meanwhile.
        self.failed.retain(|id, why| match why {
            Failure::Refused => true,
            Failure::NotLoaded(keys) => {
                if srv.network_roots(id) == Some(keys.as_slice()) {
                    return false;
                }
                if srv.set_network_roots(*id, keys.clone()) {
                    changes.added.push(*id);
                    changes.over_limit = changes.over_limit.saturating_sub(1);
                    return false;
                }
                true
            }
        });
        for (id, _) in &applied.refused {
            if let Some(id) = parse_network_id(id) {
                self.failed.insert(id, Failure::Refused);
            }
        }
        if let Some(listed) = listed {
            self.failed.retain(|id, _| listed.contains(id));
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roots_dir::RootsDir;
    use ed25519_dalek::{Signer, SigningKey};
    use getrandom::SysRng;
    use rand_core::UnwrapErr;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use yip_membership::cert::rootset_signing_body;
    use yip_membership::network_id::{is_self_certifying, network_id_from_ca};

    const RELAY: &str = "relay-a";

    fn key() -> SigningKey {
        SigningKey::generate(&mut UnwrapErr(SysRng))
    }

    fn pk(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A root set at `version` listing `keys`, signed by `signer`.
    fn signed(signer: &SigningKey, version: u64, keys: &[[u8; 32]]) -> RootSet {
        let addr = "192.0.2.1:4000".parse().unwrap();
        let mut rs = RootSet {
            roots: keys.iter().map(|k| (*k, addr)).collect(),
            version,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = signer.sign(&rootset_signing_body(&rs)).to_bytes();
        rs
    }

    fn rs_hex(rs: &RootSet) -> String {
        let mut out = Vec::new();
        rs.encode(&mut out);
        hex(&out)
    }

    fn entry(id: &[u8; 16], chain: &[RootSet]) -> RootsEntry {
        RootsEntry {
            network_id: hex16(id),
            chain_hex: chain.iter().map(rs_hex).collect(),
        }
    }

    /// A well-formed rev tag, distinct per rev (empty at rev 0).
    fn tag_of(rev: u64) -> String {
        if rev == 0 {
            String::new()
        } else {
            format!("{rev:032x}")
        }
    }

    fn manifest(
        rev: u64,
        full: bool,
        upserts: Vec<RootsEntry>,
        removals: &[&str],
    ) -> RelayManifest {
        RelayManifest {
            relay_id: RELAY.into(),
            rev,
            rev_tag: tag_of(rev),
            full_snapshot: full,
            upserts,
            removals: removals.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn sign(m: RelayManifest, ctrl: &SigningKey) -> SignedRelayManifest {
        let sig = ctrl.sign(&manifest_signing_bytes(&m)).to_bytes();
        SignedRelayManifest {
            manifest: m,
            sig_hex: hex(&sig),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yip-rdv-pull-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn roots_file(dir: &Path, id: &[u8; 16]) -> PathBuf {
        dir.join(format!("{}.roots", hex16(id)))
    }

    fn pin_file(dir: &Path, id: &[u8; 16]) -> PathBuf {
        dir.join(PINS_DIR).join(hex16(id))
    }

    fn apply(dir: &Path, upserts: Vec<RootsEntry>) -> Applied {
        apply_manifest(dir, &manifest(1, false, upserts, &[])).unwrap()
    }

    fn names(dir: &Path) -> BTreeSet<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Expected pin contents for `rs`: version, BLAKE3 of the encoded set,
    /// then its keys.
    fn pin_text(rs: &RootSet) -> String {
        let mut bytes = Vec::new();
        rs.encode(&mut bytes);
        let mut out = format!("v {}\nh {}\n", rs.version, blake3::hash(&bytes).to_hex());
        for (k, _) in &rs.roots {
            out.push_str(&hex(k));
            out.push('\n');
        }
        out
    }

    fn is_refused(v: &EntryVerdict) -> bool {
        matches!(v, EntryVerdict::Refuse(_))
    }

    #[test]
    fn bad_signature_wrong_relay_and_replay_are_refused() {
        let ctrl = key();
        let m = manifest(7, false, vec![], &["aa".repeat(16).as_str()]);
        let good = sign(m.clone(), &ctrl);
        assert_eq!(verify_manifest(&good, &pk(&ctrl), RELAY, 0).unwrap(), &m);
        // Equal rev is a re-delivery, not a replay.
        assert!(verify_manifest(&good, &pk(&ctrl), RELAY, 7).is_ok());

        let mut flipped = good.clone();
        flipped.sig_hex.replace_range(0..2, "00");
        if flipped.sig_hex == good.sig_hex {
            flipped.sig_hex.replace_range(0..2, "01");
        }
        assert!(matches!(
            verify_manifest(&flipped, &pk(&ctrl), RELAY, 0),
            Err(PullError::BadSignature)
        ));
        for sig_hex in [
            "",
            "zz",
            &good.sig_hex[..126],
            &format!("{}00", good.sig_hex),
        ] {
            let mut bad = good.clone();
            bad.sig_hex = sig_hex.to_string();
            assert!(
                matches!(
                    verify_manifest(&bad, &pk(&ctrl), RELAY, 0),
                    Err(PullError::BadSignature)
                ),
                "{sig_hex:?}"
            );
        }
        // Another controller key.
        assert!(matches!(
            verify_manifest(&good, &pk(&key()), RELAY, 0),
            Err(PullError::BadSignature)
        ));
        // Any field changed after signing.
        let mut tampered = good.clone();
        tampered.manifest.rev = 8;
        assert!(matches!(
            verify_manifest(&tampered, &pk(&ctrl), RELAY, 0),
            Err(PullError::BadSignature)
        ));
        let mut tampered = good.clone();
        tampered.manifest.full_snapshot = true;
        assert!(matches!(
            verify_manifest(&tampered, &pk(&ctrl), RELAY, 0),
            Err(PullError::BadSignature)
        ));

        // Correctly signed, but for another relay.
        assert!(matches!(
            verify_manifest(&good, &pk(&ctrl), "relay-b", 0),
            Err(PullError::WrongRelay)
        ));
        // Older than what is applied.
        assert!(matches!(
            verify_manifest(&good, &pk(&ctrl), RELAY, 8),
            Err(PullError::Replay { got: 7, have: 8 })
        ));
    }

    #[test]
    fn fields_wider_than_the_signing_encoding_are_malformed() {
        // `manifest_signing_bytes` would wrap these widths (and debug-assert),
        // so they are refused before any signing bytes are computed.
        let ctrl = key();
        let unsigned = |m: RelayManifest| SignedRelayManifest {
            manifest: m,
            sig_hex: "00".repeat(64),
        };
        let wide = "a".repeat(usize::from(u16::MAX) + 1);
        let mut m = manifest(1, false, vec![], &[]);
        m.relay_id = wide.clone();
        let cases = [
            m,
            manifest(
                1,
                false,
                vec![RootsEntry {
                    network_id: wide.clone(),
                    chain_hex: vec![],
                }],
                &[],
            ),
            manifest(1, false, vec![], &[wide.as_str()]),
            manifest(
                1,
                false,
                vec![RootsEntry {
                    network_id: "aa".repeat(16),
                    chain_hex: vec![String::new(); usize::from(u16::MAX) + 1],
                }],
                &[],
            ),
        ];
        for (i, m) in cases.into_iter().enumerate() {
            let relay = m.relay_id.clone();
            assert!(
                matches!(
                    verify_manifest(&unsigned(m), &pk(&ctrl), &relay, 0),
                    Err(PullError::Malformed(_))
                ),
                "case {i}"
            );
        }

        // Exactly at the limits is fine.
        let at = "a".repeat(usize::from(u16::MAX));
        let mut m = manifest(
            1,
            false,
            vec![RootsEntry {
                network_id: at.clone(),
                chain_hex: vec![String::new(); usize::from(u16::MAX)],
            }],
            &[at.as_str()],
        );
        m.relay_id = at.clone();
        let s = sign(m, &ctrl);
        assert!(verify_manifest(&s, &pk(&ctrl), &at, 0).is_ok());
    }

    #[test]
    fn a_rev_tag_must_be_empty_or_32_lowercase_hex() {
        // Even signed: the tag goes back verbatim in the next request line.
        let ctrl = key();
        for bad in [
            "0123456789ABCDEF0123456789abcdef",
            "abc",
            "0123456789abcdef0123456789abcdef&x=1",
            "0123456789abcdef 123456789abcdef",
        ] {
            let mut m = manifest(1, false, vec![], &[]);
            m.rev_tag = bad.into();
            assert!(
                matches!(
                    verify_manifest(&sign(m, &ctrl), &pk(&ctrl), RELAY, 0),
                    Err(PullError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
        let mut m = manifest(1, false, vec![], &[]);
        m.rev_tag.clear();
        assert!(verify_manifest(&sign(m, &ctrl), &pk(&ctrl), RELAY, 0).is_ok());
        let m = manifest(1, false, vec![], &[]);
        assert!(verify_manifest(&sign(m, &ctrl), &pk(&ctrl), RELAY, 0).is_ok());
    }

    #[test]
    fn tagged_network_refuses_a_foreign_genesis_on_first_sight() {
        let dir = temp_dir("tag-foreign");
        let g = key();
        let attacker = key();
        let id = network_id_from_ca(&pk(&g));
        // A self-signed set from another CA.
        let foreign = entry(&id, &[signed(&attacker, 1, &[pk(&attacker)])]);
        // A set listing the genesis key but signed by the attacker.
        let forged = entry(&id, &[signed(&attacker, 1, &[pk(&g), pk(&attacker)])]);
        // A valid genesis followed by a link the genesis key did not sign.
        let hijack = entry(
            &id,
            &[
                signed(&g, 1, &[pk(&g)]),
                signed(&attacker, 2, &[pk(&attacker)]),
            ],
        );
        for e in [foreign, forged, hijack] {
            assert!(is_refused(&judge_entry(&e, &dir.join(PINS_DIR))));
            let applied = apply(&dir, vec![e]);
            assert!(applied.upserted.is_empty());
            assert_eq!(applied.refused.len(), 1);
        }
        assert!(!roots_file(&dir, &id).exists());
        assert!(!pin_file(&dir, &id).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tagged_network_accepts_a_valid_rotation_chain() {
        let dir = temp_dir("tag-rotate");
        let g = key();
        let g2 = key();
        let id = network_id_from_ca(&pk(&g));
        let v1 = signed(&g, 1, &[pk(&g)]);
        let v2 = signed(&g, 2, &[pk(&g2)]);
        let e = entry(&id, &[v1.clone(), v2.clone()]);
        assert_eq!(
            judge_entry(&e, &dir.join(PINS_DIR)),
            EntryVerdict::Accept(v2.clone())
        );
        let applied = apply(&dir, vec![e.clone()]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&g2)])]);
        assert!(applied.refused.is_empty());
        assert_eq!(
            fs::read_to_string(roots_file(&dir, &id)).unwrap(),
            format!("{}\n", rs_hex(&v2))
        );
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&v2)
        );

        // A further rotation signed by g2 is accepted and re-pins.
        let g3 = key();
        let v3 = signed(&g2, 3, &[pk(&g3)]);
        let applied = apply(&dir, vec![entry(&id, &[v1.clone(), v2.clone(), v3])]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&g3)])]);
        assert!(fs::read_to_string(pin_file(&dir, &id))
            .unwrap()
            .starts_with("v 3\n"));

        // Replaying the older (still valid) chain is a rollback: refused.
        let applied = apply(&dir, vec![e]);
        assert!(applied.upserted.is_empty());
        assert_eq!(applied.refused.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_network_pins_on_first_sight_and_refuses_another_ca() {
        let dir = temp_dir("legacy-pin");
        let a = key();
        let b = key();
        let id = [0x42u8; 16];
        assert!(!is_self_certifying(&id));
        let set_a = signed(&a, 1, &[pk(&a)]);
        let applied = apply(&dir, vec![entry(&id, std::slice::from_ref(&set_a))]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&a)])]);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&set_a)
        );
        // Another CA, at the same or a higher version: refused.
        for v in [1, 5] {
            let applied = apply(&dir, vec![entry(&id, &[signed(&b, v, &[pk(&b)])])]);
            assert!(applied.upserted.is_empty(), "version {v}");
            assert_eq!(applied.refused.len(), 1);
        }
        // The file on disk still holds the pinned CA.
        assert_eq!(
            fs::read_to_string(roots_file(&dir, &id)).unwrap(),
            format!("{}\n", rs_hex(&set_a))
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_rotation_signed_by_the_pin_is_accepted_and_repins() {
        let dir = temp_dir("legacy-rotate");
        let (a, b, c, d) = (key(), key(), key(), key());
        let id = [0x42u8; 16];
        let a1 = signed(&a, 1, &[pk(&a)]);
        apply(&dir, vec![entry(&id, std::slice::from_ref(&a1))]);

        let b2 = signed(&a, 2, &[pk(&b)]);
        let applied = apply(&dir, vec![entry(&id, &[a1.clone(), b2.clone()])]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&b)])]);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&b2)
        );

        // Next rotation must be signed by the new pin (b)...
        let c3 = signed(&b, 3, &[pk(&c)]);
        let applied = apply(&dir, vec![entry(&id, &[a1.clone(), b2.clone(), c3])]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&c)])]);
        // ...and one signed by the old pin (a) no longer continues.
        let d4 = signed(&a, 4, &[pk(&d)]);
        let applied = apply(&dir, vec![entry(&id, &[a1, d4])]);
        assert!(applied.upserted.is_empty());
        assert_eq!(applied.refused.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_rollback_is_refused_for_tagged_and_legacy_ids() {
        let dir = temp_dir("rollback");
        let g = key();
        let g2 = key();
        let tagged = network_id_from_ca(&pk(&g));
        let legacy = [0x11u8; 16];
        for id in [tagged, legacy] {
            let v1 = signed(&g, 1, &[pk(&g)]);
            let v2 = signed(&g, 2, &[pk(&g), pk(&g2)]);
            let applied = apply(&dir, vec![entry(&id, &[v1.clone(), v2.clone()])]);
            assert_eq!(applied.upserted.len(), 1);
            // Lower version, same keys as an earlier pin: refused.
            assert!(is_refused(&judge_entry(
                &entry(&id, std::slice::from_ref(&v1)),
                &dir.join(PINS_DIR)
            )));
            // Same version, other keys: refused (a fork at version 2).
            let fork = signed(&g, 2, &[pk(&g)]);
            assert!(is_refused(&judge_entry(
                &entry(&id, &[v1.clone(), fork]),
                &dir.join(PINS_DIR)
            )));
            // Re-delivery of the exact pinned set: accepted.
            assert!(!is_refused(&judge_entry(
                &entry(&id, &[v1, v2]),
                &dir.join(PINS_DIR)
            )));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reapplying_the_same_entry_is_accepted() {
        let dir = temp_dir("reapply");
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let e = entry(&id, &[signed(&g, 1, &[pk(&g)])]);
        for _ in 0..3 {
            assert_eq!(
                apply(&dir, vec![e.clone()]).upserted,
                vec![(id, vec![pk(&g)])]
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_pin_refuses_instead_of_trusting_on_first_sight() {
        let dir = temp_dir("corrupt-pin");
        let id = [0x42u8; 16];
        fs::create_dir_all(dir.join(PINS_DIR)).unwrap();
        let some_key = hex(&[7u8; 32]);
        let some_hash = hex(&[9u8; 32]);
        for garbage in [
            String::new(),
            "garbage\n".into(),
            "v x\naa\n".into(),
            "v 1\n".into(),
            "v 1\nzz\n".into(),
            // The keys-only form (no hash line) is not accepted.
            format!("v 1\n{some_key}\n"),
            format!("v 1\nh zz\n{some_key}\n"),
            format!("v 1\nh {some_hash}\n"),
            format!("h {some_hash}\nv 1\n{some_key}\n"),
        ] {
            fs::write(pin_file(&dir, &id), &garbage).unwrap();
            let a = key();
            let applied = apply(&dir, vec![entry(&id, &[signed(&a, 1, &[pk(&a)])])]);
            assert!(applied.upserted.is_empty(), "{garbage:?}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pins_survive_removal_and_full_snapshot() {
        let dir = temp_dir("pins-survive");
        let (a, b) = (key(), key());
        let id = [0x42u8; 16];
        let id_hex = hex16(&id);
        apply(&dir, vec![entry(&id, &[signed(&a, 1, &[pk(&a)])])]);
        let pin = fs::read_to_string(pin_file(&dir, &id)).unwrap();

        let applied = apply_manifest(&dir, &manifest(2, false, vec![], &[&id_hex])).unwrap();
        assert_eq!(applied.removed, vec![id]);
        assert!(!roots_file(&dir, &id).exists());
        assert_eq!(fs::read_to_string(pin_file(&dir, &id)).unwrap(), pin);

        let applied = apply_manifest(&dir, &manifest(3, true, vec![], &[])).unwrap();
        assert!(applied.upserted.is_empty());
        assert_eq!(fs::read_to_string(pin_file(&dir, &id)).unwrap(), pin);

        // Coming back with another CA is still refused.
        let applied = apply(&dir, vec![entry(&id, &[signed(&b, 1, &[pk(&b)])])]);
        assert!(applied.upserted.is_empty());
        assert_eq!(applied.refused.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn full_snapshot_removes_unlisted_roots_files_only() {
        let dir = temp_dir("snapshot");
        let (a, b, c, x) = (key(), key(), key(), key());
        let (id_a, id_b, id_c, id_d) = ([0x0au8; 16], [0x0bu8; 16], [0x0cu8; 16], [0x0du8; 16]);
        let set_c = signed(&c, 1, &[pk(&c)]);
        apply(
            &dir,
            vec![
                entry(&id_a, &[signed(&a, 1, &[pk(&a)])]),
                entry(&id_b, &[signed(&b, 1, &[pk(&b)])]),
                entry(&id_c, std::slice::from_ref(&set_c)),
            ],
        );
        // A hand-placed file with an uppercase name, and other names the
        // snapshot must not touch.
        fs::write(
            dir.join(format!("{}.roots", hex16(&id_d).to_uppercase())),
            "ff\n",
        )
        .unwrap();
        for other in ["notes.txt", ".ctrl-rev", ".x.roots.tmp", "abc.roots"] {
            fs::write(dir.join(other), "keep").unwrap();
        }

        // Snapshot lists A, and C with a chain that is refused (another CA):
        // C keeps its file (fail static), B and D go.
        let snap = manifest(
            9,
            true,
            vec![
                entry(&id_a, &[signed(&a, 1, &[pk(&a)])]),
                entry(&id_c, &[signed(&x, 1, &[pk(&x)])]),
            ],
            &[],
        );
        let applied = apply_manifest(&dir, &snap).unwrap();
        assert_eq!(applied.upserted, vec![(id_a, vec![pk(&a)])]);
        assert_eq!(applied.refused.len(), 1);
        let removed: BTreeSet<_> = applied.removed.iter().copied().collect();
        assert_eq!(removed, BTreeSet::from([id_b, id_d]));
        let want: BTreeSet<String> = [
            format!("{}.roots", hex16(&id_a)),
            format!("{}.roots", hex16(&id_c)),
            "notes.txt".into(),
            ".ctrl-rev".into(),
            ".x.roots.tmp".into(),
            "abc.roots".into(),
            PINS_DIR.into(),
        ]
        .into();
        assert_eq!(names(&dir), want);
        assert_eq!(
            fs::read_to_string(roots_file(&dir, &id_c)).unwrap(),
            format!("{}\n", rs_hex(&set_c))
        );
        // Pins of removed networks stay.
        assert!(pin_file(&dir, &id_b).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refused_entry_does_not_block_the_others() {
        let dir = temp_dir("refused");
        let g = key();
        let attacker = key();
        let good_id = network_id_from_ca(&pk(&g));
        let good = entry(&good_id, &[signed(&g, 1, &[pk(&g)])]);
        let good_link = good.chain_hex[0].clone();
        let bad = |network_id: &str, chain_hex: Vec<String>| RootsEntry {
            network_id: network_id.into(),
            chain_hex,
        };
        let upserts = vec![
            bad("../../../../tmp/yip-pwn", vec![good_link.clone()]),
            bad(&"a".repeat(31), vec![good_link.clone()]),
            bad(&"a".repeat(33), vec![good_link.clone()]),
            bad(&format!("{}/x", "a".repeat(30)), vec![good_link.clone()]),
            bad(&"g".repeat(32), vec![good_link.clone()]),
            good,
            entry(&good_id, &[signed(&attacker, 2, &[pk(&attacker)])]),
            bad(&hex16(&[0x33; 16]), vec!["zz".into()]),
            bad(&hex16(&[0x34; 16]), vec![]),
            bad(&hex16(&[0x35; 16]), vec!["zz".into(); MAX_ROOT_CHAIN + 1]),
        ];
        let n = upserts.len();
        let applied =
            apply_manifest(&dir, &manifest(1, false, upserts, &["../x", "short"])).unwrap();
        assert_eq!(applied.upserted, vec![(good_id, vec![pk(&g)])]);
        assert_eq!(applied.refused.len(), n - 1 + 2);
        assert!(applied.removed.is_empty());
        assert!(applied
            .refused
            .iter()
            .any(|(id, why)| id == &hex16(&[0x35; 16]) && why.contains("long")));
        assert_eq!(
            names(&dir),
            BTreeSet::from([format!("{}.roots", hex16(&good_id)), PINS_DIR.to_string()])
        );
        assert_eq!(
            names(&dir.join(PINS_DIR)),
            BTreeSet::from([hex16(&good_id)])
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn uppercase_ids_are_written_lowercase() {
        let dir = temp_dir("upper");
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let mut e = entry(&id, &[signed(&g, 1, &[pk(&g)])]);
        e.network_id = e.network_id.to_uppercase();
        let applied = apply(&dir, vec![e]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&g)])]);
        assert!(roots_file(&dir, &id).exists());
        assert!(pin_file(&dir, &id).exists());
        let applied = apply_manifest(
            &dir,
            &manifest(2, false, vec![], &[&hex16(&id).to_uppercase()]),
        )
        .unwrap();
        assert_eq!(applied.removed, vec![id]);
        assert!(!roots_file(&dir, &id).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temp_files_are_invisible_to_roots_dir_scan() {
        let dir = temp_dir("scan");
        let (a, g) = (key(), key());
        let legacy = [0x42u8; 16];
        let tagged = network_id_from_ca(&pk(&g));
        let applied = apply(
            &dir,
            vec![
                entry(&legacy, &[signed(&a, 1, &[pk(&a)])]),
                entry(&tagged, &[signed(&g, 1, &[pk(&g)])]),
            ],
        );
        // A stray temp file as a crash mid-write would leave.
        fs::write(dir.join(format!(".{}.roots.tmp", hex16(&legacy))), "zz").unwrap();
        // apply_manifest itself left no temp files behind.
        for d in [dir.clone(), dir.join(PINS_DIR)] {
            assert!(
                names(&d)
                    .iter()
                    .all(|n| !n.ends_with(".tmp") || n.starts_with(".4242")),
                "{:?}",
                names(&d)
            );
        }
        let mut rd = RootsDir::new(&dir);
        let (diff, stats) = rd.scan().unwrap();
        assert_eq!(stats.files, 2);
        assert!(diff.errors.is_empty(), "{:?}", diff.errors);
        let mut want = applied.upserted.clone();
        want.sort();
        assert_eq!(diff.upsert, want);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_effective_root_set_is_refused() {
        // A CA-signed later link may list no keys; accepting it would serve
        // the network with no trusted CA and write a pin that reads as corrupt.
        let dir = temp_dir("empty");
        let g = key();
        for id in [network_id_from_ca(&pk(&g)), [0x42u8; 16]] {
            let e = entry(&id, &[signed(&g, 1, &[pk(&g)]), signed(&g, 2, &[])]);
            assert!(is_refused(&judge_entry(&e, &dir.join(PINS_DIR))));
            let applied = apply(&dir, vec![e]);
            assert!(applied.upserted.is_empty());
            assert_eq!(applied.refused.len(), 1);
            assert!(!roots_file(&dir, &id).exists());
            assert!(!pin_file(&dir, &id).exists());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tagged_fork_by_a_rotated_out_key_is_refused() {
        // The genesis key g is rotated out at v2. A holder of g forks the
        // chain at v1 with a high-version link that skips the pinned set;
        // the chain verifies from the genesis key, so only the pin stops it.
        let dir = temp_dir("tag-fork");
        let (g, g2, x, g3) = (key(), key(), key(), key());
        let id = network_id_from_ca(&pk(&g));
        let l1 = signed(&g, 1, &[pk(&g)]);
        let l2 = signed(&g, 2, &[pk(&g2)]);
        let applied = apply(&dir, vec![entry(&id, &[l1.clone(), l2.clone()])]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&g2)])]);
        let fork = entry(&id, &[l1.clone(), signed(&g, 1000, &[pk(&x)])]);
        assert!(is_refused(&judge_entry(&fork, &dir.join(PINS_DIR))));
        let applied = apply(&dir, vec![fork]);
        assert!(applied.upserted.is_empty());
        assert_eq!(applied.refused.len(), 1);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&l2)
        );
        // The legitimate continuation through the pinned set is accepted.
        let l3 = signed(&g2, 3, &[pk(&g3)]);
        let applied = apply(&dir, vec![entry(&id, &[l1, l2, l3.clone()])]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&g3)])]);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&l3)
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn forged_legacy_chain_cannot_raise_the_pin() {
        // A compromised controller tries to bump the pin's version with a
        // self-signed head from its own key x and a link listing the pinned
        // key a, so that a genuine later rotation would look like a rollback.
        let dir = temp_dir("forge");
        let (a, b, x) = (key(), key(), key());
        let id = [0x42u8; 16];
        let a1 = signed(&a, 1, &[pk(&a)]);
        apply(&dir, vec![entry(&id, std::slice::from_ref(&a1))]);
        let forged = entry(&id, &[signed(&x, 1, &[pk(&x)]), signed(&x, 99, &[pk(&a)])]);
        let applied = apply(&dir, vec![forged]);
        assert!(applied.upserted.is_empty());
        assert_eq!(applied.refused.len(), 1);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&a1)
        );
        // A genuine rotation signed by a is still accepted.
        let b2 = signed(&a, 2, &[pk(&b)]);
        let applied = apply(&dir, vec![entry(&id, &[a1, b2.clone()])]);
        assert_eq!(applied.upserted, vec![(id, vec![pk(&b)])]);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&b2)
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_relay_that_missed_two_rotations_catches_up() {
        let dir = temp_dir("catch-up");
        let (a, b, c) = (key(), key(), key());
        let id = [0x42u8; 16];
        let a1 = signed(&a, 1, &[pk(&a)]);
        apply(&dir, vec![entry(&id, std::slice::from_ref(&a1))]);
        // c3 is signed by b, not by the pinned a, but the chain passes
        // through the pinned a1.
        let b2 = signed(&a, 2, &[pk(&b)]);
        let c3 = signed(&b, 3, &[pk(&c)]);
        let applied = apply(
            &dir,
            vec![entry(&id, &[a1.clone(), b2.clone(), c3.clone()])],
        );
        assert_eq!(applied.upserted, vec![(id, vec![pk(&c)])]);
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&c3)
        );

        // A chain whose link continues the pin (signed by a pinned key) but
        // does not contain the pinned set itself also catches up.
        let dir2 = temp_dir("catch-up-2");
        apply(&dir2, vec![entry(&id, std::slice::from_ref(&a1))]);
        let a_and_b = signed(&a, 2, &[pk(&a), pk(&b)]);
        let c3b = signed(&b, 3, &[pk(&c)]);
        let applied = apply(
            &dir2,
            vec![entry(
                &id,
                &[signed(&b, 1, &[pk(&b)]), signed(&b, 2, &[pk(&b)]), c3b],
            )],
        );
        // That chain never passes through a pinned key: refused.
        assert!(applied.upserted.is_empty());
        let applied = apply(
            &dir2,
            vec![entry(&id, &[a_and_b, signed(&b, 3, &[pk(&c)])])],
        );
        assert_eq!(applied.upserted, vec![(id, vec![pk(&c)])]);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn equal_version_with_different_bytes_is_a_fork() {
        let dir = temp_dir("fork");
        let (g, g2) = (key(), key());
        for id in [network_id_from_ca(&pk(&g)), [0x42u8; 16]] {
            let v1 = signed(&g, 1, &[pk(&g)]);
            let v2 = signed(&g, 2, &[pk(&g), pk(&g2)]);
            apply(&dir, vec![entry(&id, &[v1.clone(), v2])]);
            // Same version and key set, other order: different bytes.
            let reordered = signed(&g, 2, &[pk(&g2), pk(&g)]);
            // Same keys, other address.
            let mut moved = signed(&g, 2, &[pk(&g), pk(&g2)]);
            moved.roots[0].1 = "192.0.2.9:4000".parse().unwrap();
            moved.ca_sig = g.sign(&rootset_signing_body(&moved)).to_bytes();
            for fork in [reordered, moved] {
                let applied = apply(&dir, vec![entry(&id, &[v1.clone(), fork])]);
                assert!(applied.upserted.is_empty());
                assert_eq!(applied.refused.len(), 1);
            }
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pin_is_written_before_the_roots_file() {
        let dir = temp_dir("pin-first");
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let v1 = signed(&g, 1, &[pk(&g)]);
        // Make the roots write fail: its path is a non-empty directory.
        fs::create_dir_all(roots_file(&dir, &id).join("x")).unwrap();
        assert!(apply_manifest(
            &dir,
            &manifest(1, false, vec![entry(&id, std::slice::from_ref(&v1))], &[])
        )
        .is_err());
        assert_eq!(
            fs::read_to_string(pin_file(&dir, &id)).unwrap(),
            pin_text(&v1)
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotated_set_loads_from_disk_through_its_pin() {
        let dir = temp_dir("rotated-scan");
        let (g, g2, g3) = (key(), key(), key());
        let id = network_id_from_ca(&pk(&g));
        let v1 = signed(&g, 1, &[pk(&g)]);
        let v2 = signed(&g, 2, &[pk(&g2)]);
        apply(&dir, vec![entry(&id, &[v1, v2])]);
        // A fresh scanner (as after a restart) loads the rotated set.
        let (diff, _) = RootsDir::new(&dir).scan().unwrap();
        assert!(diff.errors.is_empty(), "{:?}", diff.errors);
        assert_eq!(diff.upsert, vec![(id, vec![pk(&g2)])]);
        // Other bytes that are not self-signed are refused, even if signed
        // by a key that once was trusted.
        let tampered = signed(&g, 2, &[pk(&g3)]);
        fs::write(roots_file(&dir, &id), format!("{}\n", rs_hex(&tampered))).unwrap();
        let (diff, _) = RootsDir::new(&dir).scan().unwrap();
        assert!(diff.upsert.is_empty());
        assert_eq!(diff.errors.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_pinned_network_loads_only_its_pinned_set() {
        let dir = temp_dir("pinned-only");
        let (g, g2) = (key(), key());
        let id = network_id_from_ca(&pk(&g));
        let v1 = signed(&g, 1, &[pk(&g)]);
        let v2 = signed(&g, 2, &[pk(&g2)]);
        apply(&dir, vec![entry(&id, &[v1.clone(), v2])]);
        // An older, self-signed set left on disk would roll the network back.
        fs::write(roots_file(&dir, &id), format!("{}\n", rs_hex(&v1))).unwrap();
        let (diff, _) = RootsDir::new(&dir).scan().unwrap();
        assert!(diff.upsert.is_empty());
        assert_eq!(diff.errors.len(), 1, "{:?}", diff.errors);
        // A corrupt pin refuses too.
        fs::write(pin_file(&dir, &id), "garbage\n").unwrap();
        let (diff, _) = RootsDir::new(&dir).scan().unwrap();
        assert!(diff.upsert.is_empty());
        // Without a pin, a self-signed set loads as before.
        fs::remove_file(pin_file(&dir, &id)).unwrap();
        let (diff, _) = RootsDir::new(&dir).scan().unwrap();
        assert_eq!(diff.upsert, vec![(id, vec![pk(&g)])]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn writes_never_follow_symlinks() {
        let dir = temp_dir("symlink");
        let outside = temp_dir("symlink-outside");
        let victim = outside.join("victim");
        fs::write(&victim, "precious").unwrap();
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let name = format!("{}.roots", hex16(&id));
        fs::create_dir_all(dir.join(PINS_DIR)).unwrap();
        for link in [
            dir.join(format!(".{name}.tmp")),
            dir.join(&name),
            dir.join(PINS_DIR).join(format!(".{}.tmp", hex16(&id))),
            dir.join(PINS_DIR).join(hex16(&id)),
        ] {
            std::os::unix::fs::symlink(&victim, &link).unwrap();
        }
        // The pin is a symlink to a non-pin file: corrupt, refused.
        assert!(apply(&dir, vec![entry(&id, &[signed(&g, 1, &[pk(&g)])])])
            .upserted
            .is_empty());
        fs::remove_file(dir.join(PINS_DIR).join(hex16(&id))).unwrap();
        let applied = apply(&dir, vec![entry(&id, &[signed(&g, 1, &[pk(&g)])])]);
        assert_eq!(applied.upserted.len(), 1);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
        assert!(fs::symlink_metadata(dir.join(&name))
            .unwrap()
            .file_type()
            .is_file());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn full_snapshot_keeps_one_file_per_network() {
        let dir = temp_dir("one-file");
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let v1 = signed(&g, 1, &[pk(&g)]);
        let upper = format!("{}.roots", hex16(&id).to_uppercase());
        fs::write(dir.join(&upper), format!("{}\n", rs_hex(&v1))).unwrap();
        let applied = apply_manifest(
            &dir,
            &manifest(1, true, vec![entry(&id, std::slice::from_ref(&v1))], &[]),
        )
        .unwrap();
        assert_eq!(applied.upserted, vec![(id, vec![pk(&g)])]);
        assert!(applied.removed.is_empty());
        assert_eq!(
            names(&dir),
            BTreeSet::from([format!("{}.roots", hex16(&id)), PINS_DIR.to_string()])
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rev_round_trips_per_relay() {
        let dir = temp_dir("rev");
        assert_eq!(load_rev(&dir, RELAY), 0);
        assert_eq!(load_saved(&dir, RELAY), (0, None));
        save_rev(&dir, RELAY, 42, None).unwrap();
        assert_eq!(load_rev(&dir, RELAY), 42);
        assert_eq!(
            fs::read_to_string(dir.join(REV_FILE)).unwrap(),
            "relay-a 42\n"
        );
        assert_eq!(load_saved(&dir, RELAY), (42, None), "rev only: no tag");
        let tag = tag_of(43);
        save_rev(&dir, RELAY, 43, Some(&tag)).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join(REV_FILE)).unwrap(),
            format!("relay-a 43 {tag}\n")
        );
        assert_eq!(load_saved(&dir, RELAY), (43, Some(tag.clone())));
        assert_eq!(load_rev(&dir, RELAY), 43);
        assert_eq!(load_rev(&dir, "relay-b"), 0);
        assert_eq!(load_rev(&dir, "relay"), 0);
        save_rev(&dir, "relay with spaces", 9, None).unwrap();
        assert_eq!(load_rev(&dir, "relay with spaces"), 9);
        save_rev(&dir, "relay with spaces", 10, Some(&tag)).unwrap();
        assert_eq!(
            load_saved(&dir, "relay with spaces"),
            (10, Some(tag.clone()))
        );
        // A tag is never mistaken for a rev, nor a rev for a tag.
        assert_eq!(load_saved(&dir, "relay with spaces 10"), (0, None));
        for garbage in [
            "".to_string(),
            "relay-a".to_string(),
            "relay-a x\n".to_string(),
            "relay-a -1\n".to_string(),
            "relay-a 1 2\n".to_string(),
            format!("relay-a {tag}\n"),
            format!("relay-a x {tag}\n"),
            format!("relay-a 1 {}\n", tag.to_uppercase()),
        ] {
            fs::write(dir.join(REV_FILE), &garbage).unwrap();
            assert_eq!(load_saved(&dir, RELAY), (0, None), "{garbage:?}");
        }
        assert!(!names(&dir).iter().any(|n| n.ends_with(".tmp")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unpin_drops_a_pin_and_reopens_first_sight() {
        let dir = temp_dir("unpin");
        let (a, b) = (key(), key());
        let id = [0x42u8; 16];
        apply(&dir, vec![entry(&id, &[signed(&a, 1, &[pk(&a)])])]);
        let other = entry(&id, &[signed(&b, 1, &[pk(&b)])]);
        assert!(apply(&dir, vec![other.clone()]).upserted.is_empty());
        assert!(unpin(&dir, &hex16(&id).to_uppercase()).unwrap());
        assert!(!unpin(&dir, &hex16(&id)).unwrap());
        assert_eq!(apply(&dir, vec![other]).upserted, vec![(id, vec![pk(&b)])]);
        for bad in ["../x", "", &"a".repeat(31), &"a".repeat(33)] {
            assert_eq!(
                unpin(&dir, bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_query_carries_the_tag_of_the_rev_it_acknowledges() {
        let mut p = PullState::new();
        assert_eq!(p.query(), "since=0");
        p.set_since(5, Some(tag_of(5)));
        assert_eq!(p.tag(), Some(tag_of(5).as_str()));
        assert_eq!(p.query(), format!("since=5&tag={}", tag_of(5)));
        let id = [0x11u8; 16];
        p.failed.insert(id, Failure::Refused);
        assert_eq!(
            p.query(),
            format!("since=5&tag={}&failed={}", tag_of(5), hex16(&id))
        );
        // A manifest without a tag: ask from its rev without one (the
        // controller then answers with a full snapshot and takes no ack).
        p.set_since(6, None);
        assert_eq!(p.query(), format!("since=6&failed={}", hex16(&id)));
        // A refused replay forgets the tag with the rev.
        p.set_since(7, Some(tag_of(7)));
        p.refused_replay();
        assert_eq!((p.since(), p.tag()), (0, None));
        assert_eq!(p.query(), "since=0");
    }

    #[test]
    fn a_full_failure_report_keeps_the_request_line_short() {
        // Many failures (a relay restarted with a smaller --max-networks):
        // the report is capped, flags the rest, and the request line stays
        // well under the 8 KB line limit of common reverse proxies.
        let mut p = PullState::new();
        p.set_since(u64::MAX, Some(tag_of(u64::MAX)));
        for n in 0..1_000u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            p.failed.insert(id, Failure::Refused);
        }
        let query = p.query();
        let line = format!("GET /v1/relays/roots?{query} HTTP/1.1");
        assert!(line.len() < 4096, "{} bytes", line.len());
        let prefix = format!("since={}&tag={}", u64::MAX, tag_of(u64::MAX));
        let q = query
            .strip_prefix(&prefix)
            .expect("since, then tag")
            .to_string();
        assert!(q.ends_with("&failed_more=1"), "{q}");
        assert_eq!(q.matches(',').count() + 1, MAX_REPORTED_FAILURES);

        // Successive reports rotate through every failure, wrapping.
        let ids_of = |q: &str| -> Vec<String> {
            q.trim_start_matches("&failed=")
                .trim_end_matches("&failed_more=1")
                .split(',')
                .map(str::to_string)
                .collect()
        };
        let mut seen: HashSet<String> = ids_of(&q).into_iter().collect();
        let rounds = 1_000usize.div_ceil(MAX_REPORTED_FAILURES);
        for _ in 1..rounds {
            seen.extend(ids_of(&p.next_failed_query()));
        }
        assert_eq!(
            seen.len(),
            1_000,
            "every failure reported within {rounds} pulls"
        );
        let wrapped = ids_of(&p.next_failed_query());
        assert_eq!(wrapped.len(), MAX_REPORTED_FAILURES);
        // 16 windows of 64 cover 1024 slots: the last one wrapped past the
        // end, so the next starts at the 25th id (1024 - 1000 = 24).
        let mut id24 = [0u8; 16];
        id24[..4].copy_from_slice(&24u32.to_be_bytes());
        assert_eq!(wrapped[0], hex16(&id24), "continues cyclically");

        // Back under the cap: one complete report.
        let keep: Vec<[u8; 16]> = p.failed.keys().copied().take(3).collect();
        p.failed.retain(|id, _| keep.contains(id));
        let q = p.next_failed_query();
        assert!(!q.contains("failed_more"), "{q}");
        assert_eq!(ids_of(&q).len(), 3);
    }

    // ── Boundaries and exact values (mutation tests, #386) ─────────────

    #[test]
    fn pull_errors_read_as_documented() {
        assert_eq!(
            PullError::BadSignature.to_string(),
            "manifest signature does not verify"
        );
        assert_eq!(
            PullError::Malformed("x").to_string(),
            "malformed manifest: x"
        );
        assert_eq!(
            PullError::WrongRelay.to_string(),
            "manifest is for another relay"
        );
        assert_eq!(
            PullError::Replay { got: 1, have: 2 }.to_string(),
            "manifest rev 1 is older than applied rev 2"
        );
        assert_eq!(PullError::Io(io::Error::other("boom")).to_string(), "boom");
    }

    #[test]
    fn a_root_set_link_may_be_exactly_the_largest_root_set() {
        // 2 * (version 8 + count 2 + 65535 * (key 32 + tag 1 + addr 16 +
        // port 2) + sig 64) hex digits.
        assert_eq!(MAX_ROOT_SET_HEX, 6_684_718);
        let pins = temp_dir("maxhex").join(PINS_DIR);
        let id = [0x31u8; 16];
        let at = |len: usize| match judge_entry(
            &RootsEntry {
                network_id: hex16(&id),
                chain_hex: vec!["0".repeat(len)],
            },
            &pins,
        ) {
            EntryVerdict::Refuse(why) => why,
            EntryVerdict::Accept(_) => panic!("{len} zeros accepted"),
        };
        assert_eq!(at(MAX_ROOT_SET_HEX), "root set 0 does not decode");
        assert_eq!(at(MAX_ROOT_SET_HEX + 1), "root set 0 is too large");
    }

    #[test]
    fn a_chain_may_have_exactly_max_root_chain_links() {
        let pins = temp_dir("maxchain").join(PINS_DIR);
        let id = [0x32u8; 16];
        let at = |links: usize| match judge_entry(
            &RootsEntry {
                network_id: hex16(&id),
                chain_hex: vec!["zz".into(); links],
            },
            &pins,
        ) {
            EntryVerdict::Refuse(why) => why,
            EntryVerdict::Accept(_) => panic!("accepted"),
        };
        assert_eq!(at(MAX_ROOT_CHAIN), "root set 0 does not decode");
        assert_eq!(
            at(MAX_ROOT_CHAIN + 1),
            format!("root set chain is longer than {MAX_ROOT_CHAIN} links")
        );
    }

    #[test]
    fn an_unreadable_pin_refuses_instead_of_trusting_on_first_sight() {
        let dir = temp_dir("pindir");
        let g = key();
        let id = [0x33u8; 16];
        // The pin path is a directory: reading it fails, which is not
        // "no pin".
        fs::create_dir_all(dir.join(PINS_DIR).join(hex16(&id))).unwrap();
        let v = judge_entry(
            &entry(&id, &[signed(&g, 1, &[pk(&g)])]),
            &dir.join(PINS_DIR),
        );
        match v {
            EntryVerdict::Refuse(why) => assert!(why.starts_with("cannot read pin"), "{why}"),
            EntryVerdict::Accept(_) => panic!("an unreadable pin was taken as none"),
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rollback_is_named_as_one() {
        let dir = temp_dir("rollback-msg");
        let g = key();
        let id = [0x34u8; 16];
        let v1 = signed(&g, 1, &[pk(&g)]);
        let v2 = signed(&g, 2, &[pk(&g)]);
        apply(&dir, vec![entry(&id, &[v1.clone(), v2])]);
        assert_eq!(
            judge_entry(&entry(&id, &[v1]), &dir.join(PINS_DIR)),
            EntryVerdict::Refuse("root set version 1 is older than pinned version 2".into())
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_equal_version_fork_signed_by_the_pin_cannot_carry_a_newer_chain() {
        // Pinned: version 2, keys {g}. A fork at version 2 (other keys,
        // signed by g) then a version 3 signed by the fork's key: no link
        // is the pinned set, and the only link newer than the pin is not
        // signed by a pinned key, so the chain does not pass through it.
        let dir = temp_dir("eqfork");
        let (g, f, n) = (key(), key(), key());
        let id = [0x35u8; 16];
        let v1 = signed(&g, 1, &[pk(&g)]);
        let v2 = signed(&g, 2, &[pk(&g)]);
        assert_eq!(
            apply(&dir, vec![entry(&id, &[v1.clone(), v2])])
                .upserted
                .len(),
            1
        );
        let fork = signed(&g, 2, &[pk(&f)]);
        let v3 = signed(&f, 3, &[pk(&n)]);
        assert!(is_refused(&judge_entry(
            &entry(&id, &[v1, fork, v3]),
            &dir.join(PINS_DIR)
        )));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temp_suffixes_are_16_hex_digits_and_never_repeat() {
        let a = unique_suffix();
        let b = unique_suffix();
        assert_ne!(a, b);
        for s in [&a, &b] {
            assert_eq!(s.len(), 16, "{s}");
            assert!(s.bytes().all(|c| c.is_ascii_hexdigit()), "{s}");
        }
    }

    #[test]
    fn removing_a_path_that_cannot_be_removed_is_an_error() {
        let dir = temp_dir("rmdir");
        assert!(!remove_if_present(&dir.join("missing")).unwrap());
        fs::write(dir.join("f"), "x").unwrap();
        assert!(remove_if_present(&dir.join("f")).unwrap());
        // A directory is not removed by remove_file: an error, not "absent".
        fs::create_dir(dir.join("d")).unwrap();
        assert!(remove_if_present(&dir.join("d")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn logged_ids_are_cut_at_a_char_boundary() {
        let short = "a".repeat(MAX_LOGGED_ID);
        assert_eq!(logged_id(&short), short);
        // A 2-byte char straddles byte 64: cut before it.
        let long = format!("{}\u{e9}tail", "a".repeat(MAX_LOGGED_ID - 1));
        assert_eq!(
            logged_id(&long),
            format!("{}...", "a".repeat(MAX_LOGGED_ID - 1))
        );
        let ascii = "b".repeat(MAX_LOGGED_ID + 5);
        assert_eq!(
            logged_id(&ascii),
            format!("{}...", "b".repeat(MAX_LOGGED_ID))
        );
    }

    #[test]
    fn a_manifest_tag_is_its_well_formed_rev_tag() {
        let mut m = manifest(5, false, vec![], &[]);
        assert_eq!(manifest_tag(&m), Some(tag_of(5)));
        m.rev_tag.clear();
        assert_eq!(manifest_tag(&m), None);
        m.rev_tag = "ABC".into();
        assert_eq!(manifest_tag(&m), None);
    }

    #[test]
    fn since_and_its_tag_are_kept_together() {
        let mut p = PullState::new();
        p.set_since(5, Some(tag_of(5)));
        assert_eq!((p.since(), p.tag()), (5, Some(tag_of(5).as_str())));
        // Rev 0 has no tag, whatever is passed.
        p.set_since(0, Some(tag_of(5)));
        assert_eq!((p.since(), p.tag()), (0, None));
        // A malformed tag is not kept.
        p.set_since(6, Some("ABC".into()));
        assert_eq!((p.since(), p.tag()), (6, None));
    }

    #[test]
    fn pull_state_applies_to_the_server_and_tracks_what_failed() {
        use crate::server::Limits;
        use std::collections::HashMap;
        let mut srv =
            RendezvousServer::new_multi_network(0, HashMap::new(), false).with_limits(Limits {
                max_networks: 1,
                ..Limits::default()
            });
        let mut p = PullState::new();
        let (a, b, c) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let (ka, kb) = (vec![[0xA1u8; 32]], vec![[0xB1u8; 32]]);

        // a loads, b is over --max-networks, c was refused.
        let ch = p.apply(
            &mut srv,
            &Applied {
                upserted: vec![(a, ka.clone()), (b, kb.clone())],
                removed: vec![],
                refused: vec![(hex16(&c), "bad chain".into())],
            },
            None,
        );
        assert_eq!(
            ch,
            ServerChanges {
                added: vec![a],
                updated: vec![],
                removed: vec![],
                over_limit: 1,
            }
        );
        assert_eq!(srv.network_roots(&a), Some(ka.as_slice()));
        assert_eq!(srv.network_roots(&b), None);
        let failed: Vec<_> = p.failed().iter().map(|(k, v)| (*k, v.clone())).collect();
        assert_eq!(
            failed,
            vec![(b, Failure::NotLoaded(kb.clone())), (c, Failure::Refused)]
        );

        // The same keys again change nothing.
        let same = Applied {
            upserted: vec![(a, ka.clone())],
            ..Applied::default()
        };
        assert_eq!(p.apply(&mut srv, &same, None), ServerChanges::default());

        // New keys update it.
        let ka2 = vec![[0xA2u8; 32]];
        let ch = p.apply(
            &mut srv,
            &Applied {
                upserted: vec![(a, ka2.clone())],
                ..Applied::default()
            },
            None,
        );
        assert_eq!(ch.updated, vec![a]);
        assert!(ch.added.is_empty());
        assert_eq!(srv.network_roots(&a), Some(ka2.as_slice()));

        // Removing a makes room: b, waiting in the failed list, loads.
        let ch = p.apply(
            &mut srv,
            &Applied {
                removed: vec![a],
                ..Applied::default()
            },
            None,
        );
        assert_eq!(
            ch,
            ServerChanges {
                added: vec![b],
                updated: vec![],
                removed: vec![(a, 0)],
                over_limit: 0,
            }
        );
        assert_eq!(srv.network_roots(&b), Some(kb.as_slice()));
        assert_eq!(p.failed().keys().copied().collect::<Vec<_>>(), vec![c]);

        // A full snapshot listing only b drops c's failure.
        let listed = HashSet::from([b]);
        p.apply(&mut srv, &Applied::default(), Some(&listed));
        assert!(p.failed().is_empty());
    }
}
