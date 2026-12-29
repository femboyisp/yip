//! Relay admin API, signed roots manifests and the reconcile timer (#386).
//!
//! All of it is off unless `yip-ctrl serve` is given `--relay-signing-key`:
//! the routes then answer 404, like any unknown path, and no reconciler runs.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};
use yip_proto::ctrl::{
    is_rev_tag, manifest_signing_bytes, CreateRelayRequest, PinMeshRelaysRequest,
    PutMeshRootsRequest, RelayManifest, SignedRelayManifest, UpdateRelayRequest,
    MAX_REPORTED_FAILURES,
};

use crate::clock::CtrlClock;
use crate::http::{
    check_admin_auth, map_store_error, parse_since_query, write_error, write_json,
    write_no_content, CtrlServerState, HttpRequest,
};
use crate::relay_reconcile::MoveTimings;
use crate::relay_store::{FailureReport, Raise, SnapshotPage};
use crate::store::{decode_hex_32, hex_encode, random_hex, StoreError, StoreHandle};

/// How often the reconciler runs without a nudge.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);
/// Longest a relay's pull is held open waiting for a manifest change.
pub const RELAY_LONG_POLL_TIMEOUT: Duration = Duration::from_secs(15);
/// The one answer to every failed relay authentication: it never says
/// whether a relay exists.
const RELAY_AUTH_FAILED: &str = "relay authentication failed";

// ── Signing key ─────────────────────────────────────────────────────────────

/// Load the relay manifest signing key from `path`
/// ([`load_or_create_signing_key`]).
pub fn load_or_create_relay_key(path: &Path) -> Result<SigningKey, String> {
    load_or_create_signing_key(path, "relay signing key")
}

/// Load an Ed25519 signing key from `path`: a 32-byte seed as 64 hex
/// characters, optionally followed by one newline. `what` names the key in
/// errors.
///
/// A missing file is created atomically: the seed is written and synced to
/// a private (0600) temporary file in the same directory, which is then
/// hard-linked into place, so `path` never exists half-written and an
/// existing file (even one appearing meanwhile) is never replaced. An
/// existing file that is not a regular file, is accessible to group or
/// others, or is malformed is refused.
pub fn load_or_create_signing_key(path: &Path, what: &str) -> Result<SigningKey, String> {
    let shown = path.display();
    if std::fs::symlink_metadata(path).is_ok() {
        return read_signing_key(path, what);
    }
    let name = path
        .file_name()
        .ok_or_else(|| format!("{what} {shown} is not a file path"))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", random_hex(8)));

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    let mut text = hex_encode(&seed);
    seed.fill(0);
    text.push('\n');
    let written = write_private_new(&tmp, text.as_bytes());
    // Best effort: overwrite the hex copy of the secret in place (same
    // length, so no reallocation) before it is freed.
    text.replace_range(.., &"0".repeat(text.len()));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {what} {}: {e}", tmp.display()));
    }
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            sync_parent(path);
            Ok(key)
        }
        // Someone else's key won the race: use theirs, never replace it.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_signing_key(path, what),
        Err(e) => Err(format!("create {what} {shown}: {e}")),
    }
}

/// Create `path` (which must not exist) private to this user, write
/// `bytes` and sync them to disk.
fn write_private_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Best effort: persist a new directory entry for `path`.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Read an existing signing key (see [`load_or_create_signing_key`]).
pub fn read_signing_key(path: &Path, what: &str) -> Result<SigningKey, String> {
    let shown = path.display();
    // Checked before opening too: opening a FIFO for reading blocks until
    // a writer comes, which would hang startup (#456).
    let pre = std::fs::metadata(path).map_err(|e| format!("stat {what} {shown}: {e}"))?;
    if !pre.is_file() {
        return Err(format!("{what} {shown} is not a regular file"));
    }
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {what} {shown}: {e}"))?;
    // Checked on the opened file, so it is the file that is read.
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {what} {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{what} {shown} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{what} {shown} has mode {mode:03o}; it must not be accessible \
                 to group or others (chmod 600)"
            ));
        }
    }
    // 64 hex characters and an optional newline; read one byte more to
    // notice anything longer without reading an arbitrary file whole.
    let mut buf = Vec::with_capacity(66);
    (&mut f)
        .take(66)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {what} {shown}: {e}"))?;
    let hex = buf.strip_suffix(b"\n").unwrap_or(&buf);
    let parsed = std::str::from_utf8(hex)
        .ok()
        .filter(|h| h.len() == 64)
        .and_then(|h| decode_hex_32(h).ok());
    buf.fill(0);
    let mut seed =
        parsed.ok_or_else(|| format!("{what} {shown} must hold exactly 64 hex characters"))?;
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(key)
}

// ── Manifest signing ────────────────────────────────────────────────────────

/// Check that every length in `m` fits its prefix in
/// [`manifest_signing_bytes`], so the signed encoding is unambiguous.
pub fn validate_manifest_encoding(m: &RelayManifest) -> Result<(), String> {
    let id_ok = |s: &str| s.len() <= u16::MAX as usize;
    if !id_ok(&m.relay_id) {
        return Err("relay id longer than 65535 bytes".into());
    }
    if !(m.rev_tag.is_empty() || is_rev_tag(&m.rev_tag)) {
        return Err("rev tag is not 32 lowercase hex digits".into());
    }
    if !(m.base_tag.is_empty() || is_rev_tag(&m.base_tag)) {
        return Err("base tag is not 32 lowercase hex digits".into());
    }
    if m.upserts.len() > u32::MAX as usize || m.removals.len() > u32::MAX as usize {
        return Err("too many manifest entries".into());
    }
    for u in &m.upserts {
        if !id_ok(&u.network_id) {
            return Err("network id longer than 65535 bytes".into());
        }
        if u.chain_hex.len() > u16::MAX as usize {
            return Err("root chain longer than 65535 links".into());
        }
        if u.chain_hex.iter().any(|l| l.len() > u32::MAX as usize) {
            return Err("root chain link too long".into());
        }
        if u.obf_psks_hex.len() > u16::MAX as usize || u.obf_psks_hex.iter().any(|k| !id_ok(k)) {
            return Err("obf_psks_hex entry too wide".into());
        }
    }
    if !m.removals.iter().all(|r| id_ok(r)) {
        return Err("removed network id longer than 65535 bytes".into());
    }
    Ok(())
}

/// Sign `manifest` with the controller's relay key; refuses a manifest
/// whose lengths do not fit the signed encoding.
pub fn sign_manifest(
    key: &SigningKey,
    manifest: RelayManifest,
) -> Result<SignedRelayManifest, String> {
    validate_manifest_encoding(&manifest)?;
    let sig = key.sign(&manifest_signing_bytes(&manifest));
    Ok(SignedRelayManifest {
        manifest,
        sig_hex: hex_encode(&sig.to_bytes()),
    })
}

// ── Reconciler ──────────────────────────────────────────────────────────────

/// Check relay move timings against the long-poll hold: a dwell of zero
/// would publish and clean up in the same pass, and a hydrate timeout no
/// longer than `poll_hold` could abandon a move before a healthy relay's
/// held pull has even returned.
pub fn validate_timings(t: &MoveTimings, poll_hold: Duration) -> Result<(), String> {
    if t.dwell_secs == 0 {
        return Err("--relay-dwell-secs must be at least 1".into());
    }
    if t.hydrate_timeout_secs <= poll_hold.as_secs() {
        return Err(format!(
            "--relay-hydrate-timeout-secs must be more than {} (the relay long-poll hold)",
            poll_hold.as_secs()
        ));
    }
    if t.max_moves == 0 {
        return Err("--relay-max-moves must be at least 1".into());
    }
    Ok(())
}

/// Run `store.reconcile` every `interval` and whenever `nudge` is
/// notified, until `shutdown` fires. Nudges coalesce: any number arriving
/// during a pass lead to one more.
///
/// Passes run on `clock` ([`CtrlClock::monotonic`] in production; the
/// relay pull stamps acks with the same clock). Before anything else,
/// persisted relay times are normalized
/// ([`StoreHandle::normalize_relay_times`]).
///
/// No pass runs during the first `grace` after start (pass
/// `timings.unhealthy_after_secs`): after a controller restart every
/// relay's last pull looks old, and judging health before relays have had
/// time to reconnect would move networks off healthy relays. Nudges
/// during the grace are kept and run one pass when it ends.
pub fn spawn_relay_reconciler(
    store: StoreHandle,
    clock: CtrlClock,
    timings: MoveTimings,
    interval: Duration,
    grace: Duration,
    nudge: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Times persisted by an earlier run may sit across a clock step.
        if let Err(e) = store.normalize_relay_times(clock.now(), timings).await {
            eprintln!("yip-ctrl: normalizing relay times failed: {e}");
        }
        if !grace.is_zero() {
            let end = tokio::time::sleep(grace);
            tokio::pin!(end);
            loop {
                tokio::select! {
                    () = &mut end => break,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
            eprintln!(
                "yip-ctrl: relay startup grace of {}s ended; reconciling relay assignments",
                grace.as_secs()
            );
        }
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                    continue;
                }
                _ = tick.tick() => {}
                () = nudge.notified() => {}
            }
            match store.reconcile(clock.now(), timings).await {
                Ok(report) if report.failed > 0 => {
                    eprintln!(
                        "yip-ctrl: relay reconcile skipped {} mesh(es) on errors",
                        report.failed
                    );
                }
                Ok(_) => {}
                Err(e) => eprintln!("yip-ctrl: relay reconcile failed: {e}"),
            }
        }
    })
}

// ── Routes ──────────────────────────────────────────────────────────────────

async fn not_found(stream: &mut TcpStream) -> std::io::Result<()> {
    write_error(stream, 404, "not found").await
}

async fn store_error(stream: &mut TcpStream, e: StoreError) -> std::io::Result<()> {
    let (st, m) = map_store_error(e);
    write_error(stream, st, &m).await
}

/// Prologue of the admin relay routes: the relay API is on and the admin
/// token checks out. On `false` the response has been written.
async fn admin_gate(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
) -> std::io::Result<bool> {
    if state.relay_key.is_none() {
        not_found(stream).await?;
        return Ok(false);
    }
    if let Err((st, m)) = check_admin_auth(&req.headers, &state.admin_token) {
        write_error(stream, st, &m).await?;
        return Ok(false);
    }
    Ok(true)
}

fn parse_body<T: serde::de::DeserializeOwned>(req: &HttpRequest) -> Result<T, String> {
    serde_json::from_slice(&req.body).map_err(|e| format!("invalid json: {e}"))
}

/// `POST /v1/admin/relays` → 200 `CreateRelayResponse`.
pub(crate) async fn create_relay(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
) -> std::io::Result<()> {
    if !admin_gate(stream, state, req).await? {
        return Ok(());
    }
    let create: CreateRelayRequest = match parse_body(req) {
        Ok(v) => v,
        Err(m) => return write_error(stream, 400, &m).await,
    };
    match state.store.add_relay(create).await {
        Ok(resp) => {
            state.relay_nudge.notify_one();
            let body = serde_json::to_string(&resp).unwrap_or_default();
            write_json(stream, 200, &body).await
        }
        Err(e) => store_error(stream, e).await,
    }
}

/// `PATCH /v1/admin/relays/{id}` → 204.
pub(crate) async fn update_relay(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
    relay_id: &str,
) -> std::io::Result<()> {
    if !admin_gate(stream, state, req).await? {
        return Ok(());
    }
    let upd: UpdateRelayRequest = match parse_body(req) {
        Ok(v) => v,
        Err(m) => return write_error(stream, 400, &m).await,
    };
    match state.store.update_relay(relay_id.to_string(), upd).await {
        Ok(()) => {
            state.relay_nudge.notify_one();
            write_no_content(stream).await
        }
        Err(e) => store_error(stream, e).await,
    }
}

/// `PUT /v1/admin/meshes/{id}/roots` → 200 `{"revision":N}`, `N` the
/// accepted root set's version.
pub(crate) async fn put_mesh_roots(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
    mesh_id: &str,
) -> std::io::Result<()> {
    if !admin_gate(stream, state, req).await? {
        return Ok(());
    }
    let put: PutMeshRootsRequest = match parse_body(req) {
        Ok(v) => v,
        Err(m) => return write_error(stream, 400, &m).await,
    };
    match state.store.put_mesh_roots(mesh_id.to_string(), put).await {
        Ok(version) => {
            state.relay_nudge.notify_one();
            write_json(stream, 200, &format!(r#"{{"revision":{version}}}"#)).await
        }
        Err(e) => store_error(stream, e).await,
    }
}

/// `PUT /v1/admin/meshes/{id}/relays` → 204.
pub(crate) async fn pin_mesh_relays(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
    mesh_id: &str,
) -> std::io::Result<()> {
    if !admin_gate(stream, state, req).await? {
        return Ok(());
    }
    let pin: PinMeshRelaysRequest = match parse_body(req) {
        Ok(v) => v,
        Err(m) => return write_error(stream, 400, &m).await,
    };
    match state.store.pin_mesh_relays(mesh_id.to_string(), pin).await {
        Ok(()) => {
            state.relay_nudge.notify_one();
            write_no_content(stream).await
        }
        Err(e) => store_error(stream, e).await,
    }
}

/// `GET /v1/admin/meshes/{id}/relays` → 200 `MeshRelaysResponse`.
pub(crate) async fn mesh_relays(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
    mesh_id: &str,
) -> std::io::Result<()> {
    if !admin_gate(stream, state, req).await? {
        return Ok(());
    }
    match state.store.mesh_relays(mesh_id.to_string()).await {
        Ok(resp) => {
            let body = serde_json::to_string(&resp).unwrap_or_default();
            write_json(stream, 200, &body).await
        }
        Err(e) => store_error(stream, e).await,
    }
}

/// `GET /v1/admin/relay-key` → 200 `{"public_key":"<hex64>"}`.
pub(crate) async fn relay_key(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
) -> std::io::Result<()> {
    if !admin_gate(stream, state, req).await? {
        return Ok(());
    }
    let Some(key) = state.relay_key.as_deref() else {
        return not_found(stream).await;
    };
    let body = serde_json::json!({ "public_key": hex_encode(&key.verifying_key().to_bytes()) })
        .to_string();
    write_json(stream, 200, &body).await
}

/// An error answer for the relay pull: a vanished relay (deleted after
/// its token was checked) reads like any other failed authentication.
fn relay_refusal(e: StoreError) -> (u16, String) {
    match e {
        StoreError::NotFound(_) => (401, RELAY_AUTH_FAILED.to_string()),
        e => map_store_error(e),
    }
}

/// The relay a request's `Authorization: Bearer <token>` names.
async fn authenticate_relay(
    state: &CtrlServerState,
    req: &HttpRequest,
) -> Result<String, (u16, String)> {
    let refused = || (401, RELAY_AUTH_FAILED.to_string());
    let token = req
        .headers
        .get("authorization")
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(refused)?;
    match state.store.relay_by_token(token.to_string()).await {
        Ok(Some(id)) => Ok(id),
        Ok(None) => Err(refused()),
        Err(e) => Err(map_store_error(e)),
    }
}

/// The networks a relay reports as failed on its pull: `failed=<id>,<id>…`
/// (and `failed_more=1` when it left some out). Untrusted input: only ids
/// of exactly 32 lowercase hex digits count, duplicates once; past
/// [`MAX_REPORTED_FAILURES`] ids are ignored and the report counts as
/// truncated (it then clears nothing).
pub(crate) fn parse_failed_query(query: &str) -> FailureReport {
    let mut report = FailureReport::default();
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "failed_more" => report.truncated |= v == "1",
            "failed" => {
                for id in v.split(',') {
                    let valid = id.len() == 32
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                    if !valid || report.ids.iter().any(|x| x == id) {
                        continue;
                    }
                    if report.ids.len() >= MAX_REPORTED_FAILURES {
                        report.truncated = true;
                        break;
                    }
                    report.ids.push(id.to_string());
                }
            }
            _ => {}
        }
    }
    report
}

/// The `tag=` of a relay's pull: the controller's tag for the rev it asks
/// from ([`RelayManifest::rev_tag`]). Untrusted input: the first `tag`
/// counts, and only as exactly 32 lowercase hex digits; anything else is
/// no tag (a full snapshot, nothing acknowledged).
pub(crate) fn parse_tag_query(query: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == "tag")
        .map(|(_, v)| v)
        .filter(|v| is_rev_tag(v))
        .map(str::to_string)
}

/// The `after=`, `snap=` and `tag=` of a request for the next page of a
/// full snapshot (#453): the last network id of the page before (exactly
/// 32 lowercase hex digits), and the rev (decimal) and tag of the
/// snapshot's first page, which bind the page to that snapshot. `Ok(None)`
/// without `after=`; `Err` for a malformed or missing part, or with
/// `since > 0`.
pub(crate) fn parse_page_query(query: &str, since: u64) -> Result<Option<SnapshotPage>, String> {
    let first = |key: &str| {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    };
    let Some(after) = first("after") else {
        return Ok(None);
    };
    if since != 0 {
        return Err("after= continues a full snapshot: only with since=0".into());
    }
    if !(after.len() == 32
        && after
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err("after= must be a network id (32 lowercase hex digits)".into());
    }
    let rev = first("snap")
        .filter(|v| !v.is_empty() && v.len() <= 20 && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|r| *r > 0)
        .ok_or("after= needs snap=<the first page's rev>")?;
    let tag = first("tag")
        .filter(|t| is_rev_tag(t))
        .ok_or("after= needs tag=<the first page's rev tag>")?;
    Ok(Some(SnapshotPage {
        after: after.to_string(),
        rev,
        tag: tag.to_string(),
    }))
}

async fn manifest_after(
    state: &CtrlServerState,
    relay_id: &str,
    since: u64,
    page: Option<SnapshotPage>,
) -> Result<RelayManifest, (u16, String)> {
    state
        .store
        .relay_manifest(relay_id.to_string(), since, page)
        .await
        .map_err(relay_refusal)
}

/// `GET /v1/relays/roots?since=N[&tag=T][&failed=<id>,…]`: acknowledge
/// `since` (if this controller issued it, with tag `T`) with the networks
/// the relay failed as of it ([`parse_failed_query`]), then answer with
/// the signed manifest after it, waiting up to `state.relay_poll_hold`
/// ([`RELAY_LONG_POLL_TIMEOUT`] in production) for a change when the relay
/// is up to date. Any other `since > 0` (no tag, a tag this controller
/// never drew for it, e.g. after a restore from a backup) is answered as
/// `since=0`, a full snapshot, and acknowledges nothing.
pub(crate) async fn relay_roots(
    stream: &mut TcpStream,
    state: &CtrlServerState,
    req: &HttpRequest,
    query: &str,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let Some(key) = state.relay_key.as_deref() else {
        return not_found(stream).await;
    };
    let relay_id = match authenticate_relay(state, req).await {
        Ok(id) => id,
        Err((st, m)) => return write_error(stream, st, &m).await,
    };
    let since = match parse_since_query(query) {
        Ok(s) => s,
        Err((st, m)) => return write_error(stream, st, &m).await,
    };
    // A `since` counts only with the tag this controller drew when it
    // issued that rev for this relay. Otherwise (a relay ahead of a
    // restored controller, or one whose rev a restored controller has
    // reached again on another timeline, a pruned rev, no tag) the relay
    // gets a full snapshot, and the pull acknowledges nothing: the relay is
    // not marked as having pulled (nor healthy), and its failure report is
    // not recorded.
    let page = match parse_page_query(query, since) {
        Ok(p) => p,
        Err(m) => return write_error(stream, 400, &m).await,
    };
    let asked = since;
    let since = if asked == 0 {
        0
    } else {
        match state
            .store
            .acked_since(relay_id.clone(), asked, parse_tag_query(query))
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let (st, msg) = relay_refusal(e);
                return write_error(stream, st, &msg).await;
            }
        }
    };
    let trusted = since == asked;
    if asked > 0 {
        if trusted {
            state.relay_hub.trusted_pull(&relay_id);
        } else if let Err(wait) = state
            .relay_hub
            .untrusted_pull(&relay_id, std::time::Instant::now())
        {
            // A relay that never acknowledges (no tag, or one this
            // controller did not draw) would otherwise get a full snapshot
            // at once on every pull (#457).
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            return write_error(
                stream,
                429,
                &format!("pull without this controller's tag for its rev; retry in {secs} s"),
            )
            .await;
        }
    }
    // A relay ahead of this controller (it applied revs on a timeline a
    // restore from a backup lost) has its rev raised to its own, and is
    // answered a full snapshot at that rev with a fresh tag, so it heals at
    // once instead of refusing replays until the rev catches up (#457).
    let raise = if trusted {
        Raise::NotAhead
    } else {
        match state
            .store
            .raise_manifest_rev(relay_id.clone(), asked)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let (st, msg) = relay_refusal(e);
                return write_error(stream, st, &msg).await;
            }
        }
    };
    if let Raise::TooFar(have) = raise {
        if state.relay_hub.first_untrusted_since(&relay_id, asked) {
            eprintln!(
                "yip-ctrl: WARNING: relay {relay_id} asked for revision {asked}, far past this \
                 controller's {have} for it (a backup is never that far behind); not raising \
                 it. Its saved revision looks corrupt: delete <roots-dir>/.ctrl-rev on that \
                 relay and restart it. Sending a full snapshot."
            );
        }
    } else if matches!(raise, Raise::Raised(_)) {
        eprintln!(
            "yip-ctrl: relay {relay_id} asked for revision {asked}, ahead of this \
             controller (restored from a backup?); raised its revision to {asked} and \
             sending a full snapshot"
        );
    } else if !trusted && state.relay_hub.first_untrusted_since(&relay_id, asked) {
        eprintln!(
            "yip-ctrl: relay {relay_id} asked for revision {asked} without this \
             controller's tag for it; sending a full snapshot"
        );
    }
    // The database decides; the hub only wakes us.
    // A relay with nothing ever issued to it (rev 0) asking from 0 is up
    // to date too: hold it like any other, instead of answering at once
    // and having it ask again every second (#456).
    let idle = since == 0 && page.is_none();
    let mut m = match manifest_after(state, &relay_id, since, page).await {
        Ok(m) => m,
        Err((st, msg)) => return write_error(stream, st, &msg).await,
    };
    if trusted && since <= m.rev {
        if let Err(e) = state
            .store
            .ack_relay(
                relay_id.clone(),
                since,
                state.relay_clock.now(),
                parse_failed_query(query),
            )
            .await
        {
            let (st, msg) = relay_refusal(e);
            return write_error(stream, st, &msg).await;
        }
    }
    if since == m.rev && (since != 0 || idle) {
        // Subscribe only for an authenticated relay, then look again so a
        // change committed in between is not missed.
        let mut rx = state.relay_hub.subscribe(&relay_id);
        m = match manifest_after(state, &relay_id, since, None).await {
            Ok(m) => m,
            Err((st, msg)) => return write_error(stream, st, &msg).await,
        };
        if since == m.rev && !*shutdown.borrow() {
            let deadline = tokio::time::sleep(state.relay_poll_hold);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    () = &mut deadline => break,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow_and_update() > since {
                            break;
                        }
                    }
                }
            }
            m = match manifest_after(state, &relay_id, since, None).await {
                Ok(m) => m,
                Err((st, msg)) => return write_error(stream, st, &msg).await,
            };
        }
    }

    match sign_manifest(key, m) {
        Ok(signed) => {
            let body = serde_json::to_string(&signed).unwrap_or_default();
            write_json(stream, 200, &body).await
        }
        Err(e) => {
            eprintln!("yip-ctrl: refusing to sign relay manifest for {relay_id}: {e}");
            write_error(stream, 500, "manifest cannot be signed").await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;
    use yip_proto::ctrl::RootsEntry;

    /// A test directory, removed when dropped, so a failing test leaves
    /// nothing behind either (#456).
    struct TestDir(std::path::PathBuf);

    impl std::ops::Deref for TestDir {
        type Target = std::path::PathBuf;
        fn deref(&self) -> &std::path::PathBuf {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TestDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> TestDir {
        let dir =
            std::env::temp_dir().join(format!("yip-ctrl-relay-key-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }

    #[cfg(unix)]
    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_missing_key_is_created_private_and_reloads_the_same() {
        let dir = tmp("create");
        let path = dir.join("relay.key");
        let k1 = load_or_create_relay_key(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 65);
        assert!(text.ends_with('\n'));
        let k2 = load_or_create_relay_key(&path).unwrap();
        assert_eq!(k1.to_bytes(), k2.to_bytes());
        // Distinct files get distinct keys.
        let k3 = load_or_create_relay_key(&dir.join("other.key")).unwrap();
        assert_ne!(k1.to_bytes(), k3.to_bytes());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_key_file_is_read_with_or_without_a_newline() {
        let dir = tmp("read");
        let seed = [7u8; 32];
        let want = SigningKey::from_bytes(&seed).to_bytes();
        for (name, text) in [
            ("nl", format!("{}\n", hex_encode(&seed))),
            ("bare", hex_encode(&seed)),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            #[cfg(unix)]
            set_mode(&p, 0o600);
            assert_eq!(load_or_create_relay_key(&p).unwrap().to_bytes(), want);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_malformed_key_file_is_refused() {
        let dir = tmp("malformed");
        let good = hex_encode(&[7u8; 32]);
        for (i, text) in [
            String::new(),
            good[..62].to_string(),
            format!("{good}00"),
            format!("{good}\n\n"),
            format!(" {good}"),
            format!("{}zz", &good[..62]),
            format!("{good}\r\n"),
        ]
        .iter()
        .enumerate()
        {
            let p = dir.join(format!("k{i}"));
            std::fs::write(&p, text).unwrap();
            #[cfg(unix)]
            set_mode(&p, 0o600);
            let err = load_or_create_relay_key(&p).unwrap_err();
            assert!(err.contains("64 hex"), "{i}: {err}");
        }
        // A directory is not a key file.
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert!(load_or_create_relay_key(&sub).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_access_is_refused() {
        let dir = tmp("mode");
        let p = dir.join("relay.key");
        std::fs::write(&p, hex_encode(&[7u8; 32])).unwrap();
        for mode in [0o644, 0o640, 0o604, 0o620, 0o602] {
            set_mode(&p, mode);
            let err = load_or_create_relay_key(&p).unwrap_err();
            assert!(err.contains("chmod 600"), "{mode:o}: {err}");
        }
        set_mode(&p, 0o400);
        assert!(load_or_create_relay_key(&p).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Names in `dir` other than `keep`.
    fn others(dir: &Path, keep: &[&str]) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !keep.contains(&n.as_str()))
            .collect()
    }

    #[test]
    fn an_existing_key_file_is_never_replaced() {
        let dir = tmp("keep");
        // A valid key is used as is.
        let p = dir.join("relay.key");
        let text = format!("{}\n", hex_encode(&[5u8; 32]));
        std::fs::write(&p, &text).unwrap();
        #[cfg(unix)]
        set_mode(&p, 0o600);
        let k = load_or_create_relay_key(&p).unwrap();
        assert_eq!(k.to_bytes(), [5u8; 32]);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text);
        // A bad one is refused, not overwritten with a fresh key.
        let bad = dir.join("bad.key");
        std::fs::write(&bad, "not a key").unwrap();
        #[cfg(unix)]
        set_mode(&bad, 0o600);
        assert!(load_or_create_relay_key(&bad).is_err());
        assert_eq!(std::fs::read_to_string(&bad).unwrap(), "not a key");
        // Creating leaves no temporary file behind.
        load_or_create_relay_key(&dir.join("new.key")).unwrap();
        assert_eq!(
            others(&dir, &["relay.key", "bad.key", "new.key"]),
            Vec::<String>::new()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_create_leaves_nothing_behind() {
        let dir = tmp("fail");
        let ro = dir.join("ro");
        std::fs::create_dir(&ro).unwrap();
        set_mode(&ro, 0o500);
        // Root ignores directory permissions; nothing to check then.
        if std::fs::write(ro.join("probe"), "x").is_err() {
            assert!(load_or_create_relay_key(&ro.join("relay.key")).is_err());
            assert_eq!(others(&ro, &[]), Vec::<String>::new());
        }
        set_mode(&ro, 0o700);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_key_file_is_refused_without_blocking() {
        // #456: opening a FIFO for reading would wait for a writer.
        let dir = tmp("fifo");
        let fifo = dir.join("relay.key");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if !made {
            return; // no mkfifo here
        }
        // On a thread, so a regression fails the test instead of hanging it.
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(load_or_create_relay_key(&path));
        });
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("opening a FIFO blocked")
            .unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn a_key_created_by_a_racing_start_is_used_not_replaced() {
        // Starts racing to create one key all end up with the same key.
        for round in 0..20 {
            let dir = tmp(&format!("race-{round}"));
            let path = dir.join("k");
            let gate = std::sync::Arc::new(std::sync::Barrier::new(8));
            let keys: Vec<_> = (0..8)
                .map(|_| {
                    let (gate, path) = (gate.clone(), path.clone());
                    std::thread::spawn(move || {
                        gate.wait();
                        load_or_create_signing_key(&path, "k").map(|k| k.to_bytes())
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| t.join().unwrap().unwrap())
                .collect();
            assert!(keys.iter().all(|k| *k == keys[0]), "round {round}");
        }
    }

    #[test]
    fn a_key_that_cannot_be_linked_into_place_is_an_error() {
        // A path with a trailing slash: the temporary file is written, but
        // linking it to `path/` fails with something other than "exists".
        let dir = tmp("trailing-slash");
        let path = std::path::PathBuf::from(format!("{}/k/", dir.display()));
        let err = load_or_create_signing_key(&path, "the key").unwrap_err();
        assert!(err.starts_with("create the key "), "{err}");
        let left: Vec<_> = std::fs::read_dir(&dir.0).unwrap().collect();
        assert!(left.is_empty(), "the temporary file is removed");
    }

    #[test]
    fn move_timings_must_outlast_the_long_poll() {
        let hold = RELAY_LONG_POLL_TIMEOUT;
        assert!(validate_timings(&MoveTimings::default(), hold).is_ok());
        let t = |f: fn(&mut MoveTimings)| {
            let mut t = MoveTimings::default();
            f(&mut t);
            validate_timings(&t, hold)
        };
        assert!(t(|t| t.dwell_secs = 0).unwrap_err().contains("dwell"));
        assert!(t(|t| t.hydrate_timeout_secs = 15)
            .unwrap_err()
            .contains("more than 15"));
        assert!(t(|t| t.hydrate_timeout_secs = 16).is_ok());
        assert!(t(|t| t.max_moves = 0).unwrap_err().contains("max-moves"));
        assert!(t(|t| t.dwell_secs = 1).is_ok());
    }

    #[test]
    fn a_page_request_is_a_network_id_bound_to_its_snapshot() {
        let id = "0123456789abcdef0123456789abcdef";
        let t = "00112233445566778899aabbccddeeff";
        assert_eq!(parse_page_query("since=0", 0), Ok(None));
        assert_eq!(
            parse_page_query(&format!("since=0&after={id}&snap=7&tag={t}"), 0),
            Ok(Some(SnapshotPage {
                after: id.into(),
                rev: 7,
                tag: t.into()
            }))
        );
        for q in [
            format!("since=3&after={id}&snap=7&tag={t}"),
            format!("after={}&snap=7&tag={t}", id.to_uppercase()),
            format!("after={}&snap=7&tag={t}", &id[1..]),
            format!("after={id}&tag={t}"),
            format!("after={id}&snap=0&tag={t}"),
            format!("after={id}&snap=+7&tag={t}"),
            format!("after={id}&snap=7"),
            format!("after={id}&snap=7&tag={}", t.to_uppercase()),
        ] {
            let since = if q.starts_with("since=3") { 3 } else { 0 };
            assert!(parse_page_query(&q, since).is_err(), "{q}");
        }
    }

    #[test]
    fn only_a_well_formed_first_tag_counts() {
        let t = "0123456789abcdef0123456789abcdef";
        assert_eq!(parse_tag_query(&format!("since=3&tag={t}")), Some(t.into()));
        assert_eq!(
            parse_tag_query(&format!("tag={t}&since=3&tag=x")),
            Some(t.into())
        );
        for q in [
            "since=3".to_string(),
            format!("since=3&tag={}", t.to_uppercase()),
            format!("since=3&tag={}", &t[1..]),
            format!("since=3&tag={t}0"),
            format!("since=3&tag=x&tag={t}"),
            format!("since=3&tags={t}"),
            "since=3&tag".to_string(),
        ] {
            assert_eq!(parse_tag_query(&q), None, "{q}");
        }
    }

    #[test]
    fn failure_reports_are_bounded_and_validated() {
        let id = |n: usize| format!("{n:032x}");
        let r = parse_failed_query("since=3");
        assert_eq!(r, FailureReport::default());
        let q = format!(
            "since=3&failed={},{},ZZ,{},{}",
            id(1),
            id(2),
            id(1),
            id(0xab).to_uppercase()
        );
        let r = parse_failed_query(&q);
        assert_eq!(r.ids, vec![id(1), id(2)], "valid, lowercase, deduplicated");
        assert!(!r.truncated);
        assert!(parse_failed_query(&format!("failed={}&failed_more=1", id(1))).truncated);
        // Past the cap: ignored, and the report counts as truncated.
        let many: Vec<String> = (0..MAX_REPORTED_FAILURES + 10).map(id).collect();
        let r = parse_failed_query(&format!("since=3&failed={}", many.join(",")));
        assert_eq!(r.ids.len(), MAX_REPORTED_FAILURES);
        assert!(r.truncated);
    }

    fn manifest() -> RelayManifest {
        RelayManifest {
            relay_id: "r1".into(),
            rev: 3,
            rev_tag: "00112233445566778899aabbccddeeff".into(),
            base_rev: 2,
            base_tag: "ffeeddccbbaa99887766554433221100".into(),
            full_snapshot: false,
            page_after: String::new(),
            more: false,
            upserts: vec![RootsEntry {
                network_id: "ab".repeat(16),
                chain_hex: vec!["00".into(), "11".into()],
                obf_psks_hex: Vec::new(),
            }],
            removals: vec!["cd".repeat(16)],
        }
    }

    #[test]
    fn a_signed_manifest_verifies() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let signed = sign_manifest(&key, manifest()).unwrap();
        let sig: [u8; 64] = crate::store::decode_hex(&signed.sig_hex)
            .unwrap()
            .try_into()
            .unwrap();
        key.verifying_key()
            .verify(
                &manifest_signing_bytes(&signed.manifest),
                &ed25519_dalek::Signature::from_bytes(&sig),
            )
            .unwrap();
    }

    #[test]
    fn a_manifest_that_overflows_its_length_prefixes_is_not_signed() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let long = "a".repeat(u16::MAX as usize + 1);
        let max = "a".repeat(u16::MAX as usize);

        let mut m = manifest();
        m.relay_id = max;
        assert!(sign_manifest(&key, m).is_ok(), "65535 bytes still fits");

        let mut m = manifest();
        m.relay_id = long.clone();
        assert!(sign_manifest(&key, m).is_err());
        let mut m = manifest();
        m.rev_tag = "00112233445566778899AABBCCDDEEFF".into();
        assert!(
            sign_manifest(&key, m).is_err(),
            "a tag the relay would refuse"
        );
        let mut m = manifest();
        m.rev_tag.clear();
        assert!(sign_manifest(&key, m).is_ok(), "rev 0 has no tag");
        let mut m = manifest();
        m.base_tag = "x".into();
        assert!(
            sign_manifest(&key, m).is_err(),
            "a base tag the relay would refuse"
        );
        let mut m = manifest();
        m.upserts[0].network_id = long.clone();
        assert!(sign_manifest(&key, m).is_err());
        let mut m = manifest();
        m.removals[0] = long;
        assert!(sign_manifest(&key, m).is_err());
        let mut m = manifest();
        m.upserts[0].chain_hex = vec![String::new(); u16::MAX as usize + 1];
        assert!(sign_manifest(&key, m).is_err());
        let mut m = manifest();
        m.upserts[0].chain_hex = vec![String::new(); u16::MAX as usize];
        assert!(sign_manifest(&key, m).is_ok());
        let mut m = manifest();
        m.upserts[0].obf_psks_hex = vec![String::new(); u16::MAX as usize + 1];
        assert!(sign_manifest(&key, m).is_err());
        let mut m = manifest();
        m.upserts[0].obf_psks_hex = vec![String::new(); u16::MAX as usize];
        assert!(sign_manifest(&key, m).is_ok());
        let mut m = manifest();
        m.upserts[0].obf_psks_hex = vec!["a".repeat(u16::MAX as usize + 1)];
        assert!(sign_manifest(&key, m).is_err());
        let mut m = manifest();
        m.upserts[0].obf_psks_hex = vec!["a".repeat(64)];
        assert!(sign_manifest(&key, m).is_ok());
    }
}
