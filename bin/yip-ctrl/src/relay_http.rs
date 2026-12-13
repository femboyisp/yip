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
    manifest_signing_bytes, CreateRelayRequest, PinMeshRelaysRequest, PutMeshRootsRequest,
    RelayManifest, SignedRelayManifest, UpdateRelayRequest,
};

use crate::http::{
    check_admin_auth, map_store_error, parse_since_query, write_error, write_json,
    write_no_content, CtrlServerState, HttpRequest,
};
use crate::relay_reconcile::MoveTimings;
use crate::store::{decode_hex_32, hex_encode, now_unix, StoreError, StoreHandle};

/// How often the reconciler runs without a nudge.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);
/// Longest a relay's pull is held open waiting for a manifest change.
pub const RELAY_LONG_POLL_TIMEOUT: Duration = Duration::from_secs(15);
/// The one answer to every failed relay authentication: it never says
/// whether a relay exists.
const RELAY_AUTH_FAILED: &str = "relay authentication failed";

// ── Signing key ─────────────────────────────────────────────────────────────

/// Load the relay manifest signing key from `path`: a 32-byte seed as 64
/// hex characters, optionally followed by one newline. A missing file is
/// created (mode 0600, never replacing a file that appears meanwhile) with
/// a fresh random seed. An existing file that is not a regular file, is
/// accessible to group or others, or is malformed is refused.
pub fn load_or_create_relay_key(path: &Path) -> Result<SigningKey, String> {
    let shown = path.display();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(mut f) => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let key = SigningKey::from_bytes(&seed);
            let mut text = hex_encode(&seed);
            seed.fill(0);
            text.push('\n');
            let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
            // Best effort: overwrite the hex copy of the secret in place
            // (same length, so no reallocation) before it is freed.
            text.replace_range(.., &"0".repeat(text.len()));
            written.map_err(|e| format!("write relay signing key {shown}: {e}"))?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_relay_key(path),
        Err(e) => Err(format!("create relay signing key {shown}: {e}")),
    }
}

fn read_relay_key(path: &Path) -> Result<SigningKey, String> {
    let shown = path.display();
    let mut f =
        std::fs::File::open(path).map_err(|e| format!("open relay signing key {shown}: {e}"))?;
    // Checked on the opened file, so it is the file that is read.
    let meta = f
        .metadata()
        .map_err(|e| format!("stat relay signing key {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("relay signing key {shown} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "relay signing key {shown} has mode {mode:03o}; it must not be accessible \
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
        .map_err(|e| format!("read relay signing key {shown}: {e}"))?;
    let hex = buf.strip_suffix(b"\n").unwrap_or(&buf);
    let parsed = std::str::from_utf8(hex)
        .ok()
        .filter(|h| h.len() == 64)
        .and_then(|h| decode_hex_32(h).ok());
    buf.fill(0);
    let mut seed = parsed
        .ok_or_else(|| format!("relay signing key {shown} must hold exactly 64 hex characters"))?;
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

/// Run `store.reconcile` every `interval` (the first at once) and whenever
/// `nudge` is notified, until `shutdown` fires. Nudges coalesce: any
/// number arriving during a pass lead to one more.
pub fn spawn_relay_reconciler(
    store: StoreHandle,
    timings: MoveTimings,
    interval: Duration,
    nudge: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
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
            match store.reconcile(now_unix(), timings).await {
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

async fn manifest_after(
    state: &CtrlServerState,
    relay_id: &str,
    since: u64,
) -> Result<RelayManifest, (u16, String)> {
    state
        .store
        .relay_manifest(relay_id.to_string(), since)
        .await
        .map_err(relay_refusal)
}

/// `GET /v1/relays/roots?since=N`: acknowledge `since`, then answer with
/// the signed manifest after it, waiting up to [`RELAY_LONG_POLL_TIMEOUT`]
/// for a change when the relay is up to date.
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
    if let Err(e) = state
        .store
        .ack_relay(relay_id.clone(), since, now_unix())
        .await
    {
        let (st, m) = relay_refusal(e);
        return write_error(stream, st, &m).await;
    }

    // The database decides; the hub only wakes us. `since != rev` also
    // covers a relay ahead of this controller (e.g. after a restore),
    // which gets a full snapshot at once.
    let mut m = match manifest_after(state, &relay_id, since).await {
        Ok(m) => m,
        Err((st, msg)) => return write_error(stream, st, &msg).await,
    };
    if since != 0 && since == m.rev {
        // Subscribe only for an authenticated relay, then look again so a
        // change committed in between is not missed.
        let mut rx = state.relay_hub.subscribe(&relay_id);
        m = match manifest_after(state, &relay_id, since).await {
            Ok(m) => m,
            Err((st, msg)) => return write_error(stream, st, &msg).await,
        };
        if since == m.rev {
            let deadline = tokio::time::sleep(RELAY_LONG_POLL_TIMEOUT);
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
            m = match manifest_after(state, &relay_id, since).await {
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

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("yip-ctrl-relay-key-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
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

    fn manifest() -> RelayManifest {
        RelayManifest {
            relay_id: "r1".into(),
            rev: 3,
            full_snapshot: false,
            upserts: vec![RootsEntry {
                network_id: "ab".repeat(16),
                chain_hex: vec!["00".into(), "11".into()],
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
    }
}
