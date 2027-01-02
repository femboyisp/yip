//! Relays, mesh root set chains and per-relay roots manifests (#386).
//!
//! The `op_*` functions run on the store's single SQLite writer thread
//! (see `store.rs`); [`dispatch`] notifies the [`RelayHub`] of every bumped
//! relay manifest after the op's transaction has committed.

use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use yip_membership::cert::RootSet;
use yip_membership::network_id::{
    is_self_certifying, verify_root_chain, ChainError, MAX_ROOT_CHAIN,
};
use yip_proto::ctrl::{
    CreateRelayRequest, CreateRelayResponse, MeshRelaysResponse, MoveView, PinMeshRelaysRequest,
    PutMeshRootsRequest, RelayManifest, RootsEntry, UpdateRelayRequest, MAX_NETWORK_CHAIN_BYTES,
    SNAPSHOT_PAGE_BYTES,
};

use crate::relay_assign::Step;
use crate::relay_hub::RelayHub;
use crate::store::{
    decode_hex, decode_hex_32, hex_encode, now_unix, random_hex, StoreError, StoreHandle,
};

type Reply<T> = oneshot::Sender<Result<T, StoreError>>;

/// Relay commands for the store's writer thread.
pub(crate) enum RelayCmd {
    AddRelay {
        req: CreateRelayRequest,
        reply: Reply<CreateRelayResponse>,
    },
    UpdateRelay {
        id: String,
        req: UpdateRelayRequest,
        reply: Reply<()>,
    },
    RelayByToken {
        token_hash: String,
        reply: Reply<Option<String>>,
    },
    PutMeshRoots {
        mesh_id: String,
        req: PutMeshRootsRequest,
        reply: Reply<u64>,
    },
    PinMeshRelays {
        mesh_id: String,
        req: PinMeshRelaysRequest,
        reply: Reply<()>,
    },
    MeshRelays {
        mesh_id: String,
        reply: Reply<MeshRelaysResponse>,
    },
    RelayManifest {
        relay_id: String,
        since: u64,
        page: Option<SnapshotPage>,
        reply: Reply<RelayManifest>,
    },
    AckRelay {
        relay_id: String,
        since: u64,
        now: u64,
        failed: FailureReport,
        reply: Reply<()>,
    },
    AckedSince {
        relay_id: String,
        since: u64,
        tag: Option<String>,
        reply: Reply<u64>,
    },
    RaiseManifestRev {
        relay_id: String,
        since: u64,
        reply: Reply<Raise>,
    },
    NormalizeTimes {
        now: u64,
        timings: crate::relay_reconcile::MoveTimings,
        reply: Reply<()>,
    },
}

impl StoreHandle {
    /// Register a relay; the returned token is shown only this once.
    pub async fn add_relay(
        &self,
        req: CreateRelayRequest,
    ) -> Result<CreateRelayResponse, StoreError> {
        self.relay_request(|reply| RelayCmd::AddRelay { req, reply })
            .await
    }

    /// Change a relay's `status`, `weight`, `region` or `asn`.
    pub async fn update_relay(
        &self,
        id: String,
        req: UpdateRelayRequest,
    ) -> Result<(), StoreError> {
        self.relay_request(|reply| RelayCmd::UpdateRelay { id, req, reply })
            .await
    }

    /// The id of the relay whose pull token is `token`, if any. The token
    /// is hashed here, off the writer thread; the writer looks the hash up
    /// in an index (#456), so a flood of bogus tokens costs one indexed
    /// read each, not a scan of every relay.
    pub async fn relay_by_token(&self, token: String) -> Result<Option<String>, StoreError> {
        let token_hash = token_hash(&token);
        self.relay_request(|reply| RelayCmd::RelayByToken { token_hash, reply })
            .await
    }

    /// Append a root set to a mesh's chain; returns the new effective root
    /// set's version.
    pub async fn put_mesh_roots(
        &self,
        mesh_id: String,
        req: PutMeshRootsRequest,
    ) -> Result<u64, StoreError> {
        self.relay_request(|reply| RelayCmd::PutMeshRoots {
            mesh_id,
            req,
            reply,
        })
        .await
    }

    /// Pin a mesh to 1–2 relays, or clear the pin.
    pub async fn pin_mesh_relays(
        &self,
        mesh_id: String,
        req: PinMeshRelaysRequest,
    ) -> Result<(), StoreError> {
        self.relay_request(|reply| RelayCmd::PinMeshRelays {
            mesh_id,
            req,
            reply,
        })
        .await
    }

    /// A mesh's current relays, pin and move in progress.
    pub async fn mesh_relays(&self, mesh_id: String) -> Result<MeshRelaysResponse, StoreError> {
        self.relay_request(|reply| RelayCmd::MeshRelays { mesh_id, reply })
            .await
    }

    /// A relay's roots manifest: a full snapshot (the next `page` of one)
    /// for `since == 0`, else the changes after `since` (see
    /// [`op_relay_manifest_page`]).
    pub async fn relay_manifest(
        &self,
        relay_id: String,
        since: u64,
        page: Option<SnapshotPage>,
    ) -> Result<RelayManifest, StoreError> {
        self.relay_request(|reply| RelayCmd::RelayManifest {
            relay_id,
            since,
            page,
            reply,
        })
        .await
    }

    /// Record that a relay has applied its manifest up to `since`, pulled
    /// at `now`, and failed the networks in `failed` (see
    /// [`op_ack_relay_report`]).
    pub async fn ack_relay(
        &self,
        relay_id: String,
        since: u64,
        now: u64,
        failed: FailureReport,
    ) -> Result<(), StoreError> {
        self.relay_request(|reply| RelayCmd::AckRelay {
            relay_id,
            since,
            now,
            failed,
            reply,
        })
        .await
    }

    /// The rev a pull from `since` with `tag` acknowledges: `since` if this
    /// controller issued it with that tag, else 0 (see [`op_acked_since`]).
    pub async fn acked_since(
        &self,
        relay_id: String,
        since: u64,
        tag: Option<String>,
    ) -> Result<u64, StoreError> {
        self.relay_request(|reply| RelayCmd::AckedSince {
            relay_id,
            since,
            tag,
            reply,
        })
        .await
    }

    /// Raise `relay_id`'s manifest rev to `since` when the relay is ahead
    /// of this controller (see [`op_raise_manifest_rev`]).
    pub async fn raise_manifest_rev(
        &self,
        relay_id: String,
        since: u64,
    ) -> Result<Raise, StoreError> {
        self.relay_request(|reply| RelayCmd::RaiseManifestRev {
            relay_id,
            since,
            reply,
        })
        .await
    }
}

impl StoreHandle {
    /// Clamp persisted relay times and restart move timers at `now`, once
    /// at startup (see `relay_reconcile::op_normalize_relay_times`).
    pub async fn normalize_relay_times(
        &self,
        now: u64,
        timings: crate::relay_reconcile::MoveTimings,
    ) -> Result<(), StoreError> {
        self.relay_request(|reply| RelayCmd::NormalizeTimes {
            now,
            timings,
            reply,
        })
        .await
    }
}

pub(crate) fn dispatch(conn: &Connection, hub: &RelayHub, cmd: RelayCmd) {
    match cmd {
        RelayCmd::AddRelay { req, reply } => {
            let _ = reply.send(op_add_relay(conn, req));
        }
        RelayCmd::UpdateRelay { id, req, reply } => {
            let _ = reply.send(op_update_relay(conn, &id, req));
        }
        RelayCmd::RelayByToken { token_hash, reply } => {
            let _ = reply.send(op_relay_by_token_hash(conn, &token_hash));
        }
        RelayCmd::PutMeshRoots {
            mesh_id,
            req,
            reply,
        } => {
            let res = op_put_mesh_roots(conn, &mesh_id, req).map(|(version, bumped)| {
                notify_all(hub, &bumped);
                version
            });
            let _ = reply.send(res);
        }
        RelayCmd::PinMeshRelays {
            mesh_id,
            req,
            reply,
        } => {
            let _ = reply.send(op_pin_mesh_relays(conn, &mesh_id, req));
        }
        RelayCmd::MeshRelays { mesh_id, reply } => {
            let _ = reply.send(op_mesh_relays(conn, &mesh_id));
        }
        RelayCmd::RelayManifest {
            relay_id,
            since,
            page,
            reply,
        } => {
            let _ = reply.send(op_relay_manifest_page(
                conn,
                &relay_id,
                since,
                page.as_ref(),
                SNAPSHOT_PAGE_BYTES,
            ));
        }
        RelayCmd::AckRelay {
            relay_id,
            since,
            now,
            failed,
            reply,
        } => {
            let _ = reply.send(op_ack_relay_report(conn, &relay_id, since, now, &failed));
        }
        RelayCmd::AckedSince {
            relay_id,
            since,
            tag,
            reply,
        } => {
            let _ = reply.send(op_acked_since(conn, &relay_id, since, tag.as_deref()));
        }
        RelayCmd::NormalizeTimes {
            now,
            timings,
            reply,
        } => {
            let _ = reply.send(crate::relay_reconcile::op_normalize_relay_times(
                conn, now, timings,
            ));
        }
        RelayCmd::RaiseManifestRev {
            relay_id,
            since,
            reply,
        } => {
            let res = op_raise_manifest_rev(conn, &relay_id, since);
            if let Ok(Raise::Raised(rev)) = res {
                hub.notify(&relay_id, rev);
            }
            let _ = reply.send(res);
        }
    }
}

/// Tell long-polling relays about manifest revisions committed by an op.
pub(crate) fn notify_all(hub: &RelayHub, bumped: &[(String, u64)]) {
    for (relay_id, rev) in bumped {
        hub.notify(relay_id, *rev);
    }
}

/// A move in progress, as persisted in `mesh_relays.move_json` (the
/// reconciler owns its lifecycle).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedMove {
    pub step: Step,
    /// `hydrate` or `dwell`.
    pub phase: String,
    pub started: u64,
    pub target_rev: u64,
    pub prev: Vec<String>,
    pub cleaned: bool,
}

/// Most bytes in a relay's `region`.
const MAX_REGION_LEN: usize = 64;
/// Most bytes in a relay's `uri`.
const MAX_URI_LEN: usize = 255;
const RELAY_STATUSES: [&str; 3] = ["active", "draining", "offline"];

pub(crate) fn internal(e: impl std::fmt::Display) -> StoreError {
    StoreError::Internal(e.to_string())
}

fn mesh_exists(conn: &Connection, mesh_id: &str) -> Result<(), StoreError> {
    conn.query_row(
        "SELECT 1 FROM meshes WHERE id = ?1",
        params![mesh_id],
        |_| Ok(()),
    )
    .optional()
    .map_err(internal)?
    .ok_or_else(|| StoreError::NotFound(format!("mesh '{mesh_id}' not found")))
}

pub(crate) fn relay_exists(conn: &Connection, relay_id: &str) -> Result<bool, StoreError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM relays WHERE id = ?1",
            params![relay_id],
            |_| Ok(()),
        )
        .optional()
        .map_err(internal)?
        .is_some())
}

/// Revision tags kept per relay below its `applied_rev` (the newest
/// ones). A relay is never below its last acknowledged rev except after a
/// restart or a refused replay, when it asks from 0, so every tag from
/// `applied_rev` up is kept; this many more cover a relay whose ack is
/// still in flight. A pull from a pruned rev gets a full snapshot.
pub(crate) const REV_TAGS_KEPT: u64 = 64;
/// Most revision tags kept per relay, counted back from its newest rev,
/// whatever its `applied_rev`: a relay more than this many revs behind
/// (down, refusing every manifest, or just far behind a burst) gets one
/// full snapshot, then acknowledges normally.
pub(crate) const REV_TAGS_CAP: u64 = 4_096;

/// Draw the tag of `relay_id`'s new revision `rev` and prune old ones
/// (see [`REV_TAGS_KEPT`], [`REV_TAGS_CAP`]).
fn stamp_rev_tag(conn: &Connection, relay_id: &str, rev: i64) -> Result<(), StoreError> {
    conn.execute(
        "INSERT OR REPLACE INTO relay_rev_tags (relay_id, rev, tag) VALUES (?1, ?2, ?3)",
        params![relay_id, rev, random_hex(16)],
    )
    .map_err(internal)?;
    conn.execute(
        "DELETE FROM relay_rev_tags
         WHERE relay_id = ?1 AND rev <= ?2 - ?3
           AND (rev < (SELECT applied_rev FROM relays WHERE id = ?1) OR rev <= ?2 - ?4)",
        params![relay_id, rev, REV_TAGS_KEPT as i64, REV_TAGS_CAP as i64],
    )
    .map_err(internal)?;
    // A removal only matters to a delta from before it, and a delta is
    // only served from a tagged rev: removals at or below the oldest tag
    // can never be sent again (#456). (A full snapshot lists live entries.)
    conn.execute(
        "DELETE FROM relay_manifest
         WHERE relay_id = ?1 AND removed = 1
           AND rev <= (SELECT MIN(rev) FROM relay_rev_tags WHERE relay_id = ?1)",
        params![relay_id],
    )
    .map_err(internal)?;
    Ok(())
}

/// Bump `relay_id`'s manifest revision, draw its tag, and stamp the
/// `(relay, network)` entry with it. Returns the new revision.
fn manifest_stamp(
    conn: &Connection,
    relay_id: &str,
    network_id: &str,
    removed: bool,
) -> Result<u64, StoreError> {
    let rev: i64 = conn
        .query_row(
            "UPDATE relays SET manifest_rev = manifest_rev + 1 WHERE id = ?1 RETURNING manifest_rev",
            params![relay_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(|| StoreError::NotFound(format!("relay '{relay_id}' not found")))?;
    stamp_rev_tag(conn, relay_id, rev)?;
    conn.execute(
        "INSERT INTO relay_manifest (relay_id, network_id, rev, removed) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (relay_id, network_id) DO UPDATE SET rev = excluded.rev, removed = excluded.removed",
        params![relay_id, network_id, rev, i64::from(removed)],
    )
    .map_err(internal)?;
    Ok(rev as u64)
}

/// Add (or refresh) `network_id` in `relay_id`'s manifest. Returns the
/// relay's new manifest revision; notify the [`RelayHub`] after commit.
pub(crate) fn manifest_upsert(
    conn: &Connection,
    relay_id: &str,
    network_id: &str,
) -> Result<u64, StoreError> {
    manifest_stamp(conn, relay_id, network_id, false)
}

/// Remove `network_id` from `relay_id`'s manifest. Returns the relay's new
/// manifest revision; notify the [`RelayHub`] after commit.
pub(crate) fn manifest_remove(
    conn: &Connection,
    relay_id: &str,
    network_id: &str,
) -> Result<u64, StoreError> {
    manifest_stamp(conn, relay_id, network_id, true)
}

fn validate_relay_id(id: &str) -> Result<(), StoreError> {
    let ok = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(StoreError::BadRequest(
            "relay id must be 1-64 characters of a-z, 0-9 and '-'".into(),
        ))
    }
}

/// A UDP relay endpoint: `ip:port`, `[v6]:port` or `host:port`. TLS and
/// REALITY relays are not controller-managed.
fn validate_relay_uri(uri: &str) -> Result<(), StoreError> {
    let bad = |why: &str| Err(StoreError::BadRequest(format!("relay uri '{uri}': {why}")));
    if uri.is_empty() || uri.len() > MAX_URI_LEN {
        return bad("must be 1-255 bytes");
    }
    if uri.contains("://") {
        return bad("only UDP relays (host:port) are supported");
    }
    if uri
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return bad("must not contain whitespace");
    }
    let Some((host, port)) = uri.rsplit_once(':') else {
        return bad("expected host:port");
    };
    if host.is_empty() || !matches!(port.parse::<u16>(), Ok(p) if p != 0) {
        return bad("expected host:port with a port in 1-65535");
    }
    Ok(())
}

fn validate_region(region: &str) -> Result<(), StoreError> {
    if region.trim().is_empty() || region.len() > MAX_REGION_LEN {
        return Err(StoreError::BadRequest(format!(
            "relay region must be 1-{MAX_REGION_LEN} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn op_add_relay(
    conn: &Connection,
    req: CreateRelayRequest,
) -> Result<CreateRelayResponse, StoreError> {
    validate_relay_id(&req.id)?;
    validate_relay_uri(&req.uri)?;
    validate_region(&req.region)?;
    // Any weight is valid: 0 keeps the relay's current slots but gives it no new
    // ones (not a drain; a pin may still name it).
    if relay_exists(conn, &req.id)? {
        return Err(StoreError::Conflict(format!(
            "relay '{}' already exists",
            req.id
        )));
    }
    // A bearer secret: only its hash is stored.
    let token = random_hex(32);
    let token_hash = token_hash(&token);
    conn.execute(
        "INSERT INTO relays (id, uri, region, asn, weight, status, token_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7)",
        params![
            req.id,
            req.uri,
            req.region.trim(),
            i64::from(req.asn),
            i64::from(req.weight),
            token_hash,
            now_unix() as i64,
        ],
    )
    .map_err(|e| StoreError::Internal(format!("insert relay: {e}")))?;
    Ok(CreateRelayResponse { id: req.id, token })
}

pub(crate) fn op_update_relay(
    conn: &Connection,
    id: &str,
    req: UpdateRelayRequest,
) -> Result<(), StoreError> {
    if let Some(ref s) = req.status {
        if !RELAY_STATUSES.contains(&s.as_str()) {
            return Err(StoreError::BadRequest(format!(
                "relay status must be one of {}",
                RELAY_STATUSES.join(", ")
            )));
        }
    }
    if let Some(ref r) = req.region {
        validate_region(r)?;
    }
    let n = conn
        .execute(
            "UPDATE relays SET status = COALESCE(?2, status), weight = COALESCE(?3, weight),
                 region = COALESCE(?4, region), asn = COALESCE(?5, asn)
             WHERE id = ?1",
            params![
                id,
                req.status,
                req.weight.map(i64::from),
                req.region.as_deref().map(str::trim),
                req.asn.map(i64::from),
            ],
        )
        .map_err(internal)?;
    if n == 0 {
        return Err(StoreError::NotFound(format!("relay '{id}' not found")));
    }
    Ok(())
}

/// The stored form of a relay bearer token: BLAKE3, lowercase hex.
fn token_hash(token: &str) -> String {
    hex_encode(blake3::hash(token.trim().as_bytes()).as_bytes())
}

/// The relay whose token hashes to `token_hash`: one indexed lookup. (The
/// hash of a random 256-bit token leaks nothing about it through timing.)
fn op_relay_by_token_hash(
    conn: &Connection,
    token_hash: &str,
) -> Result<Option<String>, StoreError> {
    conn.query_row(
        "SELECT id FROM relays WHERE token_hash = ?1",
        params![token_hash],
        |r| r.get(0),
    )
    .optional()
    .map_err(internal)
}

#[cfg(test)]
fn op_relay_by_token(conn: &Connection, token: &str) -> Result<Option<String>, StoreError> {
    op_relay_by_token_hash(conn, &token_hash(token))
}

/// A mesh's stored CA keys. Stored data that does not parse is an internal
/// error, not "no keys".
fn parse_ca_pubkeys(ca_json: &str) -> Result<Vec<[u8; 32]>, StoreError> {
    let strs: Vec<String> = serde_json::from_str(ca_json)
        .map_err(|e| StoreError::Internal(format!("stored ca_pubkeys are corrupt: {e}")))?;
    strs.iter()
        .map(|s| {
            decode_hex_32(s)
                .map_err(|e| StoreError::Internal(format!("stored ca_pubkey is corrupt: {e}")))
        })
        .collect()
}

fn chain_refused(id: &[u8; 16], e: ChainError) -> StoreError {
    StoreError::BadRequest(match e {
        ChainError::GenesisMismatch if is_self_certifying(id) => {
            "network id looks derived but does not match the CA key; use `yip-ca network-id`".into()
        }
        e => format!("root set refused: {e}"),
    })
}

/// Append a root set to `mesh_id`'s chain. Returns the new effective root
/// set's version and the `(relay, manifest_rev)` pairs bumped.
pub(crate) fn op_put_mesh_roots(
    conn: &Connection,
    mesh_id: &str,
    req: PutMeshRootsRequest,
) -> Result<(u64, Vec<(String, u64)>), StoreError> {
    let id: [u8; 16] = decode_hex(&req.network_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| StoreError::BadRequest("network_id must be 32 hex characters".into()))?;
    let net = hex_encode(&id);
    let rs_bytes = decode_hex(&req.roots_hex)
        .map_err(|e| StoreError::BadRequest(format!("roots_hex: {e}")))?;
    let rs = RootSet::decode(&rs_bytes)
        .ok_or_else(|| StoreError::BadRequest("roots_hex is not an encoded root set".into()))?;
    if req.obf_psks_hex.len() > 2 {
        return Err(StoreError::BadRequest(
            "at most 2 obf_psks_hex entries are allowed per network".into(),
        ));
    }
    let mut obf_psks_norm: Vec<String> = Vec::with_capacity(req.obf_psks_hex.len());
    for (i, hex) in req.obf_psks_hex.iter().enumerate() {
        let psk = decode_hex_32(hex.trim()).map_err(|e| {
            StoreError::BadRequest(format!("obf_psks_hex[{i}] must be 64 hex characters: {e}"))
        })?;
        let norm = hex_encode(&psk);
        if obf_psks_norm.contains(&norm) {
            return Err(StoreError::BadRequest(format!(
                "obf_psks_hex[{i}] duplicates an earlier key"
            )));
        }
        obf_psks_norm.push(norm);
    }
    let obf_psks_json = serde_json::to_string(&obf_psks_norm).map_err(internal)?;

    let tx = conn.unchecked_transaction().map_err(internal)?;
    let ca_json: String = tx
        .query_row(
            "SELECT ca_pubkeys_json FROM meshes WHERE id = ?1",
            params![mesh_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(|| StoreError::NotFound(format!("mesh '{mesh_id}' not found")))?;
    let ca_pks = parse_ca_pubkeys(&ca_json)?;
    if ca_pks.is_empty() {
        return Err(StoreError::BadRequest(
            "mesh has no configured ca_pubkeys; relays serve only meshes with a CA".into(),
        ));
    }

    let existing: Option<(String, String, String)> = tx
        .query_row(
            "SELECT network_id, chain_json, obf_psks_json FROM mesh_roots WHERE mesh_id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(internal)?;
    let mut stored_obf_json: Option<String> = None;
    let mut chain_hex: Vec<String> = match existing {
        Some((stored, _, _)) if stored != net => {
            return Err(StoreError::BadRequest(format!(
                "mesh is network {stored}; root sets for network {net} cannot be added to it"
            )));
        }
        Some((_, chain_json, obf_json)) => {
            stored_obf_json = Some(obf_json);
            serde_json::from_str(&chain_json).map_err(internal)?
        }
        None => {
            let taken: Option<String> = tx
                .query_row(
                    "SELECT mesh_id FROM mesh_roots WHERE network_id = ?1",
                    params![net],
                    |r| r.get(0),
                )
                .optional()
                .map_err(internal)?;
            if let Some(other) = taken {
                return Err(StoreError::Conflict(format!(
                    "network {net} already belongs to mesh {other}"
                )));
            }
            Vec::new()
        }
    };
    let incoming_hex = hex_encode(&rs_bytes);
    let psk_only_update = chain_hex.last().is_some_and(|h| *h == incoming_hex)
        && stored_obf_json.as_deref() != Some(obf_psks_json.as_str());
    let version = if psk_only_update {
        // Re-uploading the already-verified current root set with updated
        // obfuscation keys skips chain verification so PSK rotation still
        // works after a CA rotation (when `ca_pks` already holds the new CA
        // rather than the previous CA that signed `chain_hex.last()`).
        rs.version
    } else {
        // The mesh's CA keys are those of its current root set (after the first
        // upload), so this is also the chain rule: signed by the current keys.
        if !rs.verify_rootset(&ca_pks) {
            return Err(StoreError::BadRequest(
                "root set is not signed by any of the mesh's ca_pubkeys".into(),
            ));
        }
        if chain_hex.len() >= MAX_ROOT_CHAIN {
            return Err(StoreError::BadRequest(format!(
                "the root set chain already has {MAX_ROOT_CHAIN} links, the most allowed; \
                 start a new network to rotate further"
            )));
        }
        let mut chain: Vec<RootSet> = chain_hex
            .iter()
            .map(|h| {
                decode_hex(h)
                    .ok()
                    .and_then(|b| RootSet::decode(&b))
                    .ok_or_else(|| StoreError::Internal("stored root set chain is corrupt".into()))
            })
            .collect::<Result<_, _>>()?;
        if let Some(last) = chain.last() {
            if rs.version <= last.version {
                return Err(StoreError::BadRequest(format!(
                    "root set version {} is not higher than the current version {}",
                    rs.version, last.version
                )));
            }
        }
        let version = rs.version;
        let new_cas: Vec<String> = rs.roots.iter().map(|(k, _)| hex_encode(k)).collect();
        chain.push(rs);
        verify_root_chain(&id, &chain).map_err(|e| chain_refused(&id, e))?;
        chain_hex.push(incoming_hex);
        // A rotation replaces the mesh's CA keys: certs from the new CA upload,
        // and the next root set must be signed by it. (CA key changes produce
        // no node-visible delta; nodes get CA keys at enrolment.)
        tx.execute(
            "UPDATE meshes SET ca_pubkeys_json = ?2 WHERE id = ?1",
            params![mesh_id, serde_json::to_string(&new_cas).map_err(internal)?],
        )
        .map_err(internal)?;
        version
    };
    let chain_json = serde_json::to_string(&chain_hex).map_err(internal)?;
    // Every relay serving the network ships this chain in its snapshot
    // pages: one network must fit a page with room to spare (#453).
    if chain_json.len() > MAX_NETWORK_CHAIN_BYTES {
        return Err(StoreError::BadRequest(format!(
            "the root set chain would be {} bytes, more than the {MAX_NETWORK_CHAIN_BYTES} allowed; \
             use fewer roots per set, or start a new network",
            chain_json.len()
        )));
    }

    tx.execute(
        "INSERT INTO mesh_roots (mesh_id, network_id, chain_json, obf_psks_json, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (mesh_id) DO UPDATE SET chain_json = excluded.chain_json, obf_psks_json = excluded.obf_psks_json, updated_at = excluded.updated_at",
        params![
            mesh_id,
            net,
            chain_json,
            obf_psks_json,
            now_unix() as i64,
        ],
    )
    .map_err(internal)?;
    tx.execute(
        "INSERT OR IGNORE INTO mesh_relays (mesh_id) VALUES (?1)",
        params![mesh_id],
    )
    .map_err(internal)?;

    // Every relay serving the network applies the new chain: both slots,
    // the target of a move in progress, and any relay still holding it
    // (e.g. the one being moved off during the dwell).
    let mut serving: BTreeSet<String> = BTreeSet::new();
    let mut moving: Option<PersistedMove> = None;
    let slots: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT relays_json, move_json FROM mesh_relays WHERE mesh_id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?;
    if let Some((relays_json, move_json)) = slots {
        serving.extend(serde_json::from_str::<Vec<String>>(&relays_json).unwrap_or_default());
        if let Some(mv) = move_json.and_then(|j| serde_json::from_str::<PersistedMove>(&j).ok()) {
            match &mv.step {
                Step::AddSlot { to } | Step::ReplaceSlot { to, .. } => {
                    serving.insert(to.clone());
                }
                Step::RemoveSlot { .. } => {}
            }
            moving = Some(mv);
        }
    }
    {
        let mut stmt = tx
            .prepare("SELECT relay_id FROM relay_manifest WHERE network_id = ?1 AND removed = 0")
            .map_err(internal)?;
        let rows = stmt
            .query_map(params![net], |r| r.get::<_, String>(0))
            .map_err(internal)?;
        for r in rows {
            serving.insert(r.map_err(internal)?);
        }
    }
    let mut bumped = Vec::new();
    for relay_id in serving {
        if relay_exists(&tx, &relay_id)? {
            let rev = manifest_upsert(&tx, &relay_id, &net)?;
            bumped.push((relay_id, rev));
        }
    }
    // A hydrating target must apply the new chain too before the move
    // publishes it (#456): its refusal of the rotation is then a failed
    // hydrate, not a failure found after the switch.
    if let Some(mut mv) = moving.filter(|mv| mv.phase == "hydrate") {
        let target = match &mv.step {
            Step::AddSlot { to } | Step::ReplaceSlot { to, .. } => Some(to.clone()),
            Step::RemoveSlot { .. } => None,
        };
        if let Some((_, rev)) = bumped.iter().find(|(id, _)| Some(id) == target.as_ref()) {
            mv.target_rev = *rev;
            tx.execute(
                "UPDATE mesh_relays SET move_json = ?2 WHERE mesh_id = ?1",
                params![mesh_id, serde_json::to_string(&mv).map_err(internal)?],
            )
            .map_err(internal)?;
        }
    }
    tx.commit().map_err(internal)?;
    Ok((version, bumped))
}

pub(crate) fn op_pin_mesh_relays(
    conn: &Connection,
    mesh_id: &str,
    req: PinMeshRelaysRequest,
) -> Result<(), StoreError> {
    mesh_exists(conn, mesh_id)?;
    let pin_json = match req.relays {
        None => None,
        Some(ids) => {
            if !(1..=2).contains(&ids.len()) {
                return Err(StoreError::BadRequest(
                    "a pin lists 1 or 2 relay ids".into(),
                ));
            }
            if ids.len() == 2 && ids[0] == ids[1] {
                return Err(StoreError::BadRequest("pinned relays must differ".into()));
            }
            for id in &ids {
                if !relay_exists(conn, id)? {
                    return Err(StoreError::BadRequest(format!("unknown relay '{id}'")));
                }
            }
            Some(serde_json::to_string(&ids).map_err(internal)?)
        }
    };
    conn.execute(
        "INSERT INTO mesh_relays (mesh_id, pin_json) VALUES (?1, ?2)
         ON CONFLICT (mesh_id) DO UPDATE SET pin_json = excluded.pin_json",
        params![mesh_id, pin_json],
    )
    .map_err(internal)?;
    Ok(())
}

fn move_view(mv: PersistedMove) -> MoveView {
    let (kind, from, to) = match mv.step {
        Step::AddSlot { to } => ("add_slot", None, Some(to)),
        Step::ReplaceSlot { from, to } => ("replace_slot", Some(from), Some(to)),
        Step::RemoveSlot { from } => ("remove_slot", Some(from), None),
    };
    MoveView {
        kind: kind.into(),
        from,
        to,
        phase: mv.phase,
    }
}

pub(crate) fn op_mesh_relays(
    conn: &Connection,
    mesh_id: &str,
) -> Result<MeshRelaysResponse, StoreError> {
    mesh_exists(conn, mesh_id)?;
    type Row = (String, Option<String>, Option<String>, Option<String>);
    let row: Option<Row> = conn
        .query_row(
            "SELECT relays_json, pin_json, move_json, note FROM mesh_relays WHERE mesh_id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(internal)?;
    let Some((relays_json, pin_json, move_json, note)) = row else {
        return Ok(MeshRelaysResponse {
            relays: Vec::new(),
            pinned: false,
            moving: None,
            note: None,
        });
    };
    Ok(MeshRelaysResponse {
        relays: serde_json::from_str(&relays_json).map_err(internal)?,
        pinned: pin_json.is_some(),
        moving: move_json
            .and_then(|j| serde_json::from_str::<PersistedMove>(&j).ok())
            .map(move_view),
        // Written by the reconciler: why no move could start.
        note,
    })
}

/// The tag this controller drew for `relay_id`'s rev `rev`, if it still
/// has it. Read only: never draws one.
fn issued_tag(conn: &Connection, relay_id: &str, rev: u64) -> Result<Option<String>, StoreError> {
    conn.prepare_cached("SELECT tag FROM relay_rev_tags WHERE relay_id = ?1 AND rev = ?2")
        .map_err(internal)?
        .query_row(params![relay_id, rev.min(i64::MAX as u64) as i64], |r| {
            r.get(0)
        })
        .optional()
        .map_err(internal)
}

/// A request for the next page of a full snapshot (#453): the last
/// network id the relay got, and the rev and tag of the snapshot's first
/// page, which bind every page to that one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPage {
    pub after: String,
    pub rev: u64,
    pub tag: String,
}

/// The tag of `relay_id`'s rev `rev` (empty at rev 0). A rev issued
/// before tags existed (or whose tag is gone) gets one now, so its relay
/// can acknowledge it from its next pull.
fn rev_tag(conn: &Connection, relay_id: &str, rev: u64) -> Result<String, StoreError> {
    if rev == 0 {
        return Ok(String::new());
    }
    let rev = rev.min(i64::MAX as u64) as i64;
    // Read first: every pull serves a manifest, and almost always the tag
    // is there, so that is a read, not a write.
    let existing: Option<String> = conn
        .prepare_cached("SELECT tag FROM relay_rev_tags WHERE relay_id = ?1 AND rev = ?2")
        .map_err(internal)?
        .query_row(params![relay_id, rev], |r| r.get(0))
        .optional()
        .map_err(internal)?;
    if let Some(tag) = existing {
        return Ok(tag);
    }
    let tag = random_hex(16);
    conn.execute(
        "INSERT INTO relay_rev_tags (relay_id, rev, tag) VALUES (?1, ?2, ?3)",
        params![relay_id, rev, tag],
    )
    .map_err(internal)?;
    Ok(tag)
}

/// The rev a relay's pull from `since` with `tag` acknowledges: `since`
/// when `0 < since <= manifest_rev` and `tag` is the one drawn when this
/// controller issued `since` for this relay; otherwise 0, and the pull is
/// answered as `since=0` (a full snapshot, nothing acknowledged). A
/// relay's rev from a timeline this database has lost (it was restored
/// from a backup) never matches, even once its `manifest_rev` has caught
/// up; nor does a pruned rev, or a pull without a tag.
pub(crate) fn op_acked_since(
    conn: &Connection,
    relay_id: &str,
    since: u64,
    tag: Option<&str>,
) -> Result<u64, StoreError> {
    let manifest_rev: i64 = conn
        .query_row(
            "SELECT manifest_rev FROM relays WHERE id = ?1",
            params![relay_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(|| StoreError::NotFound(format!("relay '{relay_id}' not found")))?;
    let Some(tag) = tag else { return Ok(0) };
    if since == 0 || since > manifest_rev as u64 {
        return Ok(0);
    }
    let issued: Option<String> = conn
        .query_row(
            "SELECT tag FROM relay_rev_tags WHERE relay_id = ?1 AND rev = ?2",
            params![relay_id, since as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?;
    Ok(if issued.as_deref() == Some(tag) {
        since
    } else {
        0
    })
}

/// Highest rev a relay's `since` can raise its manifest rev to
/// ([`op_raise_manifest_rev`]): far above any rev a controller issues,
/// far below `i64::MAX`, so the rev keeps room to grow.
pub(crate) const MAX_RAISED_REV: u64 = 1 << 53;
/// Furthest a raise may move a relay's rev past its current one: a backup
/// is never that far behind, so one bogus `since` (a corrupt `.ctrl-rev`)
/// cannot use up the room [`MAX_RAISED_REV`] leaves for later raises.
pub(crate) const MAX_RAISE_STEP: u64 = 1 << 32;

/// What [`op_raise_manifest_rev`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raise {
    /// The relay is not ahead of this controller.
    NotAhead,
    /// Raised to this rev.
    Raised(u64),
    /// Ahead by more than [`MAX_RAISE_STEP`] (or past [`MAX_RAISED_REV`]):
    /// not raised; the controller's rev is this.
    TooFar(u64),
}

/// A relay asking `since > manifest_rev` is ahead of this controller: it
/// applied revs on a timeline this database lost (a restore from a
/// backup). Raise its `manifest_rev` to `since` and draw a fresh tag for
/// it, so the pull is answered with a full snapshot at the relay's own rev
/// (which it accepts: not older than what it applied), and later changes
/// follow from `since + 1`. Returns `Some(since)` if it raised.
///
/// No downgrade: the raise only moves the rev up, in the same database
/// that serves every later rev, so a snapshot signed at the raised rev is
/// this controller's state at that rev, and every change after it has a
/// higher rev. Nothing above [`MAX_RAISED_REV`], nor more than
/// [`MAX_RAISE_STEP`] past the current rev, is taken.
pub(crate) fn op_raise_manifest_rev(
    conn: &Connection,
    relay_id: &str,
    since: u64,
) -> Result<Raise, StoreError> {
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let manifest_rev: i64 = tx
        .query_row(
            "SELECT manifest_rev FROM relays WHERE id = ?1",
            params![relay_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(|| StoreError::NotFound(format!("relay '{relay_id}' not found")))?;
    let current = manifest_rev.max(0) as u64;
    if since <= current {
        return Ok(Raise::NotAhead);
    }
    if since > MAX_RAISED_REV || since - current > MAX_RAISE_STEP {
        return Ok(Raise::TooFar(current));
    }
    tx.execute(
        "UPDATE relays SET manifest_rev = ?2 WHERE id = ?1",
        params![relay_id, since as i64],
    )
    .map_err(internal)?;
    stamp_rev_tag(&tx, relay_id, since as i64)?;
    tx.commit().map_err(internal)?;
    Ok(Raise::Raised(since))
}

/// [`op_relay_manifest_page`]: the first page, with the production page
/// size.
#[cfg(test)]
pub(crate) fn op_relay_manifest(
    conn: &Connection,
    relay_id: &str,
    since: u64,
) -> Result<RelayManifest, StoreError> {
    op_relay_manifest_page(conn, relay_id, since, None, SNAPSHOT_PAGE_BYTES)
}

/// A relay's roots manifest after `since`: the changes after it, or a
/// full snapshot for `since == 0` or a `since` this controller is behind.
///
/// A full snapshot comes in pages (#453), in network id order: each lists
/// the live networks after `after` until their chains would pass
/// `page_bytes` (always at least one), with `more` set when some are left;
/// the relay asks for the next page with the last id it got. A delta whose
/// chains would pass `page_bytes` is answered as the first page of a full
/// snapshot instead, so no answer is ever larger than about one page.
pub(crate) fn op_relay_manifest_page(
    conn: &Connection,
    relay_id: &str,
    since: u64,
    page: Option<&SnapshotPage>,
    page_bytes: usize,
) -> Result<RelayManifest, StoreError> {
    let rev: i64 = conn
        .query_row(
            "SELECT manifest_rev FROM relays WHERE id = ?1",
            params![relay_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(|| StoreError::NotFound(format!("relay '{relay_id}' not found")))?;
    let rev = rev as u64;
    let tag = rev_tag(conn, relay_id, rev)?;
    // A relay claiming a revision this controller never issued (e.g. after
    // a database restore) is resynchronised from scratch.
    // A delta is served only on a base whose tag this controller still
    // has (read, never drawn here): a base pruned meanwhile (a long hold,
    // a big raise) gets a full snapshot instead.
    let delta_base = if since != 0 && since <= rev {
        issued_tag(conn, relay_id, since)?
    } else {
        None
    };
    if let Some(base_tag) = delta_base {
        let mut stmt = conn
            .prepare(
                "SELECT m.network_id, m.removed, r.chain_json, r.obf_psks_json
                 FROM relay_manifest m LEFT JOIN mesh_roots r ON r.network_id = m.network_id
                 WHERE m.relay_id = ?1 AND m.rev > ?2
                 ORDER BY m.network_id",
            )
            .map_err(internal)?;
        let rows = stmt
            .query_map(params![relay_id, since as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(internal)?;
        let mut upserts = Vec::new();
        let mut removals = Vec::new();
        let mut bytes = 0usize;
        let mut too_big = false;
        for row in rows {
            let (network_id, removed, chain_json, obf_json) = row.map_err(internal)?;
            let obf_bytes = obf_json
                .as_deref()
                .filter(|s| *s != "[]")
                .map_or(0, str::len);
            bytes = bytes
                .saturating_add(network_id.len())
                .saturating_add(chain_json.as_ref().map_or(0, String::len))
                .saturating_add(obf_bytes);
            if bytes > page_bytes {
                too_big = true;
                break;
            }
            match (removed, chain_json) {
                (false, Some(chain_json)) => upserts.push(RootsEntry {
                    network_id,
                    chain_hex: serde_json::from_str(&chain_json).map_err(internal)?,
                    obf_psks_hex: match obf_json {
                        Some(j) => serde_json::from_str(&j).map_err(internal)?,
                        None => Vec::new(),
                    },
                }),
                // Removed, or its mesh's roots are gone.
                _ => removals.push(network_id),
            }
        }
        if !too_big {
            // A delta names the state it is built on: `since` and its tag
            // (the pull was acknowledged with it), so a relay applies it
            // only there.
            return Ok(RelayManifest {
                relay_id: relay_id.to_string(),
                rev,
                rev_tag: tag,
                base_rev: since,
                base_tag,
                full_snapshot: false,
                page_after: String::new(),
                more: false,
                upserts,
                removals,
            });
        }
    }
    // A continuation page must belong to a snapshot this controller
    // served: its first page's rev and tag, which it signs as this page's
    // base, so a relay never mixes pages of two snapshots.
    let page = if since == 0 { page } else { None };
    let (after, base_rev, base_tag) = match page {
        Some(p) => {
            let issued = p.rev <= rev
                && issued_tag(conn, relay_id, p.rev)?.as_deref() == Some(p.tag.as_str());
            if !issued {
                return Err(StoreError::Conflict(
                    "the snapshot being paged is no longer served; start it over".into(),
                ));
            }
            (p.after.as_str(), p.rev, p.tag.clone())
        }
        None => ("", 0, String::new()),
    };
    let mut stmt = conn
        .prepare(
            "SELECT m.network_id, r.chain_json, r.obf_psks_json
             FROM relay_manifest m JOIN mesh_roots r ON r.network_id = m.network_id
             WHERE m.relay_id = ?1 AND m.removed = 0 AND m.network_id > ?2
             ORDER BY m.network_id",
        )
        .map_err(internal)?;
    let rows = stmt
        .query_map(params![relay_id, after], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(internal)?;
    let mut upserts = Vec::new();
    let mut bytes = 0usize;
    let mut more = false;
    for row in rows {
        let (network_id, chain_json, obf_json) = row.map_err(internal)?;
        let obf_bytes = if obf_json == "[]" { 0 } else { obf_json.len() };
        bytes = bytes
            .saturating_add(network_id.len())
            .saturating_add(chain_json.len())
            .saturating_add(obf_bytes);
        if bytes > page_bytes && !upserts.is_empty() {
            more = true;
            break;
        }
        upserts.push(RootsEntry {
            network_id,
            chain_hex: serde_json::from_str(&chain_json).map_err(internal)?,
            obf_psks_hex: serde_json::from_str(&obf_json).map_err(internal)?,
        });
    }
    Ok(RelayManifest {
        relay_id: relay_id.to_string(),
        rev,
        rev_tag: tag,
        base_rev,
        base_tag,
        full_snapshot: true,
        page_after: after.to_string(),
        more,
        upserts,
        removals: Vec::new(),
    })
}

/// The networks a relay reported, on one pull, as refused or not loaded
/// as of the rev it acknowledges (#386). Ids are already validated (32
/// lowercase hex) and capped by the HTTP layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FailureReport {
    pub ids: Vec<String>,
    /// The relay (or the cap) left ids out: record these, clear nothing.
    pub truncated: bool,
}

/// Book-keeping of truncated failure reports (#456). A relay with more
/// failures than fit one report sends them in windows, in id order, each
/// after the last id of the one before, starting over from the first id
/// after the last (its windows never wrap). A window whose first id is not
/// past the previous window's last starts a new cycle: rows not reported
/// during the cycle that just ended are dropped, if that cycle began at
/// the first id (the relay then reported every failure it has), so a
/// relay's stale failures do not keep it out of meshes while its reports
/// stay truncated. Called before the window's ids are recorded as seen.
fn truncated_report_cycle(
    tx: &Connection,
    relay_id: &str,
    ids: &[String],
) -> Result<(), StoreError> {
    let Some(first) = ids.first() else {
        return Ok(());
    };
    let (cursor, full): (Option<String>, bool) = tx
        .query_row(
            "SELECT report_cursor, report_cycle_full FROM relays WHERE id = ?1",
            params![relay_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(internal)?;
    let mut full = full;
    // A relay that restarts mid-cycle starts its windows over from the
    // first id (its cursor is in memory only), which reads here as a new
    // cycle. If the cycle that "ended" began at the first id, rows not yet
    // reported again are dropped although the relay may still fail them;
    // its next windows add them back within one cycle. Meanwhile the relay
    // stays truncated, so none of its acks counts as serving and it gets no
    // new slots: the gap only lets a stale slot be kept a little longer,
    // never a failing network be counted as served.
    if cursor.is_some_and(|c| first.as_str() <= c.as_str()) {
        if full {
            tx.execute(
                "DELETE FROM relay_failures WHERE relay_id = ?1 AND seen = 0",
                params![relay_id],
            )
            .map_err(internal)?;
        }
        tx.execute(
            "UPDATE relay_failures SET seen = 0 WHERE relay_id = ?1",
            params![relay_id],
        )
        .map_err(internal)?;
        full = true;
    }
    tx.execute(
        "UPDATE relays SET report_cursor = ?2, report_cycle_full = ?3 WHERE id = ?1",
        params![relay_id, ids.last(), full],
    )
    .map_err(internal)?;
    Ok(())
}

/// A pull that reported no failures.
#[cfg(test)]
pub(crate) fn op_ack_relay(
    conn: &Connection,
    relay_id: &str,
    since: u64,
    now: u64,
) -> Result<(), StoreError> {
    op_ack_relay_report(conn, relay_id, since, now, &FailureReport::default())
}

/// Record a relay's pull at `now` acknowledging `since`, and with it the
/// networks it failed as of `since`, in one transaction, so its applied
/// rev never advances without its failures.
///
/// Failures are recorded only for an acknowledgement of a rev this
/// controller issued (`0 < since <= manifest_rev`): a `since=0` pull (a
/// restarted relay) has applied nothing yet. Then the report replaces the
/// relay's recorded failures (a truncated one only adds): a network no
/// longer reported has been applied. Only networks live in the relay's
/// manifest are recorded, each with `rev = since`. The relay's
/// `report_truncated` flag is set to whether the report was truncated:
/// while set, the reconciler trusts none of its acks.
///
/// The pull counts as fresh (`last_seen = now`, an expired unhealthy hold
/// ends, `applied_rev` rises) only for such an acknowledgement, or for
/// `since=0` while `manifest_rev == 0` (nothing issued yet): a relay asking
/// from 0 again and again, refusing every manifest, goes stale.
pub(crate) fn op_ack_relay_report(
    conn: &Connection,
    relay_id: &str,
    since: u64,
    now: u64,
    failed: &FailureReport,
) -> Result<(), StoreError> {
    let since = since.min(i64::MAX as u64) as i64;
    let now = now.min(i64::MAX as u64) as i64;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let manifest_rev: Option<i64> = tx
        .query_row(
            "SELECT manifest_rev FROM relays WHERE id = ?1",
            params![relay_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?;
    if manifest_rev.is_some_and(|rev| since > 0 && since <= rev) {
        tx.execute(
            "UPDATE relays SET report_truncated = ?2 WHERE id = ?1",
            params![relay_id, failed.truncated],
        )
        .map_err(internal)?;
        if failed.truncated {
            truncated_report_cycle(&tx, relay_id, &failed.ids)?;
        } else {
            tx.execute(
                "DELETE FROM relay_failures WHERE relay_id = ?1",
                params![relay_id],
            )
            .map_err(internal)?;
            tx.execute(
                "UPDATE relays SET report_cursor = NULL, report_cycle_full = 0 WHERE id = ?1",
                params![relay_id],
            )
            .map_err(internal)?;
        }
        for network_id in &failed.ids {
            tx.execute(
                "INSERT OR REPLACE INTO relay_failures (relay_id, network_id, rev, seen)
                 SELECT relay_id, network_id, ?3, 1 FROM relay_manifest
                 WHERE relay_id = ?1 AND network_id = ?2 AND removed = 0",
                params![relay_id, network_id, since],
            )
            .map_err(internal)?;
        }
    }
    let Some(manifest_rev) = manifest_rev else {
        return Err(StoreError::NotFound(format!(
            "relay '{relay_id}' not found"
        )));
    };
    // Fresh only when the pull acknowledges a rev this controller issued,
    // or asks from 0 with nothing issued yet (#457): a relay that refuses
    // every manifest and asks from 0 again and again proves nothing.
    let fresh = (since > 0 && since <= manifest_rev) || (since == 0 && manifest_rev == 0);
    if fresh {
        tx.execute(
            "UPDATE relays SET applied_rev = MAX(applied_rev, ?2),
                 last_seen = ?3,
                 unhealthy_until = CASE WHEN ?3 >= unhealthy_until THEN 0 ELSE unhealthy_until END
             WHERE id = ?1",
            params![relay_id, since, now],
        )
        .map_err(internal)?;
    }
    tx.commit().map_err(internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{init_schema, op_upload_cert, SCHEMA_VERSION};
    use ed25519_dalek::{Signer, SigningKey};
    use std::net::SocketAddr;
    use yip_membership::cert::{cert_signing_body, rootset_signing_body, Cert};
    use yip_membership::network_id::network_id_from_ca;

    const MESH: &str = "00112233445566778899aabbccddeeff";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn pk(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    /// A root set at `version` listing `keys`, signed by `signer`, as hex.
    fn rootset(signer: &SigningKey, version: u64, keys: &[[u8; 32]]) -> String {
        let addr: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: keys.iter().map(|k| (*k, addr)).collect(),
            version,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = signer.sign(&rootset_signing_body(&rs)).to_bytes();
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        hex_encode(&buf)
    }

    /// An in-memory store with mesh `id` trusting `cas`.
    fn mem_with_mesh(id: &str, cas: &[[u8; 32]]) -> Connection {
        let c = Connection::open_in_memory().unwrap();
        init_schema(&c).unwrap();
        add_mesh(&c, id, cas);
        c
    }

    fn add_mesh(c: &Connection, id: &str, cas: &[[u8; 32]]) {
        let cas: Vec<String> = cas.iter().map(|k| hex_encode(k)).collect();
        c.execute(
            "INSERT INTO meshes (id, name, ca_pubkeys_json, created_at) VALUES (?1, 'm', ?2, 0)",
            params![id, serde_json::to_string(&cas).unwrap()],
        )
        .unwrap();
    }

    fn relay(c: &Connection, id: &str) -> String {
        op_add_relay(
            c,
            CreateRelayRequest {
                id: id.into(),
                uri: "192.0.2.9:4000".into(),
                region: "eu".into(),
                asn: 64500,
                weight: 1,
            },
        )
        .unwrap()
        .token
    }

    fn manifest_rev(c: &Connection, id: &str) -> u64 {
        c.query_row(
            "SELECT manifest_rev FROM relays WHERE id = ?1",
            params![id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as u64
    }

    fn roots(net: &[u8; 16], roots_hex: String) -> PutMeshRootsRequest {
        PutMeshRootsRequest {
            network_id: hex_encode(net),
            roots_hex,
            obf_psks_hex: Vec::new(),
        }
    }

    fn bad_request(r: Result<impl std::fmt::Debug, StoreError>) -> String {
        match r {
            Err(StoreError::BadRequest(m)) => m,
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn a_v1_database_upgrades_to_v2() {
        let dir = std::env::temp_dir().join(format!("yip-ctrl-v1-upgrade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ctrl.db");
        {
            // A v1 database: v1 tables only.
            let c = Connection::open(&db).unwrap();
            c.execute_batch(
                "CREATE TABLE meshes (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, ipv4_cidr TEXT, ipv6_cidr TEXT,
                    ca_addr TEXT, ca_pubkeys_json TEXT NOT NULL DEFAULT '[]',
                    allow_all INTEGER NOT NULL DEFAULT 1, revision INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL);
                 INSERT INTO meshes (id, name, created_at) VALUES ('old', 'old', 0);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let c = Connection::open(&db).unwrap();
        init_schema(&c).unwrap();
        let v: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 2);
        assert_eq!(SCHEMA_VERSION, 2);
        let idx: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'mesh_roots_network'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx, 1, "network ids are unique across meshes");
        for t in [
            "relays",
            "mesh_roots",
            "mesh_relays",
            "relay_manifest",
            "relay_rev_tags",
        ] {
            let n: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "table {t}");
        }
        let kept: String = c
            .query_row("SELECT name FROM meshes WHERE id = 'old'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, "old");
        drop(c);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_v2_database_from_before_the_report_columns_gets_them() {
        // #456 added columns to v2 tables a development database may
        // already have without them.
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE relays (id TEXT PRIMARY KEY, uri TEXT NOT NULL, region TEXT NOT NULL,
                 asn INTEGER NOT NULL, weight INTEGER NOT NULL DEFAULT 1,
                 status TEXT NOT NULL DEFAULT 'active', token_hash TEXT NOT NULL,
                 manifest_rev INTEGER NOT NULL DEFAULT 0, applied_rev INTEGER NOT NULL DEFAULT 0,
                 last_seen INTEGER NOT NULL DEFAULT 0, unhealthy_until INTEGER NOT NULL DEFAULT 0,
                 report_truncated INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
             CREATE TABLE relay_failures (relay_id TEXT NOT NULL, network_id TEXT NOT NULL,
                 rev INTEGER NOT NULL, PRIMARY KEY (relay_id, network_id));
             INSERT INTO relays (id, uri, region, asn, token_hash, created_at)
                 VALUES ('a', 'x:1', 'eu', 1, 'h', 0);
             INSERT INTO relay_failures VALUES ('a', 'n', 1);
             PRAGMA user_version = 2;",
        )
        .unwrap();
        init_schema(&c).unwrap();
        let (cursor, full): (Option<String>, i64) = c
            .query_row(
                "SELECT report_cursor, report_cycle_full FROM relays WHERE id = 'a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((cursor, full), (None, 0));
        let seen: i64 = c
            .query_row("SELECT seen FROM relay_failures", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seen, 1);
        init_schema(&c).unwrap();
    }

    #[test]
    fn relay_token_is_returned_once_and_authenticates() {
        let c = mem_with_mesh(MESH, &[]);
        let token = relay(&c, "relay-1");
        assert_eq!(token.len(), 64);
        assert!(decode_hex(&token).is_ok());
        let stored: String = c
            .query_row(
                "SELECT token_hash FROM relays WHERE id = 'relay-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(stored, token, "only a hash of the token is kept");
        assert_eq!(
            stored,
            hex_encode(blake3::hash(token.as_bytes()).as_bytes())
        );
        let other = relay(&c, "relay-2");
        assert_ne!(other, token);

        assert_eq!(
            op_relay_by_token(&c, &token).unwrap().as_deref(),
            Some("relay-1")
        );
        assert_eq!(
            op_relay_by_token(&c, &other).unwrap().as_deref(),
            Some("relay-2")
        );
        assert_eq!(op_relay_by_token(&c, &"0".repeat(64)).unwrap(), None);
        assert_eq!(op_relay_by_token(&c, "").unwrap(), None);
        assert_eq!(
            op_relay_by_token(&c, &stored).unwrap(),
            None,
            "the hash is not a token"
        );
        // A pull's token is found through the index, never by a scan.
        let plan: String = c
            .query_row(
                "EXPLAIN QUERY PLAN SELECT id FROM relays WHERE token_hash = ?1",
                params![stored],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("relays_token"), "{plan}");

        // Duplicates conflict; ids and uris are validated.
        let mk = |id: &str, uri: &str, weight: u32| CreateRelayRequest {
            id: id.into(),
            uri: uri.into(),
            region: "eu".into(),
            asn: 1,
            weight,
        };
        assert!(matches!(
            op_add_relay(&c, mk("relay-1", "192.0.2.1:1", 1)),
            Err(StoreError::Conflict(_))
        ));
        for id in ["", "Relay", "a_b", "a b", &"a".repeat(65)] {
            bad_request(op_add_relay(&c, mk(id, "192.0.2.1:1", 1)));
        }
        for uri in [
            "",
            "tls://relay.example:443",
            "reality://x:1",
            "relay.example",
            "x:0",
            "x:99999",
        ] {
            bad_request(op_add_relay(&c, mk("ok", uri, 1)));
        }
        // Weight 0 = keep current slots, take no new ones.
        op_add_relay(&c, mk("zero", "192.0.2.9:1", 0)).unwrap();
        op_add_relay(&c, mk("ok", "relay.example:4000", 3)).unwrap();

        // Updates.
        let upd = |status: Option<&str>, weight: Option<u32>| UpdateRelayRequest {
            status: status.map(str::to_string),
            weight,
            region: None,
            asn: None,
        };
        op_update_relay(&c, "ok", upd(Some("draining"), Some(5))).unwrap();
        let (status, weight): (String, i64) = c
            .query_row(
                "SELECT status, weight FROM relays WHERE id = 'ok'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((status.as_str(), weight), ("draining", 5));
        bad_request(op_update_relay(&c, "ok", upd(Some("gone"), None)));
        op_update_relay(&c, "ok", upd(None, Some(0))).unwrap();
        let weight: i64 = c
            .query_row("SELECT weight FROM relays WHERE id = 'ok'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(weight, 0, "weight 0 is accepted on PATCH");
        assert!(matches!(
            op_update_relay(&c, "nope", upd(Some("offline"), None)),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn roots_for_a_mesh_without_ca_are_refused() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[]);
        let id = network_id_from_ca(&pk(&g));
        relay(&c, "a");
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&g, 1, &[pk(&g)])),
        ));
        assert!(msg.contains("ca_pubkeys"), "{msg}");
        // The refusal changed nothing (#456): no roots, no relay row for
        // the mesh, no manifest revision.
        let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(count("SELECT COUNT(*) FROM mesh_roots"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM mesh_relays"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM relay_manifest"), 0);
        assert_eq!(manifest_rev(&c, "a"), 0);
        assert!(matches!(
            op_put_mesh_roots(&c, "nope", roots(&id, rootset(&g, 1, &[pk(&g)]))),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn derived_network_roots_chain_and_rotation() {
        let (g, g2, g3, stranger) = (key(1), key(2), key(3), key(9));
        // The stranger is a mesh CA too, so only the chain rule refuses it.
        let c = mem_with_mesh(MESH, &[pk(&g), pk(&stranger)]);
        let id = network_id_from_ca(&pk(&g));

        // A tagged id that the genesis key does not derive.
        let mut wrong = network_id_from_ca(&pk(&stranger));
        wrong[5] ^= 1;
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&wrong, rootset(&g, 1, &[pk(&g)])),
        ));
        assert_eq!(
            msg,
            "network id looks derived but does not match the CA key; use `yip-ca network-id`"
        );
        // Not signed by any mesh CA.
        bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&g2, 1, &[pk(&g)])),
        ));
        // Not valid hex / not a root set / wrong id length.
        bad_request(op_put_mesh_roots(&c, MESH, roots(&id, "zz".into())));
        bad_request(op_put_mesh_roots(&c, MESH, roots(&id, "00".into())));
        bad_request(op_put_mesh_roots(
            &c,
            MESH,
            PutMeshRootsRequest {
                network_id: "59".into(),
                roots_hex: rootset(&g, 1, &[pk(&g)]),
                obf_psks_hex: Vec::new(),
            },
        ));

        // Genesis.
        assert_eq!(
            op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 1, &[pk(&g)])))
                .unwrap()
                .0,
            1
        );
        // Rotation signed by G.
        assert_eq!(
            op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 2, &[pk(&g2)])))
                .unwrap()
                .0,
            2
        );
        // Rotation signed by a stranger (a mesh CA before genesis, but not a
        // key of root set 2, which is now the mesh's CA).
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&stranger, 3, &[pk(&g3)])),
        ));
        assert!(msg.contains("not signed by"), "{msg}");
        // A version that does not rise.
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&g2, 2, &[pk(&g2)])),
        ));
        assert!(msg.contains("not higher than"), "{msg}");
        // Another network id for the same mesh.
        let other = network_id_from_ca(&pk(&stranger));
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&other, rootset(&stranger, 3, &[pk(&stranger)])),
        ));
        assert!(msg.contains(&hex_encode(&id)), "{msg}");

        let chain: Vec<String> = serde_json::from_str(
            &c.query_row(
                "SELECT chain_json FROM mesh_roots WHERE mesh_id = ?1",
                params![MESH],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(chain.len(), 2, "refused uploads leave the chain alone");

        // The same network id cannot belong to a second mesh.
        let m2 = "ffeeddccbbaa99887766554433221100";
        add_mesh(&c, m2, &[pk(&g)]);
        assert!(matches!(
            op_put_mesh_roots(&c, m2, roots(&id, rootset(&g, 1, &[pk(&g)]))),
            Err(StoreError::Conflict(_))
        ));
    }

    fn mesh_cas(c: &Connection) -> Vec<String> {
        let j: String = c
            .query_row(
                "SELECT ca_pubkeys_json FROM meshes WHERE id = ?1",
                params![MESH],
                |r| r.get(0),
            )
            .unwrap();
        serde_json::from_str(&j).unwrap()
    }

    #[test]
    fn second_rotation_signed_by_the_rotated_key_is_accepted() {
        let (g, g2, g3) = (key(1), key(2), key(3));
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let id = network_id_from_ca(&pk(&g));
        op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 1, &[pk(&g)]))).unwrap();
        assert_eq!(mesh_cas(&c), vec![hex_encode(&pk(&g))]);
        // G -> G2: the mesh's CA keys follow the effective root set.
        op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 2, &[pk(&g2)]))).unwrap();
        assert_eq!(mesh_cas(&c), vec![hex_encode(&pk(&g2))]);

        // A cert issued by G2 now uploads.
        let member = key(20);
        let member_sign = key(21);
        c.execute(
            "INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES (?1, 'n1', ?2, ?3, 'fd00::1', 0)",
            params![
                MESH,
                hex_encode(&pk(&member)),
                hex_encode(&pk(&member_sign))
            ],
        )
        .unwrap();
        let now = now_unix();
        let mut cert = Cert {
            version: 1,
            member_pubkey: pk(&member),
            member_sign_pubkey: pk(&member_sign),
            network_id: id,
            not_before: now - 60,
            not_after: now + 3600,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = g2.sign(&cert_signing_body(&cert)).to_bytes();
        let mut buf = Vec::new();
        cert.encode(&mut buf);
        op_upload_cert(&c, MESH, "n1", &hex_encode(&buf)).unwrap();

        // G was dropped by the rotation: a set signed by G is refused.
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&g, 3, &[pk(&g)])),
        ));
        assert!(msg.contains("not signed by"), "{msg}");
        assert_eq!(
            mesh_cas(&c),
            vec![hex_encode(&pk(&g2))],
            "a refusal changes nothing"
        );
        // G2 -> G3.
        assert_eq!(
            op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g2, 3, &[pk(&g3)])))
                .unwrap()
                .0,
            3
        );
        assert_eq!(mesh_cas(&c), vec![hex_encode(&pk(&g3))]);
    }

    #[test]
    fn corrupt_stored_ca_keys_are_an_internal_error() {
        let g = key(1);
        let id = network_id_from_ca(&pk(&g));
        for bad in ["not json", r#"["zz"]"#, r#"["0011"]"#] {
            let c = mem_with_mesh(MESH, &[]);
            c.execute(
                "UPDATE meshes SET ca_pubkeys_json = ?2 WHERE id = ?1",
                params![MESH, bad],
            )
            .unwrap();
            let r = op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 1, &[pk(&g)])));
            assert!(matches!(r, Err(StoreError::Internal(_))), "{bad}: {r:?}");
        }
    }

    #[test]
    fn roots_chain_is_capped() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let id = network_id_from_ca(&pk(&g));
        let full: Vec<String> = vec!["00".into(); MAX_ROOT_CHAIN];
        c.execute(
            "INSERT INTO mesh_roots (mesh_id, network_id, chain_json, updated_at) VALUES (?1, ?2, ?3, 0)",
            params![MESH, hex_encode(&id), serde_json::to_string(&full).unwrap()],
        )
        .unwrap();
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&g, 99, &[pk(&g)])),
        ));
        assert!(msg.contains(&MAX_ROOT_CHAIN.to_string()), "{msg}");
    }

    #[test]
    fn a_root_set_chain_larger_than_a_snapshot_page_allows_is_refused() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let id = [7u8; 16];
        // Over 1 MiB of hex: 15k roots of ~39 bytes each.
        let many: Vec<[u8; 32]> = std::iter::once(pk(&g))
            .chain((0..15_000u32).map(|i| {
                let mut k = [0u8; 32];
                k[..4].copy_from_slice(&i.to_be_bytes());
                k
            }))
            .collect();
        let msg = bad_request(op_put_mesh_roots(
            &c,
            MESH,
            roots(&id, rootset(&g, 1, &many)),
        ));
        assert!(msg.contains("more than the 1048576 allowed"), "{msg}");
        let stored: i64 = c
            .query_row("SELECT COUNT(*) FROM mesh_roots", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, 0);
        op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 1, &many[..100]))).unwrap();
    }

    #[test]
    fn a_full_snapshot_comes_in_pages_and_a_big_delta_becomes_one() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        // 40 networks with roots, each chain the same size.
        let chain = serde_json::to_string(&vec!["ab".repeat(50)]).unwrap();
        let mut ids = Vec::new();
        for n in 0..40u32 {
            let mesh = format!("{:032x}", 0xff00 + n);
            let net = format!("{n:032x}");
            add_mesh(&c, &mesh, &[]);
            c.execute(
                "INSERT INTO mesh_roots (mesh_id, network_id, chain_json, updated_at) VALUES (?1, ?2, ?3, 0)",
                params![mesh, net, chain],
            )
            .unwrap();
            manifest_upsert(&c, "a", &net).unwrap();
            ids.push(net);
        }
        manifest_remove(&c, "a", &ids[3]).unwrap();
        let live: Vec<String> = ids.iter().filter(|i| *i != &ids[3]).cloned().collect();
        // Room for 7 networks per page.
        let page = 7 * (32 + chain.len()) + 10;
        let mut got = Vec::new();
        let mut after: Option<String> = None;
        let mut pages = 0;
        let mut first: Option<(u64, String)> = None;
        loop {
            let ask = after.clone().map(|after| {
                let (rev, tag) = first.clone().unwrap();
                SnapshotPage { after, rev, tag }
            });
            let m = op_relay_manifest_page(&c, "a", 0, ask.as_ref(), page).unwrap();
            pages += 1;
            assert!(m.full_snapshot && m.removals.is_empty());
            assert_eq!(m.page_after, after.clone().unwrap_or_default());
            assert_eq!(m.rev, 41);
            assert!(m.upserts.len() <= 7 && !m.upserts.is_empty());
            // A continuation is bound to its snapshot: it signs the first
            // page's rev and tag as its base.
            match &first {
                None => {
                    assert_eq!((m.base_rev, m.base_tag.as_str()), (0, ""));
                    first = Some((m.rev, m.rev_tag.clone()));
                }
                Some((rev, tag)) => assert_eq!((m.base_rev, &m.base_tag), (*rev, tag)),
            }
            got.extend(m.upserts.iter().map(|e| e.network_id.clone()));
            if !m.more {
                break;
            }
            after = got.last().cloned();
        }
        assert_eq!(got, live, "every live network once, in order");
        assert_eq!(pages, 39usize.div_ceil(7));
        // A single network larger than the page still goes, alone.
        let m = op_relay_manifest_page(&c, "a", 0, None, 1).unwrap();
        assert_eq!((m.upserts.len(), m.more), (1, true));
        assert!(first.is_some());

        // A delta that fits is a delta; one that does not is a first page.
        let small = op_relay_manifest_page(&c, "a", 39, None, page).unwrap();
        assert!(!small.full_snapshot && !small.more);
        assert_eq!(small.upserts.len() + small.removals.len(), 2);
        let (rev, tag) = first.unwrap();
        let cont = |rev: u64, tag: &str| SnapshotPage {
            after: ids[30].clone(),
            rev,
            tag: tag.into(),
        };
        let big = op_relay_manifest_page(&c, "a", 1, Some(&cont(rev, &tag)), page).unwrap();
        assert!(big.full_snapshot && big.more);
        assert_eq!(big.page_after, "", "a cursor only continues a snapshot");
        assert_eq!(big.upserts[0].network_id, live[0]);
        // A continuation of a snapshot this controller did not serve: no
        // such tag at that rev, or a rev it has not reached.
        for bad in [
            cont(rev, &"ab".repeat(16)),
            cont(rev - 1, &tag),
            cont(rev + 1, &tag),
        ] {
            assert!(
                matches!(
                    op_relay_manifest_page(&c, "a", 0, Some(&bad), page),
                    Err(StoreError::Conflict(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_delta_whose_base_tag_is_gone_is_a_full_snapshot_and_draws_no_tag() {
        // #457 review: serving a delta never mints a tag for its base.
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        for n in 1..=3u64 {
            manifest_upsert(&c, "a", &format!("{n:032x}")).unwrap();
        }
        c.execute("DELETE FROM relay_rev_tags WHERE rev = 2", [])
            .unwrap();
        let m = op_relay_manifest(&c, "a", 2).unwrap();
        assert!(m.full_snapshot, "{m:?}");
        assert_eq!(tag_at(&c, "a", 2), None, "no tag drawn for the base");
        let d = op_relay_manifest(&c, "a", 1).unwrap();
        assert!(!d.full_snapshot);
        assert_eq!(Some(d.base_tag), tag_at(&c, "a", 1));
    }

    #[test]
    fn a_legacy_network_id_uses_a_self_signed_first_root_set() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let legacy = [7u8; 16];
        op_put_mesh_roots(&c, MESH, roots(&legacy, rootset(&g, 1, &[pk(&g)]))).unwrap();
    }

    #[test]
    fn roots_rotation_bumps_every_serving_relay() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let id = network_id_from_ca(&pk(&g));
        let net = hex_encode(&id);
        for r in ["a", "b", "c", "idle"] {
            relay(&c, r);
        }
        op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 1, &[pk(&g)]))).unwrap();
        // Serving: slots a and b, and c as the target of a move off b.
        let mv = PersistedMove {
            step: Step::ReplaceSlot {
                from: "b".into(),
                to: "c".into(),
            },
            phase: "hydrate".into(),
            started: 0,
            target_rev: 0,
            prev: vec!["a".into(), "b".into()],
            cleaned: false,
        };
        c.execute(
            "UPDATE mesh_relays SET relays_json = '[\"a\",\"b\"]', move_json = ?2 WHERE mesh_id = ?1",
            params![MESH, serde_json::to_string(&mv).unwrap()],
        )
        .unwrap();
        for r in ["a", "b"] {
            manifest_upsert(&c, r, &net).unwrap();
        }
        let before: Vec<u64> = ["a", "b", "c", "idle"]
            .iter()
            .map(|r| manifest_rev(&c, r))
            .collect();

        let hub = RelayHub::new();
        let (reply, mut rx) = oneshot::channel();
        dispatch(
            &c,
            &hub,
            RelayCmd::PutMeshRoots {
                mesh_id: MESH.into(),
                req: roots(&id, rootset(&g, 2, &[pk(&g)])),
                reply,
            },
        );
        assert_eq!(rx.try_recv().unwrap().unwrap(), 2);

        for (i, r) in ["a", "b", "c"].iter().enumerate() {
            let now = manifest_rev(&c, r);
            assert!(now > before[i], "{r}: {now} <= {}", before[i]);
            assert_eq!(*hub.subscribe(r).borrow(), now, "{r} notified");
            let m = op_relay_manifest(&c, r, before[i]).unwrap();
            assert_eq!(m.upserts.len(), 1, "{r}");
            assert_eq!(m.upserts[0].chain_hex.len(), 2, "{r} gets the whole chain");
        }
        assert_eq!(manifest_rev(&c, "idle"), before[3]);
        assert_eq!(*hub.subscribe("idle").borrow(), 0);
        // The hydrating move now waits for c to apply the rotation (#456).
        let mv: PersistedMove = serde_json::from_str(
            &c.query_row(
                "SELECT move_json FROM mesh_relays WHERE mesh_id = ?1",
                params![MESH],
                |r| r.get::<_, String>(0),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(mv.target_rev, manifest_rev(&c, "c"));
    }

    #[test]
    fn manifest_snapshot_then_delta_then_removal() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let m2 = "ffeeddccbbaa99887766554433221100";
        add_mesh(&c, m2, &[pk(&g)]);
        let n1 = [1u8; 16];
        let n2 = [2u8; 16];
        op_put_mesh_roots(&c, MESH, roots(&n1, rootset(&g, 1, &[pk(&g)]))).unwrap();
        op_put_mesh_roots(&c, m2, roots(&n2, rootset(&g, 1, &[pk(&g)]))).unwrap();
        relay(&c, "a");
        let empty = op_relay_manifest(&c, "a", 0).unwrap();
        assert!(empty.full_snapshot && empty.upserts.is_empty() && empty.rev == 0);

        assert_eq!(manifest_upsert(&c, "a", &hex_encode(&n1)).unwrap(), 1);
        let snap = op_relay_manifest(&c, "a", 0).unwrap();
        assert_eq!(snap.relay_id, "a");
        assert_eq!(snap.rev, 1);
        assert!(snap.full_snapshot);
        assert_eq!(snap.upserts.len(), 1);
        assert_eq!(snap.upserts[0].network_id, hex_encode(&n1));
        assert_eq!(snap.upserts[0].chain_hex, vec![rootset(&g, 1, &[pk(&g)])]);
        assert!(snap.removals.is_empty());
        let none = op_relay_manifest(&c, "a", 1).unwrap();
        assert!(!none.full_snapshot && none.upserts.is_empty() && none.removals.is_empty());
        assert_eq!(none.rev, 1);

        assert_eq!(manifest_upsert(&c, "a", &hex_encode(&n2)).unwrap(), 2);
        let delta = op_relay_manifest(&c, "a", 1).unwrap();
        assert!(!delta.full_snapshot);
        assert_eq!(delta.rev, 2);
        // A delta signs the state it is built on; a snapshot has no base.
        assert_eq!(
            (delta.base_rev, Some(delta.base_tag.clone())),
            (1, tag_at(&c, "a", 1))
        );
        let snap0 = op_relay_manifest(&c, "a", 0).unwrap();
        assert_eq!((snap0.base_rev, snap0.base_tag.as_str()), (0, ""));
        let ids: Vec<&str> = delta
            .upserts
            .iter()
            .map(|e| e.network_id.as_str())
            .collect();
        assert_eq!(ids, vec![hex_encode(&n2)]);

        assert_eq!(manifest_remove(&c, "a", &hex_encode(&n1)).unwrap(), 3);
        let rm = op_relay_manifest(&c, "a", 2).unwrap();
        assert_eq!(rm.rev, 3);
        assert!(rm.upserts.is_empty());
        assert_eq!(rm.removals, vec![hex_encode(&n1)]);
        let snap = op_relay_manifest(&c, "a", 0).unwrap();
        assert!(snap.full_snapshot && snap.removals.is_empty());
        let ids: Vec<&str> = snap.upserts.iter().map(|e| e.network_id.as_str()).collect();
        assert_eq!(ids, vec![hex_encode(&n2)]);
        // A relay ahead of the controller (e.g. a restored database) gets
        // a full snapshot rather than an empty delta.
        assert!(op_relay_manifest(&c, "a", 99).unwrap().full_snapshot);

        assert!(matches!(
            op_relay_manifest(&c, "nope", 0),
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            manifest_upsert(&c, "nope", "x"),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn a_delta_removes_a_network_whose_roots_are_gone() {
        // #456: the "roots gone" branch: a network still live in the
        // relay's manifest whose mesh roots row has vanished is sent as a
        // removal in a delta, and left out of a snapshot.
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let n1 = [1u8; 16];
        op_put_mesh_roots(&c, MESH, roots(&n1, rootset(&g, 1, &[pk(&g)]))).unwrap();
        relay(&c, "a");
        let net = hex_encode(&n1);
        manifest_upsert(&c, "a", &net).unwrap();
        c.execute("DELETE FROM mesh_roots WHERE mesh_id = ?1", params![MESH])
            .unwrap();
        // Another change moves the relay past rev 1, restamping the
        // entry (as a roots-gone network would be).
        manifest_upsert(&c, "a", &net).unwrap();
        let d = op_relay_manifest(&c, "a", 1).unwrap();
        assert!(!d.full_snapshot);
        assert!(d.upserts.is_empty());
        assert_eq!(d.removals, vec![net.clone()]);
        let snap = op_relay_manifest(&c, "a", 0).unwrap();
        assert!(snap.upserts.is_empty() && snap.removals.is_empty());
    }

    fn tag_at(c: &Connection, relay: &str, rev: u64) -> Option<String> {
        c.query_row(
            "SELECT tag FROM relay_rev_tags WHERE relay_id = ?1 AND rev = ?2",
            params![relay, rev as i64],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
    }

    fn tagged_revs(c: &Connection, relay: &str) -> Vec<u64> {
        let mut stmt = c
            .prepare("SELECT rev FROM relay_rev_tags WHERE relay_id = ?1 ORDER BY rev")
            .unwrap();
        stmt.query_map(params![relay], |r| r.get::<_, i64>(0))
            .unwrap()
            .map(|r| r.unwrap() as u64)
            .collect()
    }

    #[test]
    fn every_rev_gets_its_own_random_tag_and_the_manifest_carries_it() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        relay(&c, "b");
        assert_eq!(op_relay_manifest(&c, "a", 0).unwrap().rev_tag, "");
        let mut seen = BTreeSet::new();
        for n in 1..=5u64 {
            assert_eq!(manifest_upsert(&c, "a", &format!("{n:032x}")).unwrap(), n);
            manifest_upsert(&c, "b", &format!("{n:032x}")).unwrap();
            let tag = tag_at(&c, "a", n).expect("a tag per rev");
            assert!(yip_proto::ctrl::is_rev_tag(&tag), "{tag}");
            assert!(seen.insert(tag.clone()), "tags never repeat");
            assert!(
                seen.insert(tag_at(&c, "b", n).unwrap()),
                "nor across relays"
            );
            for since in [0, n - 1, n] {
                let m = op_relay_manifest(&c, "a", since).unwrap();
                assert_eq!((m.rev, m.rev_tag), (n, tag.clone()), "since {since}");
            }
        }
    }

    #[test]
    fn since_counts_only_with_the_tag_this_controller_drew_for_it() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        relay(&c, "b");
        for n in 1..=3u64 {
            manifest_upsert(&c, "a", &format!("{n:032x}")).unwrap();
            manifest_upsert(&c, "b", &format!("{n:032x}")).unwrap();
        }
        let t2 = tag_at(&c, "a", 2).unwrap();
        let t3 = tag_at(&c, "a", 3).unwrap();
        let acked = |since: u64, tag: Option<&str>| op_acked_since(&c, "a", since, tag).unwrap();
        assert_eq!(acked(3, Some(&t3)), 3);
        assert_eq!(acked(2, Some(&t2)), 2, "an older rev still counts");
        assert_eq!(acked(0, None), 0);
        assert_eq!(acked(0, Some(&t3)), 0);
        assert_eq!(acked(3, None), 0, "no tag");
        assert_eq!(acked(3, Some(&t2)), 0, "another rev's tag");
        let b3 = tag_at(&c, "b", 3).unwrap();
        assert_eq!(acked(3, Some(&b3)), 0, "another relay's tag");
        assert_eq!(acked(4, Some(&t3)), 0, "past the manifest");
        assert_eq!(acked(u64::MAX, Some(&t3)), 0);
        assert!(matches!(
            op_acked_since(&c, "nope", 1, Some(&t3)),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn a_relay_ahead_of_the_controller_raises_its_rev() {
        // A controller restored from a backup is at rev 2 for relay a, which
        // applied rev 9 on the lost timeline.
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        let net = format!("{:032x}", 1);
        manifest_upsert(&c, "a", &net).unwrap();
        manifest_upsert(&c, "a", &format!("{:032x}", 2)).unwrap();
        manifest_remove(&c, "a", &format!("{:032x}", 2)).unwrap();
        assert_eq!(manifest_rev(&c, "a"), 3);
        assert_eq!(
            op_raise_manifest_rev(&c, "a", 3).unwrap(),
            Raise::NotAhead,
            "not ahead"
        );
        assert_eq!(op_raise_manifest_rev(&c, "a", 2).unwrap(), Raise::NotAhead);
        assert_eq!(op_raise_manifest_rev(&c, "a", 9).unwrap(), Raise::Raised(9));
        assert_eq!(manifest_rev(&c, "a"), 9);
        let tag = tag_at(&c, "a", 9).expect("a fresh tag for the raised rev");
        assert!(yip_proto::ctrl::is_rev_tag(&tag));
        // The answer: a full snapshot at the relay's own rev.
        let m = op_relay_manifest(&c, "a", 0).unwrap();
        assert!(m.full_snapshot && m.removals.is_empty());
        assert_eq!((m.rev, m.rev_tag.as_str()), (9, tag.as_str()));
        // Its next pull, with that tag, acknowledges 9; nothing after it.
        assert_eq!(op_acked_since(&c, "a", 9, Some(&tag)).unwrap(), 9);
        let d = op_relay_manifest(&c, "a", 9).unwrap();
        assert!(!d.full_snapshot && d.upserts.is_empty() && d.removals.is_empty());
        // Later changes follow from 10.
        assert_eq!(
            manifest_upsert(&c, "a", &format!("{:032x}", 3)).unwrap(),
            10
        );
        // Never past the ceiling (the rev must keep room to grow), and
        // never for an unknown relay.
        for bogus in [10 + MAX_RAISE_STEP + 1, MAX_RAISED_REV + 1, u64::MAX] {
            assert_eq!(
                op_raise_manifest_rev(&c, "a", bogus).unwrap(),
                Raise::TooFar(10),
                "{bogus}"
            );
        }
        assert_eq!(manifest_rev(&c, "a"), 10);
        // One bogus `since` never uses up the room for a later real raise.
        assert_eq!(
            op_raise_manifest_rev(&c, "a", 10 + MAX_RAISE_STEP).unwrap(),
            Raise::Raised(10 + MAX_RAISE_STEP)
        );
        assert!(matches!(
            op_raise_manifest_rev(&c, "nope", 5),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn serving_a_manifest_whose_tag_exists_writes_nothing() {
        // Every relay pull reads its manifest: with the tag already there,
        // that must not be a write (a read-only connection refuses any).
        let dir = std::env::temp_dir().join(format!(
            "yip-ctrl-revtag-ro-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ctrl.db");
        let c = Connection::open(&db).unwrap();
        init_schema(&c).unwrap();
        add_mesh(&c, MESH, &[]);
        relay(&c, "a");
        manifest_upsert(&c, "a", &format!("{:032x}", 1)).unwrap();
        let rw = op_relay_manifest(&c, "a", 0).unwrap();
        let ro =
            Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let m = op_relay_manifest(&ro, "a", 0).expect("a read, not a write");
        assert_eq!(m.rev_tag, rw.rev_tag);
        drop((c, ro));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_rev_issued_before_tags_gets_one_when_served() {
        // A database whose relays were stamped before tags existed.
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        manifest_upsert(&c, "a", &format!("{:032x}", 1)).unwrap();
        manifest_upsert(&c, "a", &format!("{:032x}", 2)).unwrap();
        c.execute("DELETE FROM relay_rev_tags", []).unwrap();
        assert_eq!(op_acked_since(&c, "a", 2, None).unwrap(), 0);
        let m = op_relay_manifest(&c, "a", 2).unwrap();
        assert!(yip_proto::ctrl::is_rev_tag(&m.rev_tag), "{m:?}");
        assert_eq!(op_relay_manifest(&c, "a", 0).unwrap().rev_tag, m.rev_tag);
        assert_eq!(op_acked_since(&c, "a", 2, Some(&m.rev_tag)).unwrap(), 2);
        assert_eq!(tag_at(&c, "a", 1), None, "only the current rev");
    }

    #[test]
    fn tags_are_kept_from_the_applied_rev_up() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        let stamp = |n: u64| manifest_upsert(&c, "a", &format!("{:032x}", n % 7)).unwrap();
        for n in 1..=10 {
            stamp(n);
        }
        op_ack_relay(&c, "a", 10, 1).unwrap();
        // A burst far past the window: the relay is still at 10, so every
        // tag from 10 up stays.
        for n in 11..=10 + 3 * REV_TAGS_KEPT {
            stamp(n);
        }
        let top = 10 + 3 * REV_TAGS_KEPT;
        let revs = tagged_revs(&c, "a");
        assert_eq!(
            revs.first(),
            Some(&10),
            "nothing at or above applied_rev goes"
        );
        assert_eq!(revs.len() as u64, top - 10 + 1);
        let t10 = tag_at(&c, "a", 10).unwrap();
        assert_eq!(op_acked_since(&c, "a", 10, Some(&t10)).unwrap(), 10);

        // Once it acks the top, older tags go except the last REV_TAGS_KEPT.
        op_ack_relay(&c, "a", top, 2).unwrap();
        stamp(top + 1);
        let revs = tagged_revs(&c, "a");
        assert_eq!(revs.first(), Some(&(top + 2 - REV_TAGS_KEPT)));
        assert_eq!(revs.len() as u64, REV_TAGS_KEPT);
        assert_eq!(revs.last(), Some(&(top + 1)));
        assert_eq!(
            op_acked_since(&c, "a", 10, Some(&t10)).unwrap(),
            0,
            "a pruned rev gets a full snapshot"
        );
    }

    #[test]
    fn removals_no_delta_can_need_are_pruned() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        let gone = format!("{:032x}", 1);
        manifest_upsert(&c, "a", &gone).unwrap();
        manifest_remove(&c, "a", &gone).unwrap(); // rev 2
        let removed_rows = |c: &Connection| -> i64 {
            c.query_row(
                "SELECT COUNT(*) FROM relay_manifest WHERE relay_id = 'a' AND removed = 1",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(removed_rows(&c), 1);
        // While a delta from rev 1 (tagged) can be asked for, it stays.
        let t1 = tag_at(&c, "a", 1).unwrap();
        for n in 2..=REV_TAGS_KEPT + 1 {
            manifest_upsert(&c, "a", &format!("{:032x}", 100 + n)).unwrap();
        }
        assert_eq!(removed_rows(&c), 1);
        let d = op_relay_manifest(&c, "a", 1).unwrap();
        assert_eq!(op_acked_since(&c, "a", 1, Some(&t1)).unwrap(), 1);
        assert!(d.removals.contains(&gone), "{d:?}");
        // Acked far past it, the old tags go, and the removal with them.
        let top = manifest_rev(&c, "a");
        op_ack_relay(&c, "a", top, 1).unwrap();
        for n in 0..REV_TAGS_KEPT {
            manifest_upsert(&c, "a", &format!("{:032x}", 1000 + n)).unwrap();
        }
        assert!(tag_at(&c, "a", 2).is_none());
        assert_eq!(removed_rows(&c), 0);
        // The prune reads only removed rows, through their index.
        let plan: String = c
            .query_row(
                "EXPLAIN QUERY PLAN DELETE FROM relay_manifest
                 WHERE relay_id = 'a' AND removed = 1
                   AND rev <= (SELECT MIN(rev) FROM relay_rev_tags WHERE relay_id = 'a')",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("relay_manifest_removed"), "{plan}");
        // A full snapshot never listed it anyway.
        assert!(!op_relay_manifest(&c, "a", 0)
            .unwrap()
            .upserts
            .iter()
            .any(|e| e.network_id == gone));
    }

    #[test]
    fn a_relay_that_never_acks_keeps_a_bounded_window() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        c.execute(
            "UPDATE relays SET manifest_rev = ?1 WHERE id = 'a'",
            params![(REV_TAGS_CAP + 5) as i64],
        )
        .unwrap();
        // Tags it could have had at every rev so far.
        for rev in 1..=REV_TAGS_CAP + 5 {
            c.execute(
                "INSERT INTO relay_rev_tags (relay_id, rev, tag) VALUES ('a', ?1, 'x')",
                params![rev as i64],
            )
            .unwrap();
        }
        let top = manifest_upsert(&c, "a", &format!("{:032x}", 1)).unwrap();
        let revs = tagged_revs(&c, "a");
        assert_eq!(revs.first(), Some(&(top - REV_TAGS_CAP + 1)));
        assert_eq!(revs.len() as u64, REV_TAGS_CAP);
    }

    #[test]
    fn ack_never_lowers_applied_rev() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        for n in 0..7u8 {
            manifest_upsert(&c, "a", &format!("{n:032x}")).unwrap();
        }
        c.execute("UPDATE relays SET unhealthy_until = 150 WHERE id = 'a'", [])
            .unwrap();
        let state = |c: &Connection| -> (i64, i64, i64) {
            c.query_row(
                "SELECT applied_rev, last_seen, unhealthy_until FROM relays WHERE id = 'a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        op_ack_relay(&c, "a", 5, 100).unwrap();
        assert_eq!(state(&c), (5, 100, 150), "a pull during the hold keeps it");
        op_ack_relay(&c, "a", 0, 200).unwrap();
        assert_eq!(state(&c), (5, 100, 150), "since=0 at rev 7 is not fresh");
        op_ack_relay(&c, "a", 6, 200).unwrap();
        assert_eq!(state(&c), (6, 200, 0));
        op_ack_relay(&c, "a", u64::MAX, 300).unwrap();
        assert_eq!(state(&c), (6, 200, 0), "past the manifest: not an ack");
        assert!(matches!(
            op_ack_relay(&c, "nope", 1, 1),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn a_relay_refusing_every_manifest_goes_stale() {
        // A relay asking `since=0` again and again (it refuses every
        // manifest) acknowledges nothing: it is not fresh, and it cannot end
        // its own unhealthy hold.
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        let net = format!("{:032x}", 1);
        manifest_upsert(&c, "a", &net).unwrap();
        manifest_upsert(&c, "a", &format!("{:032x}", 2)).unwrap();
        let report = FailureReport {
            ids: vec![net.clone()],
            truncated: false,
        };
        op_ack_relay_report(&c, "a", 1, 100, &report).unwrap();
        c.execute("UPDATE relays SET unhealthy_until = 250 WHERE id = 'a'", [])
            .unwrap();
        let state = |c: &Connection| -> (i64, i64, i64) {
            c.query_row(
                "SELECT applied_rev, last_seen, unhealthy_until FROM relays WHERE id = 'a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        for now in [200, 300, 400] {
            op_ack_relay_report(&c, "a", 0, now, &FailureReport::default()).unwrap();
            assert_eq!(state(&c), (1, 100, 250), "at {now}");
            assert_eq!(failures(&c, "a"), vec![(net.clone(), 1)], "at {now}");
        }
        // An acknowledgement of a rev it was issued is fresh and ends the
        // expired hold.
        op_ack_relay_report(&c, "a", 2, 500, &FailureReport::default()).unwrap();
        assert_eq!(state(&c), (2, 500, 0));
    }

    #[test]
    fn a_relay_with_nothing_assigned_is_fresh_at_since_zero() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        op_ack_relay(&c, "a", 0, 100).unwrap();
        let seen: i64 = c
            .query_row("SELECT last_seen FROM relays WHERE id = 'a'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(seen, 100, "rev 0: since=0 is up to date");
    }

    fn failures(c: &Connection, relay: &str) -> Vec<(String, i64)> {
        let mut stmt = c
            .prepare(
                "SELECT network_id, rev FROM relay_failures WHERE relay_id = ?1
                 ORDER BY network_id",
            )
            .unwrap();
        stmt.query_map(params![relay], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn ack_records_reported_failures_until_a_clean_report() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        let (n1, n2, n3) = (
            format!("{:032x}", 1),
            format!("{:032x}", 2),
            format!("{:032x}", 3),
        );
        manifest_upsert(&c, "a", &n1).unwrap();
        manifest_upsert(&c, "a", &n2).unwrap();
        let report = |ids: &[&str], truncated: bool| FailureReport {
            ids: ids.iter().map(|s| (*s).to_string()).collect(),
            truncated,
        };
        // Only ids in the relay's live manifest count: not n3, not junk.
        op_ack_relay_report(&c, "a", 2, 100, &report(&[&n1, &n3, "zz"], false)).unwrap();
        assert_eq!(failures(&c, "a"), vec![(n1.clone(), 2)]);
        // A `since=0` pull (a restarted relay) knows nothing yet: kept.
        op_ack_relay_report(&c, "a", 0, 110, &report(&[], false)).unwrap();
        assert_eq!(failures(&c, "a"), vec![(n1.clone(), 2)]);
        // A truncated report only adds.
        op_ack_relay_report(&c, "a", 2, 120, &report(&[&n2], true)).unwrap();
        assert_eq!(failures(&c, "a"), vec![(n1.clone(), 2), (n2.clone(), 2)]);
        // A full report replaces: n1 now applied.
        op_ack_relay_report(&c, "a", 2, 130, &report(&[&n2], false)).unwrap();
        assert_eq!(failures(&c, "a"), vec![(n2.clone(), 2)]);
        // A removed network's failure is not recorded.
        manifest_remove(&c, "a", &n2).unwrap();
        op_ack_relay_report(&c, "a", 3, 140, &report(&[&n2], false)).unwrap();
        assert_eq!(failures(&c, "a"), vec![]);
        // A plain ack is a report of no failures.
        op_ack_relay_report(&c, "a", 3, 150, &report(&[&n1], false)).unwrap();
        op_ack_relay(&c, "a", 3, 160).unwrap();
        assert_eq!(failures(&c, "a"), vec![]);
    }

    #[test]
    fn truncated_reports_drop_failures_a_whole_cycle_left_out() {
        // #456: failures 1..4, reported two at a time. After a full cycle
        // that no longer lists 2, it is dropped; none is dropped after the
        // first cycle, which may have started midway.
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        let n: Vec<String> = (1..=4).map(|i| format!("{i:032x}")).collect();
        for id in &n {
            manifest_upsert(&c, "a", id).unwrap();
        }
        let rev = manifest_rev(&c, "a");
        let report = |ids: &[usize]| FailureReport {
            ids: ids.iter().map(|i| n[i - 1].clone()).collect(),
            truncated: true,
        };
        let ids = |c: &Connection| -> Vec<String> {
            failures(c, "a").into_iter().map(|(id, _)| id).collect()
        };
        for window in [&[1, 2][..], &[3, 4]] {
            op_ack_relay_report(&c, "a", rev, 100, &report(window)).unwrap();
        }
        assert_eq!(ids(&c), n);
        for (i, window) in [&[1, 3][..], &[4]].iter().enumerate() {
            op_ack_relay_report(&c, "a", rev, 100, &report(window)).unwrap();
            assert_eq!(ids(&c), n, "window {i}: nothing dropped yet");
        }
        // The cycle [1, 3], [4] (complete) left 2 out.
        op_ack_relay_report(&c, "a", rev, 100, &report(&[1, 3])).unwrap();
        assert_eq!(ids(&c), vec![n[0].clone(), n[2].clone(), n[3].clone()]);
        // A complete report replaces everything and resets the cycle.
        op_ack_relay_report(
            &c,
            "a",
            rev,
            100,
            &FailureReport {
                ids: vec![n[3].clone()],
                truncated: false,
            },
        )
        .unwrap();
        assert_eq!(ids(&c), vec![n[3].clone()]);
        let cursor: Option<String> = c
            .query_row("SELECT report_cursor FROM relays WHERE id = 'a'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(cursor, None);
    }

    #[test]
    fn pins_take_one_or_two_known_relays() {
        let c = mem_with_mesh(MESH, &[]);
        relay(&c, "a");
        relay(&c, "b");
        let pin = |ids: Option<&[&str]>| PinMeshRelaysRequest {
            relays: ids.map(|v| v.iter().map(|s| s.to_string()).collect()),
        };
        let view = op_mesh_relays(&c, MESH).unwrap();
        assert_eq!(view.relays, Vec::<String>::new());
        assert!(!view.pinned && view.moving.is_none());

        bad_request(op_pin_mesh_relays(&c, MESH, pin(Some(&[]))));
        bad_request(op_pin_mesh_relays(&c, MESH, pin(Some(&["a", "b", "a"]))));
        bad_request(op_pin_mesh_relays(&c, MESH, pin(Some(&["a", "a"]))));
        let msg = bad_request(op_pin_mesh_relays(&c, MESH, pin(Some(&["a", "ghost"]))));
        assert!(msg.contains("ghost"), "{msg}");
        assert!(matches!(
            op_pin_mesh_relays(&c, "nope", pin(Some(&["a"]))),
            Err(StoreError::NotFound(_))
        ));

        op_pin_mesh_relays(&c, MESH, pin(Some(&["b", "a"]))).unwrap();
        assert!(op_mesh_relays(&c, MESH).unwrap().pinned);
        let stored: String = c
            .query_row(
                "SELECT pin_json FROM mesh_relays WHERE mesh_id = ?1",
                params![MESH],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, r#"["b","a"]"#);
        op_pin_mesh_relays(&c, MESH, pin(None)).unwrap();
        assert!(!op_mesh_relays(&c, MESH).unwrap().pinned);

        // A move in progress shows in the view.
        let mv = PersistedMove {
            step: Step::AddSlot { to: "b".into() },
            phase: "hydrate".into(),
            started: 0,
            target_rev: 1,
            prev: vec!["a".into()],
            cleaned: false,
        };
        c.execute(
            "UPDATE mesh_relays SET relays_json = '[\"a\"]', move_json = ?2 WHERE mesh_id = ?1",
            params![MESH, serde_json::to_string(&mv).unwrap()],
        )
        .unwrap();
        let view = op_mesh_relays(&c, MESH).unwrap();
        assert_eq!(view.relays, vec!["a".to_string()]);
        assert_eq!(
            view.moving,
            Some(MoveView {
                kind: "add_slot".into(),
                from: None,
                to: Some("b".into()),
                phase: "hydrate".into(),
            })
        );
    }

    #[test]
    fn cert_for_another_network_is_refused_once_roots_exist() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        let member = key(20);
        let member_sign = key(21);
        let node_id = "n1";
        c.execute(
            "INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES (?1, ?2, ?3, ?4, 'fd00::1', 0)",
            params![
                MESH,
                node_id,
                hex_encode(&pk(&member)),
                hex_encode(&pk(&member_sign))
            ],
        )
        .unwrap();
        let cert_for = |net: [u8; 16]| -> String {
            let now = now_unix();
            let mut cert = Cert {
                version: 1,
                member_pubkey: pk(&member),
                member_sign_pubkey: pk(&member_sign),
                network_id: net,
                not_before: now - 60,
                not_after: now + 3600,
                tags: vec![],
                ca_sig: [0u8; 64],
            };
            cert.ca_sig = g.sign(&cert_signing_body(&cert)).to_bytes();
            let mut buf = Vec::new();
            cert.encode(&mut buf);
            hex_encode(&buf)
        };
        let id = network_id_from_ca(&pk(&g));
        let mesh_net: [u8; 16] = decode_hex(MESH).unwrap().try_into().unwrap();
        // Before roots: the mesh id is the network id, as in #440.
        op_upload_cert(&c, MESH, node_id, &cert_for(mesh_net)).unwrap();

        op_put_mesh_roots(&c, MESH, roots(&id, rootset(&g, 1, &[pk(&g)]))).unwrap();
        let msg = bad_request(op_upload_cert(&c, MESH, node_id, &cert_for(mesh_net)));
        assert_eq!(
            msg,
            format!(
                "certificate is for network {}, mesh is network {}",
                hex_encode(&mesh_net),
                hex_encode(&id)
            )
        );
        // A cert for the roots' network is accepted.
        op_upload_cert(&c, MESH, node_id, &cert_for(id)).unwrap();
    }

    #[test]
    fn mesh_roots_obf_psks_validate_rotate_and_flow_into_manifests() {
        let g = key(1);
        let c = mem_with_mesh(MESH, &[pk(&g)]);
        relay(&c, "r1");
        let id = network_id_from_ca(&pk(&g));
        let rs1 = rootset(&g, 1, &[pk(&g)]);
        let psk1 = "aa".repeat(32);
        let psk2 = "bb".repeat(32);
        let psk3 = "cc".repeat(32);

        // Reject >2 keys, bad hex, and duplicates.
        let mut bad_count = roots(&id, rs1.clone());
        bad_count.obf_psks_hex = vec![psk1.clone(), psk2.clone(), psk3.clone()];
        bad_request(op_put_mesh_roots(&c, MESH, bad_count));

        let mut bad_hex = roots(&id, rs1.clone());
        bad_hex.obf_psks_hex = vec!["not-hex".into()];
        bad_request(op_put_mesh_roots(&c, MESH, bad_hex));

        let mut dup = roots(&id, rs1.clone());
        dup.obf_psks_hex = vec![psk1.clone(), psk1.to_uppercase()];
        bad_request(op_put_mesh_roots(&c, MESH, dup));

        // Initial upload with 1 PSK (uppercase normalized to lowercase).
        let mut req1 = roots(&id, rs1.clone());
        req1.obf_psks_hex = vec![psk1.to_uppercase()];
        let (v1, _) = op_put_mesh_roots(&c, MESH, req1).unwrap();
        assert_eq!(v1, 1);

        // Assign relay r1 to serve the network and inspect full snapshot.
        manifest_upsert(&c, "r1", &hex_encode(&id)).unwrap();
        let snap1 = op_relay_manifest(&c, "r1", 0).unwrap();
        assert_eq!(snap1.upserts.len(), 1);
        assert_eq!(snap1.upserts[0].obf_psks_hex, vec![psk1.clone()]);
        assert_eq!(snap1.upserts[0].chain_hex.len(), 1);

        // PSK-only rotation with the same rootset bytes succeeds without
        // burning a chain link, and bumps r1's manifest revision.
        let mut req2 = roots(&id, rs1.clone());
        req2.obf_psks_hex = vec![psk2.clone(), psk1.clone()];
        let (v2, bumped) = op_put_mesh_roots(&c, MESH, req2).unwrap();
        assert_eq!(v2, 1);
        assert_eq!(bumped.len(), 1);
        assert_eq!(bumped[0].0, "r1");

        // Delta manifest delivers the updated keys without growing chain_hex.
        let delta = op_relay_manifest(&c, "r1", snap1.rev).unwrap();
        assert!(!delta.full_snapshot);
        assert_eq!(delta.upserts.len(), 1);
        assert_eq!(delta.upserts[0].chain_hex.len(), 1);
        assert_eq!(
            delta.upserts[0].obf_psks_hex,
            vec![psk2.clone(), psk1.clone()]
        );
        // Delta page budget accounts for non-empty obf_psks_json: a budget
        // big enough for network_id + chain_json alone falls back to snapshot.
        let chain_len = delta.upserts[0].chain_hex[0].len() + 4;
        let tight_delta =
            op_relay_manifest_page(&c, "r1", snap1.rev, None, 32 + chain_len).unwrap();
        assert!(tight_delta.full_snapshot);

        // Clearing obf_psks_hex also works as a PSK-only update.
        let req3 = roots(&id, rs1);
        let (v3, bumped3) = op_put_mesh_roots(&c, MESH, req3).unwrap();
        assert_eq!(v3, 1);
        assert_eq!(bumped3.len(), 1);
        let snap3 = op_relay_manifest(&c, "r1", 0).unwrap();
        assert!(snap3.upserts[0].obf_psks_hex.is_empty());

        // PSK-only rotation continues to work AFTER a CA rotation (where
        // ca_pubkeys_json now holds g2, while rs2 was signed by g1).
        let g2 = key(2);
        let rs2 = rootset(&g, 2, &[pk(&g2)]);
        let (v4, _) = op_put_mesh_roots(&c, MESH, roots(&id, rs2.clone())).unwrap();
        assert_eq!(v4, 2);
        let mut req_after_ca = roots(&id, rs2);
        req_after_ca.obf_psks_hex = vec![psk3.clone()];
        let (v5, bumped5) = op_put_mesh_roots(&c, MESH, req_after_ca).unwrap();
        assert_eq!(v5, 2);
        assert_eq!(bumped5.len(), 1);
        let snap5 = op_relay_manifest(&c, "r1", 0).unwrap();
        assert_eq!(snap5.upserts[0].chain_hex.len(), 2);
        assert_eq!(snap5.upserts[0].obf_psks_hex, vec![psk3]);
    }
}
