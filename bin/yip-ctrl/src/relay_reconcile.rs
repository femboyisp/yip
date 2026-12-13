//! The relay reconciler (#386): moves each network from its current relay
//! list to the one [`next_step`] wants, one slot at a time.
//!
//! Every published list shares a relay with the one before it, so nodes never
//! lose reachability. A move's phase is persisted in `mesh_relays.move_json`,
//! so a restart resumes it.

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use yip_proto::ctrl::RelayEndpoint;

use crate::presence::PresenceHub;
use crate::relay_assign::{apply_step, next_step, RelayInfo, Step};
use crate::relay_hub::RelayHub;
use crate::relay_store::{
    internal, manifest_remove, manifest_upsert, notify_all, relay_exists, PersistedMove,
};
use crate::store::{bump_revision, StoreError};

/// Timings and pacing for relay moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveTimings {
    /// How long a published list is left before the next step or clean-up.
    pub dwell_secs: u64,
    /// How long a new relay has to apply a network before the step is abandoned.
    pub hydrate_timeout_secs: u64,
    /// A relay whose last pull is older than this receives no new slot.
    pub unhealthy_after_secs: u64,
    /// Most moves in progress across the fleet.
    pub max_moves: usize,
    /// How long a relay that failed a hydrate receives no new slot.
    pub unhealthy_hold_secs: u64,
}

impl Default for MoveTimings {
    fn default() -> Self {
        Self {
            dwell_secs: 50,
            hydrate_timeout_secs: 60,
            unhealthy_after_secs: 45,
            max_moves: 50,
            unhealthy_hold_secs: 600,
        }
    }
}

/// What one reconcile pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Moves started (hydrate begun, or a `remove_slot` published).
    pub started: usize,
    /// Relay lists published to nodes.
    pub published: usize,
    /// Moves completed.
    pub finished: usize,
    /// Moves dropped because the new relay did not apply the network in time.
    pub abandoned: usize,
    /// Meshes skipped this pass because of an error (logged).
    pub failed: usize,
}

/// Admin-view note for a mesh with roots that has no relay to start on.
pub(crate) const NOTE_NO_RELAY: &str = "no healthy active relay";
/// Admin-view note for a pair without region and ASN diversity (or a single relay).
pub(crate) const NOTE_DEGRADED: &str = "no secondary relay in a different region and ASN";

const PHASE_HYDRATE: &str = "hydrate";
const PHASE_DWELL: &str = "dwell";

/// A relay as the reconciler sees it in one pass.
struct Relay {
    info: RelayInfo,
    status: String,
    applied_rev: u64,
}

fn load_relays(conn: &Connection, now: u64, t: MoveTimings) -> Result<Vec<Relay>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, region, asn, weight, status, unhealthy_until, last_seen, applied_rev
             FROM relays ORDER BY id",
        )
        .map_err(internal)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })
        .map_err(internal)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, region, asn, weight, status, unhealthy_until, last_seen, applied_rev) =
            row.map_err(internal)?;
        let active = status == "active";
        let fresh = now.saturating_sub(last_seen.max(0) as u64) <= t.unhealthy_after_secs;
        out.push(Relay {
            info: RelayInfo {
                id,
                region,
                asn: u32::try_from(asn).unwrap_or(0),
                weight: u32::try_from(weight).unwrap_or(0),
                eligible: active && now >= unhealthy_until.max(0) as u64 && fresh,
                keep: active,
            },
            status,
            applied_rev: applied_rev.max(0) as u64,
        });
    }
    Ok(out)
}

fn find<'a>(relays: &'a [Relay], id: &str) -> Option<&'a Relay> {
    relays.iter().find(|r| r.info.id == id)
}

/// What one mesh's pass changed, applied to the totals and announced only
/// after its transaction commits.
#[derive(Default)]
struct MeshOutcome {
    report: ReconcileReport,
    /// `(relay, manifest_rev)` pairs bumped.
    bumped: Vec<(String, u64)>,
    /// The mesh revision that published a new relay list.
    revision: Option<u64>,
    /// A relay marked unhealthy by an abandoned hydrate.
    unhealthy: Option<String>,
    /// Change in the number of moves in progress (-1, 0 or 1).
    moves: isize,
}

/// Advance every mesh with roots by at most one transition. Each mesh runs in
/// its own transaction: an error is logged and counted, and the other meshes
/// still run.
pub(crate) fn op_reconcile(
    conn: &Connection,
    presence: &PresenceHub,
    hub: &RelayHub,
    now: u64,
    t: MoveTimings,
) -> Result<ReconcileReport, StoreError> {
    let mut relays = load_relays(conn, now, t)?;
    let meshes: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT mesh_id FROM mesh_roots ORDER BY mesh_id")
            .map_err(internal)?;
        let rows = stmt.query_map([], |r| r.get(0)).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)?
    };
    let mut in_progress: usize = conn
        .query_row(
            "SELECT COUNT(*) FROM mesh_relays
             WHERE move_json IS NOT NULL AND mesh_id IN (SELECT mesh_id FROM mesh_roots)",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(internal)?
        .max(0) as usize;

    let mut total = ReconcileReport::default();
    for mesh_id in meshes {
        let can_start = in_progress < t.max_moves;
        let res = conn
            .unchecked_transaction()
            .map_err(internal)
            .and_then(|tx| {
                let out = reconcile_mesh(&tx, &mesh_id, now, t, &relays, can_start)?;
                tx.commit().map_err(internal)?;
                Ok(out)
            });
        let out = match res {
            Ok(out) => out,
            Err(e) => {
                eprintln!("yip-ctrl: relay reconcile of mesh {mesh_id} failed: {e}");
                total.failed += 1;
                continue;
            }
        };
        notify_all(hub, &out.bumped);
        if let Some(rev) = out.revision {
            presence.notify_revision(&mesh_id, rev);
        }
        if let Some(id) = out.unhealthy {
            if let Some(r) = relays.iter_mut().find(|r| r.info.id == id) {
                r.info.eligible = false;
            }
        }
        in_progress = in_progress.saturating_add_signed(out.moves);
        total.started += out.report.started;
        total.published += out.report.published;
        total.finished += out.report.finished;
        total.abandoned += out.report.abandoned;
    }
    Ok(total)
}

/// A mesh's relay row.
struct MeshRow {
    network_id: String,
    current: Vec<String>,
    pin: Option<Vec<String>>,
    mv: Option<PersistedMove>,
}

fn load_mesh(tx: &Transaction<'_>, mesh_id: &str) -> Result<MeshRow, StoreError> {
    tx.execute(
        "INSERT OR IGNORE INTO mesh_relays (mesh_id) VALUES (?1)",
        params![mesh_id],
    )
    .map_err(internal)?;
    let (network_id, relays_json, pin_json, move_json): (
        String,
        String,
        Option<String>,
        Option<String>,
    ) = tx
        .query_row(
            "SELECT r.network_id, m.relays_json, m.pin_json, m.move_json
             FROM mesh_roots r JOIN mesh_relays m ON m.mesh_id = r.mesh_id
             WHERE r.mesh_id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(internal)?;
    let corrupt = |what: &str, e: serde_json::Error| {
        StoreError::Internal(format!("stored {what} for mesh {mesh_id} is corrupt: {e}"))
    };
    Ok(MeshRow {
        network_id,
        current: serde_json::from_str(&relays_json).map_err(|e| corrupt("relays", e))?,
        pin: pin_json
            .map(|j| serde_json::from_str(&j).map_err(|e| corrupt("pin", e)))
            .transpose()?,
        mv: move_json
            .map(|j| serde_json::from_str(&j).map_err(|e| corrupt("move", e)))
            .transpose()?,
    })
}

fn reconcile_mesh(
    tx: &Transaction<'_>,
    mesh_id: &str,
    now: u64,
    t: MoveTimings,
    relays: &[Relay],
    can_start: bool,
) -> Result<MeshOutcome, StoreError> {
    let row = load_mesh(tx, mesh_id)?;
    let mut out = MeshOutcome::default();
    match row.mv.clone() {
        Some(mv) => advance(tx, mesh_id, &row, mv, now, t, relays, &mut out)?,
        None if can_start => start(tx, mesh_id, &row, now, relays, &mut out)?,
        None => {}
    }
    Ok(out)
}

fn save_move(
    tx: &Transaction<'_>,
    mesh_id: &str,
    mv: Option<&PersistedMove>,
) -> Result<(), StoreError> {
    let json = mv
        .map(serde_json::to_string)
        .transpose()
        .map_err(internal)?;
    tx.execute(
        "UPDATE mesh_relays SET move_json = ?2 WHERE mesh_id = ?1",
        params![mesh_id, json],
    )
    .map_err(internal)?;
    Ok(())
}

fn set_note(tx: &Transaction<'_>, mesh_id: &str, note: Option<&str>) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE mesh_relays SET note = ?2 WHERE mesh_id = ?1",
        params![mesh_id, note],
    )
    .map_err(internal)?;
    Ok(())
}

/// Publish `list` to the mesh's nodes: a `relays` revision delivered by sync
/// like any other netmap change.
fn publish(
    tx: &Transaction<'_>,
    mesh_id: &str,
    list: &[String],
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE mesh_relays SET relays_json = ?2, published = 1 WHERE mesh_id = ?1",
        params![mesh_id, serde_json::to_string(list).map_err(internal)?],
    )
    .map_err(internal)?;
    out.revision = Some(bump_revision(tx, mesh_id, "relays", "", "")?);
    out.report.published += 1;
    Ok(())
}

/// Remove the network from `relay_id`'s manifest, if the relay still exists.
fn clean_up(
    tx: &Transaction<'_>,
    relay_id: &str,
    network_id: &str,
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    if relay_exists(tx, relay_id)? {
        let rev = manifest_remove(tx, relay_id, network_id)?;
        out.bumped.push((relay_id.to_string(), rev));
    }
    Ok(())
}

fn step_from(step: &Step) -> Option<&str> {
    match step {
        Step::AddSlot { .. } => None,
        Step::ReplaceSlot { from, .. } | Step::RemoveSlot { from } => Some(from),
    }
}

fn step_to(step: &Step) -> Option<&str> {
    match step {
        Step::AddSlot { to } | Step::ReplaceSlot { to, .. } => Some(to),
        Step::RemoveSlot { .. } => None,
    }
}

/// An `offline` relay being moved off needs no dwell before its clean-up.
fn clean_up_offline(
    tx: &Transaction<'_>,
    row: &MeshRow,
    mv: &mut PersistedMove,
    relays: &[Relay],
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    let Some(from) = step_from(&mv.step) else {
        return Ok(());
    };
    if mv.cleaned {
        return Ok(());
    }
    match find(relays, from) {
        Some(r) if r.status == "offline" => {
            let from = from.to_string();
            clean_up(tx, &from, &row.network_id, out)?;
            mv.cleaned = true;
        }
        Some(_) => {}
        // Gone from the fleet: nothing left to clean.
        None => mv.cleaned = true,
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "one pass's state, threaded through"
)]
fn advance(
    tx: &Transaction<'_>,
    mesh_id: &str,
    row: &MeshRow,
    mut mv: PersistedMove,
    now: u64,
    t: MoveTimings,
    relays: &[Relay],
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    if mv.phase == PHASE_HYDRATE {
        let Some(to) = step_to(&mv.step).map(str::to_string) else {
            return Err(StoreError::Internal(format!(
                "mesh {mesh_id}: a remove_slot move cannot hydrate"
            )));
        };
        let Some(target) = find(relays, &to) else {
            // The target left the fleet: drop the move; the next pass picks again.
            save_move(tx, mesh_id, None)?;
            out.report.abandoned += 1;
            out.moves = -1;
            return Ok(());
        };
        if !target.info.keep {
            // The target left `active` mid-hydrate: drop the move without
            // holding the relay out; the next pass picks again.
            clean_up(tx, &to, &row.network_id, out)?;
            save_move(tx, mesh_id, None)?;
            out.report.abandoned += 1;
            out.moves = -1;
            return Ok(());
        }
        if target.applied_rev >= mv.target_rev {
            let pin = row.pin.as_deref().filter(|p| !p.is_empty());
            let list = apply_step(&row.current, &mv.step, pin);
            publish(tx, mesh_id, &list, out)?;
            if mv.prev.is_empty() {
                // A mesh's first list: no relay to keep nodes on meanwhile.
                save_move(tx, mesh_id, None)?;
                out.report.finished += 1;
                out.moves = -1;
                return Ok(());
            }
            mv.phase = PHASE_DWELL.into();
            mv.started = now;
            clean_up_offline(tx, row, &mut mv, relays, out)?;
            return save_move(tx, mesh_id, Some(&mv));
        }
        if now.saturating_sub(mv.started) > t.hydrate_timeout_secs {
            clean_up(tx, &to, &row.network_id, out)?;
            let until = now
                .saturating_add(t.unhealthy_hold_secs)
                .min(i64::MAX as u64) as i64;
            tx.execute(
                "UPDATE relays SET unhealthy_until = ?2 WHERE id = ?1",
                params![to, until],
            )
            .map_err(internal)?;
            eprintln!(
                "yip-ctrl: relay {to} did not apply mesh {mesh_id} within {} s; \
                 no new slots for it for {} s",
                t.hydrate_timeout_secs, t.unhealthy_hold_secs
            );
            out.unhealthy = Some(to);
            save_move(tx, mesh_id, None)?;
            out.report.abandoned += 1;
            out.moves = -1;
        }
        return Ok(());
    }

    // Dwell.
    let was_cleaned = mv.cleaned;
    clean_up_offline(tx, row, &mut mv, relays, out)?;
    if now.saturating_sub(mv.started) >= t.dwell_secs {
        if let (Some(from), false) = (step_from(&mv.step), mv.cleaned) {
            let from = from.to_string();
            clean_up(tx, &from, &row.network_id, out)?;
        }
        save_move(tx, mesh_id, None)?;
        out.report.finished += 1;
        out.moves = -1;
    } else if mv.cleaned != was_cleaned {
        save_move(tx, mesh_id, Some(&mv))?;
    }
    Ok(())
}

fn start(
    tx: &Transaction<'_>,
    mesh_id: &str,
    row: &MeshRow,
    now: u64,
    relays: &[Relay],
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    let infos: Vec<RelayInfo> = relays.iter().map(|r| r.info.clone()).collect();
    let pin = row.pin.as_deref().filter(|p| !p.is_empty());
    // `next_step` replaces the first non-kept slot it finds: offer it the
    // offline ones first, so a dead relay is replaced before a draining one.
    // Steps still apply to the real list.
    let mut ordered = row.current.clone();
    ordered.sort_by_key(|id| !find(relays, id).is_some_and(|r| r.status == "offline"));
    let choice = next_step(mesh_id, &ordered, pin, &infos);
    let Some(step) = choice.step else {
        let note = if row.current.is_empty() {
            Some(NOTE_NO_RELAY)
        } else {
            choice.degraded.then_some(NOTE_DEGRADED)
        };
        return set_note(tx, mesh_id, note);
    };
    match step_to(&step) {
        Some(to) => {
            // Unpinned picks are always eligible; a pin may name any relay.
            if !find(relays, to).is_some_and(|r| r.info.eligible) {
                let note = match pin {
                    Some(_) => format!("pinned relay {to} is not available"),
                    None => NOTE_NO_RELAY.to_string(),
                };
                return set_note(tx, mesh_id, Some(&note));
            }
            let rev = manifest_upsert(tx, to, &row.network_id)?;
            out.bumped.push((to.to_string(), rev));
            let mv = PersistedMove {
                step: step.clone(),
                phase: PHASE_HYDRATE.into(),
                started: now,
                target_rev: rev,
                prev: row.current.clone(),
                cleaned: false,
            };
            save_move(tx, mesh_id, Some(&mv))?;
        }
        None => {
            // remove_slot: the kept relay already serves every node.
            let list = apply_step(&row.current, &step, pin);
            publish(tx, mesh_id, &list, out)?;
            let mut mv = PersistedMove {
                step,
                phase: PHASE_DWELL.into(),
                started: now,
                target_rev: 0,
                prev: row.current.clone(),
                cleaned: false,
            };
            clean_up_offline(tx, row, &mut mv, relays, out)?;
            save_move(tx, mesh_id, Some(&mv))?;
        }
    }
    set_note(tx, mesh_id, None)?;
    out.report.started += 1;
    out.moves = 1;
    Ok(())
}

/// The relay list published to `mesh_id`'s nodes, as endpoints; `None` until
/// the reconciler has published one.
pub(crate) fn published_relays(
    conn: &Connection,
    mesh_id: &str,
) -> Result<Option<Vec<RelayEndpoint>>, StoreError> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT relays_json, published FROM mesh_relays WHERE mesh_id = ?1",
            params![mesh_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(internal)?;
    let Some((relays_json, 1)) = row else {
        return Ok(None);
    };
    let ids: Vec<String> = serde_json::from_str(&relays_json).map_err(internal)?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let uri: Option<String> = conn
            .query_row("SELECT uri FROM relays WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(internal)?;
        if let Some(uri) = uri {
            out.push(RelayEndpoint { id, uri });
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::cert::{rootset_signing_body, RootSet};
    use yip_membership::network_id::network_id_from_ca;
    use yip_proto::ctrl::{
        CreateRelayRequest, MeshRelaysResponse, MoveView, PinMeshRelaysRequest,
        PutMeshRootsRequest, UpdateRelayRequest,
    };

    use crate::relay_store::{
        op_ack_relay, op_add_relay, op_mesh_relays, op_pin_mesh_relays, op_put_mesh_roots,
        op_relay_manifest, op_update_relay,
    };
    use crate::store::{bump_revision, hex_encode, init_schema, op_compute_sync_deltas};

    const T: MoveTimings = MoveTimings {
        dwell_secs: 50,
        hydrate_timeout_secs: 60,
        unhealthy_after_secs: 45,
        max_moves: 50,
        unhealthy_hold_secs: 600,
    };

    struct Fx {
        c: Connection,
        presence: PresenceHub,
        hub: RelayHub,
    }

    fn fx() -> Fx {
        let c = Connection::open_in_memory().unwrap();
        init_schema(&c).unwrap();
        Fx {
            c,
            presence: PresenceHub::new(),
            hub: RelayHub::new(),
        }
    }

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn rootset_hex(signer: &SigningKey) -> String {
        let addr = "192.0.2.1:4000".parse().unwrap();
        let mut rs = RootSet {
            roots: vec![(signer.verifying_key().to_bytes(), addr)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = signer.sign(&rootset_signing_body(&rs)).to_bytes();
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        hex_encode(&buf)
    }

    /// A mesh whose CA is `key(n)` with its root set uploaded; returns
    /// `(mesh_id, network_id)`.
    fn mesh(c: &Connection, n: u8) -> (String, String) {
        let id = format!("{n:032x}");
        let k = key(n);
        let pk = k.verifying_key().to_bytes();
        c.execute(
            "INSERT INTO meshes (id, name, ca_pubkeys_json, created_at) VALUES (?1, 'm', ?2, 0)",
            params![id, serde_json::to_string(&[hex_encode(&pk)]).unwrap()],
        )
        .unwrap();
        let net = hex_encode(&network_id_from_ca(&pk));
        op_put_mesh_roots(
            c,
            &id,
            PutMeshRootsRequest {
                network_id: net.clone(),
                roots_hex: rootset_hex(&k),
            },
        )
        .unwrap();
        (id, net)
    }

    fn relay(c: &Connection, id: &str, region: &str, asn: u32) {
        op_add_relay(
            c,
            CreateRelayRequest {
                id: id.into(),
                uri: format!("{id}.example:4000"),
                region: region.into(),
                asn,
                weight: 1,
            },
        )
        .unwrap();
    }

    fn set_status(c: &Connection, id: &str, status: &str) {
        op_update_relay(
            c,
            id,
            UpdateRelayRequest {
                status: Some(status.into()),
                weight: None,
                region: None,
                asn: None,
            },
        )
        .unwrap();
    }

    fn pin(c: &Connection, mesh: &str, ids: Option<&[&str]>) {
        op_pin_mesh_relays(
            c,
            mesh,
            PinMeshRelaysRequest {
                relays: ids.map(|v| v.iter().map(|s| (*s).to_string()).collect()),
            },
        )
        .unwrap();
    }

    fn manifest_rev(c: &Connection, id: &str) -> u64 {
        c.query_row(
            "SELECT manifest_rev FROM relays WHERE id = ?1",
            params![id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as u64
    }

    /// The relay pulls and has applied everything so far.
    fn ack(c: &Connection, id: &str, now: u64) {
        op_ack_relay(c, id, manifest_rev(c, id), now).unwrap();
    }

    /// The relay pulls but has applied nothing new.
    fn pull_stuck(c: &Connection, id: &str, since: u64, now: u64) {
        op_ack_relay(c, id, since, now).unwrap();
    }

    fn relay_ids(c: &Connection) -> Vec<String> {
        let mut stmt = c.prepare("SELECT id FROM relays ORDER BY id").unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn ack_all(c: &Connection, now: u64) {
        for id in relay_ids(c) {
            ack(c, &id, now);
        }
    }

    fn tick(f: &Fx, now: u64, t: MoveTimings) -> ReconcileReport {
        op_reconcile(&f.c, &f.presence, &f.hub, now, t).unwrap()
    }

    fn view(c: &Connection, mesh: &str) -> MeshRelaysResponse {
        op_mesh_relays(c, mesh).unwrap()
    }

    fn moving(c: &Connection, mesh: &str) -> Option<MoveView> {
        view(c, mesh).moving
    }

    fn moves_in_progress(c: &Connection) -> usize {
        c.query_row(
            "SELECT COUNT(*) FROM mesh_relays WHERE move_json IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize
    }

    fn removed_from(c: &Connection, relay: &str, net: &str) -> bool {
        c.query_row(
            "SELECT removed FROM relay_manifest WHERE relay_id = ?1 AND network_id = ?2",
            params![relay, net],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .unwrap()
            == Some(1)
    }

    fn mesh_ids(c: &Connection) -> Vec<String> {
        let mut stmt = c
            .prepare("SELECT mesh_id FROM mesh_roots ORDER BY mesh_id")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// Tick every 10 s (relays pulling and applying) until no move is in
    /// progress and nothing changes; records every list each mesh published.
    fn settle(
        f: &Fx,
        now: &mut u64,
        t: MoveTimings,
        history: &mut HashMap<String, Vec<Vec<String>>>,
    ) {
        for _ in 0..500 {
            ack_all(&f.c, *now);
            let r = tick(f, *now, t);
            assert!(moves_in_progress(&f.c) <= t.max_moves);
            for m in mesh_ids(&f.c) {
                let list = view(&f.c, &m).relays;
                let h = history.entry(m).or_default();
                if h.last() != Some(&list) {
                    h.push(list);
                }
            }
            *now += 10;
            if r == ReconcileReport::default() && moves_in_progress(&f.c) == 0 {
                return;
            }
        }
        panic!("moves did not settle");
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn one_relay_mesh_moves_add_then_remove() {
        let f = fx();
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());
        assert_eq!(view(&f.c, &m).relays, ids(&["a"]));

        relay(&f.c, "b", "us", 2);
        pin(&f.c, &m, Some(&["b"]));
        ack_all(&f.c, now);
        let b_before = manifest_rev(&f.c, "b");
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        let mv = moving(&f.c, &m).unwrap();
        assert_eq!(
            (mv.kind.as_str(), mv.to.as_deref(), mv.phase.as_str()),
            ("add_slot", Some("b"), "hydrate")
        );
        assert!(manifest_rev(&f.c, "b") > b_before);
        assert_eq!(*f.hub.subscribe("b").borrow(), manifest_rev(&f.c, "b"));

        // Hydrate waits for b to apply the network.
        now += 5;
        pull_stuck(&f.c, "b", b_before, now);
        tick(&f, now, T);
        assert_eq!(view(&f.c, &m).relays, ids(&["a"]));
        assert_eq!(moving(&f.c, &m).unwrap().phase, "hydrate");

        now += 5;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.published, 1);
        assert_eq!(view(&f.c, &m).relays, ids(&["b", "a"]));
        assert_eq!(moving(&f.c, &m).unwrap().phase, "dwell");
        let published_at = now;

        now = published_at + T.dwell_secs - 1;
        ack_all(&f.c, now);
        tick(&f, now, T);
        assert!(moving(&f.c, &m).is_some(), "still dwelling");

        now = published_at + T.dwell_secs;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.finished, 1);
        assert!(moving(&f.c, &m).is_none());
        assert!(!removed_from(&f.c, "a", &net), "add_slot cleans nothing up");

        now += 10;
        ack_all(&f.c, now);
        let a_rev = manifest_rev(&f.c, "a");
        let r = tick(&f, now, T);
        assert_eq!((r.started, r.published), (1, 1));
        assert_eq!(view(&f.c, &m).relays, ids(&["b"]));
        let mv = moving(&f.c, &m).unwrap();
        assert_eq!(
            (mv.kind.as_str(), mv.from.as_deref(), mv.phase.as_str()),
            ("remove_slot", Some("a"), "dwell")
        );
        assert!(
            !removed_from(&f.c, "a", &net),
            "a keeps the network while dwelling"
        );

        let removed_at = now;
        now = removed_at + T.dwell_secs;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.finished, 1);
        assert!(moving(&f.c, &m).is_none());
        let man = op_relay_manifest(&f.c, "a", a_rev).unwrap();
        assert_eq!(man.removals, vec![net.clone()]);
        assert_eq!(*f.hub.subscribe("a").borrow(), manifest_rev(&f.c, "a"));
    }

    #[test]
    fn published_lists_always_share_a_relay() {
        let f = fx();
        for n in 1..=6 {
            mesh(&f.c, n);
        }
        relay(&f.c, "a", "eu", 1);
        relay(&f.c, "b", "us", 2);
        relay(&f.c, "c", "ap", 3);
        let mut now = 1_000;
        let mut history = HashMap::new();
        settle(&f, &mut now, T, &mut history);
        for m in mesh_ids(&f.c) {
            assert_eq!(view(&f.c, &m).relays.len(), 2);
        }

        set_status(&f.c, "a", "draining");
        settle(&f, &mut now, T, &mut history);
        set_status(&f.c, "a", "active");
        set_status(&f.c, "b", "draining");
        settle(&f, &mut now, T, &mut history);

        let mut moved = 0;
        for (m, lists) in &history {
            let last = lists.last().unwrap();
            assert_eq!(last.len(), 2, "{m}: {lists:?}");
            assert!(!last.contains(&"b".to_string()), "{m}: {lists:?}");
            for pair in lists.windows(2) {
                if pair[0].is_empty() {
                    continue;
                }
                assert!(
                    pair[1].iter().any(|r| pair[0].contains(r)),
                    "{m}: {:?} -> {:?}",
                    pair[0],
                    pair[1]
                );
            }
            moved += usize::from(lists.len() > 3);
        }
        assert!(moved > 0, "the drains moved something: {history:?}");
    }

    #[test]
    fn failed_hydrate_marks_unhealthy_and_picks_another() {
        let f = fx();
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());

        relay(&f.c, "x", "us", 2);
        relay(&f.c, "y", "ap", 3);
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        let c = moving(&f.c, &m).unwrap().to.unwrap();
        let d = if c == "x" { "y" } else { "x" };
        let stuck_at = manifest_rev(&f.c, &c) - 1;
        let started = now;

        // c keeps pulling (so it is not stale) but never applies the network.
        while now < started + T.hydrate_timeout_secs {
            now += 10;
            for id in ["a", d] {
                ack(&f.c, id, now);
            }
            pull_stuck(&f.c, &c, stuck_at, now);
            let r = tick(&f, now, T);
            assert_eq!(r.abandoned, 0, "at {}", now - started);
        }
        now = started + T.hydrate_timeout_secs + 1;
        for id in ["a", d] {
            ack(&f.c, id, now);
        }
        pull_stuck(&f.c, &c, stuck_at, now);
        let r = tick(&f, now, T);
        assert_eq!(r.abandoned, 1);
        assert!(moving(&f.c, &m).is_none());
        assert!(removed_from(&f.c, &c, &net));
        let until: i64 =
            f.c.query_row(
                "SELECT unhealthy_until FROM relays WHERE id = ?1",
                params![c],
                |r| r.get(0),
            )
            .unwrap();
        let abandoned_at = now;
        assert_eq!(until as u64, abandoned_at + T.unhealthy_hold_secs);
        assert_eq!(view(&f.c, &m).relays, ids(&["a"]));

        // The removal wakes c's long-poll: it pulls at once, still stuck.
        // That pull does not end the hold.
        now += 1;
        pull_stuck(&f.c, &c, stuck_at, now);
        for id in ["a", d] {
            ack(&f.c, id, now);
        }
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        assert_eq!(moving(&f.c, &m).unwrap().to.as_deref(), Some(d));

        let eligible = |now: u64| {
            load_relays(&f.c, now, T)
                .unwrap()
                .into_iter()
                .find(|r| r.info.id == c)
                .unwrap()
                .info
                .eligible
        };
        now = abandoned_at + T.unhealthy_hold_secs - 1;
        pull_stuck(&f.c, &c, stuck_at, now);
        assert!(!eligible(now), "held out until the hold ends");
        now = abandoned_at + T.unhealthy_hold_secs;
        pull_stuck(&f.c, &c, stuck_at, now);
        assert!(eligible(now), "eligible again after the hold and a pull");
        let until: i64 =
            f.c.query_row(
                "SELECT unhealthy_until FROM relays WHERE id = ?1",
                params![c],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(until, 0, "a pull after the hold clears it");
    }

    #[test]
    fn offline_is_replaced_first_even_when_listed_second() {
        let f = fx();
        let (m, _) = mesh(&f.c, 1);
        for (id, region, asn) in [
            ("a", "eu", 1),
            ("b", "us", 2),
            ("c", "ap", 3),
            ("d", "sa", 4),
        ] {
            relay(&f.c, id, region, asn);
        }
        pin(&f.c, &m, Some(&["b", "a"]));
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());
        assert_eq!(view(&f.c, &m).relays, ids(&["b", "a"]));
        pin(&f.c, &m, None);

        set_status(&f.c, "a", "offline");
        set_status(&f.c, "b", "draining");
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        let mv = moving(&f.c, &m).unwrap();
        assert_eq!(
            (mv.kind.as_str(), mv.from.as_deref()),
            ("replace_slot", Some("a"))
        );
        now += 10;
        ack_all(&f.c, now);
        tick(&f, now, T);
        let new = mv.to.unwrap();
        assert_eq!(view(&f.c, &m).relays, vec!["b".to_string(), new]);
    }

    #[test]
    fn hydrate_target_leaving_active_abandons_without_a_hold() {
        let f = fx();
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        let now = 1_000;
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).started, 1);
        set_status(&f.c, "a", "draining");
        let r = tick(&f, now + 1, T);
        assert_eq!(r.abandoned, 1);
        assert!(moving(&f.c, &m).is_none());
        assert!(removed_from(&f.c, "a", &net));
        let until: i64 =
            f.c.query_row(
                "SELECT unhealthy_until FROM relays WHERE id = 'a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(until, 0, "not held out");
    }

    #[test]
    fn a_corrupt_mesh_is_counted_and_others_still_run() {
        let f = fx();
        let (bad, _) = mesh(&f.c, 1);
        let (good, _) = mesh(&f.c, 2);
        relay(&f.c, "a", "eu", 1);
        f.c.execute(
            "UPDATE mesh_relays SET relays_json = 'garbage' WHERE mesh_id = ?1",
            params![bad],
        )
        .unwrap();
        let now = 1_000;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!((r.failed, r.started), (1, 1));
        assert!(moving(&f.c, &good).is_some());
    }

    #[test]
    fn degraded_pairs_get_a_note_until_fixed() {
        let f = fx();
        let (m, _) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        relay(&f.c, "b", "eu", 1);
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());
        let v = view(&f.c, &m);
        assert_eq!(v.relays.len(), 2);
        assert_eq!(
            v.note.as_deref(),
            Some("no secondary relay in a different region and ASN")
        );

        relay(&f.c, "c", "us", 2);
        let second = v.relays[1].clone();
        set_status(&f.c, &second, "draining");
        settle(&f, &mut now, T, &mut HashMap::new());
        let v = view(&f.c, &m);
        assert!(v.relays.contains(&"c".to_string()), "{:?}", v.relays);
        assert_eq!(v.note, None);
    }

    #[test]
    fn offline_skips_only_the_cleanup_wait() {
        let f = fx();
        let (m, net) = mesh(&f.c, 1);
        for (id, region, asn) in [
            ("a", "eu", 1),
            ("b", "us", 2),
            ("c", "ap", 3),
            ("d", "sa", 4),
        ] {
            relay(&f.c, id, region, asn);
        }
        pin(&f.c, &m, Some(&["a", "b"]));
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());
        assert_eq!(view(&f.c, &m).relays, ids(&["a", "b"]));
        pin(&f.c, &m, None);

        set_status(&f.c, "a", "offline");
        set_status(&f.c, "b", "draining");
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        let mv = moving(&f.c, &m).unwrap();
        assert_eq!(
            (mv.kind.as_str(), mv.from.as_deref()),
            ("replace_slot", Some("a"))
        );
        let new = mv.to.unwrap();
        assert!(
            !removed_from(&f.c, "a", &net),
            "no clean-up before publishing"
        );

        now += 10;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.published, 1);
        assert_eq!(view(&f.c, &m).relays, vec![new.clone(), "b".into()]);
        assert!(
            removed_from(&f.c, "a", &net),
            "offline relay cleaned at once"
        );
        let a_rev = manifest_rev(&f.c, "a");
        let published_at = now;

        // The move off b waits for the full dwell.
        while now + 10 < published_at + T.dwell_secs {
            now += 10;
            ack_all(&f.c, now);
            let r = tick(&f, now, T);
            assert_eq!(r.started, 0);
            let mv = moving(&f.c, &m).unwrap();
            assert_eq!(mv.from.as_deref(), Some("a"));
            assert_eq!(view(&f.c, &m).relays, vec![new.clone(), "b".into()]);
        }
        now = published_at + T.dwell_secs;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.finished, 1);
        assert_eq!(manifest_rev(&f.c, "a"), a_rev, "no second clean-up");

        now += 10;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        let mv = moving(&f.c, &m).unwrap();
        assert_eq!(
            (mv.kind.as_str(), mv.from.as_deref()),
            ("replace_slot", Some("b"))
        );
    }

    #[test]
    fn mesh_without_healthy_relays_gets_a_note_and_no_error() {
        let f = fx();
        let (m, _) = mesh(&f.c, 1);
        let now = 1_000;
        let r = tick(&f, now, T);
        assert_eq!(r, ReconcileReport::default());
        let v = view(&f.c, &m);
        assert!(v.relays.is_empty() && v.moving.is_none());
        assert_eq!(v.note.as_deref(), Some("no healthy active relay"));

        // A relay that has never pulled is not healthy either.
        relay(&f.c, "p", "eu", 1);
        let r = tick(&f, now, T);
        assert_eq!(r, ReconcileReport::default());
        assert_eq!(
            view(&f.c, &m).note.as_deref(),
            Some("no healthy active relay")
        );

        // A pin on an unavailable relay is not started.
        pin(&f.c, &m, Some(&["p"]));
        let r = tick(&f, now, T);
        assert_eq!(r, ReconcileReport::default());
        let v = view(&f.c, &m);
        assert!(v.moving.is_none());
        assert_eq!(v.note.as_deref(), Some("pinned relay p is not available"));

        ack(&f.c, "p", now);
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1);
        assert_eq!(view(&f.c, &m).note, None);

        // A mesh without roots is never assigned relays.
        f.c.execute(
            "INSERT INTO meshes (id, name, created_at) VALUES ('bare', 'bare', 0)",
            [],
        )
        .unwrap();
        pin(&f.c, "bare", Some(&["p"]));
        tick(&f, now + 1, T);
        assert!(view(&f.c, "bare").moving.is_none());
    }

    #[test]
    fn moves_are_paced() {
        let f = fx();
        for n in 1..=5 {
            mesh(&f.c, n);
        }
        relay(&f.c, "a", "eu", 1);
        relay(&f.c, "b", "us", 2);
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());
        relay(&f.c, "c", "ap", 3);
        set_status(&f.c, "a", "draining");

        let paced = MoveTimings { max_moves: 2, ..T };
        ack_all(&f.c, now);
        let r = tick(&f, now, paced);
        assert_eq!(r.started, 2);
        assert_eq!(moves_in_progress(&f.c), 2);
        now += 10;
        ack_all(&f.c, now);
        tick(&f, now, paced);
        assert_eq!(moves_in_progress(&f.c), 2);

        settle(&f, &mut now, paced, &mut HashMap::new());
        for m in mesh_ids(&f.c) {
            let relays = view(&f.c, &m).relays;
            assert_eq!(relays.len(), 2);
            assert!(!relays.contains(&"a".to_string()), "{m}: {relays:?}");
        }
    }

    #[test]
    fn sync_snapshot_and_delta_carry_relays() {
        let f = fx();
        let (m, _) = mesh(&f.c, 1);
        f.c.execute(
            "INSERT INTO nodes (mesh_id, node_id, pubkey_hex, sign_pubkey_hex, ipv6, created_at)
             VALUES (?1, 'viewer', 'aa', 'bb', 'fd00::1/128', 0)",
            params![m],
        )
        .unwrap();
        let snap = |since| op_compute_sync_deltas(&f.c, &f.presence, &m, "viewer", since).unwrap();
        assert_eq!(snap(0)[0].relays, None, "nothing published yet");

        relay(&f.c, "a", "eu", 1);
        let mut now = 1_000;
        let mut rx = f.presence.subscribe(&m);
        settle(&f, &mut now, T, &mut HashMap::new());
        assert!(rx.try_recv().is_ok(), "nodes were told of the new revision");
        let ep = |id: &str| RelayEndpoint {
            id: id.into(),
            uri: format!("{id}.example:4000"),
        };
        let full = snap(0);
        assert!(full[0].full_snapshot);
        assert_eq!(full[0].relays, Some(vec![ep("a")]));
        let rev_a = full[0].rev;

        relay(&f.c, "b", "us", 2);
        settle(&f, &mut now, T, &mut HashMap::new());
        let delta = snap(rev_a);
        assert!(!delta[0].full_snapshot);
        assert_eq!(delta[0].relays, Some(vec![ep("a"), ep("b")]));

        // A delta covering no relay change leaves the list out.
        let rev_ab = delta[0].rev;
        let tx = f.c.unchecked_transaction().unwrap();
        bump_revision(&tx, &m, "upsert", "other", "cc").unwrap();
        tx.commit().unwrap();
        assert_eq!(snap(rev_ab)[0].relays, None);
    }

    #[tokio::test]
    async fn restart_resumes_a_move() {
        use crate::store::StoreHandle;
        use std::sync::Arc;
        use yip_proto::ctrl::CreateMeshRequest;

        let dir = std::env::temp_dir().join(format!("yip-ctrl-reconcile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ctrl.db");
        let open = || {
            StoreHandle::open(&db, Arc::new(PresenceHub::new()), Arc::new(RelayHub::new())).unwrap()
        };
        let k = key(9);
        let pk = k.verifying_key().to_bytes();

        let s = open();
        let m = s
            .create_mesh(CreateMeshRequest {
                name: "m".into(),
                ipv4_cidr: None,
                ipv6_cidr: None,
                ca_addr: None,
                ca_pubkeys: vec![hex_encode(&pk)],
                allow_all: true,
            })
            .await
            .unwrap()
            .mesh_id;
        s.put_mesh_roots(
            m.clone(),
            PutMeshRootsRequest {
                network_id: hex_encode(&network_id_from_ca(&pk)),
                roots_hex: rootset_hex(&k),
            },
        )
        .await
        .unwrap();
        for (id, region, asn) in [("a", "eu", 1), ("b", "us", 2)] {
            s.add_relay(CreateRelayRequest {
                id: id.into(),
                uri: format!("{id}.example:4000"),
                region: region.into(),
                asn,
                weight: 1,
            })
            .await
            .unwrap();
        }
        let ack = |s: &StoreHandle, now: u64| {
            let s = s.clone();
            async move {
                for id in ["a", "b"] {
                    let rev = s.relay_manifest(id.into(), 0).await.unwrap().rev;
                    s.ack_relay(id.into(), rev, now).await.unwrap();
                }
            }
        };

        // Run until the second relay's list is published and dwelling.
        let mut now = 1_000;
        let mut dwell_started = None;
        for _ in 0..20 {
            ack(&s, now).await;
            s.reconcile(now, T).await.unwrap();
            let v = s.mesh_relays(m.clone()).await.unwrap();
            if v.relays.len() == 2 {
                assert_eq!(v.moving.as_ref().unwrap().phase, "dwell");
                dwell_started = Some(now);
                break;
            }
            now += 10;
        }
        let dwell_started = dwell_started.expect("second relay published");
        let before = s.mesh_relays(m.clone()).await.unwrap();
        let revs: Vec<u64> = {
            let mut v = Vec::new();
            for id in ["a", "b"] {
                v.push(s.relay_manifest(id.into(), 0).await.unwrap().rev);
            }
            v
        };
        drop(s);

        let s = open();
        let v = s.mesh_relays(m.clone()).await.unwrap();
        assert_eq!(v, before, "the move survives a restart");
        now = dwell_started + 10;
        ack(&s, now).await;
        let r = s.reconcile(now, T).await.unwrap();
        assert_eq!(
            r,
            ReconcileReport::default(),
            "still dwelling, nothing redone"
        );
        now = dwell_started + T.dwell_secs;
        ack(&s, now).await;
        let r = s.reconcile(now, T).await.unwrap();
        assert_eq!(r.finished, 1);
        let v = s.mesh_relays(m.clone()).await.unwrap();
        assert_eq!((v.relays, v.moving), (before.relays, None));
        for (id, rev) in ["a", "b"].iter().zip(revs) {
            let now_rev = s.relay_manifest((*id).into(), 0).await.unwrap().rev;
            assert_eq!(now_rev, rev, "{id}: no re-hydrate");
        }
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }
}
