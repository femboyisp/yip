//! The relay reconciler (#386): moves each network from its current relay
//! list to the one [`next_step`] wants, one slot at a time.
//!
//! Every published list shares a relay with the one before it, so nodes never
//! lose reachability. A move's phase is persisted in `mesh_relays.move_json`,
//! so a restart resumes it.

use std::borrow::Cow;
use std::collections::HashMap;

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
/// Admin-view note for a mesh with a step to start while `--relay-max-moves`
/// moves are already in progress.
pub(crate) const NOTE_WAITING: &str = "waiting for a move slot (--relay-max-moves)";
/// Admin-view note for a pair without region and ASN diversity (or a single relay).
pub(crate) const NOTE_DEGRADED: &str = "no secondary relay in a different region and ASN";

const PHASE_HYDRATE: &str = "hydrate";
const PHASE_DWELL: &str = "dwell";

/// A relay as the reconciler sees it in one pass.
#[derive(Clone)]
struct Relay {
    info: RelayInfo,
    status: String,
    applied_rev: u64,
    /// Its last failure report was truncated: none of its acks proves it
    /// serves a network.
    truncated: bool,
}

fn load_relays(conn: &Connection, now: u64, t: MoveTimings) -> Result<Vec<Relay>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, region, asn, weight, status, unhealthy_until, last_seen, applied_rev,
                    report_truncated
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
                r.get::<_, bool>(8)?,
            ))
        })
        .map_err(internal)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, region, asn, weight, status, unhealthy_until, last_seen, applied_rev, truncated) =
            row.map_err(internal)?;
        let active = status == "active";
        let fresh = now.saturating_sub(last_seen.max(0) as u64) <= t.unhealthy_after_secs;
        out.push(Relay {
            info: RelayInfo {
                id,
                region,
                asn: u32::try_from(asn).unwrap_or(0),
                weight: u32::try_from(weight).unwrap_or(0),
                eligible: active && now >= unhealthy_until.max(0) as u64 && fresh && !truncated,
                keep: active,
            },
            status,
            applied_rev: applied_rev.max(0) as u64,
            truncated,
        });
    }
    Ok(out)
}

/// The relays of one pass, indexed by id, with their assignment view.
struct Fleet {
    relays: Vec<Relay>,
    /// `relays[i].info`, in the same order, for the assigner.
    infos: Vec<RelayInfo>,
    index: HashMap<String, usize>,
}

impl Fleet {
    fn new(relays: Vec<Relay>) -> Self {
        let infos = relays.iter().map(|r| r.info.clone()).collect();
        let index = relays
            .iter()
            .enumerate()
            .map(|(i, r)| (r.info.id.clone(), i))
            .collect();
        Self {
            relays,
            infos,
            index,
        }
    }

    fn find(&self, id: &str) -> Option<&Relay> {
        self.index.get(id).map(|&i| &self.relays[i])
    }

    /// No new slots for `id` for the rest of this pass.
    fn mark_ineligible(&mut self, id: &str) {
        if let Some(&i) = self.index.get(id) {
            self.relays[i].info.eligible = false;
            self.infos[i].eligible = false;
        }
    }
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

/// Most meshes one reconcile writer command handles; a pass is a series of
/// such commands, so other writer commands run between chunks.
pub const RECONCILE_CHUNK: usize = 256;

/// Advance every mesh with roots by at most one transition, in chunks of
/// [`RECONCILE_CHUNK`] meshes (tests; the store sends one command per chunk).
#[cfg(test)]
pub(crate) fn op_reconcile(
    conn: &Connection,
    presence: &PresenceHub,
    hub: &RelayHub,
    now: u64,
    t: MoveTimings,
) -> Result<ReconcileReport, StoreError> {
    let mut total = ReconcileReport::default();
    let mut after: Option<String> = None;
    loop {
        let (r, next) = op_reconcile_chunk(
            conn,
            presence,
            hub,
            now,
            t,
            after.as_deref(),
            RECONCILE_CHUNK,
        )?;
        total.add(&r);
        match next {
            Some(n) => after = Some(n),
            None => return Ok(total),
        }
    }
}

impl ReconcileReport {
    /// Add `other`'s counts to these.
    pub fn add(&mut self, other: &ReconcileReport) {
        self.started += other.started;
        self.published += other.published;
        self.finished += other.finished;
        self.abandoned += other.abandoned;
        self.failed += other.failed;
    }
}

/// Advance up to `limit` meshes with roots, in mesh id order after `after`,
/// by at most one transition each. Returns what it did and the cursor to
/// continue from (`None` once every mesh has been seen).
///
/// A mesh is first judged read-only: one with no move in progress, no step
/// to start and an unchanged note is skipped without a transaction or a
/// write. Each other mesh runs in its own transaction: an error is logged
/// and counted, and the other meshes still run. Relays and nodes are
/// notified of a mesh's changes after it commits.
pub(crate) fn op_reconcile_chunk(
    conn: &Connection,
    presence: &PresenceHub,
    hub: &RelayHub,
    now: u64,
    t: MoveTimings,
    after: Option<&str>,
    limit: usize,
) -> Result<(ReconcileReport, Option<String>), StoreError> {
    let mut fleet = Fleet::new(load_relays(conn, now, t)?);
    let limit_sql = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);
    // The chunk's rows, holds and failures in one query each: per-mesh
    // queries cost more than everything else a settled mesh needs. A mesh's
    // transaction changes only its own row and its own network's holds, and
    // failures change only between chunks, so these stay true for the chunk.
    let meshes = load_chunk(conn, after, limit_sql)?;
    let next = (meshes.len() >= limit.max(1))
        .then(|| meshes.last().map(|m| m.mesh_id.clone()))
        .flatten();
    let bars = match (meshes.first(), meshes.last()) {
        (Some(lo), Some(hi)) => ChunkBars::load(conn, &lo.mesh_id, &hi.mesh_id, now)?,
        _ => ChunkBars::default(),
    };
    // Uses the partial index on moving meshes: a few rows, not every mesh.
    let mut in_progress: usize = conn
        .prepare_cached(
            "SELECT COUNT(*) FROM mesh_relays m
             WHERE m.move_json IS NOT NULL
               AND EXISTS (SELECT 1 FROM mesh_roots r WHERE r.mesh_id = m.mesh_id)",
        )
        .map_err(internal)?
        .query_row([], |r| r.get::<_, i64>(0))
        .map_err(internal)?
        .max(0) as usize;

    let mut total = ReconcileReport::default();
    for raw in meshes {
        let mesh_id = raw.mesh_id.clone();
        let can_start = in_progress < t.max_moves;
        let res = needs_work(conn, raw, &fleet, &bars, can_start).and_then(|work| {
            let Some(work) = work else {
                return Ok(MeshOutcome::default());
            };
            let tx = conn.unchecked_transaction().map_err(internal)?;
            let out = reconcile_mesh(&tx, &mesh_id, now, t, &fleet, work)?;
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
            fleet.mark_ineligible(&id);
        }
        in_progress = in_progress.saturating_add_signed(out.moves);
        total.add(&out.report);
    }
    Ok((total, next))
}

/// What a mesh has for this pass to do.
enum Work {
    /// Advance its move in progress.
    Advance,
    /// Start a step or change its note (planned by [`plan_start`]; nothing
    /// is written between the plan and the transaction that carries it out,
    /// since every write runs on this one writer thread).
    Start(StartPlan),
}

/// What a mesh has for this pass to do, if anything: a move in progress,
/// or (when a move may start) a step to start or a note to change. Reads
/// only.
fn needs_work(
    conn: &Connection,
    raw: RawMesh,
    fleet: &Fleet,
    bars: &ChunkBars,
    can_start: bool,
) -> Result<Option<Work>, StoreError> {
    let mesh_id = raw.mesh_id.clone();
    let row = raw.parse()?;
    if row.mv.is_some() {
        return Ok(Some(Work::Advance));
    }
    let plan = plan_start(
        conn,
        &mesh_id,
        &row,
        fleet,
        bars.barred(&row.network_id),
        bars.failing(&row.network_id),
    )?;
    // No move may start now: the note says the mesh waits for one, so a
    // note never goes stale while moves are paced (#456).
    let plan = match plan {
        StartPlan::Begin(_) if !can_start => StartPlan::Idle(Some(NOTE_WAITING.to_string())),
        plan => plan,
    };
    Ok(match &plan {
        StartPlan::Idle(note) if note.as_deref() == row.note.as_deref() => None,
        _ => Some(Work::Start(plan)),
    })
}

/// The rev as of which `relay_id` reported `network_id` refused or not
/// loaded, if it currently does.
fn failed_since(
    conn: &Connection,
    relay_id: &str,
    network_id: &str,
) -> Result<Option<u64>, StoreError> {
    conn.prepare_cached("SELECT rev FROM relay_failures WHERE relay_id = ?1 AND network_id = ?2")
        .map_err(internal)?
        .query_row(params![relay_id, network_id], |r| r.get::<_, i64>(0))
        .optional()
        .map_err(internal)
        .map(|rev| rev.map(|r| r.max(0) as u64))
}

/// Hold `relay_id` out of `network_id`'s slots for
/// [`MoveTimings::unhealthy_hold_secs`] (expired holds are dropped).
fn hold(
    tx: &Transaction<'_>,
    relay_id: &str,
    network_id: &str,
    now: u64,
    t: MoveTimings,
) -> Result<(), StoreError> {
    let now_sql = now.min(i64::MAX as u64) as i64;
    let until = now
        .saturating_add(t.unhealthy_hold_secs)
        .min(i64::MAX as u64) as i64;
    tx.execute(
        "DELETE FROM relay_holds WHERE until <= ?1",
        params![now_sql],
    )
    .map_err(internal)?;
    tx.execute(
        "INSERT OR REPLACE INTO relay_holds (relay_id, network_id, until) VALUES (?1, ?2, ?3)",
        params![relay_id, network_id, until],
    )
    .map_err(internal)?;
    Ok(())
}

/// For one chunk's networks: the relays held out of each (after a failed
/// hydrate, until the hold ends) and those reporting it failed.
#[derive(Default)]
struct ChunkBars {
    held: HashMap<String, Vec<String>>,
    failing: HashMap<String, Vec<String>>,
}

impl ChunkBars {
    /// Holds and failures of the networks of meshes `lo..=hi`.
    fn load(conn: &Connection, lo: &str, hi: &str, now: u64) -> Result<Self, StoreError> {
        let now = now.min(i64::MAX as u64) as i64;
        let collect = |sql: &str, p: &[&dyn rusqlite::ToSql]| {
            let mut stmt = conn.prepare_cached(sql).map_err(internal)?;
            let rows = stmt
                .query_map(p, |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(internal)?;
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            for row in rows {
                let (net, relay) = row.map_err(internal)?;
                map.entry(net).or_default().push(relay);
            }
            Ok::<_, StoreError>(map)
        };
        Ok(Self {
            held: collect(
                "SELECT h.network_id, h.relay_id FROM mesh_roots r
                 JOIN relay_holds h ON h.network_id = r.network_id
                 WHERE r.mesh_id BETWEEN ?1 AND ?2 AND h.until > ?3",
                &[&lo, &hi, &now],
            )?,
            failing: collect(
                "SELECT f.network_id, f.relay_id FROM mesh_roots r
                 JOIN relay_failures f ON f.network_id = r.network_id
                 WHERE r.mesh_id BETWEEN ?1 AND ?2",
                &[&lo, &hi],
            )?,
        })
    }

    /// Relays that may not take a new slot for `network_id`: held out, or
    /// reporting it failed.
    fn barred(&self, network_id: &str) -> Vec<String> {
        let mut out: Vec<String> = self.held.get(network_id).cloned().unwrap_or_default();
        for id in self.failing(network_id) {
            if !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }

    /// Relays currently reporting `network_id` refused or not loaded.
    fn failing(&self, network_id: &str) -> &[String] {
        self.failing.get(network_id).map_or(&[], Vec::as_slice)
    }
}

/// Relays known to serve `network_id`: it is live in their manifest, they
/// have acked its rev with a complete failure report, and they do not
/// report it failed.
fn serving(conn: &Connection, network_id: &str) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT m.relay_id FROM relay_manifest m JOIN relays r ON r.id = m.relay_id
             WHERE m.network_id = ?1 AND m.removed = 0 AND r.applied_rev >= m.rev
               AND r.report_truncated = 0
               AND NOT EXISTS (SELECT 1 FROM relay_failures f
                               WHERE f.relay_id = m.relay_id AND f.network_id = m.network_id)",
        )
        .map_err(internal)?;
    let rows = stmt
        .query_map(params![network_id], |r| r.get(0))
        .map_err(internal)?;
    rows.collect::<Result<_, _>>().map_err(internal)
}

/// The relays of `among` that hold `network_id` live in their manifest,
/// report no failure for it, but have not acknowledged its rev yet: not
/// known to serve it, nor to fail it.
fn pending(
    conn: &Connection,
    network_id: &str,
    among: &[String],
) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT m.relay_id FROM relay_manifest m JOIN relays r ON r.id = m.relay_id
             WHERE m.network_id = ?1 AND m.removed = 0 AND r.applied_rev < m.rev
               AND NOT EXISTS (SELECT 1 FROM relay_failures f
                               WHERE f.relay_id = m.relay_id AND f.network_id = m.network_id)",
        )
        .map_err(internal)?;
    let rows = stmt
        .query_map(params![network_id], |r| r.get::<_, String>(0))
        .map_err(internal)?;
    let mut out = Vec::new();
    for r in rows {
        let id = r.map_err(internal)?;
        if among.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// A mesh's relay row.
struct MeshRow {
    network_id: String,
    current: Vec<String>,
    pin: Option<Vec<String>>,
    mv: Option<PersistedMove>,
    note: Option<String>,
}

fn load_mesh(tx: &Transaction<'_>, mesh_id: &str) -> Result<MeshRow, StoreError> {
    tx.execute(
        "INSERT OR IGNORE INTO mesh_relays (mesh_id) VALUES (?1)",
        params![mesh_id],
    )
    .map_err(internal)?;
    read_mesh(tx, mesh_id)
}

/// A mesh's relay row as stored, before its JSON is parsed. A mesh with
/// no `mesh_relays` row reads as one with the column defaults.
struct RawMesh {
    mesh_id: String,
    network_id: String,
    relays_json: Option<String>,
    pin_json: Option<String>,
    move_json: Option<String>,
    note: Option<String>,
}

const MESH_COLUMNS: &str = "r.mesh_id, r.network_id, m.relays_json, m.pin_json, m.move_json, m.note
     FROM mesh_roots r LEFT JOIN mesh_relays m ON m.mesh_id = r.mesh_id";

fn raw_mesh(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawMesh> {
    Ok(RawMesh {
        mesh_id: r.get(0)?,
        network_id: r.get(1)?,
        relays_json: r.get(2)?,
        pin_json: r.get(3)?,
        move_json: r.get(4)?,
        note: r.get(5)?,
    })
}

impl RawMesh {
    fn parse(self) -> Result<MeshRow, StoreError> {
        let mesh_id = &self.mesh_id;
        let corrupt = |what: &str, e: serde_json::Error| {
            StoreError::Internal(format!("stored {what} for mesh {mesh_id} is corrupt: {e}"))
        };
        Ok(MeshRow {
            current: match &self.relays_json {
                Some(j) => serde_json::from_str(j).map_err(|e| corrupt("relays", e))?,
                None => Vec::new(),
            },
            pin: self
                .pin_json
                .as_deref()
                .map(|j| serde_json::from_str(j).map_err(|e| corrupt("pin", e)))
                .transpose()?,
            mv: self
                .move_json
                .as_deref()
                .map(|j| serde_json::from_str(j).map_err(|e| corrupt("move", e)))
                .transpose()?,
            network_id: self.network_id,
            note: self.note,
        })
    }
}

/// Up to `limit` meshes with roots after `after`, in mesh id order.
fn load_chunk(
    conn: &Connection,
    after: Option<&str>,
    limit: i64,
) -> Result<Vec<RawMesh>, StoreError> {
    // Two statements, not `?1 IS NULL OR r.mesh_id > ?1`: the `OR` keeps
    // SQLite from seeking the primary key, so every chunk would scan and
    // sort every mesh.
    let sql = match after {
        Some(_) => {
            format!("SELECT {MESH_COLUMNS} WHERE r.mesh_id > ?1 ORDER BY r.mesh_id LIMIT ?2")
        }
        None => format!("SELECT {MESH_COLUMNS} WHERE ?1 IS NULL ORDER BY r.mesh_id LIMIT ?2"),
    };
    let mut stmt = conn.prepare_cached(&sql).map_err(internal)?;
    let rows = stmt
        .query_map(params![after, limit], raw_mesh)
        .map_err(internal)?;
    rows.collect::<Result<_, _>>().map_err(internal)
}

/// A mesh's relay row without creating it.
fn read_mesh(conn: &Connection, mesh_id: &str) -> Result<MeshRow, StoreError> {
    conn.prepare_cached(&format!("SELECT {MESH_COLUMNS} WHERE r.mesh_id = ?1"))
        .map_err(internal)?
        .query_row(params![mesh_id], raw_mesh)
        .map_err(internal)?
        .parse()
}

fn reconcile_mesh(
    tx: &Transaction<'_>,
    mesh_id: &str,
    now: u64,
    t: MoveTimings,
    fleet: &Fleet,
    work: Work,
) -> Result<MeshOutcome, StoreError> {
    let row = load_mesh(tx, mesh_id)?;
    let mut out = MeshOutcome::default();
    match (row.mv.clone(), work) {
        (Some(mv), _) => advance(tx, mesh_id, &row, mv, now, t, fleet, &mut out)?,
        (None, Work::Start(plan)) => start(tx, mesh_id, &row, now, fleet, plan, &mut out)?,
        (None, Work::Advance) => {}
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

/// Set the mesh's admin-view note, writing only when it changes.
fn set_note(
    tx: &Transaction<'_>,
    mesh_id: &str,
    row: &MeshRow,
    note: Option<&str>,
) -> Result<(), StoreError> {
    if row.note.as_deref() == note {
        return Ok(());
    }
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
    fleet: &Fleet,
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    let Some(from) = step_from(&mv.step) else {
        return Ok(());
    };
    if mv.cleaned {
        return Ok(());
    }
    match fleet.find(from) {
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
    fleet: &Fleet,
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    if mv.phase == PHASE_HYDRATE {
        let Some(to) = step_to(&mv.step).map(str::to_string) else {
            return Err(StoreError::Internal(format!(
                "mesh {mesh_id}: a remove_slot move cannot hydrate"
            )));
        };
        let Some(target) = fleet.find(&to) else {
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
        if target.applied_rev >= mv.target_rev
            && failed_since(tx, &to, &row.network_id)?.is_some_and(|rev| rev >= mv.target_rev)
        {
            // The relay acked the rev but refused the network or could not
            // load it: a failed hydrate. Take the network back and hold the
            // relay out of this network's slots.
            clean_up(tx, &to, &row.network_id, out)?;
            hold(tx, &to, &row.network_id, now, t)?;
            eprintln!(
                "yip-ctrl: relay {to} refused or could not load mesh {mesh_id}; \
                 no slot for it in this mesh for {} s",
                t.unhealthy_hold_secs
            );
            save_move(tx, mesh_id, None)?;
            out.report.abandoned += 1;
            out.moves = -1;
            return Ok(());
        }
        // A truncated failure report may have left this network out: such
        // an ack proves nothing, and the hydrate runs into its timeout.
        if target.applied_rev >= mv.target_rev && !target.truncated {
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
            clean_up_offline(tx, row, &mut mv, fleet, out)?;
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
    clean_up_offline(tx, row, &mut mv, fleet, out)?;
    if now.saturating_sub(mv.started) >= t.dwell_secs {
        if let (Some(from), false) = (step_from(&mv.step), mv.cleaned) {
            let from = from.to_string();
            // Before the old relay drops the network: if no listed relay
            // serves it (one failed during the dwell) and the old one
            // still does, put the previous list back (it shares the
            // listed relays) instead.
            let serving = serving(tx, &row.network_id)?;
            let none_serves = !row.current.iter().any(|id| serving.contains(id));
            // A listed relay that has not acknowledged its latest rev (a
            // roots rotation during the dwell) and reports no failure is
            // not known to fail: wait for it rather than restore (#456),
            // up to one hydrate timeout past the dwell.
            if none_serves
                && now.saturating_sub(mv.started)
                    <= t.dwell_secs.saturating_add(t.hydrate_timeout_secs)
                && !pending(tx, &row.network_id, &row.current)?.is_empty()
            {
                if mv.cleaned != was_cleaned {
                    save_move(tx, mesh_id, Some(&mv))?;
                }
                return Ok(());
            }
            if none_serves && serving.contains(&from) {
                eprintln!(
                    "yip-ctrl: no relay in mesh {mesh_id}'s new list serves its network; \
                     restoring {}",
                    mv.prev.join(", ")
                );
                publish(tx, mesh_id, &mv.prev, out)?;
                // The abandoned target is in no list now: take the network
                // back from it, as an abandoned hydrate does.
                if let Some(to) = step_to(&mv.step).filter(|to| !mv.prev.iter().any(|p| p == to)) {
                    clean_up(tx, to, &row.network_id, out)?;
                }
                save_move(tx, mesh_id, None)?;
                out.report.abandoned += 1;
                out.moves = -1;
                return Ok(());
            }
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

/// What [`start`] would do for a mesh with no move in progress.
enum StartPlan {
    /// Nothing to start; the mesh's note should read this.
    Idle(Option<String>),
    /// Start this step.
    Begin(Step),
}

fn plan_start(
    conn: &Connection,
    mesh_id: &str,
    row: &MeshRow,
    fleet: &Fleet,
    barred: Vec<String>,
    failing: &[String],
) -> Result<StartPlan, StoreError> {
    let pin = row.pin.as_deref().filter(|p| !p.is_empty());
    // A relay held out of this network, or reporting it failed, takes no
    // new slot in it; one reporting it failed is not kept in it either, so
    // a listed one is replaced (its replacement's hydrate goes through the
    // failure check). A pin overrides that: a pinned relay stays, noted.
    // Almost every mesh has neither: it borrows the pass's view as is.
    let infos: Cow<'_, [RelayInfo]> = if barred.is_empty() && failing.is_empty() {
        Cow::Borrowed(&fleet.infos)
    } else {
        Cow::Owned(
            fleet
                .infos
                .iter()
                .map(|r| {
                    let mut r = r.clone();
                    r.eligible &= !barred.contains(&r.id);
                    r.keep &= !failing.contains(&r.id);
                    r
                })
                .collect(),
        )
    };
    let eligible = |id: &str| {
        fleet.find(id).is_some_and(|r| r.info.eligible) && !barred.iter().any(|b| b == id)
    };
    let pinned_failing = pin.and_then(|p| {
        p.iter()
            .find(|id| row.current.contains(id) && failing.contains(id))
    });
    // `next_step` replaces the first non-kept slot it finds: offer it the
    // offline ones first, so a dead relay is replaced before a draining one.
    // Steps still apply to the real list.
    // A failing relay goes with the offline ones (#456): in a
    // `[draining a, failing b]` mesh with no spare relay, the step must
    // drop `b` (keeping `a`, which still serves) rather than offer `a`.
    let mut ordered = row.current.clone();
    ordered.sort_by_key(|id| {
        !(failing.contains(id) || fleet.find(id).is_some_and(|r| r.status == "offline"))
    });
    let choice = next_step(mesh_id, &ordered, pin, &infos);
    let Some(step) = choice.step else {
        if let Some(id) = pinned_failing {
            return Ok(StartPlan::Idle(Some(format!(
                "pinned relay {id} refused or could not load the network"
            ))));
        }
        let note = if row.current.is_empty() {
            Some(NOTE_NO_RELAY)
        } else {
            choice.degraded.then_some(NOTE_DEGRADED)
        };
        return Ok(StartPlan::Idle(note.map(str::to_string)));
    };
    if let Some(to) = step_to(&step) {
        // Unpinned picks are always eligible; a pin may name any relay.
        if !eligible(to) {
            return Ok(StartPlan::Idle(Some(match pin {
                Some(_) => format!("pinned relay {to} is not available"),
                None => NOTE_NO_RELAY.to_string(),
            })));
        }
    }
    if let Step::RemoveSlot { from } = &step {
        // Never publish a list without a relay known to serve the network,
        // even to drop an offline relay: that list would serve nobody.
        let left = apply_step(&row.current, &step, pin);
        let serving = serving(conn, &row.network_id)?;
        if !left.iter().any(|id| serving.contains(id)) {
            return Ok(StartPlan::Idle(Some(format!(
                "{} does not serve the network yet; keeping {from}",
                left.join(", ")
            ))));
        }
    }
    Ok(StartPlan::Begin(step))
}

fn start(
    tx: &Transaction<'_>,
    mesh_id: &str,
    row: &MeshRow,
    now: u64,
    fleet: &Fleet,
    plan: StartPlan,
    out: &mut MeshOutcome,
) -> Result<(), StoreError> {
    let pin = row.pin.as_deref().filter(|p| !p.is_empty());
    let step = match plan {
        StartPlan::Idle(note) => return set_note(tx, mesh_id, row, note.as_deref()),
        StartPlan::Begin(step) => step,
    };
    match step_to(&step) {
        Some(to) => {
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
            clean_up_offline(tx, row, &mut mv, fleet, out)?;
            save_move(tx, mesh_id, Some(&mv))?;
        }
    }
    set_note(tx, mesh_id, row, None)?;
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

/// Make the persisted relay times sane for a controller that just started
/// (#454). Times are kept as Unix seconds but measured in-process on a
/// monotonic clock ([`crate::clock::CtrlClock`]); a wall-clock step while
/// the controller was down cannot be told from real downtime, so:
///
/// - `last_seen` and any time in the future (the clock stepped back) are
///   clamped to `now`; health is judged only after the startup grace anyway;
/// - unhealthy and per-network holds end at most `unhealthy_hold_secs`
///   from now;
/// - every move in progress restarts its phase timer at `now`: a hydrate
///   gets a whole timeout after the restart (relays are still
///   reconnecting), and a dwell lasts at least its length again (longer is
///   always safe).
pub(crate) fn op_normalize_relay_times(
    conn: &Connection,
    now: u64,
    t: MoveTimings,
) -> Result<(), StoreError> {
    let now_sql = now.min(i64::MAX as u64) as i64;
    let hold_end = now
        .saturating_add(t.unhealthy_hold_secs)
        .min(i64::MAX as u64) as i64;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    tx.execute(
        "UPDATE relays SET last_seen = MIN(last_seen, ?1),
             unhealthy_until = MIN(unhealthy_until, ?2)",
        params![now_sql, hold_end],
    )
    .map_err(internal)?;
    tx.execute(
        "UPDATE relay_holds SET until = MIN(until, ?1)",
        params![hold_end],
    )
    .map_err(internal)?;
    let moves: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare("SELECT mesh_id, move_json FROM mesh_relays WHERE move_json IS NOT NULL")
            .map_err(internal)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)?
    };
    for (mesh_id, json) in moves {
        // A corrupt move is the reconciler's to report; leave it.
        let Ok(mut mv) = serde_json::from_str::<PersistedMove>(&json) else {
            continue;
        };
        if mv.started != now {
            mv.started = now;
            save_move(&tx, &mesh_id, Some(&mv))?;
        }
    }
    tx.commit().map_err(internal)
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
        op_ack_relay, op_ack_relay_report, op_add_relay, op_mesh_relays, op_pin_mesh_relays,
        op_put_mesh_roots, op_relay_manifest, op_update_relay, FailureReport,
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
            pq_keys: Default::default(),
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
                obf_psks_hex: Vec::new(),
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

    #[test]
    fn a_failing_relay_is_dropped_before_a_draining_one() {
        // #456: `[draining a, failing b]` and no spare relay: drop b.
        let f = fx();
        let (m, net) = settled_pair(&f, &mut 1_000);
        let mut now = 2_000;
        let list = view(&f.c, &m).relays;
        let (a, b) = (list[0].clone(), list[1].clone());
        set_status(&f.c, &a, "draining");
        ack(&f.c, &a, now);
        let report = FailureReport {
            ids: vec![net.clone()],
            truncated: false,
        };
        op_ack_relay_report(&f.c, &b, manifest_rev(&f.c, &b), now, &report).unwrap();
        now += 1;
        let r = tick(&f, now, T);
        assert_eq!(r.started, 1, "{:?}", view(&f.c, &m));
        assert_eq!(
            moving(&f.c, &m),
            Some(MoveView {
                kind: "remove_slot".into(),
                from: Some(b.clone()),
                to: None,
                phase: "dwell".into(),
            })
        );
        assert_eq!(view(&f.c, &m).relays, vec![a]);
    }

    #[test]
    fn a_restart_clamps_relay_times_and_restarts_move_timers() {
        let f = fx();
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        relay(&f.c, "b", "us", 2);
        let now = 10_000u64;
        // Written before a backward clock step: all in the future.
        f.c.execute(
            "UPDATE relays SET last_seen = ?1, unhealthy_until = ?2 WHERE id = 'a'",
            params![now as i64 + 3_000, now as i64 + 9_000],
        )
        .unwrap();
        f.c.execute(
            "UPDATE relays SET last_seen = ?1, unhealthy_until = ?2 WHERE id = 'b'",
            params![now as i64 - 20, now as i64 + 100],
        )
        .unwrap();
        f.c.execute(
            "INSERT INTO relay_holds (relay_id, network_id, until) VALUES ('a', ?1, ?2), ('b', ?1, ?3)",
            params![net, now as i64 + 50_000, now as i64 + 10],
        )
        .unwrap();
        let mv = PersistedMove {
            step: Step::AddSlot { to: "b".into() },
            phase: PHASE_HYDRATE.into(),
            started: now - 5_000,
            target_rev: 1,
            prev: vec!["a".into()],
            cleaned: false,
        };
        f.c.execute(
            "INSERT OR REPLACE INTO mesh_relays (mesh_id, relays_json, move_json) VALUES (?1, '[\"a\"]', ?2)",
            params![m, serde_json::to_string(&mv).unwrap()],
        )
        .unwrap();

        op_normalize_relay_times(&f.c, now, T).unwrap();
        let times = |id: &str| -> (i64, i64) {
            f.c.query_row(
                "SELECT last_seen, unhealthy_until FROM relays WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        let hold_end = (now + T.unhealthy_hold_secs) as i64;
        assert_eq!(times("a"), (now as i64, hold_end), "clamped");
        assert_eq!(times("b"), (now as i64 - 20, now as i64 + 100), "kept");
        let holds: Vec<(String, i64)> = {
            let mut stmt =
                f.c.prepare("SELECT relay_id, until FROM relay_holds ORDER BY relay_id")
                    .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(
            holds,
            vec![("a".into(), hold_end), ("b".into(), now as i64 + 10)]
        );
        let row = read_mesh(&f.c, &m).unwrap();
        assert_eq!(row.mv.unwrap().started, now, "the hydrate timer restarts");
        // So the hydrate does not time out on the first pass after it.
        let r = tick(&f, now + 1, T);
        assert_eq!(r.abandoned, 0);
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

    /// The relay pulls, has applied everything so far, and reports `nets`
    /// as refused or not loaded.
    fn ack_failed(c: &Connection, id: &str, now: u64, nets: &[&str]) {
        let report = FailureReport {
            ids: nets.iter().map(|s| (*s).to_string()).collect(),
            truncated: false,
        };
        op_ack_relay_report(c, id, manifest_rev(c, id), now, &report).unwrap();
    }

    fn held(c: &Connection, relay: &str, net: &str) -> bool {
        c.query_row(
            "SELECT COUNT(*) FROM relay_holds WHERE relay_id = ?1 AND network_id = ?2",
            params![relay, net],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            > 0
    }

    /// `[a]` with `b` pinned: the add_slot to `b` is hydrating.
    fn hydrating_to_b(f: &Fx, now: &mut u64) -> (String, String) {
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        settle(f, now, T, &mut HashMap::new());
        relay(&f.c, "b", "us", 2);
        pin(&f.c, &m, Some(&["b"]));
        ack_all(&f.c, *now);
        assert_eq!(tick(f, *now, T).started, 1);
        assert_eq!(moving(&f.c, &m).unwrap().phase, "hydrate");
        (m, net)
    }

    #[test]
    fn a_target_that_acks_with_the_network_refused_is_abandoned_and_held_out() {
        // Pin conflict, bad chain or over --max-networks: the relay acks the
        // rev but reports the network as failed. That is a failed hydrate,
        // not an applied one.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = hydrating_to_b(&f, &mut now);
        now += 5;
        ack(&f.c, "a", now);
        ack_failed(&f.c, "b", now, &[&net]);
        let r = tick(&f, now, T);
        assert_eq!((r.abandoned, r.published), (1, 0));
        assert_eq!(view(&f.c, &m).relays, ids(&["a"]));
        assert!(moving(&f.c, &m).is_none());
        assert!(removed_from(&f.c, "b", &net), "the network is taken back");
        assert!(held(&f.c, "b", &net));
        // Held out for this network: no new move to b, a stays.
        for _ in 0..20 {
            now += 10;
            ack_all(&f.c, now);
            let r = tick(&f, now, T);
            assert_eq!((r.started, r.published), (0, 0));
            assert_eq!(view(&f.c, &m).relays, ids(&["a"]));
        }
        assert_eq!(
            view(&f.c, &m).note.as_deref(),
            Some("pinned relay b is not available")
        );
        // After the hold the move is tried again.
        now += T.unhealthy_hold_secs;
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).started, 1);
    }

    #[test]
    fn a_target_whose_failure_comes_later_never_becomes_the_only_relay() {
        // b applies the network, [b, a] is published, then b reports it
        // failed (it restarted over --max-networks, say): the remove_slot
        // of a must not leave the mesh on b alone.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = hydrating_to_b(&f, &mut now);
        now += 5;
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).published, 1);
        assert_eq!(view(&f.c, &m).relays, ids(&["b", "a"]));
        for _ in 0..30 {
            now += 10;
            ack(&f.c, "a", now);
            ack_failed(&f.c, "b", now, &[&net]);
            tick(&f, now, T);
            let relays = view(&f.c, &m).relays;
            assert!(relays.contains(&"a".to_string()), "{relays:?}");
        }
        assert!(!removed_from(&f.c, "a", &net));
        // Once b serves the network, the move completes.
        for _ in 0..20 {
            now += 10;
            ack_all(&f.c, now);
            tick(&f, now, T);
        }
        assert_eq!(view(&f.c, &m).relays, ids(&["b"]));
    }

    /// `passes` reconcile passes 10 s apart: every relay pulls and applies
    /// all, and each `(relay, net)` in `failing` reports `net` failed (a
    /// full report). Returns every list `mesh` published, in order.
    fn run_failing(
        f: &Fx,
        now: &mut u64,
        mesh: &str,
        passes: usize,
        failing: &[(&str, &str)],
    ) -> Vec<Vec<String>> {
        let mut lists = vec![view(&f.c, mesh).relays];
        for _ in 0..passes {
            *now += 10;
            for id in relay_ids(&f.c) {
                let nets: Vec<&str> = failing
                    .iter()
                    .filter(|(r, _)| *r == id)
                    .map(|(_, n)| *n)
                    .collect();
                ack_failed(&f.c, &id, *now, &nets);
            }
            tick(f, *now, T);
            let list = view(&f.c, mesh).relays;
            if lists.last() != Some(&list) {
                lists.push(list);
            }
        }
        lists
    }

    /// A settled two-relay mesh on `a` (eu) and `b` (us).
    fn settled_pair(f: &Fx, now: &mut u64) -> (String, String) {
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "a", "eu", 1);
        relay(&f.c, "b", "us", 2);
        settle(f, now, T, &mut HashMap::new());
        let mut list = view(&f.c, &m).relays;
        list.sort();
        assert_eq!(list, ids(&["a", "b"]));
        (m, net)
    }

    #[test]
    fn a_truncated_report_is_never_taken_as_applied() {
        // The relay has more failures than one report carries: the
        // target's network may be among those left out, so its ack proves
        // nothing until a complete report arrives.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = hydrating_to_b(&f, &mut now);
        let truncated = FailureReport {
            ids: vec![format!("{:032x}", 0xdead)],
            truncated: true,
        };
        for _ in 0..8 {
            now += 10;
            ack(&f.c, "a", now);
            op_ack_relay_report(&f.c, "b", manifest_rev(&f.c, "b"), now, &truncated).unwrap();
            let r = tick(&f, now, T);
            assert_eq!(r.published, 0);
            assert_eq!(view(&f.c, &m).relays, ids(&["a"]));
        }
        // The hydrate timed out: abandoned, the network taken back from b.
        assert!(moving(&f.c, &m).is_none());
        assert!(removed_from(&f.c, "b", &net));
        // A complete report clears the flag: b is trusted again.
        now += T.unhealthy_hold_secs;
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).started, 1);
        now += 5;
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).published, 1);
        assert_eq!(view(&f.c, &m).relays, ids(&["b", "a"]));
    }

    #[test]
    fn a_target_over_its_network_limit_is_abandoned_for_that_network_only() {
        // b serves mesh 2 but is full: it reports mesh 1's network as not
        // loaded. Mesh 1's move to b is abandoned; mesh 2 keeps b.
        let f = fx();
        let mut now = 1_000;
        let (m2, net2) = mesh(&f.c, 2);
        relay(&f.c, "b", "us", 2);
        settle(&f, &mut now, T, &mut HashMap::new());
        assert_eq!(view(&f.c, &m2).relays, ids(&["b"]));
        let (m1, net1) = mesh(&f.c, 1);
        pin(&f.c, &m1, Some(&["b"]));
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).started, 1);
        now += 5;
        ack_failed(&f.c, "b", now, &[&net1]);
        let r = tick(&f, now, T);
        assert_eq!((r.abandoned, r.published), (1, 0));
        assert!(held(&f.c, "b", &net1));
        assert!(!held(&f.c, "b", &net2));
        assert_eq!(view(&f.c, &m2).relays, ids(&["b"]));
        assert!(!removed_from(&f.c, "b", &net2));
    }

    #[test]
    fn a_listed_relay_that_fails_the_network_is_replaced() {
        let f = fx();
        let mut now = 1_000;
        let (m, net) = settled_pair(&f, &mut now);
        relay(&f.c, "c", "ap", 3);
        let lists = run_failing(&f, &mut now, &m, 40, &[("b", &net)]);
        let last = lists.last().unwrap();
        assert!(!last.contains(&"b".to_string()), "{lists:?}");
        assert!(last.contains(&"a".to_string()) && last.contains(&"c".to_string()));
        assert!(
            lists.iter().all(|l| l.contains(&"a".to_string())),
            "a, which serves, stays throughout: {lists:?}"
        );
    }

    #[test]
    fn a_failing_relay_is_dropped_when_there_is_no_replacement() {
        let f = fx();
        let mut now = 1_000;
        let (m, net) = settled_pair(&f, &mut now);
        let lists = run_failing(&f, &mut now, &m, 20, &[("b", &net)]);
        assert_eq!(lists.last().unwrap(), &ids(&["a"]), "{lists:?}");
    }

    #[test]
    fn a_single_failing_relay_is_replaced_through_a_pair() {
        let f = fx();
        let mut now = 1_000;
        let (m, net) = mesh(&f.c, 1);
        relay(&f.c, "b", "us", 2);
        settle(&f, &mut now, T, &mut HashMap::new());
        assert_eq!(view(&f.c, &m).relays, ids(&["b"]));
        relay(&f.c, "c", "ap", 3);
        let lists = run_failing(&f, &mut now, &m, 40, &[("b", &net)]);
        assert_eq!(lists.last().unwrap(), &ids(&["c"]), "{lists:?}");
        assert!(lists
            .windows(2)
            .all(|w| w[0].iter().any(|x| w[1].contains(x))));
    }

    #[test]
    fn an_offline_relay_is_not_dropped_for_a_failing_one() {
        // [a, b] with a offline and b failing: removing a would publish
        // [b] alone, which serves nobody either way; keep a until a
        // relay that serves is in the list.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = settled_pair(&f, &mut now);
        set_status(&f.c, "a", "offline");
        let lists = run_failing(&f, &mut now, &m, 20, &[("b", &net)]);
        assert!(lists.iter().all(|l| l != &ids(&["b"])), "{lists:?}");
        // A healthy relay arrives: it replaces both in turn.
        relay(&f.c, "c", "ap", 3);
        let lists = run_failing(&f, &mut now, &m, 40, &[("b", &net)]);
        assert_eq!(lists.last().unwrap(), &ids(&["c"]), "{lists:?}");
    }

    #[test]
    fn a_relay_failing_during_the_dwell_brings_the_old_one_back() {
        // remove_slot published [b]; b then reports the network failed
        // before the dwell ends: the old relay a is not cleaned up but put
        // back, so the mesh is never left on a relay that serves nobody.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = hydrating_to_b(&f, &mut now);
        now += 5;
        ack_all(&f.c, now);
        tick(&f, now, T);
        now += T.dwell_secs;
        ack_all(&f.c, now);
        tick(&f, now, T);
        now += 10;
        ack_all(&f.c, now);
        tick(&f, now, T);
        assert_eq!(view(&f.c, &m).relays, ids(&["b"]));
        assert_eq!(moving(&f.c, &m).unwrap().kind, "remove_slot");
        now += T.dwell_secs;
        ack(&f.c, "a", now);
        ack_failed(&f.c, "b", now, &[&net]);
        let r = tick(&f, now, T);
        assert_eq!(r.abandoned, 1);
        assert_eq!(view(&f.c, &m).relays, ids(&["b", "a"]));
        assert!(!removed_from(&f.c, "a", &net));
        assert!(moving(&f.c, &m).is_none());
    }

    #[test]
    fn a_restore_during_the_dwell_takes_the_network_back_from_the_target() {
        // [a, b], a draining: replaced by c. During the dwell c and b both
        // report the network failed while a still serves it, so [a, b] is
        // put back, and c (in no list now) must drop the network.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = settled_pair(&f, &mut now);
        relay(&f.c, "c", "ap", 3);
        set_status(&f.c, "a", "draining");
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).started, 1);
        let mv = moving(&f.c, &m).unwrap();
        assert_eq!(
            (mv.kind.as_str(), mv.to.as_deref()),
            ("replace_slot", Some("c"))
        );
        now += 5;
        ack_all(&f.c, now);
        tick(&f, now, T);
        let mut list = view(&f.c, &m).relays;
        list.sort();
        assert_eq!(list, ids(&["b", "c"]));
        assert_eq!(moving(&f.c, &m).unwrap().phase, "dwell");
        now += T.dwell_secs;
        ack(&f.c, "a", now);
        ack_failed(&f.c, "b", now, &[&net]);
        ack_failed(&f.c, "c", now, &[&net]);
        let r = tick(&f, now, T);
        assert_eq!(r.abandoned, 1);
        let mut list = view(&f.c, &m).relays;
        list.sort();
        assert_eq!(list, ids(&["a", "b"]));
        assert!(!removed_from(&f.c, "a", &net));
        assert!(
            removed_from(&f.c, "c", &net),
            "the abandoned target drops the network"
        );
        assert!(moving(&f.c, &m).is_none());
    }

    #[test]
    fn a_rotation_during_the_dwell_does_not_restore_the_old_list() {
        // #456: [a, b], a draining, replaced by c. A roots rotation during
        // the dwell bumps b and c; neither has acknowledged it when the
        // dwell ends. Not known to fail: wait, then finish normally.
        let f = fx();
        let mut now = 1_000;
        let (m, net) = settled_pair(&f, &mut now);
        relay(&f.c, "c", "ap", 3);
        set_status(&f.c, "a", "draining");
        ack_all(&f.c, now);
        assert_eq!(tick(&f, now, T).started, 1);
        now += 5;
        ack_all(&f.c, now);
        tick(&f, now, T);
        assert_eq!(moving(&f.c, &m).unwrap().phase, "dwell");
        // The rotation (version 2, signed by the mesh's CA key(1)).
        let k = key(1);
        let addr = "192.0.2.1:4000".parse().unwrap();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: vec![(k.verifying_key().to_bytes(), addr)],
            version: 2,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = k.sign(&rootset_signing_body(&rs)).to_bytes();
        let mut buf = Vec::new();
        rs.encode(&mut buf);
        op_put_mesh_roots(
            &f.c,
            &m,
            PutMeshRootsRequest {
                network_id: net.clone(),
                roots_hex: hex_encode(&buf),
                obf_psks_hex: Vec::new(),
            },
        )
        .unwrap();
        now += T.dwell_secs;
        ack(&f.c, "a", now);
        let r = tick(&f, now, T);
        assert_eq!((r.abandoned, r.finished), (0, 0), "waiting");
        let mut list = view(&f.c, &m).relays;
        list.sort();
        assert_eq!(list, ids(&["b", "c"]));
        assert!(!removed_from(&f.c, "a", &net), "a is kept meanwhile");
        now += 5;
        ack_all(&f.c, now);
        let r = tick(&f, now, T);
        assert_eq!(r.finished, 1);
        assert!(removed_from(&f.c, "a", &net));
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
        assert!(
            !eligible(now),
            "a pull from 0 acknowledges nothing: not fresh, the hold stays"
        );
        // It applies its manifest (the removal) and acknowledges it.
        pull_stuck(&f.c, &c, manifest_rev(&f.c, &c), now);
        assert!(eligible(now), "eligible again after the hold and an ack");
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
        // The meshes left waiting say so (#456), not a stale reason.
        let waiting = mesh_ids(&f.c)
            .iter()
            .filter(|m| view(&f.c, m).note.as_deref() == Some(NOTE_WAITING))
            .count();
        assert_eq!(waiting, 3);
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
        let snap = |since| {
            op_compute_sync_deltas(
                &f.c,
                &f.presence,
                &mut Default::default(),
                &m,
                "viewer",
                since,
            )
            .unwrap()
        };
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

    #[test]
    fn a_pass_with_no_work_writes_nothing() {
        let f = fx();
        for n in 1..=5 {
            mesh(&f.c, n);
        }
        relay(&f.c, "a", "eu", 1);
        relay(&f.c, "b", "eu", 1);
        let mut now = 1_000;
        settle(&f, &mut now, T, &mut HashMap::new());
        // Settled: every mesh holds both relays, with the degraded note.
        for m in mesh_ids(&f.c) {
            let v = view(&f.c, &m);
            assert_eq!(
                (v.relays.len(), v.note.as_deref()),
                (2, Some(NOTE_DEGRADED))
            );
        }
        ack_all(&f.c, now);
        let before = f.c.total_changes();
        assert_eq!(tick(&f, now, T), ReconcileReport::default());
        assert_eq!(
            f.c.total_changes(),
            before,
            "a pass with no work writes nothing"
        );

        // A mesh with no relay to start on gets its note once.
        let f = fx();
        let (m, _) = mesh(&f.c, 1);
        assert_eq!(tick(&f, 1_000, T), ReconcileReport::default());
        assert_eq!(view(&f.c, &m).note.as_deref(), Some(NOTE_NO_RELAY));
        let before = f.c.total_changes();
        tick(&f, 1_010, T);
        assert_eq!(
            f.c.total_changes(),
            before,
            "an unchanged note is not rewritten"
        );
    }

    #[test]
    fn a_pass_runs_in_chunks_that_resume_after_a_cursor() {
        let f = fx();
        for n in 1..=5 {
            mesh(&f.c, n);
        }
        relay(&f.c, "a", "eu", 1);
        ack(&f.c, "a", 1_000);
        let ids = mesh_ids(&f.c);
        let (r, next) = op_reconcile_chunk(&f.c, &f.presence, &f.hub, 1_000, T, None, 2).unwrap();
        assert_eq!((r.started, next.as_deref()), (2, Some(ids[1].as_str())));
        assert!(moving(&f.c, &ids[0]).is_some() && moving(&f.c, &ids[1]).is_some());
        assert!(moving(&f.c, &ids[2]).is_none(), "past the chunk: untouched");
        let (r, next) =
            op_reconcile_chunk(&f.c, &f.presence, &f.hub, 1_000, T, next.as_deref(), 2).unwrap();
        assert_eq!((r.started, next.as_deref()), (2, Some(ids[3].as_str())));
        let (r, next) =
            op_reconcile_chunk(&f.c, &f.presence, &f.hub, 1_000, T, next.as_deref(), 2).unwrap();
        assert_eq!((r.started, next), (1, None));
        // Pacing spans chunks: the in-progress count is read per chunk.
        let f = fx();
        for n in 1..=5 {
            mesh(&f.c, n);
        }
        relay(&f.c, "a", "eu", 1);
        ack(&f.c, "a", 1_000);
        let t = MoveTimings { max_moves: 3, ..T };
        let (r1, next) = op_reconcile_chunk(&f.c, &f.presence, &f.hub, 1_000, t, None, 2).unwrap();
        let (r2, _) =
            op_reconcile_chunk(&f.c, &f.presence, &f.hub, 1_000, t, next.as_deref(), 2).unwrap();
        assert_eq!(r1.started + r2.started, 3);
    }

    #[tokio::test]
    async fn the_store_runs_a_pass_as_several_writer_commands() {
        use crate::store::StoreHandle;
        use std::sync::Arc;
        use yip_proto::ctrl::CreateMeshRequest;

        let s = StoreHandle::open(
            std::path::Path::new(":memory:"),
            Arc::new(PresenceHub::new()),
            Arc::new(RelayHub::new()),
        )
        .unwrap();
        let mut meshes = Vec::new();
        for n in 20..25u8 {
            let k = key(n);
            let pk = k.verifying_key().to_bytes();
            let m = s
                .create_mesh(CreateMeshRequest {
                    name: format!("m{n}"),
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
                    obf_psks_hex: Vec::new(),
                },
            )
            .await
            .unwrap();
            meshes.push(m);
        }
        s.add_relay(CreateRelayRequest {
            id: "a".into(),
            uri: "a.example:4000".into(),
            region: "eu".into(),
            asn: 1,
            weight: 1,
        })
        .await
        .unwrap();
        s.ack_relay("a".into(), 0, 1_000, FailureReport::default())
            .await
            .unwrap();
        // Two meshes per writer command: three commands cover all five.
        let r = s.reconcile_in_chunks(1_000, T, 2).await.unwrap();
        assert_eq!(r.started, 5);
        for m in meshes {
            assert!(s.mesh_relays(m).await.unwrap().moving.is_some());
        }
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
                obf_psks_hex: Vec::new(),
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
                    let rev = s.relay_manifest(id.into(), 0, None).await.unwrap().rev;
                    s.ack_relay(id.into(), rev, now, FailureReport::default())
                        .await
                        .unwrap();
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
                v.push(s.relay_manifest(id.into(), 0, None).await.unwrap().rev);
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
            let now_rev = s.relay_manifest((*id).into(), 0, None).await.unwrap().rev;
            assert_eq!(now_rev, rev, "{id}: no re-hydrate");
        }
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `meshes` settled meshes (two listed relays, each pair differing in
    /// region and ASN, nothing to do) over `relays` fresh active relays,
    /// written straight into the tables.
    fn settled_fleet(meshes: usize, relays: usize) -> Fx {
        let f = fx();
        let tx = f.c.unchecked_transaction().unwrap();
        {
            let mut add = tx
                .prepare(
                    "INSERT INTO relays (id, uri, region, asn, weight, status, token_hash,
                                         last_seen, applied_rev, created_at)
                     VALUES (?1, '192.0.2.9:4000', ?2, ?3, 1, 'active', ?1, ?4, 0, 0)",
                )
                .unwrap();
            for i in 0..relays {
                add.execute(params![
                    format!("r{i:05}"),
                    format!("region{}", i % 10),
                    64_500 + (i % 7) as i64,
                    1_000i64
                ])
                .unwrap();
            }
            let mut mesh = tx
                .prepare(
                    "INSERT INTO meshes (id, name, ca_pubkeys_json, created_at)
                     VALUES (?1, 'm', '[]', 0)",
                )
                .unwrap();
            let mut roots = tx
                .prepare(
                    "INSERT INTO mesh_roots (mesh_id, network_id, chain_json, updated_at)
                     VALUES (?1, ?2, '[]', 0)",
                )
                .unwrap();
            let mut list = tx
                .prepare(
                    "INSERT INTO mesh_relays (mesh_id, relays_json, published)
                     VALUES (?1, ?2, 1)",
                )
                .unwrap();
            for m in 0..meshes {
                let id = format!("{m:032x}");
                mesh.execute(params![id]).unwrap();
                roots.execute(params![id, format!("f{m:031x}")]).unwrap();
                let a = m % relays;
                let b = (a + 1) % relays;
                let pair =
                    serde_json::to_string(&[format!("r{a:05}"), format!("r{b:05}")]).unwrap();
                list.execute(params![id, pair]).unwrap();
            }
        }
        tx.commit().unwrap();
        f
    }

    /// One whole pass over a settled fleet: nothing to do, and how long it took.
    fn timed_pass(f: &Fx) -> std::time::Duration {
        let started = std::time::Instant::now();
        let r = tick(f, 1_000, T);
        let took = started.elapsed();
        assert_eq!(
            r,
            ReconcileReport::default(),
            "a settled fleet has nothing to do"
        );
        took
    }

    #[test]
    fn a_pass_over_a_settled_fleet_is_quick() {
        // 10,000 meshes over 500 relays; scaled down from the target
        // (100,000 meshes, see the ignored test below) so it runs on every
        // build. A pass must finish well inside RECONCILE_INTERVAL even
        // unoptimised and under load.
        let f = settled_fleet(10_000, 500);
        let took = timed_pass(&f);
        eprintln!("settled pass: 10,000 meshes x 500 relays in {took:?}");
        assert!(took < crate::relay_http::RECONCILE_INTERVAL / 4, "{took:?}");
    }

    /// The target scale. Run with
    /// `cargo test --release -p yip-ctrl a_pass_at_full_scale -- --ignored --nocapture`.
    #[test]
    #[ignore = "slow: 100,000 meshes"]
    fn a_pass_at_full_scale_fits_the_interval() {
        let f = settled_fleet(100_000, 500);
        let took = timed_pass(&f);
        eprintln!("settled pass: 100,000 meshes x 500 relays in {took:?}");
        assert!(took < crate::relay_http::RECONCILE_INTERVAL / 4, "{took:?}");
    }
}
