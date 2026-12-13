# Relay Sharding (#386) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve each network from one or two controller-assigned relays, move networks between relays without losing reachability for more than one refresh, and let relays verify each network's CA themselves.

**Architecture:** `yip-ctrl` assigns relay pairs (sticky weighted HRW, region/ASN anti-affinity, pins), runs one-slot-at-a-time moves, and serves each relay a signed manifest of root set chains. `yip-rendezvous` pulls that manifest, verifies chains (self-certifying ids) or pins (legacy ids), and applies them. `yipd` registers with every relay in its list, tracks which relays found each peer, and fails over on self-lookup liveness.

**Tech Stack:** Rust workspace; rusqlite (yip-ctrl store); tokio; ed25519-dalek 3; blake3; serde/serde_json; boring/tokio-boring (relay HTTPS).

**Spec:** `docs/superpowers/specs/2026-12-13-relay-sharding-design.md` (read it first; it is binding).

## Global Constraints

- Branch `design/relay-sharding-386`, stacked on `feat/yip-ctrl-370` (#440). Never `--no-verify`, never force-push.
- Every commit passes the repo pre-commit hooks (fmt, clippy `-D warnings`, test, deny, shear). Build with `CARGO_TARGET_DIR=/home/zoa/.claude/jobs/ad4f88c1/tmp/review-target`.
- No new crates beyond: `yip-proto`, `ed25519-dalek = "3"`, `serde_json` added to `crates/yip-rendezvous`; `yip-proto`, `ed25519-dalek = "3"`, `serde_json` added to `bin/yip-rendezvous`; `yip-ctrl` as a dev-dependency of `yipd` (Task 14).
- `bin/yip-ctrl` keeps `#![forbid(unsafe_code)]`.
- UDP relay entries only (`ip:port`, `host:port`). `tls://`/`reality://` nodes keep today's single relay and ignore controller lists.
- Meshes without CA keys are never assigned relays.
- Constants (exact):
  - registration refresh 20 s ± 20% uniform jitter (16–24 s), always on
  - self-lookup answer timeout 2 s; 2 retries 2 s apart; 3 misses in a row = down
  - self-lookup every 5 s while a relay carries relayed traffic for this node
  - dwell default 50 s (2 × 20 s + 10 s), configurable
  - hydrate timeout 60 s; relay unhealthy when last pull older than 45 s
  - relay long-poll timeout 15 s; reconcile every 10 s; at most 50 moves in progress (configurable)
  - network id tag byte `0x59`; derivation domain `b"yip network id v1"`
  - manifest signing domain `b"yip-ctrl relay manifest v1\0"`
- HRW: `h` = first 8 bytes (LE u64) of BLAKE3(`mesh_id` ‖ `0x00` ‖ `relay_id`); `u = ((h >> 11) as f64 + 0.5) / (1u64 << 53) as f64`; score `-weight / u.ln()`.

## Review Focus

1. A relay process restarts with its roots dir intact but stale: it must not trust an old `rev` to skip deletions. Every boot requests `since=0` (full snapshot); the persisted rev is used only to refuse replays. Test in Task 9.
2. `yip-ctrl` restarts mid-move: the move resumes from its persisted phase, never republishes a list that skips a slot. Test in Task 6.
3. Controller sends a relay hostname that does not resolve, an empty list, 3 entries, or a `tls://` URI: `yipd` keeps its previous list and logs once. Test in Task 13.
4. A mesh with roots but no healthy active relay: no assignment, admin view says why, reconciler does not error or spin. Test in Task 6.
5. A node started with `--control` and no `rendezvous=`: peers added before the first relay list must start punching once relays arrive. Test in Task 13.

---

### Task 1: Self-certifying network ids and root set chains (`yip-membership`)

**Files:**
- Create: `crates/yip-membership/src/network_id.rs`
- Modify: `crates/yip-membership/src/lib.rs` (add `pub mod network_id;`)

**Interfaces:**
- Produces:
  - `pub const NETWORK_ID_TAG: u8 = 0x59;`
  - `pub fn network_id_from_ca(genesis: &[u8; 32]) -> [u8; 16]` — `0x59 || BLAKE3(b"yip network id v1" || genesis)[..15]`
  - `pub fn is_self_certifying(id: &[u8; 16]) -> bool` — `id[0] == NETWORK_ID_TAG`
  - `pub enum ChainError { Empty, GenesisMismatch, BadLink { index: usize }, VersionNotIncreasing { index: usize } }` (+ `Display`)
  - `pub fn verify_root_chain<'a>(id: &[u8; 16], chain: &'a [RootSet]) -> Result<&'a RootSet, ChainError>` — for a tagged id: some key `G` in `chain[0].roots` with `network_id_from_ca(G) == *id` and `chain[0].verify_rootset(&[G])`; each later link has a strictly higher `version` and `verify_rootset(keys of previous)`; returns the last. For an untagged id: links checked the same way, `chain[0]` must verify against its own keys (genesis check skipped).
  - `pub fn continues(pinned_keys: &[[u8; 32]], next: &RootSet) -> bool` — `next.verify_rootset(pinned_keys)`.

- [ ] **Step 1: Write failing tests** in `network_id.rs` `#[cfg(test)]`:
  - `derived_id_is_tagged_and_stable`: `network_id_from_ca(&[7;32])[0] == 0x59`; same input → same id; different key → different id.
  - `chain_of_one_signed_by_genesis_is_valid`
  - `genesis_that_does_not_derive_the_id_is_refused` → `Err(GenesisMismatch)`
  - `rotation_signed_by_previous_key_is_accepted` (G signs v1 listing G; G signs v2 listing G2; result is v2)
  - `link_not_signed_by_previous_keys_is_refused` → `Err(BadLink { index: 1 })`
  - `lower_or_equal_version_is_refused` → `Err(VersionNotIncreasing { index: 1 })`
  - `empty_chain_is_refused` → `Err(Empty)`
  - `untagged_id_skips_the_genesis_check`
- [ ] **Step 2:** Run `cargo test -p yip-membership network_id` — FAIL (module missing).
- [ ] **Step 3:** Implement the interfaces above.
- [ ] **Step 4:** Run `cargo test -p yip-membership network_id` — PASS.
- [ ] **Step 5:** Commit `feat(yip-membership): self-certifying network ids and root set chains (#386)`.

### Task 2: `yip-ca network-id`

**Files:** Modify `bin/yip-ca/src/main.rs` (usage text, dispatch, new `cmd_network_id`).

**Interfaces:** Consumes `yip_membership::network_id::network_id_from_ca`.

- [ ] **Step 1: Failing test** `network_id_prints_the_derived_id`: `cmd_network_id` with `--ca-public` = 64 hex of `[7;32]` returns the 32-hex string of `network_id_from_ca(&[7;32])`; a 63-char key is an error naming `--ca-public`.
- [ ] **Step 2:** Run `cargo test -p yip-ca network_id` — FAIL.
- [ ] **Step 3:** Add subcommand `yip-ca network-id --ca-public <hex32>` printing 32 lowercase hex chars and a newline; add it to the usage text with one line: "derive a self-certifying network id from the CA's public key; pass it as --network".
- [ ] **Step 4:** Test PASS.
- [ ] **Step 5:** Commit `feat(yip-ca): network-id prints a self-certifying network id (#386)`.

### Task 3: Wire and API types (`yip-proto`)

**Files:** Modify `crates/yip-proto/src/ctrl.rs`; every `NetmapDelta { .. }` literal in the workspace (20 sites: `rg -n "NetmapDelta \{" --type rust`).

**Interfaces — Produces** (all `#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]`):
- `RelayEndpoint { id: String, uri: String }`
- `NetmapDelta.relays: Option<Vec<RelayEndpoint>>` — `#[serde(default, skip_serializing_if = "Option::is_none")]`; all literals add `relays: None`.
- `CreateRelayRequest { id: String, uri: String, region: String, asn: u32, #[serde(default = "default_one")] weight: u32 }`
- `CreateRelayResponse { id: String, token: String }`
- `UpdateRelayRequest { status: Option<String>, weight: Option<u32>, region: Option<String>, asn: Option<u32> }` (all `#[serde(default)]`)
- `PutMeshRootsRequest { network_id: String, roots_hex: String }`
- `PinMeshRelaysRequest { relays: Option<Vec<String>> }` (`None` clears the pin)
- `MeshRelaysResponse { relays: Vec<String>, pinned: bool, moving: Option<MoveView>, note: Option<String> }`
- `MoveView { kind: String /* add_slot|replace_slot|remove_slot */, from: Option<String>, to: Option<String>, phase: String /* hydrate|dwell */ }`
- `RootsEntry { network_id: String, chain_hex: Vec<String> }` (oldest first)
- `RelayManifest { relay_id: String, rev: u64, full_snapshot: bool, upserts: Vec<RootsEntry>, removals: Vec<String> }`
- `SignedRelayManifest { manifest: RelayManifest, sig_hex: String }`
- `pub fn manifest_signing_bytes(m: &RelayManifest) -> Vec<u8>`: domain `b"yip-ctrl relay manifest v1\0"`, then `relay_id` (u16 BE len + bytes), `rev` (u64 BE), `full_snapshot` (u8), upsert count (u32 BE) and per upsert `network_id` (u16 len + bytes), chain count (u16 BE), each link (u32 BE len + bytes); removal count (u32 BE) and each (u16 len + bytes).

- [ ] **Step 1: Failing tests** in `ctrl.rs`:
  - `netmap_delta_without_relays_round_trips_and_omits_the_field` (serialized JSON has no `"relays"`; old JSON without it parses with `relays == None`)
  - `manifest_signing_bytes_change_with_every_field` (flip each field → bytes differ)
  - `manifest_signing_bytes_are_unambiguous`: upsert `("ab", ["c"])` vs `("a", ["bc"])` → different bytes.
- [ ] **Step 2:** `cargo test -p yip-proto` — FAIL.
- [ ] **Step 3:** Add the types and update all literals.
- [ ] **Step 4:** `cargo test --workspace --no-run && cargo test -p yip-proto` — PASS.
- [ ] **Step 5:** Commit `feat(yip-proto): relay lists and signed relay manifests (#386)`.

### Task 4: Relay assignment (`yip-ctrl`, pure)

**Files:** Create `bin/yip-ctrl/src/relay_assign.rs`; modify `bin/yip-ctrl/src/lib.rs`.

**Interfaces — Produces:**
- `pub struct RelayInfo { pub id: String, pub region: String, pub asn: u32, pub weight: u32, pub eligible: bool, pub keep: bool }` — `eligible` = may receive a new slot (active and healthy); `keep` = may stay in a slot (status `active`).
- `pub fn hrw_u(mesh_id: &str, relay_id: &str) -> f64` and `pub fn hrw_score(mesh_id: &str, r: &RelayInfo) -> f64` (formula in Global Constraints).
- `pub enum Step { AddSlot { to: String }, ReplaceSlot { from: String, to: String }, RemoveSlot { from: String } }` (`Clone, Debug, PartialEq, Eq, Serialize, Deserialize`)
- `pub struct Choice { pub step: Option<Step>, pub degraded: bool }` — `degraded` = no secondary with different region and ASN exists.
- `pub fn next_step(mesh_id: &str, current: &[String], pin: Option<&[String]>, relays: &[RelayInfo]) -> Choice`
- `pub fn apply_step(current: &[String], step: &Step, pin: Option<&[String]>) -> Vec<String>` — `ReplaceSlot` puts `to` in `from`'s position; `AddSlot` appends; `RemoveSlot` drops; if `pin` is set the result is ordered by pin order, others after.

Rules for `next_step` (exactly one step or none):
- Pinned: target = pin. If `current` lacks a pin member: `AddSlot` when `current.len() < 2`, else `ReplaceSlot` (from = first current relay not in pin). Else if `current` has a non-pin member: `RemoveSlot` it. Else none.
- Unpinned: a current relay with `keep == false` is replaced: candidate = highest-score `eligible` relay not in `current`, preferring different region **and** ASN from the surviving relay, then different region **or** ASN, then any. No candidate → `RemoveSlot` if `current.len() == 2`, else none. `current` empty → `AddSlot` best eligible. `current.len() == 1` and a candidate exists → `AddSlot` it (secondary). Two kept relays → none (sticky).

- [ ] **Step 1: Failing tests:**
  - `hrw_u_is_strictly_inside_zero_one` (h = 0 and h = u64::MAX via a helper `u_from_hash(h: u64) -> f64` exposed `pub(crate)`)
  - `higher_weight_wins_more_meshes` (1,000 mesh ids, weights 1 vs 3 → second relay primary for 65–85%)
  - `adding_a_relay_moves_nothing` (two kept relays, add a better-scoring eligible relay → `step == None`)
  - `a_drained_slot_is_replaced_and_the_other_kept` (`[A,B]`, A keep=false → `ReplaceSlot{from:A,..}`; never two steps)
  - `secondary_prefers_a_different_region_and_asn` / `falls_back_to_region_or_asn` / `falls_back_to_any_and_reports_degraded`
  - `pin_from_one_relay_expands_then_shrinks`: current `[A]`, pin `[B]` → `AddSlot{to:B}`; `apply_step` → `[B, A]`; then `RemoveSlot{from:A}` → `[B]`
  - `new_mesh_gets_primary_then_secondary`
  - `ineligible_relays_are_never_picked`
- [ ] **Step 2:** `cargo test -p yip-ctrl relay_assign` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(yip-ctrl): sticky weighted HRW relay assignment (#386)`.

### Task 5: Store schema v2 and relay/roots operations

**Files:** Create `bin/yip-ctrl/src/relay_store.rs` (the `op_*` functions); modify `bin/yip-ctrl/src/store.rs` (`SCHEMA_VERSION = 2`, tables, `StoreCmd` variants, `StoreHandle` async wrappers, `op_upload_cert` network-id check).

**Schema (added in `create_tables`):**
- `relays(id TEXT PRIMARY KEY, uri TEXT NOT NULL, region TEXT NOT NULL, asn INTEGER NOT NULL, weight INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'active', token_hash TEXT NOT NULL, manifest_rev INTEGER NOT NULL DEFAULT 0, applied_rev INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0, unhealthy INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`
- `mesh_roots(mesh_id TEXT PRIMARY KEY REFERENCES meshes(id) ON DELETE CASCADE, network_id TEXT NOT NULL, chain_json TEXT NOT NULL, updated_at INTEGER NOT NULL)`
- `mesh_relays(mesh_id TEXT PRIMARY KEY REFERENCES meshes(id) ON DELETE CASCADE, relays_json TEXT NOT NULL DEFAULT '[]', published INTEGER NOT NULL DEFAULT 0, pin_json TEXT, move_json TEXT)`
- `relay_manifest(relay_id TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE, network_id TEXT NOT NULL, rev INTEGER NOT NULL, removed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (relay_id, network_id))`

**Interfaces — Produces** (`StoreHandle` async methods, `StoreError` as today):
- `add_relay(req: CreateRelayRequest) -> Result<CreateRelayResponse, StoreError>` — token = 32 random bytes hex; stores the BLAKE3 hex of the token; `id` must match `[a-z0-9-]{1,64}`; duplicate → conflict error.
- `update_relay(id: String, req: UpdateRelayRequest) -> Result<(), StoreError>` — status ∈ {active, draining, offline}.
- `relay_by_token(token: String) -> Result<Option<String>, StoreError>` (constant-time compare of hashes).
- `put_mesh_roots(mesh_id: String, req: PutMeshRootsRequest) -> Result<u64, StoreError>` — refuse a mesh with empty `ca_pubkeys`; decode the root set; it must verify against the mesh's `ca_pubkeys`; append to the chain and run `verify_root_chain` on the result; the first upload fixes `network_id`, later uploads must repeat it; an id whose first byte is `0x59` that fails the genesis check is refused with "network id looks derived but does not match the CA key; use `yip-ca network-id`". Bumps the manifest entry (new `rev`) for every relay in `relays_json` and the move target.
- `pin_mesh_relays(mesh_id: String, req: PinMeshRelaysRequest) -> Result<(), StoreError>` — 1–2 known relay ids.
- `mesh_relays(mesh_id: String) -> Result<MeshRelaysResponse, StoreError>`
- `relay_manifest(relay_id: String, since: u64) -> Result<RelayManifest, StoreError>` — `full_snapshot = since == 0`; snapshot lists every non-removed entry with the mesh's full chain; delta lists entries with `rev > since` (removed → `removals`). `rev` = `relays.manifest_rev`.
- `ack_relay(relay_id: String, since: u64, now: u64) -> Result<(), StoreError>` — `applied_rev = max(applied_rev, min(since, manifest_rev))`; `last_seen = now`; `unhealthy = 0`.
- Internal helpers (used by Task 6): `manifest_upsert(conn, relay_id, network_id)` / `manifest_remove(conn, relay_id, network_id)` — each increments `relays.manifest_rev` and stamps the entry with it.
- `op_upload_cert`: if `mesh_roots` exists, the uploaded cert's `network_id` (hex) must equal it, else a bad-request error "certificate is for network X, mesh is network Y".

- [ ] **Step 1: Failing tests** (in `relay_store.rs`, in-memory store):
  - `a_v1_database_upgrades_to_v2` (open a db with `user_version = 1` and the v1 tables; reopen; new tables exist; version 2)
  - `relay_token_is_returned_once_and_authenticates`
  - `roots_for_a_mesh_without_ca_are_refused`
  - `derived_network_roots_chain_and_rotation` (tagged id: genesis ok; rotation signed by G accepted; rotation signed by a stranger refused)
  - `roots_rotation_bumps_every_serving_relay` (both slots and move target get `rev` > before)
  - `manifest_snapshot_then_delta_then_removal`
  - `ack_never_lowers_applied_rev` (ack 5 then ack 0 → 5)
  - `cert_for_another_network_is_refused_once_roots_exist`
- [ ] **Step 2:** `cargo test -p yip-ctrl relay_store` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test -p yip-ctrl` — PASS (including the existing "newer schema" test, now at 3).
- [ ] **Step 5:** Commit `feat(yip-ctrl): store relays, root set chains and relay manifests (#386)`.

### Task 6: Reconciler, moves, and relays in sync deltas

**Files:** Create `bin/yip-ctrl/src/relay_reconcile.rs`; modify `store.rs` (`StoreCmd::Reconcile`, `compute_sync_deltas` emits relays, `revision_log` kind `relays`).

**Interfaces:**
- Consumes: Task 4 `next_step`, `apply_step`, `RelayInfo`, `Step`; Task 5 helpers.
- Produces:
  - `pub struct MoveTimings { pub dwell_secs: u64 /*50*/, pub hydrate_timeout_secs: u64 /*60*/, pub unhealthy_after_secs: u64 /*45*/, pub max_moves: usize /*50*/ }` with `Default`.
  - `StoreHandle::reconcile(now: u64, t: MoveTimings) -> Result<ReconcileReport, StoreError>`; `pub struct ReconcileReport { pub started: usize, pub published: usize, pub finished: usize, pub abandoned: usize }`.
  - Persisted move (`move_json`): `{ step: Step, phase: "hydrate"|"dwell", started: u64, target_rev: u64, prev: Vec<String>, cleaned: bool }`.

Per mesh with roots, each `reconcile`:
1. Move in progress:
   - `hydrate`: if `to`'s `applied_rev >= target_rev` → set `relays_json = apply_step(..)`, `published = 1`, append `revision_log(kind='relays')` and bump the mesh revision (nodes get the list), `phase = dwell`, `started = now`. Else if `now - started > hydrate_timeout` → `manifest_remove(to)`, set `to`'s `unhealthy = 1`, clear the move.
   - `dwell`: if the step's `from` relay is `offline` and not yet `cleaned` → `manifest_remove(from)` now, `cleaned = true` (the move stays until the dwell ends). When `now - started >= dwell` → `manifest_remove(from)` if not cleaned (none for `AddSlot`), clear the move.
   - `RemoveSlot` starts directly in `dwell` (publishes at start).
   - First list for a mesh (`prev` empty): publish on hydrate and skip the dwell.
2. No move, and fewer than `max_moves` in progress fleet-wide → `next_step`; for `AddSlot`/`ReplaceSlot`: `manifest_upsert(to)`, `target_rev = to.manifest_rev`, `phase = hydrate`.
3. `RelayInfo.eligible` = status `active` && `unhealthy == 0` && `now - last_seen <= unhealthy_after`; `keep` = status `active`.
4. A mesh with roots and no possible step and no relays → `MeshRelaysResponse.note = "no healthy active relay"`.

`compute_sync_deltas`: a full snapshot includes `relays: Some(..)` when `published == 1`; a delta covering a `relays` revision includes `relays: Some(current)`.

- [ ] **Step 1: Failing tests** (fake `now`, short timings):
  - `one_relay_mesh_moves_add_then_remove` (pin `[B]` from `[A]`: hydrate waits for B's ack; publishes `[B,A]`; after dwell publishes `[B]`; A's manifest then has a removal for the network)
  - `published_lists_always_share_a_relay` (every consecutive published pair intersects across a drain of a 3-relay fleet)
  - `failed_hydrate_marks_unhealthy_and_picks_another` (C never acks; after 60 s C unhealthy, next reconcile targets D, not C)
  - `offline_skips_only_the_cleanup_wait` (A offline + B draining: A's manifest entry removed at once; no step on B until the A move's dwell elapsed)
  - `restart_resumes_a_move` (file db; reopen store mid-dwell; finishing works, no re-hydrate)
  - `mesh_without_healthy_relays_gets_a_note_and_no_error`
  - `moves_are_paced` (`max_moves = 2`, 5 meshes on a draining relay → at most 2 in progress)
  - `sync_snapshot_and_delta_carry_relays`
- [ ] **Step 2:** `cargo test -p yip-ctrl relay_reconcile` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test -p yip-ctrl` — PASS.
- [ ] **Step 5:** Commit `feat(yip-ctrl): move networks between relays one slot at a time (#386)`.

### Task 7: HTTP routes, manifest signing, reconcile timer

**Files:** Create `bin/yip-ctrl/src/relay_http.rs`; modify `http.rs` (route arms call into `relay_http`; `CtrlServerState` gains `relay_key: Option<Arc<ed25519_dalek::SigningKey>>` and `relay_hub: Arc<RelayHub>`), `main.rs` (flags, timer).

**Interfaces — Produces:**
- Flags: `--relay-signing-key <path>` (32-byte seed as 64 hex; created 0600 if missing; public key logged at start as `relay manifest key: <hex64>`); `--relay-dwell-secs`, `--relay-hydrate-timeout-secs`, `--relay-max-moves` (feed `MoveTimings`). Without `--relay-signing-key` the relay routes answer 404 and the reconciler does not run.
- `pub struct RelayHub` — per-relay `tokio::sync::watch::Sender<u64>`; `notify(relay_id, rev)`; `subscribe(relay_id) -> watch::Receiver<u64>`. Store ops that bump a manifest call it (pass the hub into `StoreHandle::open` the same way `PresenceHub` is passed).
- Routes (admin token as for other admin routes):
  - `POST /v1/admin/relays` → 200 `CreateRelayResponse`
  - `PATCH /v1/admin/relays/{id}` → 204
  - `PUT /v1/admin/meshes/{id}/roots` → 200 `{"revision":N}`
  - `PUT /v1/admin/meshes/{id}/relays` → 204
  - `GET /v1/admin/meshes/{id}/relays` → 200 `MeshRelaysResponse`
  - `GET /v1/admin/relay-key` → 200 `{"public_key":"<hex64>"}`
  - `GET /v1/relays/roots?since=N` with `Authorization: Bearer <token>` → acks `since`, then returns `SignedRelayManifest` at once if `manifest_rev > since` or `since == 0`, else waits up to 15 s on the hub and returns (possibly no entries, same rev). 401 on a bad token.
- `main.rs`: spawn a task calling `store.reconcile(now_unix(), timings)` every 10 s.

- [ ] **Step 1: Failing tests** (in `bin/yip-ctrl/tests/ctrl_integration_test.rs`, reusing `start_ctrl`/`http_json`; extend `start_ctrl` to pass a signing key):
  - `relay_pull_requires_its_token`
  - `relay_manifest_is_signed_by_the_logged_key` (verify `sig_hex` over `manifest_signing_bytes` with the key from `/v1/admin/relay-key`)
  - `relay_long_poll_returns_early_on_change` (pull with current rev; in parallel `PUT roots`; response arrives < 5 s with the upsert)
  - `admin_relay_routes_require_admin_token`
- [ ] **Step 2:** `cargo test -p yip-ctrl --test ctrl_integration_test relay` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS; `cargo test -p yip-ctrl` PASS.
- [ ] **Step 5:** Commit `feat(yip-ctrl): relay admin API and signed long-poll manifests (#386)`.

### Task 8: Manifest verification, chains and pins (`yip-rendezvous` lib)

**Files:** Create `crates/yip-rendezvous/src/ctrl_pull.rs`; modify `crates/yip-rendezvous/src/lib.rs`, `crates/yip-rendezvous/Cargo.toml`.

**Interfaces — Produces:**
- `pub enum PullError { BadSignature, WrongRelay, Replay { got: u64, have: u64 }, Io(std::io::Error) }`
- `pub fn verify_manifest<'a>(s: &'a SignedRelayManifest, ctrl_pub: &[u8; 32], relay_id: &str, have_rev: u64) -> Result<&'a RelayManifest, PullError>` — signature over `manifest_signing_bytes`, `relay_id` equality, refuse `rev < have_rev`.
- `pub enum EntryVerdict { Accept(RootSet), Refuse(String) }`
- `pub fn judge_entry(entry: &RootsEntry, pins_dir: &Path) -> EntryVerdict` — decode id and chain; tagged id → `verify_root_chain` only; legacy id → `verify_root_chain`, then pin rule: no pin file → accept; pin file exists → accept if the effective set's keys equal the pinned keys or `continues(pinned, effective)`, else refuse.
- `pub struct Applied { pub upserted: Vec<([u8; 16], Vec<[u8; 32]>)>, pub removed: Vec<[u8; 16]>, pub refused: Vec<(String, String)> }`
- `pub fn apply_manifest(dir: &Path, m: &RelayManifest) -> std::io::Result<Applied>` — per accepted upsert: write `.<id>.roots.tmp` (hex of the effective set + `\n`), fsync, `rename` to `<id>.roots`, write pin `.pins/<id>` (hex of each key, one per line; tmp + rename); removals unlink `<id>.roots` (never pins); `full_snapshot` also unlinks every `<hex32>.roots` not in the snapshot (never touches `.pins/` or files with other names). Returns what changed so the caller applies `set_network_roots` / `remove_network`.
- `pub fn load_rev(dir: &Path, relay_id: &str) -> u64` / `pub fn save_rev(dir: &Path, relay_id: &str, rev: u64) -> std::io::Result<()>` — file `.ctrl-rev`, content `"<relay_id> <rev>\n"`; another relay id or garbage → 0.
- `pub fn unpin(dir: &Path, network_id: &str) -> std::io::Result<bool>`

- [ ] **Step 1: Failing tests:**
  - `bad_signature_wrong_relay_and_replay_are_refused`
  - `tagged_network_refuses_a_foreign_genesis_on_first_sight`
  - `tagged_network_accepts_a_valid_rotation_chain`
  - `legacy_network_pins_on_first_sight_and_refuses_another_ca`
  - `legacy_rotation_signed_by_the_pin_is_accepted_and_repins`
  - `pins_survive_removal_and_full_snapshot`
  - `full_snapshot_removes_unlisted_roots_files_only`
  - `a_refused_entry_does_not_block_the_others`
  - `temp_files_are_invisible_to_roots_dir_scan` (write via `apply_manifest`; `RootsDir::scan` sees only final files)
- [ ] **Step 2:** `cargo test -p yip-rendezvous ctrl_pull` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(yip-rendezvous): verify relay manifests, root set chains and pins (#386)`.

### Task 9: Pull loop and flags (`yip-rendezvous` bin)

**Files:** Create `bin/yip-rendezvous/src/ctrl_pull_loop.rs`; modify `bin/yip-rendezvous/src/main.rs`, `bin/yip-rendezvous/Cargo.toml`.

**Interfaces:**
- Consumes: Task 8 API; `RendezvousServer::set_network_roots`, `remove_network`.
- Produces flags: `--ctrl-url <http(s)://host:port>`, `--relay-id <id>`, `--relay-token-file <path>`, `--ctrl-pubkey <hex64>`, optional `--ctrl-ca-file <pem>`; the first four come together, require `--roots-dir`, and are exclusive with `--roots`. `--unpin <network-id>` (with `--roots-dir`): runs `unpin`, prints the result, exits 0.
- Loop: the first request after every process start is `since=0` (Review Focus 1); then `since = rev`. On success: `verify_manifest(.., have_rev = load_rev(..))`, `apply_manifest`, apply in-process, then `save_rev`. Errors back off 1 s doubling to 30 s; log each distinct error at most once a minute. HTTP/1.1 `GET /v1/relays/roots?since=N`, `Authorization: Bearer <token>`, read timeout 25 s; `https://` via tokio-boring (system roots, or `--ctrl-ca-file`).

- [ ] **Step 1: Failing tests:**
  - `pull_flags_must_come_together_and_need_roots_dir` (arg parser unit tests)
  - `first_request_after_start_is_a_full_snapshot`
  - `rev_is_saved_only_after_apply` (unwritable dir → rev not saved; next request repeats the old `since`)
  - `loop_applies_a_manifest_served_by_a_fake_controller` (tokio test: tiny HTTP server returns a signed manifest; the server state then has the network)
- [ ] **Step 2:** `cargo test -p <package name in bin/yip-rendezvous/Cargo.toml>` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(yip-rendezvous): pull roots from yip-ctrl (#386)`.

### Task 10: `rendezvous_secondary` config

**Files:** Modify `bin/yipd/src/config.rs`.

**Interfaces — Produces:**
- `pub fn parse_rendezvous(val: &str) -> io::Result<Rendezvous>` — the existing `rendezvous=` value parser, extracted unchanged.
- `Config.rendezvous_secondary: Option<Rendezvous>`; key `rendezvous_secondary=`. Errors: without `rendezvous=` ("rendezvous_secondary needs rendezvous"); either entry `Tls`/`Reality` ("rendezvous_secondary needs UDP rendezvous entries"). A repeated `rendezvous=` keeps today's behaviour.

- [ ] **Step 1: Failing tests:** `secondary_rendezvous_parses`, `secondary_without_primary_is_an_error`, `secondary_with_tls_or_reality_is_an_error`, `repeated_rendezvous_still_replaces`.
- [ ] **Step 2:** `cargo test -p yipd secondary` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(yipd): rendezvous_secondary config key (#386)`.

### Task 11: `RelaySet`

**Files:** Create `bin/yipd/src/relay_set.rs`; modify `bin/yipd/src/lib.rs`.

**Interfaces — Produces:**
- Constants: `REG_JITTER_PCT: u64 = 20`, `SELF_LOOKUP_TIMEOUT_MS: u64 = 2_000`, `SELF_LOOKUP_MISSES_DOWN: u32 = 3`, `ACTIVE_PROBE_MS: u64 = 5_000`.
- `pub struct RelaySet` with:
  - `pub fn new(slots: Vec<(String, Box<dyn Rendezvous>)>) -> Self` (≤ 2; id = relay id or config URI)
  - `pub fn is_empty(&self) -> bool`, `pub fn len(&self) -> usize`, `pub fn addrs(&self) -> Vec<SocketAddr>`, `pub fn slot_of(&self, src: SocketAddr) -> Option<usize>`, `pub fn get(&mut self, i: usize) -> Option<&mut Box<dyn Rendezvous>>`
  - `pub fn due_registrations(&mut self, now_ms: u64) -> Vec<usize>` — slots whose jittered timer (16–24 s) elapsed or that never registered; the caller sends `register` to each, then calls `registered(i, now_ms)`.
  - `pub fn registered(&mut self, i: usize, now_ms: u64)` — schedules the next refresh and a self-lookup due now.
  - `pub fn due_self_lookups(&mut self, now_ms: u64, carrying: u8) -> Vec<usize>` — after a registration; a retry when 2 s passed without an answer (counting a miss); and every 5 s for slots in the `carrying` mask.
  - `pub fn on_self_answer(&mut self, i: usize, now_ms: u64)` — up, misses = 0.
  - `pub fn is_up(&self, i: usize) -> bool` (a slot starts up; down after 3 misses in a row)
  - `pub fn pick(&self, found: u8) -> Option<usize>` — lowest-index up slot in `found`; else lowest-index slot in `found`; else `None`.
  - `pub fn replace(&mut self, next: Vec<(String, Box<dyn Rendezvous>)>)` — keeps the state of slots whose id is unchanged; new slots are due at once.
  - `pub fn status(&self, now_ms: u64) -> Vec<RelayStatus>`; `pub struct RelayStatus { pub id: String, pub addr: SocketAddr, pub up: bool, pub last_answer_ms_ago: Option<u64> }` (`Serialize`).

- [ ] **Step 1: Failing tests** (fake `Rendezvous`):
  - `refresh_is_jittered_between_16_and_24_seconds` (1,000 draws)
  - `three_missed_self_lookups_mark_down_and_an_answer_brings_up`
  - `a_down_relay_is_detected_within_30s_idle_and_11s_carrying` (simulated clock, failure right after an answer)
  - `pick_prefers_the_primary_then_any_up_relay_in_found`
  - `replace_keeps_state_of_unchanged_relays_and_registers_new_ones_at_once`
- [ ] **Step 2:** `cargo test -p yipd relay_set` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS.
- [ ] **Step 5:** Commit `feat(yipd): RelaySet tracks one or two relays and their liveness (#386)`.

### Task 12: `PeerManager` on a `RelaySet`

**Files:** Modify `bin/yipd/src/peer_manager/mod.rs` (field `rendezvous` → `relays: RelaySet`; `rdv_server_addr` → `rdv_server_addrs: Vec<SocketAddr>`; `set_rdv_server_addr` → `set_rdv_server_addrs`; registration tick; `is_shard0_control_datagram`), `peer_manager/relay.rs` (`relay_wrap`, `maybe_lookup`, `on_rdv(src, dg, now_ms)`), `peer_manager/obf.rs`, `sharding.rs` and `tunnel.rs` (build from `rendezvous` + `rendezvous_secondary`; worker shards get all addresses), and test helpers that set `pm.rendezvous` (e.g. `rekey.rs:848`, `testutil.rs`).

**Interfaces:**
- Consumes: Task 11 `RelaySet`; Task 10 `rendezvous_secondary`.
- Produces:
  - per-peer `relay_found: u8` — bit `i` set when slot `i` returns a `PeerCandidate`/`PunchTo` for the peer or delivers `Relayed` from it.
  - `on_rdv(src, ..)`: a `PeerCandidate` with `node == local_node_id` → `relays.on_self_answer(slot, now)`, nothing else.
  - `maybe_lookup`: one `lookup` per up slot (all slots if none is up), one budget unit per round.
  - `relay_wrap`: `relays.pick(peer.relay_found)`, falling back to slot 0.
  - registration tick: `due_registrations` → `register` per slot (fresh signed record each); `due_self_lookups(now, carrying)` → `lookup(local_node_id)`; `carrying` = mask of slots a relayed peer currently uses.
  - the shard message that carries the rendezvous address to worker shards carries the address list instead.
  - TLS/REALITY: a `RelaySet` with one slot wrapping today's relay client; unchanged behaviour.

- [ ] **Step 1: Failing tests** (in `peer_manager/tests.rs`, using `testutil`):
  - `registers_with_both_relays`
  - `a_peer_found_on_the_secondary_is_relayed_there`
  - `relayed_traffic_moves_to_the_other_relay_when_the_primary_goes_down` (primary stops answering; within 11 s of simulated time `RelaySend` goes to the secondary)
  - `datagrams_from_either_relay_are_shard0_control`
- [ ] **Step 2:** `cargo test -p yipd peer_manager` — the new tests FAIL.
- [ ] **Step 3:** Implement; keep every existing test green (single-relay behaviour unchanged apart from always-on jitter).
- [ ] **Step 4:** `cargo test -p yipd` — PASS.
- [ ] **Step 5:** Commit `feat(yipd): register with and relay through one or two relays (#386)`.

### Task 13: Controller relay lists in `yipd`

**Files:** Modify `bin/yipd/src/ctrl_client.rs` (the sync thread resolves relay hostnames, rewriting `uri` to `ip:port`; unresolvable → drop the delta's `relays` and warn), `bin/yipd/src/ctrl_state.rs` (`NetmapCache` keeps the latest `relays`), `peer_manager/mod.rs` (`vet_netmap_delta` copies `relays` after validation; `apply_netmap_delta` calls `set_relay_list`), control-socket status (add `relays: Vec<RelayStatus>`).

**Interfaces — Produces:**
- `PeerManager::set_relay_list(&mut self, list: &[RelayEndpoint], now_ms: u64)` — 1–2 entries, each parsing via `config::parse_rendezvous` to `Udp`; otherwise keep the previous list and warn once per distinct list. A relay-only node (TLS/REALITY) ignores it and logs once. Builds a `ConfiguredServerRendezvous` per entry and calls `relays.replace`; pushes the addresses to worker shards; when the set goes from empty to non-empty, re-initialises the `PathState` of non-established peers so they start punching.
- Startup: cached `relays` (if any) override `rendezvous=` config.
- Status JSON gains `"relays": [{"id","addr","up","last_answer_ms_ago"}]`.

- [ ] **Step 1: Failing tests:**
  - `controller_relay_list_replaces_config` and `cached_list_is_used_after_restart`
  - `invalid_lists_are_ignored` (empty, 3 entries, `tls://`, unresolvable host)
  - `relay_only_node_ignores_controller_list`
  - `control_node_without_rendezvous_starts_punching_when_relays_arrive`
  - `status_lists_each_relay`
- [ ] **Step 2:** `cargo test -p yipd ctrl` — FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test -p yipd` — PASS.
- [ ] **Step 5:** Commit `feat(yipd): take the relay list from yip-ctrl (#386)`.

### Task 14: Acceptance test — move a network between two relays

**Files:** Create `bin/yipd/src/peer_manager/relay_move_tests.rs` (registered in `peer_manager/mod.rs` under `#[cfg(test)]`); add `yip-ctrl` as a `yipd` dev-dependency.

**Setup:** in-process `yip-ctrl` (real HTTP on loopback, `MoveTimings { dwell_secs: 3, hydrate_timeout_secs: 5, .. }`, reconcile every 1 s); two relays = `RendezvousServer` on loopback UDP sockets, each fed from the controller by the Task 9 pull loop (or by `verify_manifest` + `apply_manifest` driven from the test); a mesh with a derived network id (`network_id_from_ca`); two `yipd` `PeerManager`s with no direct path (testutil's blocked-direct network), so traffic relays. Shorten the refresh interval through the test hook existing tests use.

- [ ] **Step 1: Write the test** `network_moves_between_two_relays_without_losing_reachability`:
  - assign `[A]`; the nodes exchange a probe every 1 s (simulated or real time, whichever the harness allows).
  - pin `[B]`; the controller runs `[A]` → `[B, A]` → `[B]`.
  - assert: no probe goes unanswered for more than one refresh interval; afterwards relay A has no `<id>.roots` file and `registrations_in(id) == 0` after `REG_TTL_MS`; relay B serves both nodes.
- [ ] **Step 2: Write** `a_compromised_controller_cannot_plant_a_ca_on_a_new_relay`: the test (holding the controller's signing key) serves relay B a manifest for the derived network with a different CA's root set; B refuses it, and registrations signed by that CA are dropped.
- [ ] **Step 3:** Run `cargo test -p yipd relay_move` — PASS (fix integration bugs found here in the task that owns the code, with a regression test there).
- [ ] **Step 4:** Commit `test(yipd): move a network between two relays (#386)`.

### Task 15: Docs and changelog

**Files:** Modify `docs/02-configuration.md` (`rendezvous_secondary`; `yip-rendezvous` pull flags and `--unpin`; `yip-ctrl` relay flags), `CHANGELOG.md` (Unreleased: relay sharding, self-certifying network ids, `yip-ca network-id`), `docs/03-architecture.md` (one short section: relay assignment, moves, roots trust).

- [ ] **Step 1:** Write the docs; every flag and key from Tasks 2, 7, 9 and 10 appears with its default.
- [ ] **Step 2:** `rg -n "rendezvous_secondary|--relay-signing-key|--ctrl-pubkey|network-id" docs CHANGELOG.md` — each name found.
- [ ] **Step 3:** Commit `docs: relay sharding, pull mode and self-certifying network ids (#386)`.
