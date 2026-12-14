# Spreading networks across many relays (#386): design

Status: draft for review. Stacked on #440 (`yip-ctrl`, #370).

> **Task 15 (docs) update:** §3, §4 and §6 now match the implementation on the
> branch. Changed passages are marked *(Implemented as: ...)*. Where the spec
> and the code differed, the code is what the operator documentation
> (`docs/02-configuration.md`) describes.

## Why

One `yip-rendezvous` relay cannot hold every network. #386 sizes the target at
100,000 networks × 5,000 nodes = 500M registrations. #387 measured about
9,000–12,600 first registrations a second per core and about 0.73 KB per
registration; #385's known-certificate path makes refreshes cheaper (one
signature, not two). Either way that is hundreds to a thousand-plus relays,
each owning a slice of the networks.

Today each `yipd` has exactly one `rendezvous=`. A relay outage leaves a node
unable to find new peers, and anything relayed through it stops.

## Who it is for

Both deployments, with one mechanism:

- **Hosted fleet** (yipmesh.tech): many relays in several regions, run by one
  operator behind one `yip-ctrl`.
- **Self-hosters and enterprises**: their own relays, pinned to their own
  networks, with or without `yip-ctrl`.

## Decisions already made

1. **`yipd` never hashes.** It consumes an explicit, ordered relay list
   `[primary, secondary]` from `yip-ctrl` or `yipd.conf`.
2. **`yip-ctrl` owns assignment.** Default: weighted rendezvous (HRW) hashing
   over its relay pool. A pinned network skips the hash.
3. **Register with both relays (option A).** Every node registers with every
   relay in its list. Any two nodes with lists that share a relay can always
   find each other; no relay-to-relay sync. Cost: 2× registrations.
4. **Relays pull their `.roots` from `yip-ctrl`.** A newly booted relay
   hydrates itself; `yip-ctrl` tracks no push retries.

## Goals

- A network is served by one or two relays; nodes fail over with no
  partition.
- A network moves between relays with no member losing reachability for more
  than one refresh interval (20 s).
- Relays in a pair sit in different regions and different networks (ASNs)
  where the pool allows it.
- Operators can pin a network to named relays, and drain a relay.
- Works without `yip-ctrl`: a self-hoster lists 1–2 relays in config.

## Non-goals (follow-up issues)

| Follow-up | Why not here |
|---|---|
| Home relay for relayed traffic (lowest-RTT relay per node) | Changes the relay data path; own protocol work |
| UDP primary paired with a REALITY secondary, with per-transport failover, MTU and FEC rules | Its own datapath design |
| Bring-your-own relay pools, relay identity certificates, tenant isolation | Its own security design |
| Load-bounded placement (capacity caps by node count, hysteresis) | Needs per-network node counts from relays |
| Resumption tokens, compact registration slots, eBPF/io_uring receive paths | Performance work, judged against #387's benchmark |
| Overload backpressure (`Overloaded`), `NetworkMoved` hints, per-network peer-cap overrides | Protocol additions that build on this |

The structures below leave room for each; for example, a relay `pool` column
can be added later without changing what existing rows mean.

## Anti-goals

- Client-side hashing or shipping the relay fleet list to nodes. A node only
  ever learns its own network's 1–2 relays.
- Relay-to-relay registration sync.
- Any path where a relay accepts a `.roots` file it cannot attribute to
  `yip-ctrl`. A relay trusts a `.roots` file only against the CA keys inside
  that same file (`roots_dir.rs`), so whoever writes it decides who may
  register in that network.
- Letting the controller's signing key decide a network's CA. That key may
  move networks between relays (an outage at worst); it must not be able to
  let another CA's nodes into a network (see §6).
- A move that replaces both relays of a network in one step.

## Constraints from the code today

- `yipd`: `PeerManager` holds `rendezvous: Option<Box<dyn Rendezvous>>`
  (one). Rendezvous and membership run on shard 0 (#368/#314). Config
  accepts UDP `ip:port`, `host:port`, `tls://` and `reality://` for one
  `rendezvous=`.
- Relay forwarding: `RelaySend` reaches only a destination registered on the
  **same** relay (`server.rs`, `Message::RelaySend`).
- A relay keeps a registration for `REG_TTL_MS` = 60 s; `yipd` refreshes
  every 20 s.
- `yip-rendezvous --roots-dir` rescans every 10 s (`ROOTS_RESCAN_INTERVAL`),
  applies changed files, keeps a network's last good roots if its file stops
  parsing, and drops a network only when its file is deleted. Writers must
  write a temp file and `rename(2)` it in.
- In-process API: `RendezvousServer::set_network_roots`, `remove_network`,
  `registrations_in`.
- `yip-ctrl` stores a mesh's `ca_pubkeys` but no signed `RootSet`.
  `NetmapDelta` (NDJSON on `/v1/meshes/{id}/sync`) carries peers and
  addresses, nothing about relays. `NetworkTicket` is only created and
  displayed; nothing configures a running `yipd` from one.
- The protocol has no registration ack: a relay answers `Register` /
  `RegisterSigned` with nothing (`proto.rs`, `server.rs`).
- A relay keys each signed registration by `record.cert.network_id`, which
  `yip-ca` stamps from its `--network` flag. `RootSet` carries no network id.
- `tls://` and `reality://` put a node in relay-only mode, fixed when
  `PeerManager` is built: a relay thread owns registration and `Lookup` is
  never sent (`rendezvous.rs`, `sharding.rs`).
- A second `rendezvous=` line silently replaces the first (`config.rs`).
- Limits (#385): `MAX_PER_NETWORK` 8,192, `MAX_NETWORKS` 100,000 per relay.

## Approaches considered

For registration, the core choice:

| | How | Cost | Risk |
|---|---|---|---|
| **A. Both relays (chosen)** | Register with every relay in the list | 2× registration load and memory | None: lists that share a relay always connect; a move is one slot at a time |
| B. Primary, secondary on failure | Register with primary; switch after missed refreshes | 1× | Nodes that fail over at different times are split for up to ~1 min; moves need all nodes to switch together |
| C. Relay pairs sync | Relays copy registrations to each other | ~1× from clients, plus relay traffic | New protocol and consistency problems |

For assignment: client-side hashing (rejected: ring drift across `yipd`
versions, leaks the fleet), explicit map only (works, but every network needs
a hand-made entry), **server-side HRW with pins (chosen)**. Among hash
schemes, HRW over Maglev or AnchorHash: assignment runs at control-plane rate,
HRW handles weights exactly, gives a full ranking to pick a second relay
from, and moves the minimum number of networks when a relay comes or goes.

## Design

### 1. `yipd`: a relay list

- **Scope:** UDP relay entries (`ip:port`, `host:port`). A node configured
  with `tls://` or `reality://` keeps today's single relay and ignores a
  controller list (logged once). *(Pending: see Open questions.)*
- **Sources, in precedence order:** the controller's list (latest
  `NetmapDelta` that carries one), else config. A node started with
  `--control` and no `rendezvous=` builds its relay set from the first
  delta that carries a list. *(Call: tickets are dropped as a source; no
  join-from-ticket flow exists.)*
- **Config:** new key `rendezvous_secondary=`, same syntax as
  `rendezvous=`. It is a config error without `rendezvous=`. A repeated
  `rendezvous=` keeps today's behaviour, so an existing config can't silently
  become a two-relay config. *(Call.)*
- **Registration:** one `Rendezvous` instance per list entry, all on shard 0.
  Each refreshes on its own timer: 20 s ± 20% uniform jitter (16–24 s). When
  the list changes, a new relay gets a registration immediately, not at the
  next tick; a relay dropped from the list gets no more refreshes (its entry
  expires after `REG_TTL_MS`).
- **Lookup:** sent to every relay in the list. Every answer is kept: each
  peer records the set of relays that answered "found" (a 2-bit set). The
  first answer is used for hole punching at once; later answers only add to
  the set.
- **Liveness:** after each refresh, `yipd` sends a `Lookup` for its own node
  id to that relay; a `PeerInfo` answer means the relay is alive and holds
  the registration. No wire change, so it works against older relays.
  *(Call.)*
  - No answer within 2 s: retry twice, 2 s apart. Three misses in a row mark
    the relay down; it is up again at its next answer.
  - While a relay carries relayed traffic for this node, the self-lookup
    also runs every 5 s, not only after refreshes. Detection is then at
    most about 11 s; for an idle relay, at most one refresh plus 6 s (30 s).
- **Relayed data:** `RelaySend` goes to a relay in the peer's "found" set,
  preferring the primary. When that relay goes down, traffic moves at once
  to the other relay in the set, with no new lookup.
- **Persistence:** the latest controller list is saved with #440's state
  cache (`ctrl_state.rs`), so a node restarting during a `yip-ctrl` outage
  uses its last list, not a stale config entry from before a move.
- **Backward compatibility:** a node with one relay behaves exactly as today.
  An older `yipd` ignores the new `relays` field (serde default) and keeps
  its configured relay.
  *(Implemented as: not exactly as today. A single-relay node now always
  jitters its registration refresh (16–24 s instead of a fixed interval)
  and, after each registration, looks itself up at the relay with retries
  (2 s timeout, 2 retries) for its status row; it runs no 5 s carrying
  probes, since it has nothing to fail over to.)*
- **Visibility:** the control socket's status lists each relay with its
  state (up or down, time of the last self-lookup answer).

### 2. Wire and API additions (`yip-proto`)

- `RelayEndpoint { id: String, uri: String }`. `uri` uses exactly
  `yipd.conf`'s `rendezvous=` syntax, so `yipd` parses it with the existing
  parser.
- `NetmapDelta.relays: Option<Vec<RelayEndpoint>>` (1–2 entries).
  `Some` replaces the node's list; `None` leaves it unchanged. Snapshots
  always include it once the mesh has an assignment.

### 3. `yip-ctrl`: relays and assignment

**Store** (same SQLite style as #440's `store.rs`):

- `relays`: `id`, `uri`, `region`, `asn`, `weight` (positive integer,
  default 1), `status` (`active` | `draining` | `offline`),
  `token_hash`, `applied_rev`, `last_seen`.
  *(Implemented as: the same, plus `manifest_rev`, `unhealthy_until` and
  `report_truncated`; side tables `relay_manifest` (per relay and network:
  upserted or removed), `relay_failures` (networks a relay reported failed)
  and `relay_holds` (a relay held out of one network). `weight` is a
  non-negative integer: 0 means the relay keeps the slots it already holds
  but takes no new ones (not a drain); a pin may still name a weight-0 relay,
  since pins bypass the scored pick.)*
- `mesh_relays`: `mesh_id`, current `[primary, secondary]`, an optional
  in-progress move (`from`, `to`, `phase`, `phase_started`), and an optional
  pin.
- `mesh_roots`: `mesh_id`, the mesh's signed `RootSet` bytes, its
  rendezvous network id (16 bytes).
  *(Implemented as: `mesh_roots` holds the mesh's network id and its root set
  **chain** (§6), oldest first, not one root set.)*

**Admin API** (admin auth as in #440):

- `POST /v1/admin/relays`: add a relay; returns its pull token once.
- `PATCH /v1/admin/relays/{id}`: change `status`, `weight`, `region`, `asn`.
- `PUT /v1/admin/meshes/{id}/roots` (first upload or rotation; body
  `{"network_id": "<hex32>", "roots_hex": "<one signed RootSet>"}`, answer
  `{"revision": <root set version>}`; *(Implemented as: each call appends one
  root set to the chain; see §6)*): bumps the
  manifest `rev` of every relay serving the mesh (both slots and any move
  target), so they apply the new root set on their next long-poll return.
  Upload the mesh's signed `RootSet`
  **and its network id** (32 hex chars, the value the CA was started with
  as `--network`). Refused unless the root set verifies against the mesh's
  `ca_pubkeys`. When a node uploads its certificate (#440's cert upload),
  `yip-ctrl` checks the certificate's `network_id` matches and refuses it
  otherwise, so a wrong id shows up at once instead of as silently dropped
  registrations. *(Call.)* *(Implemented as: once a mesh has roots, a mesh
  certified under its mesh id as network id must have its certificates
  reissued with the roots' network id.)*
- `PUT /v1/admin/meshes/{id}/relays`: pin to 1–2 relay ids, or clear the pin.
- `GET /v1/admin/meshes/{id}/relays`: current pair and any move in progress.
  *(Implemented as: `{relays, pinned, moving: {kind, from, to, phase} | null,
  note}`, `phase` being `hydrate` or `dwell` and `note` the reason nothing is
  moving. Also `GET /v1/admin/relay-key`, returning the manifest signing
  key's public half. The relay API is off (404) unless `yip-ctrl serve` has
  `--relay-signing-key`. There is no relay delete.)*

**Assignment:**

- Score of relay `r` for mesh `m`: `-weight_r / ln(u)`, where `h` = the
  first 8 bytes (little-endian `u64`) of BLAKE3 over `mesh_id`, a 0 byte and
  `relay_id`, and `u = ((h >> 11) as f64 + 0.5) / (1u64 << 53) as f64`.
  That keeps `u` strictly inside (0, 1): never `ln(0)` or a divide by
  `ln(1) = 0`.
- **Candidates** for a new slot: `active` relays that are also healthy. A
  relay is unhealthy after a failed hydrate, or when its last pull is older
  than 45 s (three long-poll timeouts); it is healthy again after its next
  successful pull. Being unhealthy never moves existing assignments: only a
  `status` change does, so a short controller-to-relay blip causes no
  churn. *(Implemented as: only an acknowledging pull counts as one (a
  `since` with its tag, or `since=0` while nothing was issued to the relay),
  so a relay refusing every manifest goes stale (#457). A hydrate that times out holds the relay out of
  new slots for `--relay-unhealthy-hold-secs` (600 s), and only a pull after
  the hold clears it. A relay that acks a manifest but reports the network
  refused or not loaded is held out of **that network** for the same 600 s,
  and is replaced in that slot unless the network is pinned. A relay whose
  failure report was truncated gets no new slots until a complete report.
  After a controller restart no pass runs for the first 45 s, so relays that
  are still reconnecting are not judged. All these durations run on a
  monotonic clock in-process (#454); saved times are clamped at startup
  (none in the future, holds at most one hold long) and moves in progress
  restart their phase.)*
- Primary: highest score. Secondary: highest score among relays with a
  different `region` **and** different `asn`; if none, different `region`
  or `asn`; if none, any other relay, with a warning in the log and the
  admin view. One relay in the pool: a list of one.
- **Sticky:** a mesh's pair is computed once and stored. It changes only
  when a member relay leaves `active`, is deleted, or a pin changes.
  Adding a relay to the pool moves nothing.
- **One slot at a time:** when a slot must change, the surviving relay stays
  and only the other slot is replaced. If both need replacing, the second
  move starts only after the first finishes.
- Pins skip the hash and are used as given.
- **New meshes:** a mesh gets an assignment only once its root set is
  uploaded. Its `relays` are published to nodes only after every assigned
  relay has applied the roots, so no node registers on a relay that would
  drop it.
- The reconciler runs on relay or pin changes and every 10 s, and starts at
  most a configurable number of moves at once (default 50), so draining a
  big relay is paced. *(Implemented as: `--relay-max-moves`,
  `--relay-dwell-secs` (50), `--relay-hydrate-timeout-secs` (60, must exceed
  the 15 s long-poll hold) and `--relay-unhealthy-hold-secs` (600).)*

### 4. Relays pull their roots

- New `yip-rendezvous` flags: `--ctrl-url`, `--relay-id`,
  `--relay-token-file` (mode 0600), `--ctrl-pubkey <hex>` and
  `--ctrl-ca-file <pem>` (https only), with `--roots-dir` as the target
  directory; the first four come together, and exclude `--roots`. Also
  `--unpin <network-id>` (§6). *(Implemented as stated; `--relay-id` and
  `--ctrl-ca-file` are additions.)*
- `GET /v1/relays/roots?since=<rev>[&tag=<hex>][&failed=<hex ids>][&failed_more=1]`
  (bearer token identifies the relay).
  The response is signed by the controller's Ed25519 key over
  `(relay_id, rev, rev_tag, full_snapshot, upserts, removals)` with domain
  `yip-ctrl relay manifest v1\0`:
  - `rev`: the relay's manifest revision, strictly increasing per relay.
  - `rev_tag` *(added)*: 128 random bits the controller draws each time it
    issues a rev for a relay (32 lowercase hex; empty at rev 0).
  - `full_snapshot`: `true` when `since=0`, the relay is ahead of the
    controller (e.g. after a restore), or `since` without its tag;
    `upserts` is then the whole manifest.
  - `upserts`: `(network_id, chain_hex[])`, the whole root set chain of each
    network (§6), and `removals`.
    *(Implemented as: a full snapshot is paged (#453): `page_after` (the
    cursor a page starts after) and `more` are signed too; a page holds up
    to 4 MiB of chains, a network's chain is capped at 1 MiB at upload, and
    a delta larger than a page is answered as a snapshot's first page. The
    relay saves the first page's rev and tag after the last page, so it then
    catches up on every change made while it paged.)*
  - `failed`: the networks the relay refused or could not load (pin
    conflict, bad chain, over `--max-networks`), reported on every request
    until they apply or leave its manifest, and acknowledged at the rev
    they failed at. At most 64 ids (`MAX_REPORTED_FAILURES`) per request;
    with more, the relay sends a rotating window of 64 and `failed_more=1`.
    A truncated report makes the controller treat that relay as not serving
    (it trusts none of its acks, and gives it no new slots) until a
    complete report arrives. Ids past 64 in one request are ignored and
    count as truncated.
    *(Implemented as: windows go in id order and never wrap; a window
    whose first id is not past the previous window's last starts a new
    cycle, and the controller then drops failure rows a whole cycle did not
    report (#456). A failed request repeats its window.)*

  The relay checks the signature against `--ctrl-pubkey` and refuses a
  response whose `relay_id` isn't its own or whose `rev` is below its
  persisted `rev`, so a replayed old response can't revert a rotated root
  set or bring back a removed network. *(Implemented as: an equal `rev` is a
  re-delivery and accepted. The manifest also signs its base `(base_rev,
  base_tag)`, the `since` and tag a delta was built from (`(0, "")` for a
  full snapshot), and a relay applies a delta only on exactly that state
  (#457), so a delta from a lost timeline cannot be replayed onto it. A
  refused replay is logged at most once a minute; the relay then asks from
  its saved rev and tag. A controller whose rev for the relay is below that
  `since` (restored from a backup) raises it to `since`, draws a fresh tag
  and answers a full snapshot at that rev, which the relay applies at once.
  One whose rev has caught up on another timeline never drew the relay's
  tag, so it answers a full snapshot and records no ack. No manual step is
  needed after a restore; deleting `.ctrl-rev` forces a full resync.
  Pulls with `since > 0` that acknowledge nothing are paced per relay
  (answered at once, then `429` until a pause doubling from 1 s to 30 s,
  reset by an acknowledging pull).)* Signing (not
  only TLS) keeps it safe behind the proxies #440 already has to handle.
- Apply: write `<network-id>.roots` to a temp name and `rename(2)` it in;
  unlink removals; then apply in-process at once (`set_network_roots` /
  `remove_network`) rather than waiting for the 10 s rescan. Only after
  that does it persist the new `rev`. The scanner already ignores any name
  that is not exactly `<hex32>.roots`, so temp files are never parsed.
- Long poll, returning early on change; 15 s timeout. The `since` value on
  the next request is the relay's acknowledgement: `yip-ctrl` stores it as
  `applied_rev` and never lowers it (a relay asking `since=0` gets a full
  snapshot; `applied_rev` rises when it next acknowledges). *(Implemented
  as: `since` acknowledges only with the `tag` the controller drew for that
  rev; anything else (a rev it never issued, one issued again after a
  restore, a pruned one, no or a malformed tag) is answered as `since=0`
  and acknowledges nothing, failure report included, logged once per relay
  and rev. Tags are kept from the relay's `applied_rev` up, plus the last
  64, at most 4096; a rev issued before tags existed gets one when served.
  The relay saves `<id> <rev> <tag>` in `.ctrl-rev`, and saves a new tag at
  an unchanged rev. Its first request after every start asks from 0.)*
- A relay's manifest holds every mesh it is primary or secondary for, plus
  any mesh being moved onto it.
- **The relay owns `--roots-dir` in pull mode** and persists its `rev` in a
  dotfile there, `.ctrl-rev` (the scanner ignores dotfiles). On a
  `full_snapshot` it deletes `.roots` files the snapshot doesn't list. Pull mode
  and hand-placed files don't mix. *(Call.)*
- **Controller outage:** keep serving from the files on disk (fail static).
  Never accept a network that is not on disk. No expiry in this slice.

### 5. Moving a network

A move is one of three steps, each changing one slot:

| Step | List change | Example |
|---|---|---|
| `add_slot` | one relay → two | `[A]` → `[B, A]` |
| `replace_slot` | swap one of two | `[A, B]` → `[C, B]` |
| `remove_slot` | two → one | `[B, A]` → `[B]` |

`add_slot` and `replace_slot` run:

1. **Hydrate:** add `m` to the new relay's manifest. Wait until its
   `applied_rev` covers it. If not within 60 s, abandon the step and mark the
   relay unhealthy (see Candidates), so the next reconcile picks another.
2. **Switch:** publish the new list to `m`'s nodes. Online nodes register on
   the new relay within a push plus one jittered refresh; the relay kept
   from the old list carries every node meanwhile.
3. **Dwell:** wait 2 × refresh + 10 s (50 s).
4. **Clean up** (`replace_slot` only): remove `m` from the old relay's
   manifest.

`remove_slot` publishes the shorter list, dwells, then removes `m` from the
dropped relay's manifest. It runs only after the `add_slot` before it has
finished its dwell.

Moving a one-relay mesh from A to B is `add_slot` then `remove_slot`:
`[A]` → `[B, A]` → `[B]`.

The refresh interval and the dwell are configurable, so tests can run moves
in seconds.

Every published list shares at least one relay with the one before. A node
that was offline across two moves (`[A,B]` → `[C,B]` → `[C,D]`) comes back
with a list that shares nothing; it gets the current list on its next sync
with `yip-ctrl`. That is acceptable: such a node was unreachable anyway.

Moves persist their phase, so a `yip-ctrl` restart resumes them.

**Draining:** setting a relay to `draining` takes it out of the candidates and
moves its meshes off it, paced as above. `offline` does the same, but skips
the dwell before cleaning up the dead relay's manifest.

The skipped dwell covers only that clean-up. If the mesh's other relay also
has to move (say A went `offline` while B is `draining`), the move off B
starts only after the new relay replacing A has finished its full dwell.

### 6. Trust in roots: self-certifying network ids

The controller key authenticates *delivery*. Which CA a network trusts is
checked by the relay itself, from material the controller cannot forge.

**Self-certifying ids (new networks).**
`network_id = 0x59 || BLAKE3("yip network id v1" || G)[..15]`, where `G` is
the network's genesis CA public key. The leading tag byte `0x59` ('Y') marks
the id as derived. `yip-ca network-id --ca-public <hex32>` prints it; the
operator passes that value as `--network` as today. No other `yip-ca`
change.

**Root set chains.** For each network, `yip-ctrl` keeps the chain of root
sets uploaded for it, oldest first, and ships the whole chain in the
manifest entry. A chain is valid when:

1. the first root set lists `G` and is signed by `G`;
2. each later root set has a higher `version` and verifies under a key of
   the one before it (`RootSet::verify_rootset`);
3. the effective root set is the last one.

Rotating the CA is uploading a new root set signed by the current CA key.

**Relay rules** (in `crates/yip-membership`, shared by relay and controller):

- **Tagged id** (first byte `0x59`): the relay accepts the entry only if the
  chain is valid and `derive(G)` equals the id. No first-sight trust, ever.
  A compromised controller cannot plant another CA for such a network on
  any relay, including one that has never seen it.
- **Legacy id** (any other first byte): pin on first sight. The relay
  stores the keys of the first effective root set it accepts in
  `<roots-dir>/.pins/<network-id>`; afterwards it accepts a new effective
  root set only if it equals the pinned one or verifies under a pinned key,
  then re-pins. Pins survive the network's removal and full snapshots;
  `yip-rendezvous --unpin <network-id>` drops one. *(Implemented as: every
  accepted network, tagged or not, is pinned (version, BLAKE3 of the set and
  its keys). A new effective set with a lower version than the pin, or the
  same version and other bytes, is refused (anti-rollback); a higher one
  must come from a chain that passes through the pin. The `--roots-dir`
  rescan loads a pinned network only from exactly the pinned set.)*
- A refused entry is logged with the network id and reason, skipped, and
  does not stop the rest of the manifest from applying.

**Controller rules.** `PUT /v1/admin/meshes/{id}/roots` takes one root set
and appends it to the chain; it refuses a root set that would make the chain
invalid (wrong genesis for a tagged id, lower version, not signed by the
previous keys). A legacy-id mesh whose id happens to start with `0x59` is
refused with a message saying to use a derived id.

**What remains trusted.** For legacy ids, the first time a given relay sees
a network it trusts the controller. Moving a legacy network onto a new relay
is that first sight; migrating to a derived id closes it.

## Acceptance test

The #386 test, in the #440 integration style:

- `yip-ctrl`, two `yip-rendezvous` relays in pull mode, two `yipd` nodes in
  one mesh, with no direct path between the nodes, so traffic must relay.
- Steps: assign `[A]`, then pin `[B]`. The controller runs
  `[A]` → `[B, A]` → `[B]`.
- Assert: a probe sent between the nodes every second is never unanswered
  for more than 20 s; after the move, A holds no `.roots` file for the
  network and no registrations for it.

Further tests the plan must include:

- A pair is never replaced in both slots at once (unit, reconciler).
- Adding a relay moves no meshes (unit).
- Anti-affinity fallback order (unit).
- A relay refuses a manifest with a bad controller signature, and keeps
  its files when `yip-ctrl` is unreachable.
- `yipd` with two relays where one is blackholed still finds and reaches
  peers.
- A relay refuses a replayed manifest with a lower `rev`, and a
  `full_snapshot` removes `.roots` files it doesn't list.
- A relay that failed to hydrate is not picked again until it pulls
  successfully (reconciler does not loop).
- `offline` A with `draining` B: the move off B waits for the dwell of A's
  replacement.
- A root set rotation reaches every relay serving the mesh, including a move
  target.
- Tagged id: a chain whose genesis key doesn't derive the id, a chain link
  not signed by the previous keys, and a lower version are each refused, on
  a relay that has never seen the network.
- Legacy id: first sight pins; a different CA's root set is then refused;
  a rotation signed by the pinned key is accepted and re-pins; the pin
  survives removal and a full snapshot.
- `yip-ctrl` refuses a root set that breaks the chain.

## Open questions (for the user)

1. Meshes without a CA (`ca_pubkeys` empty): nodes register unsigned and
   every unsigned node on a relay shares one scope. Proposed: out of scope;
   the reconciler skips them and the admin view says why.
2. `tls://` / `reality://` relays: proposed: this slice covers UDP lists
   only; TLS/REALITY failover joins the transport-diversity follow-up.

## Left to the builder

- Exact HRW hash input encoding and the (0, 1) mapping.
- Store column types and migrations.
- Whether the yipd relay list lives in `PeerManager` directly or behind a
  small `RelaySet` type.
- Log and metric names.
