# Signed network map (#464)

## Intent

A node trusts every frame on its `yip-ctrl` sync stream. Whoever can answer
for the control URL (anyone on the path with `http://`, anyone holding a
certificate a trusted CA signed with `https://`) can hand it a forged peer
list, and the sealed cache (#371) then keeps that forgery across restarts.

`yip-ctrl` now signs every frame it sends a node with an Ed25519 key of its
own. The node pins the controller's public key at enrolment and refuses any
frame that is unsigned, wrongly signed, signed for another mesh, node or
stream, replayed, or out of order. It also refuses a saved map whose frames
don't verify under the pin.

## What is signed

Node sync sends a single NDJSON stream per request (`GET /v1/meshes/{id}/sync`).
It carries one full snapshot, or one collapsed delta, then presence deltas
(same `rev`) and keepalives. The paged snapshots of #463 are relay manifests
and are already signed. **Every** node frame is signed, keepalives included:
a keepalive moves the node's resume revision and triggers heartbeats.

Wire: a `NetmapFrame` is the `NetmapDelta` JSON (flattened, so older `yipd`
decodes it unchanged) plus `seq`, `base_rev`, `sig` (hex) and an optional
`rotate` statement. The signed bytes, built by `yip_proto::ctrl::netmap_signing_bytes`:

```
"yip-ctrl netmap frame v1\0"
mesh_id | node_id | stream nonce                      (u32 BE length + bytes)
seq | base_rev | rev                                   (u64 BE)
full_snapshot | keepalive                              (u8)
self_ipv4, self_ipv6                                   (option: u8 tag, then string)
upsert_peers (u32 count), each CtrlPeer field in order (options tagged, lists counted)
remove_peers (u32 count, strings)
relays (option; u32 count, id and uri)
```

- **mesh_id and node_id** are bound because frames are filtered per viewer
  and carry the viewer's own leases. A frame for node A replayed to B would
  otherwise hand B A's address.
- **Stream nonce** is the node's `YipSig` request nonce (now 16 random bytes;
  the request fails if the RNG does). The controller already refuses a reused
  nonce, and the node checks the stream against the nonce it chose. A frame
  recorded from any earlier stream doesn't verify on a new one. This is the
  freshness guarantee. Revision order can't provide it, because a snapshot
  legitimately goes *backwards* after a controller restore (`next_rev`), and
  presence deltas and keepalives repeat `rev`.
- **seq** starts at 0 and must go up by exactly one per frame, so frames
  can't be dropped, reordered or repeated within a stream.
- **base_rev** is the revision the controller built the frame on: the
  `since` the node asked with, then the last `rev` sent. The node requires
  `base_rev == ` its current revision. A delta must have `rev >= base_rev`
  (a presence delta repeats the revision); a keepalive must have
  `rev == base_rev`; a snapshot may have any `rev`.
- The encoder destructures `NetmapDelta` and `CtrlPeer` exhaustively, so a
  field added later fails to compile rather than going out unsigned. A golden
  vector pins the encoding.

The node verifies once per frame on the sync thread, before it acts on it:
before the resume revision moves, before the heartbeat, and before the frame
reaches the cache or the event loop. Nothing changes per packet. A refused
frame is logged (`yipd: refusing the controller's network map: <reason>;
keeping the current map`), the stream is dropped, and the node reconnects
with backoff from its last good revision.

Crypto: `ed25519-dalek` (`verify_strict`). Both crates already depend on it,
and it's what the relay manifest and `YipSig` use. `ring` is only in `yipd`,
so using it would add a dependency to `yip-ctrl` for no gain.

## Controller key

- `yip-ctrl serve --netmap-signing-key <path>` takes a 32-byte seed as hex,
  mode 0600, and creates the file if it's missing, using the same atomic,
  private loader as `--relay-signing-key`. It defaults to `<db>.netmap-key`,
  so an upgraded controller signs with no configuration change. The key is
  separate from the relay key, and its domain prefix differs too.
- The public key is printed at startup (`netmap signing key: <hex>`) so
  operators can pin it out of band.
- Seeds are zeroed after use. `SigningKey` zeroizes on drop.
- **The key must be backed up with the database.** The controller records
  the public key in its database (`ctrl_keys`). With enrolled nodes, a key
  file that is missing (a database restored without it, a fresh volume) or
  that holds another key is refused at start, with a message to restore it
  from backup. Otherwise a new key would be made silently, and every pinned
  node would refuse it with no way to rotate. `--netmap-previous-key` with
  the recorded key rotates; `--netmap-new-key` starts over, and every node
  must then be re-pinned with `control_public=`.
- **Rotation:** `--netmap-previous-key <path>` names the old key. The
  controller signs with the new key and puts a rotation statement on the
  first frame of every stream: `rotate = {from, to, sig}`, where `sig` is the
  old key's signature over
  `"yip-ctrl netmap key rotation v1\0" | from | to`.
  - The statement counts only on a stream's first frame (`seq` 0, which
    is signed).
  - A node pinned to `from` checks the statement under its pin, verifies the
    frame under `to`, and saves the new pin atomically with `from` noted.
    Unless that frame is itself a snapshot, it then reconnects with
    `since=0`: the saved map was signed by the old key, and a fresh snapshot
    rebuilds it under the new one. A saved log with frames under the old
    key fails closed on load, since they are checked against the new pin.
  - A `control_public=` still naming `from` is stale: it is logged and does
    not undo the rotation. Operators should update it to the new key. Only
    one hop is remembered: after K1 to K2 to K3, a `control_public=` naming
    K1 overrides the pin, and the node refuses every frame until fixed.
  - A node pinned to anything older (offline through more than one rotation)
    refuses, and must be re-pinned with `control_public=`.
  - A replicated controller (#379) shares the key, or extends this to a
    signed key set.

## Pinning on the node

- `CtrlEnrollResponse` gains `netmap_pubkey` (optional, hex). `CtrlIdentity`
  gains `ctrl_public` (optional, `serde(default)`). `STATE_VERSION` stays 1,
  because a bump would make every existing node refuse its state.
- Pinning from the enrolment response is trust on first use over the
  enrolment transport, as the lease and node id already are. To close that
  gap, set `control_public=<hex>` (or `--control-public`) before enrolling.
  Enrolment is then refused if the controller answers with any other key.
- `control_public=` is also the explicit pin for an existing node, and it
  overrides a saved pin that differs (logged). It is how a node enrolled
  before this change opts in, and how a node that missed a rotation re-pins.

## Back-compat and migration

| Node state | Controller | Behaviour |
|---|---|---|
| pinned | signs | every frame verified; a bad, unsigned or foreign frame is refused |
| pinned | old (no signatures) | refused and logged: "unsigned frame; the controller must be upgraded" |
| unpinned, enrolled before #464 | either | accepted **unverified**, with a `yipd: warning:` line once per stream naming `control_public=` and the key the controller printed at startup |
| new enrolment | old (no key in response) | enrolment refused unless `control_allow_unsigned_map=true` |

- **Unpinned nodes accept unsigned frames.** #464's acceptance requires that
  a node enrolled before this change keeps working until it re-pins, and
  refusing would cut every existing node off its controller on upgrade.
  These nodes never pin a key taken from the stream: a path attacker would
  pin their own. `control_require_signed_map=true` makes them refuse
  instead; it becomes the default in 0.4.0, which ends unsigned acceptance.
- **New enrolments refuse by default.** A node that never pinned a key gets
  no protection. Enrolment is the one moment a pin can be taken, so the safe
  default is to stop and say so. Upgrade `yip-ctrl` first, or opt out with
  the switch.
- Old `yipd` with a new `yip-ctrl` ignores the extra JSON keys, so the wire
  is unchanged for it. The Rust API is **breaking**: new public fields on
  `CtrlEnrollResponse`, `CtrlServerState` and `CtrlIdentity`, a new
  `CtrlSyncClient::start` argument, and the nonce returned from the auth
  helper.

## The sealed cache

The cache used to hold the *merged* map. A signature over the last snapshot
can't vouch for a map that later deltas have changed. The sealed file now
holds the **verified frames**: the last full snapshot and every state-changing
frame after it, each with its stream nonce, `seq` and signature. Keepalives
aren't stored. `relay_addrs`, the node's own resolution of the relay
hostnames, is kept beside the frames as unsigned local data inside the seal.

- **On load,** the node opens the seal as before (#371) and checks each frame
  against the current pin. The first frame must be a snapshot, and each
  later `base_rev` must equal the revision rebuilt so far. The node then
  merges the frames.
  - A cache that fails any of these checks is rejected and logged once, and
    the node starts empty and resyncs from rev 0. This covers a frame signed
    by another key, an unsigned frame while pinned, a broken chain, and the
    #465 merged-map format.
  - An unpinned node accepts unsigned frames here too.
- **On save,** a new snapshot replaces the log. Past 1024 frames or 32 MiB
  of frames, the snapshot included, the node reconnects with `since=0`, and
  the fresh snapshot compacts the log.
- **The relay list in use** is saved beside the frames too. A frame whose
  relay list the node refused stays in the log as it was signed, but the
  list is never used: after a restart the node keeps its last good list,
  hostnames and all, instead of the refused one. On load, the saved list is
  used only if a verified frame in the log carried it (or it is the
  resolved list in use); any other is ignored. With
  `control_require_signed_map` and no pin, the saved map is refused before
  it is read.
- **Upgrade cost:** the same as #465's. The first restart after the upgrade
  has no cached controller peers until `yip-ctrl` answers.

## Non-goals

- **Rollback on disk.** Anyone who can write the state directory can put back
  an older sealed cache, whose frames still verify, and can replace the pin in
  the state file just as easily. Once the controller answers, the node resumes
  from the old revision and receives everything since, revocations included.
- **Withholding and truncation on the path.** Frames carry no signed
  expiry, so whoever can answer for the control URL can still stop the
  stream, or cut it after any frame. The node then keeps a stale but
  genuine map, and with `https://` that takes a certificate for the URL.
- Signing the enrolment response itself. The pin comes from it. Use
  `control_public=` to pin out of band.
- Signed key sets for a replicated controller (#379).
