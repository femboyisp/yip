# Sealed network map cache (#371)

## Intent

A node enrolled with `yip-ctrl` saves the controller's last network map beside
its enrolment (`<state>.netmap`) and, on the next start, brings its peers up
from that file before the controller answers, or while the controller is down.
Before this change the file was plain JSON, read on trust: anyone able to write
it could add peers, endpoints and routes the controller never sent, and a file
copied from another node or mesh was used as if it were this node's.

The saved map is now sealed under a key only this node has, bound to its mesh
and node id. A file that is tampered with, truncated, copied from elsewhere or
unsealed is not used: the node starts with an empty map and the controller
sends a fresh one.

## Non-goals

- Checking that the map really came from the controller (a signature over the
  map by `yip-ctrl`): #464. The seal proves only that this node wrote the file.
- Rollback. Anyone who can write the state directory can set the current
  `.netmap` aside and put it back later. It still authenticates, so a node
  restarting while `yip-ctrl` is down brings up the stale (possibly revoked)
  peers it lists. Freshness needs the controller to sign the map: #464.
- Caching a compiled packet filter next to the map: #374. No filter exists yet.

## Format

```
"YIPNMC1\0" (8) | nonce (12, random per save) | ChaCha20-Poly1305(JSON map) + tag (16)
```

- Key: HKDF-SHA256 over the node's X25519 static private key (`local_private`),
  empty salt, info `"yipd netmap cache v1"`, 32 bytes. Derived at start in
  `configure_manager`; it lives only inside `ring`'s AEAD key and is never
  logged or saved.
- AAD: the magic, then the mesh id, then the node id, each id after its length
  as a big-endian `u32`, so a cache from another node or mesh fails, and so
  does moving bytes between the two ids.
- The plaintext is the same `NetmapCache` JSON as before.
- Written atomically at mode 0600, as before.

## Loading

| File                               | Result    | Log                                   |
|------------------------------------|-----------|---------------------------------------|
| missing                            | empty map | none                                  |
| opens and parses                   | the map   | none                                  |
| unsealed JSON (older `yipd`, or edited) | empty map | one `warning:` line, "unsealed: written by an older yipd or edited" |
| wrong magic                        | empty map | one `warning:` line, "bad magic"      |
| shorter than 36 bytes              | empty map | one `warning:` line, "too short"      |
| AEAD check fails                   | empty map | one `warning:` line, "failed authentication" |
| authentic but not a map            | empty map | one `warning:` line, "not a network map" |
| unreadable (I/O error)             | empty map | one `warning:` line, "unreadable: ..." |

Each line names the path and the class only, never contents or key material.
The next save overwrites the rejected file. `yipd` has no logging crate; the
level is its usual `yipd: warning:` stderr prefix. The JSON plaintext is held
in zeroizing buffers while it is saved and opened.

## Legacy caches are rejected

An unsealed cache written by an older `yipd` is ignored, not migrated, and
logged as a warning: an older `yipd` wrote it, but so could anyone who can
write the file. Accepting unsealed files would let them bypass the seal by
writing plain JSON.

Cost: the first start after the upgrade has no cached peers. If `yip-ctrl` is
reachable this changes nothing (it sends the full map). If `yip-ctrl` is down
at that moment, the node has no controller peers until it comes back. Static
`[peer]` entries are unaffected.

## Tests

`ctrl_state` unit tests: round trip; a known-answer vector from an independent
implementation (Python `cryptography`); a fresh nonce per save; a flipped byte
in the magic, nonce, ciphertext and tag; truncation at each boundary; another
node's key, mesh id or node id, and swapped id bytes; legacy JSON; authentic
non-JSON; missing and unreadable files; each log line; mode 0600, replacing
a map sealed under another key.

`peer_manager::ctrl_tests`: two nodes restart from their sealed maps with the
controller unreachable and re-establish their tunnel, a packet crossing it,
within 5 s of deterministic time; a map sealed by the other node, or the
node's own map with a byte flipped, is not used.
