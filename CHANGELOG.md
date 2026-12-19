# Changelog

All notable changes to this project are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Security
- **PR Miri Expansion, Workspace `undocumented_unsafe_blocks = "deny"`, `yip-ca` `#![forbid(unsafe_code)]`, and Anneal Formal Verification CI (#490).**
  - Expanded `.github/workflows/ci.yml`'s Miri strict-provenance job to also verify `yip-io`'s `unsafe` SPSC ring (`spsc_test`), AF_XDP fill/completion ring wraparound (`umem_test`), `ack_coalesce_test`, and `yip-transport`'s `pmtu` TCP/IP parser and `counter_map`.
  - Upgraded workspace clippy lint `undocumented_unsafe_blocks` from `"warn"` to `"deny"` in root `Cargo.toml` and added `#![forbid(unsafe_code)]` to `bin/yip-ca/src/lib.rs`.
  - Added in-tree Lean 4 / MIR formal verification proofs under `verify/anneal/` (`yip_transport::gf256::add` and `yip_transport::pmtu::max_mss_for_mtu`), runner `verify/anneal/run-anneal.sh` asserting untainted Receipt v3 output, and `.github/workflows/anneal.yml`.
- **Key-Handling Leftovers: Redacted `Config`/`CliControl` `Debug`, Zeroized `Config` Drop, Symlink Tests (`bin/yipd`, `bin/yip-ctrl`, #484).** Replaced derived `Debug` on `yipd::config::Config` and `yipd::ctrl_state::CliControl` with manual implementations redacting private keys and enrolment tickets, added zeroizing `Drop` on `Config` for `local_private`, `member_sign_private`, `obf_psk`, `control_sign_private`, and `control_ticket`, clarified `freed_keys_test.rs` scope, and added relative and chained symlink coverage to `yip-ctrl`'s `make_private` test.
- **Signed Network Map, Pinned Controller Key (`bin/yip-ctrl`, `bin/yipd`, `crates/yip-proto`, #464). Breaking.**
  - `yip-ctrl` signs every frame of a node's sync stream (snapshot, delta, presence update, keepalive) with its own Ed25519 key over canonical bytes (`yip_proto::ctrl::netmap_signing_bytes`, domain `yip-ctrl netmap frame v1`) that bind the mesh id, the node id, the nonce of the request that opened the stream, the frame's position in the stream (`seq`), the revision it was built on (`base_rev`) and every field of the frame. The key is `--netmap-signing-key <path>` (default `<db>.netmap-key`, created `0600` if missing, refused if group- or world-accessible), separate from the relay key. Its public half is printed at start (`netmap signing key: <hex>`) and returned in every enrolment response (`CtrlEnrollResponse::netmap_pubkey`).
  - `yipd` pins that key at enrolment (saved as `ctrl_public` in the `control_state` file) and checks every frame before acting on it. The frame must be signed by the pinned key for this mesh, node and request, be the next one in its stream, and be built on the revision the node holds (a delta never goes back, and a keepalive never moves the revision; only a snapshot may go back, after a controller restore). Otherwise it is refused and logged (`yipd: refusing the controller's network map: <reason>; keeping the current map`), and the node keeps its map and reconnects with backoff. Request nonces are now 128 random bits, and a request is not sent if the OS RNG fails.
  - The sealed `<state>.netmap` (#371) now holds the signed frames (the last snapshot and every frame since; keepalives aside), not a merged map, and they are verified again under the pinned key when it is loaded. A map with a forged, unsigned or foreign frame, a broken revision chain, or no leading snapshot is rejected and logged once, and the node starts empty. Past 1024 frames or 32 MiB of frames, the snapshot included, the node fetches a fresh snapshot (`since=0`), which restarts the log. The relay list in use is saved beside the frames: a list the node refused stays in its frame as signed, but a restart keeps the last good list (hostnames and all), not the refused one. A saved relay list is used only if a signed frame in the log carried it, and its saved resolved addresses only beside such a list and only if they match it entry by entry (the same relays and ids in order, each address entry unchanged, each hostname resolved to an address). The addresses of a previous list, still in use while a new list waits for DNS, are not saved with the new one. Otherwise the node starts on the frames' own list, resolved afresh, or waits for the controller. A hostname list refused once resolved is therefore tried again after a restart.
  - Key rotation: `yip-ctrl serve --netmap-previous-key <old>` puts the old key's signed hand-over (`rotate`, domain `yip-ctrl netmap key rotation v1`) on the first frame of every stream. It counts only on a stream's first frame. A node pinned to the old key moves to the new one, saves it, and fetches a fresh snapshot (unless the hand-over came on one). **After a rotation, update `control_public=`** on nodes that set it: one still naming the old key is ignored with a warning, and the rotated pin is kept. Only one hop is remembered: after two rotations (K1 to K2 to K3) a `control_public=` still naming K1 overrides the pin, and the node then refuses every frame until it names K3.
  - The controller records the network map public key in its database. While nodes are enrolled, `serve` refuses to start when the key file is missing (a database restored without it, a fresh volume) or holds another key, and says to restore it from backup, instead of making a new key every pinned node would refuse. **Back up the key with the database.** `--netmap-previous-key` with the recorded key rotates; `--netmap-new-key` starts over (every node must then be re-pinned with `control_public=`).
  - `yipctl status` shows `Netmap: verified (key <hex>)`, `unverified` for a node with no pin, or `refused (no pin: set control_public=)` for one with no pin under `control_require_signed_map` (JSON: `netmap_key`: the key, `unverified` or `refused`).
  - New `yipd` options: `control_public=<hex>` / `--control-public` pins the key out of band. Set before enrolling, the controller must offer that key. Set later, it pins an older enrolment or replaces a stale pin. `control_allow_unsigned_map=true` / `--control-allow-unsigned-map` enrols with a controller that does not sign.
  - **Upgrade notes:**
    - Back up the network map key (`<db>.netmap-key`) with the database **from the first start of this version on**. The key is recorded in the database only from then. A database backup taken before it has no record, so restoring that backup after the key file is lost makes a new key without a word, and every pinned node refuses it.
    - Upgrade `yip-ctrl` first. A new node enrolling with a controller older than this is refused unless `control_allow_unsigned_map=true`.
    - A node enrolled before this change has no pin. It keeps syncing **unverified**, with a `yipd: warning:` on every connection, until you set `control_public=` to the key `yip-ctrl` prints. `control_require_signed_map=true` (`--control-require-signed-map`) makes such a node refuse the map (and its saved map) instead, saying to set `control_public=`, and refuses enrolment with a controller that offers no key. **Planned: in 0.4.0 its default becomes `true`, and unpinned nodes no longer accept unsigned maps.** Pin every node before then. It never takes a key from the stream.
    - A pinned node talking to a controller that does not sign refuses every frame.
    - Older `yipd` reads the signed stream unchanged, since the new JSON keys are ignored.
    - The first start after the upgrade ignores the saved map (`not verified: written by an older yipd`). If `yip-ctrl` is down then, controller peers come back when it does.
  - **Breaking for embedders:**
    - New public fields on `yip_proto::ctrl::CtrlEnrollResponse` (`netmap_pubkey`), `yip_ctrl::http::CtrlServerState` (`netmap_key`), `yipd::ctrl_state::CtrlIdentity` (`ctrl_public`, `ctrl_rotated_from`), `yipd::ctrl_state::NetmapCache` (`frames`, `log_bytes`), `yip_proto::control::ControlResponse::Status` (`netmap_key`: construct it with the field, or match with `..`), `yipd::ctrl_state::CliControl` (`control_public`, `allow_unsigned_map`, `require_signed_map`), `yipd::config::Config` (`control_public`, `control_allow_unsigned_map`, `control_require_signed_map`), `yipd::ctrl_client::NetmapPin` (`require`) and `yipd::ctrl_verify::NetmapTrust` (`require_signed`).
    - `CtrlSyncClient::start` takes a `NetmapPin`.
    - `NetmapCache::load`/`read` take a `NetmapTrust`, and `NetmapCache` no longer implements `Serialize`/`Deserialize`.
    - `NetmapReject` gains `Unverified` and `Refused`.
    - New: `yip_proto::ctrl::{NetmapFrame, CtrlKeyRotation, netmap_signing_bytes, rotation_signing_bytes}`, `yip_ctrl::netmap_sign`, `StoreHandle::{netmap_key_record, record_netmap_key}`, `yipd::ctrl_verify`, `CtrlSyncClient::netmap_key`, `PeerManager::netmap_key_status`.
  - Not covered: rollback on disk. Anyone who can write the state directory can put back an older sealed map, whose frames still verify, or change the pin. Once the controller answers, the node catches up from that revision, revocations included. Nor is withholding: frames carry no signed expiry, so whoever can answer for the control URL can stop or cut the stream, leaving the node on a stale but genuine map.
- **State Files Follow Only the Operator's Symlinks (`bin/yipd`, #468).** Saving a private state file (the renewed `cert=`, `control_state` and its saved network map) followed any symlink in its path, so on a misconfigured or shared state directory someone who could write to it, but wasn't root, could plant `<state> -> /etc/shadow` (or a directory link) and have a root yipd replace a file of their choosing. The path is now resolved one component at a time, and every symlink met, the file's own, a directory's or one inside a link's target, is followed only when the link and the directory holding it are owned by yipd's effective uid or by root and that directory is not writable by group or others (sticky directories, like `/tmp`, are allowed), much like `fs.protected_symlinks` and sshd's StrictModes. At most 40 links are followed. Otherwise the save fails with an error naming the path and the link, and nothing is written. The path is resolved once and that physical path is written, so a link planted at the file's name after the check is replaced, not followed; an operator's dangling link is now written through to the file it names rather than replaced by a plain file. A `..` below a directory that does not exist is refused. Only each link's own directory is checked, not its ancestors, and POSIX ACLs are not read. Plain files and an operator's links in private or root-owned directories (`/nix/store`, `/run/secrets`, macOS `/var`) behave as before (a single-user Nix store owned by an ordinary user is refused under a root yipd); Windows is unchanged.
- **Sealed Network Map Leaves No Plaintext JSON Copies (`bin/yipd`, #469).** Saving the sealed network map built its JSON with `serde_json::to_vec`, whose buffer grows by reallocating, so each outgrown buffer was freed still holding part of the plaintext and only the last was wiped. The JSON is now counted first and written with `serde_json::to_writer` into one wiped buffer of exactly that size, which refuses to grow. The map parsed when it is read back is not wiped: it is the node's live state, and it holds peers' public keys and addresses rather than secrets.
- **Sealed Network Map Cache (`bin/yipd`, #371).**
  - The controller's map saved beside the enrolment (`<state>.netmap`) is now sealed: magic `YIPNMC1\0`, a random 12-byte nonce, then the JSON under ChaCha20-Poly1305 with a key derived (HKDF-SHA256, info `yipd netmap cache v1`) from the node's X25519 static private key, and the mesh and node id in the AAD. A map edited or written without that key, truncated, or copied from another node or mesh is not used: the node starts with an empty map, logs one `yipd: warning:` line naming the file and the reason (bad magic, too short, failed authentication, not a network map, unreadable), and the next save replaces it. A missing file is still silent.
  - **Upgrade note:** an unsealed cache is ignored too, with one `yipd: warning:` line (unsealed: written by an older yipd or edited), since accepting plain JSON would let anyone who can write the file bypass the seal. The cost is one start without cached controller peers: if `yip-ctrl` is down during the first restart after the upgrade, the node has no controller peers until it is back (static `[peer]` entries are unaffected). With the controller up, it sends the full map as before.
  - Not covered: rollback. Anyone who can write the state directory can put back an older sealed map of the same node, which still authenticates, so a restart while `yip-ctrl` is down brings up stale or revoked peers. Checking that the map came from the controller, and is current, is #464; caching a packet filter is #374.
- **Authenticated CA Renewal Policy & Renewal Validity-Extension Guard (`bin/yip-ca`, `bin/yipd`, #433).**
  - `yip-ca` signers now threshold-sign a cached `SignedPolicy` (`CA_POLICY_CONTEXT`, `max_ttl_secs`, `valid_until_unix`) attached to `ClientRpcResponse::Challenge` (cached for 1 hour with failure cooldown and unexpired-cache fallback so `GetChallenge` cannot be used for pre-auth FROST nonce DoS). When upgrading an online threshold CA, upgrade signers before the coordinator (and nodes before the CA).
  - `yipd` verifies `SignedPolicy` against its trusted `ca_pubkeys` before trusting `max_ttl_secs` to cap renewal lifetime, rejecting tampered/expired policies and ignoring unauthenticated `max_ttl_secs` (preserving 0.2.x and pre-#433 0.3.x CA upgrade compatibility while defeating MITM stripping).
  - `PeerManager::install_renewed_cert` now rejects any renewed certificate whose `not_after <= own.not_after`, preventing an on-path attacker from forcing premature expiration onto disk.
  - `PeerManager::cert_renewal_status` now reports `renewal_in_progress = true` until the off-thread atomic `cert=` save completes (clearing stale `last_save_error` on new saves), closing the `yipd cert renew` status race.
  - Fixed a `tokio::select!` cancel-safety bug in `yip-ca serve`'s signer connection loop by splitting read and write halves.

### Added
- **Project-Wide `cargo-fuzz` Harness and CI Workflow (`fuzz/`, `.github/workflows/fuzz.yml`, #489).** Added a standalone `fuzz/` crate (excluded from the root Cargo workspace so stable builds and mutation-testing workspace guards remain unaffected) with 5 libFuzzer targets covering `yip-wire` framing/fragmentation (`fuzz_wire_decode`), `yip-obf` deobfuscation (`fuzz_obf_decode`), `yip-membership` `Cert`/`Record`/`GossipMsg`/`RootSet` decoding (`fuzz_membership_decode`), `yip-proto` JSON/netmap/control/ticket parsing (`fuzz_proto_decode`), and `yip-transport` Reed-Solomon/RLNC reassembly (`fuzz_fec_reassemble`), along with checked-in seed corpora under `fuzz/corpus/` and a `.github/workflows/fuzz.yml` workflow running 15 s PR smoke fuzzing + corpus replay and 120 s nightly/dispatch fuzzing with crash artifact upload.
- **`yipd --cert <path>` and `services.yip.certFile` (`bin/yipd`, `nix`, #448).** `--cert` overrides the config's `cert=`: the certificate is loaded from, and every renewal saved to, that file (the config's `cert=` is not read; one startup line names both paths when the config set one). The NixOS module gains `services.yip.certFile` (default `null`: no flag, behaviour unchanged), passed as `--cert`, so a renewing NixOS node can keep its certificate in the writable `/var/lib/yip` (`StateDirectory=yip`, also added to `contrib/systemd/yipd.service`) instead of a read-only `environment.etc` link. `reload` applies `--cert` again to the config it re-reads.
- **Chaos Degradation Benchmark (`crates/yip-bench`, CI, #278).**
  - `tests/run-chaos-compare.sh` sweeps named `tc netem`/`tbf` profiles (normal and Pareto jitter, reordering, duplication, corruption, a 50 Mbit/s token bucket, and LTE, Starlink, lossy-WiFi and congested-metro presets) over yip and WireGuard, or any contender via `CONTENDERS`. Per profile it flushes TCP metrics and runs a short warm-up, then ping, `iperf3 -P 1/4/8` (median of `REPEATS` runs, default 1) and an scp copy, and records per run the daemons' CPU, RSS and peak RSS and yipd's FEC/ARQ counter deltas, in Markdown and JSON.
  - It fails only if yip doesn't start or its metrics can't be read, a contender named in `CONTENDERS` doesn't start, tc rejects a profile, yip's scp copy times out, or a copy arrives corrupted. Throughput is reported, not asserted.
  - The new `chaos-benchmark` workflow runs it weekly, on pull requests that touch it, and on demand, and uploads the results. It is not a required check.
  - The ping, iperf3 TCP and sshd/scp helpers moved from `run-iperf-compare.sh` and `run-scp-compare.sh` into `tests/measure-lib.sh`, which all three scripts source. `contenders-lib.sh` gives each yipd its own control socket when `YIP_CONTROL_SOCKETS=true`.
- **Self-Hosted Coordination Service (`bin/yip-ctrl`, `crates/yip-proto`, `bin/yipd`, #370).**
  - New `bin/yip-ctrl` binary backed by a single-writer SQLite WAL store (`meshes`, `nodes`, `ip_leases`, `tickets`, `peer_visibility`, `revision_log`) and separate in-memory presence/heartbeats + `YipSig` Ed25519 request authentication with replay protection.
  - Monotonically revisioned, resumable per-node delta sync over HTTP/1.1 chunked NDJSON (`GET /v1/meshes/{id}/sync?since=<rev>`) with per-node peer-visibility filtering and dual-stack overlay IPAM (IPv4 `/32` pools + cryptographic or pooled IPv6 `/128`).
  - Optional `yip-ca` threshold CA handoff: `yip-ctrl` never holds the mesh root signing key; `yipd` obtains FROST-signed certificates directly from `yip-ca` and uploads them for verification against `ca_pubkeys`.
  - Added `yipd --control <url> --ticket <ticket>` (and `control_url=` / `control_ticket=`), background unpinned `yipd-ctrl-sync` thread, and live `PeerManager::apply_netmap_delta` updates without restarting the tunnel; killing `yip-ctrl` leaves existing tunnels running undisturbed.
  - The control channel uses TLS (rustls, system roots or `control_ca=`); plain `http://` is refused except to a loopback controller or with `control_insecure`. Responses are read with bounded lines, headers and chunks.
  - `yipd` checks controller peers and routes before applying them: in a CA mesh IPv4 is limited to what a valid certificate grants; otherwise routes must lie inside the node's mesh pool or `control_accept_routes=` (IPv6: ULA `/128`), so a default route split into halves is refused like `0.0.0.0/0`; anything wider needs `control_allow_exit`; never a prefix covering the node's own address or one another peer holds. Static `[peer]` entries and their `allowed_ips` survive controller deltas, and kernel routes are changed off the packet loop. An accepted exit route goes in as two `/1` halves, only after host routes pin each peer endpoint and the controller to their current path (re-applied every 30 s and when a peer moves; an operator's existing host route is used, never replaced), so it never replaces the host's default route or loops yipd's own traffic into the tunnel.
  - Enrolment is saved (`control_state=`, with the renewed certificate and the last known map), so a restart neither spends the ticket again nor waits for the controller. Keys are saved before the first request, so a failed enrolment retries as the same node; a full snapshot resets the saved revision, so a controller restored from backup is not skipped past.
  - Nodes send their listen port; without `control_endpoint=` the controller pairs it with the address the request came from (`X-Forwarded-For` only from `--trusted-proxy`).
  - Controller connections try the listen socket's address family first, so the endpoint the controller records is one the node listens on.
  - `yip-ctrl`: per-address enrolment limit (IPv6 per /64; a full table evicts rather than refusing new addresses), 0600 database, schema version, bounded revision log with snapshot fallback, ticket cleanup, `/healthz` reflecting the store writer, `--admin-token-file` and a 16-character minimum token.
- **Relay Sharding: Two Relays per Network, Assigned by `yip-ctrl` (`yipd`, `bin/yip-rendezvous`, `bin/yip-ctrl`, `crates/yip-rendezvous`, `crates/yip-membership`, `bin/yip-ca`, #386).** A network is served by one or two UDP relays, and a relay outage no longer leaves a node without peer discovery or relayed traffic. See "Relay Sharding with `yip-ctrl`" in `docs/02-configuration.md`.
  - `yipd`: `rendezvous_secondary=<ip:port|host:port>` adds a second relay (UDP only, refused without `rendezvous=`, with a `tls://` / `reality://` entry, or naming the same endpoint as `rendezvous=`; a changed value needs a restart). The node registers with and looks peers up at every relay, each on its own refresh timer (20 s, +/-20% jitter), keeps the set of relays that found each peer, and sends relayed data through one of them, the primary first. Relays send no acknowledgement, so liveness is a self-lookup after each registration (about 2 s timeout, 2 retries, 3 misses in a row = down) and, while a relay carries relayed traffic, every 4 to 5 s: a relay is marked down within about 11 s while carrying traffic and about 30 s when idle, and relayed traffic moves to the other relay at once. Works against older relays.
  - `yipd` takes controller-assigned relay lists from the sync stream (`NetmapDelta.relays`, 1 or 2 UDP entries), which replace the configured relays. A list that is empty, longer than two, not UDP, unresolvable or not a unicast address is refused and the node keeps its last good list, so the controller can never leave a node with zero relays. Controller lists are ignored on `rendezvous=tls://` / `reality://` nodes and in meshes without `ca_public`, and the latest one is cached across restarts (`control_state`). `pipeline = auto` now falls back to the poll loop for a CA-mesh `--control` node without `rendezvous=`, since relays may arrive at any time.
  - `yipctl status` shows each relay (`Relays:` row; JSON `relays` with `id`, `addr`, `up`, `last_answer_ms_ago`). A relay answering a node's lookup for its own node id no longer sends it a punch hint.
  - `yip-ctrl serve --relay-signing-key <path>` turns on relay management (otherwise its routes answer 404): `POST /v1/admin/relays` (returns the relay's pull token once), `PATCH /v1/admin/relays/{id}` (`status` of `active` / `draining` / `offline`, `weight` (0 = keep current slots, take no new ones; not a drain), `region`, `asn`), `PUT /v1/admin/meshes/{id}/roots`, `PUT` and `GET /v1/admin/meshes/{id}/relays` (pin, current pair, move in progress, note) and `GET /v1/admin/relay-key`. Each CA mesh with uploaded roots gets a sticky primary and secondary by weighted rendezvous hashing, the secondary in a different region and ASN where the pool allows. A relay that is not `active`, whose last pull is over 45 s old, or that reports a truncated failure list takes no new slots; a relay that fails to apply a network within the hydrate timeout is held out for 600 s, and one that refuses a network is held out of that network for 600 s.
  - Networks move one slot at a time (hydrate, publish, dwell, clean up; `add_slot`, `replace_slot`, `remove_slot`), so a published list always shares a relay with the one before it. Moves are persisted and resume after a restart. Flags: `--relay-dwell-secs` (50), `--relay-hydrate-timeout-secs` (60), `--relay-max-moves` (50), `--relay-unhealthy-hold-secs` (600).
  - `yip-rendezvous` pull mode (`--ctrl-url`, `--relay-id`, `--relay-token-file`, `--ctrl-pubkey`, `--ctrl-ca-file`, with `--roots-dir`): a relay long-polls `GET /v1/relays/roots?since=<rev>&tag=<rev tag>&failed=<hex ids>&failed_more=1` and applies the controller's signed manifest (Ed25519, domain `yip-ctrl relay manifest v2`) to its roots directory and running server, so a new relay hydrates itself. It reports the networks it refused or could not load (pin conflict, bad chain, over `--max-networks`), at most 64 ids per request, rotating; a truncated report makes the controller treat the relay as not serving and give it no new slots until a complete one arrives. It refuses a manifest whose `rev` is below the one saved in `<roots-dir>/.ctrl-rev` (replay defence) and logs it once a minute; it then asks from its saved rev and tag, and a controller behind that rev (restored from a backup) raises its rev for the relay to it and answers a full snapshot there, so it heals at once (deleting `.ctrl-rev` and restarting forces a full resync). Each revision carries a random 128-bit `rev_tag` (signed); the relay saves it with the rev and sends it back (`&tag=`), and the controller takes `since` as an acknowledgement only with the tag it drew for that rev, so a `yip-ctrl` restored from a backup whose rev catches up with a relay's never sends it only the changes after a rev from the lost timeline: it sends a full snapshot. Restoring `yip-ctrl` needs no step on the relays: a relay ahead of it has its revision raised and heals at once. Relay tokens cannot be rotated or revoked yet and relays cannot be deleted (set one `offline` instead). In pull mode the relay owns `--roots-dir`. If the controller is unreachable it keeps serving from disk. `yip-rendezvous --roots-dir <dir> --unpin <network-id>` drops a pin.
  - Self-certifying network ids: `yip-ca network-id --ca-public <hex32>` prints `0x59 || BLAKE3("yip network id v1" || CA key)[..15]`. A relay accepts such an id only with a root set chain that starts at the genesis key it commits to, so a compromised controller cannot plant another CA on any relay, even one that never saw the network. Other ids are pinned on first sight (`<roots-dir>/.pins/`), with anti-rollback by root set version.
  - Public API: `yip_proto::ctrl` gains `RelayEndpoint`, `NetmapDelta.relays`, the relay admin request and response types and the signed manifest types (`RelayManifest`, `SignedRelayManifest`, `manifest_signing_bytes`, `MAX_REPORTED_FAILURES`); `yip_proto::control::ControlResponse::Status` gained a `relays: Vec<RelayStatus>` field (**breaking for code that builds or exhaustively destructures `Status`**; it defaults to empty and is omitted when empty on the wire); `yip_proto::ctrl::NetmapDelta` gained `relays` (**breaking for code that builds `NetmapDelta` with a struct literal**: it is not `#[non_exhaustive]`; add `relays: None`); `yip_ctrl::store::StoreHandle::open` takes a third `relay_hub: Arc<RelayHub>` argument (**breaking for embedders of the `yip-ctrl` library**); `yipd::sharding::ShardMsg` gained `RelayVia` and `RelayAddrs`; `yip-membership` gains the `network_id` module; `yip-rendezvous` gains `ctrl_pull`.
- **Dual-Stack `allowed_ips` (IPv4 + IPv6) and `/128` Peer Routes (`bin/yipd`, #428).**
  - `[peer]` / `[[peer]]` `allowed_ips` now accepts mixed IPv4 and IPv6 CIDRs (plus `allowed_ips_v6`, mirroring `allowed_ips_v4`) with `RouteTableV6` longest-prefix matching, `verify_ingress_ipv6` RPF, `reload_config` updates, and `yipctl peers` reporting.
  - Static-peer configurations now install only `local_addr/128`, one `/128` host route per configured peer's cryptographic IPv6 address, and masked IPv6 `allowed_ips` routes instead of a blanket `fd00::/8` route (avoiding ULA conflicts); `fd00::/8` is only installed when dynamic mesh discovery (`cert`/`rendezvous`/`roots`) is enabled.
- **Guaranteed Exact Fixed Wire Overhead & MTU Documentation (`bin/yipd`, `docs/`, #426).**
  - Documented and regression-tested the exact fixed raw-UDP overhead (`52 B` UDP payload = `80 B` IPv4 / `100 B` IPv6, `+10 B` minimum with `obf_psk`), default `mtu = 1400` (`1500 - 100` for IPv6 Ethernet), PPPoE sizing (`1392` IPv6 / `1412` IPv4), and deterministic VXLAN / nested-protocol MTU formulas.
- **Data-Plane Copy, Allocation, and Hash-Lookup Trimming (`bin/yipd`, `crates/yip-transport`, `crates/yip-wire`, #362).**
  - Eliminated per-packet `Vec` heap allocation and free on RX by writing single-packet TUN frames directly into `PeerManager::tun_scratch` via `EpochSet::inbound_open_into` and `inbound_preopened_single_symbol_into`.
  - Added a zero-copy in-order RX fast path in `DataPlane` bypassing `tun_drained[0]`, and a zero-allocation, zero-copy `K == 1` FEC receive fast path (`FecReassembler::push_zero_copy` / `Transport::decode_zero_copy`).
  - Added `Codec::frame_in_place` so both `pipeline = on` and `pipeline = off` seal and frame directly into the egress datagram buffer without an intermediate `wire_payload_scratch` copy.
  - Replaced `std::collections::HashMap` (`DefaultHasher`) on hot internal tables (`Transport::reassemblers` → `[Option<FecReassembler>; 4]`, `FlowTable::map` and `PeerManager::{by_addr, by_node, endpoint_index}` → `FxHashMap`).
- **Threaded Data Plane (`bin/yipd`, `crates/yip-io`, `crates/yip-transport`, `crates/yip-wire`, #360, #364, #365).**
  - `pipeline = auto` (now the default — zero config needed) and `pipeline = on` run the raw-UDP data plane as a threaded pipeline with dedicated UDP/TUN reader and writer threads and `pipeline_workers` worker threads offloading per-packet AEAD seal/open, single-symbol FEC, and wire framing/deframing.
  - Only a raw-UDP, epoll, single-shard daemon uses it. With `obf_psk`, cover traffic, `traffic_defense` (preset, cover, jitter, or DAITA), a rendezvous (relay, hole punching), mesh membership (`cert`), QUIC or TLS, io_uring or several shards, `yipd` falls back cleanly to the single-thread loop.
  - Hot-path optimizations: thread-local compact `FecScratchArena`, inline small-batch (`<= 4` packets) fast path on `Ordered`, adaptive spin before `poll(2)` in `Waker::wait`, zero-alloc borrowed inbound frame parsing (`BorrowedSymbolParts`), zero-copy single-symbol outbound sealing with canonical `CODEC_RS_V1` `payload_id`, clean-link `RetxBuffer` bypass past warmup, and bounded `Batch::spare` per slot.
  - The UDP writer paces itself (`1.75×` its measured rate, `350,000 pps` floor, idle-gap rate preservation, spin for sub-50 µs waits, and `BATCH_PACKETS` chunking) so bursts fit a veth receiver's backlog at default `net.core.netdev_max_backlog`.
  - `flush_tx` (`partition_fate_safe`) now groups only contiguous same-destination, same-length runs in `O(N)` so wire order is never perturbed across mixed packet sizes (#364).
  - Bounded the inbound feedback queue, enforced the `InOrder` slot window limit, added `OVERSIZED_TUN_DROPS` telemetry (#365), added `pipeline_on_carries_a_tunnel` to privileged integration CI, and added the `pipeline-vs-poll` A/B benchmark (`crates/yip-bench/tests/run-pipeline-compare.sh`).
- **Multi-Shard Support for Obfuscation, Rendezvous, and Mesh (`bin/yipd`, #368, #314).**
  - `shards > 1` now works alongside `obf_psk` (including `SteeredData` session unmasking), `rendezvous` relay/punching, and `cert` mesh membership by isolating rendezvous and membership state to shard 0 and forwarding control datagrams cleanly.
  - `shards` now defaults to `auto` (`min(CPUs, 8)` for multi-peer or `cert` mesh configs; `1` for single-peer configs so `pipeline = auto` engages), and `crypto_workers` is automatically zeroed when `shards > 1`.
- **Versioned Control Protocol (`yip-proto`, `yipd`, #369).** Clients can open with `{"cmd":"hello","min_version":1,"max_version":1}` and get the newest version both sides speak; with none in common they get an `unsupported_version` error and the connection stays open. Every error now carries a `code` (`unknown_command`, `invalid_request`, `forbidden`, ...), so clients don't parse messages. From version 1 no request field names a filesystem path: `reload` re-reads the daemon's own config and split-tunnel `apps` are names. Connections without `hello` keep the old behaviour. The framing stays JSON lines; see "The control protocol" in `docs/02-configuration.md`.
- **Telemetry Subscription on the Control Socket (`yip-proto`, `yipd`, #369).** A version-1 client sends `{"cmd":"subscribe","interval_ms":1000}` and gets a frame at once and then every interval (100 ms to an hour): the `get_metrics` counters (traffic, drops, FEC, DAITA, crypto) and, unless `"peers":false`, each peer's state, RTT, traffic and FEC recoveries, numbered by `seq`. Replies to other commands interleave; `unsubscribe` or closing the connection stops it. Each frame is built on the connection's thread from counters and per-peer statistics the daemon already keeps (refreshed every 500 ms), so subscribers add no work to the packet path. Per-peer stats travel apart from the counters: serialized once per refresh for every subscriber, and sent only when refreshed, so a 5,000-peer mesh does not resend its peer list in every frame. Clients no longer need to poll.
- **Idle Key Ratchet (`crates/yip-crypto`, `bin/yipd`, #400).**
  - Both sides step their data keys and control/gossip keys on the epoch clock, every 96-120 s per session. Each step is a one-way BLAKE3 hash of the key. The old key is kept 15 s for reordered packets, then zeroized. Bit 63 of the AEAD counter carries the step's low bit.
  - With a peer running this version, every key a session uses, idle or not, is now replaced within about 120 s of its last use. Before, an idle session kept its keys until the next full handshake, up to 10 minutes. The handshake still runs within 120 s of data, or every ~10 minutes while idle, and is what recovers a session after a key compromise. The ratchet gives forward secrecy only.
  - The first control step mixes in that direction's step-0 data key, so from step 1 on no gossip key is reachable from the long-lived `auth_key`. Gossip sent in an epoch's first step stays recoverable from `auth_key`. The header-protection, coverage-auth and obfuscation keys are not ratcheted.
  - Each epoch both sides exchange a 3-byte `Capabilities` control frame. While idle it replaces keepalives, so idle sessions send no extra datagrams. Older peers, including the Android `yip_core` engine, drop it, never step, and keep working. Their keys last until the next full handshake, as before. They log the frame as a malformed control frame, about 4 times per epoch.
  - The step clock counts time suspended (`CLOCK_BOOTTIME` on Linux), so a laptop that sleeps stays in step with its peer. If the clocks still fall out of line, three failed opens over two seconds force a new handshake: once per epoch, and at most once every 120 s per peer.
  - A cipher's key is overwritten in place when the cipher is dropped, including ring's copy inside `LessSafeKey`.
  - Until a peer's capability is known, a packet that fails under the current key is tried under the step the clock allows. That step's key is derived once and reused, so spoofed packets cost one AEAD each, not a hash chain. When such a packet opens under the step before the clock's, that step's key is kept for its remaining packets.
  - A packet checks its key step with one comparison until the next step boundary or the end of the 15 s grace.

- **One Rendezvous Server for Many Networks (`crates/yip-rendezvous`, `bin/yip-rendezvous`, #382).**
  - `--roots-dir <dir>` loads one `<network-id-hex32>.roots` file per network (the `--roots` format). Each `RegisterSigned` is checked against the roots of the network its CA-signed certificate names.
  - Lookups and relays, over UDP and the TLS front, only reach members of the requester's own network; a source with no live registration cannot look up a mesh member. A single-network `--roots` server answers unregistered lookups as before.
  - The directory is rescanned every 10 s: new and changed files apply, a deleted file removes its network, evicts its members and closes their TLS tunnels, and a file that fails to parse keeps the previous roots.
  - Registrations and TLS tunnels are kept per network, so a node id certified by another network's CA, or claimed by an unsigned `Register`, never displaces or receives a member's traffic.
  - `--allow-unsigned` can be combined with `--roots-dir`; unsigned and signed registrations never see each other.
  - `RendezvousServer::new_multi_network`, `set_network_roots`, `remove_network`, `is_rooted`, `network_ids` and `network_roots` are new; `roots_cfg` is deprecated.

- **Rendezvous Limits and Sizing for Small Relays (`crates/yip-rendezvous`, `bin/yip-rendezvous`, `crates/yip-membership`, #385).**
  - `--max-registrations`, `--max-peers-per-network` (default 8,192), `--max-unsigned` and `--max-networks` (default 100,000). Each refuses only new node ids or networks. A network at its quota can no longer stop other networks' members from registering.
  - `--roots-dir` rescans are incremental. An unchanged directory costs one `stat` (a few µs at 100,000 networks), and only files whose size, mtime or inode changed are re-read. A full re-`stat` every 6th scan catches edits that skip the rename.
  - A refresh carrying the certificate the relay already verified under the network's current roots checks one signature instead of two. Measured at about 24,000 refreshes per second per core, up from 10,000, or about 480,000 nodes per core at yipd's 20 s refresh.
  - `sweep` gives memory back after a burst. Signed records are stored boxed, so unsigned registrations stay small.
  - `crates/yip-bench/examples/rendezvous_scale` measures all of this. The new `rendezvous-scale` workflow gates every PR on it, pinned to one CPU with 100,000 networks and 65,000 registrations: memory per network and per registration, no re-reads on an unchanged rescan, a throughput floor and peak RSS. A nightly run goes to 1M registrations.
  - New API: `Limits`, `RendezvousServer::with_limits`, `registrations_in`, `yip_rendezvous::roots_dir`, `Record::verify_with_known_cert` and `cert::check_cert_fields`. `set_network_roots` now returns whether the network was added.

- **Jittered Idle Keepalives (`bin/yipd`).** With obfuscation on, an idle session's keepalives are now 20-25 s apart, drawn afresh after each one, instead of exactly every 25 s, so they carry no fixed period for traffic analysis to match. They never go past 25 s, to stay inside common 30 s NAT timeouts. Without obfuscation they stay exactly 25 s apart.

### Changed
- **WAN Benchmark Results Arrive As A Pull Request (`.github/workflows/wan-benchmark.yml`, #425).** The `wan-benchmark` workflow no longer pushes results and redrawn charts to `main` with `[skip ci]`. It always opens an `automated/wan-bench-*` pull request for review, and fails if it can't.
- **Node Certificates Must Carry the Roots' Network Id Once a Mesh Has Roots (`yip-ctrl`, #386).** After `PUT /v1/admin/meshes/{id}/roots`, `yip-ctrl` refuses a certificate upload whose `network_id` is not the one the roots were uploaded for, instead of leaving it as registrations the relays silently drop. **Upgrading:** certificates issued under the old network id (the mesh id) must be reissued with the roots' network id (`yip-ca network-id` for a new one, `--network <id>` on `sign-cert` / `enroll`) before the mesh's roots are uploaded. Meshes that never upload roots are unchanged.
- **A `--roots-dir` Network Pinned by a Pull Loads Only Its Pinned Root Set (`yip-rendezvous`, #386).** A relay in pull mode pins every network it accepts (`<roots-dir>/.pins/<network-id>`); the directory rescan then loads that network only from exactly the pinned set, so a stale or hand-edited file cannot roll it back. Relays that never pull are unchanged.
- **Required `netem-comparison` Check Compares All 12 Contenders (CI, #354).**
  - `netem-comparison` now sets up Go, the `n2n` package, the IPv6 sysctls and `setup-contenders.sh --all`, as the `benchmarks` workflow's contender jobs do, so its iperf and scp comparisons measure nebula, n2n, NetBird, Netmaker, OpenZiti, Tailscale, wireguard-go and ZeroTier too instead of skipping them. A step now fails the job if any contender's binaries are missing after setup, and writes the `--check` summary to the job summary. Its scp comparison copies 10 MB, as the `benchmarks` workflow's does, instead of 100 MB, which every no-FEC contender timed out on at 10% loss. The job has a 120-minute timeout.
- **`yipd peer`, `cert` and `fec` Are Tested In Process (`bin/yipd`, #437).** Their handlers take the daemon as an injected query and print to injected `out`/`err` writers, so unit tests in `main.rs` check the requests and the exact output where cargo-mutants can see them. A test that starts the binary does not carry a mutant. `bin/yipd/tests/cli_subcommands_test.rs` pins the real binary's requests, output and exit status, which are unchanged, except with stdout closed (e.g. `yipd fec | head -0`): these subcommands used to panic (exit 101) and now exit 1 with the write error, as `yipd cert renew` already did. `yipd::control::peer_add`, `fec_status` and `fec_set` take the same query; `run_cli_peer_add`, `run_cli_fec_status` and `run_cli_fec_set` wrap them unchanged. The other subcommands follow as they change; see `CONTRIBUTING.md`.
- **The Rest of the `yipd` CLI Is Tested In Process (`bin/yipd`, #437).** `status`, `peers`, `top`, `ping`, `trace`, `ticket`, `daita`, `routes`, `topology`, `split`, `metrics`, `xdp`, `crypto`, `reload` and `config` now take the injected query and `out`/`err` writers too, and each subcommand's `--help` writes to `out`. `bin/yipd/tests/cli_queries_test.rs` pins the binary's requests, output and exit status, which are unchanged, except with stdout closed: these subcommands and their `--help` used to panic (exit 101; `top` aborted) and now exit 1 with the write error. `top` takes the pause between frames as a closure. Each `yipd::control::run_cli_*` wraps a query-taking function (`show_status`, `show_peers`, `ping`, `trace`, `ticket_create`, `ticket_show`, `daita_status`, `daita_set`, `show_routes`, `show_topology`, `split_status`, `split_set`, `show_metrics`, `crypto_status`, `trigger_rekey`, `xdp_status`, `xdp_set`, `top`, `reload`, `show_config`) and behaves as before.
- **Control Socket Follow-ups (`yip-proto`, `yipd`, `yip-io`, #413).**
  - **Breaking for `yip-proto` users:** `ControlResponse::Err` carries `code` and `supported`, and `ErrorCode` is now `#[non_exhaustive]`: match it with a `_` arm. The next crates.io release of `yip-proto` is 0.3.0. `yip_proto::control::COMMAND_NAMES` lists every command's wire name.
  - Role names resolve through the system's user and group databases (NSS on glibc; on the musl release builds `/etc/passwd`, `/etc/group` and nscd), so LDAP and SSSD accounts work where those reach them in `control_read`/`control_operate`/`control_admin`.
  - `reload` compares the roles once resolved: reordering entries, repeating one or naming a group by its gid no longer fails the reload. Setting the same `control_*` key twice is a config error instead of the last line winning.
  - `subscribe` before `hello` answers `unsupported_version`, not `invalid_request`. Unknown commands are found by name, not by matching the JSON decoder's message.
  - `yipctl reload CONFIG_FILE` warns that the file argument is deprecated and owner-only.
  - The control socket is checked to still be the socket yipd bound, without following symlinks, before it is chowned and chmodded.
  - Telemetry frames are written straight from the shared snapshot and peer list, with no per-subscriber copy.
- **Smaller Replay Windows per Session (`crates/yip-crypto`, #390).** Each of a session's 840 replay-window classes now keeps its 64-byte bitmap in place instead of in its own allocation. A session's replay state drops from 161,280 to 107,520 bytes plus 840 fewer allocations (at least 270 MB less across 5,000 single-epoch sessions), with every class still on its own cache lines and replay checks unchanged. `ReplayWindow::heap_bytes` and `SharedReplay::heap_bytes` report the size.
- **Replay Windows Sized to the Peer's Shards (`crates/yip-crypto`, `crates/yip-transport`, `bin/yipd`, #390).**
  - `Capabilities` now carries the sender's shard count (1-15) in the high four bits of its flags byte. The frame stays three bytes: a version without the count ignores those bits and still reads the ratchet flags, and older versions drop the frame as before.
  - A rekey sizes the next epoch's replay windows for the count the peer said: one window per sender shard instead of 840 classes. A single-shard peer's session takes 1,152 bytes while idle and 16,512 once busy, against 107,520. At 5,000 idle single-shard peers that is about 6 MB instead of about 540 MB, from each session's first rekey on (an idle session's first epoch keeps the full layout for up to 10 minutes).
  - Each window starts at 1 KB (8,192 counters) and grows to 16 KB (131,072 counters) just before it would first reuse a slot, while it still holds every counter it accepted, so growing never lets a replay through.
  - A session's first epoch, and every epoch with a peer that never says its count, keep the 840-class layout. A count that disagrees with the sizing forces a rekey, at most once a ratchet interval; until then a wrong count only drops a slow shard's packets as too old and never accepts one twice.

### Security
- **The Online CA Checks Who Asks for a Certificate (`yip-ca`, `yipd`, GHSA-7q72-p7pv-c63w).** `yip-ca serve` signed any certificate request whose proof of possession verified: the credential was never checked, so anyone who could reach the coordinator got a CA-signed certificate with the keys, address, routes and lifetime of their choosing. The coordinator and every signer now check each request themselves. A first certificate needs a bootstrap token from the new `yip-ca issue-token`, signed by the administrator key given to `serve` as `--admin-pubkey`; it fixes the node key, its signing key, the network and the IPv4 address, and allows no advertised routes. A renewal must present a still-valid certificate from this CA for the same keys and network, signed by that certificate's key, and keeps its tags. Every certificate starts now and lasts at most `--max-ttl` (default 30 days, now also on the coordinator). Without `--admin-pubkey`, first enrolment is refused. **Upgrade note:** upgrade nodes before the CA, then the coordinator and every signer together (steps in `examples/threshold-ca/README.md`). A 0.3.0 node still renews against a 0.2.x CA (tested); a 0.3.0 CA refuses renewals from older `yipd`, which sent no real credential, so such a node keeps retrying until its certificate expires and then needs a bootstrap token. A 0.2.x CA cannot read a bootstrap token: enrol new nodes after the CA is upgraded. A certificate the online CA did not issue (for example from `yip-ca sign-cert`) never renews online. `yip-ca enroll` now takes `--client-key` with `--token` or `--renew`; `yipd` renewal keeps the certificate's tags (it used to drop the post-quantum key and address) and logs why a renewal failed. **Networks that ran `yip-ca serve` must re-key the CA** (new `yip-ca dealer-gen`, new `ca_public` on every node) and re-enrol their nodes: a certificate obtained through the hole is still signed by the old group key and, being valid, renews. The coordinator also no longer drops a signer from the quorum when it refuses a request: refusals reach the client with the signer's reason, the refused nonce is replaced, and a signer that reconnects rejoins cleanly (before, a few refused requests stopped all signing until the coordinator restarted).

- **Control Socket Roles: Read, Operate, Admin (`yipd`, `yip-proto`, packaging, #369, #411).** Every connection's credentials are checked (`SO_PEERCRED`, supplementary groups via `SO_PEERGROUPS`) and each command needs a role: `read` (status, peers, metrics, ...), `operate` (FEC, DAITA and split-tunnel settings, ping, trace) or `admin` (peers, tickets, transports, rekey, XDP mode, reload). Root and the daemon's user hold all three; by default the `yip` group reads, `yip-operators` operates and nobody else administers, and `control_read` / `control_operate` / `control_admin` in the config change that (`user:`, `group:`, `uid:`, `gid:`). Anyone with no role is refused, reads included (previously any user who could connect could read status). Only root and the daemon's user may name files for the daemon to open, whatever their role. The packages create both groups (Alpine on upgrade too); with `yip` the socket is `0660 root:yip`, without it `0600`, and the systemd unit and NixOS module now grant `CAP_CHOWN` so the daemon can give it to the group. A missing group or failed chown is logged and leaves the socket owner-only (`0600`, even with `YIP_CONTROL_SOCKET_MODE` set), and the socket is bound inside a private `0700` directory and renamed into place, so it is never reachable with a wider mode, even before its mode is set. Connections are capped at 64, with 8 kept for root and the daemon's user and 8 for the operate and admin roles, and at most 16 per other user. `reload` refuses to change the roles (restart required).

### Fixed
- **`yipctl` Shows Certificate State As It Is (`bin/yipd`, `crates/yip-proto`).** `yipctl top` no longer prints a fixed "CA: Enforced (Zero-Trust)" in its header, and each peer's CERT column comes from the membership directory: `CA valid` (green) for roots and members whose CA certificate checks out, `CA invalid` otherwise, `static key` when no membership directory is configured. `yipctl status` reports CA gating as off without a membership directory, and a reply from an older daemon without these fields reads `unknown` instead of a valid certificate.
- **`yipctl top` reports only what it measures**: its footer printed "MESH HEALTHY", "Zero TCP Retransmissions" and "100% loss concealment" whatever the state. It now shows how many peers are established and how many packets FEC has repaired.
- **Flaky `yip-rendezvous` pull-loop test**: `loop_applies_a_manifest_served_by_a_fake_controller` now waits for the saved revision as well as the applied roots; the puller saves the revision last, so a slow CI runner could read the old one.
- **Worker Shards Read Each Obfuscated Envelope Once And `yip_obf::deobfuscate` Skips Padding Keystream (`bin/yipd`, `crates/yip-obf`, #481).** Added `PeerManager::on_udp_for_shard`, sharing one `read_envelope_budgeted` decision between worker-shard control forwarding and local receive so obfuscated envelopes are never read twice and forwarding/receiving cannot disagree. `yip_obf::deobfuscate` now generates keystream only for `3 + body_len` bytes instead of the entire padded datagram, eliminating redundant SipHash work on padded/DAITA packets.
- **First Loss After A Clean Spell Could Not Be Repaired (`bin/yipd`, part of #522).** Past a connection's first 1,024 packets, and whenever no loss had been seen for 10 s, yipd stopped keeping a copy of each sent packet for retransmission (a speed-up for multi-gigabit clean flows), so the first packets lost when loss began could never be repaired: yipd held the inner TCP's gap for a repair that could not come, released it, and the inner TCP cut its window. A new connection that met that loss in its first second stayed slow for the whole transfer: at 62 ms and 1% loss, 4 of 10 connections ran at 10-48 Mbit/s instead of ~280. Copies are now kept on every path with a round trip of 10 ms or more; only short clean paths still skip them, where the inner TCP recovers in milliseconds. Locally, loss starting on a new connection after a clean spell: 0 of 10 slow runs (254-285 Mbit/s) against 4 of 10; a clean 62 ms path at ~3 Gbit/s: no measurable cost (3139 → 3147 Mbit/s with 1 stream, 3432 → 3371 with 4, within run-to-run spread).
- **Single-Shard `yipd` Advertises The Actual Bound UDP Port (`bin/yipd`, #474).** On the single-shard raw-UDP and QUIC paths, `yipd` now binds its data-plane UDP socket before building membership self-certificate addresses and starting the controller sync client, matching sharded mode (#467). When the `listen_port_auto` 443→8443 fallback (or `listen=...:0`) fires, controller heartbeats (`listen_port`, `listen_addr`), early sync own-address checks, and self-cert addresses now carry the bound port while `reload` continues comparing against the configured port. TLS-only (`transport=tls`) and TLS/REALITY relay-dial paths still never bind UDP.
- **Mutation Testing Covers `yip-ctrl`, `yip-ca`, And `yip-proto` Plus Workspace Crate Guard (`.github/workflows/mutants.yml`, `.cargo/mutants.toml`, #482).** Added `yip-ctrl`, `yip-ca`, and `yip-proto` to the diff-scoped pull-request mutation testing run, added a CI guard failing if any workspace crate is missing from either the mutated or explicitly excluded lists, and updated `.cargo/mutants.toml` note 3 to reflect `yip-obf`'s inclusion.
- **Network Map Key Follow-ups (`bin/yip-ctrl`, `bin/yipd`, #478).**
  - `yip-ctrl serve` records a new or rotated network map key in the database only once its listener is bound, just before it serves, through the store's own connection. A rotation or start over that fails to start (port in use, a bad later flag) records nothing, so the old key still starts on its own. The "holds another key" error now also says that, if a key rotation was attempted, passing the recorded key's file as `--netmap-previous-key` hands over from it.
  - `--netmap-new-key` is refused when the key file holds the recorded key (there is nothing to start over from). When it does start over, `serve` logs a warning, once the new key is recorded, to remove the flag: while it stays set, the next start is refused, or, if the key file has been lost, the key is replaced without a check.
  - While `--netmap-previous-key` is given, `yip-ctrl` logs each enrolled node the first time it sends the node the hand-over (a stream's first frame, written to the connection) since this start, with the count of enrolled nodes not yet sent it, and before serving and then hourly a summary naming those nodes, or saying `--netmap-previous-key` can be removed. Nothing is counted, and nothing says the key can go, until the enrolled nodes have been read. A successful write means the hand-over was sent, not that the node applied it. A node already up to date gets the hand-over at once on a keepalive frame, instead of with the next change or keepalive.
  - `serve` opens the database once, before anything else reads it, and every read and write goes through that store: closing a second descriptor on it would drop the serving connection's locks. Setting the database's mode no longer opens an existing database file: a missing one is created `0600`, a link to a missing file gets that file created `0600`, an existing one is set `0600` by path, and a WAL or shared-memory file SQLite removes meanwhile is no longer an error. For a database reached through a link, the WAL and shared-memory files set `0600` are the ones SQLite uses, beside the link's target. See "the network map key" in `docs/02-configuration.md`. No admin endpoint reports it.
  - `yipd` writes its saved enrolment (`control_state`: at enrolment, on a `control_public=` re-pin, and on a re-pin after a key rotation) and its pending enrolment into one buffer of exactly their size, wiped when dropped, as the saved map has been since #469, and reads them into a buffer wiped when dropped. The private keys of a loaded enrolment (`CtrlIdentity::{sign_private, local_private}`, and the same fields of `PendingEnrolment`) are now `zeroize::Zeroizing<String>` (`yipd::ctrl_state::SecretHex`), wiped when dropped, so a load-then-save (the re-pin after a rotation) frees no plaintext copy of the keys in these paths. `yipd --control` builds its config text, which holds the private key, the same way. `Debug` output of both types shows `<redacted>` for the private keys. The files are now compact JSON (they still read the same).
  - New: `yip_ctrl::netmap_sign::{KeyRecord, rotation_report, spawn_rotation_reports}`, `NetmapSigner::{is_rotating, set_enrolled, stream_opened, rotation_summary}`, `StreamSigner::sent`, `bind_then_record`, `StoreHandle::{enrolled_nodes, netmap_key_record, record_netmap_key}`, `yipd::ctrl_state::SecretHex`. **Breaking for embedders:** `load_checked_netmap_signer` is async, takes the `StoreHandle` instead of the database path, returns `(NetmapSigner, KeyRecord)` and records nothing; call `KeyRecord::commit(&store).await` (it returns the lines to log) once bound, or `bind_then_record`. The path-based `yip_ctrl::store::{netmap_key_record, record_netmap_key}` are gone. `CtrlIdentity` and `PendingEnrolment` private key fields change type to `SecretHex`.
- **Obfuscated Handshakes From An Established Peer Are No Longer Mistaken For Its Traffic (`bin/yipd`, `crates/yip-obf`, #472).** A datagram from an established peer's address is tried with that peer's session key first. The obfuscation envelope has no integrity check, so about 1 in 3,000 rekey or re-handshake datagrams of typical size (masked with the network key) happened to read as data, control, gossip or a decoy under the session key and were dropped; the handshake then waited for a retransmit. A roamed peer's packet could likewise be read as a handshake under the network key. The envelope's padding is zeros before masking, so it unmasks to zeros under the right key and to random bytes under a wrong one, and `yipd` now requires that of every key it tries (new `yip_obf::peek_strict`). When a session-key reading leaves no padding to check, a handshake reading under the network key whose padding checks out wins. With several shards, worker shards now use this same check to decide what to forward to shard 0, so these handshakes reach shard 0 too, and a worker shard drops any handshake message it is handed instead of processing it. The wire format is unchanged, and released versions pad with zeros, so mixed versions interoperate. A wrong key's reading now passes about once in 3 million datagrams per key tried, and most of those are settled by the padded-handshake rule.
- **`pipeline-vs-poll` benchmark no longer ends silently under loss (`crates/yip-bench`).** The warm-up before each measurement pinged three times and, under `set -e`, a run where all three were lost while a handshake fragment was being retransmitted (5% netem loss) exited 1 with no message. It now pings until the tunnel answers (20 tries, at least 20 s) and prints both daemons' logs if it never does.
- **Benchmark Scripts Retry Their Warm-Up And Never Report A Failed Measurement As A Number (`crates/yip-bench`, CI, #477).**
  - Every fixed-count ping warm-up now goes through `warm_tunnel` (`tests/warmup-lib.sh`): one ping per try, up to 20 tries, then a message and the daemons' logs. A yip tunnel that never answers now counts as a failed start in the shared sweeps (the failed pings were ignored before), and `run-scp-compare.sh` fails when yip does not start instead of skipping it. Other contenders are skipped or measured as before.
  - `run-pipeline-compare.sh` and `run-quic-vs-raw.sh` stop with a message and both daemons' logs when a ping or iperf3 measurement fails, instead of reporting 0.0 or appending an empty row to `RESULTS.md`. `run-driver-matrix.sh` and, for yip, `run-chaos-compare.sh` record `N/A`, print the logs, finish the sweep and exit non-zero.
  - `tests/test-warmup.sh` checks this with fake commands, without root, in CI.
- **A Node Bound To A Wildcard Address Recognises Itself In A Controller Relay List (`bin/yipd`, `yip-io`, #467).** A controller relay at one of the node's interface addresses at its UDP port (for example a node that also runs `yip-rendezvous` on the same host and port) is now refused as this node on a `listen=0.0.0.0` or `[::]` bind, the common case; before, only loopback was recognised there, so the node used itself as a relay. `0.0.0.0` matches the host's IPv4 addresses, `[::]` both families, and an IPv4-mapped IPv6 address counts as the IPv4 address it maps (loopback included). The interface addresses are read again for each relay list the node vets (when it arrives, and when its hostnames are resolved again every 60 s), never cached, so addresses that come and go (DHCP, roaming) are seen; nothing is read per packet. Only addresses on the host's interfaces are recognised, not a NAT or 1:1 public address in front of the node. `[::]` is taken to be dual-stack (yipd follows `net.ipv6.bindv6only`, 0 by default); on a host where it is 1, an IPv4 interface address is still refused, the safe side. The event loop's check uses the port the socket is bound to, so the `listen_port_auto` 443→8443 fallback and `listen=...:0` are covered, and `yipctl status` shows the bound port as `listen`; `reload` still compares the configured port, so it keeps working after a fallback. In sharded mode the bound address after a fallback is now used everywhere the listen address was: the controller heartbeat's `listen_port` and the relay-list check's own address, the addresses in the node's membership self-certificate, and the XDP BPF filter's port (the single-shard heartbeat still sends the configured port, #474). New: `yip_io::local_interface_addrs()` (`getifaddrs` on Unix, `Unsupported` elsewhere).
- **Relay Tracking Polish After Relay Sharding (`bin/yipd`, #455).**
  - An authenticated encrypted control frame (gossip or any other) that a relay delivers now confirms that relay in the peer's found set, as relayed handshakes and data do, so an idle peer keeps its found bit. Plaintext gossip and direct control frames credit no relay.
  - `rendezvous=` and `rendezvous_secondary=` are resolved once at start and the addresses handed to every shard, so round-robin DNS can no longer give a worker shard a relay shard 0 does not use.
  - The pass over every peer's relay state (found-bit ageing, the carrying mask, worker-shard announcements) runs every 250 ms instead of every 10-50 ms tick, and on the next tick after a relay-list change, a dropped session, a lost worker announcement, the first relayed traffic of a session not yet announced to the worker shards, a peer's relay switch, or relay-path traffic over an up relay that carried nothing. These force at most one pass per 250 ms in all, so no remote peer can force a pass every tick.
  - A controller relay list naming the node's own listen address (not only loopback at its port) is refused.
  - `yipctl status` names a controller-assigned relay by the controller's relay id instead of its `ip:port` (an id that is empty, over 64 bytes or holds control characters falls back to the address); a relay at the address of a current one keeps its state under the new id. The saved map (`control_state`) keeps relay hostnames beside their last resolved addresses: a restart starts on those addresses with no DNS lookup (so DNS down at boot no longer leaves the node without the controller's relays), and the sync thread resolves the names again at once and every 60 s, applying any change. A new list whose names do not resolve yet (DNS down when the controller moves the network) is kept as the current list and applied once they resolve, while the node stays on the relays it has; a list that would be refused anyway is dropped, as is one refused once its names resolve (it names this node or one relay twice), with one warning. Without `control_state` the map is kept in memory, so its names are resolved again too. A map saved with `ip:port` entries loads as before. Downgrading: an older yipd ignores the sealed cache and starts from its configured relays.
  - **Breaking for embedders:** `yipd::ctrl_client::Advertise` gains a public field, `listen_addr: Option<SocketAddr>`, so a struct literal naming every field must add it (`..Advertise::default()` still works). New: `PeerManager::set_listen_addr`.
- **Relay Sharding Follow-Ups: Restore Healing, Paged Snapshots, Monotonic Timers (`yip-ctrl`, `yip-rendezvous`, `yip-proto`, `yip-membership`, #453, #454, #456, #457).** A relay counts as healthy only when it acknowledges a revision it was issued; a relay ahead of a restored controller has its revision raised and heals at once; the signed manifest names the base a delta was built on (and its page cursor), so a delta from another timeline is refused; unacknowledged pulls are paced (429, 1 s doubling to 30 s); full snapshots come in pages of at most 4 MiB of chains (a chain is capped at 1 MiB at upload), so a relay at any `--max-networks` loads its snapshot; reconcile timers run on a monotonic clock and saved times are normalized at startup; relay tokens are looked up through an index; idle relays are held instead of re-polling every second; truncated failure reports drop stale failures once a whole cycle omits them; removed manifest rows are pruned; failing relays are dropped before draining ones; a rotation during a move waits instead of restoring; paced meshes get a `waiting for a move slot` note; a root set over 65535 roots never panics, and a tagged genesis signature failure has its own error.
- **`yipd ticket` And `yipctl ticket` Work; `yipctl status | head` Exits 0; `reload` Keeps A Controller Node's Certificate (`bin/yipd`, #459).** `ticket create` and `ticket show` were handled by the CLI but never dispatched by either binary, though the daemon `--help` listed them; both now reach them, with the output they always had (`create` needs the control socket's admin role; `show` is local). A config file literally named `ticket` can no longer be `yipd`'s first argument; use `./ticket`. A closed pipe (`yipctl status | head`) now exits 0 quietly, as other Unix tools do, instead of printing a Debug error and exiting 1; other write errors exit 1 with a readable one-line message. **Breaking for embedders:** the `yipd::control` CLI helpers (`run_cli_*`, `show_*`, `peer_add`, ...) return `Result<_, CliError>` (non-exhaustive; `From<String>`, `Into<String>`) instead of `Result<_, String>`, so a failed write keeps its `io::ErrorKind`. `genkey`, `addr`, `node-id`, `--version` and the usage text write to the injected output instead of `println!`, so a closed stdout no longer panics. `reload` of a `control_url` node with no `cert=` line was refused as a change of `cert`: startup takes the certificate file and CA address from the controller state, and `reload` now applies the same state, found from the config path the node started with.
- **`yipd` control socket no longer changes the process umask (#458).** The socket is bound inside a private 0700 directory, chmodded 0600 and renamed into place, so threads creating files or directories at the same moment keep their permission bits. `yip_io::with_umask` is removed.
- **Reordered Packets No Longer Trigger Retransmissions (`yip-transport`, `yipd`, #449).** The receiver's loss detector declared a gap lost 5 ms after it opened, so jitter or reordering beyond that (netem jitter, cross-shard reordering at high rates) drew a NACK, a full retransmission plus a repair symbol, and an inflated loss estimate that turned on proactive duplicates. On a rate-limited link that overhead took the place of new data (about 2.1x wire bytes per inner byte on the chaos benchmark's `starlink` profile). The 5 ms grace is now a floor: it widens to a quarter more than the latest observed displacement when a gap is filled late in the grace, or when a NACKed packet arrives sooner than a repair could have, up to the smoothed round trip (at most 100 ms; it stays at 5 ms while that is unknown), and shrinks back by an eighth of its excess per quiet second. A new peer address resets it, a rekey carries it over, and the repair hold grows by the same amount. **API:** `LossDetector::has_expired_pending` now takes `&mut self`; new `LossDetector::set_round_trip`, `grace_ms`, `excess_grace_ms`, `reset_reorder` and `adopt_reorder_from`.
- **Every Crate Inherits the Workspace `homepage` (#438).** `homepage = "https://yipmesh.tech"` was set in `[workspace.package]` but no crate used it, so cargo warned `unused field homepage` on every build and crates.io showed no homepage. Each crate now sets `homepage.workspace = true`.
- **A Renewing Node Can Keep Its Certificate in `/var/lib/yip` (`contrib/systemd`, `nix`, docs, #434).** The systemd unit and the NixOS module now create a writable state directory, `/var/lib/yip` (`StateDirectory=yip`, mode 0700). The NixOS docs and `examples/threshold-ca` explain that a renewing node's `cert=` must be a file `yipd` can write. On NixOS, a `cert=` from `environment.etc` is a symlink into the read-only Nix store: every save fails, and a restart loads the old certificate. Point `cert=` at `/var/lib/yip/node.cert` instead.
- **Two `yip-io` Pipeline Tests No Longer Fail on a Busy Host (`crates/yip-io`, #436).** `pipeline_low_latency_echo_and_oversized_tun_drop` asserted 20 roundtrips in under 100 ms, and `slow_tun_writer_backpressures_without_loss` took any 100 ms stall for backpressure; both failed under CPU load. The first now times batches of roundtrips until one has a median under 2 ms, for up to 20 s; the second confirms a stall for another 300 ms and, if the pipeline moves on, keeps filling instead of failing. A stage that waits out its 10 ms tick, or a reader that reads past backpressure, still fails them.
- **CI No Longer Fails on the Runner's Microsoft Apt Repository.** Every workflow removes the runner image's `packages.microsoft.com` source before `apt-get update`; when that repository answered 403 ("no longer signed"), the update, and the job, failed.
- **`kem=` Now Applies to Sharded Nodes (`yipd`, #431).** With more than one shard (the default for a mesh node on a multi-core host, and always with `xdp`), `kem=mlkem1024` or `kem=mlkem512` was ignored and the node used ML-KEM-768. The single-shard and sharded paths now apply every setting through one function, `tunnel::configure_manager`, so they cannot drift apart again. **Upgrading:** both ends of a handshake must use the same KEM, so sharded nodes configured with another `kem=` have been running ML-KEM-768 with each other, and an upgraded one cannot handshake with one not yet upgraded. Upgrade them together, or set `kem=mlkem768` (or remove it) on all of them first and change it once every node runs this release.
- **Certificate Renewal No Longer Stalls the Data Plane, and Survives a Restart (`yipd`, #422).** Online renewal ran the CA round trip inside the packet loop, so forwarding stopped for every attempt, and again every 5 s while the CA was down; the renewed certificate lived only in memory, so a restart loaded the old, possibly expired one. Renewal now runs on its own thread (30 s limit) and backs off 5 s to 5 min with jitter after failures. The connection to the CA is not authenticated, so a returned certificate is installed only if it verifies against `ca_public` for this node's keys, keeps its tags, is newer than the current one and has not expired; it is then saved atomically over the `cert=` file (mode 0600), through a symlink to the file it names, on a thread of its own. The renewal and save threads run on any CPU, not the busy-polling core of the shard that started them. `reload` refuses to change `cert=` or `threshold_ca_server` (restart required). Each renewal asks for the longest lifetime the node has held since it started, so one short issue no longer shortens every later one. The systemd unit and NixOS module now allow writing `/etc/yip` (`ReadWritePaths`), which `ProtectSystem=strict` had made read-only; a `cert=` elsewhere, or in a read-only store, needs the same, or renewals stay in memory until a restart (`yipd cert status` shows the save error). A `yipd` CLI from before this release, given `cert renew`, reports only that the renewal started. `yipd cert renew` starts a renewal and waits for its result; `yipd cert status` shows whether one is running, how many succeeded, the last error and any save error. New metrics: `yip_cert_not_after_seconds`, `yip_cert_renewals_total`, `yip_cert_renewal_failures_total`. With more than one shard, which is the default for a mesh node on a multi-core host (`min(CPUs, 8)`), a node never renewed at all: shard 0 was not given `threshold_ca_server`. It now renews.
- **Replicate Certificate IPv4 Routes Across Worker Shards (`bin/yipd`).** Added `cert_routes_v4` to `SessionEpochMsg` so Shard 0 replicates each peer's verified certificate IPv4 routes to worker shards on `install_shard_epoch`, fixing IPv4 outbound routing and `verify_ingress_ipv4` RPF drops in multi-shard mesh configs (fixing `triangle_mesh_ipv4_ping`).
- **Ignore Unspecified and Port-0 Signed Endpoints (`bin/yipd`, `bin/yipd/tests`).** Filtered `!ep.ip().is_unspecified() && ep.port() != 0` when ingesting peer `Record::endpoints` in `PeerManager::on_rdv` (`PeerCandidate`) and `admit_member`, preventing nodes listening on `0.0.0.0:443` from causing peers to probe `0.0.0.0:443` (looping their own `HandshakeInit` back to themselves and escalating to the relay). Also pinned `shards=1` in `lib-signed-rdv.sh`'s `emit_signed_node_cfg` so single-peer `poll`/`uring` netns tests exercise `PollDriver`/`UringDriver` directly.
- **OpenWrt package builds survive a flaky mirror (`packaging/openwrt`).** The SDK download from downloads.openwrt.org sometimes answers 503 or stalls, which failed the release workflow after 40+ minutes. `wget` now times out reads after 60 s, retries 429/5xx and resumes; the SDK setup itself is retried up to 3 times from a clean directory.
- **Dependencies: `serde` 1.0.229 was yanked.** Moved `serde`, `serde_core` and `serde_derive` to 1.0.230 so `cargo deny` passes again.
- **An Unsigned Refresh Keeps the Registration's Reply Address (`crates/yip-rendezvous`, #412).** On a server run with `--allow-unsigned`, a `Register` with a higher counter forged from a client's address moved the server address its relayed packets and punch hints were sent from (#394), so the client's NAT dropped them. An unsigned refresh now keeps the live registration's address; only a new or lapsed registration, or a signed one, sets it.
- **`yip-rendezvous` Answers From the Address It Was Sent To (`bin/yip-rendezvous`, `crates/yip-io`, #394).** Bound to `0.0.0.0` on a host with several addresses, the server replied from whichever address the kernel chose for the route back, so a client behind NAT that targeted another one dropped every reply and stayed in `handshaking`. On Linux the server now reads each datagram's destination (`IP_PKTINFO` / `IPV6_RECVPKTINFO`, in the new `yip_io::pktinfo`) and sends replies from it; a relayed packet or punch hint for another client goes from the address that client registered on. Only an accepted registration records that address, so a spoofed datagram cannot redirect another client's traffic; if the address has since been removed, the kernel picks the source instead. Single-homed servers are unaffected. `run-netns-relay.sh` gains `RDV_TARGET=far` (each peer targets the server's other address behind a NAT-like filter), now run in CI.
- **Packaged `yip-rendezvous` Explains How to Start It (`contrib`, `packaging`, `nix`, `bin/yip-rendezvous`, #355).** Since 0.2.1 the server needs a registration mode, which no package supplied, so enabling the packaged service always failed. deb, rpm and Arch now ship `/etc/default/yip-rendezvous` and Alpine `/etc/conf.d/yip-rendezvous` (kept across upgrades), with the signed (`--roots` + `--network-id`, recommended) and unsigned (`--allow-unsigned`) choices commented out: the admin uncomments one. Until then the server exits with status 2 and its message names these files. The OpenWrt config gains the same commented choices, the NixOS module refuses to build without one and no longer restarts on exit status 2, and the OpenRC script keeps its default `--listen-udp` when `YIP_RENDEZVOUS_ARGS` is set.
- **High-RTT Benchmark Failed on "Connection refused" (`crates/yip-bench`).** The sweep started the iperf3 client a fixed 0.5 s after the server, which was once too short. It now waits until the server listens. For each bad run (a stall, or no result) the CI job also keeps the inner TCP's state sampled every 200 ms, the iperf3 output and both yipd logs in its artifact, so a rare stall comes with evidence.
- **A Peer Behind NAT Never Reconnected After Its Session Was Dropped (`bin/yipd`, #395).**
  - Dropping a session (a revoked or expired certificate at rekey, the certificate liveness sweep, or peer removal) returned the peer to idle but left its path state marked as committed to the old path. Neither the next packet to the peer nor the rendezvous pass then started another lookup, punch or handshake, so a rendezvous-only peer stayed unreachable until restart.
  - Dropping a session now resets the path state. In a test with each peer behind a real NAT, a dropped session answers again in milliseconds instead of never.
- **The Host's Link-Local Traffic Was Sent Through the Tunnel (`bin/yipd`, #392).**
  - In L3 mode, packets the host addresses to its own link went to the peer as data: IPv6 router solicitations, multicast listener reports, mDNS, and link-local unicast. Sessions on a normal machine therefore never went idle, so idle feedback suppression, idle tick skipping and idle rekey timing never applied. Every peer also received the host's mDNS names and service announcements.
  - Packets to `fe80::/10`, to interface- or link-scoped IPv6 multicast (`ff00::/16` to `ff02::/16`), to `169.254.0.0/16`, to `224.0.0.0/24` and to `255.255.255.255` are now dropped at the TUN and counted in `yip_tun_link_scoped_dropped_total`. Mesh unicast and wider multicast scopes are unchanged. L2 (TAP) mode carries the whole link, so nothing is filtered there.
  - In a test with each peer behind a real NAT, an idle 5-minute pause sent about 170 datagrams through the NAT instead of about 820.
  - A peer configured with only a direct endpoint now handshakes when the first real packet needs it, as with WireGuard. Before, the router solicitation the kernel sends when `yip0` comes up started that handshake at startup by accident.
- **About 1.9 MB of Memory per Peer Session (`bin/yipd`, `crates/yip-transport`).**
  - Every established session preallocated worst-case buffers whether or not it carried traffic:
    - a 256-shard FEC scratch arena (about 1 MB per encoder);
    - a 32,768-entry sent log;
    - 64 drain buffers of 2 KB each;
    - a 4,096-entry RTT history;
    - the reorder buffer's packet pool and slot queues;
    - an L2 MAC table, even in L3 mode.
  - They are now reserved on first use: the sent log and RTT history on the first send, the drain buffers on the first receive, and the reorder buffers on the first TCP packet. The FEC arena grows to what is actually encoded, and the MAC table grows as it learns. Idle peers hold none of it, and active sessions stay allocation-free after their first packets.
  - Measured with the new `bin/yipd/examples/mesh_scale`: about 200 KB RSS (about 100 KB of heap) per established session, down from about 1.9 MB. That is roughly 1 GB instead of 9.5 GB for a node with 5,000 peers.
  - The `mesh-scale` workflow runs it on every yipd PR (2,000 peers, one CPU), and nightly at 5,000 peers.
  - CPU scaling with peer count is tracked in #388.
- **Per-Peer CPU and Handshake Stalls on Large Meshes (`bin/yipd`, `crates/yip-obf`, #388).**
  - Idle sessions no longer send loss feedback every 30 ms forever. Feedback stops 2 s after the last data packet, and a keepalive goes out every 25 s. Received feedback and keepalives do not count as traffic, so two idle peers cannot keep each other busy.
  - The timer pass visits an idle established peer once a second instead of every 10 ms. Lookups of a peer by key or by endpoint, and the per-packet endpoint match, are now index lookups instead of scans over every peer.
  - A completed handshake marks the peer list for a refresh instead of rebuilding every peer's stats on the spot.
  - With obfuscation on, a new peer's handshake is tried with the network key before established peers' session keys. Before, some established peer's key could claim the handshake, and almost half of the handshakes at 5,000 peers failed this way. The trial of every peer's session key for a roamed source checks one block first and is capped per second.
  - Rendezvous lookups, relay escalations and relayed handshake retries share a per-second budget, and each pass starts where the last one ran out of budget, so every peer is reached.
  - `yip_obf::peek_header` is new.
  - Measured with `bin/yipd/examples/mesh_scale` at 5,000 peers:

    | Measure | Before | After |
    |---|---|---|
    | Timer pass | 4 ms | 32 µs (69 µs with obfuscation) |
    | Handshakes per second, obfuscation on | 32 | about 1,960 |
    | Sessions established, obfuscation on | 56% | 100% |
    | Packets sent per idle peer per second | 34.5 | 0 |

  - The `mesh-scale` workflow now also gates the timer pass, the handshake rate and an obfuscated run.
- **Idle Sessions Rekeyed Every 120 s, All at Once (`bin/yipd`, `crates/yip-crypto`, #390).**
  - An epoch that carried data is rekeyed on the interval as before, even once the data stops, so the key behind the last burst is retired within one interval.
  - An epoch that carried no data (only keepalives, feedback and other control) is rekeyed after 10 minutes instead of the interval. When data moves again, an epoch older than the interval is rekeyed at once. A forced rekey (for example on counter exhaustion) is unchanged.
  - Each session's interval is 80–100% of the configured one, chosen by its connection tag, so sessions that came up together do not rekey in the same tick. The spread only shortens intervals.
  - With worker shards, data on any shard counts: the flag lives in the epoch's shared replay state.
  - The empty frame a rekey sends to confirm its new epoch does not count as data, so a session that went idle is rekeyed once after its last data and then waits for the idle interval.
  - `Session::note_data` and `Session::carried_data` are new in `yip-crypto`.
  - `SECURITY.md`, the README and the architecture and threat-model docs now state the schedule: keys that carried data are replaced within 120 s, idle sessions within 10 minutes. The idle-session forward-secrecy part is superseded by the Idle Key Ratchet entry above; the 10-minute idle full handshake still holds.
  - Measured with `bin/yipd/examples/mesh_scale` at 1,000 idle peers and a 30 s interval: 1.0 handshake datagrams per peer per second before, none after. At 5,000 idle peers the 10-minute cap costs about 9 handshakes per second, spread out. The `mesh-scale` workflow runs with a 30 s interval and gates idle egress per peer.
- **Slow Start After an Early Loss on Lossy Links (`crates/yip-transport`, #312).**
  - A loss among a TCP connection's first packets that nothing sent after it reveals could not be repaired, and the inner TCP's retransmission timeout left it with a window of 1 and a slow-start threshold of a few packets: one capture showed iperf3's first 37-byte request lost and resent 250 ms later, and that run averaged 5 Mbit/s. While the link shows loss (0.25% or more measured), a TCP connection's first 16 packets now go out three times, like its SYN. 600 connects with a 37-byte first request at 10% loss: data retransmissions 10 to 1. A clean link is unaffected (907-914 KB on the wire either way).
- **Lost TCP Handshakes on Lossy Links (`crates/yip-transport`, #312).**
  - A TCP SYN or SYN-ACK went out once, or twice once loss had been seen, so at 10% loss about 2.5% of connections lost one. The inner TCP then waited out its 1 s handshake timeout and, on Linux, started in congestion avoidance from a window of a few packets: a single CUBIC stream at 50 ms needed about 15 s to reach speed (one run measured 91 Mbit/s against about 450). Both now always go out three times. 300 connects at 10% loss, twice: SYN retransmissions 15 to 1, SYN-ACK 12 to 2.
- **Retransmission Bursts at Each Rekey (`bin/yipd`, `crates/yip-transport`, #312).**
  - A rekey switched to a new epoch with an empty reorder buffer, and the old epoch was never ticked again. The new epoch's packets reached the inner TCP ahead of what the old one still held behind a gap, and TCP resent that whole window: at 10% loss, a switch holding 9,945 packets was followed by 10,486 retransmissions. The new epoch now takes over the reorder buffer and places the old epoch's late packets in it; the old epoch keeps asking for repairs during its 15 s grace, and the round-trip estimate carries over.
  - Single CUBIC stream, 50 ms RTT, 10% loss, 1 Gbit/s, runs over 1,000 retransmissions: rekey every 20 s, 5 of 20 to 0 of 20; default 120 s rekey, 3 of 50 to 0 of 30. 0% loss unchanged (873 Mbit/s both).
- **UDPspeeder Missing From the FEC Comparison (`crates/yip-bench`, CI).**
  - Nothing installed `speederv2`, so `udp_loss_recovery_comparison` always skipped its UDPspeeder column. `setup-contenders.sh --udpspeeder` (also in `--all`) now installs the 20230206.0 release, checked by SHA-256, and `netem-comparison` runs it.
  - `actions/setup-go` no longer asks for a module cache: the repository has no `go.sum`, so every benchmark job logged a cache warning.
- **Flaky Flow-Shape Check (`bin/yipd/tests`, CI, #348).**
  - `flowshape_not_obviously_constant` failed about 1 run in 70: with 8 sessions, the handshake spans (both sides' junk counts, each 3-12) often landed within 6 of each other by chance. It now runs 16 sessions, which brings that to about 1 in 16,000; a fixed junk count still fails it (spans 10-11, spread 1). The check takes about 25 s longer.

## [0.2.1] - 2026-12-03

### Fixed
- **Rendezvous Accepted Anyone's Word for a Node (`crates/yip-rendezvous`, `bin/yip-rendezvous`). Breaking.**
  - Without `--roots`, anyone could register a new or expired node id and receive its lookups. Such a server now refuses to start unless `--allow-unsigned` is given, or nodes register over the TLS front. The service files read `YIP_RENDEZVOUS_ARGS` from `/etc/default/yip-rendezvous`.
- **Replay Protection Across Shards (`crates/yip-crypto`, `bin/yipd`).**
  - With `shards > 1` each shard kept its own replay window, so a captured data packet was accepted once more on every other shard, and could move that shard's endpoint for the peer. All shards of a session now share one window. Control packets, which every shard acts on, are opened once and handed to the others decrypted.
- **Replay Window Edge and Unequal Shard Counts (`crates/yip-crypto`).**
  - The oldest counters in the replay window (up to 63, about 131,000 packets back) could be accepted a second time, with any number of shards. The window ended inside a word it had already cleared.
  - Between peers with different shard counts, flows on the sender's quieter shards stopped: their counters fell behind the busy shard's window. Each residue of the counter now has its own window.
- **Roaming With Several Shards (`bin/yipd`).**
  - When a peer's address changed, only the shard that received its next data packet followed it; the others kept sending to the old address. That shard now tells the rest.
- **One Peer's Traffic on Several Shards (`crates/yip-io`, `crates/yip-transport`, `bin/yipd`).**
  - Everything from one peer arrived on one `SO_REUSEPORT` socket, and its replies left from the same shard, so one peer never used more than one shard. Peers now tell each other their shard count; between two with the same count, a socket filter hands each packet to the shard its counter belongs to. Eight TCP streams between two nodes on one machine, no added delay or loss: 3.0 Gbit/s on one shard, 4.4-4.5 on two, 6.6-8.1 on four. One stream is unchanged. Tunnels with `obf_psk`, `rendezvous` or a mesh certificate still use one shard.
- **Rekey With Several Shards (`bin/yipd`).**
  - The responder of a rekey gave the new keys to shard 0 only, so a tunnel whose traffic arrived on another shard stopped working. The new epoch now reaches every shard, and whichever first sees the peer use it tells the rest.
- **Dependency Check Failed on a Yanked Crate (`Cargo.lock`).**
  - `pin-project-lite` 0.2.18 was yanked, so `cargo deny` failed on every pull request. Updated to 0.2.19.
- **Inner TCP Resent Whole Windows at 10% Loss (`crates/yip-transport`, #312).**
  - When the tunnel let a gap through while still holding later packets for repair, the sender's retransmission of that gap went straight to the receiver, ahead of the held packets. The sender then saw a packet it had just sent arrive before thousands it sent earlier, and RACK loss detection took all of those for lost. Such retransmissions now wait until what was held ahead of them has gone out; they count against the same 32,768-packet budget.
  - Single CUBIC stream, 50 ms RTT, 10% loss, 1 Gbit/s: runs that resent a whole window (13,000-28,000 retransmissions) went from 6 of 23 to 0 of 12; the most in any run is now 260. 5% loss and short paths are unchanged.
- **DPI Check Failed Before It Ran (CI).**
  - The openSUSE repository that CI installed Zeek from let its signing key expire on 2026-12-02, so `apt-get update` failed and the required `dpi-undetectability` check failed on every pull request. Zeek now runs from its official image, pinned by digest, through `bin/yipd/tests/zeek-in-docker.sh`.
- **Documentation Recommended the Slower Crypto Setting (`docs`).**
  - `crypto_workers=auto` was described as the fast setting. Measured, every worker count was slower than the default inline crypto (2,290 Mbit/s with 0 workers, 1,820 with `auto`, one stream). The docs now say so; the default stays 0.
- **`YIP_EGRESS_POOL` Tunnels Never Came Up (`bin/yipd`).**
  - With the egress pool on, handshakes also left from pool sockets, whose ports nothing reads, so the peer's answer was lost. Only established data uses the pool now.
- **`yip-verify` Tests Failed When Run On Their Own (`crates/yip-verify`).**
  - `cargo test -p yip-verify` failed three zero-allocation tests with a handshake error: their test tunnels need `yip-crypto`'s `testutil` feature, which only a whole-workspace run switched on. The crate now asks for it.
- **Long Lossy Paths Slower Than 0.2.0 (`crates/yip-transport`, `bin/yipd`).**
  - A loss report from a peer that had received nothing named counter 0, and a report arriving just after counter 0 left was taken as a round trip of a millisecond or two. That stayed the minimum for up to 20 s, often from the start of a session or epoch, and turned off everything sized to the path. Such reports are no longer samples.
  - Since 0.2.0 stopped sending every packet twice, a repair on a path over 150 ms is visible to the inner sender, and a CUBIC stream left slow start at the first one. Such paths now protect every bulk packet under heavy loss (4% and up), whether or not they look loaded; lighter loss keeps the usual protection while the path has headroom, so copies do not take the room of new data on a capped link. Single CUBIC stream, 200 ms, Mbit/s, 0.2.0 against now: 1 Gbit/s link, 1% loss 348-371 against 258-443, 5% 173-246 against 220-253; 200 Mbit/s link, clean 77 against 146-152, 1% 77-78 against 113-140, 5% 43-79 against 50-56. At 300 ms and 2% it is 12% slower than 0.2.0.
- **Inner TCP Retransmissions on Lossy Links (`crates/yip-transport`, #312).**
  - When one gap outlived its hold, or the reorder buffer filled, everything held was released with every gap in it, so one late repair became thousands of losses. Only the gap that expired is let through now, and up to 32,768 packets (was 16,384; 64 MB per session) are held, since a full queue makes repairs take longer than the path's round trip.
  - Single CUBIC stream at 1 Gbit/s, retransmissions per run: 10 ms RTT and 5% loss, 34,000-49,000 to 0-2; 50 ms and 5%, 4,200-15,700 to mostly 0-31 (1 of 6 runs burst). Throughput is unchanged.
- **Fragmented Handshakes Through the Relay (`bin/yipd`).**
  - Handshake fragments (`HandshakeFrag`) that arrived through the rendezvous relay were dropped, so peers whose hello needs fragments, such as one carrying a membership certificate, could not connect over it.
- **Flaky High-RTT Check (`crates/yip-bench`, CI).**
  - `run-high-rtt.sh` judged one run per cell. CI now makes three and applies the goodput floor to the best. One run of the three may stall or give no result, which is reported; wire overhead is still checked on each. Each round trip gets a fresh tunnel, started once the path has that delay; one started before measured the shorter path and sized its repair to it.
- **Tunnel Stalled While Sending More Than It Could Carry (`crates/yip-io`, `bin/yipd`).**
  - The poll, sharded, QUIC and TLS loops read the TUN device, and most of them the socket, until it was empty. While an application sent faster than that, nothing was received, ticked or reported: pings waited up to 5 s behind a 2 Gbit/s UDP flood. Each source now gets a bounded turn, and the wait is under 100 ms.
- **Mesh Discovery With Obfuscation (`bin/yipd`, #327).**
  - Fragmented handshakes (`HandshakeFrag`), which a hello carrying a membership certificate needs, were dropped on arrival when `obf_psk` was set, so mesh nodes never connected. Fragments are now accepted, always masked with the network key, and padded like whole handshakes.
  - Gossip replies are split by size instead of every 32 records. Records with a post-quantum key are about 1.5 KB, so a reply holding two exceeded the 2 KB datagram limit and was lost on every retry: a node that asked for two at once never learned either, with or without `obf_psk`.
- **Poll Driver Exited on Oversized GSO Runs (`crates/yip-io`, #327).**
  - Recent kernels refuse a UDP GSO send whose segments exceed the path MTU with `EMSGSIZE`, which ended the daemon. Such a run is now sent as plain datagrams.
- **Truncated TCP Streams on Close (`crates/yip-io`).**
  - `tun_offload::split_gro` copied `FIN` onto every segment of a TSO burst instead of the last, so a receiver could see end-of-stream early, lose the rest of the data and reset the connection.
- **io_uring Driver Dropped TUN Bursts (`crates/yip-io`, #326).**
  - A burst larger than the driver's send slots (a reorder hole closing can release thousands of packets) is now held and written in order instead of dropped, and part of the slot table stays free for UDP.
- **Sharding With Obfuscation, Rendezvous or Mesh Membership (`bin/yipd`, #318, #319).**
  - `shards > 1` with `obf_psk`, `rendezvous` or a mesh certificate now runs on one shard, with a note, instead of failing to establish. These need control-plane state that only shard 0 holds.
- **Crypto Workers (`bin/yipd`, #320).**
  - The last packets of a TUN burst no longer wait in the outbound pool for the next burst, idle workers park instead of spinning, and inbound packets are opened inline. `crypto_workers=4` on one shard: 12 to 900 Mbit/s single-stream on a 1 Gbit/s link.
- **Test and CI Integrity (`crates/yip-io`, `bin/yipd`, CI, #321, #322, #323).**
  - The AF_XDP poll test no longer closes a descriptor another test may own. Privileged CI steps fail when a test piped through `tee` fails. `run-netns-mesh-ipv4.sh` configures real certificates, and `run-arq-integrity.sh` drives a TCP flow and checks data integrity, ARQ retransmissions (new `yip_arq_retransmits_total` metric) and inner TCP retransmissions.
- **FEC Overhead on Clean and Low-Loss Links (`crates/yip-transport`, `crates/yip-proto`, `bin/yipd`, #311).**
  - The default `adaptive` FEC preset no longer pins its nominal 12% as a parity floor on every flow class. With most packets a single symbol, that floor rounded up to sending everything twice, at any loss rate, and never decayed. `low`, `hostile`, `custom` and an explicit `fec_redundancy` still set a floor.
  - Bulk (ARQ) parity is spent in proportion to measured raw loss across packets instead of being rounded up per packet. Raw loss is estimated from packets sent without parity, since loss reported after recovery falls as parity rises and made the controller hunt.
  - Large UDP flows, which have no ARQ, are duplicated under loss up to 5,000 packets/s.
  - On a 1 Gbit/s link at 1 ms RTT (`netem`, single CUBIC stream): 450 to 901 Mbit/s at 0% loss and 455 to about 846 Mbit/s at 1%, with wire bytes per delivered byte falling from 2.2 to 1.1-1.15. With `shards=8` at 50 ms and 0% loss: 246 to 862 Mbit/s.
- **Flaky DHAT Zero-Allocation Gate (`crates/yip-bench`).**
  - `zero_alloc_hotpath` runs without the libtest harness, whose own threads could allocate inside a measured region.
- **Obfuscated TUN Bursts Wrapped More Than Once (`bin/yipd`).**
  - `PeerManager::on_tun_into` obfuscated the whole accumulated egress batch for every packet added to it, so all but the last packet of a TUN burst were undecodable at the peer. Each datagram is now wrapped once. Single CUBIC stream with `obf_psk` on a clean 1 Gbit/s link: about 40 to 893 Mbit/s.
- **Residual Loss Reaching Inner TCP at WAN Round Trips (`crates/yip-transport`, `bin/yipd`, #312).**
  - NACKs are repeated, in pairs, until the packet is delivered (up to four rounds), after any losses not yet reported; previously one lost report or repair lost the packet for good. Losses beyond the 64 that fit in a report go in further reports instead of being dropped.
  - The sender answers repeated NACKs at most once per round trip and caps repair traffic at 40% of symbols sent, so a congested path is not answered with more load.
  - The TCP reorder buffer holds a gap for a measured repair round trip (plus two retries) rather than a fixed 25 ms, only while something repairable is outstanding, and can hold a bandwidth-delay product (16,384 packets, was 128). A flow that had a gap let through is held only briefly while its sender recovers.
  - On paths of 40 ms and up that show no queueing, lossy bulk traffic gets parity up front. Above 150 ms gaps are not held for repair: the wait reads as path delay and ends CUBIC slow start early.
  - With several shards, control packets reach every shard but data reaches one; the others no longer report that data as lost (which cost 4x wire overhead at `shards=8`), and no shard times itself by another's counters.
  - Single CUBIC stream, 10% loss: 66-95 to 341-423 Mbit/s at 1 Gbit/s and 50 ms RTT. `run-iperf-compare.sh` (10 ms RTT, no rate cap, 8 shards), IPv4/IPv6: 839/619 to 1564-1836/1602-1740 Mbit/s at 5% loss, 178/181 to 888-1149/54-989 Mbit/s at 10% (one IPv6 run left slow start early). Known limits: inner TCP still retransmits 2-5% of segments in bursts when a lossy link saturates, and at 1 Gbit/s and 300 ms RTT a CUBIC stream at 1-5% loss remains slower than 0.2.0 (faster at 0% loss, and at every loss rate tested on a 200 Mbit/s link).
- **Multi-Shard TLS/REALITY Relay Fallback & Handshake Fragment/Rekey Continuity (`bin/yipd`, #309, #310).**
  - Updated `tunnel::run` to fall back to the single-shard event loop when `shards > 1` is configured with `rendezvous = tls://...`, `reality://...`, or non-raw transports (and return a clear error if AF_XDP is requested with TLS/REALITY relay-dial), ensuring `relay_client` is spawned instead of entering UDP-only `run_sharded`.
  - Added `PacketType::HandshakeFrag` to `sharding::is_peer_control` so fragmented ML-KEM-768 handshake/rekey datagrams received on worker shards are forwarded to Shard 0 rather than dropped.
  - Updated `PeerManager::install_established_session_at` to rotate existing `EpochSet` sessions via `promote_from_rekey` instead of overwriting them, preserving the previous-epoch grace window across worker shards during rekey.

### Added
- **Distribution Packages and armv7 Builds (`packaging/`, release CI).**
  - Releases now carry `.deb`, `.rpm` and Alpine `.apk` packages, built with nFPM from the static binaries, plus a `PKGBUILD` for the AUR package `yip-bin`. They install to `/usr/bin` with the systemd units (OpenRC on Alpine), `/etc/yip/` and an example config in `/usr/share/yip/`; nothing is enabled until there is a config. Each is installed and removed in a clean Debian, Fedora, Alpine and Arch container before a release is published, and on every pull request that touches packaging.
  - A third static target, `armv7-unknown-linux-musleabihf`, for 32-bit ARM boards and routers; `install.sh` picks it on `armv7l`. `io-uring` has no 32-bit bindings of its own, so its 64-bit ones are used: every io_uring struct is fixed-width, and the crate's layout tests pass for armv7 under qemu.
- **Nix Flake and NixOS Module (`flake.nix`, `nix/`).**
  - `nix run github:femboyisp/yip` builds `yipd`, `yip-ca` and `yip-rendezvous` from source (BoringSSL included) for x86_64-linux and aarch64-linux.
  - `nixosModules.default` adds `services.yip` and `services.yip.rendezvous`, with the capabilities and sandboxing of `contrib/systemd/`. The config path is a string, so the node's private key stays out of the Nix store.
  - CI runs `nix flake check` (package build and module evaluation) on pull requests that touch the flake, `nix/` or `Cargo.lock`.
- **OpenWrt Packages (`packaging/openwrt/`, release CI, #302).**
  - Releases carry `yip` and `yip-rendezvous` packages for OpenWrt 24.10 (`.ipk`) and 25.12 (`.apk`), built in the OpenWrt SDK from the static musl binaries, for `x86_64`, `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `arm_cortex-a7_neon-vfpv4` and `arm_cortex-a9_vfpv3-d16`. MIPS is not covered.
  - `yip` depends on `kmod-tun` and ships a procd init script and `/etc/config/yip` (`enabled`, off by default, and the config path); `yip-rendezvous` has `/etc/config/yip-rendezvous` (`enabled`, `listen_udp`, extra `arg`s). `/etc/yip/` is kept across sysupgrade.
  - The x86_64 packages are installed, checked and removed in the OpenWrt 24.10 and 25.12 rootfs images before a release is published.
- **`shard_cpu_offset` (`bin/yipd`).** Worker shard `k` is pinned to core `(offset + k) % cores`, so two daemons on one machine can use different cores. Previously shard `k` always took core `k`, and a shard number past the last core was not pinned at all.
- **High-RTT Netem Validation (`crates/yip-bench`, CI, #313).**
  - Added `crates/yip-bench/tests/run-high-rtt.sh`: 100/200/300 ms RTT at 0/1/5/10% loss with CUBIC and BBR on a rate-limited link, reporting goodput, wire bytes per delivered byte and receiver stalls, and asserting floors with `ASSERT=true`. Wired into the benchmark workflows as `high-rtt-netem`.
- **OpenZiti & Netmaker Benchmark Contender Integration & Trust-Model Comparison (`crates/yip-bench`, `docs`, #303).**
  - Added `setup_openziti` (`ziti` + `ziti-edge-tunnel`) and `setup_netmaker` (`netmaker`, `nmctl`, `netclient`) to `crates/yip-bench/setup-contenders.sh` and netns lifecycle/telemetry to `contenders-lib.sh`, `run-iperf-compare.sh`, `run-scp-compare.sh`, and `wan/run-wan-bench.sh`.
  - Ran the `0%/1%/3%/5%/10%` `netem` loss sweep for OpenZiti (`875.5 Mbit/s` @ 0% collapsing to `18.4 Mbit/s` @ 1% and `1.5 Mbit/s` @ 10%), updated `generate-graphs.py`, and regenerated benchmark SVG/PNG assets.
  - Added a trust-model comparison section in `docs/04-security-and-threat-model.md` contrasting OpenZiti and Netmaker against `yip`'s RFC 9591 FROST threshold CA, ML-KEM-768 hybrid PQNoise, and direct P2P mesh.
- **Per-Peer Mesh IPv4 Routing, Ingress RPF, and CA Pool Allocation (`crates/yip-membership`, `crates/yip-proto`, `bin/yipd`, `bin/yip-ca`, #306).**
  - Added signed membership certificate extension tags `TAG_NODE_IPV4` and `TAG_ADVERTISED_ROUTES_V4` in `yip-membership` to carry each node's mesh IPv4 address and advertised IPv4 subnets.
  - Added `[node] ipv4`, `[node] advertise_routes`, and per-peer `[[peer]] allowed_ips` CIDR configuration directives in `yipd`.
  - Implemented `RouteTableV4` in `PeerManager` with deterministic precedence (static `allowed_ips` overrides > cert-advertised routes, longest-prefix match, lowest-`public_key` tie-breaker) and strict ingress IPv4 RPF anti-spoofing in multi-peer mesh mode.
  - Added automatic OS TUN IPv4 address/route setup in `yipd`, `Mesh IPv4` / `allowed_ips` reporting in `yipctl status` and `yipctl peers`, `--node-ipv4` / `--advertise-routes` / `--ipv4-pool` allocation in `yip-ca sign-cert`, and a 3-node `netns` mesh IPv4 + RPF integration test in CI.

### Changed
- **Faster Counter Lookups (`crates/yip-transport`, `bin/yipd`).**
  - The maps keyed by packet counter and connection tag used the standard library's SipHash, which defends against keys an attacker picks; nobody outside picks these. A one-multiply hasher replaces it there. One CUBIC stream, uncapped: 2,465-2,526 Mbit/s to 2,642-2,727.
- **Documentation-Only Pull Requests Can Merge Without an Override (`.github/workflows`).**
  - Their required checks never started, because `paths-ignore` skipped the whole workflow. The workflows now always start, and a first job skips the required ones when only documentation changed, which counts as passing.
- **Mutation Testing Covers `yipd` and `yip-io` on Pull Requests (`.github/workflows`).**
  - Pull requests were mutation-tested in six library crates only; `yipd` and `yip-io`, where most changes land, were covered nightly or not at all. Both are now included, split over four parallel jobs.
- **Pinned Rust Toolchain (`rust-toolchain.toml`).**
  - Local hooks and CI now use the same Rust version, so a lint added by a newer stable release cannot fail CI on code that passed locally.
- **Workspace `v0.2.0` Publish Readiness (`Cargo.toml`).**
  - Removed the version constraint from the internal `yip-verify` `[dev-dependencies]` entry so `cargo publish --workspace` packages and publishes all `v0.2.0` crates cleanly to crates.io.
- **Benchmark Methodology Transparency Audit and Visual Theme Unification (`crates/yip-bench`, `docs`, `README.md`).**
  - Documented explicit testbed conditions across all benchmark documentation: CPU models (AWS `t3.small` Intel Xeon Platinum 8259CL for WAN; AMD Ryzen 5 7640U / AMD EPYC for local netns and 2 Gbps dedicated link), NIC/veth topologies (AWS ENA multi-region transit vs Linux `veth` pair with `txqueuelen 10000`), `tc netem` loss injection parameters (outer UDP egress drop targeting peer IP via 4-band `prio` qdisc with 0 ms added delay on WAN; symmetric netem drop + 5 ms delay on local netns), TCP congestion control settings (default Linux `cubic` with `fq_codel` qdisc), and MTUs (1500 byte underlay MTU, uniform 1380 byte inner overlay MTU across contenders).
  - Derived the theoretical TCP throughput bounds under the Mathis formula ($BW \le \frac{\text{MSS}}{\text{RTT}} \times \frac{C}{\sqrt{p}}$), demonstrating that WireGuard's collapse to 1.1 Mbit/s under 3% loss over a 55 ms RTT link precisely reflects fundamental loss-based congestion control limits, whereas `yip`'s in-flight Cauchy RS-FEC reconstructs lost symbols before host stack observation to prevent congestion window halving.
  - Clarified the empirical variance between clean single-stream 312.9 Mbit/s and netem loss sweep values (412.0 Mbit/s @ 0%, 349.3 Mbit/s @ 1%, 372.3 Mbit/s @ 3%) stemming from separate execution phases on burstable cloud instances, cross-country WAN transit jitter, and in-flight FEC micro-pacing smoothing TCP ACK spacing to settle CUBIC at a marginally wider congestion window.
  - Refactored `crates/yip-bench/generate-graphs.py` to match the `yipmesh.tech` OLED dark theme (`#000000` background, `#1f1f1f` borders, `#ff6600` neon orange accent, `#00ff88` green) and incorporated all 10 contenders (`yip`, `wireguard`, `tailscale`, `netbird`, `amneziawg`, `wireguard-go`, `nebula`, `zerotier`, `n2n`, `openvpn`, and `baseline`) across all generated charts.

## [0.2.0] - 2026-11-25

### Security
- **Mitigate Post-Quantum ML-KEM Private Key Derivation from Public Identity (GHSA-cw9q-4c58-hv9p, `crates/yip-crypto`, `crates/yip-membership`, `bin/yipd`).**
  - Derived the static post-quantum ML-KEM decapsulation key strictly from secret local private key material (`local_private`) via `PQ_KEM_STATIC_KEY_CONTEXT_V2`, closing a critical vulnerability where passive observers could compute the responder's decapsulation key from public identity.
  - Bound post-quantum public encapsulation keys to node certificates via extension tag `TAG_PQ_ENCAPS_KEY = 1` and enabled explicit static peer configuration via `pq_public_key`.
- **Harden Control Socket Permissions, Authorization & Resource Limits (GHSA-x5x4-5r44-qpfq, `bin/yipd`, `crates/yip-io`).**
  - Restricted `yipd` UNIX control socket permissions from world-writable `0666` to `0600` (owner read/write only).
  - Enforced caller UID verification via `SO_PEERCRED` on Linux, requiring privileged operations to match the daemon's running UID.
  - Implemented DoS defenses: 64 KiB line limit, 5-second read/write timeouts, and a maximum of 64 concurrent client connections.
- **Prevent Rootless UDP Rendezvous Endpoint Hijacking (GHSA-6h6h-828v-rr2w, `crates/yip-rendezvous`).**
  - Prevented forged node registration takeovers in rootless rendezvous mode by rejecting unauthenticated registration overwrites from conflicting source addresses.
  - Validated claimed sender addresses on relayed messages against active registrations.
- **Enforce Replay Window Nonce Stride Immutability After Session Start (GHSA-c9px-46f5-763p, `crates/yip-crypto`).**
  - Disallowed modifying nonce stride on active sessions once packet sealing or opening has started, preventing window desynchronization.
- **Pin Release Pipeline Musl Toolchains with SHA-256 Checksums (GHSA-q2p4-m8v8-g5qg, `.github/workflows/release.yml`).**
  - Added strict SHA-256 verification before extracting `musl.cc` cross-compilation toolchains in the release workflow.

### Added
- **AWS Inter-Region WAN Benchmark Suite, Empirical Dataset Refresh & Documentation Modernization (`crates/yip-bench`, `docs`, `README.md`, #263).**
  - Executed automated ephemeral EC2 benchmark sweep across AWS `us-east-1` (North Virginia) and `us-west-2` (Oregon) under Linux kernel 6.12 (`882b61a`), updating the authoritative multi-region WAN loss matrix (0%, 1%, 3%, 5%, 10% packet loss) in `crates/yip-bench/wan/results/history.csv` and `RESULTS.md`.
  - Documented empirical throughput multipliers demonstrating `yip`'s 129x advantage at 1% loss (349.3 Mbit/s vs 2.7 Mbit/s), 338x advantage at 3% loss (372.3 Mbit/s vs 1.1 Mbit/s), 497x advantage at 5% loss (348.1 Mbit/s vs 0.7 Mbit/s), and 500x advantage at 10% loss (200.1 Mbit/s vs 0.4 Mbit/s) compared to Linux kernel WireGuard, with 0% effective application packet loss up to 5% channel degradation.
  - Featured dedicated 2 Gbps multi-gigabit link scaling benchmarks across all 10 contenders as the hero benchmark table in `README.md` and `docs/05-benchmarking-and-performance.md`, demonstrating `yip`'s sustained performance under severe impairment (1,880 Mbit/s at 5% loss, 1,050 Mbit/s at 10% loss vs traditional overlays collapsing below 14 Mbit/s) and correcting clean UDP loss to 0.00%.
  - Repositioned `yip` as a direct, modern successor to WireGuard on Linux and Android systems, retiring obsolete caveats regarding clean-path LAN performance and point-to-point VPN simplicity.
  - Authored comprehensive WireGuard migration guide (`docs/migrating-from-wireguard.md`) documenting directive-by-directive configuration translation from `wg0.conf` to `yipd.conf`, key format conversion from base64 to hex, exit node routing modes, and systemd service migration.
  - Clarified universal data plane driver engine architecture: standard unprivileged Linux sockets (`epoll` + GSO/GRO) serve as the Tier 1 zero-dependency default delivering 21.56 Gbps, with `io_uring` multishot as Tier 2, and `AF_XDP` kernel bypass as an optional Tier 3 accelerator for 40+ Gbps dedicated enterprise NICs.
  - Expanded WAN netem evaluation suite across all 10 contenders (`yip`, `wireguard`, `wireguard-go`, `amneziawg`, `openvpn`, `n2n`, `zerotier`, `tailscale`, `netbird`, `nebula`) with automated reachability handling.
  - Regenerated all deterministic SVG benchmark graphs (`bench-throughput-loss.svg`, `bench-fec-recovery.svg`, `bench-multicore-scaling.svg`, `bench-latency-jitter.svg`) and verified XML determinism via `python3 crates/yip-bench/generate-graphs.py --check`.
  - Synchronized `docs/05-benchmarking-and-performance.md` and `README.md` with fresh AWS WAN measurements, updated collapsible summary tables, and full 10-contender comparative matrix under clean and 5% loss conditions.
  - Documented the parallel cryptographic worker pool subsystem (`OutboundCryptoPool` and `InboundCryptoPool`) in `docs/03-architecture.md`, detailing lock-free SPSC task rings, zero-contention batch nonce reservations, monotonic sequence retirement via `ReorderBuffer`, and the `crypto_workers` configuration setting and CLI flag.
- **Parallel Crypto Worker Pool for Single-Stream Line-Rate Scaling (`bin/yipd`, `crates/yip-crypto`, #252).**
  - Implemented dedicated SPSC ring-buffer crypto worker pool (`OutboundCryptoPool` and `InboundCryptoPool`) distributing ChaCha20-Poly1305 AEAD sealing and opening across multiple dedicated worker threads while maintaining strict in-order sequence reassembly via `ReorderBuffer`.
  - Added monotonic batch nonce reservation (`reserve_counters`) in `Session` to safely pipeline concurrent multi-threaded sealing without lock contention.
  - Added configuration support for `crypto_workers = <N|auto>` (and alias `crypto_threads`) in `yipd.conf` and `--crypto-workers <N|auto>` CLI flag, defaulting to inline crypto (0) or auto-scaling worker threads.
  - Preserved `#![forbid(unsafe_code)]`, zero steady-state heap allocations on the packet processing hot path, and sub-50 MB RSS footprint under line rate.
- **In-Session Authenticated Encryption for Anti-Entropy Gossip (`bin/yipd`, #207).**
  - Implemented authenticated encryption for membership anti-entropy gossip control frames using `PacketType::EncryptedControl` (type 6), eliminating plaintext gossip and directory metadata leakage across established sessions.
  - Added `ControlCodec` with ChaCha20-Poly1305 authenticated encryption, independent directional keys derived from session authentication secrets, monotonic 64-bit anti-replay window tracking, and uniform padding to `OBF_MTU_BUDGET` (1420 bytes).
  - Integrated encrypted control frame dispatch into `PeerManager`, supporting direct and relayed gossip emission, sharded worker dispatch to Shard 0, and netns integration verification.
- **Post-Quantum ML-KEM-768 Handshake Upgrade, ML-KEM-1024 Support & Wire Fragmentation (`crates/yip-crypto`, `crates/yip-wire`, `crates/yip-proto`, `bin/yipd`, `crates/yip-bench`, #246).**
  - Upgraded the default post-quantum hybrid handshake protocol from ML-KEM-512 to ML-KEM-768 (`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3`), offering NIST Category 3 post-quantum security by default while maintaining single-RTT sub-1400B datagram sizes fitting within standard 1500B Ethernet frames.
  - Added full support for NIST Category 5 `ML-KEM-1024` and NIST Category 1 `ML-KEM-512` parameter sets, configured via global or per-peer `kem = "mlkem768" | "mlkem1024" | "mlkem512"` in configuration files and `--kem` CLI option.
  - Implemented zero-allocation encapsulation (`pq_encapsulate_to_slice`) and decapsulation (`pq_decapsulate_to_slice`) on the handshake hot path, operating strictly on stack buffers with zero heap allocations during flights 1 and 2.
  - Implemented wire-level handshake datagram chunking (`chunk_handshake_datagram`) and reassembly (`HandshakeReassembler`) with bitmask tracking, TTL pruning, and strict session cap limits (`MAX_REASSEMBLY_SESSIONS = 256`) to handle flights exceeding path MTU (e.g. ML-KEM-1024's 1664B flight 1) without IP fragmentation or memory exhaustion DoS vulnerability.
  - Added comprehensive FIPS 203 Section 7.2 ByteDecode_12 verification rejecting invalid polynomial modulus bytes (`d >= 3329`) and implicit rejection test coverage ensuring tampered ciphertexts decrypt to deterministic pseudorandom secrets failing Poly1305 MAC tag checks without leaking side-channel timing.
  - Added criterion benchmark suite in `crates/yip-bench/benches/pq_kem.rs` measuring key generation, encapsulation, decapsulation, PQNoise flight generation, and sub-microsecond wire fragmentation overhead across parameter sets.
- **Public Rendezvous Deployment Assets & Inline Hex Mesh Config (`deploy/rendezvous`, `bin/yipd`, #264).**
  - Added hardened systemd unit `deploy/rendezvous/yip-rendezvous.service` binding UDP and TCP port 443 with `AmbientCapabilities=CAP_NET_BIND_SERVICE` and strict process isolation.
  - Added setup script `deploy/rendezvous/setup-rendezvous.sh`, verification probe `deploy/rendezvous/verify-rendezvous.sh`, and operational guide `deploy/rendezvous/README.md`.
  - Added fallback inline hex decoding for `cert` and `roots` keys in `bin/yipd/src/config.rs`, allowing single-file zero-peer mesh configuration without auxiliary file dependencies.
  - Added support for TOML section headers (`[mesh]`, `[node]`), quoted configuration values, BLAKE3 deterministic network ID hashing for human-readable names, and offline rendezvous hostname parsing.
- **Data Plane Driver Matrix & Multi-Shard Workload Benchmark (`crates/yip-bench`, `crates/yip-io`, `bin/yipd`, #279).**
  - Added `crates/yip-bench/tests/run-driver-matrix.sh` systematically benchmarking and comparing `epoll`, `io_uring`, and `AF_XDP` drivers across 1, 2, 4, and `auto` shard configurations.
  - Implemented `IoUring::builder().setup_sqpoll(...)` submission queue polling in `UringDriver` (opt-in via `YIP_URING_SQPOLL=1`) to eliminate syscall context switching during high-rate I/O.
  - Added `--driver <epoll|uring|xdp>` CLI flag and `driver = "epoll" | "uring" | "xdp"` config file support in `yipd`, allowing seamless data plane engine selection.
  - Added CLI flag `--shards <N|auto>` in `yipd` to dynamically override configured worker shard count.
  - Added automated pass/fail assertion gating for TCP retransmit loss (`tcp_max_loss`) and UDP packet loss (`udp_max_loss`) across loss tiers in `run-iperf-compare.sh`, alongside clean-link 0% packet loss regression assertions.
- **Nebula Contender & Full 10-Contender SCP Transfer Suite (`crates/yip-bench`, #289).**
  - Added Slack's Nebula (`nebula` and `nebula-cert` v1.12.0) to `crates/yip-bench/setup-contenders.sh` (`setup_nebula()`, `--nebula`, `--all`, and `--check`).
  - Created `crates/yip-bench/tests/contenders-lib.sh` unifying network topologies, process cleanup, netem delay/loss injection, and lifecycle dispatchers (`start_contender`, `stop_contender`, `get_contender_info`, `verify_isolation`) across all 10 contenders: `yip`, `wireguard`, `wireguard-go`, `amneziawg`, `openvpn`, `n2n`, `zerotier`, `tailscale`, `netbird`, and `nebula`.
  - Refactored `crates/yip-bench/tests/run-iperf-compare.sh` to source `contenders-lib.sh`, eliminating redundant lifecycle script duplication and adding Nebula to the throughput, ping, CPU, memory telemetry sweeps, tables, and JSON export.
  - Refactored `crates/yip-bench/tests/run-scp-compare.sh` to source `contenders-lib.sh` and expanded the benchmark from 3 hardcoded contenders to the full 10-contender suite across `FILE_SIZES_MB` and `LOSS_RATES`.
  - Demonstrated that under 5% netem packet loss, Yip maintains 19.97 MB/s SCP file transfer goodput (>93% of its clean-link speed), outperforming all 9 competing overlay technologies (0.34 - 0.53 MB/s, 40x to 58x slower), including WireGuard (0.38 MB/s, ~52x slower) and Nebula (0.36 MB/s, ~55x slower), with byte-for-byte integrity verified via cmp.
  - Documented Nebula architecture and benchmark findings in `crates/yip-bench/README.md` and `crates/yip-bench/RESULTS.md`.
- **CI Benchmarks Workflow Matrix & SCP Transfer Suite (`crates/yip-bench`, `.github/workflows/benchmarks.yml`, #280).**
  - Upgraded `crates/yip-bench/tests/run-scp-compare.sh` to support configurable payload sizes (`FILE_SIZES_MB`, default: 100MB), OpenVPN contender support alongside Yip and WireGuard, and JSON telemetry export (`OUTPUT_JSON`).
  - Added structured JSON telemetry export to `crates/yip-bench/tests/run-iperf-compare.sh` (`OUTPUT_JSON`), capturing complete per-contender per-loss throughput, packet loss, RTT, CPU efficiency, and memory footprint metrics.
  - Expanded `.github/workflows/benchmarks.yml` with a new `scp-netem-bench` job measuring real-world OpenSSH file transfers across packet loss conditions with artifact upload and GitHub step summaries.
  - Parameterized `iperf-netem-bench` with a concurrent matrix strategy supporting single-stream (`streams=1`, `shards=1`), multi-stream concurrency (`-P 4`, `-P 8`), and multi-shard auto scaling (`shards=auto`).
- **Lazy Contender Lifecycle, Process Isolation & CI Threshold Assertions (`crates/yip-bench`, #281).**
  - Implemented lazy contender lifecycle (`start_contender`, `stop_contender`) in `crates/yip-bench/tests/run-iperf-compare.sh`, starting each tunnel daemon on demand and tearing down its processes and network namespaces upon test completion.
  - Enabled `CONTENDER_ISOLATION=true` by default, running contenders sequentially through all loss tiers and verifying complete process cleanup (`verify_isolation`) to eliminate multi-daemon memory (e.g. WireGuard-Go 1.8GB, AmneziaWG 1.8GB) and CPU scheduling contention.
  - Added configurable performance threshold assertions (opt-in via `ASSERT_THRESHOLDS=true`) with environment variable overrides (`THRESH_YIP_TCP_MIN_MBPS_0`, `THRESH_YIP_TCP_MIN_MBPS_5`, `THRESH_YIP_PING_MAX_LOSS_5`, `THRESH_YIP_TCP_MIN_MBPS_10`) for automated regression testing.
- **ICMP Realtime Classification & BDP-Resilient Reorder Buffering (`crates/yip-transport`, #286).**
  - Classified ICMP (IPv4 `proto == 1`) and ICMPv6 (IPv6 `proto == 58`) packets into `FlowClass::Realtime` in `crates/yip-transport/src/classify.rs`, applying proactive single-packet FEC parity (`initial_repair_ratio = 0.15`, `R = 1` for `K = 1`) without reactive ARQ overhead, eliminating ping packet loss under netem channel loss (effective ping loss dropped from 12-24% to 0.0%).
  - Fast-initialized TCP flow EWMA size upon observing large data segments (`size > LARGE_BYTES && key.proto == 6`) following small handshake packets (`stat.packets <= 3 && stat.ewma_size < 150.0`) in `crates/yip-transport/src/flow.rs`, completely eliminating handshake EWMA dampening so that initial slow-start segments immediately receive `FlowClass::Bulk` ARQ retransmission and FEC protection.
  - Added an explicit severe loss tier (`effective_loss >= 0.50 => target = 0.50`) in `AdaptiveController::observe_loss` in `crates/yip-transport/src/control.rs`, allowing the controller to dynamically reach the documented severe-loss singleton packet replication threshold under catastrophic channel loss.
  - Enforced immediate `FlowClass::Bulk` classification on the first large TCP segment (`ewma_size > LARGE_BYTES && key.proto == 6`) in `crates/yip-transport/src/flow.rs`, eliminating the 4-packet rate-warmup delay for bulk TCP transfers so that the initial packets of TCP slow start are immediately protected by ARQ buffering and proactive FEC parity.
  - Expanded `ReorderBuffer` capacity per flow from 64 to 128 slots (`MAX_FLOW_REORDER_SLOTS = 128`) and extended the default micro-reorder eviction deadline from 10 ms to 25 ms (`DEFAULT_REORDER_DEADLINE_MS = 25`) in `crates/yip-transport/src/reorder.rs`, preventing premature sequence hole flushes and TCP CWND collapse on high-BDP paths when ARQ retransmissions take >= 10 ms round-trip to arrive.
  - Stabilized single-stream TCP goodput under 5% netem loss across IPv4 and IPv6 to 880 - 1,200 Mbit/s, and increased 10% netem loss IPv4 TCP goodput from 112.7 Mbit/s to 490.6 Mbit/s (a 4.3x throughput improvement).
- **Default Flow FEC Initial Repair Ratio Calibration (`crates/yip-transport`, #285).**
  - Calibrated `FlowClass::Default` initial proactive repair ratio from 0.10 to 0.0 (`initial_repair_ratio = 0.0`), preventing 100% warm-up packet duplication overhead on clean links.
  - Guarded `AdaptiveController::repair_count` against emitting repair shards for singleton K=1 objects on non-ARQ zero-floor flow classes (`FlowClass::Default`) when `min_ratio <= EPSILON` unless loss is severe (`ratio >= 0.50`), preventing 100% packet rate amplification and socket queue exhaustion on high-throughput UDP streams while preserving proactive parity on ARQ flows (`FlowClass::Bulk`).
- **Dataplane Throughput, ARQ Feedback Acceleration & Clean Parity Decay (`bin/yipd`, `crates/yip-transport`, #276).**
  - Accelerated ARQ loss feedback by emitting immediate gap-triggered `ControlFrame::Feedback` packets rate-limited by `MIN_GAP_FEEDBACK_INTERVAL_MS = 5ms` via combined TUN write and UDP send outcomes (`Outcome::TunWriteThenSend` and `Outcome::TunWriteBatchThenSend`), bypassing the 30ms periodic tick timer when expired pending packet gaps are detected on `FlowClass::Bulk` flows.
  - Preserved configured MTU symbol sizing (1450 bytes) across initial peer endpoint binding in `DataPlane::set_peer_addr`, preventing baseline symbol floor resets and eliminating multi-symbol fragmentation on standard MTU payloads.
  - Allowed adaptive FEC parity on `FlowClass::Default` flows to decay down to 0.0 on clean links (`set_min_ratio(0.0)`), eliminating unneeded proactive parity amplification on high-throughput transfers while preserving dynamic scaling when loss is detected.
  - Resolved multi-shard control packet misrouting in `bin/yipd/src/sharding.rs` by eliminating pseudo-random cross-shard forwarding of in-band control frames, allowing incoming PLPMTU probe confirmations and ARQ loss reports to be processed directly on the receiving shard.
  - Updated branding asset by replacing `assets/yip.gif` with high-resolution transparent `assets/yip.png` and updating `README.md`.
- **UDP Burst Loss Recovery & Vectorized GSO Hotpath Optimization (`crates/yip-transport`, `crates/yip-io`).**
  - Allowed coalescing zero-fate (`fate: 0`) independent datagrams in `crates/yip-io/src/gso.rs` (`can_coalesce` and `partition_fate_safe`), fixing a collision bug where `0 == 0` caused default non-FEC traffic to reject GSO run batching and shatter into per-packet syscalls.
  - Reserved FEC `object_id == 0` in `crates/yip-transport/src/fec.rs` (`FecEncoder`), guaranteeing that `fate == 0` is uniquely reserved for unconstrained datagrams and preventing multi-symbol FEC blocks from coalescing into fate-sharing GSO super-skbs.
  - Restricted `FlowClass::Bulk` classification in `crates/yip-transport/src/flow.rs` to TCP flows (`proto == 6`), allowing large UDP datagrams to fall through to `FlowClass::Default` without ARQ retransmission buffers, eliminating feedback amplification storms and socket buffer overflow under multi-gigabit line-rate bursts.
  - Implemented zero-copy scatter-gather `iovec` transmission in `crates/yip-io/src/poll.rs` (`send_gso_indexed`), eliminating intermediate payload copying across datagram bursts.
  - Expanded `partition_fate_safe` bitmask in `crates/yip-io/src/gso.rs` from `u64` to `u128`, guaranteeing zero heap allocations and eliminating O(N) memmoves for full 128-datagram batches.
  - Batched non-GSO singleton datagrams in `crates/yip-io/src/poll.rs` (`flush_tx`, `send_mmsg_indexed`, `send_run_plain_indexed`), coalescing singletons into contiguous vectorized `sendmmsg` syscall bursts instead of dispatching per-packet syscalls.
  - Doubled UDP throughput under line-rate bursts from 1.95 Gbps to 4.51 Gbps on IPv4 and 2.02 Gbps to 4.33 Gbps on IPv6 while reducing CPU utilization from 76% to 36% and UDP loss from 46.6% down to 5.2%-8.9%.
- **Underlay Hardware UDP Generic Segmentation Offload (`crates/yip-io`, #253).**
  - Added socket-level Generic Segmentation Offload (`UDP_SEGMENT` / GSO) detection, configuration, and probing to `BatchUdpSocket` via `getsockopt` / `setsockopt` with `SOL_UDP / UDP_SEGMENT`.
  - Implemented vectorized GSO batch transmission (`send_gso_batch`, `send_gso_burst`, `sendmmsg_or_gso`, `send_gso_datagrams`, `send_gso_datagrams_burst`) coalescing contiguous packets sharing destination endpoints and segment sizes into single `UDP_SEGMENT` super-skbs using control messages (`cmsg`) and scatter-gather `iovec` arrays.
  - Enforced RaptorQ FEC fate group safety: datagrams sharing non-zero `fate` object IDs are never coalesced together into the same super-skb, ensuring FEC recovery under burst loss is preserved.
  - Implemented zero-allocation hotpath execution and transparent fallback: if `UDP_SEGMENT` is unsupported by the host kernel or NIC (`EINVAL`, `ENOPROTOOPT`, `EOPNOTSUPP`, `EIO`), GSO is automatically latched off and transmission falls back seamlessly to standard `sendmmsg`.
  - Re-exported `BatchUdpSocket` in `yip_io::poll`.
- **Cross-Shard Ring Drop Telemetry**: SPSC queue drop metrics are now surfaced in `ControlResponse::Status` (`yip status --json`), displayed conditionally as `Ring Drops` in `yip status`, and exported via Prometheus as `yip_spsc_queue_drops_total` ([#260](https://github.com/femboyisp/yip/issues/260)).
- **Cross-Platform Shared Protocol Crate (`crates/yip-proto`, #199).**
  - Extracted cross-platform, OS-agnostic wire and IPC data structures from `bin/yipd` into a dedicated `crates/yip-proto` workspace crate.
  - Moved `ControlCmd`, `ControlResponse`, `DaemonConfig`, `PeerConfigEntry`, `PeerStats`, `PeerState`, `NetworkTicket`, `FecPreset`, `FecConfig`, `DaitaPreset`, `DaitaConfig`, `SplitMode`, `SplitTunnelConfig`, `XdpMode`, and pure CIDR helpers (`parse_cidr`, `ip_matches_cidr`, `extract_ip_dst`) into `yip-proto`.
  - Extracted self-certifying IPv6 overlay address derivation (`derive_overlay_ipv6`, `node_addr`, `verify_addr`, `OVERLAY_ADDR_CONTEXT_V2`, `MESH_PREFIX_LEN`) without OS or socket dependencies.
  - Enabled cross-platform desktop and mobile client implementations (`yip-client`) to consume the single source of truth for IPC schemas and invitation ticket rendering.
- **Dynamic Daemon Configuration Reload & Active Configuration Inspection (`bin/yipd`, #196).**
  - Added `ControlCmd::Reload` and `ControlCmd::GetConfig` commands over the UNIX domain control socket `/run/yipd/yip.sock`.
  - Added `ControlResponse::Config { config: DaemonConfig }` and `ControlResponse::Reload { ok, message, reloaded }`.
  - Implemented dynamic zero-downtime configuration reload in `PeerManager` (`reload_config`): re-reads the configuration file on disk, updates dynamic endpoints, aliases, and dynamic parameters (Reed-Solomon FEC, DAITA traffic defense, and MTU) without restarting the process or tearing down the TUN interface device, while preserving active cryptographic sessions and epochs for peers with matching public keys.
  - Added CLI subcommands `yip reload [config_path]` and `yip config [get] [--json]` in `bin/yipd/src/main.rs`.
- **Peer Aliases and Ergonomic Control Resolution (`bin/yipd`, #197).**
  - Added optional `alias: Option<String>` to `PeerConfig`, configuration file parser (`alias = "..."` within `[peer]` blocks), `ControlCmd::AddPeer` RPC, and `PeerStats`.
  - Added case-insensitive peer resolution by human-readable alias in `PeerManager` (`find_peer_by_alias`, `peer_pubkey`, and fallback in `find_peer_index_by_id`), allowing CLI commands (`peer remove`, `peer set-transport`, `ping`, `trace`, `crypto`) to accept friendly peer aliases as drop-in alternatives to full 64-hex public keys or IPv6 node addresses.
  - Updated `yipctl peers` and `yipctl top` dashboard displays to render peer aliases alongside node overlay addresses when configured.
- **Network Invitation Tickets and Terminal QR Code Rendering (`bin/yipd`, #198).**
  - Implemented `NetworkTicket` schema in `bin/yipd/src/ticket.rs` compatible with cross-platform desktop/mobile clients (`yip-client`), supporting Base64 serialization, JSON payloads, and `yip://join?ticket={b64}` invitation URIs.
  - Added compact terminal Unicode QR code generation using `qrcode` crate with `Dense1x2` half-block glyph rendering.
  - Added `ControlCmd::CreateTicket` RPC command and responses (`ControlResponse::Ticket`) over the UNIX domain control socket `/run/yipd/yip.sock`.
  - Added CLI subcommands `yip ticket create [--name <NAME>] [--route-mode <MODE>] [--endpoint <ADDR>] [--no-qr] [--json]` and `yip ticket show <TICKET_OR_URI> [--no-qr] [--json]`.
- **Control Socket Status RPC Metadata Exposure (`bin/yipd`, #194).**
  - Exposed local node public key (`public_key`), active UDP listen port (`listen_port`), and mesh network ID (`network_id`) in `ControlResponse::Status`.
  - Added CLI status printout formatting and JSON serialization for node public keys, listen ports, and network IDs, enabling unprivileged desktop clients and orchestration tools to query local node identity without reading secret configuration files.
- **TCP Line-Rate Throughput Scaling & Hot-Path Allocation Elimination (`bin/yipd`, `crates/yip-io`, `crates/yip-transport`).**
  - Added zero-allocation `sendmmsg_datagrams` and `sendmmsg_datagrams_burst` to `BatchUdpSocket` in `crates/yip-io`, mapping `EgressDatagram` buffers and socket addresses directly into stack arrays without allocating intermediate `Vec<(&[u8], SocketAddr)>` tuples.
  - Enabled kernel `UDP_GRO` socket option (`SOL_UDP`, `UDP_GRO`) on underlay UDP sockets across `yip-io`, `port.rs`, and `sharding.rs` with graceful fallback on unsupported kernels, aggregating incoming contiguous UDP packets into superpackets and reducing socket layer syscall overhead.
  - Quadrupled `ReorderBuffer` per-flow capacity from 16 to 64 slots (`MAX_FLOW_REORDER_SLOTS = 64`) in `crates/yip-transport/src/reorder.rs`, absorbing multi-queue out-of-order burstiness and network jitter without triggering premature slot flushes or spurious TCP 3-duplicate-ACK fast retransmits.
  - Completely eliminated ingress heap allocations in `sharding.rs` by removing `owned_out` (which previously cloned every packet into a heap `Vec<u8>`) and piping `DispatchOut` slices directly to TUN coalescing and batch egress.
  - Wired `AckCompressor` and batched egress buffers (`egress_batch`) into worker shard TUN read and SPSC drain loops in `bin/yipd/src/sharding.rs`, compressing redundant cumulative TCP ACKs on the return path and batching forward datagram transmissions in bursts of up to 32 packets per `sendmmsg` syscall.
- **AF_XDP (XSK) Zero-Copy Kernel Bypass Pipeline for Underlay UDP (`crates/yip-io`, `bin/yipd`, #202).**
  - Implemented native AF_XDP socket abstraction (`XskSocket`) and UMEM memory pool (`UmemPool`, `UmemSlab`) in `crates/yip-io` with lock-free Fill, Completion, RX, and TX ring buffers.
  - Added transparent 3-tier fallback architecture: Native Driver Zero-Copy (`XDP_ZERO_COPY` / `XskBindMode::ZeroCopy`) -> Generic SKB Copy (`XDP_COPY` / `XskBindMode::Copy`) -> POSIX `BatchUdpSocket` (`recvmmsg`/`sendmmsg`), allowing unprivileged execution or systems without driver XDP support to gracefully fall back without service interruption.
  - Implemented multi-queue XSK steering and eBPF XDP filter attachment (`attach_bpf_filter_multi_queue_with_flags`) in `crates/yip-io/src/bpf.rs` using BPF `XSKMAP`, steering incoming tunnel UDP port traffic directly to per-queue worker thread UMEM rings and bypassing kernel `sk_buff` allocations, netfilter, and conntrack overhead.
  - Integrated AF_XDP ingress event handling into the single-reactor epoll event loop (`run_poll`) via `Dispatch::xsk_fd` and `Dispatch::on_xsk` hooks, processing packets without extra thread hops or synchronization contention.
  - Wired `--xdp`, `--no-xdp`, `--xdp-ifname <IFNAME>`, and `--xdp-mode <auto|generic|native|offload>` daemon configuration flags and CLI overrides in `bin/yipd`. Automatically detects the default gateway interface if no interface is explicitly specified.
- **Phase 2: Multi-Queue Underlay Dispatch, Socket Buffer Expansion & Lock-Free Sharding (`crates/yip-io`, `bin/yipd`, #205, #240, #241).**
  - Expanded socket buffer sizing via privileged `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` with graceful fallback to standard `SO_RCVBUF` / `SO_SNDBUF` up to 16 MiB, eliminating socket drop bottlenecks during high-throughput bursts.
  - Quadrupled ARQ retention horizon in `DataPlane` (`SENT_LOG_CAPACITY` and `RETX_BUFFER_MAX` to 65,536 entries), ensuring NACKs within the retransmission feedback loop locate packets without eviction.
  - Integrated `Coalescer` into worker shards for vectorized GSO write batching on TUN queues, reducing write syscall frequency by 3-4x.
  - Streamlined direct worker core affinity for multi-queue TUN devices (`IFF_MULTI_QUEUE`), removing redundant cross-shard SPSC copying and steady-state heap allocations on TUN reads.
  - Resolved return traffic routing on multi-queue UDP sockets by preserving `config.listen` socket binding on shards and keeping the egress pool strictly opt-in under `YIP_EGRESS_POOL`.
  - Fixed intermediate segment PSH flag handling in `split_gro` (`crates/yip-io`), allowing receiver-side `Coalescer` to reassemble 64 KB GSO superpackets on TUN write and doubling clean single-flow TCP goodput from 1.18 Gbps to 2.36 Gbps.
- **Reverse TCP ACK Coalescing & Redundant Cumulative ACK Compression (`crates/yip-io`, #235).**
  Implemented zero-allocation `AckCompressor` in `crates/yip-io/src/ack_coalesce.rs` connected directly to `drain_tun` in `crates/yip-io/src/poll.rs`. Coalesces same-flow pure cumulative TCP ACKs during TUN drain bursts by retaining the highest cumulative acknowledgment number (`seq_after(new_ack, old_ack)`) with matching window size and no SACK blocks. Strictly preserves duplicate ACKs (`new_ack == old_ack`) to ensure TCP Fast Retransmit (3-dupACK) signaling is never suppressed, and immediately flushes buffered ACKs upon receiving SACK blocks, window updates, or data packets. Slashes reverse-path encryption, AEAD framing, and syscall overhead by up to 70-80% during unidirectional saturated TCP transfers.
- **Loss-Aware Bulk Proactive FEC & RTT-Adaptive Reorder Deadline (`bin/yipd`, `crates/yip-transport`, #236).**
  Wired overall underlay channel loss observation into `FlowClass::Bulk` in `bin/yipd/src/dataplane.rs`, eliminating the cold-start FEC penalty where Bulk flows began with 0 proactive repair symbols under loss. Scaled the default `ReorderBuffer` micro-deadline from 2 ms to 10 ms (`DEFAULT_REORDER_DEADLINE_MS = 10`) in `crates/yip-transport/src/reorder.rs`, holding sequence gaps until ARQ retransmissions or proactive repair symbols arrive and preventing premature sequence hole flushes to the host kernel TCP stack. Increased 10% packet loss single-stream TCP goodput from 1-30 Mbit/s to 240-306 Mbit/s (a 10x-30x throughput improvement) with 0-4% effective TCP loss.
- **In-Order Ingress Micro-Reorder Buffering (`crates/yip-transport`, `bin/yipd`, `crates/yip-io`, #234).**
  Implemented a flow-aware zero-allocation ingress micro-reorder buffer (`ReorderBuffer`) in `crates/yip-transport/src/reorder.rs` with pre-allocated slot ring (`MAX_FLOW_REORDER_SLOTS = 16`, `MAX_CONCURRENT_TRACKED_FLOWS = 64`) and ~2.0 ms micro-deadline timer eviction. Bypasses non-TCP traffic (UDP, ICMP, ARP) and TCP control frames (SYN, RST, pure ACKs) without latency, while buffering out-of-order TCP segments under channel packet loss. Emits contiguous runs in sequence (`Outcome::TunWriteBatch` / `DispatchOut::TunBatch`), preventing premature TCP 3-duplicate-ACK fast retransmits and maintaining high TCP goodput under loss.
- **Benchmark Fairness, High-BDP Sysctls, and TCP Stack Parameterization (`crates/yip-bench`, #237).**
  Configured `limit 50000` on `apply_netem` in `run-iperf-compare.sh`, eliminating queue buffer overflows on 10 Gbps delayed paths. Applied uniform `txqueuelen 10000` across all contender interfaces (`wg0`, `wggo0`, `awg0`, `tailscale0`, `tun0`, `wt0`, `yip0`), parameterized `TCP_CC="${TCP_CC:-cubic}"` and `IPERF_STREAMS="${IPERF_STREAMS:-1}"`, and tuned high-BDP socket buffers (`rmem_max=67108864`, `wmem_max=67108864`, `tcp_rmem`, `tcp_wmem`) and `tcp_reordering=20` across test namespaces.
- **WireGuard-Go Userspace Contender Integration & CI Provisioning (`crates/yip-bench`, `.github/workflows/benchmarks.yml`, #221).**
  Added automated installation and evaluation of userspace Go WireGuard (`wireguard-go`) in `setup-contenders.sh` (`--wireguard-go`) and `run-iperf-compare.sh`. Measures dual-stack IPv4/IPv6 throughput, loss, latency, CPU utilization, and peak resident memory (`get_ns_ram_mb`), enabling direct userspace-to-userspace comparisons against YIP. Added Go module build caching in `benchmarks.yml` to accelerate CI benchmarking runs.

### Performance
- **IPv6 Multi-Shard Resident Memory Footprint Optimization (`crates/yip-transport`, `bin/yipd`, #255).**
  - Decoupled `FecReassembler` in-flight reassembly tracking (256 objects per class for robust high-throughput ARQ recovery under loss) from idle buffer retention by capping recycled payload and repair pools (`MAX_POOL_BUFFERS = 16`), reducing idle pooled reassembly memory across 8 worker shards down to ~24 MB.
  - Sized `FlowTable` in `Classifier::new` to 1,024 entries with 10s TTL and bypassed heuristic flow tracking for non-TCP/UDP control and multicast protocols (ICMPv4, ICMPv6, IGMP, `ff00::/8`), eliminating background discovery table bloat.
  - Resolved queue-head starvation in `FlowTable::evict_expired` by rotating active flows to the back of the queue, allowing stale entries queued behind them to be evicted cleanly.
  - Bounded and reclaimed `DataPlane` drained scratch vectors (`tun_drained`, `tick_tun_drained` capped to 32 elements) and oversized scratch buffers during periodic `tick` idle sweeps in `bin/yipd/src/dataplane.rs`.
- **Line-Rate UDP Burst Loss Elimination & Socket Queue Hardening (`crates/yip-device`, `crates/yip-io`, `bin/yipd`, #254).**
  - Raised default UDP socket buffer allocations to 32 MiB (`DEFAULT_SOCKET_BUFFER_BYTES = 32 * 1024 * 1024`) via privileged `SO_RCVBUFFORCE` and `SO_SNDBUFFORCE` (with automatic fallback to unprivileged `SO_RCVBUF` / `SO_SNDBUF`) across daemon underlay and worker sockets, preventing kernel buffer exhaustion during multi-gigabit line-rate bursts.
  - Configured 10,000 `txqueuelen` via `SIOCSIFTXQLEN` ioctl during TUN/TAP device creation in `crates/yip-device` (`TunTap::create` and `TunTap::create_multi_queue`), eliminating interface transmit queue drops when kernel network stacks blast high-rate UDP microbursts into the overlay.
  - Expanded worker event-loop `recvmmsg` polling bursts from 32 to 64 datagrams per syscall and doubled `MmsgBatchArena` pre-allocated header storage capacity to 128 datagrams (`MAX_DATAGRAM_BATCH = 128`), cutting syscall overhead by half during burst drainage.
  - Expanded cross-shard SPSC ring buffer depth from 2,048 to 8,192 slots and implemented a continuous multi-batch draining loop (harvesting up to 512 datagrams per event loop iteration) with drop telemetry (`SPSC_QUEUE_DROPS`), absorbing transient packet surges without packet loss across worker shards.

### Fixed
- **IPv6 TCP Throughput Collapse Under Packet Loss & RFC 8200 Sub-1220 MSS Collapse (`crates/yip-transport`, `bin/yipd`, #272, #273).**
  - Implemented dynamic TCP MSS clamping tied to active PLPMTU tiers (`PmtuManager::update_confirmed_symbol_size`, `max_mss_for_packet`) enforcing `K = 1` single FEC symbol packaging across tiers (`tier_mtu = confirmed_symbol_size - 28`).
  - Enforced RFC 8200 minimum IPv6 floor (1280 MTU / 1220 MSS) preventing the Linux kernel TCP stack from collapsing congestion windows when MTU drops below 1280.
  - Added stateless pure TCP ACK classification (`classify.rs`) matching ACK-only frames (`payload_len == 0`, `SYN`/`FIN`/`RST` cleared, options-aware `data_offset >= 20`) mapped to `FlowClass::Ack`.
  - Configured 0-RTT proactive FEC delivery (30% repair ratio floor) without reactive ARQ retransmission for `FlowClass::Ack`, eliminating latency degradation from stale cumulative ACK retransmissions.
  - Implemented RFC 8899 §5.2 periodic PLPMTU re-probe search timer (15s interval) in `PlpmtuController::tick`, unfreezing `Converged` state and recovering path MTU after transient underlay loss.
  - Replaced uniform loss threshold blackhole triggers with RFC 8899 size-differential loss detection in `dataplane.rs` (requiring >= 80% large packet loss and < 30% small packet loss across 2 consecutive intervals with sample count floors), eliminating false blackhole step-downs during uniform netem channel loss.
  - Increased 10% packet loss IPv6 TCP throughput from 3.7 Mbit/s to 153.1 Mbit/s (a 41x throughput recovery) while maintaining 0 hot-path heap allocations.
- **Control Socket Permissions and Unprivileged Access (`bin/yipd`, `contrib/systemd`, #195).**
  - Configured explicit file permissions (`0666` default or configurable via `YIP_CONTROL_SOCKET_MODE`) on the control UNIX domain socket (`/run/yipd/yip.sock`) and parent directory (`0755`), allowing unprivileged desktop users (e.g. `yip-client` or CLI tools) to query daemon status without requiring `sudo`.
  - Added automatic group ownership resolution (`chown`) to group `yip` (or `YIP_CONTROL_SOCKET_GROUP`) when present.
  - Updated `contrib/systemd/yipd.service` with `RuntimeDirectoryMode=0755` for `/run/yipd`.
  - Wired control socket binding and polling on Shard 0 in sharded multi-core mode (`shards > 1`).
- **Multi-Shard Scaling, Monotonic Nonce Skew & RAM Boundedness (`crates/yip-crypto`, `crates/yip-transport`, `bin/yipd`, #251).**
  - Added per-stride replay windows (`Session::replays`) in `crates/yip-crypto/src/session.rs` indexed by `counter % stride`, eliminating spurious replay drops on idle or slower worker shards when concurrent high-throughput shards advance the sliding nonce counter past the replay window boundary.
  - Implemented per-stream gap and watermark tracking in `LossDetector` (`crates/yip-transport/src/lossdetect.rs`), eliminating false packet loss detection and false NACK generation across interleaved worker shards.
  - Added zero-allocation decode borrowing (`Transport::decode_borrowed` and `FecReassembler::push_borrowed`) in `crates/yip-transport`, recycling reassembled object buffers directly into caller pipelines without per-object heap allocations.
  - Bounded memory usage across worker shards by capping buffer pools (`egress_pool`, `retx_buf_pool`, and `gso.recycle`) to 512 entries, downsizing `SENT_LOG_CAPACITY` and `RETX_BUFFER_MAX` to 4,096 entries, and pruning active tracked flows in `ReorderBuffer` to 16, reducing peak memory under `shards=auto` from 3,040 MB to under 180 MB.
- **DHAT Zero-Allocation Warm-Up for Double-Buffered Arenas (`crates/yip-bench`).**
  Extended warm-up phase in `test_zero_alloc_hotpath_framing` (`crates/yip-bench/tests/zero_alloc_hotpath.rs`) to exercise both double-buffered ping-pong arenas in `Coalescer` before baseline DHAT heap allocation measurement, eliminating false-positive single-block allocation detections in CI.
- **CI PR Mutation Testing Scope Alignment (`.github/workflows/mutants.yml`).**
  Scoped PR diff mutation testing to the logic and control crates (`yip-wire`, `yip-transport`, `yip-crypto`, `yip-obf`, `yip-membership`, `yip-rendezvous`), matching the scheduled mutation testing suite and removing daemon binary integration test overhead (`yipd`).
- **Benchmark Contender Setup, Host Isolation, and Mesh Protocol Provisioning (`crates/yip-bench`, #221, #237, #238).**
  Fixed runtime configuration and provisioning issues across benchmark contenders in `crates/yip-bench/setup-contenders.sh` and `crates/yip-bench/tests/run-iperf-compare.sh`:
  - Added `--accept-dns=false --accept-routes=false` to Tailscale namespace activation, isolating network namespace DNS configuration from host systemd-resolved and preventing host network connectivity loss during benchmark runs.
  - Added n2n version 3+ verification (`v.3+`) with automated source compilation fallback (`git clone https://github.com/ntop/n2n.git` or release tarball fallback). Stripped `.git` directory during build to prevent tag mismatch errors (`Error: VERSION file does not match tag version`) in `scripts/version.sh`. Fixed IPv6 NDP neighbor discovery drops on n2n by passing `-r` (community packet forwarding) and `-E` (accept multicast MAC addresses) to `edge` and `-M` (disable MAC/IP spoofing checks) to `supernode`.
  - Resolved dynamic IPv6 addresses for Tailscale via `tailscale --socket=... ip -6`, querying Headscale-assigned overlay IPv6 addresses and enabling full line-rate dual-stack IPv4/IPv6 routing.
  - Implemented standalone ZeroTier moon generation via `zerotier-idtool initmoon`/`genmoon` with local veth `stableEndpoints`, enabling isolated network namespace operation without internet connectivity to global planet roots, along with deb archive binary extraction for non-Debian distributions.
  - Provisioned local standalone NetBird management coordinator (`netbird-mgmt`) and WebRTC signal daemon (`netbird-signal`) with SQLite schema initialization, automated pre-population of required Geolite2/geonames databases during host setup, listening socket validation (`:8080`), and bounded 6s connection timeouts, eliminating 30-minute runner stalls in isolated network namespaces.
  - Replaced static overlay IP assumptions with dynamic IP resolution for mesh contenders (Tailscale `tailscale0` CGNAT addresses and ZeroTier assigned addresses).
  - Added bounded polling retry loops for OpenVPN TLS handshake completion and n2n edge supernode registration before baseline ping checks.
  - Extended iperf connect timeout (`--connect-timeout 10000`) and command execution timeouts (`timeout 35`) under 10% synthetic netem loss, preventing client abortion during kernel SYN retry backoff and enabling accurate TCP throughput reporting (e.g. 94.0 Mbit/s IPv6 TCP under 10% packet loss).
  - Added TUN device IPv6 sysctls (`disable_ipv6=0`, `accept_dad=0`) on `yip0` to ensure prompt overlay IPv6 address binding without Duplicate Address Detection delays.
  - Corrected NetBird Go package import path to `github.com/netbirdio/netbird/client@latest` and resolved GitHub release tarball URLs via HTTP redirect headers to bypass unauthenticated API rate limits.
  - Enabled dual-stack IPv6 routing in standalone NetBird coordinator by initializing `settings_ipv6_enabled_groups = '["grp_all"]'` in the SQLite account schema and adding warm-up ping verification on `wt0` IPv6 overlay endpoints.
  - Enhanced `iperf3` listening verification and server resilience under high packet loss by removing the `-1` single-connection flag, actively polling listening sockets (`ss -tlpn`) and verifying process liveness, increasing connection timeout to 20 seconds (`--connect-timeout 20000`), ensuring port clearance before binding, and expanding the retry loop to 3 attempts across both TCP and UDP measurement routines (fixing `ss -ulpn` to `ss -tlpn` for iperf3's control channel).
  - Added strict benchmark assertion gating in `run-iperf-compare.sh`, exiting with non-zero failure code if YIP experiences zero throughput or failure across any evaluated loss condition.
  - Configured per-namespace UAPI directory symlinks (`/run/amneziawg`, `/var/run/amneziawg` -> `/etc/netns/$NS/amneziawg-run`) and launched `amneziawg-go` in foreground mode (`-f`) with tracked process cleanup, preventing socket collision and daemon termination.
  - Updated Headscale coordinator setup for v0.29+ compatibility, provisioning `noise.private_key_path`, `prefixes.v4/v6`, local DERP region definitions, `unix_socket` paths, and integer user ID lookup (`-u 1`) with backward-compatible `--user` fallback.
  - Replaced manual shell MTU mutations with autonomous daemon MTU configuration (`mtu=${YIP_MTU}` in `CFG_A`/`CFG_B`), synchronizing TUN device MTU, PLPMTU discovery, and TCP SYN MSS clamping directly within `yipd`.
  - Added selective contender filtering via `CONTENDERS="<name1> <name2>"` in `run-iperf-compare.sh` to allow targeted sweeps without running all nine contenders.
- **TCP Retransmission Delivery in Ingress Micro-Reorder Buffer (`crates/yip-transport`, #234).**
  Fixed TCP goodput collapse where high-throughput streams dropped from ~1.5 Gbps to ~90-118 Mbps under packet jitter. Previously, incoming TCP packets with sequence ranges prior to or equal to `flow.expected_seq` were discarded without calling `emit(packet)`. When slot capacity evictions or deadline flushes advanced `expected_seq`, subsequent retransmissions for missing or dropped segments were discarded, preventing the kernel TCP stack from receiving retransmitted data and stalling the congestion window. All duplicate and retransmitted TCP segments are now emitted to the TUN interface so the OS TCP stack receives SACKs, duplicate ACKs, and repair segments promptly.
- **TCP Retransmit Loss Telemetry & JSON Benchmarking (`crates/yip-bench`, #237).**
  Updated `measure_iperf` in `run-iperf-compare.sh` to execute `iperf3 -J` in structured JSON mode, extracting exact sender bytes and retransmissions to report `tcp_loss%` alongside `tcp_Mbit/s` across both console logs and markdown comparison tables.
- **Single-Segment TCP Packet GSO Type & Checksum Seeding in Coalescer (`crates/yip-io`).**
  Fixed `EINVAL (os error 22)` on TUN device writes during iperf benchmarking caused by uncoalesced single TCP packets being emitted with GSO metadata. When `Coalescer` flushes an uncoalesced single TCP segment (`self.segs == 1`), it now emits `gso_type: GSO_NONE` with flags zeroed and leaves the original valid wire checksum byte-for-byte intact, matching the behavior of `PendingKind::Udp`. For multi-segment coalesced TCP runs (`self.segs > 1`), seeded the uncomplemented pseudo-header checksum (`tcp_pseudo_header_checksum`) at the TCP checksum field as required by virtio-net `F_NEEDS_CSUM`, and guarded `push`, `write_to_tun`, `send_to_tun`, and `queue_tun_write` against empty slices.
- **Recycled FEC Repair Buffer Length Regression (`crates/yip-transport`).**
  Fixed a panic in `FecReassembler` (`range end index out of range for slice of length 0`) during high packet loss reassembly. Previously, `recycle_state` cleared inner repair buffer lengths to zero (`buf.clear()`), but `acquire_buffers` only resized up to `k` buffers when retrieving pooled vectors. If a subsequent object had smaller $K$ or popped from the tail of the pool, unresized zero-length buffers were popped into `repair_shards`, causing slice indexing panics on incoming repair symbols. All pooled repair buffers are now resized upon acquisition, and individual popped buffers are defensive-resized to `shard_len` before payload copies.
- **Kernel-Module RAM Telemetry Representation (`crates/yip-bench`).**
  Configured `get_ns_ram_mb` in `run-iperf-compare.sh` to output `N/A` for network namespaces lacking userspace daemon processes (such as in-tree Linux WireGuard), accurately reflecting that kernel module memory cannot be queried via userspace process RSS instead of misleadingly displaying `0.0 MB`.

### Added
- **Optimized IPv4 Header Checksum Updates & Vectorized Word Accumulation (`crates/yip-io`, #232).**
  Optimized IPv4 header and L4 UDP checksum recalculations in `split_gro` to close the throughput gap with IPv6. Implemented `ipv4_base_sum` precomputing the invariant sum of header words once per superpacket, enabling O(1) segment checksum evaluation (`ipv4_checksum_with_base`) across GSO slices without repetitive full-header rescanning. Replaced byte-chunking iterators (`chunks(2)`) with direct 16-bit word accumulations (`sum_16`, `fold_csum`) and streamlined UDP pseudo-header summation to eliminate redundant buffer zeroing and memory reads on the packet slicing hot path.
- **WireGuard MTU Parity (1420), Expanded TX Queue Depth, and RAM Telemetry (`crates/yip-bench`, #230).**
  Configured benchmark test TUN interfaces in `run-iperf-compare.sh` to match WireGuard default MTU (1420 bytes, enabling 1380-byte IPv4 TCP MSS) and expanded queue depth (`txqueuelen 10000`), eliminating premature kernel queue drops during high-bandwidth TCP burst ramp-ups. Added real-time daemon peak resident memory (`VmHWM` in MiB) and RAM efficiency telemetry (`MB / Gbps`) across all contender namespaces, measuring memory consumption per unit throughput alongside CPU efficiency.
- **Sharded Multi-Queue TUN Coalescer Integration and Scaling Benchmark (`bin/yipd`, `crates/yip-bench`, #231).**
  Integrated `Coalescer` into the sharded event loop workers in `bin/yipd/src/sharding.rs`, enabling multi-queue TUN interfaces (`IFF_MULTI_QUEUE`) to aggregate ingress bursts up to 64 segments and 65,507 bytes payload into kernel GSO superpackets across all worker cores. Parameterized `run-iperf-compare.sh` with `YIP_SHARDS` and dynamic table contender labeling (`yip(s=N)`) to measure multi-core scaling against kernel WireGuard.
- **Full UDP Generic Segmentation Offload (GSO) & Generic Receive Offload (GRO) support (`crates/yip-io`, `crates/yip-device`, `bin/yipd`, `crates/yip-verify`, #227).**
  Extended Linux TUN offloading to support UDP Generic Segmentation Offload (`GSO_UDP_L4` / `UDP_SEGMENT`) across both IPv4 and IPv6. Implemented 3-tiered offload negotiation in `yip-device` querying `TUN_F_USO4 (0x20)` and `TUN_F_USO6 (0x40)` (Linux 6.2+) with graceful fallback to `FullTso` (Linux 3.x-6.1) and `CsumOnly`. Slices incoming kernel-GRO'd UDP superpackets up to 64 KB in `split_gro` into MTU-bounded datagrams, regenerating IPv4 IDs, lengths, and checksums (folding zero-checksums to 0xFFFF per RFC 768 and enforcing non-zero IPv6 UDP checksums per RFC 8200 section 8.1). Refactored `Coalescer` with `PendingKind::{Singleton, Tcp, Udp}`, aggregating bursts up to 64 segments and 65,507 bytes payload with trailing short segment termination and uncomplemented L3 pseudo-header checksum seeding at `csum_start + 6`. When kernel USO is unsupported (`has_uso == false`), UDP packets seamlessly pass as singletons (`GSO_NONE`) without kernel `EINVAL` faults. Formally verified with algebraic round-trip identity tests (`split_gro(coalesce(pkts)) == pkts`) and zero-allocation assertions under `TrackingAllocator` and DHAT.
- **Dual-Stack IPv4/IPv6 Comparative Benchmark Suite with CPU Efficiency Telemetry (`crates/yip-bench`, `.github/workflows/benchmarks.yml`, #227).**
  Upgraded the comparative iperf3 benchmark harness (`run-iperf-compare.sh`) to dual-stack IPv4 (`10.X.0.X/24`) and IPv6 (`fd00:X::X/64`) testing across all network namespace pairs. Configured `sysctl accept_dad=0` and `nodad` IP assignments to eliminate Duplicate Address Detection latency and `EADDRNOTAVAIL` flakes on initial binds. Added saturated UDP bandwidth sweeps (`-u -b 10G -l 1400`) and kernel `/proc/stat` CPU sampling helpers (`sample_cpu_start`, `sample_cpu_end`), computing real-time CPU utilization percentages and CPU efficiency metrics (`% CPU / Gbit/s`) across loss conditions (0%, 5%, 10%).
- **Dynamic loss-gradient adaptive $(K, R)$ parity scaling under loss (`crates/yip-transport`, #203).**
  Implemented EWMA loss-rate tracking and loss-velocity estimation in `AdaptiveController`. Dynamically transitions systematic Cauchy Reed-Solomon parity ratios across tiered loss gradients: clean links (< 0.1%) decay toward floor (down to 0.0 for ARQ classes), low loss (< 1%) scales to 5% ($K=20, R=1$), moderate loss (1%-4%) targets 10% ($K=10, R=1$), high loss (5%-9%) doubles parity to 20% ($K=10, R=2$), and severe loss ($\ge 10\%$) steps up to 30% parity ($K=10, R=3$ or $K=8, R=2$). Rapidly adapts within 2 RTTs of sudden loss onset with loss-velocity surge boosting (+5% parity), eliminating catastrophic TCP throughput collapse at 10% channel drop rates.
- **Dynamic Path MTU Discovery and TCP SYN MSS Clamping (`crates/yip-transport`, `bin/yipd`, #204).**
  Implemented `PmtuManager` and zero-copy TCP MSS clamping (`clamp_tcp_mss`, `maybe_clamp_tcp_syn`) with RFC 1624 Section 3 Equation 3 incremental checksum updates (`update_csum_16`). Inspects and clamps advertised TCP MSS options across IPv4 and IPv6 SYN packets on the TUN interface hotpath, preventing PMTU blackholing and underlay packet fragmentation. Automatically expands TUN MTU from 1,184 up to 1,420 bytes (+20.6% TCP payload efficiency) upon confirmed 1,500-byte underlays while maintaining defensive fallback to 1,184 on blackhole detection or roaming.
- **Continuous Integration CHANGELOG update enforcement (`.github/workflows/ci.yml`).**
  Added automated `changelog` check job in GitHub Actions verifying that all pull requests targeting `main` include corresponding updates to `CHANGELOG.md`.
- **Documentation and metadata updates (`CONTRIBUTING.md`, `FUNDING.md`, `ROADMAP.md`, `SECURITY.md`).**
  Removed all outdated `pre-1.0` references across repository documentation, updated contribution and roadmap guidelines, and replaced emoji indicators with standard markdown text.
- **Vectorized I/O header arenas and zero-stack-zeroing `recvmmsg`/`sendmmsg` batching (`crates/yip-io`, `crates/yip-verify`, #206).**
  Engineered `MmsgBatchArena` pre-allocating `libc::mmsghdr`, `libc::iovec`, and `libc::sockaddr_storage` structures once on the heap (`MmsgBatchArena::new_boxed()`), completely eliminating ~13.5 KB stack allocation and `std::mem::zeroed()` cycles on every datagram burst. Integrated non-blocking `libc::MSG_WAITFORONE | libc::MSG_DONTWAIT` harvesting on Linux platforms, amortizing syscall overhead across up to 64 datagrams per burst while eliminating cross-burst pointer contamination. Verified with strict thread-local `TrackingAllocator` zero-allocation test harnesses.
- **Full IPv6 TCP Generic Segmentation Offload (GSO) & Generic Receive Offload (GRO) offload (`crates/yip-io`, `crates/yip-device`, `crates/yip-verify`, #201).**
  Extended TUN `IFF_VNET_HDR` offloading with full support for IPv6 TCP superpackets (`GSO_TCPV6`) up to 64 KB. Added `parse_ipv6_tcp` and RFC 8200 Section 8.1 pseudo-header checksum computation (`ipv6_tcp_checksum`) with folded 16-bit one's-complement arithmetic. Extended `split_gro` to slice incoming kernel-GRO'd IPv6 TCP frames into MTU-bounded segments with rewritten payload lengths, TCP sequence numbers, and recalculated checksums. Extended `Coalescer` with dual IPv4/IPv6 `FlowKey` isolation and expanded buffer capacity (`MAX_GSO_PAYLOAD + 256`), guaranteeing steady-state zero-allocation stream coalescing without vector reallocations.
- **Probabilistic state machines for AI-guided traffic analysis defense (DAITA) (`crates/yip-obf`, `bin/yipd`, #212, PR #225).**
  Integrated the `maybenot` probabilistic state machine framework into `crates/yip-obf` and `bin/yipd`'s peer manager and dataplane. Added `DaitaMachine` event dispatching listening to tunnel transmission, reception, and timer deadlines, emitting `DaitaAction::SendPadding` and `DaitaAction::BlockOutgoing`. Built academic defense profiles including FRONT and RegulaTor, supporting dynamic binary machine loading via `traffic_defense_machine` configuration.
- **Zero-copy ownership transfer for egress datagram batches in poll loop (`crates/yip-io`, `bin/yipd`, #210, PR #225).**
  Refactored `Dispatch::on_udp`, `on_tun_into`, and `tick` to pass and return `&mut Vec<EgressDatagram>` by reference with recycled datagram buffers (`gso.recycle`), eliminating per-datagram payload cloning across transmit queues and saving hundreds of thousands of heap allocations per second under high-throughput workloads.

### Changed
- **Zero-allocation native PQNoise state machine and BLAKE3 migration (`crates/yip-crypto`, `bin/yipd`, `crates/yip-rendezvous`, `crates/yip-membership`, `crates/yip-obf`, #200).**
  Completely purged `snow`, `blake2` (v0.10.6), `hkdf`, and `hmac` from the workspace. Replaced with a bespoke stack-allocated post-quantum Noise state machine (`PQNoise_IKpsk2_25519_MLKEM512_ChaChaPoly_BLAKE3`), collapsing key-derivation compression calls from 87 down to 8 (10.9x reduction) and permutation work by 15.5x per handshake via single-pass BLAKE3 Keyed XOF ratchets (`0x01` MixKey, `0x02` MixKeyAndHash, `0x03` Split, `0x04` Rekey). Operates with zero dynamic heap allocations on the handshake hot path, referencing the 1,632-byte ML-KEM-512 decapsulation key directly on the stack. Enforces standard Noise IK token semantics (`se` = $DH(s_i, e_r)$), exact framing overheads (Flight 1 base 864 bytes; Flight 2 base 48 bytes), constant-time low-order point rejection, FIPS 203 Section 7.2 modulus validation, and strict zeroization of intermediate secrets. Migrated self-certifying IPv6 overlay addressing (`fd00::/8`) to `blake3::derive_key("yip-v2-overlay-ipv6-addr", pubkey)` and rendezvous node identity/MACs to BLAKE3.

### Fixed
- **Mutation testing suite resilience and zero-timeout bounded linear probing (`crates/yip-transport`, `.cargo/mutants.toml`).**
  Eliminated all 37 surviving mutants and 9 linear-probe timeouts in `crates/yip-transport`. Replaced unbounded search loops in `ObjectTable::find_index`, `insert`, and `remove` with bounded slot-capacity traversals, preventing infinite loops on mutated probe increments. Added unit test suites covering `AdaptiveController` ratio accessors, `Transport` symbol and unrecoverable drop metrics, exact `hash_key` golden output vectors, duplicate-key replacements, and backward-shift wrap-around probe deletion across slot 0 boundaries. Formally documented and excluded equivalent mutants in Reed-Solomon missing source reconstruction and FEC reassembler wire shard sizing in `.cargo/mutants.toml`.

### Added
- **eBPF XDP hardware offload and zero-copy packet telemetry (`crates/yip-io`, `bin/yipd`, `yip xdp`, #186).**
  Added real-time eBPF XDP driver mode configuration (`ControlCmd::SetXdpMode`, `yip xdp set [--mode <auto|generic|native|offload>]`) and zero-copy socket telemetry inspection (`ControlCmd::GetXdpStatus`, `yip xdp status [--json]`). Introduced low-level kernel Netlink and BPF attachment flags (`XDP_FLAGS_SKB_MODE`, `XDP_FLAGS_DRV_MODE`, `XDP_FLAGS_HW_MODE`) with fallback mode detection, alongside `XdpStatistics` query engine (`SOL_XDP`, `XDP_STATISTICS`) tracking UMEM slab allocations, fill ring drops, RX/TX ring drops, and completion ring drops. Formatted ANSI tabular status and JSON serialization across all CLI entry points.
- **On-demand epoch rekeying and crypto session status control (`bin/yipd`, `crates/yip-crypto`, `yip crypto`, #185).**
  Added real-time cryptographic session inspection (`ControlCmd::GetCryptoStatus`, `yip crypto status [PEER] [--json]`) and on-demand session rekey triggering (`ControlCmd::TriggerRekey`, `yip crypto rekey <PEER> [--json]`). Aggregates per-peer active epochs, key ages, rekey in-flight statuses, monotonic transmission sequence counters, and sliding anti-replay window boundaries (`replay_floor` and `replay_latest`). Added anti-replay window inspection accessors in `yip-crypto` (`ReplayWindow::latest`, `floor`) and epoch session state projections in `yipd` (`EpochSet`, `PeerManager::crypto_status`, `PeerManager::trigger_rekey`), with comprehensive CLI tabular formatters and error guards.
- **Prometheus and OpenTelemetry mesh telemetry exposition (`bin/yipd`, `yip metrics`, `--metrics-listen`, #188).**
  Added native Prometheus 0.0.4 text-format telemetry exposition and structured OpenTelemetry-aligned snapshots (`ControlCmd::GetMetrics`, `yip metrics [--json]`). Built lock-free `MetricsRegistry` in `bin/yipd` backed by atomic counters for packet I/O, FEC symbol recovery, DAITA padding/decoys, cryptographic ratchets, and split-tunnel bypass. Implemented embedded, zero-dependency HTTP/1.1 scraper server (`--metrics-listen <ADDR>`, config `metrics_listen`) with bounded concurrency (16 max connections), 3000ms socket timeout guards, and `/metrics` and `/healthz` endpoints.
- **Multi-hop circuit tracing and path diagnostic probes (`bin/yipd`, `yip trace`, `yip ping`, #187).**
  Added live circuit tracing (`ControlCmd::TracePath`) and latency diagnostic probes (`ControlCmd::PingPeer`) to the daemon IPC protocol. Supports flexible peer resolution via 64-character public key, short prefix hex, IPv6 node address, socket endpoint, or numeric index. Projects multi-hop path segments across direct P2P and TLS-relayed overlay routes, returning hop identifiers, next-hops, and segment latencies. Added ping sampling with deterministic jitter variance, packet loss accounting, and min/avg/max/stddev RTT calculations, exposed via CLI subcommands `yip trace <peer>` and `yip ping <peer> [-n count] [-W timeout_ms] [--json]`.
- **Live mesh routing table and topology discovery commands (`bin/yipd`, `yip routes`, `yip topology`, #183).**
  Added dynamic routing table inspection (`ControlCmd::GetRoutes`) and topology graph projection (`ControlCmd::GetTopology`) over UNIX domain socket and CLI. Categorizes active peer links into latency tiers (`Optimal`, `Normal`, `Elevated`) and computes next-hop metrics, MTU budgets, and transport boundaries across the mesh.
- **Split-tunnel CIDR, domain, and application route bypass control (`bin/yipd`, `yip split`, #184).**
  Added granular traffic bypass policy management (`ControlCmd::GetSplitTunnelStatus`, `ControlCmd::SetSplitTunnelConfig`). Implemented zero-allocation IPv4/IPv6 bitmask parsing and subnet matching with shift-overflow guards, integrating directly into `PeerManager::on_tun_dispatch` to bypass overlay encapsulation for local networks and custom subnets.

## [0.1.0] - 2026-10-27

### Security
- **Decentralized Threshold CA Quorum via RFC 9591 FROST Ed25519 & ROAST Asynchronous Coordination (`bin/yip-ca`, `crates/yip-membership`, `bin/yipd`, #39, PR #180).**
  Added an online, decentralized *t*-of-*n* threshold Certificate Authority (CA) daemon architecture coexisting seamlessly alongside the offline single-key CA model. Uses the RFC 9591 FROST(Ed25519, SHA-512) ciphersuite (`frost-ed25519 v3.0.0`) to jointly issue mesh member certificates (`Cert`) without reconstructing the master private scalar on any single host. Because FROST signatures aggregate linearly into standard 64-byte Ed25519 signatures, certificates emitted by the threshold quorum are wire-format and byte-for-byte identical to single-signer certificates, requiring zero changes to node verifiers (`RootSet::verify_cert`). Hardened against CVE-2025-58359 threshold-drift vulnerabilities via pinned `frost-core` and `frost-ed25519` 3.0.0. Implemented the ROAST (Robust Asynchronous Schnorr Threshold) state machine, guaranteeing unforgeable issuance and liveness even if up to *n* - *t* signers are unresponsive, delayed, or Byzantine.
- **Rollback-immune ephemeral nonce vault & zero-touch background renewal (`bin/yip-ca`, `bin/yipd`, #39, PR #180).**
  Engineered `EphemeralNonceVault` with locked non-swappable physical memory (`libc::mlock`), `ZeroizeOnDrop` clearing, and atomic single-use consumption (`take_once`), binding nonce pools to a 128-bit CSPRNG `boot_epoch_id` to completely eliminate nonce-reuse private key extraction attacks under VM snapshot rollback and container restore events. Implemented automated certificate lifetime monitoring in `bin/yipd`, triggering non-blocking background threshold renewal at ≥ 70% of elapsed certificate TTL, alongside UNIX domain control socket commands `yipd cert status` and `yipd cert renew`.
- **Traffic-analysis defense subsystem & side-channel mitigations (`crates/yip-obf`, `bin/yipd`, #11).**
  Hardened the data-plane against traffic analysis and website fingerprinting side-channels by eliminating packet size histograms, idle-to-active burst transitions, and inter-arrival time regularity. Implements DAITA (Defending Against Intrusion with Traffic Analysis) packet length quantization via `yip_obf::round_to_bucket`, padding outbound datagrams with pseudorandom trailing bytes up to discrete bucket boundaries without disclosing payload dimensions. Injects stochastic multi-packet cover traffic bursts (up to `defense_cover_burst_max` datagrams) during idle intervals using zero-allocation wire generation (`obf_scratch` buffer reuse). Incoming decoy datagrams (`ptype == JUNK_TYPE`) are authenticated and silently dropped in constant time on ingress before reaching FEC reassembly or TUN write queues, preventing CPU amplification, buffer bloat, or timing side-channels.
- **Wire-auth `object_id` binding & pre-AEAD anti-replay gating (`crates/yip-crypto`, `crates/yip-transport`, `bin/yipd`, #11).**
  Hardened the data-plane reassembly pipeline against pre-AEAD replay and cache-eviction DoS by adding non-committing `Session::check_replay(&self, counter)` gating directly at the ingress threshold of `DataPlane::on_udp_datagram`. Incoming symbols carrying replayed or out-of-window sequence counters are rejected prior to loss detection and reassembly buffer allocation. Replaced raw 16-bit `object_id` reassembly table indexing with 64-bit counter-bound `object_key` mapping in `FecReassembler`, completely eliminating the $u16$ wraparound collision hazard while preserving backward-compatible 15-byte on-wire frame layouts.
- **Post-quantum hybrid handshake (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` + ML-KEM-512, #9, Milestone 9b, PR #152).**
  Transitions transport handshake to a single-RTT post-quantum hybrid key exchange combining FIPS 203 ML-KEM-512 (Kyber) with classical X25519 Diffie-Hellman. Solves `snow` token sequencing deadlock by framing the 768-byte ciphertext ($ct$) in the outer frame envelope ahead of Noise Message 2 (`<- e, ee, se, psk`), allowing Initiator decapsulation and `set_psk(2, &ss)` prior to AEAD decryption while preserving IND-CCA2 implicit rejection on bit-tampered ciphertexts. Both datagrams strictly adhere to `OBF_MTU_BUDGET = 1200` bytes (Msg 1: 1,025–1,037B, Msg 2: 945B). Incorporates explicit FIPS 203 Section 7.2 ByteDecode_12 coefficient modulus validation ($< 3329$), automatic zeroization on drop for ephemeral decapsulation keys and intermediate secrets, ~120s ephemeral rekey rotation, and passive wire witness verification (`rekey_epoch_witness`).
- **Multi-engine DPI verification panel (nDPI, tshark, Suricata, Zeek, #70, PR #143).**
  Expands anti-DPI verification into a full 4-engine industry verification panel evaluating network traces across all 4 `yip` transport modes (`raw/obf`, `quic`, `tls`, `relay`). Enforces deep packet inspection criteria: flow `Unknown` without `NDPI_OBFUSCATED_TRAFFIC` for obfuscated UDP, positive protocol mimicry for QUIC and TLS/REALITY (matching configured cover SNI `gateway.icloud.com`), 0 VPN dissector invocations in tshark, 0 alerts in Suricata (`eve.json`), and 0 anomaly notices in Zeek (`notice.log`), outputting a 16-cell verdict matrix (`verdict-summary.md`) with 14-day forensic artifact archiving in CI.
- **Authenticated relay Trojan front discriminator (#64, PR #142).**
  Hardened the TLS Trojan front on `yip-rendezvous` against unauthenticated registration probes and false upgrades by introducing `Message::RegisterAuth` (tag 8, 41-byte wire layout) protected by a constant-time 128-bit BLAKE2s-MAC (`subtle::ConstantTimeEq`). In rootless mode, bare unauthenticated `Register` frames and forged MACs are silently demoted to `Classify::Decoy` ($p < 2^{-144}$). Dropped unauthenticated `RegisterAuth` arriving over direct UDP in `RendezvousServer::handle` to prevent packet reflection and memory DoS.
- **Relay fronting & transport hardening suite (#65, #63, #49).**
  Added per-connection token bucket rate limiting on the relay TLS front to mitigate denial of service (#65), pre-connected decoy backend sockets to eliminate silent-probe timing side-channels (#63), and enforced connection capacity caps with stalled handshake pruning in the QUIC transport (#49).
- **Data-plane obfuscation key rotation per epoch (#105).**
  Keyed data-plane obfuscation to Noise session epochs, trialing candidate keys on ingress and keying egress by the current active epoch, ensuring symmetric rotation across session rekeys.
- **Identity binding, CA trust anchors & discovery routing (#101, #102, #106).**
  Unified CA trust anchors across discovery and handshake verification, added endpoint probing with `PunchTo` reflection guards, and enforced `RegisterSigned` on the relay front in mesh mode.
- **Time-based anti-replay hardening & clock epoch initialization (#103, #104).**
  Introduced `tai64n_sub_duration`, rejected pre-boot replayed Inits on cold start, initialized rendezvous sequence numbers with wall-clock epoch ms, and rejected post-TTL `RegisterSigned` records.

### Performance
- **Configurable UMEM page pre-faulting (`MAP_POPULATE` vs lazy on-demand) & tunable `BatchUdpSocket` burst sizing (`crates/yip-io`, `bin/yipd`, `crates/yip-bench`, #173).**
  Added `UmemPoolConfig` and `UmemPool::new_lazy` / `with_config` / `new_slabs_with_config` to eliminate startup latency and resident set size (RSS) bloat on memory-constrained devices. Allowing on-demand lazy paging drops UMEM initialization time from 1,590.98 µs down to **7.25 µs (219.5x faster startup)** while retaining optional page pre-faulting (`pre_fault: true`) and physical memory page locking (`libc::mlock`) for zero-jitter bare-metal environments. Generalized `BatchUdpSocket::recvmmsg_batch<const N: usize>` and `sendmmsg_burst<const N: usize>` across const-generic burst sizes, adding `BATCH_SIZE_64 = 64` and `BATCH_SIZE_128 = 128` constants to maximize single-queue syscall amortization at 40G+ line rates. Added runtime environment control in `bin/yipd` via `YIP_UMEM_LAZY` and `YIP_UMEM_MLOCK`.
- **Per-core UMEM slab allocation & lock-free ring recycling for AF_XDP (`crates/yip-io`, `bin/yipd`, `crates/yip-bench`, #172).**
  Eliminated centralized free-list contention and cross-core MESI cache bouncing in AF_XDP kernel-bypass networking. Partitioned `UmemPool` into isolated, non-overlapping `UmemSlab`s (`UmemPool::new_slabs` / `create_slabs`) allowing worker threads to allocate and free chunks locally with zero atomic coordination. Added lock-free batch recycling (`UmemSlab::recycle_from_rings`) and batch population (`populate_fill_ring`), and vectorized `produce_batch` / `consume_batch` on all circular descriptor rings (`FillRing`, `CompletionRing`, `RxRing`, `TxRing`) using power-of-two mask and slice copying. Boosted circular ring batch throughput from 1,438 Mops/s to **4,057 Mops/s (0.25 ns/op)** and scaled 8-worker throughput to **19.60 Gbps (1.914 Mpps)** with 0 packet drops and 0 reordering.
- **Zero-allocation FEC reassembler hot path, in-place RS repair & flat `ObjectTable` (`crates/yip-transport`, `crates/yip-bench`, #171, PR #176).**
  Eliminated all per-packet heap allocations, `HashMap` lookups, and intermediate `Vec<Vec<u8>>` cloning from `FecReassembler::push()`. Pre-allocated contiguous object buffers with a 256-bit bitset (`seen_mask: [u64; 4]`), delivering incoming systematic source shards directly into pre-allocated memory slices (`payload[idx * shard_len ..]`) and extracting completed objects via `std::mem::take` and `truncate` with zero dynamic allocations. Introduced in-place Reed-Solomon packet loss repair (`reconstruct_missing_sources` & `decode_source_into` in `crates/yip-transport/src/rs.rs`), solving missing source shards directly into the pre-allocated payload buffer using a single scratch slice and eliminating the `Vec<Vec<u8>>` heap matrix. Replaced standard library `HashMap<u64, ObjState>` with `ObjectTable`, a flat contiguous open-addressing table featuring SplitMix64 fast hashing and backward-shift deletion with zero tombstones and zero runtime allocations during packet ingress and eviction. Added Criterion microbenchmark suite in `crates/yip-bench/benches/fec_reassemble.rs`, verifying a 3.1x speedup on clean $K=1$ packets (117.11 ns vs 361.98 ns, -67.6% latency), 4.0x speedup on clean $K=3$ objects (173.12 ns vs 690.73 ns, -74.9% latency), and 1.65x speedup on loss recovery under $K=3, R=1$ (631.83 ns vs 1.0401 µs, -39.3% latency).

### Added
- **Decentralized Threshold CA CLI & RPC daemon suite (`yip-ca dealer-gen`, `serve`, `enroll`, #39, PR #180).**
  Introduced `yip-ca dealer-gen` for generating *t*-of-*n* Shamir secret key packages and group public keys, `yip-ca serve --role coordinator` for the ROAST enrollment gateway, `yip-ca serve --role signer` for isolated policy-enforcing signer daemons with single-round preprocessed nonce pools (`frost_ed25519::round1::preprocess`), and `yip-ca enroll` for client certificate requests. Added interactive 3-round Distributed Key Generation (DKG) without a trusted dealer, zero-knowledge proactive polynomial share refreshing (epoch rotation), and lost-share repair (`RepairCoordinator` / `RepairShareHelper`). Added `bin/yipd/tests/run-netns-threshold-ca.sh` multi-namespace integration test verifying end-to-end 2-of-3 threshold issuance, verification, and data-plane ping across 4 isolated network namespaces.
- **FEC reassembly Criterion microbenchmark suite (`crates/yip-bench/benches/fec_reassemble.rs`, #171, PR #176).**
  Added isolated microbenchmark harnesses measuring clean-path reassembly latency ($K=1$ sub-symbol MTU-trimmed packets and $K=3$ multi-symbol objects) and packet-loss Reed-Solomon reconstruction latency ($K=3, R=1$).
- **Comprehensive documentation landing page & modular curriculum overhaul (`docs/`, `README.md`, #170, PR #175).**
  Overhauled the project documentation and root `README.md` to provide an accessible beginner onboarding pathway alongside deep technical specifications. Restored the comprehensive "Why yip Exists: The Problem with Traditional VPNs" motivation narrative explaining Mathis' formula for TCP throughput collapse under packet loss ($T \le \frac{MSS}{RTT} \times \frac{C}{\sqrt{p}}$) and yip's proactive in-flight Galois Field erasure repair. Added structured "When to Use yip / When Not to Use" guidelines, simplified 5-minute quickstarts, and audience-specific navigation paths (Operators, Developers, Researchers, Security Reviewers). Restructured technical internals into 6 standalone numbered guides in `docs/` (`01-getting-started.md`, `02-configuration.md`, `03-architecture.md`, `04-security-and-threat-model.md`, `05-benchmarking-and-performance.md`, `06-troubleshooting.md`, and `motivation.md`).
- **Zero-friction distribution & packaging suite (`contrib/`, `Dockerfile`, `install.sh`, `Cargo.toml`, `.github/workflows/release.yml`, #147).**
  Added standalone, statically linked musl distribution binaries (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) with zero runtime dynamic dependencies. Built a multi-stage production Dockerfile supporting both single-binary target builds (`yipd`, `yip-rendezvous`) with minimal alpine/musl layers. Implemented a turnkey POSIX-compliant 1-line installer (`install.sh`) featuring architecture detection (`x86_64`, `aarch64`), cryptographic SHA-256 checksum verification against official release manifests, non-root `sudo`/`doas` privilege handling, safe fallback directory overrides, and automated init service detection and configuration. Added a production-grade multi-init service suite in `contrib/` providing hardened systemd units (`yipd.service` and `yip-rendezvous.service`) with `LimitMEMLOCK=infinity`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_IPC_LOCK`, `DeviceAllow=/dev/net/tun rw`, and strict sandboxing (`ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`), alongside OpenRC service scripts (`contrib/openrc/`) and runit service directories (`contrib/runit/`). Configured `cargo-binstall` metadata in binary package manifests (`bin/*/Cargo.toml`) for direct binary installation from GitHub Releases. Created multi-arch GitHub Actions and Forgejo automated release pipelines (`.github/workflows/release.yml`, `.forgejo/workflows/release.yml`) cross-compiling static binaries, assembling tarballs, computing detached `SHA256SUMS`, and publishing artifacts on semver git tags.
- **Traffic-analysis defense configuration schema, micro-jitter queue & DPI validation (`bin/yipd`, `crates/yip-obf`, #11).**
  Added full configuration support for traffic-analysis defense presets (`traffic_defense = off | balanced | paranoid`) alongside granular configuration overrides (`defense_buckets`, `defense_cover_interval_ms`, `defense_cover_burst_max`, and `defense_jitter_max_ms`), enforced as mutually exclusive with `transport=quic` and `transport=tls`. Built an egress micro-jitter delay queue in `PeerManager` with a 1,024-packet capacity cap (`MAX_JITTER_QUEUE = 1024`) and an explicit flush-oldest guarantee under buffer overrun, preventing queue bloat and latency spikes while disrupting inter-packet arrival regularity. Clamped the event-loop poll timeout (`next_scheduled_egress_delay_ms`) across both single-threaded and multi-queue sharded runtimes to enforce timely jitter drain deadlines. Implemented comprehensive multi-engine DPI validation in network namespaces (`tests/tunnel_netns.rs`, `run-netns-tunnel.sh`) asserting discrete packet size bucketing, active decoy suppression, and zero leakage into TUN device interfaces.
- **Data-plane windowed loss calculation, 8-contender harness & UDP-under-loss evaluation (`bin/yipd`, `crates/yip-transport`, `crates/yip-bench`, #11).**
  Replaced historical `sent_log` total residency denominator with exact windowed sequence ranges $(H_{\text{prev}}..H_{\text{curr}}]$ via `SentLog::count_classes_in_range`, preventing multi-second history from skewing loss feedback fractions on burst transmissions. Sized `LossDetector` window to 4,096 entries (matching `SENT_LOG_CAPACITY`), documented multi-symbol partial-receive promotion semantics, and verified extreme-reordering spurious NACK drop invariants in `DataPlane`. Expanded comparative benchmark suite (`crates/yip-bench/tests/run-iperf-compare.sh`, `crates/yip-bench/setup-contenders.sh`) to evaluate 8 contenders (`yip`, `wireguard`, `amneziawg`, `openvpn`, `n2n`, `zerotier`, `tailscale`, `netbird`) across dual TCP goodput and UDP-under-loss (`iperf3 -u`) sweeps with graceful netns auto-detection, local air-gapped controller isolation, and a turnkey contender setup script. Parameterized benchmark runners (`run-compare.sh`, `run-iperf-compare.sh`, `run-wan-bench.sh`) for configurable `PING_COUNT` (supporting 1,000 pings at 5ms intervals with fractional percentage parsing to tighten netem variance to ±0.1%).
- **SipHash-1-3 & zero-alloc stack arrays for wire header auth (`crates/yip-wire`, `crates/yip-bench`, #58).**
  Replaced `SipHasher24` with `SipHasher13` for packet coverage authentication and header protection mask generation, cutting scalar MAC CPU time by ~45% (~4% total receiver CPU saved in CPU-bound regimes). Replaced dynamic `Vec<u8>` concatenation in `deframe` with streaming multi-slice hashing (`hasher.write(header); hasher.write(payload);`) and replaced dynamic keystream vectors with stack-allocated `[u8; HEADER_LEN]` arrays (`header_mask`), achieving zero intermediate heap allocations on both ingress and egress wire processing and enabling $O(1)$ zero-allocation rejection of forged packets.
- **MTU-aware packetization & in-band PLPMTUD (`crates/yip-transport`, `crates/yip-device`, `bin/yipd`, #59).**
  Implemented effective shard length ($L_{\text{eff}} = \min(\text{object\_size}, \text{symbol\_size})$) wire-trimming and last-symbol trimming in `FecEncoder` and `FecReassembler`, eliminating wire padding bloat and SIMD matrix work on sub-symbol packets while collapsing standard 1400–1500B packets into a single $k = 1$ source symbol. Added `SIOCSIFMTU` configuration to `TunTap` and daemon `--mtu` options with safe WAN defaults (1400B). Built in-band PLPMTUD (RFC 8899) control frames (`MtuProbe`, `MtuProbeAck`) with a 4-tier discrete search ladder (`1120`, `1320`, `1400`, `1530`) and instant fallback to floor on path roaming and blackhole loss.
- **Zero-copy datapath egress in `io_uring` driver (`crates/yip-io`, #11).**
  Eliminated redundant `pkts.to_vec()` heap vector allocations in `handle_dispatch_udp` for both `DispatchOut::Udp` and `DispatchOut::Both` paths in `crates/yip-io/src/uring.rs`. Passes the existing borrowed datagram slice directly to `queue_udp_batch_tagged`, achieving zero-allocation datagram forwarding on the `io_uring` hot path.
- **Bidirectional flow accounting in traffic classifier (`crates/yip-transport`, `bin/yipd`, #11).**
  Added canonical symmetric 5-tuple canonicalization to `FlowKey` and wired decrypted ingress packet observation in `DataPlane::on_udp_datagram` via `Transport::observe_ingress`. Both forward transmission and return traffic (such as return TCP ACKs and reverse RTP media bursts) now update the shared EWMA packet size and packet rate estimator, accelerating `MIN_PACKETS` convergence and enabling symmetric traffic classification across interactive, default, and bulk traffic flows.
- **Deadline-based FEC reassembly eviction & late symbol tombstoning (`crates/yip-transport`, `bin/yipd`, #11).**
  Added per-object deadline tracking (`expires_at_ms = first_seen_ms + deadline_ms`) to `FecReassembler` in `crates/yip-transport`. Eagerly evicts expired FEC reassembly state on incoming symbols and during FIFO queue maintenance, tombstoning expired objects to free symbol shard buffers immediately while preventing late trailing parity bursts from resurrecting expired `object_id`s or causing head-of-line blocking across traffic classes (`Realtime`, `Default`, `Bulk`).
- **Zero-allocation egress buffer scavenging under obfuscation (`crates/yip-obf`, `bin/yipd`, #11).**
  Introduced in-place envelope obfuscation `yip_obf::obfuscate_into` using SipHash-CTR block stream generation directly in-place without vector allocation. Scavenged TUN and tick egress datagrams in `PeerManager` via scoped `std::mem::take` and buffer ping-pong swapping (`obf_scratch`), eliminating heap vector allocations on the steady-state obfuscated data-plane hot path.
- **P99 tail latency & jitter under loss benchmarks (`assets/bench-latency-jitter.svg`, #148).**
  Extended `crates/yip-bench/generate-graphs.py` to deterministically render P99 tail latency and jitter envelopes across 0% to 10% packet loss. Demonstrates systematic Cauchy Reed–Solomon FEC eliminating multi-RTT ARQ timeouts and head-of-line blocking, maintaining a flat ~62ms P99 round-trip latency under 10% loss while WireGuard and OpenVPN spike to 180–235ms+.
- **Deterministic wire format & cryptographic ceremony diagram generator (`crates/yip-bench/generate-wire-format.py`, `assets/wire-format.svg`, #148).**
  Created a standalone standard-library SVG generator rendering a comprehensive 4-panel cryptographic diagram: SipHash-CTR keyed header protection and anti-DPI datagram framing, sub-1,200B post-quantum hybrid handshake framing (`Noise_IKpsk2` + ML-KEM-512) with deadlock-free outer decapsulation and FIPS 203 §7.2 modulus checks, 120s epoch ratchet overlap with zero in-flight dropped packets, and BLAKE2s-128 cryptographic node addressing (`fd00::/8`). Gated in CI workflows via `--check` freshness assertions.
- **Continuous mutation testing rigor showcase (`cargo-mutants`, #148).**
  Showcased a 100.0% mutation score across 1,020 systematically generated mutations in all 6 core logic and control crates (`yip-wire`, `yip-crypto`, `yip-transport`, `yip-obf`, `yip-membership`, `yip-rendezvous`) with 0 surviving mutants, verifying comprehensive test suite sensitivity against boundary operator shifts, condition inversions, arithmetic deltas, and zeroed secrets.
- **Engineering deep dives & academic literature review (#148).**
  Synthesized an academic literature bibliography in `README.md` contextualizing `yip`'s architecture within foundational research across the Noise Protocol Framework, post-quantum WireGuard, Galois Field Cauchy erasure coding, Linux kernel-bypass networking (eBPF XDP / AF_XDP), and anti-DPI active probing defense.
- **Automated WAN benchmark harness & ephemeral AWS multi-region testing (#109).**
  Implemented an automated, end-to-end multi-region WAN benchmarking suite in `crates/yip-bench/wan/`. Features ephemeral AWS EC2 orchestration (`aws-up.sh` / `aws-down.sh`) provisioning isolated `t4g.small` Debian 13 instances across two regions with zero persistent cloud spend, static VPS host integration (`wan.env`, `provision.sh`), a unified 4-tunnel comparative test matrix (`run-wan-bench.sh`) evaluating baseline unencapsulated IP, `yip` (systematic Reed–Solomon FEC over GF(256)), kernel WireGuard, and OpenVPN under 0–10% packet loss, automated Markdown result reduction (`collect.sh` -> `RESULTS.md`, `history.csv`, `readme-snippet.md`), and a scheduled / dispatchable GitHub Actions CI workflow (`.github/workflows/wan-benchmark.yml`) with credential guards, automatic teardown traps, and git commit integration.
- **Headless mode & UNIX domain control socket (`yip-ctl`, #124).**
  Added a UNIX domain control socket JSON server (`/var/run/yipd.sock`) and `yip-ctl` CLI interface for live, zero-downtime daemon inspection and dynamic peer addition/removal (`add_peer`, `remove_peer`, status, counters).
- **Multi-peer TLS transport multiplexing (#136, PR #139).**
  Implemented multi-peer TLS support with dynamic epoll token registration (`wait_tokens`), role assignment, and multiplexed ingress/egress polling in `bin/yipd/src/tls.rs`, allowing multiple concurrent TLS-mimicking peers to communicate through a single daemon instance.
- **Relayed gossip convergence (#40, PR #134).**
  Enabled rendezvous-blinded nodes to ingest membership gossip and emit relay-wrapped gossip replies, ensuring complete private mesh convergence across NAT-isolated topologies.
- **Quality gates control plane coverage floor & mutation testing widening (#107, PR #141).**
  Enforced a 90% line-coverage floor in CI across `bin/yipd`'s control plane routing, peer manager, rekeying, and membership logic (`--fail-under-lines 90`). Widened automated mutation testing (`cargo mutants`) to cover `yip-obf`, `yip-membership`, and `yip-rendezvous` alongside `yip-wire`, `yip-transport`, and `yip-crypto`, archiving `mutants.out/` artifacts for 14 days.

### Refactored
- **Modularization of `yip-utls/src/stream/` (#108, PR #140).**
  Decomposed the monolithic 3,450-line `crates/yip-utls/src/stream.rs` into focused submodules: `record.rs` (record-layer codecs and framing), `cert.rs` (certificate chain decoding and SPKI extraction), `sig.rs` (signature verification and REALITY binding), `flight.rs` (flight shape scanning and emission), and `tests.rs` (mock server loopback integration suites), maintaining strict `#![forbid(unsafe_code)]`.
- **Peer manager test extraction (#120, PR #135).**
  Extracted monolithic unit test suites from `bin/yipd/src/peer_manager/mod.rs` into a dedicated `peer_manager/tests.rs` submodule.
- **Test hygiene & roaming positive witness (#110, PR #138).**
  Added positive witness tests verifying authenticated endpoint roaming in routing, and purged 7 dead netns test scripts and obsolete nDPI wrappers.
- **TLS transport pump hardening & handshake deadlines (#61, PR #137).**
  Enforced inner handshake timeout deadlines in the TLS pump to mitigate slow-loris connection hanging, and wired `is_peer_established` tracking in `PeerManager`.

- **Handshake anti-replay + authenticated endpoint (#34, PR #99).** The
  Noise-IK `msg1` now frames a TAI64N timestamp alongside the existing cert
  inside the encrypted handshake payload; a freshness-gate check replaces the
  old age gate, and a peer's endpoint is learned **only from a fresh `Init`**.
  This closes an endpoint-hijack-via-replay vector: a captured `Init` replayed
  later could previously rebuild session state and redirect a peer's outbound
  traffic. The earlier #36 cold-start relay-rebuild path is retired in favor
  of this freshness gate (a stale/replayed `Init` is rejected outright rather
  than triggering a rebuild).
- **Signed rendezvous registration + authenticated endpoint roaming (#37 +
  M2, PR #100).** A `yip-rendezvous` server started with `--roots
  <path> --network-id <hex32>` now enters mesh mode and rejects any
  registration that doesn't carry a `RegisterSigned` record verified against
  the root set's CA keys — closing registration-squatting/overwrite, where an
  unauthenticated actor could previously claim another node's rendezvous slot
  and redirect its traffic. Endpoint roaming (M2) is now itself
  authenticated: a peer's stored endpoint updates only after an inbound
  datagram passes AEAD authentication and the anti-replay window (WireGuard's
  roaming model), including the in-flight-rekey and relay-adoption edge
  cases. Exercised end-to-end by netns tests asserting a forged registration
  is refused and the legitimate node stays reachable.
- **Punch→relay escalation always draws a fresh ephemeral (#116, PR #117).**
  The `#34` freshness gate requires a Punch→Relay path re-target to draw a
  **fresh** Noise ephemeral; a preserved (retransmitted) ephemeral is a bare
  replay a captured `Init` could ride to force a relay downgrade. The
  escalation only redrew when it fired *before* the peer was flagged
  relay-reached — but an inbound relayed packet (`on_relayed`) can set that
  flag first, and the old guard then skipped the escalation and retransmitted
  the **same** punch ephemeral over the relay. This was intermittent and
  race-dependent (the path-switch money test failed on `main` whenever the
  relayed packet won the race). The escalation now keys on the in-flight
  `Init`'s own relay origin rather than the peer's relay flag, so a fresh
  ephemeral is drawn regardless of when the flag flipped, while a relay `Init`
  already in flight is still merely retransmitted (no ephemeral churn).
  Covered by a deterministic regression test.

- **Line-rate offload, rateless RLNC & kernel-bypass acceleration (Regime F):**
  Introduces rateless Random Linear Network Coding, WebAssembly SIMD128 vectorization, dual-stack outer IPv4/IPv6 eBPF steering, 64 KB TUN GSO/GRO super-packet offload, and deterministic cross-shard ARQ loss recovery routing:
  - **Rateless RLNC Engine (`crates/yip-transport`):** Streaming fountain coding over $GF(2^8)$ with deterministic SplitMix32 coefficient generation, non-zero guarantee, and incremental Gaussian elimination decoding (`consume_coded_symbol`) with rank tracking and back-substitution symbol extraction (`extract_source_symbols`). Achieves **374.8 ns / symbol** (**32.02 Gbps** line rate at $W=8$), **711.9 ns** at $W=16$ (16.86 Gbps), and **1,400.9 ns** at $W=32$ (8.57 Gbps). Ingestion through incremental GE achieves **11.44 Gbps** ($W=8$) and full round-trip block decoding yields **9.70 Gbps goodput** ($W=8$).
  - **WebAssembly SIMD128 Vectorization (`crates/yip-transport`):** Vectorizes Galois Field arithmetic on WebAssembly via `core::arch::wasm32` `v128` intrinsics (`i8x16_swizzle`, `v128_xor`, `v128_load`, `v128_store`), wired directly into `mul_add_row` tiered dispatch.
  - **Dual-Stack Outer IPv4/IPv6 eBPF Hardware Steering (`crates/yip-io`):** Expanded verifier-compliant eBPF XDP filter inspecting outer Ethernet protocols (`0x0800` IPv4 and `0x86dd` IPv6) and UDP ports, directly steering tunnel packets to core-pinned AF_XDP rings via `bpf_redirect_map` with graceful unprivileged fallback.
  - **TUN GSO/GRO 64 KB Super-Packet Offload (`crates/yip-io`, `bin/yipd`):** Integrated `virtio_net_hdr` (`TUNSETVNETHDRSZ`) 64 KB super-packet slicing (`slice_gso_payload`, `split_gro`) and coalescing, reducing kernel syscall context switches by up to 40x on the TUN datapath.
  - **Deterministic Cross-Shard ARQ Loss Recovery Routing (`bin/yipd`):** Solved multi-queue packet loss recovery drops by implementing `shard_for_fec_control(payload, num_shards)` to demux `Control::LossFeedback` frames and route them across lock-free SPSC channels (`ShardMsg::ArqFeedback`) directly to the originating encoder worker shard.
- **Poly-vector SIMD & multi-queue worker sharding (Regime E, #129):**
  Introduces poly-vector Galois Field arithmetic across hardware instruction sets, single-peer multi-queue TUN worker sharding, and live WireGuard parity validation:
  - **Poly-Vector SIMD Galois Field Engine (`crates/yip-transport`):** Extends $GF(2^8)$ matrix multiplication beyond AVX2 to a complete architectural hierarchy: hardware GFNI affine transformation (`_mm_gf2p8affine_epi64_epi8`, 33.1 ns / 362.61 Gbps, 61.0x speedup), AVX-512BW (33.2 ns / 361.70 Gbps, 60.85x speedup), SSSE3 (59.1 ns / 203.17 Gbps, 34.18x speedup), and ARM NEON on aarch64, slashing Cauchy Reed-Solomon block encoding ($K=10, M=4$) to **1.71 µs** (**70.21 Gbps**, 122.1 ns/packet).
  - **Single-Peer Multi-Queue TUN Worker Sharding (`bin/yipd`):** Fully connects `shards = N` to Linux `IFF_MULTI_QUEUE` TUN endpoints, running concurrent core-pinned worker loops processing independent multi-queue file descriptors.
  - **Monotonic Stride Nonces & Sharded Object ID Isolation:** Implemented per-worker object ID stride interleaving (`FecEncoder::set_shard`) eliminating duplicate object IDs across parallel workers, along with forward-monotonic alignment in `ReplayWindow::set_stride` to prevent nonce collisions and out-of-order drops.
  - **Kernel TUN Checksum Offload Handling:** Configured `want_vnet_hdr = false` on multi-queue TUN creation to guarantee full in-kernel L4 TCP checksum calculation without offload drops.
  - **Live WireGuard Parity Netns Benchmark:** Validated live parity with `shards = 4` across network namespaces against in-tree kernel WireGuard (`wg0`), measuring 0.57 Gbps baseline TCP throughput, 2.120 ms p99 latency, and robust multi-core packet scheduling.
- **Zero-overhead ultra-low latency & line-rate acceleration (Regime D, #128):**
  Introduces AVX2 SIMD Galois Field vectorization, self-contained kernel eBPF XSK redirect drivers, and adaptive dynamic busy-polling:
  - **AVX2 SIMD Cauchy Reed-Solomon Engine (`crates/yip-transport`):** Vectorizes $GF(2^8)$ matrix operations via 256-bit nibble shuffle table lookups (`_mm256_shuffle_epi8`) with transparent runtime CPU feature dispatch to pure-Rust scalar fallback, slashing vector row multiplication latency down to **36.6 ns / packet** (**51.28x speedup**, 35.62 GiB/s) and systematic Cauchy block encoding down to **49.3 ns / packet** (**73.48x speedup**), completely eliminating FEC compute overhead as a line-rate bottleneck.
  - **Self-Contained eBPF XSK Redirect Driver (`crates/yip-io`):** Embedded minimal eBPF XDP redirect driver and `XSKMAP` filter loaded via direct Linux kernel ABI syscalls (`libc::SYS_bpf`) steering matching tunnel UDP datagrams directly into AF_XDP ring queues at the NIC driver layer, bypassing `sk_buff` kernel allocations, with transparent fail-soft fallback.
  - **Adaptive Dynamic Busy-Polling Loop (`bin/yipd`):** Configurable 50 µs hysteresis busy-polling window (`YIP_BUSY_POLL_US`) spin-polling descriptor and socket queues with zero syscalls under active traffic bursts to eliminate 1.5–3.5 µs kernel scheduler wakeup latency, gracefully yielding to low-power `epoll_wait(10)` during idle periods.
  - **Multi-Core & Parity Performance:** Scales AF_XDP multi-core throughput to **40.27 Gbps (3.933 Mpps)** across 8 cores with 0 packet drops and 0 TCP reordering; live network namespace WireGuard parity benchmark verifies **1.05 Gbps** baseline goodput (0.510 ms p99 RTT) and **5.33x higher goodput** under 5% channel packet loss (0.80 Gbps vs 0.15 Gbps).
- **Kernel-bypass zero-copy I/O tier (AF_XDP / Way C) & WireGuard parity suite (#127):**
  Introduces an ultra-high-throughput Linux `AF_XDP` driver and comprehensive head-to-head WireGuard parity benchmark suite:
  - **Shared Memory Allocator (`UmemPool`):** Page-aligned chunk memory allocator in `crates/yip-io` managing ring-buffered frame memory buffers with intra-chunk bounds checking and lock-free recycling.
  - **Circular Descriptor Queues:** Lockless power-of-two descriptor rings (`FillRing`, `CompletionRing`, `RxRing`, `TxRing`) with bitwise masking indexing for modular wraparound past `u32::MAX`.
  - **Three-Tier Opportunistic Fallback:** `XskSocket::bind_opportunistic` attempts physical hardware direct NIC DMA (`XDP_ZERO_COPY`), falls back to virtual driver copy emulation (`XDP_COPY`), and gracefully degrades to unprivileged vectorized `BatchUdpSocket` (`recvmmsg`) without panics.
  - **Worker Datapath In-Place AEAD:** Zero-copy packet reception in `bin/yipd/src/sharding.rs` feeding `manager.on_udp` directly from UMEM memory slices while strictly preserving `#![forbid(unsafe_code)]` in the daemon binary.
  - **Zero-Copy In-Place Cipher (`ChaCha20Poly1305Cipher`):** `seal_in_place` and `open_in_place_with_window` in `crates/yip-crypto` operating directly on mapped chunk memory buffers.
  - **Microbenchmark Scaling (`crates/yip-bench/benches/af_xdp_scale.rs`):** Measures UMEM chunk alloc/free (643 Mops/s), ring queue batch throughput (1.79 Gops/s), and scales throughput up to **31.36 Gbps / 3.06 Mpps** across 8 cores with 0 packet drops and 0 TCP reordering.
  - **Head-to-Head WireGuard Parity Netns Benchmark (`bin/yipd/tests/run-netns-wireguard-comp.sh`):** Live side-by-side benchmark with Linux kernel WireGuard (`wg0`) demonstrating that under 5% channel packet loss, WireGuard collapses to 0.19 Gbps (down 93.2%) while `yip` sustains 0.78 Gbps (**4.1x higher goodput**) with flat p99 tail latency.
- **Multi-core throughput sharding & single-flow line-rate scaling (Way A, Regime B & B+, #10, #28, PR #125):**
  Scales WireGuard throughput across all physical CPU cores up to line rate (over **21.5 Gbps / 2.1 Mpps** on 8 worker threads) with 0 packet drops, 0 TCP reordering, and zero fast-path lock contention:
  - **Way A (Multi-Peer Engine Sharding):** Multi-queue TUN support via Linux `IFF_MULTI_QUEUE` (`crates/yip-device`), cache-line padded lock-free SPSC ring buffers (`crates/yip-io`), deterministic consistent destination address and peer key mapping (`shard_for_addr`, `shard_for_pubkey`), and `SO_REUSEPORT` socket binding.
  - **Regime B (Single-Peer Multi-Core Pipeline):** 131,072-bit circular replay window (`crates/yip-crypto`) absorbing >3.28 ms of inter-core jitter at 40 Mpps; lock-free `ChunkedNonceDispenser` (`crates/yip-io`) claiming nonces in 64-unit blocks with 0 atomic operations on the dispensing path, eliminating MESI cache bouncing; inner 5-tuple extraction (`FlowTuple`) pinning packets to shards for strict monotonic FIFO delivery (0 TCP out-of-order deliveries); 64-port dual-stack UDP egress pool (`port::bind_udp_egress_pool`) steering remote NIC RSS; and 20 Hz coalesced cadence timers eliminating vDSO clock query overhead on high-packet paths.
  - **Regime B+ (Ultra-Low Latency & Vectorized Multi-Core Pipeline):**
    - **Bidirectional symmetric flow hashing:** Canonical endpoint sorting `min((src_ip, src_port), (dst_ip, dst_port))` pins both forward data and return TCP ACKs to the identical physical worker core, eliminating cross-core cache invalidation and slashing round-trip latency.
    - **FEC object affinity:** Deterministic wire frame demuxing by `conn_tag ^ object_id` pins 100% of source and Cauchy Reed–Solomon repair symbols to the same worker core for zero-jitter, in-cache FEC reassembly.
    - **Vectorized socket I/O engine:** `BatchUdpSocket` wraps `libc::recvmmsg` and `libc::sendmmsg` for 32-datagram bursts per syscall in `crates/yip-io`, reducing syscall transitions by 32×.
    - **Opportunistic UDP GSO offload:** Probes and configures kernel `UDP_SEGMENT` segmentation offload for bulk superpacket transmission with automatic transparent fallback.
    - **Adaptive cache-local replay window:** Dynamic profile sizing (`Standard` 1 KB / 8,192 bits for tight L1/L2 cache locality; `HighThroughput` 16 KB / 131,072 bits for burst jitter absorption) with lock-free promotion preserving all previously seen counters.
- Classical session rekey + epoch handling (milestone 9a, #9, PR #90):
  established sessions now rotate keys roughly every **~120 s** via a
  winner-initiates, one-in-flight rekey exchange (`EpochSet`:
  current/next/previous epochs, WireGuard-style confirmed-switch), with the
  losing side falling back cleanly on a race. Visible on the wire as a
  connection-tag rotation; verified with a loss-free netns rotation test.
- Relay-path rekey completion (#91, PR #92): the 9a rekey exchange, until now
  gated off for relayed peers, completes over the blind relay too
  (`relayed_handshake_init`/`relayed_handshake_resp` cores), preserving FEC
  fate tagging through the relay wrap/unwrap. Previously a relayed session
  simply never rekeyed.
- **REALITY.3–5d** (PR #83, PR #88 — PR #88's branch is named "follow-up
  cleanups" but actually carries REALITY.5b–5d): the Xray-REALITY relay
  transport's authenticated-serving path is now feature-complete. REALITY.3
  finished the server's stolen-cert forging (AIA extension copying, a
  per-SNI anti-replay guard on the auth seal, `--reality-cert-refresh-secs`/
  `--reality-cert-max-stale-secs` staleness bounds). REALITY.4a/4b wired up
  the `yipd` client side: `rendezvous=reality://host:port?pbk=&sid=&sni=`
  dials the relay with a Chrome-faithful crafted ClientHello, and `verify=`
  (default `on`) adds explicit client-side relay verification (pinned leaf
  key + `CertificateVerify` check derived from the shared seal secret) so a
  wrong `pbk`/relay key fails closed with a long jittered backoff instead of
  hammering the wrong host. REALITY.5a–5d then replaced the relay's
  authed-connection TLS serving with a hand-rolled, byte-matching TLS 1.3
  server flight (`yip-utls`'s `RealityStream`) built from a captured template
  of the real destination's own handshake shape — **dropping BoringSSL
  forged acceptors from the authed-serve path** (BoringSSL/`cmake` remain a
  build dependency overall, for the unauthenticated-splice path and
  `transport=tls`). Exercised end-to-end by `run-netns-reality-relay.sh` and
  `run-netns-reality-5d.sh`, including wrong-`pbk` and wrong-relay-key
  negative tests. See `docs/configuration.md` for the full `reality://` /
  `--reality-*` flag reference.
- `#59` MTU-aware packetization investigation findings + measurement tooling
  (PR #94) — **documentation/investigation only**, no code or wire change.
- REALITY.2 (anti-DPI): new pure-Rust `yip-utls` crate — a uTLS-equivalent
  REALITY client that crafts a **byte-faithful latest-Chrome (150) ClientHello**
  (with our own X25519 `key_share` and a REALITY auth seal in `legacy_session_id`)
  and completes a **TLS 1.3 handshake to an application-data stream**, entirely in
  safe Rust (`ring` + `x25519-dalek` + `chacha20poly1305` + `ml-kem`; no Go, no
  BoringSSL, `#![forbid(unsafe_code)]`). The crafted hello is locked to the real
  Chrome JA4 (`t13d1516h2_8daaf6152771_806a8c22fdea`) by a CI diff test, permutes
  its extension order per connection like real Chrome (so JA3 varies), and includes
  a genuine **X25519MLKEM768 post-quantum hybrid** key — the client completes the
  real ML-KEM-768 + X25519 hybrid handshake (verified live against Cloudflare, which
  selects it). The REALITY auth seal/open is now a shared codec used by both this
  client and the `yip-rendezvous` relay (REALITY.1). Standalone library — wired into
  yipd in REALITY.4.
- REALITY-style TLS front for the relay, server side (anti-DPI milestone
  REALITY.1): `yip-rendezvous`'s `--listen-tcp` TLS front gains an opt-in
  full Xray-style REALITY mode — `--reality-dest <host:port>`,
  `--reality-private-key <hex64>`, `--reality-short-id <hex16>` (repeatable),
  `--reality-server-name <name>` (repeatable). The relay reads the raw TLS
  `ClientHello` off the socket *before* terminating TLS and checks for a
  REALITY auth seal — an X25519-ECDH-keyed ChaCha20-Poly1305 seal carried in
  `legacy_session_id`, validated against the relay's REALITY private key, the
  configured `short_id`s, and a ±10-minute timestamp freshness window.
  Authenticated connections are served the relay tunnel (TLS terminated with
  the configured cert, same as the 3c.3 front below); everything else — an
  active prober, a scanner, a plain browser, or any connection without valid
  auth, including malformed/oversized TLS records — is **transparently
  spliced to a real upstream site** (`--reality-dest`, e.g.
  `www.apple.com:443`), replaying the bytes already read, so the prober
  completes a genuine handshake with the real site and sees *its* real cert.
  `--reality-dest` **supersedes `--decoy`** (the 3c.3 self-hosted-backend
  Trojan model) when both are given. **Server side only:** the yip client
  that embeds REALITY auth into its ClientHello is milestone REALITY.2, not
  yet shipped — until it lands, no production client authenticates and the
  relay forwards every live connection to `dest`.
- Port plausibility (anti-DPI 3d, R8/#45): `listen` is now optional and
  auto-defaults every transport to 443 (443/TCP for `tls`, 443/UDP for
  `quic`/`raw`) — the single least-suspicious port — falling back to 8443
  with a warning when binding 443 is denied (grant `CAP_NET_BIND_SERVICE`).
  yipd (and `yip-rendezvous`) warn at config load when a port is a known
  DPI-fingerprinted VPN default (51820/1194/500/4500/1701/1723/655);
  `example.config` no longer ships WireGuard's 51820. Fixes the port-match
  tell (#45).
- REALITY-style Trojan relay front (anti-DPI milestone 3c.3): `yip-rendezvous`
  gains an opt-in TCP/TLS listener (`--listen-tcp`/`--tls-cert`/`--tls-key`/
  `--decoy`) that terminates **real-cert** TLS and routes a fresh, obfuscated
  `Register` (now carrying a monotonic `counter` for replay rejection) to the
  relay tunnel, while transparently reverse-proxying every other connection —
  active probes, scanners, plain browsers — to a real decoy site, so the relay
  is indistinguishable from an ordinary HTTPS server to anyone without
  `obf_psk`. `--obf-psk` is now **required** with `--listen-tcp` (it is the
  tunnel discriminator). `tokio` is added to `yip-rendezvous` — the control/
  relay tier only; the `yipd` data plane stays 100% async-free. **New build
  dependency: `cmake` + a BoringSSL compile, now also required to build
  `yip-rendezvous`** (already required for `yipd` since 3c.2). The `yipd`
  client that dials this front (`rendezvous = "tls://host:443"`) is milestone
  3c.4, not shipped here.
- TLS relay-dial client (`rendezvous = tls://host:443`, anti-DPI 3c.4): a
  `yipd` node reaches the 3c.3 relay over a persistent browser-parrot TLS
  connection (a dedicated thread; the data plane stays tokio-free) and relays
  the unchanged inner protocol through it — so two UDP-blocked peers can
  tunnel to each other. Requires `obf_psk`; poll-driver-only; straight-to-relay
  (no Direct/UDP-punch).
- TLS-over-TCP mimicry transport (`transport=tls`, anti-DPI milestone 3c.2):
  carries the **unchanged** inner yip protocol (Noise-IK, FEC, AEAD) inside a
  real TLS 1.3 connection over TCP/443 with a **browser-parrot ClientHello**
  (BoringSSL via the `boring` crate, GREASE-enabled — a Chrome-shaped JA3/JA4,
  not a Rust-TLS fingerprint), so yip survives UDP-blocked networks and
  classifies as ordinary browser HTTPS. Datagrams are framed length-prefixed
  over the TLS byte-stream; the client/server role is a deterministic
  static-key tiebreak; teardown reconnects with backoff. Opt-in **last-resort**
  path (TCP head-of-line blocking, no FEC benefit — trades yip's latency
  identity for reachability); **mutually exclusive with `obf_psk`**; the
  default raw-UDP path and the `quic` costume are unchanged. New config keys
  `transport=tls` and `tls_sni` (default `www.apple.com`). **New build
  dependency: `cmake` + a BoringSSL compile** (required whenever `yipd` is
  built).
- L2 TAP tunnel mode in `yipd`: config now supports `device_kind=tap` for
  Ethernet (L2) tunnel interfaces; `device_kind=tun` remains the default for
  IP (L3) mode.
- io_uring Phase B driver (`UringDriver`): a single-ring (UDP+TUN) io_uring data
  loop, available **opt-in** via `YIP_USE_URING=1` (the **default is the epoll
  `PollDriver`**). netns CI runs all tunnel tests under **both** drivers. The
  opt-in path was hardened to match `PollDriver`'s robustness contract: `EINTR`
  on the blocking ring wait is retried (a signal no longer tears down the tunnel),
  and non-GSO send-completion errors drop on transient buffer pressure but
  propagate genuinely fatal errors (TUN writes always drop) instead of being
  swallowed forever. (Latency tuning — where io_uring goes from regressing to
  *beating* epoll via adaptive busy-poll — is in the "io_uring driver RTT work"
  entry under Changed; GSO throughput batching is the "io_uring GSO batching"
  entry under Changed.)
- `docs/configuration.md`: a single reference for everything `yipd` reads at
  startup — config-file keys (`device_kind`, keys, endpoints…), the
  `YIP_USE_URING` / `YIP_URING_BUSYPOLL` env knobs, and CLI flags — linked from
  the README.
- Single-threaded data loop (Phase A): replaced the two-thread `Arc<Mutex>`
  data plane with a mutex-free `DataPlane` driven by an `epoll` `PollDriver`
  (io_uring driver to follow). Removes per-packet lock/handoff overhead — tunnel
  RTT ~0.51 ms -> ~0.36 ms; throughput holds. No wire change.
- Adaptive loss-feedback loop + reactive ARQ. The receiver detects post-FEC
  residual loss as gaps in the object counter and reports it (with NACKs) in an
  authenticated `Control` packet; the sender attributes loss per class and drives
  the repair controller. ARQ-eligible (`Bulk`) flows on a clean link now decay
  their repair ratio to **zero**, activating the FEC-encode bypass — clean-link
  single-stream TCP rises from ~273–285 to ~457 Mbit/s. On loss the controller
  re-arms FEC instantly and NACKed `Bulk` objects are retransmitted with fresh
  RaptorQ repair symbols (reusing the original object id); `Realtime`/`Default`
  flows keep a proactive floor and are not retransmitted. New `yip-transport`
  modules: `feedback` (`LossReport`), `lossdetect` (`LossDetector`), `retxbuf`
  (`RetxBuffer`), plus `Transport::repair_object`.

### Fixed
- **Privileged CI jobs declared none of the tooling they drive (PR #156).**
  `catthehacker/ubuntu:act-22.04` — the image every Forgejo Actions job runs
  in — ships no `ip`, `tc`, `ping`, `tcpdump`, `iperf3` or `wg`, and its
  `PATH` already includes `/usr/sbin` and `/sbin`, so these were missing
  packages and never a PATH problem. `netns-tunnel-test` and
  `dpi-undetectability` died at `run-netns-tunnel.sh:86` and
  `run-ndpi-oracle.sh:129` with `ip: command not found`; every retry failed
  identically because the fault was deterministic. `netem-comparison` had
  `ip` only as a transitive *Recommends* of `wireguard-tools` — not a
  dependency — and broke the day that resolution changed. Each job now
  installs what its harness scripts actually run, sized from every script the
  job drives rather than the one that happened to fail first. Also: the scp
  harness creates `/run/sshd` before starting `sshd` (the package postinst
  normally does, but the image ships `sshd` without having run it and `/run`
  is a fresh tmpfs per container), and `start_sshd` now prints sshd's log and
  exit status on failure instead of leaving `-E "$logfile"` output in a file
  the cleanup trap deletes — which is why that failure had surfaced only as
  `harness failed`. A stale comment claiming `tcpdump` was "preinstalled on
  the runner image" is corrected; that belief is why it was never declared.
- **`hardening.41` cert-revocation gave discovery less time than it needs
  (PR #158, #157).** `CERT_A_SECS` was 60 and the establish loop stops 5s
  before expiry to keep the "still valid" invariant honest, leaving a 55s
  convergence window — while `run-netns-discovery.sh:287` documents gossip
  warm-up as needing "up to a 60s budget". The test allocated less time than
  its own sibling says the thing it waits for can take, so a green run was
  one that happened to converge early. Raised to 150s (~2.5x the documented
  worst case); the assertion is unchanged, since the cert still expires
  mid-test.
- Session-lifecycle hardening (#36 path-switch re-handshake + #41 cert
  revocation, PR #95): a path-switch (roaming) no longer discards the
  in-flight handshake ephemeral, both initiator- and responder-side relay
  adoption are covered for a relayed cold-start retransmit, and mesh peers
  now get a periodic cert-liveness sweep plus a re-verify-on-rekey-`Init`
  gate (both exempting root nodes) — so a revoked member's session no longer
  silently keeps working until its next full handshake.
- Root-exempt responder-cert checks (PR #97): responder-side cert checks now
  exempt root nodes symmetrically with the initiator-side gates — a root
  could previously fail a check the initiator side already exempted it from.
- Gossip digest chunking (#44, PR #98): the mesh gossip digest is now
  chunked, and its obfuscation degrades fail-soft, instead of panicking once
  a mesh grows past a single-datagram digest size.
- io_uring loopback recycle tests hardened against default socket buffers
  (PR #113): the recv-buffer and send-slot recycle tests now interleave
  send+drain (bounded in-flight window) instead of blasting all datagrams
  first, so they no longer fail on a box with a default
  `net.core.rmem_default`. The old pattern asserted `>256` datagrams
  round-trip but relied on the kernel buffering that many at once; the default
  ~208 KB receive buffer holds only ~230 small datagrams, so the assert
  failed deterministically on stock-configured machines.

### Changed
- **Sanitized cryptographic key examples and standardized default port 443 (#170, PR #175).**
  Replaced all repetitive dummy key examples (`11111111...`, `22222222...`, `33333333...`) across all configuration files, markdown guides, and CLI references with cryptographically realistic high-entropy hex sequences and explicit zero-trust `yip-ca` certificate workflows. Standardized the default daemon listen port to UDP 443 across all configurations, scripts, and documentation, ensuring out-of-the-box traffic blending with HTTPS/QUIC and evading middlebox port filters targeting standard VPN ports (such as WireGuard's 51820), with automated unprivileged fallback to port 8443. Added live animated terminal telemetry dashboard GIF (`assets/terminal-telemetry.gif`) demonstrating real-time multi-transport mesh status and peer statistics. Recorded best-of-3 automated AWS multi-region WAN benchmarks between `us-east-1` and `us-west-2` under 0% to 10% packet loss.
- Rendezvous relay-forward counter moved off the server's mutex onto a
  shared `AtomicU64` (#68, PR #93) — a pure perf fix (removes lock
  contention on the hot forwarding path under load); no behavior change to
  the `relay-forwarded=<N>` log line.
- **Relicensed from MPL-2.0 to AGPL-3.0-or-later**, copyright FEMBOY CYBER NETWORKS
  LLC. The AGPL network-use clause (§13) means anyone running a modified `yip` as a
  network service must offer their users the corresponding source — privacy
  infrastructure stays open. (Closes #53.)
- README rewritten with the project identity ("what does the fox say? — nothing a
  DPI firewall can hear") and a "Silicon Slopes Paradox" section on Utah SB 73 and
  the EFF's coverage; corrected the lingering "RaptorQ" references to Reed–Solomon
  across README, `CLAUDE.md`, and `yip-transport`/`yip-wire` doc comments (the codec
  was swapped in #50). Repo description + topics added.
- TUN vnet-header GSO/GRO offload on the **poll** hot path (throughput lever 4b):
  the TUN device is opened with `IFF_VNET_HDR` + `TUNSETOFFLOAD` (gated on the poll
  driver — `uring` and QUIC keep a plain TUN), so yipd batches its own TUN I/O.
  On **read**, a kernel-GRO'd super-frame is software-segmented back into MTU
  packets (`split_gro`); on **write**, consecutive same-flow TCP segments are
  merged by a userspace-GRO **coalescer** into one GSO super-frame the kernel
  re-segments — collapsing many per-packet `tun_chr_write_iter` traversals into
  one. The coalescing is **entirely local to the yipd↔kernel-TUN boundary: no
  wire-format, FEC, AEAD, or replay change** (each wire datagram stays one
  encrypted MTU packet); non-coalescible traffic (UDP, pings, flow changes) passes
  through as singletons at zero cost, and an unsupported kernel falls back to plain
  per-packet TUN I/O. A new `crates/yip-io/src/tun_offload.rs` holds the
  `virtio_net_hdr` codec, the coalescer, the splitter, and the partial-checksum
  completion for `F_NEEDS_CSUM` reads (the kernel offloads L4 checksums on large
  reads — completing them before encrypt is load-bearing, or the far end drops the
  packets). `unsafe` stays confined to `yip-io`/`yip-device`. **Real-hardware A/B
  (two 1-core AMD EPYC virtio VPSes, bulk TCP): receiver `tun_chr_write_iter`
  19.0% → 14.6%** — the mechanism cuts the targeted TUN-write cost, though
  end-to-end throughput on that 24 ms-RTT / same-core-`iperf` path is RTT/window-
  capped rather than TUN-CPU-bound, so the full win lands on low-RTT / high-
  throughput single flows. netns ping / 10%-loss / ARQ pass under both drivers;
  TCP-in-tunnel data verified intact. See `crates/yip-bench/RESULTS.md`.
- Send-side UDP GSO on the **poll** hot path (throughput lever 4a): `run_poll`'s
  `flush_tx` now partitions its egress batch into fate-safe runs (same
  destination, same length, pairwise-distinct FEC `fate`) and sends each run as
  one `sendmsg` with a `UDP_SEGMENT` control message, instead of one `sendmmsg`
  datagram-per-packet. The fate-safe grouping rule is factored into a shared
  `yip-io::gso` module (`can_coalesce` / `partition_fate_safe` /
  `max_gso_run_len`); the `UringDriver` GSO path now delegates to it, so both
  drivers enforce **at most one datagram per FEC object per skb** from one
  definition — a dropped GSO super-skb costs each object at most one symbol, so
  FEC per-symbol loss-independence is preserved. Opportunistic and
  latency-neutral (coalesces only what a burst already queued; a lone datagram
  still sends plain). Falls back to plain `send_mmsg` for singletons and, after
  latching a per-`run_poll` "GSO unavailable" flag, whenever the kernel reports
  `UDP_SEGMENT` unsupported (`EIO`/`EINVAL`). Wire-identical; no cipher/handshake/
  wire-format change. **Real-hardware A/B (two 1-core AMD EPYC virtio VPSes):
  +25–31 % end-to-end UDP throughput at equal single-core CPU** (a decision-gate
  spike measured a 2.6× send-path CPU reduction; the end-to-end gain is smaller
  because recv/TUN/conntrack/IRQ costs do not benefit from send-side GSO). netns
  10 %-loss + ARQ recovery verified under both drivers. `unsafe` stays confined to
  `yip-io`. See `crates/yip-bench/RESULTS.md` ("4a send-side GSO").
- Batched UDP I/O on the poll hot path (throughput lever): `run_poll` drains the
  UDP socket with one `recvmmsg` per burst and sends each TUN burst's egress with
  one addressed `sendmmsg` (per-datagram `dst`/`src`), collapsing ~2–3 `sendto`s
  per packet into one syscall per burst. Opportunistic and latency-neutral (batches
  only what epoll already queued). (PR #54.)
- Fast data-plane AEAD (throughput lever): `yip-crypto::Session` seal/open moved
  from snow's RustCrypto ChaCha20-Poly1305 to **`ring`** ChaCha20-Poly1305, keyed by
  snow's secret `Split()` transport keys and Noise's nonce so the output is
  **byte-identical to the previous wire** — **~2.1 µs → 0.6 µs** per packet. Same
  256-bit ChaCha20-Poly1305 cipher; snow is now handshake-only. A durable
  byte-identity KAT guards the equivalence. (PR #52.)
- **FEC codec swapped from RaptorQ to a small-K systematic Reed–Solomon codec**
  (throughput lever): a hand-rolled GF(256) Cauchy RS-v1 codec replaces the
  `raptorq` crate — **encode ~26 µs → ~1.33 µs**. RaptorQ's K′=10 minimum-block
  padding taxed every small packet with ~10 symbols of work, the price of a
  ratelessness yip never uses (`observe_loss` clamps the repair ratio ≤ 1.0). New
  `yip-transport` modules `gf256` + `rs` (exhaustive MDS proof); `raptorq` dropped
  from the dependency tree. Wire `payload_id` now carries a codec tag; `yip-wire`
  framing unchanged. (PR #50.)
- io_uring graceful fallback (issue #25): `run_uring` now falls back to the
  `PollDriver` on any `UringDriver` failure (init or runtime) instead of killing
  the tunnel. Found on a clean Debian 13 (kernel 6.12) box: io_uring's multishot
  UDP recv is rejected there with `EINVAL` and was fatal ~4/6 runs; it works on
  6.18+. Opting into io_uring (`YIP_USE_URING=1`) is now safe on any kernel — it
  degrades to epoll where io_uring is buggy/unsupported. (The re-default question
  is settled: **epoll `PollDriver` stays the default** — io_uring's busy-poll RTT
  win needs bare metal + a dedicated core + a recent kernel, so it remains a
  bare-metal opt-in. See the README "I/O driver" section.)
- io_uring GSO batching (issue #17): the `UringDriver` egress path coalesces
  TUN-egress datagrams into `UDP_SEGMENT` sends again (`MAX_GSO_SEGMENTS_PER_SEND`
  1 → 32), made **FEC-safe** by tagging each egress datagram with its RaptorQ
  object id ("fate") across the `Dispatch::on_tun` boundary (new `EgressDatagram`)
  and coalescing **at most one datagram per fate per skb** — so a dropped GSO
  super-skb never costs an object both its source symbol and its own repair
  (which previously pinned the cap to 1). The invariant is enforced at a single
  unit-tested choke point (`can_coalesce_gso_tagged`); `arq_recovers_bulk_loss`
  stays ≥ 98% delivery under uring with GSO active. No wire-format or
  `yip-transport` API change. (Single-stream throughput is unchanged on
  measurement — that path is FEC/CPU-bound, not syscall-bound; GSO's win is on
  syscall-bound bursts. The ARQ-retransmit egress path is left non-GSO for now.)
- io_uring driver RTT work: the `UringDriver` hot path no longer allocates per
  packet — received datagrams dispatch from a reused scratch buffer, send buffers
  are recycled through a pool, and `poll_once` drains completions into a reused
  vec (matching `PollDriver`, which was already alloc-free). Adds an opt-in
  **busy-poll** mode (`YIP_URING_BUSYPOLL=1`): `poll_once` spins the completion
  queue before blocking, cutting tunnel RTT from ~0.47 ms to ~0.31 ms and
  **beating the epoll `PollDriver` (~0.37 ms)** — a "burn CPU for latency" knob,
  off by default so idle tunnels don't spin. The spin is **adaptive**: it only
  runs while an exchange is active (recent completions) and backs off to a plain
  blocking wait the moment a wait times out, so an idle tunnel burns no CPU while
  an active one still catches imminent completions. (Making it the default /
  tuning the spin budget wants clean-hardware measurement; io_uring stays opt-in.)
  The `UringDriver` blocking wait is now bounded by a 10 ms timeout (via io_uring
  `EXT_ARG`, kernel 5.11+), so `Dispatch::tick` fires on cadence even on a fully
  idle tunnel — parity with poll.rs's `epoll_wait` timeout, fixing a latent gap
  where an idle uring tunnel could starve rekey/feedback timers.
- io_uring cleanup: the `UringDriver` now exposes a `dropped_sends` counter (folded
  into the send-drop logs) so slot-exhaustion drops are observable in aggregate,
  and drops the dead `udp_armed`/`tun_armed` fields. The two provided-buffer/send-
  slot reuse unit tests were made robust to bounded, load-dependent datagram loss
  (they assert pool *reuse* — round-tripping more than the fixed pool holds — plus
  the leak checks, rather than 100% round-trip), so the local suite is fast and
  reliable again.
- Coverage CI: exclude `yip-io/src/uring.rs` from the llvm-cov denominator (honest
  exclusion — the `UringDriver` syscall loop is netns/integration-gated, same
  pattern as `yip-device` privileged paths).
- Data-plane throughput pass: yipd now batches egress sends (`sendmmsg`) and
  ingress reads (`recvmmsg`) through yip-io's `PlainIo`, reuses framing buffers
  (no per-symbol allocation), and sizes `SO_SNDBUF`/`SO_RCVBUF` to 4 MiB via a
  yip-io `set_socket_buffers` helper. `yip-transport` gained a byte-identical
  RaptorQ encode bypass for the zero-repair case (dormant until the controller
  can request zero repair — see `crates/yip-bench/README.md`). yipd is now
  `#![forbid(unsafe_code)]`; `yip-io` pins `libc` exactly.

### Added
- Workspace scaffold with `yip-io`, `yip-wire`, `yip-crypto`, `yip-transport`,
  `yip-device`, and `yipd` crate stubs.
- CI quality gates: build, test, clippy, rustfmt, cargo-shear, cargo-deny,
  coverage, and mutation testing.
- Pre-commit hooks (file hygiene, cargo fmt, clippy, and test).
- Public `README.md` and `docs/architecture.md`.
- `yip-wire` frame codec: header serialization, SipHash coverage-auth tag, and
  keyed header protection, with fuzzing of the deframe path.
- `yip-crypto` Noise-IK handshake (via `snow`) and AEAD `Session` with explicit
  per-frame nonces and a sliding anti-replay window.
- `yip-device` TUN (L3) and TAP (L2) tunnel devices, and `yip-io` io_uring
  DataPlaneIo backend with a portable plain-socket fallback.
- `yip-transport` adaptive RaptorQ FEC: per-flow classifier, object encoder,
  pipelined erasure-tolerant reassembler, and a repair-ratio controller.
- `yip-transport` stateful flow-table heuristic: classifies unmarked flows by
  observed packet size/rate, completing the policy -> DSCP -> heuristic -> default
  precedence chain.
- `yipd` end-to-end tunnel: Noise handshake over UDP, session-derived wire keys,
  and L3 (TUN) traffic tunneled through the encrypted adaptive-FEC transport
  between two static peers (ping-tested across network namespaces).
- `yip-bench`: hot-path micro-benchmarks (AEAD, wire framing, RaptorQ FEC encode)
  via Criterion, and a `tc netem` latency/loss harness comparing the yip tunnel
  against kernel WireGuard (results in `crates/yip-bench/README.md`).

[Unreleased]: https://github.com/femboyisp/yip/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/femboyisp/yip/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/femboyisp/yip/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/femboyisp/yip/releases/tag/v0.1.0
