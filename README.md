<div align="center">

<img src="assets/yip.png" alt="yip logo" width="340" />

**Low-latency P2P mesh VPN in Rust.**<br/>
*Reed-Solomon FEC loss recovery • Multi-core sharded data plane • Decentralized threshold PKI • Anti-DPI TLS mimicry*

<p align="center">
  <a href="https://crates.io/crates/yip-mesh"><img src="https://img.shields.io/crates/v/yip-mesh.svg?logo=rust" alt="Crates.io" /></a>
  <a href="https://docs.rs/yip-mesh"><img src="https://img.shields.io/docsrs/yip-mesh?logo=docsdotrs" alt="docs.rs" /></a>
  <a href="https://github.com/femboyisp/yip/actions/workflows/ci.yml"><img src="https://github.com/femboyisp/yip/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/femboyisp/yip/actions/workflows/mutants.yml"><img src="https://img.shields.io/badge/cargo--mutants-tested-blueviolet.svg" alt="cargo-mutants" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.89%2B-orange.svg" alt="Rust 1.89+" /></a>
  <a href="docs/01-getting-started.md"><img src="https://img.shields.io/badge/platform-linux-lightgrey.svg" alt="Platform: Linux" /></a>
  <a href="bin/yipd/tests/run-multi-dpi-oracle.sh"><img src="https://img.shields.io/badge/dpi%20oracle-5%20engines%2C%20stock%20rules-brightgreen.svg" alt="DPI Oracle: 5 engines, stock rules" /></a>
</p>

<p align="center">
  <a href="assets/yip-tour.mp4"><img src="assets/yip-tour.gif" width="100%" alt="A tour of yip 0.3.0 in 14 chapters: speed under loss, FEC and post-quantum keys, joining, NAT traversal, roaming, exit node, disguised traffic, padding, the split CA, line tests, AF_XDP, the dashboard and the everyday tools" /></a>
  <br/><sub>The whole tour, from recordings of real runs, a little sped up. Click for the <a href="assets/yip-tour.mp4">video</a>; the clips at full length are under <a href="#see-it-run">See It Run</a>.</sub>
</p>

</div>

---

## What is yip?

Standard VPNs collapse the moment a physical link drops packets. WireGuard delivers exceptional throughput on clean fiber, but on lossy Wi-Fi, cellular networks, or congested trans-oceanic routes, a few percent of packet loss forces TCP into backoff. In this repo's 0.3.0 WAN run (AWS us-east-1 to us-west-2, ~55 ms RTT), WireGuard's single TCP stream fell from 1,243 Mbit/s at 0% injected loss to 2.4 Mbit/s at 1%. yip's went from 2,225 to 1,733.

**yip fixes this at the root.** It is a high-performance peer-to-peer mesh VPN in Rust that bakes Reed-Solomon forward error correction (FEC) directly into the datapath. Missing packets are reconstructed from parity in-flight, and a repaired drop never reaches the TCP connections inside the tunnel.

Under the hood, yip pairs proactive loss recovery with a **threaded data plane** (one loop for mesh, relay and obfuscated nodes; opt-in: several worker shards with `shards=N`, and an AF_XDP data path with `driver=xdp`), post-quantum **ML-KEM-768 handshakes** (with ML-KEM-1024 and ML-KEM-512 support), an online ***t*-of-*n* Decentralized Threshold CA** (RFC 9591 FROST), and **Chrome-like TLS mimicry** (the REALITY relay dial's ClientHello matches Chrome's JA4) for networks that block unknown protocols.

> [!TIP]
> **Decentralized Threshold CA Hero Feature**:
> yip avoids single-key CA failure by partitioning root signing authority across a distributed *t*-of-*n* signer quorum (`yip-ca serve`). Because FROST threshold signatures aggregate linearly into a standard 64-byte Ed25519 signature, threshold credentials require zero changes to node verifiers and support zero-touch 70% TTL auto-renewal inside `yipd`. See the turnkey [Threshold CA Quickstart](examples/threshold-ca/README.md).

> [!NOTE]
> yip builds an encrypted peer-to-peer overlay, not an anonymizing mix-net like Tor. Connected peers authenticate directly and see each other's physical IP addresses.

---

## Start Here

> [!IMPORTANT]
> **Handshake v3 is a draft.** This source tree and the 0.3.0 release use incompatible handshakes. Test with matching v3 builds on both endpoints, including any client app. There is no fallback. The [new pattern](docs/04-security-and-threat-model.md#2-post-quantum-hybrid-handshake-architecture) still needs independent cryptographic review.

Find the fastest path to what you need:

| Persona | Immediate Next Steps | Recommended Guide |
| :--- | :--- | :--- |
| **New User** | Install binary → Generate keypair → Connect two nodes → Ping overlay | [5-Minute Quickstart](#5-minute-quickstart) • [`01. Getting Started`](docs/01-getting-started.md) |
| **Mesh Operator** | Choose deployment topology → Set up root CA / Threshold Quorum → Configure seeds | [Deployment Modes](#primary-deployment-modes) • [`Threshold CA Guide`](examples/threshold-ca/README.md) • [`02. Configuration`](docs/02-configuration.md) |
| **Developer** | Inspect lock-free ring buffers → Zero-alloc FEC pipeline → Run test suites | [`03. Architecture`](docs/03-architecture.md) • [`crates/yip-bench`](crates/yip-bench/RESULTS.md) |
| **Rust Developer** | Import `yip-mesh` facade crate → Embed Cauchy RS-FEC or Noise-IK into custom apps | [Rust Library & SDK](#rust-library--sdk) • [`crates/yip-mesh`](crates/yip-mesh/README.md) • [docs.rs](https://docs.rs/yip-mesh) |
| **Security Reviewer** | Verify post-quantum hybrid KEM → ROAST threshold quorum → Anti-DPI test oracle | [Trust Model](#crisp-trust-model--security-invariants) • [`04. Security & Threat Model`](docs/04-security-and-threat-model.md) |

---

<a id="why-yip"></a>
## Why yip Exists: The Problem with Traditional VPNs

Every traditional tunnel protocol (WireGuard, OpenVPN, IPsec) makes an optimistic assumption: the underlying transport delivers packets reliably. On clean datacenter cross-connects, that assumption holds.

The open internet is not a clean datacenter cross-connect. On cellular data, satellite connections, crowded public Wi-Fi, or international transit routes, packet loss is an inescapable reality. When an underlying network drops packets, standard VPNs pass that loss straight up to the kernel. For TCP connections, this triggers catastrophic congestion window throttling modeled by Mathis' formula:

$$T \le \frac{MSS}{RTT} \times \frac{C}{\sqrt{p}}$$

Because throughput is inversely proportional to the square root of loss probability ($p$), loss caps TCP far below the link's capacity. In the WAN run above, WireGuard's single stream fell to 1.1 Mbit/s at 3% injected loss and 0.5 Mbit/s at 10%.

**yip's answer is proactive in-flight repair.** Instead of waiting for timeout expirations and reactive retransmissions, yip computes Cauchy Reed-Solomon erasure coding over Galois Field $GF(2^8)$ directly in the datapath. For every block of packets, yip generates parity symbols in-flight. In the `fec_reassemble` microbenchmark, repairing one lost packet of a 3-packet block takes about 630 ns, with no heap allocation ([05. Benchmarks](docs/05-benchmarking-and-performance.md)).

---

## Why Choose yip Over WireGuard

yip is engineered as a modern, direct successor to WireGuard for Linux and Android systems, resolving fundamental architectural limitations of traditional tunnels:

| Capability | Linux Kernel WireGuard | yip | Why It Matters |
| :--- | :--- | :--- | :--- |
| **Point-to-Point Simplicity** | Short static `wg0.conf` | Short static `yipd.conf` (Mode 1) | No CA or mesh required for simple tunnels |
| **Clean-Path Throughput** | 1.51 Gbit/s TCP, 1 stream (WAN); 2.45 Gbit/s, 4 streams on one computer | 2.25 Gbit/s TCP, 1 stream (WAN); 3.66 Gbit/s, 4 streams on one computer | yip was faster in both tests, and uses more CPU for it (23% of the sender against 5% in the WAN run) |
| **Lossy Links (1%–10% Loss)** | 2.4 Mbit/s at 1%, 0.7 at 5%, 0.5 at 10% (WAN) | 1,733 Mbit/s at 1%, 586 at 5%, 651 at 10% (WAN) | Cauchy RS-FEC and fast retransmission repair drops before TCP sees them |
| **Post-Quantum Cryptography** | Vulnerable (Classical Curve25519) | NIST FIPS 203 ML-KEM-768/1024/512 Hybrid | Combines X25519 with static and ephemeral ML-KEM in the v3 draft |
| **Censorship & DPI Resistance** | None (Trivially fingerprinted & filtered) | 4 Anti-DPI Modes (TLS mimicry, QUIC, Obf, Blind Relays) | Tested against 5 DPI engines with stock rules; no external wrappers needed |
| **NAT Traversal & Roaming** | Roaming only (Requires open ports) | Hole-punching through a `yip-rendezvous` server, blind relay fallback, authenticated roaming | Reaches peers behind NAT, falling back to a relay when punching fails |
| **Zero-Trust Mesh & Certificate Renewal** | None (Static keys manually distributed) | Optional decentralized *t*-of-*n* threshold CA with automated renewal | Scales from 2 nodes to enterprise meshes without single point of failure |

> [!NOTE]
> **Platform Scope**: The `yipd` daemon runs on Linux (servers, routers, edge gateways, containers). Desktop and mobile apps are in development in [`yip-client`](https://github.com/femboyisp/yip-client); macOS and Windows support for `yipd` itself is on the [roadmap](ROADMAP.md). If migrating from existing WireGuard setups on Linux, see the [WireGuard Migration Guide](docs/migrating-from-wireguard.md).

---

## See It Run

Every clip is a recording of a real run of 0.3.0: the commands do what they show, and each figure is from that one run. Repeated runs are under [benchmarks](#performance--benchmark-highlights). `scripts/record-demos.sh` records them all and `scripts/make-tour.py` makes the tour above; the first two need two real servers, the rest run on one Linux machine.

**Virginia to Tokyo over the public internet, with 2% loss added:** one TCP stream without yip, then with it. Before that, a bit error rate test of the path.

<p align="center">
  <img src="assets/demo-wan.gif" width="100%" alt="ping, yipctl bert, iperf3 without and with yip between two servers in Virginia and Tokyo" />
</p>

### Speed and links

<details>
<summary><b>AF_XDP on a real network card</b></summary>

The experimental `driver=xdp`, Tokyo to Virginia, in copy mode.

<p align="center">
  <img src="assets/demo-xdp.gif" width="100%" alt="iperf3 and yipctl xdp status with driver=xdp" />
</p>

</details>

<details>
<summary><b>Plain TCP, WireGuard and yip on a bad link</b></summary>

5% loss each way, 100 ms round trip. Run it yourself: `sudo ./scripts/demo-loss.sh`.

<p align="center">
  <img src="assets/demo-loss.gif" width="70%" alt="goodput of plain TCP, WireGuard and yip over a link with 5% loss" />
</p>

</details>

<details>
<summary><b>Bit error rate test (BERT)</b></summary>

Tells a link that damages bits from one that drops packets.

<p align="center">
  <img src="assets/demo-bert.gif" width="100%" alt="yipctl bert on a clean link, one that flips bits and one that drops packets" />
</p>

</details>

<details>
<summary><b>Changing networks</b></summary>

A phone goes from Wi-Fi to mobile data in the middle of a ping.

<p align="center">
  <img src="assets/demo-roam.gif" width="100%" alt="a ping that continues while the phone changes networks" />
</p>

</details>

### Getting connected

<details>
<summary><b>Join a mesh with one ticket</b></summary>

`yip-ctrl` hands out a ticket; the laptop gets an address and knows its peers.

<p align="center">
  <img src="assets/demo-join.gif" width="100%" alt="a laptop joins a mesh with a yip-ctrl ticket" />
</p>

</details>

<details>
<summary><b>Through two NATs, no port forwarded</b></summary>

The relay introduces the two; the traffic goes direct.

<p align="center">
  <img src="assets/demo-nat.gif" width="100%" alt="yipctl nat, trace and peers between two nodes behind NAT routers" />
</p>

</details>

<details>
<summary><b>Exit node</b></summary>

All traffic leaves through home. The laptop's own routes stay as they are.

<p align="center">
  <img src="assets/demo-exit.gif" width="100%" alt="the visible address changes when all traffic goes through another node" />
</p>

</details>

### Privacy and keys

<details>
<summary><b>What an inspector sees</b></summary>

The same ping over WireGuard and three yip transports, named by Wireshark. More engines run in CI; none of this proves the traffic cannot be told apart.

<p align="center">
  <img src="assets/demo-hide.gif" width="70%" alt="Wireshark's name for WireGuard and for yip with obf_psk, quic and tls" />
</p>

</details>

<details>
<summary><b>Hiding packet sizes</b></summary>

Padding and decoys (`yipctl daita`): what is left of four sizes of ping.

<p align="center">
  <img src="assets/demo-pad.gif" width="100%" alt="sizes of packets on the wire without and with padding" />
</p>

</details>

<details>
<summary><b>FEC and post-quantum keys</b></summary>

What was repaired on a lossy link, the session's ML-KEM keys, and a change of keys on demand.

<p align="center">
  <img src="assets/demo-keys.gif" width="100%" alt="yipctl fec status, crypto status and crypto rekey" />
</p>

</details>

<details>
<summary><b>A certificate authority split in three</b></summary>

Any two of three signers issue a certificate; here one is down.

<p align="center">
  <img src="assets/demo-ca.gif" width="100%" alt="yip-ca dealer-gen, and a certificate issued with one of three signers down" />
</p>

</details>

### Day to day

<details>
<summary><b>Live dashboard</b></summary>

`yipctl status` and `yipctl top` on a node with three peers, two of them behind lossy links.

<p align="center">
  <img src="assets/yipctl-top.gif" width="100%" alt="yipctl status and yipctl top" />
</p>

</details>

<details>
<summary><b>Map, routes, names, invitations</b></summary>

`yipctl topology`, `routes`, `dns lookup`, `peers`, and a ticket as a QR code.

<p align="center">
  <img src="assets/demo-tools.gif" width="100%" alt="yipctl topology, routes, dns lookup, peers and ticket create" />
</p>

</details>

---

## 5-Minute Quickstart

Set up an encrypted, forward-error-corrected tunnel with post-quantum hybrid key exchange between two Linux nodes:

```bash
# 1. Install the release binaries, yipctl and the yipd service
curl -fsSL https://raw.githubusercontent.com/femboyisp/yip/main/install.sh | sh
# Or a package for your distribution: docs/01-getting-started.md
# Or the binaries only (no service, no yipctl link): cargo install yipd yip-ca yip-ctrl

# 2. Generate identity keypair (prints private=, public=, local_pq_seed=, and pq_public=)
#    and print the self-certifying overlay IPv6 address
sudo mkdir -p /etc/yip
yipd --genkey | sudo tee /etc/yip/node.key > /dev/null
sudo chmod 0600 /etc/yip/node.key
yipd --addr $(grep '^public=' /etc/yip/node.key | cut -d= -f2)

# 3. Install configuration (/etc/yip/yipd.conf)
# yip defaults to NIST FIPS 203 ML-KEM-768 hybrid key exchange (kem=mlkem768).
# Reference configs are in examples/point-to-point/: yipd-host-a.conf here, yipd-host-b.conf on the other host.
# Replace local_private, local_public, local_pq_seed, and each [peer]'s public_key,
# pq_public_key (from the peer's `pq_public=` line), and endpoint with your hosts' values.
sudo curl -fsSLo /etc/yip/yipd.conf https://raw.githubusercontent.com/femboyisp/yip/main/examples/point-to-point/yipd-host-a.conf
sudo chmod 0600 /etc/yip/yipd.conf

# 4. Start the daemon (systemd service or direct configuration file invocation)
sudo systemctl start yipd
# Or run manually in foreground: sudo yipd /etc/yip/yipd.conf

# 5. Check the session and ping the peer. yipd has brought yip0 up, given it this
#    host's overlay address and added a route to the peer's (both from `yipd --addr`)
sudo yipctl status
ping -6 <peer-overlay-ip>
```

---

## Primary Deployment Modes

### Mode 1: Direct Point-to-Point (VPS-to-VPS)
Direct UDP tunnel between two publicly addressable nodes with Cauchy RS-FEC and post-quantum hybrid KEM:

```ini
# /etc/yip/yipd.conf (Host A: 198.51.100.1)
local_private = dd152fc311a115549005da852d101a7d3a14594c728f71ff87aa0872da6c0fa9
local_public  = bf923deeaddb66dde39e99987abdfd789c54eb882a570c340cd338071727ceeb
local_pq_seed = <128-hex-char local_pq_seed= from Host A yipd --genkey>
kem           = mlkem768
listen        = 0.0.0.0:443
device        = yip0

# Remote peer: Host B (203.0.113.2)
[peer]
public_key    = 1f5b6b76d9723a79221777a7450522c32faa7300efd59b0a5efa42665cac0a0a
pq_public_key = <2368-hex-char pq_public= from Host B yipd --genkey>
endpoint      = 203.0.113.2:443
```

> [!IMPORTANT]
> Static `[peer]` blocks under the default `kem = mlkem768` require `pq_public_key` (the `pq_public=` hex line printed by `yipd --genkey` on the remote peer), and each node's own config must include its matching `local_pq_seed` (the `local_pq_seed=` hex line printed by `yipd --genkey`). Without `pq_public_key` (or a CA membership `cert`), the post-quantum hybrid handshake cannot encapsulate to the peer and retries in a loop. See [`examples/point-to-point/yipd-host-a.conf`](examples/point-to-point/yipd-host-a.conf) for a complete, ready-to-run pair.

### Mode 2: NAT Rendezvous (Behind CGNAT)
Node behind NAT discovering and coordinating through an intermediate rendezvous relay:

```ini
# /etc/yip/yipd.conf (Node A behind CGNAT)
local_private = 2f2b5880cc15f29f826e876f5396c6f418e2366b73b415c5441f152b23c0334d
local_public  = 4cbc48cf095389d829abf3c7d78747ca35c96483375bd73860b2ebba94c99d50
local_pq_seed = <128-hex-char local_pq_seed= from Node A yipd --genkey>
kem           = mlkem768
listen        = 0.0.0.0:443
device        = yip0
rendezvous    = 198.51.100.5:443

# Remote peer: Node B (endpoint resolved dynamically via rendezvous)
[peer]
public_key    = 6ed3f82ba6450cd14ec52509deb42a87c6a8d2fa91a5a145f2ddcfdb0d675d12
pq_public_key = <2368-hex-char pq_public= from Node B yipd --genkey>
```

### Mode 3: Zero-Trust Offline CA Mesh
Nodes discover and peer with authorized members automatically via signed gossip and rendezvous, requiring zero manual `[peer]` entries (and optionally carrying mesh IPv4 addresses/subnets via `yip-ca sign-cert --ipv4-pool` or `[peer] allowed_ips`):

```ini
# /etc/yip/yipd.conf (Mesh Member Node)
local_private       = 2f2b5880cc15f29f826e876f5396c6f418e2366b73b415c5441f152b23c0334d
local_public        = 4cbc48cf095389d829abf3c7d78747ca35c96483375bd73860b2ebba94c99d50
local_pq_seed       = <128-hex-char local_pq_seed= from this node's yipd --genkey>
kem                 = mlkem768
listen              = 0.0.0.0:443
device              = yip0
rendezvous          = 198.51.100.5:443

# Offline CA credentials minted via `yip-ca sign-cert`
ca_public           = 8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
cert                = /etc/yip/node.cert
roots               = /etc/yip/network.roots
member_sign_private = c22239d00522843313aa03a662e8f0cb6abb7889f8f103510ebb5dee0e924857
network_id          = f11a8e0df8fa6352eeb62192de7ece47
```

### Mode 4: Decentralized Threshold CA Mesh (*t*-of-*n* FROST)
Eliminates single-point-of-compromise root keys. Online signers jointly issue and renew certificates via online RPC, with `yipd` handling zero-touch renewal in the background at 70% TTL:

```ini
# /etc/yip/yipd.conf (Enrolled Node with Automated Renewal)
local_private       = 2f2b5880cc15f29f826e876f5396c6f418e2366b73b415c5441f152b23c0334d
local_public        = 4cbc48cf095389d829abf3c7d78747ca35c96483375bd73860b2ebba94c99d50
local_pq_seed       = <128-hex-char local_pq_seed= from this node's yipd --genkey>
kem                 = mlkem768
listen              = 0.0.0.0:443
device              = yip0
rendezvous          = 198.51.100.5:443

ca_public           = 8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
cert                = /etc/yip/node.cert
roots               = /etc/yip/network.roots
member_sign_private = c22239d00522843313aa03a662e8f0cb6abb7889f8f103510ebb5dee0e924857
network_id          = f11a8e0df8fa6352eeb62192de7ece47

# Online Threshold CA Coordinator for background 70% TTL renewal
threshold_ca_server = 198.51.100.10:4443
```

Check status or trigger immediate renewal via the control socket:
```bash
sudo yipd cert status
sudo yipd cert renew
```

**Complete deployment walk-through**: See the [Turnkey Threshold CA Tutorial & Systemd Units](examples/threshold-ca/README.md).

### Mode 5: Self-Hosted Coordination Service (`yip-ctrl`)
Join any node with a single ticket (`yipd --control <url> --ticket <ticket>`). `yip-ctrl` manages overlay IPAM (IPv4 + IPv6), per-node peer visibility, and resumable revisioned NDJSON delta sync over HTTP/1.1, without ever holding the mesh root CA key (`yip-ca` still issues certificates when configured):

```bash
# 1. On the controller host, as the yip-ctrl user that owns the database:
#    a mesh, a ticket, and the server (behind a TLS proxy)
sudo -u yip-ctrl yip-ctrl mesh create --db /var/lib/yip-ctrl/ctrl.db --name prod --ipv4-cidr 10.42.0.0/16
sudo -u yip-ctrl yip-ctrl ticket create --db /var/lib/yip-ctrl/ctrl.db --mesh <mesh_id> --max-uses 10
sudo -u yip-ctrl yip-ctrl serve --listen 127.0.0.1:8080 --db /var/lib/yip-ctrl/ctrl.db \
  --admin-token-file /etc/yip-ctrl/admin-token --trusted-proxy 127.0.0.1

# 2. On each node: enrol once, then live-sync peers and routes
sudo yipd --control https://ctrl.example.net --ticket yip-tkt-... --device yip0 --listen 0.0.0.0:443
```

- **Service:** release tarballs and the `.deb`, `.rpm`, `.apk` and AUR packages ship `yip-ctrl` with a service file (`contrib/systemd/yip-ctrl.service`, plus OpenRC and runit). It runs the `serve` line above on `127.0.0.1:8080` as the unprivileged `yip-ctrl` user (created by the packages; `contrib/sysusers/yip-ctrl.conf`), which owns `/var/lib/yip-ctrl`. It will not start until `/etc/yip-ctrl/admin-token` holds a token of 16 characters or more, owned `root:yip-ctrl` with mode `0440`. Run the admin commands as that user (`sudo -u yip-ctrl`, as above) so the database files stay its own. Extra flags (`--trusted-proxy`, `--relay-signing-key`) go in `YIP_CTRL_ARGS` in `/etc/default/yip-ctrl`.
- **Container:** `docker build --target yip-ctrl .` gives an image that runs as uid 10001 and listens on `0.0.0.0:8080` inside the container, with `/var/lib/yip-ctrl` as a volume and the admin token read from the secret `/run/secrets/yip-ctrl-admin-token` (read-only, mode `0400`, owned by uid 10001). `yip-ctrl` has no TLS of its own: publish that port only to a TLS-terminating reverse proxy or a private network (for example `-p 127.0.0.1:8080:8080`), never on a public address.
- **TLS:** `yipd` speaks plain `http://` only to a loopback controller (or with `--control-insecure`). Put `yip-ctrl` behind Caddy, Nginx or Traefik for `https://`; pin a private CA with `--control-ca <pem>`. Pass `--trusted-proxy` so the controller sees each node's real address.
- **State:** the identity, certificate and last known map are saved (`/etc/yip/<device>.ctrl` by default), so a restart re-uses the enrolment and comes up on the saved map even while `yip-ctrl` is down.
- **Endpoints:** peers are told the address each node connects from, with its listen port; set `control_endpoint=ip:port` when that is wrong (port forwards, split horizon).
- **Signed map:** `yip-ctrl` signs every map frame with its own key (`--netmap-signing-key`, default `<db>.netmap-key`); nodes pin that key at enrolment and refuse any frame that is unsigned, forged, replayed or out of order. A node enrolled before this pins with `control_public=<key>` (printed by `yip-ctrl serve` as `netmap signing key:`).
- **Trust:** `yipd` checks every peer and route the controller sends: in a CA mesh only addresses a valid certificate grants; otherwise only prefixes inside the mesh pool or `control_accept_routes`. Nothing wider (a default route, or one split into halves) without `control_allow_exit`, and never a prefix over the node's own address. A default route, offered or static, makes a full tunnel by policy routing: yipd marks its own packets and leaves the host's routes alone ([docs](docs/02-configuration.md#exit-routes-full-tunnel)).

Killing `yip-ctrl` leaves all existing tunnels and routes running undisturbed; when `yip-ctrl` restarts, nodes reconnect with `?since=<last_rev>` and receive only missed deltas.

**Relay sharding.** Give `yipd` two relays (`rendezvous=` plus `rendezvous_secondary=`) for failover, or let `yip-ctrl` assign each CA mesh a primary and a secondary relay (`yip-ctrl serve --relay-signing-key <path>`); relays pull their networks' roots from the controller (`yip-rendezvous --ctrl-url ...`) and verify each network's CA themselves. See [Relay Sharding with `yip-ctrl`](docs/02-configuration.md#relay-sharding-with-yip-ctrl-two-relays-per-network).

---

## Comprehensive 6-Pillar Feature Showcase

### 1. Galois Field Proactive FEC
- **Reed-Solomon, RLC and RLNC**. Systematic Cauchy Reed-Solomon (RS) remains the default. Set [`fec_codec=hybrid`](docs/02-configuration.md#using-rs-rlc-and-rlnc-in-one-tunnel) on both peers to keep RS for bulk TCP, use RLC for consecutive Default packets and use RLNC for Realtime and sparse Default windows. The three share one repair budget.
- **Poly-Vector SIMD Acceleration**: Hardware-accelerated matrix multiplication across AVX-512BW, Intel GFNI, AVX2, SSSE3, ARM NEON, and WebAssembly SIMD128.
- **Adaptive Repair Scaling**: Real-time sliding window telemetry dynamically adjusts repair symbol overhead based on observed channel loss, eliminating goodput waste on clean links.
- **Zero-Allocation Hot-Path Reassembly**: Pre-allocated contiguous object buffers and in-place Cauchy RS repair (`reconstruct_missing_sources`). In the `fec_reassemble` microbenchmark a clean single-packet object is delivered in about 117 ns and one lost packet of a 3-packet block is repaired in about 630 ns, with no heap allocation.

### 2. Zero-Trust PKI & Decentralized Mesh Membership
- **Dual Cryptographic CA Architecture**: Supports both an air-gapped, offline master key root CA (`yip-ca sign-cert`) and an online, decentralized ***t*-of-*n* Threshold CA** (`yip-ca serve --role coordinator|signer`).
- **RFC 9591 FROST Ed25519 Quorum**: Threshold signers collaborate using the FROST(Ed25519, SHA-512) ciphersuite. Because Schnorr threshold signatures aggregate linearly into a standard 64-byte Ed25519 signature, threshold credentials are 100% byte-for-byte indistinguishable from single-signer certificates, requiring zero changes to existing node verifiers.
- **Single-Round (1-RTT) Online Enrollment**: Pre-generated nonce pools (`frost_ed25519::round1::preprocess`) pre-cached at the coordinator collapse online certificate enrollment from two network round-trips to a single RPC round-trip.
- **Asynchronous Robustness (ROAST)**: Coordinator signing loop is wrapped in a ROAST state machine, guaranteeing progress and unforgeable issuance even if up to *n* - *t* signers are unresponsive, delayed, or Byzantine.
- **Single-Use Nonce Vault**: Ephemeral nonce pools held in locked memory (`mlock`, left out of core dumps, zeroed when spent and when the signer stops), each nonce taken once and bound to a 128-bit CSPRNG boot-epoch ID, so a nonce slot from before a signer restart is refused. A restored VM snapshot restores the vault with it, so this does not protect against snapshot rollback.
- **Automated Lifecycle & Background Renewal**: Proactive zero-knowledge polynomial share refreshing (CVE-2025-58359 hardened), lost-share repair, and automated zero-touch renewal inside `bin/yipd` at ≥ 70% of certificate TTL.

```mermaid
flowchart TD
    subgraph ThresholdCA ["Decentralized Threshold CA Quorum (t-of-n FROST)"]
        Coord["ROAST Coordinator Gateway<br/>(yip-ca serve --role coordinator)"]
        S1["Signer 1<br/>KeyShare 1<br/>Nonce Vault"]
        S2["Signer 2<br/>KeyShare 2<br/>Nonce Vault"]
        Sn["Signer n<br/>KeyShare n<br/>Nonce Vault"]

        S1 -.->|"1. Preprocessed Nonce Commitments"| Coord
        S2 -.->|"1. Preprocessed Nonce Commitments"| Coord
        Sn -.->|"1. Preprocessed Nonce Commitments"| Coord
    end

    Node["Mesh Member Node (yipd)<br/>Automatic 70% TTL Renewal"]

    Node -->|"2. Enroll Request with PoP"| Coord
    Coord -->|"3. Single-RTT SigningPackage"| S1
    Coord -->|"3. Single-RTT SigningPackage"| S2
    S1 -->|"4. Signature Share"| Coord
    S2 -->|"4. Signature Share"| Coord
    Coord -->|"5. Linear Aggregation (RFC 9591)"| Coord
    Coord -->|"6. Standard 64-byte Ed25519 Cert"| Node
```

### 3. Kernel-Bypass Performance
- **AF_XDP (XSK), opt-in and experimental (#531)**: `driver=xdp` carries tunnel datagrams through AF_XDP rings, one socket per RX queue, with an XDP program that takes only datagrams for the listen address and port. In copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU; see [docs/02-configuration.md](docs/02-configuration.md#af_xdp-data-path-driverxdp).
- **Asynchronous `io_uring`**: An `io_uring` driver (single shard; single-shot `recvmsg` receives, not multishot) as an alternative to the default `epoll` loop.
- **Multi-Queue TUN Sharding (opt-in) & Outbound Crypto Pool**: with `shards=N`, `IFF_MULTI_QUEUE` worker isolation maps packet flows to dedicated CPU cores. The default is one shard, because a connection can run far slower with several on a lossy path ("yip (4 shards)" in the table below). An opt-in outbound crypto pool (`crypto_workers=N`, default 0, forced to 0 with more than one shard) spreads ChaCha20-Poly1305 sealing of one peer's traffic over worker threads in order; received packets are opened inline.
- **Vectorized Socket I/O**: Batched `recvmmsg` and `sendmmsg` (tunable 32/64/128-packet bursts) with `UDP_SEGMENT` Generic Segmentation Offload (GSO) optimize standard POSIX network paths.
- **Flat Open-Addressing Tables**: Replaces dynamic pointer maps with bounded flat slot tables using SplitMix64 fast hashing and backward-shift deletion with zero tombstones.

### 4. Post-Quantum Cryptography & Identity
- **One round trip.** Both peers contribute an ML-KEM secret alongside X25519. The initiator sends a fresh ML-KEM public key so the responder can encapsulate a secret for this session. The default is ML-KEM-768, with ML-KEM-512 and ML-KEM-1024 available. The [wire layout](docs/03-architecture.md#handshake-wire-message-breakdown) shows the extra bytes and UDP fragments.
- **Key rotation.** Once both endpoints confirm key stepping, data and control keys in use change within about 120 seconds of their last use. A 15-second receive window accommodates reordered packets. A full handshake adds fresh key material within about 120 seconds of data or every 8–10 minutes while idle. See the [limits of the ratchet](docs/04-security-and-threat-model.md#continuous-forward-secrecy--cadence).
- **Rigorous Memory Hygiene**: Cryptographic secrets implement explicit `Zeroize` traits to purge private key material from memory buffers immediately upon drop.
- **Self-Certifying IPv6 Addressing**: Cryptographic BLAKE3 key derivation derives immutable, anti-spoofing overlay addresses in the `fd00::/8` ULA space directly from node public keys.

### 5. 4-Mode Anti-DPI Armor
- **`raw-obf`**: SipHash-CTR keystream masking with a 64-bit SipHash-1-3 coverage authentication tag strips all fixed wire headers, leaving uniform high-entropy payload noise.
- **`quic` Masquerade**: Encapsulates tunnel traffic inside RFC 9221 HTTP/3 datagrams. In CI, nDPI (pinned commit, stock rules) classifies it as QUIC with no Suspicious Entropy risk; that is not proof it is indistinguishable from real web media.
- **`tls` Emulation**: A real BoringSSL TLS 1.3 session with GREASE and a Chrome-like ALPN and group list. In CI, nDPI classifies it as TLS with the configured SNI and no VPN, obfuscation or entropy risk; its JA3/JA4 is printed but not compared with a browser. The REALITY relay dial uses a separate hand-built Chrome 150 ClientHello (`yip-utls`) whose JA4 matches a Chrome capture; its extension order is shuffled per connection, so its JA3 varies.
- **`relay` (REALITY)**: Advanced certificate borrowing and transparent TCP splicing forward unauthorized probes to authentic upstream target servers.
- **DAITA Cover Defense**: Discrete packet-length bucketing and randomized decoy traffic defeat statistical packet-size analysis and website fingerprinting.
- **DPI Oracle**: CI captures real yip traffic in each mode and gives it to five inspection engines with their stock rules (`bin/yipd/tests/run-multi-dpi-oracle.sh`). A failed or skipped engine fails the job. Verdicts of [a run on main](https://github.com/femboyisp/yip/actions/runs/52164422305) (commit `27d8171`):

  | Mode | nDPI | tshark | Suricata | Zeek | Snort 3 |
  | :--- | :--- | :--- | :--- | :--- | :--- |
  | `obf_psk` | Unknown | Data/UDP | 0 alerts | 0 notices | 0 alerts |
  | `transport=quic` | QUIC | quic | 0 alerts | 0 notices, quic | 0 alerts |
  | `transport=tls` | TLS + SNI | tls + SNI | 0 alerts, tls | 0 notices, ssl | 0 alerts, ssl |
  | relay over TLS | TLS | tls + SNI | 0 alerts | 0 notices, ssl | 0 alerts, ssl |

  Short captures and open-source engines: this is not a test against commercial or state equipment. Accepted risk: `obf_psk` traffic trips nDPI's Suspicious Entropy risk, which CI does not gate.

### 6. NAT Traversal & Blind Relays
- **UDP Hole-Punching**: A `yip-rendezvous` server reports each peer's observed address to the other, and both send handshakes there; mesh members also learn their public address from peers (#527). There is no STUN client: yipd classifies its NAT against its relay with the relay's own probes (`yipctl nat`, #568). Port prediction helps only when the other side is behind a cone NAT that filters by port; two symmetric NATs use the relay.
- **Zero-Knowledge Blind Relays**: Untrusted rendezvous nodes (`yip-rendezvous`) relay encrypted envelopes without possessing decryption keys or inspecting packet contents.
- **Roaming**: The session survives a move between Wi-Fi, Ethernet and cellular. Traffic follows the peer to a new address (IP and port) once a sealed challenge sent there is answered from that address (#576).
- **Headless Daemon Control**: Full management and real-time observability over a protected UNIX domain control socket using the `yipctl` command-line utility.

---

## Performance & Benchmark Highlights

Every figure here comes from raw output committed under [`crates/yip-bench`](crates/yip-bench/RESULTS.md), produced by a committed harness. The WAN figures are from the 0.3.0 run: 17 set-ups, one at a time, between two AWS EC2 `c7i.2xlarge` hosts, `us-east-1` to `us-west-2` (~55 ms base RTT). Each TCP figure is the median of 3 connections, with the range in brackets. It is one run on one pair of servers.

<p align="center">
  <img src="assets/bench-throughput-loss.svg" width="49%" alt="TCP goodput under injected packet loss for every tunnel in the 0.3.0 WAN run" />
  <img src="assets/bench-fec-recovery.svg" width="49%" alt="Packet loss seen inside each tunnel under injected loss in the 0.3.0 WAN run" />
</p>

- **Under loss, yip keeps TCP moving where every other tunnel collapses**: at 1% loss in both directions, yip's single TCP stream ran at 1,733 Mbit/s (1,205 to 1,824) and no other tunnel passed 3. At 5% it was 586 Mbit/s (458 to 928) against WireGuard's 0.7, and at 10%, 651 (190 to 687) against 0.5. With 5% loss in bursts of 4 packets, 1,073 against 0.9.
- **Effective loss**: at 10% injected loss, 1% of pings through yip were lost, against 19% through WireGuard.
- **With no loss, yip was faster than WireGuard, but not the fastest**: one stream reached 2,250 Mbit/s through yip and 1,513 through WireGuard. Tailscale (4,214), AmneziaWG (3,898) and wireguard-go (2,639) were faster than yip. With almost no delay between two network namespaces on one computer, 4 streams reached a median 3.66 Gbit/s through yip (2.26 to 4.65) and 2.45 through WireGuard (2.38 to 2.53): [raw output](crates/yip-bench/results/netns-wireguard/README.md).
- **What it costs**: at 5% loss yip sent 1.82 bytes for each byte delivered (WireGuard 1.22), and 1.31 with no loss.
- **Older runs were much slower**: 24 runs of earlier versions on small `t3.small` servers had a median 214.9 Mbit/s for yip and 401.15 for WireGuard with no loss, and 68.65 against 0.8 at 5% loss. They used another way of dropping packets, so the two sets can't be compared directly. All raw data: `crates/yip-bench/wan/results/*/wan.csv`.

### Data Plane Drivers: You Do Not Need AF_XDP

`yip` does not need `AF_XDP`, root eBPF or special NIC drivers. The default driver uses standard Linux sockets (`epoll` with GSO/GRO). `AF_XDP` is an optional, experimental data path (`driver=xdp`, #537), and in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU:

| Driver | Technology | Kernel / Platform Support | Privileges Required |
| :--- | :--- | :--- | :--- |
| **Default** | **Vectorized `epoll` + GSO/GRO** | Linux | `CAP_NET_ADMIN` for the TUN device |
| **`io_uring`** | **`io_uring` (single shard, single-shot receives)** | Linux with `io_uring` | `CAP_NET_ADMIN` |
| **Opt-in (#537)** | **`AF_XDP`** (`driver=xdp`) | Linux; copy mode on drivers without zero-copy | Root / `CAP_NET_ADMIN` and eBPF |

<p align="center">
  <img src="assets/bench-scaling.svg" width="80%" alt="TCP throughput of yip's threaded, sharded and AF_XDP data paths by worker threads, with kernel WireGuard for comparison" />
</p>

Between two large servers in one data centre (EC2 `c6in.16xlarge`, 32 TCP streams, no loss), yip's default threaded data path reached 7.17 Gbit/s and kernel WireGuard 5.01. More than two worker threads did not help, and AF_XDP was slower than the default. [Raw data and method](crates/yip-bench/results/scale/README.md).

### Comparison With Other Tunnels

<p align="center">
  <img src="assets/bench-clean-matrix.svg" width="80%" alt="TCP throughput of every tunnel with no injected loss, one and four streams" />
</p>

The 0.3.0 WAN run measured yip in five set-ups, 11 other tunnels, and the path with no tunnel. No TCP run through OpenZiti finished under loss.

<details>
<summary><b>Click to expand the full table (AWS us-east-1 to us-west-2)</b></summary>

<!-- BENCHMARK-TABLE-START -->

<!-- generated by crates/yip-bench/wan/collect.sh; full results in crates/yip-bench/RESULTS.md -->
*EC2 us-east-1 (c7i.2xlarge) ↔ EC2 us-west-2 (c7i.2xlarge), 54.925 ms RTT, measured 2026-12-28 at yip `fc0fee1`.*

| tunnel | TCP 1 stream | TCP 4 streams | TCP @1% random loss (both directions) | TCP @5% random loss (both directions) | TCP @5% burst loss (both directions) | wire bytes per delivered byte @5% random (both directions) |
|---|--:|--:|--:|--:|--:|--:|
| yip | 2249.5 Mbit/s (2166.5–2269.9) | 2857.2 Mbit/s (1933.8–2905.6) | 1733.29 (1205.01–1823.81) | 585.60 (457.68–927.91) | 1073.13 (961.50–1128.30) | 1.816 |
| yip (4 shards) | 3115.3 Mbit/s (2031.5–3381.8) | 2933.5 Mbit/s (2854.0–3185.3) | 76.86 (21.91–1102.39) | 64.17 (4.93–444.91) | 380.08 (287.89–477.19) | 1.584 |
| yip (obfuscated) | 1016.1 Mbit/s (1012.1–1032.5) | 1085.1 Mbit/s (1009.1–1096.5) | 791.63 (787.55–867.62) | 391.88 (357.24–411.01) | 412.30 (383.31–420.58) | 2.049 |
| yip (QUIC transport) | 877.3 Mbit/s (875.0–981.8) | 1102.0 Mbit/s (1032.3–1106.1) | 727.11 (702.07–740.55) | 352.00 (303.53–518.45) | 308.82 (36.61–561.64) | 2.094 |
| yip (io_uring) | 1530.8 Mbit/s (1472.8–1696.6) | 1899.6 Mbit/s (1827.8–1902.2) | 1104.77 (1027.39–1172.49) | 623.51 (474.23–812.23) | 848.66 (576.49–904.29) | 1.814 |
| WireGuard (kernel) | 1513.1 Mbit/s (1423.8–1611.8) | 768.0 Mbit/s (446.8–1285.5) | 2.43 (2.26–2.52) | 0.70 (0.61–1.04) | 0.87 (0.43–1.13) | 1.222 |
| wireguard-go | 2639.4 Mbit/s (2243.2–3294.0) | 3196.3 Mbit/s (2507.0–4303.5) | 1.91 (1.83–2.26) | 0.78 (0.61–1.04) | 0.78 (0.40–1.65) | 1.158 |
| AmneziaWG | 3897.6 Mbit/s (3679.4–3914.6) | 4293.6 Mbit/s (4185.9–4354.5) | 2.17 (2.09–3.39) | 0.70 (0.52–1.04) | 0.96 (0.52–0.96) | 1.156 |
| Tailscale | 4214.3 Mbit/s (3667.4–4268.4) | 3491.5 Mbit/s (3371.6–3617.1) | 2.09 (1.91–3.04) | 0.61 (0.52–0.70) | 1.39 (0.61–4.69) | 1.236 |
| NetBird | 979.9 Mbit/s (614.0–1228.8) | 375.2 Mbit/s (258.7–391.6) | 2.00 (1.91–2.09) | 0.61 (0.60–0.87) | 1.65 (1.22–1.74) | 1.264 |
| Nebula | 692.7 Mbit/s (642.6–831.6) | 801.3 Mbit/s (658.5–827.2) | 2.00 (1.91–2.96) | 0.70 (0.43–0.87) | 0.87 (0.64–0.96) | 1.293 |
| ZeroTier | 1999.8 Mbit/s (1815.4–2293.6) | 2402.8 Mbit/s (1929.3–2652.8) | 2.52 (2.43–2.78) | 0.96 (0.87–1.30) | 0.70 (0.69–0.87) | 1.222 |
| n2n | 479.4 Mbit/s (451.7–485.0) | 612.4 Mbit/s (584.2–651.7) | 2.96 (2.09–3.74) | 0.87 (0.70–0.95) | 1.39 (1.13–1.39) | 1.273 |
| OpenZiti | 246.1 Mbit/s (225.5–706.3) | 939.7 Mbit/s (912.7–957.2) | failed | failed | failed | failed |
| Netmaker | 815.8 Mbit/s (759.3–872.6) | 400.4 Mbit/s (297.7–692.2) | 2.35 (1.74–3.04) | 0.78 (0.70–0.78) | 0.68 (0.03–1.70) | 1.205 |
| OpenVPN | 618.8 Mbit/s (589.7–651.1) | 449.8 Mbit/s (331.2–574.6) | 2.70 (2.09–2.78) | 0.61 (0.61–0.70) | 1.22 (0.52–1.57) | 1.281 |

Mbit/s unless marked; each TCP figure is the median of 3 repeats within one run (ranges in RESULTS.md). — = not measured; "void" = the step failed a check of the injected loss; "failed" = no TCP run completed. Loss is injected in both directions on each receiver's ingress, with receive offloads (GRO, LRO) off. *Random loss* drops packets independently, the easiest case for FEC; *burst loss* drops them in runs (Gilbert-Elliott, mean run 4 packets), closer to Wi-Fi, cellular and congested links. FEC's repair data costs bandwidth: the last column is the bytes sent per byte delivered. Full tables: [RESULTS.md](crates/yip-bench/RESULTS.md).

<!-- BENCHMARK-TABLE-END -->

> **Methodology notes:**
> - **Hosts:** two AWS EC2 `c7i.2xlarge` instances (8 vCPUs), `us-east-1` and `us-west-2`, ~55 ms base RTT, 2026-12-28. The build was commit `fc0fee1` on `main`, before the version number changed to 0.3.0.
> - **Overlay MTU:** 1380 bytes for the tunnels whose MTU the harness sets; the others keep their own ([versions and MTUs](crates/yip-bench/RESULTS.md)).
> - **Loss injection:** `tc netem` on each receiver's ingress, in both directions, one packet at a time (receive offloads off). The injected loss was checked at every step. Method: [05. Benchmarks & Performance](docs/05-benchmarking-and-performance.md).
> - **TCP:** the hosts' default congestion control, 12 s per connection, 3 connections per figure.
> - **yip (4 shards):** the opt-in `shards=4`, not the default. Its results under loss are poor and vary widely.
> - **Time limit:** the job hit its 260-minute limit while finishing, after the last measurement had been written. No set-up is missing.

</details>

Full methodology and reproducible test harnesses are documented in [`crates/yip-bench/RESULTS.md`](crates/yip-bench/RESULTS.md) and [`05. Benchmarks & Performance`](docs/05-benchmarking-and-performance.md).

---

## Crisp Trust Model & Security Invariants

`yip` is built on explicit, verifiable security boundaries:

```
┌───────────────────────────────────────┬───────────────────────────────────────┐
│           WHAT IS PROTECTED           │         WHAT IS NOT PROTECTED         │
├───────────────────────────────────────┼───────────────────────────────────────┤
│ [+] Payload Confidentiality & Integrity│ [-] Physical Peer IP Concealment       │
│   ChaCha20-Poly1305 with post-quantum │   Peers authenticate directly and     │
│   hybrid X25519 + ML-KEM-768 keys     │   exchange traffic peer-to-peer       │
├───────────────────────────────────────┼───────────────────────────────────────┤
│ [+] Single-Point-of-Failure CA Defense │ [-] Mix-Net Anonymity                  │
│   t-of-n FROST quorum ensures master  │   yip is not Tor; it does not route   │
│   private key never exists on 1 host  │   through multi-hop onion circuits    │
├───────────────────────────────────────┼───────────────────────────────────────┤
│ [+] Probe Resistance & DPI Bypass      │ [-] Covert Timing on Raw UDP           │
│   REALITY splices active probers into │   Without DAITA padding enabled,      │
│   authentic CDNs (Apple/Microsoft)    │   packet timing mirrors traffic flows │
├───────────────────────────────────────┼───────────────────────────────────────┤
│ [+] Replay & Identity Spoofing         │ [-] Subverted Host Kernels             │
│   TAI64N monotonic freshness and      │   The daemon relies on Linux memory   │
│   BLAKE3 cryptographic addressing     │   isolation and privileged namespaces │
└───────────────────────────────────────┴───────────────────────────────────────┘
```

- **Threshold Signature Security**: An adversary compromising fewer than *t* signers obtains zero knowledge of the master CA private scalar.
- **Single-Use Nonces**: Ephemeral nonces in `EphemeralNonceVault` (a fixed slab of `mlock`ed memory left out of core dumps) are taken once and bound to a per-boot epoch ID, so a slot from before a signer restart is refused. They are not written to swap or core dumps (hibernation, which saves all of RAM, and `--allow-unlocked-memory` are exceptions); a restored VM snapshot would restore them too.
- **Identifiable Aborts (ROAST)**: Honest coordinators pinpoint dishonest signers and continue signing without denial-of-service stalls.

---

## Documentation Curriculum

Explore the full documentation curriculum organized by role and interest:

| Guide | Target Audience | Primary Focus |
| :--- | :--- | :--- |
| [`01. Getting Started`](docs/01-getting-started.md) | **Beginner / Operator** | Platform requirements, installation, first tunnel setup, and CA mesh bootstrap |
| [`02. Configuration Reference`](docs/02-configuration.md) | **Operator / Admin** | Comprehensive parameter reference, deployment recipes, and `yipctl` command guide |
| [`03. Architecture & Internals`](docs/03-architecture.md) | **Developer / Architect** | Control vs data plane, sharded socket I/O (opt-in AF_XDP), Cauchy RS-FEC, and FROST threshold CA |
| [`04. Security & Threat Model`](docs/04-security-and-threat-model.md) | **Security Reviewer** | Post-quantum hybrid handshake, adversary model, anti-DPI verification, and crypto ledger |
| [`05. Benchmarks & Performance`](docs/05-benchmarking-and-performance.md) | **Researcher / Tester** | Real-world WAN test data, multi-core scaling charts, FEC microbenchmarks |
| [`06. Troubleshooting Runbook`](docs/06-troubleshooting.md) | **Operator / SRE** | Diagnostic flowcharts, MTU discovery issues, NAT traversal debugging, and telemetry inspection |
| [`Motivation & Philosophy`](docs/motivation.md) | **Everyone** | Design philosophy, anti-censorship regulatory context, and the problem with traditional VPNs |
| [`Turnkey Threshold CA Tutorial`](examples/threshold-ca/README.md) | **Operator** | Step-by-step setup of a 2-of-3 threshold CA quorum with systemd units |

---

## Rust Library & SDK

The `yip` workspace publishes a unified facade crate [`yip-mesh`](crates/yip-mesh) for embedding yip's primitives directly into your Rust applications:

```toml
[dependencies]
yip-mesh = { version = "0.3", features = ["full"] }
```

The published 0.3.0 crate uses handshake v2. For v3 interoperability tests, use the `yip-mesh` crate from the same checkout as the peer.

### Modular Feature Flags

- **`crypto`** (default): AEAD ciphers (ChaCha20-Poly1305), PQNoise handshakes, BLAKE3 keyed ratchets, and key derivations.
- **`wire`** (default): Zero-allocation framing, wire codec parsing, header obfuscation, and control frame encoding.
- **`transport`** (default): Slotted Reed-Solomon Forward Error Correction (FEC), sliding window packet reassembly, and selective ARQ.
- **`membership`** (default): Cryptographic node identity, self-certifying IPv6 mesh addresses, certificate verification, root sets, and anti-entropy gossip.
- **`device`**: TUN/TAP virtual network device abstractions across Linux.
- **`io`**: High-throughput I/O engines supporting Linux `epoll` and `io_uring` with ring buffer pools.
- **`rendezvous`**: Rendezvous and relay protocol (node ids, message codec, server state machine) used for hole-punching and relay fallback.
- **`obf`**: Obfuscation envelope, padding, and timing jitter.
- **`utls`**: TLS 1.3 browser mimicry and REALITY camouflage transport.
- **`ca`**: RFC 9591 FROST threshold certificate authority signer and coordinator protocols.
- **`full`**: Enables all modules above.

---

## License

Copyright © 2026 FEMBOY CYBER NETWORKS LLC.

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`).
