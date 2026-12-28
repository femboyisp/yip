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

Standard VPNs collapse the moment a physical link drops packets. WireGuard delivers exceptional throughput on clean fiber, but on lossy Wi-Fi, cellular networks, or congested trans-oceanic routes, a few percent of packet loss forces TCP into backoff. In this repo's WAN runs (AWS us-east-1 to us-west-2, ~55 ms RTT, median of 24 runs), WireGuard's single TCP stream fell from 407.9 Mbit/s of goodput at 0% injected loss to 2.25 Mbit/s at 1%.

**yip fixes this at the root.** It is a high-performance peer-to-peer mesh VPN in Rust that bakes Reed-Solomon forward error correction (FEC) directly into the datapath. Missing packets are reconstructed from parity in-flight, and a repaired drop never reaches the TCP connections inside the tunnel.

Under the hood, yip pairs proactive loss recovery with a **multi-core sharded data plane** (with an opt-in AF_XDP data path, `driver=xdp`), post-quantum **ML-KEM-768 handshakes** (with ML-KEM-1024 and ML-KEM-512 support), an online ***t*-of-*n* Decentralized Threshold CA** (RFC 9591 FROST), and **Chrome-like TLS mimicry** (the REALITY relay dial's ClientHello matches Chrome's JA4) for networks that block unknown protocols.

> [!TIP]
> **Decentralized Threshold CA Hero Feature**:
> yip avoids single-key CA failure by partitioning root signing authority across a distributed *t*-of-*n* signer quorum (`yip-ca serve`). Because FROST threshold signatures aggregate linearly into a standard 64-byte Ed25519 signature, threshold credentials require zero changes to node verifiers and support zero-touch 70% TTL auto-renewal inside `yipd`. See the turnkey [Threshold CA Quickstart](examples/threshold-ca/README.md).

> [!NOTE]
> yip builds an encrypted peer-to-peer overlay, not an anonymizing mix-net like Tor. Connected peers authenticate directly and see each other's physical IP addresses.

---

## Start Here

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

Because throughput is inversely proportional to the square root of loss probability ($p$), loss caps TCP far below the link's capacity. In the WAN runs above, WireGuard's single stream fell to a median 1.2 Mbit/s at 3% injected loss and 0.5 Mbit/s at 10%.

**yip's answer is proactive in-flight repair.** Instead of waiting for timeout expirations and reactive retransmissions, yip computes Cauchy Reed-Solomon erasure coding over Galois Field $GF(2^8)$ directly in the datapath. For every block of packets, yip generates parity symbols in-flight. In the `fec_reassemble` microbenchmark, repairing one lost packet of a 3-packet block takes about 630 ns, with no heap allocation ([05. Benchmarks](docs/05-benchmarking-and-performance.md)).

---

## Why Choose yip Over WireGuard

yip is engineered as a modern, direct successor to WireGuard for Linux and Android systems, resolving fundamental architectural limitations of traditional tunnels:

| Capability | Linux Kernel WireGuard | yip | Why It Matters |
| :--- | :--- | :--- | :--- |
| **Point-to-Point Simplicity** | Short static `wg0.conf` | Short static `yipd.conf` (Mode 1) | No CA or mesh required for simple tunnels |
| **Clean-Path Throughput** | 401 Mbit/s TCP, 1 stream (WAN median); 2.45 Gbit/s, 4 streams on one computer | 214.9 Mbit/s TCP, 1 stream (WAN median); 3.66 Gbit/s, 4 streams on one computer | yip is slower than in-kernel WireGuard on clean paths; it spends the CPU on userspace crypto and FEC |
| **Lossy Links (1%–10% Loss)** | 2.25 Mbit/s at 1%, 0.8 at 5%, 0.5 at 10% (WAN medians) | 128 Mbit/s at 1%, 68.7 at 5%, 41.8 at 10% (WAN medians; runs ranged widely) | Cauchy RS-FEC and fast retransmission repair drops before TCP sees them |
| **Post-Quantum Cryptography** | Vulnerable (Classical Curve25519) | NIST FIPS 203 ML-KEM-768/1024/512 Hybrid | Immune to store-now-decrypt-later attacks against Curve25519 |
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
- **Systematic Cauchy RS**: In-flight erasure coding over $GF(2^8)$ with Cauchy Reed-Solomon block codes. (An RLNC codec exists in `yip-transport` as a library; `yipd` does not use it.)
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
- **AF_XDP (XSK), opt-in and experimental (#531)**: `driver=xdp` carries tunnel datagrams through AF_XDP rings, one socket per RX queue, with an XDP program that takes only datagrams for the listen address and port. In copy mode it is expected to be slower than the kernel socket; see [docs/02-configuration.md](docs/02-configuration.md#af_xdp-data-path-driverxdp).
- **Asynchronous `io_uring`**: An `io_uring` driver (single shard; single-shot `recvmsg` receives, not multishot) as an alternative to the default `epoll` loop.
- **Multi-Queue TUN Sharding & Outbound Crypto Pool**: `IFF_MULTI_QUEUE` worker isolation maps packet flows to dedicated CPU cores. An opt-in outbound crypto pool (`crypto_workers=N`, default 0, forced to 0 with more than one shard) spreads ChaCha20-Poly1305 sealing of one peer's traffic over worker threads in order; received packets are opened inline.
- **Vectorized Socket I/O**: Batched `recvmmsg` and `sendmmsg` (tunable 32/64/128-packet bursts) with `UDP_SEGMENT` Generic Segmentation Offload (GSO) optimize standard POSIX network paths.
- **Flat Open-Addressing Tables**: Replaces dynamic pointer maps with bounded flat slot tables using SplitMix64 fast hashing and backward-shift deletion with zero tombstones.

### 4. Post-Quantum Cryptography & Identity
- **Single-RTT Hybrid Handshake**: Blends native zero-allocation PQNoise_IKpsk2 (Curve25519) with NIST FIPS 203 ML-KEM-768 (Kyber) by default, supporting ML-KEM-1024 and ML-KEM-512.
- **120-Second Epoch Ratcheting**: With a peer running this version, every data and control key a session uses, idle or not, is replaced within about 120 s of its last use. With an older peer, including the Android `yip_core` engine, keys last until the next full handshake, up to about 10 minutes while idle. Forward secrecy only; the [threat model](docs/04-security-and-threat-model.md#continuous-forward-secrecy--cadence) lists what the ratchet does not cover. The key it replaces is kept 15 s so reordered packets still open. A full post-quantum handshake also runs within 120 s of data, or every 10 minutes while idle, which is what recovers a session after a key compromise. The old epoch also stays open for receiving for 15 s after such a handshake.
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

Every figure here comes from raw output committed under [`crates/yip-bench`](crates/yip-bench/RESULTS.md), produced by a committed harness. The WAN runs are two AWS EC2 `t3.small` hosts, `us-east-1` to `us-west-2` (~55 ms base RTT); figures are the median (and range) of the 24 committed runs, which span several commits.

<p align="center">
  <img src="assets/bench-throughput-loss.svg" width="49%" alt="TCP goodput under injected packet loss, median and range of the WAN runs" />
  <img src="assets/bench-fec-recovery.svg" width="49%" alt="Effective packet loss under injected loss, median and range of the WAN runs" />
</p>

- **Under loss, yip keeps TCP moving where WireGuard and OpenVPN collapse**: at 5% injected loss, yip's single TCP stream had a median 68.65 Mbit/s (12.4 to 348.1 across runs) against WireGuard's 0.8 (0.7 to 1.2); at 10%, 41.8 Mbit/s (5.2 to 200.1) against 0.5 (0.4 to 0.6).
- **Effective loss**: at 10% injected loss, ping loss through yip had a median of 1% (0 to 4%), against 11% (5 to 14%) through WireGuard.
- **Clean paths cost throughput**: with no loss, yip's single stream had a median 214.9 Mbit/s against WireGuard's 401.15 Mbit/s on the same hosts. With almost no delay between two network namespaces on one computer, 4 streams reached a median 3.66 Gbit/s through yip (2.26 to 4.65) and 2.45 through WireGuard (2.38 to 2.53): [raw output](crates/yip-bench/results/netns-wireguard/README.md).
- **The runs vary a lot**: yip's goodput at 5% loss ranged from 12.4 to 348.1 Mbit/s across the 24 runs, so read single figures with care. Raw data: `crates/yip-bench/wan/results/*/wan.csv`; summary: `crates/yip-bench/wan/results/summary.csv` (`reduce_runs.py`).

### Data Plane Drivers: You Do Not Need AF_XDP

`yip` does not need `AF_XDP`, root eBPF or special NIC drivers. The default driver uses standard Linux sockets (`epoll` with GSO/GRO). `AF_XDP` is an optional, experimental data path (`driver=xdp`, #537), and in copy mode it is expected to be slower than the kernel socket:

| Driver | Technology | Kernel / Platform Support | Privileges Required |
| :--- | :--- | :--- | :--- |
| **Default** | **Vectorized `epoll` + GSO/GRO** | Linux | `CAP_NET_ADMIN` for the TUN device |
| **`io_uring`** | **`io_uring` (single shard, single-shot receives)** | Linux with `io_uring` | `CAP_NET_ADMIN` |
| **Opt-in (#537)** | **`AF_XDP`** (`driver=xdp`) | Linux; copy mode on drivers without zero-copy | Root / `CAP_NET_ADMIN` and eBPF |

<p align="center">
  <img src="assets/bench-scaling.svg" width="80%" alt="TCP throughput of yip's threaded, sharded and AF_XDP data paths by worker threads, with kernel WireGuard for comparison" />
</p>

Between two large servers in one data centre (EC2 `c6in.16xlarge`, 32 TCP streams, no loss), yip's default threaded data path reached 7.17 Gbit/s and kernel WireGuard 5.01. More than two worker threads did not help, and AF_XDP was slower than the default. With one stream over a long clean path WireGuard is still faster (above). [Raw data and method](crates/yip-bench/results/scale/README.md).

### Comparison With Other Tunnels

Pending: measured in the 0.3.0 WAN run (17 contenders)

The WAN runs so far measured yip, WireGuard (kernel) and OpenVPN against a no-tunnel baseline:

<details>
<summary><b>Click to expand multi-region cloud WAN netem benchmark data (AWS us-east-1 to us-west-2)</b></summary>

<!-- BENCHMARK-TABLE-START -->

<!-- generated by crates/yip-bench/wan/collect.sh from results/summary.csv -->
*`EC2 us-east-1 (t3.small)` to `EC2 us-west-2 (t3.small)`. Median (min-max) of 24 runs, the latest at commit `882b61a`. TCP is one iperf3 stream; loss is `tc netem` on the outer path.*

| tunnel | TCP clean (Mbit/s) | TCP at 0% loss (Mbit/s) | TCP at 1% loss (Mbit/s) | TCP at 3% loss (Mbit/s) | TCP at 5% loss (Mbit/s) | TCP at 10% loss (Mbit/s) | Effective loss at 10% injected |
| :--- | --: | --: | --: | --: | --: | --: | --: |
| `baseline` | 362.3 (216.3-428.3) | 362 (153.1-497.9) | 3.75 (2.7-36.4) | 1.8 (1.6-3.7) | 1.3 (0.8-1.6) | 0.7 (0.4-1) | 11% (3-17) |
| `yip` | 214.9 (92.3-312.9) | 189.6 (65.1-412) | 128.05 (11.3-349.3) | 124.2 (11.6-372.3) | 68.65 (12.4-348.1) | 41.8 (5.2-200.1) | 1% (0-4) |
| `wireguard` | 401.15 (311.9-453.1) | 407.9 (258.5-455.6) | 2.25 (1.6-3.5) | 1.2 (0.9-1.6) | 0.8 (0.7-1.2) | 0.5 (0.4-0.6) | 11% (5-14) |
| `openvpn` | 25.4 (16.6-42.7) | 22.45 (16.9-40.9) | 2.65 (1.9-3.8) | 1.2 (0.8-1.9) | 0.85 (0.7-1.3) | 0.5 (0.4-0.7) | 10% (3-21) |

<!-- BENCHMARK-TABLE-END -->

> **Methodology notes:**
> - **Hosts:** two AWS EC2 `t3.small` instances, `us-east-1` and `us-west-2`, ~55 ms base RTT. Runs span 2026-10-18 to 2026-11-25 and several commits.
> - **Overlay MTU:** 1380 bytes for every tunnel; the underlay MTU was not recorded.
> - **Loss injection:** `tc netem` loss on host A's outer egress, filtered to the tunnel's UDP port.
> - **From the next run on:** the harness drops single packets on each receiver's ingress (an ifb, receive offloads off), in both directions, and checks the injected loss at every step; a step that fails the check is shown as void. Those runs are summarised apart from the runs above, which are not comparable with them. Method: [05. Benchmarks & Performance](docs/05-benchmarking-and-performance.md).
> - **TCP:** the hosts' default congestion control, one `iperf3` stream.
> - **Variance:** large. yip's single-stream goodput with no loss ranged from 92.3 to 312.9 Mbit/s across the runs.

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

### Modular Feature Flags

- **`crypto`** (default): AEAD ciphers (ChaCha20-Poly1305), native zero-alloc PQNoise handshakes, BLAKE3 keyed ratchets, and key derivations.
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
