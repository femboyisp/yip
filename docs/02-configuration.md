# Configuration Reference & Topology Catalog

This document is the definitive configuration guide and topology catalog for `yip` and its core daemon, `yipd`. It covers end-to-end deployment topologies, complete annotated parameter specifications verified against [`bin/yipd/src/config.rs`](../bin/yipd/src/config.rs), validation procedures, and runtime socket management.

For initial installation and system service setup, see [01-getting-started.md](01-getting-started.md).
For wire protocol internals and cryptography specifications, see [03-architecture.md](03-architecture.md).
For automated benchmarks and performance tuning, see [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md).
A baseline commented configuration file is maintained at [`example.config`](../example.config).

---

## Table of Contents

- [1. Configuration Architecture](#1-configuration-architecture)
  - [Syntax and Grammar](#syntax-and-grammar)
  - [Key-Value Directive Mapping](#key-value-directive-mapping)
  - [File Security and Linux Capabilities](#file-security-and-linux-capabilities)
- [2. Starter Topology Catalog](#2-starter-topology-catalog)
  - [Scenario A: Static Direct Point-to-Point (VPS-to-VPS)](#scenario-a-static-direct-point-to-point-vps-to-vps)
  - [Scenario B: Dynamic NAT Traversal (Hole Punching & Blind Relay)](#scenario-b-dynamic-nat-traversal-hole-punching--blind-relay)
  - [Scenario C: Censorship-Circumvention Transport (REALITY + uTLS + DAITA)](#scenario-c-censorship-circumvention-transport-reality--utls--daita)
  - [Scenario D: Multi-Queue Sharded Enterprise Gateway (10G/40G/100G NICs)](#scenario-d-multi-queue-sharded-enterprise-gateway-10g40g100g-nics)
- [3. Annotated Parameter Reference Dictionary](#3-annotated-parameter-reference-dictionary)
  - [Node & Control (`[node]`)](#node--control-node)
  - [Interface & Kernel Driver (`[interface]`)](#interface--kernel-driver-interface)
  - [Wire Transport (`[transport]`)](#wire-transport-transport)
  - [Forward Error Correction (`fec_*` keys)](#forward-error-correction-fec_-keys)
  - [Anti-DPI Obfuscation & Traffic Defense (`[obfuscation]`)](#anti-dpi-obfuscation--traffic-defense-obfuscation)
  - [Rendezvous, Relays & Mesh Discovery (`[rendezvous]`)](#rendezvous-relays--mesh-discovery-rendezvous)
  - [Relay Sharding with `yip-ctrl` (two relays per network)](#relay-sharding-with-yip-ctrl-two-relays-per-network)
  - [Bit Error Rate Tests (`bert_*`)](#bit-error-rate-tests-bert_)
  - [Peer Declarations (`[peer]`)](#peer-declarations-peer)
  - [DNS: Mesh Names and the Host's Resolver](#dns-mesh-names-and-the-hosts-resolver)
- [4. Configuration Validation & Hot-Reloading](#4-configuration-validation--hot-reloading)
  - [Configuration Validation & Safety Checks](#configuration-validation--safety-checks)
  - [Mutual Exclusivity & Conflict Matrix](#mutual-exclusivity--conflict-matrix)
  - [Dynamic Reloading via SIGHUP](#dynamic-reloading-via-sighup)
  - [Runtime Socket Management (`yipctl`)](#runtime-socket-management-yipctl)
- [5. `yip-ca` Command-Line Reference](#5-yip-ca-command-line-reference)
- [6. Command-Line Reference](#6-command-line-reference)
- [7. Troubleshooting Common Failures](#7-troubleshooting-common-failures)

---

## 1. Configuration Architecture

### Syntax and Grammar

`yipd` reads configuration from a line-based `key=value` text file. The configuration parser conforms to the following rules:

1. **One directive per line**: Each active configuration statement must be formatted as `key=value`. Whitespace surrounding keys and values is stripped automatically.
2. **Comments and blanks**: Blank lines and lines beginning with `#` are treated as comments and ignored. Inline comments following values are not supported on standard key assignments.
3. **Hexadecimal formatting**: All cryptographic keys, hashes, and identifiers are formatted as raw hexadecimal strings (lowercase or uppercase):
   - **64 hex characters (32 bytes)**: X25519 node keys, peer public keys, Ed25519 CA keys, Ed25519 member signing keys, obfuscation PSKs, and REALITY public keys.
   - **32 hex characters (16 bytes)**: Mesh `network_id`.
   - **16 hex characters (8 bytes)**: REALITY `short_id` tokens.
4. **Peer blocks**: Multiple remote peers are defined using repeatable `[peer]` block headers, followed by peer-scoped `public_key` and optional `endpoint` directives.
5. **Unknown keys are errors**: a key yipd does not read stops the load (at start, and on `SIGHUP`, which then keeps the running config) with the key's name and line number, for example `line 12: unknown config key 'log_levle'`. The value is never printed. Keys that older versions of this page listed but yipd has no feature for (`log_level`, `flow_class`, the removed `initiate`, and `enabled`, `scheme`, `initial_repair_ratio`, `max_repair_ratio`, `target_loss_fraction` and `arq_timeout_ms` under `[fec]`) are refused with the reason. `mdns_services`, `mdns_interfaces` and `mdns_rate_limit` are refused too unless `mdns=on`, which this version does not support yet.

### Key-Value Directive Mapping

`bin/yipd/src/config.rs` parses flat `key=value` lines. The groups below are a way to read the reference; there is no TOML form and no alternative key names beyond the aliases listed in the tables. A `[section]` header other than `[peer]` / `[[peer]]` only matters for the refused `[fec]` keys (`enabled`, `scheme`); keys keep their flat names in any section:

```
[node]          -> local_private, local_public, kem, listen, control_socket
[interface]     -> device, device_kind, mtu, shards
[transport]     -> transport, tls_sni
[fec]           -> fec, fec_redundancy
[obfuscation]   -> obf_psk, traffic_defense, defense_buckets, defense_cover_*
[rendezvous]    -> rendezvous, ca_public, cert, roots, member_sign_private, network_id
[peer]          -> public_key, endpoint (repeatable blocks)
```

These groups are only a way to read the reference below. The parser reads flat `key=value` lines: a `[section]` header other than `[peer]` / `[[peer]]` is skipped, and keys keep their flat names inside it (`fec_redundancy=10`, not `redundancy=10` under `[fec]`). An unknown key is refused, in any section. The parameter dictionary below lists the exact key names accepted by [`bin/yipd/src/config.rs`](../bin/yipd/src/config.rs).

### File Security and Linux Capabilities

Configuration files contain long-term private keys (`local_private`, `member_sign_private`) and pre-shared obfuscation secrets (`obf_psk`). Protect the configuration file with strict filesystem access controls:

```sh
sudo chown root:root /etc/yip/yipd.conf
sudo chmod 0600 /etc/yip/yipd.conf
```

`yipd` does not require full root privileges if granted ambient Linux capabilities:
- `CAP_NET_ADMIN`: Allocate and configure TUN/TAP devices and interface IP addresses.
- `CAP_NET_RAW`: Construct and bind low-level sockets.
- `CAP_NET_BIND_SERVICE`: Bind privileged low-number ports (e.g. `443/UDP` or `443/TCP`).
- `CAP_IPC_LOCK`: Lock memory pages for io_uring buffers (`ulimit -l unlimited`). The opt-in AF_XDP data path (`driver=xdp`, #537) needs it for its UMEM (16 MiB per RX queue at the default chunk size).

---

## 2. Starter Topology Catalog

### Scenario A: Static Direct Point-to-Point (VPS-to-VPS)

This scenario connects two publicly addressable Linux cloud instances over a direct UDP tunnel with symmetric Cauchy Reed-Solomon Forward Error Correction (RS-FEC). Both endpoints have static public IPv4/IPv6 addresses.

```mermaid
flowchart LR
    subgraph Host_A ["Host A: 198.51.100.1"]
        A_D[yipd daemon]
        A_TUN[yip0: 10.100.0.1/24<br/>fc00::1/64]
        A_D --- A_TUN
    end

    subgraph Host_B ["Host B: 203.0.113.2"]
        B_D[yipd daemon]
        B_TUN[yip0: 10.100.0.2/24<br/>fc00::2/64]
        B_D --- B_TUN
    end

    A_D <== "Direct UDP (Wire: 443/UDP)<br/>Systematic Cauchy RS-FEC" ==> B_D
```

#### Host A Configuration (`/etc/yip/yipd.conf`)

```ini
# Core node parameters
local_private=e81d76326087b220d3f237ef39aa4d91361ff55b7661005a7657d23d8c117d4a
local_public=7df4d68205f03a2cae7e1713444fcda80ff43a29de7e9b0b4b2c159286d9a11a
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=0.0.0.0:443
device=yip0
device_kind=tun
mtu=1400
shards=1
control_socket=/run/yipd/yip.sock

# Wire transport
transport=raw

# Remote peer declaration: Host B
[peer]
public_key=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
pq_public_key=<pq_public-hex-from-Host-B-yipd-genkey>
endpoint=203.0.113.2:443
```

#### Host B Configuration (`/etc/yip/yipd.conf`)

```ini
# Core node parameters
local_private=50b522bb0b57e7eb133e9b11b5275ea011cf8c3f4e24eb37452d192131b0e01c
local_public=9b49ffeb4566b53a0f78cae08920bc9e30a6e0c60f252cfdf4740e74f8c92b21
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=0.0.0.0:443
device=yip0
device_kind=tun
mtu=1400
shards=1
control_socket=/run/yipd/yip.sock

# Wire transport
transport=raw

# Remote peer declaration: Host A
[peer]
public_key=7df4d68205f03a2cae7e1713444fcda80ff43a29de7e9b0b4b2c159286d9a11a
pq_public_key=<pq_public-hex-from-Host-A-yipd-genkey>
endpoint=198.51.100.1:443
```

#### Network Interface Bring-Up & Verification

`yipd` brings `yip0` up and gives it the node's self-certifying IPv6 address itself. Add any other overlay addresses you want to use:

**On Host A:**
```sh
sudo ip addr add 10.100.0.1/24 dev yip0
sudo ip addr add fc00::1/64 dev yip0
```

**On Host B:**
```sh
sudo ip addr add 10.100.0.2/24 dev yip0
sudo ip addr add fc00::2/64 dev yip0
```

**Verify connectivity:**
```sh
ping -c 4 10.100.0.2
yipctl top
```

> [!NOTE]
> `listen=0.0.0.0:443` binds UDP port 443. Port 443 is unassigned to traditional VPN protocols and avoids automated DPI port filters that match WireGuard (51820) or OpenVPN (1194).

---

### Scenario B: Dynamic NAT Traversal (Hole Punching & Blind Relay)

This scenario connects two nodes residing behind residential or carrier-grade NAT (CGNAT) without public IP addresses. Both nodes coordinate through an intermediate, unprivileged `yip-rendezvous` server.

```mermaid
sequenceDiagram
    autonumber
    participant ClientA as Node A (Behind NAT 1)
    participant Rendezvous as yip-rendezvous (Public IP)
    participant ClientB as Node B (Behind NAT 2)

    Note over ClientA,ClientB: 1. Lazy Registration & Keepalive
    ClientA->>Rendezvous: Register (Reflected Endpoint A)
    ClientB->>Rendezvous: Register (Reflected Endpoint B)

    Note over ClientA,ClientB: 2. Hole-Punch Coordination
    Rendezvous-->>ClientA: Punch Candidate (Reflected Endpoint B)
    Rendezvous-->>ClientB: Punch Candidate (Reflected Endpoint A)

    ClientA->>ClientB: Direct Probe (Noise handshake)
    ClientB->>ClientA: Direct Probe (Noise handshake)

    alt Hole-Punch Succeeds (Cone / Restricted NAT)
        ClientA<<-->>ClientB: Direct Encrypted Datagrams (Noise-IK + RS-FEC)
    else No handshake within the punch window
        ClientA->>Rendezvous: RelaySend [Encrypted Payload]
        Rendezvous->>ClientB: RelayDeliver [Encrypted Payload]
    end
```

#### Rendezvous Server Deployment

On a publicly accessible cloud instance (e.g. `198.51.100.5`):

```sh
# Run unprivileged standalone rendezvous with shared obfuscation PSK.
# --allow-unsigned accepts registrations that nothing proves: anyone who can reach
# the server can claim any node id. With mesh certificates, use
# --roots <path> --network-id <hex32> for one mesh, or --roots-dir <dir> for many
# (one <network-id-hex32>.roots file per network, rescanned every 10 s).
# One of these is required.
yip-rendezvous 0.0.0.0:51821 --allow-unsigned \
  --obf-psk c058438031ac60191a28852334d20f33ef7ad15ac39ede42150bd23d66f5b024
```

#### Node A Configuration (`/etc/yip/yipd.conf`)

```ini
local_private=dd152fc311a115549005da852d101a7d3a14594c728f71ff87aa0872da6c0fa9
local_public=bf923deeaddb66dde39e99987abdfd789c54eb882a570c340cd338071727ceeb
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=0.0.0.0
device=yip0
device_kind=tun

# Intermediate rendezvous coordinator
rendezvous=198.51.100.5:51821
obf_psk=c058438031ac60191a28852334d20f33ef7ad15ac39ede42150bd23d66f5b024

# Remote peer: endpoint is omitted because Node B is behind NAT
[peer]
public_key=1f5b6b76d9723a79221777a7450522c32faa7300efd59b0a5efa42665cac0a0a
pq_public_key=<pq_public-hex-from-Node-B-yipd-genkey>
```

#### Node B Configuration (`/etc/yip/yipd.conf`)

```ini
local_private=b7f496a24be70c3a856e53a21456963c784aaf0d4f21dce9eca620120974eada
local_public=1f5b6b76d9723a79221777a7450522c32faa7300efd59b0a5efa42665cac0a0a
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=0.0.0.0
device=yip0
device_kind=tun

# Intermediate rendezvous coordinator
rendezvous=198.51.100.5:51821
obf_psk=c058438031ac60191a28852334d20f33ef7ad15ac39ede42150bd23d66f5b024

# Remote peer: endpoint is omitted because Node A is behind NAT
[peer]
public_key=bf923deeaddb66dde39e99987abdfd789c54eb882a570c340cd338071727ceeb
pq_public_key=<pq_public-hex-from-Node-A-yipd-genkey>
```

> [!TIP]
> **Escalation Path**: Nodes begin in the `Direct` probe state. If no handshake completes within 3 s, they transition to `Punch` (coordinated bidirectional UDP hole punching at the address the rendezvous server reports). If no handshake completes within the next 5 s, traffic fails over to `Relay` blind forwarding. yipd escalates on these timers (`bin/yipd/src/path.rs`); there is no STUN client, but a node with a UDP relay classifies its NAT against it (see [NAT classification](#nat-classification-and-port-prediction)), and two symmetric NATs go to the relay at once. The rendezvous server only sees ciphertext and cannot inspect inner tunnel contents.

---

### Scenario C: Censorship-Circumvention Transport (REALITY + uTLS + DAITA)

This scenario is designed for highly hostile network environments subject to active probing, machine learning traffic classification, and stateful Deep Packet Inspection (DPI).

It deploys:
1. **uTLS Chrome Impersonation**: The relay-dial `ClientHello` carries Chrome 150's extension contents. Its extension order is shuffled per connection, as Chrome's is, so its JA4 matches a Chrome 150 capture and its JA3 varies (`crates/yip-utls/tests/ja_diff.rs`).
2. **Xray-REALITY TLS 1.3 Certificate Borrowing**: The server steals a live TLS 1.3 leaf certificate from a high-reputation domain (e.g. `www.microsoft.com`). Unauthenticated active probers are transparently spliced into the real target site.
3. **DAITA Traffic Analysis Defenses**: Quantizes packet sizes into fixed buckets and injects stochastic decoy cover bursts during idle periods.

```mermaid
flowchart TD
    Client[yipd Client] -- "1. Crafted ClientHello (uTLS Chrome)<br/>auth seal in legacy_session_id" --> Relay[yip-rendezvous REALITY Relay]

    Relay -- "Valid Auth Seal + Pinned PBK?" --> AuthCheck{Authenticated?}

    AuthCheck -- "YES" --> Tunnel[Terminate TLS with Forged Leaf<br/>Establish Noise-IK Datagram Tunnel<br/>DAITA Packet Quantization]
    AuthCheck -- "NO (Active Prober / Scanner)" --> DecoySplice[Transparent TCP Splice<br/>Proxy to www.microsoft.com:443]
    DecoySplice --> RealSite[(Real www.microsoft.com)]
```

#### Relay Server Launch Command

On a public VPS outside censorship boundaries:

```sh
# --allow-unsigned: see Scenario B; use --roots or --roots-dir with certificates
yip-rendezvous 0.0.0.0:51821 --allow-unsigned \
  --obf-psk 6d752f062201ce61222b06e28317c4568f0f3501d0eb4a5e28c0ac0b541f8f18 \
  --listen-tcp 0.0.0.0:443 \
  --reality-dest www.microsoft.com:443 \
  --reality-server-name www.microsoft.com \
  --reality-private-key a588ac85b395f7403c042e72fa4891ade68dda1779e7356a9823116bb098f527 \
  --reality-short-id 0123456789abcdef
```

*Note: The corresponding public key for private key `a588ac85...f527` is the `public=` line `yipd --genkey` printed with it (here `9246fe11...9366`).*

#### Client Node Configuration (`/etc/yip/yipd.conf`)

```ini
local_private=d8e1d3269e750a802a3a64c9f07c2691ebbbc830a00d7a2f98aac554708822ab
local_public=5bc3510da3fb0d32c493aab3a1eac641f81a7f87cc7d3977af594174e4d3c946
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=0.0.0.0
device=yip0
device_kind=tun

# REALITY Relay Dial
# Syntax: reality://<relay-host>:<port>?pbk=<pubkey>&sid=<short-id>&sni=<decoy-sni>&verify=on
rendezvous=reality://relay.example.org:443?pbk=9246fe11d923f5cc24424c1833fba7aec0f80868987b2c3fa77e6543dec69366&sid=0123456789abcdef&sni=www.microsoft.com&verify=on
obf_psk=6d752f062201ce61222b06e28317c4568f0f3501d0eb4a5e28c0ac0b541f8f18

# Traffic Analysis Defense (DAITA)
traffic_defense=paranoid
defense_buckets=512,1420
defense_cover_interval_ms=150
defense_cover_burst_max=4
defense_jitter_max_ms=4

# Far-end peer terminating through the same REALITY relay
[peer]
public_key=93dedf18e5942c787403576ab4fc80e8969a760912613957781c930ae0ddbb61
pq_public_key=<pq_public-hex-from-peer-yipd-genkey>
```

> [!IMPORTANT]
> **Relay Verification (`verify=on`)**: The client cryptographically verifies that the server's ephemeral TLS 1.3 `CertificateVerify` signature is derived from the shared ECDH auth secret. If an on-path censor intercepts or proxies the connection, verification fails closed, emitting a browser-faithful `bad_certificate` alert before backing off.

---

### Scenario D: Multi-Queue Sharded Enterprise Gateway (10G/40G/100G NICs)

This scenario configures a high-throughput enterprise edge gateway serving hundreds of concurrent tunnels across a multi-core server with hardware RSS packet steering and multi-queue TUN allocations.

> [!NOTE]
> This scenario uses the sharded kernel-socket data plane (`shards=8`) and does not set `driver=xdp`, which is opt-in (#537) and, in copy mode, slower than the kernel socket.

```mermaid
flowchart TD
    subgraph NIC ["Hardware NIC (10G/40G/100G)"]
        Q0[RX/TX Queue 0]
        Q1[RX/TX Queue 1]
        Q2[RX/TX Queue 2]
        Q3[RX/TX Queue 3]
    end

    subgraph Datapath ["yipd Multi-Queue Worker Shards"]
        W0[Worker Shard 0<br/>CPU Core 0 / epoll]
        W1[Worker Shard 1<br/>CPU Core 1 / epoll]
        W2[Worker Shard 2<br/>CPU Core 2 / epoll]
        W3[Worker Shard 3<br/>CPU Core 3 / epoll]
    end

    subgraph TUN ["Multi-Queue TUN Device (IFF_MULTI_QUEUE)"]
        T0[Queue Handle 0]
        T1[Queue Handle 1]
        T2[Queue Handle 2]
        T3[Queue Handle 3]
    end

    Q0 <--> W0 <--> T0
    Q1 <--> W1 <--> T1
    Q2 <--> W2 <--> T2
    Q3 <--> W3 <--> T3
```

#### Gateway Host Configuration (`/etc/yip/yipd.conf`)

```ini
# Core Node
local_private=38e55e4bf5b7d903f5ad6f406ab2d3e0984a95610ecae251783515436c7a8fe8
local_public=47d25e016147610fa65d93e157291a13481e18d6e326b48fbba2637651a5d2eb
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=198.51.100.10:443
device=yip0
device_kind=tun

# Enterprise Datapath Scaling
mtu=9000
shards=8
control_socket=/run/yipd/yip.sock
transport=raw

# Remote Datacenter Peer
[peer]
public_key=4138e653ea9d05e0455dbca11bda603b54d6fa7c588523ae1c5eec7d121c272f
pq_public_key=<pq_public-hex-from-datacenter-peer-yipd-genkey>
endpoint=203.0.113.50:443

# Remote Branch Office Peer
[peer]
public_key=19b48f95c0c920f3c8340d99ef871ef3b55a8e0cb2049e6f3dfaa6221f00b991
pq_public_key=<pq_public-hex-from-branch-peer-yipd-genkey>
endpoint=198.51.100.200:443
```

#### Kernel & System Optimization Directives

Before launching the enterprise gateway, tune Linux socket buffers and locked memory limits:

```sh
# 1. Allow locked memory allocation for AF_XDP / io_uring UMEM rings
sudo prlimit --pid=$$ --memlock=unlimited

# 2. Configure network socket buffer maximums
sudo sysctl -w net.core.rmem_max=134217728
sudo sysctl -w net.core.wmem_max=134217728
sudo sysctl -w net.core.netdev_max_backlog=250000

# 3. Match physical NIC RSS queues to worker shards (e.g. 8 cores)
sudo ethtool -L eth0 combined 8

# 4. Launch the daemon (io_uring runs single-shard only, so shards=8 uses
#    the sharded epoll loop; YIP_USE_URING has no effect here)
sudo yipd /etc/yip/yipd.conf
```

> [!NOTE]
> Setting `shards=8` enables multi-threaded core pinning. `yipd` allocates an `IFF_MULTI_QUEUE` TUN interface with 8 file descriptors and creates 8 `SO_REUSEPORT` UDP listening sockets, ensuring that packet processing never suffers cross-core mutex contention.

---

### Scenario E: Decentralized Zero-Trust Mesh (`yip-ca` + Gossip Discovery)

This scenario deploys an enterprise or community zero-trust mesh where nodes authenticate through an offline Certificate Authority (`yip-ca`), gossip peer reachability dynamically, and require **zero manual `[peer]` blocks**.

```mermaid
flowchart TD
    subgraph Offline Management
        CA[Offline Authority: yip-ca<br/>Issues Member Certs & Signs RootSet]
    end

    subgraph Mesh Network
        Seed[Seed Root Node<br/>Reachable at public IP<br/>Anchor in network.roots]
        NodeA[Member Node A<br/>Valid Cert & Gossip Engine]
        NodeB[Member Node B<br/>Valid Cert & Gossip Engine]
    end

    CA -.->|Distribute node.cert & network.roots| Seed
    CA -.->|Distribute node.cert & network.roots| NodeA
    CA -.->|Distribute node.cert & network.roots| NodeB

    NodeA <-->|1. Bootstrap Handshake & Gossip| Seed
    NodeB <-->|1. Bootstrap Handshake & Gossip| Seed
    NodeA <-.->|2. Epidemic Gossip Convergence| NodeB
    NodeA <===>|3. Direct Encrypted Tunnel on Demand| NodeB
```

#### 1. Issue Member Certificates via `yip-ca`

On your offline administrative workstation:

```sh
# Mint the root CA
yip-ca genkey > ca.key

# Issue cert for Member Node A (using Node A's identity and signing public keys)
# Optional: --ipv4-pool (or --node-ipv4) assigns a mesh IPv4 address in the signed cert
yip-ca sign-cert \
  --member 4cbc48cf095389d829abf3c7d78747ca35c96483375bd73860b2ebba94c99d50 \
  --member-sign c0b221a5986e7d279d9c39040a1db1721ee57f5febb2f6be4a661aa1076e9e8a \
  --network f11a8e0df8fa6352eeb62192de7ece47 \
  --days 365 \
  --ipv4-pool 10.42.0.0/24 \
  --pool-state /etc/yip/ca-ipv4-pool.txt \
  --ca-private $(grep '^ca_private=' ca.key | cut -d= -f2) > nodeA.cert

# Assemble and sign the seed root set (listing Seed Node): pubkey, endpoint,
# and the seed's ML-KEM key (the pq_public= line of its `yipd --genkey`;
# include the matching `local_pq_seed=` in the seed's `yipd.conf`)
echo "bf923deeaddb66dde39e99987abdfd789c54eb882a570c340cd338071727ceeb 198.51.100.1:443 $SEED_PQ_PUBLIC" > roots.in
yip-ca sign-roots \
  --roots roots.in \
  --version 1 \
  --ca-private $(grep '^ca_private=' ca.key | cut -d= -f2) > network.roots
```

#### 2. Seed Node Configuration (`/etc/yip/yipd.conf` on 198.51.100.1)

```ini
local_private=dd152fc311a115549005da852d101a7d3a14594c728f71ff87aa0872da6c0fa9
local_public=bf923deeaddb66dde39e99987abdfd789c54eb882a570c340cd338071727ceeb
local_pq_seed=<128-hex-char local_pq_seed= from Seed Node yipd --genkey>
kem=mlkem768
listen=0.0.0.0:443
device=yip0
device_kind=tun

# All 5 Mesh Directives
ca_public=8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
cert=/etc/yip/seed.cert
roots=/etc/yip/network.roots
member_sign_private=986590d0751560e38dff71028e032c0182c6de4c327b06eda5e0a476efd13eba
network_id=f11a8e0df8fa6352eeb62192de7ece47
```

#### 3. Member Node Configuration (`/etc/yip/yipd.conf` on Node A)

```ini
local_private=2f2b5880cc15f29f826e876f5396c6f418e2366b73b415c5441f152b23c0334d
local_public=4cbc48cf095389d829abf3c7d78747ca35c96483375bd73860b2ebba94c99d50
local_pq_seed=<128-hex-char local_pq_seed= line of the same yipd --genkey>
kem=mlkem768
listen=0.0.0.0:443
device=yip0
device_kind=tun

# All 5 Mesh Directives
ca_public=8a03a4cf43c2907041efb394c0effabad5bdb4cbbc35d17c924c0b6cbfa8ba75
cert=/etc/yip/nodeA.cert
roots=/etc/yip/network.roots
member_sign_private=c22239d00522843313aa03a662e8f0cb6abb7889f8f103510ebb5dee0e924857
network_id=f11a8e0df8fa6352eeb62192de7ece47

# Optional: Online Threshold CA Coordinator for zero-touch 70% TTL auto-renewal
threshold_ca_server=198.51.100.10:4443

# Optional: Set rendezvous relay for members behind NAT
rendezvous=198.51.100.1:443
```

---

## 3. Annotated Parameter Reference Dictionary

### Node & Control (`[node]`)

Parameters governing node identity, cryptographic keys, network listening, and administration sockets.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `local_private` | String (Hex) | *None* (Required) | 64 hex characters (32 bytes) | Defines this node's long-term X25519 private key. Kept strictly secret. Used to authenticate handshakes via Noise-IK. |
| `local_public` | String (Hex) | *None* (Required) | 64 hex characters (32 bytes) | Public half of the node's X25519 keypair. Determines the node's self-certifying IPv6 address (`yipd --addr`). |
| `local_pq_seed` | String (Hex) | *Legacy fallback from `local_private`* | 128 hex characters (64 bytes) | Independent ML-KEM static keypair seed (`local_pq_seed=` from `yipd --genkey`). Kept strictly secret. Required to match `pq_public=` printed by `yipd --genkey` so the node's static ML-KEM key is cryptographically independent of its X25519 key. |
| `kem` | String | `mlkem768` | `mlkem768`, `mlkem1024`, `mlkem512` | Post-quantum KEM algorithm selection (NIST FIPS 203). Combined with X25519 and ChaCha20-Poly1305 in hybrid PQNoise-IKpsk2. |
| `listen` | String | `0.0.0.0:443` | `IP:port` or `IP` | Local socket bind address. If port is omitted or absent, defaults to port 443 with fallback to 8443 if unprivileged. |
| `control_socket` | String (Path) | *None*: no control socket | Absolute filesystem path | Path of the UNIX domain control socket for `yipctl` (status, telemetry, `yipctl reload`). yipd itself has no default: run by hand, it opens a control socket only when this key or `yipd <conf> --control <path>` is given. The packaged service files pass `--control-default /run/yipd/yip.sock`, so a packaged yipd has one unless this key names another: the systemd unit (deb, rpm, Arch, `install.sh`), the OpenRC script (apk; `YIPD_CONTROL=` in `/etc/conf.d/yipd` turns it off, and instance `yipd.NAME` defaults to `/run/yipd/yipd.NAME.sock`), runit (`YIPD_CONTROL=`), the NixOS module (`services.yip.controlSocket`, `null` for none), OpenWrt's procd script (`/var/run/yipd/yip.sock`, root only; `uci set yip.main.control_socket=none` for none) and the container images (root only inside the container). A `--control-default` socket that cannot be opened is logged and yipd runs without it; one named by this key or `--control` stops yipd if it cannot be opened. `--control` overrides this key, and yipd logs it when they differ. yipd does not take over a socket another process is serving. `yipctl` talks to `/run/yipd/yip.sock`, or the `-c <path>` it is given, and only when root, the calling user, or the user named with `yipctl --server-user <name|uid>` serves it (checked with `SO_PEERCRED`); give `--server-user` when yipd runs as its own user. `systemctl reload yipd` (SIGHUP) works without a control socket. The socket belongs to group `yip` (mode 0660): root and yipd's own user control yipd, `yip` members read its status, and a `yip-operators` member must also be in `yip` to connect. |

#### Port Plausibility & Fallback Rules
`yipd` avoids identifiable default VPN ports (such as `51820` for WireGuard, `1194` for OpenVPN, and `500`/`4500` for IPsec). When `listen` is omitted or provided as an IP without a port (e.g. `listen=0.0.0.0`), port **443** is auto-selected. If binding 443 fails with `EACCES` / `PermissionDenied` (e.g. unprivileged execution without `CAP_NET_BIND_SERVICE`), `yipd` falls back to port **8443** and logs a warning.

---

### Interface & Kernel Driver (`[interface]`)

Parameters governing the virtual Linux network adapter and kernel packet datapath.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `device` | String | *None* (Required) | String (e.g. `yip0`, `tun1`) | Virtual network adapter name registered with the Linux network stack. |
| `device_kind` | String | `tun` | `tun`, `tap` | Selects datapath encapsulation mode: `tun` creates an L3 (IP) tunnel; `tap` creates an L2 (Ethernet frame) tunnel for bridging. |
| `device_name` | String | The name pinned in the certificate, else the OS hostname | DNS label | This node's name in the mesh. Described under [Node-Level IPv4 Mesh Directives](#node-level-ipv4-mesh-directives-node--top-level). |
| `network_name` | String | `yip` | DNS label | The network's label in mesh DNS names (`<device>.<network_name>.<dns_suffix>`). |
| `dns_suffix` | String | `internal` | DNS label, not `local` | The last part of mesh DNS names. Described under [Node-Level IPv4 Mesh Directives](#node-level-ipv4-mesh-directives-node--top-level). |
| `overlay_ip` | String (CIDR) | *None* | IPv4 CIDR (e.g. `10.42.0.1/24`; a bare address is `/32`) | The tunnel interface's IPv4 address: the same setting as `ipv4=`. Setting both to different addresses is refused. The IPv6 overlay address is derived from `local_public` (`yipd --addr`) and cannot be set, so an IPv6 value is refused. A change needs a restart. |
| `mtu` | Integer | `1400` | `576` to `65535` | Maximum Transmission Unit. Fixed raw-UDP wire overhead is guaranteed at **100 B (IPv6)** / **80 B (IPv4)** (`52 B` UDP payload; `+10 B` minimum with `obf_psk`), so the default `1400` fits 1500 B Ethernet over IPv6 with zero fragmentation. Use `1392` (IPv6) / `1412` (IPv4) on 1492 B PPPoE links, or up to `9000` on jumbo-frame LANs. |
| `shards`<br/>*(Alias: `threads`)* | Integer / String | `auto` | `1` to `8`, or `auto` | Number of worker execution threads. More than 8 is taken as 8, with a warning. `auto` is `1`. Nodes with a certificate, a relay, `obf_psk` or a controller then run one single-threaded loop (see `pipeline`), and more shards can carry about twice as much there on a clean, fast network. More than one is opt-in: it shares many connections out over several cores, but each connection stays on one shard, and on a long or lossy path a connection can run far slower than with one shard (median 77 against 1,733 Mbit/s at 1% loss and a 55 ms round trip, see [RESULTS.md](../crates/yip-bench/RESULTS.md)). With no loss 4 shards were faster on that path (3,115 against 2,250 Mbit/s, one stream), but not in every run. Measure your own path before you use it. Values > 1 allocate `IFF_MULTI_QUEUE` descriptors, pin workers to discrete cores, and force `crypto_workers = 0`. |
| `shard_cpu_offset` | Integer | `0` | `0` to `N` | First CPU core for worker shards: shard `k` is pinned to core `(offset + k) % cores`. Give two daemons on one machine different offsets so their shards do not share cores. |
| `driver` | String | `epoll` | `epoll` (alias `poll`), `uring` (alias `io_uring`), `xdp` (alias `af_xdp`) | Datapath socket engine (`--driver`). `uring` also takes `YIP_USE_URING=1` / `YIP_URING_BUSYPOLL=1` from the environment. `xdp` (or `xdp=true`, `--xdp`) is opt-in and experimental: see [AF_XDP data path](#af_xdp-data-path-driverxdp) below. |
| `xdp_ifname` | String | default-route interface | Interface name | Underlay interface for `driver=xdp`. |
| `xdp_mode` | String | `auto` | `auto`, `native`, `generic`, `offload` | XDP attach mode for `driver=xdp`. `auto` tries native (driver) mode, then generic (SKB) mode. With `auto` and `native` the sockets bind zero-copy where the driver supports it and copy mode otherwise; `generic` binds copy mode. `offload` is refused: no driver offloads yipd's program. The startup line names both modes. |
| `pipeline` | String | `auto` | `off`, `on`, `auto` | Runs the raw-UDP data plane as a threaded pipeline: reader and writer threads for the UDP socket and the TUN device, and `pipeline_workers` worker threads offloading per-packet AEAD seal/open, FEC, and framing. `auto` enables the pipeline on raw-UDP, epoll, single-shard daemons without `obf_psk`, `cover_traffic_ms`, `traffic_defense`, `rendezvous`, `cert` mesh, `transport=quic`/`tls`, or `shards > 1`, and otherwise runs the usual loop. A CA-mesh node run with `--control` / `control_url=` but no `rendezvous=` also takes the usual loop, because the controller may assign it relays at any time (a mesh without `ca_public` never gets relays, so it keeps the pipeline). |
| `pipeline_workers` | Integer | `auto` | `1` to `64`, or `auto` | Worker threads for `pipeline = on` / `auto`; `auto` is the CPU count minus 4, clamped to 1-4. Ignored unless the pipeline runs. |

**Egress pool (`YIP_EGRESS_POOL=1`, environment).** With several shards, each shard sends tunnel data from its own extra UDP sockets (4, or `YIP_EGRESS_POOL_SIZE`) instead of the listen port. Handshakes and control packets still leave from the listen port, and nothing is received on the extra ports.

- **Ignored with `obf_psk`,** and yipd says so at startup. Data on ports of its own would show an observer which datagrams are data and which are control packets or cover traffic.
- A strict NAT or firewall in front of the peer may drop datagrams from ports the peer never sent to.

#### AF_XDP data path (`driver=xdp`)

`driver=xdp` reads and writes tunnel datagrams through AF_XDP rings instead of the kernel UDP socket. It needs root (or `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF` and `CAP_IPC_LOCK`). It always runs the sharded data plane.

- **Queues.** It opens one AF_XDP socket per live RX queue of `xdp_ifname` (`ethtool -l`). Queue `q` is read by shard `q % shards`. A shard with no queue uses the kernel socket only. Give the interface at least as many queues as `shards`.
- **Steering.** The NIC's RSS hash picks the queue, and so the shard, from the outer addresses and ports, so all of one peer's datagrams land on one shard. On the kernel socket, yipd spreads a peer's data packets over the shards by their counter; on the AF_XDP path it does not, so one peer's traffic is handled by one shard.
- **Memory.** Each socket gets its own UMEM of 4096 chunks of 4 KiB: 16 MiB per RX queue, faulted in at startup (512 MiB on a 32-queue NIC). Lower the interface's queue count (`ethtool -L`) if that is too much, or set `YIP_XDP_CHUNK_SIZE=2048` in yipd's environment to halve it (8 MiB per queue; drivers that take only 4 KiB buffers, such as ENA in zero-copy, refuse it).
- **Multi-buffer (jumbo MTU).** In native mode the XDP program is loaded multi-buffer-aware (`BPF_F_XDP_HAS_FRAGS`, Linux 5.18+; older kernels get the single-buffer program), so native XDP attaches at jumbo MTUs on drivers with multi-buffer XDP: veth (which refuses a single-buffer program, with `ERANGE`, above [a page less its XDP headroom and `skb_shared_info`](https://github.com/torvalds/linux/blob/ec8fa15f156edcd80643ae3ea2b1ffac847b71ec/drivers/net/veth.c#L1622)) and Amazon's out-of-tree ENA driver from 2.14 ([its single-buffer limit](https://github.com/amzn/amzn-drivers/blob/ena_linux_2.19.0/kernel/linux/ena/ena_xdp.h#L24)). Generic mode gets the single-buffer program: it attaches at any MTU, and a frags-aware program there makes the kernel copy each frame into page-pool pages, which is expected to cost more; not measured (the earlier veth run's raw data was not kept, and `af-xdp-ec2.sh` does not cover generic mode with the frags-aware program). **At a jumbo MTU native attach now succeeds, but in copy mode, which is slower than the kernel socket:** on EC2 at MTU 9001, `xdp_mode=native` used to fail to attach and fall back to the kernel socket; it now runs AF_XDP copy mode, slower than that kernel-socket fallback (one TCP stream: 3439 Mbit/s against 3889): copy mode builds an skb per frame on TX, where the kernel socket sends GSO batches. `xdp_mode=auto` changes too: where native attach used to fail and auto fell back to generic copy mode (`EINVAL` on ENA) or to the kernel socket (`ERANGE` on veth), it now attaches natively in copy mode; if native is still refused, generic mode attaches and the startup line says why native was refused. Zero-copy on ENA needs a smaller MTU: the largest MTU at which ENA takes a zero-copy bind depends on the driver ([amzn-drivers checks the pool's chunk and frame sizes](https://github.com/amzn/amzn-drivers/blob/ena_linux_2.19.0/kernel/linux/ena/ena_xdp.c#L439)); in the 0.3.0 EC2 run it refused at MTU 9001 with `EINVAL`. yipd assumes no limit: when the bind is refused it binds copy mode and the startup line says `zero-copy bind refused: <error>`. Against `driver=epoll` at MTU 9001, this mode was faster with one TCP stream (3439 against 1916 Mbit/s) and slower with four (3397 against 3864) and with UDP. The mainline ENA driver caps the MTU for native XDP at [`ENA_XDP_MAX_MTU`](https://github.com/torvalds/linux/blob/ea5c460023aad8d97e206e57ca4ce9d1b733c430/drivers/net/ethernet/amazon/ena/ena_xdp.h#L17) (a page less the Ethernet headers, XDP headroom and `skb_shared_info`) whatever the program. The sockets bind with `XDP_USE_SG` (Linux 6.6+) when the kernel and driver take it, else without, and the startup line says which. A yip datagram is at most 2048 bytes, so at the default 4 KiB chunks every frame fits one chunk; with 2 KiB chunks a frame longer than one is received over chained descriptors and sent over two, and without `XDP_USE_SG` such frames go through the kernel socket instead.
- **Receive.** An XDP program redirects a UDP datagram into the queue's socket only if it is for the listen port, its destination address is one the listening socket takes (the listen address, or any address of the host for a wildcard listen, kept current as addresses change; an IPv4-only listener takes no IPv6), and its destination MAC is the interface's. Everything else goes to the kernel as usual (`XDP_PASS`): transit traffic on a router, datagrams to other local addresses when yipd is bound to one, other MACs, VLAN-tagged frames, fragments, frames too large for a UMEM chunk, and datagrams on a queue with no socket. yipd checks the destination address again, and verifies the IPv4 header checksum.
- **Send.** yipd builds the Ethernet, IP and UDP headers itself. The destination MAC is the route's next hop (the gateway when the peer is off-link), taken from the kernel's neighbour table. The source address is the listen address, or the route's preferred source. A daemon bound to one address looks its routes up from that address, so `ip rule from ...` policy routing applies (yipd sets no socket mark). Until the next hop resolves, and for peers routed out of another interface, datagrams go out on the kernel socket, which also makes the kernel resolve the neighbour. A background thread does the route and neighbour lookups and follows link, address, route and neighbour changes, so the shards never wait on netlink.
- **Path MTU.** IPv4 datagrams are sent with DF set, and only when they fit the path MTU: the route's MTU (one set on the route, or a path MTU the kernel learned from ICMP "fragmentation needed", re-read every second), else the interface's MTU (re-read when the link changes). Larger datagrams go out on the kernel socket, which fragments them.
- **Logs.** At startup yipd prints one line: the interface, the RX queue count, the chunk size, the bind mode (copy or zero-copy) with whether the sockets are multi-buffer and use need-wakeup, the attach mode with whether the program is frags-aware, and which shard reads which queue. Each resolved next hop gets its own line: `yipd: driver=xdp: frames to <peer> go to <mac> (via <gateway>) on <if>, from <src>`. If setup fails, it prints `yipd: warning: driver=xdp ...` with the reason, attaches no XDP program, and carries the tunnel on the kernel UDP socket.
- **Changing the mode at runtime (#564).** `yipctl xdp set <generic|native|auto>` detaches the program, lets every shard drain and close its AF_XDP sockets, binds new ones for the new mode, attaches the program in it, and answers once every shard holds its new sockets. The kernel UDP socket carries the tunnel meanwhile, and peer sessions carry on. If the program cannot be detached, the command is refused and nothing changes. A netlink-attached program needs Linux 5.7 or later for that (`XDP_FLAGS_REPLACE`). If the new mode fails, the previous one is opened again, and the command reports the error and the rollback. If both fail, yipd's program is not attached and the tunnel stays on the kernel socket until a later `xdp set` succeeds. The answer says how long AF_XDP was off and names any feature that was refused (native mode under `auto`, zero-copy, multi-buffer). Binding queues the kernel has not freed yet (`EBUSY`) is retried for at most a second for the new mode and again for the rollback; a stop ends the retries. One `xdp set` runs at a time and one more may wait; a third is refused at once, so the waiting stays within `yipctl`'s 15 s (a netlink request that times out can add up to 5 s, which this does not bound). A switch is not kept across a restart: set `xdp_mode=` for that. `offload` is refused, naming the driver: no driver offloads the XSKMAP redirect that yipd's program does.
- **Counters.** `yipctl xdp status` shows the attached program's id (as `ip link` and `bpftool` show it; checked once a second by interface index, and `none` once the program was removed from outside or the interface is gone), an `inactive_reason` next to `none` when AF_XDP is not in use (setup failed at startup, a mode change is running or failed both ways, or the program is gone), free UMEM chunks (in a TX free list, or on or waiting for a fill ring, not yet taken by the kernel; refreshed once a second, `unknown` until every shard has reported), datagrams carried by the rings (`rx_packets`, `tx_packets`; TX counts frames the kernel completed, less copy-mode frames the device refused, at a link without carrier or a veth whose peer is down, which count as dropped datagrams in `yip_udp_send_dropped_total{reason="refused"}` (`yipctl metrics`), as the kernel socket's refusals do, and whose bytes are left out of `tx_bytes`. Both are yipd's best view: it sees a refusal only on its own kicks, and only while it still has a next hop (at carrier loss the kernel evicts the neighbour entry unless it is permanent, and yipd then sends on the kernel socket); the bytes left out can be another frame's before Linux 6.17 when other frames are in flight), the kernel's ring counters, datagrams sent on the kernel socket instead (with how many found the TX ring full, could not be built, or found the ring stalled; these are not drops), rejected received frames, failed sends (`TX Send Errors`: a hard error kicking a ring or a kernel socket that cannot be used, with the datagrams left on a ring that stalled for making no progress, counted once, and staged frames a ring turned out to have no room for, which count in `yip_udp_send_dropped_total` too, as `buffer`; every other datagram yipd sees dropped is only in that metric, by `reason`: `buffer` (no room in the send buffer, in the io_uring driver's queue or on an AF_XDP TX ring), `too_big` (larger than the interface takes, or than any datagram yipd sends) or `refused` (anything else: no route, network down, a firewall verdict)), frames that took more than one descriptor (multi-buffer, each way), and received datagrams dropped for a martian source or a bad UDP checksum. With `YIP_XDP_DEBUG=1`, every 10 s yipd also prints these counts.
- **Zero-copy not in use.** `yipctl xdp status` gives the reason: the bind was refused, the queue stayed busy (`EBUSY`) and bound in copy mode, or the bind is mixed (it names the zero-copy queues). A busy queue is retried for about a second at startup; once zero-copy stayed busy on one queue, later queues try it once. All queues' binds share a 10 s limit at startup, which counts the time the binds take as well as the retries: on a NIC that resets at every zero-copy bind, many queues can use it up without being busy, and past it each queue gets one zero-copy and one copy try, with no retries. With nothing attached the line says `not in use (nothing attached)`.
- **TX stalls.** A TX ring stalls for 500 ms after a hard send error (the link down, the device gone), or when the kernel has held a frame 2 s without completing it and one kick to nudge it brought nothing within 200 ms (a driver that stopped completing, including one that took the descriptors off the ring). While stalled, new datagrams go on the kernel socket. When the stall runs out the ring is probed: a ring the kernel emptied gets its held frames written off, and one new frame goes on it as the probe while the rest go on the kernel socket until that frame completes (so a driver that never completes loses one datagram per stall). If every TX chunk of a queue gets written off, yipd says so (again for a new episode, at most once a minute), and that queue sends on the kernel socket until one comes back. yipd logs a stall (queue, cause, datagrams left with the kernel), at most once a minute per queue, and again when the ring completes frames after it. While the kernel holds frames that are not moving, the shard loop stops spinning on them after 2 ms and sleeps between kicks.
- **Stopping.** The XDP program is detached when yipd exits normally, including on SIGTERM or SIGINT (a second signal kills yipd at once). A program attached over netlink (kernels or drivers without BPF links) is detached only if it is still yipd's own (Linux 5.7+); yipd never replaces a program someone else attached.

**Bypasses netfilter, qdiscs and other host features.** Datagrams sent through AF_XDP leave without passing netfilter (`nftables`/`iptables` OUTPUT and POSTROUTING) or the interface's qdisc (`tc` shaping, `netem`). Datagrams the XDP program redirects skip netfilter INPUT and PREROUTING, conntrack and reverse-path filtering (`rp_filter`). Firewall rules, NAT, counters and traffic shaping on the underlay interface do not apply to tunnel traffic: **an INPUT rule that drops or rate-limits traffic to the listen port has no effect under `driver=xdp`**, and neither does `rp_filter`. Filter upstream of the host, or use another driver, if you rely on them.

What yipd enforces itself on received datagrams, in place of the kernel's IP and UDP layers:
- Only UDP to the listen port, to an address the listener takes, sent to the interface's MAC, is redirected; IPv4 fragments and IPv6 with extension headers go to the kernel.
- The IPv4 header checksum and the UDP checksum are verified (over IPv6 a zero UDP checksum is refused; over IPv4 zero means none). A checksum field holding only the pseudo-header sum is accepted: that is what a `CHECKSUM_PARTIAL` sender on a veth or virtio link leaves, and copy mode does not pass on the flag the kernel trusts it by. Failures are dropped and counted (`rx_bad_checksum`).
- Martian sources are dropped, a stricter set than the kernel's own martian filter: unspecified, loopback, multicast, IPv4 `0.0.0.0/8`, `240.0.0.0/4` and the limited broadcast, IPv6 `::/96` and `::ffff:0:0/96` (IPv4-compatible and -mapped), a link-local source sent to a non-link-local address, and any of this host's own addresses (the ones the listener takes). The XDP program handles the cheap cases itself: IPv4 `0/8`, `127/8` and this host's own IPv4 addresses go to the kernel, which drops and counts them (`in_martian_src` in `/proc/net/stat/rt_cache`); IPv4 `224.0.0.0` and up, IPv6 multicast, `::/80` and this host's own IPv6 addresses are dropped in the program (the kernel would accept some of those, such as class E and an own IPv6 address). The shard checks all of them again and counts what it drops (`rx_martian`). A subnet's directed broadcast address is not recognised as a source.
- Every tunnel payload is then authenticated by its AEAD, as on any driver.

Also:
- `tcpdump` on the interface sees neither the datagrams sent through AF_XDP nor the ones the XDP program redirects (XDP runs before the capture taps, and AF_XDP sends skip them).
- `YIP_EGRESS_POOL` source ports are not used for datagrams sent through AF_XDP: they leave from the listen port.
- TOS/traffic class is 0, as on the kernel socket, which yipd does not mark either; the inner packet's ECN bits are not copied to the outer header on either path.

**Performance: `driver=xdp` is opt-in, and was not faster than the kernel socket on EC2.** Measured on 2026-12-28 with `crates/yip-bench/wan/af-xdp-ec2.sh`: a c7i.4xlarge pair, us-east-1 to us-west-2, kernel 7.0, one shard and (except on host defaults) one RX queue, iperf3 through the tunnel, no loss. Mbit/s, median of 3 interleaved rounds with the range in brackets, TCP buffers raised to 64 MiB (the default 4 MiB `tcp_wmem` caps one stream below the tunnel's rate over that path). [Raw files](../crates/yip-bench/wan/results/af-xdp-ec2/20261228T063743Z/table.md).

| | TCP x1 | TCP x4 | UDP, delivered |
|---|---|---|---|
| `driver=epoll` (the default), host defaults (8 queues, MTU 9001) | 1916 (1619–2275) | 3864 (3823–3995) | 3252 (2881–4090) |
| kernel socket, same sharded loop, host defaults (8 queues, MTU 9001) | 3889 (3887–3892) | 3785 (3684–3842) | 3285 (3200–3470) |
| kernel socket, same loop, 1 queue, MTU 1500 | 3182 (2643–3856) | 3306 (3155–3751) | 3219 (3153–3279) |
| AF_XDP copy (generic attach) | 3463 (3423–3498) | 3419 (3387–3420) | 3054 (2982–3106) |
| AF_XDP copy (native attach) | 3434 (3267–3462) | 3381 (3308–3409) | 3089 (3077–3137) |
| AF_XDP zero-copy (native, Amazon's ENA driver 2.19) | 3915 (3768–3974) | 3720 (3507–3916) | 3266 (3248–3313) |

- **Copy mode** (generic XDP, and native XDP on drivers without zero-copy: veth, the mainline ENA driver) was 6–12% slower than the kernel socket on host defaults, which AF_XDP can't use as they are (it ran with 1 queue). With the kernel socket also held to 1 queue and MTU 1500, copy mode's TCP medians were higher and its UDP lower, with overlapping TCP ranges. Its costs: every datagram is copied into UMEM, the kernel builds an skb per sent frame (no UDP GSO; a multi-buffer descriptor chain is one frame, so it cannot batch datagrams either), and generic XDP wakes the socket per received frame. On veth the kernel socket's GSO buffer also crosses the pair as one packet, which widens the gap there (not measured: `af-xdp-ec2.sh` runs on EC2 NICs, not veth).
- **Zero-copy** removes the per-frame skb. It needs a driver with AF_XDP zero-copy: on EC2, Amazon's out-of-tree ENA driver (amzn-drivers 2.13 or later, built with DKMS; the mainline driver has none). It was level with the kernel socket on host defaults. `driver=epoll`, the default, was about half as fast with one TCP stream in this run and level with four. On ENA the largest MTU at which ENA takes a zero-copy bind depends on the driver ([amzn-drivers checks the pool's chunk and frame sizes](https://github.com/amzn/amzn-drivers/blob/ena_linux_2.19.0/kernel/linux/ena/ena_xdp.c#L439)); in the 0.3.0 EC2 run it refused at MTU 9001 with `EINVAL`. yipd assumes no limit: when the bind is refused it binds copy mode and the startup line says `zero-copy bind refused: <error>`. Binding or releasing a zero-copy socket on ENA restarts the interface (`ena_down`/`ena_up`), so starting or stopping yipd briefly drops all traffic on that NIC, SSH included.
- The receive checks yipd does in place of the kernel's (UDP checksum, martian sources) cost some UDP throughput when the receiving shard is CPU-bound (not measured on its own).
- Need-wakeup stays on, as a zero-copy driver that runs out of fill entries waits to be woken; yipd has no setting to turn it off. (On and off were not compared.)
- `YIP_XDP_BIND=copy` forces a copy bind under native attach, to compare the two modes on one NIC.

Measure on your own NIC before using it.

---

### Wire Transport (`[transport]`)

Parameters governing the external wire encapsulation and mimicry costume.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `transport` | String | `raw` | `raw`, `udp`, `quic`, `tls` | Wire encapsulation mode: `raw` runs directly over UDP; `quic` mimics QUIC / HTTP-3 (RFC 9221); `tls` runs TLS 1.3 over TCP/443. |
| `tls_sni` | String | `www.apple.com` | Fully Qualified Domain Name | Server Name Indication presented in the outer TLS `ClientHello` when `transport=tls`. |
| `daita_padding` | Boolean | `false` | `true`, `false` | `true` pads every obfuscated datagram up to the next `defense_buckets` size (the `balanced` buckets unless set), without the cover traffic, jitter or DAITA machine of a `traffic_defense` preset (`yipctl daita` shows it as preset `balanced` with no cover interval and 0 ms jitter). Needs `obf_psk` and raw UDP, like `traffic_defense`. A preset pads already; `false` with a preset or `defense_buckets`, or `true` with `traffic_defense=off`, is refused. `defense_buckets` without a preset now pads the same way. Reloadable. |

> [!WARNING]
> `transport=quic` and `transport=tls` provide their own transport-layer obfuscation and are **mutually exclusive** with `obf_psk` and `traffic_defense`.

---

### Forward Error Correction (`fec_*` keys)

Parameters governing userspace Galois Field $GF(2^8)$ Cauchy Reed-Solomon erasure coding and loss recovery.

> [!TIP]
> **Clever Fox Tip: Dynamic Loss Adaptation**
> yip doesn't just blast redundant packets blindly. Its Cauchy Reed-Solomon engine continuously gauges link turbulence: on clean links it sends no parity at all for bulk traffic, and when packets start disappearing into the void it repairs them by retransmission, adding parity up front where a repair would take too long.

> [!NOTE]
> The Cauchy Reed-Solomon FEC engine (`crates/yip-transport/src/fec.rs`) is built into the `yip` transport layer and adds repair symbols adaptively from measured link loss. There is no `[fec]` table: the keys below are flat `key=value` lines. They set a parity **floor** under the adaptive controller, and `fec_preset=off` turns FEC off (no parity and no copies; lost packets are still resent). The underlying RS scheme, loss target and retransmission timing are fixed. `enabled`, `scheme`, `initial_repair_ratio`, `max_repair_ratio`, `target_loss_fraction` and `arq_timeout_ms` are refused with a reason and the closest supported option, if any.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `fec_preset`<br/>*(Alias: `fec`)* | String | `adaptive` | `off`, `low`, `adaptive`, `hostile`, `custom` | `adaptive` follows measured loss down to zero parity on a clean link. `low` (5%) and `hostile` (30%) pin that much parity as a floor. `off` sends no parity and no copies; lost packets are still resent (ARQ). |
| `fec_redundancy`<br/>*(Alias: `fec_redundancy_pct`)* | Integer | *(from preset)* | `0` to `100` (%) | Parity floor, always sent regardless of measured loss. Given alone it means `fec_preset=custom`. With `low` or `hostile` it must equal the preset's own percentage, and `adaptive` takes none (startup error otherwise). Leave unset for fully adaptive behaviour. |
| `fec_codec` | String | `rs` | `rs`, `rlnc`, `hybrid` | Experimental. Matching `rlnc` peers can code proactive copies of Bulk and Default packets over up to 16 members. Matching `hybrid` peers use the class selection below. Other combinations use RS. A change requires a restart. |

If none of these keys is set, the daemon keeps its built-in per-class defaults. You can change the preset and redundancy at run time through the control socket (`yipctl fec`).

#### Using RS, RLC and RLNC in one tunnel

Add this line to **both** peer configurations and restart the daemons.

```ini
fec_codec=hybrid
```

| Traffic | Hybrid repair |
| --- | --- |
| Realtime | RLNC over the target and up to seven earlier eligible Realtime packets. This works at voice and game packet rates without waiting for the next packet. |
| Bulk | Systematic Cauchy Reed-Solomon per sealed object, including large TCP transfers. |
| Default | Sliding-window RLC over 2–16 consecutive eligible packets from one sender shard. RLNC can skip gaps in that window and works with earlier hybrid peers. |
| Pure ACKs, handshakes, retransmissions and multi-symbol objects | Existing RS path. |

The classifier honors policy and DSCP first. For example, EF selects Realtime immediately. It also recognizes frequent small flows such as a 200-byte voice packet every 20 ms after four observations. A TCP flow with a moving average above 1,000 bytes enters Bulk.

All three codecs share one repair budget. The original packet leaves immediately. When a proactive copy falls due, the sender uses only packets already available. A repair replaces one copy of the same size. A window with only one member keeps its RS copy. `fec_preset=off` disables proactive repairs.

The `rlnc` and `hybrid` offers have distinct capability bits. A peer without the matching offer, or a path without the required shard steering, keeps RS. Each sender keeps sending RS copies until it receives the matching offer with an acknowledgement for the current epoch. A receiver can already decode sliding repairs as soon as the offers match. In `hybrid` mode each sender also waits for an authenticated RLC announcement from its peer before using RLC. If that announcement never arrives, the sender keeps using RLNC for Default traffic. No extra setting is required.

RLC uses the dense GF(256) coding algorithm from [RFC 8681](https://www.rfc-editor.org/rfc/rfc8681.html#section-3.6) in yip data frames. The wire format is specific to yip. Both sliding codecs feed a shared decoder, so an RLC repair can help finish a pending RLNC recovery.

Use `yipd metrics` to check `yip_rlc_repairs_sent_total`, `yip_rlc_recovered_total` and the corresponding `yip_rlnc_*` counters. Each authenticated recovery counts once, under the codec that supplied its pivot row. See the [codec measurements](../crates/yip-bench/results/491/rlc/README.md) (and earlier [RLNC/RS runs](../crates/yip-bench/results/491/README.md)) for the current limits.

---

### Anti-DPI Obfuscation & Traffic Defense (`[obfuscation]`)

Parameters governing wire masking, DAITA packet-size bucketing, and decoy cover traffic. The REALITY SNI, relay public key and short id are not separate keys: they go in the `rendezvous=reality://...?pbk=...&sid=...&sni=...` URL (see [Rendezvous Dial Scheme Formats](#rendezvous-dial-scheme-formats)).

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `obf_psk` | String (Hex) | *None* (Optional) | 64 hex characters (32 bytes) | Network-wide shared secret. Transforms wire datagrams into uniform pseudorandom noise with no static headers or magic bytes. |
| `traffic_defense` | String | `off` | `off`, `balanced`, `paranoid` | DAITA defense preset against statistical packet-size and timing analysis attacks. |
| `defense_buckets` | String | *Preset default* | Comma-separated integers (`64`..`1420`) | Explicit packet byte size quantization targets (must be strictly ascending). Outbound datagrams are padded up to the nearest bucket. Without a `traffic_defense` preset they turn on bucket padding only (no cover traffic, jitter or DAITA machine); with `traffic_defense=off` they are refused. On a sharded node, padding and jitter apply on every shard, but DAITA engines and cover traffic run on shard 0 only (about 1 in N of each peer's packets). |
| `defense_cover_interval_ms` | Integer | *Preset default* | Integer > 0 (Milliseconds) | Cadence between stochastic cover traffic bursts emitted during idle periods. |
| `defense_cover_burst_max` | Integer | *Preset default* | `1` to `8` | Maximum number of dummy decoy datagrams (`ptype == JUNK_TYPE`) transmitted in a single cover burst. |
| `defense_jitter_max_ms` | Integer | *Preset default* | `0` to `10` (Milliseconds) | Maximum bounded random egress delay injected into the packet scheduling queue to disrupt inter-arrival timing signatures. |
| `reality_sni` | String | *None* | Domain Name | Borrowed SNI host presented in the REALITY `ClientHello`: the `sni=` of a `rendezvous=reality://` URL, which may then leave it out. Set in both places, they must match. Needs a `reality://` rendezvous. A change needs a restart. |
| `reality_public_key`<br/>*(Param: `pbk`)* | String (Hex) | *None* | 64 hex characters (32 bytes) | Public X25519 key of the REALITY relay: the `pbk=` of a `rendezvous=reality://` URL, which may then leave it out. Set in both places, they must match. `sid=` stays in the URL. Needs a `reality://` rendezvous. A change needs a restart. |

#### DAITA Preset Reference Table

| Preset | Default Buckets | Cover Interval | Burst Max | Max Jitter | Operational Profile |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `off` | *(No padding)* | *None* | 1 | 0 ms | Raw throughput; zero bandwidth overhead. |
| `balanced` | `256, 512, 1024, 1420` | 500 ms | 2 | 2 ms | Moderate padding and low-frequency decoys; recommended for general circumvention. |
| `paranoid` | `512, 1420` | 150 ms | 4 | 4 ms | Aggressive padding to jumbo MTUs, frequent cover bursts; defeats stateful machine-learning classifiers. |

---

#### Handshake cookies (environment)

A responder can answer an Init with a 41-byte cookie instead of a handshake, and the initiator retries with it: one extra round trip, and no state kept for the first Init (#566). Two environment variables of `yipd` set when:

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `YIP_HANDSHAKE_COOKIE_THRESHOLD` | `128` | Inits per second (in the current or the previous second) above which every Init without a valid cookie gets a cookie and nothing else, before any X25519 or ML-KEM work. `0`: always. |
| `YIP_HANDSHAKE_COOKIE_ON_STALE` | `on` without `obf_psk`, `off` with it | Whether an authenticated Init whose timestamp is outside the window (an RTC-less router whose clock is behind, a clock that stepped back) gets a cookie, which lets its retry in once, instead of being dropped. `on`/`1`/`true` or `off`/`0`/`false`. With `obf_psk` the default is off: an on-path observer who replays a captured Init would otherwise get a reply that tells it this is a yip node. Replaying one captured Init faster does not get it there either: past 8 sightings of one ephemeral key (then one more each 250 ms) an Init without a valid cookie is not counted toward `YIP_HANDSHAKE_COOKIE_THRESHOLD`; below the threshold it is handled like any Init within a small allowance (16 a second, and from one address and port 2 at once, then 1 a second), so a stale replay still draws nothing under `obf_psk`. An observer holding many different captured Inits, or real load from elsewhere, can still put the node past the threshold, and replays are then answered with cookies (once over the sighting budget, 2 at once per address and port, then 1 a second). |

Every Init ends in a `mac1` keyed from the responder's public key, and nothing, not even a cookie, is sent to an Init without it, so only a sender that knows the node's key gets any reply. One source address and port may send at most 4 Inits with a valid cookie at once, then one more each 250 ms. That bounds an honest-looking sender, not one that cycles many source ports. Inits dropped for a missing or wrong `mac1` (a peer on an older version, or one holding another public key for this node) are counted in `yip_handshake_init_bad_mac1_total` and logged at most once a minute with their count.

### Rendezvous, Relays & Mesh Discovery (`[rendezvous]`)

Parameters governing NAT traversal, blind relays, and decentralized cryptographic membership mesh operation.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `rendezvous` | String | *None* (Optional) | `IP:port`, `tls://...`, `reality://...` | Coordinator address. Supports plain UDP (`IP:port`), TLS relay (`tls://host:port`), and REALITY relay dial (`reality://...`). |
| `rendezvous_secondary` | String | *None* (Optional) | UDP `IP:port` or `host:port` (never `tls://` / `reality://`) | A second relay for the same network. The node registers with, and looks peers up at, both relays, and fails over between them. Needs `rendezvous=`, both must be UDP, and it must name a different endpoint, or the config is refused. A restart applies a change (a reload keeps the running relays). See [Relay Sharding](#relay-sharding-with-yip-ctrl-two-relays-per-network). |
| `ca_public` | String (Hex) | *None* (Repeatable) | 64 hex characters (32 bytes) | Trusted root CA Ed25519 public key(s). Used to verify membership certificates and the network root set. For a threshold CA, set to group verifying key from `dealer-gen`. |
| `cert` | String (Path) | *None* | Filesystem path | Path to file containing this node's CA-signed membership certificate blob. |
| `roots` | String (Path) | *None* | Filesystem path | Path to file containing the CA-signed root set. Verified against `ca_public` at boot. |
| `member_sign_private` | String (Hex) | *None* | 64 hex characters (32 bytes) | Node Ed25519 signing key used to sign gossip membership records. Kept strictly secret. |
| `network_id` | String (Hex) | *None* | 32 hex characters (16 bytes) | Unique 16-byte identifier for the private mesh network. |
| `threshold_ca_server`<br/>*(Alias: `ca_server`)* | String | *None* (Optional) | `IP:port` (IPv4 or `[IPv6]:port`) | Address of online threshold CA coordinator. Enables automatic background renewal at ≥ 70% of certificate TTL. |

#### Rendezvous Dial Scheme Formats
- **Plain UDP**: `rendezvous=198.51.100.5:51821`
- **TLS Relay Dial**: `rendezvous=tls://relay.example.com:443` *(Requires `obf_psk`)*
- **REALITY Relay Dial**: `rendezvous=reality://relay.example.com:443?pbk=<hex64>&sid=<hex16>&sni=<domain>&verify=<on|off>` *(Requires `obf_psk`)*

#### Members behind NAT without a rendezvous server

A member behind NAT (or on a cloud VM whose interface shows only a private address) has no public interface address to publish. It learns its public address from its peers instead (#527):

- In every direct handshake response, the responding peer reports the source address it saw the handshake come from, which is the member's address as the internet sees it (its NAT's public address and port). The report travels inside the encrypted Noise payload, so the packets on the wire look as before.
- The member adds that address to its signed directory record only once **two different peers** report the same one, and, when the root set lists any root other than the member itself, at least one of them is a root: members alone, even colluding ones, cannot make an address agreed. A single peer, honest or not, cannot make it publish an address. Each peer counts once (its latest report replaces its earlier one), a report counts while its peer holds a direct session with the member, 60 seconds after that session is dropped (so a session that drops and comes back does not unpublish the address), and 10 minutes after the session stops being direct. At most 64 peers' reports are kept, and private, loopback and link-local addresses, the member's own mesh addresses and addresses inside its advertised routes are never published. A relay registration carries the learned address too.
- When the agreed address changes (a new public IP, a NAT that remapped the port), or peers stop agreeing, the record is re-signed and gossiped again.
- A member that publishes no public address opens a session with a second root to collect the second report, so **list at least two reachable seeds in the root set**. With a single seed, a member behind NAT learns its address only if it also opens a direct session itself (its own handshake, not one it answers) with a non-root member that publishes a reachable address, for example because it sends traffic to that member: the seed's report and that member's then agree. The member does not dial non-root members to learn its address, so with one seed and only NATed members nothing is learned, and members alone never make an address agreed while any seed is listed.
- `advertise=` overrides all of this: an `advertise=` list is published as is, and learned addresses are not.
- `learn_address=false` (default `true`) turns learning off: the member counts no report and dials no root to collect one, and publishes only its `advertise=` or interface addresses. Its peers still get its reports of their addresses.
- A member whose directory record changes (it learned a new address) is dialled at the new endpoints the next time a peer opens a session with it. A peer whose endpoint was configured (config file, `yipctl peer add`, the controller), a root and a live session keep their endpoint.
- A member's record sequence starts at the wall clock in milliseconds and each new record takes the larger of that and the last sequence plus one, so after a restart the new record outranks the last run's (with the old learned address) at its peers. If the clock went back across the restart and its peers still hold a higher sequence, the member re-signs above it when that record comes back to it through gossip, so the old address does not come back.
- A peer whose session ends because it was revoked, its cert expired or it was removed stops counting at once, without the 60-second grace.
- With `obf_psk`, a response that the report alone would push past the obfuscation MTU budget (a PQ key in the cert and an IPv6 address) goes without it, so the handshake keeps its padding; the member learns its address from other peers, and the responder logs this once. A response too large to be padded anyway (a cert with advertised routes) keeps the report.
- Turning `learn_address` off with a reload withdraws a learned address already published (the record is re-signed without it).

Two members behind NAT then dial each other at their published addresses. With a NAT that keeps the source port and lets in only replies to flows it has seen (most home routers; a Linux router with `MASQUERADE` whose firewall drops unsolicited packets from the internet), the tunnel comes up directly once both sides send to each other, usually when both have traffic for the other. A Linux router that *accepts* an unsolicited packet to its own address keeps a connection-tracking entry for it, and then gives the member's own flow toward that peer a different source port than the one published: toward that peer it behaves like a symmetric NAT. A NAT that maps each destination to a different port (symmetric NAT) gives every peer a different address, so no address is agreed and nothing is published; such members still need a rendezvous server and its relay. Learning needs every node on yip 0.3.0 or later: an older member cannot read a newer member's handshake response.

#### NAT classification and port prediction

A node with a UDP `rendezvous=` classifies its NAT against that (primary) relay, by RFC 4787's mapping and filtering behaviour (#568), and uses the result to pick how it reaches peers:

- **The probes.** A small fixed-size request (64 bytes, a `Reflect`) asks the relay for the address it came from, the answer coming back from the address it was sent to, from the relay's other port (`CHANGE_PORT`) or from its other address (`CHANGE_IP`). The answer is never larger than the request, so the relay cannot be used to amplify traffic, and it is rate-limited per source like every other relay message. The relay advertises its other port and address in each answer; a relay run without them (`yip-rendezvous --nat-alt-port <port> --nat-alt-ip <ip>`) still gives this node its public address, but leaves the mapping (without a second address) and parts of the filtering unknown. The node never probes an "other address" that is one of its peers' or relays' addresses, nor a private one named by a public relay. An older relay does not answer at all (`state: "no_answer"`), and the node retries every 30 seconds, doubling up to every 10 minutes.
- **The order.** The base probe first; then the filtering tests (change IP, change port, and a control probe answered normally, all sent to the relay's main address before this node has sent anything to its other ones in this run). Then three probes to the relay's other port, other address and both, back to back, for the mapping: one public address for all is endpoint-independent mapping; a new port for each is a symmetric NAT. Each probe is sent up to four times, 250 ms apart; a run takes about 2 seconds. The base probe is repeated every 5 minutes (a changed public address starts a full run) and the full run every 30 minutes.
- **What a run cannot show, and what it does about it.** A filtering answer that gets through may only mean a flow toward that relay address is still open, from an earlier run or from an earlier process on the same port. So an open filter (`full_cone`, `address_restricted`, or `cone`) is *provisional* (`"provisional": true`) until a full run made with nothing sent to the relay's other addresses for 10 minutes confirms it, which the node schedules; until then the node acts on it as unknown. A filtering answer that does not arrive counts as filtered only if the control probe was answered and that same relay address reached the node after it sent there (its mapping probe); otherwise it may have been lost, and the filtering is `unknown`. A lost control answer stops the run before any probe goes to the other addresses, and it is retried after 30 seconds; lost mapping answers are retried with a mapping-only run after 30 seconds (three tries). One mapping toward another port of the same address does not show the mapping toward other addresses: without an answer from the relay's other IP the mapping is `unknown`.
- **The result.** `none` (the public address is this node's own), `full_cone`, `address_restricted`, `port_restricted`, `cone` (endpoint-independent mapping, filtering by address not told apart), `symmetric` or `unknown`. A symmetric NAT whose three new mappings took the same port step (at most 64) is *predictable*.
- **Port prediction.** A mesh member behind a NAT with endpoint-dependent mapping signs the public addresses its new mappings got (at most 8, publishable ones only, unless the relay itself is on a private address) as a separate signed message, `NatObs`, with its record-signing key under a context of its own, and sends it to its UDP relays after every registration (an empty list withdraws it; a change of primary relay withdraws it). It is never part of its directory record. When one member looks another up, the relay sends the looker the target's observations and the target the looker's, each with the address the relay sees the other at. The message carries the sender's certificate, so a member that is looked up receives the looker's certificate as well as its address (the looker receives the target's, as it does in the target's record). Members before #568 ignore the message. The receiver checks the cert against its CA roots and the signature against the cert. A node that is idle when a member's observations arrive (that member looked it up, and its handshake is on the way) does not start one of its own: it sends one junk datagram to where the relay sees the member, which opens its own NAT for the member's handshake, looks the member up, and waits up to 1.5 s for that handshake, which it answers. Only then does it start its own. The wait happens at most once per peer in 10 s, whatever the relay or the member sends, never for a peer with a handshake in flight or a session, never for a rekey, and not when this node's own mapping depends on the destination (the member's handshake cannot reach it then; it starts its own at once). The wait does not shorten the 5 s punch window that follows. Its cost: when the member's handshake never arrives, this node's first connection to it starts up to 1.5 s later. A node that gave up on a member for the relay before that member came online (no session yet) tries a direct path again when the member's observations arrive, at most once per member in 10 s. It drops its relayed handshake for that, so when no punch gets through, its first connection to that member starts up to 6.5 s later (1.5 s wait and the 5 s punch window), about 8 s with a configured endpoint (its 3 s direct stage comes first). Per member, at most once in 10 s, that is one junk datagram, one lookup, one punch window of handshakes (one a second) and up to 16 prediction datagrams; lookups stay within the node's limit of 40 messages a second to each relay. Offline members cost nothing: the relay passes observations only when a member looks this node up. A node on a relayed session answers a new handshake the member sends it directly (newer than every handshake it took from that member, with a valid certificate; a copy of an earlier one, an older one or one with an invalid or expired certificate is ignored) and keeps the relayed session: it carries the traffic until the member sends on the new session directly, and only then does this node move to the direct path. The member sends one frame as soon as its handshake completes, so the move does not wait for its traffic. When the answer does not get back (the direct path works one way only), this node does not move: its relayed session goes on. The member that started the handshake usually has no session yet; at the end of its punch window it starts a handshake through the relay, which this node takes. A direct path that fails later, once the session runs, is not detected (as for any direct session). A session already on the relay when the observations arrive stays there, as do nodes without membership. When both NATs map per destination, it goes to the relay at once instead. A peer behind a cone NAT that filters by port (port-restricted, provisional, or not yet classified), with `nat_port_prediction=true`, then sends one small junk datagram (17 to 48 bytes, dropped by the receiver) to each of up to **16** predicted ports of that peer (first up to 4 between the port the relay sees it at and its first observed mapping, where a flow it opened before its probes lies, such as its first handshake toward this node; then the ports after its last observation): one every **50 ms** for all peers together, at most one round per peer per 5-second punch window, and only as many as go out before the window closes; only on the IP the relay sees that peer at. That opens its own NAT for the symmetric side's handshake, which arrives from the port its NAT gives the new flow. When that handshake arrives from another address than the one this node punches toward (on the IP the relay sees the peer at or one it signed), the node moves its own handshake there; only once per newer handshake, and the relay's later answers do not move it back while it is in flight. The punch window is extended once for a predictable peer. This is 16 packets to one host, not a scan. Without membership nothing is predicted. The observations come from the full run only, so a NAT that gives ports to other flows in between defeats the prediction, and the peers then use the relay as before.
- **Strategy.** Two peers both behind symmetric NATs cannot punch: they go to the relay at once instead of after the punch window, unless the peer signed a public endpoint (a forwarded port), a private one while behind this node's own public address, or this node's NAT filters nothing (confirmed). An unpredictable symmetric NAT and a port-restricted peer punch for the usual window and then use the relay. A cone NAT that filters by address only, or not at all (confirmed), needs no prediction.
- **The path is reported as it is:** `yipctl peers --json` gives each peer a `path`: `direct`, `punched` (direct after hole punching), `relay` (yip's own blind relay) or `pending` (no session yet). `direct` and `punched` come from how far this node's own dialling had got when the session came up (direct, or punching or later), so for a peer that dialled in they can be either way round: yip cannot tell a punched path from a peer that reached it on its own. `yipctl routes` shows `relay <address>` as the next hop of a relayed peer (`relay` until the relay's address is known) and `--` for a peer with no session, where `path` says `pending`.

`yipctl nat` prints the classification and every probe it rests on; `yipctl status` prints a `NAT:` row, and `yipctl status --json` the same object as `nat` (left out when the node has no UDP relay). `yipctl nat --json` prints `{"ok": true, "nat": {...}}`, with `nat` (the shape clients such as yip-client read; new fields may be added, and string values may grow):

```json
{
  "state": "done",
  "nat_type": "symmetric",
  "mapping": "address_and_port_dependent",
  "filtering": "address_and_port_dependent",
  "server": "198.51.100.1:51821",
  "mapped": "203.0.113.5:20000",
  "port_delta": 1,
  "predictable": true,
  "provisional": false,
  "prediction_enabled": true,
  "probes": [
    {"test": "base", "to": "198.51.100.1:51821", "reply_from": "198.51.100.1:51821", "sent": 1, "answered": true, "mapped": "203.0.113.5:20000"}
  ],
  "age_ms": 1200
}
```

| Field | Values |
| :--- | :--- |
| `state` | `not_started`, `probing` (first run), `done`, `no_answer` (the relay did not answer), `unavailable` (no UDP relay) |
| `nat_type` | `none`, `full_cone`, `address_restricted`, `port_restricted`, `cone`, `symmetric`, `unknown` |
| `mapping` | `endpoint_independent`, `address_dependent`, `address_and_port_dependent`, `endpoint_dependent` (one of the two dependent kinds, not told apart), `unknown` |
| `filtering` | `endpoint_independent`, `address_dependent`, `address_and_port_dependent`, `not_port_dependent` (one of the first two, not told apart), `unknown` |
| `server`, `mapped` | The relay probed, and this node's public address as its main address saw it (omitted when unknown) |
| `port_delta`, `predictable` | Symmetric NAT: the port step between new mappings, and whether three took the same one |
| `provisional` | `true` while an open filter (`full_cone`, `address_restricted`, `cone`) is not yet confirmed by a quiet full run; the node acts on it as unknown meanwhile |
| `prediction_enabled` | `nat_port_prediction` |
| `reason` | Why part of the result is unknown or provisional, for people (omitted when nothing is) |
| `probes[]` | `test` (`base`, `change_ip`, `change_port`, `control`, `map_other_port`, `map_other_ip`, `map_other_both`), `to`, `reply_from`, `sent`, `answered`, `mapped` |
| `age_ms` | How long ago the result was found |

### Relay Sharding with `yip-ctrl` (two relays per network)

One `yip-rendezvous` relay cannot hold every network, and a single relay is a single point of failure for finding peers and for relayed traffic. With relay sharding each network is served by **one or two UDP relays**; `yipd` registers with every relay on its list and fails over between them, and `yip-ctrl` (optionally) decides which relays a network uses and moves networks between relays without a gap. It works two ways:

- **Self-hosted, no controller:** list one or two relays in `yipd.conf` (`rendezvous=` and `rendezvous_secondary=`) and run the relays as before (`--roots-dir` or `--allow-unsigned`).
- **Hosted fleet, with `yip-ctrl`:** register each relay with the controller; the controller assigns each CA mesh a primary and a secondary, relays pull the roots of the networks they serve from the controller, and nodes receive their two relays in the same sync stream as their peers.

`yipd` never hashes or sees the fleet; a node learns only its own network's one or two relays. Only UDP relays (`ip:port` or `host:port`) are managed. A node on `rendezvous=tls://` or `reality://` keeps its single relay and ignores controller lists. A mesh without CA keys (`ca_public`) is never assigned relays.

#### `yipd`: two relays and controller lists

| Directive | Default | What it does |
| :--- | :--- | :--- |
| `rendezvous_secondary` | *None* | The second relay, same syntax as a UDP `rendezvous=`. Refused without `rendezvous=`, when either entry is `tls://` / `reality://`, or when it names the same endpoint as `rendezvous=`. A repeated `rendezvous=` still replaces the first one, so an existing config never silently becomes a two-relay config. |

- **Registration:** the node registers with every relay on its list. Each relay has its own refresh timer, 20 s with +/-20% uniform jitter (16 to 24 s), always on. When the list changes, a new relay is registered with at once, and a dropped relay is no longer refreshed (its entry expires after 60 s).
- **Lookup:** sent to every relay; each peer remembers which relays answered "found". The first answer is used for hole punching at once; later answers only add to the set. Relayed data goes to a relay in the peer's set, the primary first, and moves to the other relay at once when the first goes down, with no new lookup.
- **Liveness:** relays send no registration acknowledgement, so after each registration the node looks *itself* up at that relay. An answer means the relay is alive and holds the registration. A lookup waits about 2 s (1.5 to 2 s), is retried twice, and three misses in a row mark the relay down; the next answer brings it back up. While a relay carries relayed traffic for the node, the self-lookup also runs every 4 to 5 s, so a dead relay is detected within about 11 s. An idle relay is checked after each refresh, so detection takes up to one refresh plus a few seconds (about 30 s). A node with a single relay keeps the self-lookup for its status but runs no carrying probes, since it has nothing to fail over to. It needs no relay change: it works against older relays.
- **Controller lists:** with `--control` / `control_url=` in a CA mesh (`ca_public` set), the controller's list in the sync stream replaces `rendezvous=` / `rendezvous_secondary=`; a node started with `--control` and no `rendezvous=` takes its relays from the first list that arrives. The list must be one or two distinct UDP unicast `ip:port` entries (a `host:port` is resolved first); anything else, including an **empty list**, is refused with a warning and the node **keeps its last good list**, so a controller can never leave a node with zero relays. Controller lists are ignored (logged once) on a `rendezvous=tls://` / `reality://` node and in a mesh without `ca_public`. The latest accepted list is saved with the controller state (`<control_state>.netmap`), so a node restarting during a controller outage uses its last list rather than an older `rendezvous=`.
- **Compatibility:** an older `yipd` ignores the new `relays` field and keeps its configured relay.
- **Data plane:** a CA-mesh `--control` node without `rendezvous=` runs the usual poll loop under `pipeline = auto` (see `pipeline` above).
- **Status:** `yipctl status` prints a `Relays:` row (`<id> (up|down)`, primary first); `yipctl status --json` carries `relays: [{"id", "addr", "up", "last_answer_ms_ago"}]` (`last_answer_ms_ago` is `null` until the first answer). A relay from the controller's list is named by its resolved `ip:port`, or by the configured id when it is at the same address.

#### `yip-rendezvous`: pulling roots from `yip-ctrl`

A relay normally reads `<network-id>.roots` files from `--roots-dir`. In **pull mode** it keeps that directory in step with the controller instead, so a newly booted relay hydrates itself. All four of `--ctrl-url`, `--relay-id`, `--relay-token-file` and `--ctrl-pubkey` are required together, need `--roots-dir`, and cannot be combined with `--roots` / `--network-id`.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--ctrl-url <url>` | *None* | `http(s)://host[:port][/prefix]` of `yip-ctrl` (no user info or query). A non-loopback `http://` URL works but warns that the token crosses the network in clear. |
| `--relay-id <id>` | *None* | The id this relay was registered under (`POST /v1/admin/relays`). |
| `--relay-token-file <path>` | *None* | File holding the relay's pull token. Must be a regular file with mode `0600` (not accessible to group or others). |
| `--ctrl-pubkey <hex64>` | *None* | The controller's manifest signing key (printed as `relay manifest key:` at `yip-ctrl serve` start, or `GET /v1/admin/relay-key`). |
| `--ctrl-ca-file <pem>` | System bundle (`SSL_CERT_FILE`, then the usual `/etc/ssl` paths) | CA certificates trusted for an `https://` controller instead of the system bundle. Refused with an `http://` `--ctrl-url`. |
| `--roots-dir <dir>` | *None* | Where roots are kept. **In pull mode the relay owns this directory**: it deletes files a full snapshot does not list, and hand-placed files do not mix with it. |
| `--unpin <network-id>` | *None* | One-shot maintenance: drop the pinned root set of a network in `--roots-dir` and exit. Cannot be combined with the `--ctrl-*` flags. |
| `--max-networks <n>` | `100000` | As before. A pulled network over the limit is not loaded, and is reported to the controller as failed. Any number of networks fits the pull: full snapshots come in pages of at most 4 MiB of root set chains (one network's chain is at most 1 MiB), far below the relay's 64 MiB answer cap. |

```sh
yip-rendezvous 0.0.0.0:51821 \
  --roots-dir /var/lib/yip-rendezvous/roots \
  --ctrl-url https://ctrl.example.net --relay-id eu-1 \
  --relay-token-file /etc/yip-rendezvous/token \
  --ctrl-pubkey <hex64 from yip-ctrl>
```

The pull protocol, for operators and proxy authors: `GET /v1/relays/roots?since=<rev>[&tag=<32 hex>][&failed=<hex ids>][&failed_more=1]` with `Authorization: Bearer <relay token>`. The controller holds an up-to-date request up to 15 s (long poll) and answers at once when the relay is behind or asks `since=0` (a full snapshot). The answer is signed (Ed25519, domain `yip-ctrl relay manifest v2`) over the relay id, `rev`, `rev_tag`, the base `(base_rev, base_tag)`, `full_snapshot`, the upserted networks (each with its whole root set chain) and the removals, and the page fields `page_after` and `more`, so it stays safe behind proxies. A full snapshot comes in pages (in network id order, each up to 4 MiB of chains): with `more` set the relay asks `since=0&after=<last network id it got>&snap=<first page's rev>&tag=<its tag>` at once for the next page; every later page signs that first page's rev and tag as its base, so pages of two snapshots are never mixed (the controller answers `409` for a snapshot it no longer serves, and the relay starts over) (a paged snapshot's ids must be lowercase, ascending and past the cursor, or the page is refused; a page the controller refuses with `4xx`, or one failing three times in a row, starts the snapshot over), writes each page's networks as they come, and only after the last page removes the files of networks no page listed and saves the first page's `rev` and tag (the next request then asks for every change after it). A delta that would be larger than a page is answered as the first page of a full snapshot instead. The relay checks the signature against `--ctrl-pubkey`, refuses a manifest for another relay, refuses any `rev` below the one it last applied (see replay below), and applies a delta only when its signed base is exactly the `since` and `tag` it asked with (a full snapshot's base is `(0, "")`), so a delta captured on another timeline cannot be replayed onto it; it then asks for a full snapshot. It writes each accepted network to `<roots-dir>/<network-id>.roots` (temp file, `fsync`, `rename`), applies it to the running server at once instead of waiting for the 10 s rescan, and only then saves the new `rev` and its `rev_tag` in `<roots-dir>/.ctrl-rev` (`<relay id> <rev> <tag>`). Its next request's `since`, with that `tag`, is the acknowledgement. `rev_tag` is a random 128-bit value the controller draws each time it issues a revision for a relay; `since` counts only with the tag the controller drew for it. A request with no tag, a malformed one (anything but 32 lowercase hex digits) or one the controller did not draw for that rev (it was restored from a backup and has issued that rev again on another timeline, or the rev is too old to be remembered) gets a full snapshot at once and acknowledges nothing, its failure report included. The controller logs that once per relay and rev. Such unacknowledged pulls are paced per relay: the first is answered at once, each next one only after a pause that doubles from 1 s to 30 s (earlier ones get `429`, which the relay retries with its own backoff), until the relay acknowledges again. A relay asking from a `since` above the controller's rev for it (the controller was restored from a backup) has that rev raised to its `since` with a fresh tag, and gets a full snapshot at exactly that rev, so it heals at once. The first request after every start asks from 0.

*Failure reports.* A relay that refused a network (pin conflict, bad chain) or could not load it (over `--max-networks`) lists its ids in `failed=` on every request until the network applies or leaves its manifest. At most **64 ids** go in one request; with more failures the relay sends them in windows of up to 64 in id order (each after the last id of the one before, starting over from the first after the last; a window moves on only once a pull succeeds) and adds `failed_more=1`. When a window starts over, the controller drops the failures the cycle that just ended (if it was a whole one) no longer reported, so stale failures do not keep a relay out of meshes. A truncated report means the controller cannot trust that relay's acknowledgements, so it treats the relay as not serving and gives it **no new slots until a complete report arrives**.

If the controller is unreachable, the relay keeps serving from the files on disk (it fails static) and retries with backoff (1 s doubling to 30 s). It never accepts a network that is not on disk.

#### `yip-ctrl`: the network map key

| Flag (`yip-ctrl serve`) | Default | Meaning |
| :--- | :--- | :--- |
| `--netmap-signing-key <path>` | `<db>.netmap-key` | The Ed25519 key that signs every node's network map, 64 hex characters. It is created (mode `0600`) if missing, and refused if it is not a regular file or is accessible to group or others. The public key is printed at start (`netmap signing key: <hex>`) and is in every enrolment response; nodes pin it. Back it up with the database, from the first start of a `yip-ctrl` with #464 on: a database backup taken before that has no record of the key, so restoring it after losing the key file makes a new key without a word. Its public half is recorded in the database, and while nodes are enrolled, `serve` refuses to start if the file is missing or holds another key (restore it from backup), rather than make a new key that every pinned node would refuse. |
| `--netmap-new-key` | off | Start over with a key other than the one recorded in the database (see above). Every enrolled node must then be re-pinned with `control_public=`. Refused when the key file holds the recorded key (there is nothing to start over from). When it does start over, `serve` logs `warning: --netmap-new-key: started over ...` once the new key is recorded: **remove the flag**. While it stays set, the next start is refused if the key file is still there; if the key file has been lost, it is replaced with a new key without a check, and every pinned node refuses that key. |
| `--netmap-previous-key <path>` | *None* | The key being retired. This file must exist. The first frame of every stream then carries the previous key's signed hand-over to the current key, so a node pinned to the previous key moves to the current one, saves it, and fetches a fresh snapshot. Keep it until every node has connected once. A node that was offline throughout has to be re-pinned with `control_public=`. |

A new or rotated key is recorded in the database only once `serve` has bound its listener, just before it serves. A start that fails before then (port in use, a bad flag) records nothing, so the previous key still starts on its own. If `serve` says the key file "holds another key" after a rotation that did start, the recorded key is the new one: restart with the new key file, or pass it as `--netmap-previous-key` to hand back over from it.

**When can `--netmap-previous-key` go?** While it is given, `yip-ctrl` logs each enrolled node the first time it sends that node the hand-over since this start: a stream's first frame, written to the connection (a node already up to date gets that frame at once, as a keepalive) (`yip-ctrl: sent the network map key hand-over to node <id> in mesh <mesh>; <n> enrolled node(s) not yet sent it`). Sent means written to the connection, not that the node applied it. Before serving and then hourly it logs a summary of the enrolled nodes, read from the database: `yip-ctrl: network map key rotation: <n> of <total> enrolled node(s) not yet sent the hand-over since this start, keep --netmap-previous-key: <mesh>/<node>, ...` (the first 20 named), or `every enrolled node (<total>) has been sent the hand-over since this start; --netmap-previous-key can be removed`. Nothing is counted, and nothing says the key can go, until that list has been read. The count is kept in memory and starts again at each restart; nodes reconnect after a restart, so it fills again quickly. Rotation steps:

1. Make a new key file and restart with `--netmap-signing-key <new> --netmap-previous-key <old>`.
2. Watch the log until the summary says every enrolled node has been sent the hand-over. Nodes still listed were offline throughout; bring them up, or plan to re-pin them with `control_public=`.
3. Restart without `--netmap-previous-key`, and update `control_public=` on nodes that set it.

#### `yip-ctrl`: relays, assignment and moves

The relay API is **off** unless `yip-ctrl serve` gets `--relay-signing-key`; its routes then answer 404 and no reconciler runs.

| Flag (`yip-ctrl serve`) | Default | Meaning |
| :--- | :--- | :--- |
| `--relay-signing-key <path>` | *None* (relay API off) | The Ed25519 key that signs relay manifests, 64 hex characters. Created (mode `0600`) if missing; refused if it is not a regular file, or is accessible to group or others. The public key is printed at start (`relay manifest key: <hex>`). Back it up: relays are configured with its public half (`--ctrl-pubkey`). |
| `--relay-dwell-secs <s>` | `50` | How long a published list is left before the next step or clean-up: two refresh intervals plus 10 s. At least 1. |
| `--relay-hydrate-timeout-secs <s>` | `60` | How long a new relay has to apply a network before the step is abandoned. Must exceed the relay's 15 s long-poll hold. |
| `--relay-max-moves <n>` | `50` | Most moves in progress across the fleet, so draining a big relay is paced. At least 1. |
| `--relay-unhealthy-hold-secs <s>` | `600` | How long a relay that failed to apply a network gets no new slot (see below). |

**Admin API** (all with `Authorization: Bearer <admin token>`):

| Request | Body / result |
| :--- | :--- |
| `POST /v1/admin/relays` | `{"id","uri","region","asn","weight"}` registers a relay; `id` is 1-64 characters of `a-z`, `0-9`, `-`, `uri` a UDP `host:port`, `region` 1-64 bytes, `weight` a non-negative integer (default 1; 0 = no new slots, existing assignments stay). Returns `{"id","token"}`: **the pull token is shown once**, only its hash is stored. `409` if the id exists. A relay's token cannot be rotated or revoked yet, and there is no route to delete a relay. To retire one, set it `offline` (`PATCH`): its meshes move away and its manifest empties, but its token still authenticates pulls, so treat a leaked token as lasting until revocation exists. |
| `PATCH /v1/admin/relays/{id}` | Any of `status` (`active`, `draining`, `offline`), `weight` (non-negative; 0 = no new slots, existing assignments stay), `region`, `asn`. `204`. |
| `PUT /v1/admin/meshes/{id}/roots` | `{"network_id": "<hex32>", "roots_hex": "<signed root set>"}`: appends one root set to the mesh's chain and returns `{"revision": <root set version>}`. A chain is at most 64 links and 1 MiB (its JSON); an upload past either is refused (`400`). See network ids below. Every relay serving the mesh (both slots, a move target, a relay still holding the network) gets a new manifest revision, so it applies the rotation on its next long-poll return. |
| `PUT /v1/admin/meshes/{id}/relays` | `{"relays": ["eu-1","us-1"]}` pins the mesh to one or two relays (a pin skips the hash and must name registered relays), `{"relays": null}` clears the pin. `204`. |
| `GET /v1/admin/meshes/{id}/relays` | `{"relays": [...], "pinned": bool, "moving": {"kind","from","to","phase"} or null, "note": string or null}`. |
| `GET /v1/admin/relay-key` | `{"public_key": "<hex64>"}`, the value for `--ctrl-pubkey`. |

**Assignment.** A mesh gets relays only once its roots are uploaded and its CA keys are known. The primary is the active, healthy relay with the highest weighted rendezvous score (BLAKE3 of the mesh id and relay id, scaled by `weight`; a heavier relay wins proportionally more meshes; a weight-0 relay is never picked for a new slot but keeps the meshes it already serves, and a pin may still name it). The secondary is the best-scoring relay in a **different region and different ASN**; if none, a different region or ASN; if none, any other relay, noted as degraded. With one relay the list has one entry. The pair is **sticky**: adding a relay to the pool moves nothing; a pair changes only when a member leaves `active` or a pin changes. A mesh's first list is published only after its first relay has applied the roots, so no node is told to register where it would be dropped.

**Status and health.** `active` relays take new slots. `draining` takes a relay out of the candidates and moves its meshes off it, paced by `--relay-max-moves`; `offline` does the same but skips the dwell before the dead relay's manifest is cleaned. A relay with nothing assigned yet asking `since=0` is held like an up-to-date one (it is not answered at once and asked again every second). A relay is a candidate only while its last *acknowledging* pull is under **45 s** old (three long-poll timeouts): a pull counts only when it acknowledges a revision the controller issued to it (`since` with its tag), or asks `since=0` while nothing was ever issued to it; a relay that keeps asking from 0 because it refuses every manifest goes stale, it is not held out, and its failure report is complete. Being late never moves a network that is already placed; only a status change does, so a short controller-to-relay blip causes no churn. After a restart the controller waits 45 s (the same startup grace) before it judges anyone, so relays that are still reconnecting are not mistaken for dead ones. Dwells, hydrate timeouts, the 45 s window and the holds are measured on a monotonic clock while `yip-ctrl` runs, so an NTP step neither abandons moves nor stalls them. The times are saved in the database as Unix seconds; at startup any saved time in the future is clamped to now, holds end at most `--relay-unhealthy-hold-secs` later, and every move in progress restarts its current phase (a hydrate gets a whole timeout again, a dwell lasts its length again).

**Moves.** A network changes one slot at a time, in three steps: `add_slot` (`[A]` to `[B, A]`), `replace_slot` (`[A, B]` to `[C, B]`) and `remove_slot` (`[B, A]` to `[B]`); moving a one-relay mesh from A to B is `add_slot` then `remove_slot`. Each runs:

1. **hydrate:** the new relay's manifest gains the network. The controller waits until the relay has pulled and applied it. If the relay has not applied it within `--relay-hydrate-timeout-secs`, the step is abandoned and the relay gets **no new slots for `--relay-unhealthy-hold-secs` (600 s)**; the next pass picks another relay.
2. **switch:** the new list is sent to the mesh's nodes. The relay kept from the old list carries every node while they register on the new one.
3. **dwell** (`--relay-dwell-secs`, 50 s): wait for every node to refresh.
4. **clean-up** (`replace_slot` and `remove_slot`): the old relay's manifest drops the network, and it evicts the registrations.

Every published list shares a relay with the one before it, so nodes stay reachable. A move's phase is stored, so a `yip-ctrl` restart resumes it. A node that was offline across two moves comes back with a list that shares nothing and gets the current one at its next sync.

If a relay acknowledges the manifest but reports the network refused or not loaded, the controller treats the hydrate as failed, takes the network back and holds *that relay out of that network* for another 600 s (a per-network hold; the relay keeps its other networks). A relay that reports a network as failed after it was placed is replaced in that slot, unless the network is pinned.

**What an operator sees.** `GET /v1/admin/meshes/{id}/relays` shows the current pair, `pinned`, and `moving` (`kind` of `add_slot`, `replace_slot` or `remove_slot`; `phase` of `hydrate` or `dwell`). `note` says why nothing is moving:

| `note` | Meaning |
| :--- | :--- |
| `no healthy active relay` | A mesh with roots has no relay to start on: none active and healthy and not held out. |
| `no secondary relay in a different region and ASN` | The pair is degraded: the pool lacks a relay with different region and ASN (or has one relay). |
| `pinned relay <id> is not available` | A pinned relay is not active, healthy and eligible. |
| `pinned relay <id> refused or could not load the network` | A pinned relay reported the network failed. A pin is never overridden. |
| `<ids> does not serve the network yet; keeping <id>` | The controller will not publish a list that serves nobody. |
| `waiting for a move slot (--relay-max-moves)` | The mesh has a step to start, but `--relay-max-moves` moves are already in progress. |

The controller log also records `relay <id> did not apply mesh <mesh> within <n> s; no new slots for it for <n> s`, `relay <id> refused or could not load mesh <mesh>; no slot for it in this mesh for <n> s`, and `relay reconcile skipped <n> mesh(es) on errors`.

#### Network ids, certificates and roots trust

The controller key authenticates *delivery* of roots; **which CA a network trusts is checked by the relay itself**, from material the controller cannot forge.

- **Self-certifying ids (new networks).** A network id of `0x59 || BLAKE3("yip network id v1" || G)[..15]`, where `G` is the network's genesis CA public key, commits to the CA. Print it with `yip-ca network-id --ca-public <hex32>` and use the result as `--network` when you issue certificates (and as `network_id` in the roots upload). A relay accepts a tagged id only with a root set chain whose first set lists `G` and is signed by it, each later set having a higher `version` and being signed by a key of the one before it. No first-sight trust: a compromised controller cannot plant another CA on any relay, even one that has never seen the network. Rotating the CA means uploading a new root set signed by the current CA key.
- **Legacy ids** (any other first byte) are **pinned on first sight**: the relay stores the keys of the first root set it accepts in `<roots-dir>/.pins/<network-id>` and afterwards accepts only a root set equal to the pinned one or a newer one signed by a pinned key. Moving a legacy network onto a *new* relay is that relay's first sight, so it trusts the controller once; migrating to a derived id closes that. Every accepted network is pinned, and a new effective root set with a lower version than the pin, or the same version and different bytes, is refused (anti-rollback). Pins survive a network's removal and full snapshots; `yip-rendezvous --roots-dir <dir> --unpin <network-id>` drops one.
- A refused entry is logged (`warning: yip-ctrl: refused roots for network <id>: <reason>`), skipped, and reported in `failed=`; the rest of the manifest still applies. `yip-ctrl` also refuses a root set that breaks the chain (wrong genesis for a tagged id, lower version, not signed by the previous keys), and a legacy id that merely starts with `0x59`.
- **Certificates must carry the roots' network id.** Once a mesh has uploaded roots, the controller refuses a node certificate (the cert upload) whose `network_id` differs, instead of leaving it as silently dropped registrations at the relays. **A mesh that was certified under its mesh id as network id (the previous default) must have its node certificates reissued with the roots' network id** (`yip-ca sign-cert --network <id>`, or `yip-ca enroll --network <id>` for a threshold CA) before you upload its roots; the relays drop registrations from a certificate for any other network.

**Bringing up a hosted mesh**, in order: derive the id (`yip-ca network-id --ca-public <CA>`), issue certificates with `--network <id>`, create the mesh with `yip-ctrl mesh create ... --ca-public <CA>`, sign a root set (`yip-ca sign-roots`), and `PUT` it to `/v1/admin/meshes/{id}/roots` with that `network_id`. The reconciler then picks the relays; the nodes receive them in their next sync.

#### Operating relays

- **Replay defence.** A relay refuses a manifest whose `rev` is below the one saved in `<roots-dir>/.ctrl-rev`, so an old response cannot revert a rotated root set or bring back a removed network, and a delta not built on its own saved `(rev, tag)`. It logs the cause once a minute: `yip-ctrl sent rev N but this relay already applied rev M; refusing it as a replay and asking from rev M (a controller restored from a backup then raises its rev to it). To force a full resync, delete <roots-dir>/.ctrl-rev and restart.` It then asks from its saved rev and tag, and keeps serving what it has.
- **Restoring `yip-ctrl` from a backup** needs no step on the relays. A relay whose saved rev is above the restored controller's asks from it; the controller raises its rev for that relay to the relay's and answers a full snapshot at that rev with a fresh tag, which the relay applies at once (the restored controller's state replaces the lost timeline's). A relay whose rev the restored controller has already reached again (on another timeline) sends a tag the controller never drew for it, so it gets a full snapshot and nothing is lost. Deleting `<roots-dir>/.ctrl-rev` and restarting a relay forces a full resync at any time. One gap remains over plain `http://`: an on-path attacker holding a complete full snapshot from the lost timeline (its first page and the later pages bound to it), at any rev at or above the relay's saved rev, can replay it as a whole in answer to the relay's `since=0` requests (deltas cannot be replayed onto another state: their signed base must match). It heals on the relay's next pull once the attacker stops answering, and pins still refuse any CA rollback. Use `https://`.
- **Keeping the signing key.** A new `--relay-signing-key` is a new `--ctrl-pubkey` for every relay. Restore the key with the database.
- **Weights and drains.** Use `weight` to bias placement and `status=draining` to empty a relay for maintenance; `weight=0` is a soft cap, not a drain: the relay keeps the meshes it serves and takes no new ones; set `offline` for a dead one. A drain is paced, so check the pair with the `GET .../relays` view.
- **A node is never left with zero relays.** The controller cannot withdraw all relays from a node: the list it publishes is always one or two relays, and a node that receives an empty or otherwise invalid list refuses it and keeps its last good one (see the controller-list rules under `yipd` above).
- **Pin conflicts.** A legacy network refused for a pin conflict stays refused until you either upload a chain through the pinned key or run `--unpin <network-id>` on that relay (this restores trust-on-first-use for that network there).

---

### Bit Error Rate Tests (`bert_*`)

`yipctl bert <peer>` (#557) measures the underlay path to a peer: this node
sends an ITU-T O.150 PRBS test stream outside the tunnel, and the peer counts
bit errors and lost packets and reports back over the encrypted control
channel. These keys set what this node accepts as the receiving side, and
also cap the tests it starts. They can be changed with a reload; a running
test keeps the limits it was accepted under, but turning `bert_allow` off
stops a test being received.

The test stream competes with the traffic on the path, user traffic
included, at up to `bert_max_rate_kbps`: set it with the link's spare
capacity in mind.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `bert_allow` | Boolean | `false` | `true`/`false` | Take part in tests that peers start. Off, every request is refused and nothing is bound. |
| `bert_max_rate_kbps` | Integer | `10000` | `1` to `200000` | Highest test payload bit rate accepted (or sent), kbit/s. A higher request is lowered to this. A test below one packet a second is refused. |
| `bert_max_duration_secs` | Integer | `60` | `1` to `3600` | Longest test accepted (or sent), seconds. Tests are also cut to at most 20 million packets. |

What a test can and cannot do:

- **Only between established peers, only direct.** Requests travel over a
  session's encrypted control channel; a relayed peer is refused. The stream
  goes only to the peer's session address, at the port its authenticated
  answer named, and starts only after the peer has echoed (over the same
  channel) the random nonce of a probe it received there. Text and figures
  from the peer are checked: control characters are stripped, a report
  that cannot be true for the test is refused (more packets received than
  this node sent, for one), and the sent count, the sender's own figures,
  the loss and the BER are this node's. What arrived, and how damaged, only
  the peer can count, and `yipctl bert` says so.
- **One way.** The receiving node never sends test traffic; to test the other
  direction, run `yipctl bert` on the other node. One test runs at a time in
  each role, and a peer must wait 5 seconds after its last test ended.
- **Rate- and time-bound.** The sender never sends faster than the test's
  rate: after a stall of more than four packet slots it skips the missed
  packets instead of sending them in a burst. It stops at the test's
  duration (plus a second) even if not every packet went; when no progress
  note (one a second) has come from the receiver for 15 seconds, or five
  notes in a row show no test packet arriving (damaged ones count as
  arriving); when the session drops, roams or moves to a relay; and on
  `bert_stop`. The receiver gives up if no probe arrives or nothing comes
  from the sender for 20 seconds, stops on `bert_stop` or when
  `bert_allow` is turned off, and otherwise stops by itself 10 seconds
  after the longest the test could run.
- **Stopping a test.** Ctrl-C in `yipctl bert` stops it at both ends. If
  that client is gone (a dropped SSH session, a kill), `yipctl bert --stop
  [ID]` on either node stops the test with that id, or the one running
  there (control command `bert_stop`, admin tier).
- **Sockets.** Each end binds an ephemeral UDP port, on the `listen` address
  when that is a specific address of the peer's family. The default transport,
  `udp0`, sends with a zero UDP checksum (`SO_NO_CHECK` on IPv4;
  `UDP_NO_CHECK6_TX`/`UDP_NO_CHECK6_RX` on IPv6, RFC 6936), so a damaged
  payload still reaches the checker. `--transport udplite` uses UDP-Lite
  (RFC 3828) with checksum coverage of the headers only, so the kernel drops
  a packet whose test header is damaged (that shows as loss) and only the
  PRBS payload is tested; Linux has marked it deprecated, and NATs and
  firewalls rarely pass it. Linux only for now:

  | OS | zero-checksum IPv4 | zero-checksum IPv6 | UDP-Lite | in this release |
  | :--- | :--- | :--- | :--- | :--- |
  | Linux | send and receive | send and receive | yes | supported |
  | FreeBSD | receive only | no | yes | not yet |
  | macOS | send (`UDP_NOCKSUM`) and receive | no | no | not yet |
  | OpenBSD, NetBSD | receive only | no | no | not yet |
  | Windows | send (`UDP_NOCHECKSUM`) and receive | no | no | not yet |

- **No NAT in front of the receiver.** The receiver's test port must be
  reachable from the sender (a sender behind NAT is fine). Firewalls must
  pass UDP to ephemeral ports from the peer's address.
- **Not obfuscated.** The test stream is plain PRBS on its own port, even
  with `obf_psk`: leave `bert_allow` off where that matters.

---

### Peer Declarations (`[peer]`)

Parameters defined within repeatable `[peer]` blocks to establish connections to remote participants.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `public_key` | String (Hex) | *None* (Required) | 64 hex characters (32 bytes) | Remote peer's public X25519 key. Authenticates the peer during Noise-IK key exchange. |
| `alias` | String | *None* (Optional) | A device name | Your own name for this peer, shown by `yipctl` and used by the DNS stub. It wins over the name the peer publishes. |
| `endpoint` | String | *None* (Optional) | `IP:port` (IPv4 or `[IPv6]:port`) | Direct UDP endpoint. If omitted, the peer is reached via rendezvous-coordinated hole punching or blind relaying. |
| `kem` | String | *Inherits node `kem`* | `mlkem768`, `mlkem1024`, `mlkem512` | Optional per-peer post-quantum KEM override. |
| `pq_public_key` | String (Hex) | *Required for static peers* (optional with CA `cert`) | Hex string (1,184 B / 2,368 hex chars for `mlkem768`, 1,568 B for `1024`, 800 B for `512`) | Static post-quantum public encapsulation key for this peer (`pq_public=` from `yipd --genkey` — use `--kem <algo>` for non-default KEMs; the remote node must also set its matching `local_pq_seed=`). Required for static `[peer]` blocks when no CA membership `cert` distributes keys (GHSA-cw9q-4c58-hv9p). |
| `allowed_ips` | String / List (CIDR) | *None* (Optional) | Comma-separated or TOML array of IPv4 and/or IPv6 CIDRs (`10.42.0.2/32`, `fdcd:edcb:d76f::/64`) | Static per-peer IPv4/IPv6 routes and ingress RPF allowlist (aliases: `allowed_ips_v4`, `allowed_ips_v6`). Takes precedence over cert-advertised routes and installs matching kernel routes on `device`. A route the host already has for the same prefix is left alone and shown by `yipctl status`; one that came from the host's network [mostly does not](#exit-routes-full-tunnel). `0.0.0.0/0, ::/0` makes the peer this host's [exit](#exit-routes-full-tunnel). |

#### Node-Level IPv4 Mesh Directives (`[node]` / Top-Level)

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `ipv4` | String (CIDR) | *None* (Optional) | IPv4 CIDR (e.g. `10.42.0.1/24`) | Assigns a local mesh IPv4 address/prefix to the TUN interface (falls back to `TAG_NODE_IPV4` from `cert` if omitted). |
| `advertise_routes` | String / List (CIDR) | *Empty* | Comma-separated or TOML array of IPv4 CIDRs | Subnets advertised by this node in its signed mesh certificate (`TAG_ADVERTISED_ROUTES_V4`). |
| `advertise` | String / List (`ip:port`) | *Empty* | Up to 8 comma-separated or repeated `ip:port` endpoints (no wildcard IP, no port 0) | Endpoints this mesh member publishes to every other member. When empty, a wildcard `listen` publishes the host's **public** interface addresses only: private ones (RFC 1918, `100.64.0.0/10`, IPv6 `fc00::/7`), and addresses inside routed subnets, are never published by default, so a member's LAN, container and VPN layout stays private. A node behind NAT or on a cloud VM (private interface address only) starts out publishing nothing; it then learns its public address from its peers and publishes that (see [Members behind NAT](#members-behind-nat-without-a-rendezvous-server)). Set `advertise=` to publish a LAN address (two members on one LAN) or a public address the host does not see on its interfaces (an elastic IP); with `advertise=` set, nothing learned is published. yipd has no LAN discovery: by default two members on one LAN behind one NAT know only each other's public address, so they reach each other directly only if that NAT hairpins (sends a packet for its own public address back inside); otherwise their tunnel goes through the relay until each sets `advertise=` to its LAN address. |
| `nat_port_prediction` | Boolean | `true` | `true` / `false` | Open this node's NAT toward the predicted next ports of a mesh peer behind a predictable symmetric NAT: at most 16 small datagrams per peer per punch window, 20 per second (see [NAT classification](#nat-classification-and-port-prediction)). `false`: send none; such a peer then needs the relay. A reload (SIGHUP) applies a change. |
| `learn_address` | Boolean | `true` | `true` / `false` | Learn this member's public address from what its peers report in their handshake responses, and publish it once they agree (see [Members behind NAT](#members-behind-nat-without-a-rendezvous-server)). `false`: count no report, dial no root to collect one. A reload (SIGHUP) applies a change. |
| `device_name` | String | The name pinned in the certificate, else the OS hostname (`node-<hex>` with `publish_hostname=false`) | DNS label: 1-63 of `a-z`, `0-9`, `-` (reserved names such as `localhost` are refused) | This node's name in the mesh (see [Device names](#device-names)). Refused if the certificate pins another name, or if it is another node's `node-<hex>` name. A reload applies a change. |
| `publish_hostname` | Boolean | `true` | `true` / `false` | Without `device_name` or a name in the certificate, use the OS hostname as this node's name, which every mesh member sees. `false`: publish only `node-<hex>`, made from the node id. A reload applies `false`, also over a name set with `yipctl rename`, but not within 10 s of a rename (it is logged; reload again). `true` again takes a restart. |
| `network_name` | String | `yip` | DNS label | The mesh's name, the middle part of `<device>.<network_name>.<dns_suffix>`. |
| `dns_suffix` | String | `internal` | One DNS label: 1-63 of `a-z`, `0-9`, `-` (folded to lowercase, no leading or trailing `-`), not `local` | The last part of that name. `lan`, `vpn`, `corp`, `mail` and `private` are accepted with a warning: they can collide with external DNS. |
| `control_url` | String (URL) | *None* (Optional) | `https://host[:port][/prefix]` (`http://` only to loopback or with `control_insecure`) | `yip-ctrl` coordination server URL (or pass `--control <url>` on the CLI). Enables resumable per-node delta sync without static `[peer]` entries. |
| `control_ticket` | String | *None* (Optional) | `yip-tkt-...` | Enrolment ticket issued by `yip-ctrl ticket create` (or pass `--ticket <ticket>` on the CLI). Used once: the enrolment is saved in `control_state`. |
| `control_state` | String (Path) | `<config>.ctrl` (CLI: `/etc/yip/<device>.ctrl`) | Writable path | Saved enrolment (identity JSON, 0600), with `<state>.cert` (renewed certificate) and `<state>.netmap` (last known map, used to start while the controller is down; sealed to the node's static key, mesh and node id, so a tampered, copied or pre-#371 unsealed map is ignored and logged; it holds the controller's signed frames, which are verified again under the pinned key when it is loaded, so a map saved before #464 is ignored too). |
| `control_ca` | String (Path) | System trust store | PEM file | CA certificates trusted for an `https://` `control_url` instead of the system bundle (`--control-ca`). |
| `control_insecure` | Boolean | `false` | `true` / `false` | Allow plain `http://` to a non-loopback controller (`--control-insecure`). Without it, `yipd` refuses: tickets and the netmap would cross the network in clear. |
| `control_public` | String (Hex) | The key named at enrolment | 64 hex characters | The controller's network map key (`--control-public`; `yip-ctrl serve` prints it as `netmap signing key:`). Every map frame must be signed by it (see below). Set before enrolling, the controller must offer this key or enrolment is refused. Set later, it pins a node enrolled before #464, or replaces the saved pin (a node that missed a key rotation); the new pin is saved and logged. **After a key rotation, update it to the new key**: a `control_public=` still naming the key the controller rotated away from is ignored with a warning, and the rotated pin is kept. Only one hop is remembered: after two rotations (K1 to K2 to K3) a `control_public=` still naming K1 overrides the pin, and the node then refuses every frame until it names K3. `yipctl status` shows the key in use (`Netmap: verified (key ...)`), `unverified`, or `refused (no pin: set control_public=)` under `control_require_signed_map`. |
| `control_allow_unsigned_map` | Boolean | `false` | `true` / `false` | Enrol with a controller that does not sign its map (older than #464; `--control-allow-unsigned-map`). Such a node pins no key and never verifies its map. Without it, enrolment with such a controller is refused: upgrade `yip-ctrl` first. |
| `control_require_signed_map` | Boolean | `false` (becomes `true` in 0.4.0) | `true` / `false` | Refuse the controller's map unless a pinned key verifies it, on a node with no pin too (`--control-require-signed-map`). An unpinned node then refuses every frame and its saved map, logging `set control_public=<hex>` (the key `yip-ctrl serve` prints as `netmap signing key:`), and a controller that offers no key is refused at enrolment. **Planned change:** in 0.4.0 the default becomes `true` and unpinned nodes no longer accept unsigned maps; pin them with `control_public=` before upgrading. |
| `control_endpoint` | String (`ip:port`) | *None* (observed) | Socket address | The UDP endpoint peers should dial (`--endpoint`). Unset, the controller uses the address the node connects from with its `listen` port; connections try the `listen` address's family first, and yipd warns once if it reached the controller over the other family, since peers would then get an address it does not listen on. |
| `control_allow_exit` | Boolean | `false` | `true` / `false` | Accept any route from the controller, `0.0.0.0/0` / `::/0` included (`--allow-exit`); still never one over the node's own address. A default route that it accepts becomes this host's [exit](#exit-routes-full-tunnel). |
| `require_exit` | Boolean | `false` | `true` / `false` | While yipd runs, block public traffic when there is no exit, instead of letting it leave by the host's own routes ([limits](#exit-routes-full-tunnel)). |
| `exit_local` | String / List (CIDR) | *Empty* | IPv4 and/or IPv6 CIDRs, no `/0` | The host's own routes inside these prefixes stay in force beside an exit, whatever their width and origin. Needed for a LAN with public addresses. |
| `control_accept_routes` | String / List (CIDR) | *Empty* | IPv4 and/or IPv6 CIDRs | In a mesh without a CA, controller routes must fall inside this node's mesh pool (its leased `ip/prefix`) or be a ULA `/128`; list further prefixes here (`--accept-routes`). A default route split into halves, or a prefix over the host's LAN, is refused without it. In a CA mesh the certificate decides. The pool comes from the controller's lease, which must lie inside 10/8, 172.16/12, 192.168/16 or 100.64/10 (an explicit `ipv4=` takes precedence). |

#### Device names

Every node has a name in the mesh, shown by `yipctl peers` and `yipctl status`: a DNS label, by default the OS hostname. If two nodes want the same name, each node decides who gets it, in this order:

1. The local operator's alias for the peer (`[peer] alias=`, `yipctl peer add --alias`). Nothing the mesh or a controller sends takes it.
2. A name in the peer's certificate (`yip-ca sign-cert --device-name`), from the mesh, then one the controller passed on.
3. The name the node gives itself: `device_name=`, `yipctl rename`, or its hostname. Any member can claim any name here.
4. The controller's label for the peer.
5. `node-<hex>`, the first 8 hex digits of the node id. A member cannot claim the one of another node; if two ids share those digits, both are flagged as below.

Within one step, the node whose certificate was first issued earliest wins, then the lowest node id. Certificates record that time: `yip-ca sign-cert` writes the time it signs or the one given with `--first-issued`, an online enrolment the time the administrator issued its bootstrap token. An online renewal keeps it. A certificate signed again with `yip-ca sign-cert` counts as newly issued unless you copy the old one's time (`first_issued=` in `yip-ca show-cert`) into `--first-issued`, and so does an enrolment with a new token. A certificate without the time ranks last: those issued by 0.2.1 or earlier have none, and a renewal does not add it. If their holders' own names matter, re-issue them with `--first-issued` set to the old certificate's `not_before`, or an earlier issue time you have on record. The others get `-2`, `-3` and so on, and `yipctl peers --json` reports `name_collision: true` for everyone involved. For access decisions use the peer's key, or an unsuffixed name whose `name_source` is `local_alias` or `ca_pinned`; never one that is `gossip_hint` or `controller_name`.

**What names guarantee.** For code and scripts that use the names:

- The operator's aliases and the controller's names are local to one node: another node can know the same peer by another name.
- `name_source` says how far to trust a name; `name_collision` does not. Any member can set the flag on an alias or a pinned name by claiming the same name, which takes nothing from the holder, and it is not set for a free name that a member simply claimed.
- A suffixed name (`web-2`) is not stable: it can pass to another node when a member joins, leaves or renames itself.
- Only the operator's aliases and names pinned in certificates can be relied on. An operator's alias always wins, whatever a certificate, a member or the controller calls another node. (Two aliases that come out as the same DNS label are the operator's to tell apart: one gets a suffix.)
- An alias is not always the DNS name as written. It is lowercased, cut at the first dot, and other characters become `-`: `My NAS` gives `my-nas`, `web.corp` gives `web`. Reserved words such as `test`, `local` or `internal`, aliases that start with `_` or `xn--`, and ones without ASCII letters or digits give none. yipd then logs a warning once and the peer goes by its next name; `yipctl` commands still accept the alias.
- DNS answers may be cached for up to 60 seconds, so an old one can outlive a change by that long.
- A name a node gives itself is a convenience: any member can take it while it is free, and a member with an older certificate can take it from a node already using it. Nodes do not keep the current holder, because each would then decide by what it heard first and they would disagree about the name. Pin the name or set an alias if it must stay.
- A name's IPv4 can be missing (no address, or two members contest it), and for a member that is not a peer yet it can be routed to another peer by `allowed_ips`.
- Above 256 names the table can be about a second behind.
- With several shards, only shard 0's table is complete: the workers' have no names from gossip or from the mesh's certificates. `yipctl` asks shard 0.
- `alias` in `yipctl peers --json` is only ever the operator's; the controller's name for the peer is `controller_name`. Commands that take a peer (`peer rm`, `peer set-transport`, `ping`, `trace`, `crypto rekey`) accept the controller's name only if no other peer has it from the controller and the table gives that peer exactly that name. A full public key always means that key. `ping`, `trace` and `crypto` also take a key prefix, address, endpoint or peer number, before the controller's name; if that is also the listed name of another node, they answer that it is ambiguous and name both. An alias of the operator's is never ambiguous.

**Who sees the name.** The name a node gives itself travels only in gossip, inside encrypted sessions with mesh members. The record a node registers with a rendezvous server does not carry it, so neither the relay's operator nor anyone who looks the node up there learns the hostname. A name pinned in the certificate is part of the certificate, which registrations do contain: do not pin a name the relay must not see. Set `publish_hostname=false` to keep the hostname from mesh members too. A peer known only through the rendezvous server is `node-<hex>` until its gossip arrives.

#### Exit routes (full tunnel)

**To send all of a host's traffic through a peer, give the peer both default routes:** `allowed_ips = 0.0.0.0/0, ::/0`, or let the controller offer them with `control_allow_exit = true`. The peer must forward and NAT the traffic itself. `yipctl status` shows the result for each IP family:

```text
  Exit IPv4:  active; direct: 192.168.1.0/24
  Exit IPv6:  not used, traffic leaves directly: no peer routes this family
```

- **How it works:** the tunnel routes go into routing table 31081, and one rule (`pref 30000: not fwmark 0x790069 lookup 31081`) sends everything there except yipd's own packets, which carry that mark. The host's routes and default gateway are not changed, so a new network or gateway needs no repair. yipd needs `CAP_NET_ADMIN`, iproute2, and `nft` on hosts with strict reverse-path filtering.
- **What counts as an exit:** routes of all peers that together cover a `/7` of IPv4 or more, or a `/12` of IPv6. That includes halves (`0.0.0.0/1, 128.0.0.0/1`) and lists like "everything except one host". Routes inside private ranges and the mesh do not count.
- **One family alone** leaves the other direct. Status shows it as `not used`: list `::/0` too.
- **`active, NOT ALL TRAFFIC`** means that some public addresses go around the exit; status lists them.

**What stays outside the exit:**

- Networks the host is on, and routes you added, if they are private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (carrier NAT and overlay networks), `169.254.0.0/16`, `fc00::/7` and `fe80::/10`.
- LAN discovery: `224.0.0.0/24`, `239.255.0.0/16` and `255.255.255.255`.
- **Nothing the network supplies:** routes from DHCP, router advertisements or redirects do not take traffic out of the exit. Neither does a public prefix on the host's own network: list it in `exit_local` if you want it reached directly.
- **A server on a public subnet, or a LAN with public IPv6 addresses:** neighbours are reached through the exit at their public addresses, and directly at private, `fd..` and `fe80::` ones. The same goes for a DNS server with a public address on that network. To reach them directly, list the prefix: `exit_local = 203.0.113.0/24, 2001:db8:1::/64`. `yipctl status` and the log name each such prefix, and your own public routes that are ignored.
- yipd's own packets always go by the host's own routes, so the gateway and the peers need no exception. yipd marks them with `0x790069` whether there is an exit or not: check your own rules if they test marks.

**If yipd cannot read this host's routes or rules for a moment**, it changes nothing and tries again soon: an exit or a block that is in place stays. Status then says `LAST CHECK FAILED` for an exit, with the reason.

**When there is no exit.** yipd does not start one, and status says why, if another full tunnel is up, if a relay runs on this host, if the controller's or a relay's address is unknown or inside the mesh, or if yipd cannot mark its packets. Once up, only these end it: no peer routes the family any more, another full tunnel appears, or yipd stops. **Then traffic leaves by the host's own routes**, and status says `ENDED`.

**`require_exit = true` blocks public traffic instead.** The LAN and the mesh keep working. Its limits:

- **It does not block while yipd is stopped or restarting, nor at boot before yipd starts.** In that time public traffic leaves by the host's own routes. yipd says so when it starts.
- After a crash or `kill -9` the block stays until yipd starts again. If that start cannot look up a relay's name, yipd removes the block and tries the lookup once more. To remove it by hand: `ip rule del pref 30000; ip -6 rule del pref 30000`.
- Status says `REQUIRED BUT NOT BLOCKED` when yipd cannot block: no permission to mark packets, another yipd or program using table 31081, no known address for the controller or a relay yet, or routes or rules of this host that cannot be read when yipd starts.
- To block at those times too, use a firewall that yipd does not manage. yipd's own packets carry the mark `0x790069`.

**Other limits:**

- Replies to connections from the internet to this host go through the exit, and so does traffic this host forwards.
- Programs that bind to an interface, or that have their own policy rules before `pref 30000`, go around the exit.
- DNS servers on the LAN are reached directly, and yipd does not say so. Use one behind the exit if the names must not be seen.
- Traffic inside a VRF uses the VRF's table, not the exit.
- With busybox `ip`, an exit may be refused: install iproute2.
- yipd sets `net.ipv4.conf.all.src_valid_mark` to 1 for an exit and leaves it so, as `wg-quick` does. It only makes the reverse-path check look at packet marks.

**Routes the host already has.** For a prefix that the host has its own route for, yipd's stays out, and status says that the traffic goes outside the tunnel. A route that came from the host's network stays too, but yipd puts its own in front of it: one marked `proto dhcp`, `ra` or `redirect` in `ip route`, or an IPv6 one marked `proto kernel` that expires, unless it is a `/64`. An advertised `/64` is probably the LAN the host is on, so it counts as the host's own route. yipd follows changes to the host's routes, and looks every 30 seconds in any case. If a DHCP client replaces yipd's route, the client's wins until then. If the client does not mark its routes `proto dhcp`, the route counts as yours, and the traffic stays outside the tunnel until you remove it.

**Persistent TUN devices.** Normally the device and its routes go away with yipd, however it ends. On a device that you created yourself (`ip tuntap add`), the routes stay when yipd stops, and the traffic to them is dropped. After a restart, yipd treats them as yours: it uses them and never removes them, not even when a reload drops the prefix. An older version may also have left a default route there; status then shows it under `Routes:`. Delete it with `ip route del default dev yip0`.

**What may stop working when you upgrade:**

- **`allowed_ips = 0.0.0.0/0` alone** now routes all IPv4 traffic, and leaves IPv6 direct. If the peer should only *send* from any address, as a gateway for others does, remove the line and list its real subnets.
- **A prefix the host has its own route for:** older versions replaced that route. Now the host's route stays and yipd's is left out. Delete the host's route if the tunnel should carry the prefix.
- **A mesh address with a prefix shorter than `/8`**, such as `ipv4 = 172.16.0.1/4`: assigned as a `/32`, with a warning.
- **A default route that an older version replaced** does not come back by itself. Reconnect the network or reboot after the upgrade.

**The signed network map (#464).** `yip-ctrl` signs every frame of a node's sync stream (snapshots, deltas, presence updates and keepalives) with its network map key (Ed25519, domain `yip-ctrl netmap frame v1`). The signature covers the mesh id, the node id, the nonce of the request that opened the stream, the frame's position in it (`seq`), the revision it was built on (`base_rev`) and every field of the frame. A node with a pinned key acts on a frame only if the frame verifies, is the next one in its stream, and was built on the revision the node holds. Otherwise it logs `yipd: refusing the controller's network map: <reason>; keeping the current map`, drops the stream and reconnects with backoff. So a proxy, a path attacker or a certificate mis-issued for the control URL cannot hand a node a forged or replayed peer list. A node enrolled before #464 has no pin: it keeps syncing unverified, warning on every connection, until `control_public=` is set (or refuses the map, with `control_require_signed_map=true`, which becomes the default in 0.4.0). It never pins a key from the stream.

> [!IMPORTANT]
> **Cryptographic IPv6 `/128` Addressing & Dual-Stack `allowed_ips` Routing (IPv4 + IPv6 RPF)**:
> In `yip`, each peer's overlay IPv6 address in `fd00::/8` is **cryptographically derived** from its public key (`BLAKE3-120`). In static-peer configurations, `yipd` installs only your local `/128`, one `/128` host route per configured peer, and any explicitly configured IPv6 `allowed_ips` prefixes — it does **not** install a blanket `fd00::/8` route, so existing RFC 4193 ULA subnets are never hijacked. (The blanket `fd00::/8` route is only installed when dynamic mesh discovery via `cert`, `rendezvous`, or `roots` is enabled.)
>
> `[peer]` `allowed_ips` accepts any mix of IPv4 and IPv6 CIDRs (e.g., `allowed_ips = ["fdcd:edcb:d76f::/64", "fdcc:c99d:b6cf::/48", "10.99.0.2/32"]`; `allowed_ips_v4` and `allowed_ips_v6` are also supported):
> 1. **Static `[peer]` `allowed_ips`** (highest precedence, longest-prefix match, automatically installed as kernel routes on `device`), and
> 2. **Signed Certificate Claims** (IPv4 `TAG_NODE_IPV4` `/32` host route + `TAG_ADVERTISED_ROUTES_V4`, with deterministic lowest-`public_key` tie-breaking on overlaps).
>
> Controller routes (`yip-ctrl`) count as static routes, with one exception for IPv4: the longest static match for a destination wins, and only when that match is a controller route does a longer certificate route take precedence over it, so a controller prefix cannot take a mesh IPv4 from the member that owns it. An operator prefix that is the longest static match always wins. For example, with an operator `allowed_ips` of `10.99.0.0/16` for peer A, a controller route `10.99.0.0/24` for peer B, and member C's certificate `/32` for `10.99.0.9`: traffic to `10.99.0.9` goes to C (the controller `/24` is the longest static match, and C's `/32` is longer), traffic to `10.99.0.20` goes to B, and traffic to `10.99.1.5` goes to A. Without B's controller `/24`, traffic to `10.99.0.9` goes to A: the operator's `/16` is then the longest static match.
>
> A mesh IPv4 under a controller prefix (where a controller route is the longest static match) that the directory gives to another member goes only to that member's own route, not to the controller route's peer, even if that peer's certificate grants a longer prefix covering it, and even while the owner has no session with this node: the first packet to it makes this node admit and dial the owner (on any shard: a worker hands the packet to shard 0), and packets wait for that session or are dropped. The controller route's peer may not send from that address either. An address two certificates tie for (contested, no owner) goes to nobody. Only members that traffic is sent to are admitted this way. A worker shard applies a change to these owners shortly after shard 0 (when its queue delivers it), so for that moment a worker can still use the earlier routing. When the owner's certificate expires, its record leaves the directory and the address follows the controller route again.
>
> Whenever IPv4 or IPv6 routes are configured, `yipd` enforces strict **ingress Reverse Path Forwarding (RPF)** on decrypted inner source addresses (always allowing each peer's own cryptographic `/128`), dropping packets whose source IP does not belong to the authenticated sender peer. `yipctl status` displays `Mesh IPv4` when configured, and `yipctl peers` displays each peer's active IPv4 and IPv6 `allowed_ips`.

---

### DNS: Mesh Names and the Host's Resolver

`yipd` can answer DNS queries for the names of the mesh (`alpha.<network>.internal`) and forward all others. Both parts are off by default: the *stub*, a DNS server on the node, and pointing the *host* at it.

| Configuration Directive | Type | Default Value | Valid Range / Format | Operational Impact |
| :--- | :--- | :--- | :--- | :--- |
| `dns` | Boolean | `on` with a `dns_mode` other than `none`, else `off` | `on` / `off` | Run the stub. `dns=on` alone changes nothing on the host. `dns=off` together with a `dns_mode` or `--accept-dns` is refused. |
| `dns_mode` | String | `none` | `none`, `auto`, `systemd-resolved`, `resolvconf`, `resolv-conf` | What to point at the stub (table below). `--accept-dns` is the same as `dns_mode=auto`, unless the config names a mode, and also holds after a reload. |
| `dns_listen` | String (`ip:port`) | Port 53 of the node's mesh IPv6 address | Socket address | Where the stub answers. Only `systemd-resolved` can be told another port than 53. |
| `dns_allow_cidrs` | List (CIDR) | *Empty* | IPv4 and/or IPv6 CIDRs | Who else may ask the stub, such as containers. The host itself always may; other mesh nodes and the LAN may not. |
| `split_dns` | String (Repeatable) | *Empty* | `<domain>:<ip>[:port][,...]` | Send queries for this domain, and the names under it, to these servers. |
| `dns_suffix` | String | `internal` | DNS label, not `local` | The last part of mesh names. Described under [Node-Level IPv4 Mesh Directives](#node-level-ipv4-mesh-directives-node--top-level). |
| `control_accept_split_dns` | List | *Empty* | Domains, separated by commas | The domains for which, and for the names under which, the controller may choose the nameservers (`--accept-split-dns`). Its rules for all others are ignored and logged. A `split_dns` rule wins over the controller's for the same domain and for names under it. See [who is trusted with what](04-security-and-threat-model.md#dns-who-is-trusted-with-what). |

| `dns_mode` | What `yipd` changes | Under the shipped systemd unit |
| :--- | :--- | :--- |
| `systemd-resolved` | The DNS settings of its own interface, with `resolvectl`. Only mesh names and split-DNS domains go to the stub. The mesh domain is also a search domain, so short names such as `laptop` work, and while `yipd` runs `/etc/resolv.conf` lists it in its `search` line. | Works. If port 53 can't be bound (`yipd` runs without `CAP_NET_BIND_SERVICE`), the stub uses port 5354 unless `dns_listen` is set. |
| `resolvconf` | Registers with `openresolv` as the only server; the servers of the other interfaces become the stub's upstreams, and are read again every 10 s. Needs port 53. | Does not work: `/etc` is read-only. |
| `resolv-conf` | Replaces `/etc/resolv.conf`, keeping `search` and `options`; its nameservers become the stub's upstreams. If another program writes the file, its new servers are adopted. Needs port 53. | Does not work, as above. |
| `auto` | `systemd-resolved` if it is running, else `openresolv`, else nothing. Never replaces `/etc/resolv.conf`. | As for the backend. |

The unit is not loosened for the last two: a daemon that may write all of `/etc` is a poor trade for hosts that don't need it. On a host without `systemd-resolved` or `openresolv`, run the stub alone and point your resolver at it for the mesh domain. That takes `dns=on`, and `dns_listen=` if another program on the host should reach it at an address of your choice, such as `dns_listen=127.0.0.1:5354`. The OpenRC and runit services run as root without a sandbox, and all modes work there. On OpenWrt `/etc/resolv.conf` is a symlink, which `resolv-conf` refuses; use `dns=on` and a `server=/<domain>/<address>` rule in dnsmasq.

**What it refuses.** `yipd` leaves the host alone, and says why in its log, if `/etc/resolv.conf` is a symlink (another program writes the target), if there is no nameserver that the stub could forward to, if the stub isn't bound over UDP or, except for `systemd-resolved`, isn't on port 53, and if another `yipd` already manages this host's DNS. With `openresolv` also: if another entry is exclusive (`wg-quick` registers a VPN's that way), because only that VPN's servers are meant to be used, and if `resolvconf.conf` or an entry names a resolver on this host (`127.0.0.1` for a local dnsmasq), which could ask the stub in turn, or if `resolvconf.conf` sets `name_servers=`, which come before the stub (`name_servers_append=` is fine). A VPN that comes up later makes `yipd` withdraw within 10 s. What was refused is checked again every 30 s. An attempt that changed something and then failed is repeated after a minute, and then at growing intervals of up to 5 minutes. If `openresolv` did not put the stub first, that waits for an hour, or until `resolvconf.conf` changes. `yipctl reload` or a `SIGHUP` tries at once. The servers of private entries are not used as upstreams; name their domains in `split_dns`.

**How it is undone.** Before the first change `yipd` stores the original and a record of the change in `/var/lib/yip/dns`. A normal stop (`SIGTERM` or `SIGINT`) puts everything back. After a crash or power loss the next start of `yipd` does, before it reads its configuration, so also with DNS turned off. If a restore fails, the record stays and the next start tries again. A `resolv.conf` that someone has repaired or edited since is left as it is. If an edited one still names the stub as its only server, the original goes back and the edited file is kept as `/etc/resolv.conf.yipd-edited` (with a number if there is one already); if it names the stub beside others, the log gives the command that puts the original back. On OpenWrt `/var` doesn't outlast a reboot, and neither does `resolv.conf`.

If names don't resolve on a host where `yipd` crashed and won't start again:

```sh
head -n 1 /etc/resolv.conf                 # "# managed by yipd": still the stub's
sudo cp /var/lib/yip/dns/resolv.conf.orig /etc/resolv.conf
sudo resolvconf -f -d yip0.yip && sudo resolvconf -u    # openresolv; yip0: your device
sudo resolvectl revert yip0                             # systemd-resolved
```

`yipctl dns status` shows the active backend and the upstreams, and `yipctl dns lookup <name>` what a mesh name resolves to.

## 4. Configuration Validation & Hot-Reloading

### Configuration Validation & Safety Checks

`yipd` validates configuration grammar, key lengths, MTU boundaries, and semantic invariants immediately upon load via `Config::parse()`:

```sh
# Start daemon with configuration file (validates semantics before bringing up interfaces)
sudo yipd /etc/yip/yipd.conf
```

`yipd` executes the following fail-fast validations on startup before creating virtual interfaces or allocating worker threads:
1. **Hex character length tests**: Confirms all keys are exact-length hex (64 chars for 32-byte keys, 32 chars for 16-byte network IDs, 16 chars for 8-byte short IDs).
2. **MTU boundaries**: Verifies `mtu` falls within `576..=65535`.
3. **Bucket monotonic ordering**: Ensures `defense_buckets` contains strictly ascending values between 64 and 1420 bytes.
4. **Root signature verification**: In mesh mode, verifies that `roots` is cryptographically signed by an anchor present in `ca_public`.
5. **Port plausibility**: Warns if a listen address uses a fingerprinted VPN port (51820, 1194, 500, etc.). (The 8443 fallback is separate: it happens at bind time, only for an auto-selected port, see above.)

### Mutual Exclusivity & Conflict Matrix

The configuration loader enforces strict compile-time and run-time invariants:

```mermaid
flowchart TD
    A["transport = quic | tls"] -->|"FORBIDS"| B["obf_psk"]
    A -->|"FORBIDS"| C["traffic_defense"]
    D["traffic_defense = balanced | paranoid"] -->|"REQUIRES"| B
    E["rendezvous = tls:// | reality://"] -->|"REQUIRES"| B
    E -->|"FORCES"| F["driver = epoll"]
    G["Mesh Mode"] -->|"REQUIRES ALL 5"| H["ca_public + cert + roots + member_sign_private + network_id"]
```

- `transport=quic` or `transport=tls` **cannot** be combined with `obf_psk` or `traffic_defense` (double-wrapping is rejected).
- `traffic_defense` **requires** `obf_psk` (decoy traffic must be indistinguishable from ciphertext).
- `rendezvous=tls://` or `rendezvous=reality://` **requires** `obf_psk` (acts as the relay registration discriminator).
- Mesh mode requires **all five** mesh directives (`ca_public`, `cert`, `roots`, `member_sign_private`, `network_id`).

### Dynamic Reloading via SIGHUP

`yipd` re-reads its config file without dropping sessions on `SIGHUP`, or on `yipctl reload` (which needs a control socket: the packaged service files open one, a yipd run by hand only with `control_socket=`, `--control` or `--control-default`):

```sh
sudo systemctl reload yipd      # systemd (ExecReload sends SIGHUP)
sudo rc-service yipd reload     # OpenRC
sudo sv hup yipd                # runit
sudo kill -HUP "$(pidof yipd)"  # anything else
```

A `yipd` started from a terminal therefore keeps running when the terminal is closed; stop it with `SIGTERM` (`sudo pkill yipd`).

The reload runs on the daemon's next tick (within about 10 ms), and several signals in a row are one reload. Its result goes to the log (stderr, so the journal under systemd): `yipd: SIGHUP: configuration reloaded from …`, or `configuration partly reloaded from …; NOT applied (restart required): …` naming each changed key it could not apply, or `yipd: SIGHUP: reload failed, the running configuration is kept: …` with the error. A file with an unknown or refused key fails the reload, and nothing in it is applied. Daemon flags given on the command line (`--mtu`, `--shards`, …) still override the file after a reload. With shards, shard 0 logs the report; each worker shard logs `yipd: shard N: followed the reload from …`.

**Applied by a reload:**
- `[peer]` blocks: added, removed, and a changed `endpoint`, `alias` or per-peer `kem`.
- `allowed_ips` / `allowed_ips_v4` / `allowed_ips_v6`.
- A set `fec_preset` / `fec_redundancy`, the default `kem`, `learn_address` and `nat_port_prediction`.
- `device_name` (a changed name; a removed one keeps the running name until a restart), `network_name` and `dns_suffix`.
- `dns_mode`, `split_dns`, `dns_allow_cidrs` and `control_accept_split_dns`, while the DNS stub is running. Starting or stopping the stub, and `dns_listen`, need a restart.
- DAITA: `traffic_defense`, `daita_padding`, `defense_buckets`, `defense_cover_interval_ms`, `defense_cover_burst_max`, `defense_jitter_max_ms`, `cover_traffic_ms`. A defence the running daemon cannot run (an enabled one without `obf_psk` at start, or over `transport=quic|tls`) is not applied: the reload lists it as skipped, with the reason.

**Refused by a reload** (the reload fails; restart to change them): `local_private`, `local_public`, `local_pq_seed`, `device`, the `listen` port, `control_read` / `control_operate` / `control_admin`, and in a mesh the `cert=` path and `threshold_ca_server`.

**Reported as `restart required`** (the reload applies the rest and keeps the running value): `control_allow_exit`, `control_accept_routes`, `allow_plaintext_gossip`, `ca_public`, `roots`, `network_id`, the certificate's contents (an inline `cert=` replaced, new contents in its file, or a `cert=` added to a node without membership; a renewal yipd saved is not a change), a peer's `pq_public_key` or a removed per-peer `kem`, `member_sign_private`, `control_public`, `control_require_signed_map`, `control_allow_unsigned_map`, `control_insecure`, `control_ca`, `obf_psk`, `transport`, `tls_sni`, `shards` and `crypto_workers` as set (auto is not reported when the peer count changes what it picks), `shard_cpu_offset`, `pipeline`, `pipeline_workers`, `driver`, `xdp`, `xdp_ifname`, `xdp_mode`, `metrics_listen`, `control_socket`, `mtu`, a removed `fec_preset`, `rendezvous` (with `reality_sni` / `reality_public_key`), `rendezvous_secondary`, `ipv4` / `overlay_ip`, the `listen` address, `advertise`, `advertise_routes`, `device_kind`, a removed `device_name`, `publish_hostname` switched on, `dns` (starting or stopping the DNS stub) and `dns_listen`, `threshold_ca_server`, `control_url`, `control_endpoint` and `control_state`.

### Runtime Socket Management (`yipctl`)

For headless systems and orchestrators, `yipd` can serve an IPC server over a UNIX domain control socket. It does so only when the config sets one (for example `control_socket=/run/yipd/yip.sock`) or yipd runs as `yipd <conf> --control <path>` or `--control-default <path>`. yipd itself has no default; the packaged systemd, OpenRC, runit, NixOS and OpenWrt services and the container images pass `--control-default /run/yipd/yip.sock` (OpenWrt: `/var/run/yipd/yip.sock`, the same place, since `/run` links to it there). The companion CLI `yipctl` communicates with the running daemon:

```sh
# Query daemon status and uptime
yipctl status

# Output status in machine-readable JSON
yipctl status --json

# List active peers, endpoints, loss recovery, and RTT
yipctl peers

# Show this node's NAT type and the probes behind it (JSON: --json)
yipctl nat

# Dynamically add a new peer at runtime
yipctl peer add <PUBLIC_KEY_HEX> 203.0.113.25:443

# Dynamically remove a peer
yipctl peer rm <PUBLIC_KEY_HEX>

# Query node certificate status, remaining TTL, and threshold renewal threshold
yipctl cert status

# Trigger an immediate certificate renewal against the threshold CA coordinator
yipctl cert renew

# Launch the real-time terminal throughput dashboard
yipctl top

# Bit error rate test of the underlay path to a peer that set bert_allow=true
yipctl bert <PEER> --pattern prbs23 --rate 5000 --duration 20
```

#### Who may use the control socket

Each command needs one of three roles; a higher role includes the lower ones.

| Role | Commands | Held by default |
|------|----------|-----------------|
| `read` | status, peers, routes, topology, metrics, FEC/DAITA/split-tunnel/XDP status, config, telemetry | the `yip` group |
| `operate` | FEC, DAITA and split-tunnel settings, `ping`, `trace`, crypto counters | the `yip-operators` group |
| `admin` | add/remove peers, tickets, certificate renewal, rekey, `reload`, `xdp set` (`peer set-transport` is refused for everyone) | nobody |

Root and the user `yipd` runs as hold every role. Change who holds one in the
config (each replaces that role's default; empty or `none` grants it to nobody):

```
control_read    = group:yip
control_operate = group:yip-operators, user:alice
control_admin   = uid:1001
```

Entries are `user:NAME`, `group:NAME`, `uid:N` or `gid:N`, looked up when the
daemon starts through the system's user and group databases (on glibc that
includes LDAP or SSSD through NSS; the static musl release builds read
`/etc/passwd` and `/etc/group`, plus nscd if it runs, so without nscd use
`uid:`/`gid:` for directory accounts). A name that does not exist is skipped with a warning. Set each key
once: a second line for the same role is an error. `reload` does not change
the roles; reordering the entries or naming a group by its gid is not a
change. A command above the caller's role, and a connection
with no role at all, gets a `forbidden` error. Whatever the role, only root
and the daemon's user may name files for the daemon to open (`reload` with a
`path`, split-tunnel `apps` given as `cgroup:<path>`), since it opens them
with its own rights.

Who can open the socket at all is set by its file permissions: when the `yip`
group exists the socket is `0660` and owned by it, otherwise `0600`, and
anyone else gets `EACCES` from `connect()`. So give operators and admins the
`yip` group too, or open the socket wider with `YIP_CONTROL_SOCKET_MODE` (the
roles are still checked on every connection, from `SO_PEERCRED` with
supplementary groups from `SO_PEERGROUPS`). `YIP_CONTROL_SOCKET_GROUP` names
another group, which then also becomes the default `read` role; without the
group the socket is owner-only (`0600`) whatever the mode. Giving the socket to the group needs
`CAP_CHOWN`, which the shipped systemd unit and NixOS module grant; if it
fails, yipd says so and the socket is for root and its own user only.

The packages create both groups. Add a user with `usermod -aG yip <user>`
(and also `usermod -aG yip-operators <user>` to operate: an operator needs both groups, because only `yip` may open the socket); they must log in again.
On platforms other than Linux the credentials cannot be read and every
connection is refused.

#### The control protocol (for client authors)

One JSON object per line in each direction. A client opens with a `hello`
naming the versions it speaks, and the daemon answers with the newest one in
common:

```json
{"cmd":"hello","min_version":1,"max_version":1}
{"ok":true,"protocol_version":1,"supported":{"min_version":1,"max_version":1}}
```

With no version in common the answer is an error and the connection stays
open:

```json
{"ok":false,"error":"no common protocol version: ...","code":"unsupported_version","supported":{"min_version":1,"max_version":1}}
```

Every error carries a `code`: `unsupported_version`, `invalid_request`,
`unknown_command`, `field_not_allowed`, `forbidden`, `payload_too_large`,
`busy`, `shutting_down`, or `failed` (the command ran and did not succeed).
Treat a code you don't know as `failed`. `unsupported_version` also answers
a command that needs a newer version than the connection's, such as
`subscribe` before `hello`. A connection that never says `hello`
speaks version 0, the protocol from before versioning, kept for existing
clients.

From version 1, changes are additive: new commands, new optional request
fields, new response fields. Ignore fields you don't know. No request field
names a filesystem path or a command line: version 1 refuses `reload`'s
`path` (the daemon re-reads its own config) and split-tunnel `apps` that look
like executable paths (a `cgroup:<path>` app is allowed, for root and the
daemon's user). Version 0 still accepts `reload`'s `path`, with a warning in the
daemon's log; that goes away in a later release.

**Telemetry.** Instead of polling, a version-1 client can subscribe:

```json
{"cmd":"subscribe","interval_ms":1000,"peers":true}
{"ok":true,"message":"subscribed: a telemetry frame every 1000 ms"}
{"ok":true,"telemetry":{"seq":0,"snapshot":{"uptime_seconds":42,"traffic":{...},"fec":{...},...},"peers":[...]}}
```

The first frame comes at once, then one every `interval_ms` (100 ms to an
hour). `snapshot` holds the `get_metrics` counters: traffic and drops, FEC
recoveries and unrecoverable bursts, DAITA, crypto, and the peer counts; its
`peers.list` is always empty. `peers` lists each peer's state, RTT, traffic
and FEC recoveries. It comes in the first frame and then only when the daemon
has refreshed it, so keep the last list; `"peers":false` leaves it out.
`seq` counts frames from 0, so a gap shows a frame was missed. Replies to other commands arrive among the frames: a frame
is the message with a `telemetry` field. `{"cmd":"unsubscribe"}` stops the
stream; so does closing the connection. A client that stops reading is
disconnected once the socket's buffer is full and a write has waited 5 s.
Closing the sending side ends the connection too, so keep it open while
you listen (with `socat`, pass `-t` a long timeout or use `-u` in reverse).
Frames are built on the connections' threads from counters the daemon
already keeps and from the per-peer statistics it refreshes every 500 ms (1 ms
per peer on meshes over 500 peers), so subscribers add no work to the packet
path, and peer figures can be up to that old. Each refresh is serialized once
for every subscriber.

Connections are limited to 64 at once. Eight are kept for root and the
daemon's user and eight more for the operate and admin roles, and no other
user may hold more than 16, so read-only connections cannot lock out the
rest.

Why JSON lines and not a binary encoding: the control socket carries a few
small messages a second at most, so encoding cost doesn't matter. JSON keeps
the protocol debuggable with `socat`, lets clients in any language use their
stock JSON library, and lets fields be added without breaking anyone.

---

### Split-tunnel domain and app rules (#563)

Use `yipctl split set` on an L3 (TUN) node to change the running daemon's
policy. For example, to keep a backup service and the addresses returned
for `example.org` and its subdomains outside an [exit route](#exit-routes-full-tunnel),
first send queries for that domain to the [DNS stub](#dns-mesh-names-and-the-hosts-resolver).

```sh
yipctl dns status
yipctl split set --mode exclude --apps backup.service --domains example.org --enable
yipctl split status
yipctl split set --domains ''    # clear the domain list, keep the app rule
yipctl split set --disable
```

Supply comma-separated lists. Each list replaces its previous value.
An empty string clears a list and an omitted option leaves it unchanged.
Disabling removes the kernel policy but keeps the lists for the next
`--enable`. Restarting the daemon clears the rules.
An enabled `include` policy needs at least one rule. A failed update keeps
the previous configuration.

- **Apps and domains** route matching traffic from this host through the
  tunnel in `include` mode and through the host's non-tunnel routes in
  `exclude` mode. Either match is enough. `require_exit=true` forbids
  these exclusions. Disable them before enabling `require_exit` on reload.
- **CIDRs** filter packets already at the tunnel. `--cidrs` alone does
  not install routes. Excluded destinations are dropped and counted as
  `Blocked`. Exclusions cannot overlap the mesh. In `include` mode, the
  tunnel accepts listed destinations, learned addresses and known peers'
  mesh addresses. With an app rule it must also accept packets to other
  destinations because the tunnel cannot tell which app sent them.
  Existing routes into the tunnel still apply, including an exit route.

**Apps.** Supply up to 64 systemd units or cgroup v2 paths. For a unit
such as `backup.service`, `browser.scope` or `jobs.slice`, `yipd` asks
`systemctl show -p ControlGroup` for its cgroup. Process names and executable
paths are refused. Only root and the daemon's user can give a cgroup
directly, for example `cgroup:system.slice/backup.service`. The path is
relative to `/sys/fs/cgroup`. A leading slash, empty components, `.` and
`..` are refused. Backslashes in unit names and cgroup paths are unsupported.

`split set` reports apps waiting for a cgroup. `yipd` checks every 500 ms
for new or recreated cgroups. Until the rules refresh, sockets in a new
cgroup follow ordinary routing. DNS requests made on the app's behalf by
another service such as `systemd-resolved` follow that service's rules.

**Domains.** Enable the [DNS stub](#dns-mesh-names-and-the-hosts-resolver)
and send the relevant queries to it. `dns=on` starts the stub without
changing the host resolver. With `systemd-resolved`, configure `split_dns`
for the domain so its queries reach the stub. `--domains` selects traffic
to route using the answers. It does not select DNS servers.

Supply up to 64 suffixes of at least two labels each, without wildcards.
For a matching query the stub follows up to eight CNAMEs and routes the
resulting A and AAAA addresses before returning the answer. The rule then
applies to **all apps using each learned address**, even when they look
up a different name that shares the same IP. Queries that bypass the stub
(such as browser DoH), `/etc/hosts` entries and previously cached answers
teach it no addresses. The stub also ignores `ipv4hint` and `ipv6hint` in
HTTPS and SVCB records. Clients using only those hints can bypass a rule.

`yipd` keeps addresses for the shortest TTL in the chain, bounded to
30 seconds through one hour, plus two minutes of grace. It lowers longer
TTLs in the reply. For matching names, the stub returns `SERVFAIL` when
a reply exceeds 64 answer records or 32 distinct addresses, would push
the table over 4,096 addresses, or requires a route it cannot install.
It also refuses loopback, link-local and mesh addresses, peer endpoints,
relay and rendezvous servers, the threshold CA and upstream DNS servers.
Unrelated names are exempt from these split-routing limits. A background
worker removes expired routes and addresses that become reserved. If
removal fails, the matcher keeps the address until a retry succeeds. An
excluded address that still reaches the tunnel is dropped.

**Linux routing requirements.** App and domain rules need `nft`, iproute2
and permission to change network policy. App rules additionally require
cgroup v2 at `/sys/fs/cgroup`.
Only one daemon per network namespace can own these rules. It reserves
the nftables table `inet yip_split`, mark `0x05970000/0x0fff0000`, routing
table 5970 and rule priorities 5970 and 5971 for IPv4 and IPv6.

The first rule looks up marked packets in table 5970. In `include` mode
the default route uses the tunnel. In `exclude` mode `yipd` copies the
non-tunnel unicast routes from `main` every five seconds, skipping
multipath routes. When several routes share a prefix, source, TOS
and metric, it uses the first matching route in kernel order. Refreshes
change routes in place and leave unrelated routes intact. The second
rule returns `unreachable` if the lookup fails.
A postrouting guard drops marked packets
on the wrong interface. The daemon masquerades marked packets and sets
`net.ipv4.conf.all.src_valid_mark=1` for reverse-path checks, leaving it
set after shutdown. After an unclean stop, check for leftover rules and
tables before re-enabling the policy. `yipd` refuses to take over resources
already in use.

## 5. `yip-ca` Command-Line Reference

`yip-ca` manages both offline and online Certificate Authority operations:

### Offline CA Commands
```sh
# Generate single-signer CA Ed25519 keypair
yip-ca genkey

# Issue signed membership certificate
yip-ca sign-cert \
  --member <32-byte-hex> \
  --member-sign <32-byte-hex> \
  --network <16-byte-hex> \
  (--days <N> | --secs <N>) \
  [--node-ipv4 <ip/cidr> | --ipv4-pool <net/cidr> [--pool-state <file>]] \
  [--leased-at <unix-secs>] \
  [--device-name <label>] [--first-issued <unix-secs>] \
  [--ca-private <64-byte-hex>]

# A cert with an IPv4 address records when the address was leased: the
# cert's start, or --leased-at. Mesh peers give an address two valid certs
# claim to the later lease, so when re-issuing a cert for an address the
# node keeps, copy the old cert's lease time into --leased-at: otherwise the
# re-issue counts as a new lease. Use the lease time itself, not the old
# cert's not_before: a renewed cert starts later than its lease, and passing
# its start would make the re-issue outrank whoever holds the address now.

# Between members that want one device name, the cert first issued earliest
# wins. A new cert counts as first issued at its start; when re-issuing one,
# copy the old cert's first issue time into --first-issued, or the member can
# lose its name to another. If show-cert says `first_issued=none`, use the old
# cert's not_before instead. 0 and times after the new cert's start are
# refused, and sign-cert prints the date it took on stderr, or without the
# flag that the cert counts as newly issued.

# Print a certificate's fields, the lease time (`v4_leased_at=`; `none` for a
# cert from before lease times, which ranks below any lease) and the first
# issue time (`first_issued=`; `none` ranks below any) included
yip-ca show-cert --cert <path-to-cert>

# Sign bootstrap network root set
yip-ca sign-roots \
  --roots <path-to-roots.in> \
  --version <N> \
  [--ca-private <64-byte-hex>]
```

### Decentralized Threshold CA Commands (RFC 9591 FROST)
```sh
# Generate t-of-n Shamir key packages and group public key
yip-ca dealer-gen \
  --threshold <T> \
  --signers <N> \
  --out-dir <output-directory>

# Run online coordinator daemon (enrollment gateway + ROAST aggregation)
yip-ca serve \
  --role coordinator \
  --bind <IP:port> \
  --threshold <T> \
  --pubkey <path-to-pubkey_package.json> \
  [--admin-pubkey <32-byte-hex>] \
  [--max-ttl <secs>]

# Run isolated signer daemon (nonce vault + local policy engine)
yip-ca serve \
  --role signer \
  --coordinator <IP:port> \
  --key <path-to-signer_N.json> \
  --pubkey <path-to-pubkey_package.json> \
  [--admin-pubkey <32-byte-hex>] \
  [--max-ttl <secs>] \
  [--allow-unlocked-memory true]

# Issue a bootstrap token for one node's first certificate (admin key from stdin
# or --admin-private)
yip-ca issue-token \
  --network <16-byte-hex> \
  --node <32-byte-hex> \
  --node-sign <32-byte-hex> \
  [--node-ipv4 <ip/cidr>] \
  [--valid-secs <secs>] \
  [--admin-private <32-byte-hex>]

# Enroll a node over online RPC: first certificate with a token, or renew a
# still-valid certificate (same keys, network and tags)
yip-ca enroll \
  --server <IP:port> \
  --client-key <32-byte-hex> \
  --member <32-byte-hex> \
  --network <16-byte-hex> \
  (--token <hex> [--pq-key <hex>] [--days <N> | --secs <N>] | --renew <cert-path>) \
  [--out <output-cert-path>]
```

The coordinator and every signer check each request themselves: a first
certificate needs a bootstrap token signed by the `--admin-pubkey` key (none
configured: first enrolment is refused), and it carries only the token's
address and the node's own post-quantum key. A renewal presents a still-valid
certificate from this CA and keeps its tags. `--max-ttl` (default 30 days)
caps every certificate's lifetime. Advertised routes are only issued offline,
with `yip-ca sign-cert`.

A signer keeps its unspent FROST nonces in memory of their own, locked into
RAM (`mlock`), left out of core dumps (`MADV_DONTDUMP` on Linux,
`MADV_NOCORE` on FreeBSD and DragonFly, `MAP_CONCEAL` on OpenBSD) and zeroed
as each nonce is spent and when the signer stops on SIGTERM, SIGINT or a
closed coordinator connection. SIGKILL or a crash skips that last wipe; the
pages were never swapped or dumped, and the kernel frees them. It needs about
16 KiB of locked memory. If it cannot lock it, the signer refuses to start
and names `RLIMIT_MEMLOCK`: raise it (`LimitMEMLOCK=` in a systemd unit,
`ulimit -l` in a shell) or grant `CAP_IPC_LOCK`. `--allow-unlocked-memory
true` starts it anyway, with a warning that names the call that failed and
the OS error, and says its nonces may be swapped out or dumped. On a platform
with no way to keep pages out of a core dump (macOS, NetBSD) the flag is
required. This is not protection against a restored VM snapshot, which
restores the nonces with it.

---

## 6. Command-Line Reference

What each program prints for `--help`, taken from the programs by `scripts/generate-cli-reference.py` (CI checks that it matches). What the output means, and which commands refuse what, is in the [troubleshooting runbook](06-troubleshooting.md#3-cli-diagnostic-command-cheat-sheet). `yip-ca` is in [section 5](#5-yip-ca-command-line-reference). `yipctl cert` has no help text of its own: it takes `status` or `renew`.

<!-- AUTO-GENERATED by scripts/generate-cli-reference.py: do not edit by hand -->

<details>
<summary><code>yipd --help</code></summary>

```text
Usage: yipd <config-file> [OPTIONS]
       yipd --control <URL> --ticket <TICKET> [CONTROLLER OPTIONS]
       yipd <COMMAND> [OPTIONS]

Commands:
  status       Display daemon status and summary
  peers        List connected peers and statistics
  ticket       Generate or inspect network invitation tickets and QR codes
  crypto       Inspect active cryptographic session states or trigger rekeying
  metrics      Display runtime metrics and telemetry
  top          Real-time ANSI telemetry dashboard

Options:
  -c, --control <SOCKET>  UNIX domain control socket path
      --control-default <SOCKET> Control socket unless the config sets control_socket=; yipd runs without it if it cannot be opened
      --cert <PATH>       Node certificate file, overriding the config's cert= (renewals are saved there)
      --kem <ALGO>        Post-quantum KEM algorithm: mlkem768, mlkem1024, mlkem512 (default: mlkem768)
      --mtu <BYTES>       TUN device MTU (576-65535, default: 1400)
      --metrics-listen <ADDR> Prometheus/OTEL HTTP metrics listen address (e.g. 127.0.0.1:9184)
      --shards <N|auto>   Worker shards, 1 to 8 (default auto: 1)
      --crypto-workers <N|auto> Dedicated crypto workers (default: 0)
      --driver <DRIVER>   I/O engine driver: epoll, uring, xdp
      --xdp               Enable AF_XDP (XSK) zero-copy kernel bypass
      --xdp-ifname <DEV>  Underlay network interface for AF_XDP binding
      --xdp-mode <MODE>   XDP driver mode: auto, generic, native, offload
      --accept-dns        Resolve mesh names on this host: run the DNS stub and point
                          systemd-resolved or openresolv at it (dns_mode=auto)

Controller options (yipd --control <URL>; the first start enrols with the ticket,
later starts reuse the saved enrolment and need no ticket or controller):
      --ticket <TICKET>   yip-ctrl enrolment ticket (first start only)
      --state <PATH>      Where the enrolment is kept (default: /etc/yip/<device>.ctrl)
      --control-ca <PEM>  CA bundle to verify an https:// controller (default: system)
      --control-insecure  Allow plain http:// to a controller that is not loopback
      --ca-public <HEX>   Pin a yip-ca key (needed for a CA-backed mesh; repeatable)
      --control-public <HEX> Pin the controller's network map key (default: from enrolment)
      --control-allow-unsigned-map Enrol with a controller that does not sign its map
      --control-require-signed-map Refuse a map no pinned key verifies (default from 0.4.0)
      --endpoint <IP:PORT> Endpoint to advertise (default: as the controller sees it)
      --allow-exit        Accept default routes (an exit) from the controller
      --accept-routes <cidrs> Accept these controller routes outside the mesh pool
      --accept-split-dns <domains> Let the controller choose nameservers for these domains
      --device <NAME>, --listen <ADDR>, --name <NAME>
      --genkey [--kem <ALGO>] Generate fresh X25519 and ML-KEM keys (default: mlkem768)
      --addr <HEX-KEY>    Derive self-certifying mesh IPv6 address
      --node-id <HEX-KEY> Derive rendezvous node ID
  -V, --version           Print version
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl --help</code></summary>

```text
Usage: yipctl <COMMAND> [OPTIONS]

Commands:
  status    Display daemon status and summary
  peers     List connected peers and statistics
  rename    Rename this node's local device DNS label
  dns       Inspect DNS stub resolver status or query the NameTable
  mdns      Inspect the mDNS / DNS-SD reflector (not ready yet)
  config    Inspect active running daemon configuration
  reload    Reload daemon configuration dynamically from file
  crypto    Inspect active crypto session states or trigger rekeying
  xdp       Inspect eBPF XDP telemetry or change the attach mode
  metrics   Display runtime metrics and telemetry
  nat       Display this node's NAT type and the probes behind it
  routes    Display live mesh overlay routing table
  topology  Display mesh topology graph projection
  split     Inspect or configure split-tunnel rules
  top       Real-time ANSI telemetry dashboard
  ping      Probe round-trip latency to a peer
  bert      Bit error rate test of the underlay path to a peer
  trace     Show the hop to a peer and its measured round trip
  peer      Dynamically add or remove peers
  ticket    Generate or inspect network onboarding tickets and QR codes
  fec       Query or configure dynamic Reed-Solomon FEC
  daita     Query or configure dynamic DAITA traffic defense
  cert      Display certificate status or trigger manual renewal

Options:
  -c, --control <SOCKET>    yipd's control socket (default /run/yipd/yip.sock)
      --server-user <USER>  Also trust a socket this user serves (yipd's own user)
  -V, --version             Print version
  -h, --help                Print help
```

</details>

<details>
<summary><code>yipctl status --help</code></summary>

```text
Usage: yipctl status [OPTIONS]

Display status and summary telemetry of the local yipd daemon.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl peers --help</code></summary>

```text
Usage: yipctl peers [OPTIONS]

List peers and transport telemetry from the local yipd daemon.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl rename --help</code></summary>

```text
Usage: yipctl rename <LABEL> [OPTIONS]

Rename this node's local device DNS label (requires admin role).

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl dns --help</code></summary>

```text
Usage: yipctl dns <status|lookup <NAME>> [OPTIONS]

Inspect DNS stub resolver status or query the local NameTable.

Subcommands:
  status                  Show active OS DNS backend, bind address, and split-DNS rules
  lookup <NAME>           Look up a device label or FQDN in the daemon NameTable

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl mdns --help</code></summary>

```text
Usage: yipctl mdns <status> [OPTIONS]

Inspect the mDNS / DNS-SD mesh reflector. It is not ready yet and can't be switched on.

Subcommands:
  status                  Show mDNS allowlist, bound LAN interfaces, and reflected services

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl config --help</code></summary>

```text
Usage: yipctl config [get] [OPTIONS]

Inspect active running daemon configuration.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl reload --help</code></summary>

```text
Usage: yipctl reload [CONFIG_FILE] [OPTIONS]

Dynamically reload daemon configuration from disk without network downtime.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl crypto --help</code></summary>

```text
Usage: yipctl crypto <status|rekey> [ARGS] [OPTIONS]

Inspect active cryptographic session states or trigger on-demand rekeying.

Commands:
  status [PEER]  Display session epoch, handshake params, and replay floors
  rekey <PEER>   Trigger immediate on-demand session rekeying

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl xdp --help</code></summary>

```text
Usage: yipctl xdp <status|set> [OPTIONS]

Inspect eBPF XDP zero-copy telemetry or change the attach mode.

Commands:
  status                       Query XDP driver mode, ring drops, and telemetry
  set [--mode <M>] [M]         Set XDP attachment mode (auto, generic, native; offload is refused)

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
  -m, --mode <MODE>       XDP attachment mode (auto, generic, native; offload is refused)
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl metrics --help</code></summary>

```text
Usage: yipctl metrics [OPTIONS]

Display system, transport, crypto, and peer metrics.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl nat --help</code></summary>

```text
Usage: yipctl nat [OPTIONS]

Display this node's NAT type (RFC 4787 mapping and filtering), found by
probing the primary UDP relay, and every probe the classification rests on.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl routes --help</code></summary>

```text
Usage: yipctl routes [OPTIONS]

Display the live mesh overlay routing table and next-hop metrics.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl topology --help</code></summary>

```text
Usage: yipctl topology [OPTIONS]

Display the interactive mesh topology graph with nodes and link categories.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl split --help</code></summary>

```text
Usage: yipctl split <status|set> [OPTIONS]

Filter packets at the tunnel by CIDR. On Linux, route traffic by domain or app.

Commands:
  status                               Query split-tunnel policy & telemetry
  set [--enable|--disable] [--mode M]  Update the rules & subnets

Options:
  -c, --control <SOCKET>          Path to yipd UNIX control socket
      --enable                    Enable split-tunnel policy enforcement
      --disable                   Disable split-tunnel policy enforcement
  -m, --mode <MODE>               Policy mode (exclude, include)
      --cidrs <C1,C2,...>         Comma-separated subnets (e.g. 10.0.0.0/8)
      --domains <D1,D2,...>       Domain suffixes (requires yipd's DNS stub)
      --apps <A1,A2,...>          systemd units or cgroup:<path> (Linux)
      --json                      Output raw JSON
  -h, --help                      Print help
```

</details>

<details>
<summary><code>yipctl top --help</code></summary>

```text
Usage: yipctl top [OPTIONS]

Real-time terminal dashboard of daemon throughput, loss & FEC recovery.

Options:
  -c, --control <SOCKET>   Path to yipd UNIX control socket
  -i, --interval <MILLIS>  Refresh interval in milliseconds [default: 500]
  -h, --help               Print help
```

</details>

<details>
<summary><code>yipctl ping --help</code></summary>

```text
Usage: yipctl ping <PEER> [OPTIONS]

Send echo probes to a mesh peer over its encrypted session and time the replies.
Probes go one every 200 ms; a peer without a session is not probed.
Exit status: 0 if at least one reply came back; 1 if none did, or on any error.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
  -n, --count <COUNT>     Number of probes to transmit, 1 to 20 [default: 4]
  -W, --timeout <MILLIS>  Probe response timeout in milliseconds, up to 10000 [default: 2000]
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl bert --help</code></summary>

```text
Usage: yipctl bert <PEER> [OPTIONS]
       yipctl bert --stop [ID]

Bit error rate test of the underlay path to a peer: send it a PRBS test
stream outside the tunnel and print the errors it counted. The peer must
allow it (bert_allow=true) and may lower the rate and duration. The test
stream competes with other traffic on the path. Ctrl-C stops it at both ends;
if the client is gone (a dropped session, a kill), `--stop` stops it from
any client, on either node, or it ends by itself at its duration.

Options:
  -c, --control <SOCKET>    Path to yipd UNIX control socket
      --pattern <PATTERN>   prbs7, prbs15, prbs23 or prbs31 [default: prbs31]
      --rate <KBIT/S>       Test payload bit rate [default: 2000]
      --duration <SECS>     How long to send [default: 10]
      --size <BYTES>        UDP payload per packet, 64..=1452 [default: 1200]
      --transport <MODE>    udp0 (zero UDP checksum) or udplite [default: udp0]
      --stop [ID]           Stop test ID, or the one running, on this node
      --json                Output raw JSON
  -h, --help                Print help
```

</details>

<details>
<summary><code>yipctl trace --help</code></summary>

```text
Usage: yipctl trace <PEER> [OPTIONS]

Send one echo probe to a mesh peer and report the hop to it (direct or
through its relay) with the measured round trip. No session: not probed.
Exit status: 0 if the peer answered; 1 if it did not, or on any error.

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --json              Output raw JSON
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl peer --help</code></summary>

```text
Usage: yipctl peer <add|rm> [ARGS] [OPTIONS]

Dynamically manage mesh peers at runtime.

Commands:
  add <PUBLIC_KEY> [ENDPOINT] [TRANSPORT]  Add peer dynamically
  rm  <PUBLIC_KEY>                         Remove peer

Options:
  -c, --control <SOCKET>  Path to yipd UNIX control socket
      --alias <ALIAS>     Human-readable nickname/alias for peer
  -h, --help              Print help
```

</details>

<details>
<summary><code>yipctl ticket --help</code></summary>

```text
Usage: yipctl ticket <create|show> [ARGS] [OPTIONS]

Generate or inspect network onboarding tickets and terminal QR codes.

Commands:
  create [--name <NAME>] [--route-mode <MODE>] [--endpoint <EP>]  Generate new ticket (needs the admin role)
  show   <TICKET_OR_URI>                                          Display existing ticket

Options:
  -c, --control <SOCKET>    Path to yipd UNIX control socket
      --name <NAME>         Network human-readable name
  -m, --route-mode <MODE>   Label in the ticket (MeshOnly, ExitNode, SplitTunnel);
                            it changes no routes: an exit is allowed_ips = 0.0.0.0/0, ::/0
  -e, --endpoint <ADDR>     External endpoint (e.g. 203.0.113.1:51820)
      --no-qr               Omit rendering terminal QR code
      --json                Output raw JSON
  -h, --help                Print help
```

</details>

<details>
<summary><code>yipctl fec --help</code></summary>

```text
Usage: yipctl fec <status|set> [OPTIONS]

Inspect or dynamically tune Reed-Solomon Forward Error Correction (FEC).

Commands:
  status                               Query FEC recovery telemetry
  set [--preset P] [--redundancy PCT]  Set the preset & redundancy ratio

Options:
  -c, --control <SOCKET>    Path to yipd UNIX control socket
  -p, --preset <PRESET>     Preset (off, low, adaptive, hostile, custom)
                            off: no parity and no copies; lost packets are still resent
  -r, --redundancy <PCT>    Redundancy percentage (0..100)
      --json                Output raw JSON
  -h, --help                Print help
```

</details>

<details>
<summary><code>yipctl daita --help</code></summary>

```text
Usage: yipctl daita <status|set> [OPTIONS]

Inspect or dynamically tune DAITA traffic analysis defenses.

Commands:
  status                               Query padding & decoy burst telemetry
  set [--preset P] [--buckets B1,B2]   Update quantization & cover bursts

Options:
  -c, --control <SOCKET>          Path to yipd UNIX control socket
  -p, --preset <PRESET>           Preset (off, low, balanced, max, paranoid)
      --buckets <B1,B2,...>       Quantization buckets in bytes (e.g. 256,512,1024,1420)
      --cover-interval <MILLIS>   Decoy burst interval in ms (0 to disable)
      --burst <COUNT>             Decoy burst packet ceiling
      --jitter <MILLIS>           Maximum egress micro-jitter delay in ms
      --json                      Output raw JSON
  -h, --help                      Print help
```

</details>

<details>
<summary><code>yip-ctrl --help</code></summary>

```text
yip-ctrl — self-hosted yip coordination service

Usage:
  yip-ctrl serve --listen <ip:port> --db <sqlite-path> --admin-token-file <path> [--trusted-proxy <ip,...>]
      [--netmap-signing-key <path> (default <db>.netmap-key)] [--netmap-previous-key <path>] [--netmap-new-key]
      [--relay-signing-key <path> [--relay-dwell-secs 50] [--relay-hydrate-timeout-secs 60]
      [--relay-max-moves 50] [--relay-unhealthy-hold-secs 600]]
  yip-ctrl mesh create --db <sqlite-path> --name <name> [--ipv4-cidr 10.42.0.0/16] [--ipv6-cidr <cidr>] [--ca-addr <ip:port>] [--ca-public <hex64>] [--allow-all <true|false> (default true)]
  yip-ctrl ticket create --db <sqlite-path> --mesh <mesh_id> [--max-uses 1] [--ttl-secs 3600] [--bootstrap-token <hex>]
```

</details>

<!-- END AUTO-GENERATED -->

### `yip-ctrl`: per-node visibility (`--allow-all`)

`yip-ctrl mesh create` defaults to `--allow-all true`, so every enrolled node in the mesh sees every other node. Pass `--allow-all false` to start with a closed mesh and grant explicit peer visibility through the admin API:

```sh
# 1. Create a mesh with default-deny peer visibility
yip-ctrl mesh create --db /var/lib/yip-ctrl/ctrl.db --name prod --allow-all false

# 2. Set explicit visibility pairs (replaces the mesh's entire visibility list)
curl -X PUT -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"allow_all":false,"pairs":[["<node_a_id>","<node_b_id>"],["<node_b_id>","<node_a_id>"]]}' \
  http://127.0.0.1:8080/v1/admin/meshes/<mesh_id>/visibility
```

- `PUT /v1/admin/meshes/{mesh_id}/visibility` **replaces the entire visibility list** for the mesh (any existing pairs not included in `pairs` are removed).
- Each pair `["viewer", "target"]` is **directed** (`viewer` receives `target` in its netmap); list **both directions** (`[A, B]` and `[B, A]`) for two nodes to connect to each other.
- Visibility decides which peers `yip-ctrl` sends to a node. It is not a firewall: nodes that list each other in their own `[peer]` blocks still connect.
- `--allow-all` takes only `true` or `false`. Any other value is refused, and no mesh is created.

### `yip-rendezvous`: TLS, decoy and REALITY options

These need `--listen-tcp <addr>`. The options for signed networks are under [pulling roots from `yip-ctrl`](#yip-rendezvous-pulling-roots-from-yip-ctrl), and a full REALITY example is [Scenario C](#scenario-c-censorship-circumvention-transport-reality--utls--daita).

| Option | Default | Effect |
| :--- | :--- | :--- |
| `--tls-cert <path>`, `--tls-key <path>` | *None* | The TLS listener's certificate and key. Optional with `--reality-dest`, which forges a certificate per server name. |
| `--decoy <addr>` | *None* | Where connections that are not from a yip node are passed on to. `--reality-dest` replaces it when both are given. |
| `--reality-dest <host:port>` | *None* | The real site that unauthenticated connections are spliced to; turns REALITY on. |
| `--reality-private-key <hex64>` | *None* | The relay's REALITY key. Clients put the public half in `pbk=`. |
| `--reality-short-id <hex16>` | *None* (repeatable) | Accepted client ids (`sid=`). |
| `--reality-server-name <name>` | *None* (repeatable) | Accepted server names (`sni=`). |
| `--reality-cert-refresh-secs <secs>` | `3600` | How often the real site's certificate is fetched again. |
| `--reality-cert-max-stale-secs <secs>` | `21600` | How long the last one is still used when fetching fails. After that, connections for that name are only spliced to the real site. |
| `--reality-replay-max-bucket <n>` | `16384` | Size limit of the replay filter's buckets. |
| `--reality-max-inflight <n>` | `1024` | Connections handled at the same time. |

### Environment variables

Tuning knobs that have no config key. Unset is right for almost everyone.

| Variable | Read by | Effect |
| :--- | :--- | :--- |
| `YIP_USE_URING=1`, `YIP_URING_BUSYPOLL=1` | `yipd` | The io_uring driver, and busy polling in it (one shard only; `driver=uring` selects it in the config). |
| `YIP_URING_SQPOLL` (any value) | `yipd` | Lets a kernel thread submit the io_uring driver's requests. Falls back to a normal ring if the kernel refuses. |
| `YIP_MIN_BUSY_POLL_US`, `YIP_MAX_BUSY_POLL_US` | `yipd` | Range of the self-tuning busy poll of the sharded loop, in microseconds (default 10 and 200). |
| `YIP_BUSY_POLL_US` | `yipd` | A fixed busy poll instead of that range. |
| `YIP_EGRESS_POOL=1`, `YIP_EGRESS_POOL_SIZE` | `yipd` | Extra sending sockets per shard: see [Interface & Kernel Driver](#interface--kernel-driver-interface). |
| `YIP_CTRL_ADMIN_TOKEN` | `yip-ctrl` | The admin token (at least 16 characters), if neither `--admin-token-file` nor `--admin-token` is given. Prefer the file: other processes of the same user can read the environment. |

The AF_XDP variables are under [AF_XDP data path](#af_xdp-data-path-driverxdp), the handshake cookie ones under [Handshake cookies](#handshake-cookies-environment).

---

## 7. Troubleshooting Common Failures

### 1. `PermissionDenied` when binding port 443
- **Cause**: Unprivileged process attempting to bind a network port below 1024.
- **Remediation**: Grant `CAP_NET_BIND_SERVICE`. The packaged services have it; a unit of your own, or a binary run as another user, may not. When `listen` is absent or has no port, `yipd` already falls back to port 8443 with a warning; a port set explicitly (`listen=0.0.0.0:443`) never falls back:
  ```sh
  sudo setcap cap_net_bind_service+ep /usr/local/bin/yipd
  ```

### 2. `traffic_defense requires obf_psk`
- **Cause**: DAITA packet quantization or cover traffic was enabled without defining an obfuscation pre-shared key.
- **Remediation**: Add `obf_psk=<64-hex-chars>` to `/etc/yip/yipd.conf`.

### 3. `defense_buckets must be strictly ascending`
- **Cause**: Bucket sizes are out of order (e.g. `1024,512,1420`).
- **Remediation**: Sort the buckets in numerical order: `defense_buckets=512,1024,1420`.

### 4. `root set signature does not verify against any configured ca_public`
- **Cause**: The root set file (`roots=...`) was modified, corrupted, or signed with a CA key not present in `ca_public`.
- **Remediation**: Re-sign the root set using `yip-ca sign-roots` with the authoritative CA private key.

### 5. `transport=quic is mutually exclusive with obf_psk`
- **Cause**: Both a mimicry transport and raw datagram obfuscation were specified simultaneously.
- **Remediation**: Remove `obf_psk` when using `transport=quic` or `transport=tls`, or revert to `transport=raw`.

---

## Related Documentation

- [01-getting-started.md](01-getting-started.md): Comprehensive installation and first tunnel guide.
- [03-architecture.md](03-architecture.md): Internal datapath design, cryptographic state machines, and FEC mathematics.
- [06-troubleshooting.md](06-troubleshooting.md): Diagnostic runbook and what each `yipctl` command reports.
- [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md): Latency and loss recovery validation.
