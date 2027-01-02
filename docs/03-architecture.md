# yip Systems Architecture & Protocol Internals

This document is the authoritative technical reference for the internal systems architecture, cryptographic protocols, kernel-bypass datapath drivers, and wire framing of `yip` and `yipd`.

For deployment options and quick start tutorials, see [01-getting-started.md](01-getting-started.md).
For configuration directives and runtime flags, see [02-configuration.md](02-configuration.md).
For automated benchmarks, performance analysis, and tuning, see [05-benchmarking-and-performance.md](05-benchmarking-and-performance.md).

---

## Table of Contents

- [1. Architectural Philosophy & Dual-Path Design](#1-architectural-philosophy--dual-path-design)
  - [Core Design Principles](#core-design-principles)
  - [Decomposition: Control Plane vs. Data Plane](#decomposition-control-plane-vs-data-plane)
  - [System Architecture Diagram](#system-architecture-diagram)
  - [Repository Crate Topology](#repository-crate-topology)
- [2. Out-of-Band Cryptographic Control Plane](#2-out-of-band-cryptographic-control-plane)
  - [Node Identity Foundation](#node-identity-foundation)
  - [PQNoise-IKpsk2 Handshake with Hybrid ML-KEM-768 / 1024 / 512](#pqnoise-ikpsk2-handshake-with-hybrid-ml-kem-768--1024--512)
  - [Handshake Wire Message Breakdown](#handshake-wire-message-breakdown)
  - [120-Second Epoch Ratchet & Rekey Overlap Window](#120-second-epoch-ratchet--rekey-overlap-window)
  - [Topology Orchestration & Blind Relay Signaling](#topology-orchestration--blind-relay-signaling)
  - [Relay Assignment, Moves & Roots Trust (`yip-ctrl`)](#relay-assignment-moves--roots-trust-yip-ctrl)
- [3. Cryptographic Self-Certifying IPv6 Addressing](#3-cryptographic-self-certifying-ipv6-addressing)
  - [Overlay Addressing in `fd00::/8` (RFC 4193 ULA)](#overlay-addressing-in-fd008-rfc-4193-ula)
  - [Derivation Algorithm & Byte-Level Layout](#derivation-algorithm--byte-level-layout)
  - [Mathematical Guarantees: Anti-Spoofing & Anti-Squatting](#mathematical-guarantees-anti-spoofing--anti-squatting)
  - [Consistent Shard Affinity via Identity Hash](#consistent-shard-affinity-via-identity-hash)
- [4. Lock-Free Data Plane & Multi-Core Sharding](#4-lock-free-data-plane--multi-core-sharding)
  - [Multi-Queue TUN/TAP Device Subsystem](#multi-queue-tuntap-device-subsystem)
  - [Single-Producer Single-Consumer (SPSC) Ring Buffers](#single-producer-single-consumer-spsc-ring-buffers)
  - [Cache-Line Padding & False-Sharing Prevention](#cache-line-padding--false-sharing-prevention)
  - [Symmetric Flow Hashing & Strict FIFO Ordering](#symmetric-flow-hashing--strict-fifo-ordering)
  - [NUMA Awareness & CPU Core Pinning](#numa-awareness--cpu-core-pinning)
  - [Parallel Cryptographic Worker Pool Subsystem](#parallel-cryptographic-worker-pool-subsystem)
- [5. Universal Data Plane Driver Engines: Standard Sockets, io_uring, and AF_XDP](#5-universal-data-plane-driver-engines-standard-sockets-io_uring-and-af_xdp)
  - [Driver Engine Capabilities & Performance Matrix](#driver-engine-capabilities--performance-matrix)
  - [Engine 1: Standard Vectorized Socket Engine (`sendmmsg` / `recvmmsg` + GSO)](#engine-1-standard-vectorized-socket-engine-sendmmsg--recvmmsg--gso)
  - [Engine 2: `io_uring` Asynchronous Engine](#engine-2-io_uring-asynchronous-engine)
  - [Engine 3: AF_XDP (XSK) Zero-Copy Engine](#engine-3-af_xdp-xsk-zero-copy-engine)
    - [eBPF XDP Packet Steering (`XDP_REDIRECT`)](#ebpf-xdp-packet-steering-xdp_redirect)
    - [Shared Memory UMEM Pool Architecture](#shared-memory-umem-pool-architecture)
    - [The Four Descriptor Rings](#the-four-descriptor-rings)
    - [Ring Mechanics & Zero-Copy Descriptors](#ring-mechanics--zero-copy-descriptors)
- [6. Wire Protocol Framing & Anti-DPI Defense](#6-wire-protocol-framing--anti-dpi-defense)
  - [Wire Protocol Framing Diagram](#wire-protocol-framing-diagram)
  - [Frame Layout & Header Fields](#frame-layout--header-fields)
  - [Keyed Header Protection (SipHash-CTR Keystream Mask)](#keyed-header-protection-siphash-ctr-keystream-mask)
  - [SipHash-1-3 64-Bit Coverage Authentication Tag](#siphash-1-3-64-bit-coverage-authentication-tag)
  - [Zero Magic Bytes & Uniform Entropy Guarantees](#zero-magic-bytes--uniform-entropy-guarantees)
- [7. End-to-End Packet Processing Lifecycles](#7-end-to-end-packet-processing-lifecycles)
  - [Egress Datapath Pipeline](#egress-datapath-pipeline)
  - [Ingress Datapath Pipeline](#ingress-datapath-pipeline)
  - [Systematic Cauchy RS-FEC Erasure Coding](#systematic-cauchy-rs-fec-erasure-coding)
  - [Sliding repairs with RLC and RLNC](#sliding-repairs-with-rlc-and-rlnc)
  - [Thin Reactive ARQ Backstop](#thin-reactive-arq-backstop)
- [8. Security & Threat Model](#8-security--threat-model)
  - [Post-Quantum Security Margin](#post-quantum-security-margin)
  - [Sliding Bitmap Replay Protection](#sliding-bitmap-replay-protection)
  - [Side-Channel Mitigation & Memory Zeroization](#side-channel-mitigation--memory-zeroization)
  - [Blind Packet Injection & DoS Defense](#blind-packet-injection--dos-defense)
- [9. Decentralized Threshold PKI & FROST Consensus Quorum](#9-decentralized-threshold-pki--frost-consensus-quorum)
  - [Dual PKI Topology & Wire Compatibility Invariant](#dual-pki-topology--wire-compatibility-invariant)
  - [RFC 9591 FROST(Ed25519, SHA-512) Ciphersuite](#rfc-9591-frosted25519-sha-512-ciphersuite)
  - [Single-Round (1-RTT) Preprocessed Nonce Pools](#single-round-1-rtt-preprocessed-nonce-pools)
  - [ROAST Asynchronous Coordinator State Machine](#roast-asynchronous-coordinator-state-machine)
  - [Single-Use Ephemeral Nonce Vault](#single-use-ephemeral-nonce-vault)
  - [Proactive Polynomial Refresh & Lost-Share Repair](#proactive-polynomial-refresh--lost-share-repair)
  - [Zero-Touch Background Renewal in yipd (70% TTL)](#zero-touch-background-renewal-in-yipd-70-ttl)

---

## 1. Architectural Philosophy & Dual-Path Design

### Core Design Principles

`yip` is engineered from first principles as an ultra-low latency, high-throughput, quantum-resistant overlay network daemon. The design is governed by three foundational axioms:

1. **Latency Over Raw Bandwidth**: Traditional tunnels accept scheduling delays and ring buffer bloat to maximize bulk TCP throughput. `yip` treats jitter and packet delivery delay as its primary metrics. Sealing a 1300-byte packet takes about 634 ns (`crates/yip-bench/RESULTS.md`, "Fast AEAD"); kernel context switching, lock contention, and socket queue latency are the true bottlenecks.
2. **Zero Allocation on the Fast Path**: Once initialized, the data plane executes without dynamic heap allocations (`malloc`/`free`) during packet forwarding. Memory buffers, descriptor rings, and network envelopes are pre-allocated at startup and recycled deterministically.
3. **Strict Separation of Concerns**: Control signaling and state negotiations are decoupled from packet switching. Control events execute asynchronously out-of-band, ensuring that rekey handshakes, discovery pings, or NAT updates cannot stall high-rate data packet flows.

### Decomposition: Control Plane vs. Data Plane

`yip` establishes an uncompromised structural separation between its control plane and its data plane:

```
+-----------------------------------------------------------------------------------+
|                           CONTROL PLANE (Out-of-Band)                            |
|                                                                                   |
|  - Ed25519 Node Identity & Root CA Tokens        - Out-of-Band Rendezvous/Relay   |
|  - PQNoise-IKpsk2 + ML-KEM-768 Handshakes        - Dynamic Peer Lifecycle Events  |
|  - 120s Ephemeral Rekey Ratchet Scheduling       - Asynchronous State Replication |
+-----------------------------------------------------------------------------------+
                                  |
               Key Material &     |     Session Epochs &
               Peer Endpoints     v     Routing Directives
+-----------------------------------------------------------------------------------+
|                             DATA PLANE (Fast Path)                                |
|                                                                                   |
|  - Zero-Lock Core Sharding (SPSC Rings)          - Symmetric 5-Tuple Flow Pinning |
|  - Hardware-Accelerated AEAD (ChaCha20)          - Systematic Cauchy RS-FEC       |
|  - Keyed Header Protection & SipHash-1-3         - Kernel Bypass (AF_XDP/io_uring)|
+-----------------------------------------------------------------------------------+
```

- **Control Plane**: Handles mutual node authentication, post-quantum key encapsulation, session key ratcheting, rendezvous signaling via [`crates/yip-rendezvous`](../crates/yip-rendezvous), and certificate admission via [`bin/yip-ca`](../bin/yip-ca). It runs asynchronously and never touches the packet forwarding fast path.
- **Data Plane**: Implemented across [`crates/yip-transport`](../crates/yip-transport), [`crates/yip-wire`](../crates/yip-wire), [`crates/yip-device`](../crates/yip-device), and [`crates/yip-io`](../crates/yip-io). It operates lock-free across worker shards, pinned to dedicated CPU cores, routing datagrams directly between the TUN/TAP interface and network interfaces.

### System Architecture Diagram

The dual-path architecture and the multi-stage data plane pipeline are visualized below:

![yip Dual-Path Architecture](../assets/architecture.svg)

### Repository Crate Topology

The `yip` codebase is organized into modular Rust crates with strict interface boundaries:

| Crate | Responsibility | Unsafe Code |
| :--- | :--- | :--- |
| [`crates/yip-mesh`](../crates/yip-mesh) | Primary unified SDK facade crate exposing modular feature flags (`crypto`, `wire`, `transport`, `membership`, `device`, `io`, etc.). | `#![forbid(unsafe_code)]` |
| [`crates/yip-crypto`](../crates/yip-crypto) | Native zero-alloc PQNoise-IKpsk2 state machine, ML-KEM-768/1024/512 post-quantum KDF, BLAKE3 ratchets, ChaCha20-Poly1305 AEAD, sliding replay window. | `#![forbid(unsafe_code)]` |
| [`crates/yip-wire`](../crates/yip-wire) | Frame serialization, SipHash-1-3 coverage authentication, keyed header obfuscation. | `#![forbid(unsafe_code)]` |
| [`crates/yip-transport`](../crates/yip-transport) | Flow classification, GF(256) Cauchy Reed-Solomon FEC, optional sliding-window RLC and RLNC, thin ARQ, PLPMTU discovery. | `#![deny(unsafe_code)]`; `unsafe` only in `rs_simd` (SIMD GF(256) kernels and their dispatch) |
| [`crates/yip-membership`](../crates/yip-membership) | Cryptographic identity certificates, RootSets, epidemic anti-entropy gossip, and TAI64N replay freshness. | `#![forbid(unsafe_code)]` |
| [`crates/yip-device`](../crates/yip-device) | Multi-queue Linux TUN/TAP device provisioning, ioctl allocation, MTU negotiation. | Encapsulated |
| [`crates/yip-io`](../crates/yip-io) | Vectorized `recvmmsg`/`sendmmsg`, GSO batching, `io_uring` driver, opt-in AF_XDP driver, lock-free SPSC rings. | Contains `unsafe` (syscalls, rings); not externally audited |
| [`crates/yip-rendezvous`](../crates/yip-rendezvous) | Rendezvous and relay control protocol: node-id derivation, wire `Message` codec, server state machine, NAT classification probes (`Reflect`/`Reflected`) and signed NAT observations (`NatObs`). | `#![forbid(unsafe_code)]` |
| [`crates/yip-dns`](../crates/yip-dns) | Zero-I/O DNS wire codec and split-DNS query router. | `#![forbid(unsafe_code)]` |
| [`crates/yip-obf`](../crates/yip-obf) | Obfuscation envelope (SipHash-CTR masking), DAITA length quantization, and stochastic cover bursts. | `#![forbid(unsafe_code)]` |
| [`crates/yip-utls`](../crates/yip-utls) | TLS 1.3 Chrome ClientHello mimicry, ML-KEM-768 hybrid KEX, and REALITY active-probe camouflage. | `#![forbid(unsafe_code)]` |
| [`bin/yipd`](../bin/yipd) | Core routing daemon, CLI management, configuration parsing, multi-core worker thread sharding. | Application |
| [`bin/yip-ca`](../bin/yip-ca) | Threshold (RFC 9591 FROST) & offline root CA daemon, ROAST consensus engine, and client enrollment CLI. | Application |
| [`bin/yip-ctrl`](../bin/yip-ctrl) | Self-hosted coordination service: single-writer SQLite WAL store, in-memory presence, dual-stack IPAM, and resumable per-node NDJSON delta sync. | `#![forbid(unsafe_code)]` |
| [`bin/yip-rendezvous`](../bin/yip-rendezvous) | Blind relay rendezvous daemon, authenticated relay Trojan front, and REALITY TCP splicing proxy. | Application |

> **Kani proofs.** [`crates/yip-transport/src/rs_simd_kani.rs`](../crates/yip-transport/src/rs_simd_kani.rs) holds Kani harnesses (`#[cfg(kani)]`) checking `gf256::mul` against a shift-and-xor multiply, every byte the SIMD kernels load from the compile-time nibble and GFNI tables, scalar models of the GFNI and nibble-shuffle instructions, and the scalar fallback row; they do not check the SIMD intrinsics themselves, which Kani cannot run. [`.github/workflows/kani.yml`](../.github/workflows/kani.yml) runs them on pull requests that touch those files, on matching pushes to `main`, and weekly. The exhaustive unit tests in the same file run under `cargo test`.

---

## 2. Out-of-Band Cryptographic Control Plane

### Node Identity Foundation

Every node participating in a `yip` mesh network possesses a static identity keypair, and up to two more keys:
- **Identity (`local_private`, `local_public`)**: A static X25519 key pair. The public key is the node's identity: the Noise handshake authenticates it, and the node's IPv6 address and rendezvous id are hashes of it.
- **Post-Quantum Key (`local_pq_seed`)**: A 64-byte seed for the node's static ML-KEM key pair. Peers get the public half from `pq_public_key` or from the node's certificate.
- **Record Signing (`member_sign_private`)**: In a mesh with certificates, a separate Ed25519 key that signs the node's own membership records. The certificate binds its public half to the X25519 key.
- **Representation**: Keys are written in hex in configuration files (64 characters for a 32-byte key).

Nodes prove authorization via signed certificates issued by a private root CA (`yip-ca`). Certificates bind node identity keys, mesh roles, and validity epochs without requiring centralized phone-home databases.

### PQNoise-IKpsk2 Handshake with Hybrid ML-KEM-768 / 1024 / 512

`yip` implements a post-quantum hybrid cryptographic handshake (`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3`, also supporting `MLKEM1024` and `MLKEM512`). It builds on the Noise Protocol Framework pattern **Noise-IKpsk2** (Initiator knows Responder static key beforehand, one round-trip mutual authentication, with pre-shared key slot 2) augmented with NIST FIPS 203 **ML-KEM** and native BLAKE3 keyed XOF ratchets:

```text
Initiator (Host A)                                      Responder (Host B)
--------------------------------------------------------------------------
Generate ephemeral e_A (X25519)
Encapsulate against Responder static ML-KEM ek_B:
  (ct, ss_pq) = pq_encaps(ek_B)
Noise Step: e, es, s, ss, skem
Ratchet: MixKey(ss_pq) -> k_3
                      Message 1: Init (1,214+ B, ends in mac1)
                      ---------------------------->
                                                       Parse e_A, decrypt s_A
                                                       Decapsulate: ss_pq = pq_decaps(dk_B, ct)
                                                       Ratchet: MixKey(ss_pq) -> k_3
                                                       Verify payload MAC under k_3
                                                       Generate ephemeral e_B (X25519)
                                                       Noise Step: e, ee, se
                                                       Encrypt response payload
                      Message 2: Response (Flight 2: 49+ B)
                      <----------------------------
Parse e_B, decrypt payload
Noise Step: e, ee, se
Split: (CipherState_Tx, CipherState_Rx)
```

#### Post-Quantum Zero-Round-Trip Design

To achieve post-quantum confidentiality without requiring multi-round key exchange or out-of-band pre-handshakes, the Initiator encapsulates against the Responder's known static ML-KEM encapsulation key (`ek_B`) directly in Message 1 (`skem` token). The resulting ML-KEM ciphertext `ct` is transmitted inside Message 1 immediately following the encrypted static key:
- **Zero Round-Trip Penalty**: Classical forward secrecy and post-quantum confidentiality in a single RTT ($1.0 \times \text{RTT}$). The ML-KEM key is long-lived, so there is no post-quantum forward secrecy ([guarantee 2](04-security-and-threat-model.md#7-formal-threat-model--security-boundaries)).
- **FIPS 203 §7.2 Compliance**: The responder's encapsulation key is modulus-checked ($c_i < 3329$) before encapsulation; a tampered ciphertext gets ML-KEM's implicit rejection (IND-CCA2).
- **Configurable Parameter Sets**: Defaults to `mlkem768` (NIST Category 3, 128-bit quantum security margin), with full support for `mlkem1024` (NIST Category 5) and `mlkem512` (NIST Category 1).

### Handshake Wire Message Breakdown

A flight over 1,400 bytes (or the transport's limit) is split into `HandshakeFrag` packets; with `obf_psk`, handshakes are padded up to `OBF_MTU_BUDGET = 1420` bytes where they fit. A membership certificate adds its own, varying length:

#### Message 1 (Initiator $\to$ Responder): 1,214 Bytes for ML-KEM-768, plus the Certificate

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Packet Type (1 B)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                 Noise Ephemeral Public Key e_A (32 B)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Encrypted Static Public Key s_A + Poly1305 Tag (48 B)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   ML-KEM Ciphertext                           +
|        ct (1,088 B for ML-KEM-768 / 1,568 B for ML-KEM-1024)   |
|                   (768 B for ML-KEM-512)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Encrypted Payload: Form (1 B) + TAI64N (12 B) + Cert (if any)|
|                       + Poly1305 Tag (16 B)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            mac1 (16 B, keyed from the responder's key)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

*Without a certificate* (handshake v2, #566):
- `mlkem768` (Default): 1 + 32 + 48 + 1,088 + 13 + 16 + 16 = 1,214 Bytes
- `mlkem1024`: 1 + 32 + 48 + 1,568 + 13 + 16 + 16 = 1,694 Bytes
- `mlkem512`: 1 + 32 + 48 + 768 + 13 + 16 + 16 = 894 Bytes

A retry with a cookie (`HandshakeInitCookie`) carries the 24-byte cookie twice, in the clear after the type byte and inside the payload: 48 bytes more.

#### Message 2 (Responder $\to$ Initiator): 49 Bytes, plus Certificate and Seen Address When Membership Is On

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Packet Type (1 B)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                 Noise Ephemeral Public Key e_B (32 B)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Encrypted Payload (Responder Cert) + Poly1305 (16+ B)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

*Base Framing*: 1 + 32 + 16 = 49 Bytes (all KEM parameter sets)

### 120-Second Epoch Ratchet & Rekey Overlap Window

To guarantee forward secrecy and protect against key compromise over long-lived sessions, every data and control key a session uses, idle or not, is replaced within about 120 s of its last use (15 s grace for reordered packets), when both peers run this version. With an older peer, including the Android `yip_core` engine, keys last until the next full handshake, up to about 10 minutes while idle. This is forward secrecy only; the threat model lists what it does not cover. A full post-quantum handshake also runs within 120 s of data, or every 10 minutes while idle, which is what recovers a session after a key compromise (see [the threat model](04-security-and-threat-model.md#continuous-forward-secrecy--cadence)).

If both ends switched keys at the same instant, packets still in flight under the old key would fail to open. `yip` keeps the old epoch open for receiving for **15 s** after a switch (`PREVIOUS_EPOCH_GRACE_MS` in [`bin/yipd/src/epoch.rs`](../bin/yipd/src/epoch.rs)):

```
             epoch N carries data ... rekey handshake completes (age 96-120 s)
             |                                  |
Epoch N:     [========= TX + RX ================][ RX only, 15 s ][retired]
Epoch N+1:                                      [========= TX + RX ==========>
```

1. Once an epoch that has carried data is 96–120 s old (`REKEY_INTERVAL_MS = 120_000`, shortened per session by `rekey_interval_for`), a background Noise handshake derives epoch $N+1$. So does data that has gone out for 15 s with nothing of the peer's coming back: the peer may have restarted and lost the session.
2. The initiator switches outbound to $N+1$ when the handshake completes; the responder when the first datagram under $N+1$ opens.
3. For the next 15 s, epoch $N$ stays receive-only, so late or reordered datagrams under it still open.
4. Then epoch $N$ is dropped and its keys are zeroized ([`zeroize::ZeroizeOnDrop`](https://docs.rs/zeroize)).

### Topology Orchestration & Blind Relay Signaling

When peers cannot achieve direct point-to-point UDP connectivity due to asymmetric or carrier-grade NATs (CGNAT), the control plane handles path migration automatically:
- **NAT classification & port prediction**: yipd probes its primary UDP relay (and the relay's second port and address, `--nat-alt-port`/`--nat-alt-ip`) to classify its NAT's RFC 4787 mapping and filtering (`yipctl nat`). A node whose NAT has an endpoint-dependent mapping sends the public addresses its new mappings got (at most 8) to its relays as a separate signed message (`NatObs`), not as part of its registration record; the relay passes it, with the member's certificate, to the members that look that node up and to the node they look up. When the mappings move by the same small step (at most 64 ports), a cone peer that filters by port opens its own NAT toward up to 16 predicted ports, at most 20 datagrams a second. A node that another member looked up opens its NAT toward it with one junk datagram and answers its handshake rather than starting its own for up to 1.5 s (once per peer in 10 s; the punch window starts after the wait), so its first connection starts up to 1.5 s later when that handshake never comes. A node that gave up on a peer for the relay before the peer came online tries a direct path again when the peer looks it up (once per peer in 10 s), and a relayed session stays up until a direct session the peer started works (the peer sends on it directly); a session already on the relay is not retried. Two symmetric NATs go to the relay at once. See [NAT classification](02-configuration.md#nat-classification-and-port-prediction).
- **Reflexive Address Learning**: In the handshake response a peer reports the source address it saw (#527); a node publishes that address once two distinct authenticated peers agree on it ([`bin/yipd/src/reflexive.rs`](../bin/yipd/src/reflexive.rs)).
- **Blind Relaying**: If direct hole punching fails, traffic falls back to an authenticated, end-to-end encrypted relay server ([`crates/yip-rendezvous`](../crates/yip-rendezvous)). Relays forward opaque encrypted datagrams without possessing decryption keys.
- **Dynamic Roaming**: When a mobile peer switches network paths (e.g., Wi-Fi to cellular), an authenticated packet from the new address (IP and port) only makes it a candidate: yipd sends a sealed challenge there and moves the peer's traffic once the answer comes back from that same address, without renegotiating the Noise session (#576, [`bin/yipd/src/peer_manager/roam.rs`](../bin/yipd/src/peer_manager/roam.rs)).

### Relay Assignment, Moves & Roots Trust (`yip-ctrl`)

One relay cannot hold every network, so a network is served by **one or two UDP relays**, and `yipd` registers with both. Three pieces fit together (operator reference: [Relay Sharding with `yip-ctrl`](02-configuration.md#relay-sharding-with-yip-ctrl-two-relays-per-network)).

- **Assignment lives in `yip-ctrl`, never in `yipd`.** The controller scores its relay pool with weighted rendezvous (HRW) hashing, takes the best relay as primary and the best one in a different region and ASN as secondary, and stores the pair, so adding a relay moves nothing. A node receives only its own network's list in the `relays` field of its sync stream (`NetmapDelta`), checks it, and caches it with its controller state. Self-lookups at each relay give liveness, so failover needs no relay change.
- **Moves change one slot at a time**: hydrate the new relay (it pulls the network's roots and the controller waits for its acknowledgement), publish the new list, dwell for two refresh intervals plus 10 s while the kept relay carries every node, then remove the network from the old relay. Every published list shares a relay with the one before, and a move's phase is persisted, so a controller restart resumes it. A relay that does not apply a network in time gets no new slots for 10 minutes.
- **Relays pull their roots and verify them themselves.** A relay long-polls `GET /v1/relays/roots`; the answer is signed by the controller key (replay-guarded by a saved revision), but that key only authenticates delivery. The CA a network trusts is checked at the relay: a *self-certifying* network id (`0x59 || BLAKE3("yip network id v1" || genesis CA key)[..15]`) is accepted only with a root set chain that starts at the genesis key the id commits to, so a compromised controller can move networks between relays (an outage at worst) but cannot let another CA's nodes into a network. A legacy id is pinned on first sight. A relay whose controller is unreachable keeps serving from disk.

Relay-to-relay sync is deliberately absent: lists that share a relay always connect, so a move is one slot at a time and nothing is copied between relays.

---

## 3. Cryptographic Self-Certifying IPv6 Addressing

### Overlay Addressing in `fd00::/8` (RFC 4193 ULA)

In `yip`, overlay network addresses are **self-certifying**: a node's IPv6 address is cryptographically derived directly from its public key. There is no central IP Address Management (IPAM) daemon, no DHCP server, and no coordinating state store. The address is the identity.

All overlay addresses reside within the RFC 4193 Unique Local Address (ULA) prefix `fd00::/8`.

### Derivation Algorithm & Byte-Level Layout

The derivation algorithm is implemented in [`bin/yipd/src/addr.rs`](../bin/yipd/src/addr.rs). It feeds the node's 32-byte public key into a BLAKE3 key derivation function using a domain-separation context:

$$\text{Digest}_{120} = \text{BLAKE3-KDF}(\text{Context} = \texttt{"yip-v2-overlay-ipv6-addr"}, \text{Key} = \text{PublicKey})[0..15]$$

$$\text{IPv6 Address} = \texttt{0xfd} \mathbin{\Vert} \text{Digest}_{120}$$

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  0xfd (8 bits)|            BLAKE3 Digest [0..7]               |
|  (ULA Prefix) |                   (56 bits)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     BLAKE3 Digest [7..15]                     |
|                            (64 bits)                          |
|                     (Interface Identifier)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

#### Field Specifications

| Byte Range | Size | Field Name | Description |
| :--- | :--- | :--- | :--- |
| `0..1` | 8 bits | ULA Prefix | Constant byte `0xfd`, anchoring the address in IPv6 RFC 4193 ULA space. |
| `1..8` | 56 bits | Mesh Subnet / Shard Routing ID | First 7 bytes of the BLAKE3 digest. Used for fast packet sharding and mesh routing. |
| `8..16` | 64 bits | Interface Identifier (IID) | Final 8 bytes of the BLAKE3 digest, representing the node's unique host token. |

```rust
// Verified against bin/yipd/src/addr.rs
pub fn node_addr(pubkey: &[u8; 32]) -> Ipv6Addr {
    let digest = blake3::derive_key("yip-v2-overlay-ipv6-addr", pubkey);
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..16].copy_from_slice(&digest[0..15]);
    Ipv6Addr::from(octets)
}
```

### Mathematical Guarantees: Anti-Spoofing & Anti-Squatting

Self-certifying addresses eliminate entire classes of overlay network attacks:

1. **Impossibility of IP Spoofing**: When a worker thread receives an inner decrypted IPv6 packet with source IP $S$, it verifies that:
   $$S = \text{node\_addr}(\text{SessionPublicKey})$$
   Because $\text{SessionPublicKey}$ is authenticated by the Noise handshake, an attacker cannot emit packets purporting to originate from another node's IP address. Forged source addresses fail self-certification checks and are dropped.
2. **Impossibility of Address Squatting**: An adversary cannot register or preempt another peer's address without finding a preimage for BLAKE3.
3. **Collision Resistance**: With 120 bits of cryptographic output entropy, the birthday bound requires generating approximately $2^{60}$ distinct keypairs before encountering a single collision across the entire global mesh.

### Consistent Shard Affinity via Identity Hash

In multi-threaded deployments, incoming TUN packets must be directed to the worker core owning the peer's session without inter-thread locks.

Because octets `[1..9]` of the IPv6 address represent the first 8 bytes of the BLAKE3 digest, reducing these octets modulo the shard count yields the same shard index whether it starts from the address or from the peer's public key (see [`bin/yipd/src/sharding.rs`](../bin/yipd/src/sharding.rs)):

```rust
pub fn shard_for_addr(addr: Ipv6Addr, num_shards: usize) -> usize {
    if num_shards <= 1 {
        return 0;
    }
    let octets = addr.octets();
    let hash = if octets[0] == 0xfd {
        u64::from_be_bytes(octets[1..9].try_into().expect("slice has length 8"))
    } else {
        u64::from_be_bytes(octets[8..16].try_into().expect("slice has length 8"))
    };
    (hash % num_shards as u64) as usize
}
```

This gives each peer one shard of its own (`shard_for_pubkey`). Packets read from the TUN device are spread by their [flow hash](#symmetric-flow-hashing--strict-fifo-ordering) instead, and use this function only when they carry no IPv4 or IPv6 flow that can be parsed.

---

## 4. Lock-Free Data Plane & Multi-Core Sharding

### Multi-Queue TUN/TAP Device Subsystem

`yip` uses the Linux kernel's multi-queue TUN subsystem (`IFF_MULTI_QUEUE`) implemented in [`crates/yip-device`](../crates/yip-device).

Instead of funneling all virtual interface traffic through a single file descriptor and contending on a kernel spinlock, `yipd` creates $N$ independent queues matching the number of worker shards ($N$ = `shards`: 1 by default, at most 8). Each worker core thread opens and services its own exclusive TUN file descriptor.

```
+-------------------------------------------------------------------------------+
|                             Linux Kernel (ip_route)                           |
+-------------------------------------------------------------------------------+
        |                               |                               |
        | Queue 0                       | Queue 1                       | Queue N
        v                               v                               v
+-------------------+           +-------------------+           +-------------------+
|  Worker Shard 0   |           |  Worker Shard 1   |           |  Worker Shard N   |
|  (Core 0 Pinned)  |           |  (Core 1 Pinned)  |           |  (Core N Pinned)  |
|  - SPSC Matrix    |           |  - SPSC Matrix    |           |  - SPSC Matrix    |
|  - RS-FEC State   |           |  - RS-FEC State   |           |  - RS-FEC State   |
|  - Driver Engine  |           |  - Driver Engine  |           |  - Driver Engine  |
+-------------------+           +-------------------+           +-------------------+
```

### Single-Producer Single-Consumer (SPSC) Ring Buffers

Inter-thread cross-shard communication (e.g., when a packet ingress from network socket on Shard $A$ is destined for an inner IP handled by Shard $B$) is mediated entirely by lock-free Single-Producer Single-Consumer (SPSC) bounded ring buffers ([`crates/yip-io/src/spsc.rs`](../crates/yip-io/src/spsc.rs)).

For $N$ worker shards, `yipd` instantiates an $N \times (N - 1)$ matrix of SPSC queues:
- **Zero Mutex Contention**: Producers write exclusively using atomic release semantics; consumers read using atomic acquire semantics.
- **Bounded Heap Consumption**: Queue capacities are static powers of two ($C = 8192$ between worker shards).
- **Batch Drain Primitives**: Workers harvest messages in bursts (up to 128 messages per ring and loop) to amortize atomic synchronization overhead.

### Cache-Line Padding & False-Sharing Prevention

On modern multi-core SMP processors, two variables located within the same 64-byte (or 128-byte) cache line cause **false sharing** when written by different cores, degrading throughput due to CPU cache coherency invalidation bus cycles (MESI/MOESI protocol).

`yip-io` encapsulates ring buffer pointers using `crossbeam_utils::CachePadded`:

```rust
// Verified against crates/yip-io/src/spsc.rs
struct RingBuffer<T, const CAP: usize> {
    /// Producer sequence counter (write index) isolated on its own cache line.
    head: CachePadded<AtomicUsize>,
    /// Consumer sequence counter (read index) isolated on its own cache line.
    tail: CachePadded<AtomicUsize>,
    /// Heap-allocated array of uninitialized slot storage.
    slots: Box<[UnsafeCell<MaybeUninit<T>>]>,
}
```

In addition, each producer and consumer retains a thread-local cached counterpart (`cached_tail: Cell<usize>` and `cached_head: Cell<usize>`). The producer checks its cached tail before issuing an atomic load across the inter-core interconnect, so most pushes and pops touch only the core's own cache lines.

### Symmetric Flow Hashing & Strict FIFO Ordering

To preserve TCP windowing performance, packets belonging to a bidirectional connection must never be reordered across cores.

`yipd` inspects the inner IPv4/IPv6 packet headers and computes a symmetric 5-tuple hash (`FlowTuple`):

$$\text{FlowHash} = \text{Hash}(\min(\text{SrcIP}, \text{DstIP}), \max(\text{SrcIP}, \text{DstIP}), \min(\text{SrcPort}, \text{DstPort}), \max(\text{SrcPort}, \text{DstPort}), \text{Proto})$$

- Both forward and reverse traffic flows pin deterministically to the same worker shard.
- Packets within each flow proceed in strict FIFO order, preventing TCP sequence inversions and spurious DupACK retransmissions.

### NUMA Awareness & CPU Core Pinning

On multi-socket NUMA hardware (e.g., dual AMD EPYC or Intel Xeon systems), cross-node memory access adds latency. `yipd` pins shard worker threads to cores (`sched_setaffinity`, [`bin/yipd/src/sharding.rs`](../bin/yipd/src/sharding.rs)). NUMA-local allocation and NIC queue steering are not implemented.

### Parallel Cryptographic Worker Pool Subsystem

Aimed at the single-core throughput ceiling on single TCP streams (PR #295 / Issue #252; measured slower than inline crypto, see the note below), `yipd` provides an intra-flow parallel cryptographic offload engine implemented in [`bin/yipd/src/crypto_pool`](../bin/yipd/src/crypto_pool).

```
+-----------------------------------------------------------------------------------+
|                                  USERSPACE (yipd)                                 |
|                                                                                   |
|  [TUN Ingress]                                                                    |
|        │ (Plaintext frames, monotonic batch nonce reservation)                     |
|        ▼                                                                          |
|  [OutboundCryptoPool]                                                             |
|        │                                                                          |
|        ├── (Round-Robin Task Dispatch via Lock-Free SPSC Rings)                   |
|        │                                                                          |
|        ├──► [Worker Thread 0] ── ChaCha20-Poly1305 Seal ──► [Completion Ring 0] ──┐
|        ├──► [Worker Thread 1] ── ChaCha20-Poly1305 Seal ──► [Completion Ring 1] ──┤
|        └──► [Worker Thread N] ── ChaCha20-Poly1305 Seal ──► [Completion Ring N] ──┤
|                                                                                   │
|        ┌──────────────────────────────────────────────────────────────────────────┘
|        ▼
|  [ReorderBuffer (ROB_CAP = 2048)]                                                 |
|        │ (Retire datagrams in strict monotonic sequence order: seq, seq+1, ...)   |
|        ▼                                                                          |
|  [Wire Framing & Driver Transmission]                                             |
+-----------------------------------------------------------------------------------+
```

#### 1. Intra-Flow Cryptographic De-bottlenecking
In traditional multi-core sharding architectures, packets belonging to the same TCP stream are pinned to a single worker shard to avoid TCP sequence reordering. However, this imposes an upper throughput ceiling: ChaCha20-Poly1305 AEAD sealing on a single physical core consumes approximately 634 ns per 1300-byte packet (about 16.4 Gbit/s of AEAD-only headroom per core, `crates/yip-bench/RESULTS.md` "Fast AEAD"; far less once TUN I/O, classification, FEC and socket work are added).

The parallel crypto worker pool decouples packet encryption from single-flow core affinity by distributing AEAD operations across a dedicated pool of worker threads while guaranteeing in-order retirement.

#### 2. `OutboundCryptoPool` Architecture & SPSC Work Queues
When outbound parallel crypto is enabled:
- **Round-Robin Task Distribution**: Plaintext frames read from TUN are packed into fixed-size stack/inline tasks (`EncryptTask`, `MAX_PACKET_LEN = 2048`) and dispatched round-robin across worker threads using cache-padded lock-free SPSC queues (`QUEUE_CAP = 512`).
- **Zero-Contention Monotonic Nonces**: The dispatching thread reserves contiguous nonce ranges in atomic bursts via `Session::reserve_counters(n)`, ensuring that concurrent crypto workers never collide or contend on shared counter variables.
- **Dedicated Worker Loops**: Worker threads execute `cipher.seal_in_place_detached(&mut payload, counter, &aad)` using hardware-accelerated ChaCha20-Poly1305, depositing `CompletedDatagram` descriptors into per-worker completion rings.

#### 3. Monotonic Sequence Retirement via `ReorderBuffer`
Because worker threads may complete encryption out-of-order due to variable packet sizes or OS thread scheduling, the egress pipeline passes completed datagrams through a zero-allocation circular `ReorderBuffer` (`ROB_CAP = 2048` slots):
- Each task is assigned a 64-bit monotonically increasing sequence number (`seq`).
- The reorder buffer slots tasks at index `seq & (ROB_CAP - 1)`.
- The caller calls `rob.drain_contiguous()` to retire tasks in strict monotonic order (`next_retire_seq`), passing them to the wire framing and driver socket layer with zero TCP packet reordering.

#### 4. `InboundCryptoPool` Architecture & Loss-Tolerant Replay Commit
> **Not used by `yipd`.** `yipd` opens inbound packets inline; only the outbound pool is wired in (opt-in via `crypto_workers`, default 0, forced to 0 with more than one shard).

For high-throughput ingress processing, `InboundCryptoPool` distributes ChaCha20-Poly1305 AEAD decryption and authentication across dedicated worker threads:
- Incoming wire datagrams are dispatched to workers via lock-free SPSC task queues (`DecryptTask`).
- Workers authenticate and open packets in parallel.
- Completed `DecryptedPacket` items are harvested in batches without head-of-line blocking: unlike TCP egress, lost UDP underlay datagrams do not cause the ingress crypto pool to stall or buffer subsequent legitimate packets.
- Sliding anti-replay window state (`Session::commit_replay`) is committed upon verified authentication.

#### 5. Memory Boundedness & Zero-Allocation Invariants
The parallel crypto pool strictly bounds resident memory usage:
- Pre-allocated fixed-size buffers (`MAX_PACKET_LEN = 2048` bytes) prevent dynamic `malloc`/`free` heap allocations on the packet processing fast path.
- Queue capacities (`QUEUE_CAP = 512`, `ROB_CAP = 2048`) are statically sized powers of two.

#### 6. Configuration & Runtime Flags
The crypto worker pool is configured in `yipd.conf` or overridden via CLI flags.

> **Measured slower than inline crypto.** In a single-stream, single-shard test on a 12-core machine, every worker count (1, 2, 4 and `auto`) was slower than `crypto_workers=0`. The raw output of that test is not committed, so no figures are given here. The workers only take the ChaCha20-Poly1305 step, and moving each packet to another core and back costs more than that step saves. Leave it at 0 (the default) unless your own measurements show a gain.

```ini
# /etc/yip/yipd.conf

# Number of dedicated crypto worker threads (0 = inline synchronous crypto, >0 = parallel pool, "auto" = half the CPUs, at most 4; 0 with one or two CPUs)
crypto_workers = 0

# Legacy alias
# crypto_threads = 4
```

Command-line override:
```bash
# Half the CPUs, at most 4 (measured slower; see the note above)
yipd /etc/yip/yipd.conf --crypto-workers auto

# Explicit worker count
yipd /etc/yip/yipd.conf --crypto-workers 4
```

---

## 5. Universal Data Plane Driver Engines: Standard Sockets, io_uring, and AF_XDP

> [!IMPORTANT]
> **Universal Compatibility First: You Do NOT Need AF_XDP**
> `yip` does not require `AF_XDP`, eBPF or special NICs. The `AF_XDP` data path is opt-in (`driver=xdp`, #537); in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU. The **Tier 1 Default Driver** uses standard Linux sockets (`epoll` + GSO/GRO + `recvmmsg`/`sendmmsg`). With one TCP stream over the 0.3.0 WAN run's clean path, yip reached 2,250 Mbit/s and WireGuard 1,513 (`crates/yip-bench/wan/results/20261228T021603Z`); between two network namespaces on one computer, 4 streams reached a median 3.66 Gbit/s through yip (2.26 to 4.65) and 2.45 through WireGuard (`crates/yip-bench/results/netns-wireguard`).

`yip` supports three interchangeable datapath driver backends within [`crates/yip-io`](../crates/yip-io). The protocol logic remains identical across all backends.

### Driver Engine Capabilities & Performance Matrix

| Driver Tier | Technology | Minimum Kernel | Hardware Dependency | Required Capabilities | Measured Throughput | Deployment Role |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **Tier 1 (Default)** | **Vectorized `epoll` + GSO/GRO** | Linux 3.10+ (5.x+ recommended) | None (Generic Linux / VPS) | `CAP_NET_ADMIN` (standard TUN) | See the WAN and netns figures above | **Default production engine.** |
| **Tier 2** | **`io_uring` Rings** | Linux 5.11+ (6.x+ recommended) | Modern Kernel | `CAP_NET_ADMIN` | Not measured | Asynchronous ring engine; single-shot `recvmsg` receives, runs single-shard. |
| **Tier 3 (Opt-in, #537)** | **`AF_XDP` (XSK)** | Linux 5.4+ (6.6+ for multi-buffer) | Zero-copy needs a driver with it (on EC2, Amazon's out-of-tree ENA driver); copy mode runs anywhere | `CAP_NET_ADMIN` + `CAP_BPF` | 3.4 Gbit/s copy, 3.7 zero-copy (4 streams, 1 shard, EC2) | Opt-in `driver=xdp`: UMEM rings bound per RX queue, with an XDP redirect program; falls back to the kernel UDP socket when setup fails. In copy mode slower than the kernel socket. |

---

### Engine 1: Standard Vectorized Socket Engine (`sendmmsg` / `recvmmsg` + GSO)

The standard vectorized engine ([`crates/yip-io/src/batch.rs`](../crates/yip-io/src/batch.rs)) runs on any generic Linux distribution without hardware-specific requirements:

1. **Syscall Amortization**: Collects bursts of datagrams (default `BATCH_SIZE = 32`, expandable to `BATCH_SIZE_64 = 64` and `BATCH_SIZE_128 = 128` via const-generic `sendmmsg_burst` and `recvmmsg_batch`) and transfers them in a single `recvmmsg(2)` or `sendmmsg(2)` invocation, amortizing CPU privilege boundary transitions.
2. **Fate-Safe Generic Segmentation Offload (GSO)**: Uses the Linux `UDP_SEGMENT` socket control message to hand the kernel aggregated super-buffers up to 64 KB. The kernel or NIC hardware splits the buffer into physical MTU-sized segments.

#### Fate-Safety Rule

To protect Forward Error Correction resilience, the GSO coalescer ([`crates/yip-io/src/gso.rs`](../crates/yip-io/src/gso.rs)) enforces a strict invariant:
> **A single coalesced GSO super-buffer must NEVER contain two datagrams belonging to the same FEC object.**

If two symbols from the same FEC block were packed into the same GSO datagram and that UDP datagram was dropped in transit, multiple symbols of the FEC block would be lost simultaneously, defeating the erasure code. `yip` verifies pairwise distinct `fate` identifiers before coalescing.

---

### Engine 2: `io_uring` Asynchronous Engine

The `io_uring` engine ([`crates/yip-io/src/uring.rs`](../crates/yip-io/src/uring.rs)) operates over unified Submission Queue (SQ) and Completion Queue (CQ) rings:

- **Ring Dimensions**: 1024 Submission Queue Entries (SQE) with a 2048-entry Completion Queue (CQ).
- **Buffer Selection (`BUFFER_SELECT`)**: TUN reads use a kernel-provided buffer group (`BUF_GROUP = 17`). UDP receives use single-shot `recvmsg` with a dedicated buffer per slot (no multishot).
- **64-Bit Tag Tracking**: Submissions encode the request kind and slot index into a 64-bit `user_data` tag:
  - `TAG_UDP_RECV`: Socket datagram arrival.
  - `TAG_TUN_RECV`: Virtual interface frame read.
  - `TAG_SEND_SLOT`: Outbound send completion.
  - `TAG_REPROVIDE`: Replenishment of provided buffers.
- **Adaptive Busy-Polling (`YIP_URING_BUSYPOLL=1`)**: Executes a non-blocking spin loop (`CQ_SPIN_BUDGET = 2_000_000`) polling the completion queue directly from userspace before falling back to blocking wait. This trades CPU time for a shorter wait; no latency figure for it is published.

---

### Engine 3: AF_XDP (XSK) Zero-Copy Engine

> [!WARNING]
> **Opt-in (`driver=xdp`, #537).** In copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU. The `yipd` data path ([`crates/yip-io/src/af_xdp/path.rs`](../crates/yip-io/src/af_xdp/path.rs)) gives each socket a pre-faulted, unlocked UMEM of 4,096 chunks of 4 KiB (16 MiB) and copies each received datagram out of its chunk. The `UmemSlab`, lazy-paging and `mlock` options described below are library primitives used by the `af_xdp_scale` microbenchmark, not by `yipd`.

The AF_XDP engine ([`crates/yip-io/src/af_xdp.rs`](../crates/yip-io/src/af_xdp.rs)) bypasses the entire Linux network stack (including `sk_buff` allocation, netfilter, connection tracking, and routing lookup), steering raw Ethernet frames directly into userspace shared memory.

#### eBPF XDP Packet Steering (`XDP_REDIRECT`)

`yip` attaches a high-speed eBPF filter at the NIC driver layer ([`crates/yip-io/src/bpf.rs`](../crates/yip-io/src/bpf.rs)):
1. Incoming frames arrive on the physical wire and enter the NIC's RX ring.
2. The eBPF program parses outer IPv4/IPv6 headers and UDP destination ports.
3. Matching tunnel datagrams are redirected via `bpf_redirect_map()` into an XSK map (`BPF_MAP_TYPE_XSKMAP`).
4. Non-tunnel packets return `XDP_PASS` and continue through the standard Linux kernel network stack.

#### Shared Memory UMEM Pool Architecture

Packet memory is managed in a pre-allocated, page-aligned shared memory pool (`UmemPool`):
- Allocated via `libc::mmap` with `MAP_ANONYMOUS | MAP_SHARED`.
- Chunk size is 2,048 bytes (`UMEM_CHUNK_SIZE`), aligning with standard MTU envelopes and cache lines.
- **Configurable Page Faulting (`UmemPoolConfig`)**: Supports both zero-tail-latency physical page pre-faulting (`pre_fault: true` with `MAP_POPULATE`) and instant on-demand lazy paging (`pre_fault: false` via `UmemPool::new_lazy`, which makes pool initialization faster). Optional `lock_memory: true` calls `libc::mlock` to pin pages in physical RAM and prevent paging under memory pressure.
- **Per-Core `UmemSlab` Partitioning**: To eliminate centralized free-list serialization and cross-core cache invalidation under multi-worker scaling, `UmemPool` partitions chunks into disjoint per-core `UmemSlab`s (`UmemPool::new_slabs`). Each worker thread allocates and frees chunks locally from its dedicated slab without atomic locks or cross-core coordination.
- **Lock-Free Batch Ring Recycling**: Completed TX chunk descriptors are recycled directly from the `CompletionRing` into the `FillRing` via `slab.recycle_from_rings`, spilling surplus chunks to the thread-local slab without heap allocations.
- **Vectorized Ring Operations**: Circular descriptor rings (`FillRing`, `CompletionRing`, `RxRing`, `TxRing`) execute batch produce and consume using power-of-two masking and contiguous slice copies.

#### The Four Descriptor Rings

AF_XDP coordinates packet ownership between userspace and the NIC via four circular descriptor rings:

```
+-----------------------------------------------------------------------------------+
|                                 USERSPACE (yipd)                                  |
|                                                                                   |
|  [Fill Ring] ===== (Produces Free Chunks) =====> [Rx Ring] <==== (Consumes RX)    |
|       |                                               ^                           |
|       |                                               |                           |
+-------|-----------------------------------------------|---------------------------+
        |                  UMEM Memory Pool             |
+-------|-----------------------------------------------|---------------------------+
|       v                                               |                           |
|  [Tx Ring] ===== (Produces Outbound Packets) ==> [Comp Ring] <== (Recycles Chunks)|
|                                                                                   |
|                                 KERNEL / NIC DMA                                  |
+-----------------------------------------------------------------------------------+
```

1. **Fill Ring (Userspace $\to$ Kernel)**: Userspace pushes free UMEM chunk addresses into this ring, providing the NIC with memory buffers ready to receive incoming packets.
2. **Rx Ring (Kernel $\to$ Userspace)**: When the NIC receives a packet via DMA, it writes descriptor entries (`XskDesc { addr, len, flags }`) into the Rx Ring. Userspace consumes descriptors and reads the payload directly from UMEM.
3. **Tx Ring (Userspace $\to$ Kernel)**: Userspace writes descriptors into the Tx Ring specifying the chunk address and length of outbound wire frames for the NIC to transmit.
4. **Completion Ring (Kernel $\to$ Userspace)**: Once the NIC completes physical transmission via DMA, it returns chunk addresses to the Completion Ring so userspace can recycle them into its free pool.

#### Ring Mechanics & Zero-Copy Descriptors

All four rings enforce a power-of-two capacity invariant ($C = 2^k$, default 2,048 descriptors). Head and tail indices increment monotonically without bounding; slot addresses are derived using bitwise masking:

$$\text{SlotIndex} = \text{Index} \ \& \ (\text{Capacity} - 1)$$

Memory barriers (`std::sync::atomic::fence`) ensure that descriptor contents are visible to the kernel before the updated index is published. In zero-copy mode the NIC reads and writes UMEM directly; in copy mode the kernel copies each frame. Either way `yipd` copies each received datagram out of its chunk (see the note above).

---

## 6. Wire Protocol Framing & Anti-DPI Defense

### Wire Protocol Framing Diagram

The layout of data plane frames, post-quantum handshake tokens, key ratchet lifecycles, and self-certifying addressing is illustrated in the architectural wire format diagram:

![yip Wire Protocol Framing](../assets/wire-format.svg)

---

### Frame Layout & Header Fields

A data datagram without `obf_psk` is one packet-type byte followed by a `yip-wire` frame ([`crates/yip-wire/src/lib.rs`](../crates/yip-wire/src/lib.rs)):

| Offset | Size | Field | Protection |
| :--- | :--- | :--- | :--- |
| 0 | 1 B | Packet type: `2` (`Data`) or `9` (`SteeredData`) | In the clear |
| 1 | 15 B | `yip-wire` header (below) | Masked; covered by the tag |
| 16 | 8 B | AEAD counter (`u64`, big-endian). The top bit is the key phase | In the clear; covered by the tag |
| 24 | 4 B | Object size (`u32`, big-endian) | In the clear; covered by the tag |
| 28 | variable | FEC symbol: a slice of the ChaCha20-Poly1305 ciphertext and its 16 B tag, or parity over it | Encrypted; covered by the tag |
| last 8 | 8 B | SipHash-1-3 coverage tag | Seeds the header mask |

For a packet that fits one symbol that is 52 bytes on top of the inner packet: 1 + 15 + 8 + 4 + 16 + 8. All integers are big-endian.

With `obf_psk` the type byte is replaced by the `yip-obf` envelope (at least 11 bytes), which masks the whole datagram, so nothing in the table is in the clear any more.

#### The 15-Byte Header

| Bytes | Field | Meaning |
| :--- | :--- | :--- |
| 0..8 | `conn_tag` (`u64`) | Connection tag of the session epoch; changes with every rekey |
| 8..10 | `object_id` (`u16`) | FEC object the symbol belongs to |
| 10..14 | `payload_id` (4 B) | Codec tag (`0x01`, Reed-Solomon), symbol index (`u16`), code scheme |
| 14 | `flags` (`u8`) | Flow class |

---

### Keyed Header Protection (SipHash-CTR Keystream Mask)

Deep Packet Inspection (DPI) appliances (such as nDPI, Zeek, Suricata, and state-sponsored censorship firewalls) detect VPN protocols by matching static magic bytes, fixed header offsets, or packet type discriminators.

`yip` masks the header of every data frame via **Keyed Header Protection** ([`crates/yip-wire/src/lib.rs`](../crates/yip-wire/src/lib.rs)):

1. A 16-byte header protection key $K_{\text{hp}}$ is derived for each direction of a session from the handshake's keys.
2. The frame's 8-byte SipHash-1-3 tag serves as a per-packet nonce.
3. A 15-byte mask is generated using SipHash in counter mode:
   $$\text{Block}_0 = \text{SipHash-1-3}(K_{\text{hp}}, \text{Tag} \mathbin{\Vert} \texttt{0\_u32})$$
   $$\text{Block}_1 = \text{SipHash-1-3}(K_{\text{hp}}, \text{Tag} \mathbin{\Vert} \texttt{1\_u32})$$
   $$\text{Mask} = (\text{Block}_0 \mathbin{\Vert} \text{Block}_1)[0..15]$$
4. The mask is XORed into the header bytes in-place:
   $$\text{Header}_{\text{wire}} = \text{Header}_{\text{plain}} \oplus \text{Mask}$$

This hides the connection tag, object id, symbol index and flow class. On its own it does not hide that a datagram is yip's: the packet-type byte, the counter and the object size stay readable. Hiding those takes `obf_psk`, which masks the whole datagram.

---

### SipHash-1-3 64-Bit Coverage Authentication Tag

To prevent chosen-ciphertext attacks, blind UDP port probing, and resource exhaustion against the cryptographic AEAD engine, every frame carries an 8-byte authenticating tag computed via `SipHasher13`:

$$\text{Tag} = \text{SipHash-1-3}(K_{\text{auth}}, \text{Header}_{\text{plain}} \mathbin{\Vert} \text{Payload})$$

The payload is everything between the header and the tag: counter, object size and symbol.

- **Performance**: In the isolated `mac_candidates` bench ([`mac-candidates-58.md`](../crates/yip-bench/mac-candidates-58.md)) the SipHash-1-3 MAC over 63 B costs 16.7 ns on a Ryzen 5 7640U and 31.8 ns on an EPYC VPS; the full receive path costs more.
- **Pre-Authentication Gate**: On ingress, `yipd` verifies the 8-byte tag in constant time (`subtle::ConstantTimeEq`). Invalid packets, DPI probes, or random internet scans are rejected and discarded immediately, without invoking ChaCha20-Poly1305 decryption or allocating heap buffers.

---

### Zero Magic Bytes & Uniform Entropy Guarantees

With `obf_psk` set, `yip` frames carry no fixed bytes, so their content looks like random data (no chi-square or entropy figure is measured or published; nDPI's Suspicious Entropy risk does fire on raw obfuscated traffic):
- **Oracle Verification**: With `obf_psk` set, checked against stock nDPI, Wireshark (tshark), Suricata, Zeek, and Snort 3 rule sets by `bin/yipd/tests/run-multi-dpi-oracle.sh`. For the raw transport the nDPI check requires an Unknown flow with no VPN match and no obfuscated-traffic risk; it does not fail on the suspicious-entropy risk.

> [!TIP]
> **Clever Fox Tip: Blending Into the Shadows**
> With `obf_psk` set, every datagram is masked with a per-packet keystream, so there is no fixed signature for DPI engines to match: stock nDPI classifies the raw transport as Unknown, with no VPN match and no obfuscated-traffic risk. CI does not fail the raw transport on nDPI's suspicious-entropy risk (`bin/yipd/tests/run-multi-dpi-oracle.sh`), so high-entropy traffic is not claimed to be invisible.

---

## 7. End-to-End Packet Processing Lifecycles

### Egress Datapath Pipeline

The egress path moves an IP packet originating from the host operating system to the physical network:

```
[Linux Kernel TCP/IP Stack]
            |
            v
1. Linux TUN/TAP Read (Multi-queue descriptor batching)
            |
            v
2. Classification & Flow Pinning (Extract 5-tuple -> Symmetric FlowHash)
            |
            v
3. AEAD Sealing (ChaCha20-Poly1305 SIMD encryption under active Epoch)
            |
            v
4. Systematic RS-FEC Encoding (Generate Cauchy repair symbols in GF(256))
            |
            v
5. Wire Framing & Obfuscation (SipHash-1-3 tag + keyed XOR header mask)
            |
            v
6. Socket / Driver Transmission (AF_XDP Tx Ring / io_uring / sendmmsg GSO)
            |
            v
[Physical Network Interface Wire]
```

1. **Host Read**: The worker thread reads from its own TUN queue, up to 256 reads per wakeup; with offloads on, one read can carry a 64 KB super-packet.
2. **Classification**: `FlowTuple::extract` identifies IP protocol, source/destination IPs, and ports, computing the symmetric shard affinity.
3. **AEAD Sealing**: The inner packet is sealed with ChaCha20-Poly1305 using SIMD instructions (AVX2 on x86_64, NEON on ARM64). When `crypto_workers > 0`, sealing is offloaded to the `OutboundCryptoPool` across dedicated worker threads and retired in strict sequence through the `ReorderBuffer`.
4. **RS-FEC Encoding**: Ciphertext blocks are passed to the Systematic Cauchy Reed-Solomon encoder. For every $K$ source symbols, $R$ parity symbols are generated.
5. **Wire Framing**: The 15-byte header is assembled, the frame is tagged with the 64-bit SipHash MAC, and the header is masked with the keystream that tag seeds.
6. **Transmission**: Datagrams are submitted to the NIC via the selected driver engine (AF_XDP Tx Ring, `io_uring` SQE, or `sendmmsg` with `UDP_SEGMENT`).

---

### Ingress Datapath Pipeline

The ingress path reverses the processing stages with early verification gates:

```
[Physical Network Interface Wire]
            |
            v
1. Driver Reception (AF_XDP Rx Ring / io_uring / recvmmsg batch)
            |
            v
2. Header Unmasking (XOR keystream from hp_key and the frame's tag)
            |
            v
3. Stack-Allocated SipHash-1-3 Tag Verification
   [Fail -> Drop immediately without allocation]
            | (Pass)
            v
4. Systematic Cauchy RS-FEC Decoding (Reconstruct missing symbols if loss occurred)
            |
            v
5. AEAD Unsealing & Replay Check (ChaCha20-Poly1305 open + Sliding Replay Bitmap)
            |
            v
6. Self-Certifying Source Address Check (Source IP == node_addr(PeerKey))
   [Fail -> Drop spoofed packet]
            | (Pass)
            v
7. Linux TUN/TAP Write (Multi-queue descriptor write back to host OS)
            |
            v
[Linux Kernel TCP/IP Stack]
```

1. **Driver Harvest**: Driver harvests datagrams directly from kernel bypass rings or vectorized sockets.
2. **Deprotection**: The 15-byte header is recovered on the stack by XORing the keystream mask, which the frame's tag seeds.
3. **Pre-Auth Check**: The SipHash-1-3 tag is recomputed over the recovered header and the payload and compared in constant time. Unauthorized or malformed packets are dropped here.
4. **RS-FEC Reconstruction**: The FEC decoder checks object completion. If loss occurred but at least $K$ of $K+R$ symbols arrived, Gaussian elimination over $\text{GF}(256)$ recovers the missing symbols with zero retransmission latency.
5. **AEAD Verification**: The AEAD layer verifies the Poly1305 MAC, checks the sliding replay bitmap, and decrypts the payload (inline; the crypto pool only seals outbound packets).
6. **Self-Certification Gate**: Inner source IP is validated against the peer's public key (`verify_addr`).
7. **Host Injection**: The plaintext packet is written to the local multi-queue TUN interface.

---

### Systematic Cauchy RS-FEC Erasure Coding

`yip-transport` implements Systematic Cauchy Reed-Solomon Forward Error Correction over the Galois Field $\text{GF}(2^{8})$ ([`crates/yip-transport/src/fec.rs`](../crates/yip-transport/src/fec.rs)):

- **Systematic Structure**: The first $K$ symbols emitted on the wire are identical to the unencoded source packets. In loss-free conditions, decode cost is exactly **zero** (no matrix multiplication).
- **Cauchy Generator Matrix**: Employs Cauchy matrices rather than traditional Vandermonde matrices:
  $$A_{i,j} = \frac{1}{x_i \oplus y_j}$$
  Every submatrix of a Cauchy matrix is non-singular over $\text{GF}(256)$, guaranteeing that any $K$ received symbols out of $K + R$ can reconstruct the original block.
- **SIMD Matrix Multiplication**: Uses the best kernel the CPU has: GFNI (`gf2p8affineqb`), AVX-512BW, AVX2 or SSSE3 nibble tables (PSHUFB) on x86, NEON table lookups on ARM. Measured rates are in [05. Benchmarks](05-benchmarking-and-performance.md#4-vector-galois-field-arithmetic--microbenchmarks).
- **Zero-RTT Recovery**: As long as any $K$ of an object's $K + R$ symbols arrive, the receiver rebuilds the rest without waiting a round trip for a retransmission.
- **Zero-Allocation Hot-Path Reassembly**:
  - **Contiguous Buffer Slicing**: Replaces per-shard dynamic `HashMap<u16, Vec<u8>>` allocations with a pre-allocated contiguous `payload: Vec<u8>` buffer and a 256-bit bitset (`seen_mask: [u64; 4]`). Incoming systematic source shards ($idx < K$) copy directly into `payload[idx * shard_len ..]` with zero heap allocations.
  - **In-Place Clean Delivery**: When all $K$ source shards arrive ($source\_count == K$), the completed object is extracted instantly via `std::mem::take(&mut state.payload)` and truncated to original byte size, completely bypassing RS decoding and vector stitching. Reassembly latency drops to **117 ns** for $K=1$ (1400B) and **173 ns** for $K=3$ (4200B).
  - **In-Place Loss Reconstruction (`reconstruct_missing_sources`)**: When loss occurs, Cauchy parity reconstruction solves missing source shards directly into missing slice windows within the pre-allocated payload buffer using a single scratch slice, eliminating `Vec<Vec<u8>>` heap matrices.
  - **Flat Open-Addressing `ObjectTable`**: Replaces standard library `HashMap<u64, ObjState>` with an open-addressing slot table featuring SplitMix64 fast hashing and backward-shift deletion. Eliminates tombstones, bounds memory overhead, and guarantees zero heap churn during packet ingress and eviction.

---

### Sliding repairs with RLC and RLNC

When one sealed packet fits in one symbol, an RS repair can only copy that
packet. A [hybrid session](02-configuration.md#using-rs-rlc-and-rlnc-in-one-tunnel)
can spend a scheduled copy on several packets by sending a linear combination
of their ciphertexts. The sender pads shorter members with zeros and keeps
each repair within the size of the copy it replaces.

| Format | Members | How the receiver identifies them |
| --- | --- | --- |
| RS-v1 (`0x01`) | Symbols of one object | Source or parity index within the object |
| RLC-v1 (`0x02`) | 2–16 consecutive Default packets on one shard | Newest counter, shard stride and member count |
| RLNC-v1 (`0x03`) | Up to 8 Realtime or 16 Default packets in hybrid mode | Newest counter, shard stride and a 24-bit mask that can skip gaps |

RLC-v1 uses [RFC 8681](https://www.rfc-editor.org/rfc/rfc8681.html#section-3.6)
with GF(256), density threshold 15 and a [TinyMT32](https://www.rfc-editor.org/rfc/rfc8682.html)
generator initialized from the repair key. The key occupies `object_id`.
The three bytes after the codec tag are the stride, `0xf0` and the count.
The final three bytes of `object_size` carry the coded flow identifier and
length. The identifier packs the class and phase. These fields let yip
use its existing packet counters and framing. A generic FECFRAME receiver
would need an adapter.

Each direction keeps sending RS copies until a matching capability frame
acknowledges that epoch’s offer. Active peers with matching offers retry
after 250 ms within the existing budget of three retries. A retry that
needs an acknowledgement clears the seen bit to request a reply.

Only an active hybrid session that has carried data advertises RLC support.
Shard zero sends an authenticated `ff 52 01` control message up to three times,
at least 250 ms apart. A hybrid peer remembers an authenticated announcement
that overtakes the capability frame. Each sender requires both confirmation
and the announcement before using RLC. A missing announcement leaves the
sender on RLNC.
The earlier hybrid draft counts each unknown announcement as malformed
control traffic and continues to use RS and RLNC. RS-only and RLNC-only
peers never receive these announcements.

Both sliding codecs use the [same decoder](../crates/yip-transport/src/rlnc_window.rs).
It can combine their equations and substitute late originals. Each decoder
holds up to 32 unknowns and 32 independent repairs. Each row records how
the original repairs contributed to it in 32 extra bytes. When a repair
expires after one second, the decoder removes its contribution from the
remaining rows in one pass. Overlapping repairs retain their own deadlines
without storing a second copy of the ciphertexts. Every recovered ciphertext
goes through normal packet authentication and replay checks before delivery.

On a sender shard that exhausts the 5,000 packet/s allowance for Default
traffic, matching hybrid peers with RLC support can share a repair across
packets that have no copy of their own. The sender budgets in sealed bytes.
It starts with one spare row per 16 packets plus 1.5 times the measured
loss fraction, capped at five rows per 16 packets. Without further loss
reports the fraction decreases by 1/16 every 250 ms. A standing queue
stops this extra protection.

A repair can only include packets up to its own size. To keep shorter
packets from spending the entire budget, the sender reserves credit for
the longest unpaid target. Short repairs can spend surplus bytes. After
16 shorter packets in a row the reservation expires. A same-path rekey
keeps the loss estimate on its original decay clock, including reports
received while the new epoch negotiates. The new epoch starts with fresh
packet history and earns its own repair and retry credit. An address
change also clears the estimate.

The receiver can also report gaps through the existing authenticated
feedback channel. A fast Default stream can borrow up to 8,192 spare
slots from the 32,768-entry retransmission history. Ordinary entries
always get priority when the buffer is full. A retry must
fit the current MTU and leave a full smoothed RTT before the packet's
100 ms deadline. At most three retries are allowed, spaced by at least
one RTT. One eighth of eligible source bytes pays for these retries,
with a 32 KiB burst limit and the existing session budget as an outer
bound. Ordinary ARQ keeps priority for as long as it has packets in
history. Once those packets expire, new high-rate earnings that would
overflow the full budget can replace up to 256 symbols of stale credit.
The total budget stays capped at 16,384 symbols.

`yip_default_retry_total` counts selected decisions on authenticated
Default NACKs across all peers and epochs in the daemon. Repeated
requests count again. Compare deltas by decision over the same interval.
A scheduled retry gives no guarantee of delivery.

The sender retains packets during rate detection, including the first
50 tokens and refills consumed during the first 10 ms of a burst. A
scheduled copy can itself be lost or coded with other missing packets,
so these sources remain eligible for a selective retry too.
After an idle gap of at least 10 ms, the first isolated packet
from a full bucket skips this extra work once the initial 50 are spent.
These tentative entries earn no retry credit. A fast sender keeps recent
sources for its first 100 ms, then keeps them only while responding to
loss. A standing queue blocks retries and erases accumulated byte credit.
Only fresh earnings after the queue clears can recover a packet that
still meets the deadline. Completed worker batches earn credit exactly
once, even when the last packets finish after the TUN read loop ends.
If shard steering expires during sealing, the worker's completed packets
use ordinary copy planning when framed.

A lost final packet becomes visible when the receiver sees a higher
counter. After a fast, lossy Default stream goes quiet, the sender can
advance one periodic feedback report to a third of its usual interval
(10 ms without jitter). This requires fresh retry credit and time for
the report, gap detection and retry. Any intervening control packet
already advances the counter and cancels the early report.

---

### Thin Reactive ARQ Backstop

For traffic flows where forward error correction is temporarily exhausted (e.g., severe deep fade or loss bursts exceeding $R$), `yip-transport` layers a **Thin Reactive ARQ** backstop:
- **Selective Bitmap ACKs**: Receivers emit compact selective acknowledgment bitmasks indicating missing `object_id` ranges.
- **Zero Redundant Retransmission**: Senders transmit only the specific missing parity symbols necessary to cross the rank threshold, minimizing retransmission bandwidth bloat.

### Copies, Burst Loss and Wire Cost (#522)

Most tunnelled packets fit one FEC symbol, and a one-symbol object can only be protected by sending it again. How those copies are sent decides what they are worth:

- **Random loss is the easy case.** With independent drops at rate $p$, a packet and its copy are both lost with probability $p^2$: one copy per packet at 5% random loss leaves about 0.25% for ARQ.
- **Burst loss is the hard case.** Losses come in runs, so a copy sent right behind its packet is usually lost with it: with Gilbert-Elliott loss in runs of 4 on average, the packet after a lost one is lost too three times in four, so a copy there leaves about $p \cdot 0.75$ for ARQ instead of $p^2$.
- **The copy line.** `yipd` holds each copy of a one-symbol packet (proactive Bulk copies, duplicates of UDP datagrams, the extra copies of a retransmission) until *depth* more packets have gone to the peer, or a short time has passed, whichever comes first: 2-3 ms for a lone copy; for two copies, 1-2 ms for the first and 2-3 ms for the second, at twice the depth. That keeps a copy inside the receiver's 5 ms reordering grace. The depth is four times the mean length of the loss runs the peer reports in its NACKs, within 16-128; with runs of 4, the packet 16 later is lost together with the first with probability $0.75^{16} \approx 1\%$. A NACK for a packet whose copy is still waiting is not answered with a retransmission. The inline and crypto-pool paths send due copies behind the next packet and at the end of each TUN burst; the TUN pipeline sends the copies a batch made due behind that batch's own packets. Every event loop (poll, pipeline, io_uring, sharded and AF_XDP, QUIC, TLS, relay-TLS) wakes for a copy due on time alone. A copy goes with DF clear whenever its packet would. The receiver tells a copy (a repair symbol) from a late original by its symbol index, and a gap a copy fills never widens its reordering grace.
- **Copies only where they pay.** Copying a fraction $f$ of packets spares $f \cdot p$ of them a retransmission at $f$ of the wire, so $1/p$ copies per loss avoided, where a retransmission costs one. Without an operator floor (`fec set --redundancy`), one-symbol Bulk packets therefore get copies only when every packet is protected (proactive mode), never a proportional share; proactive copies the duplicate budget refuses fall back to a proportional share. Drops at a full bottleneck read as path loss and still cost retransmissions, bounded by the 2/5 retransmit budget; a round trip well above the path's smallest in 5 to 10 minutes shows a standing queue, and what is lost while it stands cannot raise the raw-loss estimate, and lowers it only below 2%; heavy loss of the path's own then gets one copy per packet, not two. Drops at a queue too short to show there still read as path loss (#601). A retransmission carries one copy (two for a repeat), on the copy line, because a lost retransmission holds the inner TCP's data for another round trip.
- **Copies stop when the loss does.** The raw-loss estimate comes from packets sent without copies. While copies are on, one packet in 128 (1,024 at 4% or more) goes bare, and, except under the 4% rule on paths over 150 ms, at least one every 20 ms, and the estimate's history halves every second, so the estimate follows the loss down instead of holding copies on for a minute or more.
- `yipctl fec status` shows repair and retransmitted symbols against source symbols, the raw-loss estimate and whether proactive copies are on.

---

## 8. Security & Threat Model

### Post-Quantum Security Margin

`yip` is built to withstand the emergence of Cryptanalytically Relevant Quantum Computers (CRQC) and "Harvest Now, Decrypt Later" adversaries:
- **Classical Floor**: 128-bit classical security via Curve25519 and ChaCha20-Poly1305.
- **Quantum Ceiling**: Category 3 post-quantum security via NIST FIPS 203 ML-KEM-768 default (with support for ML-KEM-1024 Category 5 and ML-KEM-512 Category 1; lattice-based Module Learning With Errors).
- **Hybrid Construction**: Breaking the session key requires simultaneously compromising *both* the classical discrete-log hardness (X25519) and the module lattice hardness (ML-KEM).

### Sliding Bitmap Replay Protection

To defeat packet replay attacks across high-speed connections, `crates/yip-crypto` implements sliding bitmap replay verification:
- **Standard Profile**: 8,192-bit window (128 words $\times$ 64 bits), providing robust defense for standard internet connections.
- **High-Throughput Profile**: 131,072-bit window (2,048 words $\times$ 64 bits), sized for high packet rates (no yip throughput at 10G/40G has been measured) to prevent packet drops caused by multi-queue packet reordering.
- **Atomic Window Progression**: Bitmaps advance monotonically; duplicate sequence counters are rejected prior to AEAD decryption.

### Side-Channel Mitigation & Memory Zeroization

- **Constant-Time Verification**: All cryptographic comparisons (SipHash tags, Poly1305 MACs, Noise channel bindings) use constant-time operations (`subtle::ConstantTimeEq`).
- **Memory Zeroization**: Ephemeral keys, ML-KEM decapsulation keys and seeds, and intermediate shared secrets are wiped when they are dropped (`Zeroize`, `ZeroizeOnDrop`).
- **Compiler Barrier Enforcement**: Memory scrubbing uses volatile memory writes and compiler fences to prevent dead-store elimination optimizations.

### Blind Packet Injection & DoS Defense

1. **State-Free Discard**: Forged UDP packets injected by third parties fail the 8-byte SipHash-1-3 tag check and are dropped without allocating heap memory or modifying session state. The MAC alone costs 16.7 ns over 63 B on a Ryzen 5 7640U (isolated bench).
2. **Amplification Prevention**: Message 2 is 49 bytes plus the responder's certificate and the address it saw; Message 1 is 1,214 bytes plus the initiator's certificate (ML-KEM-768), and only an Init that ends in a valid `mac1` gets a reply. Senders cannot use `yipd` nodes as reflection amplification vectors.
3. **Stateless Responder Cookie** (#566): a responder answers an Init with a 41-byte `HandshakeCookie` (type 10) instead of a handshake, and keeps no state about it, in two cases:
   - **Load.** More than `YIP_HANDSHAKE_COOKIE_THRESHOLD` Inits (default 128) arrive in the current or previous second. Every direct Init without a valid cookie then gets a cookie before any X25519 or ML-KEM work is done.
   - **Timestamp-window miss** (`YIP_HANDSHAKE_COOKIE_ON_STALE`; on by default without `obf_psk`, off with it). The Init's TAI64N label is not newer than the boot floor, or than the last label accepted from that peer, for example an RTC-less router or a clock that stepped back. This is known only once msg1 is decrypted, so only an admitted initiator is answered. Off, such an Init is dropped silently as before: under `obf_psk` a cookie for a replayed captured Init would confirm to an active prober that this is a yip node.

   **`mac1`.** Every Init, plain or with a cookie, ends in a 16-byte MAC over all of its bytes, keyed from the responder's public key (`yip_crypto::cookie::Mac1Key`). It is checked before anything else, so an Init without it gets no reply at all, not even a cookie: only a sender that knows the node's public key can make it answer. It authenticates nothing (the key is public) and does not stop a replay of a captured Init.

   **The cookie** is `issued ‖ MAC16`.
   - The MAC is keyed BLAKE3, under a secret that rotates every 2 minutes with the previous one kept, over the issue time, the source address and port, and the initiator's ephemeral key.
   - The issue time is the responder's monotonic milliseconds plus a random offset drawn at start, so it does not show uptime.
   - It is valid for 120 s.
   - The reply carries a tag that binds it to the Init in flight, so the initiator ignores replies from anyone who has not seen that Init.

   **The retry.** The initiator sends a `HandshakeInitCookie` (type 11): the cookie in the clear, then a msg1 rebuilt with the same ephemeral key and fresh ML-KEM randomness, whose encrypted payload carries the cookie again, then `mac1`. This costs one extra round trip.
   - The outer type byte is not authenticated: anyone who knows the responder's public key can recompute `mac1`. So msg1's encrypted payload starts with a form byte, `0` for `form ‖ ts ‖ cert` and `1` for `form ‖ ts ‖ cookie ‖ cert`. An Init whose payload form does not match its outer type is dropped, on the direct and the relay path, before its certificate is read. The form is not bound into the Noise prologue: the rebuild keeps the ephemeral key, so a different prologue would seal the static key twice under one key and nonce.
   - With membership on, an Init whose certificate field does not decode as a certificate at all is dropped; only a certificate that decodes and fails verification ends a live session.
   - The clear copy is checked before any DH. It is the load shield. Each source address and port may then spend 4 such Inits at once, refilled one per 250 ms, so one address cannot resend a cookie for a full handshake each time for its whole lifetime. Peers behind one NAT address use different ports and have separate budgets.
   - Only the copy inside msg1, which a replayer cannot seal without the initiator's static key, lets an Init past the timestamp gate. Every accepted Init, fresh or let in by a cookie, spends every cookie issued up to then (`last_cookie_issued_ms` moves to the time of acceptance), so a cookie gets an Init past the timestamp gate at most once and never after a later accept. The freshness watermark never goes down.
   - A cookie-bearing Init that arrives over the relay (the initiator moved there mid-attempt) is answered like a plain one: its cookie grants nothing there. Its payload must still be the cookie form, carrying the same cookie as outside; otherwise it is dropped.

   **Replays of one Init.** A fixed table of 4096 slots, indexed by a keyed hash of the Init's ephemeral key, gives each ephemeral 8 sightings at once and one more each 250 ms. A real initiator sends one ephemeral a handful of times (a retransmit a second, at most three cookie rebuilds). The table applies only to Inits without a cookie valid for their source; those with one are limited per source as above. Past its budget a direct Init is not counted toward the load threshold. The ephemeral key is not authenticated, so a replayer can spend the real initiator's budget; an over-budget Init is therefore not simply dropped:
   - each source address and port may send 2 of them at once, then one per second; past that they are dropped;
   - under load, it gets a cookie, and the initiator's retry with that cookie is judged by the cookie;
   - not under load, up to 16 a second (all sources together) are handled like any Init, so a stale replay meets the timestamp gate and a real retransmit gets its handshake;
   - past that allowance it is answered as a stale Init would be: a cookie without `obf_psk`, nothing with it.

   A new ephemeral always gets a full budget (a collision only resets the slot to full).

   **Size.** The reply is never larger than the Init it answers: 41 bytes plain. With `obf_psk` it is masked like every other handshake datagram, with padding drawn uniformly up to 512 bytes on the wire (or the Init's length if that is smaller); with traffic-defense buckets it is padded to a bucket drawn from those that fit under that bound, else under the Init's length.

   **Not covered.**
   - Relayed handshakes: their source is the relay, so a cookie proves nothing. They keep the timestamp gate's silent drop and are never asked for a cookie.
   - The handshake fragment reassembler runs before the cookie check, so its state is not covered by "no state". It is bounded: at most 256 reassembly sessions (`MAX_REASSEMBLY_SESSIONS`, [`crates/yip-wire/src/fragment.rs`](../crates/yip-wire/src/fragment.rs)).
   - Under load, a replayed captured Init (from any address) still gets cookie replies, over-budget replays included: 2 at once per source address and port, then 1 a second, so the total grows with the number of source ports. `mac1` cannot tell a replay.
   - The load counter is global: a flood makes every honest initiator pay the extra round trip while it lasts.
   - A sender with many source ports gets a cookie budget per port, and its own ports that share a slot refill each other on eviction, so cycling enough ports it can resend its cookies for their whole lifetime: its rate of full handshakes is bounded by its bandwidth, not by the table.
   - Replaying one captured Init does not cross the load threshold, but a prober holding about 16 or more different captured Inits (128 per second at 8 sightings each), or one that adds them to real load, can still put the node past it and then get cookie replies, `obf_psk` or not. Past about 4096 different captures they evict each other in the sighting table and the limit stops binding.
   - Under `obf_psk`, a sender cycling many source ports can use up the 16-a-second allowance for over-budget Inits. An initiator whose ephemeral is being replayed meanwhile gets through only once the replays stop, the node comes under load (it then gets a cookie), or it draws a fresh ephemeral: up to 90 s per attempt; an observer fast enough to beat each new Init can repeat it. With a relay configured, the initiator moves there with a fresh key. Someone spoofing the initiator's own address and port can spend that address's over-budget allowance.

---

## 9. Decentralized Threshold PKI & FROST Consensus Quorum

To eliminate operational friction and single-point-of-compromise vulnerabilities inherent in centralized or offline root authorities, `yip` implements a decentralized **Threshold Certificate Authority** (*t*-of-*n*) grounded in **RFC 9591 Flexible Round-Optimized Schnorr Threshold (FROST)** signatures.

```mermaid
flowchart TD
    subgraph ThresholdCA ["Decentralized Threshold CA Quorum (t-of-n)"]
        Coord["ROAST Coordinator Gateway<br/>(yip-ca serve --role coordinator)<br/>Maintains Nonce Pools & Aggregation"]
        S1["Signer 1<br/>KeyPackage 1<br/>EphemeralNonceVault"]
        S2["Signer 2<br/>KeyPackage 2<br/>EphemeralNonceVault"]
        Sn["Signer n<br/>KeyPackage n<br/>EphemeralNonceVault"]

        S1 -- "Preprocessed Nonces" --> Coord
        S2 -- "Preprocessed Nonces" --> Coord
        Sn -- "Preprocessed Nonces" --> Coord
    end

    Client["Mesh Node (yipd)<br/>Self-Certifying Identity"]

    Client -->|"1. EnrollRequest (CSR + PoP)"| Coord
    Coord -->|"2. Round2SignRequest (Single RTT)"| S1 & S2
    S1 & S2 -->|"3. Round2SignResponse (Shares)"| Coord
    Coord -->|"4. Aggregate 64-byte Ed25519 Sig"| Coord
    Coord -->|"5. Standard Wire-Identical Cert"| Client
```

### Dual PKI Topology & Wire Compatibility Invariant

`yip` supports two distinct operational modes for Certificate Authorities:
1. **Offline Single-Signer CA**: Master private scalar $sk$ stored air-gapped on an administrative host (`yip-ca sign-cert`).
2. **Decentralized Threshold CA**: Secret scalar is partitioned into *n* Shamir secret shares across independent daemons (`yip-ca serve --role signer`).

**The Wire Compatibility Invariant**:
Under Schnorr threshold signatures (RFC 9591 §5.2), partial signature shares $z_i = d_i + (e_i \cdot \rho_i) + \lambda_i s_i c$ aggregate linearly:

$$z = \sum_{i \in S} z_i \pmod \ell$$

The resulting signature pair $(R, z)$ is a standard 64-byte Ed25519 signature verifying under group public key $Y = s \cdot B$.

> [!IMPORTANT]
> **Byte-for-Byte Wire Compatibility**: Certificates emitted by a threshold quorum are bit-for-bit indistinguishable from certificates issued by a single-signer CA. The verifier in `crates/yip-membership/src/cert.rs::verify_cert`, the data-plane handshake in `bin/yipd/src/handshake.rs`, and rendezvous relay registration require zero modifications or protocol forks.

### RFC 9591 FROST(Ed25519, SHA-512) Ciphersuite

The threshold engine uses `frost-ed25519 v3.0.0` over Edwards25519 with SHA-512 transcript hashing:
- **Group Elements**: Compressed 32-byte Edwards points.
- **Scalars**: 32-byte integers modulo $\ell = 2^{252} + 27742317777372353535851937790883648493$.
- **Hardened Dependencies**: Pinned against CVE-2025-58359 threshold-drift vulnerabilities.

### Single-Round (1-RTT) Preprocessed Nonce Pools

Standard FROST requires two interactive rounds: Round 1 (commitment exchange) and Round 2 (partial signature emission). Across WAN networks, 2-RTT signing doubles latency and increases susceptibility to packet loss.

`yip-ca` collapses online enrollment into **1-RTT single-round signing** via preprocessed nonce pools:

```mermaid
sequenceDiagram
    autonumber
    participant S as Signer Daemons (P_1..P_n)
    participant C as Coordinator Gateway
    participant N as Enrolling Node (yipd)

    Note over S,C: Offline / Continuous Background Preprocessing
    S->>S: Generate Nonces (d_i, e_i) & Commitments (D_i, E_i)
    S->>C: RegisterCommitments(batch of 16 nonces)
    Note over C: Coordinator caches pool of valid SigningCommitments

    Note over N,C: Single-Round Online Certificate Enrollment
    N->>C: EnrollRequest(Node Identity, MemberSign, NetworkID, CSR PoP)
    Note over C: Validate CSR PoP & Assemble SigningPackage
    C->>S: Round2SignRequest(session_id, SigningPackage, nonces)
    Note over S: Atomic take_once() from EphemeralNonceVault & Policy Check
    S->>C: Round2SignResponse(session_id, SignatureShare)
    Note over C: Verify shares & Linear Aggregation
    C->>N: EnrollResponse(Standard 64-byte Ed25519 Cert)
```

### ROAST Asynchronous Coordinator State Machine

To prevent slow or malicious signers from stalling certificate issuance, the coordinator wraps FROST signing sessions in the **ROAST (Robust Asynchronous Schnorr Threshold)** algorithm:

```mermaid
stateDiagram-v2
    [*] --> Idle: Coordinator Listening
    Idle --> Inspecting: Incoming EnrollRequest
    Inspecting --> SelectQuorum: CSR Proof-of-Possession Valid
    Inspecting --> Idle: Malformed / Invalid PoP

    SelectQuorum --> AwaitingShares: Dispatch Round2SignRequest to t Signers

    AwaitingShares --> Aggregate: Received t Valid SignatureShares
    AwaitingShares --> ReassignQuorum: Signer Timeout / Malformed Share (Identifiable Abort)

    ReassignQuorum --> AwaitingShares: Mark Culprit Byzantine, Select Alternate Signer

    Aggregate --> Delivered: Compute Combined (R, z) & Emit Cert
    Delivered --> Idle: Refresh Nonce Stock
```

- **Identifiable Aborts**: If a signer returns an invalid partial signature, `frost_ed25519::verify_signature_share` pinpoint-identifies the dishonest participant (`Error::culprit()`), allowing the coordinator to log the fault, mark the signer Byzantine, and substitute an alternate responsive signer without restarting the enrollment session.
- ***n* - *t* Fault Tolerance**: The system guarantees liveness as long as any *t* honest signers are reachable.

### Single-Use Ephemeral Nonce Vault

In virtualized or cloud environments, VM snapshots, live migrations, and container crash-restarts present a catastrophic threat to threshold Schnorr signatures: if a signer rolls back its state and signs a distinct message with an identical nonce pair $(d_i, e_i)$, an attacker can solve for the signer's long-term private share $s_i$.

`yip-ca` limits this with `EphemeralNonceVault` (#566):
1. **Locked memory**: the secret nonces live in a fixed slab of 32 slots in an anonymous mapping of their own, locked into RAM (`mlock`) and left out of core dumps (`MADV_DONTDUMP` on Linux, `MADV_NOCORE` on FreeBSD/DragonFly, `MAP_CONCEAL` on OpenBSD), so they are not written to swap or a dump (hibernation saves locked pages too). A signer that cannot lock it refuses to start unless `--allow-unlocked-memory true`.
2. **Boot epoch**: at startup the vault draws a 128-bit CSPRNG `boot_epoch_id`. A nonce slot from another epoch (before a restart) is refused.
3. **Single use (`take_once`)**: a nonce is moved out of its slot when it signs, and the slot is zeroed at once. The whole slab is zeroed, unlocked and unmapped when the signer stops (SIGTERM, SIGINT or a closed coordinator connection).

What this does not cover: a restored VM snapshot restores the vault and its `boot_epoch_id` with it, so it is not protection against snapshot rollback; SIGKILL or a crash skips the final wipe (the pages were never swapped or dumped, and the kernel frees them); and the copies of a nonce on the stack while it is generated, moved into its slot and read back out to sign are not in the locked slab (frost wipes the value where it is finally dropped, not the stack slots a move left behind).

### Proactive Polynomial Refresh & Lost-Share Repair

To protect long-lived quorums against mobile adversaries who compromise signers sequentially over time, `yip-ca` supports zero-knowledge proactive share refreshing:
- **Zero-Knowledge Refresh Polynomials**: Signers exchange zero-constant polynomials $f_i(0) = 0$. Each signer updates its secret share $s_i' = s_i + \sum \delta_{j \to i}$, completely invalidating all historical shares while leaving the group verifying key $Y$ strictly invariant.
- **Lost-Share Repair**: If a signer suffers hardware failure or data corruption, an online repair ceremony allows *t* active signers to construct a replacement share for the restored node without reconstructing the root secret.

### Zero-Touch Background Renewal in yipd (70% TTL)

Nodes running `yipd` with `threshold_ca_server` configured eliminate manual certificate renewal overhead:

```mermaid
flowchart LR
    subgraph yipd ["yipd Background Monitor"]
        Check["Periodic Tick<br/>Measure Cert Lifetime"]
        Check -->|"< 70% TTL"| Sleep["No Action<br/>Continue Fast Datapath"]
        Check -->|">= 70% TTL"| Renew["Non-Blocking Online Renewal<br/>RPC to threshold_ca_server"]
        Renew --> Success["Atomically Update Memory Cert<br/>& Overwrite Disk File"]
    end
```

- **Non-Blocking Background Renewal**: Initiated during event loop ticks without interrupting active data-plane packet forwarding or kernel-bypass queues.
- **Fail-Safe Grace Window**: If the coordinator or threshold quorum is transiently unreachable at 70% TTL, `yipd` logs a warning and retries smoothly across the remaining 30% validity window.
- **Operator Observability**: Real-time status and manual rotation are exposed via `yipd cert status` and `yipd cert renew` over the UNIX domain control socket.

---

*For further implementation details, inspect the source implementations in [`crates/yip-io`](../crates/yip-io), [`crates/yip-crypto`](../crates/yip-crypto), [`crates/yip-transport`](../crates/yip-transport), [`crates/yip-membership`](../crates/yip-membership), and [`bin/yip-ca`](../bin/yip-ca).*
