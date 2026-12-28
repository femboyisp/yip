# Roadmap

Where yip is and where it's going. Honest about status — nothing here is checked off unless
it's merged with tests. Dates are deliberately absent; work is shipped as it is completed and rigorously verified.

## Done (merged, with integration tests on both I/O drivers)

- **Zero-allocation PQNoise state machine & BLAKE3 migration (#200)** — replaced `snow`, `blake2` (v0.10.6),
  `hkdf`, and `hmac` across the workspace with a native post-quantum Noise state machine
  (`PQNoise_IKpsk2_25519_MLKEM768_ChaChaPoly_BLAKE3` by default), using single-pass BLAKE3 Keyed XOF
  ratchets (`0x01` MixKey, `0x02` MixKeyAndHash, `0x03` Split, `0x04` Rekey). Zero heap allocations on the
  handshake path, stack-based ML-KEM-512 decapsulation, standard Noise IK token semantics (`se` = $DH(s_i, e_r)$),
  v2 BLAKE3 overlay IPv6 addressing (`fd00::/8`), and 128-bit BLAKE3 rendezvous registration authentication.
- **XDP mode control & telemetry (#186)** — driver mode
  changes at run time (`ControlCmd::SetXdpMode`, `yipctl xdp set`) and status
  (`ControlCmd::GetXdpStatus`, `yipctl xdp status`), exposing kernel Netlink and BPF attachment flags
  (`generic`/SKB, `native`/DRV, `offload`/HW), UMEM slab allocation metrics, fill ring drops, and
  RX/TX ring drop counters.
- **On-demand epoch rekeying and crypto session status (#185)** — real-time cryptographic
  session inspection (`ControlCmd::GetCryptoStatus`, `yipctl crypto status`) and on-demand session
  rekeying (`ControlCmd::TriggerRekey`, `yipctl crypto rekey`), exposing active epochs, key ages,
  rekey in-flight states, monotonic transmit sequence counters, and anti-replay window bounds
  (`replay_floor`..`replay_latest`).
- **Data plane + FEC transport** — encrypted L2/L3 tunnel over systematic Reed–Solomon-FEC
  UDP transport, streaming rateless RLNC (fountain coding; library only, `yipd` does not use it), poly-vector SIMD Galois Field engine
  (GFNI, AVX-512BW, AVX2, SSSE3, ARM NEON, Wasm SIMD128), batched `sendmmsg`/`recvmmsg`,
  `UDP_SEGMENT` GSO, 64 KB TUN GSO/GRO superpacket offload, deadline-based FEC reassembly eviction
  with trailing symbol tombstoning, zero-allocation egress buffer scavenging under obfuscation,
  wire-auth 64-bit counter-bound FEC reassembly with pre-AEAD anti-replay gating, and
  bidirectional flow accounting in the traffic classifier (#11).
- **Multi-core throughput & kernel-bypass** — multi-queue TUN worker sharding (`IFF_MULTI_QUEUE`),
  core-pinned flow hashing, per-shard interleaved counters, circular replay windows,
  per-core UMEM slab partitioning with vectorized ring recycling (#172), configurable lazy on-demand paging vs `MAP_POPULATE` and `mlock` page pinning (#173),
  and tunable 32/64/128-datagram syscall burst sizing in `BatchUdpSocket` (#173). The AF_XDP
  data path (`driver=xdp`, #537) is opt-in; in copy mode it is expected to be slower than the kernel socket.
- **Control plane & mesh routing** — multi-peer routing, self-certifying key-derived addresses
  (`fd00::/8`), rendezvous NAT hole-punching with blind relay, CA-gated gossip discovery with
  relayed convergence, dynamic peer management, and headless daemon operation via UNIX domain
  control socket (`yipctl`).
- **Anti-DPI transports & verification panel** — 4 transport modes (`raw/obf`, `quic`, `tls`,
  `relay` Trojan front), REALITY TLS 1.3 browser mimicry with ML-KEM-768 hybrid key exchange,
  authenticated relay discriminator (constant-time BLAKE3-MAC), and an industry-standard
  5-engine DPI verification panel (nDPI, tshark, Suricata, Zeek, Snort 3) with CI gating.
- **Session security & anti-replay** — ~120 s rekey with epoch overlap; per-epoch data-plane
  obfuscation key rotation; handshake anti-replay (TAI64N freshness gating); signed rendezvous
  registration; authenticated endpoint roaming.
- **Quality gates & maintainability** — 90% control plane line-coverage floor in CI; widened
  mutation testing (`cargo mutants`) across logic crates (`yip-wire`, `yip-transport`, `yip-crypto`, `yip-obf`, `yip-membership`, `yip-rendezvous`) with 100% caught/equivalent rate and bounded linear-probing execution guards; modularized `peer_manager` and
  `yip-utls/src/stream/`.
- **Real WAN benchmark harness & ephemeral AWS multi-region testing (#109)** — automated, reproducible
  WAN benchmarking suite across cloud VPSes and ephemeral multi-region AWS EC2 instances, comparing
  baseline IP, yip (RS-FEC), WireGuard, and OpenVPN under real network conditions and injected packet
  loss, started by hand through GitHub Actions.
- **Post-quantum hybrid handshake (`Noise_IKpsk2` + ML-KEM-512) (#9b, PR #152)** — single-RTT
  quantum-resistant key exchange pairing FIPS 203 ML-KEM-512 with classical X25519 DH (the default is now ML-KEM-768; 512 and 1024 are selectable). Fits strictly
  under `OBF_MTU_BUDGET = 1200` bytes with deadlock-free outer framing, FIPS 203 Section 7.2 modulus
  validation, IND-CCA2 implicit rejection, zero allocations in the data plane, and ~120s ephemeral
  rotation.
- **Phase 3 rigor, benchmarks & wire format ceremony (#148)** —
  deterministic wire format and cryptographic ceremony diagram generator (`crates/yip-bench/generate-wire-format.py` ->
  `assets/wire-format.svg`) with CI gating, 100.0% mutation test score across 1,020 mutants (0 missed
  across `yip-wire`, `yip-crypto`, `yip-transport`, `yip-obf`, `yip-membership`, `yip-rendezvous`),
  and academic literature review synthesized in `README.md`.
- **MTU-aware packetization & in-band PLPMTUD (#59)** — effective shard length wire-trimming ($L_{\text{eff}} = \min(\text{object\_size}, \text{symbol\_size})$)
  collapsing 1400–1500B packets into $k = 1$ single-symbol objects, TUN device `SIOCSIFMTU` configuration (`--mtu 1400`),
  and RFC 8899 PLPMTUD 4-tier probe ladder (`1120`, `1320`, `1400`, `1530`) with roaming and blackhole floor fallback.
- **SipHash-1-3 & zero-alloc wire header auth (#58)** — streaming multi-slice SipHash-1-3 coverage authentication
  and stack-allocated keystream generation (`header_mask`), slashing scalar MAC CPU by ~45% and eliminating
  intermediate heap allocations on data-plane framing.
- **Data-plane windowed loss, multi-contender harness & bench polish (#11)** — exact per-class windowed loss fractions ($L_{\text{class}} = M_{\text{class}} / S_{\text{class}}$ in $(H_{\text{prev}}..H_{\text{curr}}]$), 4096-entry synchronized loss detection window matching sent-log capacity, bounded spurious NACK drop invariants, 8-contender comparison matrix and netns runners (yip, WireGuard, AmneziaWG, OpenVPN, n2n, ZeroTier, Tailscale, NetBird), dual TCP & UDP-under-loss evaluation, and configurable 1000-ping variance tightening.
- **Traffic-analysis defense (DAITA & AmneziaWG recipes, #11 / Sub-project #4)** — DAITA discrete packet size bucketing (`round_to_bucket`), stochastic decoy bursts with zero-allocation wire generation (`obf_scratch`), bounded egress micro-jitter queue (up to 1,024 packets with flush-oldest overrun protection), and event-loop poll timeout clamping (`next_scheduled_egress_delay_ms`).
- **Zero-friction distribution & packaging (#147)** — standalone, statically linked musl binaries (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`) with zero dynamic runtime dependencies, multi-arch GitHub Actions and Forgejo automated release pipelines generating tarballs with detached `SHA256SUMS`, production multi-stage Dockerfile (`ghcr.io/femboyisp/yipd` and `yip-rendezvous`), turnkey POSIX `install.sh` with architecture detection, checksum verification, and init auto-detection, hardened multi-init service suite in `contrib/` (systemd with `LimitMEMLOCK=infinity`, capability bounding, and strict sandboxing; OpenRC; and runit), and `cargo-binstall` package metadata integration.
- **Per-core UMEM slab allocation & AF_XDP multi-worker scaling (#172)** — isolated `UmemSlab` partitions eliminating centralized free-list contention, lock-free batch chunk recycling between Completion and Fill rings, and vectorized ring slice copying, exercised by the userspace `af_xdp_scale` microbenchmark (no AF_XDP socket or NIC; not the `driver=xdp` data path).
- **Zero-allocation FEC reassembler hot path (#171, PR #176)** — eliminated per-packet heap allocations, `HashMap` lookups, and intermediate `Vec<Vec<u8>>` cloning in `FecReassembler::push()`. Pre-allocated contiguous object buffers with a 256-bit bitset (`seen_mask: [u64; 4]`), zero-alloc in-place systematic delivery via buffer slicing (`mem::take` & `truncate`), in-place Cauchy Reed-Solomon packet loss repair (`reconstruct_missing_sources` & `decode_source_into`) avoiding `Vec<Vec<u8>>` heap matrix allocations, and bounded flat open-addressing slot table (`ObjectTable`) with SplitMix64 fast hashing and backward-shift deletion with zero tombstones. Achieved 3.1x faster reassembly on clean $K=1$ (117 ns), 4.0x on clean $K=3$ (173 ns), and 1.65x on packet loss recovery (632 ns).
- **Comprehensive documentation overhaul & landing page architecture (#170, PR #175)** — transformed repository landing page into an accessible, structured guide with clear "What is yip?", "When to use / when not to use", simplified quickstart, audience-specific pathways, CA key management guidance, standardized default port 443 (with 8443 unprivileged fallback), and 6 standalone guides in `docs/` (`01-getting-started.md`, `02-configuration.md`, `03-architecture.md`, `04-security-and-threat-model.md`, `05-benchmarking-and-performance.md`, `06-troubleshooting.md`, plus `motivation.md`).
- **Decentralized Threshold CA Quorum via RFC 9591 FROST Ed25519 & ROAST (#39, PR #180)** — online threshold Certificate Authority daemon (`yip-ca serve --role coordinator` / `--role signer`, `yip-ca enroll`, `dealer-gen`) coexisting alongside offline CA root sets. Employs RFC 9591 FROST(Ed25519, SHA-512) and ROAST asynchronous coordination to tolerate up to *n* - *t* delayed or Byzantine signers without liveness stalls, pre-cached 1-RTT nonce pools, memory-locked (`mlock`) ZeroizeOnDrop ephemeral nonce vault bound to 128-bit CSPRNG boot-epoch IDs, CVE-2025-58359 threshold-drift defense, online lost-share repair, and automated zero-touch 70% TTL background rotation inside `yipd`.
- **Unified Rust SDK Facade Crate (`yip-mesh`) & Crates.io Publishing Suite** — unified top-level facade library (`yip-mesh`) providing modular feature flags (`crypto`, `wire`, `transport`, `membership`, `device`, `io`, `rendezvous`, `obf`, `utls`, `ca`, `full`) and docs.rs documentation metadata across the 13 workspace crates.
- **Live mesh routing table & interactive topology discovery (#183)** — live routing table queries (`ControlCmd::GetRoutes`) and interactive topology graph projection (`ControlCmd::GetTopology`) over UNIX domain control socket and CLI (`yipctl routes`, `yipctl topology`), mapping peers into latency categories (`Optimal`, `Normal`, `Elevated`) and computing next-hop metrics and MTU budgets.
- **Split-tunnel CIDR, domain, and application route bypass control (#184)** — dynamic traffic bypass rule management (`ControlCmd::GetSplitTunnelStatus`, `ControlCmd::SetSplitTunnelConfig`, `yipctl split <status|set>`) with zero-allocation bitmask subnet filtering in `PeerManager::on_tun_dispatch` for IPv4 and IPv6 traffic.
- **Path tracing and echo probes (#187, #558)** — `yipctl trace` sends one echo probe over the peer's encrypted session and reports the hop to it (direct, or through its relay) with the measured round trip; `yipctl ping` sends up to 20 probes and reports each reply's round trip, min/avg/max/stddev, and loss from probes that timed out. A peer without a session is not probed.
- **Prometheus & OpenTelemetry telemetry exposition (#188)** — native Prometheus 0.0.4 text format exposition and OpenTelemetry mesh telemetry (`ControlCmd::GetMetrics`, `yipctl metrics`), lock-free atomic `MetricsRegistry` in `yipd`, and embedded zero-dependency HTTP/1.1 scraper endpoint (`--metrics-listen <ADDR>`, `GET /metrics`, `GET /healthz`).

- **0.3.0** — details in the [changelog](CHANGELOG.md):
  - Joining and names: self-hosted coordination service with join tickets (`yip-ctrl`, #370), device names and a DNS stub with split DNS (#383).
  - Getting through: NAT classification and symmetric-NAT port prediction (#568), two relays per network, exit routes with `allowed_ips = 0.0.0.0/0, ::/0`.
  - Data plane: `driver=xdp` over AF_XDP rings (#531), sharding with obfuscation, rendezvous and mesh (#368), bit error rate tests (`yipctl bert`).
  - Hardening: stateless handshake cookies (#566), a seed of its own for each node's ML-KEM key, fuzzing in CI (#489).
  - Packaging: signed APT and DNF repositories, Void, OpenWrt, Nix, and multi-arch container images.

## Now

- **Multi-platform native drivers** — macOS (utun, #571) and Windows (Wintun, #555) for `yipd` itself.

## Next

- **REALITY P256/P384 server-side KEX + HTTP/2 decoy (#84)** — broadening cipher suites and HTTP/2 decoy multiplexing.

## Later

- **Onion routing / multi-hop mixnet extensions** — multi-hop anonymity overlays.

## Not goals (for now)

- A hosted service. This repository is the protocol and the daemon; desktop and mobile apps live in
  [`yip-client`](https://github.com/femboyisp/yip-client).
- Always-on anonymity — traffic-analysis defense and onion routing are opt-in dials, not
  costs everyone pays.

The full backlog lives in the [issue tracker](https://github.com/femboyisp/yip/issues).
