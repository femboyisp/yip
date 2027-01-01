# yip-bench — benchmark harness

Hot-path micro-benchmarks (via Criterion) and a `tc netem` latency/loss harness
comparing yip against kernel WireGuard.

## Quick run

```sh
# Micro-benchmarks (no privileges needed)
cargo bench -p yip-bench

# Full netem comparison (root required — creates netns, TUN, tc rules)
cargo test -p yip-bench --test netem_bench -- --nocapture --test-threads=1
# or the standalone script:
sudo bash crates/yip-bench/tests/run-compare.sh

# High-precision 1000-ping sweep (0.1 % loss resolution instead of 1 %):
sudo PING_COUNT=1000 PING_INTERVAL=0.005 bash crates/yip-bench/tests/run-compare.sh
```

---

## Hot-path micro-benchmark results

Environment: AMD Ryzen 5 7640U, kernel not recorded · `cargo bench -p yip-bench`

| Benchmark | Median ns/op | Notes |
|---|---|---|
| `aead_seal_1300` | ~634 ns | ChaCha20-Poly1305 seal (`ring` backend), 1300-byte payload (RESULTS.md, "Fast AEAD") |
| `aead_open_1300` | ~1 284 ns | **seal + open** (counter must advance to avoid replay rejection); open alone ≈ 0.65 µs (RESULTS.md, "Fast AEAD") |
| `wire_frame_1300` | not recorded | Header serialise + SipHash auth tag + keyed header-protection XOR. No raw output committed (#561) |
| `wire_deframe_1300` | not recorded | Inverse of frame. No raw output committed (#561) |
| `transport_encode_1300` | ~320 ns | Reed–Solomon FEC encode over GF(256), Default class R=1 (P+Q XOR scheme — the common steady-state path) (RESULTS.md, "P+Q fast-path FEC"). ARQ-eligible/Bulk classes use the general Cauchy scheme instead, ~1.3 µs at K=2, R=1 (RESULTS.md, "Throughput 4a"); non-ARQ R=2 uses the P+Q scheme (`fec_encode_r2_pq`, ~1.88 µs at K=3, RESULTS.md) |

> [!NOTE]
> These figures are current as of the P+Q fast-path and `ring`-AEAD passes.
> `transport_encode_1300` in particular has moved twice: RESULTS.md records the
> original RaptorQ encoder at ~26 µs; the #50 swap to a hand-rolled systematic
> Reed–Solomon codec over GF(256) (general Cauchy scheme) brought it to
> **~1.3 µs**; the #51 P+Q fast path (a pure-XOR "RAID-5" row for the common
> R=1 case) brought the default-class path further down to **~320 ns**. See
> `RESULTS.md` for the full before/after history on each pass.

### Honesty note on `aead_open_1300`

The ~1 284 ns figure measures **seal then open** in a single Criterion iteration.
The benchmark does this because the AEAD session maintains a sliding anti-replay
window keyed on the sender's nonce counter: replaying the same ciphertext without
advancing the counter would be rejected as a replay attack.  The true cost of
`open` alone is approximately **0.65 µs** (the ~1 284 ns minus the ~634 ns seal).
The benchmark comment in `benches/hotpath.rs` explains this in detail.

---

## yip vs kernel WireGuard — netem loss comparison

The headline result:

> **yip's RS FEC recovers nearly all injected packet loss — for a ~0.2 ms
> latency premium over WireGuard — while WireGuard, which has no FEC, passes the
> loss straight through.**

At 10 % injected loss, yip showed ~1 % effective loss; WireGuard showed ~17 %
(RESULTS.md, "netem loss sweep").  The latency cost is negligible: yip's
RTT tracks WireGuard's to within ~0.2 ms (both dominated by the 10 ms netem
delay), so the FEC encode/decode pipeline is effectively free on the wire.

> **Build note (important):** these figures require a **release** `yipd`.  yipd's
> FEC data path is far slower compiled without optimizations (the GF(256)
> matrix math dominates), which throttles throughput and adds per-packet
> latency — a build-mode artifact, not FEC cost.  The
> harness and CI now build `--release`, so the comparison against in-kernel
> WireGuard is apples-to-apples.

The effective-loss law (expected values; a single 100-ping sample scatters around
these): with independent per-direction loss *p* and proactive repair symbols, yip
effective loss ≈ *p*² (only the residual that escapes FEC recovery survives);
WireGuard, which has no FEC, passes loss through at roughly *p* up to the
bidirectional bound 1 − (1 − *p*)² (a round-trip ping must deliver on both hops).
At *p* = 10 % that band is ≈ 10–19 %; the committed table below shows WireGuard at
17 % and yip at 1 % — read the **gap** between the columns, not the exact per-cell
value.

### Latest sweep

The table below comes from the most recent run of `tests/run-compare.sh` with a
**release** `yipd`.  The harness overwrites `RESULTS.md` each time it runs; the
figures here are from the committed baseline run (2026-06-30, AMD Ryzen 5 7640U dev box;
the run recorded no kernel version, and `run-compare.sh` sets no MTU):

| injected % | yip effective loss | WG effective loss | yip RTT (ms) | WG RTT (ms) |
|---|---|---|---|---|
| 0 % | 0 % | 0 % | 10.54 | 10.32 |
| 1 % | 0 % | 2 % | 10.57 | 10.33 |
| 3 % | 0 % | 4 % | 10.54 | 10.36 |
| 5 % | 0 % | 8 % | 10.55 | 10.39 |
| 10 % | 1 % | 17 % | 10.54 | 10.34 |

Measurement: `ping -c 100 -i 0.05 -W 1`; netem: `loss X% delay 5ms` applied
symmetrically to both veth ends.  100 pings per data point — stochastic, and
each cell can only move in 1 % steps, so expect run-to-run scatter at low loss
rates.

For high-precision evaluation, running with `PING_COUNT=1000` (which automatically
defaults `PING_INTERVAL=0.005` / 5 ms) gives 0.1 % resolution, reduces sampling
noise, and preserves fractional loss percentages (e.g. 0.2%, 1.5%):

```sh
sudo PING_COUNT=1000 PING_INTERVAL=0.005 bash crates/yip-bench/tests/run-compare.sh
```

See `RESULTS.md` for the raw output from the most recent automated run.

---

## scp throughput under loss

`tests/run-scp-compare.sh` (driven by the `scp_throughput_comparison` test) copies
a **20 MB** file with `scp` across each tunnel under `tc netem` loss of 0/5/10 %,
times the transfer, and reports MB/s.  Each transfer is wrapped in `timeout 120`;
a timeout or failure records 0 MB/s rather than failing the harness.  `scp` layers
its own SSH AEAD on top of *both* tunnels equally, so the SSH crypto cost cancels
out of the comparison — what differs is how each tunnel carries TCP under loss.

The hypothesis under test: yip's RS FEC masks loss from TCP, while WireGuard's
TCP sees real retransmits + congestion backoff.

### Results

No raw output from this run is committed, so its figures were removed (#561). Re-run `sudo bash crates/yip-bench/tests/run-scp-compare.sh` to measure.

(Setup used by the harness: 20 MB payload; netem `loss X% delay 5ms` symmetric
on both veth ends; sshd on port 2222; release `yipd`.  Single-stream scp over a
10 ms RTT path varies a lot from run to run.)

### What the comparison isolates

1. **Clean link.** WireGuard is in-kernel and has no FEC; yip is single-threaded
   userspace, seals + FEC-encodes every packet, and runs a smaller inner MTU
   (see below).  The 0 % row shows what the FEC pipeline costs on a link
   that does not need it.

2. **Under loss.** yip's FEC repair symbols are meant to hide drops from TCP so
   it backs off less; WireGuard passes every drop to TCP, which triggers
   congestion backoff.  The 5 % and 10 % rows show how much of that difference
   reaches scp throughput.

`run-scp-compare.sh` sets no TUN MTU, so `yip0` runs at yipd's default (1400,
`DEFAULT_TUN_MTU` in `bin/yipd/src/tunnel.rs`) and `wg0` at WireGuard's.  Two
other harnesses, `run-pipeline-compare.sh` and `yip-iperf-solo.sh`, set `yip0` to
MTU 1184: when FEC symbols were a fixed 1200 bytes, a sealed packet (+16-byte AEAD
tag) then fit one symbol (`inner + 16 ≤ 1200`), so each TCP segment stayed one
source symbol.

---

## UDP loss recovery: yip vs UDPspeeder

`tests/run-fec-compare.sh` (driven by the `udp_loss_recovery_comparison` test) is
the **FEC-vs-FEC headline**. UDPspeeder is yip's closest competitor — both add
rateless/blockwise FEC over UDP to recover packet loss. This harness measures
raw UDP **delivered-loss** with a pure-UDP sequenced blaster (`udp_tx.py` /
`udp_rx.py`: send *N* seq-numbered datagrams, count unique sequence numbers at
the receiver) across three transports under the same netem loss:

- **bare-link** — straight veth, no FEC (the loss floor)
- **UDPspeeder** — Reed-Solomon FEC forwarder, `f20:10` (20 source : 10 repair)
- **yip** — RS-FEC tunnel (release `yipd`)

A pure-UDP blaster is required because iperf3 needs a TCP control channel even in
`-u` mode, so it cannot traverse a UDP-only forwarder like UDPspeeder.

### Results

The harness sends N = 20000 packets at 4000 pps; netem `loss X% delay 5ms`
symmetric on both veth ends.

No raw output from this run is committed, so its figures were removed (#561). Re-run `sudo bash crates/yip-bench/tests/run-fec-compare.sh` to measure.

### Reading the output

The bare-link column is the control: it should deliver about `100 − loss`%,
which shows the netem impairment is real. The two FEC columns then show how much
of that loss each transport recovers. Read each FEC column's **gap from the bare
column**, not the last decimal between the two FEC columns. The two are not the
same kind of tool: yip is a full encrypted L2/L3 VPN, while UDPspeeder is a
loss-hiding UDP relay with no tunneling or crypto of its own.

---

## Throughput matrix: yip vs WireGuard vs OpenVPN vs n2n

`tests/run-iperf-compare.sh` (driven by the `iperf_throughput_comparison` test)
sets up each full-IP tunnel in its own netns pair and, at each loss rate, runs
`ping -c 50 -i 0.1` (effective loss + RTT) and `iperf3 -c <tun> -t 8` (TCP
Mbit/s). The contenders:

- **yip** — RS-FEC tunnel (release `yipd`), TUN MTU 1420 (`YIP_MTU`, default in `tests/contenders-lib.sh`)
- **WireGuard** — in-kernel, no FEC
- **OpenVPN** — TLS p2p TUN, **AES-256-GCM** (AEAD) via peer-fingerprint mode
  (self-signed EC certs, no PKI) — its real deployed data channel, not legacy CBC
- **n2n** — v3 supernode + 2 edges, TAP overlay. One TAP data plane serves both
  L2 and L3, so it is measured **once** (not split into two fabricated columns).

### Results

The harness applies netem `loss X% delay 5ms` symmetrically.

No raw output from this run is committed, so its figures were removed (#561). Re-run `sudo bash crates/yip-bench/tests/run-iperf-compare.sh` to measure.

### What the matrix compares

1. **Clean link.** WireGuard runs in-kernel with no FEC; the userspace tunnels
   pay context switches, and yip also seals + FEC-encodes every packet
   single-threaded. On a link that does not need FEC, FEC is pure cost; the 0 %
   rows show how large that cost is. Single-stream TCP over a 10 ms RTT path is
   noisy, so compare trends rather than single cells.

2. **Under loss.** None of WireGuard, OpenVPN or n2n has FEC, so every drop
   reaches TCP. yip's RS repair symbols are meant to reconstruct drops before
   TCP sees them. The ping columns (effective loss, RTT) and the iperf3 column
   show whether that holds and what it costs in latency.

For committed multi-run figures over a real WAN path, see "Real-world WAN
benchmarks" below.

---

## Comparative mesh & VPN contender matrix

The benchmark harness evaluates and compares yip against contemporary VPN, mesh, and FEC network transports. Below is an architectural breakdown of each contender, how they operate in the benchmark environment, and how their design maps to yip:

| Contender | Execution Context | Encapsulation & Protocol | Cryptography | Loss Recovery (FEC) | NAT Traversal / Control Plane |
|-----------|-------------------|--------------------------|--------------|---------------------|-------------------------------|
| **yip** | Userspace (`yipd`) | UDP tunnel (TUN; MTU 1420 in the netns harnesses, `YIP_MTU`), custom framed wire format | ChaCha20-Poly1305 + SipHash-1-3 | Proactive Reed–Solomon over GF(256) + Reactive ARQ | Rendezvous + gossip discovery + blind relay |
| **WireGuard** | In-kernel module (`wireguard`) | UDP (L3 TUN, MTU 1420), Noise IKpsk2 | ChaCha20-Poly1305, Curve25519, BLAKE2s | None | Static cryptokey routing |
| **WireGuard-Go** | Userspace (`wireguard-go`) | UDP (L3 TUN, MTU 1420), Noise IKpsk2 | ChaCha20-Poly1305, Curve25519, BLAKE2s | None | Static cryptokey routing |
| **AmneziaWG** | Userspace / DKMS (`amneziawg-go`, `awg`) | UDP (L3 TUN, MTU 1420), obfuscated WireGuard headers | ChaCha20-Poly1305 (obfuscated) | None | Static cryptokey routing |
| **OpenVPN** | Userspace (`openvpn`) | UDP (L3 TUN), TLS control + data channel | AES-256-GCM (peer-fingerprint EC certs) | None | Client-server |
| **n2n** | Userspace (`edge` + `supernode`) | UDP (L2 TAP), centralized discovery + P2P | Twofish / AES-CBC | None | Supernode directory + P2P hole punching |
| **ZeroTier** | System daemon (`zerotier-one`) | Encrypted UDP (L2 TAP virtual switch) | Curve25519, Salsa20/12, Poly1305 | None | Local netns controller / planetary roots |
| **Tailscale** | System daemon (`tailscaled`) | WireGuard-in-userspace (`wireguard-go`) | ChaCha20-Poly1305, Curve25519 | None | Local Headscale coordinator / DERP relays |
| **NetBird** | System daemon (`netbird`) | WireGuard-in-userspace (`wireguard-go`) | ChaCha20-Poly1305, Curve25519 | None | WebRTC ICE / STUN / TURN + Management API |
| **Nebula** | System daemon (`nebula`) | UDP (L3 TUN, MTU 1400), Noise protocol | AES-256-GCM / ChaCha20-Poly1305 + custom PKI | None | Lighthouse discovery nodes + direct P2P mesh |

### Detailed Architectural Analysis

#### 1. WireGuard (In-tree Linux Kernel)
- **Architecture:** Implemented directly in the Linux kernel network stack (`drivers/net/wireguard/`). Operates on Layer 3 (TUN-style cryptokey routing table) within kernel softirq context, bypassing userspace context switches and memory copies.
- **Protocol & Crypto:** Fixed 1-RTT Noise IKpsk2 handshake with Curve25519, ChaCha20-Poly1305 AEAD, and BLAKE2s cookie authentication.
- **Strengths:** In-kernel data path with no userspace context switches or copies, and no FEC overhead on a clean link.
- **Behavior Under Loss:** WireGuard provides **zero forward error correction or packet retransmission**. Any packet dropped by the underlay causes immediate packet loss to upper-layer protocols. When carrying TCP, this triggers standard TCP congestion backoff.
- **Mapping to yip:** yip adopts WireGuard's simplicity and modern cryptographic primitives (ChaCha20-Poly1305 AEAD, Curve25519) and targets WireGuard's vulnerability to lossy links. It adds proactive Reed–Solomon erasure coding and reactive ARQ in a tight userspace loop, trading clean-link performance for loss resilience; see the WAN table below for committed measurements.

#### 2. OpenVPN (UDP, TLS + AES-256-GCM)
- **Architecture:** Traditional userspace daemon handling TUN (L3) encapsulation. Employs a dual-channel design: a reliable TLS control channel for key negotiation and authentication, combined with an unreliable UDP data channel for encrypted payload transit.
- **Configuration in Benchmark:** Configured in modern peer-fingerprint mode using self-signed EC certificates (prime256v1) and an `AES-256-GCM` AEAD data channel. This avoids PKI / certificate authority dependencies while evaluating OpenVPN's modern, performant crypto path rather than legacy static-key Blowfish or AES-CBC.
- **Behavior Under Loss:** No error recovery on the UDP data channel, so netem drops reach the inner traffic directly.
- **Mapping to yip:** yip eliminates OpenVPN's complex TLS handshake and framing overhead in favor of lightweight pre-shared / Noise-style framing with SipHash header authentication, while providing proactive FEC that OpenVPN entirely lacks.

#### 3. n2n (P2P Mesh Overlay: Edge + Supernode)
- **Architecture:** A decentralized peer-to-peer Layer 2/3 virtual network architecture. Nodes run an `edge` daemon that creates a TAP network interface. A centralized or community-hosted `supernode` handles peer registration, NAT hole punching (STUN-like address reflection), and packet relay fallback when direct peer-to-peer UDP connectivity cannot be negotiated.
- **Data Plane:** A single TAP virtual Ethernet device carries both L2 frames and L3 IP packets across peers.
- **Behavior Under Loss:** n2n contains no forward error correction or packet recovery logic. Under netem loss, dropped UDP encapsulation packets translate directly into dropped Ethernet/IP frames.
- **Mapping to yip:** While n2n demonstrates P2P mesh discovery via supernodes, its transport layer remains unassisted UDP. yip provides transport-level FEC and repair signaling that can protect both direct and relayed mesh links from link degradation.

#### 4. ZeroTier (Planetary Virtual SDN)
- **Architecture:** ZeroTier implements a network virtualization engine (VL2 / VL1) presenting a virtual Ethernet switch (L2 TAP) across physical networks. Nodes run a persistent `zerotier-one` system daemon that communicates with planetary root servers ("planets") and custom federated relays ("moons").
- **Harness Integration:** Automated in `crates/yip-bench/tests/run-iperf-compare.sh` using an offline, netns-local controller via `zerotier-one` and its local control HTTP API (`http://127.0.0.1:9993/controller/network/<id>`), enabling completely air-gapped testing without external planetary server access.
- **Design Mapping to yip:** ZeroTier prioritizes global SDN management, access control lists (flow rules), and multi-tenant Layer 2 virtual switching. In contrast, yip focuses on high-performance point-to-point and edge mesh transport survivability. yip operates as a self-contained, configuration-file-driven daemon with zero external controller dependencies, zero cloud phone-home, and integrated Reed–Solomon FEC designed to withstand severe packet loss that degrades ZeroTier's underlying UDP streams.

#### 5. AmneziaWG (Censorship-Resistant WireGuard)
- **Architecture:** A specialized fork of WireGuard designed to evade Deep Packet Inspection (DPI) and protocol classification firewalls. Standard WireGuard handshakes have rigid 4-byte message types (`0x01` Init, `0x02` Response, `0x03` Cookie) and predictable packet lengths (148 bytes for initiation, 92 bytes for response), making them easily fingerprinted and blocked by stateful DPI systems. AmneziaWG injects random-length junk padding (`InitJunkSize`, `ResponseJunkSize`) and custom random message type headers (`Undercover` mode).
- **Harness Integration:** Supported via `awg` CLI and `amneziawg-go` userspace daemon or DKMS kernel module with custom obfuscation headers (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1..H4`).
- **Design Mapping to yip:** AmneziaWG addresses **censorship and DPI fingerprinting**, whereas yip addresses **both physical link degradation (loss, jitter, reordering) and DPI evasion**. AmneziaWG modifies WireGuard's header layout but retains WireGuard's underlying transport semantics—inheriting WireGuard's severe throughput collapse under packet loss. Furthermore, yip inherently protects its packet headers against fingerprinting and tampering using keyed SipHash-1-3 authentication and XOR masking over the wire frame.

#### 6. Tailscale (WireGuard-in-Userspace + Headscale Coordinator)
- **Architecture:** Tailscale builds upon WireGuard using an in-userspace Go implementation (`wireguard-go`) integrated into the `tailscaled` daemon. Control plane coordination is typically cloud-managed via DERP relay servers, STUN NAT discovery, and node authorization.
- **Harness Integration:** Benchmarked in isolated `netns` using a local, air-gapped [Headscale](https://github.com/juanfont/headscale) coordination server and ephemeral pre-authenticated registration keys, bypassing public DERP and cloud infrastructure.
- **Behavior Under Loss:** Because Tailscale encapsulates packets using unmodified WireGuard protocols in userspace, it suffers from the same loss-induced throughput degradation as WireGuard, exacerbated slightly by userspace context switches.
- **Design Mapping to yip:** Tailscale solves enterprise identity and zero-trust mesh peering, but delegates transport reliability entirely to underlying UDP/TCP. yip provides transport-native forward error correction, ensuring uninterrupted flow delivery across degraded wireless and WAN paths.

#### 7. NetBird (WireGuard-in-Userspace + WebRTC Management)
- **Architecture:** NetBird combines WireGuard in userspace with WebRTC ICE / STUN / TURN signaling for direct peer-to-peer traversal and an open-source management server architecture.
- **Harness Integration:** Detected and isolated in dedicated namespaces with graceful skip when local management is not provisioned.
- **Design Mapping to yip:** Similar to Tailscale, NetBird provides centralized overlay orchestration over WireGuard tunnels. yip distinguishes itself by integrating proactive erasure coding (Reed–Solomon over GF(256)) and reactive hybrid ARQ directly into the data plane.

#### 8. Nebula (Mutually-Authenticated P2P Mesh with PKI)
- **Architecture:** Nebula is a scalable, mutually authenticated peer-to-peer overlay network developed by Slack and Defined Networking. Hosts run the userspace `nebula` daemon creating an L3 TUN interface (`neb0`). Overlay routing and security policies are governed by an internal certificate authority (CA) and signed node certificates generated with `nebula-cert`.
- **Harness Integration:** Benchmarked in isolated `netns` using an in-memory CA generated on the fly, designated lighthouse node, and mutual Noise protocol encryption on UDP port 4242.
- **Behavior Under Loss:** Nebula provides robust zero-trust firewall isolation and mesh punching, but contains no FEC or packet repair mechanisms. As with WireGuard, channel packet drops force upper-layer TCP applications into exponential backoff and retransmissions.
- **Design Mapping to yip:** Nebula excels at private enterprise mesh discovery and certificate-based host grouping without vendor cloud dependencies. yip complements this zero-trust philosophy with transport resilience: combining post-quantum hybrid KEM and ChaCha20-Poly1305 with proactive Reed-Solomon coding that prevents transport collapse on lossy links.

---

### Installing Optional Contenders

To install or build any of the external contenders for local benchmarking:

```sh
# Check which contender binaries are currently installed on the host:
./crates/yip-bench/setup-contenders.sh --check

# Build and install missing contenders (requires Go and build tools):
sudo ./crates/yip-bench/setup-contenders.sh --amneziawg
sudo ./crates/yip-bench/setup-contenders.sh --tailscale
sudo ./crates/yip-bench/setup-contenders.sh --zerotier
sudo ./crates/yip-bench/setup-contenders.sh --netbird
sudo ./crates/yip-bench/setup-contenders.sh --nebula

# Or build all available contenders:
sudo ./crates/yip-bench/setup-contenders.sh --all
```

When running `crates/yip-bench/tests/run-iperf-compare.sh`, any contender whose binaries are absent will log `[contender] SKIP: binary not found` and continue testing without failure.

---

### Dual TCP and UDP-Under-Loss Evaluation

The iperf comparison, driver matrix and chaos sweep start a fresh one-shot
iperf3 listener for each attempt. They check that the listening socket belongs
to the process they started and stop only that process.

The TCP sweeps use Python 3 to read receiver throughput from
`end.sum_received` and check `end.sender_tcp_congestion` against the requested
algorithm (`TCP_CC`, default `cubic`). Reports without that field, including
from older iperf3 versions, cannot confirm the algorithm. Missing receiver
rates or sender counters also invalidate an attempt. After three failed
attempts the scripts mark the measurement unavailable and fail the run
for YIP. The comparison and driver JSON keep the existing `tcp_loss_pct`
and `tcp_loss_percent` fields. These estimate retransmissions as a percentage
of TCP segments, assuming 1,400 data bytes per segment. They cannot establish
lossless application delivery.

The iperf comparison and driver matrix use Python 3 to read iperf3 UDP reports.
They require positive throughput, packet counts and a loss percentage in the
receiver summary. Only older reports without either `end.sum_sent` or
`end.sum_received` can use `end.sum`. An invalid report triggers a retry.
After three failed attempts both UDP fields show `N/A`,
and a missing YIP result fails the sweep. Loss thresholds use the reported
percentage without rounding small losses to zero. High-RTT CSV and Markdown
summaries show `N/A` for UDP when the runs contain no valid UDP measurements.
A measured zero remains `0.0`.

```sh
# Standard sweep: ping (50 samples), TCP goodput (iperf3 -t 8), and UDP throughput/loss (2 Gbit/s offered):
sudo bash crates/yip-bench/tests/run-iperf-compare.sh

# High-precision sweep with custom UDP offered rate:
sudo PING_COUNT=1000 UDP_RATE=100M bash crates/yip-bench/tests/run-iperf-compare.sh
```

---

## Chaos degradation profiles (jitter, reordering, duplication, corruption, rate limits)

`tests/run-chaos-compare.sh` (#278) goes past the plain loss + 5 ms delay of the
other sweeps. Each named profile shapes both directions of a contender's underlay
with `tc netem`, plus a `tbf` child qdisc for the rate-limited ones, in the
spirit of [Comcast](https://github.com/tylertreat/comcast).

netem does not sit on the endpoints' own veths. A UDP GSO skb (yipd sends
batches of up to 32 datagrams) passes a qdisc whole and is only split after
it, so netem there drops whole batches and counts each as one drop: with yipd,
`loss 1%` on the sender's veth showed as 0.043% in netem's counters, offloads off,
while 1.040% of the datagrams were lost, in bursts of a whole batch (one run, raw
output in [`results/598-netem/`](results/598-netem/)). Each pair is
therefore linked through a wire namespace (`netem_wire_link` in
`tests/netem-lib.sh`): endpoint veth, bridge, endpoint veth, with offloads off
at the ends and GRO off on the bridge's ports. netem and tbf sit on the
bridge's egress ports, where every packet is single. Chaos numbers from before
this change (#598) are not comparable with later ones. The run starts with the
bare underlay over a direct link and over the wire, so the hop's cost is in
every summary.

| profile | netem (one-way) | tbf | loss | reordered |
|---|---|---|---|---|
| `baseline` | `delay 5ms` | - | 0 | 0 |
| `jitter-normal` | `delay 10ms 3ms distribution normal` | - | 0 | 85% |
| `jitter-pareto` | `delay 10ms 5ms distribution pareto` | - | 0 | 95% |
| `reorder` | `delay 10ms reorder 25% gap 5` | - | 0 | 12.5% |
| `duplicate` | `delay 5ms duplicate 2%` | - | 0 | 0 |
| `corrupt` | `delay 5ms corrupt 0.3%` | - | 0 | 0 |
| `rate-50mbit` | `delay 5ms` | `rate 50mbit burst 32kbit latency 50ms` | 0 | 0 |
| `lte` | `delay 30ms 10ms distribution normal loss 0.5%` | `rate 40mbit burst 64kbit latency 60ms` | 0.5% | 95% |
| `starlink` | `delay 20ms 6ms distribution normal loss gemodel 0.7576% 75% 100% 0%` | `rate 100mbit burst 128kbit latency 50ms` | 1% | 91% |
| `wifi-lossy` | `delay 4ms 3ms distribution normal loss gemodel 2.3196% 75% 100% 0% duplicate 0.5% corrupt 0.1%` | `rate 20mbit burst 32kbit latency 40ms` | 3% | 85% |
| `metro-congested` | `delay 15ms 8ms distribution pareto loss 0.5% reorder 2%` | `rate 10mbit burst 16kbit latency 150ms` | 0.5% | 97% |

The presets are representative shapes, not measurements of real links. The loss
and reordered columns are what netem did on a wire on Linux 6.18, with each
profile's full spec and tbf (`tests/netem-check.sh --profiles`: qdisc counters
over 300,000 packets; a sequenced probe of 20,000 packets at 4,000 packets/s,
where a packet counts as reordered if it arrived before one with a lower
sequence number). The raw output of that run, with commit, kernel and command,
is in [`results/598-netem/`](results/598-netem/). Every run measures loss and reorder again, per profile and
direction, and checks that no GSO batches reached netem (mean bytes per skb at
most one frame, and netem saw no more packets than entered the wire), that
nothing dropped on the path outside netem, that the offloads are still off and
that the cell had enough packets to tell its stated loss from none. A profile
that fails any check is INVALID: its numbers are left out of every table and
line, the table says why, and `STRICT=1` makes the run exit 1 (a driver that
voids and reruns a round with `netem_round_void` passes if the rerun is clean;
the voids are still counted and printed). Only loss and a stated reorder rate
are checked against the spec; what `duplicate`, `corrupt` and jitter do is not.
The iperf, scp and compare sweeps (`run-iperf-compare.sh`, `run-scp-compare.sh`,
`run-compare.sh`) do not use the wire yet (`NETEM_WIRE=0`): their netem still
sees yipd's GSO batches whole. Notes:

- **Every profile with jitter reorders most packets**, not only `reorder` and
  `metro-congested`: each packet gets its own delay, so later packets overtake
  earlier ones. `lte`, `starlink` and `wifi-lossy` are not in-order links, and
  `metro-congested`'s `reorder 2%` is lost in its pareto jitter. How much jitter
  reorders depends on the packet rate (the share above is at 4,000 packets/s).
  `duplicate` reorders a little too: now and then a duplicate overtakes.
- `reorder 25% gap 5` delays the first four packets of each cycle and then
  sends each packet early with probability 25%; an early packet starts the next
  cycle, so 1 packet in 4 + 1/0.25 = 8 (12.5%) is early. Without `gap`, iproute2
  implies `gap 1`, so `reorder 2%` sends 2% of all packets early.
- No profile uses netem's correlation argument (`loss 1% 25%`, `reorder 25%
  50%`). The kernel averages each random draw with the previous one, so the
  stated rate is not kept: measured on a wire, `loss 1% 25%` dropped nothing
  of 299,929 packets and `loss 3% 25%` 0.034%, `reorder 25% 50% gap 5`
  reordered 5.73% and `reorder 2% 25%` 0.02%
  ([raw output](results/598-netem/netem-check-old-correlated-specs.md)). `starlink` and `wifi-lossy` use Gilbert-Elliott loss
  instead: `loss gemodel p r 100% 0%` loses every packet in the bad state and
  leaves it with probability r, so bursts average 1/r packets and p / (p + r)
  of packets are lost. r = 75% is the 1.33-packet mean burst that 25%
  correlation stands for, and p = loss * r / (1 - loss).
- tbf shapes wire bytes, so each tunnel's own overhead (headers, and FEC parity
  and retransmits for yip) counts against the rate. Bursts of 16-32 kbit
  (2-4 KB) are only one to three MTU-sized packets.
- `wifi-lossy` combines netem `duplicate` with a tbf child, which depends on
  the kernel's netem duplication path; that path has changed across kernel
  versions. If tc rejects it, the run fails instead of measuring something else.

Corruption against drops (#557): `PROFILES=per` runs four pairs at the same
packet error rate, each corruption profile beside a loss profile:

| pair | corruption | drops |
|---|---|---|
| 0.01% | `corrupt-0.01`: `delay 5ms corrupt 0.01%` | `loss-0.01`: `delay 5ms loss 0.01%` |
| 0.1% | `corrupt-0.1`: `delay 5ms corrupt 0.1%` | `loss-0.1`: `delay 5ms loss 0.1%` |
| 1% | `corrupt-1`: `delay 5ms corrupt 1%` | `loss-1`: `delay 5ms loss 1%` |
| 1%, correlated | `corrupt-1-corr`: `delay 5ms corrupt 1% 25%` | `loss-1-corr`: `delay 5ms loss 1% 25%` |

`corrupt` flips one bit of a packet, which the receiver's UDP checksum (or,
failing that, the tunnel's AEAD) turns into the loss of that packet, so the pairs compare what the same packet error rate
costs yip (goodput, FEC symbols, recoveries, ARQ retransmits) when it comes
from bit errors and when it comes from drops. netem treats a UDP GSO send as
one packet (`loss` drops all its datagrams, `corrupt` damages one), so `per`
starts yipd with `YIP_UDP_GSO=off`, which sends each datagram on its own. netem's
correlated draw does not keep the marginal rate at 1%, so the correlated pair
is compared on measured rates only. `PROFILES=all` runs both sets (the
default set with GSO on unless `YIP_UDP_GSO` says otherwise); the report states
the GSO setting.

Before the runs on each profile without a tbf, the yip contender checks the
emulated link with `yipd bert` from B to A (`BERT_CHECK=1`; `BERT_RATE_KBPS`,
`BERT_DURATION`, `BERT_SIZE`). Under `corrupt p` the expected payload BER is
p / (8 x frame bytes), since netem flips one bit anywhere in the Ethernet frame.
The run fails if the measured bit errors are outside a 99.9% interval of that,
or if a profile without corruption shows any bit errors or header-errored
packets. The pair table shows that measured packet error rate on yip's rows
only: the other contenders' links were not measured, so their rows say N/A.
`YIP_UDP_GSO=off` is yipd's switch; other contenders keep their own
segmentation. Where fewer than 10 errors are
expected (`corrupt-0.01` at the default stream), the row says "weak": the
check cannot tell a right rate from none there.

Per profile and contender the script runs ping, `iperf3 -P 1/4/8` and an scp
copy (checked byte for byte). For each run it records:

- the CPU time of the contender's daemons;
- their RSS at the end of the run, and their peak RSS during that run (VmHWM,
  reset through `/proc/<pid>/clear_refs` before each run);
- for yip, the deltas of the `yipd metrics` counters read from each daemon's
  control socket: FEC symbols sent and recovered, unrecoverable bursts, ARQ
  retransmits and drops.

Before each profile it flushes `ip tcp_metrics` (the namespaces also set
`tcp_no_metrics_save=1`) and runs a short warm-up transfer, so one profile's
congestion state doesn't carry into the next. Each iperf3 cell reports the
median of successful repetitions out of `REPEATS` (default 1). A repetition
can make up to three attempts. Markdown shows the count for incomplete
cells, such as `2716.5 (1/3)` or `N/A (0/3)`. The JSON contains `valid_runs`
and `attempted_runs` per iperf3 cell. Daemon counters cover all repetitions.

It prints a Markdown summary and writes JSON with `OUTPUT_JSON`. Throughput is
reported, not asserted. The run fails only if:

- yip does not start, or its metrics can't be read;
- any yip iperf3 repetition fails after its retries;
- a contender named in `CONTENDERS` fails to start (`all` skips absent ones);
- tc rejects a profile;
- yip's scp copy times out;
- a copy arrives corrupted.
- the `yipd bert` check fails or does not see the configured corruption.

```sh
# yip vs kernel WireGuard, all profiles (root required):
sudo bash crates/yip-bench/tests/run-chaos-compare.sh ./target/release/yipd
# Selected profiles and contenders, JSON + Markdown out:
sudo PROFILES="lte wifi-lossy" CONTENDERS="yip wireguard nebula" STREAMS="1 8" SCP_SIZE_MB=50 \
  OUTPUT_JSON=chaos.json OUTPUT_MD=chaos.md bash crates/yip-bench/tests/run-chaos-compare.sh ./target/release/yipd
```

CI: the `chaos-benchmark` workflow runs it weekly, on pull requests that touch
the script or its libraries, and on demand (`workflow_dispatch` takes
`profiles`, `contenders` and `scp_size_mb`), and uploads the `chaos-telemetry`
artifact. A second step runs `PROFILES=per` with GSO off. It is not a required check.

## Real-world WAN benchmarks (Cloud / VPS Multi-Region)

While the netem test suites evaluate performance under artificial kernel-injected loss and delay in isolated network namespaces, the WAN benchmark harness measures real-world inter-datacenter behavior over public internet paths across multiple cloud regions.

Full historical data and conditions are recorded in [`RESULTS.md`](RESULTS.md) and [`wan/results/history.csv`](wan/results/history.csv).

### Benchmark environment & conditions

- **Endpoints:** Two AWS EC2 `t3.small` instances, `us-east-1` ↔ `us-west-2` (24 committed runs, 2026-10-18 to 2026-11-25). One earlier run (2026-07-15) used two VPS hosts, `VPS-A (Las Vegas)` ↔ `VPS-B (Utah)`, and is not included below.
- **Baseline path:** ~55 ms RTT (median idle RTT 55.266 ms).
- **Tuning:** Uniform `net.core.rmem_max=net.core.wmem_max=16 MiB` applied across all tunnels.
- **Tunnels tested:**
  - **baseline**: Bare unencapsulated IP path.
  - **yip**: Userspace `yipd` release build with systematic Reed–Solomon FEC over GF(256), `transport=raw` (epoll driver), TUN MTU 1380 (set by `wan/provision.sh` at the time of these runs, as for WireGuard and OpenVPN; the harness now sets `OVERLAY_MTU`, default 1380, in `wan/contenders.sh`).
  - **WireGuard**: In-kernel `wireguard` module, MTU 1380.
  - **OpenVPN**: Static-key peer mode, AES-256-GCM AEAD data channel, MTU 1380.

### Clean-path throughput, latency and loss resilience

Median, with min–max in brackets, of the 24 EC2 runs, from [`wan/results/summary.csv`](wan/results/summary.csv) (`wan/reduce_runs.py`). The runs span many commits, so the ranges mix code versions with cloud variance. Loss is injected with `tc netem` on the A→B outer path.

| Metric | Baseline IP | WireGuard (kernel) | OpenVPN | `yip` |
|:---|:---:|:---:|:---:|:---:|
| **Clean channel (no injected loss)** | | | | |
| TCP 1-stream goodput (Mbit/s) | 362.3 (216.3–428.3) | 401.15 (311.9–453.1) | 25.4 (16.6–42.7) | 214.9 (92.3–312.9) |
| TCP 4-stream goodput (Mbit/s) | 927.25 (529.6–1457.8) | 847.15 (455.7–1640.9) | 29.75 (21.3–61.9) | 256.35 (55–426) |
| UDP loss at 200 Mbit/s offered (%) | 0 (0–1.89) | 0.01 (0–10.72) | 0.145 (0–29.84) | 0 (0–6) |
| Idle RTT (ms) | 55.266 (54.365–63.553) | 56.543 (54.813–68.051) | 55.351 (54.745–64.512) | 57.596 (54.872–62.955) |
| Loaded RTT (ms) | 55.242 (54.36–63.576) | 56.807 (54.931–68.325) | 55.589 (54.661–66.531) | 61.314 (55.39–88.011) |
| Sender CPU under TCP load (%) | 3.6 (1.3–8.5) | 11.8 (10.1–36.5) | 4.5 (3–24.8) | 14.85 (3.6–27.7) |
| **1% injected loss** | | | | |
| Effective ping loss (%) | 1 (0–3) | 1 (0–4) | 1 (0–5) | 0 (0–0) |
| TCP goodput (Mbit/s) | 3.75 (2.7–36.4) | 2.25 (1.6–3.5) | 2.65 (1.9–3.8) | 128.05 (11.3–349.3) |
| **3% injected loss** | | | | |
| Effective ping loss (%) | 3.5 (0–8) | 2.5 (0–7) | 3 (0–8) | 0 (0–10) |
| TCP goodput (Mbit/s) | 1.8 (1.6–3.7) | 1.2 (0.9–1.6) | 1.2 (0.8–1.9) | 124.2 (11.6–372.3) |
| **5% injected loss** | | | | |
| Effective ping loss (%) | 5 (1–9) | 5 (2–11) | 5 (1–9) | 0 (0–2) |
| TCP goodput (Mbit/s) | 1.3 (0.8–1.6) | 0.8 (0.7–1.2) | 0.85 (0.7–1.3) | 68.65 (12.4–348.1) |
| **10% injected loss** | | | | |
| Effective ping loss (%) | 11 (3–17) | 11 (5–14) | 10 (3–21) | 1 (0–4) |
| TCP goodput (Mbit/s) | 0.7 (0.4–1) | 0.5 (0.4–0.6) | 0.5 (0.4–0.7) | 41.8 (5.2–200.1) |

### Reproducing WAN benchmarks

The WAN benchmark suite is completely automated in `crates/yip-bench/wan/`.

#### 1. Static VPS reproduction

```sh
cd crates/yip-bench/wan
cp wan.env.example wan.env   # edit HOST_A, HOST_B, SSH_KEY, SSH_USER
./provision.sh              # install dependencies, build/push yipd, configure wg & ovpn
./run-wan-bench.sh          # execute clean-path & loss-matrix benchmarks -> results/<ts>/wan.csv
./collect.sh results/<ts>   # reduce the run run-wan-bench.sh named into RESULTS.md, history.csv, readme-snippet.md
./teardown.sh               # tear down tunnels, stop daemons, flush netem qdiscs
```

#### 2. Ephemeral AWS multi-region provisioning

```sh
cd crates/yip-bench/wan
# Provisions two instances (default c7i.2xlarge, Ubuntu 24.04) across two AWS regions (default: us-east-1 and us-west-2)
./aws-up.sh --region-a us-east-1 --region-b us-west-2
./provision.sh
./run-wan-bench.sh
./collect.sh "$(cat results/.current-run)"
./teardown.sh
./aws-down.sh               # terminates instances, security groups, and key pairs
```

#### 3. Continuous Integration

The `.github/workflows/wan-benchmark.yml` workflow runs the WAN benchmark when a maintainer starts it (`workflow_dispatch`; the `wan-aws` environment needs an approval for each run). It never runs on pull requests or pushes. It archives the run's artifacts and opens a pull request with the new results.

---

## Caveats and deferred items

- **Run-to-run variance:** each data point is by default 100 pings at 50 ms
  inter-packet interval (~5 s of traffic).  The effective-loss figures at low injected
  rates move in 1 % steps and scatter between runs.  Running high-precision sweeps with
  `PING_COUNT=1000` (auto-defaulting `PING_INTERVAL=0.005`) gives 0.1 % resolution,
  reduces sampling noise and records fractional loss percentages.
- **Build mode:** all end-to-end (netns) figures require a **release** `yipd`; the
  harness and CI build `--release`.  A debug binary is far slower on the FEC
  path and produces meaningless throughput/latency numbers (see the build note
  above).  The Criterion hot-path micro-benchmarks are always release.
- **iperf3 throughput:** an iperf3 TCP sweep (`run-iperf-compare.sh`,
  see the throughput matrix above) is wired into the harness across yip,
  WireGuard, OpenVPN, and n2n; no output from it is committed.
- **Additional contenders:** OpenVPN (L3, TLS+AES-256-GCM) and n2n (L2/L3 TAP
  overlay) are committed comparison contenders alongside yip and WireGuard in the
  iperf matrix; UDPspeeder (RS-FEC) is the committed contender in the UDP loss
  matrix. Each SKIPs cleanly with a logged reason when its tool/module is absent.
  ZeroTier (global SDN daemon) and AmneziaWG (DKMS DPI-obfuscated WireGuard) are
  analyzed in the contender architecture matrix above.
- **TCP-under-loss latency-spike comparison:** deferred (the iperf3 sweep reports
  steady-state throughput + RTT, not per-segment latency spikes).
- **WireGuard column:** if the runner does not have the `wireguard` kernel module
  or the `wg` CLI tool the WireGuard column is skipped with a logged reason, and
  the yip-only columns are still reported.

---

## Per-stage pipeline profile

This section establishes where per-packet CPU actually goes through the egress/ingress
pipeline. The profile spans the FEC encode, FEC decode, and related stages. Run with `cargo run --release -p yip-bench --example pipeline_profile`.

Environment: AMD Ryzen 5 7640U, kernel not recorded · release build

| Metric | Value | Notes |
|--------|-------|-------|
| symbols/packet | 2.00 | Systematic Reed–Solomon output (1200-byte symbols per 1200-byte sealed packet) (RESULTS.md, "Throughput 4a") |
| encode | not recorded for the current codec | RESULTS.md records 0.8–1.4 µs/packet from this example for the 4a Cauchy codec, before the P+Q fast path; no `pipeline_profile` output since P+Q is committed (#561) |
| decode (approx) | not recorded | No raw output committed (#561) |
| decoded ok | 5000/5000 | 100% recovery on clean path (as expected) (RESULTS.md, "Throughput 4a") |

The headline: **Reed–Solomon over GF(256) removed FEC encode as the single-core bottleneck.** In the criterion benchmark (RESULTS.md) `transport_encode_1300` went from ~26 µs (RaptorQ) to ~1.3 µs (general Cauchy, #50) and ~320 ns (P+Q fast path, #51). The example uses a 1184-byte inner MTU (the bench standard) sealed to 1200 bytes with 16-byte AEAD tag.

Note the **symbols/packet = 2.00**: a single-symbol (1200-byte) object is sent as 1 source + 1 repair, because
the repair-ratio controller floors at `max(1)`. Every packet therefore carries ≥100 % redundancy *and* runs the
encoder — see the throughput-pass finding below.

---

## Throughput pass (egress/ingress optimization)

> Historical. The loss feedback this section calls missing landed right after it: see [Phase A](#feedback-loop--phase-a-the-clean-link-throughput-unlock) below.

A measurement-driven pass on the data-plane hot path. What landed, and the honest verdict:

**Shipped (correct, no wire change, all netns ping/byte-identical tests green):**
- **Batched I/O via yip-io.** Egress sends all of a packet's symbols in one `sendmmsg`; ingress reads
  bursts with `recvmmsg` (`MSG_WAITFORONE`). yipd now uses yip-io's `PlainIo` instead of a raw `UdpSocket`.
- **No per-symbol allocation** — egress frames into a reused thread-owned arena.
- **4 MiB `SO_SNDBUF`/`SO_RCVBUF`** (set via a yip-io `set_socket_buffers` helper; yipd stays
  `#![forbid(unsafe_code)]`).
- **FEC-encode bypass when `repair == 0`** (`yip-transport`) — skips the encoder solve,
  emitting source symbols byte-identically to the encoder. Implemented and tested.

**Throughput:** No raw output from this run is committed, so its figures were removed (#561). RESULTS.md
("Batched UDP I/O") records that the iperf harness wedged during this pass and no clean before/after throughput
figure was captured.

**The honest finding — the headline win is gated.** The FEC-encode bypass is **dormant**: the controller's
`repair_count` floors at `max(1)`, so it never requests zero repair, so the bypass never fires and every packet
still runs the encoder *and* carries a redundant repair symbol (the 2.00 symbols/packet above). That floor is
currently **load-bearing**: the daemon does not yet feed observed loss back to the controller (deferred
ARQ/feedback), so the repair ratio is effectively static — dropping it to zero would disable FEC entirely and
forfeit yip's loss-recovery thesis. **The clean-link throughput win (skip the encode *and* halve the per-packet
datagram count) is therefore unlocked by the adaptive loss-feedback loop, not by this pass alone.** This pass
delivered the plumbing (batched I/O, buffers, a ready-and-tested bypass fast-path); activating the win is the
next milestone.

---

## Feedback loop — Phase A (the clean-link throughput unlock)

The throughput pass shipped a *dormant* zero-repair FEC bypass. The adaptive
loss-feedback loop (this milestone) activates it: the receiver reports post-FEC
residual loss in an authenticated `Control` packet, the sender feeds it to the
per-class controller, and an ARQ-eligible (`Bulk`) flow on a clean link decays
its repair ratio to **zero** — firing the bypass (skipping encoder invocation entirely) and
halving the per-packet datagram count (1 source symbol, no repair).

Before this milestone the bulk repair ratio sat at its 0.05 floor (≥1 repair
symbol, so the encoder always ran); with the loop active a clean bulk flow should
converge to a ratio of zero and fire the bypass. yipd's diagnostic log reports the
bulk controller's repair ratio, which is how convergence is checked. The expected
effect on clean-link throughput comes from removing the FEC encode and sending
one datagram per packet instead of two.

Clean-link TCP, before vs after: No raw output from this run is committed, so its figures were removed (#561).

Under loss the controller raises repair again (Phase B's ARQ then backstops the residual).

### Phase B — reactive ARQ + loss-recovery under the feedback loop

With the feedback loop active, the controller re-arms FEC as soon as loss is
reported. UDP delivery under `tc netem` with the loop live, from
`run-fec-compare.sh`:

No raw output from this run is committed, so its figures were removed (#561). Re-run `sudo bash crates/yip-bench/tests/run-fec-compare.sh` to measure.

Reactive ARQ retransmits `Bulk` objects the receiver NACKs, using fresh RS
repair symbols that carry the original object id (so the receiver tops up its
existing decoder). The retransmit codec is unit-proven (`repair_object` completes
an object delivered only one symbol short), the daemon wiring was reviewed for
object-id preservation and lock discipline, and the tunnel stays alive under 10 %
netem loss (netns ping 10/10, `run-netns-tunnel-loss` in RESULTS.md). A dedicated end-to-end harness that forces
FEC-insufficiency and asserts ARQ-specific `Bulk` recovery (establishing the
tunnel *before* applying loss, with a retransmit buffer sized to the flow rate)
is a tracked follow-up.

---

## Single-thread data loop — Phase A (lock removal, epoll `PollDriver`)

The two-thread `Arc<Mutex>` data plane was replaced by a single-threaded event
loop: all packet logic lives in a mutex-free `DataPlane`, driven by an `epoll`
`PollDriver` (io_uring driver is Phase B). `bin/yipd/src/tunnel.rs` went from
~637 to ~93 lines; no threads, no locks, no `.join()`.

Tunnel RTT and clean-link single-stream TCP, two-thread `Arc<Mutex>` vs
single-thread `PollDriver`: No raw output from this run is committed, so its figures were removed (#561).

The change removes per-packet lock and thread-handoff overhead, which targets
latency (the north-star metric). A single-threaded loop has a single-core
throughput ceiling; that is the accepted trade, and multi-queue throughput
sharding is the deferred scaling lever. All three netns tests (ping, ping-under-loss, arq-integrity) pass
unchanged on the single-threaded daemon (same wire format).

---

## io_uring driver A/B — RTT (default `PollDriver` vs opt-in io_uring)

> **The io_uring driver is opt-in; the epoll `PollDriver` is the default.** Its
> blocking wait adds wakeup latency to every event, and adaptive busy-poll was
> added to remove it. Re-defaulting needs committed clean-hardware numbers (see
> "What's needed to re-default" below).

- **RTT command:** `crates/yip-bench/tests/run-driver-ab-rtt.sh` (ping
  `-c 100 -i 0.02` across the tunnel, `target/release/yipd`) — measures all three
  modes: `poll`, `uring` (blocking), `uring-busypoll` (`YIP_URING_BUSYPOLL=1`).

| mode | env |
|------|-----|
| poll (default) | — |
| uring (blocking) | `YIP_USE_URING=1` |
| uring + adaptive busy-poll | `YIP_USE_URING=1 YIP_URING_BUSYPOLL=1` |

No raw output from this run is committed, so its figures were removed (#561). Re-run `sudo chrt -f 50 bash crates/yip-bench/tests/run-driver-ab-rtt.sh ./target/release/yipd` to measure.

**The latency source, and the fix.** The single-flow ping-pong has nothing
to batch, so io_uring's blocking `submit_and_wait` pays the **thread wakeup /
scheduling latency** on every event. Two changes target it:

- **Alloc-free hot path** (recv scratch reuse, send-buffer pool, reused CQE vec) —
  matches poll.rs; removes malloc churn from the hot path.
- **Adaptive busy-poll** (`YIP_URING_BUSYPOLL=1`): spin the completion queue to
  catch the imminent reply completion instead of blocking. Adaptive = spin only
  while an exchange is active; an idle tunnel backs off to a blocking wait and
  burns no CPU. This is the "burn CPU for latency" knob (yip's north star).

The blocking wait is also bounded by a 10 ms timeout (io_uring `EXT_ARG`) so
`tick` fires on cadence on an idle tunnel — parity with poll.rs's `epoll_wait`.

**Measurement note.** This dev box runs background load that preempts the yipd
thread on CFS and adds run-to-run noise (busy-poll competes for the core). Running
the harness under `sudo chrt -f 50 bash …/run-driver-ab-rtt.sh <yipd>` gives
SCHED_FIFO priority and a clean, consistent read. On a genuinely quiet box the
`chrt` wrapper is unnecessary.

**What's needed to re-default io_uring** (all on a quiet box):

1. RTT **p50 + p99** over many samples, uring+busypoll vs poll (the tail is the
   "insane low latency" claim).
2. **Idle yipd CPU ≈ 0%** with adaptive busy-poll and no traffic (confirm the backoff).
3. **Active-traffic CPU** of busy-poll (it spins ~1 core per busy tunnel) — make
   the tradeoff explicit before it is default.
4. **Throughput uring ≥ poll** (iperf3 + scp-under-loss) — re-defaulting must not
   regress bulk. (No uring-vs-poll throughput output is committed.)
5. A **spin-budget sweep** for the minimum `CQ_SPIN_BUDGET` that still wins
   (`2_000_000` is over-provisioned for the loaded box; the knee is lower on quiet
   hardware, which cuts the active-CPU cost).

CI gates **both** drivers in `netns-tunnel-test` so the opt-in path stays correct.
Throughput-side GSO batching is a separate track (issue #17).

---

## Comparative 10-Contender iperf3 Benchmark & Multi-Threading Review

The comparative benchmark suite evaluates YIP side-by-side with nine industry contenders across dual-stack IPv4 and IPv6 network namespaces under configurable `tc netem` channel conditions:

```sh
# Run full 10-contender sweep (root required):
sudo bash crates/yip-bench/tests/run-iperf-compare.sh

# Run targeted contender subset:
sudo CONTENDERS="yip wireguard nebula" bash crates/yip-bench/tests/run-iperf-compare.sh

# Run multi-core scaling comparison (4 worker shards):
sudo YIP_SHARDS=4 bash crates/yip-bench/tests/run-iperf-compare.sh

# Run real-world OpenSSH SCP file transfer benchmark across contenders:
sudo CONTENDERS="yip wireguard nebula" FILE_SIZES_MB="5 50" LOSS_RATES="0 5 10" bash crates/yip-bench/tests/run-scp-compare.sh

# Run systematic data plane driver matrix benchmark (epoll vs io_uring vs AF_XDP across shards):
sudo bash crates/yip-bench/tests/run-driver-matrix.sh
```

### Contender Coverage

1. **`yip`**: Modern high-performance userspace VPN with systematic Reed-Solomon FEC, virtio-net GSO/GRO offload, and zero-allocation hot paths.
2. **`wireguard`**: Linux in-tree kernel module (`wg0`).
3. **`wireguard-go`**: Official Go userspace implementation.
4. **`amneziawg`**: DPI-resistant obfuscated WireGuard implementation (`amneziawg-go`).
5. **`openvpn`**: Standard OpenVPN tunnel using AES-256-GCM.
6. **`n2n` (v3)**: Layer-2/Layer-3 peer-to-peer mesh over community supernodes.
7. **`zerotier`**: Layer-2 overlay mesh running via isolated local moon root.
8. **`tailscale`**: Full-mesh userspace overlay coordinated by isolated local Headscale coordinator.
9. **`netbird`**: P2P mesh overlay coordinated by local standalone `netbird-mgmt` and `netbird-signal` daemons.
10. **`nebula`**: Scalable mutually-authenticated P2P mesh network (Slack) with local PKI and lighthouse discovery.

### Multi-Threading Fairness & Go M:N vs YIP Sharding

- **Go M:N Runtime Defaults:** Go runtimes (`wireguard-go`, `tailscale`, `netbird`, `amneziawg`) automatically distribute worker goroutines across all host CPU cores (`GOMAXPROCS = NumCPU()`).
- **YIP Multi-Core Scaling:** Configuring `YIP_SHARDS=4` enables Linux `IFF_MULTI_QUEUE` TUN queues, core pinning (`sched_setaffinity`), lock-free SPSC channels, and monotonic stride nonces to scale across multiple cores without lock contention.

### Testing YIP's Engine Subsystems

Each specialized engine in YIP can be verified and benchmarked independently:
- **I/O & GSO Offload:** `run-iperf-compare.sh` measures TCP and UDP throughput with virtio-net GSO superpacket batching.
- **Reed-Solomon FEC Transport:** `crates/yip-bench/tests/run-fec-compare.sh` measures delivered packet loss under netem loss sweeps against bare veth and UDPspeeder.
- **Traffic Defense & Wire Mimicry:** `crates/yip-bench/tests/run-quic-vs-raw.sh` quantifies the performance delta between raw UDP and QUIC/TLS wire obfuscation.
- **Event Loop Latency:** `crates/yip-bench/tests/run-driver-ab-rtt.sh` measures tunnel RTT across epoll and io_uring drivers.
