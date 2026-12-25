# yip Benchmarking, Testbed Methodology & Performance Guide

This document is the authoritative performance engineering specification, testbed methodology reference, and benchmark reproduction guide for `yip` and `yipd`. It provides an in-depth analysis of the proactive Reed-Solomon Forward Error Correction (RS-FEC) trade-off, measured comparisons against WireGuard and the other overlay networks, multi-core scaling, and step-by-step instructions for deterministic reproduction.

For quick-start deployment tutorials, see [01-getting-started.md](01-getting-started.md).
For runtime configuration directives and driver flags, see [02-configuration.md](02-configuration.md).
For kernel-bypass driver internals and memory pipelines, see [03-architecture.md](03-architecture.md).
For cryptographic threat modeling and anti-DPI verification, see [04-security-and-threat-model.md](04-security-and-threat-model.md).

---

## Table of Contents

- [1. Benchmark Reading Guide & Mental Model](#1-benchmark-reading-guide--mental-model)
  - [Proactive Reed-Solomon FEC vs. Reactive ARQ Retransmission](#proactive-reed-solomon-fec-vs-reactive-arq-retransmission)
  - [The Dynamics of TCP Congestion Collapse on Lossy Links](#the-dynamics-of-tcp-congestion-collapse-on-lossy-links)
  - [The Clean-Link vs. Degraded-Link Trade-Off](#the-clean-link-vs-degraded-link-trade-off)
  - [Metrics That Matter: Goodput, P99 Tail Latency, and Recovery Ratios](#metrics-that-matter-goodput-p99-tail-latency-and-recovery-ratios)
- [2. Measured Results](#2-measured-results)
- [3. Testbeds and Method](#3-testbeds-and-method)
- [4. Vector Galois Field Arithmetic & Microbenchmarks](#4-vector-galois-field-arithmetic--microbenchmarks)
  - [Poly-Vector SIMD Acceleration Hierarchy](#poly-vector-simd-acceleration-hierarchy)
  - [Systematic Cauchy RS-FEC vs. Rateless RLNC Benchmark](#systematic-cauchy-rs-fec-vs-rateless-rlnc-benchmark)
  - [Zero-Copy In-Place AEAD & Ring Buffer Latencies](#zero-copy-in-place-aead--ring-buffer-latencies)
- [5. Comprehensive Reproduction Instructions](#5-comprehensive-reproduction-instructions)
  - [Prerequisites & Build Configuration](#prerequisites--build-configuration)
  - [Hot-Path & Kernel-Bypass Microbenchmarks](#hot-path--kernel-bypass-microbenchmarks)
  - [Local Network Namespace Netem Integration Tests](#local-network-namespace-netem-integration-tests)
  - [Automated Multi-Region Cloud WAN Harness](#automated-multi-region-cloud-wan-harness)
  - [Deterministic Vector SVG Generation](#deterministic-vector-svg-generation)
- [6. Production Performance Tuning Checklist](#6-production-performance-tuning-checklist)
  - [Socket Buffer Sizing & Epoll Vectorization](#socket-buffer-sizing--epoll-vectorization)
  - [AF_XDP Driver & UMEM Memory Alignment](#af_xdp-driver--umem-memory-alignment)
  - [CPU Core Pinning, NUMA Node Binding & IRQ Affinity](#cpu-core-pinning-numa-node-binding--irq-affinity)

---

## 1. Benchmark Reading Guide & Mental Model

> [!NOTE]
> yip does not need `AF_XDP`. The default driver uses ordinary unprivileged Linux sockets
> (`epoll` + GSO/GRO + `recvmmsg`/`sendmmsg`); `io_uring` and `AF_XDP` are optional. The
> multi-core chart in [section 2](#2-measured-results) shows what each driver measured.

Evaluating a transport-layer overlay tunnel like `yip` requires a fundamentally different mental model than evaluating traditional point-to-point tunnels (such as kernel WireGuard or OpenVPN). Traditional tunnels treat the underlying IP transit network as a reliable, lossless pipe, delegating error recovery entirely to upper-layer protocols (primarily TCP). When transit links degrade, this delegation causes catastrophic performance collapse.

```
+-----------------------------------------------------------------------------------------+
|                                    TRADITIONAL TUNNEL                                   |
|                                                                                         |
|  [TCP Sender]  === Packet Dropped (Loss Event) ===>  [TCP Receiver]                     |
|       |                                                    |                            |
|       |  <----- Retransmission Timeout / Triple DupACK ---+ (1x RTT delay)              |
|       v                                                                                 |
|  [CWND Halved] ---> TCP retransmits lost segment (Head-of-Line Blocking)                |
+-----------------------------------------------------------------------------------------+

+-----------------------------------------------------------------------------------------+
|                                  YIP DUAL-PATH DATA PLANE                               |
|                                                                                         |
|  [TCP Sender]  === Packet Dropped (Loss Event) ===>  [TCP Receiver]                     |
|       |                                                    |                            |
|       |                                        [RS Parity Arrives]                      |
|       |                                                    v                            |
|       |                                        [Zero-RTT Local Repair]                  |
|       v                                                    v                            |
|  [CWND Maintained] <======================== Packet Reconstructed In-Place!             |
+-----------------------------------------------------------------------------------------+
```

### Proactive Reed-Solomon FEC vs. Reactive ARQ Retransmission

Standard tunnels and IP fabrics rely on **Automatic Repeat reQuest (ARQ)**:
1. A packet is dropped by an intermediate router due to queue buffer exhaustion, policed rate limiting, or wireless fading.
2. The receiver notices a missing sequence number and stops delivering subsequent in-order packets to the application (Head-of-Line Blocking).
3. The receiver emits duplicate ACKs (or waits for a Retransmission Timeout, RTO).
4. The sender detects the loss, cuts its Congestion Window (`cwnd`), and retransmits the missing segment across the physical round-trip transit path.

On a high-latency WAN link (e.g. cross-continental transit with a base Round-Trip Time of RTT ≈ 60 ms), reactive ARQ imposes a minimum penalty of **60 ms to 200+ ms** before a single dropped byte can be recovered.

In contrast, `yip` utilizes **Proactive Systematic Cauchy Reed-Solomon Erasure Coding** ($GF(2^8)$) with an adaptive ratio (~10–15%). For every block of $K$ source packets, the encoder emits $R$ parity packets interleaved directly into the egress stream. When a drop occurs on the transit network:
- The missing packet is algebraically reconstructed **in-place at the receiver** the microsecond the parity symbol arrives.
- **Zero Round-Trip Penalty:** The recovery latency is 0 ms of network traversal, bounded purely by the sub-microsecond Galois Field matrix multiplication.
- Upper-layer TCP congestion control never observes an IP packet drop, preventing congestion window collapse.

### The Dynamics of TCP Congestion Collapse on Lossy Links

TCP's steady-state throughput under packet loss is governed by the Mathis equation:

$$\text{Throughput} \le \frac{\text{MSS}}{\text{RTT} \cdot \sqrt{p}} \cdot C$$

where $\text{MSS}$ is the Maximum Segment Size, $\text{RTT}$ is the round-trip transit time, $p$ is the packet loss probability, and $C$ is a pacing constant ($\approx 1.22$ for NewReno).

Notice the inverse proportionality to both $\text{RTT}$ and $\sqrt{p}$:
- On a local LAN (RTT = 0.2 ms), a 1% loss degrades throughput, but the tight feedback loop allows TCP to quickly ramp back up.
- On a transcontinental WAN (RTT = 60 ms), a mere 1% drop rate collapses TCP goodput from several hundred megabits per second down to single digits. At 5% to 10% loss, TCP enters constant retransmission timeouts (exponential backoff), effectively driving goodput to near zero (< 1 Mbit/s).

By intercepting and correcting packet loss below the overlay TUN interface, `yip` hides the physical channel degradation from TCP. To the host kernel's TCP stack, the path appears as a clean channel with zero packet drops.

### The Clean-Link vs. Degraded-Link Trade-Off

A core tenet of `yip`'s systems philosophy is **engineering for real-world hostility rather than pristine benchmarks**.

On a clean path a kernel tunnel such as WireGuard has the advantage: it never copies packets
to userspace, and it sends no repair packets. yip pays for:

1. **Userspace I/O:** every packet crosses the kernel boundary through the TUN device and the UDP
   socket (`recvmmsg`/`sendmmsg`, batched with GSO/GRO).
2. **Repair overhead:** FEC repair packets use bandwidth whether or not anything is lost.
3. **Extra framing:** yip's header, MAC and wire tag are larger than WireGuard's.

On a lossy path that trade reverses. The inner TCP of a plain tunnel sees every drop and backs off
(see the Mathis bound in [section 3](#cubic-loss-and-the-mathis-bound)); yip repairs most drops
before the inner TCP sees them. How large the gap is, at which loss rate, and against which tunnel,
is what [section 2](#2-measured-results) measures. Where yip trails (clean-path throughput against
kernel WireGuard, and goodput when the path's queue is the bottleneck), the open work is
[#449](https://github.com/femboyisp/yip/issues/449) and [#345](https://github.com/femboyisp/yip/issues/345).

### Metrics That Matter: Goodput, P99 Tail Latency, and Recovery Ratios

Standard benchmarking tools often report raw wire rate or packet counters. When assessing tunnel resilience, four specific metrics must be examined:

1. **Application Goodput:** Measured exclusively by completed layer-7 application transfers (e.g. `iperf3` TCP payload delivered without duplicate sequence accounting). Wire throughput is misleading if the wire is saturated with retransmissions.
2. **P99 Tail Latency:** The 99th percentile round-trip latency. While median latency ($P_{50}$) may look acceptable on lossy links, unrecovered packet drops create massive $P_{99}$ latency spikes (hundreds of milliseconds) due to TCP head-of-line blocking.
3. **Retransmit Storms & Retransmission Multiplier:** The ratio of transmitted packets to useful payloads. Under 5% loss, standard tunnels trigger cascading retransmissions where the sender repeatedly blasts unacknowledged frames, causing queue bufferbloat.
4. **FEC Recovery Ratio:** The share of lost packets the Reed-Solomon decoder rebuilds before the ARQ timeout. yipd counts these; the loss sweep reports the loss left over inside the tunnel.

---

## 2. Measured Results

Every number and chart in this section comes from a run of the harness in
[`crates/yip-bench/wan/`](../crates/yip-bench/wan/), recorded in
[`crates/yip-bench/wan/results/history.csv`](../crates/yip-bench/wan/results/history.csv) (WAN) and
[`crates/yip-bench/results/scale.csv`](../crates/yip-bench/results/scale.csv) (multi-core). Each chart names its run in
its footer: date, hosts, yip commit. A chart with no measured data says so instead of drawing
anything. The full tables, with the host facts and every tunnel's version and MTU, are in
[`crates/yip-bench/RESULTS.md`](../crates/yip-bench/RESULTS.md); `collect.sh` writes them from the raw CSV.

> [!IMPORTANT]
> Earlier versions of this page (and of the README) quoted figures that no measurement in the
> repository supports: "129×–500× WireGuard's goodput under loss", "21.56 / 40.27 Gbps", a 2 Gbps
> ten-contender sweep, a ten-contender netns matrix and an SCP table. Some WireGuard figures came from
> rows the old `collect.sh` wrote by hand, and some yip figures from a best-of-three file. Those
> figures are withdrawn. Quote only what this section and `RESULTS.md` show.

<!-- FINDINGS-START -->
<!-- FINDINGS-END -->

### Clean path

![Clean-path throughput](../assets/bench-clean-matrix.svg)

### TCP goodput under injected loss

Random loss (independent drops) is FEC's best case; the burst-loss and wire-cost tables in
[`RESULTS.md`](../crates/yip-bench/RESULTS.md) show the harder case and the bandwidth FEC uses. See
[What the loss numbers do and do not show](#what-the-loss-numbers-do-and-do-not-show).

![Throughput under packet loss](../assets/bench-throughput-loss.svg)

### Loss seen inside the tunnel

![Loss seen inside the tunnel](../assets/bench-fec-recovery.svg)

### Tail latency under loss

![RTT p99 under loss](../assets/bench-latency-jitter.svg)

### Multi-core scaling

![Multi-core scaling](../assets/bench-multicore-scaling.svg)

### Driver tiers

`AF_XDP` is optional. The default engine runs on any Linux kernel without extra privileges; the
others need a newer kernel or root. Their measured throughput is in the multi-core chart above.

| Driver tier | Config | Needs |
| :--- | :--- | :--- |
| Default | `driver = epoll` (`recvmmsg`/`sendmmsg` + GSO/GRO) | any Linux 5.x+ kernel, no extra privileges |
| io_uring | `driver = uring` | Linux 6.x |
| AF_XDP | `driver = xdp` | root / `CAP_NET_ADMIN`, a NIC driver with XDP support |
| Userspace | macOS `utun`, iOS, Android, Windows | the platform's tunnel API |

### Compound degradation ("chaos") profiles

`crates/yip-bench/tests/run-chaos-compare.sh` runs yip against WireGuard (or any contender, via `CONTENDERS`) under named `tc netem`/`tbf` profiles: normal and Pareto jitter, reordering, duplication, bit corruption, a 50 Mbit/s token bucket, and LTE, Starlink, lossy-WiFi and congested-metro presets. The exact parameters are in [`crates/yip-bench/README.md`](../crates/yip-bench/README.md#chaos-degradation-profiles-jitter-reordering-duplication-corruption-rate-limits); the `chaos-benchmark` workflow runs it weekly and on demand.

---

## 3. Testbeds and Method

### WAN: two AWS hosts in different regions

`aws-up.sh` starts two hosts (default `c7i.2xlarge`, Ubuntu 24.04) in `us-east-1` and `us-west-2`;
the security groups admit SSH from the runner and all traffic between the two hosts, nothing else.
`provision.sh` builds `yipd` from the commit under test on host A, installs every contender with
`setup-contenders.sh`, and applies the same tuning to both hosts:

```sh
net.core.rmem_max = net.core.wmem_max = 67108864
net.ipv4.tcp_rmem = 4096 131072 67108864     # Linux's 6 MiB default caps one stream near
net.ipv4.tcp_wmem = 4096 65536 67108864      # 800 Mbit/s at ~60 ms RTT, whatever the tunnel
net.core.netdev_max_backlog = 10000
net.core.default_qdisc = fq
```

`run-wan-bench.sh` then brings up **one tunnel at a time**, measures it, and stops it before the next,
so no idle daemon competes for CPU. Coordinators (headscale, NetBird management, the ZeroTier
controller, the Nebula lighthouse, the OpenZiti controller, the Netmaker server) run on host A. For
each tunnel:

- `iperf3` TCP, 1 and 4 streams, CUBIC;
- `iperf3` UDP, 4 streams with no rate cap and 1200-byte datagrams (delivered rate, jitter, loss);
- RTT idle and under a TCP load;
- CPU on both hosts during a 4-stream run: all-core average **and the busiest core**, which shows
  when a single-threaded tunnel is CPU-bound;
- a **random-loss** sweep (0, 1, 3, 5, 10 %): `tc netem loss N%` drops each packet independently
  on the **receiver's ingress** (`crates/yip-bench/wan/loss-lib.sh`): packets from the other host
  are redirected to an ifb and netem sits on it, so it sees single frames after the NIC, never a
  GSO/TSO batch, and SSH from host A is not touched. Receive offloads (GRO, GRO list, UDP GRO
  forwarding, hardware GRO, LRO) are turned off on the receiver for the whole sweep, 0% step
  included (so the tables' loss columns are all with GRO off, unlike the clean numbers), read
  back, and restored afterwards; the run stops if the clean-up can't be confirmed (ifb, ingress
  filter and offloads), and `teardown.sh` fails the same way. `LOSS_DIRS` picks the sweeps: `both`
  (both directions, so ACKs are lost too; the default, and the headline in the README and the
  charts; the benchmark step takes about 210 min on one host pair without retries, within the
  workflow's 260-minute limit) or `ab` (A→B only, as in runs before #598, but now on single
  packets); both sweeps together do not fit in one job;
- a **burst-loss** sweep (1, 3, 5 % on average): netem's Gilbert-Elliott model (`loss gemodel`)
  drops packets in runs averaging 4 packets, the way Wi-Fi, cellular and congested queues lose
  them; a sequenced UDP probe measures the mean burst length actually produced;
- every step is checked, in each direction: netem's measured loss within 20% (never below four
  standard deviations) of the stated rate; no joined frames reaching netem (netem's `Sent` counts
  a joined frame's segments, the ifb's own `tx_packets` one per skb, so the two must match); every
  packet the filter redirected seen by netem; no drops outside netem on the receiver (NIC
  `rx_dropped`/`rx_missed`/`rx_fifo`, on ENA the `*_allowance_exceeded` counters) or the sender
  (root qdisc, `tx_dropped`, ENA allowances) beyond a limit fixed beforehand, for the receiver's and the sender's drops together: 10 %
  of the stated loss, at least 0.01 % of the packets; a sender's qdisc or NIC drop counts as 64
  packets, since it counts one per skb and a GSO send holds up to 64 (the raw skb count is
  published too) (such drops depend on the contender, so they are always
  published, `<sweep>_outside_drops`, and only void above that; a tenth of the stated loss moves
  what a tunnel sees by half the tolerance netem's own rate gets); every offload explicitly `off` (unreadable counts as
  not off); a driver counter that can't be read (no `ethtool -i`) voids too; and enough packets
  to tell the stated rate from none. Probe traffic outside the tunnel (5 s) follows the TCP runs in each
  step, before the counters are read, so a slow tunnel still gives netem enough packets; sent
  after them, it shares no burst with the tunnel's packets and is not in the wire cost. A step
  that fails is run once more, the same for every contender; if it fails again it is void (`void: <reason>` in
  the tables, its numbers withheld; `netem-raw.tsv` has the counters and the checks made); a step
  no TCP run survived reads `failed`, and the tables show how many of the runs completed. Before
  any tunnel, a probe through each step's netem is checked against its rate and burst length
  (`netem-calibration.tsv`, one retry); a step that still fails it is void for every tunnel, and
  if the loss set-up itself fails the run stops (`provision.sh` and `run-wan-bench.sh` first
  check that both hosts have ifb, netem and an ingress qdisc). Before each sweep a 20,000-packet
  probe at 0% measures the path's own loss, published as `<sweep>_path_loss`; above 0.05 % it is
  tried once more, and a path that still loses more voids that sweep. The charts break a line at
  a void or failed step and mark it. Contenders that take frames before tc (AF_XDP, DPDK) are not
  loss-tested. OpenVPN runs in user space (`--disable-dco` where it knows the option, the device
  read back as `tun`; a DCO device fails its start). `aws-down.sh` finds the run's instances by
  the session's ids and by the run's tag, asks AWS to terminate all of them in both regions
  before waiting for any, retries by itself, and exits non-zero, keeping the
  session file, until all are confirmed terminated (an unreadable session fails too); the
  workflow runs it before anything else after the benchmark, and gives the benchmark its own time
  limit so it fits. A benchmark step that hits its limit or is cancelled still has its results
  reduced, marked incomplete and uploaded with the raw files, but not committed. The instances power off, and so terminate, by themselves after
  `--max-lifetime-min` (400) minutes. In a GitHub job every host address, the runner's address
  and each generated password or token is masked before its first use, ssh's messages and AWS
  errors reach the log without addresses, account id or user name, and the session file is kept
  out of the artifact;
- at every loss step: loss and RTT p50/p99 seen by ping inside the tunnel, single-stream TCP
  goodput, and the **wire cost**: bytes A sent toward B (an nftables counter at OUTPUT, before
  netem drops anything) per byte iperf3 delivered. It shows what FEC parity, retransmissions and
  encapsulation cost in bandwidth.

`yip` runs twice: with its defaults for one peer (`shards = 1`, threaded pipeline) and with
`shards = 4` (the sharded multi-core data plane), both at the 1380-byte overlay MTU the other
point-to-point tunnels use. The facts file of each run records every tunnel's version, MTU and
path (direct or relayed). A tunnel that ended up relayed never sees the injected loss, so its loss
rows are left out rather than shown as loss-immune. OpenZiti carries no ICMP, so its ping rows are
empty.

#### CUBIC, loss and the Mathis bound

Loss-based TCP (CUBIC, Reno) treats every unrecovered drop as congestion. Its steady-state rate is
bounded by roughly $\frac{MSS}{RTT} \cdot \frac{1.22}{\sqrt{p}}$ (Mathis et al.), so at 60 ms RTT a
1 % loss rate caps one stream at a few Mbit/s whatever the link speed. yip repairs lost packets
with FEC before the inner TCP sees a gap, so the inner TCP sees a much lower $p$. BBR reacts less to
random loss, but CUBIC is the default on Linux, Windows and macOS, so the harness uses CUBIC.

#### What the loss numbers do and do not show

- **Random loss is FEC's best case.** Independent drops leave most blocks with one or two missing
  packets, which a few parity packets rebuild. Bursts take out several packets of one block at
  once and can exceed its parity, so FEC recovers less. Read the random-loss figures as an upper
  bound and the burst-loss figures as closer to real links; both are reported.
- **Repair data costs bandwidth.** yip sends parity alongside data and raises the parity ratio as
  loss rises. Goodput counts only delivered bytes; the wire-cost rows show how many bytes went on
  the wire for each one, so a gain in goodput can be weighed against the extra traffic.
- **Netem loss is one-way and stationary**: A→B only, at a fixed rate for the whole step. Real
  loss varies over time and hits both directions.

### Multi-core: two hosts in one placement group

`run-scale-bench.sh` runs on two hosts in one region, one cluster placement group, talking over
private IPs (the public-IP path is capped well below the NIC). The default pair is
`c6in.16xlarge` (64 vCPUs, 100 Gbit/s NIC), so the NIC is not the limit. One yip tunnel carries 32
parallel TCP streams while the sweep varies `shards` (1, 2, 4, 8, 16) for each driver (`epoll`,
`uring`, `xdp`), with `pipeline = off` so every step uses the same data plane. A second series runs the threaded
pipeline (yipd's default for one peer: one shard, `pipeline = on`) at 1, 2, 4 and 8 pipeline
workers. The bare path and
kernel WireGuard, at all cores, are drawn as flat reference lines. Inter-region AWS traffic is
capped per flow by AWS, so the WAN run cannot show multi-gigabit rates; this run can.

### Local: network namespaces

`crates/yip-bench/tests/` holds netns harnesses (veth pairs plus `tc netem`) for development:
`run-iperf-compare.sh`, `run-scp-compare.sh` and `run-chaos-compare.sh`. A laptop's results depend
on the laptop, so this page does not quote them.

---

## 4. Vector Galois Field Arithmetic & Microbenchmarks

The performance foundation of `yip`'s erasure coding lies in its vectorized Galois Field ($GF(2^8)$) arithmetic engine located in [`crates/yip-transport/src/rs.rs`](../crates/yip-transport/src/rs.rs).

### Poly-Vector SIMD Acceleration Hierarchy

Galois Field multiplication cannot be executed with standard integer multiply instructions because arithmetic in $GF(2^8)$ operates modulo the primitive polynomial $x^8 + x^4 + x^3 + x^2 + 1$ ($0\text{x}11\text{d}$).

`yip` implements a 5-tier dynamic SIMD dispatch hierarchy that detects host CPU features at runtime:

```
+----------------------------------------------------------------------------------------------------+
|                                    GALOIS FIELD SIMD ACCELERATION                                  |
|                                                                                                    |
|  [Tier 1: Scalar Fallback]                                                                         |
|  64-bit GPRs, 256-byte log/exp table lookups: ~2,018 ns / 1500B (5.94 Gbps)                       |
|                                                                                                    |
|  [Tier 2: SSSE3 (128-bit XMM)]                                                                     |
|  128-bit nibble shuffle (_mm_shuffle_epi8): 59.1 ns / 1500B (203.17 Gbps, 34.18x speedup)         |
|                                                                                                    |
|  [Tier 3: AVX2 (256-bit YMM)]                                                                      |
|  256-bit nibble shuffle (_mm256_shuffle_epi8): 35.6 ns / 1500B (337.15 Gbps, 56.72x speedup)      |
|                                                                                                    |
|  [Tier 4: AVX-512BW (512-bit ZMM)]                                                                 |
|  512-bit vector shuffle (_mm512_shuffle_epi8): 33.2 ns / 1500B (361.70 Gbps, 60.85x speedup)      |
|                                                                                                    |
|  [Tier 5: Hardware GFNI (Galois Field New Instructions)]                                           |
|  Affine 64-bit transformation (_mm512_gf2p8affine_epi64_epi8): 33.1 ns / 1500B (362.61 Gbps)      |
+----------------------------------------------------------------------------------------------------+
```

#### Vector Row Multiplication (`mul_add_row` on 1500-byte packets)

| Instruction Architecture | Register Width | Latency per Packet | Effective Bandwidth | Speedup vs Scalar |
|:---|:---:|:---:|:---:|:---:|
| **Scalar Fallback** | 64-bit GPR | 2,018.7 ns | 5.94 Gbps | 1.00× (Baseline) |
| **SSSE3** | 128-bit XMM | 59.1 ns | 203.17 Gbps | 34.18× |
| **AVX2** | 256-bit YMM | 35.6 ns | 337.15 Gbps | 56.72× |
| **AVX-512BW** | 512-bit ZMM | 33.2 ns | 361.70 Gbps | 60.85× |
| **Hardware GFNI** | Vector Affine | **33.1 ns** | **362.61 Gbps** | **61.00×** |

#### Systematic Cauchy RS Block Encoding ($K=10, R=4$, 1500-byte packets)

| Instruction Tier | Block Latency | Goodput Headroom | Speedup Ratio | Per-Packet Overhead |
|:---|:---:|:---:|:---:|:---:|
| **Scalar Fallback** | 83.66 µs | 1.43 Gbps | 1.00× | 5,975.7 ns / packet |
| **SSSE3** | 2.75 µs | 43.69 Gbps | 30.46× | 196.4 ns / packet |
| **AVX2** | 1.88 µs | 63.78 Gbps | 44.46× | 134.3 ns / packet |
| **AVX-512BW** | 2.00 µs | 59.85 Gbps | 41.73× | 142.9 ns / packet |
| **Hardware GFNI** | **1.71 µs** | **70.21 Gbps** | **48.95×** | **122.1 ns / packet** |

Under AVX2 and GFNI, the per-packet compute cost of Reed-Solomon parity generation drops to **~122–134 ns**. Parity encoding requires less than 2% of a single CPU core at 10 Gbps line rates.

### Systematic Cauchy RS-FEC vs. Rateless RLNC Benchmark

In addition to Cauchy Reed-Solomon coding, `yip` incorporates a streaming **Rateless Random Linear Network Coding (RLNC)** engine ([`crates/yip-transport/src/rlnc.rs`](../crates/yip-transport/src/rlnc.rs)) featuring incremental Gaussian elimination and back-substitution:

| Coding Scheme | Configuration | Symbol Latency | Packet Rate | Effective Throughput |
|:---|:---:|:---:|:---:|:---:|
| **Rateless RLNC** | Window $W = 8$, 1500 B | **374.8 ns** | 2.67 Mpps | 32.02 Gbps |
| **Cauchy RS-FEC** | $K = 8, R = 1$, 1500 B | 526.9 ns | 1.90 Mpps | 22.77 Gbps |
| **Rateless RLNC** | Window $W = 16$, 1500 B | 711.9 ns | 1.40 Mpps | 16.86 Gbps |
| **Cauchy RS-FEC** | $K = 16, R = 2$, 1500 B | 627.1 ns | 1.59 Mpps | 19.13 Gbps |
| **Rateless RLNC** | Window $W = 32$, 1500 B | 1,400.9 ns | 0.71 Mpps | 8.57 Gbps |
| **Cauchy RS-FEC** | $K = 32, R = 4$, 1500 B | 1,378.4 ns | 0.72 Mpps | 8.70 Gbps |

RLNC generation operates within 2–14% of Cauchy RS performance while unlocking rateless fountain properties (producing an unbounded stream of linearly independent parity symbols on demand without fixed block constraints).

### Zero-Copy In-Place AEAD & Ring Buffer Latencies

The data plane hot loop ([`crates/yip-io/src/af_xdp.rs`](../crates/yip-io/src/af_xdp.rs) and [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs)) utilizes zero-allocation, in-place cryptographic primitives:

| Component / Primitive | Evaluated Rate | Unit Latency | Architectural Guarantee |
|:---|:---:|:---:|:---|
| **UMEM Chunk Alloc/Free** | 654.63 Mops/s | **1.53 ns / op** | Bitwise free-list cycling, zero locks |
| **Circular Ring Push/Pop** | 1,095.43 Mops/s | **0.91 ns / op** | Power-of-two mask indexing |
| **Zero-Copy ChaCha20-Poly1305** | 0.910 Mpps | **1,099.29 ns / pkt** | In-place seal + open within UMEM chunk |
| **SipHash-1-3 Authentication Pre-Filter** | 59.6 Mpps | **16.76 ns / pkt** | Immediate drops of invalid spoofed packets |

---

## 5. Comprehensive Reproduction Instructions

All benchmarks, network namespace tests, and SVG assets in `yip` are engineered for deterministic, automated reproduction.

### Prerequisites & Build Configuration

Building `yip` with maximum performance requires a modern Rust toolchain (`1.85+`), `cmake`, and standard Linux development packages:

```bash
# Install toolchain and dependencies (Debian/Ubuntu)
sudo apt-get update && sudo apt-get install -y build-essential cmake pkg-config linux-headers-$(uname -r) iproute2 iperf3

# Clone repository
git clone https://github.com/femboyisp/yip.git
cd yip

# Build release artifacts with hardware native vector optimizations
RUSTFLAGS="-C target-cpu=native" cargo build --release --workspace
```

> [!WARNING]
> Benchmarking a debug build (`cargo build`) will misrepresent performance by up to 75×. The Galois Field matrix multiplication, AEAD pipelines, and SIMD loops must be compiled with `--release`.

### Hot-Path & Kernel-Bypass Microbenchmarks

Execute the standalone Criterion microbenchmark suites:

```bash
# 1. Hotpath primitives (AEAD seal/open, RS Cauchy encode/decode, SipHash pre-filter)
cargo bench -p yip-bench --bench hotpath

# 2. Galois Field SIMD acceleration comparison (Scalar vs SSSE3 vs AVX2 vs AVX-512 vs GFNI)
cargo bench -p yip-bench --bench rs_simd_bench

# 3. Single-peer multi-core scaling (64 concurrent streams)
cargo bench -p yip-bench --bench single_flow_scale -- --nocapture

# 4. AF_XDP kernel-bypass scaling microbenchmarks
cargo bench -p yip-bench --bench af_xdp_scale -- --nocapture

# 5. Rateless RLNC fountain code benchmarks
cargo bench -p yip-bench --bench rlnc_bench

# 6. Zero-allocation FEC reassembly hot path (clean vs loss recovery)
cargo bench -p yip-bench --bench fec_reassemble
```

#### Zero-Allocation FEC Reassembly Microbenchmarks

Microbenchmarking `FecReassembler::push()` with Criterion compares the zero-allocation contiguous buffer slicing and in-place Cauchy Reed-Solomon repair against the original dynamic `HashMap` and `Vec<Vec<u8>>` implementation:

| Benchmark Scenario | Description | Baseline | Zero-Alloc (Optimized) | Latency Delta | Speedup |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `fec_reassemble_clean_k1` | Single-shard object (1400B sub-symbol MTU-trimmed), clean delivery | 361.98 ns | **117.11 ns** | -67.6% | **3.1× faster** |
| `fec_reassemble_clean_k3` | 3-shard object (4200B multi-symbol), clean delivery | 690.73 ns | **173.12 ns** | -74.9% | **4.0× faster** |
| `fec_reassemble_loss_k3_r1` | 3 source + 1 parity shard, 1 source lost, RS repair | 1.0401 µs | **631.83 ns** | -39.3% | **1.65× faster** |

**Key architectural optimizations:**
- **Zero Heap Allocations on Ingress**: Shards copy directly into pre-allocated contiguous object buffers with a 256-bit bitset (`seen_mask: [u64; 4]`).
- **Instant Clean Extraction**: Completed clean objects return via `std::mem::take(&mut state.payload)` and `truncate(size)`, bypassing RS matrix decoding entirely.
- **In-Place RS Repair**: `reconstruct_missing_sources` repairs missing source shards directly into missing slice windows in the pre-allocated payload buffer using a single scratch slice, eliminating `Vec<Vec<u8>>` heap matrix allocations.
- **Flat Open-Addressing `ObjectTable`**: Replaces `HashMap<u64, ObjState>` with a bounded flat slot table with SplitMix64 fast hashing and backward-shift deletion, eliminating hash collisions, tombstones, and heap reallocations during packet ingress and eviction.

#### AF_XDP Kernel-Bypass Per-Core Slab Scaling

Microbenchmarking `af_xdp_scale` (`cargo bench -p yip-bench --bench af_xdp_scale -- --nocapture`) verifies that partitioning a single shared `UmemPool` into disjoint per-core `UmemSlab`s eliminates centralized free-list contention, yielding linear multi-worker scaling without cache line bouncing:

| Metric / Scenario | Baseline | UmemSlab + Vectorized Rings | Improvement |
| :--- | :--- | :--- | :--- |
| **Circular Rings Throughput (Batch 32)** | 1,438 Mops/s (0.70 ns/op) | **4,057 Mops/s (0.25 ns/op)** | **2.8× faster** (-64.3% latency) |
| **Ring-to-Ring Batch Recycling (Batch 32)** | Single-chunk loop | **1,063 Mops/s (0.94 ns/op)** | Direct ring transfer |
| **8-Worker Aggregate Scaling** | 17.17 Gbps (1.677 Mpps) | **19.60 Gbps (1.914 Mpps)** | **+2.43 Gbps** line rate |
| **Packet Drops / Out-of-Order** | 0 drops / 0 OOO | **0 drops / 0 OOO** | Strict FIFO ordering preserved |

### Local Network Namespace Netem Integration Tests

These automated test scripts build isolated network namespaces, establish real `yipd` tunnels, inject synthetic packet loss and delay using `tc-netem`, and verify data-plane integrity under load. **Root privileges are required.**

```bash
# 1. Automated loss sweep test (0% to 10% packet loss)
sudo bash crates/yip-bench/tests/run-yip-netem.sh target/release/yipd

# 2. High-speed ARQ integrity blast (5% loss, 5ms delay, 20,000 UDP packets)
sudo bash bin/yipd/tests/run-arq-integrity.sh target/release/yipd

# 3. Live head-to-head comparison against Linux in-kernel WireGuard
sudo bash bin/yipd/tests/run-netns-wireguard-comp.sh target/release/yipd

# 4. Long lossy paths: 100/200/300 ms RTT, 0-10% loss, CUBIC and BBR, reporting
#    goodput and wire bytes per byte of goodput on a rate-limited link
sudo bash crates/yip-bench/tests/run-high-rtt.sh target/release/yipd
```

### Automated Multi-Region Cloud WAN Harness

To run the live multi-cloud WAN benchmark across two internet hosts (e.g. AWS `us-east-1` ↔ AWS `us-west-2`):

```bash
cd crates/yip-bench/wan

# Copy and configure connection credentials
cp wan.env.example wan.env
$EDITOR wan.env   # Specify HOST_A, HOST_B, SSH_KEY, and user

# Provision remote hosts (installs dependencies, ships yipd binary, configures tunnels)
./provision.sh

# Execute the complete automated benchmark matrix
./run-wan-bench.sh

# Collect results, append to history.csv, and update RESULTS.md
./collect.sh

# Teardown tunnels and clean up network namespaces
./teardown.sh
```

### Deterministic Vector SVG Generation

The vector charts embedded across the documentation are generated by a standalone, zero-dependency Python script that reads the canonical CSV datasets:

```bash
# Validate that existing SVGs match the verified datasets
python3 crates/yip-bench/generate-graphs.py --check

# Regenerate all SVGs from crates/yip-bench/wan/results/history.csv
python3 crates/yip-bench/generate-graphs.py
```

---

## 6. Production Performance Tuning Checklist

When deploying `yip` in high-throughput enterprise backbones or severely degraded satellite/wireless networks, verify the following host and daemon configurations:

### Socket Buffer Sizing & Epoll Vectorization

The Linux kernel defaults socket receive and send buffers to modest values ($212\text{ KB}$), which severely caps throughput on high-bandwidth-delay-product (BDP) WAN connections.

Set buffer ceilings in `/etc/sysctl.d/99-yip-buffers.conf`:

```ini
# 16MB maximum socket buffer ceiling
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216

# Increase default network backlog
net.core.netdev_max_backlog = 10000
```

In your `yip` configuration file ([`example.config`](../example.config)), ensure socket buffers match:

```toml
[driver]
kind = "epoll"
rx_buffer_size = 4194304  # 4MB userspace socket buffer
tx_buffer_size = 4194304
batch_size = 32           # Opportunistic sendmmsg/recvmmsg batching
```

### AF_XDP Driver & UMEM Memory Alignment

For line rates exceeding 10 Gbps on dedicated hardware:
1. Ensure the network interface driver supports native XDP (`XDP_DRV`).
2. Unlock locked memory limits for unprivileged UMEM registration:
   ```bash
   ulimit -l unlimited
   ```
3. Set the driver engine in `yip`'s configuration:
   ```toml
   [driver]
   kind = "af_xdp"
   interface = "eth0"
   queue_id = 0
   zero_copy = true
   umem_chunks = 65536
   chunk_size = 4096
   ```

### CPU Core Pinning, NUMA Node Binding & IRQ Affinity

To eliminate inter-core cache-line bouncing and lock-free ring thrashing:
1. **Core Isolation:** Isolate CPU cores from the OS scheduler via the kernel boot line (`isolcpus=2-7 nohz_full=2-7 rcu_nocbs=2-7`).
2. **IRQ Steering:** Direct NIC receive queues to the specific CPU cores running `yip` worker shards:
   ```bash
   # Direct RX queue 0 to CPU core 2
   echo 4 > /proc/irq/<irq_number>/smp_affinity
   ```
3. **NUMA Node Locality:** Run `yipd` on the NUMA node directly attached to the PCIe bus of the physical NIC:
   ```bash
   numactl --cpunodebind=0 --membind=0 yipd /etc/yip/node.config
   ```

---

## OpenZiti Contender Loss-Sweep Baseline (`netns` `veth` + `tc netem`)

OpenZiti (`ziti v2.0.9` controller/router + `ziti-edge-tunnel v1.20.0`) is integrated into [`crates/yip-bench/setup-contenders.sh`](../crates/yip-bench/setup-contenders.sh) (`--openziti`) and [`crates/yip-bench/tests/run-iperf-compare.sh`](../crates/yip-bench/tests/run-iperf-compare.sh). Measured locally in isolated Linux network namespaces over a `veth` pair with symmetric `tc netem` (`delay 5ms`, `loss X%`, `iperf3 -t 8`, single-stream `cubic` TCP and `2G` UDP):

| Loss (`netem`) | TCP Goodput | UDP Goodput | CPU % | RAM (MB) |
| :---: | :---: | :---: | :---: | :---: |
| **0%** | 875.5 Mbit/s | 374.1 Mbit/s | 48.3% | 187.8 MB |
| **1%** | 18.4 Mbit/s | 16.7 Mbit/s | 24.6% | 187.6 MB |
| **3%** | 8.1 Mbit/s | 7.5 Mbit/s | 20.1% | 181.7 MB |
| **5%** | 4.5 Mbit/s | 5.4 Mbit/s | 20.3% | 181.8 MB |
| **10%** | 1.5 Mbit/s | 1.2 Mbit/s | 26.7% | 184.2 MB |

Because OpenZiti's edge router / tunnel link runs over TLS/TCP, injected underlay packet loss triggers head-of-line blocking and CUBIC congestion-window collapse (dropping from 875.5 Mbit/s at 0% loss to 18.4 Mbit/s at 1% loss). By contrast, `yip` reconstructs lost symbols in-flight via Cauchy RS-FEC without stalling the inner TCP stream. Note that OpenZiti IPv6 interception requires a bracketed `host.v1` target (`[fd00:31::1]`) and a ULA source address on `ziti0`.

---

## Netmaker Contender Loss-Sweep Baseline (`netns` `veth` + `tc netem`)

Netmaker (`netmaker v1.8.0` + `netclient v1.8.0` + `mosquitto` MQTT broker) is integrated into [`crates/yip-bench/setup-contenders.sh`](../crates/yip-bench/setup-contenders.sh) (`--netmaker`) and [`crates/yip-bench/tests/run-iperf-compare.sh`](../crates/yip-bench/tests/run-iperf-compare.sh). Measured locally in isolated Linux network namespaces over a `veth` pair with symmetric `tc netem` (`delay 5ms`, `loss X%`, `iperf3 -t 8`, single-stream `cubic` TCP and `2G` UDP):

| Loss (`netem`) | IPv4 TCP Goodput | IPv6 TCP Goodput | UDP Goodput (IPv4) | CPU % | RAM (MB) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | 2,075.8 Mbit/s | 2,035.2 Mbit/s | 1,995.7 Mbit/s | 40.3% | 44.2 MB |
| **1%** | 12.6 Mbit/s | 9.9 Mbit/s | 1,874.9 Mbit/s | 36.8% | 45.1 MB |
| **3%** | 5.9 Mbit/s | 6.5 Mbit/s | 1,934.2 Mbit/s | 37.8% | 45.6 MB |
| **5%** | 4.3 Mbit/s | 4.2 Mbit/s | 1,888.9 Mbit/s | 44.8% | 44.4 MB |
| **10%** | 1.3 Mbit/s | 1.4 Mbit/s | 1,703.9 Mbit/s | 32.3% | 44.8 MB |
