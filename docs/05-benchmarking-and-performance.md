# yip Benchmarking, Testbed Methodology & Performance Guide

This document is the authoritative performance engineering specification, testbed methodology reference, and benchmark reproduction guide for `yip` and `yipd`. It provides an in-depth analysis of the proactive Reed-Solomon Forward Error Correction (RS-FEC) trade-off, multi-core scaling characteristics across three distinct hardware testbeds, empirical comparisons against Linux kernel WireGuard and OpenVPN, and step-by-step instructions for deterministic reproduction.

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
- [2. SVG Visualizations & Empirical Findings](#2-svg-visualizations--empirical-findings)
  - [Figure 1: WAN TCP Goodput Under Packet Loss](#figure-1-wan-tcp-goodput-under-packet-loss)
  - [Figure 2: Systematic FEC Erasure Recovery & Loss Suppression](#figure-2-systematic-fec-erasure-recovery--loss-suppression)
  - [Older WAN Runs (median of 24 EC2 runs)](#older-wan-runs-median-of-24-ec2-runs)
  - [Every Tunnel in the 0.3.0 WAN Run](#every-tunnel-in-the-030-wan-run)
- [3. Hardware Testbed Methodologies & Architectures](#3-hardware-testbed-methodologies--architectures)
  - [Testbed 1: Multi-Region Cloud WAN (AWS Inter-Region)](#testbed-1-multi-region-cloud-wan-aws-inter-region)
    - [The harness from #530 on (the 0.3.0 run)](#the-harness-from-530-on-the-030-run)
  - [Testbed 2: Multi-Core UMEM Microbenchmark (`af_xdp_scale`)](#testbed-2-multi-core-umem-microbenchmark-af_xdp_scale)
  - [Testbed 3: 10G Network Namespace Parity (Local Netns A/B)](#testbed-3-10g-network-namespace-parity-local-netns-ab)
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

> [!IMPORTANT]
> **Dispel the Myth: yip is NOT an AF_XDP-Only Dataplane**
> `yip` does not require `AF_XDP`, eBPF or special NICs. The `AF_XDP` data path is opt-in (`driver=xdp`, #537); in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU. The **Tier 1 Default Driver** uses standard Linux sockets (`epoll` + GSO/GRO + `recvmmsg`/`sendmmsg`). With one TCP stream over the 0.3.0 WAN run's clean path, yip reached 2,250 Mbit/s and WireGuard 1,513. With 4 streams between two network namespaces on one computer, yip had the higher median (Testbed 3).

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

In contrast, `yip` utilizes **Proactive Systematic Cauchy Reed-Solomon Erasure Coding** ($GF(2^8)$) with an adaptive repair ratio (it can fall to zero on a clean link). For every block of $K$ source packets, the encoder emits $R$ parity packets interleaved directly into the egress stream. When a drop occurs on the transit network:
- The missing packet is algebraically reconstructed **in-place at the receiver** the microsecond the parity symbol arrives.
- **Zero Round-Trip Penalty:** The recovery latency is 0 ms of network traversal, bounded purely by the sub-microsecond Galois Field matrix multiplication.
- Upper-layer TCP congestion control does not see a drop that FEC repairs, so those drops do not shrink its congestion window.

### The Dynamics of TCP Congestion Collapse on Lossy Links

TCP's steady-state throughput under packet loss is governed by the Mathis equation:

$$\text{Throughput} \le \frac{\text{MSS}}{\text{RTT} \cdot \sqrt{p}} \cdot C$$

where $\text{MSS}$ is the Maximum Segment Size, $\text{RTT}$ is the round-trip transit time, $p$ is the packet loss probability, and $C$ is a pacing constant ($\approx 1.22$ for NewReno).

Notice the inverse proportionality to both $\text{RTT}$ and $\sqrt{p}$:
- On a local LAN (RTT = 0.2 ms), a 1% loss degrades throughput, but the tight feedback loop allows TCP to quickly ramp back up.
- On a transcontinental WAN (RTT = 60 ms), a mere 1% drop rate collapses TCP goodput from several hundred megabits per second down to single digits. At 5% to 10% loss, TCP enters constant retransmission timeouts (exponential backoff), effectively driving goodput to near zero (< 1 Mbit/s).

By intercepting and correcting packet loss below the overlay TUN interface, `yip` hides most of the physical channel degradation from TCP. In the 0.3.0 WAN run, no pings were lost through yip at 1% and 3% injected loss, 0.5% at 5% and 1% at 10%.

### The Clean-Link vs. Degraded-Link Trade-Off

A core tenet of `yip`'s systems philosophy is **engineering for real-world hostility rather than pristine benchmarks**.

In the 0.3.0 WAN run (two AWS `c7i.2xlarge` servers, `us-east-1` ↔ `us-west-2`, ~55 ms RTT; median of 3 connections, range in brackets), with no injected loss:
- Linux kernel WireGuard: **1,513 Mbit/s** (1,424–1,612) single-stream and **768** (447–1,286) over 4 streams.
- `yip`: **2,250 Mbit/s** (2,167–2,270) single-stream and **2,857** (1,934–2,906) over 4 streams. No tunnel: 4,250 (4,027–4,470) single-stream.
- Tailscale (4,214), AmneziaWG (3,898) and wireguard-go (2,639) were faster than `yip` with one stream.

`yip` pays for its loss protection in three places:
1. **CPU:** 23.4% of the sending server against WireGuard's 5.4%. Packets cross the kernel boundary through the TUN device and the UDP socket, and encryption runs in userspace.
2. **Bandwidth:** 1.31 bytes sent for each byte delivered with no loss and 1.82 at 5% loss (WireGuard: 1.10 and 1.22), for parity, repairs and headers.
3. **Extra protection per packet:** ChaCha20-Poly1305 payload encryption, a SipHash-1-3 header mask and a SipHash-1-3 tag that filters forged packets.

**Under loss in both directions** (TCP goodput, 1 stream):
- At **1% loss**: WireGuard **2.4 Mbit/s** (2.3–2.5), `yip` **1,733 Mbit/s** (1,205–1,824).
- At **3% loss**: WireGuard **1.1 Mbit/s** (1.0–1.2), `yip` **1,212 Mbit/s** (801–1,314).
- At **5% loss**: WireGuard **0.7 Mbit/s** (0.6–1.0), `yip` **586 Mbit/s** (458–928).
- At **10% loss**: WireGuard **0.5 Mbit/s** (0.3–0.6), `yip` **651 Mbit/s** (190–687).

This is one run on one pair of servers. The 24 older runs further down used smaller servers, earlier versions and another way of dropping packets.

On clean fiber, both tunnels provide more than enough bandwidth for typical interactive usage. But on real-world mobile networks, congested satellite links (Starlink), inter-continental transit, and adversarial middleboxes injecting drops, `yip` keeps connections alive and fast when standard tunnels fail completely.

> [!TIP]
> **Clever Fox Tip: The In-Flight Loss Shield**
> `yip`'s in-flight Cauchy Reed-Solomon parity symbols pay off under loss: a single lost shard is repaired in about 630 ns (`fec_reassemble_loss_k3_r1`, 631.83 ns; clean delivery with no repair is 117 ns) before the host TCP stack sees a gap.

### Metrics That Matter: Goodput, P99 Tail Latency, and Recovery Ratios

Standard benchmarking tools often report raw wire rate or packet counters. When assessing tunnel resilience, four specific metrics must be examined:

1. **Application Goodput:** Measured exclusively by completed layer-7 application transfers (e.g. `iperf3` TCP payload delivered without duplicate sequence accounting). Wire throughput is misleading if the wire is saturated with retransmissions.
2. **P99 Tail Latency:** The 99th percentile round-trip latency. While median latency ($P_{50}$) may look acceptable on lossy links, unrecovered packet drops create massive $P_{99}$ latency spikes (hundreds of milliseconds) due to TCP head-of-line blocking.
3. **Retransmit Storms & Retransmission Multiplier:** The ratio of transmitted packets to useful payloads. Under 5% loss, standard tunnels trigger cascading retransmissions where the sender repeatedly blasts unacknowledged frames, causing queue bufferbloat.
4. **FEC Recovery Ratio:** The percentage of missing packets successfully reconstructed by the Reed-Solomon decoder before the thin reactive ARQ timeout expires.

---

## 2. SVG Visualizations & Empirical Findings

The charts are generated by [`crates/yip-bench/generate-graphs.py`](../crates/yip-bench/generate-graphs.py) from the latest WAN run's own rows ([`wan/results/20261228T021603Z/wan.csv`](../crates/yip-bench/wan/results/20261228T021603Z/wan.csv)).

### Figure 1: WAN TCP Goodput Under Packet Loss

![Throughput Under Packet Loss](../assets/bench-throughput-loss.svg)

Figure 1 shows one TCP stream through each of the 17 set-ups as loss is injected in both directions, from 0% to 10%.

- Every tunnel except `yip` is under 3 Mbit/s at 1% loss and under 1 at 5%. No TCP run through OpenZiti finished.
- `yip` goes from 1,733 Mbit/s at 1% to 586 at 5% and 651 at 10%. The 5% and 10% ranges overlap.

### Figure 2: Systematic FEC Erasure Recovery & Loss Suppression

![FEC Recovery Efficiency](../assets/bench-fec-recovery.svg)

Figure 2 shows the share of pings lost through each tunnel (200 per step). The loss is in both directions, so a ping crosses it twice.
- At 10% injected loss: no tunnel 19.5%, WireGuard 19%, OpenVPN 17%, `yip` 1%.

---

### Older WAN Runs (median of 24 EC2 runs)

These runs are not comparable with the figures above: earlier versions of `yip`, small `t3.small` servers, and loss dropped on the sending host.

Median, with min–max in brackets, of the 24 committed EC2 runs (AWS `t3.small`, `us-east-1` ↔ `us-west-2`, 2026-10-18 to 2026-11-25), from [`crates/yip-bench/wan/results/summary.csv`](../crates/yip-bench/wan/results/summary.csv) (`reduce_runs.py`). The runs span many commits, so ranges mix code versions with cloud variance. The `t3.small` instance type is recorded for 18 of the 24 runs (`history.csv`). For the other 6 it is inferred: 4 are the second and third runs of best-of-3 sessions on the same two hosts as a labelled run, and 2 were made by the automated wan-benchmark job at commits where `aws-up.sh` defaulted to `t3.small` and the workflow set no instance type.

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

---

### Universal Kernel Compatibility: Demystifying Driver Tiers

`yip` does not require `AF_XDP`. `AF_XDP` is an opt-in Tier 3 data path (`driver=xdp`, #537); in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU:

| Driver Tier | Implementation | Kernel / Hardware Requirements | Measured Throughput | Privileges Required |
| :--- | :--- | :--- | :---: | :--- |
| **Tier 1 (Default)** | **Vectorized `epoll` + GSO/GRO** | Any Linux kernel 5.x+, commodity VPS | Up to 7.17 Gbit/s ([below](#throughput-by-worker-threads-ec2)) | `CAP_NET_ADMIN` (TUN) |
| **Tier 2** | **`io_uring` Rings** (single-shot `recvmsg`, single-shard) | Linux kernel 6.x+, standard systems | 1.76 Gbit/s ([below](#throughput-by-worker-threads-ec2)) | `CAP_NET_ADMIN` (TUN) |
| **Tier 3 (Opt-in, #537)** | **`AF_XDP`** | `driver=xdp`, Linux 5.4+; copy mode 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU; zero-copy needs a driver with it (on EC2, Amazon's out-of-tree ENA driver) | 3.4 Gbit/s copy, 3.7 zero-copy (4 streams, 1 shard, EC2) | Requires root / CAP_NET_ADMIN & eBPF |

---

### Throughput by Worker Threads (EC2)

![Throughput by worker threads](../assets/bench-scaling.svg)

Gbit/s between two `c6in.16xlarge` servers in one placement group: `iperf3`, 32 TCP streams, 15 s, no loss, the better of two runs; a range where two sessions measured the same step.

| Data path | 1 | 2 | 4 | 8 |
|:---|---:|---:|---:|---:|
| yip, threaded pipeline (default with one peer) | 6.44 | **7.17** | 6.99 | 7.15 |
| yip, sharded (`shards=N`, `pipeline=off`) | 2.62–2.89 | 6.60 | 5.80 | 6.27–6.28 |
| yip, `driver=xdp` | 3.14 | 3.17 | 2.58 | 3.12 |
| yip, `driver=uring` (one shard only) | 1.76 | | | |
| Kernel WireGuard (has no such setting) | 5.00–5.01 | | | |

More than two workers did not help here, and AF_XDP was slower than the threaded default at every step. Raw data, method and the rows left out: [`results/scale`](../crates/yip-bench/results/scale/README.md).

---

### Every Tunnel in the 0.3.0 WAN Run

![Clean-path throughput of every tunnel](../assets/bench-clean-matrix.svg)

The full tables (17 set-ups, random and burst loss, CPU, latency and wire cost) are in [`RESULTS.md`](../crates/yip-bench/RESULTS.md#real-world-wan-benchmarks-cloud--vps-multi-region).

The local iperf3/scp tables that were here (`run-iperf-compare.sh`, `run-scp-compare.sh`) had no committed raw output and were removed (#561).

---

### Compound Degradation ("Chaos") Profiles

`crates/yip-bench/tests/run-chaos-compare.sh` runs yip against WireGuard (or any of the contenders above, via `CONTENDERS`) under named `tc netem`/`tbf` profiles: normal and Pareto jitter, reordering, duplication, bit corruption, a 50 Mbit/s token bucket, and LTE, Starlink, lossy-WiFi and congested-metro presets. Each profile gets ping, `iperf3 -P 1/4/8` and an scp copy, with daemon CPU and RSS and yipd's FEC/ARQ counters per run. The exact parameters and usage are in [`crates/yip-bench/README.md`](../crates/yip-bench/README.md#chaos-degradation-profiles-jitter-reordering-duplication-corruption-rate-limits); the `chaos-benchmark` workflow runs it weekly and on demand.

## 3. Hardware Testbed Methodologies & Architectures

To ensure rigorous, reproducible results free from benchmark gaming, `yip` is evaluated across three distinct physical and virtual testbed environments:

```
+----------------------------------------------------------------------------------------------------+
|                                      TESTBED TOPOLOGIES EVALUATED                                  |
|                                                                                                    |
|  [Testbed 1: Cloud WAN]                                                                            |
|  AWS us-east-1 (t3.small)   ==== Public Internet (~55 ms RTT) ===> AWS us-west-2 (t3.small)        |
|  - Loss sweep (0% -> 10%)                                                                          |
|                                                                                                    |
|  [Testbed 2: Multi-Core UMEM Microbenchmark (af_xdp_scale)]                                        |
|  Userspace only: no NIC, no AF_XDP socket (not the `driver=xdp` data path, #531)                    |
|  - 8 Pinned Worker Threads, 64 TCP Streams, Monotonic Chunked Nonce, Page-Aligned UMEM             |
|                                                                                                    |
|  [Testbed 3: 10G Network Namespace Parity]                                                         |
|  Namespace 'wg_ns_a'        ==== High-Speed Kernel veth Pair ====>  Namespace 'wg_ns_b'           |
|  - WireGuard (wg0) vs yipd (yip0), tc-netem Symmetric Loss & Jitter Injection                      |
+----------------------------------------------------------------------------------------------------+
```

### Testbed 1: Multi-Region Cloud WAN (AWS Inter-Region)

The Cloud WAN testbed measures real-world performance over commodity cloud infrastructure subject to transit routing jitter, multi-tenant hypervisor scheduling, and strict vCPU limits.

The set-up below is the one of the 24 older runs. The 0.3.0 run's is under [the harness from #530 on](#the-harness-from-530-on-the-030-run).

- **Host Instances:** Two AWS `t3.small` instances (burstable, 2 vCPUs per AWS's instance spec). The CPU model was not recorded.
- **Regions & Base Transit:** Origin in AWS `us-east-1` (North Virginia), destination in AWS `us-west-2` (Oregon). Measured baseline round-trip time: **~55 ms RTT** (median idle 55.266 ms over 24 runs).
- **NIC & Underlay Network Hardware:** AWS Elastic Network Adapter (ENA; `t3.small` is rated "up to 5 Gigabit" by AWS). The path MTU was not recorded; the tunnels ran at MTU 1380 (set by `wan/provision.sh` at the time).
- **Operating System & Kernel:** Not recorded for the committed runs; `wan/aws-up.sh` then selected a Debian 12 AMI. The harness now records each host's kernel (`wan/run-wan-bench.sh`), and `wan/aws-up.sh` selects Ubuntu 24.04 unless `--ami-a`/`--ami-b` is given.
- **System Tuning:** Socket buffer ceilings adjusted equally across all tunnels:
  ```sh
  sysctl -w net.core.rmem_max=16777216
  sysctl -w net.core.wmem_max=16777216
  sysctl -w net.core.netdev_max_backlog=5000
  ```
- **TCP Congestion Control (CUBIC vs. BBR):**
  - **Active Algorithm:** Linux kernel default **CUBIC** (`net.ipv4.tcp_congestion_control = cubic`) with default queuing discipline `fq_codel`.
  - **CUBIC Sensitivity to Packet Loss:** CUBIC interprets unrecovered packet drop as an acute congestion collapse indicator, halving its Congestion Window (`cwnd`) according to the Mathis formula ($W_{\max} \cdot 0.7$). On a 55 ms RTT transcontinental path, 1% injected loss cuts single-stream goodput from a median 401.15 Mbit/s to 2.25 Mbit/s on WireGuard and 3.75 Mbit/s on baseline IP (median of 24 runs). `yip`'s proactive Cauchy RS-FEC reconstructs most missing packets at the receiver before the host TCP stack emits duplicate ACKs (median effective loss 0% at 1–5% injected), so CUBIC keeps a much wider window.
  - **BBR Context:** While model-based congestion control like BBR is less sensitive to random loss than loss-based CUBIC, standard Linux distributions, server environments, and client operating systems overwhelmingly run CUBIC by default. Demonstrating resilience under CUBIC proves that `yip` shields standard OS TCP stacks from collapse without requiring endpoint sysctl reconfiguration.
- **Tunnel Configurations & MTU Sizing:**
  - **Physical Underlay MTU:** 1500 bytes (standard Ethernet).
  - **Overlay MTU:** 1380 bytes uniformly configured across the three measured tunnels (`yipbench0`, `wgbench`, `tunovpn0`) to guarantee identical segment sizing without IP fragmentation.
  - **Framing Overhead:** `yip` introduces an exact fixed **80 bytes** over IPv4 (**100 bytes** over IPv6): 52 B UDP payload (`1 B` packet type + `15 B` `yip-wire` header + `8 B` wire counter + `4 B` object size + `16 B` Poly1305 MAC + `8 B` SipHash-1-3 wire tag) + `8 B` UDP + `20 B` IPv4 (or `40 B` IPv6); WireGuard introduces 60 bytes (32-byte header/auth + 8-byte UDP + 20-byte IPv4). Setting overlay MTU to 1380 bytes ensures that inner 1380-byte packets fit into outer 1500-byte underlay packets with zero IP fragmentation, providing an apples-to-apples MTU baseline for all contenders.
  - `yip`: Default UDP outer transport, MTU 1380, `transport = "raw"`, vectorized epoll engine with adaptive Reed-Solomon FEC.
  - `wireguard`: Linux in-tree kernel module (`wg0`), MTU 1380, default cryptographic parameters.
  - `openvpn`: Static-key tunnel, AES-256-GCM cipher, UDP transport, MTU 1380.
- **Traffic Generation:** `iperf3` version 3.12 (TCP single-stream, TCP 4-stream, UDP 200M saturation) and sub-millisecond interval ICMP `ping` (`-c 100 -i 0.05`).
- **Loss Injection Methodology** (the 24 committed runs; the harness has since changed, see [below](#the-harness-from-530-on-the-030-run)):
  - Injected on Host A egress interface targeting destination IP Host B UDP port via Linux Traffic Control (`tc`) with 4-band `prio` qdisc:
    ```sh
    tc qdisc add dev eth0 root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    tc qdisc add dev eth0 parent 1:4 handle 40: netem loss ${L}%
    tc filter add dev eth0 parent 1:0 protocol ip prio 1 u32 match ip dst ${HOST_B}/32 flowid 1:4
    ```
  - **Asymmetric Injection:** Loss is injected exclusively on outer tunnel UDP packets flowing from Host A to Host B. SSH control traffic maps to band 0 and experiences 0% loss. Return traffic (B -> A ACKs) traverses clean unthrottled path.
  - **Zero Artificial Latency/Jitter:** No artificial delay or jitter is added during the WAN loss sweep (the WAN path has an inherent latency of ~55 ms).

#### Run-to-Run Spread

Single runs are not representative: across the 24 EC2 runs, yip's single-stream clean TCP ranged 92.3–312.9 Mbit/s and its 5%-loss goodput 12.4–348.1 Mbit/s. The runs span many commits as well as cloud variance. Read the medians and ranges in the table above, not one run.

#### The harness from #530 on (the 0.3.0 run)

The 24 committed runs above were made with loss on host A's egress, where a GSO/TSO send passes
netem whole and is dropped whole. The harness now drops single packets on the receiver and checks
every step, so its runs are not comparable with those: `summary.csv` keeps them apart (their host
pair is marked `(loss on the receiver)`), and the charts draw such a run from its own rows.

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
  reduced, marked incomplete and uploaded with the raw files, and no
  results pull request is opened. The instances power off, and so terminate, by themselves after
  `--max-lifetime-min` (400) minutes. A manual dispatch with `trial` set is a trial run: it may
  set `max_lifetime_min` (10 to 400) and `only` (contender names from `contenders.sh`), opens no
  results pull request, and uploads its files as `wan-benchmark-trial` with a `TRIAL.txt`
  marker (written as soon as the inputs are checked); a trial cut off early has its tables marked
  incomplete. Without `trial` both stay at their defaults. `trial-inputs.sh` checks the inputs,
  which reach it only through the environment. Mode `aws-poweroff` (a trial, lifetime at most
  60 min) tests the timed power-off itself: it starts the pair, provisions and measures nothing,
  and `aws-poweroff-check.sh` reads the instances' state, sending no terminate request, until both
  have terminated by themselves or the lifetime plus 10 minutes has passed; it fails unless both
  are `terminated` with `Client.InstanceInitiatedShutdown`, and writes `poweroff-trial.tsv` (host,
  state, reason, minutes; no ids or addresses). `aws-down.sh` runs after it in every case. By hand:
  `bash aws-up.sh --max-lifetime-min 10 && bash aws-poweroff-check.sh --teardown`, where
  `--teardown` runs `aws-down.sh` when the check ends for any reason, Ctrl-C or a mistyped option included. In a GitHub job every host address, the runner's address
  and each generated password or token is masked before its first use, ssh's messages and AWS
  errors reach the log without addresses, account id or user name, and the session file is kept
  out of the artifact;
- at every loss step: loss and RTT p50/p99 seen by ping inside the tunnel, single-stream TCP
  goodput, and the **wire cost**: bytes A sent toward B (an nftables counter at OUTPUT, before
  netem drops anything) per byte iperf3 delivered. It shows what FEC parity, retransmissions and
  encapsulation cost in bandwidth.

`yip` runs twice: with its defaults (`shards = 1`, threaded pipeline) and with the opt-in
`shards = 4` (the sharded multi-core data plane, far slower than one shard under loss), both at the 1380-byte overlay MTU the other
point-to-point tunnels use. The facts file of each run records every tunnel's version, MTU and
path (direct or relayed). A tunnel that ended up relayed never sees the injected loss, so its loss
rows are left out rather than shown as loss-immune. OpenZiti carries no ICMP, so its ping rows are
empty.

##### What the loss numbers do and do not show

- **Random loss is FEC's best case.** Independent drops leave most blocks with one or two missing
  packets, which a few parity packets rebuild. Bursts take out several packets of one block at
  once and can exceed its parity, so FEC recovers less. Read the random-loss figures as an upper
  bound and the burst-loss figures as closer to real links; both are reported.
- **Repair data costs bandwidth.** yip sends parity alongside data and raises the parity ratio as
  loss rises. Goodput counts only delivered bytes; the wire-cost rows show how many bytes went on
  the wire for each one, so a gain in goodput can be weighed against the extra traffic.
- **Netem loss is stationary**: a fixed rate for the whole step, in both directions (or A→B only
  with `LOSS_DIRS=ab`). Real loss varies over time.

#### TCP Congestion Control Dynamics: CUBIC vs. BBR and the Mathis Formula

A foundational question from networking engineers evaluating these results is why Linux kernel WireGuard drops from a median **401.15 Mbit/s clean to 1.2 Mbit/s at 3% packet loss** (median of 24 runs), and whether this is an artifact of the benchmark or fundamental protocol behavior.

##### 1. The Mathis Formula for Loss-Based TCP (CUBIC / Reno)
In standard Linux kernels, TCP defaults to CUBIC (`net.ipv4.tcp_congestion_control = cubic`). Under loss-based congestion control, every lost packet or duplicate ACK sequence triggers multiplicative congestion window reduction ($W_{\max} \cdot 0.7$ in CUBIC). The maximum achievable steady-state TCP throughput under random packet loss $p$ is strictly bounded by the Mathis formula:

$$BW \le \frac{\text{MSS}}{\text{RTT}} \times \frac{C}{\sqrt{p}}$$

Where:
- $\text{MSS} = 1340\text{ bytes} = 10,720\text{ bits}$ (an assumed inner MTU of 1380 minus 40 bytes of IPv4/TCP headers; the WAN CSVs do not record the MSS)
- $\text{RTT} = 0.0553\text{ seconds}$ (the 55.266 ms median idle baseline RTT of the 24 EC2 runs, `summary.csv`)
- $C = \sqrt{3/2} \approx 1.22$ (the Mathis constant for periodic loss; the same inputs are used in [`motivation.md`](motivation.md))

Evaluating this bound across injected loss rates:
- **At 1% Loss ($p = 0.01$):** Predicted $BW \le \frac{10720}{0.0553} \times \frac{1.22}{\sqrt{0.01}} = 236,499 \times 10 = 2.36\text{ Mbit/s}$ (Measured WireGuard, median of 24 runs: **2.25 Mbit/s**)
- **At 3% Loss ($p = 0.03$):** Predicted $BW \le \frac{10720}{0.0553} \times \frac{1.22}{\sqrt{0.03}} = 236,499 \times 5.77 = 1.37\text{ Mbit/s}$ (Measured WireGuard, median of 24 runs: **1.2 Mbit/s**)
- **At 5% Loss ($p = 0.05$):** Predicted $BW \le \frac{10720}{0.0553} \times \frac{1.22}{\sqrt{0.05}} = 236,499 \times 4.47 = 1.06\text{ Mbit/s}$ (Measured WireGuard, median of 24 runs: **0.8 Mbit/s**)
- **At 10% Loss ($p = 0.10$):** Predicted $BW \le \frac{10720}{0.0553} \times \frac{1.22}{\sqrt{0.10}} = 236,499 \times 3.16 = 0.75\text{ Mbit/s}$ (Measured WireGuard, median of 24 runs: **0.5 Mbit/s**)

The measured WireGuard medians are below this bound at every loss rate: about 5% below at 1% loss, and about a third below at 10%.

##### 2. Why `yip` Avoids Mathis Window Collapse
`yip` executes proactive in-flight Cauchy Reed-Solomon Forward Error Correction (RS-FEC) over GF(256) directly within the data plane. When the carrier network drops a UDP datagram, `yip` reconstructs the lost symbol using parity symbols from the same coding block before releasing the inner IP frame to the host TUN interface.

When repair succeeds, the host TCP stack sees no loss for that packet. Repair does not always succeed: yip's goodput still falls with loss (median 128.05 Mbit/s at 1% to 68.65 Mbit/s at 5%, against 214.9 Mbit/s clean single-stream; median of 24 runs).

##### 3. BBR Congestion Control Considerations
Unlike loss-based CUBIC, BBR (Bottleneck Bandwidth and Round-trip propagation time) estimates bandwidth from delivery rate filters and does not react to packet drops below its 20% loss threshold. However, BBR requires explicit host configuration (`sysctl net.ipv4.tcp_congestion_control = bbr`), is not default on standard Linux, Windows, macOS, or iOS clients, and suffers severe throughput collapse when competing with CUBIC on shared bottleneck queues. Evaluating with Linux default CUBIC demonstrates `yip`'s ability to protect un-tuned, out-of-the-box application TCP stacks.


### Testbed 2: Multi-Core UMEM Microbenchmark (`af_xdp_scale`)

> [!WARNING]
> `af_xdp_scale` is a userspace microbenchmark of the UMEM rings and in-place AEAD: it opens no AF_XDP socket and moves no packets through a NIC or the kernel, so its numbers are not tunnel throughput. It is not the `driver=xdp` data path (#531). No NIC, XDP program or `XDP_DRV` mode is involved.

- **Primitives exercised (userspace):**
  - 8 pinned worker threads running unprivileged event loops with core isolation (`taskset -c 0-7`).
  - Page-aligned `UmemPool` chunk allocator with configurable pre-faulting (`MAP_POPULATE`) versus lazy on-demand allocation, power-of-two circular descriptor queues (`FillRing`, `RxRing`, `TxRing`, `CompletionRing`), and per-core `UmemSlab` partitioning.
  - Zero-copy in-place AEAD sealing (`seal_in_place` and `open_in_place_with_window`) inside pinned UMEM chunks.
- **Concurrency & Workload:** 64 concurrent synthetic TCP streams generated in memory by `cargo bench --bench af_xdp_scale`, 60,000 1280-byte IPv4 packets per core.
- **Parallel Crypto Worker Pool Architecture (PR #295 / Issue #252):**
  - **Single-Stream Bottleneck Elimination:** Single TCP streams are bounded by one core because ChaCha20-Poly1305 AEAD sealing runs synchronously on the single worker thread servicing that flow. The parallel crypto worker pool (`OutboundCryptoPool`; `yipd` does not use `InboundCryptoPool`) moves AEAD sealing to dedicated worker threads. Measured in `yipd`, it was slower than inline crypto for one stream, so the default is 0.
  - **Intra-Flow ChaCha20-Poly1305 Sealing Across SPSC Worker Rings:** Plaintext payloads from TUN reads are dispatched round-robin across dedicated crypto worker threads via lock-free Single-Producer Single-Consumer (SPSC) rings. Workers execute vectorized ChaCha20-Poly1305 sealing in parallel without cross-core lock contention.
  - **In-Order Delivery via Sequence-Stamped Reorder Buffer:** Each outgoing task receives a monotonic sequence ID from `reserve_counters`. Completed ciphertexts deposit into per-worker completion rings and are retired in strict sequence by a `ReorderBuffer` prior to wire framing, ensuring zero out-of-order deliveries for single TCP streams.
  - **Bounded Resident Memory Footprint:** The worker pool operates with pre-allocated, fixed-size buffers (`MAX_PACKET_LEN = 2048`), recycling descriptors through bounded ring queues. This avoids steady-state heap allocations on the packet path.
- **Empirical Results (microbenchmark, not tunnel throughput):**
  - Peak: 40.27 Gbps at $3.933\text{ Mpps}$ across 8 worker threads.
  - Single worker: 8.68 Gbps ($0.848\text{ Mpps}$).
  - Safety Invariants: **0 packet drops**, **0 out-of-order packets**, and **0 lock contention points**.

### Testbed 3: 10G Network Namespace Parity (Local Netns A/B)

The Local Network Namespace Parity testbed removes cross-cloud internet transit variance, allowing direct, deterministic side-by-side comparison between the Linux in-kernel WireGuard module and `yipd`.

- **Host Platform:** AMD Ryzen 5 7640U laptop (AVX-512 and AVX2), Linux 6.18.66.
- **Namespace Topology:** Two network namespaces (`wg_ns_a` ↔ `wg_ns_b`) interconnected via a high-speed virtual Ethernet (`veth`) pair (`10.44.0.1/24` ↔ `10.44.0.2/24`), at the time no `txqueuelen` or MTU set by the harness.
- **TCP Congestion Control:** Linux default CUBIC (`net.ipv4.tcp_congestion_control = cubic`), queuing discipline `fq_codel`.
- **Interface Bindings & MTU Sizing:**
  - Kernel WireGuard: `wg0` (`10.88.0.1/24` ↔ `10.88.0.2/24`), default MTU.
  - `yip` Daemon: `yip0` (`10.99.0.1/24` ↔ `10.99.0.2/24`), MTU 1420, release binary with AVX2 SIMD FEC on the default `epoll` driver (no busy-polling: that exists only for `io_uring`).
- **Workload:** 4 concurrent TCP streams via `iperf3 -P 4` and 50-packet sub-millisecond ICMP pings.
- **Loss Injection Methodology:** Symmetric packet loss (0%, 1%, 5%) on both veth ends via Linux Traffic Control, with no added delay: `tc qdisc replace dev <veth> root netem loss X%`.
- **Results (0% loss, median and range of five runs):** yip 3.66 Gbit/s (2.26 to 4.65), WireGuard 2.45 Gbit/s (2.38 to 2.53). The loss rows are not a fair comparison, because yip's batches are dropped whole. All figures and raw output: [`results/netns-wireguard`](../crates/yip-bench/results/netns-wireguard/README.md).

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

Under AVX2 and GFNI, the per-packet compute cost of Reed-Solomon parity generation drops to **~122–134 ns**.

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

In this table RLNC is about 29% faster than Cauchy RS at 8 symbols, 14% slower at 16 and 2% slower at 32. It has rateless fountain properties (an unbounded stream of parity symbols on demand, without fixed block constraints). These microbenchmarks measure the library encoder. The [daemon's sliding-window codecs](02-configuration.md#using-rs-rlc-and-rlnc-in-one-tunnel) use bounded windows over sealed packets.

### Zero-Copy In-Place AEAD & Ring Buffer Latencies

The data plane hot loop ([`crates/yip-io/src/af_xdp.rs`](../crates/yip-io/src/af_xdp.rs) and [`crates/yip-crypto/src/lib.rs`](../crates/yip-crypto/src/lib.rs)) utilizes zero-allocation, in-place cryptographic primitives:

| Component / Primitive | Evaluated Rate | Unit Latency | Architectural Guarantee |
|:---|:---:|:---:|:---|
| **UMEM Chunk Alloc/Free** | 654.63 Mops/s | **1.53 ns / op** | Bitwise free-list cycling, zero locks |
| **Circular Ring Push/Pop** | 1,095.43 Mops/s | **0.91 ns / op** | Power-of-two mask indexing |
| **Zero-Copy ChaCha20-Poly1305** | 0.910 Mpps | **1,099.29 ns / pkt** | In-place seal + open within UMEM chunk |

---

## 5. Comprehensive Reproduction Instructions

All benchmarks, network namespace tests, and SVG assets in `yip` are engineered for deterministic, automated reproduction.

### Prerequisites & Build Configuration

Building `yip` with maximum performance requires a Rust toolchain (`1.89+`), `cmake`, `clang` with `libclang`, and standard Linux development packages:

```bash
# Install toolchain and dependencies (Debian/Ubuntu)
sudo apt-get update && sudo apt-get install -y build-essential cmake clang libclang-dev pkg-config linux-headers-$(uname -r) iproute2 iperf3

# Clone repository
git clone https://github.com/femboyisp/yip.git
cd yip

# Build release artifacts with hardware native vector optimizations
RUSTFLAGS="-C target-cpu=native" cargo build --release --workspace
```

> [!WARNING]
> Benchmarking a debug build (`cargo build`) misrepresents performance badly. The Galois Field matrix multiplication, AEAD pipelines, and SIMD loops must be compiled with `--release`.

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

Microbenchmarking `af_xdp_scale` (`cargo bench -p yip-bench --bench af_xdp_scale -- --nocapture`) compares a single shared `UmemPool` with disjoint per-core `UmemSlab`s. This is a userspace microbenchmark, not the `driver=xdp` data path (#531).

No run of this slab comparison is committed, so no figures are published for it (#561). Run the command above to measure it.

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

For a paired high-RTT comparison, set `NETEM_SEED` to the same positive
integer for both builds. The harness changes the seed for each run and
direction. Timing and packet counts can still change which packets drop.
`TCP_INTERVALS=1` includes sender rate, congestion window, advertised window,
RTT and retransmit counts in each valid `OUTPUT_JSON` row. The Python 3
parser checks the iperf3 exit code, measured sender algorithm and both
transfer durations. The receiver may run up to 15% longer than requested
(at most three seconds) while the TCP end signal arrives. Failed attempts
retain an error and null rates.
Use `SETUPS=wire` and `STRICT=1` to validate loss after packet segmentation
and fail the sweep on any invalid transfer. The
[#345 comparison](../crates/yip-bench/results/345/README.md) also uses
`VETH_NETEM_LIMIT=100000` to reproduce the original veth queue.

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

# Collect this run's results (the folder run-wan-bench.sh named), append to
# history.csv, and update RESULTS.md
./collect.sh "$(cat results/.current-run)"

# Teardown tunnels and clean up network namespaces
./teardown.sh
```

### Deterministic Vector SVG Generation

The vector charts embedded across the documentation are generated by a standalone, zero-dependency Python script that reads the canonical CSV datasets:

```bash
# Validate that existing SVGs match the verified datasets
python3 crates/yip-bench/generate-graphs.py --check

# Regenerate all SVGs from crates/yip-bench/wan/results/summary.csv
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

`yipd` has no socket-buffer or batch-size config keys; the driver is chosen with `driver` ([`example.config`](../example.config)):

```ini
driver = epoll
```

### AF_XDP Driver & UMEM Memory Alignment

`driver=xdp` (or `xdp=true`, `--xdp`) is opt-in (#537); in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU. Each RX queue of `xdp_ifname` gets an AF_XDP socket with a 16 MiB UMEM (4096 chunks of 4 KiB), so match the queue count (`ethtool -L`) to `shards`. See [02-configuration.md](02-configuration.md#af_xdp-data-path-driverxdp) for what it bypasses and [06-troubleshooting.md](06-troubleshooting.md) for checking it.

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
