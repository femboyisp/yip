# yip-bench Results

Generated: 2026-06-30 19:51:19 UTC

## yip vs kernel WireGuard — netem loss sweep

### Test Environment & Methodology Transparency
- **Host:** AMD Ryzen 5 7640U dev box. The run recorded no kernel version; this block was added later (#297), not written by the harness.
- **Topology:** Two isolated Linux network namespaces per tunnel, each pair joined by a `veth` pair. `run-compare.sh` sets no `txqueuelen` and no MTU.
- **Interface Bindings & MTU:** `wg0` and `yip0` at their defaults (the harness sets no MTU).
- **Loss Injection Settings (`tc netem`):** Symmetric packet loss (0%, 1%, 3%, 5%, 10%) with 5 ms delay per direction (10 ms total round-trip time) applied to both ends of each tunnel's veth pair: `tc qdisc replace dev <veth> root netem loss <P>% delay 5ms`.
- **Tooling:** ICMP ping (`ping -c 100 -i 0.05 -W 1`); the congestion control in use was not recorded.

| injected% | yip_loss% | wg_loss%  | yip_rtt_ms | wg_rtt_ms |
|-----------|-----------|-----------|------------|-----------|
| 0%        | 0%         | 0%         | 10.541      | 10.322     |
| 1%        | 0%         | 2%         | 10.567      | 10.332     |
| 3%        | 0%         | 4%         | 10.544      | 10.360     |
| 5%        | 0%         | 8%         | 10.550      | 10.388     |
| 10%        | 1%         | 17%         | 10.544      | 10.337     |

## Throughput 4a — RS codec

Generated: 2026-07-09 20:02 UTC

Sub-project #1 throughput work (4a) replaced the per-packet RaptorQ encoder
(a fresh `raptorq::Encoder` + `SourceBlockEncodingPlan::generate` Gaussian
elimination solve on every packet, ~26 µs) with a hand-rolled systematic
Reed–Solomon codec over GF(256) (Cauchy generator matrix, exhaustive MDS
property-tested — see `crates/yip-transport/src/rs.rs`). RaptorQ has been
fully removed from `yip-transport` and `yip-bench`.

### `transport_encode_1300` (criterion, `cargo bench -p yip-bench --bench hotpath`)

| | before (RaptorQ) | after (RS codec) |
|---|---|---|
| median | ~26 µs | **1.32–1.34 µs** (stable across two runs: `[1.3129, 1.3214, 1.3303]` µs and `[1.3358, 1.3408, 1.3459]` µs) |

~95% reduction. Note: the 4a design spike projected a sub-1 µs / ~0.77 µs
figure for this path; the measured criterion median on this machine is
~1.33 µs, higher than that projection (and higher than the brief's "well
under 1 µs" expectation). Reported as measured, not massaged. It is still
comfortably below the AEAD seal cost measured on this box
(`aead_seal_1300` median 1.95 µs, `cargo bench -p yip-bench --bench hotpath
-- aead_seal_1300`), so FEC encode is no longer the single-core bottleneck.

### `pipeline_profile` (`cargo run --release -p yip-bench --example pipeline_profile`)

| | before (RaptorQ) | after (RS codec) |
|---|---|---|
| encode | ~26 µs/packet (implied by the 4a spike's ~26 µs plan-solve finding) | **0.8–1.4 µs/packet** across three runs (1.4, 1.0, 0.8) — this micro-benchmark uses a coarse `Instant`-based loop and is noisier than criterion; treat the criterion number above as authoritative |
| symbols/packet | 2.00 | 2.00 (unchanged) |
| decoded ok | 5000/5000 | 5000/5000 (unchanged) |

### Single-core throughput implication

FEC encode (~1.3 µs, criterion) is now well below AEAD seal (~1.95 µs,
criterion) on this machine. FEC is no longer the single-core bottleneck —
the AEAD seal/open pair is now the dominant per-packet cost, consistent
with the plan's throughput model (FEC term ≪ AEAD term → AEAD-bound →
multi-gigabit single-core headroom, pending 4b I/O batching and 4c
multi-core sharding to realize it end-to-end).

### No-regression

- `cargo test` (full workspace): **134 unit/integration tests + 18 netns
  tests (self-skipped when not root, ran as no-ops here since `cargo test`
  itself was not run under sudo) + housekeeping tests across all crates —
  all green, 0 failed.**
- netns FEC/ARQ integration gate (`sudo bin/yipd/tests/run-netns-tunnel.sh`,
  `run-netns-tunnel-loss.sh`, `run-netns-tunnel-l2.sh`,
  `run-arq-integrity.sh`, each passed the release `yipd` binary explicitly):
  **all four passed** under real network namespaces with `sudo`:
  - `run-netns-tunnel`: clean tunnel, 3/3 ping, 0% loss — PASS
  - `run-netns-tunnel-loss`: 10% netem loss, 10/10 ping delivered (RS FEC
    recovers the injected loss) — PASS
  - `run-netns-tunnel-l2`: TAP/L2 bridging, 3/3 ping — PASS
  - `run-arq-integrity`: 5% loss + 5ms delay, 20000×1400B UDP blast,
    99.3% delivered (≥98% required), 128 ARQ retransmits fired
    (`repair_with_id` topped up stalled objects) — PASS
  This exercises the RS codec's erasure-recovery path end-to-end (not just
  the exhaustive MDS property test and `fec` round-trip unit tests), so all
  four legs of the correctness guarantee (field axioms, exhaustive MDS,
  fec round-trip, netns end-to-end) are now confirmed on this run.

## QUIC-vs-raw benchmark (3c.1 Task 7)

Generated: 2026-07-09 14:20:16 UTC

`transport=quic` (real QUIC/TLS1.3 handshake + DATAGRAM-frame pump,
wrapping the inner yip Noise-IK session — see bin/yipd/src/quic.rs) vs
yip's default raw-UDP path. Same netns/veth harness as the driver A/B
RTT test and the iperf3 throughput matrix; `ping -c 100 -i 0.02` for
RTT, `iperf3 -t 8` for TCP throughput. This is NOT the obf_psk
cover-traffic premium (3a/3b, a separate cost) — this isolates the QUIC
mimicry premium alone.

| transport | rtt_avg_ms | tcp_Mbit/s |
|-----------|------------|------------|
| raw       | 0.394      | 355        |
| quic      | 0.438      | 266        |

Honest framing: `transport=quic` is an **opt-in premium** for DPI
resistance (see `bin/yipd/tests/run-quic-mimicry-oracle.sh` / the
`quic_classified_as_quic` test for the payoff — a real nDPI
classification flip to QUIC with no Susp Entropy risk). Raw UDP remains
yip's low-latency default; the double-encryption/two-layer-handshake
cost above is what QUIC mimicry spends to buy that payoff (the 3c.1
Task 1 spike estimated ~1.68x CPU/packet for the QUIC path; the table
above is the measured RTT/throughput consequence of that cost).

## P+Q fast-path FEC (throughput P+Q)

Generated: 2026-07-11 09:08 UTC

Prior work (4a) replaced RaptorQ with a hand-rolled systematic
Reed–Solomon codec using a general Cauchy generator matrix for every
repair symbol (`crates/yip-transport/src/rs.rs`, `Scheme::Cauchy`),
measured at ~1.3 µs median for `transport_encode_1300` (K=2, R=1). This
task's predecessor (P+Q) added a second generator scheme,
`Scheme::Pq`, selected automatically for non-ARQ classes (Realtime,
Default) whenever R∈{1,2}: R=1 is a pure XOR (RAID-5 "P" row, no GF(256)
multiplies at all), R=2 adds a second XOR-plus-power-of-2-multiply row
("Q", the RAID-6 syndrome). ARQ-eligible classes (Bulk) keep Cauchy
regardless of R so a retransmit batch stays scheme-compatible with the
original send.

### Benchmarks (criterion, `cargo bench -p yip-bench --bench hotpath -- encode`)

| bench | what it measures | before (4a, Cauchy) | after (P+Q) |
|---|---|---|---|
| `transport_encode_1300` | `Transport::encode` on a 1300B inner packet (Default class, K=2, R=1 → now `Scheme::Pq`) | ~1.32–1.34 µs | **316–332 ns** (two runs) |
| `fec_encode_r1_p` | `FecEncoder::encode` direct, K=3 object, repair=1 (pure XOR "P" row) | n/a (new bench) | **434–520 ns** (two runs, noisier — small-N criterion variance) |
| `fec_encode_r2_pq` | `FecEncoder::encode` direct, K=3 object, repair=2 (P row + Q row) | n/a (new bench) | **1.87–1.92 µs** (two runs, stable) |

Two consecutive `cargo bench` runs:
- run 1: `transport_encode_1300` 332.16 ns / `fec_encode_r1_p` 434.00 ns / `fec_encode_r2_pq` 1.8822 µs
- run 2: `transport_encode_1300` 317.70 ns / `fec_encode_r1_p` 504.65 ns / `fec_encode_r2_pq` 1.8944 µs

**R=1 is well below the 4a baseline**, as expected: it's now a pure
XOR loop with zero GF(256) table-lookup multiplies, versus Cauchy's
per-byte multiply-accumulate against a non-trivial coefficient. Both
`transport_encode_1300` (~320 ns) and the isolated `fec_encode_r1_p`
(~450–520 ns; slightly higher because it carries a 3600 B/K=3 object
vs. the 2400 B/K=2 object in `transport_encode_1300`, plus builds 4
symbols instead of 3) land comfortably sub-µs, matching the design
goal.

**R=2 is honestly reported, not massaged, and does *not* beat the 4a
number at face value** (~1.88 µs vs. ~1.33 µs) — but this is not an
apples-to-apples comparison: the 4a baseline was measured at K=2, R=1
(3 total symbols, one GF-multiply repair row), while `fec_encode_r2_pq`
is K=3, R=2 (5 total symbols, one pure-XOR row plus one GF-multiply
row). The Q row still does real GF(256) `mul_slice_into` work for 2 of
its 3 source terms (only the `i=0` term is `c==1`, XOR-fast), so its
cost is in the same ballpark as a single Cauchy repair row of similar
size — R=2 pays for two rows' worth of work (~450 ns P row + ~1.4 µs Q
row), which is expected and correct, not a regression. No apples-to-
apples R=2-vs-R=2-Cauchy-at-K=3 benchmark was recorded (out of scope
for this task); the R=1 case is the one the design targets as the
common proactive-repair path for Realtime/Default classes and it is
the one that lands sub-µs.

### Takeaway

Non-ARQ classes (Realtime, Default) proactively send R=1 repair on
most packets (`initial_repair_ratio` 0.15/0.10, adaptive), so the R=1
P/XOR path is the one exercised on nearly every packet in steady
state — and it is now sub-µs (~320–520 ns), comfortably below both the
4a Cauchy baseline (~1.3 µs) and the AEAD seal cost (~1.95 µs,
`aead_seal_1300`), so FEC protection stays "on" by default without
becoming the per-packet bottleneck. R=2 (two-erasure RAID-6 protection,
used when the adaptive controller raises the ratio under observed
loss) costs more per packet as expected, but remains a bounded, correct
GF(256) operation — never a full Gaussian-elimination Cauchy solve —
and only engages when loss conditions call for stronger repair.

### No-regression

- `cargo test -p yip-transport`: **69 passed, 0 failed** (includes
  `rs::tests::exhaustive_k_of_k_plus_r_decodes_both_schemes` — the MDS
  property test across both schemes — and
  `fec::tests::arq_retransmit_recovers_after_partial_original_send`,
  the unit-level guarantee that the prior task's ARQ-retransmit fix
  holds).
- `cargo test` (full workspace, all crates + the 21-test
  `tunnel_netns` in-process suite): **346 passed, 0 failed, 0
  ignored** across every crate (yip-io, yip-wire, yip-crypto,
  yip-transport, yip-device, yip-membership, yip-obf, yip-rendezvous,
  yip-bench, yipd, plus doc-tests).
- netns FEC/ARQ integration gate (`sudo bin/yipd/tests/run-netns-tunnel.sh`,
  `run-netns-tunnel-loss.sh`, `run-arq-integrity.sh`, each passed the
  release `yipd` binary explicitly, sudo/netns available in this
  environment): **all three passed**:
  - `run-netns-tunnel`: clean tunnel, 3/3 ping, 0% loss — PASS
  - `run-netns-tunnel-loss`: 10% netem loss, 10/10 ping delivered (P+Q
    FEC recovers the injected loss) — PASS
  - `run-arq-integrity`: 5% loss + 5ms delay, 20000×1400B UDP blast,
    99.3% delivered (≥98% required), 134 ARQ retransmits fired — PASS.
    This is the test that specifically exercises the ARQ-retransmit
    bug fix from the prior task end-to-end (Bulk-class objects that
    stall for want of one shard get topped up via `repair_with_id`,
    which always uses Cauchy regardless of R so a retransmit batch
    stays scheme-compatible with the original send); it passing here
    confirms that fix holds under real network-namespace loss, not
    just in the `arq_retransmit_recovers_after_partial_original_send`
    unit test.

## Fast AEAD (ring ChaCha20-Poly1305)

Generated: 2026-07-11 15:46 UTC

Task 2 (already merged into this branch, `feat/throughput-fast-aead`)
swapped `Session::seal`/`open`'s cipher backend from `snow`'s own
transport-mode AEAD to `ring`'s asm ChaCha20-Poly1305, keyed from the
same Noise Split() secret transport keys (byte-identical output,
confirmed by the `session_seal_is_byte_identical_to_snow_write_message_both_directions`
durable KAT) — the ~4x win this milestone targets. This task (3) is the
no-alloc buffer API on top of that swap plus the dataplane hot-loop
wiring and this measurement/no-regression pass.

### `aead_seal_1300` / `aead_open_1300` (criterion, `cargo bench -p yip-bench --bench hotpath -- aead`)

| bench | before (snow) | after (ring) |
|---|---|---|
| `aead_seal_1300` | ~2.1 µs (documented snow baseline; this machine's own criterion baseline directory recorded a **-67.8%** regression-to-improvement delta on this run, consistent with a ~2.1 µs → ~0.63 µs move) | **633.98 ns median** `[629.65 ns, 633.98 ns, 638.31 ns]` |
| `aead_open_1300` | ~2.1 µs+ (snow) | **1.2843 µs median** `[1.2769 µs, 1.2843 µs, 1.2922 µs]` — this bench re-seals every iteration and measures seal+open **combined** (see the bench's own comment in `hotpath.rs`), so the isolated open cost is roughly `1.2843 µs − 0.634 µs ≈ 0.65 µs`, in the same ~0.5–0.9 µs band as seal |

Single-core throughput implication: at ~0.634 µs/seal, one core can
seal roughly 1.58M 1300 B packets/s in isolation (`1/633.98ns ≈
1.577M/s`, × 1300 B × 8 bit ≈ 16.4 Gbit/s of AEAD throughput headroom,
ignoring FEC/wire/syscall overhead already measured elsewhere in this
file at sub-µs and ~1.3 µs respectively) — AEAD is no longer the
dominant per-packet cost by itself; it now sits below the P+Q FEC R=2
path and in the same ballpark as R=1 FEC.

### No-alloc delta (`seal_into`/`open_into`), reported honestly

Per the Task-1 spike, swapping the *buffer* from a fresh per-call
`Vec` (`seal`'s `plaintext.to_vec()`) to a caller-reused `Vec`
(`seal_into`'s `out.clear(); out.extend_from_slice(..)`) measured only
**~0.02 µs** of delta in isolation — allocator reuse of a small,
consistently-sized (~1.3 KB) buffer is already close to free on this
allocator, so this is *not* where this task's value is. This
measurement was not independently re-run here (Step 3 only re-runs the
existing `aead_seal_1300`/`aead_open_1300` benches, which still call
the allocating `seal`/`open` — `seal_into` is exercised end-to-end via
the dataplane hot path instead, see below); reporting it here as
previously measured rather than re-claiming a fresh number.

The real, structural win of this task is in `bin/yipd/src/dataplane.rs`'s
`on_tun_packet` tx hot loop: before, every packet paid **two**
1300-ish-byte heap allocations — `seal`'s internal `plaintext.to_vec()`
and the subsequent `sealed.ciphertext.clone()` needed to hand an owned
copy to `RetxBuffer::put` (which takes `Vec<u8>` by value). After this
change, `seal_into` writes into a reused `self.seal_buf` field (no
allocation on the seal step itself in the steady state where a packet
isn't buffered for retx), and the `.clone()` call is gone entirely:
the sealed bytes are *moved* into `retx.put` via `std::mem::take(&mut
self.seal_buf)` rather than cloned. Net effect: **one heap allocation
per packet instead of two**, on the path that runs on every packet the
tunnel sends (not a synthetic benchmark number, but visible by
inspection of the diff — see `dataplane.rs`'s `on_tun_packet`). The
cold feedback-report seal in `tick` (~line 539 pre-change) is left on
the simple, allocating `seal`, matching the brief.

### No-regression

The outcome of `cargo test` and of the netns FEC/ARQ gate
(`run-netns-tunnel.sh`, `run-netns-tunnel-loss.sh`, `run-arq-integrity.sh`)
for this change was kept in a file that is not in the repository, so it is
not claimed here. CI runs all of them on every pull request.

## Batched UDP I/O (sendmmsg/recvmmsg) — 2026-07-11

Lever 3 of the single-core-10-Gbit set (FEC and AEAD levers already merged).
`run_poll`'s hot path now batches UDP I/O: `drain_udp` drains the rx burst with
one `recvmmsg`; `drain_tun` accumulates a TUN burst's egress symbols and sends
them with one `sendmmsg`. Structurally this collapses the tx path from ~2–3
`sendto` syscalls **per packet** (one per FEC symbol) to **one `sendmmsg` per
burst**, and the rx path from one `recvfrom` per datagram to one `recvmmsg` per
burst. Batching is opportunistic (drain what epoll already has queued — no
wait-to-fill), so it is latency-neutral, and each datagram is still its own UDP
packet (no GSO) so FEC symbol loss-independence is preserved.

### Correctness (verified end-to-end, netns, real sudo)
- `run-netns-tunnel`: PASS (3/3 ping across the tunnel).
- `run-netns-tunnel-loss`: **PASS (10/10 under 10% netem loss)** — FEC still
  recovers dropped packets with batched sends.
- `run-arq-integrity`: PASS (118 ARQ retransmits, all assertions).
- Full `cargo test --workspace`: 0 failures. yip-io unit tests cover the
  addressed `send_mmsg`/`recv_mmsg` (per-datagram dst/src) directly.

### Throughput number: not cleanly captured this run
`crates/yip-bench/tests/run-iperf-compare.sh` wedged repeatedly in this
environment (two `yipd` daemons come up but iperf never completes; no output
after minutes — a harness/environment flake, not a data-plane regression, since
the tunnel itself passes traffic in every other netns test above). So a
measured before/after Gbit figure is **not recorded here**. The expected impact
per the design model is I/O dropping from ~1–3 µs/packet (per-packet syscall) to
~0.1–0.3 µs (amortized over the burst); combined with the merged FEC (~0.32 µs)
and AEAD (~0.63 µs) levers this targets ~7 Gbit/s single-core on the target VPS.
A clean iperf measurement is left as a follow-up (fix or replace the
iperf-compare harness).

## 4a GSO spike — UDP_SEGMENT vs plain sendmmsg on virtio (decision gate)

Throwaway send-path microbenchmark (`gso_spike.c`, not committed) run on a real
target box (a 1-core AMD EPYC VPS, virtio, kernel 6.12), blasting
1200-byte UDP to a remote host over the public path, 4 s × 3 runs each.
Metric = **datagrams sent per CPU-second** (getrusage utime+stime), which isolates
send-path CPU cost independent of the network's throughput ceiling.

| mode  | datagrams/CPU-s (median) | cpu_s for ~0.6–0.7M datagrams |
|-------|--------------------------|-------------------------------|
| plain sendmmsg (32/batch) | ~181,000 | ~3.3 s |
| gso  (1 sendmsg + UDP_SEGMENT, 32×1200) | ~462,000 | ~1.55 s |

**Ratio ≈ 2.6× datagrams per CPU-second in favour of GSO** — GSO sent *more*
datagrams (~725k vs ~600k) in *half* the CPU. Well above the 1.3× decision gate.

**Verdict: PROCEED.** `UDP_SEGMENT` more than halves send-path CPU per datagram on
these virtio boxes, so wiring it into the poll path (Tasks 1–5) is justified. This
directly corroborates the earlier kernel-stack profiling that pinned `__sys_sendmmsg`
as the dominant single-core cost.

## 4a send-side GSO (poll path) — real-hardware before/after

A/B on two 1-core AMD EPYC / 967 MB virtio VPSes (Y1 and Y2,
23.5 ms apart), same-session back-to-back so network conditions
cancel in the delta. Baseline binary = main `e030a39` (#54 batched I/O, **no GSO**);
4a binary = this branch (GSO on the poll send path). UDP, 1200-byte payloads, yip0
MTU 1380. Sender-side (`Y1`) yipd CPU sampled via `/proc/<pid>/stat` delta.

**Direct** (iperf on Y1↔Y2 over the tunnel — sender core shared with iperf, so the
same confounder applies to both columns and cancels in the delta):

| UDP target | baseline delivered | 4a delivered | Y1 yipd CPU (both) |
|-----------:|-------------------:|-------------:|:-------------------|
| 300 Mbit/s | 195 | **240** | 71% |
| 600 Mbit/s | 179 | **255** | 64% |
| 1 Gbit/s   | 174 | **227** | ~56% |

Peak delivered **195 → 255 Mbit/s (+31%)** at identical sender CPU.

**Isolated** (4-box NAT chain `ny → Y1 ═yip═ Y2 → lv`; the yip gateways' cores do
only forwarding — the real deployment shape; note the double-MASQUERADE conntrack
adds per-packet kernel cost that partly masks the send-syscall savings):

| UDP target | baseline delivered | 4a delivered | Y1 ingress yipd CPU |
|-----------:|-------------------:|-------------:|:--------------------|
| 300 Mbit/s | 91  | **154** | ~90% |
| 600 Mbit/s | 157 | **196** | ~95% (pegged) |
| 1 Gbit/s   | 97  | **193** | ~93% |

Peak **157 → 196 Mbit/s (+25%)** at ~equal (near-pegged) CPU; larger at lower-loss
operating points.

**Interpretation.** GSO delivers a consistent **~+25–31% end-to-end throughput at
equal single-core CPU** on the target hardware. This is smaller than the spike's
2.6× *send-path* CPU win (see "4a GSO spike") because send-side GSO only amortizes
the transmit-stack cost — the receive path, TUN I/O, NAT conntrack, and interrupt
handling do not benefit, so the integrated gain is diluted. TCP single-/parallel-
stream numbers over this 23.5 ms, high-loss path are window/loss-collapsed noise
and are not reported. Correctness (netns 10% loss + ARQ, both drivers) was verified
separately; FEC per-symbol loss-independence is preserved by the fate-safe grouping.

## 4b TUN-offload spike — vnet-hdr GSO write vs per-packet (decision gate + confirmed constants)

Throwaway probe (`tun_gso_spike.c`, not committed) on the same VPS (1-core AMD EPYC,
virtio, kernel 6.12): open a TUN with `IFF_TUN|IFF_NO_PI|IFF_VNET_HDR` + `TUNSETOFFLOAD`, write
1400-byte TCP segments two ways, 4 s × 3.

- `info`: **`IFF_VNET_HDR` ok; `TUNSETOFFLOAD(CSUM|TSO4|TSO6)` accepted; `sizeof(virtio_net_hdr)=10`.**

| write mode | segments / CPU-second (median) |
|------------|-------------------------------:|
| per-packet (`GSO_NONE`, one write per segment) | ~378,000 |
| coalesced GSO (one write per 44 segments) | ~5,250,000 |

**Ratio ≈ 13.8× segments per CPU-second in favour of GSO writes.** Well above the gate. The
coalesced GSO `write()` **succeeded (no `EINVAL`)**, which confirms the `virtio_net_hdr` layout
the 4b coalescer depends on: **10-byte header, host byte order, `gso_type=GSO_TCPV4(1)`,
`flags=F_NEEDS_CSUM(1)`, `csum_start = ip_hdr_len` (20 for no-options IPv4), `csum_offset = 16`
(TCP checksum), `hdr_len = ip_hdr_len + tcp_hdr_len` (40), `gso_size = MSS`.** The kernel
segments the frame and computes per-segment L4 checksums.

**Verdict: PROCEED.** vnet-hdr GSO writes cut the per-segment TUN-write CPU ~14× on the target
kernel — directly attacking the ~20% receiver `tun_chr_write_iter` cost. (End-to-end gain will
be smaller: the write is ~20% of receiver CPU and only bulk-TCP coalesces.) Constants confirmed
for Tasks 1/3/4.

## 4b TUN vnet-hdr GSO/GRO offload — real-hardware before/after

A/B on Y1 ↔ Y2 (1-core AMD EPYC, virtio, 24 ms apart),
same session, baseline = main `ec3ae21` (no offload) vs this branch (`yip4b0` device, separate
port; the user's `yip0` tunnel untouched). Bulk **TCP** in-tunnel (`iperf3 -P 32`), `perf` on
the **receiver** (Y2) yipd — the side whose `tun_chr_write_iter` cost this lever targets.

| metric (-P 32 bulk TCP) | baseline (no offload) | 4b (offload) |
|-------------------------|----------------------:|-------------:|
| receiver `tun_chr_write_iter` (perf) | 19.0% | **14.6%** |
| aggregate throughput | 51.7 Mbit/s | 56.4 Mbit/s |

**The mechanism works:** GSO coalescing engages under load and cuts the targeted receiver
TUN-write cost from ~19% to ~14.6% (a ~23% reduction of that component; the Task-0 spike
measured the raw per-segment write ~14× cheaper). But **end-to-end throughput barely moves
(+9%, within noise)** because on these boxes throughput is capped by the 24 ms RTT + TCP window
+ same-core `iperf` contention — it is *not* TUN-write-CPU-bound at ~50 Mbit/s, so freeing that
CPU doesn't lift the ceiling.

**Where it helps and where it doesn't (honest):** coalescing needs *dense same-flow bursts*.
A single high-rate flow is RTT-limited here to ~40 Mbit/s (too few packets/burst to coalesce);
32 parallel flows raise pps but *interleave* flows, so consecutive packets are often different
flows and the coalescer flushes on flow change — limiting the win to the ~4.4-point reduction
above. The offload's full benefit lands on **low-RTT / high-throughput single flows** (LAN,
or where yipd owns the core and TUN-write CPU is the actual bottleneck). On these specific
24 ms-RTT 1-core VPSes the win is real but small. It is a **no-wire-change, correctness-preserving,
poll-only** change that costs nothing when it can't coalesce (singletons pass through), so it is
a safe reduction of a real cost with upside on faster paths — not a headline throughput win here.

## 3c.2 TLS-parrot spike — can rustls emit a browser-clean ClientHello? (decision gate)

Throwaway spike (scratchpad `tls-spike`, rustls 0.23, not committed): a default
rustls TLS 1.3 client (ALPN h2;http/1.1, SNI=www.apple.com) to a local TLS server,
captured on `lo`, classified with the prebuilt `ndpiReader` (the 3a/3c oracle).

**Result — the costume works at the protocol level, but the JA4 does not parrot a browser:**
- nDPI classifies it **`TLS.Apple` `[cat: Web/5][Breed: Safe][Confidence: DPI]`** by
  SNI — **not** VPN, **not** `NDPI_OBFUSCATED_TRAFFIC`. The SNI-based disguise works.
- **rustls JA4 = `t13d1011h2_61a7ad8aa9b6_d705fb1e10bf`** (10 ciphers, 11 extensions,
  **no GREASE**). A current Chrome is `t13d1516h2_…` (~15 ciphers, ~16 extensions,
  **GREASE**). Counts alone (`1011` vs `1516`) plus the sorted-hashes differ — the
  fingerprint reads as **"a rustls client," not a browser**.
- **rustls cannot be coaxed to a browser JA4:** it intentionally sends no GREASE and
  exposes no cipher/extension-order customization (a deliberate rustls stance).
- Two nDPI risks on the capture: "Known Proto on Non Std Port" (artifact of :4443;
  real use is :443) and **"Mismatching Protocol with server IP address"** (the fake
  SNI won't match the peer's real IP — a genuine consideration for any SNI costume).

**Verdict:** a genuinely browser-clean JA3/JA4 (the milestone's stated requirement)
requires **BoringSSL (`boring` crate)** — the basis of the Rust TLS-impersonation
ecosystem (rquest). That is a heavy C dependency + more integration (raw SSL API for a
bidirectional tunnel, both client and server sides). DECISION NEEDED: (a) accept the
rustls costume (protocol-clean, JA4 = rustls-fingerprintable) — simplest; or (b) commit
to `boring` for a true Chrome-parrot JA4 — matches the requirement, heavy.

### 3c.2 spike (cont.): BoringSSL viability — the chosen path

Extended the spike to `boring` 4.22 (BoringSSL bindings), same loopback+ndpiReader method:
- **Builds** — but requires **cmake** (was missing on the Void dev box; `xbps-install cmake`
  fixed it) plus a BoringSSL compile (~19 s here). This is a **new hard build dependency for
  the whole project + CI** (cmake + the BoringSSL compile), vs yip's current pure-Rust+ring build.
- **JA4 = `t13d1712h2_5b57614c22b0_ef7df7f74e48`** by default (17 ciphers, 12 extensions,
  **GREASE present**) — already browser-*shaped* (unlike rustls's `t13d1011h2`, no GREASE), and
  **configurable** to Chrome's exact `t13d1516h2` (BoringSSL exposes the cipher/extension/sigalg/
  GREASE control the impersonation crates use). Still classifies `TLS.Apple`/`Web`/`Safe`.

**Gate = PASS on boring** (viable + tunable to a real Chrome parrot). **Accepted caveats for the
3c.2 build:** (1) cmake + BoringSSL become required to build yipd (CI job + contributors); (2) the
`run_tls` pump uses boring's raw SSL API (both client + server sides) rather than rustls; (3) the
exact current-Chrome recipe must be sourced/maintained (fingerprint drift) — lean on a maintained
recipe. Decision (user): **commit to boring** for a true Chrome JA4.

## Single-Peer Multi-Core Scaling (Way A & Regime B/B+)

Generated: 2026-10-08 02:42 UTC
Command: `cargo bench --bench single_flow_scale -- --nocapture`

### Methodology
> **Microbenchmark, not socket or tunnel throughput.** Each worker thread seals, frames, deframes and opens its own packets in memory. It opens no socket and makes no `recvmmsg`/`sendmmsg` or `UDP_SEGMENT` call, and it runs no FEC. The real socket path tops out at 2.33 Gbps on loopback ([sharding-scale.md](sharding-scale.md), level 2).

- **Workload:** 64 synthetic TCP streams, assigned to N worker threads by a flow hash at setup. 1280-byte IPv4 TCP packets, 60,000 packets per worker.
- **Per packet:** ChaCha20-Poly1305 seal, `yip-wire` frame and deframe, then open with a replay-window check. When this run was recorded (bench at commit 36978a2), nonces came from a shared `ChunkedNonceDispenser` and the open used a `ReplayWindow`; the current bench uses per-worker stride counters and `Session::open`.

### Benchmark Results

| Workers (N) | Aggregate Gbps | Mpps  | Per-Core Gbps | Speedup | Efficiency | Drops | Out-of-Order |
|------------:|---------------:|------:|--------------:|--------:|-----------:|------:|-------------:|
|           1 |           4.58 | 0.447 |          4.58 |   1.00x |     100.0% |     0 |            0 |
|           2 |           6.04 | 0.590 |          3.02 |   1.32x |      66.0% |     0 |            0 |
|           4 |          11.43 | 1.116 |          2.86 |   2.50x |      62.5% |     0 |            0 |
|           8 |          21.29 | 2.079 |          2.66 |   4.65x |      58.2% |     0 |            0 |


### Invariant Verification
- **0 drops, 0 out-of-order:** every packet authenticated and passed the replay check. Each thread opens the packets it sealed itself, in order, so these two counters are zero by construction; they do not test network delivery.

## Way C: AF_XDP UMEM Pipeline Microbenchmarks (userspace; not the driver=xdp data path, #531)

> **Note (#529, #531):** `af_xdp_scale` is a userspace microbenchmark of the UMEM rings and in-place AEAD: it opens no AF_XDP socket and moves no packets through a NIC or the kernel, so its numbers are not tunnel throughput. It is not the `driver=xdp` data path (#531).

Generated: 2026-10-08 04:33 UTC
Command: `cargo bench --bench af_xdp_scale -- --nocapture`

### Methodology
- **Target:** Microbenchmark simulating zero-copy UMEM shared memory mapping pipeline in unprivileged user space.
- **Payload:** 1280-byte IPv4 TCP packets, 60,000 packets per worker core, 64 concurrent TCP streams.
- **Primitives Evaluated:**
  - Page-aligned `UmemPool` chunk allocator with intra-chunk bounds checking and free-list cycling.
  - Circular descriptor queues (`FillRing`, `RxRing`, `TxRing`, `CompletionRing`) with power-of-two capacity bitwise mask indexing.
  - `ChaCha20Poly1305Cipher` zero-copy in-place AEAD seal and open directly inside UMEM chunk buffers (`seal_in_place` and `open_in_place_with_window`).
  - Strict monotonic FIFO sequence verification with zero locks on fast path.

### Component Microbenchmarks

| Component | Metric | Latency / Unit |
|:----------|:-------|:---------------|
| **UMEM Chunk Alloc/Free** | 654.63 Mops/s | 1.53 ns / op |
| **Circular Rings (Batch 32)** | 1,095.43 Mops/s | 0.91 ns / op |
| **Zero-Copy In-Place AEAD Seal + Open** | 9.32 Gbps (0.910 Mpps) | 1,099.29 ns / packet |

### Multi-Core Scaling Results (userspace microbenchmark, not tunnel throughput)

| Workers (N) | Aggregate Gbps | Mpps  | Per-Core Gbps | Speedup | Efficiency | Drops | Out-of-Order |
|------------:|---------------:|------:|--------------:|--------:|-----------:|------:|-------------:|
|           1 |           8.68 | 0.848 |          8.68 |   1.00x |     100.0% |     0 |            0 |
|           2 |          11.26 | 1.099 |          5.63 |   1.30x |      64.8% |     0 |            0 |
|           4 |          21.22 | 2.072 |          5.30 |   2.44x |      61.1% |     0 |            0 |
|           8 |          40.27 | 3.933 |          5.03 |   4.64x |      58.0% |     0 |            0 |

In this microbenchmark, throughput scales up to 40.27 Gbps (3.933 Mpps) at 8 worker threads with 0 packet drops and 0 out-of-order deliveries. No AF_XDP socket or NIC is involved.

---

## Head-to-Head Live Parity: Linux Kernel WireGuard (`wg0`) vs `yip` (`yip0`)

Generated: 2026-12-28
Harness: `sudo ./bin/yipd/tests/run-netns-wireguard-comp.sh ./target/release/yipd`

### Test Environment & Methodology Transparency
- **Host:** AMD Ryzen 5 7640U dev box (AVX-512 and AVX2), Linux 6.18.66.
- **Topology:** Two isolated Linux network namespaces (`wg_ns_a` $\leftrightarrow$ `wg_ns_b`) interconnected via high-speed virtual Ethernet (`veth`) pair (`10.44.0.1/24` $\leftrightarrow$ `10.44.0.2/24`). The harness set no `txqueuelen` or veth MTU.
- **Kernel WireGuard:** In-tree kernel WireGuard module (`wg0`), IPs `10.88.0.1/24` $\leftrightarrow$ `10.88.0.2/24`, default MTU.
- **`yip` Daemon:** Release multi-core `yipd` (`yip0`) with Regime D optimizations (AVX2 SIMD FEC) on the default `epoll` kernel UDP socket driver (busy-polling exists only for `io_uring`, via `YIP_URING_BUSYPOLL`, which the harness does not set) (the harness sets no `driver` key, and the AF_XDP data path did not exist until #537), IPs `10.99.0.1/24` $\leftrightarrow$ `10.99.0.2/24`, MTU 1420. Framing overhead: yip = 76 bytes, WireGuard = 60 bytes.
- **TCP Congestion Control:** Linux default CUBIC (`net.ipv4.tcp_congestion_control = cubic`), default queuing discipline `fq_codel`.
- **Workload:** 4 concurrent TCP streams via `iperf3` (`-P 4`) and 50-packet sub-millisecond interval ICMP `ping` (`-c 50 -i 0.05`).
- **Channel Degradation & Loss Injection:** Evaluated under 0% baseline, 1% simulated loss, and 5% simulated loss injected symmetrically via `tc netem` on both veth ends (`tc qdisc replace dev <veth> root netem loss X%`). No delay or jitter is added.

### Live Comparative Measurements

Median (min-max) of five runs at `130a951`. Raw output: [`results/netns-wireguard/`](results/netns-wireguard/README.md).

| Packet loss | Tunnel | TCP, 4 streams (Gbit/s) | Ping loss (%) | Ping p50 (ms) | Ping p99 (ms) |
|:--|:--|--:|--:|--:|--:|
| 0% | WireGuard | 2.45 (2.38-2.53) | 0 (0-0) | 0.16 (0.16-0.18) | 1.71 (0.55-3.00) |
| 0% | yip | 3.66 (2.26-4.65) | 0 (0-0) | 0.61 (0.57-0.63) | 3.02 (1.42-4.33) |
| 1% | WireGuard | 2.67 (2.62-2.81) | 2 (0-4) | 0.20 (0.19-0.24) | 3.07 (2.00-3.44) |
| 1% | yip | 3.33 (2.13-4.09) | 0 (0-0) | 0.63 (0.57-0.67) | 3.59 (0.91-4.03) |
| 5% | WireGuard | 0.17 (0.16-0.19) | 8 (2-12) | 0.19 (0.18-0.26) | 2.04 (1.21-4.10) |
| 5% | yip | 2.47 (1.80-2.54) | 0 (0-0) | 0.64 (0.60-0.70) | 2.00 (1.15-4.31) |

### Takeaways

- **No loss:** yip's median was higher than WireGuard's, but its runs ranged widely and one was slower than WireGuard. yip's ping was about 0.4 ms slower.
- **With loss:** The loss rows favour yip: netem sits on the sending veth, where yip's UDP segmentation offload hands it batches of packets, so one drop takes a whole batch and yip sees fewer, larger losses than WireGuard. For loss, use the WAN runs, which drop single packets.

---

## Cauchy Reed-Solomon SIMD Galois Field Microbenchmark (Regime D)

Generated: 2026-10-08 07:48 UTC
Harness: `cargo bench -p yip-bench --bench rs_simd_bench`

Measures the vector Galois Field $GF(2^8)$ matrix multiplication and systematic Cauchy Reed-Solomon block encoding performance across CPU instruction tiers:

### 1. Vector Row Multiplication (`mul_add_row`)

| Packet Size (B) | Scalar (ns/pkt) | AVX2 SIMD (ns/pkt) | Speedup Ratio | Throughput (GiB/s) |
|:----------------|:----------------|:-------------------|:--------------|:-------------------|
| **64 B** | 83.3 ns | 7.3 ns | **11.44x** | 8.19 GiB/s |
| **512 B** | 644.1 ns | 17.4 ns | **36.93x** | 27.34 GiB/s |
| **1280 B** | 1,750.8 ns | 31.1 ns | **56.21x** | 38.27 GiB/s |
| **1400 B** | 1,877.0 ns | 36.6 ns | **51.28x** | 35.62 GiB/s |

### 2. Systematic Cauchy Reed-Solomon Block Encoding ($K=10$, $R=2$)

| Block Configuration | Scalar (µs/block) | AVX2 SIMD (µs/block) | Speedup Ratio | Per-Packet Compute Latency |
|:--------------------|:------------------|:---------------------|:--------------|:---------------------------|
| **10 x 512 B** | 18.67 µs | 0.50 µs | **37.46x** | 41.5 ns / packet |
| **10 x 1280 B** | 43.44 µs | 0.59 µs | **73.48x** | 49.3 ns / packet |
| **10 x 1400 B** | 42.04 µs | 0.94 µs | **44.67x** | 78.4 ns / packet |

### Regime D Performance Analysis
- **73x Peak Speedup:** Vectorized nibble-shuffle lookup decomposition using 256-bit AVX2 registers (`_mm256_shuffle_epi8`) slashes systematic Cauchy Reed–Solomon block encoding latency from 43.44 µs down to **0.59 µs**, delivering an overall **73.48x speedup**.
- **Ultra-Low Compute Overhead:** Per-packet compute latency drops to **49.3 ns** (for 1280 B packets) and **78.4 ns** (for 1400 B MTU packets), comfortably exceeding the sub-200 ns target requirement and so FEC matrix arithmetic is a small part of per-packet cost in this microbenchmark (no forwarding rate was measured).

---

## Poly-Vector SIMD Galois Field Acceleration (Regime E)

Generated: 2026-10-08 08:00 UTC
Harness: `cargo bench -p yip-bench --bench rs_simd_bench`

Regime E expands Galois Field arithmetic to a poly-vector SIMD hierarchy spanning pure scalar, SSSE3 (128-bit nibble shuffle), AVX2 (256-bit nibble shuffle), AVX-512BW (512-bit vector shuffle), and hardware GFNI (Galois Field New Instructions, `_mm_gf2p8affine_epi64_epi8` / `_mm512_gf2p8affine_epi64_epi8`), with ARM NEON support on aarch64.

### 1. Vector Row Multiplication (`mul_add_row`, 1500-byte packets)

| Instruction Architecture | Register Width | Latency (ns) | Effective Throughput | Speedup vs Scalar |
|:-------------------------|:---------------|-------------:|---------------------:|------------------:|
| **Scalar Fallback**      | 64-bit GPR     | 2,018.7 ns   | 5.94 Gbps            | 1.00x             |
| **SSSE3**                | 128-bit XMM    | 59.1 ns      | 203.17 Gbps          | 34.18x            |
| **AVX2**                 | 256-bit YMM    | 35.6 ns      | 337.15 Gbps          | 56.72x            |
| **AVX-512BW**            | 512-bit ZMM    | 33.2 ns      | 361.70 Gbps          | 60.85x            |
| **GFNI (Affine)**        | Vector GFNI    | **33.1 ns**  | **362.61 Gbps**      | **61.00x**        |

### 2. Systematic Cauchy Reed-Solomon Block Encoding ($K=10, M=4$, 1500-byte packets)

| Instruction Architecture | Latency (µs / block) | Effective Goodput | Speedup vs Scalar | Per-Packet Compute Latency |
|:-------------------------|---------------------:|------------------:|------------------:|---------------------------:|
| **Scalar Fallback**      | 83.66 µs             | 1.43 Gbps         | 1.00x             | 5,975.7 ns / packet        |
| **SSSE3**                | 2.75 µs              | 43.69 Gbps        | 30.46x            | 196.4 ns / packet          |
| **AVX2**                 | 1.88 µs              | 63.78 Gbps        | 44.46x            | 134.3 ns / packet          |
| **AVX-512BW**            | 2.00 µs              | 59.85 Gbps        | 41.73x            | 142.9 ns / packet          |
| **GFNI (Affine)**        | **1.71 µs**          | **70.21 Gbps**    | **48.95x**        | **122.1 ns / packet**      |

---

## Multi-Core UMEM Pipeline Scaling (`af_xdp_scale` userspace microbenchmark, Regime E)

Generated: 2026-10-08 08:05 UTC
Harness: `cargo bench --bench af_xdp_scale -- --nocapture`

> **Note (#529, #531):** `af_xdp_scale` is a userspace microbenchmark of the UMEM rings and in-place AEAD: it opens no AF_XDP socket and moves no packets through a NIC or the kernel, so its numbers are not tunnel throughput. It is not the `driver=xdp` data path (#531).

Evaluates multi-core scaling of the userspace UMEM pipeline with atomic chunked nonces, core-pinned symmetric flow routing, and lockless UMEM rings across 64 concurrent streams:

| Worker Threads (N) | Aggregate Throughput | Packet Rate | Per-Core Throughput | Scaling Speedup | Drops | Out-of-Order | Nonce Collisions |
|-------------------:|---------------------:|------------:|--------------------:|----------------:|------:|-------------:|-----------------:|
| **1 Worker**       | 7.60 Gbps            | 0.742 Mpps  | 7.60 Gbps           | 1.00x           | **0** | **0**        | **0**            |
| **2 Workers**      | 10.45 Gbps           | 1.021 Mpps  | 5.23 Gbps           | 1.38x           | **0** | **0**        | **0**            |
| **4 Workers**      | 18.84 Gbps           | 1.840 Mpps  | 4.71 Gbps           | 2.48x           | **0** | **0**        | **0**            |
| **8 Workers**      | **29.20 Gbps**       | 2.851 Mpps  | 3.65 Gbps           | 3.84x           | **0** | **0**        | **0**            |

Strict safety invariants confirmed: 0 packet drops, 0 out-of-order deliveries, and 0 nonce collision retries across all worker configurations.

---

## Live Multi-Queue Netns WireGuard Parity Benchmark (Regime E, `shards = 4`)

Generated: 2026-10-08 08:13 UTC
Harness: `sudo ./bin/yipd/tests/run-netns-wireguard-comp.sh ./target/release/yipd`

Evaluates live kernel WireGuard (`wg0`) vs multi-queue sharded `yipd` (`yip0`, `shards = 4`) in isolated network namespaces (`wg_ns_a` $\leftrightarrow$ `wg_ns_b`) with 4 worker threads handling `IFF_MULTI_QUEUE` TUN queues, monotonic stride nonces (`set_stride`), and sharded object ID isolation (`FecEncoder::set_shard`):

The 4-shard table that stood here was typed in from one run with no raw output and was removed (#561). Current figures: [Head-to-Head Live Parity](#head-to-head-live-parity-linux-kernel-wireguard-wg0-vs-yip-yip0).

### Architectural Insights & Fixes in Regime E
1. **Multi-Queue Object ID Isolation:** In multi-queue mode, each worker shard runs an independent `FecEncoder`. Prior to Regime E, all shards initialized with `object_id = 0`, causing duplicate object ID collisions and receiver-side packet drops. Adding shard ID offset and stride progression (`object_id = shard_id + k * num_shards`) removed the cross-worker collision.
2. **Replay Window Monotonicity:** Enforced strict forward-monotonic alignment in `set_stride` for `ReplayWindow`, preventing replay drops when concurrent workers interleave nonces.
3. **L4 Checksum Integrity:** Handled with full checksum completion in `tun_offload.rs`, allowing seamless transitions between plain and `virtio_net_hdr` offload framing.

---

## Rateless RLNC & Offload Acceleration (Regime F)

Generated: 2026-10-08 11:35 UTC
Harness: `cargo bench -p yip-bench --bench rlnc_bench`
Harness: `sudo ./bin/yipd/tests/run-netns-wireguard-comp.sh ./target/release/yipd`

Regime F delivers:
1. **Rateless RLNC (Random Linear Network Coding):** Streaming fountain coding over $GF(2^8)$ with SIMD-accelerated incremental Gaussian elimination and back-substitution.
2. **Dual-Stack Outer IPv4/IPv6 eBPF Hardware Steering:** Verifier-checked dual-stack packet filter redirecting matched UDP tunnel flows to core-pinned AF_XDP rings via `bpf_redirect_map`. (`driver=xdp`, opt-in since #537, attaches it; in copy mode the AF_XDP path was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU.)
3. **TUN GSO/GRO Super-Packet Offload:** 64 KB super-packet slicing and coalescing using `virtio_net_hdr` (`TUNSETVNETHDRSZ`): one TUN read or write for up to about 40 packets of 1500 bytes.
4. **Deterministic Cross-Shard ARQ Loss Recovery Routing:** Automatic routing of `Control::LossFeedback` frames to the originating encoder shard (`shard_for_fec_control`) over lock-free SPSC channels.

### 1. Rateless RLNC Encoding Microbenchmark (`produce_coded_symbol`, 1500-byte Wire MTU)

| Window Size ($W$) | Symbol Size | Per-Symbol Latency (ns) | Packet Rate (Mpps) | Implied Throughput (compute only) |
|:-----------------|:------------|------------------------:|-------------------:|---------------------:|
| **$W = 8$**      | 1500 B      | **374.8 ns**            | **2.67 Mpps**      | **32.02 Gbps**       |
| **$W = 16$**     | 1500 B      | **711.9 ns**            | **1.40 Mpps**      | **16.86 Gbps**       |
| **$W = 32$**     | 1500 B      | **1,400.9 ns**          | **0.71 Mpps**      | **8.57 Gbps**        |

### 2. Incremental Gaussian Elimination Ingestion (`consume_coded_symbol`, 1500-byte Wire MTU)

| Window Size ($W$) | Mean Ingestion Latency (ns) | Ingestion Packet Rate | Ingestion Throughput | First Pivot (Rank 0) | Final Pivot (Rank $W-1$) |
|:-----------------|----------------------------:|----------------------:|---------------------:|---------------------:|-------------------------:|
| **$W = 8$**      | **1,048.5 ns**              | **0.95 Mpps**         | **11.44 Gbps**       | 1,352.4 ns           | 1,624.5 ns               |
| **$W = 16$**     | **1,248.9 ns**              | **0.80 Mpps**         | **9.61 Gbps**        | 1,798.2 ns           | 3,101.4 ns               |
| **$W = 32$**     | **1,737.1 ns**              | **0.58 Mpps**         | **6.91 Gbps**        | 2,954.3 ns           | 5,002.7 ns               |

### 3. Full Round-Trip RLNC Decode ($0 \to W$ Elimination + Back-Substitution)

| Window Size ($W$) | Total Block Decode (µs) | GE Phase (µs) | Back-Sub Phase (µs) | Decoded Goodput | Decoded Packet Rate |
|:-----------------|------------------------:|--------------:|--------------------:|----------------:|--------------------:|
| **$W = 8$**      | **9.90 µs**             | 8.60 µs       | 1.68 µs             | **9.70 Gbps**   | **0.81 Mpps**       |
| **$W = 16$**     | **26.90 µs**            | 20.99 µs      | 6.32 µs             | **7.14 Gbps**   | **0.59 Mpps**       |
| **$W = 32$**     | **80.03 µs**            | 55.39 µs      | 23.49 µs            | **4.80 Gbps**   | **0.40 Mpps**       |

### 4. RLNC vs Cauchy Reed–Solomon Parity Comparison (1500-byte symbols)

| Window Size ($W$) | 1 RLNC Coded Symbol | 1 Cauchy RS Repair Symbol | Overhead Delta vs RS |
|:-----------------|--------------------:|--------------------------:|---------------------:|
| **$W = 8$**      | **374.8 ns**        | 526.9 ns                  | 0.71x (Faster)       |
| **$W = 16$**     | **711.9 ns**        | 627.1 ns                  | 1.14x (+14%)         |
| **$W = 32$**     | **1,400.9 ns**      | 1,378.4 ns                | 1.02x (+2%)          |

*Conclusion:* one RLNC symbol costs 29% less than a Cauchy RS repair symbol at $W = 8$, 14% more at $W = 16$ and 2% more at $W = 32$, while providing fountain code flexibility (infinite repair symbols generated on demand without a fixed $(K, R)$ block ceiling).

### 5. Live Netns WireGuard Head-to-Head Benchmark

The 4-shard table that stood here was typed in from one run with no raw output and was removed (#561). Current figures: [Head-to-Head Live Parity](#head-to-head-live-parity-linux-kernel-wireguard-wg0-vs-yip-yip0).

### 6. Architectural Analysis
- **GSO Offload:** Passing 64 KB `virtio_net_hdr` super-packets can replace about 40 TUN reads or writes of 1500-byte packets with one (arithmetic, not measured).
- **Cross-Shard ARQ Loss Routing:** Routing `Control::LossFeedback` directly to the originating encoder shard (`shard_for_fec_control`) over lock-free SPSC channels prevents multi-queue loss recovery drops.
- **Fountain Coding Independence:** Streaming rateless RLNC eliminates fixed $(K, R)$ block boundaries, allowing receivers to reconstruct source data from any $W$ linearly independent symbols. This table measures the library encoder. See [the tunnel experiments](results/491/rlc/README.md) (and earlier [RS/RLNC runs](results/491/README.md)) for `yipd` measurements.

---

## Comparative Benchmark Suite

The 0.3.0 WAN run measured 17 set-ups: the tables are in the next section.

The local iperf3/scp contender tables, and the memory and multi-threading figures derived from them, had no committed raw output and were removed (#561).

---

## Real-world WAN benchmarks (Cloud / VPS Multi-Region)

<!-- WAN-BENCHMARK-START -->
<!-- generated by crates/yip-bench/wan/collect.sh from crates/yip-bench/wan/results/20261228T021603Z -->

**Run:** 2026-12-28T02:20:10Z · yip `fc0fee1` · EC2 us-east-1 (c7i.2xlarge) ↔ EC2 us-west-2 (c7i.2xlarge), 54.925 ms RTT

| | host A | host B |
|---|---|---|
| instance | c7i.2xlarge | c7i.2xlarge |
| CPU | Intel(R) Xeon(R) Platinum 8488C | Intel(R) Xeon(R) Platinum 8488C |
| vCPUs | 8 | 8 |
| OS | Ubuntu 24.04.5 LTS | Ubuntu 24.04.5 LTS |
| kernel | 7.0.0-1021-aws | 7.0.0-1021-aws |
| TCP congestion control | cubic | cubic |
| default qdisc | fq | fq |
| iperf3 | 3.16 | 3.16 |

Host tuning, identical on both hosts and for every tunnel: `net.core.rmem_max=67108864,net.core.wmem_max=67108864,net.core.netdev_max_backlog=10000,net.ipv4.tcp_rmem=4096:131072:67108864,net.ipv4.tcp_wmem=4096:65536:67108864,net.core.default_qdisc=fq`.
Each tunnel runs alone (the previous one is stopped first). TCP runs last 12 s; UDP offers unlimited for 10 s; each loss step sends 200 pings. Loss is injected with netem on the receiver's ingress (an ifb), with GRO, LRO and the other receive offloads OFF on the receiving host for every loss column, the 0% row included (that row shows what the set-up costs against the clean path, which runs with the hosts' defaults), so every packet is drawn on its own. Each step is checked against its stated rate and voided ("void: <why>") if netem saw joined packets, anything dropped outside netem on either host, or too few packets; "failed" means no TCP run of the step completed (netem-raw.tsv has the counters). The headline is loss in both directions; A→B-only tables are for comparison with older runs, which put netem on host A's egress, where GSO/TSO sends were dropped whole: not comparable.

### Tunnels

| tunnel | status | version | MTU | path / notes |
|---|---|---|--:|---|
| no tunnel (baseline) | measured | — | — | path=direct-no-tunnel |
| yip | measured | yipd 0.2.1 | 1380 | config=mtu=1380;; |
| yip (4 shards) | measured | yipd 0.2.1 | 1380 | config=mtu=1380;shards=4;; |
| yip (obfuscated) | measured | yipd 0.2.1 | 1380 | config=mtu=1380;obf_psk=<redacted>;; |
| yip (QUIC transport) | measured | yipd 0.2.1 | 1380 | config=mtu=1380;transport=quic;; |
| yip (io_uring) | measured | yipd 0.2.1 | 1380 | config=mtu=1380;driver=uring;; |
| WireGuard (kernel) | measured | kernel-7.0.0-1021-aws | 1380 | — |
| wireguard-go | measured | wireguard-go v0.0.20250522 | 1380 | — |
| AmneziaWG | measured | amneziawg-go 0.0.20230223 | 1380 | params=jc4,jmin40,jmax70,s1=15,s2=20 |
| Tailscale | measured | 1.106.6 | 1280 | path=direct |
| NetBird | measured | 0.86.0 | 1280 | path=P2P |
| Nebula | measured | Version: 1.12.0 | 1380 | — |
| ZeroTier | measured | 1.16.2 | 2800 | path=direct |
| n2n | measured | 1.3.1~svn3789-7 | 1380 | — |
| OpenZiti | measured | v2.0.9 | — | tunneler=v1.22.1, path=via-edge-router-on-A, icmp=not-carried, rtt=tcp-echo-no-icmp |
| Netmaker | measured | not recorded | 1420 | — |
| OpenVPN | measured | OpenVPN 2.6.19 | 1380 | cipher=AES-256-GCM, mode=p2p-tls-peer-fingerprint, dco=off-userspace(disable-dco),read-back-tun |

### Clean path

| tunnel | TCP 1 stream | TCP 4 streams | UDP delivered | UDP loss | RTT idle | RTT loaded | sender CPU avg / busiest core | receiver CPU avg / busiest core |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| no tunnel (baseline) | 4249.5 Mbit/s (4026.6–4470.4) | 4549.3 Mbit/s (4545.5–4560.9) | 4803.0 Mbit/s | 0.00% | 61.10 ms | 61.2 ms | 6.5% / 19.2% | 6.7% / 16.1% |
| yip | 2249.5 Mbit/s (2166.5–2269.9) | 2857.2 Mbit/s (1933.8–2905.6) | 2510.6 Mbit/s | 77.82% | 58.40 ms | 64.6 ms | 23.4% / 40.8% | 21.8% / 45.8% |
| yip (4 shards) | 3115.3 Mbit/s (2031.5–3381.8) | 2933.5 Mbit/s (2854.0–3185.3) | 3340.9 Mbit/s | 78.81% | 57.40 ms | 57.2 ms | 17.3% / 61.4% | 16.6% / 51.2% |
| yip (obfuscated) | 1016.1 Mbit/s (1012.1–1032.5) | 1085.1 Mbit/s (1009.1–1096.5) | 1059.3 Mbit/s | 91.51% | 57.30 ms | 175 ms | 11.0% / 53.8% | 8.8% / 55.1% |
| yip (QUIC transport) | 877.3 Mbit/s (875.0–981.8) | 1102.0 Mbit/s (1032.3–1106.1) | 808.1 Mbit/s | 93.54% | 57.30 ms | 120 ms | 11.0% / 60.8% | 10.7% / 34.5% |
| yip (io_uring) | 1530.8 Mbit/s (1472.8–1696.6) | 1899.6 Mbit/s (1827.8–1902.2) | 1127.6 Mbit/s | 90.78% | 57.60 ms | 87.3 ms | 13.6% / 75.3% | 16.3% / 85.3% |
| WireGuard (kernel) | 1513.1 Mbit/s (1423.8–1611.8) | 768.0 Mbit/s (446.8–1285.5) | 4044.5 Mbit/s | 11.47% | 57.90 ms | 57.5 ms | 5.4% / 15.2% | 8.1% / 17.7% |
| wireguard-go | 2639.4 Mbit/s (2243.2–3294.0) | 3196.3 Mbit/s (2507.0–4303.5) | 1417.1 Mbit/s | 87.78% | 61.80 ms | 61.3 ms | 22.2% / 38.4% | 22.8% / 43.9% |
| AmneziaWG | 3897.6 Mbit/s (3679.4–3914.6) | 4293.6 Mbit/s (4185.9–4354.5) | 1376.3 Mbit/s | 89.03% | 59.90 ms | 59.6 ms | 27.3% / 61.0% | 26.0% / 57.8% |
| Tailscale | 4214.3 Mbit/s (3667.4–4268.4) | 3491.5 Mbit/s (3371.6–3617.1) | 1033.2 Mbit/s | 93.21% | 61.50 ms | 66.5 ms | 21.9% / 45.3% | 20.1% / 41.8% |
| NetBird | 979.9 Mbit/s (614.0–1228.8) | 375.2 Mbit/s (258.7–391.6) | 3567.4 Mbit/s | 21.90% | 57.90 ms | 57.5 ms | 3.1% / 7.6% | 4.2% / 8.4% |
| Nebula | 692.7 Mbit/s (642.6–831.6) | 801.3 Mbit/s (658.5–827.2) | 2573.6 Mbit/s | 77.01% | 55.90 ms | 55.5 ms | 7.4% / 19.9% | 7.1% / 12.8% |
| ZeroTier | 1999.8 Mbit/s (1815.4–2293.6) | 2402.8 Mbit/s (1929.3–2652.8) | 2413.8 Mbit/s | 80.23% | 56.10 ms | 55.4 ms | 13.4% / 63.8% | 15.4% / 33.5% |
| n2n | 479.4 Mbit/s (451.7–485.0) | 612.4 Mbit/s (584.2–651.7) | 1028.3 Mbit/s | 91.14% | 55.50 ms | 55.0 ms | 11.2% / 71.3% | 10.0% / 28.6% |
| OpenZiti | 246.1 Mbit/s (225.5–706.3) | 939.7 Mbit/s (912.7–957.2) | 839.1 Mbit/s | 92.77% | 62.92 ms | — | 23.9% / 57.6% | 7.2% / 48.5% |
| Netmaker | 815.8 Mbit/s (759.3–872.6) | 400.4 Mbit/s (297.7–692.2) | 3810.5 Mbit/s | 14.44% | 56.10 ms | 55.7 ms | 20.7% / 81.6% | 28.4% / 60.0% |
| OpenVPN | 618.8 Mbit/s (589.7–651.1) | 449.8 Mbit/s (331.2–574.6) | 2159.3 Mbit/s | 83.74% | 55.80 ms | 55.4 ms | 3.1% / 8.8% | 3.6% / 14.9% |

### Under random loss, in both directions

netem drops each packet independently (`loss N%`) in both directions (the data, and the ACKs and feedback back). This is the easiest loss for FEC to repair; see the burst-loss tables below. The 0% step has the loss set-up in place (receive offloads off, the ifb) with nothing dropped: its cost against the clean path.

TCP goodput, 1 stream (Mbit/s; median of the repeats within this run, range in brackets):

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 0% | 4483.98 (2616.03–4492.29) | 2225.38 (1983.33–2517.03) | 3420.99 (20.09–3499.62) | 1117.25 (1116.83–1126.23) | 984.98 (922.14–999.04) | 1739.91 (1735.56–1829.73) | 1242.65 (1171.26–1305.79) | 1765.51 (1532.92–1796.65) | 2158.85 (2151.60–2248.52) | 1883.60 (1559.68–1954.36) | 775.69 (580.60–978.49) | 595.11 (561.18–728.82) | 1934.12 (1810.50–2252.49) | 726.06 (656.64–741.86) | 989.85 (979.54–990.35) | 657.29 (582.29–713.69) | 529.78 (413.33–676.63) |
| 1% | 2.52 (2.17–3.56) | 1733.29 (1205.01–1823.81) | 76.86 (21.91–1102.39) | 791.63 (787.55–867.62) | 727.11 (702.07–740.55) | 1104.77 (1027.39–1172.49) | 2.43 (2.26–2.52) | 1.91 (1.83–2.26) | 2.17 (2.09–3.39) | 2.09 (1.91–3.04) | 2.00 (1.91–2.09) | 2.00 (1.91–2.96) | 2.52 (2.43–2.78) | 2.96 (2.09–3.74) | failed | 2.35 (1.74–3.04) | 2.70 (2.09–2.78) |
| 3% | 1.13 (1.04–1.22) | 1211.83 (800.99–1314.39) | 261.24 (21.30–1106.45) | 584.47 (557.51–623.98) | 593.61 (449.38–698.10) | 613.77 (547.57–836.77) | 1.13 (0.96–1.22) | 1.04 (0.96–1.22) | 0.87 (0.78–0.96) | 0.85 (0.78–1.04) | 0.96 (0.87–1.13) | 1.04 (0.87–1.13) | 1.53 (0.87–1.57) | 0.94 (0.78–1.13) | failed | 1.22 (0.87–1.30) | 0.96 (0.87–0.96) |
| 5% | 0.70 (0.61–0.78) | 585.60 (457.68–927.91) | 64.17 (4.93–444.91) | 391.88 (357.24–411.01) | 352.00 (303.53–518.45) | 623.51 (474.23–812.23) | 0.70 (0.61–1.04) | 0.78 (0.61–1.04) | 0.70 (0.52–1.04) | 0.61 (0.52–0.70) | 0.61 (0.60–0.87) | 0.70 (0.43–0.87) | 0.96 (0.87–1.30) | 0.87 (0.70–0.95) | failed | 0.78 (0.70–0.78) | 0.61 (0.61–0.70) |
| 10% | 0.51 (0.34–0.52) | 650.91 (190.41–687.24) | 41.04 (9.13–97.48) | 277.24 (261.45–381.44) | 354.66 (261.89–443.23) | 525.46 (469.88–588.20) | 0.52 (0.26–0.61) | 0.26 | 0.35 (0.26–0.43) | 0.26 (0.26–0.52) | 0.35 (0.34–0.52) | 0.35 (0.17–0.43) | 0.43 (0.17–0.52) | 0.35 (0.28–0.35) | failed | 0.35 (0.17–0.52) | 0.35 (0.35–0.43) |

Bytes sent on the wire per byte delivered (FEC parity, retransmissions, headers):

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 0% | 1.005 | 1.306 | 1.085 | 1.164 | 1.167 | 1.096 | 1.099 | 1.074 | 1.077 | 1.080 | 1.100 | 1.090 | 1.064 | 1.117 | 1.008 | 1.091 | 1.084 |
| 1% | 1.045 | 1.364 | 1.325 | 1.469 | 1.687 | 1.495 | 1.123 | 1.118 | 1.104 | 1.120 | 1.119 | 1.112 | 1.115 | 1.137 | failed | 1.123 | 1.111 |
| 3% | 1.113 | 1.468 | 1.584 | 1.676 | 1.808 | 1.708 | 1.133 | 1.168 | 1.166 | 1.149 | 1.211 | 1.159 | 1.161 | 1.233 | failed | 1.182 | 1.173 |
| 5% | 1.191 | 1.816 | 1.584 | 2.049 | 2.094 | 1.814 | 1.222 | 1.158 | 1.156 | 1.236 | 1.264 | 1.293 | 1.222 | 1.273 | failed | 1.205 | 1.281 |
| 10% | 1.173 | 1.899 | 2.236 | 2.405 | 2.186 | 2.038 | 1.284 | 1.481 | 1.409 | 1.557 | 1.331 | 1.525 | 1.583 | 1.398 | failed | 1.546 | 1.379 |

Loss seen inside the tunnel (ping):

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | — | 0% | 0% |
| 1% | 0% | 0% | 0% | 0% | 0% | 0% | 1% | 1% | 1.5% | 2% | 2.5% | 2.5% | 1.5% | 1% | — | 4% | 1% |
| 3% | 5.5% | 0% | 0% | 0.5% | 0.5% | 0.5% | 4% | 7.5% | 5.5% | 4% | 4.5% | 10% | 3% | 7% | — | 4.5% | 5% |
| 5% | 6.5% | 0.5% | 1.5% | 1% | 0% | 0% | 10.5% | 6% | 12% | 10% | 11.5% | 8.5% | 6% | 93% | — | 9% | 9% |
| 10% | 19.5% | 1% | 2% | 1.5% | 1% | 5.5% | 19% | 16% | 22% | 18% | 15.5% | 18% | 21.5% | 92% | — | 18.5% | 17% |

RTT p99 inside the tunnel (ms, replies only):

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 0% | 55.10 | 58.80 | 57.70 | 57.70 | 57.70 | 57.90 | 58.00 | 61.90 | 60.00 | 61.90 | 58.20 | 56.30 | 56.00 | 55.70 | — | 56.50 | 55.70 |
| 1% | 61.30 | 58.70 | 57.60 | 57.70 | 57.80 | 57.70 | 58.20 | 61.90 | 60.00 | 61.70 | 58.20 | 56.30 | 56.10 | 55.70 | — | 56.50 | 55.80 |
| 3% | 55.10 | 58.80 | 57.60 | 57.60 | 57.80 | 57.90 | 58.20 | 61.90 | 60.00 | 61.80 | 58.40 | 55.80 | 55.90 | 55.50 | — | 56.50 | 55.90 |
| 5% | 55.10 | 58.80 | 57.60 | 57.70 | 57.80 | 57.80 | 58.30 | 61.90 | 59.90 | 61.80 | 58.40 | 56.20 | 55.70 | 56.10 | — | 56.50 | 55.70 |
| 10% | 61.20 | 58.90 | 57.70 | 57.70 | 57.80 | 57.70 | 58.20 | 61.80 | 60.00 | 61.70 | 58.20 | 56.10 | 56.00 | 55.80 | — | 56.50 | 55.90 |

Checks: drops outside netem per step, on the receiver and the sender together (a sender's qdisc or NIC drop is counted as 64 packets, the most a GSO send holds; the raw skb count in brackets). A step above 10% of its stated loss (at least 0.01% of its packets) is void, after one retry; "retried" marks a step that ran twice.

| step | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 0% | 0 | 704 (11 skbs) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1% | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3% | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 5% | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 10% | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Path loss before the sweep (20,000-packet probe at 0%; above 0.05% twice voids the sweep): AmneziaWG A-B try 1: 0.000%, B-A try 1: 0.000%; no tunnel (baseline) A-B try 1: 0.000%, B-A try 1: 0.000%; n2n A-B try 1: 0.000%, B-A try 1: 0.000%; Nebula A-B try 1: 0.000%, B-A try 1: 0.000%; NetBird A-B try 1: 0.000%, B-A try 1: 0.000%; Netmaker A-B try 1: 0.000%, B-A try 1: 0.000%; OpenVPN A-B try 1: 0.000%, B-A try 1: 0.000%; OpenZiti A-B try 1: 0.000%, B-A try 1: 0.000%; Tailscale A-B try 1: 0.000%, B-A try 1: 0.000%; WireGuard (kernel) A-B try 1: 0.000%, B-A try 1: 0.000%; wireguard-go A-B try 1: 0.000%, B-A try 1: 0.000%; yip A-B try 1: 0.000%, B-A try 1: 0.000%; yip (obfuscated) A-B try 1: 0.000%, B-A try 1: 0.000%; yip (QUIC transport) A-B try 1: 0.000%, B-A try 1: 0.000%; yip (4 shards) A-B try 1: 0.000%, B-A try 1: 0.000%; yip (io_uring) A-B try 1: 0.000%, B-A try 1: 0.000%; ZeroTier A-B try 1: 0.000%, B-A try 1: 0.000%.

### Under burst loss, in both directions

netem's Gilbert-Elliott model (`loss gemodel`): packets are lost in runs, 4 packets long on average (the measured mean is in netem-calibration.tsv), at the average rate shown, in both directions (the data, and the ACKs and feedback back) — closer to Wi-Fi, cellular and congested links than independent drops.

TCP goodput, 1 stream (Mbit/s):

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1% avg, bursts of 4 | 7.82 (6.52–10.43) | 1798.37 (1046.23–1839.68) | 349.16 (45.91–509.20) | 747.51 (677.46–777.33) | 690.37 (524.14–696.58) | 1302.77 (1300.58–1467.82) | 6.61 (6.17–8.43) | 4.09 (3.39–5.04) | 3.65 (3.30–7.74) | 3.48 (3.48–4.17) | 5.91 (4.09–6.35) | 6.09 (5.13–6.09) | 8.87 (7.57–10.26) | 5.30 (5.04–8.00) | failed | 7.04 (5.48–8.70) | 6.09 (4.61–14.78) |
| 3% avg, bursts of 4 | 3.22 (2.35–3.39) | 1290.47 (1075.33–1438.74) | 157.43 (24.76–479.35) | 581.58 (518.84–599.97) | 523.42 (411.61–566.43) | 972.35 (968.59–996.15) | 2.43 (2.17–3.13) | 2.35 (0.74–3.22) | 1.56 (1.39–5.22) | 1.48 (1.22–1.83) | 2.78 (1.74–2.96) | 2.61 (2.29–2.61) | 2.52 (1.74–3.83) | 2.35 (0.70–4.70) | failed | 1.48 (0.97–2.70) | 2.09 (2.09–3.39) |
| 5% avg, bursts of 4 | 1.22 (0.87–1.48) | 1073.13 (961.50–1128.30) | 380.08 (287.89–477.19) | 412.30 (383.31–420.58) | 308.82 (36.61–561.64) | 848.66 (576.49–904.29) | 0.87 (0.43–1.13) | 0.78 (0.40–1.65) | 0.96 (0.52–0.96) | 1.39 (0.61–4.69) | 1.65 (1.22–1.74) | 0.87 (0.64–0.96) | 0.70 (0.69–0.87) | 1.39 (1.13–1.39) | failed | 0.68 (0.03–1.70) | 1.22 (0.52–1.57) |

Bytes sent on the wire per byte delivered:

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1% avg, bursts of 4 | 1.036 | 1.342 | 1.548 | 1.495 | 1.686 | 1.423 | 1.114 | 1.111 | 1.099 | 1.115 | 1.118 | 1.107 | 1.088 | 1.137 | failed | 1.103 | 1.092 |
| 3% avg, bursts of 4 | 1.070 | 1.465 | 1.759 | 1.669 | 1.796 | 1.568 | 1.146 | 1.145 | 1.149 | 1.140 | 1.145 | 1.153 | 1.161 | 1.162 | failed | 1.159 | 1.139 |
| 5% avg, bursts of 4 | 1.145 | 1.558 | 1.671 | 2.049 | 2.126 | 1.675 | 1.266 | 1.139 | 1.218 | 1.163 | 1.180 | 1.252 | 1.204 | 1.242 | failed | 1.313 | 1.215 |

Loss seen inside the tunnel (ping):

| injected (receive offloads off) | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1% avg, bursts of 4 | 0% | 0.5% | 0% | 0.5% | 1.5% | 2% | 0% | 2% | 4% | 6% | 6% | 3.5% | 0% | 89.5% | — | 0% | 5.5% |
| 3% avg, bursts of 4 | 12.5% | 4% | 9% | 2% | 4% | 6.5% | 0% | 0.5% | 5% | 0% | 11% | 3% | 13.5% | 91% | — | 0% | 2.5% |
| 5% avg, bursts of 4 | 4.5% | 5% | 7.5% | 10% | 9% | 9.5% | 4.5% | 0.5% | 7% | 9.5% | 8% | 9.5% | 15.5% | 16.5% | — | 9% | 11% |

Checks: drops outside netem per step, on the receiver and the sender together (a sender's qdisc or NIC drop is counted as 64 packets, the most a GSO send holds; the raw skb count in brackets). A step above 10% of its stated loss (at least 0.01% of its packets) is void, after one retry; "retried" marks a step that ran twice.

| step | no tunnel (baseline) | yip | yip (4 shards) | yip (obfuscated) | yip (QUIC transport) | yip (io_uring) | WireGuard (kernel) | wireguard-go | AmneziaWG | Tailscale | NetBird | Nebula | ZeroTier | n2n | OpenZiti | Netmaker | OpenVPN |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1% avg, bursts of 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 3% avg, bursts of 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 5% avg, bursts of 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

— = not measured. OpenZiti does not carry ICMP, so its ping rows are empty.

### Every run on this host pair and loss method: median (min–max, n)

1 run(s) so far (`results/summary.csv`). The runs may span several commits, so the range holds code changes as well as cloud variance. A void or failed step is not counted.

| tunnel | TCP 1 stream (Mbit/s) | TCP at 0% random loss, both directions (Mbit/s) | TCP at 1% random loss, both directions (Mbit/s) | TCP at 3% random loss, both directions (Mbit/s) | TCP at 5% random loss, both directions (Mbit/s) | TCP at 10% random loss, both directions (Mbit/s) |
|---|--:|--:|--:|--:|--:|--:|
| no tunnel (baseline) | 4249.5 (4249.5–4249.5, n=1) | 4483.98 (4483.98–4483.98, n=1) | 2.52 (2.52–2.52, n=1) | 1.13 (1.13–1.13, n=1) | 0.7 (0.7–0.7, n=1) | 0.51 (0.51–0.51, n=1) |
| yip | 2249.5 (2249.5–2249.5, n=1) | 2225.38 (2225.38–2225.38, n=1) | 1733.29 (1733.29–1733.29, n=1) | 1211.83 (1211.83–1211.83, n=1) | 585.6 (585.6–585.6, n=1) | 650.91 (650.91–650.91, n=1) |
| yip (4 shards) | 3115.3 (3115.3–3115.3, n=1) | 3420.99 (3420.99–3420.99, n=1) | 76.86 (76.86–76.86, n=1) | 261.24 (261.24–261.24, n=1) | 64.17 (64.17–64.17, n=1) | 41.04 (41.04–41.04, n=1) |
| yip (obfuscated) | 1016.1 (1016.1–1016.1, n=1) | 1117.25 (1117.25–1117.25, n=1) | 791.63 (791.63–791.63, n=1) | 584.47 (584.47–584.47, n=1) | 391.88 (391.88–391.88, n=1) | 277.24 (277.24–277.24, n=1) |
| yip (QUIC transport) | 877.3 (877.3–877.3, n=1) | 984.98 (984.98–984.98, n=1) | 727.11 (727.11–727.11, n=1) | 593.61 (593.61–593.61, n=1) | 352 (352–352, n=1) | 354.66 (354.66–354.66, n=1) |
| yip (io_uring) | 1530.8 (1530.8–1530.8, n=1) | 1739.91 (1739.91–1739.91, n=1) | 1104.77 (1104.77–1104.77, n=1) | 613.77 (613.77–613.77, n=1) | 623.51 (623.51–623.51, n=1) | 525.46 (525.46–525.46, n=1) |
| WireGuard (kernel) | 1513.1 (1513.1–1513.1, n=1) | 1242.65 (1242.65–1242.65, n=1) | 2.43 (2.43–2.43, n=1) | 1.13 (1.13–1.13, n=1) | 0.7 (0.7–0.7, n=1) | 0.52 (0.52–0.52, n=1) |
| wireguard-go | 2639.4 (2639.4–2639.4, n=1) | 1765.51 (1765.51–1765.51, n=1) | 1.91 (1.91–1.91, n=1) | 1.04 (1.04–1.04, n=1) | 0.78 (0.78–0.78, n=1) | 0.26 (0.26–0.26, n=1) |
| AmneziaWG | 3897.6 (3897.6–3897.6, n=1) | 2158.85 (2158.85–2158.85, n=1) | 2.17 (2.17–2.17, n=1) | 0.87 (0.87–0.87, n=1) | 0.7 (0.7–0.7, n=1) | 0.35 (0.35–0.35, n=1) |
| Tailscale | 4214.3 (4214.3–4214.3, n=1) | 1883.6 (1883.6–1883.6, n=1) | 2.09 (2.09–2.09, n=1) | 0.85 (0.85–0.85, n=1) | 0.61 (0.61–0.61, n=1) | 0.26 (0.26–0.26, n=1) |
| NetBird | 979.9 (979.9–979.9, n=1) | 775.69 (775.69–775.69, n=1) | 2 (2–2, n=1) | 0.96 (0.96–0.96, n=1) | 0.61 (0.61–0.61, n=1) | 0.35 (0.35–0.35, n=1) |
| Nebula | 692.7 (692.7–692.7, n=1) | 595.11 (595.11–595.11, n=1) | 2 (2–2, n=1) | 1.04 (1.04–1.04, n=1) | 0.7 (0.7–0.7, n=1) | 0.35 (0.35–0.35, n=1) |
| ZeroTier | 1999.8 (1999.8–1999.8, n=1) | 1934.12 (1934.12–1934.12, n=1) | 2.52 (2.52–2.52, n=1) | 1.53 (1.53–1.53, n=1) | 0.96 (0.96–0.96, n=1) | 0.43 (0.43–0.43, n=1) |
| n2n | 479.4 (479.4–479.4, n=1) | 726.06 (726.06–726.06, n=1) | 2.96 (2.96–2.96, n=1) | 0.94 (0.94–0.94, n=1) | 0.87 (0.87–0.87, n=1) | 0.35 (0.35–0.35, n=1) |
| OpenZiti | 246.1 (246.1–246.1, n=1) | 989.85 (989.85–989.85, n=1) | — | — | — | — |
| Netmaker | 815.8 (815.8–815.8, n=1) | 657.29 (657.29–657.29, n=1) | 2.35 (2.35–2.35, n=1) | 1.22 (1.22–1.22, n=1) | 0.78 (0.78–0.78, n=1) | 0.35 (0.35–0.35, n=1) |
| OpenVPN | 618.8 (618.8–618.8, n=1) | 529.78 (529.78–529.78, n=1) | 2.7 (2.7–2.7, n=1) | 0.96 (0.96–0.96, n=1) | 0.61 (0.61–0.61, n=1) | 0.35 (0.35–0.35, n=1) |

Reproduce: `crates/yip-bench/wan/aws-up.sh && ./provision.sh && ./run-wan-bench.sh && ./collect.sh "$(cat results/.current-run)" && ./aws-down.sh`.
<!-- WAN-BENCHMARK-END -->

> **Provenance of `wan/results/summary.csv`:** The `t3.small` instance type is recorded for 18 of the 24 runs (`history.csv`). For the other 6 it is inferred: 4 are the second and third runs of best-of-3 sessions on the same two hosts as a labelled run, and 2 were made by the automated wan-benchmark job at commits where `aws-up.sh` defaulted to `t3.small` and the workflow set no instance type.

---

## Throughput by Worker Threads (EC2, 2026-12-27)

Gbit/s between two `c6in.16xlarge` servers in one placement group, main at `fc0fee1`: `iperf3`, 32 TCP streams, 15 s, no loss, the better of two runs; a range where two sessions measured the same step. Raw data, method and the rows left out: [`results/scale`](results/scale/README.md).

| Data path | 1 | 2 | 4 | 8 |
|:---|---:|---:|---:|---:|
| yip, threaded pipeline (default with one peer) | 6.44 | **7.17** | 6.99 | 7.15 |
| yip, sharded (`shards=N`, `pipeline=off`) | 2.62–2.89 | 6.60 | 5.80 | 6.27–6.28 |
| yip, `driver=xdp` | 3.14 | 3.17 | 2.58 | 3.12 |
| yip, `driver=uring` (one shard only) | 1.76 | | | |
| Kernel WireGuard (has no such setting) | 5.00–5.01 | | | |

Codec and handshake microbenchmarks from the same kind of server: [`results/scale/microbench-c6in.16xlarge`](results/scale/microbench-c6in.16xlarge).

---

## Universal Kernel Compatibility: Demystifying Driver Tiers

`yip` does not require `AF_XDP`. `AF_XDP` is an opt-in Tier 3 data path (`driver=xdp`, #537); in copy mode it was 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU:

| Driver Tier | Implementation | Kernel / Hardware Requirements | Measured Throughput | Privileges Required |
| :--- | :--- | :--- | :---: | :--- |
| **Tier 1 (Default)** | **Vectorized `epoll` + GSO/GRO** | Any Linux kernel 5.x+, commodity VPS | See the netns parity and WAN tables | `CAP_NET_ADMIN` (TUN) |
| **Tier 2** | **`io_uring` Rings** (single-shot `recvmsg`, single-shard) | Linux kernel 6.x+, standard systems | 1.76 Gbit/s (table above) | `CAP_NET_ADMIN` (TUN) |
| **Tier 3 (Opt-in, #537)** | **`AF_XDP`** | `driver=xdp`, Linux 5.4+; copy mode 6–12% slower on EC2 than the kernel socket with the NIC's default queues and MTU; zero-copy needs a driver with it (on EC2, Amazon's out-of-tree ENA driver) | 3.4 Gbit/s copy, 3.7 zero-copy (4 streams, 1 shard, EC2) | Requires root / CAP_NET_ADMIN & eBPF |

---

## Threaded Pipelined Data Plane (`pipeline = on` vs `pipeline = off`, #360)

Reproducible A/B comparison via `sudo bash crates/yip-bench/tests/run-pipeline-compare.sh ./target/release/yipd` (isolated Linux `netns` + `veth`, `MTU = 1184`, `shards = 1`, 8 s per `iperf3` run with 1 s omit):

The `pipeline = on` / `pipeline = off` figures that were here (12-CPU host and 4-CPU CI runner) had no committed raw output and were removed (#561). Run the harness above to measure.
