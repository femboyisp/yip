# Adaptive repairs on fast Default streams

The [initial paired runs](results.tsv) compare two builds of `fec_codec=hybrid` with
one shard. The baseline is [#582 at 0d9bb08](https://github.com/femboyisp/yip/commit/0d9bb08351ee8ad0727dd741321dbc5251082ac8).
The candidate adds shared repair credit and time-limited retries. These
experiments measure UDP delivery on a shared Linux host. The wire has
5 ms delay each way and no bandwidth cap. All rates below are Mbit/s.

**Historical wire rates.** The archived UDP tables and TSV files here
and in [the dual-stack runs](../dual/README.md) include forward bytes
during receiver setup and drain, divided by the shorter application
interval. This can overstate the active wire rate. Those trials lack
the snapshots needed for a correction. Avoid comparing their wire rates
with new runs or inferring spare capacity from them. The original
offered rates, goodput and missing counts use separate measurements.

## Reviewed build

After review, [97d64c9](https://github.com/femboyisp/yip/commit/97d64c9d1979c59ec84514ac52d2179533d42eee)
keeps TCP protection with each worker task, ages reports from receipt,
and can still emit the last scheduled repair when ordinary retransmit
history is full. The following runs use that executable against the
same baseline. The sections beginning with the initial 200 Mbit/s
comparison use the candidate before those changes.

After local checks finished, [three matched trials](repeat.tsv) at
200 Mbit/s with 10% random loss reached the requested load within
0.3%. Each trial sent 62,500 payloads. Rates in this table are medians
and missing counts are totals over 187,500 payloads per executable.

| Build | Offered | Delivered | Forward wire | Missed | Residual loss |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 199.88 | 184.23 | 272.96 | 14,433 | 7.6976% |
| Reviewed | 199.84 | 199.36 | 277.26 | 98 | 0.0523% |

The reviewed runs missed 22, 45 and 31 datagrams respectively. All
98 fell in the first 1% of their flow. The probe gives a count for
that region but cannot distinguish the first 50 packets from the
rest of it. Test startup separately before changing protection on
established flows. No duplicates or corrupt payloads reached the probe.

During [a repeat under load](reviewed.tsv) the two senders reached
118–191 Mbit/s in the three 200 Mbit/s random loss pairs. Both passed
the wire checks. The candidate missed 106 of 187,500 payloads versus
12,313 for the baseline. One of the three candidate trials delivered
every payload at 131.58 Mbit/s offered. The burst and 15% trials missed
108 and 53 payloads respectively. Both offered and delivered fewer
bits per second than the baseline.

| 2 Gbit/s target, three seconds | Offered | Delivered | Wire | Missed of 625,000 |
| --- | ---: | ---: | ---: | ---: |
| Clean, baseline | 1,893.92 | 1,593.86 | 1,756.12 | 84,599 |
| Clean, reviewed | 1,893.09 | 1,591.98 | 1,796.97 | 89,532 |
| 10% random, baseline | 1,860.36 | 1,486.69 | 1,881.39 | 117,911 |
| 10% random, reviewed | 1,972.12 | 1,712.12 | 2,288.51 | 67,516 |

The reviewed build delivered more payload in the lossy run. Its 59,449
sender interface drops are evidence of local saturation. The trial
did not impose a 2 Gbit/s wire cap.

The [ten-second repeat](recheck.tsv) used 10% random loss, seed 57011
and a 2 Gbit/s target after local checks finished. All six rows passed
the two directional checks and each offered at least 95% of the target.
This repeat covers the two fastest tunnel controls in the earlier
ten-second sweep, the corrected Netmaker setup, and plain UDP.

| Build | Offered | Delivered | Forward wire | Residual loss |
| --- | ---: | ---: | ---: | ---: |
| Hybrid reviewed | 1,971.52 | 1,552.83 | 2,106.49 | 20.76% |
| Hybrid baseline | 1,926.72 | 1,463.44 | 1,874.62 | 23.58% |
| Netmaker | 1,986.26 | 963.40 | 1,165.38 | 51.45% |
| WireGuard | 1,996.40 | 1,247.55 | 1,509.49 | 37.45% |
| NetBird | 1,996.70 | 1,285.28 | 1,555.77 | 35.59% |
| Plain UDP | 1,955.78 | 1,758.86 | 2,023.32 | 10.02% |

The reviewed build lost 432,578 of 2,083,332 payloads. It recorded
350,896 sender interface drops. Its delivered rate exceeded those three
tunnel controls. One pass with different wire loads cannot establish
a winner. To measure forwarding capacity, repeat on dedicated hosts
with matched wire limits.

## Initial comparison at a target of 200 Mbit/s

Each trial sends 62,500 numbered 1,200-byte datagrams across two flows.
The 10% random row shows three trials, with medians for rates and totals
for missed packets. Other rows are single trials. The burst profile has
a 10% long-run drop rate with a mean run of four drops.

| Loss | Baseline sent | Candidate sent | Baseline delivered | Candidate delivered | Baseline missed | Candidate missed | Baseline wire | Candidate wire |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 199.91 | 199.67 | 199.57 | 199.33 | 0 | 0 | 254.16 | 222.60 |
| 10% random | 199.95 | 199.95 | 184.07 | 198.72 | 14,416 | 146 | 272.73 | 274.68 |
| 10% burst | 199.88 | 199.79 | 184.06 | 197.62 | 4,841 | 7 | 272.91 | 296.85 |
| 15% random | 199.49 | 192.84 | 176.20 | 191.80 | 7,204 | 232 | 272.85 | 280.04 |

With 10% random loss, the candidate missed 20, 33 and 93 datagrams.
119 of the 146 missing datagrams were in the first 1% of each flow.
No duplicate or altered payloads reached the probe. In the 15% trial
the sender achieved a lower offered rate than the baseline. Both builds
still missed datagrams.

[An earlier paired sweep](evaluate.tsv) used the same baseline and seeds.
That candidate lacked the initial burst history and end-of-burst worker
credit correction. It missed 294 of 187,500 datagrams under 10% random loss.
Its single 15% loss trial missed 16 of 62,500. The two runs differ in
offered rates and CPU load. They do not isolate the effect of either change.

## At a target of 2 Gbit/s

The host saturated. These rows measure a system under load. They cannot
establish a line-rate result or rank tunnels at equal load. Each row is a
single trial with 625,000 datagrams per build.

| Loss | Baseline offered | Candidate offered | Baseline delivered | Candidate delivered | Baseline missed | Candidate missed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 1,987.81 | 1,822.07 | 1,711.91 | 1,458.23 | 72,001 | 110,058 |
| 10% random | 1,865.07 | 1,846.09 | 1,259.86 | 1,275.40 | 191,925 | 184,233 |
| 10% burst | 1,597.86 | 1,867.81 | 938.59 | 1,258.11 | 255,111 | 194,483 |
| 15% random | 1,864.75 | 1,877.20 | 1,154.61 | 1,289.66 | 233,804 | 188,380 |

On the clean wire the candidate delivered less than the baseline. The
sender recorded 106,854 local interface drops and the receiver recorded
3,374 UDP receive-buffer errors in that trial. These counters also cover
tunnel traffic, so they cannot be summed to infer missing application
packets. Plain UDP on the 10% random wire delivered 1,765.68 Mbit/s.
The WireGuard and wireguard-go control rows failed the reverse-direction
sample check. They remain in the raw output and are excluded from comparisons.

## Other tunnels

The [other runs](matched.tsv) used seed 57011 and the 200 Mbit/s target
with 10% random loss. Each contender ran once with the standard setup.
They used different amounts of bandwidth and CPU and reached different
offered loads. The comparison does not establish a performance ranking.
NetBird used private runtime and state directories and was rerun after
two setup timeouts. The [OpenZiti controls](openziti.tsv) delivered no
verified UDP datagrams even at 20 Mbit/s on a clean wire. They are
excluded. An ICMP reply alone does not validate a UDP service.

| Tunnel | Offered | Delivered | Wire | Missing of 62,500 |
| --- | ---: | ---: | ---: | ---: |
| Plain UDP | 199.93 | 179.39 | 206.66 | 6,328 |
| WireGuard | 199.70 | 179.13 | 217.10 | 6,344 |
| wireguard-go | 199.56 | 179.03 | 216.95 | 6,334 |
| AmneziaWG | 199.96 | 179.39 | 217.39 | 6,336 |
| OpenVPN | 191.69 | 170.69 | 207.13 | 6,757 |
| n2n | 197.47 | 177.06 | 219.97 | 6,370 |
| ZeroTier | 197.04 | 176.75 | 214.55 | 6,345 |
| Tailscale | 187.70 | 168.30 | 203.97 | 6,337 |
| Nebula | 199.50 | 179.00 | 216.23 | 6,331 |
| Netmaker | 199.90 | 179.31 | 217.32 | 6,341 |
| NetBird | 199.93 | 179.35 | 217.35 | 6,338 |
| Hybrid baseline | 199.97 | 184.07 | 272.73 | 4,820 |
| Hybrid candidate | 198.82 | 198.42 | 274.68 | 20 |

## Longer saturation comparison

The [ten-second runs](saturation.tsv) use `RATE=2000`, `SECONDS_PER_TRIAL=10`,
`SCENARIO=10` and seed 57011. Each sender attempts 2,083,332 packets.
The longer duration gave both WireGuard controls enough reverse traffic
for a valid sample. Only WireGuard, wireguard-go, Tailscale and NetBird
offered at least 95% of the target among these valid runs.

| Tunnel | Offered | Delivered | Wire | Missing |
| --- | ---: | ---: | ---: | ---: |
| Hybrid baseline | 1,574.31 | 873.77 | 1,221.96 | 44.08% |
| Hybrid candidate | 1,447.31 | 784.39 | 1,091.61 | 45.55% |
| Plain UDP | 1,572.80 | 1,414.57 | 1,627.27 | 10.02% |
| WireGuard | 1,937.87 | 982.41 | 1,188.39 | 49.26% |
| wireguard-go | 1,909.35 | 324.04 | 392.11 | 82.65% |
| AmneziaWG | 1,831.12 | 296.59 | 358.92 | 83.13% |
| OpenVPN | 1,770.73 | 229.26 | 312.97 | 86.73% |
| ZeroTier | 1,895.16 | 477.29 | 578.55 | 74.48% |
| Tailscale | 1,994.32 | 460.81 | 557.42 | 76.39% |
| NetBird | 1,922.14 | 883.71 | 1,069.01 | 54.00% |
| Nebula | 1,747.85 | 305.87 | 389.83 | 82.48% |

In this longer pair, the candidate trailed the baseline, WireGuard and
NetBird on delivered throughput. It recorded 719,125 sender interface
drops and 104,304 receiver socket errors. Builds and tests shared the
host. For a capacity comparison, repeat on separate, dedicated hosts
and match the actual wire budgets.

Both n2n trials failed the reverse loss check and remain in the TSV.
Two Netmaker starts failed to bind the configured sender address.
The runner now queries the interface after enrollment. The subsequent
[ten-second repeat](recheck.tsv) reached the enrolled sender successfully.

## What the probe measures

For separate IPv4 and IPv6 runs, capped wire rates and a CUBIC/BBR
matrix, see [the follow-up and reproduction steps](../dual/README.md).
The current runner appends family, cap, queue, startup loss and wire
measurement columns to the original UDP output. From the repository
root, run `bash crates/yip-bench/tests/rate/run.sh --header` for the schema.

- Each [trial](../../../tests/rate/run.sh) creates a fresh pair of namespaces separated by
  the standard netem wire with segmentation and receive offloads disabled.
  The tunnel answers a ping before delay and loss are applied. The
  loss comes on abruptly. Both directions must pass the existing wire
  checks. `problems` and `reverse_problems` must both be `-`.
- The [Rust probe](../../../examples/udp_goodput.rs) verifies each payload,
  counts each sequence once and uses the known send count to include losses
  at both ends. Receivers allow two seconds of inactivity before exiting.
  This counts eventual delivery. The ping samples measure concurrent
  round trips. Application latency percentiles are unmeasured.
- Set `YIP_UDP_GAPS=1` to log each flow's missing sequence ranges to
  stderr after the drain. Flow and sequence numbers start at zero.
  For example, `count=500 runs=2 0..3 499..500` marks the first three
  packets and the last packet missing. The probe shows up to eight
  initial runs and the final run. An ellipsis marks omitted runs.
  The same flag logs per-interface receive and transmit drop counters
  before and after each trial. Subtract the two readings on the same
  interface to distinguish TUN drops from underlay drops. The TSV
  schema stays the same.
- For YIP, `YIP_UDP_GAPS=1` also prints sender deltas for
  `yip_default_retry_total` on stderr. The counters cover selected
  decisions on authenticated hybrid Default requests across the process.
  Repeated requests count again. The values cannot be added up to find
  distinct application losses. Older builds without these metrics show
  `unavailable`.
  - `no_history` means the send log still knows the class, but there is
    no live retry record. This includes sources never retained.
  - `path` means RTT is unknown or queue backoff applies. `window` covers
    a failed timing, spacing or retry-limit check on a retained record.
  - `budget` means insufficient unreserved session symbols. `credit`
    means adaptive byte credit is unavailable or inactive.
  - `scheduled` counts retries funded after sealing. Delivery is measured
    separately by the receiving probe.
- `offered_mbps` uses the first sender start and last sender completion.
  `goodput_mbps` counts unique intact bytes through the later of send
  completion and last unique delivery. The probe limits catch-up to
  100 µs after a scheduling stall and reports the resulting offered rate.
- The [wire sampler](../../../tests/rate/udp_wire.py) measures Ethernet bytes at the near
  ingress port before netem applies loss. It takes timestamped snapshots
  immediately before launching the senders and after the last one exits.
  `wire_mbps` equals `wire_active_bytes * 8000 / wire_active_ns`. The
  interval uses a monotonic clock. It includes process launch and exit
  overhead, concurrent pings, control traffic and repairs in that direction.
- `wire_setup_bytes` covers preparation of the receivers after warmup.
  `wire_drain_bytes` covers the time from sender exit until receivers
  finish, including late repairs. Add both to `wire_active_bytes` for the
  total forward cost across those three phases. Both directional netem
  checks still cover the entire trial.
- `cpu_pct` covers sampled namespace processes during sending and can
  exceed 100%. Kernel-only work is outside this measurement. The
  `rlc_rlnc_sent` column gives two separate sender counter deltas.
  Endpoint drops and buffer errors are deltas across each trial.

## Capped TCP profiles

The [RS results](final-rs.json) and [hybrid results](final-hybrid.json)
use the same candidate executable and the existing [#570 check](../../570/check.py).
Both modes passed all ten wire checks. Each row reports the median of
three 10-second CUBIC transfers with four streams, seed 57011. RS ran
first. Both runs used CPUs 3 through 5 on the shared host while other
builds were active.

| Profile | RS | Hybrid | Change vs RS | Sliding repairs sent | Recovered |
| --- | ---: | ---: | ---: | ---: | ---: |
| rate-50mbit | 39.0 | 38.4 | −1.5% | 718 | 0 |
| LTE | 25.6 | 25.2 | −1.6% | 1,183 | 338 |
| Starlink | 67.1 | 67.0 | −0.1% | 1,987 | 504 |
| Lossy Wi-Fi | 13.2 | 13.4 | +1.5% | 251 | 91 |
| Congested metro | 5.5 | 5.7 | +3.6% | 346 | 131 |

The acceptance check fails because three hybrid medians fall below RS.
The small differences need repeated paired trials to estimate variance.
These measurements leave the opt-in policy in place.

## Reproduction

Use Linux with unprivileged user and network namespaces, iproute2,
ethtool, ping, Python 3, a release build of the baseline and the
repository’s normal dependencies. Run from the candidate repository root.

```bash
cargo build --release --locked -p yipd --bin yipd
cargo build --release --locked -p yip-bench --example udp_goodput
runner=crates/yip-bench/tests/rate/run.sh
probe=target/release/examples/udp_goodput
export YIP_EXTRA_CONFIG=fec_codec=hybrid YIP_SHARDS=1 FLOWS=2 SECONDS_PER_TRIAL=3
export SEED=57011 RATE=200 SCENARIO=10
bash "$runner" yip /path/to/baseline/yipd "$probe"
bash "$runner" yip target/release/yipd "$probe"
bash "$runner" plain target/release/yipd "$probe"
```

Set `SCENARIO` to `0`, `10`, `10b` or `15`. Use `RATE=2000` to exercise
saturation. The reverse seed is one above the forward seed. Repeat
the 200 Mbit/s random 10% pair with seeds 57012 and 57013. The TSV files
preserve run order. Each row adds a trial name to the runner output.
The runner exits 65 on a failed wire check, 66 when no UDP traffic gets
through, 67 on duplicate or corrupt application payloads and 77 when
contender setup fails. Retain the failures when reporting results.

For the TCP comparison, run from the repository root on a Linux host
with CPUs 3 through 5 available. The final command returns 1 on the
committed data.

```bash
export OUT_DIR="$(mktemp -d)" YIP_RLC_METRICS=1
for mode in rs hybrid
do
    taskset -c 3-5 unshare --user --map-root-user --net --mount --pid --fork --mount-proc \
        bash -ec 'mount -t tmpfs tmpfs /run; exec "$@"' bash \
        bash crates/yip-bench/results/570/profiles.sh final "$PWD/target/release/yipd" "$mode"
done
python3 crates/yip-bench/results/570/check.py "$OUT_DIR" --series final --mode hybrid
```

The executable SHA-256 values identify the four builds used on this host.
The capped TCP and initial UDP comparisons used the pre-review candidate.

| Build | SHA-256 |
| --- | --- |
| Baseline | `fa1032ca5da859a1eef2f8851a5228e2789ccc2aa21c1f901e70c5389817a217` |
| Earlier candidate | `22dcfe5eb56ed9b35de98c21ef526dabead3d0f3ccd69fa7de918f47a157d3c0` |
| Candidate | `b69f804f6ae4878a164301fb43f975e58f704a2b8163baed1408bcd8bfcee2d7` |
| Reviewed | `64ad703b13cfa987a7300a16fd14f6b908c561e30313411f1839888d3bfcc332` |
