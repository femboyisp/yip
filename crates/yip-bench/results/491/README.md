# Combining RS, RLC and RLNC in one tunnel

This covers the codec selection and GFNI experiment from #491 on top of
#570. The [configuration guide](../../../../docs/02-configuration.md#using-rs-rlc-and-rlnc-in-one-tunnel)
shows how to opt in. RS is still the default.

See the [three-codec trials](rlc/README.md) for the RLC release build,
its delivery results and the three profiles below the RS baseline.

The original comparisons below measured the first hybrid version with RS
and RLNC. The RLC extension adds a separate authenticated announcement
for consecutive Default windows. An older hybrid peer retains the
behavior measured here.

## Original hybrid behavior

The old RLNC capability is bit 2 of the existing authenticated offer. Hybrid
has its own bit 3. Both peers have to select the same mode. A mismatched
offer or the reserved combination of both bits results in RS. The frame
length, shard count and RS-v1 and RLNC-v1 formats are unchanged.

A Realtime packet can use up to seven previous Realtime packets plus
itself. Looking backward lets a voice repair leave on the existing
copy timer even if the next audio packet is 20 ms away. Default traffic
uses the forward window of up to 16 members. These classes never enter
each other's windows. Each member must have its own proactive copy.
The repair fits within the size of the copy it replaces. Pure ACKs,
handshakes, retransmissions and multi-symbol objects keep the RS path.

Bulk uses systematic Cauchy RS. The RS-v1 receiver computes K from the
sealed object's length and the symbol size. A 16-symbol object uses K=16.
A TCP packet that fits in one symbol stays K=1. Grouping 16 independent
TCP packets into a single RS block would require separate framing and
reassembly, with a latency and MTU policy. This change preserves RS-v1.
It leaves AEAD selection and clean-link parity control unchanged.

The mixed-session test interleaves 24 unmarked TCP data packets and 24
EF voice packets, drops nine originals and recovers all 48 packets.
It accounts for 48 planned repairs, 23 coded windows and 25 RS copies.
With an RS or RLNC-only peer the same stream has 48 ordinary copies.
The cadence test exercises unmarked 20 ms voice and 10 ms game traffic,
and confirms delivery before the next packet. The K=16 test drops two,
three and four source shards, recovering each object with the corresponding
number of Cauchy parity shards.

```bash
cargo test -p yip-transport -p yipd --lib -- hybrid realtime_looks_back
```

## K=16 parity timing

The [raw samples](gfni.tsv) compare `rs::encode_repair_into` with a
[test-only prototype at the archived revision](https://github.com/femboyisp/yip/blob/6f0bb5bba2fe1fec46f0bdf7423df733b773da1c/crates/yip-transport/src/rs_simd.rs#L1093).
The prototype shares each source vector across two to four accumulators
and uses a masked final GFNI vector in place of the production scalar tail.
Both paths generate their own Cauchy rows. The test checks equal output
across 12 shard sizes including empty and partial vectors.

Each cell is the median time in nanoseconds per object across seven
alternating trials of 10,000 encodes. A release build ran on a shared
AMD Ryzen 5 7640U with GFNI and AVX-512BW. The 1,536-byte aligned control
has no scalar tail, so its speedup reflects the benefit of blocking more
directly. Shorter sizes include both changes. These are in-memory kernel
timings on one CPU. Production dispatch stays unchanged until the gain
can be confirmed on more hosts and representative K=16 traffic.

| Bytes per shard | Parity rows | Current ns | Blocked ns | Speedup |
| ---: | ---: | ---: | ---: | ---: |
| 1120 | 2 | 4409.3 | 1001.2 | 4.40× |
| 1120 | 3 | 7546.2 | 1279.5 | 5.90× |
| 1120 | 4 | 9994.7 | 1682.8 | 5.94× |
| 1200 | 2 | 6339.5 | 940.0 | 6.74× |
| 1200 | 3 | 7526.1 | 1137.0 | 6.62× |
| 1200 | 4 | 9931.0 | 1275.1 | 7.79× |
| 1436 | 2 | 4003.2 | 1152.6 | 3.47× |
| 1436 | 3 | 6409.6 | 1425.9 | 4.50× |
| 1436 | 4 | 8430.1 | 1629.8 | 5.17× |
| 1536 | 2 | 2436.4 | 1222.9 | 1.99× |
| 1536 | 3 | 3898.3 | 1460.1 | 2.67× |
| 1536 | 4 | 5159.0 | 1776.5 | 2.90× |

```bash
git worktree add --detach ../yip-gfni-491 6f0bb5bba2fe1fec46f0bdf7423df733b773da1c
cd ../yip-gfni-491
cargo test --release -p yip-transport --lib blocked_gfni -- --include-ignored --nocapture --test-threads=1
```

## Loss and throughput measurements

All three configurations used the same release binary. The [RS](final-rs.json),
[RLNC](final-rlnc.json) and [hybrid](final-hybrid.json) JSON files include
per-direction measurements, CPU usage, retransmissions and repair activity.
After building the measured binary, we gave the two-bit capability mask a
name and strengthened tests. The final build's `.text` section was byte
identical to the measured build's. The measured binary's SHA-256 was
`689d5c2f33a3d8d3901a3550a681124ebc25e753d87b453ca0e044c6fc79b73f`.
The SHA-256 of both `.text` sections was
`406d8065c4bb80b4150b05d3c36a9c9a057532f801e58e552fd31f7b397e5f3f`.

### UDP delivery

Each cell shows packets still missing from one 12,000-packet stream of
600-byte UDP payloads. There was a 5 ms delay and independent random loss
on the sending link. All 12 [underlay checks](udp.tsv) passed. The two
RLNC modes shared the Default class path here. This small sample cannot
rank the two modes reliably.

| Packets/s | Loss | Seed | RS | RLNC | Hybrid |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2,000 | 5% | 57001 | 35 | 1 | 0 |
| 2,000 | 10% | 57002 | 140 | 0 | 0 |
| 4,000 | 5% | 57002 | 23 | 0 | 0 |
| 4,000 | 10% | 57001 | 120 | 3 | 2 |
| **Total** | | | **318** | **4** | **2** |

Hybrid sent 47,892 sliding repairs and recovered 3,557 packets. RLNC sent
47,849 and recovered 3,598. The RS control reported zero on those counters.

### Capped TCP

The three modes ran sequentially, hybrid first and RS last, with adaptive
FEC. Goodput is in Mbit/s. Each value is the median of three 10-second,
four-stream CUBIC transfers using directional netem seeds 57011 and 57012.
All 30 directional checks passed. The last two columns count RLNC repairs
sent and packets recovered by RLNC across the hybrid tunnel. These are
process counters across classes, including traffic accompanying the
bulk transfer.

| Profile | RS | RLNC | Hybrid | Hybrid vs RS | Hybrid repairs | Hybrid recoveries |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| rate-50mbit | 37.6 | 38.3 | 37.8 | +0.5% | 825 | 0 |
| lte | 25.7 | 26.1 | 25.9 | +0.8% | 1,446 | 389 |
| starlink | 69.5 | 59.5 | 69.1 | -0.6% | 2,044 | 481 |
| wifi-lossy | 12.8 | 13.3 | 13.1 | +2.3% | 293 | 115 |
| metro-congested | 5.5 | 5.5 | 6.0 | +9.1% | 333 | 116 |

Hybrid exceeded the RS median on four profiles. On Starlink it fell
0.6% below RS. RLNC also fell short on Starlink by 14.4%. Both modes
therefore failed the strict no-regression check.

A repeat of Starlink in reverse order measured [RS](starlink-rs.json) 67.2, [RLNC](starlink-rlnc.json) 68.1 and [hybrid](starlink-hybrid.json) 66.3 Mbit/s. All six directional checks passed. The hybrid median was 1.3% below RS
on this repeat. RLNC varied more between runs. The original comparison
determines the result.

The shared host also ran builds and other network tests. The first hybrid 50 Mbit/s run moved from CPUs 3–5 to 9–11 during measurement. The remaining TCP profiles ran on 9–11. A separate [repeat](repeat-hybrid-50.json) on CPUs 9–11 measured 37.6 Mbit/s. The table and check retain the first run. UDP ran on CPUs 3–5.

Fixed seeds cannot align the packet timing of separate daemon pairs.
These measurements leave the existing #570 no-regression gate in place.

### Earlier sender-only experiment

Before the negotiated mode, we measured a local change to `3d550ba`.
This experiment kept the RLNC capability and receipt behavior, limiting
the sender's proactive RLNC replacements to Default. It left Realtime on
the original RS path. The [TCP trials](exploratory-profiles.tsv) and
[UDP trials](exploratory-udp.tsv) record this variant as `split`. There is
no user setting for that prototype.

With the same profile shapes, transfer settings and seeds, the prototype
fell from 13.4 to 13.1 Mbit/s on Wi-Fi and from 5.9 to 5.8 on congested
metro versus RS. Across four 12,000-packet UDP trials per variant, RS
missed 294 packets, RLNC missed 50 and the prototype missed 87. This was
a shared host with one pair of daemons per group of profiles. The two
sweeps are separate observations.

### Reproduction

Use Linux with the [chaos harness](../../tests/run-chaos-compare.sh)
dependencies, including support for unprivileged network namespaces.
Run from the repository root. The [runner](run.sh) gives each invocation
a fresh network and mount namespace. Select CPU IDs available on your host.

```bash
cargo build --locked --release -p yipd --bin yipd
export OUT_DIR="$(mktemp -d)"
suite=crates/yip-bench/results/491
taskset -c 9-11 bash "$suite/run.sh" target/release/yipd
RECHECKS_ONLY=1 taskset -c 9-11 bash "$suite/run.sh" target/release/yipd
python3 "$suite/../570/check.py" "$OUT_DIR" --series final --mode hybrid
python3 "$suite/../570/check.py" "$OUT_DIR" --series final --mode rlnc
```

Pass `"$suite"` in place of `"$OUT_DIR"` to check the committed samples.
The checks reject missing or mismatched measurements, invalid emulation,
no coded activity on any candidate profile, or any lower median than RS.
