# Combining RLNC and RS in one tunnel

This covers the codec selection and GFNI experiment from #491 on top of
#570. The [configuration guide](../../../../docs/02-configuration.md#using-rs-and-rlnc-in-one-tunnel)
shows how to opt in. RS is still the default.

## What the hybrid does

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
cargo test -p yip-transport -p yipd --lib -- hybrid realtime_looks_back blocked_gfni
```

## K=16 parity timing

The [raw samples](gfni.tsv) compare `rs::encode_repair_into` with a
test-only prototype in [rs_simd.rs](../../../yip-transport/src/rs_simd.rs).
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
cargo test --release -p yip-transport --lib blocked_gfni -- --include-ignored --nocapture --test-threads=1
```
