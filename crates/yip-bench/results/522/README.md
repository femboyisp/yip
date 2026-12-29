# IPv6 path MTU and adaptive FEC (#522)

## Local send failures

With a 1,492-byte IPv6 interface, the UDP payload budget is 1,444 bytes.
The old second probe used 1,472. An ordinary 1,392-byte inner packet fits,
so checking only whether those packets arrive misses the failure.

Case 5 of [the MTU integration test](../../../../bin/yipd/tests/run-netns-mtu-blackhole.sh)
keeps traffic flowing past the reprobe interval. The logs below include the
test verdicts. In each run all 80 full-size pings arrived.

| Build | Local `too_big` drops at A | Local `too_big` drops at B |
|---|---:|---:|
| [Before, c4a4542](ipv6-before.txt) | 6 | 6 |
| [After, poll](ipv6-after-epoll.txt) | 0 | 0 |
| [After, io_uring](ipv6-after-uring.txt) | 0 | 0 |

On Linux the daemon now uses the local interface MTU to bound the search.
An active path at this ceiling can recheck the local interface after 15 seconds
so that an MTU increase can reopen the search without a change of address.
Each shard performs at most 16 periodic lookups per tick. The next tick
can serve the peers that are still due. New destinations and local send
refusals bypass this limit.
If the lookup fails on a new path the full ladder stays available.
Each shard remembers its last 64 non-feedback controls, so recent failed
probes leave no false data losses in the FEC estimate. Feedback remains a
source of unprotected loss samples. The dataplane unit tests compare a
real data loss with and without three dropped probes and check that a late
loss report can still count evicted data.

## Initial local loss sweep

Each [trial](trial.sh) uses a fresh tunnel with the idle-peer and MTU fixes,
one shard and one 10-second CUBIC TCP stream. Both directions have 31 ms of delay from
the first handshake. The 1,492-byte IPv6 link carries a 1,392-byte TUN.
Only A to B loses packets. A separate wire namespace splits offloaded
batches before netem. Burst loss uses the Gilbert–Elliott model with a
mean run of four. The forward nftables counter measures outer IP bytes
before loss. Wire cost divides those bytes by the bytes iperf3 delivered.

An exploratory run added the 62 ms delay after the handshake. That gave
the RTT estimator a much lower initial floor, so the increased delay could
look like a standing queue. The results below use only the corrected setup
with a constant base RTT. This is a local Linux check of the IPv6 case in
[totoCZ's report](https://github.com/femboyisp/yip/issues/522#issuecomment-8170522583).
The original AWS hosts, link speeds and kernel settings differ.

The [24 trial records](sweep.jsonl) all passed the harness checks in both
directions. None recorded a local `too_big` drop on A. Each row shows the
median of three trials, with the full goodput range. Repair share divides
repair symbols by source symbols over the transfer. Retransmissions are
counted separately in the records. The raw loss and proactive fields are
end-of-transfer snapshots.

| Applied loss | Goodput in Mbit/s (range) | Wire cost | Repair share |
|---|---:|---:|---:|
| Clean | 349.8 (347.9–351.0) | 1.125 | 0.991% |
| Random 1% | 227.2 (223.0–229.4) | 1.514 | 34.262% |
| Random 3% | 179.9 (140.9–199.6) | 1.628 | 42.482% |
| Random 5% | 145.9 (8.5–214.1) | 1.874 | 58.165% |
| Random 10% | 116.5 (90.0–136.6) | 1.987 | 65.596% |
| Burst 1% | 248.3 (246.2–248.4) | 1.487 | 32.037% |
| Burst 3% | 192.1 (61.4–225.1) | 1.606 | 39.425% |
| Burst 5% | 202.8 (144.6–221.5) | 1.658 | 39.640% |

The clean trials clustered tightly. The lossy runs had large outliers.
At 5% random loss, trial 3 delivered 8.5 Mbit/s with a wire cost of 2.94.
The measured loss was 5.048%. The sender emitted 12,800 repair symbols for
8,332 source symbols. The [adaptive controller](../../../yip-transport/src/control.rs)
can request two copies when its raw loss estimate reaches 4%. These
aggregate counts cannot establish whether the copies caused the slowdown
or whether a slow stream left more of the copy budget available.

From the repository root on Linux, with privileges for temporary network
namespaces, TUN, netem and nftables, run

```bash
cargo build --release --locked -p yipd --bin yipd
for trial in 1 2 3; do
  for cell in random:0 random:1 random:3 random:5 random:10 burst:1 burst:3 burst:5; do
    bash crates/yip-bench/results/522/trial.sh target/release/yipd \
      "${cell%:*}" "${cell#*:}" "$trial" >> sweep.jsonl
  done
done
```

## Tracing slow starts

The follow-up uses the same topology and records the sender's congestion
window, retransmissions and sending rate once a second. A fixed netem
seed repeats the sequence of drop decisions. Different packet timing,
control messages and repairs can change which TCP segments those drops hit.

At 5% burst loss with seed 52202, the sender delivered 9.3 Mbit/s. Its
congestion window after the first second was just 18,760 bytes. In four
short replays a 37-byte TCP request disappeared on the outer link and
the sender waited about 260 ms before retransmitting it. The request
was too small for the bulk classifier. With no copy or retransmission
entry, the tunnel could see a gap but had no way to fill it.

Unclassified TCP payload in the first 16 packets, excluding pure ACKs, now uses
Bulk recovery. The `feedback_recovers_a_lost_first_tcp_request` test
drops this request and verifies delivery from a feedback-triggered repair.
Explicit rules, DSCP classifications, handshakes and pure ACKs keep their
existing precedence. Outbound encryption workers carry the packet's
protection flags through completion so that a later packet in the batch
cannot overwrite them.

Even when TCP never retransmitted, a tunnel repair could delay a cumulative
ACK by another round trip during slow start. The initial fix requested
two copies during the first 256 packets of a TCP flow on a long path
with proactive protection and no standing queue. The duplicate budget
limited their rate. The measurements below used that policy. The
[short-transfer check](#short-transfers-on-a-fresh-path) shows why the
revised sender waits for observed loss before requesting the second copy.

## Paired startup measurements

The [before](startup-before.jsonl) runs include the #604 changes and the
probe fixes at the top of this page. The [after](startup-after.jsonl) runs
add the TCP and worker changes. These short runs preceded the separate
15-second local MTU refresh check. All 60 records passed both netem checks
and had zero local oversize drops. Each build used seeds 52201–52205 for
the three main loss profiles and 52206–52208 for all five profiles. The
last three seeds were held out during tuning.

Goodput is the median in Mbit/s with the full range in parentheses.
Wire cost is the median of the per-transfer ratios.

| Loss | Pairs | Before | After | Wire before | Wire after |
|---|---:|---:|---:|---:|---:|
| Clean | 3 | 350.3 (341.7–354.6) | 355.0 (324.6–356.0) | 1.133 | 1.133 |
| Random 5% | 8 | 162.2 (122.6–202.5) | 181.4 (128.5–210.3) | 1.807 | 1.733 |
| Random 10% | 3 | 81.4 (81.2–101.2) | 139.7 (111.2–179.8) | 2.332 | 1.903 |
| Burst 3% | 8 | 194.6 (149.3–230.7) | 214.1 (178.1–222.4) | 1.612 | 1.620 |
| Burst 5% | 8 | 186.9 (9.3–203.1) | 175.9 (119.8–219.7) | 1.731 | 1.697 |

At 5% burst loss, seed 52202 reached 216.2 Mbit/s without the initial
TCP retransmission. The worst run improved and the median fell 5.9%.
The population standard deviation across those eight runs fell from
60.5 to 41.1 Mbit/s. At 3% burst loss it fell from 27.2 to 16.3 Mbit/s.
At 5% random loss it rose from 27.9 to 32.2 Mbit/s even though the median
improved. The change protects against an early timeout. Rates still vary
with subsequent loss and recovery. These small local samples cannot
predict the original WAN results.

To repeat each build with a fresh output file, set `YIPD` to its binary
and run in the isolated environment described above.

```bash
for trial in {1..8}; do
  cells=(random:5 burst:3 burst:5)
  if (( trial >= 6 )); then cells=(random:0 random:5 random:10 burst:3 burst:5); fi
  for cell in "${cells[@]}"; do
    SEED=$((52200+trial)) bash crates/yip-bench/results/522/trial.sh \
      "$YIPD" "${cell%:*}" "${cell#*:}" "$trial" >> startup.jsonl
  done
done
```

## Independent confirmation

A final comparison after the MTU refresh used three fresh seeds,
52209–52211, at 5% loss. Each pair used the same seed. At 52209 and
52211 the [earlier build](confirmation-before.jsonl) ran first for
random loss and the [revised build](confirmation-after.jsonl) ran
first for bursts. At 52210 the order was reversed. All 12 transfers
passed both network checks with zero local oversize drops.

| Loss | Pairs | Before, Mbit/s (range) | After, Mbit/s (range) | Wire before | Wire after |
|---|---:|---:|---:|---:|---:|
| Random 5% | 3 | 183.0 (89.0–190.1) | 199.3 (189.6–201.1) | 1.849 | 1.715 |
| Burst 5% | 3 | 150.6 (119.4–200.3) | 192.8 (126.1–205.7) | 1.863 | 1.786 |

Combining all eleven seeds per pattern gives the following medians and
ranges. The revised sender was faster in six pairs for each pattern.
At 5% burst loss the worst observed rate rose from 9.3 to 119.8 Mbit/s.
The drop in the eight-pair median above and its reversal with three more
seeds show how sensitive the estimate is to the sample.

| Loss | Pairs | Before, Mbit/s (range) | After, Mbit/s (range) | Wire before | Wire after |
|---|---:|---:|---:|---:|---:|
| Random 5% | 11 | 170.2 (89.0–202.5) | 195.9 (128.5–210.3) | 1.816 | 1.716 |
| Burst 5% | 11 | 184.3 (9.3–203.1) | 192.8 (119.8–219.7) | 1.734 | 1.716 |

## Capped links and MTU changes

The [capped measurements](capped-startup.json) used the TCP changes and
the [same four-stream procedure](../604/README.md#resuming-traffic-under-the-449-caps)
as the idle-peer check. The table compares the [build before the TCP
changes](../604/capped-after.json) with the startup build. Each number
is the median Mbit/s over three transfers. All ten ping and throughput
checks passed. The small differences on these capped paths went in both
directions.

| Profile | Before TCP changes | After TCP changes |
|---|---:|---:|
| rate-50mbit | 38.2 | 37.8 |
| lte | 26.8 | 26.9 |
| starlink | 66.3 | 68.9 |
| wifi-lossy | 13.4 | 13.1 |
| metro-congested | 5.5 | 5.4 |

The [live MTU check](mtu-increase.txt) then exercised the 15-second
refresh. After establishing the IPv6 tunnel from case 5, the two veth
interfaces were raised from 1,492 to 1,500 bytes without reconnecting.
An nftables output counter at A matched UDP length 1,460 including the UDP
header. Its count rose from zero to one. The larger probe now fit, all
72 full-size pings arrived and neither endpoint reported a local oversize
drop. With the refresh included, the 2,000-peer [plain](mesh-plain.txt)
and [obfuscated](mesh-obf.txt) checks also passed.

## Short transfers on a fresh path

The 1% initial loss estimate was enough to trigger two copies before any
loss report arrived. A fresh path now starts with one proactive copy
and keeps the packet-count probes. Timer-driven probes resume after
startup. An unprotected packet loss or a gap reported after recovery can
enable extra startup protection.
Loss while a queue stands cannot enable it.

Each trial delivered 128 KiB over a fresh lossless IPv6 tunnel at 62 ms RTT.
Median forward wire traffic fell 33% across three trials per build.
All six passed both netem checks and had zero oversize drops.

| Build | Wire bytes, median (range) | Wire bytes per delivered byte |
|---|---:|---:|
| [Before, 5536db5](short-before.jsonl) | 455,026 (454,855–461,397) | 3.472 |
| [After](short-after.jsonl) | 304,866 (302,577–307,353) | 2.326 |

Run the same trial with the following command in the isolated environment
above. The clean short test fails above 2.5 wire bytes per delivered byte,
allowing one copy plus headers and control traffic. The previous build
exceeded the budget in all three runs.

```bash
for trial in 1 2 3; do
  SHORT=1 bash crates/yip-bench/results/522/trial.sh "$YIPD" random 0 "$trial"
done
```

## Loss checks after limiting startup copies

These comparisons use the [pre-review build](review-before.jsonl)
(`5536db5`) and [revised build](review-after.jsonl) (`a16b1a2`).
Each pair ran the same 10-second test at 5% forward loss. The first
pass used seeds 52202 and 52212 through 52216, in that order, for
both burst and random loss. The builds alternated running first.
The second pass repeated the burst seeds in reverse order. Both
passes used CPUs 6–11 on a shared Linux host. Other builds, tests
and network benchmarks ran concurrently. All 36 trials passed the
forward and reverse netem checks with zero local oversize drops.

The table reports median delivered Mbit/s and the full range, median
wire bytes per byte delivered, and how often the revised build was faster.

| Loss | Before, Mbit/s | After, Mbit/s | Wire before | Wire after | Faster pairs |
|---|---:|---:|---:|---:|---:|
| Random | 154.4 (112.4–192.1) | 156.7 (109.7–197.3) | 1.888 | 1.936 | 3/6 |
| Burst, first pass | 182.9 (104.5–209.4) | 123.9 (95.6–206.8) | 1.826 | 1.984 | 1/6 |
| Burst, second pass | 192.2 (169.1–206.7) | 183.5 (94.8–212.8) | 1.785 | 1.852 | 4/6 |
| Burst, combined | 187.2 (104.5–209.4) | 176.7 (94.8–212.8) | 1.785 | 1.944 | 5/12 |

The shorter transfer uses fewer wire bytes on a clean link. The loss
results are mixed. At 5% random loss, the median rose 1.5%. Across
both burst passes, the median fell 5.6% and the revised build sent
more wire bytes per delivered byte. Seed 52202 varied from 195.5 to
94.8 Mbit/s on the revised build. These local trials do not establish
an improvement on the original AWS path.

To repeat one pair, run this for each binary in the same isolated
environment as above. Set `pattern` to `burst` or `random` and select
a seed from the list. The trial number labels the output.

```bash
SEED="$seed" taskset -c 6-11 bash crates/yip-bench/results/522/trial.sh \
  "$YIPD" "$pattern" 5 1
```
