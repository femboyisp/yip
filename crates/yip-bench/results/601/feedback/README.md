# Bulk loss reports after a queue drains

[Issue #601](https://github.com/femboyisp/yip/issues/601) tracks the gap to
plain TCP. A delayed report can name more missing packets than the sender
sent without parity in the latest window. The sender counted the extra
losses against the next window even if queue conditions had changed.
A loss reported under congestion could then restart copies on a clear link.
The reverse could hide ordinary loss during a queue spike.

`37a1cdd` keeps separate counts for the path and the current queue.
Only the queue count expires when congestion clears. Both reset when the
address changes or the FEC controllers are replaced. The tests cover a
standing queue, a two-second pause, a path change, and a window with
feedback from multiple shards.

## Short-path recovery

The [pipeline comparison on 6302366](https://github.com/femboyisp/yip/actions/runs/52515364863/job/162557848725)
measured 18.5 Mbit/s with polling and 23.0 Mbit/s with the pipeline for a
single TCP stream under 5% configured loss. That harness applies netem
to each endpoint. A single drop there can take an entire UDP GSO batch
of 32 packets, enough to trigger the sender's overflow detector. This
measurement cannot establish throughput at 5% independent packet loss.

Two deterministic tests reproduced problems with the two-second pause.
On a 10 ms path, a single 15 ms feedback sample and 32 missing packets
blocked all 32 retransmissions. A fresh burst while paused extended the
pause even though the path loss estimate was frozen. The tests cannot
tell us how often either event occurred in CI.

An initial change (`6cbd27d`) required a rise in smoothed RTT or evidence
of a standing queue on short paths. That still allowed the sender to
pause repairs for two seconds after a single batch loss. Feedback delay
contributes to both the last RTT sample and the smoothed estimate.

The sender now starts a pause only when the minimum RTT is at least
40 ms, the same threshold used for proactive Bulk copies. The existing
checks for a low-loss path, 32 consecutive new gaps and a delay increase
still apply. More bursts during a pause leave its deadline unchanged.
A new sample below 40 ms ends the pause in time to repair gaps in
that same report. Shorter paths keep their usual retry budget. Standing
queues still limit parity and shorten the receiver's wait for repairs
at every RTT. The earlier capped and shallow comparisons used the
previous pause rule.

### Follow-up on loss during a standing queue

The pause now uses only loss measured outside a standing queue. A clean
run while the queue stands can turn off proactive copies even on a
previously lossy path. Using that lower estimate for the pause could
also block retransmissions for two seconds.

The regression test compares two paths with a 100 ms minimum RTT. Each
reports 50 clean bare packets while queued, then 32 consecutive gaps.
The sender pauses on the low-loss path and retransmits all 32 packets
on the path with 10% earlier loss. A separate test lowers the measured
minimum RTT during a pause to 39, 40 or 41 ms. Only the 39 ms sample
resumes repairs immediately. Run both cases with
`cargo test -p yipd --lib queue_pressure_`. The capped comparisons below
predate this correction.

The shallow-queue signal uses the same long-lived RTT floor as the
standing-queue check. A steady 5 ms increase can outlast the two short
minimum windows. The short minimum still determines whether repairs can
resume below 40 ms. When a report times another shard but lists 32 new
consecutive local gaps, the local shard remembers that burst for one
30 ms feedback interval. The first new local RTT sample within that
interval decides whether to pause. Repeated gaps cannot renew the
evidence or extend the pause. A path change clears it.

### Reproducing the short-path comparison

The [runner](reproduce-loss.sh) uses private Linux user, mount, PID and
network namespaces. It needs a TUN device, `ip`, `tc` with netem seed
support, `ethtool`, `ping`, `iperf3` and `jq`. Set `BASE` and `CANDIDATE`
to two release executables built with `cargo build --release --locked
-p yipd --bin yipd`. Run from the repo root.

```bash
set -e
runner=crates/yip-bench/results/601/feedback/reproduce-loss.sh
bash "$runner" --header > short-path.tsv
for model in endpoint wire; do
    for mode in off on; do
        for seed in 60101 60102; do
            builds=("$BASE" "$CANDIDATE")
            if [[ $seed == 60102 ]]; then builds=("$CANDIDATE" "$BASE"); fi
            for binary in "${builds[@]}"; do
                bash "$runner" "$binary" "$mode" "$model" "$seed" >> short-path.tsv
            done
        done
    done
done
```

Each invocation uses a fresh tunnel with one shard, one worker in pipeline
mode, MTU 1184, and CUBIC. Each direction gets 5 ms delay and 5% netem loss.
One stream runs first, then four streams on the same path. Each runs for
eight measured seconds after a one-second warmup. Set `STREAMS=1` or
`STREAMS=4` for one trial per tunnel, and `DURATION` for measured seconds.
The TSV records receiver Mbit/s and sender TCP retransmissions. Matching
seeds do not guarantee identical losses because the packet streams differ.

The `endpoint` model preserves the pipeline comparison's batch loss.
The `wire` model applies netem after segmentation on a separate bridge.
Its forward (data) and reverse fields give measured loss percentage,
packet count and validation failures separated by colons. A dash means
the direction passed. The runner returns a failure if either direction
is invalid. Keep those rows for diagnosis and exclude them from comparisons.

### Short-path measurements

[Forty trials](short-path.tsv) compare two loss models at 10 ms nominal RTT
on a shared Linux host. Each cell is a single five-second IPv4 CUBIC run
in receiver Mbit/s with seed 60101. Use the commands above with
`DURATION=5` and restrict the loop to that seed. The TSV replaces
the executable path with the revision. Batch drops happen at the
endpoints. Packet drops happen on the bridge after segmentation.
All 40 packet-loss direction checks passed. Endpoint rows have no
per-packet loss check.

Compare `6302366` and `6cbd27d` with their base `757cf46`.
A later pass paired the 40 ms rule in `a17c8ce` with the updated
base `8893d83`. Both passes used the same runner. The revisions,
test order and machine load differ across passes. A matching seed
does not remove those differences.

| Loss | Pipeline | Streams | 757cf46 | 6302366 | 6cbd27d | 8893d83 | a17c8ce |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Batch | on | 1 | 847.0 | 30.1 | 35.3 | 887.6 | 873.6 |
| Batch | on | 4 | 2837.0 | 118.6 | 197.7 | 3008.6 | 2853.6 |
| Batch | off | 1 | 910.3 | 106.5 | 26.8 | 957.1 | 915.6 |
| Batch | off | 4 | 2373.8 | 261.3 | 216.8 | 2415.8 | 2542.4 |
| Packet | on | 1 | 625.0 | 631.6 | 660.3 | 662.8 | 669.2 |
| Packet | on | 4 | 2135.1 | 2034.2 | 2161.2 | 1975.5 | 2245.7 |
| Packet | off | 1 | 790.6 | 660.1 | 671.8 | 766.1 | 744.4 |
| Packet | off | 4 | 1558.2 | 1490.4 | 1574.3 | 1593.1 | 1641.8 |

| Revision | Executable SHA-256 |
| --- | --- |
| 757cf46 | `9182db3706492bff4ff32d0fb9e2ab98340c46216b33ae6c002adf305ecdb87b` |
| 6302366 | `d3c0fc1798ef311e7210fc7c17577e9560809265a72b3edcbc928bed4a6e43d1` |
| 6cbd27d | `e53e8c9c7e4e78da65f5ebd0aea8ff55a4ef3102c6ced63df2192c8686e8ba2c` |
| 8893d83 | `a4d9e07604e24951fad96048dcf57fe1dbe9c65bce4434c6a512c7b92a49e5a8` |
| a17c8ce | `ec864f270456f718d4b5ede24dbee4afb8e14089075255e4e153736e0ca91a92` |

The first two candidates stalled on batch loss with the pipeline
both on and off. The 40 ms rule brought those four rates within 6%
of the newer base. With the pipeline on, single-stream sender TCP
retransmissions under batch loss were 121 on `6302366`, 51 on
`6cbd27d` and one on each build in the later pass. The corresponding
four-stream counts were 3,641, 666, three and four.

With individual drops and the pipeline on, the latest build reached
669.2 and 2,245.7 Mbit/s versus 662.8 and 1,975.5 on its base.
With the pipeline off, single-stream throughput fell from 766.1 to
744.4 Mbit/s. These short runs cannot establish a sustained gain,
predict a public WAN result or resolve the shallow-queue gap below.

### Capped recheck with the 40 ms rule

[Raw capped results](short-path-capped.jsonl) use the same two release
binaries as the later pass above. The five profiles ran in the order
shown with main first and one tunnel per build. Earlier profiles can
affect later ones. Each entry gives reported Mbit/s on `8893d83`
→ `a17c8ce` with independent impairment draws. Use the capped
procedure below with `IPERF_DURATION=5` and `PING_COUNT=12`.
There was one trial per cell. All 20 directional checks passed.
The capped harness prefers receiver goodput but can fall back to sender
throughput. The report does not distinguish the two. It estimates the
retransmission share using one TCP segment per 1,400 sent bytes.

| Profile | P1, Mbit/s | P4, Mbit/s |
| --- | ---: | ---: |
| rate-50mbit | 36.3 → 37.6 | 36.3 → 38.8 |
| lte | 20.1 → 19.9 | 22.5 → 25.4 |
| starlink | 63.2 → 54.6 | 53.3 → 69.7 |
| wifi-lossy | 13.0 → 11.5 | 11.7 → 13.5 |
| metro-congested | 5.0 → 4.4 | 5.2 → 5.0 |

Throughput rose in five cells and fell in five. With one stream, only
the 50 Mbit/s profile improved. On LTE the estimated TCP retransmission
percentage rose from 0.7% to 10.8% at nearly the same goodput. The
largest increase was on four-stream Starlink, from 53.3 to 69.7 Mbit/s.
Single-stream Starlink fell from 63.2 to 54.6 Mbit/s. Both congested
metro cells fell. These short observations warrant
repeated trials with matched impairments. They do not replace the
earlier ten-second comparison or the shallow-queue measurements.

## Capped comparison

Each cell is receiver Mbit/s from main → candidate for a single 10-second
CUBIC run. One stream (P1) and four streams (P4) cover all five
[#449 profiles](https://github.com/femboyisp/yip/issues/449) in each pass.
Each pass ran main first with independent impairment draws. The two passes
used the same main binary on a shared Linux host at different times. Compare
each candidate with its own baseline. The final release build ran at low
priority during the start of the current main pass. Concurrent work can
affect the comparison, particularly the first two profiles. All 40
directional checks passed.

| Profile | P1, 7e81741 | P4, 7e81741 | P1, 37a1cdd | P4, 37a1cdd |
| --- | ---: | ---: | ---: | ---: |
| 50 Mbit/s | 40.1 → 43.5 | 37.2 → 42.5 | 29.9 → 43.3 | 39.5 → 43.0 |
| LTE | 21.6 → 23.5 | 23.0 → 26.2 | 21.7 → 24.2 | 27.6 → 28.1 |
| Starlink | 53.9 → 55.5 | 64.5 → 63.4 | 46.9 → 54.9 | 62.5 → 71.0 |
| Lossy Wi-Fi | 12.5 → 11.6 | 13.6 → 13.6 | 14.4 → 13.6 | 13.6 → 13.6 |
| Congested metro | 5.1 → 6.3 | 5.9 → 6.2 | 5.9 → 6.2 | 5.5 → 5.9 |

[Raw capped results](capped.jsonl) include shaping parameters, packet counts,
loss checks, TCP retransmissions and FEC counters.

## Shallow queue

Each round started with plain TCP and alternated tunnel build order across
rounds. Each trial used one 30-second CUBIC download at 50 Mbit/s,
100 ms round trip, a 10 ms forward queue and no injected loss. The three
runs and their median are in receiver Mbit/s. Other columns show medians
of forward queue drops, total wire bytes per delivered byte, TCP
retransmissions and peak TCP RTT in milliseconds.

| Pass | Build | Round 1 | Round 2 | Round 3 | Median | Drops | Wire / delivered | Retransmits | Peak RTT |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Previous | main | 12.12 | 8.29 | 11.77 | 11.77 | 16,745 | 2.154 | 345 | 415 |
| Previous | 7e81741 | 10.59 | 9.27 | 9.44 | 9.44 | 8,378 | 1.775 | 1,637 | 482 |
| Previous | plain | 34.00 | 37.68 | 37.68 | 37.68 | 93 | 1.060 | 93 | 110 |
| Current | main | 8.95 | 11.22 | 8.99 | 8.99 | 14,527 | 2.094 | 366 | 416 |
| Current | 37a1cdd | 12.71 | 10.42 | 9.96 | 10.42 | 7,595 | 1.715 | 1,315 | 309 |
| Current | plain | 34.10 | 34.21 | 37.68 | 34.21 | 100 | 1.058 | 100 | 110 |

The previous candidate lost 19.8% against its baseline. In the current pass,
the candidate won two of three rounds. Its range was 9.96–12.71 Mbit/s
against 8.95–11.22 for main and 34.10–37.68 for plain TCP. Its
median goodput rose 15.9% from 8.99 to 10.42 Mbit/s.
Plain TCP reached 34.21 Mbit/s. Median TCP retransmissions rose from
366 to 1,315 even as the tunnel sent fewer repairs. The gap to plain TCP
and the single-stream Wi-Fi result remain open.

[Sender observations](adaptive.jsonl) record the adaptive FEC status at
roughly one-second intervals for the six current tunnel trials. Each trial
had 32 samples. Proactive bulk protection was on in 26, 21 and 22 samples
on main and 2, 15 and 11 on the candidate, in round order. The median number
of repair symbols fell from 16,864 to 9,652 and retransmission symbols from
9,667 to 2,847. These are tunnel counters. The TCP retransmissions in the
table are measured by the application inside the tunnel.

The trials do not measure how often a delayed report crossed a queue
transition. The samples are too small to establish a general improvement
or rule out regressions.

[Raw queue results](queue.jsonl) include both directions, the startup split,
FEC and retransmission counts, and load. All 36 directional checks passed.
The load guard was relaxed on a shared machine with other builds running.
Recorded load ranged from 7.75 to 20.90 for the first comparison and from
7.20 to 23.23 for the second.

The [original measurements](../README.md) cover deep queues, a shallow
200 ms queue, and 5% random and burst loss on an earlier candidate.
Neither recheck repeated those cases or measured 10% loss, BBR, UDP
or public WAN traffic.

## Reproduction

Use the [original procedure](../README.md#reproduction) with the same
`862c9b7` main executable for both passes. Build the candidates with
`cargo build --release --locked -p yipd --bin yipd` at `7e81741` and `37a1cdd`.
Each pass ran in private user, network, mount and PID namespaces with a
private `/run`. Set `MAIN` and `CANDIDATE` to the absolute paths of the
executables and `OUT` to a fresh directory. The following commands repeat
the current comparison. The measured run also set `LOAD_MAX=100`. Prefer
the default load guard on a dedicated machine.

```sh
export TOKIO_WORKER_THREADS=1 TCP_CC=cubic
for arm in main candidate
do
  binary="$MAIN"
  if [ "$arm" = candidate ]
  then
    binary="$CANDIDATE"
  fi
  CONTENDERS=yip PROFILES='rate-50mbit lte starlink wifi-lossy metro-congested' \
    STREAMS='1 4' REPEATS=1 IPERF_DURATION=10 SCP_SIZE_MB=0 PING_COUNT=20 \
    UL_ROUNDS=0 STRICT=1 OUTPUT_JSON="$OUT/$arm.json" OUTPUT_MD="$OUT/$arm.md" \
    bash crates/yip-bench/tests/run-chaos-compare.sh "$binary"
done

KEEP_BACKLOG=1 KINDS=shallow RTTS=100 RATE_MBIT=50 TCP_SECS=30 \
  N_SHALLOW=3 PLAIN_N=3 RERUNS=0 EXPECT_RETX_COUNTER="main candidate" \
  RAW_DIR="$OUT/queue/raw" bash crates/yip-bench/tests/run-qdrop.sh \
  "$OUT/queue" "$MAIN:main" "$CANDIDATE:candidate"
```

The capped and queue records use `series=previous` for the earlier recheck with
`label=drain` and `series=current` for the later one with `label=candidate`.
The `main` and `plain` labels identify the controls in each series.
Set `RAW_DIR` to keep the per-second `fecseries` files. In the sender
observations, `elapsed_ms` is relative to each trial’s first sample.

| Revision | Executable SHA-256 |
| --- | --- |
| 862c9b7 | `f212a555f8d07b3ec4aca13a9b44760f458f43c6a03652f2122dd368bf8e22d2` |
| 7e81741 | `86521ef18b3a96068534e41432ef7f3846e0b36db5762deef2141ad72c6542f1` |
| 37a1cdd | `a2d4f56193cb76b0e310bdd0855b5aa80176e7b019b7ad0fc67e7e3f331ea39b` |
