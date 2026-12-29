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
at every RTT. The capped and shallow results below predate these changes.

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
