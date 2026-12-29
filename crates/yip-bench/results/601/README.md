# Bulk repair under bottleneck loss

[Issue #601](https://github.com/femboyisp/yip/issues/601) asks whether a TCP
download can approach plain TCP when a rate limiter drops packets. This
candidate reduces the cost of a full queue. The shallow 100 ms case
still falls well short of plain TCP. This is an experiment on one shared
Linux host with network namespaces. There is no WAN result here.

## Queue size and delay

One 30-second CUBIC download per run at 50 Mbit/s, with no injected loss.
Each row has three runs per build plus three plain TCP references.
The two tunnel builds alternate order each round. A deep queue holds
one bandwidth-delay product and a shallow queue holds one tenth.
Throughput is receiver goodput in Mbit/s, shown as median (min–max).
Wire bytes per delivered byte and queue drops are medians, main → candidate.

| Queue | RTT (ms) | Main | Candidate | Plain TCP | Wire / delivered | Queue drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| deep | 100 | 29.4 (27.3–34.2) | 39.2 (37.1–41.4) | 46.9 (46.9–46.9) | 1.56 → 1.21 | 22,023 → 837 |
| deep | 200 | 42.3 (41.6–42.4) | 41.9 (41.9–42.6) | 45.8 (45.8–45.8) | 1.23 → 1.24 | 1,200 → 605 |
| shallow | 100 | 8.7 (5.7–11.0) | 10.5 (9.6–11.0) | 35.7 (34.0–36.9) | 2.66 → 1.32 | 19,537 → 1,990 |
| shallow | 200 | 17.6 (17.2–21.8) | 23.8 (21.1–24.5) | 29.9 (29.9–29.9) | 1.92 → 1.32 | 14,180 → 2,514 |

On the deep 100 ms link, median drops fell by 96% and throughput improved
by about a third. At 200 ms with a deep queue the throughput ranges overlap.
On both shallow links the amount of data put on the wire for the same
payload fell, but TCP still lost much more than it did without a tunnel.

[Queue measurements](queue.jsonl) include both directions, retransmission
counts, RTT, wire bytes, queue counters and scheduler load. All 72 directional
checks passed. The host was running concurrent builds. The harness kept
the host backlog setting and used `LOAD_MAX=100` instead of its usual 4.
Load during these trials ranged from 14.18 to 42.26. Treat small differences as
inconclusive. The link checks stayed enabled.

## Capped comparison

All five [#449](https://github.com/femboyisp/yip/issues/449) profiles,
one and four streams, 10 seconds of CUBIC per cell. Each pair used
the same configured rate, burst, jitter and loss model. These profiles use
independent impairment draws. The three rounds ran in main/candidate,
candidate/main, main/candidate order. The baseline in round two overlapped
another benchmark on the same CPUs. It is included in the spread.

| Profile | Streams | Main (Mbit/s) | Candidate (Mbit/s) | Median change |
| --- | ---: | ---: | ---: | ---: |
| rate-50mbit | 1 | 36.9 (34.7–37.0) | 43.3 (43.2–43.5) | +17.3% |
| rate-50mbit | 4 | 37.0 (37.0–37.1) | 43.5 (43.4–44.2) | +17.6% |
| lte | 1 | 21.1 (20.8–21.3) | 20.4 (20.2–23.4) | -3.3% |
| lte | 4 | 26.4 (26.0–27.6) | 26.7 (26.2–27.0) | +1.1% |
| starlink | 1 | 51.9 (49.8–52.5) | 54.0 (42.1–60.6) | +4.0% |
| starlink | 4 | 66.7 (63.0–67.6) | 66.6 (64.1–67.7) | -0.1% |
| wifi-lossy | 1 | 13.7 (13.2–13.9) | 13.5 (12.8–13.8) | -1.5% |
| wifi-lossy | 4 | 13.4 (12.7–13.7) | 13.8 (13.5–14.2) | +3.0% |
| metro-congested | 1 | 5.8 (5.7–6.5) | 6.0 (5.8–6.2) | +3.4% |
| metro-congested | 4 | 5.4 (5.3–5.6) | 5.9 (5.4–6.0) | +9.3% |

[Full chaos results](capped.jsonl) include all six runs, their traffic
shaping settings, FEC and ARQ counts, retransmission percentages and
both directions of validation. All 60 directional checks passed. The 50 Mbit/s
case improved with both stream counts. Single-stream LTE, single-stream
Wi-Fi and four-stream Starlink were slightly lower.
The comparison is between two yip builds. It does not measure the gap to
WireGuard tracked by #449.

## Random and burst loss

Each seed runs both builds, alternating their order. All trials use one
10-second CUBIC stream and 31 ms delay each way. Loss is forward only,
5% independent loss or a two-state burst model with a mean burst of
four packets. Identical seeds do not guarantee identical TCP loss events
because the builds send different numbers of packets.

| Loss | Pairs | Main (Mbit/s) | Candidate (Mbit/s) | Candidate wins |
| --- | ---: | ---: | ---: | ---: |
| random | 12 | 105.5 (77.5–150.9) | 106.7 (72.5–166.4) | 8/12 |
| burst | 12 | 117.2 (7.3–205.9) | 88.7 (8.1–173.6) | 3/12 |

[Loss measurements](loss.jsonl) include the seeds and per-second TCP
retransmissions. All directional checks passed. The cumulative UDP `too_big` counter was three at the end of every
trial on both builds. Both use the baseline MTU implementation.
Median burst throughput was 24% lower and the candidate won only three
pairs. The burst results remain variable. The no-regression requirement needs
more evidence before closing #601.

## Why the sender waits for two signals

A full page of missing counters can also occur on a fast lossy path. A
discarded variant used that signal plus delay to shorten receive holds
to the reorder floor. In four pairs the median fell from 124.9 to 82.5
Mbit/s on random loss and from 150.3 to 97.6 on burst loss.
A second variant required 32 consecutive gaps on a full page and removed
extra retransmission copies whenever delay was high. It lost all eight
comparisons across those two profiles. These experiments are excluded
from the tables above.

The candidate retains one retry interval in the receive hold during
a standing queue. Positive loss reports cannot raise the bulk parity
ratio while the queue stands. Clean reports can still reduce it.
A two-second pause in bulk retransmission and proactive copies requires
16 **new** consecutive bulk gaps in the sender's own sequence, a delay
increase of at least 5 ms, and an existing raw loss estimate below 2%.
Repeated requests for the same packets cannot renew the pause. The pause
follows a rekey on the same path and clears on a peer address change.
Outside a pause, isolated losses remain eligible for retransmission even
during jitter.

## Reproduction

Build `yipd` in release mode from `862c9b7` and `f839de7`, keeping both
binaries. The measured candidate predates test and readability edits
that preserve the same thresholds and behavior. In the files, `main` is
the baseline and `drain` is the candidate. Run the following from the
repository root in an isolated Linux network and mount namespace with
a private `/run` and permission to create network namespaces. Set `MAIN`
and `CANDIDATE` to the two absolute binary paths. Use a fresh output
directory per series. Prefer the default load guard on a dedicated host.

```sh
export TOKIO_WORKER_THREADS=1
KEEP_BACKLOG=1 KINDS='shallow deep' RTTS='100 200' RATE_MBIT=50 \
  TCP_SECS=30 N_DEEP=3 N_SHALLOW=3 PLAIN_N=3 RERUNS=1 \
  bash crates/yip-bench/tests/run-qdrop.sh "$OUT" "$MAIN:main" "$CANDIDATE:drain"

# Once per build per round, with unique output paths for each run.
CONTENDERS=yip PROFILES='rate-50mbit lte starlink wifi-lossy metro-congested' \
  STREAMS='1 4' REPEATS=1 IPERF_DURATION=10 SCP_SIZE_MB=0 PING_COUNT=20 \
  UL_ROUNDS=0 STRICT=1 OUTPUT_JSON="$RESULT.json" OUTPUT_MD="$RESULT.md" \
  bash crates/yip-bench/tests/run-chaos-compare.sh "$BINARY"
```

Run the [#522 loss harness at ed6ec6b](https://github.com/femboyisp/yip/blob/ed6ec6bc55b6885fa3c404a59eeb2734c1ed1d1c/crates/yip-bench/results/522/trial.sh)
from that checkout with `SECS=10 SEED="$seed" bash crates/yip-bench/results/522/trial.sh "$BINARY" "$pattern" 5 "$trial"`.
Use both `random` and `burst` for seeds 60101 through 60112. Use the seed
and pattern to pair rows across batches, since trial numbers restart.
