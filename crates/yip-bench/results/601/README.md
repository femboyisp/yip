# Bulk repair under bottleneck loss

[Issue #601](https://github.com/femboyisp/yip/issues/601) asks whether a TCP
download can approach plain TCP when a rate limiter drops packets. This
candidate reduces the cost of a full queue. The shallow 100 ms case
still falls well short of plain TCP. This is an experiment on one shared
Linux host with network namespaces. There is no WAN result here.

The [delayed loss report tests](feedback/README.md) include two later
capped and shallow queue comparisons. The first showed a regression on
`7e81741`. The measurements below cover the earlier 32-gap experiment.

## Queue size and delay

One 30-second CUBIC download per run at 50 Mbit/s, with no injected loss.
Each row has three runs per build plus three plain TCP references.
The two tunnel builds alternate order each round. A deep queue holds
one bandwidth-delay product and a shallow queue holds one tenth.
Throughput is receiver goodput in Mbit/s, shown as median (min–max).
Wire bytes per delivered byte and queue drops are medians, main → candidate.

| Queue | RTT (ms) | Main | Candidate | Plain TCP | Wire / delivered | Queue drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| deep | 100 | 31.7 (25.3–32.1) | 38.0 (36.7–38.0) | 46.9 (46.9–46.9) | 1.63 → 1.26 | 24,079 → 1,364 |
| deep | 200 | 41.8 (41.5–42.5) | 41.9 (41.8–41.9) | 45.8 (45.8–45.8) | 1.26 → 1.27 | 1,054 → 800 |
| shallow | 100 | 7.4 (6.4–10.3) | 10.5 (10.0–10.6) | 34.1 (31.7–34.1) | 2.21 → 1.52 | 19,025 → 3,952 |
| shallow | 200 | 19.1 (19.0–23.1) | 20.9 (19.7–23.5) | 29.9 (29.9–34.2) | 1.85 → 1.71 | 11,513 → 9,018 |

On the deep 100 ms link, the candidate cut median drops by 94% and
improved throughput by 20%. At 200 ms with a deep queue, throughput
was essentially unchanged.
On both shallow links the amount of data put on the wire for the same
payload fell, but TCP still lost much more than it did without a tunnel.

[Queue measurements](queue.jsonl) include both directions, retransmission
counts, RTT, wire bytes, queue counters and scheduler load. All 72 directional
checks passed. The host was running concurrent builds. The harness kept
the host backlog setting and used `LOAD_MAX=100` instead of its usual 4.
Load during these trials ranged from 9.80 to 32.03. Treat small differences as
inconclusive. The link checks stayed enabled.

## Capped comparison

All five [#449](https://github.com/femboyisp/yip/issues/449) profiles,
one and four streams, 10 seconds of CUBIC per cell. Each pair used
the same configured rate, burst, jitter and loss model. These profiles use
independent impairment draws. The three rounds ran in main/candidate,
candidate/main and main/candidate order. Concurrent work on the machine
could affect the results.

| Profile | Streams | Main (Mbit/s) | Candidate (Mbit/s) | Median change |
| --- | ---: | ---: | ---: | ---: |
| rate-50mbit | 1 | 35.4 (31.9–40.8) | 42.9 (42.9–43.4) | +21.2% |
| rate-50mbit | 4 | 38.3 (37.0–38.5) | 42.9 (41.6–43.3) | +12.0% |
| lte | 1 | 22.1 (20.8–23.5) | 23.8 (22.8–24.1) | +7.7% |
| lte | 4 | 26.0 (24.9–27.1) | 25.1 (24.1–27.9) | -3.5% |
| starlink | 1 | 58.3 (50.3–61.0) | 60.0 (48.8–61.9) | +2.9% |
| starlink | 4 | 69.1 (67.3–70.3) | 73.1 (69.5–74.0) | +5.8% |
| wifi-lossy | 1 | 14.2 (14.2–14.5) | 13.8 (13.0–13.8) | -2.8% |
| wifi-lossy | 4 | 13.1 (12.8–13.4) | 13.5 (13.5–13.8) | +3.1% |
| metro-congested | 1 | 5.5 (5.4–6.2) | 5.8 (5.7–6.0) | +5.5% |
| metro-congested | 4 | 5.2 (5.0–5.7) | 5.8 (5.7–6.0) | +11.5% |

[Full chaos results](capped.jsonl) include all six runs, their traffic
shaping settings, FEC and ARQ counts, retransmission percentages and
both directions of validation. All 60 directional checks passed.
The 50 Mbit/s profile improved by 21.2% with one stream and 12.0% with
four. Eight medians rose. Four-stream LTE fell 3.5% and single-stream
Wi-Fi fell 2.8%.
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
| random | 12 | 127.5 (77.8–164.7) | 124.9 (90.4–194.7) | 7/12 |
| burst | 12 | 164.7 (7.9–201.6) | 165.2 (8.2–195.3) | 5/12 |

[Loss measurements](loss.jsonl) include the seeds and per-second TCP
retransmissions. All 96 directional checks passed. The cumulative UDP
`too_big` counter was three at the end of every trial on both builds.
Both use the baseline MTU implementation.
Random loss was 2% slower by median and faster in seven pairs. Burst
throughput was 0.3% faster by median and faster in five pairs. Both builds
started slowly on burst seed 60110, reaching only about 8 Mbit/s. That seed
remains in the results. The spread precludes a no-regression claim.

The [initial 16-gap experiment](https://github.com/femboyisp/yip/blob/6328dbd5bb34d3ccc21a1ecc6d42b0101982fbd4/crates/yip-bench/results/601/README.md)
had 24% lower median burst throughput than its own baseline. A short loss
run can occur on a path with ordinary burst loss. Requiring 32 gaps means
that half a feedback page must identify new consecutive losses before
bulk retransmissions pause. Each experiment has its own interleaved
baseline because machine load changes between runs.

## Why the sender waits for two signals

A full page of missing counters can also occur on a fast lossy path. A
discarded variant used that signal plus delay to shorten receive holds
to the reorder floor. In four pairs the median fell from 124.9 to 82.5
Mbit/s on random loss and from 150.3 to 97.6 on burst loss.
A second variant required 32 consecutive gaps on a full page and removed
extra retransmission copies whenever delay was high. It lost all eight
comparisons across those two profiles.

One last variant shortened the receive hold only when a full page of
64 gaps was consecutive and delay had increased. In a direct comparison
with the 32-gap sender change, shallow 100 ms throughput dropped from
10.2 to 9.8 Mbit/s across three runs. In six paired trials per loss model
the median fell from 148.8 to 143.8 Mbit/s on random loss and from 194.2
to 165.0 Mbit/s on burst loss. The tables exclude all three variants.

The candidate retains one retry interval in the receive hold during
a standing queue. Positive loss reports cannot raise the bulk parity
ratio while the queue stands. Clean reports can still reduce it.
A two-second pause in bulk retransmission and proactive copies requires
32 **new** consecutive bulk gaps in the sender's own sequence, a delay
increase of at least 5 ms, and an existing raw loss estimate below 2%.
Repeated requests for the same packets cannot renew the pause. The pause
follows a rekey on the same path and clears on a peer address change.
Outside a pause, isolated losses remain eligible for retransmission even
during jitter.

## Reproduction

Build `yipd` in release mode from `862c9b7` and `840f3ae`, keeping both
binaries. The measured candidate applied the 32-gap change to the initial
build before the unrelated status-reporting change from #621 was merged.
The labels in the results identify the builds. `main` is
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
and pattern to pair rows.
