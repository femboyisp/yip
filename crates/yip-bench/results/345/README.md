# Long lossy transfers at 300 ms RTT

[Issue #345](https://github.com/femboyisp/yip/issues/345) reported a
single CUBIC stream falling behind v0.2.0 at 1 Gbit/s and 2% loss.
These new measurements use the [high-RTT harness](../../tests/run-high-rtt.sh)
on one shared Linux host. Other build and test jobs ran throughout.
Absolute rates differ substantially from the original measurements.

## Matched runs

**Limit of the archived data.** The original harness saved the requested
congestion controller and duration. It did not retain iperf3's client exit
status, measured sender controller or sender and receiver durations. The
30 rows below describe those runs. They cannot independently confirm
completion or the active congestion controller.

Each build requested ten 40-second transfers over two fresh tunnels. Each
tunnel carried five transfers, as in the
[earlier comparison](https://github.com/femboyisp/yip/issues/345#issuecomment-7398971415).
Both directions used 150 ms delay, a 1 Gbit/s netem rate, 2% random loss
and a 100,000-packet limit. The sender and receiver each used one shard
and a 64 MiB TCP buffer ceiling.

- Main at `862c9b7` ([batch 1](main-1.json), [batch 2](main-2.json))
- [#631](https://github.com/femboyisp/yip/pull/631) at `a16b1a2`
  ([batch 1](pr631-1.json), [batch 2](pr631-2.json))
- v0.2.0 at `a103ff9` ([batch 1](v020-1.json), [batch 2](v020-2.json))

Every binary was built with
`cargo build --locked --release -p yipd --bin yipd` using rustc 1.100.1. The host ran Linux 6.18.66, iproute2 7.1.0 and
iperf3 3.22.

Main and #631 ran at the same time in separate namespaces. CPU sets
2–4 and 9–11 swapped between batches. The v0.2.0 runs used the same
CPU sets as main later, alongside the controls below. The two base seeds
were 34550 and 34560. Runs add twice the run number at the ACK sender
and one more at the data sender. Matching seeds fixes the sequence of
random decisions. Timing, packet counts and batch sizes can still change
which data is lost.

Mbit/s, forward wire bytes per delivered byte, sender RTT and TCP
retransmits are medians. The table also gives the full range of goodput
and the count below 200 Mbit/s.

| Build | Runs | Mbit/s | Range | Below 200 | Wire/delivered | RTT (ms) | Retransmits |
|---|---:|---:|---:|---:|---:|---:|---:|
| main | 10 | 73.25 | 40.7–206.9 | 9 | 2.205 | 330.5 | 123.5 |
| pr631 | 10 | 115.10 | 14.1–166.2 | 10 | 2.235 | 335.0 | 199.5 |
| v020 | 10 | 65.70 | 52.6–201.2 | 9 | 2.210 | 357.5 | 220.0 |

v0.2.0 beat main in four of ten pairs. This host reproduced slow
transfers across builds, without reproducing the reported advantage
for v0.2.0. #631 beat main in six pairs, yet its slowest run was the
slowest of all thirty. The spread leaves the original cause open.

The original veth setup makes a loss decision for each buffer the kernel
hands to netem. A buffer may contain a whole UDP segmentation offload
batch. This setup cannot confirm independent loss of 2% of individual
datagrams. The `netem_valid` field is therefore null.

## Diagnostics

In an [initial main run](exploratory/initial-main.json), the
[feedback and queue samples](exploratory/initial-feedback.jsonl) caught
a burst at 30.806 s. Over the preceding 983 ms the sender counted
41,173 source and 73,115 repair symbols. Its raw-loss estimate rose from
1.58% to 4.51%. The netem backlog grew from 1.39 MB to 95.43 MB,
including the delay line. Three seconds later it was 0.14 MB. The
samples came from the sender's `fec status --json` and `tc -s qdisc`
roughly once a second. Two snapshots cannot establish which event came
first or why a particular TCP stream slowed.

Replaying the first two transfers of [main](traces/main.json) and
[#631](traces/pr631.json) with the same seeds shows why a winning
pilot can mislead. The second #631 transfer went from 14.1 Mbit/s and
16 TCP retransmits to 162.1 Mbit/s and 11,609 retransmits. On replay,
988 retransmits occurred during the first six seconds. Its congestion
window still reached 15.31 MB before falling to 10.72 MB around
second ten. Total retransmits alone do not explain slow transfers.

A [wire run on main](controls/wire-main-1.json) reached 29.5 Mbit/s
with 2.011% measured data loss and no queue drops. The TCP window
fell from 4.94 MB to 0.88 MB between seconds four and eight. In the
fifth second alone TCP retransmitted 1,569 of the 1,599 segments it
retransmitted in the entire run. At the end the congestion window was
still only 1.19 MB, despite an advertised receive window of 39.06 MB.
This makes the timing of early losses and recovery worth tracing
through the tunnel and TCP together.

### Exploratory changes

Two local changes were discarded. The following pairs are separate
from the ten-run comparison.

- Raising the copy bucket's burst allowance from 10 ms to 100 ms on
  paths too long to repair lost all three pairs. The
  [candidate](exploratory/burst-larger.json) reached a median 168.6
  Mbit/s against [main](exploratory/burst-main.json) at 277.9.
- Treating feedback for packets already in flight when a queue was
  observed as queued, until a newer counter was reported, lost four of
  five pairs. The [candidate](exploratory/queue-flight.json) reached
  75.3 Mbit/s against [main](exploratory/queue-main.json) at 174.4.

The first [#631 pilot](exploratory/startup-pr631.json) beat its
[control](exploratory/startup-main.json) in all three pairs. The larger
sample above was reserved for the comparison. Pilot base seeds were
34500 for the initial check, 34510 for the burst experiment, 34520 for
the #631 pilot and 34530 for the queue experiment. The initial two
checks predate the extra JSON metadata. They used the same 100,000-packet
limit. Their recorded queue duration used the previous default
calculation and does not represent that override.

## Additional controls

In the wire setup, netem acts on individual datagrams. Four 40-second
transfers per build at 300 ms and 2% loss passed the harness's loss,
packet-size and queue checks. Measured data loss ranged from 1.944% to
2.023%. Goodput still varied widely. Main went first at seed 34570,
then #631 went first at seed 34580.

| Base seed | Main (Mbit/s) | #631 (Mbit/s) |
|---|---:|---:|
| 34570 | [29.5, 70.2](controls/wire-main-1.json) | [72.7, 84.2](controls/wire-pr631-1.json) |
| 34580 | [67.2, 37.5](controls/wire-main-2.json) | [38.0, 45.3](controls/wire-pr631-2.json) |

There was one additional 20-second veth run per build on each of
two paths, using different base seeds (34570 on main, 34580 on #631).
These are smoke checks only.

| Path | Main (Mbit/s) | #631 (Mbit/s) |
|---|---:|---:|
| 300 ms, 1 Gbit/s, no loss | [427.6](controls/clean-main-1.json) | [342.3](controls/clean-pr631-2.json) |
| 200 ms, 200 Mbit/s, 1% loss, default queue | [32.3](controls/cap-main-1.json) | [156.8](controls/cap-pr631-2.json) |

## Reproduction

From the repository root, with the three release binaries in absolute
paths `MAIN`, `PR631` and `V020`, run on a Linux host with network
namespaces, TUN, netem with seed support, iperf3, Python 3 and jq. The example
uses separate user, network, mount and PID namespaces for each run.
Adjust CPU sets to the host.

```bash
export OUT="$(mktemp -d)"
run_high_rtt() {
    local label=$1 binary=$2 cpus=$3 seed=$4
    NETEM_SEED="$seed" VETH_NETEM_LIMIT=100000 SETUPS=veth \
    RTTS=300 LOSSES=2 RATE_MBIT=1000 CCS=cubic RUNS=5 DURATION=40 \
    OUTPUT_JSON="$OUT/$label.json" STRICT=1 \
    unshare --user --map-root-user --net --mount --pid --fork --mount-proc \
        bash -ec 'mount -t tmpfs tmpfs /run; exec "$@"' bash \
        taskset -c "$cpus" bash crates/yip-bench/tests/run-high-rtt.sh "$binary"
}
run_high_rtt main-1 "$MAIN" 2-4 34550 &
pid=$!
run_high_rtt pr631-1 "$PR631" 9-11 34550
wait "$pid"
run_high_rtt main-2 "$MAIN" 9-11 34560 &
pid=$!
run_high_rtt pr631-2 "$PR631" 2-4 34560
wait "$pid"
TCP_INTERVALS=1 run_high_rtt v020-1 "$V020" 2-4 34550
TCP_INTERVALS=1 run_high_rtt v020-2 "$V020" 9-11 34560
python3 crates/yip-bench/results/345/compare.py "$OUT"
```

Run [compare.py](compare.py) without arguments for the six archived files.
Passing a directory requires complete evidence for each new run. The
comparison checks the effective queue and bandwidth-delay product, rejects
invalid measurements, and requires at least two five-transfer batches per
build with matching, non-overlapping seeds.

Each attempt records `client_exit`, `sender_cc`, `sender_seconds` and
`receiver_seconds` when available. The sender must finish within 5% of the
requested duration, capped at one second of difference. The same minimum
applies to the receiver. To allow the TCP end signal to arrive after a
queue drains or a retransmission, the receiver may finish up to 15% late,
capped at three seconds. For these 40-second runs, the sender must report
39–41 seconds and the receiver 39–43 seconds. A failed command, malformed
report, wrong sender controller or incomplete transfer leaves a `tcp_error`
and null throughput in the JSON. With `STRICT=1` the sweep then exits with
failure after writing the data.

Set `TCP_INTERVALS=1` to retain sender samples. To trace the first two
runs separately, use `RUNS=2` and a separate output directory. For
independent packet loss, use `SETUPS=wire STRICT=1`.
