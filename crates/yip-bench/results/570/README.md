# Negotiated RLNC repairs (#570)

These local measurements used Linux 6.18.66, rustc 1.100.1 and iperf3 3.22.
The baseline is main at `862c9b7`. The initial #582 build included the
resolved main merge and used inline storage for the decoder. The first matched
reruns used `93b03ee`, which allocates that storage on first use. All builds
used `cargo build --locked --release -p yipd --bin yipd`. Each RS/RLNC
comparison uses one candidate binary. Only `fec_codec` differs.

## UDP delivery under loss

Each trial used a fresh pair of single-shard daemons, adaptive FEC and 12,000
numbered 600-byte payloads. A separate network namespace applied 5 ms of
delay and independent packet loss in the data direction, after segmentation.
Each row sums three seeds. Both codecs received the same seed for a pair.
The traffic each sent to netem could differ. The receiver counted unique
sequence numbers until all arrived or it saw 1.5 seconds of silence.

| Packets/s | Loss | RS missing | RLNC missing | RLNC repairs sent | RLNC recoveries |
|---:|---:|---:|---:|---:|---:|
| 2,000 | 5% | 106 | 0 | 35,942 | 1,806 |
| 2,000 | 10% | 349 | 3 | 35,940 | 3,531 |
| 4,000 | 5% | 96 | 0 | 35,978 | 1,818 |
| 4,000 | 10% | 385 | 0 | 35,971 | 3,583 |

All 24 [initial trials](udp.tsv) passed the netem checks. Both daemon counters
were positive in each RLNC run and zero in every RS control. A recovery can
precede a late original. The recovery count can therefore exceed the number
of losses. These results measure delivery at a fixed offered rate.

We repeated the [same trials](udp-matched.tsv) on `93b03ee`. RS missed
879 of 144,000 datagrams. RLNC missed none, with 143,894 repairs sent and
10,933 recoveries. All 24 trials passed the same checks.

The [last UDP sweep](udp-tip.tsv) used `4ff43cd`. At 2,000 and 4,000 packets/s
with 5% and 10% independent loss, the final UDP trials missed 7 of 144,000
datagrams with RLNC and 884 with RS. RLNC sent 143,914 repairs and reported
10,630 recoveries across its 12 trials.

## TCP under the five #449 bandwidth caps

Each cell is the median goodput in Mbit/s of three 10-second, four-stream
CUBIC transfers. The [chaos harness](../../tests/run-chaos-compare.sh) ran
[main](capped-base.json), [RS](capped-rs.json), then
[RLNC enabled](capped-rlnc.json) on CPUs 2–5. Each run used its own netem
random sequence. The host was shared. The last two columns count repairs and
recoveries across the three transfers, summed over both endpoints.

| Profile | Main | RS | RLNC enabled | Change vs RS | Repairs sent | Recovered |
|---|---:|---:|---:|---:|---:|---:|
| rate-50mbit | 37.6 | 38.0 | 38.5 | +1.3% | 718 | 0 |
| lte | 26.3 | 26.2 | 26.2 | +0.0% | 355 | 136 |
| starlink | 66.5 | 63.9 | 67.1 | +5.0% | 530 | 204 |
| wifi-lossy | 13.3 | 13.5 | 13.4 | -0.7% | 332 | 96 |
| metro-congested | 5.7 | 5.7 | 5.8 | +1.8% | 362 | 106 |

The #570 criterion is no lower goodput on **any** capped profile. Wi-Fi fell
from 13.5 to 13.4 Mbit/s on this run. That is one reporting increment. A
small difference in three samples need not imply a repeatable slowdown,
but the run still misses the criterion. Both candidates also trailed main
by 0.1 Mbit/s on LTE.

### Additional stress with a 25% repair floor

We ran [RS](floor-rs.json) and [RLNC](floor-rlnc.json) on CPUs 8–11 using
the same initial candidate, a fixed minimum redundancy of 25% on both
peers, and three six-second transfers per profile. This puts more traffic
through the coding path than adaptive FEC alone.

| Profile | RS | RLNC enabled | Change vs RS | Repairs sent | Recovered |
|---|---:|---:|---:|---:|---:|
| rate-50mbit | 31.4 | 31.8 | +1.3% | 13,968 | 922 |
| lte | 21.9 | 21.3 | -2.7% | 9,034 | 3,856 |
| starlink | 54.1 | 51.7 | -4.4% | 23,514 | 8,484 |
| wifi-lossy | 11.3 | 10.9 | -3.5% | 5,709 | 2,022 |
| metro-congested | 4.1 | 4.3 | +4.9% | 1,773 | 690 |

The stress run showed lower RLNC medians on LTE, Starlink and Wi-Fi.

### Matched seeds after switching to on-demand allocation

The [RS](matched-rs.json) and [RLNC](matched-rlnc.json) runs used seeds
57011 and 57012 for the two directions of every profile. Both were run at
the same time, in separate network namespaces, on disjoint CPU sets (2–5
and 8–11). Each median summarizes three 10-second transfers with adaptive
FEC. Seeding controls the pseudo-random sequence. Packet order, counts and
timing may differ. These local synthetic tests do not establish field
performance.

| Profile | RS | RLNC enabled | Change vs RS | Repairs sent | Recovered |
|---|---:|---:|---:|---:|---:|
| rate-50mbit | 37.6 | 38.3 | +1.9% | 608 | 0 |
| lte | 26.0 | 26.1 | +0.4% | 271 | 101 |
| starlink | 69.0 | 69.5 | +0.7% | 614 | 240 |
| wifi-lossy | 13.2 | 13.0 | -1.5% | 380 | 113 |
| metro-congested | 5.7 | 5.3 | -7.0% | 305 | 96 |

Wi-Fi and metro both fell below RS. On Wi-Fi, TCP retransmits fell from
5.0% to 3.8%, while median goodput also fell by 0.2 Mbit/s.

### Matched seeds with a bounded search for window members

The last candidate (`4ff43cd`) stops looking up members at the next
unreserved sender counter. An isolated source now incurs no lookups for
future packets. The [RS](final-rs.json) and [RLNC](final-rlnc.json) runs
repeat the preceding test with CPU assignments swapped. The paired seeds
are unchanged.

| Profile | RS | RLNC enabled | Change vs RS | Repairs sent | Recovered |
|---|---:|---:|---:|---:|---:|
| rate-50mbit | 38.1 | 38.7 | +1.6% | 686 | 0 |
| lte | 27.0 | 27.0 | +0.0% | 342 | 131 |
| starlink | 67.9 | 66.5 | -2.1% | 426 | 161 |
| wifi-lossy | 13.1 | 13.7 | +4.6% | 369 | 107 |
| metro-congested | 5.7 | 5.4 | -5.3% | 360 | 97 |

RLNC was 2.1% slower on Starlink and 5.3% slower on metro-congested.
The final run did not meet the #570 acceptance criterion.

## Reproducing the checks

Run these commands from the repository root on Linux with the
[chaos harness](../../tests/run-chaos-compare.sh) dependencies and the
two release binaries. Set `BASE` and `PR` to their absolute paths.
The harness creates and tears down network namespaces. Each invocation
below gets its own temporary network and mount namespaces.

```bash
export OUT_DIR="$(mktemp -d)"
suite=crates/yip-bench/results/570
run_isolated() {
    unshare --user --map-root-user --net --mount --pid --fork --mount-proc \
        bash -ec 'mount -t tmpfs tmpfs /run; exec "$@"' bash "$@"
}
run_isolated taskset -c 2-5 bash "$suite/profiles.sh" capped "$BASE" "$PR"
run_isolated taskset -c 8-11 bash "$suite/profiles.sh" floor "$PR"
run_isolated taskset -c 8-11 bash "$suite/profiles.sh" final "$PR" rs &
rs=$!
run_isolated taskset -c 2-5 bash "$suite/profiles.sh" final "$PR" rlnc
wait "$rs"
python3 "$suite/check.py" "$OUT_DIR" --series final
run_isolated taskset -c 6,7 bash "$suite/udp-runs.sh" "$PR" >"$OUT_DIR/udp.tsv"
```

Adjust the CPU sets for the host. For the earlier matched sweep replace
`final` with `matched`, exchange the CPU sets and use the earlier candidate.
Run `python3 "$suite/check.py"` with
`--series capped`, `--series floor`, `--series matched` or `--series final` to
check the committed JSON directly. A missing measurement, failed netem validation,
profile with no RLNC repairs or lower RLNC median makes the check exit
nonzero. The first two series retain the original harness output, before
the JSON included the repeat count and optional netem seed.
