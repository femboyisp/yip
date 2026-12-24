# Raw output for the #598 / #599 figures

The measured figures about netem placement, the chaos profiles, the old
correlated specs, the GSO control and the high-RTT queue in
`crates/yip-bench/README.md`, `tests/run-chaos-compare.sh` and the CHANGELOG's
#598 entry come from the files here. One run each.

**No raw output** (local runs, named as such where they appear): the bare
underlay's extra ping time across the wire (about 0.02 ms), and in #599's PR
text yipd with the offloads on (28,382 bytes per skb, 0.05% counted).

- **Harness:** commit `28b1098e5aea9b491c815a959c90563132244112` for the
  first runs (the working tree differed only in the oracle script, its tests
  and `test-netem-lib.sh`, none of which these runs use). The `ASSERT=true`
  run, the old correlated specs and the GSO control ran on `4be8c17` plus the
  uncommitted change to `run-high-rtt.sh` that prints and stores the ratio per
  byte sent (`[ratio]`, `wire_per_sent`), committed with them.
- **Kernel:** Linux 6.18.66, x86_64 (12 threads, AMD Ryzen 5 7640U), iperf 3.22.
- **yipd:** the 0.2.1 release (`/nix/store/d4vd5c1i3w6c279ahnl1pw17y1jjxm7y-yip-0.2.1/bin/yipd`).
- **Run:** 2026-12-24, all in network namespaces on one host.

| file | command |
|---|---|
| `netem-check-profiles.md` | `bash crates/yip-bench/tests/netem-check.sh --profiles` (defaults: `N_LOSS=300000 BLAST_PPS=50000 N_REORDER=20000 PPS=4000`) |
| `high-rtt-queue-default.{json,log}` | `sudo RTTS=100 LOSSES=0 CCS=cubic OUTPUT_JSON=... bash crates/yip-bench/tests/run-high-rtt.sh <yipd>` (250 ms queue) |
| `high-rtt-queue-1000ms.{json,log}` | the same with `WIRE_QUEUE_MS=1000` |
| `high-rtt-queue-default-assert.{json,log}` | the 250 ms case with `ASSERT=true`, which checks the clean-path limit (1.25 wire bytes per byte sent); the two runs above did not set it, so they checked no limit |
| `netem-check-old-correlated-specs.md` | `bash crates/yip-bench/tests/netem-check.sh "1\|-\|delay 5ms loss 1% 25%" "3\|-\|delay 5ms loss 3% 25%" "-\|12.5\|delay 10ms reorder 25% 50% gap 5" "-\|2\|delay 15ms reorder 2% 25%"` (exits 1: every spec INVALID, as expected) |
| `netem-check-gso-control.md` | `bash crates/yip-bench/tests/netem-check.sh --gso-control` |
| `yipd-egress-netem-direct.log` | `LOSS=1% YIPD=<yipd> unshare -Urnm bash yipd-egress-netem.sh direct`, run from an empty folder |
| `yipd-egress-netem-wire.log` | the same with `wire` |

`yipd-egress-netem.sh` is the experiment script; `direct` puts `loss 1%` on
the sender's own veth (offloads off), `wire` on a bridge port between the two
namespaces. Its last line counts the datagrams the sender offered (a matchall
counter on clsact egress, which runs before the root qdisc) against what the
receiver's veth got. Its first `tc` line is netem; the second is the clsact
qdisc that holds the counter.

The addresses in the scripts (`10.0.0.0/24`, `10.9.0.0/24`) exist only inside
the throwaway namespaces. Keys were generated for each run and are not
recorded.
