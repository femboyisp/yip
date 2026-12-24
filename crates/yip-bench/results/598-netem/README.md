# Raw output for the #598 / #599 figures

Every figure about netem placement, the chaos profiles and the high-RTT queue
in `crates/yip-bench/README.md` and the CHANGELOG's #598 entry comes from the
files here. One run each.

- **Harness:** commit `28b1098e5aea9b491c815a959c90563132244112`. The
  working tree differed from it only in the oracle script, its tests and
  `test-netem-lib.sh`; none of the files these runs use had changed.
- **Kernel:** Linux 6.18.66, x86_64 (12 threads, AMD Ryzen 5 7640U), iperf 3.22.
- **yipd:** the 0.2.1 release (`/nix/store/d4vd5c1i3w6c279ahnl1pw17y1jjxm7y-yip-0.2.1/bin/yipd`).
- **Run:** 2026-12-24, all in network namespaces on one host.

| file | command |
|---|---|
| `netem-check-profiles.md` | `bash crates/yip-bench/tests/netem-check.sh --profiles` (defaults: `N_LOSS=300000 BLAST_PPS=50000 N_REORDER=20000 PPS=4000`) |
| `high-rtt-queue-default.{json,log}` | `sudo RTTS=100 LOSSES=0 CCS=cubic OUTPUT_JSON=... bash crates/yip-bench/tests/run-high-rtt.sh <yipd>` (250 ms queue) |
| `high-rtt-queue-1000ms.{json,log}` | the same with `WIRE_QUEUE_MS=1000` |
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
