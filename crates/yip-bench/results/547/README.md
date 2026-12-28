# #547 measurements (FEC overhead and burst loss, #522)

Every figure in #547's description and CHANGELOG entry comes from a file here.
All runs are on one test host (12 threads, shared with other work), in network
namespaces on #599's wire (netem on the wire's port, one frame per skb). No
host names or addresses are recorded.

Builds measured: `clk` is main before this PR (bec4763: main ee72e3d plus
#554), `fb` is this PR at dffc9a2. `fb100` (2ccf0b1, a 100 ms copy-budget
variant) ran in window 1 only and is not part of the decision.

**History, not the shipped build.** After these runs a review found that the
TUN pipeline sent the copies a batch made due ahead of that batch's own
packets (fixed in 1119ae8), and the branch was merged with main 78beba6. The
build that ships is therefore not dffc9a2; these files stay as the record of
what was measured, and the same cells are measured again on the merged build
(own preregistration, own directory).

## Rules, fixed before the runs

- Capped cells: `run-chaos-compare.sh` with REPEATS=3, so each run's figure is
  the median of 3 iperf3 repeats.

- "Not worse" in a cell: the bootstrap 95% interval of the median goodput
  difference lies above -5% of `clk`'s median. "Worse": the interval lies wholly
  below 0 and Mann-Whitney p < 0.05. Anything else is inconclusive.
- A void arm voids the whole round (at most 2 reruns). Void on any netem cell
  check, drops outside netem and the intended tbf, fewer than 5,000 packets at
  netem, frames entering the wire port that netem was not offered, an offload
  back on, an unreadable counter, foreign load of 4 cores or more, and (rounds
  7-30, block 4) any cargo, rustc or run-chaos-compare process of another
  session during the round.
- Extra rounds were decided after window 1 (rate-50mbit P1, starlink P1, deep
  200 ms); their verdicts come from the extra rounds alone. See `prereg/`.
- Ten capped cells and six queue-drop cells were compared without a
  multiple-test correction.

## Files

| figures | raw files | table (regenerate with) |
|---|---|---|
| #449 capped A/B, rounds 1-6, 10 cells | `capped/r01-06/<build>-r<n>.json` (run-chaos-compare.sh summary per round), `voids.txt` | `tables/capped-r01-06.md` (`scripts/ab_table5.py capped/r01-06 clk 5`) |
| rate-50mbit P1 and starlink P1, rounds 7-30 (verdict) | `capped/r07-30/<build>-r<n>.json`, `voids.txt`, `blocks.tsv` | `tables/capped-r07-30.md` |
| the same, pooled 1-30 (additional) | both directories | `tables/capped-pooled-r01-30.md` |
| burst b3/b5, rounds 1-6 | `burst/r<n>.tsv` (sweep rows: label, step, goodput, wire cost, ...) | `tables/burst-r01-06.md` (`scripts/ab_table5.py burst clk 5`) |
| queue drops, window 1 (deep, policer, shallow; 100 and 200 ms) | `qdrop/window1/rows/*.jsonl`, `plain/*.jsonl`, `voids.jsonl` | `tables/qdrop-window1.md` (`../../tests/qdrop_table.py qdrop/window1`), `tables/qdrop-window1-split10.md` (`scripts/split10_547.py`) |
| deep 200 ms, block 4 (verdict) | `qdrop/deep200-block4/rows/*.jsonl` | `tables/qdrop-deep200-block4.md`, `tables/qdrop-deep200-split10.md` |
| deep 200 ms, pooled 18 rounds (promised in the preregistration) | window 1 and block 4 rows | `tables/qdrop-deep200-pooled18.md` (`scripts/pool_deep200.py . <dir>`, then `qdrop_table.py <dir>`) |
| window-1 cell checks and measured loss | `capped/r01-06`, `burst` | `scripts/wincheck547.py .` |
| forced copies at deep 200 ms (both builds) | `qdrop/deep200-block4/fecseries/*.txt` (sender's `yipctl fec status --json`, once a second) | `tables/deep200-fec-states.tsv` (`scripts/fec_states547.py`) |

Harnesses: `crates/yip-bench/tests/run-qdrop.sh` (queue drops) and #599's
`run-chaos-compare.sh` (capped A/B; e23e3c3 for rounds 1-6, 563a138 for rounds
7-30). The 10 s split uses iperf3's sender-side intervals, which run ahead of the
wire, so the first-10 s wire/goodput ratio can read below 1: read it as a trend.
