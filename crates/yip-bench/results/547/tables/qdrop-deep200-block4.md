## Queue drops on a clean path (24 yip cells, 0 plain TCP)

Retransmit remainder against the counter, all cells of builds that count: 85523 vs 85523 (within 1%: remainder used as derived).

| kind | RTT | build | n | goodput Mbit/s (IQR) | wire/goodput | A-B data | A-B ctrl | B-A | retransmits/src | queue drops | queue delay ms med/p95 | TCP retx | cwnd | TCP RTT ms | netem A-B loss % | vs base: diff % [95% CI], p | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| deep | 200 | clk | 12 | 36.3 (36.2-38.2) | 1.667 | 1.534 | 0.0007 | 0.132 | 0.072 derived | 21797 | 127.0/200.0 | 2170 | 1596740 | 342.6 | 0.000 |  |  |
| deep | 200 | fb | 12 | 36.9 (35.2-40.4) | 1.507 | 1.376 | 0.0007 | 0.136 | 0.056 | 12052 | 90.7/199.4 | 1630 | 1550688 | 315.0 | 0.000 | +1.5 [-4.2, +11.1], p=0.644 | not worse |

Wire bytes per byte of goodput, every kept round (so a two-mode spread shows):

- deep 200 ms clk: 1.345 1.354 1.474 1.613 1.644 1.660 1.673 1.686 1.694 1.710 1.727 1.758
- deep 200 ms fb: 1.327 1.358 1.368 1.440 1.465 1.503 1.511 1.606 1.659 1.678 1.694 1.741

Voided runs per build (each voids its whole round):
