## Queue drops on a clean path (36 yip cells, 0 plain TCP)

Retransmit remainder against the counter, all cells of builds that count: 127781 vs 127781 (within 1%: remainder used as derived).

| kind | RTT | build | n | goodput Mbit/s (IQR) | wire/goodput | A-B data | A-B ctrl | B-A | retransmits/src | queue drops | queue delay ms med/p95 | TCP retx | cwnd | TCP RTT ms | netem A-B loss % | vs base: diff % [95% CI], p | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| deep | 200 | clk | 18 | 36.4 (36.3-37.8) | 1.652 | 1.519 | 0.0007 | 0.133 | 0.070 derived | 21408 | 106.2/199.9 | 2116 | 1523157 | 333.7 | 0.000 |  |  |
| deep | 200 | fb | 18 | 35.8 (32.5-40.2) | 1.545 | 1.418 | 0.0007 | 0.134 | 0.058 | 12052 | 77.0/199.9 | 1630 | 1505912 | 306.6 | 0.000 | -1.5 [-7.1, +10.5], p=0.393 | inconclusive |

Wire bytes per byte of goodput, every kept round (so a two-mode spread shows):

- deep 200 ms clk: 1.345 1.354 1.359 1.474 1.554 1.613 1.624 1.640 1.644 1.660 1.673 1.673 1.686 1.694 1.710 1.717 1.727 1.758
- deep 200 ms fb: 1.327 1.358 1.368 1.440 1.465 1.478 1.483 1.503 1.511 1.579 1.595 1.606 1.659 1.665 1.678 1.694 1.741 1.802

Voided runs per build (each voids its whole round):
