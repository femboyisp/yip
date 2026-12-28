## Queue drops on a clean path (16 yip cells, 0 plain TCP)

Retransmit remainder against the counter, all cells of builds that count: 86388 vs 86388 (within 1%: remainder used as derived).

| kind | RTT | build | n | goodput Mbit/s (IQR) | wire/goodput | A-B data | A-B ctrl | B-A | retransmits/src | queue drops | queue delay ms med/p95 | TCP retx | cwnd | TCP RTT ms | netem A-B loss % | vs base: diff % [95% CI], p | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| deep | 200 | base | 8 | 26.4 (25.3-29.2) | 2.192 | 2.070 | 0.0010 | 0.119 | 0.077 derived | 55994 | 164.4/200.0 | 3988 | 1140931 | 352.6 | 0.000 |  |  |
| deep | 200 | pr | 8 | 42.9 (41.3-43.1) | 1.285 | 1.162 | 0.0005 | 0.124 | 0.026 | 7124 | 101.5/199.9 | 2631 | 1690352 | 322.6 | 0.000 | +62.6 [+50.3, +66.9], p=0.001 | inconclusive (n or voids) |

Wire bytes per byte of goodput, every kept round (so a two-mode spread shows):

- deep 200 ms base: 1.961 1.983 2.112 2.128 2.257 2.287 2.328 2.473
- deep 200 ms pr: 1.272 1.276 1.276 1.279 1.290 1.292 1.293 1.350

Voided runs per build (each voids its whole round):

- deep 200 ms: base 2, pr 4
