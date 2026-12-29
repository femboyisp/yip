## Queue drops on a clean path (40 yip cells, 0 plain TCP)

Retransmit remainder against the counter, all cells of builds that count: 35151 vs 35151 (within 1%: remainder used as derived).

| kind | RTT | build | n | goodput Mbit/s (IQR) | wire/goodput | A-B data | A-B ctrl | B-A | retransmits/src | queue drops | queue delay ms med/p95 | TCP retx | cwnd | TCP RTT ms | netem A-B loss % | vs base: diff % [95% CI], p | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| deep | 200 | base | 20 | 37.2 (36.4-40.8) | 1.547 | 1.411 | 0.0007 | 0.134 | 0.049 derived | 12094 | 74.7/199.4 | 1617 | 1458023 | 294.8 | 0.000 |  |  |
| deep | 200 | pr | 20 | 41.7 (41.6-41.7) | 1.295 | 1.164 | 0.0006 | 0.130 | 0.013 | 1106 | 116.7/199.9 | 600 | 1766158 | 329.7 | 0.000 | +12.0 [+5.2, +13.9], p=0.000 | not worse |

Wire bytes per byte of goodput, every kept round (so a two-mode spread shows):

- deep 200 ms base: 1.331 1.334 1.337 1.338 1.339 1.345 1.353 1.398 1.442 1.481 1.613 1.618 1.641 1.644 1.660 1.670 1.694 1.714 1.786 2.163
- deep 200 ms pr: 1.290 1.292 1.292 1.292 1.292 1.293 1.293 1.294 1.294 1.295 1.295 1.295 1.296 1.296 1.296 1.297 1.297 1.301 1.303 1.339

Voided runs per build (each voids its whole round):

- deep 200 ms: base 1
