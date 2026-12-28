# #547 measured again on the merged build, 2026-12-27

`base` is main 27d8171 and `pr` is #547 at bf4eb1b. After that, #547 took in only main's #619 (peers that
restart) and mutation-test settings. The rules were fixed first: [`prereg.md`](prereg.md).

| cell (one TCP stream) | rounds | base, median Mbit/s (slowest) | #547, median Mbit/s (slowest) | difference [95% interval] | verdict |
|:--|--:|--:|--:|--:|:--|
| 5% random loss, 200 Mbit/s, 200 ms | 30 | 59.4 (8.0) | 58.8 (7.7) | -0.9% [-10.9, +6.0] | inconclusive |
| `starlink` | 23 | 49.4 (44.6) | 52.9 (47.7) | +7.1% [+1.6, +11.5] | not worse |
| `rate-50mbit` | 23 | 33.7 (29.0) | 37.3 (32.8) | +10.7% [+3.9, +14.8] | not worse |
| full queue, 50 Mbit/s, 200 ms, 30 s | 20 | 37.2 (24.8) | 41.7 (40.6) | +12.0% [+5.2, +13.9] | not worse |
| the same, 90 s | 8 | 26.4 (23.2) | 42.9 (38.7) | +62.6% [+50.3, +66.9] | inconclusive (6 runs voided) |

- **Voided:** `rate-50mbit` and `starlink` round 4, after three tries, and six runs of the 90 s cell, all because the
  computer was busy (`voids.*`). With 8 rounds and those voids, the size of the 90 s gain is uncertain.
- **Slower rounds:** #547 was slower than base in 5 of 23 `starlink` rounds (at worst -9.3%) and 3 of 23
  `rate-50mbit` rounds (at worst -12.2%).
- **Smoke check:** four shards at 5% loss, capped and uncapped, passed (`smoke/result.jsonl`).

Raw rows are in `full/`, `lossy/`, `long/` and `capped/`. The tables in `tables/` come from
`../../../tests/qdrop_table.py <cell> base` and `../scripts/ab_table5.py capped base 5`. `scripts/` holds the harnesses as run.
