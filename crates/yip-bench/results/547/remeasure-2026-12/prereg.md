# Preregistration: #547 with its full-queue fix, the measurement it lands on (written 2026-12-27, before any run)

- **base** = main 27d8171. **PR** = bf4eb1b (#547, main 27d8171, the fix found in ../why547 and ../why547b; under a queue the estimate falls only below 2%, from the review, changed before the first round). Release builds, md5s in PINS.md5.
- Rules as in ../remeasure/prereg.md: "not worse" when the bootstrap 95% interval of the median goodput difference lies above -5% of base's median; "worse"
  when it lies wholly below 0 and Mann-Whitney p < 0.05; otherwise inconclusive. Void rules and rotated order as there. No extension. A cell is looked at
  only once complete.

| cell, in this order | rounds per build |
|---|---|
| full queue: deep, 200 ms, 50 Mbit/s, no path loss, 30 s | 20 |
| lossy: deep, 200 ms, 200 Mbit/s, 5% random loss A->B, 30 s | 30 |
| long: as the first, 90 s | 8 |
| rate-50mbit and starlink, 1 stream (`run-chaos-compare.sh`, STRICT=1, REPEATS=3) | 24 each |

- The repository's owner sees every figure before the merge and decides. "Worse" in any cell is said first.
- Then the four-shard smoke check of the PR build (part 2 of ../remeasure/prereg.md).
