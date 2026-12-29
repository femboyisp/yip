# #547 extra capped rounds, fixed 2026-12-24 ~07:40, before any extra run

What the pass rule (fixed before window 1) says: a cell is "not worse" only if the bootstrap 95% CI of the
median difference lies above -5% of clk's median; "worse" if wholly below 0 and Mann-Whitney p < 0.05;
anything else is inconclusive. The rule fixed no follow-up: an inconclusive cell supports neither
"not worse" nor "worse", and the PR may not call it equal.

Cells: rate-50mbit P1 (-1.8% [-10.6, +12.7]) and starlink P1 (+0.8% [-6.4, +9.8]) after 6 rounds.
Builds: clk (bec4763) and fb (dffc9a2) only, order alternating per round, fresh tunnel per leg,
a void arm voids the round, at most 2 reruns, voids reported per build.
Rounds: 24 more (rounds 7-30), all run, no interim look, no early stop. n = 30 per build per cell.
  Sizing: CI half-width ~ +-11% at n=6 on rate-50mbit P1; ~1/sqrt(n) gives ~ +-5% at n=30.
Harness: run-chaos-compare.sh at #599 563a138 (the approved head; same measurement, stricter cell checks);
  rounds 1-6 ran at e23e3c3. Reported pooled (rounds 1-30) and split (1-6 vs 7-30), same rule, same margin.
Time: about 2 x 2 legs x 24 rounds, ~2-2.5 h of bench time; starts only on the coordinator's word.

## Amendment (coordinator, before the first extra round)
The verdict for both cells comes from rounds 7-30 ALONE (n = 24 per build), because the decision to extend
was taken after seeing rounds 1-6; pooling them into the verdict would bias it. Rounds 1-6 and the pooled
1-30 are reported as additional numbers only. Rule and 5% margin unchanged.
Yielding between rounds to the worktrees listed in ~/.cache/yip-build.release, read at every round.
Order: window 1 to its end, release builds until the build queue is empty, these 24 rounds, the #522 diagnosis runs, window 2 (on the coordinator's word).

## Block split (coordinator), written 2026-12-24 09:44 before any extra round ran
- Block 1: window 1's remaining queue-drop legs, then rounds 7-14. Block 2: rounds 15-22. Block 3: rounds 23-30.
- Each block starts on the coordinator's word: the script takes the 547 lock, waits for the running build job,
  then 60 s of foreign load < 4, and runs whole rounds only (both builds inside each round, order alternating).
  No yield inside a block; between blocks the window is open and release builds keep priority.
- Voided rounds as above (whole round, at most 2 reruns). Each round's block is recorded (s3w/ab449x/blocks.tsv).
- No look at results between blocks; the verdict (rounds 7-30, n = 24) is computed once, after block 3.
