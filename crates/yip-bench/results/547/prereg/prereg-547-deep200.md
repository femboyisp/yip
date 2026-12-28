# #547 extra rounds for queue drops, deep 200 ms — written 2026-12-24 15:11, before any new run

Prompted by window 1: deep 200 ms gave fb -12.8% [-15.2, +9.1] against clk (n=6, inconclusive).
clk runs: 35.1 36.4 37.1 37.1 37.7 38.0; fb runs: 31.4 32.1 32.3 32.4 40.1 40.2 (two modes, ~32 and ~40).
We extend after seeing these numbers, so the verdict comes from the NEW rounds alone; window 1's six are reported as additional numbers.

- Cell: deep queue (tbf queue = DEEP_QUEUE_BDP x RTT), 200 ms RTT, 50 Mbit/s, 30 s CUBIC, as in window 1.
- Builds: clk (bec4763) and fb (dffc9a2) only; order alternating per round; fresh tunnel per run; no plain TCP, no fb100.
- Rounds: 12. All run; no interim look; no early stop.
  Sizing: clk sd ~1.0, fb is bimodal. A simulation of the bootstrap CI of the median difference gives a width of
  ~21 percentage points at n=8-20 whether fb's modes are 2:1 or 1:1: a bimodal arm's median jumps between modes, so more
  rounds hardly narrow it. 12 rounds (~35 min) are enough to estimate the mode shares and to apply the rule; more would not change what the rule can say.
- Verdict, same rule and margin: "not worse" if the bootstrap 95% CI lower bound of the median difference is above -5% of clk's median;
  "worse" if the CI lies wholly below 0 and Mann-Whitney p < 0.05; else inconclusive. Not worse is the bar for the merge.
- Reported besides: each run's goodput, the share of fb runs near each mode, the 10 s split, window 1's six rounds, and the pooled 18.
- Voids: as window 1 (netem checks at #599 563a138, drops outside netem and tbf, < 5000 packets, wire-entered vs offered, offloads, load >= 4)
  plus any cargo, rustc or run-chaos-compare process outside our tree during the run. A void voids the round (both arms), at most 2 reruns.
- Runs as block 4 (go-block4), after block 3, on the coordinator's word.

## Amendment 2026-12-24 15:15, before the first run
- Observation only: during every run the sender's `yipctl fec status --json` (raw-loss estimate, proactive flag,
  source/repair/retransmit symbol counters) is sampled once a second, identically for clk and fb, and kept per run
  (RAW_DIR .../fecseries). It does not enter the verdict; the rule is unchanged. Its purpose: test the reading that fb's
  bulk raw-loss estimate starves below the 4% forced-copy threshold (control.rs:27/:402), giving two steady states.
- Because more rounds barely narrow a two-mode result, an inconclusive block 4 means #547 is NOT merged as it is
  (not "merged with a note"). If block 4 confirms the starving estimate, the smallest fix is proposed, and any code
  change needs the capped #449 A/B again.
