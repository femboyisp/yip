# Separate wire keys per direction: before and after

One host, network namespaces, release builds, 2026-12-27. `run-chaos-compare.sh`
with `STRICT=1` and `REPEATS=3`: each goodput value is the median of three 10 s
runs of one CUBIC stream. 24 rounds, each with both builds in rotating order and
a fresh tunnel per build, which carries both profiles.

- `base-rN.json`: main at 7b85281.
- `keys-rN.json`: that main with this change. The later merge of the challenge for
  signers and registrations, and tests, are not in this build.

The rule was set before the first run: "not worse" if the bootstrap 95% interval
of the difference in median goodput stays above -5% of main's median. The
interval resamples each build's 24 values on its own, 20000 times. The random
seed moves its ends a little: the lower one for rate-50mbit is -3.1 to -4.0%.

| Profile | main | this change | difference (95% interval) | Mann-Whitney p | |
|---|---|---|---|---|---|
| rate-50mbit | 32.4 Mbit/s | 34.1 Mbit/s | +5.2% (-4.0 to +10.8) | 0.13 | not worse |
| starlink | 49.0 Mbit/s | 48.6 Mbit/s | -0.7% (-3.8 to +1.4) | 0.56 | not worse |

Neither difference is significant. One attempt at round 24 was discarded because
other work loaded the host (load 4.98, limit 4) and run again.
