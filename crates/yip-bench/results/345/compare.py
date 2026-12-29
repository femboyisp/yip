#!/usr/bin/env python3
"""Summarize matched high-RTT runs for issue #345."""
import argparse
import json
import statistics
import sys
from pathlib import Path


def collect(files):
    rows = {}
    for path in files:
        run = json.loads(path.read_text())
        expected = {
            "benchmark": "high-rtt", "duration_s": 40, "rate_mbit": 1000,
            "shards": "1", "veth_netem_limit": 100_000,
        }
        if any(run[k] != value for k, value in expected.items()):
            raise ValueError(f"{path} uses different link or test settings")
        seed = run["netem_seed"]
        if type(seed) is not int or not 0 < seed < 1_000_000_000:
            raise ValueError(f"{path} has no base seed")
        # The original measurements reused each tunnel for five transfers.
        if [r["run"] for r in run["results"]] != [1, 2, 3, 4, 5]:
            raise ValueError(f"{path} must contain five consecutive runs")
        for r in run["results"]:
            if (r["setup"], r["cc"], r["rtt_ms"], r["loss_pct"]) != ("veth", "cubic", 300, 2):
                raise ValueError(f"{path} has a different test cell")
            pair = seed + 2 * r["run"]  # ACK direction. Data uses the next seed.
            if pair in rows or pair - 1 in rows or pair + 1 in rows:
                raise ValueError(f"{path} overlaps another run with seeds {pair} and {pair + 1}")
            rows[pair] = r
    if len(rows) < 10:
        raise ValueError("need at least ten runs per build")
    return rows


def describe(label, rows):
    rates = [r["goodput_mbit"] for r in rows.values()]
    median = statistics.median
    print(f"| {label} | {len(rows)} | {median(rates):.2f} | {min(rates):.1f}–{max(rates):.1f} | "
          f"{sum(rate < 200 for rate in rates)} | "
          f"{median(r['wire_per_goodput'] for r in rows.values()):.3f} | "
          f"{median(r['srtt_ms'] for r in rows.values()):.1f} | "
          f"{median(r['retransmits'] for r in rows.values()):.1f} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path(__file__).parent)
    parser.add_argument("labels", nargs="*", default=["main", "pr631", "v020"],
                        help="file prefixes, e.g. main matches main-*.json")
    args = parser.parse_args()
    builds = {label: collect(sorted(args.directory.glob(f"{label}-*.json")))
              for label in args.labels}
    first = args.labels[0]
    baseline = builds[first]
    if any(rows.keys() != baseline.keys() for rows in builds.values()):
        raise ValueError("seeds differ between builds")
    print("| Build | Runs | Mbit/s | Range | Below 200 | Wire/delivered | RTT (ms) | Retransmits |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for label, rows in builds.items():
        describe(label, rows)
    for label in args.labels[1:]:
        rows = builds[label]
        wins = sum(rows[s]["goodput_mbit"] > baseline[s]["goodput_mbit"] for s in baseline)
        print(f"\n{label} beat {first} in {wins} of {len(rows)} matching runs.")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError) as err:
        sys.exit(f"Invalid measurements, {err}")
