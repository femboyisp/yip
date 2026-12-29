#!/usr/bin/env python3
"""Summarize matched high-RTT runs for issue #345."""
import argparse
import json
import statistics
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from high_rtt import check_transfer, finite_float, number


def require_settings(path, obj, settings):
    for key, expected in settings.items():
        if type(obj[key]) is not type(expected) or obj[key] != expected:
            raise ValueError(f"{path} has unexpected {key} = {obj[key]!r}")


def collect(files, *, archived=False):
    rows = {}
    for path in files:
        run = json.loads(path.read_text(), parse_constant=finite_float, parse_float=finite_float)
        require_settings(path, run, {
            "benchmark": "high-rtt", "duration_s": 40, "rate_mbit": 1000,
            "shards": "1", "veth_netem_limit": 100_000, "gating_setup": "veth",
            "netem_cells_checked": 0, "netem_cells_invalid": 0,
        })
        seed = run["netem_seed"]
        if type(seed) is not int or not 0 < seed < 1_000_000_000:
            raise ValueError(f"{path} has no base seed")
        # The original measurements reused each tunnel for five transfers.
        if not isinstance(run["results"], list) or len(run["results"]) != 5:
            raise ValueError(f"{path} must contain five consecutive runs")
        for i, r in enumerate(run["results"], 1):
            # At 1,000 Mbit/s the 100,000-packet veth limit represents
            # 1,120 ms at 1,400 bytes per packet, including 150 ms delay.
            require_settings(path, r, {
                "run": i, "setup": "veth", "gating": True, "cc": "cubic",
                "rtt_ms": 300, "loss_pct": 2, "netem_valid": None,
                "queue_ms": 970, "queue_bytes": 121_250_000, "bdp_bytes": 37_500_000,
            })
            evidence = ("tcp_error", "client_exit", "sender_cc", "sender_seconds", "receiver_seconds")
            if not archived or any(key in r for key in evidence):
                require_settings(path, r, {"tcp_error": None})
                check_transfer(r, r["cc"], run["duration_s"])
            for key in ("goodput_mbit", "wire_per_goodput", "wire_per_sent", "srtt_ms"):
                number(r[key], key)
            for key in ("retransmits", "stalled_s"):
                if type(r[key]) is not int or r[key] < 0:
                    raise ValueError(f"{path} has invalid {key}")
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
    parser.add_argument("directory", nargs="?", type=Path,
                        help="new sweep directory, or omit to summarize the six archived files")
    parser.add_argument("labels", nargs="*", default=["main", "pr631", "v020"],
                        help="file prefixes, e.g. main matches main-*.json")
    args = parser.parse_args()
    if args.directory is None:
        # These six predate per-run evidence. Never apply that exception
        # to a new batch, even when it is saved beside the archived runs.
        print("Archived data only. Client exit, sender CC and measured durations "
              "were not recorded. These comparisons are descriptive.", file=sys.stderr)
        builds = {label: collect([Path(__file__).with_name(f"{label}-{i}.json")
                                  for i in (1, 2)], archived=True)
                  for label in args.labels}
    else:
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
    except (KeyError, TypeError, ValueError, OverflowError, OSError) as err:
        sys.exit(f"Invalid measurements, {err}")
