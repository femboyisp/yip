#!/usr/bin/env python3
"""Check the #449 capped runs for #570 and report any slower profile."""
import argparse
import json
import sys
from pathlib import Path

PROFILES = ("rate-50mbit", "lte", "starlink", "wifi-lossy", "metro-congested")


def read_run(directory, name):
    run = json.loads((directory / f"{name}.json").read_text())
    rows = [r for r in run["results"] if r["test"] == "iperf-P4" and r["contender"] == "yip"]
    if (
        not run["strict"]
        or run["netem_cells_invalid"]
        or run["netem_cells_checked"] != 2 * len(PROFILES)
        or sorted(r["profile"] for r in rows) != sorted(PROFILES)
        or not all(r["netem_valid"] and (r["throughput_mbps"] or 0) > 0 for r in rows)
        or not all(run["profiles"][p]["tbf"] for p in PROFILES)
    ):
        raise ValueError(f"{name} has missing or invalid capped measurements")
    shape = {field: run[field] for field in
             ("profiles", "iperf_duration_s", "tcp_cc", "streams", "udp_gso")}
    shape.update(netem_seed=run.get("netem_seed"), repeats=run.get("repeats"))
    return shape, {r["profile"]: r for r in rows}


def sliding_counts(row, mode, include_rlc):
    """Count each coded copy once. Older reports only contain RLNC."""
    sent, recovered = row["rlnc_repairs_sent"], row["rlnc_recovered"]
    if sent is None or recovered is None or sent < 0 or recovered < 0:
        raise ValueError(f"{row['profile']} lacks RLNC counters")
    if include_rlc:
        rlc_sent, rlc_recovered = row["rlc_repairs_sent"], row["rlc_recovered"]
        if rlc_sent is None or rlc_recovered is None or rlc_sent < 0 or rlc_recovered < 0:
            raise ValueError(f"{row['profile']} lacks RLC counters")
        if mode != "hybrid" and (rlc_sent or rlc_recovered):
            raise ValueError(f"{row['profile']} sent or recovered RLC packets in {mode} mode")
        sent += rlc_sent
        recovered += rlc_recovered
    return sent, recovered


def check(directory, prefix, mode="rlnc"):
    shape, rs = read_run(directory, f"{prefix}-rs")
    candidate_shape, candidate = read_run(directory, f"{prefix}-{mode}")
    base = {}
    if prefix in ("matched", "final") and (not shape["netem_seed"] or (shape["repeats"] or 0) < 3):
        raise ValueError("the matched runs require a seed and at least three repeats")
    if prefix == "capped":
        base_shape, base = read_run(directory, "capped-base")
        if base_shape != shape:
            raise ValueError("the baseline used different conditions")
    if shape != candidate_shape:
        raise ValueError("the two codecs used different conditions")

    main = " Main |" if base else ""
    sep = "---:|" if base else ""
    name = "RLNC enabled" if mode == "rlnc" else "Hybrid"
    print(f"| Profile |{main} RS | {name} | Change vs RS | Repairs sent | Recovered |")
    print(f"|---|{sep}---:|---:|---:|---:|---:|")
    slower = []
    inactive = []
    include_rlc = any(
        "rlc_repairs_sent" in row or "rlc_recovered" in row
        for run in (rs, candidate) for row in run.values()
    )
    for p in PROFILES:
        if sliding_counts(rs[p], "rs", include_rlc) != (0, 0):
            raise ValueError(f"{p} lacks an RS control")
        sent, recovered = sliding_counts(candidate[p], mode, include_rlc)
        main = f" {base[p]['throughput_mbps']:.1f} |" if base else ""
        before, after = rs[p]["throughput_mbps"], candidate[p]["throughput_mbps"]
        print(f"| {p} |{main} {before:.1f} | {after:.1f} | "
              f"{after / before - 1:+.1%} | {sent:,} | {recovered:,} |")
        if after < before:
            slower.append(p)
        if not sent:
            inactive.append(p)
    if slower:
        print("Lower median goodput on " + ", ".join(slower), file=sys.stderr)
    if inactive:
        print("No sliding repairs sent on " + ", ".join(inactive), file=sys.stderr)
    return int(bool(slower or inactive))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path(__file__).parent)
    parser.add_argument("--series", choices=("capped", "floor", "matched", "final"), default="capped")
    parser.add_argument("--mode", choices=("rlnc", "hybrid"), default="rlnc")
    args = parser.parse_args()
    try:
        sys.exit(check(args.directory, args.series, args.mode))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        sys.exit(f"Invalid benchmark data. {exc}")
