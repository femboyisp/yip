#!/usr/bin/env python3
"""
Summarise WAN benchmark runs as median, min, max and run count.

Reads rows in the wan.csv / history.csv format and writes one row per
(host_pair, tunnel, profile, param, metric) with the median, the lowest and
highest value, and n, the number of runs that measured it. Runs from
different host pairs are never pooled: each host pair is its own setup.

The median and range replace the old best-of-3 reduction
(reduce_best_of_3.py), which kept the best value of each metric on its own
and so produced a composite run that never happened.

Usage:
    reduce_runs.py <output_csv> <input_csv> [<input_csv> ...]

To summarise every committed run (this is how results/summary.csv is built;
history.csv alone holds only 18 of the 24 EC2 runs):
    reduce_runs.py results/summary.csv results/2*/wan.csv
"""
import csv
import statistics
import sys
from pathlib import Path

KEY = ("host_pair", "tunnel", "profile", "param", "metric")

# A run made with the receiver-side loss sweep (#530: netem on the receiver's
# ingress, checked at every step) is not comparable with the older runs, which
# dropped whole GSO sends on host A's egress. Its rows are grouped under the
# host pair with this suffix, so the two methods are never pooled.
RECEIVER_SIDE = " (loss on the receiver)"


def receiver_side(rows) -> bool:
    """True if the rows are a receiver-side run: they carry the per-step
    check rows, or the sweep in both directions."""
    return any(r.get("profile", "").endswith("_outside_drops")
               or r.get("profile", "").startswith(("sloss_", "sburst_")) for r in rows)


def pair_key(host_pair: str, rows) -> str:
    """The host_pair a run's rows are summarised under."""
    return host_pair + RECEIVER_SIDE if receiver_side(rows) else host_pair
FIELDS = list(KEY) + ["n", "median", "min", "max", "first_ts", "last_ts", "commits"]


def _fmt(v: float) -> str:
    return f"{v:.3f}".rstrip("0").rstrip(".")


def reduce_runs(csv_paths, output_path):
    groups = {}
    for p in csv_paths:
        with open(p, "r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        suffix = RECEIVER_SIDE if receiver_side(rows) else ""
        for r in rows:
            if suffix and r.get("host_pair") is not None:
                r = {**r, "host_pair": r["host_pair"] + suffix}
            try:
                v = float(r["value"])
            except (KeyError, TypeError, ValueError):
                continue
            key_vals = [r.get(c) for c in KEY]
            if any(x is None for x in key_vals):
                # A short row (missing columns) cannot be grouped; skip it.
                continue
            k = tuple(str(x) for x in key_vals)
            g = groups.setdefault(k, {"vals": [], "ts": [], "commits": []})
            g["vals"].append(v)
            g["ts"].append(r.get("ts", ""))
            c = r.get("commit", "")
            if c and c not in g["commits"]:
                g["commits"].append(c)

    if not groups:
        print("no numeric rows to summarise", file=sys.stderr)
        sys.exit(1)

    out_rows = []
    for k in sorted(groups):
        g = groups[k]
        vals = g["vals"]
        ts = sorted(t for t in g["ts"] if t)
        row: dict[str, str] = {col: str(val) for col, val in zip(KEY, k)}
        row.update({
            "n": str(len(vals)),
            "median": _fmt(statistics.median(vals)),
            "min": _fmt(min(vals)),
            "max": _fmt(max(vals)),
            "first_ts": ts[0] if ts else "",
            "last_ts": ts[-1] if ts else "",
            "commits": " ".join(g["commits"]),
        })
        out_rows.append(row)

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(out_rows)
    print(f"summarised {len(out_rows)} metrics into {output_path}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print((__doc__ or "usage: reduce_runs.py <out.csv> <wan.csv>...").strip(), file=sys.stderr)
        sys.exit(1)
    reduce_runs(sys.argv[2:], sys.argv[1])
