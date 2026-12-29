#!/usr/bin/env python3
"""Fail if a published table names a tunnel that no committed WAN run measured.

Usage: check_measured.py [--root DIR]

Reads every committed run (`crates/yip-bench/wan/results/2*/wan.csv`) to
learn which tunnels were measured, then scans the table rows of:

- `crates/yip-bench/wan/results/readme-snippet.md` (the generated table),
- `README.md` (the whole file, inside and outside the sync markers),
- `crates/yip-bench/RESULTS.md`.

A table row whose first cell names a known contender, by CSV tunnel ID
(`wireguard-go`) or by display label (`WireGuard-Go`), must name a measured
tunnel. The check fails, rather than passing vacuously, when the snippet or
the README has no tunnel row at all, or when no committed run exists.
"""

import argparse
import csv
import glob
import os
import re
import sys

# Every contender the WAN and local suites know, as CSV tunnel ID -> labels.
# collect.sh's display labels are included so a renamed label still matches.
CONTENDERS = {
    "baseline": ["baseline", "baseline (no tunnel)", "no tunnel"],
    "yip": ["yip"],
    "wireguard-go": ["wireguard-go", "wireguard go"],
    "wireguard": ["wireguard", "linux wireguard", "kernel wireguard"],
    "amneziawg": ["amneziawg", "amnezia wg"],
    "openvpn": ["openvpn"],
    "n2n": ["n2n", "n2n (v3)"],
    "zerotier": ["zerotier"],
    "tailscale": ["tailscale"],
    "netbird": ["netbird"],
    "nebula": ["nebula"],
    "openziti": ["openziti", "ziti"],
    "netmaker": ["netmaker"],
}

ROW = re.compile(r"^\|([^|\n]*)\|", re.M)


def _norm(cell):
    return re.sub(r"[`*_]", "", cell).strip().lower()


def tunnel_of(cell):
    """Return the contender ID a table's first cell names, or None."""
    text = _norm(cell)
    if not text or set(text) <= set(":- "):
        return None
    best = None
    for tid, names in CONTENDERS.items():
        for name in names:
            # Whole-word match at the start of the cell ("yip Daemon (yip0)",
            # "Linux WireGuard (wg0)"); longest name wins (wireguard-go).
            if re.match(re.escape(name) + r"(?![\w-])", text):
                if best is None or len(name) > best[1]:
                    best = (tid, len(name))
    return best[0] if best else None


def measured_tunnels(root):
    measured = set()
    paths = glob.glob(os.path.join(root, "crates/yip-bench/wan/results/2*/wan.csv"))
    for p in paths:
        with open(p, newline="", encoding="utf-8") as f:
            measured |= {r["tunnel"] for r in csv.DictReader(f) if r.get("tunnel")}
    return paths, measured


def scan(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    rows = []
    for m in ROW.finditer(text):
        tid = tunnel_of(m.group(1))
        if tid:
            line = text.count("\n", 0, m.start()) + 1
            rows.append((line, tid, m.group(1).strip()))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--root", default=".")
    args = ap.parse_args()

    paths, measured = measured_tunnels(args.root)
    if not paths or not measured:
        sys.exit("no committed WAN run found under crates/yip-bench/wan/results/2*/wan.csv")

    targets = [
        ("crates/yip-bench/wan/results/readme-snippet.md", True),
        ("README.md", True),
        ("crates/yip-bench/RESULTS.md", False),
    ]
    errors = []
    for rel, must_have_rows in targets:
        path = os.path.join(args.root, rel)
        if not os.path.exists(path):
            errors.append(f"{rel}: missing")
            continue
        rows = scan(path)
        if must_have_rows and not rows:
            errors.append(f"{rel}: no tunnel rows found, so nothing was checked")
        for line, tid, cell in rows:
            if tid not in measured:
                errors.append(f"{rel}:{line}: row '{cell}' names '{tid}', which no committed run measured")
        print(f"{rel}: {len(rows)} tunnel rows, all measured" if not any(
            e.startswith(rel + ":") for e in errors) else f"{rel}: checked {len(rows)} tunnel rows")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print(f"measured tunnels: {sorted(measured)}")


if __name__ == "__main__":
    main()
