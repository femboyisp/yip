#!/usr/bin/env python3
"""
Unit tests for deterministic graph generators in crates/yip-bench.

The charts must draw only measured data: every tunnel and value in a chart
comes from wan/results/summary.csv, and nothing is filled in for a tunnel
that was not measured.
"""

import csv
import sys
import tempfile
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

BENCH_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BENCH_DIR))

import importlib.util

_spec = importlib.util.spec_from_file_location(
    "generate_graphs", BENCH_DIR / "generate-graphs.py"
)
assert _spec is not None and _spec.loader is not None
generate_graphs_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(generate_graphs_module)

FIELDS = ["host_pair", "tunnel", "profile", "param", "metric", "n", "median",
          "min", "max", "first_ts", "last_ts", "commits"]


def write_summary(path: Path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def row(pair, tunnel, profile, param, med, lo, hi, n=3, last="2026-01-01T00:00:00Z"):
    return {"host_pair": pair, "tunnel": tunnel, "profile": profile, "param": param,
            "metric": "mbit_s", "n": str(n), "median": str(med), "min": str(lo),
            "max": str(hi), "first_ts": last, "last_ts": last, "commits": "abc1234"}


class TestGraphGenerators(unittest.TestCase):
    def test_throughput_loss_chart_valid_xml(self):
        svg_str = generate_graphs_module.generate_throughput_loss_chart()
        root = ET.fromstring(svg_str)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("WAN TCP Goodput vs. Packet Loss", svg_str)

    def test_fec_recovery_chart_valid_xml(self):
        svg_str = generate_graphs_module.generate_fec_recovery_chart()
        root = ET.fromstring(svg_str)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("FEC Recovery: Effective Loss vs. Injected Loss", svg_str)

    def test_determinism(self):
        for fn in (generate_graphs_module.generate_throughput_loss_chart,
                   generate_graphs_module.generate_fec_recovery_chart):
            self.assertEqual(fn(), fn())

    def test_only_measured_tunnels_are_drawn(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "summary.csv"
            pair = "Host A->Host B"
            write_summary(p, [
                row(pair, "yip", "loss_goodput", "injected=0pct", 100, 90, 110),
                row(pair, "yip", "loss_goodput", "injected=5pct", 50, 40, 60),
                row(pair, "wireguard", "loss_goodput", "injected=0pct", 200, 190, 210),
                row(pair, "wireguard", "loss_goodput", "injected=5pct", 1, 0.5, 2),
            ])
            data = generate_graphs_module.load_wan_summary(p)
            self.assertEqual(set(data["goodput"]), {"yip", "wireguard"})
            svg = generate_graphs_module.generate_throughput_loss_chart(data)
            for absent in ("Tailscale", "NetBird", "AmneziaWG", "WireGuard-Go", "Nebula",
                           "ZeroTier", "n2n", "OpenZiti", "OpenVPN"):
                self.assertNotIn(absent, svg)
            self.assertIn("median of 3 runs", svg)
            # No invented multipliers.
            self.assertNotIn("\u00d7", svg)

    def test_latest_host_pair_is_chosen_and_pairs_are_not_pooled(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "summary.csv"
            write_summary(p, [
                row("old", "yip", "loss_goodput", "injected=0pct", 1, 1, 1, last="2025-01-01T00:00:00Z"),
                row("new", "yip", "loss_goodput", "injected=0pct", 7, 6, 8, last="2026-01-01T00:00:00Z"),
            ])
            data = generate_graphs_module.load_wan_summary(p)
            self.assertEqual(data["host_pair"], "new")
            self.assertEqual(data["goodput"]["yip"][0], (7.0, 6.0, 8.0))


if __name__ == "__main__":
    unittest.main()
