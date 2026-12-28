#!/usr/bin/env python3
"""
Unit tests for deterministic graph generators in crates/yip-bench.

The charts must draw only measured data: every tunnel and value in a chart
comes from wan/results/summary.csv (or, for a receiver-side run, from that
run's own results/<run>/wan.csv), and nothing is filled in for a tunnel that was
not measured.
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


# ── the latest run, from its own results/<run>/wan.csv (#530) ───────────────

WAN_HEADER = ["ts", "host_pair", "commit", "tunnel", "profile", "param", "metric", "value", "conditions"]


def write_csv(path: Path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def wan_rows(commit, hosts, tunnels, ts="2026-12-01T00:00:00Z", prefix="sloss"):
    """A receiver-side run: the sweep in both directions (sloss_*)."""
    rows = []
    for t in tunnels:
        rows.append([ts, hosts, commit, t, "tcp_throughput", "streams=1", "mbit_s", "100", "clean"])
        for pct, v in ((0, 100), (1, 50), (10, 5)):
            rows.append([ts, hosts, commit, t, f"{prefix}_goodput", f"injected={pct}pct", "mbit_s", str(v), "netem"])
            rows.append([ts, hosts, commit, t, f"{prefix}_effective", f"injected={pct}pct", "pct", str(pct), "netem"])
            rows.append([ts, hosts, commit, t, f"{prefix}_outside_drops", f"injected={pct}pct", "packets_try1", "0", "netem"])
    return rows


class TestLatestRunCharts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.results = self.root / "crates/yip-bench/wan/results"
        self.summary = self.root / "crates/yip-bench/wan/results/summary.csv"
        self.summary.parent.mkdir(parents=True)
        write_summary(self.summary, [row("old", "tailscale", "loss_goodput", "injected=0pct", 1, 1, 1)])

    def tearDown(self):
        self.tmp.cleanup()

    def targets(self):
        return {p.name: s for p, s in generate_graphs_module.build_targets(self.root).items()}

    def write_run(self, name, rows):
        write_csv(self.results / name / "wan.csv", WAN_HEADER, rows)

    def test_no_run_gives_a_placeholder_clean_matrix(self):
        svg = self.targets()["bench-clean-matrix.svg"]
        ET.fromstring(svg)
        self.assertIn("No measured data in the repository yet", svg)

    def test_receiver_side_run_is_drawn_from_its_own_rows(self):
        self.write_run("20261201T000000Z", wan_rows("abc1234", "A->B", ["yip", "wireguard"]))
        svgs = self.targets()
        for name in ("bench-throughput-loss.svg", "bench-fec-recovery.svg", "bench-clean-matrix.svg"):
            svg = svgs[name]
            ET.fromstring(svg)
            self.assertIn(">yip<", svg)
            self.assertIn("WireGuard (kernel)", svg)
            for absent in ("Tailscale", "NetBird", "Nebula", "ZeroTier", "OpenZiti", "OpenVPN", "n2n"):
                self.assertNotIn(absent, svg, f"{name} drew unmeasured {absent}")
        self.assertIn("both directions", svgs["bench-throughput-loss.svg"])

    def test_older_run_uses_the_summary(self):
        # A run without the receiver-side sweep: the loss charts stay on
        # summary.csv (here: only Tailscale), the clean matrix shows the run.
        self.write_run("20261201T000000Z", [r for r in wan_rows("abc1234", "A->B", ["yip"], prefix="loss")
                                             if not r[4].endswith("_outside_drops")])
        svgs = self.targets()
        self.assertIn("Tailscale", svgs["bench-throughput-loss.svg"])
        self.assertIn(">yip<", svgs["bench-clean-matrix.svg"])

    def test_latest_run_only(self):
        self.write_run("20261101T000000Z", wan_rows("old0000", "A->B", ["yip", "tailscale"], "2026-11-01T00:00:00Z"))
        self.write_run("20261201T000000Z", wan_rows("new1111", "A->B", ["yip"], "2026-12-01T00:00:00Z"))
        svg = self.targets()["bench-throughput-loss.svg"]
        self.assertIn("yip new1111", svg)
        self.assertNotIn("Tailscale", svg)

    def test_two_runs_on_one_commit_and_hosts_are_not_mixed(self):
        # The older run voided OpenVPN's 1% step; the newer one measured it.
        old = wan_rows("abc1234", "A->B", ["yip", "openvpn"], "2026-12-01T00:00:00Z")
        old = [r for r in old if not (r[3] == "openvpn" and r[4] == "sloss_goodput" and r[5] == "injected=1pct")]
        old.append(["2026-12-01T00:00:00Z", "A->B", "abc1234", "openvpn", "sloss_void", "injected=1pct", "reason", "B-A:loss", "netem"])
        self.write_run("20261201T000000Z", old)
        self.write_run("20261202T000000Z", wan_rows("abc1234", "A->B", ["yip", "openvpn"], "2026-12-02T00:00:00Z"))
        svg = self.targets()["bench-throughput-loss.svg"]
        self.assertNotIn("\u00d7", svg)
        self.assertIn("Measured 2026-12-02", svg)
        self.assertIn("results/20261202T000000Z/wan.csv", svg)

    def test_a_line_above_the_axis_leaves_at_the_top_and_says_its_value(self):
        gg = generate_graphs_module
        svg = gg.line_chart("t", "s", {"n2n": {0: 0.0, 5: 93.0, 10: 5.0}, "yip": {0: 0.0, 5: 1.0, 10: 2.0}},
                            gg.TUNNEL_STYLE, gg.TUNNEL_ORDER, [0, 5, 10], "x", "y", "f", y_unit="%", y_cap=25.0)
        self.assertIn("\u2191 n2n: 93% at 5%", svg)
        self.assertIn(">25%<", svg)
        self.assertNotIn(">100%<", svg)
        lines = [e for e in ET.fromstring(svg).iter() if e.tag.endswith("polyline")]
        self.assertEqual(len(lines), 3, "yip's line, and n2n's in two parts")
        parts = gg.clip_top([(0, 100), (10, 0), (20, 100)], 50.0)
        self.assertEqual(parts, [[(0, 100), (5.0, 50.0)], [(15.0, 50.0), (20, 100)]])

    def test_a_run_with_no_rows_is_skipped(self):
        self.write_run("20261201T000000Z", wan_rows("abc1234", "A->B", ["yip"]))
        self.write_run("20261202T000000Z", [])
        svgs = self.targets()
        self.assertIn("yip abc1234", svgs["bench-throughput-loss.svg"])
        self.assertNotIn("No measured data", svgs["bench-clean-matrix.svg"])

    def test_other_folders_are_not_runs(self):
        self.write_run("20261201T000000Z", wan_rows("abc1234", "A->B", ["yip"]))
        write_csv(self.results / "zz-not-a-run" / "wan.csv", WAN_HEADER, wan_rows("fff0000", "A->B", ["tailscale"]))
        svg = self.targets()["bench-throughput-loss.svg"]
        self.assertIn("yip abc1234", svg)
        self.assertNotIn("Tailscale", svg)

    def test_na_values_are_skipped(self):
        rows = wan_rows("abc1234", "A->B", ["yip"])
        rows.append(["2026-12-01T00:00:00Z", "A->B", "abc1234", "openvpn", "sloss_goodput",
                     "injected=10pct", "mbit_s", "NA", "netem"])
        self.write_run("20261201T000000Z", rows)
        self.assertNotIn("OpenVPN", self.targets()["bench-throughput-loss.svg"])

    def test_footer_names_the_run(self):
        self.write_run("20261201T000000Z", wan_rows("abc1234", "EC2 x->EC2 y", ["yip"]))
        svg = self.targets()["bench-throughput-loss.svg"]
        self.assertIn("Measured 2026-12-01", svg)
        self.assertIn("yip abc1234", svg)

    def test_deterministic(self):
        self.write_run("20261201T000000Z", wan_rows("abc1234", "A->B", ["yip", "wireguard"]))
        self.assertEqual(self.targets(), self.targets())


if __name__ == "__main__":
    unittest.main()
