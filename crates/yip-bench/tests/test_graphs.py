#!/usr/bin/env python3
"""Tests for generate-graphs.py: charts come only from measured rows."""

import csv
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from importlib.machinery import SourceFileLoader
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent.parent
gg = SourceFileLoader("generate_graphs", str(BENCH_DIR / "generate-graphs.py")).load_module()

WAN_HEADER = ["ts", "host_pair", "commit", "tunnel", "profile", "param", "metric", "value", "conditions"]
SCALE_HEADER = ["ts", "host_pair", "instance_type", "commit", "io", "shards", "streams", "metric", "value"]


def write_csv(path: Path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def wan_rows(commit, hosts, tunnels, ts="2026-12-01T00:00:00Z"):
    rows = []
    for t in tunnels:
        rows.append([ts, hosts, commit, t, "tcp_throughput", "streams=1", "mbit_s", "100", "clean"])
        for pct, v in ((0, 100), (1, 50), (10, 5)):
            rows.append([ts, hosts, commit, t, "loss_goodput", f"injected={pct}pct", "mbit_s", str(v), "netem"])
            rows.append([ts, hosts, commit, t, "loss_effective", f"injected={pct}pct", "pct", str(pct), "netem"])
    return rows


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.history = self.root / "crates/yip-bench/wan/results/history.csv"
        self.scale = self.root / "crates/yip-bench/results/scale.csv"

    def tearDown(self):
        self.tmp.cleanup()

    def targets(self):
        return {p.name: s for p, s in gg.build_targets(self.root).items()}

    def test_no_data_gives_placeholders_not_numbers(self):
        for name, svg in self.targets().items():
            ET.fromstring(svg)
            self.assertIn("No measured data in the repository yet", svg, name)

    def test_only_measured_tunnels_are_drawn(self):
        write_csv(self.history, WAN_HEADER, wan_rows("abc1234", "A->B", ["yip", "wireguard"]))
        svgs = self.targets()
        for name in ("bench-throughput-loss.svg", "bench-fec-recovery.svg", "bench-clean-matrix.svg"):
            svg = svgs[name]
            self.assertIn(">yip<", svg)
            self.assertIn("WireGuard (kernel)", svg)
            for absent in ("Tailscale", "NetBird", "Nebula", "ZeroTier", "OpenZiti", "OpenVPN", "n2n"):
                self.assertNotIn(absent, svg, f"{name} drew unmeasured {absent}")

    def test_latest_run_only(self):
        rows = wan_rows("old0000", "A->B", ["yip", "tailscale"], "2026-11-01T00:00:00Z")
        rows += wan_rows("new1111", "A->B", ["yip"], "2026-12-01T00:00:00Z")
        write_csv(self.history, WAN_HEADER, rows)
        svg = self.targets()["bench-throughput-loss.svg"]
        self.assertIn("yip new1111", svg)
        self.assertNotIn("Tailscale", svg)

    def test_na_values_are_skipped(self):
        rows = wan_rows("abc1234", "A->B", ["yip"])
        rows.append(["2026-12-01T00:00:00Z", "A->B", "abc1234", "openvpn", "loss_goodput",
                     "injected=10pct", "mbit_s", "NA", "netem"])
        write_csv(self.history, WAN_HEADER, rows)
        self.assertNotIn("OpenVPN", self.targets()["bench-throughput-loss.svg"])

    def test_footer_names_the_run(self):
        write_csv(self.history, WAN_HEADER, wan_rows("abc1234", "EC2 x->EC2 y", ["yip"]))
        svg = self.targets()["bench-throughput-loss.svg"]
        self.assertIn("Measured 2026-12-01", svg)
        self.assertIn("yip abc1234", svg)

    def test_scale_chart_from_csv(self):
        write_csv(self.scale, SCALE_HEADER, [
            ["2026-12-01T00:00:00Z", "A->B", "c7i.8xlarge", "abc1234", io, str(s), "16", "gbit_s", str(s * 2.0)]
            for io in ("recvmmsg", "af_xdp") for s in (1, 2, 4)
        ])
        svg = self.targets()["bench-multicore-scaling.svg"]
        self.assertIn("c7i.8xlarge", svg)
        self.assertIn("AF_XDP", svg)
        self.assertNotIn("io_uring", svg)

    def test_scale_reference_drawn_flat(self):
        rows = [["2026-12-01T00:00:00Z", "A->B", "c7i.8xlarge", "abc1234", "recvmmsg", str(s), "32", "gbit_s", str(s)]
                for s in (1, 2, 4)]
        rows.append(["2026-12-01T00:00:00Z", "A->B", "c7i.8xlarge", "abc1234", "wireguard", "0", "32", "gbit_s", "9.5"])
        write_csv(self.scale, SCALE_HEADER, rows)
        svg = self.targets()["bench-multicore-scaling.svg"]
        self.assertIn("WireGuard (kernel, all cores)", svg)
        self.assertIn("80.00,125.00 485.00,125.00 890.00,125.00", svg)  # flat at 9.5 across 1,2,4

    def test_deterministic(self):
        write_csv(self.history, WAN_HEADER, wan_rows("abc1234", "A->B", ["yip", "wireguard"]))
        self.assertEqual(self.targets(), self.targets())


if __name__ == "__main__":
    unittest.main()
