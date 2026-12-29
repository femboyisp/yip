"""Offline high-RTT runner and matched comparison checks."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE.parent / "results" / "345"
COMPARE = ARCHIVE / "compare.py"


def client_report():
    return {
        "start": {"test_start": {"protocol": "TCP", "num_streams": 1, "reverse": 0,
                                 "duration": 40}},
        "end": {
            "sender_tcp_congestion": "cubic",
            "sum_received": {"bits_per_second": 8e6, "bytes": 40000000, "seconds": 40.01,
                             "sender": True},
            "sum_sent": {"bytes": 50000000, "retransmits": 7, "seconds": 40.0},
            "streams": [{"sender": {"mean_rtt": 321000}}],
        },
        "intervals": [{"streams": [{"start": 0, "seconds": 1, "bits_per_second": 10e6}]}],
        "server_output_json": {"intervals": [
            {"sum": {"seconds": 1, "bytes": size}} for size in (500, 0, 0, 100)
        ]},
    }


class HighRtt(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def parse(self, report):
        return json.loads(subprocess.check_output(
            [sys.executable, HERE / "high_rtt.py", "cubic", "40", "0", "60000000", "1"],
            input=json.dumps(report), text=True))

    def test_invalid_client_reports(self):
        for section, field, value in [
            ("end", "sender_tcp_congestion", "bbr"),
            ("sum_received", "bytes", 0),
            ("sum_received", "seconds", 38.99),
            ("end", "sender_tcp_congestion", None),
            ("sum_received", "seconds", 1),
            ("sum_sent", "seconds", 41.1),
            ("sum_received", "seconds", float("inf")),
            ("sum_received", "bits_per_second", True),
            ("sum_received", "bits_per_second", -1),
            ("sum_received", "bits_per_second", float("nan")),
            ("server_output_json", "error", "failed"),
        ]:
            with self.subTest(field=field, value=value):
                report = client_report()
                obj = report[section] if section in report else report["end"][section]
                obj[field] = value
                row = self.parse(report)
                self.assertTrue(row["tcp_error"])
                self.assertNotIn("goodput_mbit", row)

    def test_runner_keeps_timeout_without_counting_its_rate(self):
        # Drive the actual shell loop. A timed-out command can still emit
        # complete-looking JSON, so the client status must reach the result.
        def fake(name, body):
            cmd = self.work / name
            cmd.write_text("#!/bin/sh\n" + body + "\n")
            cmd.chmod(0o700)

        for name in ("sleep", "tc", "iperf3", "ethtool"):
            fake(name, "exit 0")
        fake("id", "echo 0")
        fake("sysctl", "echo cubic")
        fake("yipd", "printf 'private=x\\npublic=x\\nlocal_pq_seed=x\\npq_public=x\\n'")
        fake("ip", """
            [ "$1 $2" = "netns exec" ] || exit 0
            case $4 in
                ss) echo listening ;;
                cat)
                    count=$(cat count 2>/dev/null || echo 0)
                    count=$((count + 60000000))
                    echo "$count" > count
                    echo "$count" ;;
                timeout)
                    cat report
                    if [ ! -f first ]; then touch first; exit 124; fi ;;
            esac
        """)
        (self.work / "report").write_text(json.dumps(client_report()))
        result = subprocess.run(
            ["bash", HERE / "run-high-rtt.sh", "yipd"], cwd=self.work, timeout=15,
            env=dict(PATH=f'{self.work}:{os.environ["PATH"]}', SETUPS="veth",
                     RTTS="300", LOSSES="2", CCS="cubic", RUNS="2", DURATION="40",
                     RATE_MBIT="1000", NETEM_SEED="34550", VETH_NETEM_LIMIT="100000",
                     TCP_INTERVALS="1", OUTPUT_JSON="out.json", STRICT="1"),
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        bad, good = json.loads((self.work / "out.json").read_text())["results"]
        self.assertEqual(bad["client_exit"], 124)
        self.assertTrue(bad["tcp_error"])
        self.assertIsNone(bad["goodput_mbit"])
        self.assertNotIn("sender_intervals", bad)
        self.assertIsNone(good["tcp_error"])
        self.assertEqual(good["sender_cc"], "cubic")
        self.assertEqual(good["receiver_seconds"], 40.01)
        self.assertEqual(good["goodput_mbit"], 8)
        self.assertEqual(good["wire_per_goodput"], 1.5)
        self.assertEqual(good["stalled_s"], 2)
        self.assertEqual(good["queue_ms"], 970)
        self.assertEqual(good["sender_intervals"][0]["mbit_s"], 10)

    def test_matched_comparison_requires_measured_settings(self):
        cmd = [sys.executable, COMPARE, self.work, "a", "b"]
        batch = json.loads((ARCHIVE / "main-1.json").read_text())
        for row in batch["results"]:
            row.update(client_exit=0, tcp_error=None, sender_cc="cubic",
                       sender_seconds=40.01, receiver_seconds=40.2)
        for i in (1, 2):
            batch["netem_seed"] = 34540 + 10 * i
            for label in ("a", "b"):
                (self.work / f"{label}-{i}.json").write_text(json.dumps(batch))
        self.assertIn("0 of 10", subprocess.check_output(cmd, text=True))
        for field, value in [
            ("queue_ms", 550), ("queue_bytes", 0), ("bdp_bytes", 0),
            ("netem_valid", False), ("netem_cells_invalid", 1),
            ("goodput_mbit", -1), ("goodput_mbit", True), ("goodput_mbit", float("nan")),
            ("wire_per_goodput", float("inf")), ("retransmits", True),
            ("sender_cc", "bbr"), ("receiver_seconds", 1), ("tcp_error", "failed"),
            ("client_exit", 1), ("run", True), ("netem_seed", 34551),
            ("netem_seed", 34561), ("veth_netem_limit", 50000),
        ]:
            with self.subTest(field=field, value=value):
                data = json.loads(json.dumps(batch))
                obj = data if field in data else data["results"][0]
                obj[field] = value
                (self.work / "b-2.json").write_text(json.dumps(data))
                result = subprocess.run(cmd, capture_output=True, text=True)
                self.assertIn("Invalid measurements", result.stderr)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    def test_archived_data_is_explicitly_descriptive(self):
        result = subprocess.run([sys.executable, COMPARE], text=True, capture_output=True,
                                check=True)
        self.assertIn("Archived data only", result.stderr)
        self.assertIn("6 of 10", result.stdout)
        self.assertIn("4 of 10", result.stdout)
        strict = subprocess.run([sys.executable, COMPARE, ARCHIVE], capture_output=True)
        self.assertNotEqual(strict.returncode, 0)


if __name__ == "__main__":
    unittest.main()
