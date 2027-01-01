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

    def parse(self, report, duration=40):
        return json.loads(subprocess.check_output(
            [sys.executable, HERE / "high_rtt.py", "cubic", str(duration), "0", "60000000", "1"],
            input=json.dumps(report), text=True))

    def test_only_receiver_gets_bounded_drain_time(self):
        for requested, extension in [(1, 0.15), (20, 3), (40, 3)]:
            with self.subTest(requested=requested):
                report = client_report()
                report["start"]["test_start"]["duration"] = requested
                sent, received = report["end"]["sum_sent"], report["end"]["sum_received"]
                sent["seconds"] = requested
                received["seconds"] = requested + extension
                self.assertIsNone(self.parse(report, requested)["tcp_error"])
                received["seconds"] += 0.01
                self.assertIn("receiver_seconds", self.parse(report, requested)["tcp_error"])
                received["seconds"] = requested
                sent["seconds"] = requested + extension
                self.assertIn("sender_seconds", self.parse(report, requested)["tcp_error"])

    def test_invalid_metadata_and_diagnostic_intervals(self):
        for key in ("num_streams", "duration"):
            report = client_report()
            report["start"]["test_start"].update(num_streams=1, duration=1)
            report["start"]["test_start"][key] = True
            for end in ("sum_sent", "sum_received"):
                report["end"][end]["seconds"] = 1
            self.assertTrue(self.parse(report, 1)["tcp_error"])
        for key in ("start", "seconds", "bits_per_second", "snd_wnd", "rtt", "retransmits"):
            for value in (-1, True):
                with self.subTest(key=key, value=value):
                    report = client_report()
                    report["intervals"][0]["streams"][0][key] = value
                    self.assertTrue(self.parse(report)["tcp_error"])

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

        for name in ("tc", "iperf3", "ethtool"):
            fake(name, "exit 0")
        fake("sleep", 'if [ "$1" = 0.05 ] || [ "$1" = 0.1 ]; then exec /bin/sleep "$1"; fi')
        fake("id", "echo 0")
        fake("sysctl", "echo cubic")
        fake("yipd", "printf 'private=x\\npublic=x\\nlocal_pq_seed=x\\npq_public=x\\n'")
        fake("ip", """
            [ "$1 $2" = "netns exec" ] || exit 0
            case $4 in
                ip) if [ "$5 $6" = "link show" ] && [ -f first ]; then exit 1; fi ;;
                iperf3)
                    if [ ! -f first ]; then
                        trap 'cat diagnostic; exit 0' TERM
                        echo "$$" > graceful.pid
                        touch ready
                        for i in $(seq 1 100); do /bin/sleep 0.05; done
                    else
                        trap "" TERM
                        echo "$$" > stubborn.pid
                        touch ready
                        exec /bin/sleep 20
                    fi ;;
                ss)
                    if [ -f ready ]; then rm ready; echo listening; fi ;;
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
        (self.work / "diagnostic").write_text('{"error":"server flushed during shutdown"}')
        result = subprocess.run(
            ["bash", HERE / "run-high-rtt.sh", "yipd"], cwd=self.work, timeout=15,
            env=dict(PATH=f'{self.work}:{os.environ["PATH"]}', SETUPS="veth",
                     RTTS="300", LOSSES="2", CCS="cubic", RUNS="2", DURATION="40",
                     RATE_MBIT="1000", NETEM_SEED="34550", VETH_NETEM_LIMIT="100000",
                     TCP_INTERVALS="1", OUTPUT_JSON="out.json", STRICT="1"),
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        self.assertIn("server flushed during shutdown", result.stdout)
        for pid_file in ("graceful.pid", "stubborn.pid"):
            with self.assertRaises(ProcessLookupError):
                os.kill(int((self.work / pid_file).read_text()), 0)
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
                       sender_seconds=40.01, receiver_seconds=42.2)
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
            ("sender_seconds", 41.01), ("receiver_seconds", 43.01),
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
