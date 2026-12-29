"""Run with python3 -B test_tcp.py. All reports are synthetic."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import tcp_matrix
from tcp_metrics import COUNTERS, metrics, sliding_deltas


def trial(cc="cubic", family=4):
    a, b = ("10.0.0.1", "10.0.0.2") if family == 4 else ("fd00::1", "fd00::2")

    def start(local, remote):
        return {
            "connected": [
                {"local_host": local, "remote_host": remote} for _ in range(2)
            ],
            "test_start": {"protocol": "TCP", "reverse": 0, "num_streams": 2, "duration": 3},
        }

    report = {
        "start": start(b, a),
        "end": {
            "sender_tcp_congestion": cc,
            "sum_sent": {"bytes": 5_000_000, "retransmits": 5},
            "sum_received": {"bytes": 4_000_000},
            "streams": [
                {"sender": {"mean_rtt": 3000, "max_rtt": 5500}},
                {"sender": {"mean_rtt": 2000, "max_rtt": 4000}},
            ],
        },
        "server_output_json": {
            "start": start(a, b),
            "end": {
                "receiver_tcp_congestion": "cubic",
                "sum_received": {"bytes": 4_000_000, "seconds": 3.2},
            },
        },
    }
    return report, cc, family, b, a, 2, 3


class TcpMetrics(unittest.TestCase):
    def test_uses_receiver_delivery_and_sender_transport_stats(self):
        for cc in ("cubic", "bbr"):
            for family in (4, 6):
                self.assertEqual(
                    metrics(*trial(cc, family)),
                    ("10.000", 4_000_000, "3.200000", 5_000_000, 5, "2.500", "5.500"),
                )

    def test_rejects_fallback_even_if_receiver_used_requested_algorithm(self):
        for reported in (None, "cubic"):
            report, *args = trial("bbr")
            report["end"]["sender_tcp_congestion"] = reported
            report["server_output_json"]["end"]["receiver_tcp_congestion"] = "bbr"
            with self.assertRaisesRegex(ValueError, "sender"):
                metrics(report, *args)

    def test_all_streams_at_both_ends_use_the_selected_family(self):
        for server in (False, True):
            report, *args = trial(family=6)
            side = report["server_output_json"] if server else report
            side["start"]["connected"][1]["local_host"] = "::ffff:10.0.0.1"
            with self.assertRaisesRegex(ValueError, "endpoints"):
                metrics(report, *args)

    def test_rejects_short_reversed_or_inconsistent_reports(self):
        for field, value in (("duration", 1), ("num_streams", 1), ("reverse", 1), ("bidir", 1)):
            report, *args = trial()
            report["start"]["test_start"][field] = value
            with self.assertRaises(ValueError):
                metrics(report, *args)
        for field, value in (("bytes", 0), ("bytes", 3), ("seconds", 0), ("seconds", float("nan"))):
            report, *args = trial()
            report["server_output_json"]["end"]["sum_received"][field] = value
            with self.assertRaises(ValueError):
                metrics(report, *args)


    def test_rejects_partial_receiver_interval_and_invalid_rtt(self):
        report, *args = trial()
        report["server_output_json"]["end"]["sum_received"]["seconds"] = 0.5
        with self.assertRaises(ValueError):
            metrics(report, *args)
        for rtt in (-1, float("nan"), 8000):
            report, *args = trial()
            report["end"]["streams"][0]["sender"]["mean_rtt"] = rtt
            with self.assertRaises(ValueError):
                metrics(report, *args)


class SlidingRepairs(unittest.TestCase):
    def test_distinct_senders_and_recoveries_after_warmup(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)

            def snapshot(file, values):
                text = "# HELP ignored\n" + "".join(
                    f"{key} {value}\n" for key, value in zip(COUNTERS, values)
                )
                (directory / file).write_text(text)

            snapshot("before-b", [50, 80, 90, 40])
            snapshot("before-a", [80, 10, 80, 20])
            snapshot("after-b", [54, 88, 92, 41])
            snapshot("after-a", [83, 17, 80, 26])
            self.assertEqual(sliding_deltas("yip", directory), (4, 8, 0, 6, 3, 7, 2, 1))
            self.assertEqual(sliding_deltas("wireguard", directory), ("-",) * 8)
            for values in ([83, 17, 80], [83, 17, 79, 26], ["-", 17, 80, 26]):
                snapshot("after-a", values)
                with self.assertRaises(ValueError):
                    sliding_deltas("yip", directory)


class TcpMatrix(unittest.TestCase):
    @patch.dict("os.environ", {}, clear=True)
    @patch("tcp_matrix.sys.stderr")
    @patch("tcp_matrix.subprocess.run")
    def test_checks_the_requested_cell_and_preserves_invalid_rows(self, run, _stderr):
        fields = ("tool family outer sender_cc scenario wire_mbit flows duration_s "
                  "delay_ms seed ba_invalid ab_invalid rx_mbps ba_rlc_sent ba_rlnc_sent "
                  "ba_rlc_recovered ba_rlnc_recovered ab_rlc_sent ab_rlnc_sent "
                  "ab_rlc_recovered ab_rlnc_recovered").split()
        row = "yip 6 4 bbr 10 100 4 10 5 58201 - - 73.9 0 0 0 0 0 0 0 0".replace(" ", "\t")
        for code, text, status in (
            (0, row, "ok"),
            (65, row, "invalid"),
            (0, row.replace("bbr", "cubic"), "invalid"),
            (0, row.replace("yip", "wireguard"), "invalid"),
            (0, row.replace("-", "loss"), "invalid"),
            (0, row + "\n" + row, "invalid"),
            (77, "", "unavailable"),
        ):
            run.return_value = subprocess.CompletedProcess([], code, stdout=text)
            cell = tcp_matrix.trial(SimpleNamespace(yipd="yipd"), fields, "hybrid", "6", "bbr", "10")
            self.assertEqual(cell["status"], status)
            if code == 65:
                self.assertEqual(cell["rx_mbps"], "73.9")
            if code == 77:
                self.assertNotIn("sender_cc", cell)

        for variant, changed, count, status, sliding in (
            ("rs", "ba_rlc_sent", "0", "ok", "off"),
            ("rs", "ba_rlnc_sent", "7", "invalid", "unexpected"),
            ("rs", "ab_rlc_recovered", "7", "invalid", "unexpected"),
            ("hybrid", "ab_rlc_sent", "7", "ok", "inactive"),
            ("hybrid", "ba_rlnc_sent", "7", "ok", "active"),
            ("hybrid", "ba_rlc_sent", "7", "ok", "active"),
            ("hybrid", "ba_rlc_sent", "-", "invalid", "unknown"),
        ):
            values = row.split("\t")
            values[fields.index(changed)] = count
            run.return_value = subprocess.CompletedProcess([], 0, stdout="\t".join(values))
            cell = tcp_matrix.trial(SimpleNamespace(yipd="yipd"), fields, variant, "6", "bbr", "10")
            self.assertEqual((cell["status"], cell["sliding"]), (status, sliding))


if __name__ == "__main__":
    unittest.main()
