"""Offline checks for the strict rekey trial report."""

from collections import Counter
from contextlib import redirect_stdout
import csv
import io
import sys
import unittest
from unittest.mock import patch

import mobile_rekey
from mobile_rekey import CASES, result


class Report(unittest.TestCase):
    def test_archived_matrix(self):
        self.assertEqual(
            Counter(CASES),
            {
                (interval, mode): repeats
                for interval, repeats in [(500, 1), (2000, 2)]
                for mode in ("auto", "off", "on")
            },
        )

    def test_only_a_complete_run_passes(self):
        report = "REKEY_RESULT 500 on 4000 4000 2\n"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored\n"
        ok = report + summary
        self.assertEqual(result(ok, 0, 500, "on"), (0, 0, 2, "pass"))
        for log, code in [
            (ok, 1),
            (summary, 0),
            (report, 0),
            (report + ok, 0),
            (ok.replace("500", "2000"), 0),
            (ok.replace("on", "auto"), 0),
            (ok.replace("4000", "4001"), 0),
            (ok.replace(" 2\n", " 1\n"), 0),
            (ok.replace("1 passed", "0 passed"), 0),
        ]:
            with self.subTest(log=log, code=code):
                self.assertNotEqual(result(log, code, 500, "on")[-1], "pass")

    def test_one_miss_fails_even_if_client_permits_it(self):
        for up, down in [(1, 0), (0, 1), (2, 3)]:
            log = (
                f"REKEY_RESULT 2000 off {4000-up} {4000-down} 8\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored\n"
            )
            for status in (0, 101):
                self.assertEqual(result(log, status, 2000, "off"), (up, down, 8, "fail"))

    def test_one_failed_session_fails_the_whole_comparison(self):
        def build_fixture(client, rev, root):
            (root / "probe").write_bytes(b"fixture")
            return "test-commit"

        def trial_fixture(root, case):
            if case == (500, "auto"):
                return (1, 0, 8, "fail")
            return (0, 0, 8, "pass")

        output = io.StringIO()
        with patch.object(mobile_rekey, "build", build_fixture), patch.object(
            mobile_rekey, "trial", trial_fixture
        ), patch.object(sys, "argv", ["mobile_rekey.py", "unused", __file__]), redirect_stdout(
            output
        ):
            self.assertEqual(mobile_rekey.main(), 1)
        rows = list(csv.DictReader(output.getvalue().splitlines(), delimiter="\t"))
        self.assertEqual(len(rows), 9)
        self.assertEqual(sum(int(row["up_missing"]) for row in rows), 1)
        self.assertEqual(Counter(row["status"] for row in rows), {"pass": 8, "fail": 1})


if __name__ == "__main__":
    unittest.main()
