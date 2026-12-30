"""Offline checks for the timestamped pre-loss byte counter."""

import io
import unittest
from unittest.mock import Mock

from udp_wire import measure


def trial(totals, times, markers="setup\nstart\nstop\nfinish\n"):
    counter = Mock()
    counter.read_text.side_effect = map(str, totals)
    output = io.StringIO()
    measure(counter, io.StringIO(markers), output, iter(times).__next__)
    return output.getvalue().splitlines()


class WireRates(unittest.TestCase):
    def test_active_rate_excludes_startup_and_late_repairs(self):
        base = 2**55  # Count bytes exactly even on long-lived interfaces.
        # Start read at 1.0–1.2 s, stop at 2.9–3.3 s. 50 MB over 2 s = 200 Mbit/s.
        times = [t * 100_000_000 for t in (0, 1, 10, 12, 29, 33, 50, 51)]
        for setup, drain in ((0, 0), (8_000_001, 25_000_005)):
            first = base + setup
            last = first + 50_000_000
            self.assertEqual(
                trial([base, first, last, last + drain], times),
                ["setup", "start", "stop", f"finish 200.00 50000000 2000000000 {setup} {drain}"],
            )

    def test_missing_or_reset_counter_invalidates_the_trial(self):
        for totals in ([1, "N/A", 2, 3], [2, 1, 2, 3], [1, 2, 1, 3], [1, 2, 3, 1]):
            with self.assertRaises(ValueError):
                trial(totals, range(8))

    def test_interval_requires_ordered_markers_and_elapsed_time(self):
        with self.assertRaisesRegex(ValueError, "marker"):
            trial([1, 2, 3, 4], range(8), "setup\nstart\nfinish\n")
        with self.assertRaisesRegex(ValueError, "interval"):
            trial([1, 2, 3, 4], [0] * 8)


if __name__ == "__main__":
    unittest.main()
