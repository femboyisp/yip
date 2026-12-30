"""Read one forward iperf3 TCP client report and print Mbit/s and retransmit %."""

from decimal import Decimal
import json
import math
import sys


def tcp_result(report, expected_cc):
    if report.get("error"):
        raise ValueError("iperf3 reported a failed run")
    test = report["start"]["test_start"]
    if test["protocol"] != "TCP" or test["reverse"] or test.get("bidir"):
        raise ValueError("expected a forward TCP run")
    end = report["end"]
    # The receiver's algorithm and the client's command line do not identify
    # the sender's active algorithm. Older reports can omit this evidence.
    actual = end.get("sender_tcp_congestion")
    if actual != expected_cc:
        raise ValueError(f"expected sender {expected_cc}, got {actual!r}")

    # sum_received is the peer's delivery rate. The 'sender' flag identifies
    # the reporting endpoint in some versions, even on this aggregate.
    received = end["sum_received"]
    rate = received["bits_per_second"]
    if type(rate) not in (float, int) or not math.isfinite(rate) or rate <= 0:
        raise ValueError("invalid TCP receiver rate")
    if type(received["bytes"]) is not int or received["bytes"] <= 0:
        raise ValueError("invalid TCP receiver byte count")

    sent = end["sum_sent"]
    size = sent["bytes"]
    retransmits = sent["retransmits"]
    if type(size) is not int or size <= 0 or type(retransmits) is not int or retransmits < 0:
        raise ValueError("invalid TCP sender counters")

    # Retain the historical 1400-byte estimate for comparison with past
    # results. A retransmission is not evidence of application packet loss.
    return rate / 1e6, 100 * retransmits / (size / 1400 + retransmits)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} <expected_cc>")
    try:
        mbps, retx = tcp_result(json.load(sys.stdin), sys.argv[1])
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, OverflowError) as error:
        sys.exit(f"Invalid iperf3 TCP result ({error})")
    # Decimal output also works with the chaos sweep's sort -n median.
    print(f"{mbps:.1f} {Decimal(str(retx)):f}")
