"""Read one iperf3 UDP client report and print Mbit/s and loss percent."""

import json
import math
import sys


def udp_result(report):
    if report.get("error"):
        raise ValueError("iperf3 reported a failed run")
    end = report["end"]
    # Only legacy reports have neither directional summary. Modern sum
    # can pair the sender's offered rate with the receiver's loss.
    if "sum_received" in end or "sum_sent" in end:
        summary = end["sum_received"]
        if summary.get("sender", False) is not False:
            raise ValueError("expected the receiver summary")
    else:
        summary = end["sum"]

    rate = summary["bits_per_second"]
    loss = summary["lost_percent"]
    packets = summary["packets"]
    lost = summary["lost_packets"]
    if type(rate) not in (float, int) or not math.isfinite(rate) or rate <= 0:
        raise ValueError("invalid UDP throughput")
    if type(loss) not in (float, int) or not 0 <= loss <= 100:
        raise ValueError("invalid UDP loss percentage")
    if type(packets) is not int or type(lost) is not int or packets <= 0 or not 0 <= lost <= packets:
        raise ValueError("invalid UDP packet counts")
    # iperf3 may use the sender's packet total for the percentage. Keep
    # that measurement, but require agreement on whether any loss occurred.
    if (lost == 0) != (loss == 0):
        raise ValueError("UDP loss percentage contradicts the lost packet count")
    return rate / 1e6, float(loss)


if __name__ == "__main__":
    try:
        mbps, loss_pct = udp_result(json.load(sys.stdin))
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as error:
        sys.exit(f"Invalid iperf3 UDP result ({error})")
    # Keep the full loss precision for threshold checks, including a limit of zero.
    print(f"{mbps:.1f} {loss_pct}")
