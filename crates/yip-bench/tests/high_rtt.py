"""Validate one iperf3 client result for the high-RTT sweep."""
import argparse
import json
import math
import sys


def finite_float(text):
    # json.load accepts NaN and infinities by default, including overflows
    # like 1e999. Keep them out of both the result and failure metadata.
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite iperf3 measurement")
    return value


def number(value, name):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid {name}")
    return value


def check_transfer(row, cc, duration):
    if type(row["client_exit"]) is not int or row["client_exit"] != 0:
        raise ValueError(f'iperf3 exited with {row["client_exit"]}')
    if row["sender_cc"] != cc:
        raise ValueError(f'expected sender {cc}, got {row["sender_cc"]!r}')
    # Only the receiver can keep counting while TCP delivers TEST_END
    # after a queue drains or a control packet needs retransmission.
    # Keep the same minimum on both ends, and bound this extra time.
    tolerance = min(1.0, 0.05 * duration)
    drain = min(3.0, 0.15 * duration)
    for field, upper in (("sender_seconds", tolerance), ("receiver_seconds", drain)):
        seconds = number(row[field], field)
        if not duration - tolerance <= seconds <= duration + upper:
            raise ValueError(f"{field} was {seconds}, expected {duration}")


def sender_interval(sample):
    def optional(field):
        value = sample.get(field)
        return None if value is None else number(value, field)

    retransmits = sample.get("retransmits")
    if retransmits is not None and (type(retransmits) is not int or retransmits < 0):
        raise ValueError("invalid sender interval retransmits")

    return dict(start_s=number(sample["start"], "sender start"),
                seconds=number(sample["seconds"], "sender interval duration"),
                mbit_s=number(sample["bits_per_second"], "sender interval rate") / 1e6,
                cwnd_bytes=optional("snd_cwnd"), window_bytes=optional("snd_wnd"),
                rtt_us=optional("rtt"), retransmits=retransmits)


def rounded(value, scale=1):
    # Match the old jq rounding for nonnegative rates and ratios.
    return math.floor(value * scale + 0.5) / scale


def summarize(report, row, args):
    if report.get("error") or report["server_output_json"].get("error"):
        raise ValueError("iperf3 reported an error")
    test = report["start"]["test_start"]
    if (test["protocol"] != "TCP" or test["reverse"] or test.get("bidir")
            or type(test["num_streams"]) is not int or test["num_streams"] != 1
            or type(test["duration"]) is not int or test["duration"] != args.duration):
        raise ValueError("expected a single forward TCP stream of the requested duration")
    end = report["end"]
    sent, received = end["sum_sent"], end["sum_received"]
    # The aggregate 'sender' flag identifies the reporting endpoint on
    # some iperf3 versions. The sum_received object holds the receiver rate.
    row.update(sender_cc=end.get("sender_tcp_congestion"),
               sender_seconds=sent["seconds"], receiver_seconds=received["seconds"])
    check_transfer(row, args.cc, args.duration)
    for summary in (sent, received):
        if type(summary["bytes"]) is not int or summary["bytes"] <= 0:
            raise ValueError("invalid TCP byte count")
    if args.wire <= 0 or type(sent["retransmits"]) is not int or sent["retransmits"] < 0:
        raise ValueError("invalid wire byte or retransmit count")
    rate = number(received["bits_per_second"], "receiver rate")
    srtt = number(end["streams"][0]["sender"]["mean_rtt"], "mean RTT")
    if not rate:
        raise ValueError("no receiver throughput")

    # Only the receiver's intervals identify delivery stalls. A sender
    # can sit idle while a deep queue drains.
    intervals = report["server_output_json"]["intervals"]
    if not intervals:
        raise ValueError("missing receiver intervals")
    stall = longest = 0
    for interval in intervals:
        sample = interval["sum"]
        if number(sample["seconds"], "interval duration") > 0.5:
            stall = stall + 1 if number(sample["bytes"], "interval bytes") == 0 else 0
            longest = max(longest, stall)
    metrics = dict(goodput_mbit=rounded(rate / 1e6, 10), retransmits=sent["retransmits"],
                   wire_per_goodput=rounded(args.wire / received["bytes"], 100),
                   wire_per_sent=rounded(args.wire / sent["bytes"], 100),
                   srtt_ms=math.floor(srtt / 1000 + 0.5), stalled_s=longest)
    if args.trace:
        sender_intervals = report["intervals"]
        if not sender_intervals:
            raise ValueError("missing sender intervals")
        metrics["sender_intervals"] = [
            sender_interval(i["streams"][0]) for i in sender_intervals
        ]
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cc")
    parser.add_argument("duration", type=int)
    parser.add_argument("client_exit", type=int)
    parser.add_argument("wire", type=int)
    parser.add_argument("trace", type=int)
    args = parser.parse_args()
    row = dict(client_exit=args.client_exit, sender_cc=None, sender_seconds=None,
               receiver_seconds=None, tcp_error=None)
    try:
        report = json.load(sys.stdin, parse_constant=finite_float, parse_float=finite_float)
        metrics = summarize(report, row, args)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, OverflowError) as err:
        row["tcp_error"] = str(err)
    else:
        row.update(metrics)
    print(json.dumps(row, allow_nan=False))


if __name__ == "__main__":
    main()
