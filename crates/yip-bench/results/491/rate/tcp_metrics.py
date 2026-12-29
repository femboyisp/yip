"""Validate iperf3's client and returned server JSON for one B-to-A trial."""

import ipaddress
import json
import math
from pathlib import Path
import statistics
import sys


COUNTERS = ("yip_rlc_repairs_sent_total", "yip_rlnc_repairs_sent_total",
            "yip_rlc_recovered_total", "yip_rlnc_recovered_total")


def counters(path):
    values = {}
    for line in path.read_text().splitlines():
        fields = line.split()
        if fields and fields[0] in COUNTERS:
            key, count = fields
            if key in values or not count.isdecimal():
                raise ValueError(f"invalid counter {key} in {path.name}")
            values[key] = int(count)
    if len(values) != len(COUNTERS):
        raise ValueError(f"missing counter in {path.name}")
    return [values[key] for key in COUNTERS]


def sliding_deltas(tool, directory):
    """B sends data, A returns ACKs. Pair each sender with the other end's recoveries."""
    if tool != "yip":
        return ("-",) * 8

    def delta(peer):
        before = counters(directory / f"before-{peer}")
        after = counters(directory / f"after-{peer}")
        counts = [y - x for x, y in zip(before, after)]
        if min(counts) < 0:
            raise ValueError(f"counter reset on {peer}")
        return counts

    b, a = delta("b"), delta("a")
    return (*b[:2], *a[2:], *a[:2], *b[2:])


def metrics(client, cc, family, sender, receiver, flows, duration):
    """Use receiver time and bytes, including any time needed to finish delivery."""
    sender = ipaddress.ip_address(sender)
    receiver = ipaddress.ip_address(receiver)
    if sender == receiver or any(
        ip.version != family or ip.is_unspecified or getattr(ip, "ipv4_mapped", None)
        for ip in (sender, receiver)
    ):
        raise ValueError("expected two distinct native IP addresses")
    server = client["server_output_json"]
    for report, local, peer in ((client, sender, receiver), (server, receiver, sender)):
        if report.get("error"):
            raise ValueError(report["error"])
        start = report["start"]
        test = start["test_start"]
        if (
            test["protocol"] != "TCP"
            or test["reverse"]
            or test.get("bidir")
            or test["num_streams"] != flows
            or test["duration"] != duration
            or len(start["connected"]) != flows
        ):
            raise ValueError("wrong protocol, direction, stream count or duration")
        for connection in start["connected"]:
            if (
                ipaddress.ip_address(connection["local_host"]) != local
                or ipaddress.ip_address(connection["remote_host"]) != peer
            ):
                raise ValueError("unexpected stream endpoints")

    # iperf3's server is the receiver. Its congestion setting cannot establish
    # which algorithm the client used to send data.
    end = client["end"]
    actual = end.get("sender_tcp_congestion")
    if actual != cc:
        raise ValueError(f"requested {cc}, iperf3 reported sender {actual!r}")
    tx = end["sum_sent"]
    rx = server["end"]["sum_received"]
    seconds = rx["seconds"]
    if not (
        math.isfinite(seconds)
        # The receiver timer starts independently. Reject partial output
        # even when both headers still say the requested trial duration.
        and seconds >= duration * 0.9
        and 0 < rx["bytes"] == end["sum_received"]["bytes"] <= tx["bytes"]
        and tx["retransmits"] >= 0
    ):
        raise ValueError("incomplete or inconsistent TCP delivery")
    streams = [stream["sender"] for stream in end["streams"]]
    if len(streams) != flows:
        raise ValueError("missing sender statistics")
    for stream in streams:
        if not 0 <= stream["mean_rtt"] <= stream["max_rtt"] < math.inf:
            raise ValueError("invalid sender RTT")
    rate = rx["bytes"] * 8 / seconds / 1_000_000
    mean = statistics.fmean(s["mean_rtt"] for s in streams) / 1000
    peak = max(s["max_rtt"] for s in streams) / 1000
    return (
        f"{rate:.3f}", rx["bytes"], f"{seconds:.6f}", tx["bytes"],
        tx["retransmits"], f"{mean:.3f}", f"{peak:.3f}",
    )


if __name__ == "__main__":
    try:
        cc, family, sender, receiver, flows, duration, tool, directory = sys.argv[1:]
        values = metrics(
            json.load(sys.stdin), cc, int(family), sender, receiver, int(flows), int(duration)
        )
        print(*values, *sliding_deltas(tool, Path(directory)), sep="\t")
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError) as e:
        sys.exit(f"invalid TCP result: {e}")
