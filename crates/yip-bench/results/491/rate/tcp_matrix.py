"""Run from the repo root, redirecting stdout to a TSV.

python3 crates/yip-bench/results/491/rate/tcp_matrix.py target/release/yipd > tcp.tsv
The default includes a plain reference on clean paths.
Add --loss 0 10 15 --contenders hybrid rs wireguard plain openvpn for a wider run.
Override FLOWS, SECONDS_PER_TRIAL, WIRE_MBIT, DELAY_MS, SEED or YIP_OUTER_FAMILY
as for tcp.sh. Any failed, unavailable or invalid trial makes the run fail.
"""

import argparse
import csv
import itertools
import os
from pathlib import Path
import subprocess
import sys


TCP = ["bash", str(Path(__file__).with_name("tcp.sh"))]
VARIANTS = (
    "hybrid rs wireguard plain wireguard-go amneziawg openvpn n2n "
    "zerotier tailscale netbird nebula openziti netmaker"
).split()


def sliding_activity(variant, row):
    if variant not in ("rs", "hybrid"):
        return "-"
    counts = [row.get(f"{direction}_{codec}_{event}", "")
              for direction in ("ba", "ab")
              for event in ("sent", "recovered")
              for codec in ("rlc", "rlnc")]
    if not all(value.isdecimal() for value in counts):
        return "unknown"
    if variant == "rs":
        return "unexpected" if any(map(int, counts)) else "off"
    return "active" if any(map(int, counts[:2])) else "inactive"


def trial(args, fields, variant, family, cc, loss):
    tool = "yip" if variant in ("hybrid", "rs") else variant
    env = dict(os.environ, FAMILY=family, TCP_CC=cc, SCENARIO=loss,
               YIP_EXTRA_CONFIG=f"fec_codec={variant}" if tool == "yip" else "")
    if tool != "yip":
        env["YIP_OUTER_FAMILY"] = "4"
    expected = dict(
        tool=tool, family=family, scenario=loss,
        wire_mbit=env.setdefault("WIRE_MBIT", "100"), flows=env.setdefault("FLOWS", "4"),
        duration_s=env.setdefault("SECONDS_PER_TRIAL", "10"),
        delay_ms=env.setdefault("DELAY_MS", "5"), seed=env.setdefault("SEED", "58201"),
    )
    if tool == "yip":
        expected["outer"] = env.get("YIP_OUTER_FAMILY", "4")
    print(f"[tcp] {variant} IPv{family} {cc} {loss}%", file=sys.stderr)
    result = subprocess.run([*TCP, tool, args.yipd], env=env, stdout=subprocess.PIPE, text=True)
    # Never fill sender_cc with the request when there is no verified result.
    row = expected
    sliding = "-"
    status = "unavailable" if result.returncode == 77 else "failed"
    if result.returncode in (0, 65):
        status = "invalid"
        lines = result.stdout.splitlines()
        values = lines[0].split("\t") if len(lines) == 1 else []
        actual = dict(zip(fields, values))
        if len(values) == len(fields) and expected.items() <= actual.items():
            row = actual
            sliding = sliding_activity(variant, row)
            if (result.returncode == 0 and row["sender_cc"] == cc
                    and sliding not in ("unexpected", "unknown")
                    and row["ba_invalid"] == row["ab_invalid"] == "-"):
                status = "ok"
    return dict(variant=variant, requested_cc=cc, status=status, exit_code=result.returncode,
                sliding=sliding, **row)


def matrix():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("yipd", type=Path)
    parser.add_argument("--contenders", nargs="+", choices=VARIANTS)
    parser.add_argument("--loss", nargs="+", choices=["0", "10", "15"], default=["0", "10"])
    parser.add_argument("--cc", nargs="+", choices=["cubic", "bbr"], default=["cubic", "bbr"])
    parser.add_argument("--family", nargs="+", choices=["4", "6"], default=["4", "6"])
    args = parser.parse_args()
    args.yipd = args.yipd.resolve()
    if not args.yipd.is_file() or not os.access(args.yipd, os.X_OK):
        parser.error("expected an executable yipd")
    fields = subprocess.check_output([*TCP, "--header"], text=True).rstrip().split("\t")
    prefix = ["variant", "requested_cc", "status", "exit_code", "sliding"]
    output = csv.DictWriter(sys.stdout, prefix + fields, delimiter="\t", lineterminator="\n")
    output.writeheader()
    failed = False
    groups = itertools.product(args.family, args.cc, args.loss)
    for i, (family, cc, loss) in enumerate(groups):
        default = ["hybrid", "rs", "wireguard"] + (["plain"] if loss == "0" else [])
        variants = args.contenders or default
        # Rotate the starting contender between groups on this one runner.
        offset = i % len(variants)
        for variant in variants[offset:] + variants[:offset]:
            row = trial(args, fields, variant, family, cc, loss)
            output.writerow(row)
            sys.stdout.flush()
            failed |= row["status"] != "ok"
    return int(failed)


def summary():
    print("### TCP receiver goodput")
    rows = list(csv.DictReader(sys.stdin, delimiter="\t"))
    if not rows:
        sys.exit("no TCP trials")
    first = rows[0]
    cap = first["wire_mbit"] + " Mbit/s per direction" if first["wire_mbit"] != "0" else "uncapped"
    print(f"One {first['duration_s']} s trial per cell, {first['flows']} streams, {cap}, "
          f"{first['delay_ms']} ms one-way delay, seed {first['seed']}. "
          "The raw TSV includes both loss directions and capacity drops.\n")
    print("Sliding activity tracks repairs sent in the data direction. "
          "Any sliding traffic in either direction invalidates the RS control.\n")
    print("| Inner IP | Requested CC | Loss each way | Variant | Status | Sender CC | Sliding | Mbit/s | Retransmits |")
    print("|---|---|---|---|---|---|---|---:|---:|")
    for row in rows:
        stats = f"{row['rx_mbps']} | {row['tcp_retransmits']}" if row["status"] == "ok" else "— | —"
        print(f"| IPv{row['family']} | {row['requested_cc']} | {row['scenario']}% | "
              f"{row['variant']} | {row['status']} | {row['sender_cc'] or '—'} | "
              f"{row.get('sliding', 'unmeasured')} | {stats} |")


if __name__ == "__main__":
    if sys.argv[1:] == ["--summary"]:
        summary()
    else:
        sys.exit(matrix())
