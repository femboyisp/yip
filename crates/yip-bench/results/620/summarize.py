#!/usr/bin/env python3
"""Validate matched v2 vs v3 ML-KEM-768 trials and summarize a latency.tsv on stdin."""

import csv
import math
import statistics
import sys


def summarize(rows):
    groups = {(loss, build): {} for loss in (0, 5, 10) for build in ("baseline", "candidate")}
    for row in rows:
        build = row["build"]
        loss, seed = int(row["loss_pct"]), int(row["seed"])
        group = groups[loss, build]
        if seed in group:
            raise ValueError(f"duplicate trial {build} {loss}% seed {seed}")
        group[seed] = row
    seeds = groups[0, "baseline"].keys()
    if not seeds or any(group.keys() != seeds for group in groups.values()):
        raise ValueError("expected the same nonempty seed set for each build and loss rate")

    print(
        "| Loss | Build | No retry | Handshake drops | First data median, ms "
        "| First data p95, ms | Delivery median, ms |"
    )
    print("| ---: | --- | ---: | ---: | ---: | ---: | ---: |")
    for (loss, build), group in groups.items():
        parts, size, reply = (1, 1214, 49) if build == "baseline" else (2, 2421, 1137)
        ready, delivery = [], []
        no_retry = drops = packets = 0
        for seed, r in group.items():
            tries = int(r["attempts"])
            inits = int(r["init_parts"])
            replies = int(r["reply_parts"])
            lost_init = int(r["init_drops"])
            lost_reply = int(r["reply_drops"])
            trace = r["init_trace"].split("/")
            first, data, received = (
                float(r[x]) for x in ("first_init_ms", "first_data_ms", "delivered_ms")
            )
            if not (
                0 < replies <= tries
                and inits == tries * parts
                and len(trace) == tries
                and all(len(x) == parts and set(x) <= {".", "x"} for x in trace)
                and r["init_trace"].count("x") == lost_init
                and 0 <= lost_reply < replies
                and (loss or not int(r["dropped"]))
                and int(r["init_bytes"]) == tries * size
                and int(r["reply_bytes"]) == replies * reply
                and 0 <= first <= data <= received < float("inf")
            ):
                raise ValueError(f"invalid trial {build} {loss}% seed {seed}")
            no_retry += tries == 1
            drops += lost_init + lost_reply
            packets += inits + replies
            ready.append(data)
            delivery.append(received)
        n = len(group)
        p95 = sorted(ready)[math.ceil(0.95 * n) - 1]
        print(
            f"| {loss}% | {build} | {no_retry}/{n} | {drops}/{packets} "
            f"| {statistics.median(ready):.2f} | {p95:.2f} "
            f"| {statistics.median(delivery):.2f} |"
        )


if __name__ == "__main__":
    summarize(csv.DictReader(sys.stdin, delimiter="\t"))
