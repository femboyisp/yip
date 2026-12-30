#!/usr/bin/env python3
"""qdrop_table.py <out_dir> [baseline label] [margin %]: run-qdrop.sh's rows as Markdown.

Per kind, RTT and build: rounds kept, goodput, wire bytes per byte of goodput
(both directions; A->B split into yip data and control packets), the
bottleneck's drops (tbf queue, plus netem's in the policer leg), queue delay,
the inner TCP's retransmits, cwnd and RTT, and netem's measured A->B loss.

The pass rule, fixed before the run: a build is "not worse" than the baseline
in a cell when the bootstrap 95% interval of its median goodput difference
lies above -margin (default 5%) of the baseline median; "worse" when the
interval lies wholly below 0 and Mann-Whitney gives p < 0.05; otherwise
"inconclusive". A cell with fewer than 3 kept rounds per arm, or a leg where
voided rounds reach a third of those kept, is inconclusive whatever the
numbers say.

Retransmissions: a build that doesn't count them gets the remainder (A->B data
packets on the wire, less source and repair symbols; one symbol per datagram).
The remainder is only used, labelled "derived", if on every build that does
count them it lands within 1% of the counter in total; otherwise "missing".
"""
import glob
import json
import math
import os
import random
import statistics as st
import sys


def mw(a, b):
    n1, n2 = len(a), len(b)
    allv = sorted(a + b)
    ranks, i = {}, 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j] == allv[i]:
            j += 1
        ranks[allv[i]] = (i + j + 1) / 2
        i = j
    u = sum(ranks[x] for x in a) - n1 * (n1 + 1) / 2
    sd = math.sqrt(n1 * n2 * (n1 + n2 + 1) / 12)
    return math.erfc(abs((u - n1 * n2 / 2) / sd) / math.sqrt(2)) if sd else 1.0


def boot(a, b, n=20000):
    rnd = random.Random(1)
    d = sorted(st.median(rnd.choices(b, k=len(b))) - st.median(rnd.choices(a, k=len(a))) for _ in range(n))
    return d[int(0.025 * n)], d[int(0.975 * n)]


def med(rows, key):
    v = [r[key] for r in rows if r.get(key) is not None]
    return st.median(v) if v else None


def fmt(v, p=2):
    return "-" if v is None else f"{v:.{p}f}"


def main():
    out = sys.argv[1]
    base = sys.argv[2] if len(sys.argv) > 2 else "clk"
    margin = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0
    rows = [json.loads(l) for f in sorted(glob.glob(os.path.join(out, "rows", "*.jsonl"))) for l in open(f)]
    plain = [json.loads(l) for f in sorted(glob.glob(os.path.join(out, "plain", "*.jsonl"))) for l in open(f)]
    voids = {}
    vf = os.path.join(out, "voids.jsonl")
    for l in open(vf) if os.path.exists(vf) else []:
        v = json.loads(l)
        d = voids.setdefault((v["kind"], v["rtt_ms"]), {})
        d[v["label"]] = d.get(v["label"], 0) + 1
    void_rounds = [os.path.basename(f) for f in glob.glob(os.path.join(out, "rows", "*.void"))]

    # retransmissions: does the remainder match where there's a counter?
    tot_c = tot_r = 0
    for r in rows:
        if r.get("has_retransmit_counter") and r.get("retransmit_remainder") is not None:
            tot_c += r["retransmit_symbols"] or 0
            tot_r += r["retransmit_remainder"]
    derived_ok = tot_c > 0 and abs(tot_r - tot_c) <= 0.01 * tot_c
    print(f"## Queue drops on a clean path ({len(rows)} yip cells, {len(plain)} plain TCP)\n")
    print(f"Retransmit remainder against the counter, all cells of builds that count: {tot_r} vs {tot_c} "
          f"({'within 1%: remainder used as derived' if derived_ok else 'not within 1%: missing where uncounted'}).\n")
    if void_rounds:
        print(f"Rounds void after every rerun: {', '.join(sorted(void_rounds))}.\n")

    labels = []
    for r in rows:
        if r["label"] not in labels:
            labels.append(r["label"])
    cells = sorted({(r["kind"], r["rtt_ms"]) for r in rows} | {(r["kind"], r["rtt_ms"]) for r in plain})
    print("| kind | RTT | build | n | goodput Mbit/s (IQR) | wire/goodput | A-B data | A-B ctrl | B-A | retransmits/src | "
          "queue drops | queue delay ms med/p95 | TCP retx | cwnd | TCP RTT ms | netem A-B loss % | vs base: diff % [95% CI], p | verdict |")
    print("|" + "---|" * 18)
    for kind, rtt in cells:
        sel = lambda lab: [r for r in rows if r["kind"] == kind and r["rtt_ms"] == rtt and r["label"] == lab]
        ga = [r["goodput_mbps"] for r in sel(base)]
        nv = voids.get((kind, rtt), {})
        for lab in labels + ["plain"]:
            rs = sel(lab) if lab != "plain" else [r for r in plain if r["kind"] == kind and r["rtt_ms"] == rtt]
            if not rs:
                continue
            g = [r["goodput_mbps"] for r in rs]
            q = st.quantiles(g, n=4) if len(g) > 1 else [g[0], g[0], g[0]]
            src = sum(r.get("source_symbols") or 0 for r in rs)
            if any(r.get("has_retransmit_counter") for r in rs):
                rt = f"{sum(r.get('retransmit_symbols') or 0 for r in rs) / src:.3f}" if src else "-"
            elif lab != "plain":
                rt = f"{sum(r.get('retransmit_remainder') or 0 for r in rs) / src:.3f} derived" if derived_ok and src else "missing"
            else:
                rt = "-"
            loss = [r["netem_ab"]["loss_pct"] for r in rs if r["netem_ab"]["loss_pct"] is not None]
            verdict = cmp = ""
            if lab not in (base, "plain") and ga:
                lo, hi = boot(ga, g)
                m0 = st.median(ga)
                p = mw(ga, g)
                d = (st.median(g) - m0) / m0 * 100
                cmp = f"{d:+.1f} [{lo / m0 * 100:+.1f}, {hi / m0 * 100:+.1f}], p={p:.3f}"
                nvoid = nv.get(lab, 0) + nv.get(base, 0)
                if len(g) < 3 or len(ga) < 3 or nvoid * 3 >= min(len(g), len(ga)):
                    verdict = "inconclusive (n or voids)"
                elif lo / m0 * 100 >= -margin:
                    verdict = "not worse"
                elif hi < 0 and p < 0.05:
                    verdict = "worse"
                else:
                    verdict = "inconclusive"
                la = [r["netem_ab"]["loss_pct"] for r in sel(base) if r["netem_ab"]["loss_pct"] is not None]
                if kind == "policer" and la and loss and mw(la, loss) < 0.05:
                    verdict += "; policer drop rate differs between arms"
            print(f"| {kind} | {rtt} | {lab} | {len(rs)} | {st.median(g):.1f} ({q[0]:.1f}-{q[2]:.1f}) | "
                  f"{fmt(med(rs, 'wire_per_goodput'), 3)} | {fmt(med(rs, 'data_per_goodput_ab'), 3)} | "
                  f"{fmt(med(rs, 'ctrl_per_goodput_ab'), 4)} | {fmt(med(rs, 'wire_per_goodput_ba'), 3)} | {rt} | "
                  f"{fmt(med(rs, 'queue_drops'), 0)} | {fmt(med(rs, 'queue_delay_ms_median'), 1)}/{fmt(med(rs, 'queue_delay_ms_p95'), 1)} | "
                  f"{fmt(med(rs, 'tcp_retransmits'), 0)} | {fmt(med(rs, 'tcp_cwnd_mean'), 0)} | {fmt(med(rs, 'tcp_rtt_mean_ms'), 1)} | "
                  f"{fmt(st.median(loss) if loss else None, 3)} | {cmp} | {verdict} |")
    print("\nWire bytes per byte of goodput, every kept round (so a two-mode spread shows):\n")
    for kind, rtt in cells:
        for lab in labels:
            v = sorted(r["wire_per_goodput"] for r in rows if r["kind"] == kind and r["rtt_ms"] == rtt
                       and r["label"] == lab and r.get("wire_per_goodput") is not None)
            if v:
                print(f"- {kind} {rtt} ms {lab}: " + " ".join(f"{x:.3f}" for x in v))
    print("\nVoided runs per build (each voids its whole round):\n")
    for (kind, rtt), d in sorted(voids.items()):
        print(f"- {kind} {rtt} ms: " + ", ".join(f"{k} {n}" for k, n in sorted(d.items())))


if __name__ == "__main__":
    main()
