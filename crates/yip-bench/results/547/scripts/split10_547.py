#!/usr/bin/env python3
"""split10_547.py <qdrop dir>: per kind/RTT/build, medians of the first 10 s and
after 10 s: goodput, wire/goodput A-B, tbf drops, netem drops, retransmit
symbols per source symbol (counter, or the remainder on clk)."""
import json, glob, sys, statistics as st, collections
g = collections.defaultdict(list)
for f in glob.glob(sys.argv[1].rstrip('/') + '/rows/*.jsonl') + glob.glob(sys.argv[1].rstrip('/') + '/plain/*.jsonl'):
    for l in open(f):
        d = json.loads(l); g[(d['kind'], d['rtt_ms'], d['label'])].append(d)
def m(rows, k):
    v = [r.get(k) for r in rows if isinstance(r.get(k), (int, float))]
    return f"{st.median(v):.3g}" if v else "-"
def rr(rows, pre):
    v = []
    for r in rows:
        s = r.get(pre + 'source_symbols_tx'); x = r.get(pre + 'retransmit_symbols_tx')
        if x is None: x = r.get(pre + 'retransmit_remainder')
        if s and x is not None: v.append(x / s)
    return f"{st.median(v):.3f}" if v else "-"
print("| kind | RTT | build | n | goodput 0-10 s | after 10 s | wire/goodput 0-10 | after | tbf drops 0-10 | after | netem drops 0-10 | after | retx/src 0-10 | after |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for k in sorted(g):
    r = g[k]
    print(f"| {k[0]} | {k[1]} | {k[2]} | {len(r)} | {m(r,'first10_goodput_mbps')} | {m(r,'after10_goodput_mbps')} | {m(r,'first10_wire_per_goodput_ab')} | {m(r,'after10_wire_per_goodput_ab')} | {m(r,'first10_tbf_drops')} | {m(r,'after10_tbf_drops')} | {m(r,'first10_netem_drops')} | {m(r,'after10_netem_drops')} | {rr(r,'first10_')} | {rr(r,'after10_')} |")
