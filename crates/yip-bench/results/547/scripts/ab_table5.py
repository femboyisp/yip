#!/usr/bin/env python3
"""ab_table5.py <dir> [base label] [margin %]  (in results/547: capped/r01-06, capped/r07-30 or burst): window 1's #449 capped A/B and burst legs.

Per profile/streams (chaos JSON <lab>-r<r>.json, kept rounds only) and per burst
step (burst.rows/r<r>.tsv): each build against the base, with the pass rule
fixed before the run (bootstrap 95% interval of the median difference against
-margin% of the base median; "worse" only if wholly below 0 and MW p < 0.05).
Also measured netem loss per arm (A-B, chaos), raw runs, and which rounds
started right after a #586 yield (r10/yields-547.tsv).
"""
import glob, json, math, os, random, re, statistics as st, sys
# Usage in the repo: ab_table5.py capped/r07-30 clk 5  (or a directory of symlinks to both round sets for the pooled figures)

def mw(a, b):
    n1, n2 = len(a), len(b); allv = sorted(a + b); ranks = {}; i = 0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j] == allv[i]: j += 1
        ranks[allv[i]] = (i + j + 1) / 2; i = j
    u = sum(ranks[x] for x in a) - n1 * (n1 + 1) / 2
    sd = math.sqrt(n1 * n2 * (n1 + n2 + 1) / 12)
    return math.erfc(abs((u - n1 * n2 / 2) / sd) / math.sqrt(2)) if sd else 1.0

def boot(a, b, n=20000):
    rnd = random.Random(1)
    d = sorted(st.median(rnd.choices(b, k=len(b))) - st.median(rnd.choices(a, k=len(a))) for _ in range(n))
    return d[int(0.025 * n)], d[int(0.975 * n)]

d = sys.argv[1]; base = sys.argv[2] if len(sys.argv) > 2 else "clk"
margin = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0
g, loss = {}, {}
kept = {int(re.search(r"chaos-r(\d+)\.ok", f).group(1)) for f in glob.glob(os.path.join(d, "chaos-r*.ok"))}
# the copies in results/547 hold kept rounds only, without the round markers
if not kept: kept = {int(re.search(r"-r(\d+)\.json$", f).group(1)) for f in glob.glob(os.path.join(d, "*-r*.json"))}
for f in sorted(glob.glob(os.path.join(d, "*-r*.json"))):
    m = re.match(r".*/(\w+)-r(\d+)\.json$", f)
    if not m or int(m.group(2)) not in kept: continue
    lab = m.group(1); j = json.load(open(f))
    for r in j["results"]:
        if r["test"].startswith("iperf"):
            g.setdefault((r["profile"], r["test"].replace("iperf-P", "P")), {}).setdefault(lab, []).append(r["throughput_mbps"])
    for c in j.get("netem_checks", []):
        if c["direction"] == "A-B" and c.get("loss_measured_pct") is not None:
            loss.setdefault(c["profile"], {}).setdefault(lab, []).append(c["loss_measured_pct"])
# burst rows: <d>/burst.rows/ (window layout) or <d> itself when it is results/547/burst
burst_dir = os.path.join(d, "burst.rows") if os.path.isdir(os.path.join(d, "burst.rows")) else (d if os.path.basename(d.rstrip("/")) == "burst" else os.path.join(d, "burst.rows"))
for f in sorted(glob.glob(os.path.join(burst_dir, "r*.tsv"))):
    for l in open(f):
        x = l.rstrip("\n").split("\t")
        g.setdefault((f"burst {x[1]}", "P1"), {}).setdefault(x[0], []).append(float(x[2]))
labs = sorted({l for v in g.values() for l in v}, key=lambda l: (l != base, l))
print(f"Kept chaos rounds: {sorted(kept)}; burst rounds: {len(glob.glob(os.path.join(burst_dir, 'r*.tsv')))}\n")
print("| profile | streams | build | n | median | runs | vs base: diff % [95% CI], p | verdict | netem A-B loss % |")
print("|---|---|---|---|---|---|---|---|---|")
for k in sorted(g):
    a = g[k].get(base, [])
    for lab in labs:
        v = g[k].get(lab)
        if not v: continue
        cmp = verdict = ""
        if lab != base and a:
            lo, hi = boot(a, v); m0 = st.median(a); p = mw(a, v)
            cmp = f"{(st.median(v) - m0) / m0 * 100:+.1f} [{lo / m0 * 100:+.1f}, {hi / m0 * 100:+.1f}], p={p:.3f}"
            verdict = ("inconclusive (n)" if min(len(a), len(v)) < 5 else "not worse" if lo / m0 * 100 >= -margin
                       else "worse" if hi < 0 and p < 0.05 else "inconclusive")
        ls = loss.get(k[0], {}).get(lab)
        print(f"| {k[0]} | {k[1]} | {lab} | {len(v)} | {st.median(v):.1f} | {' '.join(f'{x:.1f}' for x in sorted(v))} | {cmp} | {verdict} | "
              f"{st.median(ls):.2f} |" if ls else f"| {k[0]} | {k[1]} | {lab} | {len(v)} | {st.median(v):.1f} | {' '.join(f'{x:.1f}' for x in sorted(v))} | {cmp} | {verdict} | - |")
y = os.environ.get("YIELDS", "")
if os.path.exists(y):
    print("\nYields to #586 (start, end, epoch s): " + "; ".join(l.strip() for l in open(y)))
    print("Rounds starting within 15 min after a yield's end are the ones to compare (see legs.log times).")
