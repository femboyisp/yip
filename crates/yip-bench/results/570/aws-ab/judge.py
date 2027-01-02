"""judge.py <outdir> <base label> <label>...: paired comparison, per test."""
import csv, json, sys
from collections import defaultdict
from pathlib import Path
from statistics import median
out, base, *labs = sys.argv[1:]
cells = defaultdict(dict); bad = []; repairs = defaultdict(list)
def put(key, lab, r, v): cells[key].setdefault(lab, {})[r] = v
for d in sorted(Path(out).glob("*/r*-*")):
    s = d.parent.name; r, lab = d.name[1:].split("-", 1)
    if s.startswith("capped"):
        f = d / "chaos.json"
        if not f.exists(): bad.append(f"{s} {d.name}: no result"); continue
        for x in json.loads(f.read_text())["results"]:
            if not x["test"].startswith("iperf"): continue
            v = x.get("throughput_mbps")
            if not x.get("netem_valid") or v is None: bad.append(f"{s} {d.name} {x['profile']} {x['test']}: invalid"); continue
            put((s, x["profile"], x["test"], "Mbit/s"), lab, r, v)
    elif s in ("long", "far"):
        f = d / "sweep.tsv"
        rows = [l.split("\t") for l in f.read_text().splitlines()] if f.exists() else []
        if not rows: bad.append(f"{s} {d.name}: no result")
        for x in rows:
            if float(x[2]) == 0: bad.append(f"{s} {d.name} {x[1]}: no throughput"); continue
            put((s, x[1], "1 stream", "Mbit/s"), lab, r, float(x[2])); put((s, x[1], "wire/good", "ratio"), lab, r, float(x[3]))
    elif s == "udp":
        ex = [l.split()[-1] for l in (d / "exits").read_text().splitlines()]
        bad += [f"{s} {d.name} {l}" for l in (d / "exits").read_text().splitlines() if not l.endswith("exit=0")]
        for x in csv.DictReader((d / "udp.tsv").open(), delimiter="\t"):
            if x["problems"] != "-" or x["reverse_problems"] != "-": continue
            if int(x["duplicates"]) or int(x["corrupt"]): bad.append(f"{s} {d.name} {x['target_mbps']}M: duplicated or corrupt"); continue
            fx = x["rlc_rlnc_sent"].split(",")
            if len(fx) == 2: repairs[lab].append(sum(map(int, fx)))
            k = f"{x['target_mbps']}M v{x['family']} {x['loss']}%"
            put((s, k, "delivered", "Mbit/s"), lab, r, float(x["goodput_mbps"])); put((s, k, "missing", "%"), lab, r, float(x["residual_pct"]))
            put((s, k, "on wire", "Mbit/s"), lab, r, float(x["wire_mbps"]))
            put((s, k, "cpu", "% of a core"), lab, r, float(x["cpu_pct"]))
            put((s, k, "link drops", "packets"), lab, r, int(x["sender_link_drop"]) + int(x["receiver_link_drop"]))
for lab in labs:
    print(f"\n{lab} against {base}\n| set | test | measure | pairs | {base} | {lab} | median of paired change | range | higher in |\n|---|---|---|---:|---:|---:|---:|---:|---:|")
    for k, c in cells.items():
        rs = sorted(set(c.get(base, {})) & set(c.get(lab, {})), key=int)
        if not rs: continue
        a = [c[base][r] for r in rs]; b = [c[lab][r] for r in rs]
        if k[3] in ("%", "packets"): d = [y - x for x, y in zip(a, b)]; f = lambda v: f"{v:+.3f}"
        else: d = [100 * (y / x - 1) for x, y in zip(a, b)]; f = lambda v: f"{v:+.1f}%"
        print(f"| {k[0]} | {k[1]} | {k[2]} ({k[3]}) | {len(rs)} | {median(a):.5g} | {median(b):.5g} | {f(median(d))} | {f(min(d))} to {f(max(d))} | {sum(y > x for x, y in zip(a, b))}/{len(rs)} |")
print("\nsliding-window repairs sent (udp):", {l: (min(v), max(v)) for l, v in repairs.items()})
print("\nLeft out:", *(bad or ["nothing"]), sep="\n- ")
