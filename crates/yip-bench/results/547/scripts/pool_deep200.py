#!/usr/bin/env python3
"""pool_deep200.py <results/547 dir> <out dir>: the preregistered pooled 18 rounds of
deep 200 ms (window 1's six rounds, renumbered 101-106, clk and fb only, plus block 4's
twelve), written as qdrop rows for ../../tests/qdrop_table.py."""
import glob, json, os, sys
src, out = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(out, "rows"), exist_ok=True)
for f in glob.glob(os.path.join(src, "qdrop/window1/rows/deep-200-r*.jsonl")):
    rows = []
    for line in open(f):
        r = json.loads(line)
        if r["label"] in ("clk", "fb"):
            r["round"] += 100
            rows.append(json.dumps(r))
    open(os.path.join(out, "rows", os.path.basename(f).replace("-r", "-r10")), "w").write("\n".join(rows) + "\n")
for f in glob.glob(os.path.join(src, "qdrop/deep200-block4/rows/*.jsonl")):
    open(os.path.join(out, "rows", os.path.basename(f)), "w").write(open(f).read())
