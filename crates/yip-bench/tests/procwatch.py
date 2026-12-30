#!/usr/bin/env python3
"""procwatch.py <root pid> <seconds> <file>: every <seconds>, append to <file>
each process outside <root pid>'s tree whose command is cargo, rustc or
run-chaos-compare (another session building or benchmarking without the bench
lock). An empty file after a round means none ran; any line voids the round."""
import os, sys, time, re
PAT = re.compile(r'(^|/)(cargo|rustc)( |$)|run-chaos-compare')
root, secs, out = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
def snapshot():
    kids, cmd = {}, {}
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try:
            s = open(f'/proc/{p}/stat').read(); ppid = int(s[s.rindex(')') + 2:].split()[1])
            c = open(f'/proc/{p}/cmdline', 'rb').read().replace(b'\0', b' ').decode(errors='replace').strip()
        except (OSError, ValueError): continue
        kids.setdefault(ppid, []).append(int(p)); cmd[int(p)] = c
    ours, todo = set(), [root]
    while todo:
        p = todo.pop(); ours.add(p); todo += kids.get(p, [])
    return [(p, c) for p, c in cmd.items() if p not in ours and PAT.search(c)]
seen = set()
open(out, 'a').close()
while True:
    for p, c in snapshot():
        if p not in seen:
            seen.add(p)
            with open(out, 'a') as f: f.write(f"{time.strftime('%T')} {p} {c[:160]}\n")
    time.sleep(secs)
