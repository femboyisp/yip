#!/usr/bin/env python3
"""wincheck547.py <window dir | results/547>: window 1's cells against #599 563a138's rules.
Per cell: drops outside netem == 0, packets >= netem_min_packets(stated) (and our
5000 on A-B), skb check. For rules a leg did not record, it says so.
Then voids per build, and measured A-B loss per profile and build (kept rounds)."""
import json, glob, os, re, sys, collections, statistics as st
D = sys.argv[1].rstrip('/')
# Window layout (<D>/ab449/, burst in ab449/burst.rows) or results/547 (capped/r01-06, burst/).
if os.path.isdir(D + '/ab449'):
    A, BURST, VOIDS = D + '/ab449', D + '/ab449/burst.rows', [D + '/ab449/voids', D + '/ab449/burst.voids']
else:
    A, BURST, VOIDS = D + '/capped/r01-06', D + '/burst', [D + '/capped/r01-06/voids.txt']
def minpk(s):
    if s in (None, '', '-'): return 0
    p = float(s) / 100
    if p <= 0: return 1
    n = 16 * (1 - p) / p; return int(n) + (n != int(n))
print("## Chaos legs (run-chaos-compare at e23e3c3)")
print("Recorded per cell: loss, packets, mean bytes/skb (<= MTU+14 only), drops outside netem.")
print("NOT recorded: frames entering the wire vs packets netem offered, offloads read back at the end. 563a138 checks both; these legs can't be held to them.")
bad = collections.Counter(); cells = collections.Counter(); loss = collections.defaultdict(list)
for f in sorted(glob.glob(A + '/*-r*.json')):
    b, r = re.match(r'(.+)-r(\d+)\.json', os.path.basename(f)).groups()
    j = json.load(open(f))
    for c in j.get('netem_checks', []):
        cells[b] += 1; why = []
        if c.get('drops_outside_netem') != 0: why.append(f"drops {c.get('drops_outside_netem')}")
        need = max(minpk(c.get('loss_stated_pct')), 5000 if c['direction'] == 'A-B' else 0)
        if (c.get('loss_packets') or 0) < need: why.append(f"packets {c.get('loss_packets')} < {need}")
        if c.get('skb_check') != 'ok': why.append('skb')
        if c.get('loss_check') != 'ok' and c.get('loss_stated_pct') not in (None, 0): why.append('loss ' + str(c.get('loss_check')))
        if why: bad[b] += 1; print(f"  FAIL {b} r{r} {c['profile']} {c['direction']}: {', '.join(why)}")
        if c['direction'] == 'A-B' and c.get('loss_stated_pct'): loss[(c['profile'], b)].append(c['loss_measured_pct'])
for b in sorted(cells): print(f"  {b}: {cells[b]} cells, {bad[b]} fail the recorded rules")
print("\nMeasured A-B loss % (kept rounds; mean, min-max):")
for p in sorted({k[0] for k in loss}):
    print(f"  {p:16s} " + "  ".join(f"{b} {st.mean(v):.3f} ({min(v):.2f}-{max(v):.2f}) n={len(v)}" for (pp, b), v in sorted(loss.items()) if pp == p))
print("\n## Burst legs (sweepw on e23e3c3): drops, wire-entered vs offered, offloads, packets were checked at run time (STRICT exit 3); counts kept: netem loss/packets/bytes per skb/tbf drops, not the entered count")
rows = []
for f in sorted(glob.glob(BURST + '/r*.tsv')):
    for l in open(f):
        x = l.rstrip('\n').split('\t'); rows.append((os.path.basename(f), x))
bl = collections.defaultdict(list)
for f, x in rows:
    pk = int(x[14]) if x[14].isdigit() else 0; need = max(5000, minpk(x[1][1:]))
    flag = '' if pk >= need else f'  FAIL packets {pk} < {need}'
    bl[(x[1], x[0])].append(float(x[13]) if x[13] not in ('', 'N/A') else float('nan'))
    if flag: print(f"  {f} {x[0]} {x[1]}{flag}")
for k, v in sorted(bl.items()): print(f"  {k[0]} {k[1]:6s} loss% {st.mean(v):.3f} ({min(v):.2f}-{max(v):.2f}) n={len(v)}")
print("\n## Voids")
for p in VOIDS:
    if os.path.exists(p): print(open(p).read().rstrip() or '  none')
print("Round voids are whole rounds (all builds together); a reason naming one arm is listed with it.")
