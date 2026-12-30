#!/usr/bin/env python3
"""fec_states547.py <dir of fecseries files>: per run (file name <cell>-r<round>-<build>-<epoch>.txt),
from the sender's 1 Hz `yipctl fec status --json`: when the bulk raw-loss estimate first reached 4%,
its peak, the share of samples after 10 s with proactive (forced) copies on, and repair and
retransmit symbols per source symbol after 10 s."""
import glob, json, os, sys
for f in sorted(glob.glob(os.path.join(sys.argv[1], '*.txt'))):
    ser = []
    for l in open(f):
        t, _, js = l.partition(' ')
        try: ser.append((float(t), json.loads(js)['adaptive']))
        except Exception: pass
    if not ser: continue
    t0 = ser[0][0]
    first4 = next((t - t0 for t, a in ser if a['bulk_raw_loss_pct'] >= 4), None)
    late = [a for t, a in ser if t - t0 >= 10]
    pro = sum(1 for a in late if a['bulk_proactive']) / max(1, len(late))
    s10 = next((a for t, a in ser if t - t0 >= 10), ser[0][1]); se = ser[-1][1]
    ds = se['source_symbols_tx'] - s10['source_symbols_tx']
    dr = se['repair_symbols_tx'] - s10['repair_symbols_tx']
    dx = se.get('retransmit_symbols_tx', 0) - s10.get('retransmit_symbols_tx', 0)
    print(f"{os.path.basename(f)[:-4]}\traw>=4% at {('%.0f s' % first4) if first4 is not None else 'never'}\tpeak {max(a['bulk_raw_loss_pct'] for t, a in ser):.2f}%"
          f"\tproactive after 10 s {pro:.0%}\trepair/src {dr / max(ds, 1):.2f}\tretx/src {dx / max(ds, 1):.2f}")
