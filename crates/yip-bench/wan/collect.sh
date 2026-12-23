#!/usr/bin/env bash
# Reduce a WAN run into:
#   - crates/yip-bench/RESULTS.md, between <!-- WAN-BENCHMARK-START/END -->
#   - results/history.csv (appended; host pair written as labels, never IPs)
#   - results/summary.csv (median, min, max and n over every committed run,
#     per host pair; see reduce_runs.py)
#   - results/readme-snippet.md, synced into README.md between
#     <!-- BENCHMARK-TABLE-START/END -->
# then regenerate the charts.
#
# Every number printed comes from the run's wan.csv or from summary.csv. A
# tunnel or metric the run did not measure prints as "not measured"; setup
# facts nobody supplied print as "not recorded". Nothing is filled in by hand.
#
# Usage: ./collect.sh [results/<ts>/wan.csv]
#   Without an argument, the newest results/<UTC timestamp>/wan.csv by name.
# Environment:
#   HOST_A_LABEL / HOST_B_LABEL  how the hosts are named in output (default
#                                "Host A" / "Host B"; IPs are never printed)
#   SETUP                        one-line description of the hosts (instance
#                                type, CPU, regions); "not recorded" if unset
#   KERNEL                       kernel release; read from host A over SSH
#                                unless SKIP_REMOTE=1
#   SKIP_REMOTE=1                do not SSH anywhere
#   SKIP_GRAPHS=1                do not regenerate the charts
#   OUT, README, SNIPPET, HISTORY, SUMMARY   override output paths (tests)
# Pure local text processing apart from the optional `uname -r` over SSH.
set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Labels given on the command line win over wan.env / wan.env.example.
_ENV_HOST_A_LABEL="${HOST_A_LABEL:-}"
_ENV_HOST_B_LABEL="${HOST_B_LABEL:-}"
ALLOW_EXAMPLE_ENV=1
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"

latest_csv() {
    # Run directories are named by UTC timestamp (YYYYmmddTHHMMSSZ), so the
    # newest is the last by name. Modification times mean nothing in a fresh
    # checkout, and other directories under results/ are not runs.
    find "$SUITE_DIR/results" -mindepth 2 -maxdepth 2 -name wan.csv -print 2>/dev/null \
        | grep -E '/results/[0-9]{8}T[0-9]{6}Z/wan\.csv$' | sort | tail -1
}

CSV="${1:-$(latest_csv)}"
[[ -n "$CSV" && -f "$CSV" ]] || die "no results CSV found (run run-wan-bench.sh first)"
OUT="${OUT:-$REPO_ROOT/crates/yip-bench/RESULTS.md}"
README="${README:-$REPO_ROOT/README.md}"
SNIPPET="${SNIPPET:-$SUITE_DIR/results/readme-snippet.md}"
HISTORY="${HISTORY:-$SUITE_DIR/results/history.csv}"
SUMMARY="${SUMMARY:-$SUITE_DIR/results/summary.csv}"
log "reducing $CSV -> $OUT"

KERNEL="${KERNEL:-}"
if [[ "${SKIP_REMOTE:-0}" != "1" && -z "$KERNEL" ]]; then
    KERNEL="$(ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=accept-new -i "$SSH_KEY" "$SSH_USER@$HOST_A" 'uname -r' 2>/dev/null || true)"
fi

HOST_A_LABEL="${_ENV_HOST_A_LABEL:-${HOST_A_LABEL:-Host A}}"
HOST_B_LABEL="${_ENV_HOST_B_LABEL:-${HOST_B_LABEL:-Host B}}"

# 1. Relabel the run's host pair (the raw CSV records IPs) and append it to
#    history.csv.
CSV="$CSV" HISTORY="$HISTORY" HA="$HOST_A_LABEL" HB="$HOST_B_LABEL" python3 <<'PY'
import csv, os
csvf, history_path = os.environ['CSV'], os.environ['HISTORY']
pair = f"{os.environ['HA']}->{os.environ['HB']}"
fields = ['ts', 'host_pair', 'commit', 'tunnel', 'profile', 'param', 'metric', 'value', 'conditions']
with open(csvf, newline='', encoding='utf-8') as f:
    rows = list(csv.DictReader(f))
for r in rows:
    r['host_pair'] = pair
with open(csvf, 'w', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=fields, lineterminator='\n')
    w.writeheader()
    w.writerows(rows)

key = lambda r: (r['ts'], r['commit'], r['tunnel'], r['profile'], r['param'], r['metric'])
seen = set()
exists = os.path.exists(history_path) and os.path.getsize(history_path) > 0
if exists:
    with open(history_path, newline='', encoding='utf-8') as f:
        seen = {key(r) for r in csv.DictReader(f)}
os.makedirs(os.path.dirname(history_path), exist_ok=True)
appended = 0
with open(history_path, 'a', newline='', encoding='utf-8') as f:
    w = csv.DictWriter(f, fieldnames=fields, lineterminator='\n')
    if not exists:
        w.writeheader()
    for r in rows:
        if key(r) not in seen:
            w.writerow({k: r[k] for k in fields})
            seen.add(key(r))
            appended += 1
print(f'appended {appended} rows to {history_path}')
PY

# 2. Median and range over every committed run, per host pair.
python3 "$SUITE_DIR/reduce_runs.py" "$SUMMARY" "$(dirname "$(dirname "$CSV")")"/2*/wan.csv

# 3. RESULTS.md block and README snippet.
CSV="$CSV" OUT="$OUT" SNIPPET="$SNIPPET" SUMMARY="$SUMMARY" KERNEL="$KERNEL" SETUP="${SETUP:-}" \
HA="$HOST_A_LABEL" HB="$HOST_B_LABEL" python3 <<'PY'
import csv, os

csvf, out, snip, summary = (os.environ[k] for k in ('CSV', 'OUT', 'SNIPPET', 'SUMMARY'))
kernel = os.environ.get('KERNEL') or 'not recorded'
setup = os.environ.get('SETUP') or 'not recorded'
ha, hb = os.environ['HA'], os.environ['HB']
pair = f'{ha}->{hb}'
NM = 'not measured'

with open(csvf, newline='', encoding='utf-8') as f:
    rows = list(csv.DictReader(f))
ts = rows[0]['ts'] if rows else 'not recorded'
commit = rows[0]['commit'] if rows else 'not recorded'
V = {(r['tunnel'], r['profile'], r['param']): r['value'] for r in rows}

with open(summary, newline='', encoding='utf-8') as f:
    S = {(r['tunnel'], r['profile'], r['param']): r for r in csv.DictReader(f) if r['host_pair'] == pair}
n_runs = max((int(r['n']) for r in S.values()), default=0)

label = {
    'baseline': 'baseline (no tunnel)', 'yip': 'yip', 'wireguard': 'WireGuard',
    'wireguard-go': 'WireGuard-Go', 'amneziawg': 'AmneziaWG', 'openvpn': 'OpenVPN',
    'n2n': 'n2n (v3)', 'zerotier': 'ZeroTier', 'tailscale': 'Tailscale',
    'netbird': 'NetBird', 'nebula': 'Nebula', 'openziti': 'OpenZiti',
}
order = list(label)
present = {k[0] for k in V}
tuns = [t for t in order if t in present] + sorted(present - set(order))
lab = lambda t: label.get(t, t)

def g(t, prof, param, unit=''):
    v = V.get((t, prof, param))
    return f'{v}{unit}' if v is not None else NM

def m(t, prof, param, unit=''):
    r = S.get((t, prof, param))
    if r is None:
        return NM
    return f"{r['median']}{unit} ({r['min']}-{r['max']}, n={r['n']})"

steps = sorted({k[2].replace('injected=', '').replace('pct', '')
                for k in V if k[1] == 'loss_effective'}, key=int)

L = []
L.append('> **Reproducible:** `crates/yip-bench/wan/`: `provision.sh`, then `run-wan-bench.sh` '
         'against any two root-SSH Linux hosts (see `wan.env.example`), then `collect.sh`.\n')
L.append('### Setup\n')
L.append(f'- **Hosts:** `{ha}` to `{hb}`. {setup}.')
L.append(f'- **Kernel (host A):** {kernel}')
L.append(f"- **Base RTT (no tunnel, idle ping):** {g('baseline', 'latency', 'idle', ' ms')}")
L.append(f'- **This run:** {ts}, commit `{commit}`. **Runs on this host pair so far:** {n_runs} (`results/summary.csv`).')
L.append('- **Loss injection:** `tc netem` loss on host A\'s outer egress, filtered to the tunnel\'s UDP port. '
         'No added delay or jitter.')
L.append('- **Raw data:** `results/<run>/wan.csv`; every run so far in `results/*/wan.csv`.\n')

L.append('### Clean path, this run (single run)\n')
L.append('| tunnel | TCP 1-stream | TCP 4-stream | UDP goodput (200M offered) | UDP loss | idle RTT | RTT under load | CPU on A |')
L.append('|---|--:|--:|--:|--:|--:|--:|--:|')
for t in tuns:
    L.append('| {} | {} | {} | {} | {} | {} | {} | {} |'.format(
        lab(t),
        g(t, 'tcp_throughput', 'streams=1', ' Mbit/s'),
        g(t, 'tcp_throughput', 'streams=4', ' Mbit/s'),
        g(t, 'udp_throughput', 'offered=200M', ' Mbit/s'),
        g(t, 'udp_loss', 'offered=200M', '%'),
        g(t, 'latency', 'idle', ' ms'),
        g(t, 'latency', 'loaded', ' ms'),
        g(t, 'cpu_used', 'tcp_saturate', '%')))

if steps:
    L.append('\n### Under injected loss, this run (single run)\n')
    L.append('Effective end-to-end loss (ping):\n')
    L.append('| injected loss | ' + ' | '.join(lab(t) for t in tuns) + ' |')
    L.append('|---|' + '|'.join('--:' for _ in tuns) + '|')
    for s in steps:
        L.append(f'| {s}% | ' + ' | '.join(g(t, 'loss_effective', f'injected={s}pct', '%') for t in tuns) + ' |')
    L.append('\nTCP goodput (Mbit/s):\n')
    L.append('| injected loss | ' + ' | '.join(lab(t) for t in tuns) + ' |')
    L.append('|---|' + '|'.join('--:' for _ in tuns) + '|')
    for s in steps:
        L.append(f'| {s}% | ' + ' | '.join(g(t, 'loss_goodput', f'injected={s}pct') for t in tuns) + ' |')

if any(k[1] == 'media_delivered' for k in V):
    L.append('\n### Real-time media, this run (MGEN)\n')
    L.append('| tunnel | delivered |')
    L.append('|---|--:|')
    for t in tuns:
        L.append(f"| {lab(t)} | {g(t, 'media_delivered', '8Mbit_3pctloss', '%')} |")

s_tuns = [t for t in order if any(k[0] == t for k in S)]
s_steps = sorted({k[2].replace('injected=', '').replace('pct', '')
                  for k in S if k[1] == 'loss_goodput'}, key=int)
if s_tuns:
    L.append(f'\n### Every run on this host pair: median (min-max, n)\n')
    L.append('The runs span several commits, so the range holds code changes as well as cloud variance.\n')
    L.append('| tunnel | TCP 1-stream (Mbit/s) | ' + ' | '.join(f'TCP goodput at {s}% loss (Mbit/s)' for s in s_steps) + ' |')
    L.append('|---|--:|' + '|'.join('--:' for _ in s_steps) + '|')
    for t in s_tuns:
        L.append(f"| {lab(t)} | {m(t, 'tcp_throughput', 'streams=1')} | "
                 + ' | '.join(m(t, 'loss_goodput', f'injected={s}pct') for s in s_steps) + ' |')

L.append('\n### Reproduce\n```sh\ncd crates/yip-bench/wan\ncp wan.env.example wan.env   # edit HOST_A/HOST_B/SSH_KEY\n'
         './provision.sh              # install tooling, ship yipd, bring up the tunnels\n'
         './run-wan-bench.sh          # run the matrix -> results/<ts>/wan.csv\n'
         './collect.sh                # regenerate this section, summary.csv and the README table\n'
         './teardown.sh               # remove tunnels + netem\n```')

wan_block = '\n'.join(L)
start_tag, end_tag = '<!-- WAN-BENCHMARK-START -->', '<!-- WAN-BENCHMARK-END -->'
existing = open(out, encoding='utf-8').read() if os.path.exists(out) else '# yip-bench Results\n'
s_idx, e_idx = existing.find(start_tag), existing.find(end_tag)
if s_idx != -1 and e_idx != -1 and s_idx < e_idx:
    new = existing[:s_idx + len(start_tag)] + '\n' + wan_block + '\n' + existing[e_idx:]
else:
    new = existing + f'\n\n## Real-world WAN benchmarks\n\n{start_tag}\n{wan_block}\n{end_tag}\n'
open(out, 'w', encoding='utf-8').write(new)

# README snippet: median and range per tunnel, from summary.csv only.
sn = ['<!-- generated by crates/yip-bench/wan/collect.sh from results/summary.csv -->',
      f'*`{ha}` to `{hb}`. Median (min-max) of {n_runs} runs, the latest at commit `{commit}`. '
      'TCP is one iperf3 stream; loss is `tc netem` on the outer path.*\n',
      '| tunnel | TCP clean (Mbit/s) | ' + ' | '.join(f'TCP at {s}% loss (Mbit/s)' for s in s_steps)
      + ' | Effective loss at ' + (f'{s_steps[-1]}%' if s_steps else 'max') + ' injected |',
      '| :--- | --: | ' + ' | '.join('--:' for _ in s_steps) + ' | --: |']
def mm(t, prof, param, unit=''):
    r = S.get((t, prof, param))
    return NM if r is None else f"{r['median']}{unit} ({r['min']}-{r['max']})"
for t in s_tuns:
    eff = mm(t, 'loss_effective', f'injected={s_steps[-1]}pct', '%') if s_steps else NM
    sn.append(f"| `{t}` | {mm(t, 'tcp_throughput', 'streams=1')} | "
              + ' | '.join(mm(t, 'loss_goodput', f'injected={s}pct') for s in s_steps) + f' | {eff} |')
open(snip, 'w', encoding='utf-8').write('\n'.join(sn) + '\n')
print('wrote', out, 'and', snip)
PY

# 4. Charts, drawn from history.csv.
if [[ "${SKIP_GRAPHS:-0}" != "1" && -f "$REPO_ROOT/crates/yip-bench/generate-graphs.py" ]]; then
    log "regenerating benchmark graphs..."
    python3 "$REPO_ROOT/crates/yip-bench/generate-graphs.py"
fi

# 5. Sync the snippet into README.md between the markers, if they exist.
if [[ -f "$README" && -f "$SNIPPET" ]] && grep -q "<!-- BENCHMARK-TABLE-START -->" "$README" && grep -q "<!-- BENCHMARK-TABLE-END -->" "$README"; then
    log "syncing snippet into README.md markers..."
    README="$README" SNIPPET="$SNIPPET" python3 - <<'PY'
import os
readme_path, snippet_path = os.environ['README'], os.environ['SNIPPET']
readme = open(readme_path, encoding='utf-8').read()
snippet = open(snippet_path, encoding='utf-8').read().strip()
start_marker, end_marker = "<!-- BENCHMARK-TABLE-START -->", "<!-- BENCHMARK-TABLE-END -->"
s, e = readme.find(start_marker), readme.find(end_marker)
if s != -1 and e != -1 and s < e:
    readme = readme[:s + len(start_marker)] + "\n\n" + snippet + "\n\n" + readme[e:]
    open(readme_path, 'w', encoding='utf-8').write(readme)
PY
fi

log "done: $OUT"
