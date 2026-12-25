#!/usr/bin/env bash
# Reduce the newest results/<ts>/ run into:
#   - crates/yip-bench/RESULTS.md, between <!-- WAN-BENCHMARK-START/END -->
#   - README.md, between <!-- BENCHMARK-TABLE-START/END -->
#   - results/history.csv (appended, host pair written as labels, not IPs)
# then regenerate the charts. Everything printed comes from the run's wan.csv
# and facts.txt; a tunnel that was not measured shows as "not measured".
# Pure local text processing.
#
# Usage: ./collect.sh [results/<ts>]
set -euo pipefail
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SUITE_DIR/../../.." && pwd)"
RUN_DIR="${1:-$(ls -1dt "$SUITE_DIR"/results/*/ 2>/dev/null | head -1)}"
RUN_DIR="${RUN_DIR%/}"
[[ -f "$RUN_DIR/wan.csv" ]] || { echo "no results/<ts>/wan.csv found (run run-wan-bench.sh first)" >&2; exit 1; }

HOST_A_LABEL="${HOST_A_LABEL:-}" HOST_B_LABEL="${HOST_B_LABEL:-}"
[[ -f "$SUITE_DIR/wan.env" ]] && eval "$(grep -E '^HOST_[AB]_LABEL=' "$SUITE_DIR/wan.env")"

# Publish only a complete run: every tunnel in contenders.sh measured, with its
# clean TCP, UDP and loss-sweep numbers. A tunnel that failed is named so it
# can be re-run (ONLY="..."); ALLOW_PARTIAL=1 publishes anyway, marked as such.
TUNNEL_LIST="$(bash -c '. "$1/contenders.sh" >/dev/null 2>&1; echo "${TUNNELS[*]}"' _ "$SUITE_DIR")"
RUN_DIR="$RUN_DIR" TUNNEL_LIST="$TUNNEL_LIST" python3 - <<'PY' || [[ "${ALLOW_PARTIAL:-0}" == 1 ]]
import csv, os, re, sys
run_dir = os.environ["RUN_DIR"]
rows = list(csv.DictReader(open(os.path.join(run_dir, "wan.csv"))))
have = {}
for r in rows:
    have.setdefault(r["tunnel"], {})[(r["profile"], r["param"])] = r["value"]
# The clean numbers, and each loss sweep's own 0% step (which proves the sweep
# ran) for every sweep the run made (facts: "loss ... dirs=ab,both"; "ab" is
# loss_*, "both" sloss_*). A step that was voided or that no TCP run survived
# is a result, published as such.
dirs = None
facts_path = os.path.join(run_dir, "facts.txt")
for line in (open(facts_path) if os.path.exists(facts_path) else []):
    if line.startswith("loss "):
        m = re.search(r"\bdirs=(\S+)", line)
        if m:
            dirs = m.group(1).split(",")
prefixes = [{"ab": "loss", "both": "sloss"}[d] for d in dirs if d in ("ab", "both")] if dirs else None
need = [("tcp_throughput", "streams=1"), ("tcp_throughput", "streams=4")]
gaps = []
for t in os.environ["TUNNEL_LIST"].split():
    got = have.get(t)
    if not got:
        gaps.append(f"{t}: not measured")
        continue
    bad = [f"{p} {q}" for p, q in need if got.get((p, q), "NA") in ("NA", "")]
    swept = lambda lp: any(got.get((f"{lp}_{k}", "injected=0pct"), "NA") not in ("NA", "") for k in ("goodput", "void", "failed"))
    if prefixes is None:
        if not (swept("loss") or swept("sloss")):
            bad.append("loss sweep (0% step)")
    else:
        bad += [f"{lp} sweep (0% step)" for lp in prefixes if not swept(lp)]
    if bad:
        gaps.append(f"{t}: no " + ", ".join(bad))
# A relayed path measures the relay, not the tunnel, and its loss sweep is
# left out of the charts: re-run it until it connects directly.
for line in open(os.path.join(run_dir, "facts.txt")):
    t, _, rest = line.partition(" ")
    m = re.search(r"path=(\S+)", rest)
    if t in os.environ["TUNNEL_LIST"].split() and m and re.search(r"relay|derp", m.group(1), re.I):
        gaps.append(f"{t}: relayed path ({m.group(1)})")
if gaps:
    print("incomplete run, not published:\n  " + "\n  ".join(gaps), file=sys.stderr)
    print("re-run those with ONLY=\"...\" or set ALLOW_PARTIAL=1", file=sys.stderr)
    sys.exit(1)
PY

RUN_DIR="$RUN_DIR" REPO_ROOT="$REPO_ROOT" HISTORY="$SUITE_DIR/results/history.csv" \
HA="${HOST_A_LABEL:-host A}" HB="${HOST_B_LABEL:-host B}" python3 <<'PY'
import csv, os, re

run_dir = os.environ["RUN_DIR"]
root = os.environ["REPO_ROOT"]
ha, hb = os.environ["HA"], os.environ["HB"]
rows = list(csv.DictReader(open(os.path.join(run_dir, "wan.csv"))))
if not rows:
    raise SystemExit("wan.csv is empty")
commit = rows[0]["commit"]
date = min(r["ts"] for r in rows)

# facts.txt: "<subject> key=value key=\"quoted value\" ..."
facts = {}
fp = os.path.join(run_dir, "facts.txt")
if os.path.exists(fp):
    for line in open(fp):
        parts = line.strip().split(" ", 1)
        if len(parts) != 2:
            continue
        d = facts.setdefault(parts[0], {})
        # a value runs until the next " key=" (versions often contain spaces);
        # double quotes around a value are dropped
        for m in re.finditer(r'([A-Za-z_][\w-]*)=("[^"]*"|.*?)(?=\s+[A-Za-z_][\w-]*=|$)', parts[1]):
            d[m.group(1)] = m.group(2).strip().strip('"')

V = {(r["tunnel"], r["profile"], r["param"]): r["value"] for r in rows}
# netem drops only packets sent straight to host B. A tunnel that ended up
# relayed (DERP, ZeroTier/NetBird relay) never saw the injected loss, so its
# loss rows are dropped rather than shown as loss-immune.
# A relayed path (Tailscale DERP, NetBird "Relayed", ZeroTier RELAY) measures
# the relay, not the tunnel: its loss sweeps are left out. NetBird says "P2P"
# for a direct path.
relayed = {t for t, f in facts.items() if re.search(r"relay|derp", f.get("path", ""), re.I)}
V = {k: v for k, v in V.items() if not (k[0] in relayed and k[1].startswith(("loss_", "burst_", "sloss_", "sburst_")))}
order = ["baseline", "yip", "yip-sharded", "yip-obf", "yip-quic", "yip-uring", "yip-xdp", "wireguard", "wireguard-go", "amneziawg", "tailscale",
         "netbird", "nebula", "zerotier", "n2n", "openziti", "netmaker", "openvpn"]
label = {"baseline": "no tunnel (baseline)", "yip": "yip", "yip-sharded": "yip (4 shards)",
         "yip-obf": "yip (obfuscated)", "yip-quic": "yip (QUIC transport)",
         "yip-uring": "yip (io_uring)", "yip-xdp": "yip (AF_XDP, generic)",
         "wireguard": "WireGuard (kernel)", "wireguard-go": "wireguard-go", "amneziawg": "AmneziaWG",
         "tailscale": "Tailscale", "netbird": "NetBird", "nebula": "Nebula", "zerotier": "ZeroTier",
         "n2n": "n2n", "openziti": "OpenZiti", "netmaker": "Netmaker", "openvpn": "OpenVPN"}
attempted = [t for t in order if t in facts or any(k[0] == t for k in V)]
measured = [t for t in attempted if any(k[0] == t for k in V)]

def g(t, prof, param, unit=""):
    v = V.get((t, prof, param))
    return "—" if v in (None, "", "NA") else f"{v}{unit}"

def gr(t, prof, param, unit=""):
    """Median with the min-max range of the repeated runs, when recorded."""
    m = g(t, prof, param, unit)
    lo, hi = V.get((t, prof + "_min", param)), V.get((t, prof + "_max", param))
    if m == "—" or lo in (None, "", "NA") or hi in (None, "", "NA") or lo == hi:
        return m
    return f"{m} ({lo}–{hi})"

REPEATS = facts.get("run", {}).get("repeats", "")

def runs_note(t, prof_runs, param):
    """ (n/REPEATS runs)" when fewer TCP runs than asked for completed."""
    n = V.get((t, prof_runs, param))
    return f" ({n}/{REPEATS} runs)" if n not in (None, "", "NA") and REPEATS and n != REPEATS else ""

def tcp_clean(t, param):
    if V.get((t, "tcp_throughput_failed", param)):
        return "failed"
    m = gr(t, "tcp_throughput", param, " Mbit/s")
    return m + (runs_note(t, "tcp_throughput_runs", param) if m != "—" else "")

def cell(t, lp, metric, param, unit=""):
    """One loss-table cell: "void: <why>" for a voided step, "failed" where no
    TCP run of the step completed, else the value (with its range and, if
    fewer TCP runs completed than asked for, how many)."""
    why = V.get((t, f"{lp}_void", param))
    if why not in (None, ""):
        return f"void: {why}"
    if metric in ("goodput", "wire_cost") and V.get((t, f"{lp}_failed", param)):
        return "failed"
    m = gr(t, f"{lp}_{metric}", param, unit)
    if m != "—" and metric in ("goodput", "wire_cost"):
        m += runs_note(t, f"{lp}_runs", param)
    return m

udp_param = next((k[2] for k in V if k[1] == "udp_throughput"), "offered=?")
host_a, host_b = facts.get("host_a", {}), facts.get("host_b", {})
L = ["<!-- generated by crates/yip-bench/wan/collect.sh from " + os.path.relpath(run_dir, root) + " -->", ""]
INCOMPLETE = os.environ.get("INCOMPLETE", "0") == "1"
if INCOMPLETE:
    L.append("**INCOMPLETE RUN: the benchmark step did not finish (time limit or cancelled). These tables "
             "are for inspection only and are not published.**\n")
# Rows that repeat per try or direction (the metric column tells them apart).
M = {(r["tunnel"], r["profile"], r["param"], r["metric"]): r["value"] for r in rows}

def drops_cell(t, lp, param):
    """Drops outside netem for a step: receiver + sender (sender skbs counted
    as 64 packets each), the sender's raw skb count, and whether it ran twice."""
    def one(k):
        d, sk = M.get((t, f"{lp}_outside_drops", param, f"packets_try{k}")), M.get((t, f"{lp}_sender_drop_skbs", param, f"skbs_try{k}"))
        return None if d is None else f"{d}" + (f" ({sk} skbs)" if sk not in (None, "0") else "")
    a, b = one(1), one(2)
    if a is None:
        return "—"
    return f"{b}, retried (try 1: {a})" if b is not None else a

def checks(lp, params, show):
    """Path loss before the sweep and drops outside netem per step."""
    if not any(k[1] == f"{lp}_outside_drops" for k in M):
        return
    L.append("\nChecks: drops outside netem per step, on the receiver and the sender together (a sender's "
             "qdisc or NIC drop is counted as 64 packets, the most a GSO send holds; the raw skb count in brackets). "
             "A step above 10% of its stated loss (at least 0.01% of its packets) is void, after one retry; "
             "\"retried\" marks a step that ran twice.\n")
    L.append("| step | " + " | ".join(label.get(t, t) for t in measured) + " |")
    L.append("|---|" + "|".join("--:" for _ in measured) + "|")
    for p in params:
        L.append(f"| {show(p)} | " + " | ".join(drops_cell(t, lp, p) for t in measured) + " |")
    pl = {}
    for (t, prof, param, metric), v in M.items():
        if prof == f"{lp}_path_loss":
            pl.setdefault(t, []).append(f"{param.replace('dir=', '').replace(';try=', ' try ')}: {v}%")
    if pl:
        L.append("\nPath loss before the sweep (20,000-packet probe at 0%; above 0.05% twice voids the sweep): "
                 + "; ".join(f"{label.get(t, t)} {', '.join(sorted(v))}" for t, v in sorted(pl.items())) + ".")
L.append(f"**Run:** {date} · yip `{commit}` · {ha} ↔ {hb}, {facts.get('path', {}).get('rtt_ms', '?')} ms RTT\n")
L.append("| | host A | host B |")
L.append("|---|---|---|")
for k, name in (("instance", "instance"), ("cpu", "CPU"), ("vcpus", "vCPUs"), ("os", "OS"), ("kernel", "kernel"),
                ("cc", "TCP congestion control"), ("qdisc", "default qdisc"), ("iperf3", "iperf3")):
    L.append(f"| {name} | {host_a.get(k, '?')} | {host_b.get(k, '?')} |")
L.append(f"\nHost tuning, identical on both hosts and for every tunnel: `{facts.get('host', {}).get('sysctl', '?')}`.")
run = facts.get("run", {})
L.append(f"Each tunnel runs alone (the previous one is stopped first). TCP runs last {run.get('dur_s', '?')} s; "
         f"UDP offers {run.get('udp_rate', '?')} for {run.get('udp_dur_s', '?')} s; each loss step sends "
         f"{run.get('ping_count', '?')} pings. Loss is injected with netem on the receiver's ingress (an ifb), "
         f"with GRO, LRO and the other receive offloads OFF on the receiving host for every loss column, the "
         f"0% row included (that row shows what the set-up costs against the clean path, which runs with the "
         f"hosts' defaults), so every packet is drawn on its own. Each step is checked against its stated rate "
         f"and voided (\"void: <why>\") if netem saw joined packets, anything dropped outside netem on either "
         f"host, or too few packets; \"failed\" means no TCP run of the step completed (netem-raw.tsv has the "
         f"counters). The headline is loss in both directions; A\u2192B-only tables are for comparison with "
         f"older runs, which put netem on host A's egress, where GSO/TSO sends were dropped whole: not "
         f"comparable.\n")

L.append("### Tunnels\n")
L.append("| tunnel | status | version | MTU | path / notes |")
L.append("|---|---|---|--:|---|")
for t in attempted:
    f = facts.get(t, {})
    notes = ", ".join(f"{k}={v}" for k, v in f.items() if k not in ("status", "version", "mtu", "overlay_b"))
    L.append(f"| {label.get(t, t)} | {f.get('status', 'measured' if t in measured else 'not measured')} | "
             f"{f.get('version', '—')} | {f.get('mtu', '—')} | {notes or '—'} |")

L.append("\n### Clean path\n")
L.append("| tunnel | TCP 1 stream | TCP 4 streams | UDP delivered | UDP loss | RTT idle | RTT loaded | sender CPU avg / busiest core | receiver CPU avg / busiest core |")
L.append("|---|--:|--:|--:|--:|--:|--:|--:|--:|")
for t in measured:
    L.append("| {} | {} | {} | {} | {} | {} | {} | {} / {} | {} / {} |".format(
        label.get(t, t),
        tcp_clean(t, "streams=1"), tcp_clean(t, "streams=4"),
        g(t, "udp_throughput", udp_param, " Mbit/s"), g(t, "udp_loss", udp_param, "%"),
        g(t, "latency", "idle", " ms"), g(t, "latency", "loaded", " ms"),
        g(t, "cpu_used", "sender_all_cores", "%"), g(t, "cpu_used", "sender_busiest_core", "%"),
        g(t, "cpu_used", "receiver_all_cores", "%"), g(t, "cpu_used", "receiver_busiest_core", "%")))

def loss_table(title, lp, metric, unit, params, show):
    L.append(f"\n{title}\n")
    L.append("| injected (receive offloads off) | " + " | ".join(label.get(t, t) for t in measured) + " |")
    L.append("|---|" + "|".join("--:" for _ in measured) + "|")
    for p in params:
        L.append(f"| {show(p)} | " + " | ".join(cell(t, lp, metric, p, unit) for t in measured) + " |")
rnd_show = lambda p: p[len("injected="):-3] + "%"
# (random-loss prefix, burst prefix, which directions)
for lp, bp, where in (("sloss", "sburst", "in both directions (the data, and the ACKs and feedback back)"),
                      ("loss", "burst", "from A to B only (the data; B's ACKs and feedback get through untouched)")):
    steps = sorted({int(k[2][len("injected="):-3]) for k in V
                    if k[1] in (f"{lp}_goodput", f"{lp}_void", f"{lp}_failed") and k[2].startswith("injected=")})
    bursts = sorted({k[2] for k in V if k[1] in (f"{bp}_goodput", f"{bp}_void", f"{bp}_failed")},
                    key=lambda p: float(p.split(";")[0][len("avg="):-3]))
    rnd_p = [f"injected={s}pct" for s in steps]
    if steps:
        L.append(f"\n### Under random loss, {where.split(' (')[0]}\n")
        L.append(f"netem drops each packet independently (`loss N%`) {where}. This is "
                 "the easiest loss for FEC to repair; see the burst-loss tables below. The 0% step has the loss "
                 "set-up in place (receive offloads off, the ifb) with nothing dropped: its cost against the clean path.")
        loss_table("TCP goodput, 1 stream (Mbit/s; median of the repeated runs, range in brackets):", lp, "goodput", "", rnd_p, rnd_show)
        loss_table("Bytes sent on the wire per byte delivered (FEC parity, retransmissions, headers):",
                   lp, "wire_cost", "", rnd_p, rnd_show)
        loss_table("Loss seen inside the tunnel (ping):", lp, "effective", "%", rnd_p, rnd_show)
        loss_table("RTT p99 inside the tunnel (ms, replies only):", lp, "rtt_p99", "", rnd_p, rnd_show)
        checks(lp, rnd_p, rnd_show)
    if bursts:
        blen = bursts[0].split("burst=")[-1]
        burst_show = lambda p, blen=blen: p.split(";")[0][len("avg="):-3] + f"% avg, bursts of {blen}"
        L.append(f"\n### Under burst loss, {where.split(' (')[0]}\n")
        L.append(f"netem's Gilbert-Elliott model (`loss gemodel`): packets are lost in runs, "
                 f"{blen} packets long on average (the measured mean is in netem-calibration.tsv), at the average "
                 f"rate shown, {where} — closer to Wi-Fi, cellular and congested links than independent drops.")
        loss_table("TCP goodput, 1 stream (Mbit/s):", bp, "goodput", "", bursts, burst_show)
        loss_table("Bytes sent on the wire per byte delivered:", bp, "wire_cost", "", bursts, burst_show)
        loss_table("Loss seen inside the tunnel (ping):", bp, "effective", "%", bursts, burst_show)
        checks(bp, bursts, burst_show)
# The headline: both directions when the run has that sweep, else A->B only.
HL, HB, HDIR = ("sloss", "sburst", "both directions") if any(k[1].startswith("sloss_") for k in V) else ("loss", "burst", "A\u2192B")
bursts = sorted({k[2] for k in V if k[1] in (f"{HB}_goodput", f"{HB}_void", f"{HB}_failed")},
                key=lambda p: float(p.split(";")[0][len("avg="):-3]))
L.append("\n— = not measured. OpenZiti does not carry ICMP, so its ping rows are empty"
         + (f"; {', '.join(label.get(t, t) for t in sorted(relayed))} ran over a relay, which the injected loss does not touch, so their loss rows are left out." if relayed else "."))
L.append("\nReproduce: `crates/yip-bench/wan/aws-up.sh && ./provision.sh && ./run-wan-bench.sh && ./collect.sh && ./aws-down.sh`.")
body = "\n".join(L)

def splice(path, start, end, text):
    s = open(path, encoding="utf-8").read()
    i, j = s.find(start), s.find(end)
    if i == -1 or j == -1 or j < i:
        print(f"markers {start} / {end} not found in {path}; skipped")
        return
    open(path, "w", encoding="utf-8").write(s[:i + len(start)] + "\n" + text + "\n" + s[j:])
    print("updated", path)

splice(os.path.join(root, "crates/yip-bench/RESULTS.md"), "<!-- WAN-BENCHMARK-START -->", "<!-- WAN-BENCHMARK-END -->", body)

# README: the headline table only.
R = [f"<!-- generated by crates/yip-bench/wan/collect.sh; full results in crates/yip-bench/RESULTS.md -->",
     *(["**INCOMPLETE RUN: not published.**\n"] if INCOMPLETE else []),
     f"*{ha} ↔ {hb}, {facts.get('path', {}).get('rtt_ms', '?')} ms RTT, measured {date[:10]} at yip `{commit}`.*\n",
     f"| tunnel | TCP 1 stream | TCP 4 streams | TCP @1% random loss ({HDIR}) | TCP @5% random loss ({HDIR}) | TCP @5% burst loss ({HDIR}) | wire bytes per delivered byte @5% random ({HDIR}) |",
     "|---|--:|--:|--:|--:|--:|--:|"]
b5 = next((p for p in bursts if p.startswith("avg=5pct")), None)
for t in measured:
    if t == "baseline":
        continue
    R.append("| {} | {} | {} | {} | {} | {} | {} |".format(
        label.get(t, t), tcp_clean(t, "streams=1"), tcp_clean(t, "streams=4"),
        cell(t, HL, "goodput", "injected=1pct"), cell(t, HL, "goodput", "injected=5pct"),
        cell(t, HB, "goodput", b5) if b5 else "—", cell(t, HL, "wire_cost", "injected=5pct")))
R.append(f"\nMbit/s unless marked; each TCP figure is the median of {facts.get('run', {}).get('repeats', '1')} runs (ranges in RESULTS.md). — = not measured; \"void\" = the step failed a check of the injected loss; \"failed\" = no TCP run completed. "
         + ("Loss is injected in both directions on each receiver's ingress, with receive offloads (GRO, LRO) off. " if HL == "sloss" else "Loss is injected from A to B only. ") +
         "*Random loss* drops packets independently, "
         "the easiest case for FEC; *burst loss* drops them in runs (Gilbert-Elliott, "
         + (f"mean run {b5.split('burst=')[-1]} packets" if b5 else "see RESULTS.md") +
         "), closer to Wi-Fi, cellular and congested links. FEC's repair data costs bandwidth: "
         "the last column is the bytes sent per byte delivered. Full tables: "
         "[RESULTS.md](crates/yip-bench/RESULTS.md).")
splice(os.path.join(root, "README.md"), "<!-- BENCHMARK-TABLE-START -->", "<!-- BENCHMARK-TABLE-END -->", "\n".join(R))

# history.csv: append this run with host labels instead of IPs.
hist = os.environ["HISTORY"]
if INCOMPLETE:
    print("incomplete run: history.csv not appended")
    raise SystemExit(0)
fields = ["ts", "host_pair", "commit", "tunnel", "profile", "param", "metric", "value", "conditions"]
new = not os.path.exists(hist) or os.path.getsize(hist) == 0
with open(hist, "a", newline="") as hf:
    w = csv.DictWriter(hf, fieldnames=fields, lineterminator="\n")
    if new:
        w.writeheader()
    for r in rows:
        w.writerow({**{k: r[k] for k in fields}, "host_pair": f"{ha}->{hb}"})
print(f"appended {len(rows)} rows to {hist}")
PY

python3 "$REPO_ROOT/crates/yip-bench/generate-graphs.py"
