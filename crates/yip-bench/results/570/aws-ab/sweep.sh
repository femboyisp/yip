#!/usr/bin/env bash
# #522 sweep: netns pair, 62 ms RTT, loss on A's egress, one CUBIC stream A->B.
# sweep.sh <yipd> <label> <outfile>; env STEPS ("c r1 r5 b5 ..."), TCP_SECS=10,
# BIGBUF=0/1, TRANSPORT (e.g. quic), TBF (tbf args), UDP=1 RATE=20M FEC_SET.
# #579/#602 additions: DELAY (one-way ms, default 31 = 62 ms RTT), EXTRA_CONF
# (config lines for both daemons, "\n"-separated, e.g. "fec_redundancy=12"),
# FEC_SET_AT (seconds into each TCP step at which FEC_SET is applied, instead
# of before the steps: a change during traffic), step sN: SHORT_N (200)
# sequential TCP connections of SHORT_KB (64) KiB A->B under N% random loss,
# each with a 10 s deadline.
# Row: label step goodput wire_cost repair/src retx/src lost
# Short-step row: label step p50_ms p95_ms failures wire_cost repair/src retx/src
set -euo pipefail
YIPD="$(readlink -f "$1")"; LABEL="$2"; OUT="$(readlink -f "$3")"
STEPS="${STEPS:-c}"; TCP_SECS="${TCP_SECS:-10}"; BIGBUF="${BIGBUF:-0}"
NS_A=f9A; NS_B=f9B; VA=f9vA; VB=f9vB; A_IP=10.77.0.1; B_IP=10.77.0.2; TA=10.78.0.1; TB=10.78.0.2
T="$(mktemp -d /tmp/f9602.XXXXXX)"; PID_A=""; PID_B=""
cleanup() { [ -n "$PID_A" ] && kill "$PID_A" 2>/dev/null || true; [ -n "$PID_B" ] && kill "$PID_B" 2>/dev/null || true; sleep 0.3
  for ns in $NS_A $NS_B; do ip netns pids $ns 2>/dev/null | xargs -r kill -9 2>/dev/null || true; ip netns del $ns 2>/dev/null || true; done; [ -n "${KEEP_LOGS:-}" ] && cp $T/a.log "$KEEP_LOGS.a.log" && cp $T/b.log "$KEEP_LOGS.b.log"; rm -r "$T"; }
trap cleanup EXIT
for ns in $NS_A $NS_B; do ip netns del $ns 2>/dev/null || true; done
KA="$("$YIPD" --genkey)"; KB="$("$YIPD" --genkey)"; f() { echo "$1" | grep "^$2=" | cut -d= -f2; }
for side in a b; do
  if [ $side = a ]; then K="$KA"; P="$KB"; L=$A_IP; E=$B_IP; I=false; else K="$KB"; P="$KA"; L=$B_IP; E=$A_IP; I=true; fi
  printf 'local_pq_seed=%s\nlocal_private=%s\nlocal_public=%s\npeer_public=%s\npq_public_key=%s\nlisten=%s:443\npeer_endpoint=%s:443\ndevice=yip0\ncontrol_socket=%s/%s.sock\n' \
    "$(f "$K" local_pq_seed)" "$(f "$K" private)" "$(f "$K" public)" "$(f "$P" public)" "$(f "$P" pq_public)" $L $E $T $side > $T/$side.conf
  [ -n "${TRANSPORT:-}" ] && echo "transport=$TRANSPORT" >> $T/$side.conf
  [ -n "${SHARDS:-}" ] && echo "shards=$SHARDS" >> $T/$side.conf
  [ -n "${EXTRA_CONF:-}" ] && printf '%b\n' "$EXTRA_CONF" >> $T/$side.conf
done
ip netns add $NS_A; ip netns add $NS_B; ip link add $VA type veth peer name $VB
ip link set $VA netns $NS_A; ip link set $VB netns $NS_B
ip -n $NS_A addr add $A_IP/24 dev $VA; ip -n $NS_A link set $VA up; ip -n $NS_A link set lo up
ip -n $NS_B addr add $B_IP/24 dev $VB; ip -n $NS_B link set $VB up; ip -n $NS_B link set lo up
for ns in $NS_A $NS_B; do ip netns exec $ns sysctl -qw net.ipv4.tcp_no_metrics_save=1
  [ "$BIGBUF" = 1 ] && ip netns exec $ns sysctl -qw net.ipv4.tcp_rmem="4096 131072 268435456" net.ipv4.tcp_wmem="4096 16384 268435456"; done
ip netns exec $NS_A "$YIPD" $T/a.conf >$T/a.log 2>&1 & PID_A=$!
ip netns exec $NS_B "$YIPD" $T/b.conf >$T/b.log 2>&1 & PID_B=$!
for _ in $(seq 80); do ip -n $NS_A link show yip0 >/dev/null 2>&1 && ip -n $NS_B link show yip0 >/dev/null 2>&1 && break; sleep 0.25; done
ip -n $NS_A addr add $TA/24 dev yip0; ip -n $NS_B addr add $TB/24 dev yip0; ip -n $NS_A link set yip0 up; ip -n $NS_B link set yip0 up
for _ in $(seq 60); do ip netns exec $NS_B ping -c1 -W1 $TA >/dev/null 2>&1 && break; sleep 0.5; done
ln -sf "$YIPD" $T/yipctl
fec_set_both() { for side in a b; do ns=$NS_A; [ $side = b ] && ns=$NS_B
  ip netns exec $ns $T/yipctl fec set $FEC_SET --control $T/$side.sock >/dev/null || { echo "fec set failed on $side" >&2; return 1; }; done; }
if [ -n "${FEC_SET:-}" ] && [ -z "${FEC_SET_AT:-}" ]; then for side in a b; do ns=$NS_A; [ $side = b ] && ns=$NS_B
  ip netns exec $ns $T/yipctl fec set $FEC_SET --control $T/$side.sock >/dev/null || { echo "fec set failed on $side" >&2; exit 1; }; done; fi
fec_json() { ip netns exec $NS_A $T/yipctl fec status --json --control $T/a.sock 2>/dev/null || echo '{}'; }
ip netns exec $NS_A nft add table inet ybwire
ip netns exec $NS_A nft add chain inet ybwire out '{ type filter hook output priority 0; }'
ip netns exec $NS_A nft add rule inet ybwire out ip daddr $B_IP counter
wire_bytes() { ip netns exec $NS_A nft list chain inet ybwire out | awk '/counter/{for(i=1;i<NF;i++) if($i=="bytes") print $(i+1)}'; }
ip netns exec $NS_B iperf3 -s -D -p 5201 >/dev/null 2>&1
ip netns exec $NS_B python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 5300)); s.listen(64)
while True:
    c, _ = s.accept(); c.settimeout(15)
    try:
        while c.recv(65536): pass
        c.sendall(b"k")
    except OSError: pass
    c.close()
' >/dev/null 2>&1 &
DELAY="${DELAY:-31}"; sleep 0.5
for step in $STEPS; do
  case "$step" in c) spec="";; r*) spec="loss ${step#r}%";;
    s*) spec="loss ${step#s}%";;
    b*) spec="loss $(awk -v L="${step#b}" 'BEGIN{l=L/100; r=0.25; printf "gemodel %.4f%% %.4f%%", 100*l*r/(1-l), 100*r}')";; esac
  ip netns exec $NS_A tc qdisc del dev $VA root 2>/dev/null || true
  # shellcheck disable=SC2086
  ip netns exec $NS_A tc qdisc add dev $VA root handle 1: netem delay ${DELAY}ms $spec limit 100000 ${SEED:+seed $SEED}
  [ -n "${TBF:-}" ] && ip netns exec $NS_A tc qdisc add dev $VA parent 1:1 handle 10: tbf $TBF
  ip netns exec $NS_B tc qdisc replace dev $VB root netem delay ${DELAY}ms limit 100000
  ip netns exec $NS_A ip tcp_metrics flush 2>/dev/null || true
  f0="$(fec_json)"; w0="$(wire_bytes)"
  if [ "${step#s}" != "$step" ]; then
    sh_out="$(ip netns exec $NS_A python3 -I -c '
import socket, sys, time
n, kb, host = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
data = b"x" * (kb * 1024); ts = []; fail = 0
for _ in range(n):
    t0 = time.monotonic()
    try:
        c = socket.create_connection((host, 5300), timeout=10); c.settimeout(10)
        c.sendall(data); c.shutdown(socket.SHUT_WR)
        if c.recv(1) != b"k": raise OSError("no ack")
        c.close(); ts.append((time.monotonic() - t0) * 1000)
    except OSError:
        fail += 1
ts.sort()
q = lambda f: f"{ts[min(len(ts) - 1, int(f * len(ts)))]:.0f}" if ts else "nan"
print(q(0.5), q(0.95), fail)
' "${SHORT_N:-200}" "${SHORT_KB:-64}" $TB)"
    w1="$(wire_bytes)"; f1="$(fec_json)"
    python3 - "$LABEL" "$step" "$sh_out" "$w0" "$w1" "$f0" "$f1" "${SHORT_N:-200}" "${SHORT_KB:-64}" >> "$OUT" <<'PY'
import json, sys
label, step, out, w0, w1, f0, f1, n, kb = sys.argv[1:]
p50, p95, fail = (out.split() + ["nan", "nan", "nan"])[:3]
sent = (int(n) - (int(fail) if fail.isdigit() else int(n))) * int(kb) * 1024
cost = (int(w1) - int(w0)) / sent if sent else float("nan")
def ad(t):
    try: return json.loads(t).get("adaptive") or {}
    except Exception: return {}
a0, a1 = ad(f0), ad(f1)
src = a1.get("source_symbols_tx", 0) - a0.get("source_symbols_tx", 0)
rep = a1.get("repair_symbols_tx", 0) - a0.get("repair_symbols_tx", 0)
rtx = a1.get("retransmit_symbols_tx", 0) - a0.get("retransmit_symbols_tx", 0)
r = lambda x: f"{x / src:.3f}" if src > 0 else "nan"
print(f"{label}\t{step}\t{p50}\t{p95}\t{fail}\t{cost:.3f}\t{r(rep)}\t{r(rtx)}")
PY
    continue
  fi
  [ -n "${FEC_SET_AT:-}" ] && [ -n "${FEC_SET:-}" ] && { (sleep "$FEC_SET_AT"; fec_set_both) & }
  # The server may still be closing the previous test over the slow link.
  # Retry on that answer alone; any other error is logged and stays a failure.
  for try in $(seq 20); do
    f0="$(fec_json)"; w0="$(wire_bytes)"
    j="$(ip netns exec $NS_A timeout $((TCP_SECS + 30)) iperf3 -c $TB -p 5201 -t "$TCP_SECS" ${UDP:+-u -l 1200} ${RATE:+-b $RATE} -J 2>/dev/null || true)"
    err="$(jq -r '.error // empty' <<<"$j" 2>/dev/null)"; [ -n "$err" ] && echo "$LABEL $step try $try: $err" >&2
    [[ "$err" == *"server is busy"* ]] || break
    sleep 1
  done
  w1="$(wire_bytes)"; f1="$(fec_json)"
  python3 - "$LABEL" "$step" "$j" "$w0" "$w1" "$f0" "$f1" >> "$OUT" <<'PY'
import json, sys
label, step, j, w0, w1, f0, f1 = sys.argv[1:]
try:
    e = json.loads(j)["end"]
    if "lost_percent" in e.get("sum", {}):
        g, b, lost = e["sum"]["bits_per_second"] / 1e6, e["sum"]["bytes"], f"{e['sum']['lost_percent']:.3f}"
    else:
        rx = e["sum_received"]; g, b = rx["bits_per_second"] / 1e6, rx["bytes"]; lost = ""
except Exception:
    g, b, lost = 0.0, 0, ""
cost = (int(w1) - int(w0)) / b if b else float("nan")
def ad(t):
    try: return json.loads(t).get("adaptive") or {}
    except Exception: return {}
a0, a1 = ad(f0), ad(f1)
src = a1.get("source_symbols_tx", 0) - a0.get("source_symbols_tx", 0)
rep = a1.get("repair_symbols_tx", 0) - a0.get("repair_symbols_tx", 0)
rtx = a1.get("retransmit_symbols_tx", 0) - a0.get("retransmit_symbols_tx", 0)
r = lambda x: f"{x / src:.3f}" if src > 0 else "nan"
print(f"{label}\t{step}\t{g:.1f}\t{cost:.3f}\t{r(rep)}\t{r(rtx)}\t{lost}")
PY
done
