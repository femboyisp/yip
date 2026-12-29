#!/usr/bin/env bash
# smoke547.sh <yipd> <out dir>: prereg.md part 2. Both ends shards=4, 62 ms RTT,
# 5% random loss on A's egress, one CUBIC stream A->B for 20 s, two cells:
# capped (tbf 50 Mbit/s, the rate-50mbit queue) and uncapped. Run in ns602.sh.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/tests/netem-lib.sh" || exit 2
BIN="$(readlink -f "$1")"; OUT="$2"; mkdir -p "$OUT"
NA=smA; NB=smB; W="$(netem_wire_ns "$NA")"; T="$(private_dir)" || exit 2
down() { local n; for n in $NA $NB $W; do ip netns pids $n 2>/dev/null | xargs -r kill -9 2>/dev/null; ip netns del $n 2>/dev/null; done; }
trap 'down; rm -rf -- "$T"' EXIT
kv() { grep "^$2=" <<<"$1" | cut -d= -f2; }
cpu() { local t; for t in /proc/$1/task/*; do echo "$(cat "$t/comm") $(sed 's/.*) //' "$t/stat" | awk '{print $12+$13}')"; done | sort; }
fec() { ip netns exec $1 "$T/yipctl" fec status --json --control "$T/$2.sock"; }
nftc() { ip netns exec "$W" nft -j list table netdev sm; }
rc=0
for cell in capped uncapped; do
    O="$OUT/$cell"; mkdir -p "$O"; down
    ip netns add $NA; ip netns add $NB; netem_wire_link $NA sa $NB sb || exit 10
    ip -n $NA addr add 10.79.0.1/24 dev sa; ip -n $NB addr add 10.79.0.2/24 dev sb
    for n in $NA $NB; do ip -n $n link set lo up; ip netns exec $n sysctl -qw net.ipv4.tcp_no_metrics_save=1 net.ipv4.tcp_congestion_control=cubic net.ipv4.tcp_rmem="4096 131072 67108864" net.ipv4.tcp_wmem="4096 16384 67108864"; done
    ip -n $NA link set sa up; ip -n $NB link set sb up
    read -r wn wd <<<"$(netem_where $NA sa)"; read -r rn rd <<<"$(netem_where $NB sb)"
    ip netns exec "$wn" tc qdisc add dev "$wd" root handle 1: netem delay 31ms loss 5% limit 200000 || exit 10
    [ $cell = capped ] && { ip netns exec "$wn" tc qdisc add dev "$wd" parent 1:1 handle 10: tbf rate 50mbit burst 32kbit latency 50ms || exit 10; }
    ip netns exec "$rn" tc qdisc add dev "$rd" root netem delay 31ms limit 200000 || exit 10
    ip netns exec "$W" nft -f - <<<'table netdev sm {
        chain a {
            type filter hook ingress device "wa" priority 0;
            udp dport 443 @th,64,8 { 2, 9 } counter comment "data"
            udp dport 443 counter comment "yip"
        }
    }' || exit 10
    K1="$("$BIN" --genkey)"; K2="$("$BIN" --genkey)"
    for s in a b; do
        if [ $s = a ]; then K="$K1" P="$K2" L=10.79.0.1 E=10.79.0.2; else K="$K2" P="$K1" L=10.79.0.2 E=10.79.0.1; fi
        printf 'local_private=%s\nlocal_public=%s\nlocal_pq_seed=%s\npeer_public=%s\npq_public_key=%s\nlisten=%s:443\npeer_endpoint=%s:443\ndevice=yip0\ncontrol_socket=%s/%s.sock\nshards=4\n' \
            "$(kv "$K" private)" "$(kv "$K" public)" "$(kv "$K" local_pq_seed)" "$(kv "$P" public)" "$(kv "$P" pq_public)" $L $E "$T" $s > "$T/$s.conf"
    done
    rm -f "$T"/*.sock; ln -sf "$BIN" "$T/yipctl"
    ip netns exec $NA "$BIN" "$T/a.conf" >"$O/a.log" 2>&1 & pa=$!
    ip netns exec $NB "$BIN" "$T/b.conf" >"$O/b.log" 2>&1 & pb=$!
    for _ in $(seq 80); do ip -n $NA link show yip0 >/dev/null 2>&1 && ip -n $NB link show yip0 >/dev/null 2>&1 && break; sleep 0.25; done
    ip -n $NA addr add 10.80.0.1/24 dev yip0; ip -n $NB addr add 10.80.0.2/24 dev yip0; ip -n $NA link set yip0 up; ip -n $NB link set yip0 up
    for _ in $(seq 60); do ip netns exec $NA ping -c1 -W1 10.80.0.2 >/dev/null 2>&1 && break; sleep 0.5; done
    ip netns exec $NB iperf3 -s -1 -p 5201 >/dev/null 2>&1 & ps=$!
    sleep 0.5
    fec $NA a >"$O/fec0.json"; nftc >"$O/nft0.json"; cpu $pa >"$O/cpu0"; cut -d' ' -f1 /proc/loadavg >"$O/load0"
    netem_cell_begin A-B $NA sa
    ip netns exec $NA timeout 60 iperf3 -c 10.80.0.2 -p 5201 -t 20 -C cubic -J >"$O/iperf.json" 2>/dev/null
    sleep 0.7
    netem_cell_end A-B $NA sa 5
    echo "loss=$NETEM_CELL_LOSS% packets=$NETEM_CELL_PACKETS drops_outside=$NETEM_CELL_DROPS valid=$NETEM_CELL_VALID" >"$O/netem"
    cpu $pa >"$O/cpu1"; fec $NA a >"$O/fec1.json"; nftc >"$O/nft1.json"; cut -d' ' -f1 /proc/loadavg >"$O/load1"
    alive=true; kill -0 $pa 2>/dev/null && kill -0 $pb 2>/dev/null || alive=false
    kill $pa $pb $ps 2>/dev/null; wait $pa $pb $ps 2>/dev/null
    python3 -I - "$O" $cell $alive <<'PY'
import json, sys, re
O, cell, alive = sys.argv[1:]
r = lambda n: open(f"{O}/{n}").read()
def cnt(n): return {x["rule"]["comment"]: next(e["counter"]["packets"] for e in x["rule"]["expr"] if "counter" in e)
                    for x in json.loads(r(n))["nftables"] if "rule" in x}
logs = r("a.log") + r("b.log"); ok = {}
ok["1 both running, no panic"] = alive == "true" and "panicked" not in logs
try: mbit = json.loads(r("iperf.json"))["end"]["sum_received"]["bits_per_second"] / 1e6
except Exception: mbit = None
ok["2 data flows"] = mbit is not None and mbit >= 1
f0, f1 = (json.loads(r(f"fec{i}.json"))["adaptive"] for i in (0, 1))
d = {k: f1[k] - f0[k] for k in ("source_symbols_tx", "repair_symbols_tx", "retransmit_symbols_tx")}
wire = cnt("nft1.json")["data"] - cnt("nft0.json")["data"]
ok["3 copies sent"] = d["repair_symbols_tx"] + d["retransmit_symbols_tx"] > 0 and wire > d["source_symbols_tx"] + d["retransmit_symbols_tx"]
def cpu(n): return {a.rsplit(" ", 1)[0]: int(a.rsplit(" ", 1)[1]) for a in r(n).splitlines() if a.startswith("yipd-shard-")}
c0, c1 = cpu("cpu0"), cpu("cpu1"); busy = {k: c1.get(k, 0) - c0[k] for k in c0}
ok["4 four shards, one busy, steering on"] = len(c1) == 4 and any(v > 0 for v in busy.values()) and "cannot steer packets to shards" not in logs
print(json.dumps(dict(cell=cell, passed=all(ok.values()), checks=ok, goodput_mbps=mbit, **d, wire_data_packets=wire,
      shard_cpu_ticks=busy, netem=r("netem").strip(), load=[r("load0").strip(), r("load1").strip()])))
if all(ok.values()): open(f"{O}/ok", "w").close()
PY
    [ -e "$O/ok" ] || rc=1
[ $cell != uncapped ] || exit $rc
done | tee "$OUT/result.jsonl"
exit "${PIPESTATUS[0]}"
