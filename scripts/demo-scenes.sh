#!/usr/bin/env bash
# The scenes scripts/record-demos.sh records. Each one starts real nodes, each in
# a network namespace of its own, and types commands that run as shown.
#
# Usage (as root of a user, network and mount namespace; record-demos.sh does that):
#   scripts/demo-scenes.sh <join|nat|exit|hide|roam|keys|bert|ca|pad|tools> <dir with yipd, yip-ca, yip-ctrl, yip-rendezvous>
set -euo pipefail
SCENE="${1:?scene}"; BIN="$(readlink -f "${2:?dir with the binaries}")"
T="$(mktemp -d)"
cleanup() { local j; j="$(jobs -p)"; [ -z "$j" ] || kill $j 2>/dev/null || true; rm -rf "$T"; }
trap cleanup EXIT
mkdir -p /run/yipd "$T/bin"; : >"$T/hosts"
for b in yipd yip-ca yip-ctrl yip-rendezvous; do [ -e "$BIN/$b" ] && ln -s "$BIN/$b" "$T/bin/$b"; done
ln -s "$BIN/yipd" "$T/bin/yipctl"
export PATH="$T/bin:$PATH"

# ── nodes ────────────────────────────────────────────────────────────────────
declare -A PRIV PUB SEED PQ OVER
# node <name>: a machine, with its own /run/yipd and host name.
node() {
    ip netns add "$1"; ip -n "$1" link set lo up
    mkdir -p "$T/$1/run" "$T/$1/etc"; echo "$1" >"$T/$1/name"; chmod 755 "$T/$1/run"
}
# on <node> <command...>: run it on that machine.
on() {
    local n="$1"; shift
    ip netns exec "$n" bash -c 'd="$0"
        mount --bind "$d/run" /run/yipd; mount --bind "$d/name" /etc/hostname; mount --bind "$d/../hosts" /etc/hosts
        cd "$d/etc"; exec "$@"' "$T/$n" "$@"
}
# wire <node> <if> <addr/len> <node> <if> <addr/len>
wire() {
    ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
    ip -n "$1" addr add "$3" dev "$2"; ip -n "$1" link set dev "$2" up
    ip -n "$4" addr add "$6" dev "$5"; ip -n "$4" link set dev "$5" up
}
delay() { ip netns exec "$1" tc qdisc add dev "$2" root netem delay "$3" ${4:+loss "$4"}; }
router() { ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=1; }
keys() {
    local k n
    for n in "$@"; do
        k="$(yipd --genkey)"
        PRIV[$n]="$(sed -n 's/^private=//p' <<<"$k")"; PUB[$n]="$(sed -n 's/^public=//p' <<<"$k")"
        SEED[$n]="$(sed -n 's/^local_pq_seed=//p' <<<"$k")"; PQ[$n]="$(sed -n 's/^pq_public=//p' <<<"$k")"
        OVER[$n]="$(yipd --addr "${PUB[$n]}")"
    done
}
# conf <node> <lines...>: its yipd.conf up to the peers.
conf() {
    local n="$1"; shift
    { printf 'local_private=%s\nlocal_public=%s\nlocal_pq_seed=%s\ndevice=yip0\ncontrol_socket=/run/yipd/yip.sock\n' "${PRIV[$n]}" "${PUB[$n]}" "${SEED[$n]}"; printf '%s\n' "$@"; } >"$T/$n/etc/yipd.conf"
}
# peer <node> <its peer> <lines...>
peer() {
    local n="$1" p="$2"; shift 2
    { printf '[peer]\npublic_key=%s\npq_public_key=%s\nalias=%s\n' "${PUB[$p]}" "${PQ[$p]}" "$p"; [ $# -eq 0 ] || printf '%s\n' "$@"; } >>"$T/$n/etc/yipd.conf"
}
start() { local n; for n in "$@"; do on "$n" yipd "$T/$n/etc/yipd.conf" >"$T/$n/log" 2>&1 & done; }
# until_ok <seconds> <command...>
until_ok() {
    local end=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || { echo "not in time: $*" >&2; tail -n 5 "$T"/*/log >&2; exit 1; }; sleep 0.2; done
}

# ── the terminal ─────────────────────────────────────────────────────────────
say() { printf '\033[2;37m# %s\033[0m\n' "$*"; sleep 1.2; }
typed() { local s="$1" k; for ((k = 0; k < ${#s}; k++)); do printf '%s' "${s:k:1}"; sleep 0.025; done; }
# at <node> <command line>: type it at that machine's prompt, and run it there.
at() {
    printf '\033[1;35m%s\033[0m $ ' "$1"; typed "$2"; echo; sleep 0.3
    on "$1" bash -c "$2" || true
    echo; sleep "${3:-2}"
}

# ── scenes ───────────────────────────────────────────────────────────────────

# A new device joins a mesh with one ticket, and reaches the others.
scene_join() {
    local n i=1 mesh t
    node server; node desktop; node phone; node laptop
    ip -n server link add br0 type bridge; ip -n server addr add 192.0.2.1/24 dev br0; ip -n server link set br0 up
    for n in desktop phone laptop; do
        i=$((i + 1))
        ip link add eth0 netns $n type veth peer name p$n netns server
        ip -n server link set p$n master br0 up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up
        delay $n eth0 8ms
    done
    echo "192.0.2.1 ctrl.example" >"$T/hosts"
    mesh="$(on server yip-ctrl mesh create --db ctrl.db --name home --ipv4-cidr 10.42.0.0/16 | python3 -c 'import json,sys; print(json.load(sys.stdin)["mesh_id"])')"
    echo "demo-admin-token-$RANDOM$RANDOM" >"$T/server/etc/admin"; chmod 600 "$T/server/etc/admin"
    on server yip-ctrl serve --listen 192.0.2.1:8080 --db ctrl.db --admin-token-file admin >"$T/server/log" 2>&1 &
    until_ok 10 on server bash -c '</dev/tcp/192.0.2.1/8080'
    ticket_of() { python3 -c 'import json,sys; print(json.load(sys.stdin)["ticket"])'; }
    join() { # node, ticket
        keys "$1"; conf "$1" listen=0.0.0.0:51820 control_url=http://ctrl.example:8080 control_insecure=true "control_state=$T/$1/etc/state" "control_ticket=$2"
        start "$1"
    }
    t="$(on server yip-ctrl ticket create --db ctrl.db --mesh "$mesh" --max-uses 2 | ticket_of)"
    join desktop "$t"; join phone "$t"
    until_ok 20 on desktop yipctl status; until_ok 20 on phone yipctl status
    clear
    say "a mesh with a desktop and a phone; the laptop is new"
    at server "yip-ctrl ticket create --db ctrl.db --mesh $mesh | tee ticket.json" 1.5
    t="$(ticket_of <"$T/server/etc/ticket.json")"
    join laptop "$t"
    at laptop "grep -E 'control_(url|ticket)' yipd.conf" 1
    until_ok 20 on laptop yipctl status
    until_ok 20 on laptop ping -c1 -W1 10.42.0.1
    at laptop "yipctl status | grep -v 'CA Gating'" 2
    say "that was all: it has an address and knows the others"
    at laptop "ping -c 3 10.42.0.1" 1
    at laptop "yipctl peers" 4
}

# Two homes behind NAT routers, no port forwarded.
scene_nat() {
    local r
    node alice; node bob; node routera; node routerb; node net
    wire alice eth0 192.168.1.10/24 routera lan 192.168.1.1/24
    wire bob eth0 192.168.7.20/24 routerb lan 192.168.7.1/24
    wire routera wan 203.0.113.10/24 net a 203.0.113.1/24
    wire routerb wan 198.51.100.20/24 net b 198.51.100.1/24
    ip -n net addr add 192.0.2.1/32 dev lo
    ip -n alice route add default via 192.168.1.1; ip -n bob route add default via 192.168.7.1
    ip -n routera route add default via 203.0.113.1; ip -n routerb route add default via 198.51.100.1
    for r in routera routerb net; do router $r; done
    for r in routera routerb; do
        ip netns exec $r nft -f - <<'NFT'
table ip nat {
  chain post { type nat hook postrouting priority 100; oifname "wan" masquerade; }
}
table ip closed {
  chain inbound { type filter hook forward priority 0; policy accept; iifname "wan" ct state new drop; }
  chain own { type filter hook input priority 0; policy accept; iifname "wan" ct state new drop; }
}
NFT
    done
    delay alice eth0 9ms; delay bob eth0 9ms
    on net yip-rendezvous 192.0.2.1:51821 --allow-unsigned --nat-alt-port 51822 >"$T/net/log" 2>&1 &
    keys alice bob
    conf alice listen=0.0.0.0:51820 rendezvous=192.0.2.1:51821; peer alice bob
    conf bob listen=0.0.0.0:51820 rendezvous=192.0.2.1:51821; peer bob alice
    clear
    say "alice and bob are both behind a home router; no port is forwarded"
    at alice "ip -br -4 addr show eth0" 1
    at bob "ip -br -4 addr show eth0" 1
    start alice bob
    until_ok 30 on alice yipctl ping bob -n 1
    at alice "yipctl nat" 3
    direct() { on alice yipctl trace bob | grep -qi direct; }
    until_ok 60 direct
    say "straight to bob's router, through both NATs: the relay only introduced them"
    at alice "yipctl trace bob" 2
    at alice "yipctl peers" 4
}

# All traffic leaves through another machine.
scene_exit() {
    node laptop; node home; node net
    wire laptop wlan0 192.0.2.10/24 net a 192.0.2.1/24
    wire home eth0 203.0.113.50/24 net b 203.0.113.1/24
    ip -n net addr add 198.51.100.80/32 dev lo; router net; router home
    ip -n laptop route add default via 192.0.2.1; ip -n home route add default via 203.0.113.1
    ip netns exec home nft -f - <<'NFT'
table ip nat {
  chain post { type nat hook postrouting priority 100; oifname "eth0" masquerade; }
}
NFT
    delay laptop wlan0 12ms
    echo "198.51.100.80 what-is-my-ip.example" >"$T/hosts"
    cat >"$T/web.py" <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        b = (s.client_address[0] + "\n").encode()
        s.send_response(200); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(s, *a): pass
http.server.ThreadingHTTPServer(("198.51.100.80", 80), H).serve_forever()
PY
    on net python3 "$T/web.py" >"$T/net/log" 2>&1 &
    keys laptop home
    conf laptop listen=0.0.0.0:51820 ipv4=10.42.0.2/24; peer laptop home endpoint=203.0.113.50:51820 allowed_ips=10.42.0.1/32
    conf home listen=0.0.0.0:51820 ipv4=10.42.0.1/24; peer home laptop allowed_ips=10.42.0.2/32
    start home laptop
    until_ok 20 on laptop ping -c1 -W1 10.42.0.1
    clear
    say "the laptop is on a cafe's Wi-Fi, home is one tunnel away"
    at laptop "curl -s what-is-my-ip.example" 2
    say "send everything through home"
    at laptop "sed -i 's|^allowed_ips=.*|allowed_ips=10.42.0.1/32, 0.0.0.0/0|' yipd.conf && yipctl reload" 1
    until_ok 15 on laptop bash -c 'curl -s -m 1 what-is-my-ip.example | grep -q 203.0.113.50'
    at laptop "curl -s what-is-my-ip.example" 2
    at laptop "yipctl status | grep -A3 Exit" 2
    say "the laptop's own routes are untouched"
    at laptop "ip route" 4
}

# What someone who inspects the network sees.
scene_hide() {
    local mode n psk ka kb i
    node laptop; node server
    wire laptop eth0 192.0.2.10/24 server eth0 192.0.2.20/24
    delay laptop eth0 5ms; delay server eth0 5ms
    keys laptop server; psk="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
    # The inspector: Wireshark's own verdict on the packets of a capture.
    cat >"$T/bin/inspect" <<EOF
#!/bin/sh
tshark -r - -T fields -e _ws.col.protocol -e tls.handshake.extensions_server_name <"$T/\$1.pcap" 2>/dev/null |
    awk -F'\t' '\$1 !~ /ARP|ICMP/ {p[\$1]++} \$2 {s=\$2} END {for (k in p) if (p[k] > n) {n=p[k]; m=k}; printf "%s%s\n", m, s ? " to " s : ""}'
EOF
    chmod +x "$T/bin/inspect"
    capture() { # name, command that makes traffic
        ip netns exec laptop tcpdump -i eth0 -w "$T/$1.pcap" >/dev/null 2>&1 & local p=$!
        sleep 0.6; "${@:2}" >/dev/null; sleep 0.4; kill $p; wait $p 2>/dev/null || true
    }
    clear
    say "the same ping, sent four ways, as Wireshark reads it off the wire"
    if ip -n laptop link add wg0 type wireguard 2>/dev/null; then
        ip -n server link add wg0 type wireguard
        ka="$(wg genkey)"; kb="$(wg genkey)"
        ip netns exec laptop wg set wg0 listen-port 51820 private-key <(echo "$ka") peer "$(wg pubkey <<<"$kb")" endpoint 192.0.2.20:51820 allowed-ips 10.9.0.2/32
        ip netns exec server wg set wg0 listen-port 51820 private-key <(echo "$kb") peer "$(wg pubkey <<<"$ka")" endpoint 192.0.2.10:51820 allowed-ips 10.9.0.1/32
        ip -n laptop addr add 10.9.0.1/24 dev wg0; ip -n server addr add 10.9.0.2/24 dev wg0; ip -n laptop link set wg0 up; ip -n server link set wg0 up
        capture wireguard ip netns exec laptop ping -c 8 -i 0.2 10.9.0.2
        ip -n laptop link del wg0; ip -n server link del wg0
        at laptop "inspect wireguard" 1
    fi
    for mode in obf_psk quic tls; do
        i=0
        for n in laptop server; do
            i=$((i + 1))
            conf $n listen=0.0.0.0:443 ipv4=10.42.0.$i/24 "$([ $mode = obf_psk ] && echo "obf_psk=$psk" || echo "transport=$mode")"
        done
        peer laptop server endpoint=192.0.2.20:443 allowed_ips=10.42.0.2/32
        peer server laptop endpoint=192.0.2.10:443 allowed_ips=10.42.0.1/32
        traffic() { start laptop server; until_ok 25 on laptop ping -c1 -W1 10.42.0.2; on laptop ping -c 8 -i 0.2 10.42.0.2; }
        capture $mode traffic
        for n in laptop server; do ip netns pids $n | xargs -r kill 2>/dev/null || true; done; sleep 0.7
        case $mode in
            obf_psk) say "yip with obf_psk: bytes that match nothing Wireshark knows" ;;
            quic) say "yip with transport=quic" ;;
            tls) say "yip with transport=tls" ;;
        esac
        at laptop "inspect $mode" 1.5
    done
    sleep 2
}

# The device changes networks; the session goes on.
scene_roam() {
    local p
    node phone; node home; node net
    wire phone wlan0 192.0.2.10/24 net a 192.0.2.1/24
    wire phone lte0 100.64.0.10/24 net c 100.64.0.1/24
    wire home eth0 203.0.113.50/24 net b 203.0.113.1/24
    router net; ip -n home route add default via 203.0.113.1
    ip -n phone route add default via 192.0.2.1 metric 100; ip -n phone route add default via 100.64.0.1 metric 200
    delay phone wlan0 8ms; delay phone lte0 35ms
    keys phone home
    conf phone listen=0.0.0.0:51820 ipv4=10.42.0.2/24; peer phone home endpoint=203.0.113.50:51820 allowed_ips=10.42.0.1/32
    conf home listen=0.0.0.0:51820 ipv4=10.42.0.1/24; peer home phone allowed_ips=10.42.0.2/32
    start home phone
    until_ok 20 on phone ping -c1 -W1 10.42.0.1
    clear
    at home "yipctl peers" 2
    printf '\033[1;35mphone\033[0m $ '; typed "ping -i 0.5 -c 22 10.42.0.1"; echo
    on phone ping -i 0.5 -c 22 10.42.0.1 & p=$!
    sleep 4; printf '\033[2;37m# the phone leaves the Wi-Fi; only mobile data is left\033[0m\n'
    ip -n phone link set wlan0 down
    wait $p || true; echo
    say "home sees the phone at its new address, in the same session"
    at home "yipctl peers" 4
}

# The session's keys, and what FEC does.
scene_keys() {
    node laptop; node server
    wire laptop eth0 192.0.2.10/24 server eth0 192.0.2.20/24
    delay laptop eth0 20ms 2%; delay server eth0 20ms 2%
    keys laptop server
    conf laptop listen=0.0.0.0:51820 ipv4=10.42.0.1/24; peer laptop server endpoint=192.0.2.20:51820 allowed_ips=10.42.0.2/32
    conf server listen=0.0.0.0:51820 ipv4=10.42.0.2/24; peer server laptop allowed_ips=10.42.0.1/32
    start server laptop
    until_ok 20 on laptop ping -c1 -W1 10.42.0.2
    on server iperf3 -s >/dev/null 2>&1 &
    sleep 0.4; on laptop iperf3 -c 10.42.0.2 -t 4 >/dev/null 2>&1 || true
    clear
    say "a link that loses 2% each way: what FEC did about it"
    at laptop "yipctl fec status" 4
    say "every session has post-quantum keys (ML-KEM), replaced about every 2 minutes"
    at laptop "yipctl crypto status" 3
    at laptop "yipctl topology | head -6" 2
    at laptop "yipctl crypto rekey server && sleep 4 && yipctl crypto status" 3
}

# pair <delay> <extra conf for server...>: laptop and server, one tunnel.
pair() {
    local d="$1"; shift
    node laptop; node server
    wire laptop eth0 192.0.2.10/24 server eth0 192.0.2.20/24
    delay laptop eth0 "$d"; delay server eth0 "$d"
    keys laptop server
    conf laptop listen=0.0.0.0:51820 ipv4=10.42.0.1/24 ${PAIR_BOTH:+"$PAIR_BOTH"}; peer laptop server endpoint=192.0.2.20:51820 allowed_ips=10.42.0.2/32
    conf server listen=0.0.0.0:51820 ipv4=10.42.0.2/24 ${PAIR_BOTH:+"$PAIR_BOTH"} "$@"; peer server laptop endpoint=192.0.2.10:51820 allowed_ips=10.42.0.1/32
    start server laptop
    until_ok 20 on laptop ping -c1 -W1 10.42.0.2
}

# Bit error rate test: a link that damages bits is not one that drops packets.
scene_bert() {
    pair 10ms bert_allow=true bert_max_rate_kbps=20000
    clear
    say "a bit error rate test of the link under the tunnel, like a line tester does"
    at laptop "yipctl bert server --rate 10000 --duration 3" 3
    say "now the link flips a bit in 2% of the packets"
    ip netns exec laptop tc qdisc change dev eth0 root netem delay 10ms corrupt 2%
    at laptop "yipctl bert server --rate 10000 --duration 3" 3
    say "and now it drops 2% of them: no bad bits, but gaps"
    ip netns exec laptop tc qdisc change dev eth0 root netem delay 10ms corrupt 0% loss 2%
    at laptop "yipctl bert server --rate 10000 --duration 3" 4
}

# A certificate authority split over three machines: any two can sign.
scene_ca() {
    local n i=1 admin pub sign tok net=f11a8e0df8fa6352eeb62192de7ece47
    node ca; node paris; node tokyo; node austin; node laptop
    ip -n ca link add br0 type bridge; ip -n ca addr add 192.0.2.1/24 dev br0; ip -n ca link set br0 up
    for n in paris tokyo austin laptop; do
        i=$((i + 1))
        ip link add eth0 netns $n type veth peer name p$n netns ca
        ip -n ca link set p$n master br0 up; ip -n $n addr add 192.0.2.$i/24 dev eth0; ip -n $n link set eth0 up
    done
    delay paris eth0 40ms; delay tokyo eth0 80ms; delay austin eth0 20ms
    echo "192.0.2.1 ca.example" >"$T/hosts"
    on ca yip-ca genkey >"$T/ca/etc/admin.key"; admin="$(sed -n 's/^ca_public=//p' "$T/ca/etc/admin.key")"
    clear
    say "split the mesh's CA key in three: any two parts can sign, one alone cannot"
    at ca "yip-ca dealer-gen --threshold 2 --signers 3 --out-dir shares && ls shares" 2
    on ca yip-ca serve --role coordinator --bind 192.0.2.1:4443 --threshold 2 --pubkey shares/pubkey_package.json --admin-pubkey "$admin" --max-ttl 2592000 >"$T/ca/log" 2>&1 &
    i=0
    for n in paris tokyo austin; do
        i=$((i + 1)); cp "$T/ca/etc/shares/signer_$i.json" "$T/ca/etc/shares/pubkey_package.json" "$T/$n/etc/"
        on $n yip-ca serve --role signer --coordinator 192.0.2.1:4443 --key signer_$i.json --pubkey pubkey_package.json --admin-pubkey "$admin" --max-ttl 2592000 --allow-unlocked-memory true >"$T/$n/log" 2>&1 &
    done
    sleep 4
    on laptop yipd --genkey >"$T/laptop/etc/node.key"; on laptop yip-ca genkey >"$T/laptop/etc/sign.key"
    pub="$(sed -n 's/^public=//p' "$T/laptop/etc/node.key")"; sign="$(sed -n 's/^ca_public=//p' "$T/laptop/etc/sign.key")"
    tok="$(on ca bash -c "yip-ca issue-token --network $net --node $pub --node-sign $sign --node-ipv4 10.42.0.7/24 --valid-secs 3600 <admin.key" | sed -n 's/^token=//p')"
    echo "$tok" >"$T/laptop/etc/token"
    cat >"$T/laptop/etc/enroll.sh" <<EOF
yip-ca enroll --server 192.0.2.1:4443 --client-key \$(sed -n 's/^ca_private=//p' sign.key) \\
  --member $pub --network $net \\
  --token \$(cat token) --out node.cert
EOF
    say "signers run in paris, tokyo and austin; austin now goes down"
    ip -n austin link set eth0 down
    say "a laptop asks for its certificate with a one-time token: two signers are enough"
    at laptop "cat enroll.sh; sh enroll.sh" 2
    at laptop "wc -c node.cert; xxd node.cert | head -4" 4
}

# Padding and cover traffic: what the packet sizes give away.
scene_pad() {
    PAIR_BOTH="obf_psk=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')" pair 5ms
    cat >"$T/bin/sizes" <<'EOF'
#!/bin/sh
# Sizes of the UDP packets the laptop puts on the wire for four sizes of ping.
tcpdump -lnq -i eth0 'src 192.0.2.10 and udp' 2>/dev/null >"$1" & p=$!
sleep 0.5; for s in 20 300 700 1200; do ping -q -c 4 -i 0.05 -s $s 10.42.0.2 >/dev/null; done; sleep 0.3; kill $p; wait $p
awk '$NF > 20 {n[int($NF / 50) * 50]++} END {for (k in n) print k, n[k]}' "$1" | sort -n |
    awk '{printf "%4d-%d bytes\t", $1, $1 + 49; for (i = 0; i < $2 && i < 60; i++) printf "#"; print ""}'
EOF
    chmod +x "$T/bin/sizes"
    clear
    say "encryption hides what is in a packet, not how long it is: four sizes of ping"
    at laptop "sizes plain.txt" 3
    at laptop "yipctl daita set --preset max" 2
    say "the same pings, padded, with decoys in between"
    at laptop "sizes padded.txt" 4
    at laptop "yipctl daita status" 4
}

# Day-to-day tools.
scene_tools() {
    local n i=0 ca cap k net=f11a8e0df8fa6352eeb62192de7ece47
    node laptop; node server; node desktop
    ip -n server link add br0 type bridge; ip -n server addr add 192.0.2.20/24 dev br0; ip -n server link set br0 up
    keys laptop server desktop
    ca="$(yip-ca genkey)"; cap="$(sed -n 's/^ca_public=//p' <<<"$ca")"; ca="$(sed -n 's/^ca_private=//p' <<<"$ca")"
    echo "${PUB[server]} 192.0.2.20:51820" >"$T/roots.in"; yip-ca sign-roots --roots "$T/roots.in" --version 1 <<<"$ca" >"$T/roots"
    for n in laptop desktop server; do
        i=$((i + 1))
        if [ $n != server ]; then
            ip link add eth0 netns $n type veth peer name p$n netns server
            ip -n server link set p$n master br0 up; ip -n $n addr add 192.0.2.1$i/24 dev eth0; ip -n $n link set eth0 up; delay $n eth0 $((i * 9))ms
        fi
        k="$(yip-ca genkey)"
        yip-ca sign-cert --member "${PUB[$n]}" --member-sign "$(sed -n 's/^ca_public=//p' <<<"$k")" --network $net --days 30 --pq-key "${PQ[$n]}" --device-name $n <<<"$ca" >"$T/$n/etc/cert" 2>/dev/null
        conf $n listen=0.0.0.0:51820 "ca_public=$cap" "member_sign_private=$(sed -n 's/^ca_private=//p' <<<"$k")" network_id=$net "cert=$T/$n/etc/cert" "roots=$T/roots"
        [ $n = server ] || peer $n server endpoint=192.0.2.20:51820
    done
    start server laptop desktop
    until_ok 20 on laptop yipctl ping server -n 1; knows() { on laptop yipctl dns lookup desktop | grep -q 'fd'; }
    until_ok 45 knows
    clear
    at laptop "yipctl topology" 3
    at laptop "yipctl routes" 3
    say "devices have names: desktop was never configured on this laptop"
    at laptop "yipctl dns lookup desktop" 2
    at laptop "yipctl peers" 3
    clear
    say "invite a phone: a ticket, as text or as a QR code"
    at laptop "yipctl ticket create --name home --endpoint 192.0.2.10:51820 " 4
}

"scene_$SCENE"
