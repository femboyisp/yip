#!/usr/bin/env bash
# #372. A keeps sending on an unexpired certificate. B receives a controller
# update and C has only a live tunnel to B. The CA and controller are separate
# processes. Only the CA sees the shares. Run as root in a private netns.
set -euo pipefail
umask 077
yipd=$(realpath "${1:?path to yipd}")
ca=$(realpath "${2:?path to yip-ca}")
ctrl=$(realpath "${3:?path to yip-ctrl}")
tmp=$(mktemp -d)
bridge="yr$$"
declare -a pids=()
cleanup() {
    local rc=$?
    trap - EXIT
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for peer in a b c; do ip netns del "$bridge$peer" 2>/dev/null || true; done
    ip link del "$bridge" 2>/dev/null || true
    if (( rc )); then
        for log in "$tmp"/*.log; do
            echo "--- $(basename "$log")"
            tail -n 10 "$log"
        done
    fi
    rm -rf "$tmp"
    exit "$rc"
}
trap cleanup EXIT
within() {
    for ((attempt=0; attempt<150; attempt++)); do
        if "$@"; then return 0; fi
        sleep .1
    done
    echo "Timed out waiting for $1" >&2
    return 1
}
field() { sed -n "s/^$1=//p" <<<"$2"; }
ip link set lo up
ip link add "$bridge" type bridge
ip addr add 10.241.1.254/24 dev "$bridge"
ip link set "$bridge" up
mkdir "$tmp/ca" "$tmp/notices"
touch "$tmp/notices/revoked.bin"
db="$tmp/ctrl.db"
root=$("$ca" dealer-gen --threshold 2 --signers 3 --out-dir "$tmp/ca" | sed -n 's/^threshold_ca_public=//p')
admin=$("$ca" genkey)
delegate=$("$ca" genkey)
field ca_private "$delegate" >"$tmp/delegate"
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$tmp/token"
mesh=$("$ctrl" mesh create --db "$db" --name example --ipv4-cidr 10.42.0.0/24 \
    --ca-addr 10.241.1.254:8443 --ca-public "$root" | jq -er .mesh_id)
policy=(--pubkey "$tmp/ca/pubkey_package.json" --admin-pubkey "$(field ca_public "$admin")"
    --network "$mesh" --revocations "$tmp/notices" --revocation-delegate "$(field ca_public "$delegate")")
"$ca" serve --role coordinator --bind 0.0.0.0:8443 --threshold 2 "${policy[@]}" >"$tmp/coordinator.log" 2>&1 &
pids+=("$!")
within grep -q "coordinator listening" "$tmp/coordinator.log"
for n in 1 2; do
    "$ca" serve --role signer --coordinator 127.0.0.1:8443 --key "$tmp/ca/signer_$n.json" \
        --allow-unlocked-memory true "${policy[@]}" >"$tmp/signer$n.log" 2>&1 &
    pids+=("$!")
done
within test -s "$tmp/notices/delegation.bin"
"$ctrl" serve --listen 0.0.0.0:8080 --db "$db" --admin-token-file "$tmp/token" \
    --revocations "$tmp/notices" --revocation-key "$tmp/delegate" --revocation-mesh "$mesh" \
    --revocation-ca "$root" >"$tmp/controller.log" 2>&1 &
pids+=("$!")
api() {
    local path=$1; shift
    curl --noproxy '*' -sf --max-time 4 -H "Authorization: Bearer $(cat "$tmp/token")" \
        "$@" "http://127.0.0.1:8080/v1/admin/meshes/$mesh/$path"
}
within api nodes -o /dev/null

declare -A addr pub
n=0
for peer in a b c; do
    ((++n))
    ns="$bridge$peer"
    ip netns add "$ns"
    ip link add "v$ns" type veth peer name eth0 netns "$ns"
    ip link set "v$ns" master "$bridge"
    ip link set "v$ns" up
    ip -n "$ns" link set lo up
    ip -n "$ns" link set eth0 up
    ip -n "$ns" addr add "10.241.1.$n/24" dev eth0
    keys=$("$yipd" --genkey)
    sign=$("$ca" genkey)
    pub[$peer]=$(field public "$keys")
    addr[$peer]=$("$yipd" --addr "${pub[$peer]}")
    token=$(field ca_private "$admin" | "$ca" issue-token --network "$mesh" --node "${pub[$peer]}" \
        --node-sign "$(field ca_public "$sign")" --node-ipv4 "10.42.0.$n/24")
    body=$(jq -nc --arg t "$(field token "$token")" '{max_uses:1,ttl_secs:600,bootstrap_token_hex:$t}')
    ticket=$(api tickets -X POST -H 'Content-Type: application/json' -d "$body" | jq -er .ticket)
    cat >"$tmp/$peer.conf" <<EOF
local_private=$(field private "$keys")
local_public=${pub[$peer]}
local_pq_seed=$(field local_pq_seed "$keys")
device=yip0
listen=10.241.1.$n:443
shards=${YIP_TEST_SHARDS:-1}
ca_public=$root
member_sign_private=$(field ca_private "$sign")
control_url=http://10.241.1.254:8080
control_insecure=true
control_ticket=$ticket
control_state=$tmp/$peer.state
control_socket=$tmp/$peer.sock
EOF
    ip netns exec "$ns" "$yipd" "$tmp/$peer.conf" >"$tmp/$peer.log" 2>&1 &
    pids+=("$!")
    within test -s "$tmp/$peer.state.cert"
done
victim=$(api nodes | jq -er --arg k "${pub[a]}" '.[] | select(tostring | contains($k)) | .node_id')
probe() {
    ip netns exec "$bridge$1" ping -6 -c 1 -W .4 "${addr[$2]}" >/dev/null 2>&1
}
within probe b c
within probe a b
within probe a c
# Keep both the subject and the gossip-only receiver off the control stream.
for peer in a c; do
    ip netns exec "$bridge$peer" iptables -I INPUT -s 10.241.1.254 -p tcp --sport 8080 -j DROP
done
for peer in b c; do
    ip netns exec "${bridge}a" ping -D -n -6 -i .01 "${addr[$peer]}" >"$tmp/$peer.pings" 2>&1 &
    pids+=("$!")
done
sleep .6
# Start the clock immediately before issuing the admin request. A separate
# date, cat and curl process can take longer to start than the entire budget.
started=$(python3 - "$tmp/token" "$mesh" "$victim" <<'PY'
import http.client, pathlib, sys, time
token = pathlib.Path(sys.argv[1]).read_text().strip()
path = f"/v1/admin/meshes/{sys.argv[2]}/nodes/{sys.argv[3]}/revoke"
connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=4)
started = time.time()
connection.request("POST", path, b"", {"Authorization": "Bearer " + token})
response = connection.getresponse()
if not 200 <= response.status < 300:
    raise SystemExit(f"revoke failed with HTTP {response.status}")
print(started)
PY
)
sleep 3
probe b c
# Require a verified notice on both sides, including the disconnected peer.
for peer in b c; do test -s "$tmp/$peer.state.cert.revocations"; done
python3 - "$tmp" "$started" <<'PY'
import pathlib, re, sys
directory, start = pathlib.Path(sys.argv[1]), float(sys.argv[2])
for peer, deadline in [('b', .250), ('c', 2.0)]:
    data = (directory / f"{peer}.pings").read_text()
    times = [float(t) - start for t in re.findall(r"^\[([0-9.]+)\] .*bytes from", data, re.M)]
    assert len(times) >= 10 and any(-.05 < t < 0 for t in times), (peer, "no sustained traffic before revocation")
    assert max(times) < deadline, (peer, "still receiving after deadline", max(times))
    print(f"[PASS] {peer} last successful echo at {1000*max(times):+.1f} ms, deadline {1000*deadline:.0f} ms")
PY
