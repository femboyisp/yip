#!/usr/bin/env bash
# Entire topology is disposable. The caller never needs to change host routes.
set -euo pipefail
bin="$(realpath "${1:?pass a directory containing yip, yipd, yip-ctrl and yip-edge}")"
if [[ ${2:-} != --private ]]; then
    exec unshare --user --map-root-user --net --mount --pid --fork --mount-proc bash "$0" "$bin" --private
fi
[[ $$ == 1 ]] || { echo 'run the script without --private'; exit 2; }
fixture="$(realpath "$(dirname "$0")/acme_fixture.py")"
mount -t tmpfs tmpfs /run
umask 077
work="$(mktemp -d)"
cleanup() {
    local rc=$?
    if (( rc != 0 )); then
        for node in edge first second; do ip -n "$node" -br addr || true; ip -n "$node" route || true; done
        for file in "$work"/*.log; do echo "$file"; tail -15 "$file"; done
    fi
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    rm -rf "$work"
}
trap cleanup EXIT
cd "$work"

# A public edge and two independent origins behind a single NAT. This
# namespace is also the client. There is no route to the internet.
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
link() {
    local node=$1 net=$2
    ip netns add "$node"
    ip link add "$node" type veth peer name eth0 netns "$node"
    ip addr add "$net.1/24" dev "$node"
    ip link set "$node" up
    ip -n "$node" link set lo up
    ip -n "$node" link set eth0 up
    ip -n "$node" addr add "$net.2/24" dev eth0
    ip -n "$node" route add default via "$net.1"
}
link edge 192.0.2
link first 10.21.0
link second 10.22.0
nft -f - <<'EOF'
table ip edge_test {
    chain postroute {
        type nat hook postrouting priority srcnat;
        oifname "edge" masquerade
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        oifname "edge" accept
    }
}
EOF

openssl rand -hex 32 > admin
ip netns exec edge "$bin/yip-ctrl" serve --listen 0.0.0.0:9080 --db ctrl.db --admin-token-file admin > ctrl.log 2>&1 &
admin() {
    curl -fsS --noproxy '*' -H "Authorization: Bearer $(cat admin)" -H 'Content-Type: application/json' "$@"
}
base=http://192.0.2.2:9080
for _ in {1..60}; do if admin "$base/healthz" >/dev/null 2>&1; then break; fi; sleep .1; done
mesh="$(admin -d '{"name":"edge","ipv4_cidr":"10.77.0.0/24"}' "$base/v1/admin/meshes" | jq -er .mesh_id)"
api="$base/v1/admin/meshes/$mesh"
ticket="$(admin -d '{"max_uses":3}' "$api/tickets" | jq -er .ticket)"
# Local-only forwarding models the controller frontend. Every expose/poll
# still carries a real YipSig made from that node's saved enrolment.
for node in first second; do
    ip netns exec "$node" socat TCP4-LISTEN:9080,bind=127.0.0.1,reuseaddr,fork TCP4:192.0.2.2:9080 > "$node-forward.log" 2>&1 &
done
sleep .2
declare -A daemon
port=44900
for node in edge first second; do
    (( ++port ))
    # Exercise NAT source-port remapping with identical daemon listen ports.
    if [[ ${TEST_SAME_PORT:-0} == 1 ]]; then port=44901; fi
    extra=()
    if [[ $node == edge ]]; then extra=(--endpoint 192.0.2.2:44901); fi
    ip netns exec "$node" "$bin/yipd" --control http://127.0.0.1:9080 --ticket "$ticket" \
        --name "$node" --state "$work/$node.ctrl" --listen "0.0.0.0:$port" "${extra[@]}" > "$node.log" 2>&1 &
    daemon[$node]=$!
    for _ in {1..80}; do [[ -s $node.ctrl ]] && break; sleep .1; done
    jq -e .node_id "$node.ctrl" >/dev/null
done

# The local CA signs the test names. curl checks chain and SAN every time.
openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 1 \
    -subj /CN=yip-edge-test -keyout ca.key -out ca.pem 2>/dev/null
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -subj /CN=first.test -keyout key.pem -out test.csr 2>/dev/null
echo 'subjectAltName=IP:127.0.0.1,DNS:second.test,DNS:pass.test' > extensions
openssl x509 -req -in test.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
    -extfile extensions -out chain.pem 2>/dev/null
for node in first second; do
    mkdir "$node"
    echo "served by $node" > "$node/index.html"
    ip netns exec "$node" python3 -m http.server 8080 --bind 0.0.0.0 --directory "$node" > "$node-service.log" 2>&1 &
done
ip netns exec second openssl s_server -accept 8443 -cert chain.pem -key key.pem -www > pass.log 2>&1 &
solver="${ACME_CHALLENGE:-http-01}"
case "$solver" in
    http-01) challenge='{"type":"http-01","listen":"127.0.0.1:80"}' ;;
    tls-alpn-01) challenge='{"type":"tls-alpn-01"}' ;;
    dns-01)
        cat > hook <<'EOF'
#!/usr/bin/env bash
set -eu
if [[ $1 == present ]]; then printf '%s %s' "$2" "$3" > txt; else rm txt; fi
EOF
        chmod +x hook
        challenge="$(jq -nc --arg hook "$work/hook" '{type:"dns-01",hook:$hook}')" ;;
    *) exit 2 ;;
esac
ip netns exec edge python3 "$fixture" "$solver" > acme.log 2>&1 &
for _ in {1..100}; do
    if ip netns exec edge curl -fsS --noproxy '*' --cacert ca.pem --max-time 1 \
        https://127.0.0.1:9443/directory >/dev/null 2>&1; then break; fi
    sleep .1
done
ip netns exec edge curl -fsS --noproxy '*' --cacert ca.pem --max-time 1 \
    https://127.0.0.1:9443/directory >/dev/null
cat > edge.json <<EOF
{"listen":"0.0.0.0:443","state":"edge.ctrl","device":"yip0",
 "acme":{"directory":"https://127.0.0.1:9443/directory","ca_file":"ca.pem",
         "terms_of_service_agreed":true,"challenge":$challenge,"cache":"cache"},
 "certificates":{"second.test":{"key":"key.pem","chain":"chain.pem"}}}
EOF
ip netns exec edge "$bin/yip-edge" edge.json > ingress.log 2>&1 &
ingress=$!
sleep 1
awk '/VmRSS:/{print "idle_rss_kib=" $2}' "/proc/$ingress/status"

grant() {
    local body
    body="$(jq -nc --arg edge "$(jq -er .node_id edge.ctrl)" --arg origin "$(jq -er .node_id "$2.ctrl")" \
        --arg mode "$3" --argjson port "$4" '{edge:$edge,origin:$origin,mode:$mode,port:$port,oidc:false}')"
    admin -X PUT -d "$body" "$api/edge-grants/$1.test" >/dev/null
}
expose() {
    ip netns exec "$2" "$bin/yip" expose "$3" "$4" --domain "$1.test" --state "$work/$2.ctrl"
}
https() {
    curl --noproxy '*' -fsS --cacert ca.pem --resolve "$1.test:443:192.0.2.2" --max-time 2 "https://$1.test/"
}
install_policy() {
    local policy
    policy="$(jq -nc --argjson auth "$1" --arg e "node:$(jq -er .node_id edge.ctrl)" \
        --arg a "node:$(jq -er .node_id first.ctrl)" --arg b "node:$(jq -er .node_id second.ctrl)" \
        '{grants:[{src:[$e],dst:[$a],ip:["tcp:8080"],oidc:$auth},
         {src:[$e],dst:[$b],ip:["tcp:8080","tcp:8443"]},
         {src:[$a,$b],dst:[$e],ip:["tcp:32768-60999"]}]}')"
    admin -X PUT -d "$policy" "$api/policy" >/dev/null
    sleep 2
}
if [[ ${TEST_POLICY:-0} == 1 ]]; then install_policy false; fi
grant first first http 8080
grant second second http 8080
grant pass second tls 8443
if expose first second http 8080 > denied.log 2>&1; then echo 'wrong node activated route'; exit 1; fi
for node in first second; do
    start=$(date +%s%3N)
    expose "$node" "$node" http 8080
    while (( $(date +%s%3N) - start < 9000 )); do
        if [[ "$(https "$node" 2>/dev/null || true)" == "served by $node" ]]; then break; fi
        sleep .1
    done
    [[ "$(https "$node")" == "served by $node" ]]
    elapsed=$(( $(date +%s%3N) - start ))
    echo "${node}_https_ms=$elapsed"
    (( elapsed < 10000 ))
done
[[ -s cache/first.test && ! -f txt ]]
echo "acme=$solver"
expose pass second tls 8443
sleep 2
[[ "$(https pass)" == *s_server* ]]
echo "sni_passthrough=ok"
if [[ ${TEST_POLICY:-0} == 1 ]]; then
    install_policy true
    if https first >/dev/null 2>&1; then echo "missing OIDC proxy allowed"; exit 1; fi
    [[ "$(https second)" == "served by second" ]]
    install_policy false
    [[ "$(https first)" == "served by first" ]]
    echo "policy_update=ok"
fi
kill "${daemon[first]}"
sleep 1
if https first >/dev/null 2>&1; then echo 'dead origin still reachable'; exit 1; fi
[[ "$(https second)" == "served by second" ]]
echo "other_tenant_after_outage=ok"
admin -X DELETE "$api/edge-grants/second.test" >/dev/null
sleep 2
if https second >/dev/null 2>&1; then echo 'withdrawn grant still served'; exit 1; fi
[[ "$(https pass)" == *s_server* ]]
echo "route_removal=ok"
