# shellcheck shell=bash
# Bring each WAN contender up and down across the two hosts, one at a time.
# Source after lib.sh. Every tunnel gets:
#
#   up_<name>    start it on A and B, set OVL_A / OVL_B (overlay IPs), return 0
#                only if A can reach OVL_B through it
#   down_<name>  stop everything it started (best effort, never fails)
#
# Coordinators (headscale, NetBird management/signal, ZeroTier controller,
# n2n supernode, Nebula lighthouse, OpenZiti controller/router, Netmaker
# server) run on host A. The data path is A<->B over the WAN in every case
# except OpenZiti, which by design forwards through its edge router (on A).
#
# Daemons run as transient systemd units named yb-<tunnel>-<role> so down_*
# can stop exactly what up_* started. Config lives under /etc/yipbench/<tunnel>.
#
# Each up_* also appends "<tunnel> key=value" facts (version, MTU, path kind)
# to $FACTS_FILE so the results say what was actually measured.

TUNNELS=(baseline yip yip-sharded yip-obf yip-quic yip-uring wireguard wireguard-go amneziawg openvpn n2n zerotier tailscale netbird nebula openziti netmaker)

YIP_PORT="${YIP_PORT:-51833}" WG_PORT="${WG_PORT:-51834}" OVPN_PORT="${OVPN_PORT:-51835}"
WGGO_PORT=51836 AWG_PORT=51837 N2N_PORT=7654 NEB_PORT=4242
OVERLAY_MTU="${OVERLAY_MTU:-1380}"
ETC=/etc/yipbench
OVL_A="" OVL_B=""
# Per-run secrets for coordinators that take one (they are reachable only from
# the peer host: aws-up.sh admits nothing else beyond SSH).
ZITI_PW="$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)"
NM_KEY="$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)"
# Hidden in the job log (gh_mask, lib.sh), as is every token below.
declare -F gh_mask >/dev/null && gh_mask "$ZITI_PW" "$NM_KEY"

# run_unit <host-fn> <unit> <cmd...>: start a transient unit on that host.
run_unit() {
    local h="$1" unit="$2"; shift 2
    "$h" "systemctl stop $unit 2>/dev/null; systemctl reset-failed $unit 2>/dev/null; \
          systemd-run --unit=$unit --collect --property=LimitNOFILE=65536 $* >/dev/null"
}

# stop_units <tunnel>: stop all yb-<tunnel>-* units on both hosts.
stop_units() {
    local t="$1"
    for h in Aq Bq; do
        "$h" "for u in \$(systemctl list-units --all --plain --no-legend 'yb-$t-*' | awk '{print \$1}'); do \
                 systemctl stop \$u; systemctl reset-failed \$u 2>/dev/null; done; true" >/dev/null 2>&1
    done
}

# reach <ip>: A can ping <ip> through the overlay (up to ~30 s).
reach() {
    local ip="$1" i
    for i in $(seq 1 30); do
        Aq "ping -c 1 -W 1 $ip >/dev/null 2>&1 && echo ok" | grep -q ok && return 0
        sleep 1
    done
    return 1
}

# mtu_of <host-fn> <dev>
mtu_of() { "${1}q" "cat /sys/class/net/$2/mtu 2>/dev/null"; }

# ip4_of <host-fn> <dev>: first IPv4 on dev, waiting up to 60 s.
ip4_of() {
    local h="$1" dev="$2" i ip=""
    for i in $(seq 1 60); do
        ip="$("${h}q" "ip -o -4 addr show dev $dev 2>/dev/null | awk '{print \$4}' | cut -d/ -f1 | head -1")"
        [[ -n "$ip" ]] && { echo "$ip"; return 0; }
        sleep 1
    done
    return 1
}

# Addressing for the tunnels whose addresses we choose. Tailscale, NetBird,
# ZeroTier and Netmaker are assigned by their controller.
YIP_A=10.77.0.1    YIP_B=10.77.0.2
WG_A=10.77.1.1     WG_B=10.77.1.2
OVPN_A=10.77.2.1   OVPN_B=10.77.2.2
WGGO_A=10.77.3.1   WGGO_B=10.77.3.2
AWG_A=10.77.4.1    AWG_B=10.77.4.2
N2N_A=10.77.5.1    N2N_B=10.77.5.2
NEB_A=10.77.9.1    NEB_B=10.77.9.2
OZ_B=10.77.10.2

# ── baseline (no tunnel) ────────────────────────────────────────────────────
# Tunnel endpoints: the hosts' public IPs, unless EP_A/EP_B say otherwise (the
# single-region scale run uses private IPs inside its placement group).
EP_A="${EP_A:-$HOST_A}" EP_B="${EP_B:-$HOST_B}"

# Coordinators run on host A and are reached by the name yb-coord: 127.0.0.1
# on A, A's address on B. EC2 does not route a host's traffic to its own
# public IP (no hairpin), so A's clients cannot use $HOST_A.
# yb-coord.test: netclient rejects a server name without a dot.
coord_hosts() {
    A "sed -i '/ yb-coord /d; / yb-coord\$/d' /etc/hosts; echo '127.0.0.1 yb-coord yb-coord.test' >> /etc/hosts"
    B "sed -i '/ yb-coord /d; / yb-coord\$/d' /etc/hosts; echo '$EP_A yb-coord yb-coord.test' >> /etc/hosts"
}
up_baseline()   { OVL_A="$EP_A" OVL_B="$EP_B"; fact baseline "path=direct-no-tunnel"; }
down_baseline() { :; }

# ── yip ─────────────────────────────────────────────────────────────────────
_k() { sed -n "s/^$1=//p" <<<"$2"; }
_yip_conf() { # priv pub peerpub peer_ip peer_pq extra-lines pq_seed
    printf 'local_private=%s\nlocal_public=%s\n%slisten=0.0.0.0:%s\ndevice=yb-yip\ndevice_kind=tun\n%s[peer]\npublic_key=%s\nendpoint=%s:%s\npq_public_key=%s\n' \
        "$1" "$2" "${7:+local_pq_seed=$7$'\n'}" "$YIP_PORT" "$6" "$3" "$4" "$YIP_PORT" "$5"
}
# _up_yip <tunnel-name> <extra config lines>
_up_yip() {
    local t="$1" extra="$2" ka kb
    ka="$(A "/usr/local/bin/yipd --genkey")"; kb="$(B "/usr/local/bin/yipd --genkey")"
    _yip_conf "$(_k private "$ka")" "$(_k public "$ka")" "$(_k public "$kb")" "$EP_B" "$(_k pq_public "$kb")" "$extra" "$(_k local_pq_seed "$ka")" \
        | A "mkdir -p $ETC/yip && umask 077 && cat > $ETC/yip/yipd.conf"
    _yip_conf "$(_k private "$kb")" "$(_k public "$kb")" "$(_k public "$ka")" "$EP_A" "$(_k pq_public "$ka")" "$extra" "$(_k local_pq_seed "$kb")" \
        | B "mkdir -p $ETC/yip && umask 077 && cat > $ETC/yip/yipd.conf"
    run_unit A "yb-$t-a" /usr/local/bin/yipd "$ETC/yip/yipd.conf"
    run_unit B "yb-$t-b" /usr/local/bin/yipd "$ETC/yip/yipd.conf"
    A "for i in \$(seq 1 50); do ip link show yb-yip >/dev/null 2>&1 && break; sleep 0.2; done; ip addr add $YIP_A/24 dev yb-yip; ip link set yb-yip up"
    B "for i in \$(seq 1 50); do ip link show yb-yip >/dev/null 2>&1 && break; sleep 0.2; done; ip addr add $YIP_B/24 dev yb-yip; ip link set yb-yip up"
    OVL_A=$YIP_A OVL_B=$YIP_B
    reach "$OVL_B" || return 1
    fact "$t" "version=$(A '/usr/local/bin/yipd --version 2>&1 | head -1') mtu=$(mtu_of A yb-yip) config=$(sed -E 's/^([a-z_]*(psk|key|private|secret)[a-z_]*)=.*/\1=<redacted>/' <<<"${extra:-default}" | tr '\n' ';')"
}
# yip: defaults (one peer -> shards=1 with the threaded pipeline data plane),
# at the same overlay MTU as the other point-to-point tunnels.
up_yip() { _up_yip yip "mtu=$OVERLAY_MTU
"; }
# yip-sharded: yip's multi-core sharded data plane (each inner flow hashed to
# a core-pinned shard, SO_REUSEPORT RX steering), same MTU as the yip row so
# the two rows differ only in the data plane.
# 4 shards leaves the other half of an 8-vCPU host to iperf3 and the kernel.
YIP_SHARDS="${YIP_SHARDS:-4}"
up_yip-sharded() { _up_yip yip-sharded "mtu=$OVERLAY_MTU
shards=$YIP_SHARDS
"; }
down_yip-sharded() { stop_units yip-sharded; Aq "ip link del yb-yip 2>/dev/null"; Bq "ip link del yb-yip 2>/dev/null"; }
down_yip() { stop_units yip; Aq "ip link del yb-yip 2>/dev/null"; Bq "ip link del yb-yip 2>/dev/null"; }

# The yip variants CI benchmarks, each differing from the yip row in one
# setting only: anti-DPI obfuscation, the QUIC transport, and the io_uring and
# AF_XDP I/O drivers.
up_yip-obf() { local psk; psk="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"; gh_mask "$psk"
    _up_yip yip-obf "mtu=$OVERLAY_MTU
obf_psk=$psk
"; }
up_yip-quic() { _up_yip yip-quic "mtu=$OVERLAY_MTU
transport=quic
"; }
up_yip-uring() { _up_yip yip-uring "mtu=$OVERLAY_MTU
driver=uring
"; }
# yip-xdp is not in TUNNELS: on EC2 (ENA) it does not come up, even on one RX
# queue (#529). Run it with ONLY=yip-xdp once that is fixed.
# AF_XDP in generic (skb) mode on the host's WAN interface: cloud NICs do not
# all take a native XDP program, and generic mode runs everywhere.
up_yip-xdp() {
    local ifa
    ifa="$(A "ip -o route get $EP_B" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')"
    [[ -n "$ifa" && "$ifa" == "$(B "ip -o route get $EP_A" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')" ]] \
        || { warn "yip-xdp: hosts' WAN interfaces differ or are unknown"; return 1; }
    # One RX queue: the AF_XDP socket binds one queue, and a packet the NIC
    # hashes to another queue would never reach it. Restored on the way down.
    XDP_IF="$ifa"
    XDP_QA="$(A "ethtool -l $ifa | awk '/^Current/{c=1} c && /^Combined/{print \$2; exit}'")"
    XDP_QB="$(B "ethtool -l $ifa | awk '/^Current/{c=1} c && /^Combined/{print \$2; exit}'")"
    A "ethtool -L $ifa combined 1" && B "ethtool -L $ifa combined 1" \
        || { warn "yip-xdp: cannot set one RX queue on $ifa"; return 1; }
    sleep 2
    _up_yip yip-xdp "mtu=$OVERLAY_MTU
driver=xdp
xdp_ifname=$ifa
xdp_mode=generic
" || return 1
    fact yip-xdp "rx_queues=1 (was ${XDP_QA:-?})"
}
down_yip-obf() { stop_units yip-obf; Aq "ip link del yb-yip 2>/dev/null"; Bq "ip link del yb-yip 2>/dev/null"; }
down_yip-quic() { stop_units yip-quic; Aq "ip link del yb-yip 2>/dev/null"; Bq "ip link del yb-yip 2>/dev/null"; }
down_yip-uring() { stop_units yip-uring; Aq "ip link del yb-yip 2>/dev/null"; Bq "ip link del yb-yip 2>/dev/null"; }
down_yip-xdp() {
    stop_units yip-xdp; Aq "ip link del yb-yip 2>/dev/null"; Bq "ip link del yb-yip 2>/dev/null"
    [[ -n "${XDP_IF:-}" && -n "${XDP_QA:-}" ]] && Aq "ethtool -L $XDP_IF combined $XDP_QA"
    [[ -n "${XDP_IF:-}" && -n "${XDP_QB:-}" ]] && Bq "ethtool -L $XDP_IF combined $XDP_QB"
    sleep 2
}

# ── WireGuard (kernel), wireguard-go and AmneziaWG share one shape ──────────
# _wg_family <tunnel> <tool> <dev> <port> <ipA> <ipB> <create> [extra set args]
# <create> is "kernel:<ip link add cmd>" or "userspace:<daemon path>".
_wg_family() {
    local t="$1" tool="$2" dev="$3" port="$4" ia="$5" ib="$6" create="$7" extra="${8:-}"
    local pa pb
    A "mkdir -p $ETC/$t && umask 077 && $tool genkey > $ETC/$t/key"
    B "mkdir -p $ETC/$t && umask 077 && $tool genkey > $ETC/$t/key"
    pa="$(A "$tool pubkey < $ETC/$t/key")"; pb="$(B "$tool pubkey < $ETC/$t/key")"
    case "$create" in
        userspace:*)
            run_unit A "yb-$t-a" "${create#userspace:}" -f "$dev"
            run_unit B "yb-$t-b" "${create#userspace:}" -f "$dev"
            A "for i in \$(seq 1 50); do ip link show $dev >/dev/null 2>&1 && break; sleep 0.2; done"
            B "for i in \$(seq 1 50); do ip link show $dev >/dev/null 2>&1 && break; sleep 0.2; done" ;;
        kernel:*)
            A "ip link del $dev 2>/dev/null; ${create#kernel:}"
            B "ip link del $dev 2>/dev/null; ${create#kernel:}" ;;
    esac
    A "$tool set $dev private-key $ETC/$t/key listen-port $port $extra peer $pb endpoint $EP_B:$port allowed-ips $ib/32 persistent-keepalive 25 && \
       ip addr add $ia/24 dev $dev && ip link set $dev mtu $OVERLAY_MTU up"
    B "$tool set $dev private-key $ETC/$t/key listen-port $port $extra peer $pa endpoint $EP_A:$port allowed-ips $ia/32 persistent-keepalive 25 && \
       ip addr add $ib/24 dev $dev && ip link set $dev mtu $OVERLAY_MTU up"
    OVL_A=$ia OVL_B=$ib
    reach "$OVL_B" || return 1
    fact "$t" "mtu=$(mtu_of A "$dev")"
}

up_wireguard() {
    _wg_family wireguard wg yb-wg "$WG_PORT" "$WG_A" "$WG_B" "kernel:ip link add yb-wg type wireguard" || return 1
    fact wireguard "version=kernel-$(Aq 'uname -r')"
}
down_wireguard() { Aq "ip link del yb-wg 2>/dev/null"; Bq "ip link del yb-wg 2>/dev/null"; }

up_wireguard-go() {
    _wg_family wireguard-go wg yb-wggo "$WGGO_PORT" "$WGGO_A" "$WGGO_B" "userspace:/usr/local/bin/wireguard-go" || return 1
    fact wireguard-go "version=$(Aq '/usr/local/bin/wireguard-go --version 2>&1 | head -1')"
}
down_wireguard-go() { stop_units wireguard-go; Aq "ip link del yb-wggo 2>/dev/null"; Bq "ip link del yb-wggo 2>/dev/null"; }

# AmneziaWG junk-packet and header obfuscation parameters (same on both ends).
AWG_PARAMS="jc 4 jmin 40 jmax 70 s1 15 s2 20 h1 1000000001 h2 1000000002 h3 1000000003 h4 1000000004"
up_amneziawg() {
    _wg_family amneziawg awg yb-awg "$AWG_PORT" "$AWG_A" "$AWG_B" "userspace:/usr/local/bin/amneziawg-go" "$AWG_PARAMS" || return 1
    fact amneziawg "version=$(Aq '/usr/local/bin/amneziawg-go --version 2>&1 | head -1') params=jc4,jmin40,jmax70,s1=15,s2=20"
}
down_amneziawg() { stop_units amneziawg; Aq "ip link del yb-awg 2>/dev/null"; Bq "ip link del yb-awg 2>/dev/null"; }

# ── OpenVPN (static key, UDP, AES-256-GCM) ──────────────────────────────────
_ovpn() { # host-fn local remote remote-host tls-role peer-fingerprint [dco flag]
    run_unit "$1" "yb-openvpn-${1,,}" openvpn ${7:-} --dev yb-ovpn --dev-type tun --proto udp \
        --lport "$OVPN_PORT" --rport "$OVPN_PORT" --remote "$4" --ifconfig "$2" "$3" \
        "--$5" --dh none --cert "$ETC/openvpn/cert.pem" --key "$ETC/openvpn/key.pem" \
        --peer-fingerprint "$6" --data-ciphers AES-256-GCM --tun-mtu "$OVERLAY_MTU" \
        --ping 10 --verb 1
}
# OpenVPN 2.6's recommended peer-to-peer mode: TLS with a self-signed
# certificate on each side, each pinning the other's by fingerprint
# (static-key mode is deprecated and gone from 2.7).
_ovpn_cert() { # host-fn → prints the certificate's SHA-256 fingerprint
    "$1" "mkdir -p $ETC/openvpn && cd $ETC/openvpn && { test -f cert.pem || \
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout key.pem -out cert.pem -days 30 -subj /CN=yb-${1,,} 2>/dev/null; } && \
        chmod 600 key.pem && openssl x509 -in cert.pem -noout -fingerprint -sha256 | cut -d= -f2"
}
# OpenVPN 2.6 moves the data channel into the kernel (DCO) when the ovpn-dco
# module is there, which changes what is measured. The matrix runs it in user
# space, as the runs before: --disable-dco where this OpenVPN knows the option
# (older ones have no DCO), and the device read back: a DCO device fails the
# start rather than being measured as something else.
# ovpn_dco_flag <host-fn>: "--disable-dco" if that host's OpenVPN takes it.
ovpn_dco_flag() { "${1}q" "openvpn --help 2>&1" | grep -q -- '--disable-dco' && echo --disable-dco; true; }
# ovpn_dco_state <host-fn>: on if yb-ovpn is a kernel (DCO) device, off if a
# tun device, NA if it can't tell.
ovpn_dco_state() {
    "${1}q" "ip -d link show yb-ovpn 2>/dev/null" | awk 'NR > 1 && /(^|[[:space:]])tun type tun/ { t = 1 }
        NR > 1 && /(^|[[:space:]])ovpn(-dco)?([[:space:]]|$)/ { d = 1 }
        END { print d ? "on" : (t ? "off" : "NA") }'
}
up_openvpn() {
    local fp_a fp_b fa fb sa sb
    fp_a=$(_ovpn_cert A) && fp_b=$(_ovpn_cert B) || return 1
    fa="$(ovpn_dco_flag A)"; fb="$(ovpn_dco_flag B)"
    _ovpn A "$OVPN_A" "$OVPN_B" "$HOST_B" tls-server "$fp_b" "$fa"
    _ovpn B "$OVPN_B" "$OVPN_A" "$HOST_A" tls-client "$fp_a" "$fb"
    OVL_A=$OVPN_A OVL_B=$OVPN_B
    reach "$OVL_B" || return 1
    sa="$(ovpn_dco_state A)"; sb="$(ovpn_dco_state B)"
    if [[ "$sa" != off || "$sb" != off ]]; then
        warn "openvpn: data channel offload (DCO) is not off (A=$sa B=$sb); not measuring it as user-space OpenVPN"
        return 1
    fi
    fact openvpn "version=$(Aq 'openvpn --version | head -1 | cut -d" " -f1-2') mtu=$(mtu_of A yb-ovpn) cipher=AES-256-GCM mode=p2p-tls-peer-fingerprint dco=off-userspace($( [[ -n "$fa" ]] && echo disable-dco || echo no-dco-in-this-version)),read-back-tun"
}
down_openvpn() { stop_units openvpn; }

# ── n2n (supernode on A, edges on A and B, P2P between edges) ───────────────
up_n2n() {
    run_unit A yb-n2n-sn supernode -f -p "$N2N_PORT"
    sleep 1
    run_unit A yb-n2n-a edge -f -d yb-n2n -a "$N2N_A" -c yipbench -k benchpass -l "127.0.0.1:$N2N_PORT" -M "$OVERLAY_MTU"
    run_unit B yb-n2n-b edge -f -d yb-n2n -a "$N2N_B" -c yipbench -k benchpass -l "$HOST_A:$N2N_PORT" -M "$OVERLAY_MTU"
    OVL_A=$N2N_A OVL_B=$N2N_B
    reach "$OVL_B" || return 1
    fact n2n "version=$(Aq "dpkg-query -W -f='\${Version}' n2n 2>/dev/null || echo built-from-source") mtu=$(mtu_of A yb-n2n)"
}
down_n2n() { stop_units n2n; }

# ── ZeroTier (controller on A, ZeroTier's public roots for discovery) ───────
up_zerotier() {
    local h na nb tok net da db path
    for h in A B; do "$h" "systemctl start zerotier-one && for i in \$(seq 1 60); do zerotier-cli info 2>/dev/null | grep -q ONLINE && break; sleep 1; done"; done
    na="$(A "zerotier-cli info | awk '{print \$3}'")"; nb="$(B "zerotier-cli info | awk '{print \$3}'")"
    tok="$(A "cat /var/lib/zerotier-one/authtoken.secret")"; gh_mask "$tok"
    net="${na}ffffff"
    A "curl -fsS -H 'X-ZT1-Auth: $tok' -X POST -d '{\"name\":\"yipbench\",\"private\":true,\"v4AssignMode\":{\"zt\":true},\"routes\":[{\"target\":\"10.77.6.0/24\"}],\"ipAssignmentPools\":[{\"ipRangeStart\":\"10.77.6.1\",\"ipRangeEnd\":\"10.77.6.254\"}]}' \
       http://127.0.0.1:9993/controller/network/$net >/dev/null"
    A "zerotier-cli join $net >/dev/null"; B "zerotier-cli join $net >/dev/null"
    sleep 3
    for n in "$na" "$nb"; do
        A "curl -fsS -H 'X-ZT1-Auth: $tok' -X POST -d '{\"authorized\":true}' http://127.0.0.1:9993/controller/network/$net/member/$n >/dev/null"
    done
    ZT_NET="$net"
    da="$(A "for i in \$(seq 1 60); do d=\$(ip -o link | awk -F': ' '{print \$2}' | grep '^zt' | head -1); [ -n \"\$d\" ] && { echo \$d; break; }; sleep 1; done")"
    db="$(B "for i in \$(seq 1 60); do d=\$(ip -o link | awk -F': ' '{print \$2}' | grep '^zt' | head -1); [ -n \"\$d\" ] && { echo \$d; break; }; sleep 1; done")"
    [[ -n "$da" && -n "$db" ]] || return 1
    OVL_A="$(ip4_of A "$da")" || return 1
    OVL_B="$(ip4_of B "$db")" || return 1
    reach "$OVL_B" || return 1
    # Wait (up to 60 s) for a direct link: a relayed one measures the relay.
    for _ in $(seq 1 30); do
        path="$(Aq "zerotier-cli peers | awk -v n=$nb '\$1==n {print tolower(\$5)}'")"
        [[ "$path" == direct ]] && break
        ping_once "$OVL_B"; sleep 2
    done
    fact zerotier "version=$(Aq 'zerotier-cli -v') mtu=$(mtu_of A "$da") path=${path:-unknown}"
}
down_zerotier() {
    [[ -n "${ZT_NET:-}" ]] && { Aq "zerotier-cli leave $ZT_NET >/dev/null"; Bq "zerotier-cli leave $ZT_NET >/dev/null"; }
    Aq "systemctl stop zerotier-one"; Bq "systemctl stop zerotier-one"
}

# ── Tailscale (headscale on A; Tailscale's public DERP map, as a real tailnet uses) ─
up_tailscale() {
    coord_hosts
    local key h path=""
    A "mkdir -p $ETC/headscale /var/lib/headscale && rm -f /var/lib/headscale/db.sqlite && cat > $ETC/headscale/config.yaml" <<EOF
server_url: http://yb-coord:8080
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9090
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: false
  urls:
    - https://controlplane.tailscale.com/derpmap/default
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
noise:
  private_key_path: /var/lib/headscale/noise_private.key
unix_socket: /var/run/headscale.sock
EOF
    run_unit A yb-tailscale-hs headscale serve -c "$ETC/headscale/config.yaml"
    A "for i in \$(seq 1 30); do [ -S /var/run/headscale.sock ] && break; sleep 0.5; done; \
       headscale -c $ETC/headscale/config.yaml users create bench >/dev/null 2>&1; true"
    key="$(A "headscale -c $ETC/headscale/config.yaml preauthkeys create --user bench --reusable --expiration 2h 2>/dev/null \
              || headscale -c $ETC/headscale/config.yaml preauthkeys create --user 1 --reusable --expiration 2h" | tail -1)"; gh_mask "$key"
    for h in A B; do
        run_unit "$h" "yb-tailscale-${h,,}" tailscaled --state=/var/lib/yb-tailscale.state --socket=/run/yb-tailscale.sock --tun=yb-ts
        "$h" "sleep 2; timeout 90 tailscale --socket=/run/yb-tailscale.sock up --login-server=http://yb-coord:8080 --auth-key=$key \
              --accept-dns=false --accept-routes=false --hostname=yb-${h,,} >/dev/null"
    done
    OVL_A="$(A 'tailscale --socket=/run/yb-tailscale.sock ip -4')" OVL_B="$(B 'tailscale --socket=/run/yb-tailscale.sock ip -4')"
    reach "$OVL_B" || return 1
    # Wait for the direct path to replace DERP before measuring.
    for _ in $(seq 1 30); do
        path="$(Aq "tailscale --socket=/run/yb-tailscale.sock ping -c 1 $OVL_B 2>&1 | grep -oE 'via [^ ]+' | head -1")"
        [[ "$path" == via\ [0-9]* ]] && break
        sleep 1
    done
    case "$path" in via\ DERP*) path=derp-relay ;; via\ [0-9]*) path=direct ;; *) path=unknown ;; esac
    fact tailscale "version=$(Aq 'tailscale version | head -1') mtu=$(mtu_of A yb-ts) path=$path"
}
down_tailscale() {
    Aq "tailscale --socket=/run/yb-tailscale.sock logout >/dev/null 2>&1"; Bq "tailscale --socket=/run/yb-tailscale.sock logout >/dev/null 2>&1"
    stop_units tailscale; Aq "rm -f /var/lib/yb-tailscale.state"; Bq "rm -f /var/lib/yb-tailscale.state"
}

# ── NetBird (management + signal on A, public STUN for ICE) ─────────────────
up_netbird() {
    coord_hosts
    local h path
    A "mkdir -p $ETC/netbird/data && rm -f $ETC/netbird/data/*.db && cp -f /usr/local/share/netbird-geo/* $ETC/netbird/data/ 2>/dev/null; true"
    A "cat > $ETC/netbird/management.json" <<EOF
{
  "Stuns": [{"Proto": "udp", "URI": "stun:stun.l.google.com:19302"}],
  "Signal": {"Proto": "http", "URI": "yb-coord:10000"},
  "EmbeddedIdP": {"Enabled": true, "Issuer": "http://yb-coord:8080"},
  "Datadir": "$ETC/netbird/data"
}
EOF
    run_unit A yb-netbird-sig netbird-signal run --port 10000
    # The first start creates the schema; then seed an account, policy and setup key.
    run_unit A yb-netbird-mgmt netbird-mgmt management --config "$ETC/netbird/management.json" --datadir "$ETC/netbird/data" --port 8080 --metrics-port 9099
    A "for i in \$(seq 1 60); do [ -f $ETC/netbird/data/store.db ] && break; sleep 0.5; done; sleep 2; systemctl stop yb-netbird-mgmt"
    A "sqlite3 $ETC/netbird/data/store.db" <<'SQL'
INSERT INTO accounts (id, created_by, created_at, domain, domain_category, is_domain_primary_account, network_identifier, network_net, network_net_v6, settings_peer_login_expiration_enabled, settings_groups_propagation_enabled, settings_lazy_connection_enabled, settings_ipv6_enabled_groups)
VALUES ('acc_bench', 'usr_bench', datetime('now'), 'netbird.selfhosted', 'private', 1, 'net_bench', '{"IP":"100.64.0.0","Mask":"//8AAA=="}', '{"IP":"fd00:4e42::","Mask":"//////////8AAAAAAAAAAA=="}', 0, 1, 0, '["grp_all"]');
INSERT INTO users (id, account_id, role, is_service_user, non_deletable, created_at, issued)
VALUES ('usr_bench', 'acc_bench', 'owner', 0, 1, datetime('now'), 'api');
INSERT INTO "groups" (id, account_id, public_id, name, issued) VALUES ('grp_all', 'acc_bench', 'grp_all_pub', 'All', 'api');
INSERT INTO policies (id, public_id, account_id, name, description, enabled) VALUES ('pol_bench', 'pol_bench_pub', 'acc_bench', 'Default mesh', 'All to All', 1);
INSERT INTO policy_rules (id, policy_id, name, description, enabled, action, destinations, sources, bidirectional, protocol)
VALUES ('rule_bench', 'pol_bench', 'Rule 1', 'All to All', 1, 'accept', '["grp_all"]', '["grp_all"]', 1, 'all');
INSERT INTO setup_keys (id, account_id, key, key_secret, name, type, created_at, expires_at, revoked, usage_limit, ephemeral, auto_groups)
VALUES ('key_bench', 'acc_bench', 'mewqgKYulb4neyT85tvUyw1QzCAhxDjA9+5h7WeAysw=', 'A1B2C****', 'Bench Key', 'reusable', datetime('now'), datetime('now', '+1 day'), 0, 0, 0, '["grp_all"]');
SQL
    run_unit A yb-netbird-mgmt netbird-mgmt management --config "$ETC/netbird/management.json" --datadir "$ETC/netbird/data" --port 8080 --metrics-port 9099
    A "for i in \$(seq 1 60); do ss -tln | grep -q ':8080 ' && break; sleep 0.5; done"
    for h in A B; do
        "$h" "mkdir -p $ETC/netbird/client"
        run_unit "$h" "yb-netbird-${h,,}" netbird service run --config "$ETC/netbird/client/config.json" --daemon-addr unix:///run/yb-netbird.sock
        "$h" "for i in \$(seq 1 40); do [ -S /run/yb-netbird.sock ] && break; sleep 0.25; done; \
              for i in \$(seq 1 10); do timeout 10 netbird up --daemon-addr unix:///run/yb-netbird.sock --management-url http://yb-coord:8080 \
                  --setup-key A1B2C3D4-E5F6-7890-ABCD-EF1234567890 --disable-dns --disable-firewall >/dev/null 2>&1 && break; sleep 1; done"
    done
    OVL_A="$(ip4_of A wt0)" || return 1
    OVL_B="$(ip4_of B wt0)" || return 1
    reach "$OVL_B" || return 1
    # Wait (up to 60 s) for a direct (P2P) link: a relayed one measures the relay.
    for _ in $(seq 1 30); do
        path="$(Aq "netbird status --daemon-addr unix:///run/yb-netbird.sock -d 2>/dev/null | grep -m1 -i 'connection type' | awk -F': ' '{print \$2}'")"
        [[ "${path,,}" == p2p ]] && break
        ping_once "$OVL_B"; sleep 2
    done
    fact netbird "version=$(Aq 'netbird version') mtu=$(mtu_of A wt0) path=${path:-unknown}"
}
down_netbird() {
    Aq "netbird down --daemon-addr unix:///run/yb-netbird.sock >/dev/null 2>&1"; Bq "netbird down --daemon-addr unix:///run/yb-netbird.sock >/dev/null 2>&1"
    stop_units netbird; Aq "ip link del wt0 2>/dev/null; rm -rf $ETC/netbird/client"; Bq "ip link del wt0 2>/dev/null; rm -rf $ETC/netbird/client"
}

# ── Nebula (lighthouse on A) ────────────────────────────────────────────────
_neb_conf() { # <name> <am_lighthouse> <static_host_map body> <lighthouse hosts>
    cat <<EOF
pki: {ca: $ETC/nebula/ca.crt, cert: $ETC/nebula/$1.crt, key: $ETC/nebula/$1.key}
static_host_map: {$3}
lighthouse: {am_lighthouse: $2, interval: 10, hosts: [$4]}
listen: {host: 0.0.0.0, port: $NEB_PORT}
punchy: {punch: true}
tun: {dev: yb-neb, mtu: $OVERLAY_MTU, tx_queue: 10000}
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound: [{port: any, proto: any, host: any}]
EOF
}
up_nebula() {
    local f
    A "mkdir -p $ETC/nebula && cd $ETC/nebula && rm -f ca.* a.* b.* && nebula-cert ca -name yipbench -duration 24h && \
       for n in a b; do ip=\$([ \$n = a ] && echo $NEB_A || echo $NEB_B); \
         nebula-cert sign -name \$n -networks \$ip/24 -out-crt \$n.crt -out-key \$n.key 2>/dev/null \
         || nebula-cert sign -name \$n -ip \$ip/24 -out-crt \$n.crt -out-key \$n.key; done"
    B "mkdir -p $ETC/nebula"
    for f in ca.crt b.crt b.key; do A "cat $ETC/nebula/$f" | B "cat > $ETC/nebula/$f"; done
    _neb_conf a true "" "" | A "cat > $ETC/nebula/config.yaml"
    _neb_conf b false "\"$NEB_A\": [\"$HOST_A:$NEB_PORT\"]" "\"$NEB_A\"" | B "cat > $ETC/nebula/config.yaml"
    run_unit A yb-nebula-a nebula -config "$ETC/nebula/config.yaml"
    run_unit B yb-nebula-b nebula -config "$ETC/nebula/config.yaml"
    OVL_A=$NEB_A OVL_B=$NEB_B
    B "for i in \$(seq 1 30); do ping -c 1 -W 1 $NEB_A >/dev/null 2>&1 && break; sleep 1; done"
    reach "$OVL_B" || return 1
    fact nebula "version=$(Aq 'nebula -version 2>&1 | head -1') mtu=$(mtu_of A yb-neb)"
}
down_nebula() { stop_units nebula; }

# ── OpenZiti (controller + edge router on A; tunnelers on A and B) ──────────
# iperf3 on A dials OZ_B. A's tunneler intercepts it, the edge router on A
# carries it to B's tunneler, which binds the service and forwards to OZ_B on
# B. ICMP does not cross OpenZiti, so its ping-based rows are NA.
up_openziti() {
    local home=/var/lib/yb-ziti ok=""
    A "rm -rf $home && mkdir -p $home && { grep -q ziti-ctrl.local /etc/hosts || echo \"\$(hostname -I | awk '{print \$1}') ziti-ctrl.local\" >> /etc/hosts; }"
    B "{ grep -q ziti-ctrl.local /etc/hosts || echo '$HOST_A ziti-ctrl.local' >> /etc/hosts; }; ip addr add $OZ_B/32 dev lo 2>/dev/null; true"
    run_unit A yb-openziti-qs env ZITI_HOME=$home ziti edge quickstart --home $home --ctrl-address ziti-ctrl.local --ctrl-port 1280 \
        --router-address ziti-ctrl.local --router-port 3022 --username admin --password "$ZITI_PW"
    A "for i in \$(seq 1 120); do ziti edge login ziti-ctrl.local:1280 -u admin -p $ZITI_PW -y >/dev/null 2>&1 && break; sleep 1; done"
    A "set -e; cd $home; \
       ziti edge create identity yb-a -a dialer -o a.jwt; ziti edge enroll a.jwt -o a.json; \
       ziti edge create identity yb-b -a binder -o b.jwt; ziti edge enroll b.jwt -o b.json; \
       ziti edge create config yb-int intercept.v1 '{\"protocols\":[\"tcp\",\"udp\"],\"addresses\":[\"$OZ_B\"],\"portRanges\":[{\"low\":1,\"high\":65535}]}'; \
       ziti edge create config yb-host host.v1 '{\"forwardProtocol\":true,\"allowedProtocols\":[\"tcp\",\"udp\"],\"address\":\"$OZ_B\",\"forwardPort\":true,\"allowedPortRanges\":[{\"low\":1,\"high\":65535}]}'; \
       ziti edge create service yb-svc --configs yb-int,yb-host; \
       ziti edge create service-policy yb-dial Dial --service-roles @yb-svc --identity-roles '#dialer'; \
       ziti edge create service-policy yb-bind Bind --service-roles @yb-svc --identity-roles '#binder'" >/dev/null
    A "cat $home/b.json" | B "mkdir -p $home && cat > $home/b.json"
    run_unit A yb-openziti-ta ziti-edge-tunnel run -i "$home/a.json"
    run_unit B yb-openziti-tb ziti-edge-tunnel run -i "$home/b.json"
    OVL_A="" OVL_B=$OZ_B
    for _ in $(seq 1 60); do
        ok="$(Aq "timeout 5 iperf3 -c $OZ_B -p 5201 -t 1 >/dev/null 2>&1 && echo ok")"
        [[ "$ok" == ok ]] && break
        sleep 1
    done
    [[ "$ok" == ok ]] || return 1
    fact openziti "version=$(Aq 'ziti version 2>/dev/null | head -1') tunneler=$(Aq 'ziti-edge-tunnel version 2>/dev/null | head -1') path=via-edge-router-on-A icmp=not-carried"
}
down_openziti() { stop_units openziti; Bq "ip addr del $OZ_B/32 dev lo 2>/dev/null"; }

# ── Netmaker (server + mosquitto on A, netclient on A and B) ────────────────
up_netmaker() {
    coord_hosts
    local d=$ETC/netmaker tok h crt
    # netmaker keeps its database in /data whatever the config says.
    A "systemctl stop yb-netmaker-srv yb-netmaker-mq yb-netmaker-tls 2>/dev/null; mkdir -p $d && rm -f /data/netmaker.db* && printf 'listener 1883 0.0.0.0\nallow_anonymous true\n' > $d/mosquitto.conf"
    run_unit A yb-netmaker-mq mosquitto -c "$d/mosquitto.conf"
    A "cat > $d/netmaker.yaml" <<EOF
server:
  server: "yb-coord.test"
  apiconn: "yb-coord.test:443"
  apihost: "yb-coord.test"
  apiport: "8081"
  broker: "mqtt://yb-coord.test:1883"
  serverbrokerendpoint: "mqtt://127.0.0.1:1883"
  mqport: "1883"
  brokertype: "mosquitto"
  masterkey: "$NM_KEY"
  sqltype: "sqlite3"
  sqldbpath: "$d/netmaker.db"
  dnsmode: "off"
  telemetry: "off"
EOF
    run_unit A yb-netmaker-srv env SQL_TYPE=sqlite3 SQL_DB_PATH=$d/netmaker.db SERVER_HOST=yb-coord.test SERVER_NAME=yb-coord.test \
        PUBLIC_IP=$HOST_A API_PORT=8081 BROKER_ENDPOINT=mqtt://yb-coord.test:1883 SERVER_BROKER_ENDPOINT=mqtt://127.0.0.1:1883 \
        TELEMETRY=off MASTER_KEY=$NM_KEY netmaker -c "$d/netmaker.yaml"
    # netclient talks to the API only over HTTPS on 443: a throwaway cert,
    # trusted on both hosts, with socat in front of the plain-HTTP API.
    A "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=yb-coord.test \
         -addext subjectAltName=DNS:yb-coord.test -keyout $d/tls.key -out $d/tls.crt 2>/dev/null && \
       cat $d/tls.key $d/tls.crt > $d/tls.pem && chmod 600 $d/tls.key $d/tls.pem"
    crt="$(A "cat $d/tls.crt")"
    for h in A B; do printf '%s\n' "$crt" | "$h" "cat > /usr/local/share/ca-certificates/yb-coord.crt && update-ca-certificates >/dev/null 2>&1"; done
    run_unit A yb-netmaker-tls socat OPENSSL-LISTEN:443,reuseaddr,fork,cert=$d/tls.pem,verify=0 TCP:127.0.0.1:8081
    A "for i in \$(seq 1 60); do curl -fsS http://127.0.0.1:8081/api/server/status >/dev/null 2>&1 && break; sleep 1; done"
    A "curl -fsS -X POST http://127.0.0.1:8081/api/networks -H 'Authorization: Bearer $NM_KEY' -H 'Content-Type: application/json' \
       -d '{\"netid\":\"yipbench\",\"addressrange\":\"10.77.11.0/24\"}' >/dev/null"
    tok="$(A "curl -fsS -X POST http://127.0.0.1:8081/api/v1/enrollment-keys -H 'Authorization: Bearer $NM_KEY' -H 'Content-Type: application/json' \
       -d '{\"type\":2,\"uses_remaining\":2,\"networks\":[\"yipbench\"],\"unlimited\":false,\"tags\":[\"yb-bench-key\"]}' | python3 -c 'import sys,json; print(json.load(sys.stdin)[\"token\"])'")"; gh_mask "$tok"
    # (creating the network already made a key tagged "yipbench"; tags are unique)
    # A host left joined to an earlier run's server refuses the new tenant: wipe it.
    for h in A B; do "$h" "systemctl stop netclient 2>/dev/null; rm -rf /etc/netclient; mkdir -p $d && netclient join -t $tok > $d/join.log 2>&1; true"
        # the release binary installs no service: run its daemon as our unit
        run_unit "$h" yb-netmaker-nc netclient daemon
    done
    OVL_A="$(ip4_of A netmaker)" || return 1
    OVL_B="$(ip4_of B netmaker)" || return 1
    reach "$OVL_B" || return 1
    fact netmaker "version=$(Aq 'netclient --version 2>&1 | head -1') mtu=$(mtu_of A netmaker)"
}
down_netmaker() {
    stop_units netmaker
    for h in Aq Bq; do "$h" "ip link del netmaker 2>/dev/null; rm -rf /etc/netclient; true"; done
    for h in A B; do "$h" "rm -f /usr/local/share/ca-certificates/yb-coord.crt; update-ca-certificates --fresh >/dev/null 2>&1; true"; done
}

# up_tunnel / down_tunnel <name>
ping_once() { Aq "ping -c 1 -W 1 $1 >/dev/null 2>&1"; }
up_tunnel()   { OVL_A="" OVL_B=""; "up_$1"; }
down_tunnel() { "down_$1" >/dev/null 2>&1 || true; }
