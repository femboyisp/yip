#!/usr/bin/env bash
# Provision both hosts for the WAN benchmark: install every contender, build
# yipd on host A (so it links against the hosts' own glibc) and copy it to B,
# apply the same host tuning to both, and record host facts. Tunnels are not
# brought up here: run-wan-bench.sh starts and stops them one at a time.
#
# Usage: ./provision.sh        (uses wan.env; Ubuntu 24.04 hosts with root SSH)
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$SUITE_DIR/lib.sh"
# shellcheck source=loss-lib.sh
. "$SUITE_DIR/loss-lib.sh"

FACTS_FILE="$SUITE_DIR/results/.facts"
mkdir -p "$SUITE_DIR/results"; : > "$FACTS_FILE"
GO_VERSION="${GO_VERSION:-1.24.4}"

# ── base packages + Go toolchain (both hosts, in parallel) ──────────────────
install_base() { # <host-fn>
    "$1" "bash -s $GO_VERSION" <<'REMOTE'
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    iperf3 iputils-ping iproute2 wireguard-tools openvpn n2n mgen sqlite3 mosquitto \
    curl ca-certificates git make build-essential pkg-config cmake clang libclang-dev \
    python3 jq docker.io sysstat gpg socat nftables ethtool >/dev/null
# ifb (the loss sweep's netem device) ships in linux-modules-extra on some kernels.
apt-get install -y -qq --no-install-recommends "linux-modules-extra-$(uname -r)" >/dev/null 2>&1 || true
systemctl disable --now mosquitto >/dev/null 2>&1 || true
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go$1"; then
    rm -rf /usr/local/go
    curl -fsSL "https://go.dev/dl/go$1.linux-amd64.tar.gz" | tar -xz -C /usr/local
fi
REMOTE
}

# Long steps run as detached systemd units on the host, so a dropped SSH
# session (package upgrades restarting services) cannot kill them. The script's
# exit code lands in /root/<unit>.rc; we poll for it, tolerating SSH failures.
remote_job() { # <host-fn> <unit> <timeout-s>; script on stdin
    local h="$1" unit="$2" limit="$3" rc="" t0=$SECONDS
    "$h" "cat > /root/$unit.sh && rm -f /root/$unit.rc && systemctl reset-failed $unit 2>/dev/null; \
          systemd-run --unit=$unit --collect bash -c 'bash /root/$unit.sh > /root/$unit.log 2>&1; echo \$? > /root/$unit.rc' >/dev/null" \
        || { warn "$unit: could not start"; return 1; }
    while (( SECONDS - t0 < limit )); do
        sleep 10
        rc="$("$h" "cat /root/$unit.rc 2>/dev/null" 2>/dev/null)" || continue
        [[ -n "$rc" ]] && break
    done
    "$h" "tail -n 5 /root/$unit.log" >&2 2>/dev/null || true
    [[ "$rc" == 0 ]]
}

# Quiet the host before installing: let cloud-init finish, stop background
# apt runs, and keep needrestart from restarting services (sshd included).
prep_host() { # <host-fn>
    "$1" "cloud-init status --wait >/dev/null 2>&1; \
          systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service 2>/dev/null; \
          systemctl mask unattended-upgrades apt-daily.service apt-daily-upgrade.service >/dev/null 2>&1; \
          mkdir -p /etc/needrestart/conf.d && echo '\$nrconf{restart} = \"l\";' > /etc/needrestart/conf.d/99-yipbench.conf; \
          while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do sleep 2; done; true"
}

install_contenders() { # <host-fn>
    remote_job "$1" yb-contenders 2400 <<'REMOTE'
export HOME=/root
cd /root/yipbench-src
export PATH=/usr/local/go/bin:$PATH
./crates/yip-bench/setup-contenders.sh --all > /root/setup-contenders.log 2>&1
systemctl disable --now zerotier-one >/dev/null 2>&1
./crates/yip-bench/setup-contenders.sh --check
REMOTE
    "$1" "cat /root/yb-contenders.log"
}

ship_source() { # <host-fn>: the exact commit under test, as a tarball
    ( cd "$REPO_ROOT" && git archive --format=tar HEAD ) | "$1" "rm -rf /root/yipbench-src && mkdir -p /root/yipbench-src && tar -x -C /root/yipbench-src"
}

build_yipd() {
    log "building yipd on host A (commit $(cd "$REPO_ROOT" && git rev-parse --short "${YIP_COMMIT:-HEAD}"))"
    remote_job A yb-build 2400 <<'REMOTE' || return 1
set -e
export HOME=/root
if ! command -v cargo >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
fi
. "$HOME/.cargo/env"
cd /root/yipbench-src
cargo build --release -p yipd
install -m 755 target/release/yipd /usr/local/bin/yipd
REMOTE
    A "cat /usr/local/bin/yipd" | B "cat > /usr/local/bin/yipd.new && chmod 755 /usr/local/bin/yipd.new && mv -f /usr/local/bin/yipd.new /usr/local/bin/yipd"
    B "/usr/local/bin/yipd --genkey >/dev/null" || die "yipd does not run on host B"
}

# ── host tuning, applied identically to both hosts ──────────────────────────
# - socket buffer ceilings high enough for every userspace tunnel's requested
#   buffers (yipd asks for 4 MiB);
# - TCP autotuning maximum raised from Linux's 6 MiB, which at ~60 ms RTT caps
#   any single stream near 800 Mbit/s whatever the tunnel;
# - fq qdisc for paced TCP.
TUNE="net.core.rmem_max=67108864 net.core.wmem_max=67108864 net.core.netdev_max_backlog=10000 \
net.ipv4.tcp_rmem=4096:131072:67108864 net.ipv4.tcp_wmem=4096:65536:67108864 net.core.default_qdisc=fq"
tune() { # multi-value settings use ':' between values in TUNE
    for h in A B; do
        "$h" "set -e; for kv in $TUNE; do sysctl -qw \"\${kv%%=*}=\$(tr ':' ' ' <<<\"\${kv#*=}\")\"; done; \
              sysctl -n net.ipv4.tcp_rmem net.core.default_qdisc" >&2 || die "host tuning failed on $h"
    done
    fact host "sysctl=$(tr ' ' ',' <<<"$(echo $TUNE)")"
}

record_host_facts() {
    for h in A B; do
        local f
        f="$("$h" "printf 'instance=%s cpu=\"%s\" vcpus=%s kernel=%s os=\"%s\" cc=%s qdisc=%s iperf3=%s' \
            \"\$(curl -fsS -m 2 -H \"X-aws-ec2-metadata-token: \$(curl -fsS -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')\" http://169.254.169.254/latest/meta-data/instance-type 2>/dev/null || echo unknown)\" \
            \"\$(lscpu | sed -n 's/^Model name: *//p')\" \"\$(nproc)\" \"\$(uname -r)\" \"\$(. /etc/os-release; echo \$PRETTY_NAME)\" \
            \"\$(sysctl -n net.ipv4.tcp_congestion_control)\" \"\$(sysctl -n net.core.default_qdisc)\" \"\$(iperf3 --version | head -1 | awk '{print \$2}')\"")"
        fact "host_${h,,}" "$f"
    done
    fact path "rtt_ms=$(Aq "ping -c 20 -i 0.2 -W 2 $HOST_B | tail -1 | sed -E 's#.*= [0-9.]+/([0-9.]+)/.*#\\1#'")"
}

main() {
    log "waiting for cloud-init and quieting background apt on both hosts"
    prep_host A & prep_host B & wait
    log "shipping source to both hosts"
    ship_source A & ship_source B & wait
    log "installing base packages and Go on both hosts"
    install_base A & install_base B & wait
    # The loss sweep needs ifb, netem and an ingress qdisc: stop now rather
    # than pay for hours of void steps.
    for h in A B; do wl_preflight "$h" || die "host $h can't run the loss sweep (see above)"; done
    log "building yipd on A while both hosts install contenders (several minutes)"
    build_yipd &
    local pb=$!
    if [[ "${SKIP_CONTENDERS:-0}" == 1 ]]; then   # scale run: yipd, wg, iperf3 only
        wait $pb || die "yipd build failed"; tune; record_host_facts; return
    fi
    install_contenders A > "$SUITE_DIR/results/.contenders-a" & local pa=$!
    install_contenders B > "$SUITE_DIR/results/.contenders-b" & local pc=$!
    wait $pb || die "yipd build failed"
    wait $pa $pc || true
    log "contender install status (A):"; cat "$SUITE_DIR/results/.contenders-a" >&2
    log "contender install status (B):"; cat "$SUITE_DIR/results/.contenders-b" >&2
    tune
    record_host_facts
    log "provisioned; facts -> $FACTS_FILE"
}
main "$@"
