#!/usr/bin/env bash
# setup-contenders.sh — Turnkey helper to install or build optional benchmark contenders:
#   wireguard-go, AmneziaWG, ZeroTier, Tailscale (with Headscale coordinator), NetBird, Nebula,
#   and UDPspeeder.
#
# Usage:
#   sudo ./setup-contenders.sh --all
#   sudo ./setup-contenders.sh --wireguard-go
#   sudo ./setup-contenders.sh --amneziawg
#   sudo ./setup-contenders.sh --zerotier
#   sudo ./setup-contenders.sh --tailscale
#   sudo ./setup-contenders.sh --netbird
#   sudo ./setup-contenders.sh --nebula
#   sudo ./setup-contenders.sh --udpspeeder
#   ./setup-contenders.sh --check
set -euo pipefail

TARGET_BIN_DIR="/usr/local/bin"

# Discover Go toolchain if not in PATH (e.g. running under bare sudo or CI)
if ! command -v go >/dev/null 2>&1; then
    for candidate in /usr/local/go/bin/go /usr/lib/go/bin/go /home/runner/go/bin/go /opt/hostedtoolcache/go/*/x64/bin/go; do
        if [ -x "$candidate" ]; then
            export PATH="$(dirname "$candidate"):$PATH"
            break
        fi
    done
fi

log() { echo -e "\033[1;34m[setup-contenders]\033[0m $*"; }
warn() { echo -e "\033[1;33m[setup-contenders:WARN]\033[0m $*"; }
err() { echo -e "\033[1;31m[setup-contenders:ERROR]\033[0m $*" >&2; exit 1; }

# pkg_install <tool> <package>...: install with the system package manager,
# retrying a brief mirror failure (3 attempts, 10 s apart). The output is
# kept and printed if <tool> is still missing afterwards, so a later
# "binary missing" has a reason next to it.
pkg_install() {
    local tool=$1 out attempt
    shift
    out="$(mktemp /tmp/pkg-install.XXXXXX)"
    for attempt in 1 2 3; do
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq >>"$out" 2>&1 &&
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >>"$out" 2>&1 && break
        elif command -v xbps-install >/dev/null 2>&1; then
            xbps-install -Sy "$@" >>"$out" 2>&1 && break
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q "$@" >>"$out" 2>&1 && break
        elif command -v pacman >/dev/null 2>&1; then
            pacman -Sy --noconfirm "$@" >>"$out" 2>&1 && break
        else
            echo "no supported package manager" >>"$out"
            break
        fi
        if [ "$attempt" -lt 3 ]; then
            warn "installing $* failed (attempt $attempt of 3); retrying in 10 s"
            sleep 10
        fi
    done
    if ! command -v "$tool" >/dev/null 2>&1; then
        warn "$tool is still missing after installing $*; package manager output:"
        sed 's/^/    /' "$out"
    fi
    rm -f "$out"
}

check_status() {
    log "Checking contender tool availability:"
    printf "  %-12s : " "WireGuard"
    command -v wg >/dev/null 2>&1 && echo "INSTALLED ($(which wg))" || echo "MISSING"
    printf "  %-12s : " "WireGuard-Go"
    command -v wireguard-go >/dev/null 2>&1 && echo "INSTALLED ($(which wireguard-go))" || echo "MISSING"
    printf "  %-12s : " "OpenVPN"
    command -v openvpn >/dev/null 2>&1 && echo "INSTALLED ($(which openvpn))" || echo "MISSING"
    printf "  %-12s : " "n2n"
    (command -v edge >/dev/null 2>&1 && command -v supernode >/dev/null 2>&1) && echo "INSTALLED ($(which edge))" || echo "MISSING"
    printf "  %-12s : " "AmneziaWG"
    (command -v awg >/dev/null 2>&1 && (command -v amneziawg-go >/dev/null 2>&1 || modprobe amneziawg 2>/dev/null)) && echo "INSTALLED ($(which awg))" || echo "MISSING"
    printf "  %-12s : " "ZeroTier"
    command -v zerotier-one >/dev/null 2>&1 && echo "INSTALLED ($(which zerotier-one))" || echo "MISSING"
    printf "  %-12s : " "Tailscale"
    (command -v tailscaled >/dev/null 2>&1 && command -v headscale >/dev/null 2>&1) && echo "INSTALLED" || echo "MISSING"
    printf "  %-12s : " "NetBird"
    (command -v netbird >/dev/null 2>&1 && command -v netbird-mgmt >/dev/null 2>&1 && command -v netbird-signal >/dev/null 2>&1) && echo "INSTALLED ($(which netbird))" || (command -v netbird >/dev/null 2>&1 && echo "CLIENT-ONLY ($(which netbird))" || echo "MISSING")
    printf "  %-12s : " "Nebula"
    (command -v nebula >/dev/null 2>&1 && command -v nebula-cert >/dev/null 2>&1) && echo "INSTALLED ($(which nebula))" || echo "MISSING"
    printf "  %-12s : " "OpenZiti"
    (command -v ziti >/dev/null 2>&1 && command -v ziti-edge-tunnel >/dev/null 2>&1) && echo "INSTALLED ($(which ziti-edge-tunnel))" || echo "MISSING"
    printf "  %-12s : " "UDPspeeder"
    command -v speederv2 >/dev/null 2>&1 && echo "INSTALLED ($(which speederv2))" || echo "MISSING"
    printf "  %-12s : " "Netmaker"
    (command -v netmaker >/dev/null 2>&1 && command -v netclient >/dev/null 2>&1) && echo "INSTALLED ($(which netclient))" || (command -v netclient >/dev/null 2>&1 && echo "CLIENT-ONLY ($(which netclient))" || echo "MISSING")
}

setup_wireguard_go() {
    log "Building wireguard-go..."
    if ! command -v go >/dev/null 2>&1; then err "Go toolchain required to build wireguard-go"; fi
    GOBIN="$TARGET_BIN_DIR" go install golang.zx2c4.com/wireguard@latest || warn "wireguard-go compile failed"
    if [ -f "$TARGET_BIN_DIR/wireguard" ] && [ ! -f "$TARGET_BIN_DIR/wireguard-go" ]; then
        ln -sf "$TARGET_BIN_DIR/wireguard" "$TARGET_BIN_DIR/wireguard-go" 2>/dev/null || cp -f "$TARGET_BIN_DIR/wireguard" "$TARGET_BIN_DIR/wireguard-go" 2>/dev/null || true
    fi
    log "wireguard-go setup step complete."
}

setup_amneziawg() {
    log "Building AmneziaWG (amneziawg-go & awg-tools)..."
    if ! command -v go >/dev/null 2>&1; then err "Go toolchain required to build AmneziaWG"; fi
    local tmp; tmp="$(mktemp -d /tmp/build-awg.XXXXXX)"
    pushd "$tmp" >/dev/null
    log "Compiling amneziawg-go..."
    GOBIN="$TARGET_BIN_DIR" go install github.com/amnezia-vpn/amneziawg-go@latest || warn "amneziawg-go compile failed"
    log "Cloning and building awg CLI tool..."
    if command -v git >/dev/null 2>&1 && command -v make >/dev/null 2>&1; then
        git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git awg-tools 2>/dev/null || true
        if [ -d awg-tools/src ]; then
            make -C awg-tools/src
            install -m 755 awg-tools/src/wg "$TARGET_BIN_DIR/awg"
        fi
    else
        warn "git/make missing; cannot build awg CLI tool from source"
    fi
    popd >/dev/null
    rm -rf "$tmp"
    log "AmneziaWG setup step complete."
}

setup_zerotier() {
    log "Installing ZeroTier..."
    if command -v zerotier-one >/dev/null 2>&1; then
        log "ZeroTier is already installed ($(which zerotier-one))"
        return
    fi
    if command -v curl >/dev/null 2>&1; then
        curl -s https://install.zerotier.com | bash 2>/dev/null || warn "ZeroTier quick install script failed"
    fi
    if ! command -v zerotier-one >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
        local release
        release="$(lsb_release -cs 2>/dev/null || echo 'noble')"
        curl -fsSL 'https://raw.githubusercontent.com/zerotier/ZeroTierOne/master/doc/contact%40zerotier.com.gpg' | gpg --dearmor -o /usr/share/keyrings/zerotierone-archive-keyring.gpg 2>/dev/null || true
        echo "deb [signed-by=/usr/share/keyrings/zerotierone-archive-keyring.gpg] http://download.zerotier.com/debian/$release $release main" > /etc/apt/sources.list.d/zerotier.list 2>/dev/null || true
        pkg_install zerotier-one zerotier-one
    fi
    if ! command -v zerotier-one >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && command -v ar >/dev/null 2>&1; then
        log "Extracting prebuilt ZeroTier binary from debian pool..."
        local zt_tmp; zt_tmp="$(mktemp -d /tmp/zt_deb.XXXXXX)"
        local zt_deb="zerotier-one_1.16.2_amd64.deb"
        if curl -fsSL -o "$zt_tmp/$zt_deb" "http://download.zerotier.com/debian/noble/pool/main/z/zerotier-one/$zt_deb" 2>/dev/null; then
            (cd "$zt_tmp" && ar -x "$zt_deb" && tar -xf data.tar.* 2>/dev/null)
            if [ -x "$zt_tmp/usr/sbin/zerotier-one" ]; then
                install -m 755 "$zt_tmp/usr/sbin/zerotier-one" "$TARGET_BIN_DIR/zerotier-one" 2>/dev/null || true
                ln -sf "$TARGET_BIN_DIR/zerotier-one" "$TARGET_BIN_DIR/zerotier-cli" 2>/dev/null || true
                ln -sf "$TARGET_BIN_DIR/zerotier-one" "$TARGET_BIN_DIR/zerotier-idtool" 2>/dev/null || true
            fi
        fi
        rm -rf "$zt_tmp"
    fi
    log "ZeroTier setup step complete."
}

setup_n2n() {
    log "Installing n2n (edge & supernode version 3+)..."
    local need_install=true
    if command -v edge >/dev/null 2>&1 && command -v supernode >/dev/null 2>&1; then
        local ver
        ver="$(edge -h 2>&1 | grep -iE 'v\.[0-9]+|version [0-9]+' | head -1 || true)"
        if [[ "$ver" == *"v.3"* ]] || [[ "$ver" == *"v.4"* ]] || [[ "$ver" == *"version 3"* ]]; then
            log "n2n version 3+ is already installed ($ver at $(which edge))"
            need_install=false
        else
            warn "Found legacy n2n ($ver); upgrading to n2n version 3+..."
        fi
    fi
    if [ "$need_install" = true ]; then
        if command -v apt-get >/dev/null 2>&1; then
            pkg_install autoconf n2n autoconf automake libtool build-essential libssl-dev
        fi
        local cur_ver=""
        if command -v edge >/dev/null 2>&1; then
            cur_ver="$(edge -h 2>&1 | grep -iE 'v\.[0-9]+|version [0-9]+' | head -1 || true)"
        fi
        if [[ "$cur_ver" != *"v.3"* ]] && [[ "$cur_ver" != *"v.4"* ]] && [[ "$cur_ver" != *"version 3"* ]]; then
            log "Building n2n v3 from release source..."
            local n2n_tmp; n2n_tmp="$(mktemp -d /tmp/build-n2n.XXXXXX)"
            if (curl -fsSL "https://github.com/ntop/n2n/archive/refs/tags/3.0.tar.gz" 2>/dev/null | tar -xz -C "$n2n_tmp" --strip-components=1 2>/dev/null) || \
               git clone --depth 1 https://github.com/ntop/n2n.git "$n2n_tmp" 2>/dev/null; then
                rm -rf "$n2n_tmp/.git"
                (cd "$n2n_tmp" && ./autogen.sh && ./configure && make -j"$(nproc 2>/dev/null || echo 2)" && install -m 755 edge "$TARGET_BIN_DIR/edge" && install -m 755 supernode "$TARGET_BIN_DIR/supernode") || warn "Building n2n from source failed"
            fi
            rm -rf "$n2n_tmp"
        fi
    fi
    log "n2n setup step complete."
}

setup_tailscale() {
    log "Setting up Tailscale & Headscale..."
    if ! command -v tailscaled >/dev/null 2>&1; then
        log "Fetching prebuilt tailscale & tailscaled..."
        local ts_tmp; ts_tmp="$(mktemp -d /tmp/tailscale.XXXXXX)"
        if curl -fsSL https://pkgs.tailscale.com/stable/tailscale_latest_amd64.tgz | tar -xz -C "$ts_tmp" 2>/dev/null; then
            install -m 755 "$ts_tmp"/tailscale_*/tailscale "$TARGET_BIN_DIR/tailscale" 2>/dev/null || true
            install -m 755 "$ts_tmp"/tailscale_*/tailscaled "$TARGET_BIN_DIR/tailscaled" 2>/dev/null || true
        fi
        rm -rf "$ts_tmp"
    fi
    if ! command -v headscale >/dev/null 2>&1; then
        log "Fetching prebuilt headscale coordinator..."
        local hs_tag hs_url
        hs_tag="$(curl -sIL https://github.com/juanfont/headscale/releases/latest | grep -i location | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
        if [ -n "$hs_tag" ]; then
            hs_url="https://github.com/juanfont/headscale/releases/download/${hs_tag}/headscale_${hs_tag#v}_linux_amd64"
            curl -fsSL -o "$TARGET_BIN_DIR/headscale" "$hs_url" 2>/dev/null && chmod 755 "$TARGET_BIN_DIR/headscale" || warn "headscale direct fetch failed"
        fi
    fi
    if ! command -v tailscaled >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
        log "Compiling tailscale & tailscaled via Go toolchain..."
        GOBIN="$TARGET_BIN_DIR" go install tailscale.com/cmd/tailscale@latest || warn "tailscale build failed"
        GOBIN="$TARGET_BIN_DIR" go install tailscale.com/cmd/tailscaled@latest || warn "tailscaled build failed"
    fi
    if ! command -v headscale >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
        log "Compiling headscale via Go toolchain..."
        GOBIN="$TARGET_BIN_DIR" go install github.com/juanfont/headscale/cmd/headscale@latest || warn "headscale build failed"
    fi
    log "Tailscale / Headscale setup step complete."
}

setup_netbird() {
    log "Setting up NetBird (client, management, signal)..."
    if ! command -v netbird >/dev/null 2>&1; then
        log "Fetching prebuilt netbird client..."
        local nb_tag nb_ver nb_url
        nb_tag="$(curl -sIL https://github.com/netbirdio/netbird/releases/latest | grep -i location | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
        if [ -n "$nb_tag" ]; then
            nb_ver="${nb_tag#v}"
            nb_url="https://github.com/netbirdio/netbird/releases/download/${nb_tag}/netbird_${nb_ver}_linux_amd64.tar.gz"
            local nb_tmp; nb_tmp="$(mktemp -d /tmp/netbird.XXXXXX)"
            if curl -fsSL "$nb_url" 2>/dev/null | tar -xz -C "$nb_tmp" 2>/dev/null; then
                install -m 755 "$nb_tmp/netbird" "$TARGET_BIN_DIR/netbird" 2>/dev/null || true
            fi
            rm -rf "$nb_tmp"
        fi
    fi
    if ! command -v netbird >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
        log "Attempting official NetBird install script..."
        curl -fsSL https://pkgs.netbird.io/install.sh 2>/dev/null | sh 2>/dev/null || warn "NetBird official install script failed"
    fi
    if ! command -v netbird >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
        log "Compiling netbird client via Go toolchain..."
        GOBIN="$TARGET_BIN_DIR" go install github.com/netbirdio/netbird/client@latest || warn "netbird build failed"
        if [ -f "$TARGET_BIN_DIR/client" ] && [ ! -f "$TARGET_BIN_DIR/netbird" ]; then
            ln -sf "$TARGET_BIN_DIR/client" "$TARGET_BIN_DIR/netbird" 2>/dev/null || cp -f "$TARGET_BIN_DIR/client" "$TARGET_BIN_DIR/netbird" 2>/dev/null || true
        fi
    fi

    # Management and signal daemons for isolated local benchmarking
    if (! command -v netbird-mgmt >/dev/null 2>&1 || ! command -v netbird-signal >/dev/null 2>&1) && command -v docker >/dev/null 2>&1; then
        log "Extracting netbird-mgmt and netbird-signal from official container images..."
        docker pull netbirdio/management:latest >/dev/null 2>&1 || true
        local cid_mgmt; cid_mgmt="$(docker create netbirdio/management:latest 2>/dev/null || true)"
        if [ -n "$cid_mgmt" ]; then
            docker cp "$cid_mgmt:/go/bin/netbird-mgmt" "$TARGET_BIN_DIR/netbird-mgmt" 2>/dev/null || true
            chmod 755 "$TARGET_BIN_DIR/netbird-mgmt" 2>/dev/null || true
            docker rm -f "$cid_mgmt" >/dev/null 2>&1 || true
        fi
        docker pull netbirdio/signal:latest >/dev/null 2>&1 || true
        local cid_sig; cid_sig="$(docker create netbirdio/signal:latest 2>/dev/null || true)"
        if [ -n "$cid_sig" ]; then
            docker cp "$cid_sig:/go/bin/netbird-signal" "$TARGET_BIN_DIR/netbird-signal" 2>/dev/null || true
            chmod 755 "$TARGET_BIN_DIR/netbird-signal" 2>/dev/null || true
            docker rm -f "$cid_sig" >/dev/null 2>&1 || true
        fi
    fi

    # Geolocation databases for management daemon in offline/isolated network namespaces
    local geo_dir="/usr/local/share/netbird-geo"
    mkdir -p "$geo_dir" 2>/dev/null || true
    if command -v netbird-mgmt >/dev/null 2>&1 && { [ ! -f "$geo_dir"/GeoLite2-City_*.mmdb ] || [ ! -f "$geo_dir"/geonames_*.db ]; }; then
        log "Initializing netbird-mgmt geolocation databases..."
        local tmp_geo; tmp_geo="$(mktemp -d /tmp/nb-geo.XXXXXX)"
        cat > "$tmp_geo/config.json" <<EOF
{
  "Signal": { "Proto": "http", "URI": "127.0.0.1:10000" },
  "EmbeddedIdP": { "Enabled": true, "Issuer": "http://127.0.0.1:18999" },
  "Datadir": "$geo_dir"
}
EOF
        netbird-mgmt management --config "$tmp_geo/config.json" --datadir "$geo_dir" --port 18999 --metrics-port 19098 >/dev/null 2>&1 &
        local pid_geo=$!
        for i in $(seq 1 40); do
            if ls "$geo_dir"/GeoLite2-City_*.mmdb >/dev/null 2>&1 && ls "$geo_dir"/geonames_*.db >/dev/null 2>&1; then
                break
            fi
            sleep 0.5
        done
        kill -9 $pid_geo 2>/dev/null || true
        wait $pid_geo 2>/dev/null || true
        rm -rf "$tmp_geo" "$geo_dir"/store.db "$geo_dir"/events.db "$geo_dir"/access_logs.db "$geo_dir"/idp 2>/dev/null || true
    fi
    log "NetBird setup step complete."
}

setup_nebula() {
    log "Setting up Nebula (nebula & nebula-cert)..."
    if ! command -v nebula >/dev/null 2>&1 || ! command -v nebula-cert >/dev/null 2>&1; then
        log "Fetching prebuilt nebula & nebula-cert..."
        local neb_tag neb_url neb_tmp neb_arch
        neb_tag="$(curl -sIL https://github.com/slackhq/nebula/releases/latest | grep -i location | tail -1 | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
        if [ -n "$neb_tag" ]; then
            neb_arch="amd64"
            [ "$(uname -m)" = "aarch64" ] && neb_arch="arm64"
            neb_url="https://github.com/slackhq/nebula/releases/download/${neb_tag}/nebula-linux-${neb_arch}.tar.gz"
            neb_tmp="$(mktemp -d /tmp/nebula.XXXXXX)"
            if curl -fsSL "$neb_url" 2>/dev/null | tar -xz -C "$neb_tmp" 2>/dev/null; then
                install -m 755 "$neb_tmp/nebula" "$TARGET_BIN_DIR/nebula" 2>/dev/null || true
                install -m 755 "$neb_tmp/nebula-cert" "$TARGET_BIN_DIR/nebula-cert" 2>/dev/null || true
            fi
            rm -rf "$neb_tmp"
        fi
    fi
    if (! command -v nebula >/dev/null 2>&1 || ! command -v nebula-cert >/dev/null 2>&1) && command -v go >/dev/null 2>&1; then
        log "Compiling nebula & nebula-cert via Go toolchain..."
        GOBIN="$TARGET_BIN_DIR" go install github.com/slackhq/nebula/cmd/nebula@latest || warn "nebula build failed"
        GOBIN="$TARGET_BIN_DIR" go install github.com/slackhq/nebula/cmd/nebula-cert@latest || warn "nebula-cert build failed"
    fi
    log "Nebula setup step complete."
}

setup_openziti() {
    log "Setting up OpenZiti (ziti & ziti-edge-tunnel)..."
    if ! command -v ziti >/dev/null 2>&1; then
        log "Fetching prebuilt ziti CLI/controller/router..."
        local ziti_tag ziti_ver ziti_arch ziti_url ziti_tmp
        ziti_tag="$(curl -sIL https://github.com/openziti/ziti/releases/latest | grep -i '^location:' | tail -1 | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
        if [ -n "$ziti_tag" ]; then
            ziti_ver="${ziti_tag#v}"
            ziti_arch="amd64"
            [ "$(uname -m)" = "aarch64" ] && ziti_arch="arm64"
            ziti_url="https://github.com/openziti/ziti/releases/download/${ziti_tag}/ziti-linux-${ziti_arch}-${ziti_ver}.tar.gz"
            ziti_tmp="$(mktemp -d /tmp/ziti.XXXXXX)"
            if curl -fsSL "$ziti_url" 2>/dev/null | tar -xz -C "$ziti_tmp" 2>/dev/null; then
                local ziti_bin
                ziti_bin="$(find "$ziti_tmp" -type f -name ziti | head -1)"
                [ -n "$ziti_bin" ] && install -m 755 "$ziti_bin" "$TARGET_BIN_DIR/ziti" 2>/dev/null || true
            fi
            rm -rf "$ziti_tmp"
        fi
    fi
    if ! command -v ziti-edge-tunnel >/dev/null 2>&1; then
        log "Fetching prebuilt ziti-edge-tunnel..."
        local tun_tag tun_arch tun_url tun_tmp tun_zip
        tun_tag="$(curl -sIL https://github.com/openziti/ziti-tunnel-sdk-c/releases/latest | grep -i '^location:' | tail -1 | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
        if [ -n "$tun_tag" ]; then
            tun_arch="x86_64"
            [ "$(uname -m)" = "aarch64" ] && tun_arch="arm64"
            tun_url="https://github.com/openziti/ziti-tunnel-sdk-c/releases/download/${tun_tag}/ziti-edge-tunnel-Linux_${tun_arch}.zip"
            tun_tmp="$(mktemp -d /tmp/ziti-tun.XXXXXX)"
            tun_zip="$tun_tmp/ziti-edge-tunnel.zip"
            if curl -fsSL -o "$tun_zip" "$tun_url" 2>/dev/null; then
                if command -v unzip >/dev/null 2>&1; then
                    unzip -q "$tun_zip" -d "$tun_tmp" 2>/dev/null || true
                elif command -v python3 >/dev/null 2>&1; then
                    python3 -m zipfile -e "$tun_zip" "$tun_tmp" 2>/dev/null || true
                fi
                local tun_bin
                tun_bin="$(find "$tun_tmp" -type f -name ziti-edge-tunnel | head -1)"
                [ -n "$tun_bin" ] && install -m 755 "$tun_bin" "$TARGET_BIN_DIR/ziti-edge-tunnel" 2>/dev/null || true
            fi
            rm -rf "$tun_tmp"
        fi
    fi
    log "OpenZiti setup step complete."
}

# UDPspeeder, pinned to its 20230206.0 release and checked by SHA-256. A
# 20261202.0 release appeared on 2026-12-02 after three years without one, with
# a different asset layout; move the pin only after checking it.
UDPSPEEDER_URL="https://github.com/wangyu-/UDPspeeder/releases/download/20230206.0/speederv2_binaries.tar.gz"
UDPSPEEDER_SHA256="b64dd376a948995cb5da17d8eb171338ccd0553b9380e5164f8cb5ac4131bcaa"

setup_udpspeeder() {
    log "Setting up UDPspeeder (speederv2)..."
    if command -v speederv2 >/dev/null 2>&1; then
        log "speederv2 already installed."
        return 0
    fi
    local member tmp
    case "$(uname -m)" in
        x86_64) member=speederv2_amd64 ;;
        i?86) member=speederv2_x86 ;;
        armv6l|armv7l) member=speederv2_arm ;;
        *) warn "No prebuilt speederv2 for $(uname -m); skipping."; return 0 ;;
    esac
    tmp="$(mktemp -d /tmp/udpspeeder.XXXXXX)"
    if curl -fsSL -o "$tmp/speeder.tgz" "$UDPSPEEDER_URL" \
        && echo "$UDPSPEEDER_SHA256  $tmp/speeder.tgz" | sha256sum -c --quiet - \
        && tar -xzf "$tmp/speeder.tgz" -C "$tmp" "$member"; then
        install -m 755 "$tmp/$member" "$TARGET_BIN_DIR/speederv2"
        log "UDPspeeder installed."
    else
        warn "UDPspeeder download or checksum check failed; its column will be skipped."
    fi
    rm -r -- "$tmp"
}

setup_netmaker() {
    log "Setting up Netmaker (netmaker, nmctl & netclient)..."
    local nm_tag nm_arch nm_base
    nm_tag="$(curl -sIL https://github.com/gravitl/netmaker/releases/latest | grep -i '^location:' | tail -1 | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
    nm_arch="amd64"
    [ "$(uname -m)" = "aarch64" ] && nm_arch="arm64"
    if [ -n "$nm_tag" ]; then
        nm_base="https://github.com/gravitl/netmaker/releases/download/${nm_tag}"
        if ! command -v netmaker >/dev/null 2>&1; then
            log "Fetching netmaker ${nm_tag}..."
            curl -fsSL -o "$TARGET_BIN_DIR/netmaker" "${nm_base}/netmaker-linux-${nm_arch}" 2>/dev/null || true
            [ -f "$TARGET_BIN_DIR/netmaker" ] && chmod 755 "$TARGET_BIN_DIR/netmaker" || true
        fi
        if ! command -v nmctl >/dev/null 2>&1; then
            log "Fetching nmctl ${nm_tag}..."
            curl -fsSL -o "$TARGET_BIN_DIR/nmctl" "${nm_base}/nmctl-linux-${nm_arch}" 2>/dev/null || true
            [ -f "$TARGET_BIN_DIR/nmctl" ] && chmod 755 "$TARGET_BIN_DIR/nmctl" || true
        fi
    fi
    if ! command -v netclient >/dev/null 2>&1; then
        local nc_tag
        nc_tag="$(curl -sIL https://github.com/gravitl/netclient/releases/latest | grep -i '^location:' | tail -1 | tr -d '\r' | awk -F'/' '{print $NF}' || true)"
        if [ -n "$nc_tag" ]; then
            log "Fetching netclient ${nc_tag}..."
            curl -fsSL -o "$TARGET_BIN_DIR/netclient" "https://github.com/gravitl/netclient/releases/download/${nc_tag}/netclient-linux-${nm_arch}" 2>/dev/null || true
            [ -f "$TARGET_BIN_DIR/netclient" ] && chmod 755 "$TARGET_BIN_DIR/netclient" || true
        fi
    fi
    if ! command -v mosquitto >/dev/null 2>&1; then
        log "Installing mosquitto MQTT broker..."
        pkg_install mosquitto mosquitto
    fi
    log "Netmaker setup step complete."
}

# ── Entrypoint ────────────────────────────────────────────────────────────────
if [ $# -eq 0 ] || [ "${1:-}" = "--check" ]; then
    check_status
    exit 0
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --all)
            setup_wireguard_go
            setup_amneziawg
            setup_n2n
            setup_zerotier
            setup_tailscale
            setup_netbird
            setup_nebula
            setup_openziti
            setup_netmaker
            setup_udpspeeder
            ;;
        --wireguard-go)
            setup_wireguard_go
            ;;
        --amneziawg)
            setup_amneziawg
            ;;
        --n2n)
            setup_n2n
            ;;
        --zerotier)
            setup_zerotier
            ;;
        --tailscale)
            setup_tailscale
            ;;
        --netbird)
            setup_netbird
            ;;
        --nebula)
            setup_nebula
            ;;
        --openziti)
            setup_openziti
            ;;
        --netmaker)
            setup_netmaker
            ;;
        --udpspeeder)
            setup_udpspeeder
            ;;
        --check)
            check_status
            ;;
        *)
            echo "Unknown argument: $1"
            echo "Usage: $0 [--all | --wireguard-go | --amneziawg | --n2n | --zerotier | --tailscale | --netbird | --nebula | --openziti | --netmaker | --udpspeeder | --check]"
            exit 1
            ;;
    esac
    shift
done

log "Selected contenders processed. Re-checking status:"
check_status
