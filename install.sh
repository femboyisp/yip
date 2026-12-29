#!/bin/sh
# yip Turnkey POSIX Installer
# https://github.com/femboyisp/yip
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/femboyisp/yip/main/install.sh | sh
#
# Environment Overrides:
#   VERSION           - Specific version to install (e.g. '0.1.0' or 'v0.1.0', default: latest)
#   REPO              - GitHub repository (default: 'femboyisp/yip')
#   BINDIR            - Target directory for binaries (default: '/usr/local/bin')
#   CONFDIR           - Target directory for configs (default: '/etc/yip')
#   INIT_SYSTEM       - Init system ('auto', 'systemd', 'openrc', 'runit', 'none', default: 'auto')
#   SYSD_DIR          - systemd unit directory (default: '/etc/systemd/system')
#   OPENRC_DIR        - OpenRC service directory (default: '/etc/init.d')
#   RUNIT_DIR         - runit service directory (default: '/etc/sv')
#   LOCAL_TARBALL     - Path to local tarball (for offline/sandbox testing)
#   LOCAL_SHA256SUMS  - Path to local SHA256SUMS file (for offline/sandbox testing)
#   TARGET            - Explicit target triple override (e.g. 'x86_64-unknown-linux-musl')

set -e

# --- 1. Privilege Escalation Detection ---
# If running as non-root and installing to default system paths, use sudo/doas.
# If custom directory overrides are provided (e.g. sandbox testing), skip sudo/doas.
if [ -z "${SUDO+x}" ]; then
    SUDO=""
    if [ "$(id -u)" -ne 0 ]; then
        if [ -n "${BINDIR+x}" ] || [ -n "${CONFDIR+x}" ] || [ -n "${SYSD_DIR+x}" ] || [ -n "${OPENRC_DIR+x}" ] || [ -n "${RUNIT_DIR+x}" ]; then
            # Custom directory overrides detected: running in unprivileged sandbox mode
            SUDO=""
        else
            if command -v sudo >/dev/null 2>&1; then
                SUDO="sudo"
            elif command -v doas >/dev/null 2>&1; then
                SUDO="doas"
            else
                echo "Error: Root privileges required to install to standard paths (/usr/local/bin, /etc/yip)." >&2
                echo "Neither 'sudo' nor 'doas' was found. Re-run as root or specify destination directory overrides." >&2
                exit 1
            fi
        fi
    fi
fi

if [ "$(id -u)" -ne 0 ] && [ -z "$SUDO" ]; then
    # Unprivileged user execution without sudo/doas: default to user-local XDG paths
    BINDIR="${BINDIR:-${HOME}/.local/bin}"
    CONFDIR="${CONFDIR:-${XDG_CONFIG_HOME:-$HOME/.config}/yip}"
    INIT_SYSTEM="${INIT_SYSTEM:-none}"
else
    BINDIR="${BINDIR:-/usr/local/bin}"
    CONFDIR="${CONFDIR:-/etc/yip}"
    INIT_SYSTEM="${INIT_SYSTEM:-auto}"
fi
SYSD_DIR="${SYSD_DIR:-/etc/systemd/system}"
OPENRC_DIR="${OPENRC_DIR:-/etc/init.d}"
RUNIT_DIR="${RUNIT_DIR:-/etc/sv}"
REPO="${REPO:-femboyisp/yip}"

# --- 2. OS & Architecture Check ---
OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
    echo "Error: Unsupported OS '$OS'. yip binaries are built for Linux." >&2
    exit 1
fi

if [ -z "$TARGET" ]; then
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64)
            TARGET="x86_64-unknown-linux-musl"
            ;;
        aarch64|arm64)
            TARGET="aarch64-unknown-linux-musl"
            ;;
        armv7l|armv7)
            TARGET="armv7-unknown-linux-musleabihf"
            ;;
        *)
            echo "Error: Unsupported architecture '$ARCH'. Only x86_64/amd64, aarch64/arm64 and armv7 are supported." >&2
            exit 1
            ;;
    esac
fi

# --- 3. Temp Directory & Cleanup ---
TMPDIR="$(mktemp -d 2>/dev/null || echo "/tmp/yip-install-$$")"
[ ! -d "$TMPDIR" ] && mkdir -p "$TMPDIR"
cleanup() {
    rm -rf "$TMPDIR"
}
trap cleanup EXIT INT TERM HUP

# --- 4. Download & Verification ---
download() {
    _url="$1"
    _dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$_url" -o "$_dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$_dest" "$_url"
    else
        echo "Error: Neither 'curl' nor 'wget' found. Cannot download release." >&2
        exit 1
    fi
}

CHECKSUMS_FILE=""

if [ -n "$LOCAL_TARBALL" ]; then
    if [ ! -f "$LOCAL_TARBALL" ]; then
        echo "Error: LOCAL_TARBALL '$LOCAL_TARBALL' not found." >&2
        exit 1
    fi
    TARBALL_PATH="$LOCAL_TARBALL"
    TARBALL_FILE="$(basename "$LOCAL_TARBALL")"

    if [ -n "$LOCAL_SHA256SUMS" ]; then
        if [ ! -f "$LOCAL_SHA256SUMS" ]; then
            echo "Error: LOCAL_SHA256SUMS '$LOCAL_SHA256SUMS' not found." >&2
            exit 1
        fi
        CHECKSUMS_FILE="$LOCAL_SHA256SUMS"
    elif [ -f "${LOCAL_TARBALL}.sha256" ]; then
        CHECKSUMS_FILE="${LOCAL_TARBALL}.sha256"
    elif [ -f "$(dirname "$LOCAL_TARBALL")/SHA256SUMS" ]; then
        CHECKSUMS_FILE="$(dirname "$LOCAL_TARBALL")/SHA256SUMS"
    fi
else
    # Live download from GitHub releases
    VERSION="${VERSION:-latest}"
    if [ "$VERSION" = "latest" ]; then
        echo "Resolving latest release for ${REPO}..."
        TAG=""
        if command -v curl >/dev/null 2>&1; then
            REDIRECT_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null | tr -d '\r')"
            TAG="${REDIRECT_URL##*/}"
            if [ "$TAG" = "latest" ] || [ -z "$TAG" ]; then
                TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | grep '"tag_name":' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
            fi
        elif command -v wget >/dev/null 2>&1; then
            TAG="$(wget -qO- "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | grep '"tag_name":' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
        fi

        if [ -z "$TAG" ] || [ "$TAG" = "latest" ]; then
            echo "Error: Could not resolve latest release tag for ${REPO}." >&2
            exit 1
        fi
    else
        case "$VERSION" in
            v*) TAG="$VERSION" ;;
            *)  TAG="v$VERSION" ;;
        esac
    fi

    TARBALL_FILE="yip-${TAG}-${TARGET}.tar.gz"
    TARBALL_URL="https://github.com/${REPO}/releases/download/${TAG}/${TARBALL_FILE}"
    CHECKSUMS_URL="https://github.com/${REPO}/releases/download/${TAG}/SHA256SUMS"

    TARBALL_PATH="$TMPDIR/$TARBALL_FILE"
    CHECKSUMS_FILE="$TMPDIR/SHA256SUMS"

    echo "Downloading ${TARBALL_URL}..."
    download "$TARBALL_URL" "$TARBALL_PATH"
    echo "Downloading ${CHECKSUMS_URL}..."
    download "$CHECKSUMS_URL" "$CHECKSUMS_FILE"
fi

# Verify Checksum
if [ -n "$CHECKSUMS_FILE" ]; then
    echo "Verifying SHA-256 checksum..."
    EXPECTED_HASH=""

    # 1. Match basename in checksum file
    MATCH_LINE="$(grep -E "[[:space:]]\*?${TARBALL_FILE}\$" "$CHECKSUMS_FILE" 2>/dev/null | head -n 1)"
    if [ -n "$MATCH_LINE" ]; then
        EXPECTED_HASH="$(printf '%s\n' "$MATCH_LINE" | awk '{print $1}')"
    fi

    # 2. Match target triple in checksum file
    if [ -z "$EXPECTED_HASH" ]; then
        MATCH_LINE="$(grep -E "${TARGET}" "$CHECKSUMS_FILE" 2>/dev/null | head -n 1)"
        if [ -n "$MATCH_LINE" ]; then
            EXPECTED_HASH="$(printf '%s\n' "$MATCH_LINE" | awk '{print $1}')"
        fi
    fi

    # 3. Match single 64-hex entry
    if [ -z "$EXPECTED_HASH" ]; then
        FIRST_WORD="$(awk '{print $1}' "$CHECKSUMS_FILE" 2>/dev/null | head -n 1)"
        case "$FIRST_WORD" in
            [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]*)
                if [ ${#FIRST_WORD} -eq 64 ]; then
                    EXPECTED_HASH="$FIRST_WORD"
                fi
                ;;
        esac
    fi

    if [ -z "$EXPECTED_HASH" ]; then
        echo "Error: Could not locate checksum for $TARBALL_FILE in $CHECKSUMS_FILE." >&2
        exit 1
    fi

    CHECK_TMP="$TMPDIR/sha256_check.txt"
    TARBALL_BASENAME="$(basename "$TARBALL_PATH")"
    TARBALL_DIR="$(dirname "$TARBALL_PATH")"
    printf '%s  %s\n' "$EXPECTED_HASH" "$TARBALL_BASENAME" > "$CHECK_TMP"

    VERIFIED=0
    if command -v sha256sum >/dev/null 2>&1; then
        if (cd "$TARBALL_DIR" && sha256sum -c "$CHECK_TMP" >/dev/null 2>&1); then
            VERIFIED=1
        fi
    elif command -v shasum >/dev/null 2>&1; then
        if (cd "$TARBALL_DIR" && shasum -a 256 -c "$CHECK_TMP" >/dev/null 2>&1); then
            VERIFIED=1
        fi
    else
        echo "Error: Neither 'sha256sum' nor 'shasum' found. Checksum verification unavailable." >&2
        exit 1
    fi

    if [ "$VERIFIED" -ne 1 ]; then
        echo "Error: Checksum verification failed for $TARBALL_FILE." >&2
        exit 1
    fi
    echo "Checksum OK ($EXPECTED_HASH)"
fi

# --- 5. Extraction & Binary Installation ---
EXTRACT_DIR="$TMPDIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$TARBALL_PATH" -C "$EXTRACT_DIR"

ROOT_DIR=""
if [ -f "$EXTRACT_DIR/yipd" ] && [ -f "$EXTRACT_DIR/yip-ca" ] && [ -f "$EXTRACT_DIR/yip-rendezvous" ]; then
    ROOT_DIR="$EXTRACT_DIR"
else
    # Find candidate directory containing all required binaries (distinguishes binary dir from contrib/openrc/yipd)
    for cand in $(find "$EXTRACT_DIR" -type f -name "yip-ca" 2>/dev/null); do
        cand_dir="$(dirname "$cand")"
        if [ -f "$cand_dir/yipd" ] && [ -f "$cand_dir/yip-rendezvous" ]; then
            ROOT_DIR="$cand_dir"
            break
        fi
    done
fi

if [ -z "$ROOT_DIR" ]; then
    echo "Error: Required binaries (yipd, yip-ca, yip-rendezvous) not found in release archive." >&2
    exit 1
fi

# Verify required binaries exist
for bin in yipd yip-ca yip-rendezvous; do
    if [ ! -f "$ROOT_DIR/$bin" ]; then
        echo "Error: Required binary '$bin' missing from release archive." >&2
        exit 1
    fi
done

# yip-ctrl (the self-hosted coordination service) is installed when the
# release archive ships it; releases before 0.3.0 do not.
INSTALL_BINS="yipd yip-ca yip-rendezvous"
if [ -f "$ROOT_DIR/yip-ctrl" ]; then
    INSTALL_BINS="$INSTALL_BINS yip-ctrl"
else
    echo "Note: yip-ctrl is not in this release archive; skipping it."
fi

# Install binaries
echo "Installing binaries to ${BINDIR}..."
$SUDO mkdir -p "$BINDIR"
for bin in $INSTALL_BINS; do
    # Copy beside the old binary, then rename over it: cp onto a running
    # binary fails with "Text file busy" and would leave a half upgrade.
    $SUDO cp "$ROOT_DIR/$bin" "$BINDIR/$bin.new"
    $SUDO chmod 0755 "$BINDIR/$bin.new"
    $SUDO mv -f "$BINDIR/$bin.new" "$BINDIR/$bin"
done
# yipd runs as the control client when called as yipctl.
$SUDO ln -sf yipd "$BINDIR/yipctl"

# --- 6. Configuration Seeding ---
echo "Seeding configuration into ${CONFDIR}..."
if $SUDO mkdir -p "$CONFDIR" 2>/dev/null; then
    if [ -f "$ROOT_DIR/example.config" ]; then
        $SUDO cp "$ROOT_DIR/example.config" "$CONFDIR/yipd.conf.example"
        $SUDO chmod 0644 "$CONFDIR/yipd.conf.example"
    fi
else
    echo "Warning: Could not create ${CONFDIR}; skipping configuration seeding." >&2
fi

# --- 7. Init System Detection & Installation ---
DETECTED_INIT="none"
case "$INIT_SYSTEM" in
    auto|"")
        if [ -d /run/systemd/system ]; then
            DETECTED_INIT="systemd"
        elif command -v rc-service >/dev/null 2>&1 || [ -d /run/openrc ]; then
            DETECTED_INIT="openrc"
        elif command -v runsv >/dev/null 2>&1 || [ -d /etc/sv ]; then
            DETECTED_INIT="runit"
        elif [ -d /etc/systemd/system ]; then
            DETECTED_INIT="systemd"
        elif [ -d /etc/init.d ]; then
            DETECTED_INIT="openrc"
        else
            DETECTED_INIT="none"
        fi
        ;;
    systemd|openrc|runit|none)
        DETECTED_INIT="$INIT_SYSTEM"
        ;;
    *)
        echo "Error: Unknown INIT_SYSTEM '$INIT_SYSTEM'. Expected auto, systemd, openrc, runit, or none." >&2
        exit 1
        ;;
esac

echo "Configuring init service: ${DETECTED_INIT}"
case "$DETECTED_INIT" in
    systemd)
        $SUDO mkdir -p "$SYSD_DIR"
        if [ -f "$ROOT_DIR/contrib/systemd/yipd.service" ]; then
            $SUDO cp "$ROOT_DIR/contrib/systemd/yipd.service" "$SYSD_DIR/yipd.service"
            $SUDO chmod 0644 "$SYSD_DIR/yipd.service"
            echo "Installed ${SYSD_DIR}/yipd.service"
        fi
        if [ -f "$ROOT_DIR/contrib/systemd/yip-rendezvous.service" ]; then
            $SUDO cp "$ROOT_DIR/contrib/systemd/yip-rendezvous.service" "$SYSD_DIR/yip-rendezvous.service"
            $SUDO chmod 0644 "$SYSD_DIR/yip-rendezvous.service"
            echo "Installed ${SYSD_DIR}/yip-rendezvous.service"
        fi
        if [ -f "$ROOT_DIR/yip-ctrl" ] && [ -f "$ROOT_DIR/contrib/systemd/yip-ctrl.service" ]; then
            $SUDO cp "$ROOT_DIR/contrib/systemd/yip-ctrl.service" "$SYSD_DIR/yip-ctrl.service"
            $SUDO chmod 0644 "$SYSD_DIR/yip-ctrl.service"
            echo "Installed ${SYSD_DIR}/yip-ctrl.service"
        fi
        if [ -d /run/systemd/system ] && [ "$SYSD_DIR" = "/etc/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
            echo "Reloading systemd daemon..."
            $SUDO systemctl daemon-reload 2>/dev/null || true
        fi
        ;;
    openrc)
        $SUDO mkdir -p "$OPENRC_DIR"
        if [ -f "$ROOT_DIR/contrib/openrc/yipd" ]; then
            $SUDO cp "$ROOT_DIR/contrib/openrc/yipd" "$OPENRC_DIR/yipd"
            $SUDO chmod 0755 "$OPENRC_DIR/yipd"
            echo "Installed ${OPENRC_DIR}/yipd"
        fi
        if [ -f "$ROOT_DIR/contrib/openrc/yip-rendezvous" ]; then
            $SUDO cp "$ROOT_DIR/contrib/openrc/yip-rendezvous" "$OPENRC_DIR/yip-rendezvous"
            $SUDO chmod 0755 "$OPENRC_DIR/yip-rendezvous"
            echo "Installed ${OPENRC_DIR}/yip-rendezvous"
        fi
        if [ -f "$ROOT_DIR/yip-ctrl" ] && [ -f "$ROOT_DIR/contrib/openrc/yip-ctrl" ]; then
            $SUDO cp "$ROOT_DIR/contrib/openrc/yip-ctrl" "$OPENRC_DIR/yip-ctrl"
            $SUDO chmod 0755 "$OPENRC_DIR/yip-ctrl"
            echo "Installed ${OPENRC_DIR}/yip-ctrl"
        fi
        ;;
    runit)
        $SUDO mkdir -p "$RUNIT_DIR"
        if [ -d "$ROOT_DIR/contrib/runit/yipd" ]; then
            $SUDO mkdir -p "$RUNIT_DIR/yipd/log"
            $SUDO cp "$ROOT_DIR/contrib/runit/yipd/run" "$RUNIT_DIR/yipd/run"
            $SUDO chmod 0755 "$RUNIT_DIR/yipd/run"
            if [ -f "$ROOT_DIR/contrib/runit/yipd/log/run" ]; then
                $SUDO cp "$ROOT_DIR/contrib/runit/yipd/log/run" "$RUNIT_DIR/yipd/log/run"
                $SUDO chmod 0755 "$RUNIT_DIR/yipd/log/run"
            fi
            echo "Installed ${RUNIT_DIR}/yipd"
        fi
        if [ -d "$ROOT_DIR/contrib/runit/yip-rendezvous" ]; then
            $SUDO mkdir -p "$RUNIT_DIR/yip-rendezvous/log"
            $SUDO cp "$ROOT_DIR/contrib/runit/yip-rendezvous/run" "$RUNIT_DIR/yip-rendezvous/run"
            $SUDO chmod 0755 "$RUNIT_DIR/yip-rendezvous/run"
            if [ -f "$ROOT_DIR/contrib/runit/yip-rendezvous/log/run" ]; then
                $SUDO cp "$ROOT_DIR/contrib/runit/yip-rendezvous/log/run" "$RUNIT_DIR/yip-rendezvous/log/run"
                $SUDO chmod 0755 "$RUNIT_DIR/yip-rendezvous/log/run"
            fi
            echo "Installed ${RUNIT_DIR}/yip-rendezvous"
        fi
        if [ -f "$ROOT_DIR/yip-ctrl" ] && [ -d "$ROOT_DIR/contrib/runit/yip-ctrl" ]; then
            $SUDO mkdir -p "$RUNIT_DIR/yip-ctrl/log"
            $SUDO cp "$ROOT_DIR/contrib/runit/yip-ctrl/run" "$RUNIT_DIR/yip-ctrl/run"
            $SUDO chmod 0755 "$RUNIT_DIR/yip-ctrl/run"
            if [ -f "$ROOT_DIR/contrib/runit/yip-ctrl/log/run" ]; then
                $SUDO cp "$ROOT_DIR/contrib/runit/yip-ctrl/log/run" "$RUNIT_DIR/yip-ctrl/log/run"
                $SUDO chmod 0755 "$RUNIT_DIR/yip-ctrl/log/run"
            fi
            echo "Installed ${RUNIT_DIR}/yip-ctrl"
        fi
        ;;
    none)
        echo "Skipping service unit installation (INIT_SYSTEM=none)."
        ;;
esac

# --- 8. The yip-ctrl service user ---
# The service runs as the unprivileged yip-ctrl user, which owns
# /var/lib/yip-ctrl and, as a group, may read /etc/yip-ctrl/admin-token
# (as contrib/sysusers/yip-ctrl.conf and contrib/tmpfiles/yip-ctrl.conf
# describe). Created with privileges only, when a service was installed.
create_ctrl_user() {
    # useradd and adduser live in sbin, which a user's PATH (kept by sudo
    # on some systems) may lack.
    ctrl_path="/usr/sbin:/sbin:/usr/bin:/bin:${PATH}"
    nologin=$(PATH="$ctrl_path" command -v nologin 2>/dev/null || echo /bin/false)
    if ! getent passwd yip-ctrl >/dev/null 2>&1; then
        if useradd_bin=$(PATH="$ctrl_path" command -v useradd 2>/dev/null); then
            # -U fails if a yip-ctrl group is already there; join it instead.
            if getent group yip-ctrl >/dev/null 2>&1; then
                ctrl_group="-g yip-ctrl"
            else
                ctrl_group="-U"
            fi
            # shellcheck disable=SC2086 # ctrl_group is two words or one
            $SUDO "$useradd_bin" -r $ctrl_group -d /var/lib/yip-ctrl -M -s "$nologin" -c "yip coordination service" yip-ctrl || return 1
        elif adduser_bin=$(PATH="$ctrl_path" command -v adduser 2>/dev/null); then
            # BusyBox (Alpine): the group first, then a system user in it.
            if ! getent group yip-ctrl >/dev/null 2>&1; then
                $SUDO "$(PATH="$ctrl_path" command -v addgroup)" -S yip-ctrl || return 1
            fi
            $SUDO "$adduser_bin" -S -D -H -h /var/lib/yip-ctrl -s "$nologin" -G yip-ctrl -g "yip coordination service" yip-ctrl || return 1
        else
            return 1
        fi
        echo "Created the yip-ctrl system user."
    fi
    [ -d /etc/yip-ctrl ] || $SUDO install -d -m 0750 -o root -g yip-ctrl /etc/yip-ctrl || return 1
    if [ ! -e /var/lib/yip-ctrl ]; then
        $SUDO install -d -m 0700 -o yip-ctrl -g yip-ctrl /var/lib/yip-ctrl || return 1
    elif [ -d /var/lib/yip-ctrl ] && [ ! -L /var/lib/yip-ctrl ] \
        && [ "$($SUDO stat -c %u /var/lib/yip-ctrl)" = 0 ]; then
        # Still root's (made by hand, say): only the directory itself.
        $SUDO chown -h yip-ctrl:yip-ctrl /var/lib/yip-ctrl || return 1
        $SUDO chmod 0700 /var/lib/yip-ctrl || return 1
    fi
}

# Entries yip-ctrl does not own (a database or relay.key root made earlier,
# say) are reported, never chowned here: the service can write to the
# directory, so a file it swapped for a hard link to /etc/shadow would be
# handed to it. The names are the service user's to choose, so they are
# shown with anything unusual as "?" and never put into the printed repair,
# which first locks yip-ctrl out of the directory (root:root) so nothing can
# change under it, then hands over only root's single-link files with
# yip-ctrl's own names. A root lost+found (a dedicated mount) is fine.
check_ctrl_state() {
    ctrl_state=/var/lib/yip-ctrl
    [ -d "$ctrl_state" ] || return 0
    if ! foreign=$($SUDO find "$ctrl_state" -xdev -mindepth 1 -maxdepth 1 ! -user yip-ctrl ! \( -type d -name lost+found \) -exec sh -c '
            for f; do
                printf "  %s: " "$(stat -c "%U, %h link(s), %F" -- "$f")"
                printf "%s" "$f" | LC_ALL=C tr -c "A-Za-z0-9._/+=,:@-" "?"
                printf "\n"
            done' sh {} +); then
        echo "Error: could not list $ctrl_state to check who owns its files." >&2
        return 1
    fi
    [ -z "$foreign" ] && return 0
    {
        printf '%s\n' "Error: $ctrl_state holds entries yip-ctrl does not own" \
            "(names shown with unusual characters as ?):"
        printf '%s\n' "$foreign"
        printf '%s\n' "Stop the service and any other yip-ctrl process, and move away anything" \
            "listed that you do not recognise. Then run these commands as root;" \
            "the first stops unless the kernel refuses hard links to files the user" \
            "does not own (else a link can outlive its target as a lone link: then" \
            "inspect each file by hand); the second locks yip-ctrl out of the" \
            "directory, so nothing can change under the third:"
        # shellcheck disable=SC2016 # printed for the admin, not run here
        printf '%s\n' '  [ "$(sysctl -n fs.protected_hardlinks 2>/dev/null)" = 1 ] || { echo "fs.protected_hardlinks is not 1; inspect each file by hand"; exit 1; }' \
            "  chown -h root:root /var/lib/yip-ctrl && chmod 0700 /var/lib/yip-ctrl" \
            "  find /var/lib/yip-ctrl -xdev -maxdepth 1 -type f -links 1 -user root \( -name ctrl.db -o -name 'ctrl.db-*' -o -name ctrl.db.netmap-key -o -name relay.key \) -exec chown yip-ctrl:yip-ctrl {} +" \
            "  chown -h yip-ctrl:yip-ctrl /var/lib/yip-ctrl"
        printf '%s\n' "Anything still listed afterwards (a hard link, say) is not yip-ctrl's: remove it." \
            "The binaries are in $BINDIR and the $DETECTED_INIT service files are" \
            "installed; only yip-ctrl will not start until this is fixed. Run" \
            "install.sh again afterwards to check."
    } >&2
    return 1
}
# Only touch this system's accounts when the services went into its own
# service directory; a staging root (SYSD_DIR=/tmp/root/..., as the tests
# and image builds use) gets the note below instead.
CTRL_USER_SKIPPED=1
case "$DETECTED_INIT" in
    systemd) [ "$SYSD_DIR" = /etc/systemd/system ] && CTRL_USER_SKIPPED=0 ;;
    openrc) [ "$OPENRC_DIR" = /etc/init.d ] && CTRL_USER_SKIPPED=0 ;;
    runit) [ "$RUNIT_DIR" = /etc/sv ] && CTRL_USER_SKIPPED=0 ;;
esac
# The yip and yip-operators groups, as contrib/sysusers/yip.conf: the
# service files open yipd's control socket for group yip to read status
# (yip-operators members, also in yip, operate). Without the group the
# socket is root-only.
create_control_groups() {
    grp_path="/usr/sbin:/sbin:/usr/bin:/bin:${PATH}"
    for g in yip yip-operators; do
        getent group "$g" >/dev/null 2>&1 && continue
        if groupadd_bin=$(PATH="$grp_path" command -v groupadd 2>/dev/null); then
            $SUDO "$groupadd_bin" -r "$g" || return 1
        elif addgroup_bin=$(PATH="$grp_path" command -v addgroup 2>/dev/null); then
            $SUDO "$addgroup_bin" -S "$g" || return 1
        else
            return 1
        fi
        echo "Created the $g group (yipd control socket access)."
    done
}
case " $INSTALL_BINS " in
    *" yipd "*)
        if [ "$CTRL_USER_SKIPPED" -eq 0 ] && { [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; }; then
            create_control_groups || echo "Warning: could not create the yip groups; yipd's control socket stays root-only." >&2
        fi
        ;;
esac
case " $INSTALL_BINS " in
    *" yip-ctrl "*)
        if [ "$CTRL_USER_SKIPPED" -eq 0 ] && { [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; }; then
            create_ctrl_user || echo "Warning: could not create the yip-ctrl user or its directories." >&2
            if getent passwd yip-ctrl >/dev/null 2>&1; then
                check_ctrl_state || exit 1
            fi
        fi
        ;;
esac

echo ""
echo "Installation complete!"
echo "Binaries: $BINDIR/{$(echo "$INSTALL_BINS" | sed 's/ /, /g')}"
echo "Config:   $CONFDIR/yipd.conf.example"
case " $INSTALL_BINS " in
    *" yip-ctrl "*)
        if [ "$CTRL_USER_SKIPPED" -ne 0 ] || ! getent passwd yip-ctrl >/dev/null 2>&1; then
            echo "Note: the yip-ctrl service runs as the yip-ctrl user, which this installer did not create."
            echo "      Create it and its directories (as root) before enabling the service:"
            echo "        useradd -r -U -d /var/lib/yip-ctrl -M -s /usr/sbin/nologin yip-ctrl"
            echo "      or, on Alpine/BusyBox:"
            echo "        addgroup -S yip-ctrl && adduser -S -D -H -h /var/lib/yip-ctrl -s /sbin/nologin -G yip-ctrl yip-ctrl"
            echo "      then:"
            echo "        install -d -m 0750 -o root -g yip-ctrl /etc/yip-ctrl"
            echo "        install -d -m 0700 -o yip-ctrl -g yip-ctrl /var/lib/yip-ctrl"
        fi
        ;;
esac
if [ ! -f "$CONFDIR/yipd.conf" ]; then
    echo "To configure yip, copy $CONFDIR/yipd.conf.example to $CONFDIR/yipd.conf and edit."
fi
