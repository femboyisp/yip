#!/bin/sh
# Automated integration test suite for install.sh
# Tests sandbox installation, checksum verification, and init system handling.

set -eu
(set -o pipefail 2>/dev/null) && set -o pipefail || true

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"

if [ ! -f "$INSTALL_SH" ]; then
    echo "Error: install.sh not found at $INSTALL_SH" >&2
    exit 1
fi

# Sandbox working directory
TEST_ROOT="$(mktemp -d /tmp/yip-test-install-XXXXXX)"
cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT INT TERM

# Colors for test reporting
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

pass() {
    printf "%b[PASS]%b %s\n" "${GREEN}" "${NC}" "$1"
}

fail() {
    printf "%b[FAIL]%b %s\n" "${RED}" "${NC}" "$1" >&2
    exit 1
}

# Determine host target triple
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)
        TARGET="x86_64-unknown-linux-musl"
        ;;
    aarch64|arm64)
        TARGET="aarch64-unknown-linux-musl"
        ;;
    *)
        TARGET="x86_64-unknown-linux-musl"
        ;;
esac

VERSION="0.1.0"
TARBALL_NAME="yip-v${VERSION}-${TARGET}.tar.gz"
MOCK_DIR="$TEST_ROOT/mock_release"
STAGE_DIR="$MOCK_DIR/yip-v${VERSION}-${TARGET}"

echo "=== Preparing Mock Release Artifacts ==="
mkdir -p "$STAGE_DIR/contrib/systemd"
mkdir -p "$STAGE_DIR/contrib/openrc"
mkdir -p "$STAGE_DIR/contrib/runit/yipd/log"
mkdir -p "$STAGE_DIR/contrib/runit/yip-rendezvous/log"
mkdir -p "$STAGE_DIR/contrib/runit/yip-ctrl/log"

# Mock binaries
cat <<'EOF' > "$STAGE_DIR/yipd"
#!/bin/sh
echo "yipd mock v0.1.0"
EOF

cat <<'EOF' > "$STAGE_DIR/yip-ca"
#!/bin/sh
echo "yip-ca mock v0.1.0"
EOF

cat <<'EOF' > "$STAGE_DIR/yip-rendezvous"
#!/bin/sh
echo "yip-rendezvous mock v0.1.0"
EOF

cat <<'EOF' > "$STAGE_DIR/yip-ctrl"
#!/bin/sh
echo "yip-ctrl mock v0.1.0"
EOF

chmod 0755 "$STAGE_DIR/yipd" "$STAGE_DIR/yip-ca" "$STAGE_DIR/yip-rendezvous" "$STAGE_DIR/yip-ctrl"

# Mock example.config
cat <<'EOF' > "$STAGE_DIR/example.config"
listen=0.0.0.0
device=yip0
EOF

# Mock contrib units
echo "[Unit]" > "$STAGE_DIR/contrib/systemd/yipd.service"
echo "[Unit]" > "$STAGE_DIR/contrib/systemd/yip-rendezvous.service"
echo "[Unit]" > "$STAGE_DIR/contrib/systemd/yip-ctrl.service"
echo "#!/sbin/openrc-run" > "$STAGE_DIR/contrib/openrc/yip-ctrl"
chmod 0755 "$STAGE_DIR/contrib/openrc/yip-ctrl"
echo "#!/bin/sh" > "$STAGE_DIR/contrib/runit/yip-ctrl/run"
chmod 0755 "$STAGE_DIR/contrib/runit/yip-ctrl/run"
echo "#!/bin/sh" > "$STAGE_DIR/contrib/runit/yip-ctrl/log/run"
chmod 0755 "$STAGE_DIR/contrib/runit/yip-ctrl/log/run"
echo "#!/sbin/openrc-run" > "$STAGE_DIR/contrib/openrc/yipd"
chmod 0755 "$STAGE_DIR/contrib/openrc/yipd"
echo "#!/sbin/openrc-run" > "$STAGE_DIR/contrib/openrc/yip-rendezvous"
chmod 0755 "$STAGE_DIR/contrib/openrc/yip-rendezvous"
echo "#!/bin/sh" > "$STAGE_DIR/contrib/runit/yipd/run"
chmod 0755 "$STAGE_DIR/contrib/runit/yipd/run"
echo "#!/bin/sh" > "$STAGE_DIR/contrib/runit/yipd/log/run"
chmod 0755 "$STAGE_DIR/contrib/runit/yipd/log/run"
echo "#!/bin/sh" > "$STAGE_DIR/contrib/runit/yip-rendezvous/run"
chmod 0755 "$STAGE_DIR/contrib/runit/yip-rendezvous/run"
echo "#!/bin/sh" > "$STAGE_DIR/contrib/runit/yip-rendezvous/log/run"
chmod 0755 "$STAGE_DIR/contrib/runit/yip-rendezvous/log/run"

# Package tarball
tar -czf "$MOCK_DIR/$TARBALL_NAME" -C "$MOCK_DIR" "yip-v${VERSION}-${TARGET}"

# Generate real SHA256SUMS
(cd "$MOCK_DIR" && sha256sum "$TARBALL_NAME" > "SHA256SUMS")

MOCK_TARBALL="$MOCK_DIR/$TARBALL_NAME"
MOCK_SHA256SUMS="$MOCK_DIR/SHA256SUMS"

echo "Mock tarball:    $MOCK_TARBALL"
echo "Mock SHA256SUMS: $MOCK_SHA256SUMS"
cat "$MOCK_SHA256SUMS"
echo ""

# -----------------------------------------------------------------------------
# Root case (YIP_TEST_AS_ROOT=1, as root, in a throwaway container only: it
# creates the yip-ctrl user and writes /usr/local/bin, /etc and /var/lib).
# Runs alone. An existing root-owned /var/lib/yip-ctrl is handed to
# yip-ctrl, but nothing inside it is: a root-owned ctrl.db, and a hard link
# or symlink the service user could have planted to a root file elsewhere,
# make install.sh and the runit service refuse with the repair command, and
# keep their owner.
# -----------------------------------------------------------------------------
if [ "${YIP_TEST_AS_ROOT:-}" = 1 ]; then
    echo "=== Root case: install as root over an existing /var/lib/yip-ctrl ==="
    [ "$(id -u)" -eq 0 ] || fail "YIP_TEST_AS_ROOT=1 needs root"
    if getent passwd yip-ctrl >/dev/null 2>&1; then
        fail "a yip-ctrl user already exists; run this in a fresh container"
    fi
    owner() { stat -c %U "$1"; }
    mkdir -p /var/lib/yip-ctrl
    chmod 0755 /var/lib/yip-ctrl
    echo db > /var/lib/yip-ctrl/ctrl.db
    echo secret > /etc/yip-test-victim
    echo secret > /etc/yip-test-victim2
    chmod 0600 /etc/yip-test-victim /etc/yip-test-victim2
    ln /etc/yip-test-victim /var/lib/yip-ctrl/hardlink
    ln -s /etc/yip-test-victim2 /var/lib/yip-ctrl/symlink
    # Names the service user could choose, to smuggle a command into the
    # message an admin pastes as root.
    touch "/var/lib/yip-ctrl/x; touch pwned1" '/var/lib/yip-ctrl/$(touch pwned2)' \
        "/var/lib/yip-ctrl/a
b" /var/lib/yip-ctrl/-rf

    FIXED_CHOWN="  chown -h yip-ctrl:yip-ctrl /var/lib/yip-ctrl/ctrl.db /var/lib/yip-ctrl/ctrl.db-wal /var/lib/yip-ctrl/ctrl.db-shm /var/lib/yip-ctrl/ctrl.db.netmap-key"
    # check_refusal <label> <output>: the fixed repair command and nothing
    # else that runs chown; the planted names only escaped, in the listing.
    check_refusal() {
        printf '%s\n' "$2" | grep -xF -- "$FIXED_CHOWN" >/dev/null \
            || { printf '%s\n' "$2"; fail "$1 did not print the fixed repair command"; }
        if printf '%s\n' "$2" | grep chown | grep -vxF -- "$FIXED_CHOWN" | grep . >/dev/null; then
            printf '%s\n' "$2"; fail "$1 printed another chown command"
        fi
        for raw in "; touch" '$(touch' "-rf "; do
            if printf '%s\n' "$2" | grep -F -- "$raw" >/dev/null; then
                printf '%s\n' "$2"; fail "$1 printed a planted name unescaped ($raw)"
            fi
        done
        if printf '%s\n' "$2" | grep -x 'b' >/dev/null; then
            printf '%s\n' "$2"; fail "$1 printed a planted newline unescaped"
        fi
        for shown in "/var/lib/yip-ctrl/x??touch?pwned1" "/var/lib/yip-ctrl/??touch?pwned2?" \
            "/var/lib/yip-ctrl/a?b" "/var/lib/yip-ctrl/-rf" "/var/lib/yip-ctrl/ctrl.db"; do
            printf '%s\n' "$2" | grep -F -- ": $shown" >/dev/null \
                || { printf '%s\n' "$2"; fail "$1 did not list $shown"; }
        done
        [ ! -e pwned1 ] && [ ! -e pwned2 ] && [ ! -e /var/lib/yip-ctrl/pwned1 ] \
            || fail "$1 ran a planted name as a command"
    }

    install_as_root() {
        INIT_SYSTEM=runit LOCAL_TARBALL="$MOCK_TARBALL" LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
            sh "$INSTALL_SH" 2>&1
    }
    if OUTPUT_ROOT=$(install_as_root); then
        echo "$OUTPUT_ROOT"
        fail "install.sh accepted a state dir with root-owned entries"
    fi
    getent passwd yip-ctrl >/dev/null 2>&1 || { echo "$OUTPUT_ROOT"; fail "the yip-ctrl user was not created"; }
    check_refusal install.sh "$OUTPUT_ROOT"
    [ "$(owner /var/lib/yip-ctrl)" = yip-ctrl ] || fail "/var/lib/yip-ctrl is $(owner /var/lib/yip-ctrl)'s"
    [ "$(stat -c %a /var/lib/yip-ctrl)" = 700 ] || fail "/var/lib/yip-ctrl is mode $(stat -c %a /var/lib/yip-ctrl)"
    [ "$(owner /var/lib/yip-ctrl/ctrl.db)" = root ] || fail "install.sh chowned ctrl.db itself"
    [ "$(owner /etc/yip-test-victim)" = root ] || fail "a hard-linked root file went to $(owner /etc/yip-test-victim)"
    [ "$(owner /etc/yip-test-victim2)" = root ] || fail "a symlinked root file went to $(owner /etc/yip-test-victim2)"
    [ "$(stat -c %U:%G /etc/yip-ctrl)" = root:yip-ctrl ] || fail "/etc/yip-ctrl is $(stat -c %U:%G /etc/yip-ctrl)"
    pass "Root case: install.sh refuses root-owned state entries, chowns none and quotes no planted name"

    # The runit service refuses the same way before it starts yip-ctrl.
    if OUTPUT_RUN=$(sh "$REPO_ROOT/contrib/runit/yip-ctrl/run" 2>&1); then
        echo "$OUTPUT_RUN"
        fail "the runit service started with root-owned state entries"
    fi
    check_refusal "the runit service" "$OUTPUT_RUN"
    [ "$(owner /etc/yip-test-victim)" = root ] || fail "the runit service handed over a hard-linked root file"
    pass "Root case: the runit service refuses with the repair command"

    # So does OpenRC's start_pre (sourced with eerror stubbed; no init runs).
    if OUTPUT_RC=$(sh -c 'eerror() { echo "$*" >&2; }; . "$1"; start_pre' sh \
        "$REPO_ROOT/contrib/openrc/yip-ctrl" 2>&1); then
        echo "$OUTPUT_RC"
        fail "OpenRC's start_pre accepted root-owned state entries"
    fi
    check_refusal "OpenRC's start_pre" "$OUTPUT_RC"
    [ "$(owner /etc/yip-test-victim)" = root ] || fail "OpenRC's start_pre handed over a hard-linked root file"
    pass "Root case: OpenRC's start_pre refuses with the repair command"

    # After the admin's repair (here: drop the planted links, hand over the
    # database), install.sh goes through.
    rm -f /var/lib/yip-ctrl/hardlink /var/lib/yip-ctrl/symlink "/var/lib/yip-ctrl/x; touch pwned1" \
        '/var/lib/yip-ctrl/$(touch pwned2)' "/var/lib/yip-ctrl/a
b" /var/lib/yip-ctrl/-rf
    # The printed command; ctrl.db-wal and the rest do not exist here.
    sh -c "$FIXED_CHOWN" 2>/dev/null || true
    OUTPUT_ROOT=$(install_as_root) || { echo "$OUTPUT_ROOT"; fail "install.sh failed after the repair"; }
    pass "Root case: install.sh succeeds once the state dir is yip-ctrl's"
    exit 0
fi

# -----------------------------------------------------------------------------
# Test Case 1: Valid install into sandbox paths (systemd)
# -----------------------------------------------------------------------------
echo "=== Test Case 1: Valid install into sandbox paths ==="
SB1="$TEST_ROOT/sandbox_1"
mkdir -p "$SB1"

OUTPUT_1=$(BINDIR="$SB1/bin" \
CONFDIR="$SB1/etc/yip" \
SYSD_DIR="$SB1/etc/systemd/system" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="systemd" \
sh "$INSTALL_SH" 2>&1)

# Check binaries
[ -f "$SB1/bin/yipd" ] || fail "yipd binary not installed"
[ -x "$SB1/bin/yipd" ] || fail "yipd binary is not executable"
[ -f "$SB1/bin/yip-ca" ] || fail "yip-ca binary not installed"
[ -x "$SB1/bin/yip-ca" ] || fail "yip-ca binary is not executable"
[ -f "$SB1/bin/yip-rendezvous" ] || fail "yip-rendezvous binary not installed"
[ -x "$SB1/bin/yip-rendezvous" ] || fail "yip-rendezvous binary is not executable"
[ -x "$SB1/bin/yip-ctrl" ] || fail "yip-ctrl binary not installed or not executable"
case "$OUTPUT_1" in
    *"yip-rendezvous, yip-ctrl}"*) ;;
    *) fail "install summary does not list yip-ctrl: $OUTPUT_1" ;;
esac

# Verify execution of installed binary
BIN_OUT=$("$SB1/bin/yipd")
case "$BIN_OUT" in
    *"yipd mock v0.1.0"*) ;;
    *) fail "yipd execution output unexpected: $BIN_OUT" ;;
esac

# Check config seeding
[ -f "$SB1/etc/yip/yipd.conf.example" ] || fail "yipd.conf.example not created"
grep -q "listen=0.0.0.0" "$SB1/etc/yip/yipd.conf.example" || fail "example config content mismatch"

# Check systemd service unit installation
[ -f "$SB1/etc/systemd/system/yipd.service" ] || fail "yipd.service not installed"
[ -f "$SB1/etc/systemd/system/yip-rendezvous.service" ] || fail "yip-rendezvous.service not installed"
[ -f "$SB1/etc/systemd/system/yip-ctrl.service" ] || fail "yip-ctrl.service not installed"

pass "Test Case 1 passed: Binaries, permissions, config, and systemd units verified"

# -----------------------------------------------------------------------------
# Test Case 2: Corrupted tarball (SHA-256 verification failure)
# -----------------------------------------------------------------------------
echo "=== Test Case 2: Checksum mismatch rejection ==="
SB2="$TEST_ROOT/sandbox_2"
mkdir -p "$SB2"

CORRUPTED_TARBALL="$TEST_ROOT/corrupted-$TARBALL_NAME"
cp "$MOCK_TARBALL" "$CORRUPTED_TARBALL"
# Tamper with archive
echo "TAMPERED DATA" >> "$CORRUPTED_TARBALL"

set +e
OUTPUT_2=$(BINDIR="$SB2/bin" \
CONFDIR="$SB2/etc/yip" \
LOCAL_TARBALL="$CORRUPTED_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="none" \
sh "$INSTALL_SH" 2>&1)
EXIT_CODE_2=$?
set -e

[ "$EXIT_CODE_2" -ne 0 ] || fail "install.sh succeeded on corrupted tarball (expected non-zero exit)"
case "$OUTPUT_2" in
    *"Checksum verification failed"*) ;;
    *) fail "Error output missing checksum failure notice: $OUTPUT_2" ;;
esac
[ ! -f "$SB2/bin/yipd" ] || fail "Binaries installed despite checksum mismatch"
[ ! -f "$SB2/etc/yip/yipd.conf.example" ] || fail "Config seeded despite checksum mismatch"

pass "Test Case 2 passed: Corrupted tarball was rejected before installation"

# -----------------------------------------------------------------------------
# Test Case 3: Explicit INIT_SYSTEM selection
# -----------------------------------------------------------------------------
echo "=== Test Case 3a: Explicit INIT_SYSTEM=openrc ==="
SB3A="$TEST_ROOT/sandbox_3a"
mkdir -p "$SB3A"

BINDIR="$SB3A/bin" \
CONFDIR="$SB3A/etc/yip" \
OPENRC_DIR="$SB3A/etc/init.d" \
SYSD_DIR="$SB3A/etc/systemd/system" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="openrc" \
sh "$INSTALL_SH" >/dev/null 2>&1

[ -f "$SB3A/bin/yipd" ] || fail "binaries not installed"
[ -f "$SB3A/etc/init.d/yipd" ] || fail "OpenRC yipd service not installed"
[ -x "$SB3A/etc/init.d/yipd" ] || fail "OpenRC yipd service not executable"
[ -f "$SB3A/etc/init.d/yip-rendezvous" ] || fail "OpenRC yip-rendezvous service not installed"
[ -x "$SB3A/etc/init.d/yip-rendezvous" ] || fail "OpenRC yip-rendezvous service not executable"
[ -x "$SB3A/etc/init.d/yip-ctrl" ] || fail "OpenRC yip-ctrl service not installed or not executable"
[ ! -f "$SB3A/etc/systemd/system/yipd.service" ] || fail "systemd service installed when INIT_SYSTEM=openrc"

pass "Test Case 3a passed: OpenRC services correctly installed with executable permissions"

echo "=== Test Case 3b: Explicit INIT_SYSTEM=runit ==="
SB3B="$TEST_ROOT/sandbox_3b"
mkdir -p "$SB3B"

BINDIR="$SB3B/bin" \
CONFDIR="$SB3B/etc/yip" \
RUNIT_DIR="$SB3B/etc/sv" \
SYSD_DIR="$SB3B/etc/systemd/system" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="runit" \
sh "$INSTALL_SH" >/dev/null 2>&1

[ -f "$SB3B/bin/yipd" ] || fail "binaries not installed"
[ -f "$SB3B/etc/sv/yipd/run" ] || fail "runit yipd run script not installed"
[ -x "$SB3B/etc/sv/yipd/run" ] || fail "runit yipd run script not executable"
[ -f "$SB3B/etc/sv/yipd/log/run" ] || fail "runit yipd log/run script not installed"
[ -x "$SB3B/etc/sv/yipd/log/run" ] || fail "runit yipd log/run script not executable"
[ -f "$SB3B/etc/sv/yip-rendezvous/run" ] || fail "runit yip-rendezvous run script not installed"
[ -x "$SB3B/etc/sv/yip-rendezvous/run" ] || fail "runit yip-rendezvous run script not executable"
[ -x "$SB3B/etc/sv/yip-ctrl/run" ] || fail "runit yip-ctrl run script not installed or not executable"
[ -x "$SB3B/etc/sv/yip-ctrl/log/run" ] || fail "runit yip-ctrl log/run script not installed or not executable"
[ ! -f "$SB3B/etc/systemd/system/yipd.service" ] || fail "systemd service installed when INIT_SYSTEM=runit"

pass "Test Case 3b passed: runit service directory and scripts installed"

echo "=== Test Case 3c: Explicit INIT_SYSTEM=none ==="
SB3C="$TEST_ROOT/sandbox_3c"
mkdir -p "$SB3C"

BINDIR="$SB3C/bin" \
CONFDIR="$SB3C/etc/yip" \
SYSD_DIR="$SB3C/etc/systemd/system" \
OPENRC_DIR="$SB3C/etc/init.d" \
RUNIT_DIR="$SB3C/etc/sv" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="none" \
sh "$INSTALL_SH" >/dev/null 2>&1

[ -f "$SB3C/bin/yipd" ] || fail "binaries not installed"
[ -f "$SB3C/etc/yip/yipd.conf.example" ] || fail "example config not seeded"
[ ! -f "$SB3C/etc/systemd/system/yipd.service" ] || fail "systemd service installed when INIT_SYSTEM=none"
[ ! -f "$SB3C/etc/init.d/yipd" ] || fail "OpenRC service installed when INIT_SYSTEM=none"
[ ! -d "$SB3C/etc/sv/yipd" ] || fail "runit service installed when INIT_SYSTEM=none"

pass "Test Case 3c passed: INIT_SYSTEM=none skips service registration"

echo "=== Test Case 3d: Explicit INIT_SYSTEM=systemd ==="
SB3D="$TEST_ROOT/sandbox_3d"
mkdir -p "$SB3D"

BINDIR="$SB3D/bin" \
CONFDIR="$SB3D/etc/yip" \
SYSD_DIR="$SB3D/etc/systemd/system" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="systemd" \
sh "$INSTALL_SH" >/dev/null 2>&1

[ -f "$SB3D/bin/yipd" ] || fail "binaries not installed"
[ -f "$SB3D/etc/systemd/system/yipd.service" ] || fail "systemd yipd.service missing"
[ -f "$SB3D/etc/systemd/system/yip-rendezvous.service" ] || fail "systemd yip-rendezvous.service missing"

pass "Test Case 3d passed: INIT_SYSTEM=systemd correctly installed units"

# -----------------------------------------------------------------------------
# Test Case 4: Invalid INIT_SYSTEM handling
# -----------------------------------------------------------------------------
echo "=== Test Case 4: Invalid INIT_SYSTEM handling ==="
SB4="$TEST_ROOT/sandbox_4"
mkdir -p "$SB4"

set +e
OUTPUT_4=$(BINDIR="$SB4/bin" \
CONFDIR="$SB4/etc/yip" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
INIT_SYSTEM="nonexistent_init" \
sh "$INSTALL_SH" 2>&1)
EXIT_CODE_4=$?
set -e

[ "$EXIT_CODE_4" -ne 0 ] || fail "install.sh succeeded with invalid INIT_SYSTEM"
case "$OUTPUT_4" in
    *"Unknown INIT_SYSTEM"*) ;;
    *) fail "Unexpected output for invalid INIT_SYSTEM: $OUTPUT_4" ;;
esac

pass "Test Case 4 passed: Unknown INIT_SYSTEM correctly rejected"

# -----------------------------------------------------------------------------
# Test Case 5: Architecture and Missing Binary Checks
# -----------------------------------------------------------------------------
echo "=== Test Case 5: Missing binary in archive detection ==="
SB5="$TEST_ROOT/sandbox_5"
mkdir -p "$SB5"

INCOMPLETE_DIR="$TEST_ROOT/incomplete_release"
mkdir -p "$INCOMPLETE_DIR/yip-v${VERSION}-${TARGET}"
# Only create yipd, omit yip-ca and yip-rendezvous
echo "#!/bin/sh" > "$INCOMPLETE_DIR/yip-v${VERSION}-${TARGET}/yipd"
chmod +x "$INCOMPLETE_DIR/yip-v${VERSION}-${TARGET}/yipd"
tar -czf "$INCOMPLETE_DIR/incomplete.tar.gz" -C "$INCOMPLETE_DIR" "yip-v${VERSION}-${TARGET}"

set +e
OUTPUT_5=$(BINDIR="$SB5/bin" \
CONFDIR="$SB5/etc/yip" \
LOCAL_TARBALL="$INCOMPLETE_DIR/incomplete.tar.gz" \
INIT_SYSTEM="none" \
sh "$INSTALL_SH" 2>&1)
EXIT_CODE_5=$?
set -e

[ "$EXIT_CODE_5" -ne 0 ] || fail "install.sh succeeded with missing required binaries"
case "$OUTPUT_5" in
    *"not found in release archive"*|*"missing from release archive"*) ;;
    *) fail "Unexpected output for missing binary: $OUTPUT_5" ;;
esac

pass "Test Case 5 passed: Incomplete archive with missing binaries detected and rejected"

# -----------------------------------------------------------------------------
# Test Case 6: Unprivileged user installation with only BINDIR override
# -----------------------------------------------------------------------------
echo "=== Test Case 6: Unprivileged installation with only BINDIR specified ==="
SB6="$TEST_ROOT/sandbox_6"
mkdir -p "$SB6/bin" "$SB6/home"

export HOME="$SB6/home"
export XDG_CONFIG_HOME="$SB6/home/.config"

set +e
OUTPUT_6=$(BINDIR="$SB6/bin" \
LOCAL_TARBALL="$MOCK_TARBALL" \
LOCAL_SHA256SUMS="$MOCK_SHA256SUMS" \
sh "$INSTALL_SH" 2>&1)
EXIT_CODE_6=$?
set -e

[ "$EXIT_CODE_6" -eq 0 ] || fail "install.sh failed with only BINDIR set: $OUTPUT_6"
[ -x "$SB6/bin/yipd" ] || fail "yipd not installed in user BINDIR"
[ -f "$SB6/home/.config/yip/yipd.conf.example" ] || fail "Config not seeded in user config directory: $OUTPUT_6"

pass "Test Case 6 passed: Unprivileged user install gracefully defaults to user XDG config path"

# -----------------------------------------------------------------------------
# Test Case 7: A release without yip-ctrl (before 0.3.0) still installs
# -----------------------------------------------------------------------------
echo "=== Test Case 7: Release archive without yip-ctrl ==="
SB7="$TEST_ROOT/sandbox_7"
mkdir -p "$SB7"

OLD_DIR="$TEST_ROOT/old_release"
mkdir -p "$OLD_DIR"
cp -R "$STAGE_DIR" "$OLD_DIR/"
rm -f "$OLD_DIR/yip-v${VERSION}-${TARGET}/yip-ctrl"
tar -czf "$OLD_DIR/$TARBALL_NAME" -C "$OLD_DIR" "yip-v${VERSION}-${TARGET}"
(cd "$OLD_DIR" && sha256sum "$TARBALL_NAME" > "SHA256SUMS")

set +e
OUTPUT_7=$(BINDIR="$SB7/bin" \
CONFDIR="$SB7/etc/yip" \
SYSD_DIR="$SB7/etc/systemd/system" \
LOCAL_TARBALL="$OLD_DIR/$TARBALL_NAME" \
LOCAL_SHA256SUMS="$OLD_DIR/SHA256SUMS" \
INIT_SYSTEM="systemd" \
sh "$INSTALL_SH" 2>&1)
EXIT_CODE_7=$?
set -e

[ "$EXIT_CODE_7" -eq 0 ] || fail "install.sh failed on a release without yip-ctrl: $OUTPUT_7"
[ -x "$SB7/bin/yipd" ] || fail "yipd not installed from a release without yip-ctrl"
[ ! -e "$SB7/bin/yip-ctrl" ] || fail "yip-ctrl installed although the archive has none"
[ ! -e "$SB7/etc/systemd/system/yip-ctrl.service" ] || fail "yip-ctrl.service installed without the binary"
case "$OUTPUT_7" in
    *"yip-ctrl is not in this release archive"*) ;;
    *) fail "no note about the missing yip-ctrl: $OUTPUT_7" ;;
esac

pass "Test Case 7 passed: a release without yip-ctrl installs the other binaries"

echo ""
echo "=========================================="
printf "%bALL INSTALLER INTEGRATION TESTS PASSED!%b\n" "${GREEN}" "${NC}"
echo "=========================================="
