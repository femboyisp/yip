#!/usr/bin/env bash
# test-packages.sh <dist-dir> <version> [distro...]
#
# Installs the x86_64 packages from <dist-dir> (as built by build-packages.sh)
# in clean distro containers and checks that the binaries run, the service
# files landed where the distro expects them, pointing at /usr/bin, and the
# yip-ctrl user and directories exist. Needs docker.
#
# distro is any of debian, ubuntu, fedora, alpine, arch and void; the default
# is all of them but void, plus void when VOID_DIR is set. debian-upgrade,
# fedora-upgrade, alpine-upgrade and arch-upgrade (needs UPGRADE_FROM)
# install the previous release first and start its yipd, then upgrade to the
# packages under test: the upgrade must leave that yipd running, say so and
# how to restart it, and add what the old release lacked (yip-ctrl, its user
# and the control groups).
#
# The services are then started and must stay up
# (packaging/scripts/check-services-start.sh): OpenRC on Alpine through
# rc-service, runit on Void through runsvdir, and on Debian, Ubuntu, Fedora
# and Arch each unit is checked with systemd-analyze verify and its ExecStart run in
# the foreground as the unit would. No container boots an init system or runs
# privileged: the service containers get /dev/net/tun and the capabilities
# yipd needs (NET_ADMIN, BPF, IPC_LOCK), nothing more.
#
#   REPO_DIR  the signed repositories from packaging/repo/build-repos.sh. Debian
#             and Ubuntu then install with apt and Fedora with dnf from them,
#             with signature checks on, instead of from the package files.
#   VOID_DIR  the Void package and its repository index, from
#             packaging/void/build-void.sh.
#   UPGRADE_FROM  the previous release's x86_64 assets, from
#             packaging/scripts/fetch-upgrade-from.sh.
#
# On Alpine and Void the services are left running and the package removed:
# removal must stop them. (The systemd units' stop on removal needs a booted
# systemd: packaging/scripts/smoke-upgrade-systemd.sh, on the runner.)
set -euo pipefail

if [ $# -lt 2 ]; then
    echo "usage: $0 <dist-dir> <version> [distro...]" >&2
    exit 2
fi
dist=$(cd "$1" && pwd)
version=${2#v}
shift 2
arch_ver=$(sh "$(dirname "$0")/scripts/pkg-version.sh" arch "$version")
root=$(cd "$(dirname "$0")/.." && pwd)
repo=${REPO_DIR:+$(cd "$REPO_DIR" && pwd)}
void=${VOID_DIR:+$(cd "$VOID_DIR" && pwd)}
old=${UPGRADE_FROM:+$(cd "$UPGRADE_FROM" && pwd)}
if [ $# -gt 0 ]; then
    distros="$*"
else
    distros="debian ubuntu fedora alpine arch${void:+ void}"
fi
fail=0

mounts=(-v "$dist:/dist:ro" -v "$root/packaging:/packaging:ro")
[ -n "$repo" ] && mounts+=(-v "$repo:/repo:ro")
[ -n "$void" ] && mounts+=(-v "$void:/void:ro")
[ -n "$old" ] && mounts+=(-v "$old:/old:ro")

# Every container is removed afterwards, gets no TTY and runs in its own
# session with stdin closed, so nothing in it can reach the caller's terminal.
docker_run() {
    setsid -w docker run --rm "$@" </dev/null
}

# Every image by digest (packaging/images.lock); an unlisted one fails.
pinned() {
    sh "$root/packaging/scripts/pinned-image.sh" "$1"
}

# Run as root in a throwaway container with the artifacts mounted read-only.
in_container() {
    local image script=$2
    image=$(pinned "$1") || return 1
    docker_run "${mounts[@]}" "$image" sh -euc "$script"
}

# Like in_container, with what the services need to start: yipd's TUN device
# and capabilities, an unlimited memlock limit, and a tmpfs /run.
# shellcheck disable=SC2329 # invoked through check
in_svc_container() {
    local image script=$2
    image=$(pinned "$1") || return 1
    docker_run --device /dev/net/tun \
        --cap-add NET_ADMIN --cap-add BPF --cap-add IPC_LOCK \
        --ulimit memlock=-1:-1 --tmpfs /run --tmpfs /tmp \
        "${mounts[@]}" "$image" sh -euc "$script"
}

# Shared checks once the package is installed.
checks='
for b in yipd yip-ca yip-rendezvous yip-ctrl; do
    test -x /usr/bin/$b
    command -v $b >/dev/null
done
yipd --version | grep -q "^yipd "
yip-ctrl --help 2>&1 | grep -q "^yip-ctrl "
sh /packaging/scripts/check-ctrl-service.sh
test -d /etc/yip
test -f /usr/share/yip/example.config
grep -q "^yip:" /etc/group
grep -q "^yip-operators:" /etc/group
test "$(readlink "$(command -v yipctl)")" = yipd
yipctl --version | grep -q "^yipd "
'
systemd_checks='
for u in yipd yip-rendezvous yip-ctrl; do
    grep -q "^ExecStart=/usr/bin/" /usr/lib/systemd/system/$u.service
done
grep -q "^EnvironmentFile=-/etc/default/yip-rendezvous" /usr/lib/systemd/system/yip-rendezvous.service
grep -q "^EnvironmentFile=-/etc/default/yip-ctrl" /usr/lib/systemd/system/yip-ctrl.service
grep -q "^User=yip-ctrl" /usr/lib/systemd/system/yip-ctrl.service
grep -q "^Group=yip-ctrl" /usr/lib/systemd/system/yip-ctrl.service
test -f /etc/default/yip-ctrl
grep -q "^ExecReload=/bin/kill -HUP " /usr/lib/systemd/system/yipd.service
grep -q "^ExecStart=/usr/bin/yipd /etc/yip/yipd.conf --control-default /run/yipd/yip.sock$" /usr/lib/systemd/system/yipd.service
sh /packaging/scripts/check-rendezvous-settings.sh /etc/default/yip-rendezvous
'
# Debian-family install: the .deb, or apt from the signed repository.
deb_install() {
    if [ -n "$repo" ]; then
        cat <<'EOF'
export DEBIAN_FRONTEND=noninteractive
cp /repo/yip.gpg /usr/share/keyrings/yip.gpg
sed 's#^URIs: .*#URIs: file:///repo/apt#' /repo/yip.sources >/etc/apt/sources.list.d/yip.sources
apt-get update -o APT::Update::Error-Mode=any >/tmp/apt.log 2>&1 || { cat /tmp/apt.log; exit 1; }
apt-get install -y --no-install-recommends yip yip-archive-keyring >/dev/null
# The keyring package owns the key apt checks with, so a renewed key reaches
# apt users with their next upgrade.
dpkg -S /usr/share/keyrings/yip.gpg | grep -q '^yip-archive-keyring:'
cmp /repo/yip.gpg /usr/share/keyrings/yip.gpg
EOF
    else
        echo 'dpkg -i /dist/yip_*_amd64.deb'
    fi
}

rpm_install() {
    if [ -n "$repo" ]; then
        cat <<'EOF'
sed -e 's#^baseurl=.*#baseurl=file:///repo/rpm#' -e 's#^gpgkey=.*#gpgkey=file:///repo/yip.asc#' \
    /repo/yip.repo >/etc/yum.repos.d/yip.repo
dnf install -y --repo yip yip >/dev/null
rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' yip | grep -qv '^(none)(none)$'
EOF
    else
        echo 'rpm -i --nosignature /dist/yip-*.x86_64.rpm'
    fi
}

# The upgrade tests: start the previous release's yipd in the background
# (old_start), upgrade with the output in /tmp/upgrade.log, then
# upgrade_checks: the same process still runs the old, now deleted, binary
# and the package said so.
old_start='
cp /usr/share/yip/example.config /etc/yip/yipd.conf
/usr/bin/yipd /etc/yip/yipd.conf >/tmp/old-yipd.log 2>&1 &
echo $! >/tmp/old-yipd.pid
sleep 3
kill -0 "$(cat /tmp/old-yipd.pid)" || { echo "the previous yipd did not start:"; cat /tmp/old-yipd.log; exit 1; }
'
upgrade_checks='
cat /tmp/upgrade.log
pid=$(cat /tmp/old-yipd.pid)
kill -0 "$pid" || { echo "FAIL: the upgrade stopped the running yipd"; exit 1; }
readlink "/proc/$pid/exe" | grep -q "(deleted)" || { echo "FAIL: yipd was restarted, or not upgraded"; exit 1; }
grep -qF "still running the version it was started with: yipd(pid $pid)" /tmp/upgrade.log || { echo "FAIL: no restart notice"; exit 1; }
grep -qF "When convenient:" /tmp/upgrade.log
test -x /usr/bin/yip-ctrl
getent passwd yip-ctrl >/dev/null
kill "$pid"
rm -f /etc/yip/yipd.conf
'
# A /usr/bin/yipctl made by hand before the upgrade (a regular file); after
# it, yipctl must be the package's link to yipd.
handmade_yipctl='echo "made by hand" >/usr/bin/yipctl'
yipctl_taken_over='test "$(readlink /usr/bin/yipctl)" = yipd || { echo "FAIL: the upgrade left the hand-made /usr/bin/yipctl"; exit 1; }'
# After removing a package whose services were left running.
none_left='
sleep 2
for p in /proc/[0-9]*; do
    case "$(cat "$p/comm" 2>/dev/null)" in
    yipd | yip-rendezvous | yip-ctrl)
        echo "FAIL: $(cat "$p/comm") still runs after removal"
        exit 1
        ;;
    esac
done
'
need_old() {
    [ -n "$old" ] || { echo "$1: set UPGRADE_FROM (packaging/scripts/fetch-upgrade-from.sh)" >&2; return 1; }
}

check() {
    local name=$1
    shift
    if "$@"; then
        echo "PASS $name"
    else
        echo "FAIL $name"
        fail=1
    fi
}

for distro in $distros; do
    case "$distro" in
    debian | ubuntu)
        image=debian:stable-slim
        [ "$distro" = ubuntu ] && image=ubuntu:24.04
        # systemd only for systemd-analyze; it is never booted.
        check "$distro${repo:+ (signed apt repository)}" in_svc_container "$image" "
apt-get update >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd >/dev/null
$(deb_install)
$checks
$systemd_checks
sh /packaging/scripts/check-services-start.sh systemd
dpkg -r yip
test ! -e /usr/bin/yipd
"
        ;;
    fedora)
        check "fedora${repo:+ (signed dnf repository)}" in_svc_container fedora:latest "
dnf install -y systemd >/dev/null
$(rpm_install)
$checks
$systemd_checks
sh /packaging/scripts/check-services-start.sh systemd
rpm -e yip
test ! -e /usr/bin/yipd
"
        ;;
    alpine)
        # OpenRC without an init: rc-service works once a softlevel exists.
        check alpine in_svc_container alpine:latest "
apk add --no-cache openrc >/dev/null
sed -i -e 's/^#\\?rc_sys=.*/rc_sys=\"docker\"/' -e 's/^#\\?rc_provide=.*/rc_provide=\"loopback net\"/' /etc/rc.conf
mkdir -p /run/openrc && touch /run/openrc/softlevel
apk add --no-cache --allow-untrusted /dist/yip_*_x86_64.apk
$checks
for s in yipd yip-rendezvous yip-ctrl; do
    test -x /etc/init.d/\$s
    grep -q '^command=\"/usr/bin/' /etc/init.d/\$s
done
sh /packaging/scripts/check-rendezvous-settings.sh /etc/conf.d/yip-rendezvous
test -f /etc/conf.d/yip-ctrl
grep -q 'YIPD_CONTROL-/run/yipd/yip.sock' /etc/init.d/yipd
grep -q '^command_user=\"yip-ctrl:yip-ctrl\"' /etc/init.d/yip-ctrl
YIP_KEEP_RUNNING=1 sh /packaging/scripts/check-services-start.sh openrc
apk del yip
test ! -e /usr/bin/yipd
$none_left
"
        ;;
    arch)
        # Build yip-bin from the rendered PKGBUILD with the local tarball, as
        # an unprivileged user (makepkg refuses root), then install it.
        check arch in_svc_container archlinux:latest "
pacman -Sy --noconfirm --needed base-devel >/dev/null
useradd -m builder
mkdir /build
cp /dist/yip-v${version}-x86_64-unknown-linux-musl.tar.gz /build/
{
    awk '\$2 ~ /x86_64-unknown-linux-musl.tar.gz\$/' /dist/SHA256SUMS
    echo '0000000000000000000000000000000000000000000000000000000000000000  yip-v${version}-aarch64-unknown-linux-musl.tar.gz'
    echo '0000000000000000000000000000000000000000000000000000000000000000  yip-v${version}-armv7-unknown-linux-musleabihf.tar.gz'
} >/build/SHA256SUMS
bash /packaging/arch/render-pkgbuild.sh ${version} /build/SHA256SUMS '' >/build/PKGBUILD
cp /packaging/arch/yip-bin.install /build/
chown -R builder /build
su builder -c 'cd /build && makepkg --nodeps --noconfirm' >/dev/null
pacman -U --noconfirm /build/yip-bin-${arch_ver}-1-x86_64.pkg.tar.zst >/dev/null
$checks
$systemd_checks
sh /packaging/scripts/check-services-start.sh systemd
pacman -R --noconfirm yip-bin >/dev/null
test ! -e /usr/bin/yipd
"
        ;;
    debian-upgrade)
        need_old "$distro" || { fail=1; continue; }
        check "$distro (from $(ls "$old"/yip_*_amd64.deb | sed 's#.*/##'))" in_svc_container debian:stable-slim "
dpkg -i /old/yip_*_amd64.deb >/dev/null
$handmade_yipctl
$old_start
dpkg -i /dist/yip_*_amd64.deb >/tmp/upgrade.log 2>&1
$upgrade_checks
$yipctl_taken_over
dpkg -S /usr/bin/yipctl | grep -q '^yip:'
$checks
"
        ;;
    fedora-upgrade)
        need_old "$distro" || { fail=1; continue; }
        check "$distro (from $(ls "$old"/yip-*.x86_64.rpm | sed 's#.*/##'))" in_svc_container fedora:latest "
rpm -i --nosignature /old/yip-*.x86_64.rpm
$handmade_yipctl
$old_start
rpm -U --nosignature /dist/yip-*.x86_64.rpm >/tmp/upgrade.log 2>&1
$upgrade_checks
$yipctl_taken_over
rpm -qf /usr/bin/yipctl | grep -q '^yip-'
$checks
"
        ;;
    alpine-upgrade)
        need_old "$distro" || { fail=1; continue; }
        check "$distro (from $(ls "$old"/yip_*_x86_64.apk | sed 's#.*/##'))" in_svc_container alpine:latest "
apk add --no-cache --allow-untrusted /old/yip_*_x86_64.apk >/dev/null
$handmade_yipctl
$old_start
apk add --no-cache --allow-untrusted /dist/yip_*_x86_64.apk >/tmp/upgrade.log 2>&1
$upgrade_checks
$yipctl_taken_over
apk info --who-owns /usr/bin/yipctl | grep -q 'owned by yip-'
$checks
"
        ;;
    arch-upgrade)
        # The previous release's own PKGBUILD, built from its tarball, then
        # this one's.
        need_old "$distro" || { fail=1; continue; }
        check "$distro (from the previous PKGBUILD)" in_svc_container archlinux:latest "
pacman -Sy --noconfirm --needed base-devel >/dev/null
useradd -m builder
mkdir /old-build /build
cp /old/PKGBUILD /old/yip-v*-x86_64-unknown-linux-musl.tar.gz /old-build/
cp /dist/yip-v${version}-x86_64-unknown-linux-musl.tar.gz /packaging/arch/yip-bin.install /build/
{
    awk '\$2 ~ /x86_64-unknown-linux-musl.tar.gz\$/' /dist/SHA256SUMS
    echo '0000000000000000000000000000000000000000000000000000000000000000  yip-v${version}-aarch64-unknown-linux-musl.tar.gz'
    echo '0000000000000000000000000000000000000000000000000000000000000000  yip-v${version}-armv7-unknown-linux-musleabihf.tar.gz'
} >/build/SHA256SUMS
bash /packaging/arch/render-pkgbuild.sh ${version} /build/SHA256SUMS '' >/build/PKGBUILD
chown -R builder /old-build /build
su builder -c 'cd /old-build && makepkg --nodeps --noconfirm' >/dev/null
su builder -c 'cd /build && makepkg --nodeps --noconfirm' >/dev/null
pacman -U --noconfirm /old-build/yip-bin-*-x86_64.pkg.tar.zst >/dev/null
$old_start
# pacman refuses to install over a hand-made /usr/bin/yipctl and changes
# nothing (the docs say to remove it first).
$handmade_yipctl
if pacman -U --noconfirm /build/yip-bin-${arch_ver}-1-x86_64.pkg.tar.zst >/tmp/refused.log 2>&1; then
    echo 'FAIL: pacman installed over a hand-made /usr/bin/yipctl'; exit 1
fi
grep -q 'exists in filesystem' /tmp/refused.log
pacman -Q yip-bin | grep -qv ' ${arch_ver}-'
kill -0 \"\$(cat /tmp/old-yipd.pid)\" || { echo 'FAIL: the refused upgrade stopped yipd'; exit 1; }
rm /usr/bin/yipctl
pacman -U --noconfirm /build/yip-bin-${arch_ver}-1-x86_64.pkg.tar.zst >/tmp/upgrade.log 2>&1
$upgrade_checks
$checks
"
        ;;
    void)
        if [ -z "$void" ]; then
            echo "void: set VOID_DIR to the output of packaging/void/build-void.sh" >&2
            fail=1
            continue
        fi
        # runsvdir supervises /var/service, as runit does on a booted system
        # (here an ordinary process, not init).
        check void in_svc_container "${VOID_IMAGE:-ghcr.io/void-linux/void-glibc-full:latest}" "
xbps-install -Syu xbps >/dev/null
command -v runsvdir >/dev/null || xbps-install -y runit >/dev/null
# A yip-ctrl group already there (left by an earlier install, say): the
# user joins it.
groupadd -r yip-ctrl
$handmade_yipctl
xbps-install -y --repository /void yip
$yipctl_taken_over
xbps-query -o /usr/bin/yipctl | grep -q '^yip-'
test \"\$(id -gn yip-ctrl)\" = yip-ctrl
$checks
for s in yipd yip-rendezvous yip-ctrl; do
    test -x /etc/sv/\$s/run
    grep -q 'exec .*/usr/bin/' /etc/sv/\$s/run
    test -L /etc/sv/\$s/supervise
done
grep -q 'chpst -u yip-ctrl:yip-ctrl /usr/bin/yip-ctrl' /etc/sv/yip-ctrl/run
sh /packaging/scripts/check-rendezvous-settings.sh /etc/default/yip-rendezvous
test -f /etc/default/yip-ctrl
# On a booted Void /var/service links into /run; here it dangles.
[ -d /var/service ] || { rm -f /var/service; mkdir /var/service; }
mkdir -p /run/runit
runsvdir -P /var/service >/dev/null 2>&1 &
YIP_KEEP_RUNNING=1 sh /packaging/scripts/check-services-start.sh runit
xbps-remove -y yip >/dev/null
test ! -e /usr/bin/yipd
$none_left
for s in yipd yip-rendezvous yip-ctrl; do
    test ! -e /var/service/\$s
done
"
        ;;
    *)
        echo "unknown distro: $distro" >&2
        fail=1
        ;;
    esac
done

exit "$fail"
