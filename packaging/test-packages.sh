#!/usr/bin/env bash
# test-packages.sh <dist-dir> <version>
#
# Installs the x86_64 packages from <dist-dir> (as built by build-packages.sh)
# in clean Debian, Fedora, Alpine and Arch containers, and checks that the
# binaries run and the service files landed where the distro expects them,
# pointing at /usr/bin. Needs docker.
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 <dist-dir> <version>" >&2
    exit 2
fi
dist=$(cd "$1" && pwd)
version=${2#v}
root=$(cd "$(dirname "$0")/.." && pwd)
fail=0

# Run as root in a throwaway container with the artifacts mounted read-only.
in_container() {
    local image=$1 script=$2
    docker run --rm -v "$dist:/dist:ro" -v "$root/packaging:/packaging:ro" "$image" sh -euc "$script"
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

check deb in_container debian:stable-slim "
dpkg -i /dist/yip_*_amd64.deb
$checks
$systemd_checks
dpkg -r yip
test ! -e /usr/bin/yipd
"

check rpm in_container fedora:latest "
rpm -i --nosignature /dist/yip-*.x86_64.rpm
$checks
$systemd_checks
rpm -e yip
test ! -e /usr/bin/yipd
"

check apk in_container alpine:latest "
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
apk del yip
test ! -e /usr/bin/yipd
"

# Arch: build yip-bin from the rendered PKGBUILD with the local tarball, as an
# unprivileged user (makepkg refuses root), then install it with pacman.
check arch in_container archlinux:latest "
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
chown -R builder /build
su builder -c 'cd /build && makepkg --nodeps --noconfirm' >/dev/null
pacman -U --noconfirm /build/yip-bin-${version}-1-x86_64.pkg.tar.zst >/dev/null
$checks
$systemd_checks
pacman -R --noconfirm yip-bin >/dev/null
test ! -e /usr/bin/yipd
"

exit "$fail"
