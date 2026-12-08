#!/bin/sh
# check-rendezvous-settings.sh <settings-file>
#
# Run by test-packages.sh inside each distro container, after installing the
# package. The packaged yip-rendezvous settings file ships with no
# registration mode chosen: the server must then refuse to start (exit 2) and
# name the file; with the unsigned line uncommented it must run.
set -eu
f=$1

test -f "$f"
grep -q '^#YIP_RENDEZVOUS_ARGS="--allow-unsigned"' "$f"
if grep -q '^YIP_RENDEZVOUS_ARGS' "$f"; then
    echo "$f chooses a mode by default" >&2
    exit 1
fi

# As shipped: refused, and the message names the file.
YIP_RENDEZVOUS_ARGS=
. "$f"
status=0
# shellcheck disable=SC2086
yip-rendezvous --listen-udp 127.0.0.1:0 $YIP_RENDEZVOUS_ARGS 2>/tmp/rendezvous.err || status=$?
if [ "$status" != 2 ]; then
    echo "expected exit 2 with no mode chosen, got $status" >&2
    exit 1
fi
grep -qF "$f" /tmp/rendezvous.err

# With a mode chosen: it runs. (A copy, so the packaged file stays as shipped
# for the package's removal check.)
sed 's/^#\(YIP_RENDEZVOUS_ARGS="--allow-unsigned"\)/\1/' "$f" >/tmp/rendezvous.chosen
YIP_RENDEZVOUS_ARGS=
. /tmp/rendezvous.chosen
# shellcheck disable=SC2086
yip-rendezvous --listen-udp 127.0.0.1:0 $YIP_RENDEZVOUS_ARGS 2>/dev/null &
pid=$!
sleep 1
kill -0 "$pid"
kill "$pid"
