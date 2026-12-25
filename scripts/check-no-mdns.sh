#!/usr/bin/env bash
# Fail unless this yipd binary refuses mdns=on: the mDNS reflector is not ready
# yet, and only test builds (--features unstable-mdns) may accept it.
# Usage: check-no-mdns.sh <yipd-binary>
set -euo pipefail

yipd="${1:?Usage: $0 <yipd-binary>}"
text='the mDNS reflector is not ready in this version'

# Works for any architecture: a build with the feature has no such text.
grep -aqF "$text" "$yipd" || { echo "error: $yipd was built with unstable-mdns" >&2; exit 1; }

# And in use, if it runs here. The config is refused before anything starts.
"$yipd" --version >/dev/null 2>&1 || { echo "$yipd refuses mdns=on (not run here)"; exit 0; }
conf="$(mktemp)"
trap 'rm -f "$conf"' EXIT
key="$(printf '01%.0s' {1..32})"
printf '%s\n' "local_private=$key" "local_public=$key" "peer_public=$key" mdns=on >"$conf"
if out="$(timeout 20 "$yipd" "$conf" 2>&1)" || ! grep -qF "$text" <<<"$out"; then
    echo "error: $yipd did not refuse mdns=on: $out" >&2
    exit 1
fi
echo "$yipd refuses mdns=on"
