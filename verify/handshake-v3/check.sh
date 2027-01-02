#!/bin/sh
# ProVerif's exit status alone does not distinguish true, false and unknown.
set -eu
cd "$(dirname "$0")"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
trap 'exit 1' HUP INT TERM

if ! proverif handshake.pv >"$log"; then
    tail -n 20 "$log" >&2
    exit 1
fi

# The last query asks whether completed exchanges with public records
# are impossible. Require a concrete completion, not an inconclusive result.
expected='RESULT not (event(outbound(k)) && attacker(k)) is true.
RESULT not (event(inbound(k)) && attacker(k)) is true.
RESULT not (event(completed(record)) && attacker(record)) is false.'
actual=$(sed -n '/^RESULT /p' "$log")
printf '%s\n' "$actual"
if [ "$actual" != "$expected" ]; then
    echo 'Unexpected ProVerif results. Run proverif handshake.pv for details.' >&2
    exit 1
fi
