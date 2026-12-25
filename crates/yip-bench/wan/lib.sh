# Shared helpers for the WAN benchmark suite. Source this from every script:
#   SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; . "$SUITE_DIR/lib.sh"
# It loads wan.env, defines A()/B() remote-exec helpers, logging, and CSV output.
set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SUITE_DIR/../../.." && pwd)"

# ── config ──────────────────────────────────────────────────────────────────
if [[ -f "$SUITE_DIR/wan.env" ]]; then
    # shellcheck disable=SC1091
    . "$SUITE_DIR/wan.env"
elif [[ -f "$SUITE_DIR/wan.env.example" && "${ALLOW_EXAMPLE_ENV:-0}" == "1" ]]; then
    # shellcheck disable=SC1091
    . "$SUITE_DIR/wan.env.example"
else
    echo "FATAL: $SUITE_DIR/wan.env not found — copy wan.env.example and fill it in." >&2
    exit 1
fi
: "${HOST_A:?}" "${HOST_B:?}" "${SSH_USER:?}" "${SSH_KEY:?}"

# Facts about the run (host, versions, per-tunnel MTU and path kind), one
# "<subject> key=value ..." line each; collect.sh renders them with the results.
FACTS_FILE="${FACTS_FILE:-$SUITE_DIR/results/.facts}"
fact() { mkdir -p "$(dirname "$FACTS_FILE")"; printf '%s %s\n' "$1" "$2" >> "$FACTS_FILE"; }

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new
          -o ServerAliveInterval=5 -i "$SSH_KEY")

# ── remote exec ─────────────────────────────────────────────────────────────
# A "<cmd>"  runs <cmd> on node A;  B "<cmd>" on node B.  Both fail-fast (-e).
A() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$HOST_A" "$@"; }
B() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$HOST_B" "$@"; }
# Non-fatal variants (return status, never abort the caller under set -e).
Aq() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$HOST_A" "$@" || true; }
Bq() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$HOST_B" "$@" || true; }
put_A() { scp -q "${SSH_OPTS[@]}" "$1" "$SSH_USER@$HOST_A:$2"; }
put_B() { scp -q "${SSH_OPTS[@]}" "$1" "$SSH_USER@$HOST_B:$2"; }

# ── logging ─────────────────────────────────────────────────────────────────
# No Date.now in scripts here — plain shell `date` is fine (these are host tools).
log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
warn() { printf '\033[1;33m[%s] WARN:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '\033[1;31m[%s] FATAL:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

# scrub_addrs <text>: <text> with every IPv4 and IPv6 address, and the two
# hosts' names as configured, replaced by "<addr>". For anything written to
# disk under results/ (the workflow commits that folder).
scrub_addrs() {
    local t="$*" h
    for h in "${HOST_A:-}" "${HOST_B:-}"; do [ -n "$h" ] && t="${t//"$h"/<addr>}"; done
    sed -E -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<addr>/g' \
           -e 's/\[?([0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(%[A-Za-z0-9_.-]+)?\]?/<addr>/g' <<<"$t"
}

# ── CSV output ──────────────────────────────────────────────────────────────
# csv_row <tunnel> <profile> <param> <metric> <value> <conditions>
CSV_HEADER="ts,host_pair,commit,tunnel,profile,param,metric,value,conditions"
csv_row() {
    local ts commit
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    commit="$(cd "$REPO_ROOT" && git rev-parse --short "${YIP_COMMIT:-HEAD}" 2>/dev/null || echo unknown)"
    printf '%s,%s->%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$ts" "${HOST_A_LABEL:-host A}" "${HOST_B_LABEL:-host B}" "$commit" \
        "${1//,/;}" "${2//,/;}" "${3//,/;}" "${4//,/;}" "${5//,/;}" "${6//,/;}" \
        >> "$CSV_FILE"
}
