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

# gh_mask <value>...: in a GitHub Actions job, tell the runner to hide each
# value from the log from here on (hosts' addresses, generated passwords and
# tokens). Written to the script's own stdout as it was when lib.sh was
# loaded (fd 9), so a call inside $(...) is not captured.
exec 9>&1
gh_mask() {
    [[ "${GITHUB_ACTIONS:-}" == true ]] || return 0
    local v; for v in "$@"; do [[ -n "$v" && "$v" != None ]] && printf '::add-mask::%s\n' "$v" >&9; done; return 0
}
gh_mask "$HOST_A" "$HOST_B" "${HOST_A_PRIV:-}" "${HOST_B_PRIV:-}"

# Facts about the run (host, versions, per-tunnel MTU and path kind), one
# "<subject> key=value ..." line each; collect.sh renders them with the results.
FACTS_FILE="${FACTS_FILE:-$SUITE_DIR/results/.facts}"
fact() { mkdir -p "$(dirname "$FACTS_FILE")"; printf '%s %s\n' "$1" "$2" >> "$FACTS_FILE"; }

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new
          -o ServerAliveInterval=5 -i "$SSH_KEY")

# ── remote exec ─────────────────────────────────────────────────────────────
# A "<cmd>"  runs <cmd> on node A;  B "<cmd>" on node B.  Both fail-fast (-e).
# ssh's own messages ("Warning: Permanently added '<ip>'", connection errors)
# and the remote command's stderr reach the log through scrub_stream.
_ssh() { local h="$1"; shift; ssh -o LogLevel=ERROR "${SSH_OPTS[@]}" "$SSH_USER@$h" "$@" 2> >(scrub_stream >&2); }
A() { _ssh "$HOST_A" "$@"; }
B() { _ssh "$HOST_B" "$@"; }
# Non-fatal variants (return status, never abort the caller under set -e).
Aq() { _ssh "$HOST_A" "$@" || true; }
Bq() { _ssh "$HOST_B" "$@" || true; }
put_A() { scp -q -o LogLevel=ERROR "${SSH_OPTS[@]}" "$1" "$SSH_USER@$HOST_A:$2" 2> >(scrub_stream >&2); }
put_B() { scp -q -o LogLevel=ERROR "${SSH_OPTS[@]}" "$1" "$SSH_USER@$HOST_B:$2" 2> >(scrub_stream >&2); }

# ── logging ─────────────────────────────────────────────────────────────────
# No Date.now in scripts here — plain shell `date` is fine (these are host tools).
log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
warn() { printf '\033[1;33m[%s] WARN:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '\033[1;31m[%s] FATAL:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

# scrub_addrs <text>: <text> with every IPv4 and IPv6 address, and the two
# hosts' names as configured, replaced by "<addr>". For anything written to
# disk under results/ (the workflow commits that folder).
scrub_addrs() { scrub_stream <<<"$*"; }
# scrub_stream: the same, line by line from stdin to stdout, unbuffered.
scrub_stream() {
    local t h args=()
    for h in "${HOST_A:-}" "${HOST_B:-}"; do
        [ -n "$h" ] || continue
        t="$(printf '%s' "$h" | sed -e 's/[]\/$*.^[]/\\&/g')"
        args+=(-e "s/$t/<addr>/g")
    done
    sed -u -E "${args[@]}" -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<addr>/g' \
        -e 's/\[?([0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(%[A-Za-z0-9_.-]+)?\]?/<addr>/g'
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
