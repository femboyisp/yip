#!/usr/bin/env bash
# Watches the timed power-off that aws-up.sh sets (--max-lifetime-min):
# without sending any terminate request, it reads each instance's state
# until both are terminated by their own shutdown, or until the lifetime plus
# a grace period has passed since the session was written. Then it records
# each host's state and StateReason.Code, and fails unless both are
# `terminated` with `Client.InstanceInitiatedShutdown` (the instance powered
# itself off; shutdown behaviour `terminate` made that a termination).
#
# The workflow's power-off trial runs it, and so can a person:
#   bash aws-up.sh --max-lifetime-min 10 && bash aws-poweroff-check.sh --teardown
# --teardown runs aws-down.sh when this script ends for any reason (a pass,
# a fail, an error or Ctrl-C), after the check, never before it.
#
# Prints and records host labels (A, B), states, reasons and minutes only:
# no instance ids, addresses or account details.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] FATAL: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

SESSION_FILE="${SESSION_FILE:-$SCRIPT_DIR/results/.aws-session.json}"
LIFETIME_MIN=""
GRACE_MIN=10
POLL_S="${POWEROFF_POLL_S:-60}"
OUT=""
TEARDOWN=0
WANT_REASON="Client.InstanceInitiatedShutdown"

show_help() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Waits for the instances of an aws-up.sh session to power off and terminate by
themselves, sending no terminate request, and fails unless both do.

Options:
  --session-file <path>   Session from aws-up.sh (default: results/.aws-session.json)
  --lifetime-min <n>      The lifetime aws-up.sh was given (default: the session's)
  --grace-min <n>         Minutes to allow after the lifetime (default: 10)
  --out <file>            Write the result as TSV (host, state, reason, minutes)
  --teardown              Run aws-down.sh afterwards, whatever the result
  -h, --help              Show this help
EOF
}

# --teardown (and the session it tears down) is looked for before anything
# else is parsed, so a mistyped option, which stops the script, still gets
# the teardown. --help alone tears nothing down.
prev="" help=0
for a in "$@"; do
    case "$a" in
        --teardown) TEARDOWN=1 ;;
        -h|--help)  help=1 ;;
    esac
    [[ "$prev" == --session-file || "$prev" == --session ]] && SESSION_FILE="$a"
    prev="$a"
done
(( help )) && TEARDOWN=0
if (( TEARDOWN )); then
    teardown() {
        local rc=$? drc=0
        trap - EXIT INT TERM
        log "teardown: aws-down.sh"
        bash "$SCRIPT_DIR/aws-down.sh" --session-file "$SESSION_FILE" || drc=$?
        (( drc == 0 )) || log "teardown FAILED ($drc): check both regions by hand"
        (( rc != 0 )) && exit "$rc"
        exit "$drc"
    }
    trap teardown EXIT
    trap 'exit 130' INT TERM
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --session-file|--session) [[ -n "${2:-}" ]] || die "$1 needs a path"; SESSION_FILE="$2"; shift 2 ;;
        --lifetime-min) [[ "${2:-}" =~ ^[0-9]{1,3}$ ]] || die "--lifetime-min needs minutes"; LIFETIME_MIN=$((10#$2)); shift 2 ;;
        --grace-min)    [[ "${2:-}" =~ ^[0-9]{1,3}$ ]] || die "--grace-min needs minutes"; GRACE_MIN=$((10#$2)); shift 2 ;;
        --out)          [[ -n "${2:-}" ]] || die "--out needs a file"; OUT="$2"; shift 2 ;;
        --teardown)     TEARDOWN=1; shift ;;
        -h|--help)      show_help; exit 0 ;;
        *)              die "unknown option: $1 (use --help)" ;;
    esac
done
[[ "$POLL_S" =~ ^[0-9]+$ ]] || die "POWEROFF_POLL_S must be whole seconds"


[[ -f "$SESSION_FILE" ]] || die "no session file at $SESSION_FILE"
META="$(python3 - "$SESSION_FILE" <<'PY'
import json, sys, datetime
d = json.load(open(sys.argv[1]))
a, b = d.get("region_a") or {}, d.get("region_b") or {}
created = datetime.datetime.strptime(d["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
print(int(created.timestamp()))
print(d.get("max_lifetime_min", ""))
for h in (a, b):
    print(h.get("region", "")); print(h.get("instance_id", ""))
PY
)" || die "cannot read the session (created_at, regions, instance ids)"
mapfile -t M <<<"$META"
CREATED="${M[0]}" SESSION_LIFE="${M[1]}"
REGION=( "${M[2]}" "${M[4]}" ) INST=( "${M[3]}" "${M[5]}" ) LABEL=(A B)
for i in 0 1; do
    [[ -n "${REGION[$i]}" && "${INST[$i]}" =~ ^i-[0-9a-zA-Z]+$ ]] || die "host ${LABEL[$i]}: no region or instance id in the session"
done
LIFETIME_MIN="${LIFETIME_MIN:-$SESSION_LIFE}"
[[ "$LIFETIME_MIN" =~ ^[0-9]+$ ]] || die "no lifetime: pass --lifetime-min"
# The deadline counts from created_at, written once the instances are
# running. The timer is set by cloud-init late in boot and may start after
# that, a systemd timer may fire up to a minute late, and shutdown takes time
# too: the grace (10 min by default) covers that. A deadline too early can
# only give a false failure (and a repeat trial), never a false pass.
DEADLINE=$(( CREATED + (LIFETIME_MIN + GRACE_MIN) * 60 ))
log "watching the power-off: lifetime ${LIFETIME_MIN} min + ${GRACE_MIN} min grace; no terminate request is sent"

# state <i>: "<state> <reason>" of host i, or "unreadable -".
state() {
    local out
    out="$(aws ec2 describe-instances --region "${REGION[$1]}" --instance-ids "${INST[$1]}" \
        --query 'Reservations[0].Instances[0].[State.Name,StateReason.Code]' --output text 2>/dev/null)" || { echo "unreadable -"; return; }
    read -r s r <<<"$out"
    echo "${s:-unreadable} ${r:--}"
}

declare -a ST RS DOWN_MIN
for i in 0 1; do ST[$i]=unknown RS[$i]=- DOWN_MIN[$i]=-; done
while :; do
    now=$(date +%s); all_done=1
    for i in 0 1; do
        read -r ST[$i] RS[$i] <<<"$(state "$i")"
        if [[ "${ST[$i]}" == terminated ]]; then
            [[ "${DOWN_MIN[$i]}" == - ]] && DOWN_MIN[$i]=$(( (now - CREATED + 59) / 60 ))
        else
            all_done=0
        fi
    done
    (( all_done )) && break
    (( now >= DEADLINE )) && break
    log "host A: ${ST[0]}, host B: ${ST[1]} ($(( (DEADLINE - now + 59) / 60 )) min left)"
    sleep "$POLL_S"
done

fail=0
for i in 0 1; do
    if [[ "${ST[$i]}" == terminated && "${RS[$i]}" == "$WANT_REASON" ]]; then
        log "host ${LABEL[$i]}: terminated by itself (${RS[$i]}), seen at most ${DOWN_MIN[$i]} min after the session was written"
    else
        log "host ${LABEL[$i]}: ${ST[$i]} (${RS[$i]}): did NOT terminate by itself within ${LIFETIME_MIN}+${GRACE_MIN} min"
        fail=1
    fi
done
if [[ -n "$OUT" ]]; then
    mkdir -p "$(dirname "$OUT")"
    { printf 'host\tstate\treason\tminutes\tlifetime_min\tgrace_min\n'
      for i in 0 1; do printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${LABEL[$i]}" "${ST[$i]}" "${RS[$i]}" "${DOWN_MIN[$i]}" "$LIFETIME_MIN" "$GRACE_MIN"; done
    } >"$OUT"
fi
(( fail == 0 )) || { log "power-off trial FAILED"; exit 1; }
log "power-off trial passed: both hosts terminated by themselves"
