#!/usr/bin/env bash
# Tear down ephemeral EC2 instances, security groups, and keypairs created
# by aws-up.sh. Idempotent: exit 0 if there is no session or the resources are
# already gone. Exits 1, keeping the session file (and the key) so it can be
# run again, unless every instance is confirmed terminated: a pair left
# running costs money and keeps a root SSH key live. (aws-up.sh also makes the
# instances end by themselves after a while, should this never run.)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── logging ─────────────────────────────────────────────────────────────────
log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
warn() { printf '\033[1;33m[%s] WARN:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '\033[1;31m[%s] FATAL:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

# ── defaults ────────────────────────────────────────────────────────────────
SESSION_FILE="${SESSION_FILE:-$SCRIPT_DIR/results/.aws-session.json}"
DRY_RUN=0

show_help() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] [SESSION_FILE]

Tear down ephemeral EC2 resources created by aws-up.sh.

Arguments:
  SESSION_FILE              Path to .aws-session.json (default: results/.aws-session.json)

Options:
  --session-file <path>     Explicit path to session JSON file
  --dry-run                 Simulate teardown without deleting cloud resources
  -h, --help                Show this help message and exit
EOF
}

# ── argument parsing ────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --session-file|--session)
            [[ -n "${2:-}" ]] || die "--session-file requires an argument"
            SESSION_FILE="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            if [[ "$1" =~ ^- ]]; then
                die "unknown option: $1 (use --help for options)"
            else
                SESSION_FILE="$1"
                shift
            fi
            ;;
    esac
done

if [[ ! -f "$SESSION_FILE" ]]; then
    log "no session file found at $SESSION_FILE; nothing to tear down."
    # Clean up local key files if present
    rm -f "$SCRIPT_DIR/id_ed25519_wan" "$SCRIPT_DIR/id_ed25519_wan.pub" 2>/dev/null || true
    exit 0
fi

log "reading session state from $SESSION_FILE"

# aws_scrub: an AWS error with the account id, ARNs and IAM user names taken
# out (they end up in the job log).
aws_scrub() {
    sed -E -e 's#arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:[0-9]{12}:[^ ,"]*#<arn>#g' \
           -e 's/\b[0-9]{12}\b/<account>/g' \
           -e 's/(user|User|role|Role)[ :]+[A-Za-z0-9+=,.@_\/-]+/\1 <name>/g'
}

# ── parse session json ──────────────────────────────────────────────────────
# A session file that can't be read, or lacks the run's tag and regions,
# fails: nothing could be confirmed terminated. The file is kept.
read_meta() {
    python3 - "$SESSION_FILE" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    a, b = d.get("region_a") or {}, d.get("region_b") or {}
    out = [d.get("key_name", ""), d.get("key_file", ""), a.get("region", ""), a.get("instance_id", ""),
           a.get("security_group_id", ""), b.get("region", ""), b.get("instance_id", ""),
           b.get("security_group_id", ""), d.get("tag", "")]
    if not out[8] or not out[2] or not out[5]:
        raise ValueError("no tag or region in the session")
    print("\n".join(str(x) for x in out))
except Exception as e:
    sys.stderr.write(f"cannot read the session: {e}\n")
    sys.exit(1)
PY
}

META_OUT="$(read_meta)" || { warn "$SESSION_FILE is unreadable or incomplete; keeping it. Look up instances tagged yip-wan-bench by hand."; exit 1; }
METADATA=()
while IFS= read -r line; do METADATA+=("$line"); done <<<"$META_OUT"

KEY_NAME="${METADATA[0]:-}"
KEY_FILE="${METADATA[1]:-}"
REGION_A="${METADATA[2]:-}"
INST_A="${METADATA[3]:-}"
SG_A="${METADATA[4]:-}"
REGION_B="${METADATA[5]:-}"
INST_B="${METADATA[6]:-}"
SG_B="${METADATA[7]:-}"
TAG="${METADATA[8]:-}"

log "session details:"
log "  Key Name:   $KEY_NAME"
log "  Tag:        $TAG"
log "  Region A:   $REGION_A (Instance: ${INST_A:-none recorded}, SG: $SG_A)"
log "  Region B:   $REGION_B (Instance: ${INST_B:-none recorded}, SG: $SG_B)"
if [[ "$DRY_RUN" == "1" ]]; then
    log "mode:         DRY RUN"
fi

if [[ "$DRY_RUN" == "1" ]]; then
    log "dry-run: would terminate instance $INST_A in $REGION_A"
    log "dry-run: would terminate instance $INST_B in $REGION_B"
    log "dry-run: would delete security group $SG_A in $REGION_A"
    log "dry-run: would delete security group $SG_B in $REGION_B"
    log "dry-run: would delete keypair $KEY_NAME in $REGION_A and $REGION_B"
    log "dry-run: would remove key files and session file"
    # In dry-run, remove session file and keys if they were created during tests
    if [[ -n "$KEY_FILE" && -f "$KEY_FILE" ]]; then
        rm -f "$KEY_FILE" "${KEY_FILE}.pub" 2>/dev/null || true
    fi
    rm -f "$SCRIPT_DIR/id_ed25519_wan" "$SCRIPT_DIR/id_ed25519_wan.pub" "$SESSION_FILE" 2>/dev/null || true
    log "dry-run teardown complete."
    exit 0
fi

# ── terminate instances, and confirm it ──────────────────────────────────
# Instances are found two ways: the ids in the session, and every instance
# in the region tagged with the run's tag (set at launch), so one that was
# launched but whose id never reached the session is found too. A region
# whose tag lookup fails, with no id recorded either, counts as unconfirmed.
# The whole round is retried in the script (the runner, and with it the
# session file and key, may be gone before anyone could rerun it).
RETRIES="${AWS_DOWN_RETRIES:-3}" RETRY_SLEEP="${AWS_DOWN_RETRY_SLEEP:-20}"

# tagged <region>: the ids of the run's instances not yet terminated; fails
# if the lookup fails.
tagged() {
    local out
    out=$(aws ec2 describe-instances --region "$1" \
        --filters "Name=tag:Name,Values=$TAG" "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" \
        --query 'Reservations[].Instances[].InstanceId' --output text 2>&1) || { warn "tag lookup failed in $1: $(aws_scrub <<<"$out")"; return 1; }
    tr -s '[:space:]' '\n' <<<"$out" | grep -E '^i-[0-9a-zA-Z]+$' || true
}

# request_terminate <region> <instance>: asks AWS to terminate it, without
# waiting. 0 if asked (or it no longer exists).
request_terminate() {
    local out err=0
    log "terminating instance $2 in $1..."
    out=$(aws ec2 terminate-instances --region "$1" --instance-ids "$2" 2>&1) || err=$?
    (( err == 0 )) && return 0
    if grep -q "InvalidInstanceID.NotFound" <<<"$out"; then log "instance $2 no longer exists"; GONE["$1 $2"]=1; return 0; fi
    warn "terminate-instances failed for $2 in $1: $(aws_scrub <<<"$out")"
    return 1
}
# confirm_terminated <region> <instance>: waits, then 0 only if AWS says it
# is terminated (or no longer exists).
confirm_terminated() {
    local state
    aws ec2 wait instance-terminated --region "$1" --instance-ids "$2" >/dev/null 2>&1 || true
    state=$(aws ec2 describe-instances --region "$1" --instance-ids "$2" \
        --query 'Reservations[0].Instances[0].State.Name' --output text 2>&1) || {
        grep -q "InvalidInstanceID.NotFound" <<<"$state" && return 0
        warn "could not read the state of $2 in $1: $(aws_scrub <<<"$state")"; return 1; }
    [[ "$state" == terminated ]] && return 0
    warn "instance $2 in $1 is '$state', not terminated"
    return 1
}

# region_ids <region> <recorded ids>: "<region> <id>" for every instance of
# the run there; fails if that can't be known.
region_ids() {
    local region="$1" rec found
    rec="$(grep -E '^i-[0-9a-zA-Z]+$' <<<"$2" || true)"
    if found="$(tagged "$region")"; then
        { printf '%s\n%s\n' "$rec" "$found" | grep -E '^i-' || true; } | sort -u | sed "s/^/$region /"
    elif [[ -n "$rec" ]]; then
        warn "tag lookup failed in $region; going by the recorded id only"
        sed "s/^/$region /" <<<"$rec"
        return 1
    else
        warn "no instance id recorded in $region and the tag lookup failed: can't confirm"
        return 1
    fi
}

# All terminate requests go out first, in both regions, and only then is
# each one waited for: a cancelled job may be stopped at any moment, and
# host B must not wait for host A.
declare -A GONE
for attempt in $(seq 1 "$RETRIES"); do
    FAILED=0
    if [[ "$REGION_B" == "$REGION_A" ]]; then
        PAIRS="$(region_ids "$REGION_A" "$(printf '%s\n%s' "$INST_A" "$INST_B")")" || FAILED=1
    else
        PAIRS="$(region_ids "$REGION_A" "$INST_A")" || FAILED=1
        PAIRS+=$'\n'"$(region_ids "$REGION_B" "$INST_B")" || FAILED=1
    fi
    PAIRS="$(grep -E ' i-' <<<"$PAIRS" || true)"
    while read -r r i; do [[ -n "$i" ]] && { request_terminate "$r" "$i" || FAILED=1; }; done <<<"$PAIRS"
    while read -r r i; do
        [[ -n "$i" && -z "${GONE[$r $i]:-}" ]] || continue
        log "waiting for instance $i to terminate..."
        confirm_terminated "$r" "$i" || FAILED=1
    done <<<"$PAIRS"
    (( FAILED )) || break
    if (( attempt < RETRIES )); then
        warn "termination not confirmed (attempt $attempt of $RETRIES); again in ${RETRY_SLEEP} s"
        sleep "$RETRY_SLEEP"
    fi
done
if (( FAILED )); then
    warn "termination NOT confirmed after $RETRIES attempts; keeping $SESSION_FILE and the key (rerun aws-down.sh; the instances also power off, and terminate, by themselves after aws-up.sh's --max-lifetime-min)"
    exit 1
fi

# ── delete security groups (with retry for ENI release) ─────────────────────
delete_security_group() {
    local region="$1"
    local sg="$2"
    [[ -n "$region" && -n "$sg" ]] || return 0

    log "deleting security group $sg in $region..."
    local deadline=$((SECONDS + 45))
    while (( SECONDS < deadline )); do
        local out err=0
        out=$(aws ec2 delete-security-group --region "$region" --group-id "$sg" 2>&1) || err=$?
        if (( err == 0 )) || grep -qi "InvalidGroup.NotFound" <<<"$out"; then
            return 0
        fi
        sleep 4
    done
    warn "could not delete security group $sg in $region (may require manual removal): $(aws_scrub <<<"$out")"
}

delete_security_group "$REGION_A" "$SG_A"
delete_security_group "$REGION_B" "$SG_B"

# ── delete placement group (single-region runs) ─────────────────────────────
PG_NAME="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("placement_group",""))' "$SESSION_FILE" 2>/dev/null || true)"
if [[ -n "$PG_NAME" && -n "$REGION_A" ]]; then
    log "deleting placement group $PG_NAME in $REGION_A..."
    aws ec2 delete-placement-group --region "$REGION_A" --group-name "$PG_NAME" >/dev/null 2>&1 || warn "could not delete placement group $PG_NAME"
fi

# ── delete keypairs ─────────────────────────────────────────────────────────
if [[ -n "$KEY_NAME" ]]; then
    if [[ -n "$REGION_A" ]]; then
        log "deleting keypair $KEY_NAME in $REGION_A..."
        aws ec2 delete-key-pair --region "$REGION_A" --key-name "$KEY_NAME" >/dev/null 2>&1 || true
    fi
    if [[ -n "$REGION_B" ]]; then
        log "deleting keypair $KEY_NAME in $REGION_B..."
        aws ec2 delete-key-pair --region "$REGION_B" --key-name "$KEY_NAME" >/dev/null 2>&1 || true
    fi
fi

# ── remove local credentials and session file ───────────────────────────────
log "cleaning up local key files and session file..."
if [[ -n "$KEY_FILE" ]]; then
    rm -f "$KEY_FILE" "${KEY_FILE}.pub" 2>/dev/null || true
fi
rm -f "$SCRIPT_DIR/id_ed25519_wan" "$SCRIPT_DIR/id_ed25519_wan.pub" "$SESSION_FILE" 2>/dev/null || true

log "teardown complete. All ephemeral resources deleted."
exit 0
