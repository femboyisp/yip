#!/usr/bin/env bash
# Unit and integration tests for AWS harness argument parsing, dry-run,
# graceful exit on missing state, and mocked AWS CLI orchestration.
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAN_DIR="$(cd "$TEST_DIR/.." && pwd)"

UP_SCRIPT="$WAN_DIR/aws-up.sh"
DOWN_SCRIPT="$WAN_DIR/aws-down.sh"

TMP_DIR="$(mktemp -d -t yip-wan-test-XXXXXX)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# ── test assertion helpers ───────────────────────────────────────────────────
PASSED=0
FAILED=0

test_start() {
    printf '\033[1;34m[TEST]\033[0m %s...\n' "$1"
}

assert_success() {
    local desc="$1"
    shift
    if "$@"; then
        printf '  \033[1;32m✓\033[0m %s\n' "$desc"
        PASSED=$((PASSED + 1))
    else
        printf '  \033[1;31m✗ FAIL:\033[0m %s\n' "$desc"
        FAILED=$((FAILED + 1))
    fi
}

assert_failure() {
    local desc="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        printf '  \033[1;31m✗ FAIL (expected failure):\033[0m %s\n' "$desc"
        FAILED=$((FAILED + 1))
    else
        printf '  \033[1;32m✓\033[0m %s\n' "$desc"
        PASSED=$((PASSED + 1))
    fi
}

assert_contains() {
    local desc="$1"
    local needle="$2"
    local haystack="$3"
    if grep -qi -- "$needle" <<<"$haystack"; then
        printf '  \033[1;32m✓\033[0m %s\n' "$desc"
        PASSED=$((PASSED + 1))
    else
        printf '  \033[1;31m✗ FAIL (pattern "%s" not found):\033[0m %s\n' "$needle" "$desc"
        FAILED=$((FAILED + 1))
    fi
}

# ── 1. Help message checks ──────────────────────────────────────────────────
test_start "Help flags (--help and -h)"
out=$("$UP_SCRIPT" --help)
assert_contains "aws-up.sh --help outputs usage" "usage:" "$out"

out=$("$UP_SCRIPT" -h)
assert_contains "aws-up.sh -h outputs usage" "usage:" "$out"

out=$("$DOWN_SCRIPT" --help)
assert_contains "aws-down.sh --help outputs usage" "usage:" "$out"

out=$("$DOWN_SCRIPT" -h)
assert_contains "aws-down.sh -h outputs usage" "usage:" "$out"

# ── 2. Invalid option handling ──────────────────────────────────────────────
test_start "Invalid options rejected"
assert_failure "aws-up.sh rejects --nonexistent-option" "$UP_SCRIPT" --nonexistent-option
assert_failure "aws-up.sh rejects missing value for --region-a" "$UP_SCRIPT" --region-a
assert_failure "aws-down.sh rejects --nonexistent-option" "$DOWN_SCRIPT" --nonexistent-option

# ── 3. Graceful exit on missing state ────────────────────────────────────────
test_start "Graceful exit on missing state for aws-down.sh"
MISSING_SESSION="$TMP_DIR/nonexistent-session.json"
assert_success "aws-down.sh exits 0 on missing session file (positional)" "$DOWN_SCRIPT" "$MISSING_SESSION"
assert_success "aws-down.sh exits 0 on missing session file (--session)" "$DOWN_SCRIPT" --session "$MISSING_SESSION"

# ── 4. Dry-run default parameter verification ───────────────────────────────
test_start "Dry-run with default parameters"
DRY_SESSION="$TMP_DIR/dry_default_session.json"
DRY_ENV="$TMP_DIR/dry_default_wan.env"
DRY_KEY="$TMP_DIR/dry_default_key"

assert_success "aws-up.sh --dry-run completes successfully" \
    "$UP_SCRIPT" --dry-run \
                 --session-file "$DRY_SESSION" \
                 --env-file "$DRY_ENV" \
                 --key-file "$DRY_KEY"

assert_success "Dry-run created session file" test -f "$DRY_SESSION"
assert_success "Dry-run created env file" test -f "$DRY_ENV"
assert_success "Dry-run created private key" test -f "$DRY_KEY"

# Check default contents
assert_success "Default Region A is us-east-1 in session" grep -q '"region": "us-east-1"' "$DRY_SESSION"
assert_success "Default Region B is us-west-2 in session" grep -q '"region": "us-west-2"' "$DRY_SESSION"
assert_success "Default Instance Type is c7i.2xlarge in session" grep -q '"instance_type": "c7i.2xlarge"' "$DRY_SESSION"
assert_success "Default SSH user is root in session" grep -q '"ssh_user": "root"' "$DRY_SESSION"

assert_success "Default SSH user is root in wan.env" grep -q 'SSH_USER=root' "$DRY_ENV"
assert_success "Standard YIP_PORT=51833 in wan.env" grep -q 'YIP_PORT=51833' "$DRY_ENV"
assert_success "Standard WG_PORT=51834 in wan.env" grep -q 'WG_PORT=51834' "$DRY_ENV"
assert_success "Standard OVPN_PORT=51835 in wan.env" grep -q 'OVPN_PORT=51835' "$DRY_ENV"
assert_success "Standard OVERLAY_MTU=1380 in wan.env" grep -q 'OVERLAY_MTU=1380' "$DRY_ENV"

# ── 5. Dry-run custom CLI options verification ──────────────────────────────
test_start "Dry-run with custom CLI arguments"
CUSTOM_SESSION="$TMP_DIR/custom_session.json"
CUSTOM_ENV="$TMP_DIR/custom_wan.env"
CUSTOM_KEY="$TMP_DIR/custom_key"

assert_success "aws-up.sh --dry-run with custom flags" \
    "$UP_SCRIPT" --dry-run \
                 --region-a "eu-central-1" \
                 --region-b "ap-northeast-1" \
                 --instance-type "c6i.large" \
                 --ssh-user "ubuntu" \
                 --session-file "$CUSTOM_SESSION" \
                 --env-file "$CUSTOM_ENV" \
                 --key-file "$CUSTOM_KEY"

assert_success "Custom Region A eu-central-1 in session" grep -q '"region": "eu-central-1"' "$CUSTOM_SESSION"
assert_success "Custom Region B ap-northeast-1 in session" grep -q '"region": "ap-northeast-1"' "$CUSTOM_SESSION"
assert_success "Custom Instance Type c6i.large in session" grep -q '"instance_type": "c6i.large"' "$CUSTOM_SESSION"
assert_success "Custom SSH user ubuntu in session" grep -q '"ssh_user": "ubuntu"' "$CUSTOM_SESSION"
assert_success "Custom SSH user ubuntu in wan.env" grep -q 'SSH_USER=ubuntu' "$CUSTOM_ENV"
assert_success "Custom region label A in wan.env" grep -q 'HOST_A_LABEL="EC2 eu-central-1 (c6i.large)"' "$CUSTOM_ENV"
assert_success "Custom region label B in wan.env" grep -q 'HOST_B_LABEL="EC2 ap-northeast-1 (c6i.large)"' "$CUSTOM_ENV"

# ── 6. Environment variable overrides ───────────────────────────────────────
test_start "Environment variable overrides"
ENV_SESSION="$TMP_DIR/env_session.json"
ENV_ENV="$TMP_DIR/env_wan.env"
ENV_KEY="$TMP_DIR/env_key"

assert_success "aws-up.sh respects AWS_REGION_A/B and AWS_INSTANCE_TYPE" \
    env AWS_REGION_A="sa-east-1" \
        AWS_REGION_B="ca-central-1" \
        AWS_INSTANCE_TYPE="t4g.small" \
        SSH_USER="root" \
        "$UP_SCRIPT" --dry-run \
                     --session-file "$ENV_SESSION" \
                     --env-file "$ENV_ENV" \
                     --key-file "$ENV_KEY"

assert_success "Env var Region A sa-east-1 in session" grep -q '"region": "sa-east-1"' "$ENV_SESSION"
assert_success "Env var Region B ca-central-1 in session" grep -q '"region": "ca-central-1"' "$ENV_SESSION"
assert_success "Env var Instance Type t4g.small in session" grep -q '"instance_type": "t4g.small"' "$ENV_SESSION"
assert_success "Env var SSH user root in session" grep -q '"ssh_user": "root"' "$ENV_SESSION"

# ── 7. Dry-run teardown with aws-down.sh ────────────────────────────────────
test_start "Dry-run teardown with aws-down.sh"
assert_success "aws-down.sh --dry-run removes mock session and key files" \
    "$DOWN_SCRIPT" --dry-run --session "$CUSTOM_SESSION"
assert_success "Session file was cleaned up" test ! -f "$CUSTOM_SESSION"
assert_success "Private key file was cleaned up" test ! -f "$CUSTOM_KEY"
assert_success "Public key file was cleaned up" test ! -f "$CUSTOM_KEY.pub"

# ── 8. Integration test with mocked AWS CLI ─────────────────────────────────
test_start "Mocked AWS CLI full lifecycle integration"
MOCK_BIN_DIR="$TMP_DIR/mock_bin"
mkdir -p "$MOCK_BIN_DIR"
MOCK_LOG="$TMP_DIR/mock_aws.log"

cat <<'EOF' > "$MOCK_BIN_DIR/aws"
#!/usr/bin/env bash
echo "aws $*" >> "${MOCK_LOG_FILE}"

case "$*" in
    *"ec2 describe-images"*)
        echo "ami-0123456789mockami"
        ;;
    *"ec2 import-key-pair"*)
        echo '{"KeyName": "mock-key"}'
        ;;
    *"ec2 create-security-group"*)
        echo "sg-0123456789mocksg"
        ;;
    *"ec2 authorize-security-group-ingress"*)
        echo '{"Return": true}'
        ;;
    *"ec2 run-instances"*)
        if [[ -n "${MOCK_RUN_FAIL:-}" ]]; then echo "$MOCK_RUN_FAIL" >&2; exit 254; fi
        prev=""
        for a in "$@"; do
            [[ "$prev" == --user-data ]] && cp "${a#file://}" "${MOCK_LOG_FILE}.user-data"
            prev="$a"
        done
        echo "i-0123456789mockinst"
        ;;
    *"ec2 wait instance-running"*)
        exit 0
        ;;
    *"ec2 describe-instances"*"tag:Name"*)
        if [[ -n "${MOCK_TAG_FAIL:-}" ]]; then echo "An error occurred (UnauthorizedOperation): User: arn:aws:iam::123456789012:user/alice is not authorized" >&2; exit 254; fi
        echo "${MOCK_TAGGED:-}"
        ;;
    *"ec2 describe-instances"*"StateReason.Code"*)
        printf '%s\t%s\n' "${MOCK_PO_STATE:-terminated}" "${MOCK_PO_REASON:-Client.InstanceInitiatedShutdown}"
        ;;
    *"ec2 describe-instances"*"State.Name"*)
        echo "${MOCK_STATE:-terminated}"
        ;;
    *"ec2 describe-instances"*)
        echo "203.0.113.88"
        ;;
    *"ec2 terminate-instances"*)
        if [[ -n "${MOCK_TERMINATE_FAIL:-}" ]]; then echo "$MOCK_TERMINATE_FAIL" >&2; exit 254; fi
        case "${MOCK_TERMINATE:-ok}" in
            fail) echo "An error occurred (UnauthorizedOperation)" >&2; exit 254 ;;
            gone) echo "An error occurred (InvalidInstanceID.NotFound)" >&2; exit 254 ;;
        esac
        echo '{"TerminatingInstances": []}'
        ;;
    *"ec2 wait instance-terminated"*)
        exit 0
        ;;
    *"ec2 delete-security-group"*)
        exit 0
        ;;
    *"ec2 delete-key-pair"*)
        exit 0
        ;;
    *)
        echo "MOCK_AWS: unhandled command $*" >&2
        exit 0
        ;;
esac
EOF
chmod +x "$MOCK_BIN_DIR/aws"
# No test reaches the internet: the runner's address comes from a mock curl.
printf '#!/bin/sh\necho 198.51.100.77\n' > "$MOCK_BIN_DIR/curl"; chmod +x "$MOCK_BIN_DIR/curl"
export AWS_DOWN_RETRY_SLEEP=0

MOCK_SESSION="$TMP_DIR/mock_live_session.json"
MOCK_ENV="$TMP_DIR/mock_live_wan.env"
MOCK_KEY="$TMP_DIR/mock_live_key"

assert_success "aws-up.sh runs against mocked AWS CLI" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$MOCK_LOG" \
    "$UP_SCRIPT" --skip-ssh-wait \
                 --session-file "$MOCK_SESSION" \
                 --env-file "$MOCK_ENV" \
                 --key-file "$MOCK_KEY"

assert_success "Mock session file created" test -f "$MOCK_SESSION"
assert_success "Mock env file created" test -f "$MOCK_ENV"
assert_success "Mock key created" test -f "$MOCK_KEY"
assert_success "Recorded ec2 describe-images call" grep -q "ec2 describe-images" "$MOCK_LOG"
assert_success "Recorded ec2 import-key-pair call" grep -q "ec2 import-key-pair" "$MOCK_LOG"
assert_success "Recorded ec2 create-security-group call" grep -q "ec2 create-security-group" "$MOCK_LOG"
assert_success "Recorded ec2 authorize-security-group-ingress call" grep -q "ec2 authorize-security-group-ingress" "$MOCK_LOG"
assert_success "Recorded ec2 authorize-security-group-ingress allowing all traffic from the peer" grep -E "authorize-security-group-ingress.*IpProtocol=-1" "$MOCK_LOG"
assert_success "Recorded ec2 run-instances call" grep -q "ec2 run-instances" "$MOCK_LOG"
assert_success "Recorded ec2 wait instance-running call" grep -q "ec2 wait instance-running" "$MOCK_LOG"
assert_success "Both instances terminate when they shut themselves down" \
    test "$(grep -c 'run-instances.*--instance-initiated-shutdown-behavior terminate' "$MOCK_LOG")" = 2
assert_success "The user data sets a timed power-off at boot (400 min by default)" \
    grep -q 'systemd-run --unit=yb-max-lifetime --on-active=400min systemctl poweroff' "$MOCK_LOG.user-data"

assert_success "aws-down.sh executes against mocked AWS CLI" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$MOCK_LOG" \
    "$DOWN_SCRIPT" --session "$MOCK_SESSION"

assert_success "Recorded ec2 terminate-instances call" grep -q "ec2 terminate-instances" "$MOCK_LOG"
assert_success "Recorded ec2 wait instance-terminated call" grep -q "ec2 wait instance-terminated" "$MOCK_LOG"
last_term=$(grep -n "ec2 terminate-instances" "$MOCK_LOG" | tail -1 | cut -d: -f1)
first_wait=$(grep -n "ec2 wait instance-terminated" "$MOCK_LOG" | head -1 | cut -d: -f1)
assert_success "Both regions are asked to terminate before either is waited for" test "${last_term:-999}" -lt "${first_wait:-0}"
assert_success "... one request per region" test "$(grep -c "ec2 terminate-instances" "$MOCK_LOG")" = 2
assert_success "Recorded ec2 delete-security-group call" grep -q "ec2 delete-security-group" "$MOCK_LOG"
assert_success "Recorded ec2 delete-key-pair call" grep -q "ec2 delete-key-pair" "$MOCK_LOG"
assert_success "Mock session file removed by aws-down.sh" test ! -f "$MOCK_SESSION"
assert_success "Mock key file removed by aws-down.sh" test ! -f "$MOCK_KEY"

# ── 8b. aws-down.sh only reports success once termination is confirmed ─────
test_start "aws-down.sh keeps the session and fails until termination is confirmed"
# fresh_session <name>: a live-looking session (from the mock) to tear down.
fresh_session() {
    rm -f "$TMP_DIR/$1".*
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/$1.log" \
        "$UP_SCRIPT" --skip-ssh-wait --session-file "$TMP_DIR/$1.json" \
                     --env-file "$TMP_DIR/$1.env" --key-file "$TMP_DIR/$1.key" >/dev/null 2>&1
}
fresh_session tfail
assert_failure "aws-down.sh exits non-zero when terminate-instances fails" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/tfail.log" MOCK_STATE=running \
        MOCK_TERMINATE_FAIL="UnauthorizedOperation" "$DOWN_SCRIPT" --session "$TMP_DIR/tfail.json"
assert_success "... and keeps the session file" test -f "$TMP_DIR/tfail.json"
assert_success "... and keeps the key" test -f "$TMP_DIR/tfail.key"
assert_failure "... and deletes neither security group nor key pair" grep -q "delete-security-group\|delete-key-pair" "$TMP_DIR/tfail.log"
assert_failure "aws-down.sh exits non-zero while an instance is still shutting down" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/tfail.log" MOCK_STATE=shutting-down \
        "$DOWN_SCRIPT" --session "$TMP_DIR/tfail.json"
assert_success "... and keeps the session file" test -f "$TMP_DIR/tfail.json"
assert_success "A rerun once they are terminated succeeds" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/tfail.log" "$DOWN_SCRIPT" --session "$TMP_DIR/tfail.json"
assert_success "... and removes the session file" test ! -f "$TMP_DIR/tfail.json"
fresh_session tgone
assert_success "An instance that no longer exists counts as terminated" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/tgone.log" MOCK_STATE=never-read \
        MOCK_TERMINATE_FAIL="An error occurred (InvalidInstanceID.NotFound)" "$DOWN_SCRIPT" --session "$TMP_DIR/tgone.json"
assert_success "--max-lifetime-min reaches the user data" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/tlife.log" \
        "$UP_SCRIPT" --skip-ssh-wait --max-lifetime-min 90 --session-file "$TMP_DIR/tlife.json" \
                     --env-file "$TMP_DIR/tlife.env" --key-file "$TMP_DIR/tlife.key"
assert_success "... as a 90 min power-off" grep -q 'on-active=90min' "$TMP_DIR/tlife.log.user-data"
assert_failure "--max-lifetime-min rejects a non-number" "$UP_SCRIPT" --dry-run --max-lifetime-min soon

# ── 8c. No addresses or account details in the job log (#530 review 5) ─────
test_start "aws-up.sh/aws-down.sh: masked addresses, scrubbed AWS errors"
rm -f "$TMP_DIR"/gh.*
out=$(env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/gh.log" GITHUB_ACTIONS=true \
    "$UP_SCRIPT" --skip-ssh-wait --session-file "$TMP_DIR/gh.json" --env-file "$TMP_DIR/gh.env" --key-file "$TMP_DIR/gh.key" 2>&1)
assert_contains "The runner's address is masked" "^::add-mask::198.51.100.77$" "$out"
assert_contains "The hosts' addresses are masked" "^::add-mask::203.0.113.88$" "$out"
unmasked=$(grep -E '([0-9]{1,3}\.){3}[0-9]{1,3}' <<<"$out" | grep -v '^::add-mask::' || true)
assert_success "No address is printed outside a mask command (got: ${unmasked:0:120})" test -z "$unmasked"
first_mask=$(grep -n '^::add-mask::198.51.100.77$' <<<"$out" | head -1 | cut -d: -f1)
first_auth=$(grep -n 'authorizing SSH' <<<"$out" | head -1 | cut -d: -f1)
assert_success "The runner's mask comes before the address is used" test "${first_mask:-999}" -lt "${first_auth:-0}"
out=$(env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/gh2.log" \
    MOCK_RUN_FAIL="An error occurred (UnauthorizedOperation) when calling the RunInstances operation: User: arn:aws:iam::123456789012:user/alice is not authorized to perform: ec2:RunInstances" \
    "$UP_SCRIPT" --skip-ssh-wait --session-file "$TMP_DIR/gh2.json" --env-file "$TMP_DIR/gh2.env" --key-file "$TMP_DIR/gh2.key" 2>&1 || true)
assert_contains "aws-up.sh still says why AWS refused" "UnauthorizedOperation" "$out"
assert_failure "aws-up.sh prints no account id" grep -q 123456789012 <<<"$out"
assert_failure "aws-up.sh prints no IAM user name" grep -q alice <<<"$out"
fresh_session gh3
out=$(env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/gh3.log" MOCK_STATE=running AWS_DOWN_RETRIES=1 \
    MOCK_TERMINATE_FAIL="An error occurred (UnauthorizedOperation): User: arn:aws:iam::123456789012:user/alice is not authorized" \
    "$DOWN_SCRIPT" --session "$TMP_DIR/gh3.json" 2>&1 || true)
assert_contains "aws-down.sh still says why AWS refused" "UnauthorizedOperation" "$out"
assert_failure "aws-down.sh prints no account id" grep -q 123456789012 <<<"$out"
assert_failure "aws-down.sh prints no IAM user name" grep -q alice <<<"$out"

# ── 8d. aws-down.sh: bad sessions fail, tagged instances are found (review 7) ──
test_start "aws-down.sh fails on a bad session and finds instances by the run's tag"
mksession() { # <file> <inst a> <inst b> [tag]
    cat > "$1" <<JSON
{"run_id": "t", "tag": "${4-yip-wan-bench-t}", "key_name": "k", "key_file": "$TMP_DIR/none.key",
 "region_a": {"region": "us-east-1", "instance_id": "$2", "security_group_id": ""},
 "region_b": {"region": "us-west-2", "instance_id": "$3", "security_group_id": ""}}
JSON
}
mksession "$TMP_DIR/s1.json" "" ""
assert_success "No instance recorded, the tag finds one: it is terminated" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/s1.log" MOCK_TAGGED="i-0launchedbutlost" "$DOWN_SCRIPT" --session "$TMP_DIR/s1.json"
assert_success "... terminate-instances was called for it" grep -q "terminate-instances.*i-0launchedbutlost" "$TMP_DIR/s1.log"
mksession "$TMP_DIR/s2.json" "" ""
assert_failure "No instance recorded and the tag lookup fails: not confirmed" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/s2.log" MOCK_TAG_FAIL=1 AWS_DOWN_RETRIES=2 "$DOWN_SCRIPT" --session "$TMP_DIR/s2.json"
assert_success "... the session file is kept" test -f "$TMP_DIR/s2.json"
assert_success "... and the script retried by itself" test "$(grep -c 'tag:Name' "$TMP_DIR/s2.log")" -ge 4
printf '{"run_id": "t", "region_a": ' > "$TMP_DIR/s3.json"
assert_failure "An unreadable session file fails" env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/s3.log" "$DOWN_SCRIPT" --session "$TMP_DIR/s3.json"
assert_success "... and is kept" test -f "$TMP_DIR/s3.json"
mksession "$TMP_DIR/s4.json" "i-0a" "i-0b" ""
assert_failure "A session without the run's tag fails" env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/s4.log" "$DOWN_SCRIPT" --session "$TMP_DIR/s4.json"
assert_success "... and is kept" test -f "$TMP_DIR/s4.json"
assert_success "Every launch is tagged with the run's tag" \
    test "$(grep -c "run-instances.*ResourceType=instance,Tags=\[{Key=Name,Value=yip-wan-bench-" "$MOCK_LOG")" = 2

# ── 8b2. Teardown that leaves an instance behind fails and keeps the session ──
test_start "aws-down.sh fails and keeps the session when an instance survives"
up_session() {
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$MOCK_LOG" \
        "$UP_SCRIPT" --skip-ssh-wait --session-file "$MOCK_SESSION" \
        --env-file "$MOCK_ENV" --key-file "$MOCK_KEY" >/dev/null 2>&1
}
down_with() {
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$MOCK_LOG" "$@" \
        "$DOWN_SCRIPT" --session "$MOCK_SESSION"
}
assert_success "provision for the failed-terminate case" up_session
assert_failure "aws-down.sh exits non-zero when terminate-instances fails" \
    down_with MOCK_TERMINATE=fail
assert_success "session file kept after a failed terminate" test -f "$MOCK_SESSION"
assert_success "SSH key kept after a failed terminate" test -f "$MOCK_KEY"
assert_failure "aws-down.sh exits non-zero while an instance is still running" \
    down_with MOCK_STATE=running
assert_success "session file kept while an instance is still running" test -f "$MOCK_SESSION"
assert_success "a re-run once the instances are gone succeeds" \
    down_with MOCK_TERMINATE=gone MOCK_STATE=
assert_success "session file removed once the instances are gone" test ! -f "$MOCK_SESSION"
assert_success "SSH key removed once the instances are gone" test ! -f "$MOCK_KEY"

# ── 9. Intermediate provisioning failure triggers automatic teardown ────────
test_start "Intermediate provisioning failure triggers automatic teardown"
FAIL_MOCK_BIN_DIR="$TMP_DIR/fail_mock_bin"
mkdir -p "$FAIL_MOCK_BIN_DIR"
FAIL_MOCK_LOG="$TMP_DIR/fail_mock_aws.log"

cat <<'EOF' > "$FAIL_MOCK_BIN_DIR/aws"
#!/usr/bin/env bash
echo "aws $*" >> "${FAIL_MOCK_LOG_FILE}"

case "$*" in
    *"ec2 describe-images"*)
        echo "ami-0123456789mockami"
        ;;
    *"ec2 import-key-pair"*)
        echo '{"KeyName": "mock-key"}'
        ;;
    *"ec2 create-security-group"*)
        echo "sg-0123456789mocksg"
        ;;
    *"ec2 authorize-security-group-ingress"*)
        echo '{"Return": true}'
        ;;
    *"ec2 run-instances"*)
        echo "InstanceLimitExceeded" >&2
        exit 1
        ;;
    *"ec2 delete-security-group"*)
        exit 0
        ;;
    *"ec2 delete-key-pair"*)
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
EOF
chmod +x "$FAIL_MOCK_BIN_DIR/aws"

FAIL_SESSION="$TMP_DIR/fail_session.json"
FAIL_ENV="$TMP_DIR/fail_wan.env"
FAIL_KEY="$TMP_DIR/fail_key"

assert_failure "aws-up.sh fails on run-instances error" \
    env PATH="$FAIL_MOCK_BIN_DIR:$PATH" FAIL_MOCK_LOG_FILE="$FAIL_MOCK_LOG" \
    "$UP_SCRIPT" --skip-ssh-wait \
                 --session-file "$FAIL_SESSION" \
                 --env-file "$FAIL_ENV" \
                 --key-file "$FAIL_KEY"

assert_success "Recorded automatic delete-security-group on failure" grep -q "ec2 delete-security-group" "$FAIL_MOCK_LOG"
assert_success "Recorded automatic delete-key-pair on failure" grep -q "ec2 delete-key-pair" "$FAIL_MOCK_LOG"

# ── 10. A failing aws-up never touches a session it did not create ──────────
test_start "aws-up.sh leaves an existing (live) session alone"
LIVE_SESSION="$TMP_DIR/live_session.json"
LIVE_LOG="$TMP_DIR/live_aws.log"
printf '{"run_id": "live"}\n' > "$LIVE_SESSION"

assert_failure "aws-up.sh rejects a bad option while a session exists" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$LIVE_LOG" \
    "$UP_SCRIPT" --session-file "$LIVE_SESSION" --nonexistent-option
assert_failure "aws-up.sh refuses to start over an existing session" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$LIVE_LOG" \
    "$UP_SCRIPT" --skip-ssh-wait --session-file "$LIVE_SESSION" \
                 --env-file "$TMP_DIR/live_wan.env" --key-file "$TMP_DIR/live_key"
assert_success "The live session file is untouched" grep -q '"run_id": "live"' "$LIVE_SESSION"
assert_failure "No AWS call was made against the live session" test -s "$LIVE_LOG"

# ── power-off trial: aws-poweroff-check.sh ─────────────────────────────────
printf '\n\033[1;34m[TEST]\033[0m aws-poweroff-check.sh sends no terminate request, then tears down...\n'
PO_SCRIPT="$WAN_DIR/aws-poweroff-check.sh"
fresh_session po_lt
assert_success "aws-up.sh records the max lifetime in the session" \
    grep -q '"max_lifetime_min": 400,' "$TMP_DIR/po_lt.json"
assert_failure "aws-up.sh refuses a lifetime from the environment that is not a number" \
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_bad.log" WAN_MAX_LIFETIME_MIN='5,"x":1' \
    "$UP_SCRIPT" --skip-ssh-wait --session-file "$TMP_DIR/po_bad.json" --env-file "$TMP_DIR/po_bad.env" --key-file "$TMP_DIR/po_bad.key"
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_lt.log" "$DOWN_SCRIPT" --session "$TMP_DIR/po_lt.json" >/dev/null 2>&1 || true

# po_case <name> <expect pass|fail> [MOCK_PO_STATE=..] [MOCK_PO_REASON=..]
po_case() {
    local name="$1" want="$2"; shift 2
    fresh_session "$name"
    local rc=0
    env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/$name.log" POWEROFF_POLL_S=0 "$@" \
        "$PO_SCRIPT" --session-file "$TMP_DIR/$name.json" --lifetime-min 0 --grace-min 0 \
        --out "$TMP_DIR/$name.tsv" --teardown >"$TMP_DIR/$name.out" 2>&1 || rc=$?
    if [[ "$want" == pass ]]; then
        assert_success "power-off $name: passes" test "$rc" = 0
    else
        assert_failure "power-off $name: fails" test "$rc" = 0
    fi
    local first_term last_watch
    first_term=$(grep -n "ec2 terminate-instances" "$TMP_DIR/$name.log" | head -1 | cut -d: -f1)
    last_watch=$(grep -n "StateReason.Code" "$TMP_DIR/$name.log" | tail -1 | cut -d: -f1)
    assert_success "power-off $name: the state was read" test -n "$last_watch"
    assert_success "power-off $name: no terminate request before the check ended" \
        test -n "$first_term" -a "${first_term:-0}" -gt "${last_watch:-0}"
    assert_success "power-off $name: teardown ran afterwards (session removed)" test ! -f "$TMP_DIR/$name.json"
    assert_success "power-off $name: result recorded" grep -q $'^A\t' "$TMP_DIR/$name.tsv"
    # The check's own lines (up to the teardown, whose aws-down.sh log is its
    # own) and the TSV: no instance id or address.
    sed '/teardown: aws-down.sh/q' "$TMP_DIR/$name.out" >"$TMP_DIR/$name.check.out"
    assert_success "power-off $name: the check's output was captured" grep -q 'host A:' "$TMP_DIR/$name.check.out"
    assert_failure "power-off $name: no instance id or address in the output" \
        grep -qE 'i-0123456789mockinst|203\.0\.113\.88|198\.51\.100\.77' "$TMP_DIR/$name.check.out" "$TMP_DIR/$name.tsv"
}
po_case po_term pass
po_case po_stopped fail MOCK_PO_STATE=stopped MOCK_PO_REASON=Client.InstanceInitiatedShutdown
po_case po_running fail MOCK_PO_STATE=running MOCK_PO_REASON=None
po_case po_user fail MOCK_PO_STATE=terminated MOCK_PO_REASON=Client.UserInitiatedShutdown
assert_success "power-off: the terminated host's minutes are recorded" grep -qE $'^A\tterminated\tClient.InstanceInitiatedShutdown\t[0-9]+\t0\t0$' "$TMP_DIR/po_term.tsv"
assert_success "power-off: a stopped host is named" grep -q 'host A: stopped' "$TMP_DIR/po_stopped.out"
# Without --teardown nothing is torn down (the workflow's own teardown step does it).
fresh_session po_keep
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_keep.log" POWEROFF_POLL_S=0 \
    "$PO_SCRIPT" --session-file "$TMP_DIR/po_keep.json" --lifetime-min 0 --grace-min 0 >/dev/null 2>&1 || true
assert_success "power-off without --teardown: session kept" test -f "$TMP_DIR/po_keep.json"
assert_failure "power-off without --teardown: no terminate request" grep -q "ec2 terminate-instances" "$TMP_DIR/po_keep.log"
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_keep.log" "$DOWN_SCRIPT" --session "$TMP_DIR/po_keep.json" >/dev/null 2>&1 || true
# A mistyped option stops the check, but --teardown still tears down the
# session it names, wherever --teardown stands.
fresh_session po_typo
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_typo.log" POWEROFF_POLL_S=0 \
    "$PO_SCRIPT" --teardown --grace 5 --session-file "$TMP_DIR/po_typo.json" >"$TMP_DIR/po_typo.out" 2>&1 && po_rc=0 || po_rc=$?
assert_failure "power-off with a mistyped option: fails" test "$po_rc" = 0
assert_success "power-off with a mistyped option: names it" grep -q 'unknown option: --grace' "$TMP_DIR/po_typo.out"
assert_success "power-off with a mistyped option: teardown ran (session removed)" test ! -f "$TMP_DIR/po_typo.json"
assert_success "power-off with a mistyped option: terminate request sent by the teardown" grep -q "ec2 terminate-instances" "$TMP_DIR/po_typo.log"
assert_failure "power-off with a mistyped option: no state read" grep -q "StateReason.Code" "$TMP_DIR/po_typo.log"
fresh_session po_help
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_help.log" \
    "$PO_SCRIPT" --help --teardown --session-file "$TMP_DIR/po_help.json" >/dev/null 2>&1
assert_success "power-off --help --teardown: nothing torn down" test -f "$TMP_DIR/po_help.json"
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_help.log" "$DOWN_SCRIPT" --session "$TMP_DIR/po_help.json" >/dev/null 2>&1 || true
# An unreadable session still gets the teardown attempt.
printf '{not json' >"$TMP_DIR/po_broken.json"
env PATH="$MOCK_BIN_DIR:$PATH" MOCK_LOG_FILE="$TMP_DIR/po_broken.log" POWEROFF_POLL_S=0 \
    "$PO_SCRIPT" --session-file "$TMP_DIR/po_broken.json" --teardown >"$TMP_DIR/po_broken.out" 2>&1 && po_rc=0 || po_rc=$?
assert_failure "power-off with a broken session: fails" test "$po_rc" = 0
assert_success "power-off with a broken session: teardown still attempted" grep -q 'teardown: aws-down.sh' "$TMP_DIR/po_broken.out"

# ── Summary ─────────────────────────────────────────────────────────────────
printf '\n\033[1;35m════════════════════════════════════════════════════\033[0m\n'
printf 'Tests Passed: %d\n' "$PASSED"
printf 'Tests Failed: %d\n' "$FAILED"
printf '\033[1;35m════════════════════════════════════════════════════\033[0m\n'

if (( FAILED > 0 )); then
    exit 1
fi
exit 0
