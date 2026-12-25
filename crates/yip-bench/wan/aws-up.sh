#!/usr/bin/env bash
# Spin up two ephemeral EC2 instances across configurable AWS regions,
# configure security groups, create and import temporary keypairs,
# and write wan.env and results/.aws-session.json for the WAN benchmark suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

# ── logging ─────────────────────────────────────────────────────────────────
log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
warn() { printf '\033[1;33m[%s] WARN:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
# gh_mask <value>...: in a GitHub Actions job, hide each value in the log
# from here on (the runner's and the hosts' addresses). Printed before the
# value is first used anywhere.
gh_mask() {
    [[ "${GITHUB_ACTIONS:-}" == true ]] || return 0
    local v; for v in "$@"; do [[ -n "$v" && "$v" != None ]] && printf '::add-mask::%s\n' "$v"; done; return 0
}
# aws_scrub / aws: every AWS CLI error reaches the log with the account id,
# ARNs and IAM user or role names taken out.
aws_scrub() {
    sed -u -E -e 's#arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:[0-9]{12}:[^ ,"]*#<arn>#g' \
              -e 's/\b[0-9]{12}\b/<account>/g' \
              -e 's/(user|User|role|Role)[ :]+[A-Za-z0-9+=,.@_\/-]+/\1 <name>/g'
}
aws() { command aws "$@" 2> >(aws_scrub >&2); }

die()  {
    printf '\033[1;31m[%s] FATAL:\033[0m %s\n' "$(date +%H:%M:%S)" "$*" >&2
    # Only tear down what this run created: SESSION_FILE may name another,
    # live pair (a bad argument used to terminate it).
    if [[ "${DRY_RUN:-0}" != "1" && "${OWN_SESSION:-0}" == "1" && -f "$SESSION_FILE" ]]; then
        warn "cleaning up partially provisioned resources due to fatal error..."
        bash "$SCRIPT_DIR/aws-down.sh" --session-file "$SESSION_FILE" || true
    fi
    exit 1
}

# ── defaults ────────────────────────────────────────────────────────────────
REGION_A="${AWS_REGION_A:-us-east-1}"
REGION_B="${AWS_REGION_B:-us-west-2}"
INSTANCE_TYPE="${AWS_INSTANCE_TYPE:-c7i.2xlarge}"
SSH_USER="${SSH_USER:-root}"
AMI_A="${AWS_AMI_A:-}"
AMI_B="${AWS_AMI_B:-}"
KEY_FILE="${KEY_FILE:-$SCRIPT_DIR/id_ed25519_wan}"
SESSION_FILE="${SESSION_FILE:-$SCRIPT_DIR/results/.aws-session.json}"
OWN_SESSION=0  # 1 once this run has written SESSION_FILE
ENV_FILE="${ENV_FILE:-$SCRIPT_DIR/wan.env}"
DRY_RUN=0
SKIP_SSH_WAIT=0
# The instances end by themselves after this many minutes (a timed shutdown
# set at boot, with shutdown behaviour "terminate"), so an aborted job that
# never reaches aws-down.sh can't leave them running. Longer than one job.
MAX_LIFETIME_MIN="${WAN_MAX_LIFETIME_MIN:-400}"

show_help() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Spin up two ephemeral EC2 instances across two AWS regions for WAN benchmarks.

Options:
  --region-a <region>       AWS Region for Host A (default: \${AWS_REGION_A:-us-east-1})
  --region-b <region>       AWS Region for Host B (default: \${AWS_REGION_B:-us-west-2})
  --instance-type <type>    EC2 instance type (default: \${AWS_INSTANCE_TYPE:-c7i.2xlarge})
  --ssh-user <user>         SSH username (default: \${SSH_USER:-root})
  --ami-a <ami-id>          Override AMI ID for Region A (auto-detects Ubuntu 24.04 if unset)
  --ami-b <ami-id>          Override AMI ID for Region B (auto-detects Ubuntu 24.04 if unset)
  --key-file <path>         Path to write temporary private key (default: id_ed25519_wan)
  --session-file <path>     Path for session JSON (default: results/.aws-session.json)
  --env-file <path>         Path to write output env (default: wan.env)
  --dry-run                 Simulate deployment without creating cloud resources
  --skip-ssh-wait           Skip waiting for SSH connectivity
  --max-lifetime-min <n>    Instances shut down, and so terminate, after n minutes
                            (default: \${WAN_MAX_LIFETIME_MIN:-400})
  -h, --help                Show this help message and exit

Environment Variables:
  AWS_REGION_A              Default for --region-a
  AWS_REGION_B              Default for --region-b
  AWS_INSTANCE_TYPE         Default for --instance-type
  SSH_USER                  Default for --ssh-user
  AWS_AMI_A, AWS_AMI_B      Default AMI overrides
EOF
}

# ── argument parsing ────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --region-a)
            [[ -n "${2:-}" ]] || die "--region-a requires an argument"
            REGION_A="$2"
            shift 2
            ;;
        --region-b)
            [[ -n "${2:-}" ]] || die "--region-b requires an argument"
            REGION_B="$2"
            shift 2
            ;;
        --instance-type)
            [[ -n "${2:-}" ]] || die "--instance-type requires an argument"
            INSTANCE_TYPE="$2"
            shift 2
            ;;
        --ssh-user)
            [[ -n "${2:-}" ]] || die "--ssh-user requires an argument"
            SSH_USER="$2"
            shift 2
            ;;
        --ami-a)
            [[ -n "${2:-}" ]] || die "--ami-a requires an argument"
            AMI_A="$2"
            shift 2
            ;;
        --ami-b)
            [[ -n "${2:-}" ]] || die "--ami-b requires an argument"
            AMI_B="$2"
            shift 2
            ;;
        --key-file)
            [[ -n "${2:-}" ]] || die "--key-file requires an argument"
            KEY_FILE="$2"
            shift 2
            ;;
        --session-file)
            [[ -n "${2:-}" ]] || die "--session-file requires an argument"
            SESSION_FILE="$2"
            shift 2
            ;;
        --env-file)
            [[ -n "${2:-}" ]] || die "--env-file requires an argument"
            ENV_FILE="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --skip-ssh-wait)
            SKIP_SSH_WAIT=1
            shift
            ;;
        --max-lifetime-min)
            [[ "${2:-}" =~ ^[0-9]+$ && "${2:-0}" -gt 0 ]] || die "--max-lifetime-min requires a number of minutes"
            MAX_LIFETIME_MIN="$2"
            shift 2
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            die "unknown option: $1 (use --help for options)"
            ;;
    esac
done

# ── validation ──────────────────────────────────────────────────────────────
# WAN_MAX_LIFETIME_MIN too: it goes into the instances' user data and the session.
[[ "$MAX_LIFETIME_MIN" =~ ^[0-9]+$ && "$MAX_LIFETIME_MIN" -gt 0 ]] || die "the max lifetime must be a number of minutes"
MAX_LIFETIME_MIN=$((10#$MAX_LIFETIME_MIN))
if [[ "$DRY_RUN" != "1" ]]; then
    type -P aws >/dev/null 2>&1 || die "AWS CLI (aws) is required but not installed in PATH."
fi
command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is required but not installed in PATH."

# Seconds alone could collide between two jobs started together.
RUN_ID="$(date +%s)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
TAG="yip-wan-bench-${RUN_ID}"
KEY_NAME="yip-wan-key-${RUN_ID}"
SG_NAME="yip-wan-sg-${RUN_ID}"

# A session file that is already there belongs to a pair that is still up:
# overwriting it would orphan those instances, and a failure would tear them down.
if [[ "$DRY_RUN" != "1" && -f "$SESSION_FILE" ]]; then
    die "$SESSION_FILE exists: a pair is still up. Run aws-down.sh first, or pass --session-file."
fi

# ── ephemeral resource tracking ─────────────────────────────────────────────
INST_A=""
INST_B=""
SG_A=""
SG_B=""
IP_A=""
IP_B=""

write_session() {
    mkdir -p "$(dirname "$SESSION_FILE")"
    cat <<EOF > "$SESSION_FILE.tmp"
{
  "run_id": "$RUN_ID",
  "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "tag": "$TAG",
  "key_name": "$KEY_NAME",
  "key_file": "$KEY_FILE",
  "ssh_user": "$SSH_USER",
  "instance_type": "$INSTANCE_TYPE",
  "max_lifetime_min": $MAX_LIFETIME_MIN,
  "placement_group": "${PG_NAME:-}",
  "region_a": {
    "region": "$REGION_A",
    "instance_id": "${INST_A:-}",
    "security_group_id": "${SG_A:-}",
    "public_ip": "${IP_A:-}"
  },
  "region_b": {
    "region": "$REGION_B",
    "instance_id": "${INST_B:-}",
    "security_group_id": "${SG_B:-}",
    "public_ip": "${IP_B:-}"
  }
}
EOF
    mv -f "$SESSION_FILE.tmp" "$SESSION_FILE"
    OWN_SESSION=1
}

cleanup_on_error() {
    local exit_code=$?
    trap - ERR
    if [[ "${DRY_RUN:-0}" != "1" && "${OWN_SESSION:-0}" == "1" && -f "$SESSION_FILE" ]]; then
        warn "aws-up.sh encountered an error (exit code $exit_code); cleaning up partially provisioned resources..."
        bash "$SCRIPT_DIR/aws-down.sh" --session-file "$SESSION_FILE" || true
    fi
    exit "$exit_code"
}
trap cleanup_on_error ERR

log "starting ephemeral WAN benchmark setup"
log "run ID:         $RUN_ID"
log "tag:            $TAG"
log "region A:       $REGION_A"
log "region B:       $REGION_B"
log "instance type:  $INSTANCE_TYPE"
log "ssh user:       $SSH_USER"
if [[ "$DRY_RUN" == "1" ]]; then
    log "mode:           DRY RUN"
fi

# ── public runner IP discovery ──────────────────────────────────────────────
get_runner_ip() {
    local ip=""
    for url in "https://checkip.amazonaws.com" "https://ifconfig.me" "https://api.ipify.org" "https://icanhazip.com"; do
        ip=$(curl -s --connect-timeout 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)
        if [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
            echo "$ip"
            return 0
        fi
    done
    return 1
}

RUNNER_IP=""
if [[ "$DRY_RUN" == "1" ]]; then
    RUNNER_IP="198.51.100.1"
    RUNNER_CIDR="$RUNNER_IP/32"
else
    RUNNER_IP="$(get_runner_ip || true)"
    if [[ -n "$RUNNER_IP" ]]; then
        RUNNER_CIDR="$RUNNER_IP/32"
        gh_mask "$RUNNER_IP"
        log "runner public IP detected (not printed)"
    else
        warn "could not detect runner public IP, falling back to 0.0.0.0/0 for SSH ingress"
        RUNNER_IP="0.0.0.0"
        RUNNER_CIDR="0.0.0.0/0"
    fi
fi

# ── AMI resolution ──────────────────────────────────────────────────────────
resolve_ami() {
    # Ubuntu 24.04 LTS, Canonical's (owner 099720109477) newest image in the region. setup-contenders.sh and the CI benchmarks target Ubuntu.
    local region="$1" arch="amd64"
    [[ "$INSTANCE_TYPE" =~ ^(t4g|c7g|c8g|m7g|r7g|c6g|m6g|r6g) ]] && arch="arm64"
    log "resolving Ubuntu 24.04 ($arch) AMI in $region..."
    local ami
    ami="$(aws ec2 describe-images --region "$region" --owners 099720109477 \
        --filters "Name=name,Values=ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-$arch-server-*" "Name=state,Values=available" \
        --query 'sort_by(Images, &CreationDate)[-1].ImageId' --output text 2>/dev/null | tr -d '[:space:]')"
    [[ "$ami" =~ ^ami-[0-9a-zA-Z]+$ ]] || die "could not resolve the Ubuntu 24.04 AMI in $region"
    echo "$ami"
}

if [[ "$DRY_RUN" == "1" ]]; then
    AMI_A="${AMI_A:-ami-dryrun00000000a}"
    AMI_B="${AMI_B:-ami-dryrun00000000b}"
else
    [[ -n "$AMI_A" ]] || AMI_A="$(resolve_ami "$REGION_A")"
    [[ -n "$AMI_B" ]] || AMI_B="$(resolve_ami "$REGION_B")"
fi
log "region A AMI:   $AMI_A"
log "region B AMI:   $AMI_B"

# ── keypair generation ──────────────────────────────────────────────────────
log "generating ephemeral ed25519 keypair at $KEY_FILE..."
mkdir -p "$(dirname "$KEY_FILE")"
rm -f "$KEY_FILE" "$KEY_FILE.pub"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -C "$TAG" >/dev/null 2>&1
chmod 600 "$KEY_FILE"
chmod 644 "$KEY_FILE.pub"
write_session

# ── AWS provisioning ────────────────────────────────────────────────────────
if [[ "$DRY_RUN" == "1" ]]; then
    SG_A="sg-dryrun00000000a"
    SG_B="sg-dryrun00000000b"
    INST_A="i-dryrun00000000a"
    INST_B="i-dryrun00000000b"
    IP_A="198.51.100.10"
    IP_B="203.0.113.20"
    log "dry-run: mock resources initialized"
    write_session
else
    # Import keypair
    log "importing keypair $KEY_NAME to $REGION_A..."
    aws ec2 import-key-pair \
        --region "$REGION_A" \
        --key-name "$KEY_NAME" \
        --public-key-material "fileb://$KEY_FILE.pub" \
        --tag-specifications "ResourceType=key-pair,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench}]" >/dev/null

    [[ "$REGION_A" == "$REGION_B" ]] || { log "importing keypair $KEY_NAME to $REGION_B..."
    aws ec2 import-key-pair \
        --region "$REGION_B" \
        --key-name "$KEY_NAME" \
        --public-key-material "fileb://$KEY_FILE.pub" \
        --tag-specifications "ResourceType=key-pair,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench}]" >/dev/null; }
    write_session

    # Create security groups
    log "creating security group $SG_NAME in $REGION_A..."
    SG_A=$(aws ec2 create-security-group \
        --region "$REGION_A" \
        --group-name "$SG_NAME" \
        --description "Ephemeral security group for $TAG" \
        --tag-specifications "ResourceType=security-group,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench}]" \
        --query 'GroupId' --output text)
    write_session

    log "authorizing SSH in $REGION_A from the runner's address..."
    aws ec2 authorize-security-group-ingress \
        --region "$REGION_A" \
        --group-id "$SG_A" \
        --protocol tcp \
        --port 22 \
        --cidr "$RUNNER_CIDR" >/dev/null

    if [[ "$REGION_A" == "$REGION_B" ]]; then
        SG_B="$SG_A"   # one region: both hosts share the group
    else
    log "creating security group $SG_NAME in $REGION_B..."
    SG_B=$(aws ec2 create-security-group \
        --region "$REGION_B" \
        --group-name "$SG_NAME" \
        --description "Ephemeral security group for $TAG" \
        --tag-specifications "ResourceType=security-group,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench}]" \
        --query 'GroupId' --output text)
    write_session

    log "authorizing SSH in $REGION_B from the runner's address..."
    aws ec2 authorize-security-group-ingress \
        --region "$REGION_B" \
        --group-id "$SG_B" \
        --protocol tcp \
        --port 22 \
        --cidr "$RUNNER_CIDR" >/dev/null
    fi

    # Cloud-init user data ensuring root ssh key is authorized
    pubkey_content="$(cat "$KEY_FILE.pub")"
    USER_DATA_FILE="$(mktemp /tmp/yip-user-data.XXXXXX)"
    cat <<EOF > "$USER_DATA_FILE"
#cloud-config
disable_root: false
ssh_pwauth: false
ssh_authorized_keys:
  - ${pubkey_content}
runcmd:
  - [ sh, -c, "systemd-run --unit=yb-max-lifetime --on-active=${MAX_LIFETIME_MIN}min systemctl poweroff || shutdown -P +${MAX_LIFETIME_MIN}" ]
  - mkdir -p /root/.ssh
  - echo "${pubkey_content}" >> /root/.ssh/authorized_keys
  - chmod 700 /root/.ssh
  - chmod 600 /root/.ssh/authorized_keys
  - echo "PermitRootLogin prohibit-password" > /etc/ssh/sshd_config.d/99-root-login.conf
  - sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null || true
  - systemctl reload ssh || systemctl restart ssh || service ssh restart || true
EOF

    # One region (the multi-core scale run): both hosts in one cluster
    # placement group, for the full per-flow bandwidth between them. Falls back
    # to sharing an availability zone if the group cannot be made.
    PG_NAME=""
    PLACEMENT_A=()
    if [[ "$REGION_A" == "$REGION_B" ]]; then
        if aws ec2 create-placement-group --region "$REGION_A" --group-name "yip-wan-pg-${RUN_ID}" --strategy cluster \
            --tag-specifications "ResourceType=placement-group,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench}]" >/dev/null 2>&1; then
            PG_NAME="yip-wan-pg-${RUN_ID}"
            PLACEMENT_A=(--placement "GroupName=$PG_NAME")
            write_session
        else
            warn "could not create a cluster placement group; using one availability zone instead"
        fi
    fi

    # Launch instances. A just-created security group can take a few seconds
    # to be visible to RunInstances (InvalidGroup.NotFound): retry that only.
    launch() {
        local out i
        for i in 1 2 3 4 5 6; do
            if out=$(aws ec2 run-instances "$@" 2>&1); then printf '%s\n' "$out"; return 0; fi
            grep -q "InvalidGroup.NotFound" <<<"$out" || { aws_scrub <<<"$out" >&2; return 1; }
            warn "security group not visible yet; retrying in $((i * 5)) s"
            sleep $((i * 5))
        done
        aws_scrub <<<"$out" >&2; return 1
    }
    log "launching instance in $REGION_A ($INSTANCE_TYPE, $AMI_A)..."
    INST_A=$(launch \
        --region "$REGION_A" \
        --image-id "$AMI_A" \
        --instance-type "$INSTANCE_TYPE" \
        --key-name "$KEY_NAME" \
        --security-group-ids "$SG_A" "${PLACEMENT_A[@]}" \
        --block-device-mappings "DeviceName=/dev/sda1,Ebs={VolumeSize=40,VolumeType=gp3,DeleteOnTermination=true}" \
        --instance-initiated-shutdown-behavior terminate \
        --user-data "file://$USER_DATA_FILE" \
        --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench},{Key=Role,Value=host-a}]" \
        --query 'Instances[0].InstanceId' --output text)
    write_session

    PLACEMENT_B=()
    if [[ "$REGION_A" == "$REGION_B" ]]; then
        # One region (the multi-core scale run): put B in A's availability zone.
        AZ_A="$(aws ec2 describe-instances --region "$REGION_A" --instance-ids "$INST_A" \
            --query 'Reservations[0].Instances[0].Placement.AvailabilityZone' --output text)"
        if [[ -n "$PG_NAME" ]]; then
            PLACEMENT_B=(--placement "GroupName=$PG_NAME")
        else
            PLACEMENT_B=(--placement "AvailabilityZone=$AZ_A")
        fi
    fi
    log "launching instance in $REGION_B ($INSTANCE_TYPE, $AMI_B)..."
    INST_B=$(launch \
        --region "$REGION_B" \
        --image-id "$AMI_B" \
        --instance-type "$INSTANCE_TYPE" \
        --key-name "$KEY_NAME" \
        --security-group-ids "$SG_B" "${PLACEMENT_B[@]}" \
        --block-device-mappings "DeviceName=/dev/sda1,Ebs={VolumeSize=40,VolumeType=gp3,DeleteOnTermination=true}" \
        --instance-initiated-shutdown-behavior terminate \
        --user-data "file://$USER_DATA_FILE" \
        --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$TAG},{Key=Project,Value=yip-wan-bench},{Key=Role,Value=host-b}]" \
        --query 'Instances[0].InstanceId' --output text)
    write_session
    rm -f "$USER_DATA_FILE"

    # Wait for running
    log "waiting for instance $INST_A in $REGION_A to reach running state..."
    aws ec2 wait instance-running --region "$REGION_A" --instance-ids "$INST_A"
    log "waiting for instance $INST_B in $REGION_B to reach running state..."
    aws ec2 wait instance-running --region "$REGION_B" --instance-ids "$INST_B"

    # Fetch public IPs
    IP_A=$(aws ec2 describe-instances --region "$REGION_A" --instance-ids "$INST_A" \
        --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
    IP_B=$(aws ec2 describe-instances --region "$REGION_B" --instance-ids "$INST_B" \
        --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
    gh_mask "$IP_A" "$IP_B"

    PRIV_A=$(aws ec2 describe-instances --region "$REGION_A" --instance-ids "$INST_A" \
        --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)
    PRIV_B=$(aws ec2 describe-instances --region "$REGION_B" --instance-ids "$INST_B" \
        --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)
    gh_mask "$PRIV_A" "$PRIV_B"
    [[ -n "$IP_A" && "$IP_A" != "None" ]] || die "failed to obtain public IP for instance $INST_A"
    [[ -n "$IP_B" && "$IP_B" != "None" ]] || die "failed to obtain public IP for instance $INST_B"
    write_session

    # Every contender uses its own ports (and coordinators on A), so allow all
    # traffic between the two hosts' public IPs, and nothing else beyond SSH.
    log "authorizing all traffic between the two hosts..."
    aws ec2 authorize-security-group-ingress --region "$REGION_A" --group-id "$SG_A" \
        --ip-permissions "IpProtocol=-1,IpRanges=[{CidrIp=$IP_B/32,Description=peer}]" >/dev/null
    aws ec2 authorize-security-group-ingress --region "$REGION_B" --group-id "$SG_B" \
        --ip-permissions "IpProtocol=-1,IpRanges=[{CidrIp=$IP_A/32,Description=peer}]" >/dev/null
    if [[ "$REGION_A" == "$REGION_B" ]]; then
        # one region: the hosts also talk over private IPs, inside the group
        aws ec2 authorize-security-group-ingress --region "$REGION_A" --group-id "$SG_A" \
            --ip-permissions "IpProtocol=-1,UserIdGroupPairs=[{GroupId=$SG_A,Description=peer-private}]" >/dev/null
    fi
fi

# ── session metadata emission ───────────────────────────────────────────────
write_session
log "emitted session metadata -> $SESSION_FILE"

HOST_A="$IP_A"
HOST_B="$IP_B"

# ── wan.env emission ────────────────────────────────────────────────────────
mkdir -p "$(dirname "$ENV_FILE")"
cat <<EOF > "$ENV_FILE.tmp"
# Auto-generated by aws-up.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
HOST_A=$HOST_A
HOST_B=$HOST_B
HOST_A_PRIV=${PRIV_A:-}
HOST_B_PRIV=${PRIV_B:-}
HOST_A_LABEL="EC2 $REGION_A ($INSTANCE_TYPE)"
HOST_B_LABEL="EC2 $REGION_B ($INSTANCE_TYPE)"
SSH_USER=$SSH_USER
SSH_KEY=$KEY_FILE
YIP_PORT=51833
WG_PORT=51834
OVPN_PORT=51835
OVERLAY_MTU=1380
EOF
mv -f "$ENV_FILE.tmp" "$ENV_FILE"
log "emitted benchmark environment -> $ENV_FILE"

# ── SSH availability check ──────────────────────────────────────────────────
if [[ "$SKIP_SSH_WAIT" != "1" && "$DRY_RUN" != "1" ]]; then
    log "waiting for SSH accessibility on both hosts..."
    wait_for_ssh() {
        local host="$1"
        local deadline=$((SECONDS + 180))
        while (( SECONDS < deadline )); do
            if ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -i "$KEY_FILE" "$SSH_USER@$host" "true" >/dev/null 2>&1; then
                return 0
            fi
            # If root SSH is not open yet, check if admin SSH is up and bootstrap root access
            if [[ "$SSH_USER" == "root" ]]; then
                if ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -i "$KEY_FILE" "ubuntu@$host" \
                    "sudo mkdir -p /root/.ssh && sudo cp -f ~/.ssh/authorized_keys /root/.ssh/authorized_keys && sudo chmod 600 /root/.ssh/authorized_keys && sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null; sudo systemctl reload ssh 2>/dev/null || sudo service ssh restart 2>/dev/null || true" >/dev/null 2>&1; then
                    if ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -i "$KEY_FILE" "root@$host" "true" >/dev/null 2>&1; then
                        return 0
                    fi
                fi
            fi
            sleep 3
        done
        return 1
    }

    wait_for_ssh "$IP_A" || die "timed out waiting for SSH on Host A ($INST_A)"
    wait_for_ssh "$IP_B" || die "timed out waiting for SSH on Host B ($INST_B)"
    log "SSH is ready on both hosts!"
fi

trap - ERR

log "ephemeral AWS environment is UP and ready."
log "  Host A: $INST_A ($REGION_A)"
log "  Host B: $INST_B ($REGION_B)"
log "To tear down when finished, run: $(dirname "$0")/aws-down.sh"
