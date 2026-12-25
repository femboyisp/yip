#!/usr/bin/env bash
# Tests for af-xdp-ec2.sh's checks, with the hosts stubbed out: no instance,
# no SSH, no AWS call. Each case sources the script in a subshell (sourcing
# defines the functions and runs no phase) and overrides A/B/aws.
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$(cd "$TEST_DIR/.." && pwd)/af-xdp-ec2.sh"
TMP="$(mktemp -d -t yip-af-xdp-ec2-XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

PASSED=0
FAILED=0
ok() {
    printf '  \033[1;32mok\033[0m %s\n' "$1"
    PASSED=$((PASSED + 1))
}
bad() {
    printf '  \033[1;31mFAIL\033[0m %s\n' "$1"
    sed 's/^/      /' "$TMP/out" | tail -5
    FAILED=$((FAILED + 1))
}

# in_script <code>: run code with the script sourced, in a subshell, output
# in $TMP/out.
in_script() {
    (
        export WORK="$TMP/work" RESULTS="$TMP/results" OUT="$TMP/results/t" RAW="$TMP/work/raw/t" SECS=15
        # shellcheck disable=SC1090
        source "$SCRIPT"
        eval "$1"
    ) >"$TMP/out" 2>&1
}
passes() { if in_script "$2"; then ok "$1"; else bad "$1"; fi; }
fails() { if in_script "$2"; then bad "$1 (expected it to stop)"; else ok "$1"; fi; }

# ── startup lines, per mode ──────────────────────────────────────────────────
echo "[startup lines]"
F="$TMP/fixtures"
mkdir -p "$F"
line='yipd: driver=xdp (xdp_mode=%s): AF_XDP data path on ens5: 1 RX queue, 4096-byte chunks, sockets bound in %s mode (multi-buffer, need-wakeup), XDP program attached in %s mode (%s), 2048 frames per TX kick; queues by shard: shard 0: 0'
# shellcheck disable=SC2059
{
    printf "$line\n" generic copy generic "single-buffer program" >"$F/generic-copy"
    printf "$line\n" native copy native "single-buffer program; frags-aware refused: Invalid argument (os error 22)" >"$F/native-copy"
    printf "$line\n" native zero-copy native frags-aware >"$F/native-zc"
    printf "$line\n" native copy native frags-aware >"$F/native-copy-frags"
}
# The base's shorter line.
echo 'yipd: driver=xdp (xdp_mode=generic): AF_XDP data path on ens5: 1 RX queue, sockets bound in copy mode, XDP program attached in generic mode, 2048 frames per TX kick; queues by shard: shard 0: 0' >"$F/main-generic"
echo 'yipd: warning: driver=xdp (xdp_mode=generic): AF_XDP setup on yipnone0 failed: no such interface; no XDP program is attached and tunnel traffic uses the kernel UDP socket' >"$F/kernel"
echo 'yipd: warning: driver=xdp (xdp_mode=native): AF_XDP setup on ens5 failed: attach XDP program to ens5: Numerical result out of range (os error 34); no XDP program is attached and tunnel traffic uses the kernel UDP socket' >"$F/main-native-failed"
: >"$F/none"

# Which fixtures each mode accepts; every other one must stop the run.
declare -A ACCEPTS=(
    [k]="kernel" [k9]="kernel"
    [g]="generic-copy main-generic" [mg]="generic-copy main-generic"
    [nc]="native-copy native-copy-frags"
    [zc]="native-zc" [zn]="native-zc" [mz]="native-zc"
    [j]="native-copy-frags"
    [mj]="kernel main-native-failed"
    [e9]="none"
)
for mode in k g nc zc zn mg mz j mj e9 k9; do
    for fx in generic-copy native-copy native-zc native-copy-frags main-generic kernel main-native-failed none; do
        if [[ " ${ACCEPTS[$mode]} " == *" $fx "* ]]; then
            passes "$mode accepts $fx" "check_startup $mode '$F/$fx' '$F/$fx'"
        else
            fails "$mode refuses $fx" "check_startup $mode '$F/$fx' '$F/$fx'"
        fi
    done
done
fails "one host's wrong line is enough to stop" "check_startup zc '$F/native-zc' '$F/native-copy'"
fails "an unknown mode stops" "check_startup zz '$F/native-zc'"

# ── NIC queue count and MTU read back ───────────────────────────────────────
echo "[NIC read-back]"
passes "queues and MTU as asked" "A() { echo '8 9001'; }; link_ok A 8 9001"
fails "wrong queue count" "A() { echo '8 9001'; }; link_ok A 1 9001"
fails "wrong MTU" "B() { echo '1 1500'; }; link_ok B 1 9001"
fails "read-back failed on the host" "A() { return 255; }; link_ok A 1 1500"
fails "nothing read back" "A() { :; }; link_ok A 1 1500"

# ── iperf results: nan and failures stop the run ────────────────────────────
echo "[iperf results]"
J="$TMP/json"
mkdir -p "$J"
cat >"$J/tcp.json" <<'EOF'
{"start": {"connected": [{"local_host": "10.77.0.1", "remote_host": "10.77.0.2"}],
  "cookie": "abcdefghijklmnopqrstuvwxyz0123456789",
  "system_info": "Linux ip-172-31-5-9 7.0.0-1021-aws #21-Ubuntu SMP x86_64"},
 "end": {"sum_received": {"bits_per_second": 1234000000.0}}}
EOF
echo '{"end": {"sum": {"bits_per_second": 987000000}}}' >"$J/udp.json"
echo '{"start": {}, "end": {}, "error": "unable to connect to server"}' >"$J/error.json"
echo '{"end": {"sum_received": {"bits_per_second": NaN}}}' >"$J/nan.json"
echo '{"end": {"sum_received": {"bits_per_second": 0}}}' >"$J/zero.json"
echo '{"end": {}}' >"$J/empty-end.json"
: >"$J/empty"
passes "TCP: Mbit/s and yipd CPU" "[ \"\$(iperf_result '$J/tcp.json' 340)\" = '1234 20.0' ]"
passes "UDP: the sum" "[ \"\$(iperf_result '$J/udp.json' 0)\" = '987 0.0' ]"
for bad_json in error nan zero empty-end empty; do
    fails "no row from $bad_json" "iperf_result '$J/$bad_json' 340"
done
fails "ticks that are not a number" "iperf_result '$J/tcp.json' nan"

# The whole round trip with stubbed hosts: the JSON kept, sanitized in OUT.
STUB_HOSTS="B() { :; }; sleep() { :; }
A() { case \"\$1\" in 'cat /tmp/ip.json') cat \"\$JSON\" ;; *) echo 340 ;; esac; }"
passes "a good round prints its row and keeps its JSON" "JSON='$J/tcp.json'; $STUB_HOSTS
    [ \"\$(iperf zc 1 tcp1 -P 1)\" = '1234 20.0' ] &&
    cmp -s '$J/tcp.json' \"\$RAW/iperf-zc-1-tcp1.json\" &&
    ! grep -qE '10\\.77|ip-172|abcdefghij' \"\$OUT/iperf-zc-1-tcp1.json\" &&
    grep -q '\"bits_per_second\": 1234000000.0' \"\$OUT/iperf-zc-1-tcp1.json\""
fails "a nan round stops before its row" "JSON='$J/nan.json'; $STUB_HOSTS; iperf zc 1 tcp1 -P 1"
fails "yipd gone on A stops the round" "A() { return 1; }; B() { :; }; sleep() { :; }; iperf zc 1 tcp1 -P 1"

# ── sanitize ────────────────────────────────────────────────────────────────
echo "[sanitize]"
cat >"$TMP/dirty" <<'EOF'
yipd: driver=xdp: frames to 203.0.113.7:51833 go to 0a:1b:2c:3d:4e:5f (gateway 172.31.0.1) on ens5, from 172.31.5.9
peer 2001:db8::42 and fe80::1ff:fe23:4567:890a
a sentence ending in 198.51.100.23. and a prefix 2001:db8:77::/48 and [2001:db8:99::5]:51833
local_private=kL3m9QeXyZ0aBcDeFgHiJkLmNoPqRsTuVwXyZ012345=
fingerprint 0123456789abcdef0123456789abcdef01
host ip-172-31-5-9.us-west-2.compute.internal, ec2-203-0-113-7.compute-1.amazonaws.com
instance i-0123456789abcdef0 sg-0abc12345def67890
"cookie": "zyxwvutsrqponmlkjihgfedcba9876543210",
Dec 21 18:21:05 ip-172-31-5-9 kernel: ena 0000:00:05.0 ens5: link up
2026-12-21T18:21:05.123456+00:00 host yipd[1234]: started
[   12.345678] ena: loaded
kept: ENA 2.19.0g at 18:21:05 on 7.0.0-1021-aws, 4096-byte chunks, 1234000000.0 bit/s, 10 rx
EOF
in_script "sanitize <'$TMP/dirty'" || true
for leak in 203.0.113 172.31 198.51.100 2001:db8 fe80 0a:1b:2c kL3m9Qe 0123456789abcdef0123 ip-172 compute.internal \
    amazonaws i-0123456789 sg-0abc zyxwvut "link up" "yipd\[1234\]" "ena: loaded"; do
    if grep -q -- "$leak" "$TMP/out"; then bad "sanitize leaves '$leak'"; else ok "sanitize takes out '$leak'"; fi
done
for kept in "ENA 2.19.0g at 18:21:05 on 7.0.0-1021-aws" "4096-byte chunks" "1234000000.0 bit/s" "<ip>:51833" "<mac>" "in <ip>. and" "<ip>/48" "[<ip>]:51833"; do
    if grep -qF -- "$kept" "$TMP/out"; then ok "sanitize keeps '$kept'"; else bad "sanitize drops '$kept'"; fi
done

# ── prep: any failed step fails the host's command ──────────────────────────
echo "[prep]"
STUB="$TMP/stub-bin"
mkdir -p "$STUB"
for t in sysctl hostname; do printf '#!/bin/sh\necho stub\n' >"$STUB/$t"; done
printf '#!/bin/sh\necho 7.0.0-1021-aws\n' >"$STUB/uname"
printf '#!/bin/sh\necho "default via 172.31.0.1 dev ens5"\n' >"$STUB/ip"
printf '#!/bin/sh\nprintf "driver: ena\\nversion: 2.19.0g\\n"\n' >"$STUB/ethtool"
printf '#!/bin/sh\nexit "${APT_RC:-0}"\n' >"$STUB/apt-get"
chmod +x "$STUB"/*
passes "prep's remote command starts with set -e" "prep_cmd | head -c 7 | grep -qx 'set -e;'"
passes "prep's remote command succeeds when every step does" \
    "prep_cmd >'$TMP/prep.sh'; PATH='$STUB':\$PATH bash '$TMP/prep.sh' | grep -q 'ena 2.19.0g'"
fails "a failed apt-get fails prep's remote command" \
    "prep_cmd >'$TMP/prep.sh'; APT_RC=100 PATH='$STUB':\$PATH bash '$TMP/prep.sh'"
printf '#!/bin/sh\nexit 1\n' >"$STUB/sysctl"
fails "a failed sysctl fails prep's remote command" \
    "prep_cmd >'$TMP/prep.sh'; PATH='$STUB':\$PATH bash '$TMP/prep.sh'"

# ── void rounds: B throttled, left out of the medians ──────────────────────
echo "[void rounds]"
passes "a counter that did not grow: not void" '[ "$(void_round 5 5)" = 0 ]'
passes "a counter that grew: void" '[ "$(void_round 5 6)" = 1 ]'
passes "a counter that went down (reset): not void" '[ "$(void_round 6 5)" = 0 ]'
passes "an unreadable counter: void" '[ "$(void_round "" 5)" = 1 ] && [ "$(void_round 5 x)" = 1 ]'
mkdir -p "$TMP/results/t"
cat >"$TMP/results/t/bench.csv" <<'CSV'
rep,mode,test,mbps,yipd_cpu,void
1,zc,tcp4,100,10,0
2,zc,tcp4,200,20,0
3,zc,tcp4,9000,90,1
1,k,tcp4,50,5,1
CSV
passes "table leaves void rounds out of the median" \
    "table | grep -q '^| zc | - | 150 (100-200) | - | 15.0% |\$'"
passes "table shows a mode whose every round is void as empty" "table | grep -q '^| k | - | - | - | - |\$'"
passes "table says how many rounds were void" "table | grep -q '^Void rounds left out (B throttled): zc 1, k 1\$'"
printf 'rep,mode,test,mbps,yipd_cpu\n1,zc,tcp4,100,10\n2,zc,tcp4,300,30\n' >"$TMP/results/t/bench.csv"
passes "table reads a file without the void column" \
    "table | grep -q '^| zc | - | 200 (100-300) | - | 20.0% |\$' && ! table | grep -q Void"

# ── all: every phase, profile included ──────────────────────────────────────
echo "[all]"
passes "all runs every phase in order, profile included" \
    "for f in preflight up prep driver bins bench profile table down; do eval \"\$f() { echo \$f >>'$TMP/phases'; }\"; done
     rm -f '$TMP/phases'; (all); [ \"\$(tr '\n' ' ' <'$TMP/phases')\" = 'preflight up prep driver bins bench profile table down ' ]"

# ── down: a failed teardown or an instance left fails ───────────────────────
echo "[down]"
FAKE="$TMP/fakewan"
mkdir -p "$FAKE"
printf '#!/bin/sh\nexit "${DOWN_RC_STUB:-0}"\n' >"$FAKE/aws-down.sh"
DOWN_SETUP="WAN='$FAKE'; SESSION_FILE='$TMP/session.json'; touch \"\$SESSION_FILE\""
passes "down succeeds with nothing left" "$DOWN_SETUP; aws() { echo 0; }; down"
fails "down fails when aws-down.sh fails" "$DOWN_SETUP; aws() { echo 0; }; DOWN_RC_STUB=1 down"
fails "down fails while an instance is left" "$DOWN_SETUP; aws() { echo 1; }; down"
fails "down fails when the count cannot be read" "$DOWN_SETUP; aws() { return 255; }; down"
fails "down's second call keeps the first one's failure" "$DOWN_SETUP; aws() { echo 1; }; down; aws() { echo 0; }; down"

# ── a live pair: a second up or all touches nothing ─────────────────────────
echo "[live pair]"
LIVE="$TMP/livewan"
mkdir -p "$LIVE"
printf '#!/bin/sh\necho "aws-up $*" >>"%s/calls"; exit 1\n' "$TMP" >"$LIVE/aws-up.sh"
printf '#!/bin/sh\necho "aws-down $*" >>"%s/calls"; exit 0\n' "$TMP" >"$LIVE/aws-down.sh"
LIVE_SETUP="WAN='$LIVE'; SESSION_FILE='$TMP/live-session.json'; touch \"\$SESSION_FILE\"; rm -f '$TMP/calls'"
fails "up stops when a session file exists" "$LIVE_SETUP; aws() { echo \"aws \$*\" >>'$TMP/calls'; echo 0; }; up"
passes "... and calls neither aws-up.sh, aws-down.sh nor aws" "[ ! -e '$TMP/calls' ]"
passes "... and keeps the session file" "[ -f '$TMP/live-session.json' ]"
fails "all stops when a session file exists" \
    "$LIVE_SETUP; for f in preflight up prep driver bins bench profile table down; do eval \"\$f() { echo \$f >>'$TMP/calls'; }\"; done; (all)"
passes "... before any phase or down" "[ ! -e '$TMP/calls' ]"
passes "up with no session file calls aws-up.sh with the lifetime, and down on its failure" \
    "WAN='$LIVE'; SESSION_FILE='$TMP/none.json'; rm -f '$TMP/calls'; aws() { echo 0; }; WAN_MAX_LIFETIME_MIN=90; LIFETIME_MIN=90; (up) || true
     grep -q 'aws-up .*--max-lifetime-min 90' '$TMP/calls'"

# ── the power-off timer is set again after driver's reboot ──────────────────
echo "[power-off after reboot]"
passes "rearm_poweroff sets the timer for what is left and reads it back" \
    "echo \$((\$(date +%s) + 30 * 60)) >\"\$DEADLINE_FILE\"; on() { echo \"\$2\" >>'$TMP/on'; [[ \"\$2\" == *is-active* ]] && echo active; return 0; }; rm -f '$TMP/on'
     rearm_poweroff hostA && grep -q 'systemd-run --unit=yb-max-lifetime --on-active=30min systemctl poweroff' '$TMP/on' && grep -q 'is-active yb-max-lifetime.timer' '$TMP/on'"
fails "rearm_poweroff stops when the timer is not active" \
    "echo \$((\$(date +%s) + 30 * 60)) >\"\$DEADLINE_FILE\"; on() { [[ \"\$2\" == *is-active* ]] && echo inactive; return 0; }; rearm_poweroff hostA"
fails "rearm_poweroff stops when the host refuses" \
    "echo \$((\$(date +%s) + 30 * 60)) >\"\$DEADLINE_FILE\"; on() { return 1; }; rearm_poweroff hostA"
passes "a passed deadline still powers off, in 1 min" \
    "echo 1 >\"\$DEADLINE_FILE\"; on() { echo \"\$2\" >>'$TMP/on'; [[ \"\$2\" == *is-active* ]] && echo active; return 0; }; rm -f '$TMP/on'
     rearm_poweroff hostA && grep -q 'on-active=1min' '$TMP/on'"
passes "driver re-arms the timer on both hosts after the reboot" \
    "grep -A3 'die \"\$h runs ENA' '$SCRIPT' | grep -q 'rearm_poweroff \"\$h\"'"

# ── run as a command ────────────────────────────────────────────────────────
echo "[command line]"
if WORK="$TMP/work" bash "$SCRIPT" >/dev/null 2>&1; then
    bad "no phase given exits 0"
else
    [ $? -eq 2 ] && ok "no phase given: usage, exit 2" || bad "no phase given: wrong exit code"
fi

printf '\npassed %d, failed %d\n' "$PASSED" "$FAILED"
((FAILED == 0))
