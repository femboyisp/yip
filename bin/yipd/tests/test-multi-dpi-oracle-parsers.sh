#!/usr/bin/env bash
# Standalone test script for Multi-Engine DPI Oracle Parsers & Evaluator Gating (#70).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ORACLE_SCRIPT="$SCRIPT_DIR/run-multi-dpi-oracle.sh"

echo "=== Testing Multi-Engine DPI Oracle Parsers ==="
TMP_TEST_DIR="$(mktemp -d /tmp/yipd-multi-dpi-unit-test.XXXXXX)"

cleanup() {
    rm -rf "$TMP_TEST_DIR"
}
trap cleanup EXIT

# Source oracle logic without triggering main
# shellcheck source=bin/yipd/tests/run-multi-dpi-oracle.sh
source "$ORACLE_SCRIPT"

TOTAL_TESTS=0
PASSED_TESTS=0

assert_eq() {
    local test_name="$1"
    local expected="$2"
    local actual="$3"
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    if [ "$expected" = "$actual" ]; then
        echo "  [OK] $test_name -> $actual"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "  [FAIL] $test_name"
        echo "    Expected: '$expected'"
        echo "    Actual:   '$actual'"
        exit 1
    fi
}

assert_match() {
    local test_name="$1"
    local pattern="$2"
    local actual="$3"
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    if [[ "$actual" =~ $pattern ]]; then
        echo "  [OK] $test_name -> $actual"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo "  [FAIL] $test_name"
        echo "    Pattern:  '$pattern'"
        echo "    Actual:   '$actual'"
        exit 1
    fi
}

# -----------------------------------------------------------------------------
# 1. Tool Checking Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 1] Tool Detection"
if check_tool "bash"; then
    assert_eq "check_tool finds bash" "0" "0"
else
    assert_eq "check_tool finds bash" "0" "1"
fi

if check_tool "non_existent_tool_binary_xyz_123"; then
    assert_eq "check_tool fails for non_existent_tool" "1" "0"
else
    assert_eq "check_tool fails for non_existent_tool" "1" "1"
fi

# -----------------------------------------------------------------------------
# 2. nDPI Evaluator Parser Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 2] nDPI Evaluator Parser"

# 2.1 raw-obf
mkdir -p "$TMP_TEST_DIR/ndpi_obf_pass"
cat > "$TMP_TEST_DIR/ndpi_obf_pass/ndpi-raw-obf.log" <<'EOF'
[proto: 0/Unknown][Stack: Unknown][IP: 10.0.9.1:34567 <-> 10.0.9.2:34567]
[risk: Susp Entropy]
Packets: 24, Bytes: 3200
EOF
res="$(eval_ndpi "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/ndpi_obf_pass")"
assert_eq "eval_ndpi raw-obf PASS (Unknown with Susp Entropy ignored)" "PASS (Unknown)" "$res"

mkdir -p "$TMP_TEST_DIR/ndpi_obf_fail_wg"
cat > "$TMP_TEST_DIR/ndpi_obf_fail_wg/ndpi-raw-obf.log" <<'EOF'
[proto: 155/WireGuard][Stack: WireGuard][cat: VPN]
Packets: 24, Bytes: 3200
EOF
res="$(eval_ndpi "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/ndpi_obf_fail_wg")"
assert_match "eval_ndpi raw-obf FAIL on WireGuard" "^FAIL" "$res"

mkdir -p "$TMP_TEST_DIR/ndpi_obf_fail_risk"
cat > "$TMP_TEST_DIR/ndpi_obf_fail_risk/ndpi-raw-obf.log" <<'EOF'
[proto: 0/Unknown]
** Obfuscated Traffic **
EOF
res="$(eval_ndpi "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/ndpi_obf_fail_risk")"
assert_eq "eval_ndpi raw-obf FAIL on Obfuscated Traffic risk" "FAIL (Obfuscated Traffic risk)" "$res"

# 2.2 quic
mkdir -p "$TMP_TEST_DIR/ndpi_quic_pass"
cat > "$TMP_TEST_DIR/ndpi_quic_pass/ndpi-quic.log" <<'EOF'
[proto: 188.220/QUIC.Cloudflare][Stack: QUIC.Cloudflare]
Packets: 40, Bytes: 5200
EOF
res="$(eval_ndpi "quic" "dummy.pcap" "$TMP_TEST_DIR/ndpi_quic_pass")"
assert_eq "eval_ndpi quic PASS" "PASS (QUIC)" "$res"

mkdir -p "$TMP_TEST_DIR/ndpi_quic_fail_entropy"
cat > "$TMP_TEST_DIR/ndpi_quic_fail_entropy/ndpi-quic.log" <<'EOF'
[proto: 188.220/QUIC.Cloudflare]
** Susp Entropy **
EOF
res="$(eval_ndpi "quic" "dummy.pcap" "$TMP_TEST_DIR/ndpi_quic_fail_entropy")"
assert_eq "eval_ndpi quic FAIL on Susp Entropy" "FAIL (Susp Entropy risk)" "$res"

mkdir -p "$TMP_TEST_DIR/ndpi_quic_fail_unknown"
cat > "$TMP_TEST_DIR/ndpi_quic_fail_unknown/ndpi-quic.log" <<'EOF'
[proto: 0/Unknown]
EOF
res="$(eval_ndpi "quic" "dummy.pcap" "$TMP_TEST_DIR/ndpi_quic_fail_unknown")"
assert_eq "eval_ndpi quic FAIL on Unknown flow" "FAIL (flow not QUIC)" "$res"

# 2.3 tls
mkdir -p "$TMP_TEST_DIR/ndpi_tls_pass"
cat > "$TMP_TEST_DIR/ndpi_tls_pass/ndpi-tls.log" <<'EOF'
[proto: 91/TLS][Stack: TLS][Hostname: gateway.icloud.com]
Packets: 32, Bytes: 4800
EOF
res="$(eval_ndpi "tls" "dummy.pcap" "$TMP_TEST_DIR/ndpi_tls_pass")"
assert_eq "eval_ndpi tls PASS" "PASS (TLS+SNI)" "$res"

mkdir -p "$TMP_TEST_DIR/ndpi_tls_fail_sni"
cat > "$TMP_TEST_DIR/ndpi_tls_fail_sni/ndpi-tls.log" <<'EOF'
[proto: 91/TLS][Stack: TLS][Hostname: other.domain.com]
EOF
res="$(eval_ndpi "tls" "dummy.pcap" "$TMP_TEST_DIR/ndpi_tls_fail_sni")"
assert_match "eval_ndpi tls FAIL on SNI mismatch" "^FAIL.*SNI.*not detected" "$res"

# 2.4 relay
mkdir -p "$TMP_TEST_DIR/ndpi_relay_pass"
cat > "$TMP_TEST_DIR/ndpi_relay_pass/ndpi-relay.log" <<'EOF'
[proto: 91/TLS][Stack: TLS]
Packets: 18, Bytes: 2400
EOF
res="$(eval_ndpi "relay" "dummy.pcap" "$TMP_TEST_DIR/ndpi_relay_pass")"
assert_eq "eval_ndpi relay PASS" "PASS (TLS Front)" "$res"

mkdir -p "$TMP_TEST_DIR/ndpi_relay_fail_ovpn"
cat > "$TMP_TEST_DIR/ndpi_relay_fail_ovpn/ndpi-relay.log" <<'EOF'
[proto: 5/OpenVPN][Stack: OpenVPN]
EOF
res="$(eval_ndpi "relay" "dummy.pcap" "$TMP_TEST_DIR/ndpi_relay_fail_ovpn")"
assert_match "eval_ndpi relay FAIL on OpenVPN" "^FAIL" "$res"

# -----------------------------------------------------------------------------
# 3. tshark Evaluator Parser Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 3] tshark Evaluator Parser"

# 3.1 raw-obf
mkdir -p "$TMP_TEST_DIR/tshark_obf_pass"
echo "eth:ethertype:ip:udp:data" > "$TMP_TEST_DIR/tshark_obf_pass/tshark-raw-obf-fields.txt"
echo "Frames: 20, Protocol: data" > "$TMP_TEST_DIR/tshark_obf_pass/tshark-raw-obf-phs.txt"
res="$(eval_tshark "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/tshark_obf_pass")"
assert_eq "eval_tshark raw-obf PASS" "PASS (Data/UDP)" "$res"

mkdir -p "$TMP_TEST_DIR/tshark_obf_fail_wg"
echo "eth:ethertype:ip:udp:wireguard" > "$TMP_TEST_DIR/tshark_obf_fail_wg/tshark-raw-obf-fields.txt"
echo "Protocol: wireguard" > "$TMP_TEST_DIR/tshark_obf_fail_wg/tshark-raw-obf-phs.txt"
res="$(eval_tshark "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/tshark_obf_fail_wg")"
assert_eq "eval_tshark raw-obf FAIL on wireguard" "FAIL (VPN dissector detected)" "$res"

# 3.2 quic
mkdir -p "$TMP_TEST_DIR/tshark_quic_pass"
echo "eth:ethertype:ip:udp:quic" > "$TMP_TEST_DIR/tshark_quic_pass/tshark-quic-fields.txt"
echo "Protocol: quic" > "$TMP_TEST_DIR/tshark_quic_pass/tshark-quic-phs.txt"
res="$(eval_tshark "quic" "dummy.pcap" "$TMP_TEST_DIR/tshark_quic_pass")"
assert_eq "eval_tshark quic PASS" "PASS (quic)" "$res"

mkdir -p "$TMP_TEST_DIR/tshark_quic_fail"
echo "eth:ethertype:ip:udp:data" > "$TMP_TEST_DIR/tshark_quic_fail/tshark-quic-fields.txt"
echo "Protocol: data" > "$TMP_TEST_DIR/tshark_quic_fail/tshark-quic-phs.txt"
res="$(eval_tshark "quic" "dummy.pcap" "$TMP_TEST_DIR/tshark_quic_fail")"
assert_eq "eval_tshark quic FAIL on missing quic" "FAIL (quic not detected in protocols)" "$res"

# 3.3 tls
mkdir -p "$TMP_TEST_DIR/tshark_tls_pass"
echo "eth:ethertype:ip:tcp:tls	gateway.icloud.com" > "$TMP_TEST_DIR/tshark_tls_pass/tshark-tls-fields.txt"
echo "Protocol: tls" > "$TMP_TEST_DIR/tshark_tls_pass/tshark-tls-phs.txt"
res="$(eval_tshark "tls" "dummy.pcap" "$TMP_TEST_DIR/tshark_tls_pass")"
assert_eq "eval_tshark tls PASS" "PASS (tls+SNI)" "$res"

mkdir -p "$TMP_TEST_DIR/tshark_tls_fail_sni"
echo "eth:ethertype:ip:tcp:tls	other.server.com" > "$TMP_TEST_DIR/tshark_tls_fail_sni/tshark-tls-fields.txt"
echo "Protocol: tls" > "$TMP_TEST_DIR/tshark_tls_fail_sni/tshark-tls-phs.txt"
res="$(eval_tshark "tls" "dummy.pcap" "$TMP_TEST_DIR/tshark_tls_fail_sni")"
assert_match "eval_tshark tls FAIL on SNI mismatch" "^FAIL.*SNI" "$res"

# 3.4 relay
mkdir -p "$TMP_TEST_DIR/tshark_relay_pass"
echo "eth:ethertype:ip:tcp:tls	gateway.icloud.com" > "$TMP_TEST_DIR/tshark_relay_pass/tshark-relay-fields.txt"
echo "Protocol: tls" > "$TMP_TEST_DIR/tshark_relay_pass/tshark-relay-phs.txt"
res="$(eval_tshark "relay" "dummy.pcap" "$TMP_TEST_DIR/tshark_relay_pass")"
assert_eq "eval_tshark relay PASS" "PASS (tls+SNI)" "$res"

# -----------------------------------------------------------------------------
# 4. Suricata Evaluator Parser Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 4] Suricata Evaluator Parser"

# 4.1 raw-obf
mkdir -p "$TMP_TEST_DIR/suricata_obf_pass"
cat > "$TMP_TEST_DIR/suricata_obf_pass/eve.json" <<'EOF'
{"timestamp":"2026-10-15T22:00:00.000000","event_type":"flow","app_proto":"failed"}
EOF
res="$(eval_suricata "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/suricata_obf_pass")"
assert_eq "eval_suricata raw-obf PASS (0 alerts, failed app_proto)" "PASS (0 alerts)" "$res"

mkdir -p "$TMP_TEST_DIR/suricata_obf_fail_alert"
cat > "$TMP_TEST_DIR/suricata_obf_fail_alert/eve.json" <<'EOF'
{"timestamp":"2026-10-15T22:00:00.000000","event_type":"alert","alert":{"signature":"ET TROJAN WireGuard VPN Handshake","category":"Tunneling"}}
EOF
res="$(eval_suricata "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/suricata_obf_fail_alert")"
assert_match "eval_suricata raw-obf FAIL on alert" "^FAIL.*alert" "$res"

# 4.2 quic
mkdir -p "$TMP_TEST_DIR/suricata_quic_pass"
cat > "$TMP_TEST_DIR/suricata_quic_pass/eve.json" <<'EOF'
{"timestamp":"2026-10-15T22:00:00.000000","event_type":"flow","app_proto":"quic"}
EOF
res="$(eval_suricata "quic" "dummy.pcap" "$TMP_TEST_DIR/suricata_quic_pass")"
assert_eq "eval_suricata quic PASS" "PASS (0 alerts, quic)" "$res"

# 4.3 tls
mkdir -p "$TMP_TEST_DIR/suricata_tls_pass"
cat > "$TMP_TEST_DIR/suricata_tls_pass/eve.json" <<'EOF'
{"timestamp":"2026-10-15T22:00:00.000000","event_type":"tls","app_proto":"tls","tls":{"sni":"gateway.icloud.com"}}
EOF
res="$(eval_suricata "tls" "dummy.pcap" "$TMP_TEST_DIR/suricata_tls_pass")"
assert_eq "eval_suricata tls PASS" "PASS (0 alerts, tls)" "$res"

mkdir -p "$TMP_TEST_DIR/suricata_tls_fail_sni"
cat > "$TMP_TEST_DIR/suricata_tls_fail_sni/eve.json" <<'EOF'
{"timestamp":"2026-10-15T22:00:00.000000","event_type":"tls","app_proto":"tls","tls":{"sni":"wrong.server.com"}}
EOF
res="$(eval_suricata "tls" "dummy.pcap" "$TMP_TEST_DIR/suricata_tls_fail_sni")"
assert_match "eval_suricata tls FAIL on SNI mismatch" "^FAIL.*SNI" "$res"

# 4.4 relay
mkdir -p "$TMP_TEST_DIR/suricata_relay_pass"
cat > "$TMP_TEST_DIR/suricata_relay_pass/eve.json" <<'EOF'
{"timestamp":"2026-10-15T22:00:00.000000","event_type":"flow","app_proto":"tls"}
EOF
res="$(eval_suricata "relay" "dummy.pcap" "$TMP_TEST_DIR/suricata_relay_pass")"
assert_eq "eval_suricata relay PASS" "PASS (0 alerts)" "$res"

# -----------------------------------------------------------------------------
# 5. Zeek Evaluator Parser Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 5] Zeek Evaluator Parser"

# 5.1 raw-obf
mkdir -p "$TMP_TEST_DIR/zeek_obf_pass"
cat > "$TMP_TEST_DIR/zeek_obf_pass/conn.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state
1700000000.0	CH123	10.0.9.1	34567	10.0.9.2	34567	udp	-	0.5	100	100	SF
EOF
res="$(eval_zeek "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/zeek_obf_pass")"
assert_eq "eval_zeek raw-obf PASS" "PASS (0 notices)" "$res"

mkdir -p "$TMP_TEST_DIR/zeek_obf_fail_notice"
cat > "$TMP_TEST_DIR/zeek_obf_fail_notice/conn.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service
1700000000.0	CH123	10.0.9.1	34567	10.0.9.2	34567	udp	-
EOF
cat > "$TMP_TEST_DIR/zeek_obf_fail_notice/notice.log" <<'EOF'
#separator \x09
#fields	ts	note	msg
1700000000.0	Tunnel::Discovered	WireGuard proxy detected
EOF
res="$(eval_zeek "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/zeek_obf_fail_notice")"
assert_match "eval_zeek raw-obf FAIL on notice" "^FAIL.*notice" "$res"

# 5.2 quic
mkdir -p "$TMP_TEST_DIR/zeek_quic_pass"
cat > "$TMP_TEST_DIR/zeek_quic_pass/conn.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service
1700000000.0	CH124	10.0.10.1	34567	10.0.10.2	34567	udp	quic
EOF
res="$(eval_zeek "quic" "dummy.pcap" "$TMP_TEST_DIR/zeek_quic_pass")"
assert_eq "eval_zeek quic PASS" "PASS (0 notices, quic)" "$res"

# 5.3 tls
mkdir -p "$TMP_TEST_DIR/zeek_tls_pass"
cat > "$TMP_TEST_DIR/zeek_tls_pass/conn.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service
1700000000.0	CH125	10.0.11.1	34567	10.0.11.2	34567	tcp	ssl
EOF
cat > "$TMP_TEST_DIR/zeek_tls_pass/ssl.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	server_name
1700000000.0	CH125	10.0.11.1	34567	10.0.11.2	34567	gateway.icloud.com
EOF
res="$(eval_zeek "tls" "dummy.pcap" "$TMP_TEST_DIR/zeek_tls_pass")"
assert_eq "eval_zeek tls PASS" "PASS (0 notices, ssl)" "$res"

mkdir -p "$TMP_TEST_DIR/zeek_tls_fail_sni"
cat > "$TMP_TEST_DIR/zeek_tls_fail_sni/conn.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service
1700000000.0	CH125	10.0.11.1	34567	10.0.11.2	34567	tcp	ssl
EOF
cat > "$TMP_TEST_DIR/zeek_tls_fail_sni/ssl.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	server_name
1700000000.0	CH125	10.0.11.1	34567	10.0.11.2	34567	wrong.target.com
EOF
res="$(eval_zeek "tls" "dummy.pcap" "$TMP_TEST_DIR/zeek_tls_fail_sni")"
assert_match "eval_zeek tls FAIL on SNI mismatch" "^FAIL.*server_name" "$res"

# 5.4 relay
mkdir -p "$TMP_TEST_DIR/zeek_relay_pass"
cat > "$TMP_TEST_DIR/zeek_relay_pass/conn.log" <<'EOF'
#separator \x09
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service
1700000000.0	CH126	10.0.12.1	443	10.0.12.2	54321	tcp	ssl
EOF
res="$(eval_zeek "relay" "dummy.pcap" "$TMP_TEST_DIR/zeek_relay_pass")"
assert_eq "eval_zeek relay PASS" "PASS (0 notices, ssl)" "$res"

# -----------------------------------------------------------------------------
# 5b. Snort 3 Evaluator Parser Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 5b] Snort 3 Evaluator Parser"

mkdir -p "$TMP_TEST_DIR/snort_obf_pass"
cat > "$TMP_TEST_DIR/snort_obf_pass/snort.log" <<'EOF'
--------------------------------------------------
udp
                  packets: 42
EOF
res="$(eval_snort "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/snort_obf_pass")"
assert_eq "eval_snort raw-obf PASS" "PASS (0 alerts)" "$res"

mkdir -p "$TMP_TEST_DIR/snort_obf_fail_vpn"
cat > "$TMP_TEST_DIR/snort_obf_fail_vpn/snort.log" <<'EOF'
udp
EOF
cat > "$TMP_TEST_DIR/snort_obf_fail_vpn/alert_json.txt" <<'EOF'
{"gid":1,"sid":1000001,"msg":"WireGuard VPN handshake detected"}
EOF
res="$(eval_snort "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/snort_obf_fail_vpn")"
assert_match "eval_snort raw-obf FAIL on VPN alert" "^FAIL.*VPN/tunnel" "$res"

mkdir -p "$TMP_TEST_DIR/snort_quic_pass"
cat > "$TMP_TEST_DIR/snort_quic_pass/snort.log" <<'EOF'
udp
                  packets: 20
EOF
res="$(eval_snort "quic" "dummy.pcap" "$TMP_TEST_DIR/snort_quic_pass")"
assert_eq "eval_snort quic PASS" "PASS (0 alerts, clean udp)" "$res"

mkdir -p "$TMP_TEST_DIR/snort_tls_pass"
cat > "$TMP_TEST_DIR/snort_tls_pass/snort.log" <<'EOF'
ssl
                  packets: 12
             client_hello: 1
EOF
res="$(eval_snort "tls" "dummy.pcap" "$TMP_TEST_DIR/snort_tls_pass")"
assert_eq "eval_snort tls PASS" "PASS (0 alerts, ssl)" "$res"

mkdir -p "$TMP_TEST_DIR/snort_tls_fail_no_ssl"
cat > "$TMP_TEST_DIR/snort_tls_fail_no_ssl/snort.log" <<'EOF'
daq
                  packets: 12
tcp
                  packets: 12
                  sessions: 1
EOF
res="$(eval_snort "tls" "dummy.pcap" "$TMP_TEST_DIR/snort_tls_fail_no_ssl")"
assert_match "eval_snort tls FAIL when ssl missing (even with generic packets)" "^FAIL.*ssl" "$res"

mkdir -p "$TMP_TEST_DIR/snort_obf_fail_proto"
cat > "$TMP_TEST_DIR/snort_obf_fail_proto/snort.log" <<'EOF'
ssl
             client_hello: 1
EOF
res="$(eval_snort "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/snort_obf_fail_proto")"
assert_match "eval_snort raw-obf FAIL on unexpected protocol" "^FAIL.*unexpected protocol" "$res"

mkdir -p "$TMP_TEST_DIR/snort_generic_alert"
cat > "$TMP_TEST_DIR/snort_generic_alert/snort.log" <<'EOF'
udp
EOF
cat > "$TMP_TEST_DIR/snort_generic_alert/alert_json.txt" <<'EOF'
{"gid":1,"sid":1000002,"msg":"Suspicious malformed packet"}
EOF
res="$(eval_snort "quic" "dummy.pcap" "$TMP_TEST_DIR/snort_generic_alert")"
assert_match "eval_snort FAIL on generic alert" "^FAIL.*Snort3 alert" "$res"

mkdir -p "$TMP_TEST_DIR/snort_empty"
: > "$TMP_TEST_DIR/snort_empty/snort.log"
res="$(eval_snort "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/snort_empty")"
assert_match "eval_snort FAIL on empty output" "^FAIL.*output not generated" "$res"

mkdir -p "$TMP_TEST_DIR/snort_error"
cat > "$TMP_TEST_DIR/snort_error/snort.log" <<'EOF'
ERROR: /tmp/snort.lua:3: syntax error near 'wizard'
EOF
res="$(eval_snort "raw-obf" "dummy.pcap" "$TMP_TEST_DIR/snort_error")"
assert_match "eval_snort FAIL on ERROR line" "^FAIL.*fatal" "$res"

mkdir -p "$TMP_TEST_DIR/snort_relay_pass"
cat > "$TMP_TEST_DIR/snort_relay_pass/snort.log" <<'EOF'
ssl
             client_hello: 2
EOF
res="$(eval_snort "relay" "dummy.pcap" "$TMP_TEST_DIR/snort_relay_pass")"
assert_eq "eval_snort relay PASS" "PASS (0 alerts, ssl)" "$res"

mkdir -p "$TMP_TEST_DIR/snort_fatal"
cat > "$TMP_TEST_DIR/snort_fatal/snort.log" <<'EOF'
FATAL: OpenAlertFile() => fopen() alert file /tmp/snort3-quic/alert_json.txt: Permission denied
EOF
res="$(eval_snort "quic" "dummy.pcap" "$TMP_TEST_DIR/snort_fatal")"
assert_match "eval_snort FAIL on fatal error" "^FAIL.*fatal" "$res"

# -----------------------------------------------------------------------------
# 6. Verdict Table & Exit Code Tests
# -----------------------------------------------------------------------------
echo "[Test Suite 6] Verdict Table Formatting & Exit Code"

TABLE_DIR="$TMP_TEST_DIR/table_test"
mkdir -p "$TABLE_DIR"

# 6.1 All PASS
all_pass_args=(
    "raw_obf_ndpi=PASS (Unknown)"
    "raw_obf_tshark=PASS (Data/UDP)"
    "raw_obf_suricata=PASS (0 alerts)"
    "raw_obf_zeek=PASS (0 notices)"
    "raw_obf_snort=PASS (0 alerts)"
    "quic_ndpi=PASS (QUIC)"
    "quic_tshark=PASS (quic)"
    "quic_suricata=PASS (0 alerts, quic)"
    "quic_zeek=PASS (0 notices, quic)"
    "quic_snort=PASS (0 alerts, clean udp)"
    "tls_ndpi=PASS (TLS+SNI)"
    "tls_tshark=PASS (tls+SNI)"
    "tls_suricata=PASS (0 alerts, tls)"
    "tls_zeek=PASS (0 notices, ssl)"
    "tls_snort=PASS (0 alerts, ssl)"
    "relay_ndpi=PASS (TLS Front)"
    "relay_tshark=PASS (tls+SNI)"
    "relay_suricata=PASS (0 alerts)"
    "relay_zeek=PASS (0 notices, ssl)"
    "relay_snort=PASS (0 alerts, ssl)"
)

IS_CI="false"
format_verdict_table "$TABLE_DIR" "${all_pass_args[@]}" >/dev/null
rc=$?
assert_eq "format_verdict_table returns 0 on all PASS" "0" "$rc"
grep -q "\`raw/obf\` | PASS (Unknown) | PASS (Data/UDP) | PASS (0 alerts) | PASS (0 notices) | PASS (0 alerts) | \*\*PASS\*\*" "$TABLE_DIR/verdict-summary.md"
assert_eq "Markdown table contains valid raw/obf PASS row" "0" "$?"

# 6.2 One FAIL
one_fail_args=("${all_pass_args[@]}")
one_fail_args[0]="raw_obf_ndpi=FAIL (VPN detected)"
set +e
format_verdict_table "$TABLE_DIR" "${one_fail_args[@]}" >/dev/null
rc=$?
set -e
assert_eq "format_verdict_table returns 1 on cell FAIL" "1" "$rc"
grep -q "\`raw/obf\` | FAIL (VPN detected) | PASS (Data/UDP) | PASS (0 alerts) | PASS (0 notices) | PASS (0 alerts) | \*\*FAIL\*\*" "$TABLE_DIR/verdict-summary.md"
assert_eq "Markdown table contains FAIL row" "0" "$?"

# 6.3 Missing tool / SKIP in CI mode
one_skip_args=("${all_pass_args[@]}")
one_skip_args[3]="raw_obf_zeek=SKIP (zeek missing)"

IS_CI="false"
format_verdict_table "$TABLE_DIR" "${one_skip_args[@]}" >/dev/null
rc=$?
assert_eq "format_verdict_table returns 0 on SKIP outside CI" "0" "$rc"

IS_CI="true"
set +e
format_verdict_table "$TABLE_DIR" "${one_skip_args[@]}" >/dev/null
rc=$?
set -e
assert_eq "format_verdict_table returns 1 on SKIP in CI (honesty guard)" "1" "$rc"

# 7. Output folder (oracle_out_dir_is_link / oracle_publish)
echo "--- Output folder ---"
OD="$TMP_TEST_DIR/outdir"
mkdir -p "$OD/ok" "$OD/elsewhere"
ln -s "$OD/elsewhere" "$OD/link"
pub() { if oracle_publish "$1" "$2" >/dev/null 2>&1; then echo published; else echo refused; fi; }

WK="$TMP_TEST_DIR/work"; OUT="$OD/ok"
mkdir -p "$WK/pcaps" "$OUT/pcaps"
echo new >"$WK/verdict-summary.md"; echo pcap >"$WK/pcaps/quic.pcap"
chmod 0600 "$WK/verdict-summary.md"
assert_eq "link to a directory refused" "refused" "$(pub "$WK" "$OD/link")"
assert_eq "link with a trailing slash refused" "refused" "$(pub "$WK" "$OD/link/")"
assert_eq "nothing written through the link" "0" "$(find "$OD/elsewhere" -mindepth 1 | wc -l)"
echo mine >"$OUT/callers-file"; chmod 0600 "$OUT/callers-file"; chmod 0700 "$OUT/pcaps"
echo victim >"$OD/victim"; chmod 0600 "$OD/victim"
ln -s "$OD/victim" "$OUT/pcaps/quic.pcap"
chmod 0750 "$OUT"
assert_eq "plain folder published" "published" "$(pub "$WK" "$OUT")"
assert_eq "caller's own file keeps its mode" "600" "$(stat -c %a "$OUT/callers-file")"
assert_eq "caller's folder keeps its mode" "750" "$(stat -c %a "$OUT")"
assert_eq "caller's subfolder keeps its mode" "700" "$(stat -c %a "$OUT/pcaps")"
assert_eq "published file readable by others" "644" "$(stat -c %a "$OUT/verdict-summary.md")"
assert_eq "link at a published name replaced, not followed" "pcap|victim" "$(cat "$OUT/pcaps/quic.pcap")|$(cat "$OD/victim")"
assert_eq "new output folder created" "published" "$(pub "$WK" "$OD/new/deeper")"

# The sudo run as in integration.yml: root packs its 0700 work folder, the
# user who ran sudo creates the output folder and unpacks; CI reads the
# results afterwards as that user. Needs passwordless sudo (CI has it);
# ORACLE_SUDO_TEST=1 makes it required.
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
    SW="$(sudo -n mktemp -d)"
    sudo -n sh -c 'mkdir -p "$1/pcaps" && echo v >"$1/verdict-summary.md" && echo p >"$1/pcaps/raw-obf.pcap" && chmod 0600 "$1/verdict-summary.md"' _ "$SW"
    SO="$TMP_TEST_DIR/multi-dpi-artifacts"
    sudo -n bash -c 'source "$1"; oracle_publish "$2" "$3"' _ "$ORACLE_SCRIPT" "$SW" "$SO" >/dev/null
    assert_eq "sudo: output folder belongs to the caller" "$(id -u)" "$(stat -c %u "$SO")"
    assert_eq "sudo: results belong to the caller" "$(id -u) $(id -u)" "$(stat -c %u "$SO/verdict-summary.md") $(stat -c %u "$SO/pcaps/raw-obf.pcap")"
    assert_eq "sudo: caller reads the results" "v p" "$(cat "$SO/verdict-summary.md") $(cat "$SO/pcaps/raw-obf.pcap")"
    ln -s "$OD/elsewhere" "$TMP_TEST_DIR/sudo-link"
    set +e
    sudo -n bash -c 'source "$1"; oracle_publish "$2" "$3"' _ "$ORACLE_SCRIPT" "$SW" "$TMP_TEST_DIR/sudo-link/" >/dev/null 2>&1
    rc=$?
    set -e
    assert_eq "sudo: link to a directory refused" "1" "$rc"
    assert_eq "sudo: nothing written through the link" "0" "$(find "$OD/elsewhere" -mindepth 1 | wc -l)"
    # Logged in as root without sudo (no SUDO_UID): root writes itself, only
    # where the whole path is root's and closed to other users.
    RB="$(sudo -n mktemp -d)"          # root's, 0700, under sticky /tmp
    sudo -n sh -c 'mkdir -m 0777 "$1/open" "$1/open/x" 2>/dev/null; chmod 0777 "$1/open"; mkdir -m 1777 "$1/sticky"; mkdir -m 0755 "$1/sticky/mine"' _ "$RB"
    rootpub() { if sudo -n env -u SUDO_UID -u SUDO_GID -u SUDO_USER bash -c 'source "$1"; oracle_publish "$2" "$3"' _ "$ORACLE_SCRIPT" "$SW" "$1" >/dev/null 2>&1; then echo published; else echo refused; fi; }
    assert_eq "root, no sudo: root's own folder accepted" "published" "$(rootpub "$RB/out")"
    assert_eq "root, no sudo: results stay root's" "0" "$(sudo -n stat -c %u "$RB/out/verdict-summary.md")"
    assert_eq "root, no sudo: folder under a sticky root folder accepted" "published" "$(rootpub "$RB/sticky/mine/out")"
    assert_eq "root, no sudo: folder another user owns refused" "refused" "$(rootpub "$TMP_TEST_DIR/rootout")"
    assert_eq "root, no sudo: folder under a world-writable parent refused" "refused" "$(rootpub "$RB/open/x/out")"
    assert_eq "root, no sudo: nothing created under the refused paths" "absent absent" \
        "$([ -e "$TMP_TEST_DIR/rootout" ] && echo present || echo absent) $(sudo -n test -e "$RB/open/x/out" && echo present || echo absent)"
    # Races: the path is resolved once and checked again after mkdir. The
    # first call of oracle_root_dir_safe (the check) is wrapped to change the
    # path right after it passes.
    sudo -n sh -c 'mkdir -m 0700 "$1/safe" "$1/evil" && ln -s safe "$1/plink" && mkdir -m 1777 "$1/st2"' _ "$RB"
    racepub() { # <out> <action after the check: repoint|plant>
        if sudo -n env -u SUDO_UID -u SUDO_GID -u SUDO_USER bash -c '
            source "$1"; eval "orig_$(declare -f oracle_root_dir_safe)"
            raced=0 rb="$4" act="$5" uid="$6"
            oracle_root_dir_safe() {
                orig_oracle_root_dir_safe "$@" || return 1
                if [ "$raced" = 0 ]; then
                    raced=1
                    case "$act" in
                        repoint) ln -sfn evil "$rb/plink" ;;
                        plant) mkdir "$rb/st2/out" && chown "$uid:$uid" "$rb/st2/out" ;;
                    esac
                fi
            }
            oracle_publish "$2" "$3"' _ "$ORACLE_SCRIPT" "$SW" "$1" "$RB" "$2" "$(id -u)" >/dev/null 2>&1; then echo published; else echo refused; fi
    }
    assert_eq "root, no sudo: link repointed after the check -> results go to the checked folder" "published" "$(racepub "$RB/plink/out" repoint)"
    assert_eq "root, no sudo: link repointed: written to the resolved folder, not the new target" "present absent" \
        "$(sudo -n test -e "$RB/safe/out/verdict-summary.md" && echo present || echo absent) $(sudo -n test -e "$RB/evil/out" && echo present || echo absent)"
    assert_eq "root, no sudo: folder created by another user before mkdir refused" "refused" "$(racepub "$RB/st2/out" plant)"
    assert_eq "root, no sudo: the planted folder belongs to the other user" "$(id -u)" "$(sudo -n stat -c %u "$RB/st2/out")"
    assert_eq "root, no sudo: nothing written into the other user's folder" "0" "$(sudo -n find "$RB/st2/out" -mindepth 1 | wc -l)"
    sudo -n rm -rf -- "$SW" "$RB"
elif [ "${ORACLE_SUDO_TEST:-0}" = 1 ]; then
    echo "  [FAIL] ORACLE_SUDO_TEST=1, but passwordless sudo is not available"; exit 1
else
    echo "  [SKIP] sudo publish: no passwordless sudo here (ORACLE_SUDO_TEST=1 makes this a failure)"
fi

echo ""
echo "=== All $PASSED_TESTS/$TOTAL_TESTS Multi-Engine DPI Oracle parser unit tests passed! ==="
