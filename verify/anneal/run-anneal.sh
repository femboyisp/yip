#!/usr/bin/env bash
# Verify every Anneal proof unit under verify/anneal/ and assert that every
# Receipt v3 reports `status == "selected_unit_verified"` with zero taint.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANNEAL_BIN="${CARGO_ANNEAL:-cargo-anneal}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/yip-anneal-run.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

if ! command -v "$ANNEAL_BIN" >/dev/null 2>&1; then
    echo "error: $ANNEAL_BIN not found in PATH" >&2
    exit 1
fi

UNITS=(
    "gf256-add"
    "pmtu-max-mss"
)

for unit in "${UNITS[@]}"; do
    req="$SCRIPT_DIR/$unit/request.json"
    receipt="$TMP_DIR/$unit-receipt.json"
    echo "[anneal] verifying $unit ($req)"
    "$ANNEAL_BIN" verify \
        --request "$req" \
        --receipt-out "$receipt"
    python3 - "$unit" "$receipt" <<'PY'
import json, sys
unit, path = sys.argv[1], sys.argv[2]
with open(path) as f:
    r = json.load(f)
status = r.get("status")
taint = r.get("taint_reasons")
sandbox = r.get("elaboration_sandbox")
print(f"[anneal] {unit}: status={status} sandbox={sandbox} taint={taint}")
if status != "selected_unit_verified":
    sys.exit(f"FAIL: {unit} status={status!r}, expected 'selected_unit_verified'")
if taint != []:
    sys.exit(f"FAIL: {unit} expected taint_reasons == [], got {taint!r}")
PY
done

echo "[anneal] all ${#UNITS[@]} units verified untainted."
