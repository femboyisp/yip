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

# Every directory with a request.json is a unit: a new unit cannot be left out
# of the run by forgetting to list it here.
shopt -s nullglob
UNITS=()
for req in "$SCRIPT_DIR"/*/request.json; do
    UNITS+=("$(basename "$(dirname "$req")")")
done
shopt -u nullglob
if [ "${#UNITS[@]}" -eq 0 ]; then
    echo "error: no proof units (*/request.json) under $SCRIPT_DIR" >&2
    exit 1
fi

# The elaboration sandbox the receipts must report. CI (GitHub's ubuntu-24.04
# runners) gets linux_landlock_seccomp; override for a machine whose kernel
# gives cargo-anneal a different one.
EXPECTED_SANDBOX="${ANNEAL_EXPECTED_SANDBOX:-linux_landlock_seccomp}"

for unit in "${UNITS[@]}"; do
    req="$SCRIPT_DIR/$unit/request.json"
    receipt="$TMP_DIR/$unit-receipt.json"
    echo "[anneal] verifying $unit ($req)"
    "$ANNEAL_BIN" verify \
        --request "$req" \
        --receipt-out "$receipt"
    python3 - "$unit" "$receipt" "$EXPECTED_SANDBOX" <<'PY'
import json, sys
unit, path, expected_sandbox = sys.argv[1], sys.argv[2], sys.argv[3]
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
if sandbox != expected_sandbox:
    sys.exit(f"FAIL: {unit} elaboration_sandbox={sandbox!r}, expected {expected_sandbox!r}")
PY
done

echo "[anneal] all ${#UNITS[@]} units verified untainted."
