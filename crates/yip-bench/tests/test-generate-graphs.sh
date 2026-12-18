#!/usr/bin/env bash
# Run the generate-graphs.py unit tests and check the committed charts match
# the committed measurements.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"
python3 crates/yip-bench/tests/test_graphs.py
python3 crates/yip-bench/generate-graphs.py --check
