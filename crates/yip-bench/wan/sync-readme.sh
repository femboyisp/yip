#!/usr/bin/env bash
# Splice the WAN comparison snippet into README.md between the
# <!-- BENCHMARK-TABLE-START --> and <!-- BENCHMARK-TABLE-END --> markers.
# Pure local text processing; does nothing if either file or a marker is
# missing.
#
# usage: sync-readme.sh [snippet] [readme]
#   snippet  default: results/readme-snippet.md next to this script
#   readme   default: README.md at the repository root
#
# collect.sh runs it after reducing a benchmark run. The wan-benchmark
# workflow's results-pr job runs it on main's own checkout with the snippet
# from the benchmark artifact, so README.md never travels in the artifact.
set -euo pipefail

SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SUITE_DIR/../../.." && pwd)"
SNIPPET="${1:-$SUITE_DIR/results/readme-snippet.md}"
README="${2:-$REPO_ROOT/README.md}"

if [[ ! -f "$README" || ! -f "$SNIPPET" ]]; then
    echo "sync-readme: $README or $SNIPPET missing; README not updated" >&2
    exit 0
fi

python3 - "$README" "$SNIPPET" <<'PY'
import sys

readme_path, snippet_path = sys.argv[1], sys.argv[2]
with open(readme_path, encoding="utf-8") as f:
    readme = f.read()
with open(snippet_path, encoding="utf-8") as f:
    snippet = f.read().strip()

start_marker = "<!-- BENCHMARK-TABLE-START -->"
end_marker = "<!-- BENCHMARK-TABLE-END -->"
start_idx = readme.find(start_marker)
end_idx = readme.find(end_marker)
if start_idx == -1 or end_idx == -1 or start_idx > end_idx:
    print(f"sync-readme: no benchmark markers in {readme_path}; README not updated", file=sys.stderr)
    sys.exit(0)

new_readme = (
    readme[: start_idx + len(start_marker)]
    + "\n\n"
    + snippet
    + "\n\n"
    + readme[end_idx:]
)
if new_readme != readme:
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(new_readme)
    print(f"sync-readme: updated {readme_path}")
PY
