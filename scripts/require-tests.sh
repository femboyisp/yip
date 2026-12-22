#!/usr/bin/env bash
# Run a `cargo test` / `cargo miri test` command and fail if it ran no tests.
#
# A test-name filter that matches nothing (a renamed test or module) makes
# libtest print "running 0 tests" and exit 0, so a CI step would pass while
# checking nothing. This wrapper fails such a step.
#
# usage: scripts/require-tests.sh [--each] [--min N] -- <command...>
#   (default)  the command must run at least one test in total. Use this for
#              whole-package commands, where doctests and test-less targets
#              legitimately print "running 0 tests".
#   --each     every test binary the command runs must run at least one test.
#              Use this for commands narrowed with --lib/--test and filters.
#   --min N    the command must run at least N tests in total (e.g. one per
#              exact name filter, so a single vanished filter is caught).
set -uo pipefail

each=0
min=1
while [ $# -gt 0 ]; do
    case "$1" in
        --each) each=1; shift ;;
        --min) min="$2"; shift 2 ;;
        --) shift; break ;;
        *) echo "require-tests: unknown option $1" >&2; exit 2 ;;
    esac
done
if [ $# -eq 0 ]; then
    echo "usage: $0 [--each] [--min N] -- <command...>" >&2
    exit 2
fi

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ]; then
    exit "$rc"
fi

# libtest prints "running N test" / "running N tests" once per test binary.
counts="$(sed -nE 's/^running ([0-9]+) tests?$/\1/p' "$log")"
total=0
binaries=0
for n in $counts; do
    total=$((total + n))
    binaries=$((binaries + 1))
done

if [ "$binaries" -eq 0 ]; then
    echo "require-tests: no test binary ran (no \"running N tests\" line)" >&2
    exit 1
fi
if [ "$each" -eq 1 ] && grep -qxE 'running 0 tests' "$log"; then
    echo "require-tests: a test binary ran 0 tests (a filter matches nothing?)" >&2
    exit 1
fi
if [ "$total" -lt "$min" ]; then
    echo "require-tests: ran $total tests, expected at least $min" >&2
    exit 1
fi
echo "require-tests: ran $total tests in $binaries test binaries"
