#!/usr/bin/env bash
# Fuzz or minimize one target, as the Fuzzing workflow does.
#
#   scripts/fuzz-target.sh <target> <max_total_time> <corpus-dir>...
#   scripts/fuzz-target.sh cmin <target> <corpus-dir>
#
# Redacted mode (FUZZ_REDACT=1, and always inside GitHub Actions unless the
# event is a pull request, so a missing variable fails safe) keeps anything
# that could carry a crashing input out of the log and the workspace. A
# public repository's log is public, and so are its artifacts to anyone
# signed in; an unfixed parser or memory bug must not be published with a
# ready input:
#   - libFuzzer's output (the input as text, hex and Base64, panic messages,
#     the crash file's name) goes to a private temporary file. Only whole
#     progress lines ("#N INITED|DONE cov: .. rss: NMb", digits in every
#     field) are printed, and on failure a fixed category (crash, timeout,
#     OOM, leak, never started) read from the private log, never a raw line;
#   - crash, timeout and OOM files go to a private directory, never to
#     fuzz/artifacts/ (anything there for this target is removed too);
#   - both are deleted on exit.
# A fuzzing failure prints the target, seed, commit and toolchain, so a
# maintainer can fuzz the same target locally with the same seed.
#
# cmin: cargo-fuzz 0.13.2 reports success even when the merge failed, and
# libFuzzer's outer merge retries past a crashing input and can still exit 0.
# So a failure here is also "Failed to minimize corpus" in the log, a second
# "MERGE-OUTER: attempt", or any crash file, and it exits 1.
#
# Without redaction (pull requests, whose code is public anyway) libFuzzer
# runs as before, with its output in the log and crashes in fuzz/artifacts/.
set -uo pipefail

usage() {
    echo "usage: fuzz-target.sh <target> <max_total_time> <corpus-dir>... | cmin <target> <corpus-dir>" >&2
    exit 2
}

mode=run
if [ "${1:-}" = cmin ]; then
    mode=cmin
    shift
    [ $# -eq 2 ] || usage
    target=$1 corpus=$2
else
    [ $# -ge 3 ] || usage
    target=$1 max_total_time=$2
    shift 2
fi

redact=0
if [ "${FUZZ_REDACT:-}" = 1 ]; then
    redact=1
elif [ -n "${GITHUB_ACTIONS:-}" ] && [ "${GITHUB_EVENT_NAME:-}" != pull_request ]; then
    redact=1
fi

if [ "$redact" -eq 0 ]; then
    if [ "$mode" = cmin ]; then
        exec cargo +nightly fuzz cmin "$target" "$corpus" -- -timeout=10 -rss_limit_mb=2048
    fi
    exec cargo +nightly fuzz run "$target" "$@" -- \
        -max_total_time="$max_total_time" -timeout=10 -rss_limit_mb=2048
fi

priv=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fuzz-private.XXXXXX") || exit 1
chmod 0700 "$priv"
mkdir "$priv/art"
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
    rm -r -f -- "$priv" "fuzz/artifacts/$target"
}
trap cleanup EXIT

# What went wrong, from the private log; never a line of it.
category() {
    local log=$1
    if grep -aqE 'ERROR: libFuzzer: timeout|ALARM: working on the last Unit' "$log"; then
        echo timeout
    elif grep -aqE 'out-of-memory|ERROR: libFuzzer: (malloc limit|out of memory)' "$log"; then
        echo OOM
    elif grep -aqE 'ERROR: LeakSanitizer' "$log"; then
        echo leak
    elif grep -aqE 'deadly signal|panicked at|ERROR: AddressSanitizer|ERROR: libFuzzer|==[0-9]+==ERROR' "$log"; then
        echo crash
    elif [ "$mode" = cmin ] && grep -aqF 'MERGE-OUTER:' "$log"; then
        echo "unknown failure"
    elif ! grep -aqE '^#[0-9]+[[:space:]]+INITED' "$log"; then
        echo "never started"
    else
        echo "unknown failure"
    fi
}

# Progress lines only, matched whole: every field a number, ending in the
# rss figure, so no text from a panic message can ride along.
progress() {
    grep -aE '^#[0-9]+[[:space:]]+(INITED|DONE)( +[a-z/_]+: [0-9]+(/[0-9]+[KMG]?b)?)* +rss: [0-9]+Mb$' "$1" |
        LC_ALL=C tr -c '\n\t -~' '?' || true
}

crash_files() {
    find "$priv/art" "fuzz/artifacts/$target" -type f 2>/dev/null | grep -c . || true
}

if [ "$mode" = cmin ]; then
    rc=0
    cargo +nightly fuzz cmin "$target" "$corpus" -- -timeout=10 -rss_limit_mb=2048 \
        -artifact_prefix="$priv/art/" >"$priv/log" 2>&1 || rc=$?
    why=
    if [ "$rc" -ne 0 ]; then
        why="exit $rc"
    elif grep -aqF 'Failed to minimize corpus' "$priv/log"; then
        why="merge failed"
    elif [ "$(grep -acF 'MERGE-OUTER: attempt' "$priv/log")" -ge 2 ]; then
        why="merge retried"
    elif [ "$(crash_files)" -ne 0 ]; then
        why="crash file written"
    fi
    if [ -n "$why" ]; then
        echo "::error::corpus minimization of $target failed ($why, $(category "$priv/log")); its new corpus is not cached. Output withheld from this public log."
        exit 1
    fi
    exit 0
fi

# libFuzzer treats seed 0 as "pick one"; a fixed, printed seed lets the run
# be repeated.
seed=${FUZZ_SEED:-$(od -An -N4 -tu4 /dev/urandom | tr -dc 0-9)}
[ "${seed:-0}" -ne 0 ] 2>/dev/null || seed=1

rc=0
# The later -artifact_prefix overrides the one cargo-fuzz passes first.
cargo +nightly fuzz run "$target" "$@" -- \
    -max_total_time="$max_total_time" -timeout=10 -rss_limit_mb=2048 -seed="$seed" \
    -artifact_prefix="$priv/art/" >"$priv/log" 2>&1 || rc=$?

progress "$priv/log"

if [ "$rc" -ne 0 ]; then
    echo "fuzz target $target failed: $(category "$priv/log") (exit $rc). Its output and any crash input are withheld from this public log."
    echo "Reproduce locally at commit ${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo '?')} with $(rustc +nightly --version 2>/dev/null || echo 'rustc nightly (version unknown)'):"
    echo "  cargo +nightly fuzz run $target fuzz/corpus/$target -- -seed=$seed -timeout=10 -rss_limit_mb=2048"
    echo "(CI also started from the cached nightly corpus, so the same seed may take a different path; keep it running until it crashes.)"
fi
exit "$rc"
