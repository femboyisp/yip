#!/usr/bin/env bash
# Fuzz one target, as the Fuzzing workflow does.
#
#   scripts/fuzz-target.sh <target> <max_total_time> <corpus-dir>...
#
# With FUZZ_REDACT=1 (nightly and manual runs) nothing that could carry the
# crashing input reaches the log or the workspace. The log of a public
# repository is public, and so are its artifacts to anyone signed in. An
# unfixed parser or memory bug must not be published with a ready input:
#   - libFuzzer's output (the input as text, hex and Base64, panic messages,
#     the crash file's name) goes to a private temporary file, and only its
#     INITED/DONE progress lines are printed;
#   - crash, timeout and OOM files go to a private directory, never to
#     fuzz/artifacts/ (anything there for this target is removed too);
#   - both are deleted on exit.
# On a failure it prints the target, the seed and the commit, so a
# maintainer can fuzz the same target locally with the same seed.
#
# Without FUZZ_REDACT (pull requests, whose code is public anyway) it runs
# libFuzzer as before, with output in the log and crashes in fuzz/artifacts/.
set -uo pipefail

target=${1:?usage: fuzz-target.sh <target> <max_total_time> <corpus-dir>...}
max_total_time=${2:?usage: fuzz-target.sh <target> <max_total_time> <corpus-dir>...}
shift 2

if [ "${FUZZ_REDACT:-}" != 1 ]; then
    exec cargo +nightly fuzz run "$target" "$@" -- \
        -max_total_time="$max_total_time" -timeout=10
fi

priv=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fuzz-private.XXXXXX") || exit 1
chmod 0700 "$priv"
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
    rm -r -f -- "$priv" "fuzz/artifacts/$target"
}
trap cleanup EXIT

# libFuzzer treats seed 0 as "pick one"; a fixed, printed seed lets the run
# be repeated.
seed=${FUZZ_SEED:-$(od -An -N4 -tu4 /dev/urandom | tr -dc 0-9)}
[ "${seed:-0}" -ne 0 ] 2>/dev/null || seed=1

rc=0
# The later -artifact_prefix overrides the one cargo-fuzz passes first.
cargo +nightly fuzz run "$target" "$@" -- \
    -max_total_time="$max_total_time" -timeout=10 -seed="$seed" \
    -artifact_prefix="$priv/" >"$priv/log" 2>&1 || rc=$?

# Progress only: "#N INITED/DONE cov: .. ft: .. corp: .. exec/s: .. rss: ..".
# Anything outside printable ASCII becomes "?".
grep -aE '^#[0-9]+[[:space:]]+(INITED|DONE)[[:space:]]' "$priv/log" |
    LC_ALL=C tr -c '\n -~' '?' || true

if [ "$rc" -ne 0 ]; then
    echo "fuzz target $target failed (exit $rc). Its output and any crash input are withheld from this public log."
    echo "Reproduce locally at commit ${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo '?')}:"
    echo "  cargo +nightly fuzz run $target fuzz/corpus/$target -- -seed=$seed -timeout=10"
    echo "(CI also started from the cached nightly corpus, so the same seed may take a different path; keep it running until it crashes.)"
fi
exit "$rc"
