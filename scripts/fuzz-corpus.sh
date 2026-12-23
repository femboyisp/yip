#!/usr/bin/env bash
# Keeps a crashing input out of the nightly fuzz corpus cache.
#
#   scripts/fuzz-corpus.sh snapshot  <corpus-root> <snapshot-root>
#   scripts/fuzz-corpus.sh keep-good <corpus-root> <snapshot-root> <started-file> <passed-file> <bin-dir>
#
# Caches saved by runs on the default branch can be restored by any pull
# request's run, a fork's included (and a PR can change the workflow to print
# them). So the cache is public in effect, and nothing private may be cached:
# a target whose fuzz or cmin run failed may have a crasher in its corpus.
# This keeps out inputs seen to crash; one that crashes only sometimes could
# still pass the replay.
#
# `snapshot` copies the restored corpus (the last good one) aside before
# fuzzing. `keep-good` runs before the save: every target that was started
# (listed in <started-file>) but was not listed in <passed-file> (which the
# workflow does only after both fuzzing and minimization finished cleanly)
# loses its new corpus. A target cut off mid-run
# counts as failed. Its last good corpus is not trusted either: a code change
# can make an old input crash. Each snapshot input is replayed on its own
# against the current build (<bin-dir>/<target>), output discarded, crash
# files written to a private directory and deleted, under a time limit; only
# inputs that exit 0 are kept. No binary, or replay past the time budget
# (FUZZ_REPLAY_BUDGET seconds per target, default 300): nothing is kept.
set -euo pipefail

cmd=${1:-}
case $cmd in
snapshot)
    [ $# -eq 3 ] || { echo "usage: $0 snapshot <corpus-root> <snapshot-root>" >&2; exit 2; }
    corpus=$2 snap=$3
    rm -r -f -- "$snap"
    mkdir -p "$corpus" "$(dirname "$snap")"
    cp -a -- "$corpus" "$snap"
    ;;
keep-good)
    [ $# -eq 6 ] || { echo "usage: $0 keep-good <corpus-root> <snapshot-root> <started> <passed> <bin-dir>" >&2; exit 2; }
    corpus=$2 snap=$3 started=$4 passed=$5 bindir=$6
    budget=${FUZZ_REPLAY_BUDGET:-300}
    [ -f "$started" ] || exit 0
    touch "$passed"
    priv=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fuzz-replay.XXXXXX")
    trap 'rm -r -f -- "$priv"' EXIT
    while IFS= read -r target; do
        [ -n "$target" ] || continue
        # Target names come from the workflow's own list; refuse anything else.
        case $target in */* | .* | *[!A-Za-z0-9_-]*) echo "bad target name" >&2; exit 1 ;; esac
        grep -qxF -- "$target" "$passed" && continue
        rm -r -f -- "${corpus:?}/$target"
        bin="$bindir/$target"
        if [ ! -d "$snap/$target" ]; then
            echo "::notice::caching no corpus for $target (its run failed and it had none)"
            continue
        fi
        if [ ! -x "$bin" ]; then
            echo "::notice::caching no corpus for $target (its run failed and there is no build to check the last one)"
            continue
        fi
        mkdir -p "$corpus/$target"
        start=$SECONDS kept=0 dropped=0 over=0
        for input in "$snap/$target"/*; do
            [ -f "$input" ] || continue
            if [ $((SECONDS - start)) -ge "$budget" ]; then over=1; break; fi
            mkdir -p "$priv/art"
            # One input per process; libFuzzer runs a file argument once.
            if timeout 30 "$bin" -runs=1 -timeout=10 -rss_limit_mb=2048 \
                -artifact_prefix="$priv/art/" "$input" </dev/null >/dev/null 2>&1; then
                cp -a -- "$input" "$corpus/$target/"
                kept=$((kept + 1))
            else
                dropped=$((dropped + 1))
            fi
            rm -r -f -- "$priv/art"
        done
        if [ "$over" -eq 1 ]; then
            rm -r -f -- "${corpus:?}/$target"
            echo "::notice::caching no corpus for $target (its run failed and replaying the last one took over ${budget}s)"
        else
            echo "::notice::not caching the new corpus of $target (its run failed); kept $kept of the last good inputs that still pass, dropped $dropped"
        fi
    done < <(sort -u "$started")
    ;;
*)
    echo "usage: $0 snapshot|keep-good ..." >&2
    exit 2
    ;;
esac
