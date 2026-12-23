#!/usr/bin/env bash
# Keeps a crashing input out of the nightly fuzz corpus cache.
#
#   scripts/fuzz-corpus.sh snapshot  <corpus-root> <snapshot-root>
#   scripts/fuzz-corpus.sh keep-good <corpus-root> <snapshot-root> <started-file> <passed-file>
#
# Caches saved by runs on the default branch can be restored by any pull
# request's run, a fork's included (and a PR can change the workflow to print
# them). So the cache is public in effect, and nothing private may be cached:
# a target whose fuzz or cmin run failed may have a crasher in its corpus.
#
# `snapshot` copies the restored corpus (the last good one) aside before
# fuzzing. `keep-good` runs before the save: every target that was started
# (listed in <started-file>) but did not pass both fuzzing and minimization
# (listed in <passed-file>) gets its snapshot back, so the cache keeps the last
# good corpus for it. A target cut off mid-run counts as failed.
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
    [ $# -eq 5 ] || { echo "usage: $0 keep-good <corpus-root> <snapshot-root> <started> <passed>" >&2; exit 2; }
    corpus=$2 snap=$3 started=$4 passed=$5
    [ -f "$started" ] || exit 0
    touch "$passed"
    while IFS= read -r target; do
        [ -n "$target" ] || continue
        # Target names come from the workflow's own list; refuse anything else.
        case $target in */* | .* | *[!A-Za-z0-9_-]*) echo "bad target name" >&2; exit 1 ;; esac
        grep -qxF -- "$target" "$passed" && continue
        rm -r -f -- "${corpus:?}/$target"
        if [ -d "$snap/$target" ]; then
            cp -a -- "$snap/$target" "$corpus/$target"
        fi
        echo "::notice::not caching the new corpus of $target (its run failed); the last good one stays"
    done < <(sort -u "$started")
    ;;
*)
    echo "usage: $0 snapshot|keep-good ..." >&2
    exit 2
    ;;
esac
