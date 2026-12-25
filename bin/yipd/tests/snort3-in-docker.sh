#!/bin/sh
# Run Snort 3 from its official Cisco Talos image, as if it were installed on
# the host.
#
# Pinned by digest so upstream image updates cannot silently change DPI
# verdicts underneath the CI gate (exact mirror of zeek-in-docker.sh).
#
# The working directory and the directory of every absolute-path argument
# (pcaps, Lua config, and `-l <logdir>`) are mounted at the same path so
# Snort 3 reads its inputs and writes its alert_json / logs where the caller
# expects.
set -eu

IMAGE="${SNORT3_IMAGE:-ciscotalos/snort3:latest@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f}"

mounts="-v $PWD:$PWD"
prev=""
for arg in "$@"; do
    case "$arg" in
        /*)
            if [ -d "$arg" ]; then
                dir="$arg"
            else
                dir=$(dirname -- "$arg")
            fi
            case " $mounts " in
                *" -v $dir:"*) ;; # already mounted (docker rejects duplicates)
                *)
                    if [ -d "$dir" ]; then
                        if [ "$prev" = "-l" ] || [ -d "$arg" ]; then
                            mounts="$mounts -v $dir:$dir"
                        else
                            mounts="$mounts -v $dir:$dir:ro"
                        fi
                    fi
                    ;;
            esac
            ;;
    esac
    prev="$arg"
done

# shellcheck disable=SC2086 # $mounts is a list of flags, split on purpose.
exec docker run --rm --network none $mounts -w "$PWD" "$IMAGE" snort "$@"
