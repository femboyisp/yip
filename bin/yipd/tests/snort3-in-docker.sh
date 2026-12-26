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

# First pass: mount any `-l <dir>` log directory read-write before mounting
# other paths read-only (since `-c <dir>/snort.lua` often shares `<dir>`).
prev=""
for arg in "$@"; do
    if [ "$prev" = "-l" ]; then
        case "$arg" in
            /*)
                dir="${arg%/}"
                [ -z "$dir" ] && dir="/"
                if [ -d "$dir" ]; then
                    case " $mounts " in
                        *" -v $dir:"*) ;;
                        *) mounts="$mounts -v $dir:$dir" ;;
                    esac
                fi
                ;;
        esac
    fi
    prev="$arg"
done

# Second pass: mount parent directories of other absolute paths read-only.
for arg in "$@"; do
    case "$arg" in
        /*)
            clean="${arg%/}"
            [ -z "$clean" ] && clean="/"
            if [ -d "$clean" ]; then
                dir="$clean"
            else
                dir=$(dirname -- "$clean")
            fi
            case " $mounts " in
                *" -v $dir:"*) ;; # already mounted (docker rejects duplicates)
                *) [ -d "$dir" ] && mounts="$mounts -v $dir:$dir:ro" ;;
            esac
            ;;
    esac
done

# Under root (sudo), run the container as 0:0 so Snort 3 can both access
# root-owned 0700 work dirs and traverse the image's /home/snorty install tree.
# For non-root callers (e.g. `snort -V`), keep the image's default user.
user_flag=""
if [ "$(id -u)" -eq 0 ]; then
    user_flag="-u 0:0"
fi

# Override the image's interactive shell entrypoint and resolve `snort` on PATH
# (or common install prefixes inside ciscotalos/snort3).
# shellcheck disable=SC2086 # $mounts and $user_flag are word-split on purpose.
exec docker run --rm --network none $user_flag --entrypoint /bin/sh $mounts -w "$PWD" "$IMAGE" -c '
    for p in /usr/local/bin/snort /usr/bin/snort /home/snorty/snort3/bin/snort; do
        if [ -x "$p" ]; then
            exec "$p" "$@"
        fi
    done
    exec snort "$@"
' -- "$@"
