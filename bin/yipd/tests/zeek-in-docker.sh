#!/bin/sh
# Run Zeek from its official image, as if it were installed on the host.
#
# CI used to install Zeek from the openSUSE OBS apt repository. That repo's
# signing key expired on 2026-12-02, which made `apt-get update` fail and took
# the required dpi-undetectability check down with it. The upstream image is
# pinned by digest, so it cannot change underneath the gate.
#
# The working directory and the directory of every absolute-path argument
# (the pcap, for `zeek -r /abs/file.pcap`) are mounted at the same path, so
# Zeek reads its input and writes its logs exactly where the caller expects.
set -eu

IMAGE="${ZEEK_IMAGE:-zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0}"

mounts="-v $PWD:$PWD"
for arg in "$@"; do
    case "$arg" in
        /*)
            dir=$(dirname -- "$arg")
            case " $mounts " in
                *" -v $dir:"*) ;; # already mounted (docker rejects duplicates)
                *) [ -d "$dir" ] && mounts="$mounts -v $dir:$dir:ro" ;;
            esac
            ;;
    esac
done

# shellcheck disable=SC2086 # $mounts is a list of flags, split on purpose.
exec docker run --rm --network none $mounts -w "$PWD" "$IMAGE" zeek "$@"
