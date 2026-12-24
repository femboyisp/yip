#!/bin/sh
# pkg-version.sh <format> <version>
#
# Prints the package version for a release version (the tag without its v).
# A release such as 0.3.0 is the same everywhere. A pre-release such as
# 0.3.0-rc1 (a rehearsal tag, v0.3.0-rc1) is spelled so that it sorts before
# 0.3.0 and the release upgrades it:
#
#   arch, void    0.3.0rc1    pacman and xbps take no hyphen; both sort
#                             "rc" before the release
#   openwrt-ipk   0.3.0~rc1   opkg sorts ~ first, as dpkg does
#   openwrt-apk   0.3.0_rc1   apk's pre-release suffix
#
# The .deb, .rpm and Alpine .apk from nFPM need none of this: nFPM writes
# 0.3.0~rc1 and 0.3.0_rc1 itself. File names, directories and download URLs
# keep the release version as tagged.
set -eu

if [ $# -ne 2 ]; then
    echo "usage: $0 <arch|void|openwrt-ipk|openwrt-apk> <version>" >&2
    exit 2
fi
format=$1
version=${2#v}

case "$version" in
*-*)
    base=${version%%-*}
    pre=${version#*-}
    ;;
*)
    base=$version
    pre=
    ;;
esac
# A pre-release part of letters and digits only (rc1, beta2): anything else
# has no safe spelling in every format.
case "$pre" in
*[!A-Za-z0-9]*)
    echo "unsupported pre-release in $version: use letters and digits, e.g. -rc1" >&2
    exit 1
    ;;
esac

if [ -z "$pre" ]; then
    echo "$base"
    exit 0
fi
case "$format" in
arch | void) echo "${base}${pre}" ;;
openwrt-ipk) echo "${base}~${pre}" ;;
openwrt-apk) echo "${base}_${pre}" ;;
*)
    echo "unknown format: $format" >&2
    exit 2
    ;;
esac
