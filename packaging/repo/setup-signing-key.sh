#!/usr/bin/env bash
# setup-signing-key.sh --ephemeral|--import <passphrase-file>
#
# Puts a packaging signing key in the default GnuPG home and prints its
# fingerprint, for build-repos.sh (REPO_GPG_KEY). <passphrase-file> is
# written (mode 0600) with the key's passphrase, empty for none, for
# REPO_GPG_PASSPHRASE_FILE.
#
#   --ephemeral  generate a throwaway key with no passphrase. For pull
#                requests and every other run that is not a release: the
#                signing and verification paths are exercised, and nothing
#                signed with it is published.
#   --import     import the release key from PACKAGING_GPG_PRIVATE_KEY (an
#                ASCII-armored secret key) with the passphrase in
#                PACKAGING_GPG_PASSPHRASE. Only the release workflow's
#                sign-repos job, on a v* tag, in the packaging-release
#                environment, does this.
#
# Key material and the passphrase go to gpg on stdin or in the file, never on
# a command line, and are never printed.
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 --ephemeral|--import <passphrase-file>" >&2
    exit 2
fi
mode=$1
pass=$2
gpg_unlock=(--batch --pinentry-mode loopback --passphrase-file "$pass")

case "$mode" in
--ephemeral)
    (umask 077 && : >"$pass")
    # 30 days: longer than the 14 days the test repositories are kept, so a
    # re-run against them still verifies.
    gpg --batch --pinentry-mode loopback --passphrase-file "$pass" --quick-gen-key \
        "yip packaging TEST key (not for publishing)" rsa3072 sign 30d 2>/dev/null
    fpr=$(gpg --batch --with-colons --list-secret-keys |
        awk -F: '$1 == "fpr" { print $10; exit }')
    ;;
--import)
    if [ -z "${PACKAGING_GPG_PRIVATE_KEY:-}" ]; then
        echo "PACKAGING_GPG_PRIVATE_KEY is not set" >&2
        exit 1
    fi
    (umask 077 && printf '%s' "${PACKAGING_GPG_PASSPHRASE:-}" >"$pass")
    # gpg's messages name the key (id, user id), not its material: show them
    # if the import fails, only gpg's own lines, cut short, and none with a
    # long base64 run (an echoed armor line) in it.
    err=$(mktemp)
    if ! printf '%s\n' "$PACKAGING_GPG_PRIVATE_KEY" |
        gpg "${gpg_unlock[@]}" --import >/dev/null 2>"$err"; then
        echo "importing PACKAGING_GPG_PRIVATE_KEY failed:" >&2
        grep '^gpg: ' "$err" | cut -c1-200 | grep -Ev '[A-Za-z0-9+/=]{40,}' >&2 || true
        rm -f "$err"
        exit 1
    fi
    rm -f "$err"
    fpr=$(printf '%s\n' "$PACKAGING_GPG_PRIVATE_KEY" |
        gpg --batch --with-colons --import-options show-only --import 2>/dev/null |
        awk -F: '$1 == "fpr" { print $10; exit }')
    ;;
*)
    echo "usage: $0 --ephemeral|--import <passphrase-file>" >&2
    exit 2
    ;;
esac

if [ -z "$fpr" ]; then
    echo "could not import or create the signing key" >&2
    exit 1
fi
# The passphrase must unlock the key: sign something now, not at publish time.
echo test | gpg "${gpg_unlock[@]}" --yes --local-user "$fpr" --clearsign >/dev/null
echo "$fpr"
