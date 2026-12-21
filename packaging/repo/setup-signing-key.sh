#!/usr/bin/env bash
# setup-signing-key.sh <passphrase-file>
#
# Imports the packaging signing key into the default GnuPG home and prints its
# fingerprint, for build-repos.sh (REPO_GPG_KEY). The key is taken from
# PACKAGING_GPG_PRIVATE_KEY (an ASCII-armored secret key) and its passphrase
# from PACKAGING_GPG_PASSPHRASE, which is written to <passphrase-file> (mode
# 0600; empty for a key without one).
#
# With PACKAGING_GPG_PRIVATE_KEY empty (pull requests, forks, or before the
# secret is added) a throwaway key with no passphrase is generated instead,
# so the signing and verification paths are still exercised. Nothing signed
# with it is ever published.
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 <passphrase-file>" >&2
    exit 2
fi
pass=$1
(umask 077 && printf '%s' "${PACKAGING_GPG_PASSPHRASE:-}" >"$pass")

if [ -n "${PACKAGING_GPG_PRIVATE_KEY:-}" ]; then
    printf '%s\n' "$PACKAGING_GPG_PRIVATE_KEY" |
        gpg --batch --pinentry-mode loopback --passphrase-file "$pass" --import 2>/dev/null
    fpr=$(printf '%s\n' "$PACKAGING_GPG_PRIVATE_KEY" |
        gpg --batch --with-colons --import-options show-only --import 2>/dev/null |
        awk -F: '$1 == "fpr" { print $10; exit }')
else
    echo "PACKAGING_GPG_PRIVATE_KEY is not set: generating a throwaway test key" >&2
    gpg --batch --passphrase '' --quick-gen-key \
        "yip packaging TEST key (not for publishing)" rsa3072 sign 1d 2>/dev/null
    fpr=$(gpg --batch --with-colons --list-secret-keys |
        awk -F: '$1 == "fpr" { print $10; exit }')
fi
if [ -z "$fpr" ]; then
    echo "could not import or create the signing key" >&2
    exit 1
fi
# The passphrase must unlock the key: sign something now, not at publish time.
gpg_args=(--batch --yes --local-user "$fpr")
[ -s "$pass" ] && gpg_args+=(--pinentry-mode loopback --passphrase-file "$pass")
echo test | gpg "${gpg_args[@]}" --clearsign >/dev/null
echo "$fpr"
