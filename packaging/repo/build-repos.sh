#!/usr/bin/env bash
# build-repos.sh <pkg-dir> <out-dir> [base-url]
#
# Builds the APT and DNF repositories from the .deb and .rpm packages in
# <pkg-dir> (as built by build-packages.sh, any mix of architectures) into
# <out-dir>, the tree served at <base-url> (default
# https://femboyisp.github.io/yip):
#
#   yip.asc, yip.gpg     the signing key, armored and as a binary keyring
#                        (plus REPO_GPG_EXTRA_KEYS, see below)
#   apt/                 dists/stable/{InRelease,Release,Release.gpg} and
#                        main/binary-<arch>/Packages for every .deb arch,
#                        also by hash (Acquire-By-Hash); the packages in
#                        pool/main/y/yip/, with yip-archive-keyring, which
#                        installs yip.gpg as /usr/share/keyrings/yip.gpg so a
#                        renewed or rotated key reaches apt users on upgrade
#   rpm/                 the signed .rpm packages and repodata/, with
#                        repodata/repomd.xml.asc
#   yip.repo             the dnf repository file
#   yip.sources          the APT source (deb822)
#   index.html           the install instructions
#
# Signing: set REPO_GPG_KEY to the key's fingerprint, in the default GnuPG
# home, and REPO_GPG_PASSPHRASE_FILE to a file holding its passphrase if it
# has one (see setup-signing-key.sh). Without REPO_GPG_KEY the layout is
# built unsigned (and says so), which apt and dnf refuse as configured.
# REPO_GPG_EXTRA_KEYS may name a file of further armored public keys to
# publish alongside, for a key rotation (packaging/README.md). Every
# signature made is then checked against the published keys alone, and the
# build fails if one does not verify or is not by REPO_GPG_KEY.
#
# There is no Valid-Until: it would need re-signing on a schedule, and the
# key signs releases only. So a mirror or attacker can keep serving an older,
# validly signed index (replay) until clients see a newer release.
#
# Needs apt-ftparchive (apt-utils), dpkg-deb, createrepo_c, rpmsign (rpm),
# gpg and gpgv.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    echo "usage: $0 <pkg-dir> <out-dir> [base-url]" >&2
    exit 2
fi
pkgs=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
base=${3:-https://femboyisp.github.io/yip}
base=${base%/}
key=${REPO_GPG_KEY:-}

gpg_args=(--batch --yes)
rpm_extra="--batch"
if [ -n "${REPO_GPG_PASSPHRASE_FILE:-}" ] && [ -s "$REPO_GPG_PASSPHRASE_FILE" ]; then
    gpg_args+=(--pinentry-mode loopback --passphrase-file "$REPO_GPG_PASSPHRASE_FILE")
    rpm_extra="$rpm_extra --pinentry-mode loopback --passphrase-file $REPO_GPG_PASSPHRASE_FILE"
fi

shopt -s nullglob
debs=("$pkgs"/*.deb)
rpms=("$pkgs"/*.rpm)
if [ ${#debs[@]} -eq 0 ] || [ ${#rpms[@]} -eq 0 ]; then
    echo "no .deb or no .rpm packages in $pkgs" >&2
    exit 1
fi

rm -rf -- "$out/apt" "$out/rpm"

if [ -n "$key" ]; then
    publish=("$key")
    if [ -n "${REPO_GPG_EXTRA_KEYS:-}" ]; then
        while read -r fpr; do
            publish+=("$fpr")
        done < <(gpg --batch --with-colons --import-options show-only --import "$REPO_GPG_EXTRA_KEYS" 2>/dev/null |
            awk -F: '$1 == "pub" { want = 1; next } want && $1 == "fpr" { print $10; want = 0 }')
        gpg --batch --import "$REPO_GPG_EXTRA_KEYS"
    fi
    gpg --batch --yes --armor --export "${publish[@]}" >"$out/yip.asc"
    gpg --batch --yes --export "${publish[@]}" >"$out/yip.gpg"
    [ -s "$out/yip.gpg" ] || { echo "no public key for $key" >&2; exit 1; }
else
    echo "warning: REPO_GPG_KEY is not set; the repositories are NOT signed" >&2
    rm -f -- "$out/yip.asc" "$out/yip.gpg"
fi

# APT: one suite (stable), one component (main), every architecture we have.
apt="$out/apt"
mkdir -p "$apt/pool/main/y/yip"
cp "${debs[@]}" "$apt/pool/main/y/yip/"
archs=$(for d in "${debs[@]}"; do dpkg-deb -f "$d" Architecture; done | grep -vx all | sort -u | tr '\n' ' ')
archs=${archs% }
[ -n "$archs" ] || { echo "no architecture-specific .deb in $pkgs" >&2; exit 1; }

# yip-archive-keyring (Architecture: all), at the release's version so each
# release upgrades it. Only with a key: there is nothing to ship otherwise.
if [ -n "$key" ]; then
    kver=$(dpkg-deb -f "${debs[0]}" Version)
    kdir=$(mktemp -d)
    mkdir -p "$kdir/DEBIAN" "$kdir/usr/share/keyrings"
    install -m 0644 "$out/yip.gpg" "$kdir/usr/share/keyrings/yip.gpg"
    cat >"$kdir/DEBIAN/control" <<CONTROL
Package: yip-archive-keyring
Version: $kver
Architecture: all
Section: misc
Priority: optional
Maintainer: FEMBOY CYBER NETWORKS LLC <security@femboy.zip>
Homepage: https://github.com/femboyisp/yip
Description: OpenPGP keys of the yip package repository
 The keys apt checks the yip repository with (Signed-By:
 /usr/share/keyrings/yip.gpg). Upgrading it brings a renewed or rotated key.
CONTROL
    dpkg-deb --root-owner-group -Zxz --build "$kdir" "$apt/pool/main/y/yip/yip-archive-keyring_${kver}_all.deb" >/dev/null
    rm -r -- "$kdir"
fi

for a in $archs; do
    dir="$apt/dists/stable/main/binary-$a"
    mkdir -p "$dir"
    (cd "$apt" && apt-ftparchive --arch "$a" packages pool) >"$dir/Packages"
    gzip -9nk "$dir/Packages"
    # By hash too, so a client mid-update never pairs a new Release with an
    # old index. Pages replaces the whole tree, so only the current
    # release's hashes are there.
    mkdir -p "$dir/by-hash/SHA256"
    for f in "$dir/Packages" "$dir/Packages.gz"; do
        cp "$f" "$dir/by-hash/SHA256/$(sha256sum "$f" | cut -d' ' -f1)"
    done
done
(cd "$apt" && apt-ftparchive \
    -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
    -o APT::FTPArchive::Release::Origin=yip \
    -o APT::FTPArchive::Release::Label=yip \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Components=main \
    -o "APT::FTPArchive::Release::Architectures=$archs" \
    -o "APT::FTPArchive::Release::Description=yip packages" \
    release dists/stable) >"$out/Release.tmp"
mv "$out/Release.tmp" "$apt/dists/stable/Release"
if [ -n "$key" ]; then
    gpg "${gpg_args[@]}" --local-user "$key" --clearsign \
        -o "$apt/dists/stable/InRelease" "$apt/dists/stable/Release"
    gpg "${gpg_args[@]}" --local-user "$key" --armor --detach-sign \
        -o "$apt/dists/stable/Release.gpg" "$apt/dists/stable/Release"
fi

# DNF: one repository holding every architecture; dnf picks the right one.
rpm="$out/rpm"
mkdir -p "$rpm"
cp "${rpms[@]}" "$rpm/"
if [ -n "$key" ]; then
    rpmsign --addsign \
        --define "_gpg_name $key" \
        --define "_gpg_sign_cmd_extra_args $rpm_extra" \
        "$rpm"/*.rpm
fi
createrepo_c --quiet --general-compress-type=gz "$rpm"
if [ -n "$key" ]; then
    gpg "${gpg_args[@]}" --local-user "$key" --armor --detach-sign \
        -o "$rpm/repodata/repomd.xml.asc" "$rpm/repodata/repomd.xml"
fi

# Check every signature against the published keys alone (not the signing
# home): each must verify and be by REPO_GPG_KEY.
if [ -n "$key" ]; then
    check=$(mktemp -d)
    gpgv_ok() {
        gpgv --keyring "$out/yip.gpg" --status-fd 1 "$@" 2>"$check/gpgv.err" >"$check/gpgv.status" || {
            cat "$check/gpgv.err" >&2
            return 1
        }
        # VALIDSIG <signing-key fpr> ... <primary key fpr>
        awk -v k="$key" '$2 == "VALIDSIG" && ($3 == k || $NF == k) { ok = 1 } END { exit !ok }' "$check/gpgv.status" || {
            echo "signature on $* is not by $key" >&2
            return 1
        }
    }
    gpgv_ok "$apt/dists/stable/InRelease"
    gpgv --keyring "$out/yip.gpg" --output "$check/inrelease" "$apt/dists/stable/InRelease" 2>/dev/null
    cmp -s "$check/inrelease" "$apt/dists/stable/Release" || { echo "InRelease does not hold Release" >&2; exit 1; }
    gpgv_ok "$apt/dists/stable/Release.gpg" "$apt/dists/stable/Release"
    gpgv_ok "$rpm/repodata/repomd.xml.asc" "$rpm/repodata/repomd.xml"
    rpm --dbpath "$check/rpmdb" --initdb
    rpm --dbpath "$check/rpmdb" --import "$out/yip.asc"
    for f in "$rpm"/*.rpm; do
        # rpm -K exits 0 for an unsigned package too: require the signature.
        res=$(rpm --dbpath "$check/rpmdb" -K "$f")
        case "$res" in
        *"digests signatures OK") ;;
        *)
            echo "rpm signature check failed: $res" >&2
            exit 1
            ;;
        esac
    done
    rm -r -- "$check"
    echo "signatures: all verify against the published keys"
fi

cat >"$out/yip.repo" <<REPO
[yip]
name=yip
baseurl=$base/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$base/yip.asc
REPO

cat >"$out/yip.sources" <<SOURCES
Types: deb
URIs: $base/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/yip.gpg
SOURCES

cat >"$out/index.html" <<HTML
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>yip packages</title></head>
<body>
<h1>yip package repositories</h1>
<p>Signing key: <a href="yip.asc">yip.asc</a> (<a href="yip.gpg">binary keyring</a>).</p>
<h2>Debian, Ubuntu</h2>
<p>Check the key's fingerprint first: see <a href="https://github.com/femboyisp/yip/blob/main/docs/01-getting-started.md#signed-apt-and-dnf-repositories">the getting-started guide</a>.</p>
<pre>curl -fsSLo yip.gpg $base/yip.gpg
gpg --show-keys --with-fingerprint yip.gpg   # compare with the guide's fingerprint
sudo install -m 0644 yip.gpg /usr/share/keyrings/yip.gpg
sudo curl -fsSLo /etc/apt/sources.list.d/yip.sources $base/yip.sources
sudo apt update &amp;&amp; sudo apt install yip yip-archive-keyring</pre>
<h2>Fedora, RHEL</h2>
<pre>sudo curl -fsSLo /etc/yum.repos.d/yip.repo $base/yip.repo
sudo dnf install yip</pre>
<p>See <a href="https://github.com/femboyisp/yip/blob/main/docs/01-getting-started.md">the getting-started guide</a>.</p>
</body>
</html>
HTML

echo "APT architectures: $archs"
find "$out" -type f | sed "s#^$out/##" | sort
