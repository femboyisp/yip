#!/usr/bin/env bash
# build-repos.sh <pkg-dir> <out-dir> [base-url]
#
# Builds the APT and DNF repositories from the .deb and .rpm packages in
# <pkg-dir> (as built by build-packages.sh, any mix of architectures) into
# <out-dir>, the tree served at <base-url> (default
# https://femboyisp.github.io/yip):
#
#   yip.asc, yip.gpg     the signing key, armored and as a binary keyring
#   apt/                 dists/stable/{InRelease,Release,Release.gpg} and
#                        main/binary-<arch>/Packages for every .deb arch;
#                        the packages in pool/main/y/yip/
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
#
# Needs apt-ftparchive (apt-utils), dpkg-deb, createrepo_c, rpmsign (rpm) and
# gpg.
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
    gpg --batch --yes --armor --export "$key" >"$out/yip.asc"
    gpg --batch --yes --export "$key" >"$out/yip.gpg"
    [ -s "$out/yip.gpg" ] || { echo "no public key for $key" >&2; exit 1; }
else
    echo "warning: REPO_GPG_KEY is not set; the repositories are NOT signed" >&2
    rm -f -- "$out/yip.asc" "$out/yip.gpg"
fi

# APT: one suite (stable), one component (main), every architecture we have.
apt="$out/apt"
mkdir -p "$apt/pool/main/y/yip"
cp "${debs[@]}" "$apt/pool/main/y/yip/"
archs=$(for d in "${debs[@]}"; do dpkg-deb -f "$d" Architecture; done | sort -u | tr '\n' ' ')
archs=${archs% }
for a in $archs; do
    dir="$apt/dists/stable/main/binary-$a"
    mkdir -p "$dir"
    (cd "$apt" && apt-ftparchive --arch "$a" packages pool) >"$dir/Packages"
    gzip -9nk "$dir/Packages"
done
(cd "$apt" && apt-ftparchive \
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
<pre>sudo curl -fsSLo /usr/share/keyrings/yip.gpg $base/yip.gpg
sudo curl -fsSLo /etc/apt/sources.list.d/yip.sources $base/yip.sources
sudo apt update &amp;&amp; sudo apt install yip</pre>
<h2>Fedora, RHEL</h2>
<pre>sudo curl -fsSLo /etc/yum.repos.d/yip.repo $base/yip.repo
sudo dnf install yip</pre>
<p>See <a href="https://github.com/femboyisp/yip/blob/main/docs/01-getting-started.md">the getting-started guide</a>.</p>
</body>
</html>
HTML

echo "APT architectures: $archs"
find "$out" -type f | sed "s#^$out/##" | sort
