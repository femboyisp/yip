# Packaging

Everything here is driven by `.github/workflows/release.yml`. It runs on a
`v*` tag, on a manual dispatch with a tag, and on pull requests that touch
`packaging/`, `contrib/` or the workflow. Pull requests build and test
everything but publish nothing.

| Path | What |
| :--- | :--- |
| `build-packages.sh`, `nfpm.yaml`, `scripts/postinstall.sh` | release tarball, `.deb`, `.rpm`, Alpine `.apk` (nFPM) |
| `arch/` | AUR `yip-bin` PKGBUILD, rendered per release |
| `openwrt/` | OpenWrt `.ipk`/`.apk` (procd + UCI) |
| `void/` | Void Linux `xbps-src` template with the runit services |
| `repo/` | signed APT and DNF repositories |
| `oci/Dockerfile` | multi-arch release images for GHCR |
| `test-packages.sh`, `scripts/check-*.sh` | install tests |

## Signed APT and DNF repositories (`repo/`)

`repo/build-repos.sh` turns the release's `.deb` and `.rpm` files (x86_64,
aarch64, armv7) into one tree:

- `apt/`: suite `stable`, component `main`, signed `InRelease` and
  `Release.gpg`.
- `rpm/`: every `.rpm` signed with `rpmsign`, `createrepo_c` metadata and a
  detached `repodata/repomd.xml.asc`.
- `yip.asc` and `yip.gpg`: the public key.
- `yip.repo` and `yip.sources`: the client configuration.
- `index.html`: the install instructions.

The `publish-repos` job deploys that tree to GitHub Pages
(<https://femboyisp.github.io/yip/>) on a release. It replaces the whole Pages
site each time, so the repositories hold the latest release.

Without the signing key secret, which is the case on forks and until the
secret is added, CI signs with a throwaway key it generates
(`repo/setup-signing-key.sh`). The install tests still check every
signature, and nothing is published.

### What the maintainer must set up

1. **A signing key.** Use RSA 4096 (older RPM releases cannot verify EdDSA),
   for signing only:

   ```sh
   gpg --quick-gen-key "yip packages <security@femboy.zip>" rsa4096 sign 3y
   gpg --armor --export-secret-keys <FINGERPRINT> > yip-packaging.key   # keep offline
   ```

2. **Two repository secrets** (Settings → Secrets and variables → Actions):
   - `PACKAGING_GPG_PRIVATE_KEY`: the ASCII-armored secret key (the whole
     `-----BEGIN PGP PRIVATE KEY BLOCK-----` block).
   - `PACKAGING_GPG_PASSPHRASE`: its passphrase. Leave it empty or unset for
     a key without one.

3. **GitHub Pages:** Settings → Pages → Build and deployment → Source: **GitHub
   Actions**. The workflow deploys through the `github-pages` environment.
   If that environment has protection rules, allow tags matching `v*`.

4. **GHCR packages.** The first release creates `ghcr.io/femboyisp/yipd`,
   `yip-rendezvous` and `yip-ctrl` with the workflow's `GITHUB_TOKEN`. No
   secret is needed. New packages may start private: set each one to public
   (Package settings → Change visibility) and link it to this repository.

`publish-repos` runs only when `PACKAGING_GPG_PRIVATE_KEY` is set. Until then
a release still publishes the GitHub release and the images, but not the
repositories.

## Void Linux (`void/`)

`void/srcpkgs/yip/template.in` repackages the release's static musl binaries,
as the AUR `yip-bin` does, for `x86_64*`, `aarch64*` and `armv7l*`. It
installs the services from `contrib/runit` (rewritten to `/usr/bin`) with
`vsv`, creates the `yip` and `yip-operators` groups, and creates the
`yip-ctrl` user and its directories in `INSTALL`. The `system_accounts`
trigger cannot take a hyphenated name, so it cannot create that user.

- `void/render-template.sh` renders the template for a release from its
  `SHA256SUMS`. The release ships the result as `void-srcpkg-yip.tar.gz`.
- `void/build-void.sh` builds the package with `xbps-src` in an unprivileged
  Void container, using the ethereal chroot style, from a local tarball.

## OCI images (`oci/Dockerfile`)

The `oci` job unpacks the x86_64 and aarch64 release tarballs into
`bin/amd64` and `bin/arm64` and builds each target (`yipd`, `yip-rendezvous`,
`yip-ctrl`) for linux/amd64 and linux/arm64 with buildx. Nothing is compiled
in the image.

- Every run smoke-tests the amd64 image.
- A release also pushes it to GHCR with SBOM and `mode=max` provenance
  attestations, and signs it with cosign keyless (GitHub OIDC).

## Install tests

`test-packages.sh <dist-dir> <version> [distro...]` installs the x86_64
packages in Debian, Ubuntu, Fedora, Alpine and Arch containers, and in Void
when `VOID_DIR` is set. With `REPO_DIR` set, Debian, Ubuntu and Fedora install
from the signed repositories, with signature checks on.

It then starts the services and checks that they stay up
(`scripts/check-services-start.sh`):

- **yip-ctrl** runs with an admin token, as the `yip-ctrl` user, listening.
- **yip-rendezvous** runs with `--allow-unsigned`.
- **yipd** runs with the example config and must bring up `yip0`.

How the services start depends on the distro:

- **Alpine:** OpenRC's `rc-service`.
- **Void:** runit's `runsvdir`.
- **Debian, Ubuntu, Fedora:** `systemd-analyze verify` on each unit, then the
  unit's `ExecStart` run in the foreground as the unit would: its
  `EnvironmentFile`, `User`/`Group`, `UMask` and `RuntimeDirectory`.
- **Arch:** file checks only.

No test container boots an init system or runs privileged. Each runs with
`--rm`, no TTY and `setsid` with stdin closed. The service containers get
only `/dev/net/tun`, the `NET_ADMIN`, `BPF` and `IPC_LOCK` capabilities, and
an unlimited memlock limit.

`openwrt/test-openwrt.sh` installs the OpenWrt packages in the OpenWrt rootfs
image. procd cannot run there, so it checks the files and the init scripts
and starts `yip-rendezvous` in the foreground.
