# Packaging

Everything here is driven by `.github/workflows/release.yml`. It runs on a
`v*` tag, on a manual dispatch (for a tag at or after #543), on every push
to `main`, and on pull requests that touch the code, `packaging/`,
`contrib/`, the installer or the workflow. A first job resolves the commit
once, and every job checks out that commit. A push to `main` only builds
the release targets. Pull requests and dispatches without a tag build and
test everything but publish nothing.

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

Two jobs build that tree, and only one of them ever sees the release key:

- **`package-repos`** runs on every run that tests (pull requests,
  dispatches and tags; not a push to `main`). It signs with a throwaway key it generates
  (`repo/setup-signing-key.sh --ephemeral`), so the install tests check real
  signatures. Its output, the `package-repos-test` artifact, is never
  published.
- **`sign-repos`** runs only on a `v*` tag push, after the install tests, in the
  `packaging-release` environment. It imports the release key from that
  environment's secrets (`--import`), masks the passphrase, and passes key
  and passphrase to gpg on stdin or in a `0600` file, never on a command
  line. It builds the tree that `publish-repos` deploys to GitHub Pages
  (<https://femboyisp.github.io/yip/>).

Each deploy replaces the whole Pages site, so the repositories hold the
latest release. If the environment has no key, `sign-repos` warns and the
repositories are not published.

### What the maintainer must set up

1. **A signing key.** Use RSA 4096 (older RPM releases cannot verify EdDSA),
   for signing only:

   ```sh
   gpg --quick-gen-key "yip packages <security@femboy.zip>" rsa4096 sign 3y
   gpg --armor --export-secret-keys <FINGERPRINT> > yip-packaging.key   # keep offline
   ```

2. **The `packaging-release` environment** (Settings → Environments → New
   environment, named exactly `packaging-release`):
   - Deployment branches and tags: **Selected branches and tags**, then add a
     **tag** rule `v*`, and no branch rules. Only tag runs can then use its
     secrets.
   - Optionally, **Required reviewers**, so a person approves each release
     signing.

3. **Two environment secrets** in `packaging-release` (Environment secrets,
   not repository secrets):
   - `PACKAGING_GPG_PRIVATE_KEY`: the ASCII-armored secret key (the whole
     `-----BEGIN PGP PRIVATE KEY BLOCK-----` block).
   - `PACKAGING_GPG_PASSPHRASE`: its passphrase. Leave it unset for a key
     without one.

   If these were ever added as repository secrets, delete them there.

4. **GitHub Pages:** Settings → Pages → Build and deployment → Source: **GitHub
   Actions**. The workflow deploys through the `github-pages` environment.
   If that environment has protection rules, allow tags matching `v*`.

5. **GHCR packages.** The first release creates `ghcr.io/femboyisp/yipd`,
   `yip-rendezvous` and `yip-ctrl` with the workflow's `GITHUB_TOKEN`. No
   secret is needed. New packages may start private: set each one to public
   (Package settings → Change visibility) and link it to this repository.

Until the key is in `packaging-release`, a release still publishes the GitHub
release and the images, but not the repositories.

The images are pushed and signed only from a `v*` tag. A `workflow_dispatch`
with a tag input publishes the GitHub release but neither the images nor the
repositories.

## Pinned images

Every container image the workflow and these scripts run is pinned by digest:
- the build images (the OpenWrt SDKs, Void);
- the test images (Debian, Ubuntu, Fedora, Alpine, Arch, the OpenWrt rootfs);
- in the job that pushes and signs: the OCI base (`oci/Dockerfile`), the binfmt emulators and the BuildKit builder.

The scripts take their digests from `images.lock` through `scripts/pinned-image.sh`, which refuses an image that isn't listed. Bumping an OpenWrt release or adding a distro therefore needs a lock entry in the same commit (`docker buildx imagetools inspect <name:tag>`).

Workflow permissions default to `contents: read`. Only the publishing jobs
get more:

- `publish-release`: `contents: write`.
- `oci`: `packages: write` and `id-token: write`.
- `publish-repos`: `pages: write` and `id-token: write`.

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
