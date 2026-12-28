# Packaging

Everything here is driven by `.github/workflows/release.yml`. It runs on a
`v*` tag, on a manual dispatch (for a tag at or after #543), on every push
to `main`, and on pull requests that touch the code, `packaging/`,
`contrib/`, the installer, the getting-started guide or the workflow. A
first job resolves the commit once, and every job checks out that commit. A
push to `main` only builds the release targets. Pull requests and dispatches
without a tag build and test everything but publish nothing.

| Path | What |
| :--- | :--- |
| `build-packages.sh`, `nfpm.yaml`, `scripts/postinstall.sh`, `scripts/preremove.sh` | release tarball, `.deb`, `.rpm`, Alpine `.apk` (nFPM) |
| `arch/` | AUR `yip-bin` PKGBUILD and its `yip-bin.install`, rendered per release |
| `openwrt/` | OpenWrt `.ipk`/`.apk` (procd + UCI) |
| `void/` | Void Linux `xbps-src` template with the runit services |
| `repo/` | signed APT and DNF repositories, and `yip-archive-keyring` |
| `oci/` | multi-arch release images for GHCR: `Dockerfile`, `publish-images.sh` |
| `test-packages.sh`, `scripts/check-*.sh`, `scripts/smoke-*.sh` | install, upgrade and removal tests |
| `scripts/release-channel.py` | what a tag may move (`latest`, `X.Y`, Pages) |
| `scripts/pkg-version.sh` | a pre-release's version per package format |
| `images.lock`, `upgrade-from.lock` | pinned container images; the previous release's assets |

## Owner setup

The repositories exist only from the first release made after these steps.
The images do not need the key: every `v*` tag push publishes them (GHCR
packages still need step 6). Do them in this order: a secret added to an environment that
does not exist yet creates that environment **unprotected**, and
`packaging-release` does not exist today.

1. **Create the `packaging-release` environment, before any secret.**
   Settings → Environments → New environment, named exactly
   `packaging-release`. Deployment branches and tags: **Selected branches and
   tags**, then add a **tag** rule `v*` and no branch rule. Only runs for a
   `v*` tag can then use the environment's secrets: no pull request, fork,
   push to `main` or dispatch from a branch.

2. **Protect the `v*` tags with a tag ruleset.** Settings → Rules →
   Rulesets → New tag ruleset: target tags matching `v*`, enforcement
   active, restrict creation, update and deletion to the maintainers (bypass
   list), and block force pushes. Without it, anyone who can push a tag can
   reach the environment.

3. **Required reviewers on `packaging-release` (strongly recommended).** Add
   the maintainers as required reviewers, so a person approves every run
   that signs with the release key. Together with the tag ruleset, a leaked
   push credential then still cannot sign packages alone.

4. **The signing key and its two secrets.** Make a signing-only RSA 4096
   key (older RPM releases cannot verify EdDSA) with an expiry, keep the
   secret key and a revocation certificate offline, and add the
   **environment** secrets to `packaging-release` (not repository secrets;
   delete any that were added there):

   ```sh
   gpg --quick-gen-key "yip packages <security@femboy.zip>" rsa4096 sign 3y
   gpg --armor --export-secret-keys <FINGERPRINT> > yip-packaging.key   # keep offline
   gpg --output yip-packaging.rev --gen-revoke <FINGERPRINT>             # keep offline
   ```

   - `PACKAGING_GPG_PRIVATE_KEY`: the ASCII-armored secret key (the whole
     `-----BEGIN PGP PRIVATE KEY BLOCK-----` block).
   - `PACKAGING_GPG_PASSPHRASE`: its passphrase. Leave it unset for a key
     without one.

   Then put the fingerprint in `docs/01-getting-started.md` ("The signing
   key"), in place of "not yet published", in a reviewed pull request merged
   before the first release signed with it.

5. **GitHub Pages.** Settings → Pages → Build and deployment → Source:
   **GitHub Actions**. Then Settings → Environments → `github-pages` →
   Deployment branches and tags: add a **tag** rule `v*` (the deploy runs
   for a tag, which the default rule for `main` refuses).

6. **GHCR packages, after the first release.** The first release creates
   `ghcr.io/femboyisp/yipd`, `yip-rendezvous` and `yip-ctrl` with the
   workflow's `GITHUB_TOKEN`; no secret is needed. New packages start
   private: set each to public (Package settings → Change visibility) and
   link it to this repository.

Until the key is in `packaging-release`, a release still publishes the
GitHub release and the images, but not the repositories (`sign-repos` warns).

### Key renewal, rotation and revocation

What users do is in `docs/01-getting-started.md`. On this side:

- **Renewal:** extend the expiry (`gpg --quick-set-expire <FINGERPRINT> 2y`)
  well before it passes, update `PACKAGING_GPG_PRIVATE_KEY`, and release.
  `yip-archive-keyring` carries the renewed key to APT users.
- **Rotation:** publish the new fingerprint in the docs first. Commit the
  new **public** key as `repo/next-key.asc`: `sign-repos` then publishes it
  next to the current key (in `yip.asc`, `yip.gpg` and the keyring package)
  while still signing with the current one. After a release or two, swap
  the secrets to the new key and delete `repo/next-key.asc`.
- **Revocation:** publish the revocation certificate and a security
  advisory, remove the secrets, and rotate.

## Publishing, and what each release moves

The publishing jobs run one after another: `publish-release` (the GitHub
release), `publish-repos` (Pages), `oci-publish` (the images). They share the
concurrency group `release-publish` across all runs and never cancel each
other, so two releases cannot interleave. Inside the group each one asks
`scripts/release-channel.py` what its tag may move, from the releases
published by then:

| | GitHub "latest" | Pages repositories | image `latest` | image `X.Y` | image `X.Y.Z` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| highest release | yes | yes | yes | yes | yes |
| older line's newest (backport) | no | no | no | yes | yes |
| older than its line's newest | no | no | no | no | yes |
| pre-release (`v0.3.0-rc1`) | no (marked pre-release) | no | no | no | yes |

A skip is printed as a notice. `publish-release` downloads the build
artifacts by name and checks every file against the hashes each build and
OpenWrt leg recorded as a job output; a changed, missing or extra file fails
it before `SHA256SUMS` is written. Any failed job before a publishing job
stops it. `oci-publish` accepts a skipped `sign-repos` or `publish-repos`
only for a known reason (a pre-release, or `sign-repos` succeeding without a
key); `check-release-gates.py` fails each dependency of each publishing job
in turn, as failed and as cancelled, to prove it; it also rejects
`continue-on-error` on any job a publishing job depends on, and checks that
`sign-repos` keeps the `packaging-release` environment.

`publish-release` does not depend on `sign-repos`, on purpose: the GitHub
release (tarballs, packages, `SHA256SUMS`) does not use the repository key,
so it goes out even if signing fails. Then `publish-repos` and `oci-publish`
do not run, so the repositories and images stay on the previous release.
Fix the cause and use "Re-run failed jobs": that re-runs `sign-repos` and
the jobs after it, and `publish-release` (already done) is not repeated.

If `oci-publish` itself failed because of something in the tagged commit (as
for v0.3.0, whose pinned skopeo image was gone), a re-run fails the same way.
Fix it on `main` and dispatch `publish-images.yml` there within 14 days, with
the tag, the id of the tag's Release run and the three digests its `oci` jobs
printed. It publishes the archives that run built and tested, without building
again. It does not look at `sign-repos` and `publish-repos`: check those
first. The signature then names `publish-images.yml@refs/heads/main`: say so in
`docs/01-getting-started.md`.

GitHub keeps one waiting job per group: a
third release run reaching it while one publishes and one waits cancels the
waiting one, visibly; re-run it.

### Rehearsal

A hyphenated tag such as `v0.3.0-rc1` builds and tests everything, Arch,
Void, OpenWrt and the upgrades included, and publishes a GitHub
**pre-release** and images tagged `0.3.0-rc1` only (pushed, signed and
verified: the first real run of `oci-publish`). It never uses the release
key and publishes no repositories, no `latest` and no `X.Y` tag. Package
versions spell the pre-release so the release upgrades it: `0.3.0~rc1`
(`.deb`, `.rpm`, OpenWrt `.ipk`), `0.3.0_rc1` (`.apk`), `0.3.0rc1` (Arch,
Void). A pre-release's `.deb`, `.rpm` and `.ipk` files are attached with `-`
for `~` in their names, which GitHub would otherwise rename.

`sign-repos` and `publish-repos` first run on a real release: pull requests
and rehearsals cannot exercise them.

## Signed APT and DNF repositories (`repo/`)

`repo/build-repos.sh` turns the release's `.deb` and `.rpm` files (x86_64,
aarch64, armv7) into one tree:

- `apt/`: suite `stable`, component `main`, signed `InRelease` and
  `Release.gpg`, the indexes also by hash (`Acquire-By-Hash`), and
  `yip-archive-keyring`, which installs the public keys as
  `/usr/share/keyrings/yip.gpg` (the `Signed-By` path).
- `rpm/`: every `.rpm` signed with `rpmsign`, `createrepo_c` metadata and a
  detached `repodata/repomd.xml.asc`.
- `yip.asc` and `yip.gpg`: the public keys.
- `yip.repo` and `yip.sources`: the client configuration.
- `index.html`: the install instructions.

Before it finishes it checks every signature it made against the published
keys alone: `InRelease` (and that it holds `Release`), `Release.gpg`,
`repomd.xml.asc`, and each `.rpm` (`rpm -K` must report signatures OK). A
signature that does not verify, or is not by the signing key, fails the
build.

There is no `Valid-Until`: it would need re-signing on a schedule, and the key
signs releases only. A mirror or attacker can therefore keep serving an older,
validly signed index (replay). Each deploy replaces the whole Pages site, so
only the current release's by-hash files are there.

Two jobs build that tree, and only one of them ever sees the release key:

- **`package-repos`** runs on every run that tests (pull requests,
  dispatches and tags; not a push to `main`). It signs with a throwaway key
  it generates (`repo/setup-signing-key.sh --ephemeral`, valid 30 days,
  longer than the artifact's 14), so the install tests check real
  signatures. Its output, the `package-repos-test` artifact, is never
  published.
- **`sign-repos`** runs only on a `v*` tag push of a release (not a
  pre-release), after the install tests, in the `packaging-release`
  environment. It first checks the downloaded packages against the hashes
  `build-release` recorded. It imports the release key from the
  environment's secrets (`--import`; an import error shows gpg's messages,
  never the key), masks the passphrase, and passes key and passphrase to gpg
  on stdin or in a `0600` file, never on a command line. It builds the tree
  that `publish-repos` deploys to GitHub Pages
  (<https://femboyisp.github.io/yip/>), under an artifact name per run
  attempt.

## Pinned images

Every container image the workflow and these scripts run is pinned by digest:
- the build images (the OpenWrt SDKs, Void);
- the test images (Debian, Ubuntu, Fedora, Alpine, Arch, the OpenWrt rootfs);
- the OCI base (`oci/Dockerfile`), the binfmt emulators and the BuildKit
  builder (in `release.yml`; neither setup action uses the Actions cache);
- skopeo, which pushes the images. Pin its `-immutable` tag: quay.io rebuilds
  the plain version tags every day or so and deletes the build before. The
  `oci` job reads each archive with it, so pull requests notice if it is gone.

The scripts take their digests from `images.lock` through `scripts/pinned-image.sh`, which refuses an image that isn't listed. Bumping an OpenWrt release or adding a distro therefore needs a lock entry in the same commit (`docker buildx imagetools inspect <name:tag>`).

Workflow permissions default to `contents: read`. Only the publishing jobs
get more, and only on a tag (or, for `publish-release`, a dispatch with a
tag):

- `publish-release`: `contents: write`.
- `publish-repos`: `pages: write` and `id-token: write`.
- `oci-publish`: `packages: write` and `id-token: write`.

## Void Linux (`void/`)

`void/srcpkgs/yip/template.in` repackages the release's static musl binaries,
as the AUR `yip-bin` does, for `x86_64*`, `aarch64*` and `armv7l*`. It
installs the services from `contrib/runit` (rewritten to `/usr/bin`) with
`vsv`, creates the `yip` and `yip-operators` groups, and creates the
`yip-ctrl` user and its directories in `INSTALL` (joining a `yip-ctrl` group
that is already there). The `system_accounts` trigger cannot take a
hyphenated name, so it cannot create that user. `REMOVE` stops the services
and drops their `/var/service` links on removal, not on upgrade.

- `void/render-template.sh` renders the template for a release from its
  `SHA256SUMS`. The release ships the result as `void-srcpkg-yip.tar.gz`
  (reproducible, and listed in `SHA256SUMS`).
- `void/build-void.sh` builds the package with `xbps-src` in an unprivileged
  Void container, using the ethereal chroot style, from a local tarball.

## OCI images (`oci/`)

The `oci` job has read access only. It unpacks the x86_64 and aarch64 release
tarballs into `bin/amd64` and `bin/arm64` and builds each target (`yipd`,
`yip-rendezvous`, `yip-ctrl`) for linux/amd64 and linux/arm64 with buildx,
with SBOM and `mode=max` provenance attestations, into an OCI archive.
Nothing is compiled in the image. It smoke-tests the amd64 image, and for
`yip-ctrl` runs the container commands in `docs/01-getting-started.md` as
written (`oci/smoke-docs-yip-ctrl.sh`).

`oci-publish` runs on a `v*` tag push only, after the GitHub release,
`install.sh`'s tests and Pages. It checks each archive against the hash the
`oci` job recorded and pushes it unchanged (`oci/publish-images.sh`): by
digest only, then signed with cosign keyless (GitHub OIDC) and verified, then
tagged `X.Y.Z`, then `X.Y` and `latest` as the table above says, `latest`
last. Every tag is read back and must name the signed digest.

If it fails because of something in the tagged commit, use
`publish-images.yml` (see "Publishing, and what each release moves").

GHCR creates a new package as private. After the first push of an image,
someone with admin rights on its package has to make it public.

`yipd` runs as root (it creates its TUN device); `yip-rendezvous` as uid
10002 and `yip-ctrl` as uid 10001.

## Install, upgrade and removal tests

`test-packages.sh <dist-dir> <version> [distro...]` installs the x86_64
packages in Debian, Ubuntu, Fedora, Alpine and Arch containers, and in Void
when `VOID_DIR` is set. With `REPO_DIR` set, Debian, Ubuntu and Fedora install
from the signed repositories, with signature checks on (Debian and Ubuntu
with `yip-archive-keyring`).

It then starts the services and checks that they stay up
(`scripts/check-services-start.sh`):

- **yip-ctrl** runs with an admin token, as the `yip-ctrl` user, listening.
- **yip-rendezvous** runs with `--allow-unsigned`.
- **yipd** runs with the example config and must bring up `yip0`.

How the services start depends on the distro:

- **Alpine:** OpenRC's `rc-service`.
- **Void:** runit's `runsvdir`.
- **Debian, Ubuntu, Fedora, Arch:** `systemd-analyze verify` on each unit,
  then the unit's `ExecStart` run in the foreground as the unit would: its
  `EnvironmentFile`, `User`/`Group`, `UMask` and `RuntimeDirectory`.

Once `yipd` runs, its control socket must be `0660 root:yip`, and `yipctl
status` must work as root and as a member of `yip` and be refused for anyone
else.

On Alpine and Void the services are left running and the package removed:
removal must stop them all.

Upgrades from the previous release (`upgrade-from.lock`, v0.2.1, downloaded
and checked by `scripts/fetch-upgrade-from.sh`), one per package family:
`debian-upgrade`, `fedora-upgrade`, `alpine-upgrade` and `arch-upgrade` in
`test-packages.sh`, the `.ipk` and `.apk` in `openwrt/test-openwrt.sh`, and
the `.deb` under the runner's real systemd in
`scripts/smoke-upgrade-systemd.sh`, which also checks that removal stops
`yipd`. Each starts the previous `yipd`, upgrades, and requires the same
process to keep running the old (deleted) binary and the upgrade to say so
and how to restart it. Packages never restart a service. Void had no package
in v0.2.1, so it has no upgrade test; its install test pre-creates the
`yip-ctrl` group instead.

No test container boots an init system or runs privileged. Each runs with
`--rm`, no TTY and `setsid` with stdin closed. The service containers get
only `/dev/net/tun`, the `NET_ADMIN`, `BPF` and `IPC_LOCK` capabilities, and
an unlimited memlock limit.

`openwrt/test-openwrt.sh` installs the OpenWrt packages in the OpenWrt
rootfs image. procd cannot run there, so it checks the files and the init
scripts and starts `yip-rendezvous` (and for the upgrade, `yipd`) in the
foreground. On upgrade, opkg (24.10) runs the installed init script's `stop`
(with `PKG_UPGRADE=1`) and then `start`; apk (25.12) runs only `start` (both
seen with a stub init script). yip's init scripts skip that `stop`, and
yipd's also skips `start` while procd runs the service (procd restarts an
instance whose command changed); the test checks both with a stand-in
`ubus`, and runs `start_service` with procd stubbed to check the command for
the default control socket, a custom one and `none`. procd keeping an
unchanged instance cannot be shown in the container. On 24.10 the upgrade
from v0.2.1 runs v0.2.1's init script, which has no such skip, so that one
upgrade restarts the services. The install runs over a `/usr/bin/yipctl`
made by hand (a link), and each upgrade over a link to `yipd`, a regular
file and a link elsewhere: the package must take it over, and `yipd` keep
running.
