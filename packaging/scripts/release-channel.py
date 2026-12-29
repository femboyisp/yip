#!/usr/bin/env python3
"""Decides what a release tag may move.

Usage:
  release-channel.py <tag> [--require-released] < released-tags
  release-channel.py --self-test

released-tags holds the tags of the published releases, one per line: the
workflow lists the GitHub releases that are neither drafts nor pre-releases.
Lines that are not plain vX.Y.Z are ignored. Prints, for $GITHUB_OUTPUT:

  prerelease=true|false    the tag has a pre-release part (v0.3.0-rc1)
  latest=true|false        the tag is the highest release of all: it may move
                           the images' latest tag, GitHub's latest release and
                           the package repositories on Pages
  minor_latest=true|false  the tag is the highest release of its X.Y line: it
                           may move the images' X.Y tag

A pre-release moves none of them. With --require-released the tag must be
among the released tags (after publish-release made it): if it is not, the
list is wrong or stale, and this fails rather than guess.
"""

import re
import sys

TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9]+))?$")
RELEASE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def channel(tag, released, require_released=False):
    m = TAG.match(tag)
    if not m:
        raise ValueError(f"not a release tag (vX.Y.Z or vX.Y.Z-rc1): {tag!r}")
    if m.group(4):
        return {"prerelease": True, "latest": False, "minor_latest": False}
    own = tuple(int(x) for x in m.groups()[:3])
    versions = set()
    for line in released:
        r = RELEASE.match(line.strip())
        if r:
            versions.add(tuple(int(x) for x in r.groups()))
    if require_released and own not in versions:
        raise ValueError(f"{tag} is not among the published releases")
    versions.add(own)
    line = {v for v in versions if v[:2] == own[:2]}
    return {
        "prerelease": False,
        "latest": own == max(versions),
        "minor_latest": own == max(line),
    }


def self_test():
    cases = [
        # (tag, released, expected latest, expected minor_latest)
        ("v0.3.0", ["v0.2.1"], True, True),
        ("v0.3.0", [], True, True),
        ("v0.10.0", ["v0.9.0", "v0.9.9"], True, True),  # numeric, not text
        ("v0.9.10", ["v0.10.0", "v0.9.9"], False, True),  # a backport
        ("v0.2.2", ["v0.3.0", "v0.2.1"], False, True),
        ("v0.2.0", ["v0.3.0", "v0.2.1"], False, False),
        ("v0.3.0", ["v0.3.0", "v0.2.1"], True, True),  # its own release
        ("v1.0.0", ["v1.0.0-rc1", "garbage", "v0.9.0"], True, True),
        ("v0.3.0", ["v0.3.1"], False, False),
    ]
    for tag, released, latest, minor in cases:
        got = channel(tag, released)
        assert got == {"prerelease": False, "latest": latest, "minor_latest": minor}, (tag, released, got)
    got = channel("v0.3.0-rc1", ["v0.2.1"])
    assert got == {"prerelease": True, "latest": False, "minor_latest": False}, got
    got = channel("v9.0.0-rc1", [])
    assert not got["latest"], got
    for bad in ["0.3.0", "v0.3", "v0.3.0-rc.1", "v0.3.0+x", "v0.3.0-", "refs/tags/v0.3.0"]:
        try:
            channel(bad, [])
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")
    try:
        channel("v0.3.0", ["v0.2.1"], require_released=True)
    except ValueError:
        pass
    else:
        raise AssertionError("require_released accepted an unreleased tag")
    assert channel("v0.3.0", ["v0.3.0"], require_released=True)["latest"]
    print("release-channel self-test: OK")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return 0
    args = [a for a in argv[1:] if a != "--require-released"]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        out = channel(args[0], sys.stdin.read().splitlines(), "--require-released" in argv)
    except ValueError as e:
        print(f"release-channel: {e}", file=sys.stderr)
        return 1
    for key, value in out.items():
        print(f"{key}={'true' if value else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
