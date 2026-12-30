#!/usr/bin/env python3
"""Fail if fuzz/Cargo.lock pins a registry crate at a version the workspace
Cargo.lock does not have.

The fuzz crate is its own workspace with its own lockfile, so the fuzzers
would otherwise drift onto dependency versions the shipped binaries don't
use. Crates only the fuzz crate uses (libfuzzer-sys, arbitrary, ...) are
not checked.

To resync: cp Cargo.lock fuzz/Cargo.lock &&
    cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 >/dev/null
"""
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def registry_versions(lock: Path) -> dict[str, set[str]]:
    versions: dict[str, set[str]] = {}
    with lock.open("rb") as f:
        for pkg in tomllib.load(f)["package"]:
            if "source" in pkg:  # skip path (workspace) crates
                versions.setdefault(pkg["name"], set()).add(pkg["version"])
    return versions


workspace = registry_versions(ROOT / "Cargo.lock")
fuzz = registry_versions(ROOT / "fuzz" / "Cargo.lock")
drift = [
    (name, sorted(fuzz[name] - workspace[name]), sorted(workspace[name]))
    for name in sorted(fuzz)
    if name in workspace and not fuzz[name] <= workspace[name]
]
for name, extra, have in drift:
    print(f"fuzz/Cargo.lock: {name} {', '.join(extra)} (workspace: {', '.join(have)})")
if drift:
    print(f"{len(drift)} crates drifted from Cargo.lock; see this script's docstring to resync",
          file=sys.stderr)
    sys.exit(1)
print("fuzz/Cargo.lock matches Cargo.lock for every shared crate")
