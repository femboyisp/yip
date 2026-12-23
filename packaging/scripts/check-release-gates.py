#!/usr/bin/env python3
"""Checks which release.yml jobs run for each trigger.

Evaluates every job's `if:` (the small subset of the expression language the
workflow uses) and its `needs:` chain, since a job whose needs were skipped is
skipped too unless its `if:` has a status function (`always()`,
`!cancelled()`), and asserts, for example, that a manual dispatch with a tag
reaches publish-release, that a push to main only builds and that a
pre-release tag never reaches the release-key repositories. A job that runs
is taken to succeed (`needs.<job>.result` is 'success', else 'skipped'), and
every `needs.<job>.outputs.<name>` is 'true'.

Usage: check-release-gates.py [path/to/release.yml]
"""

import re
import sys

import yaml

WORKFLOW = sys.argv[1] if len(sys.argv) > 1 else ".github/workflows/release.yml"

SCENARIOS = {
    "push to main": {
        "github.event_name": "push",
        "github.ref": "refs/heads/main",
        "github.ref_name": "main",
        "inputs.tag": "",
    },
    "tag push": {
        "github.event_name": "push",
        "github.ref": "refs/tags/v1.2.3",
        "github.ref_name": "v1.2.3",
        "inputs.tag": "",
    },
    "pre-release tag push": {
        "github.event_name": "push",
        "github.ref": "refs/tags/v1.2.3-rc1",
        "github.ref_name": "v1.2.3-rc1",
        "inputs.tag": "",
    },
    "pull request": {
        "github.event_name": "pull_request",
        "github.ref": "refs/pull/1/merge",
        "github.ref_name": "1/merge",
        "inputs.tag": "",
    },
    "dispatch from main with a tag": {
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
        "github.ref_name": "main",
        "inputs.tag": "v1.2.3",
    },
    "dispatch from main with a pre-release tag": {
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
        "github.ref_name": "main",
        "inputs.tag": "v1.2.3-rc1",
    },
    "dispatch from main without a tag": {
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
        "github.ref_name": "main",
        "inputs.tag": "",
    },
}

# Whether each job runs (True) or is skipped (False), per scenario. Every
# job in the workflow must be listed in every scenario: a new job without an
# entry fails the check instead of going unchecked.
EXPECT = {
    "push to main": {
        "resolve": True,
        "build-release": True,
        "package-repos": False,
        "sign-repos": False,
        "install-sh": False,
        "test-packages": False,
        "void": False,
        "oci": False,
        "openwrt": False,
        "publish-release": False,
        "publish-repos": False,
        "oci-publish": False,
    },
    "tag push": {
        "resolve": True,
        "build-release": True,
        "package-repos": True,
        "sign-repos": True,
        "install-sh": True,
        "test-packages": True,
        "void": True,
        "oci": True,
        "openwrt": True,
        "publish-release": True,
        "publish-repos": True,
        "oci-publish": True,
    },
    "pre-release tag push": {
        "resolve": True,
        "build-release": True,
        "package-repos": True,
        "sign-repos": False,
        "install-sh": True,
        "test-packages": True,
        "void": True,
        "oci": True,
        "openwrt": True,
        "publish-release": True,
        "publish-repos": False,
        "oci-publish": True,
    },
    "pull request": {
        "resolve": True,
        "build-release": True,
        "package-repos": True,
        "sign-repos": False,
        "install-sh": True,
        "test-packages": True,
        "void": True,
        "oci": True,
        "openwrt": True,
        "publish-release": False,
        "publish-repos": False,
        "oci-publish": False,
    },
    "dispatch from main with a tag": {
        "resolve": True,
        "build-release": True,
        "package-repos": True,
        "sign-repos": False,
        "install-sh": True,
        "test-packages": True,
        "void": True,
        "oci": True,
        "openwrt": True,
        "publish-release": True,
        "publish-repos": False,
        "oci-publish": False,
    },
    "dispatch from main with a pre-release tag": {
        "resolve": True,
        "build-release": True,
        "package-repos": True,
        "sign-repos": False,
        "install-sh": True,
        "test-packages": True,
        "void": True,
        "oci": True,
        "openwrt": True,
        "publish-release": True,
        "publish-repos": False,
        "oci-publish": False,
    },
    "dispatch from main without a tag": {
        "resolve": True,
        "build-release": True,
        "package-repos": True,
        "sign-repos": False,
        "install-sh": True,
        "test-packages": True,
        "void": True,
        "oci": True,
        "openwrt": True,
        "publish-release": False,
        "publish-repos": False,
        "oci-publish": False,
    },
}


STATUS = re.compile(r"\b(always|failure|cancelled|success)\(\)")


def evaluate(expr, ctx, ran, needs):
    """Evaluates a job-level `if:` for the contexts in `ctx`; `ran` says
    which of the job's `needs` ran."""
    expr = str(expr).strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()

    def context(match):
        name = match.group(0)
        if name.startswith("needs."):
            parts = name.split(".")
            if parts[1] not in needs:
                raise SystemExit(f"{name} is not one of the job's needs in: {expr}")
            if len(parts) == 3 and parts[2] == "result":
                return repr("success" if ran[parts[1]] else "skipped")
            if len(parts) == 4 and parts[2] == "outputs":
                # A needs output (for example sign-repos' `signed`): assume set.
                return "'true'"
            raise SystemExit(f"unsupported {name} in: {expr}")
        if name not in ctx:
            raise SystemExit(f"unknown context {name} in: {expr}")
        return repr(ctx[name])

    py = re.sub(r"\b(?:github|inputs|needs)\.[A-Za-z0-9_.-]+", context, expr)
    py = py.replace("&&", " and ").replace("||", " or ")
    py = re.sub(r"!(?!=)", " not ", py)
    py = re.sub(r"\b(startsWith|contains|always|failure|cancelled|success)\(", r"_\1(", py)
    every = all(ran[n] for n in needs)
    return bool(
        eval(  # noqa: S307 - the workflow file is ours, not input
            py,
            {"__builtins__": {}},
            {
                "_startsWith": lambda s, p: str(s).lower().startswith(str(p).lower()),
                "_contains": lambda s, p: str(p).lower() in str(s).lower(),
                # Nothing is cancelled and every job that runs succeeds.
                "_always": lambda: True,
                "_cancelled": lambda: False,
                "_failure": lambda: False,
                "_success": lambda: every,
            },
        )
    )


def runs(jobs, name, ctx, memo):
    if name in memo:
        return memo[name]
    job = jobs[name]
    needs = job.get("needs", [])
    if isinstance(needs, str):
        needs = [needs]
    ran = {n: runs(jobs, n, ctx, memo) for n in needs}
    cond = job.get("if")
    if cond is not None and STATUS.search(str(cond)):
        # A status function replaces the implicit success(): the job decides
        # on its needs' results itself.
        ok = evaluate(cond, ctx, ran, needs)
    else:
        ok = all(ran.values())
        if ok and cond is not None:
            ok = evaluate(cond, ctx, ran, needs)
    memo[name] = ok
    return ok


def main():
    with open(WORKFLOW, encoding="utf-8") as f:
        jobs = yaml.safe_load(f)["jobs"]
    failures = []
    # Fail closed: only context names in SCENARIOS (a job name there would
    # be a silently ignored expectation), and an expectation for every job.
    for scenario, ctx in SCENARIOS.items():
        for key in ctx:
            if not key.startswith(("github.", "inputs.")):
                failures.append(f"{scenario}: SCENARIOS key {key!r} is not a github. or inputs. context")
        if scenario not in EXPECT:
            failures.append(f"{scenario}: no EXPECT entry")
            continue
        for name in jobs:
            if name not in EXPECT[scenario]:
                failures.append(f"{scenario}: job {name} has no expectation in EXPECT")
    for scenario in EXPECT:
        if scenario not in SCENARIOS:
            failures.append(f"{scenario}: EXPECT entry without a scenario")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    for scenario, ctx in SCENARIOS.items():
        memo = {}
        ran = {name: runs(jobs, name, ctx, memo) for name in jobs}
        for job, want in EXPECT[scenario].items():
            if job not in jobs:
                failures.append(f"{scenario}: no job named {job}")
            elif ran[job] != want:
                failures.append(
                    f"{scenario}: {job} would {'run' if ran[job] else 'be skipped'}"
                    f", expected it to {'run' if want else 'be skipped'}"
                )
        summary = ", ".join(n for n, r in ran.items() if r) or "nothing"
        print(f"{scenario}: runs {summary}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    print("OK: release job gates match the expected triggers.")


if __name__ == "__main__":
    main()
