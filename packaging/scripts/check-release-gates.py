#!/usr/bin/env python3
"""Checks which release.yml jobs run for each trigger.

Evaluates every job's `if:` (the small subset of the expression language the
workflow uses) and its `needs:` chain, since a job whose needs were skipped is
skipped too, and asserts, for example, that a manual dispatch with a tag
reaches publish-release and that a push to main only builds.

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
        "inputs.tag": "",
    },
    "tag push": {
        "github.event_name": "push",
        "github.ref": "refs/tags/v1.2.3",
        "inputs.tag": "",
    },
    "pull request": {
        "github.event_name": "pull_request",
        "github.ref": "refs/pull/1/merge",
        "inputs.tag": "",
    },
    "dispatch from main with a tag": {
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
        "inputs.tag": "v1.2.3",
    },
    "dispatch from main without a tag": {
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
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
    },
}


def evaluate(expr, ctx):
    """Evaluates a job-level `if:` for the contexts in `ctx`."""
    expr = str(expr).strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    if re.search(r"\b(always|failure|cancelled|success)\(", expr):
        raise SystemExit(f"unsupported status function in: {expr}")

    def context(match):
        name = match.group(0)
        if name.startswith("needs."):
            # A needs output (for example sign-repos' `signed`): assume set.
            return "'true'"
        if name not in ctx:
            raise SystemExit(f"unknown context {name} in: {expr}")
        return repr(ctx[name])

    py = re.sub(r"\b(?:github|inputs|needs)\.[A-Za-z0-9_.-]+", context, expr)
    py = py.replace("&&", " and ").replace("||", " or ")
    py = re.sub(r"!(?!=)", " not ", py)
    py = re.sub(r"\bstartsWith\(", "_starts_with(", py)
    return bool(
        eval(  # noqa: S307 - the workflow file is ours, not input
            py,
            {"__builtins__": {}},
            {"_starts_with": lambda s, p: str(s).lower().startswith(str(p).lower())},
        )
    )


def runs(jobs, name, ctx, memo):
    if name in memo:
        return memo[name]
    job = jobs[name]
    needs = job.get("needs", [])
    if isinstance(needs, str):
        needs = [needs]
    ok = all(runs(jobs, n, ctx, memo) for n in needs)
    if ok and "if" in job:
        ok = evaluate(job["if"], ctx)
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
