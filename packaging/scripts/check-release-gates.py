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
        "package-repos": False,
        "sign-repos": False,
        "void": False,
        "oci": False,
        "publish-repos": False,
        "github.event_name": "push",
        "github.ref": "refs/heads/main",
        "inputs.tag": "",
    },
    "tag push": {
        "package-repos": True,
        "sign-repos": True,
        "void": True,
        "oci": True,
        "publish-repos": True,
        "github.event_name": "push",
        "github.ref": "refs/tags/v1.2.3",
        "inputs.tag": "",
    },
    "pull request": {
        "package-repos": True,
        "sign-repos": False,
        "void": True,
        "oci": True,
        "publish-repos": False,
        "github.event_name": "pull_request",
        "github.ref": "refs/pull/1/merge",
        "inputs.tag": "",
    },
    "dispatch from main with a tag": {
        "package-repos": True,
        "sign-repos": False,
        "void": True,
        "oci": True,
        "publish-repos": False,
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
        "inputs.tag": "v1.2.3",
    },
    "dispatch from main without a tag": {
        "package-repos": True,
        "sign-repos": False,
        "void": True,
        "oci": True,
        "publish-repos": False,
        "github.event_name": "workflow_dispatch",
        "github.ref": "refs/heads/main",
        "inputs.tag": "",
    },
}

# Jobs that must (True) or must not (False) run, per scenario. Jobs left out
# are not checked.
EXPECT = {
    "push to main": {
        "build-release": True,
        "install-sh": False,
        "test-packages": False,
        "openwrt": False,
        "publish-release": False,
    },
    "tag push": {
        "build-release": True,
        "install-sh": True,
        "test-packages": True,
        "openwrt": True,
        "publish-release": True,
    },
    "pull request": {
        "build-release": True,
        "install-sh": True,
        "test-packages": True,
        "openwrt": True,
        "publish-release": False,
    },
    "dispatch from main with a tag": {
        "build-release": True,
        "install-sh": True,
        "test-packages": True,
        "openwrt": True,
        "publish-release": True,
    },
    "dispatch from main without a tag": {
        "build-release": True,
        "test-packages": True,
        "publish-release": False,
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
