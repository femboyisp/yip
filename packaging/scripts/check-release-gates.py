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
    "tag push without a release key": {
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

# Job outputs that differ from 'true' in a scenario, as "<job>.<output>".
OUTPUTS = {
    # sign-repos succeeds but finds no key in packaging-release.
    "tag push without a release key": {"sign-repos.signed": "false"},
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
    "tag push without a release key": {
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
        "publish-repos": False,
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


def evaluate(expr, ctx, state, needs, outputs, run_cancelled=False):
    """Evaluates a job-level `if:` for the contexts in `ctx`; `state` maps
    each of the job's `needs` to 'success', 'failure' or 'skipped'."""
    expr = " ".join(str(expr).split())
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()

    def context(match):
        name = match.group(0)
        if name.startswith("needs."):
            parts = name.split(".")
            if parts[1] not in needs:
                raise SystemExit(f"{name} is not one of the job's needs in: {expr}")
            if len(parts) == 3 and parts[2] == "result":
                return repr(state[parts[1]])
            if len(parts) == 4 and parts[2] == "outputs":
                # A job that did not succeed has no outputs. Otherwise an
                # output is 'true' unless the scenario says (OUTPUTS).
                if state[parts[1]] != "success":
                    return "''"
                return repr(outputs.get(f"{parts[1]}.{parts[3]}", "true"))
            raise SystemExit(f"unsupported {name} in: {expr}")
        if name not in ctx:
            raise SystemExit(f"unknown context {name} in: {expr}")
        return repr(ctx[name])

    py = re.sub(r"\b(?:github|inputs|needs)\.[A-Za-z0-9_.-]+", context, expr)
    py = py.replace("&&", " and ").replace("||", " or ")
    py = re.sub(r"!(?!=)", " not ", py)
    py = re.sub(r"\b(startsWith|contains|always|failure|cancelled|success)\(", r"_\1(", py)
    return bool(
        eval(  # noqa: S307 - the workflow file is ours, not input
            py,
            {"__builtins__": {}},
            {
                "_startsWith": lambda s, p: str(s).lower().startswith(str(p).lower()),
                "_contains": lambda s, p: str(p).lower() in str(s).lower(),
                "_always": lambda: True,
                # A cancelled job means the run was cancelled.
                "_cancelled": lambda: run_cancelled,
                "_failure": lambda: any(v == "failure" for v in state.values()),
                "_success": lambda: all(v == "success" for v in state.values()),
            },
        )
    )


def runs(jobs, name, ctx, memo, failing=None, outputs=None):
    """The job's result: 'success', 'skipped', or, for a job that ran and is
    in `failing` ({job: 'failure' or 'cancelled'}), that result."""
    failing = failing or {}
    run_cancelled = "cancelled" in failing.values()
    if name in memo:
        return memo[name]
    job = jobs[name]
    needs = job.get("needs", [])
    if isinstance(needs, str):
        needs = [needs]
    state = {n: runs(jobs, n, ctx, memo, failing, outputs) for n in needs}
    cond = job.get("if")
    if cond is not None and STATUS.search(str(cond)):
        # A status function replaces the implicit success(): the job decides
        # on its needs' results itself.
        ok = evaluate(cond, ctx, state, needs, outputs or {}, run_cancelled)
    else:
        ok = all(v == "success" for v in state.values())
        if ok and cond is not None:
            ok = evaluate(cond, ctx, state, needs, outputs or {}, run_cancelled)
    result = failing.get(name, "success") if ok else "skipped"
    memo[name] = result
    return result


def ancestors(jobs, name):
    needs = jobs[name].get("needs", [])
    if isinstance(needs, str):
        needs = [needs]
    found = set(needs)
    for n in needs:
        found |= ancestors(jobs, n)
    return found


# The jobs that publish: each must stop if any job it depends on, directly
# or not, fails.
PUBLISHING = ["sign-repos", "publish-release", "publish-repos", "oci-publish"]
# The results a needed job may end with that must stop a publishing job.
BAD_RESULTS = ["failure", "cancelled"]
# sign-repos holds the release key only through this environment, whose
# v* tag rule and reviewers guard it (packaging/README.md, Owner setup).
SIGNING_ENVIRONMENT = {"sign-repos": "packaging-release"}
# The scenarios in which to fail each of those jobs' dependencies in turn.
FAILURE_SCENARIOS = ["tag push", "pre-release tag push", "dispatch from main with a tag"]


def duplicate_keys():
    """A repeated key in a dict literal here silently replaces the first."""
    import ast

    with open(__file__, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            seen = set()
            for key in node.keys:
                if isinstance(key, ast.Constant):
                    if key.value in seen:
                        found.append(f"line {key.lineno}: duplicate key {key.value!r}")
                    seen.add(key.value)
    return found


def pages_handoff(jobs):
    """publish-repos must deploy only the tar sign-repos packed: download
    it by sign-repos' name, check it against sign-repos' hash, deploy that
    same artifact, and upload nothing of its own."""
    found = []
    steps = jobs.get("publish-repos", {}).get("steps", [])
    name = "${{ needs.sign-repos.outputs.artifact }}"
    order = {}
    for i, step in enumerate(steps):
        uses = str(step.get("uses", ""))
        run = str(step.get("run", ""))
        env = " ".join(str(v) for v in (step.get("env") or {}).values())
        if uses.startswith(("actions/upload-artifact@", "actions/upload-pages-artifact@")):
            found.append(f"publish-repos: step {step.get('name', i)} uploads an artifact of its own")
        if uses.startswith("actions/download-artifact@") and (step.get("with") or {}).get("name") == name:
            order.setdefault("download", i)
        if "sha256sum --strict -c" in run and "needs.sign-repos.outputs.site-sha256" in env:
            order.setdefault("check", i)
        if uses.startswith("actions/deploy-pages@"):
            if (step.get("with") or {}).get("artifact_name") != name:
                found.append("publish-repos: deploy-pages must deploy sign-repos' artifact by its name")
            order.setdefault("deploy", i)
    for k in ("download", "check", "deploy"):
        if k not in order:
            found.append(f"publish-repos: no {k} step for sign-repos' Pages artifact")
    if len(order) == 3 and not order["download"] < order["check"] < order["deploy"]:
        found.append("publish-repos: download, hash check and deploy must come in that order")
    outs = jobs.get("sign-repos", {}).get("outputs", {})
    if "site-sha256" not in outs or "artifact" not in outs:
        found.append("sign-repos: must output artifact and site-sha256")
    return found


def main():
    with open(WORKFLOW, encoding="utf-8") as f:
        jobs = yaml.safe_load(f)["jobs"]
    failures = duplicate_keys() + pages_handoff(jobs)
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
        out = OUTPUTS.get(scenario, {})
        ran = {name: runs(jobs, name, ctx, memo, outputs=out) == "success" for name in jobs}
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
    # A failed dependency must stop every publishing job, whatever status
    # functions its `if:` uses.
    checked = 0
    for scenario in FAILURE_SCENARIOS:
        ctx = SCENARIOS[scenario]
        for pub in PUBLISHING:
            if not EXPECT[scenario][pub]:
                continue
            for dep in sorted(ancestors(jobs, pub)):
                if runs(jobs, dep, ctx, {}) != "success":
                    continue  # skipped here anyway: it cannot fail
                for bad in BAD_RESULTS:
                    got = runs(jobs, pub, ctx, {}, failing={dep: bad})
                    checked += 1
                    if got != "skipped":
                        failures.append(f"{scenario}: with {dep} {bad}, {pub} would still run")
    # continue-on-error turns a failure into success for every job after it.
    for pub in PUBLISHING:
        for dep in sorted(ancestors(jobs, pub) | {pub}):
            if "continue-on-error" in jobs[dep]:
                failures.append(f"{dep}: continue-on-error on a job {pub} depends on")
            for i, step in enumerate(jobs[dep].get("steps", [])):
                if "continue-on-error" in step:
                    failures.append(f"{dep}: continue-on-error on step {step.get('name', i)} ({pub} depends on it)")
    for job, env in SIGNING_ENVIRONMENT.items():
        got = jobs.get(job, {}).get("environment")
        if isinstance(got, dict):
            got = got.get("name")
        if got != env:
            failures.append(f"{job}: environment is {got!r}, must be {env!r}")
    print(f"failed or cancelled dependencies: {checked} cases, each must stop its publishing job")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    print("OK: release job gates match the expected triggers.")


if __name__ == "__main__":
    main()
