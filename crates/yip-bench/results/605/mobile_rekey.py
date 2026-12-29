#!/usr/bin/env python3
"""Run the strict, nine-session #605 mobile delivery comparison on Linux."""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

TEST = "traffic_goes_on_across_yipd_rekeys"
# Match the order in which the final builds were exercised.
CASES = [(500, mode) for mode in ("auto", "off", "on")] + [
    (2000, mode) for mode in ("auto", "off", "on", "off", "on", "auto")
]


def replace(text, old, new, count=1):
    if text.count(old) != count:
        raise ValueError(f"unsupported client fixture, expected {count} occurrences of {old!r}")
    return text.replace(old, new)


def instrument(text):
    # Keep the stock payload, pacing, byte comparison and receive deadlines.
    text = replace(text, "assert_eq!(p, body(i),", "assert!(i < count); assert_eq!(p, body(i),")
    for direction in ("up", "down"):
        insert = f"{direction}.insert(index(&p))"
        text = replace(text, insert + ";", f'assert!({insert}, "duplicate {direction}");', 2)

    # Other tests share the same daemon setup. Edit only the rekey case.
    before, name, rest = text.partition(f"async fn {TEST}() {{")
    case, end, after = rest.partition("\n}")
    if not name or not end or "600, 4000, Duration::from_millis(2)" not in case:
        raise ValueError("expected the 4,000-packet paced mobile rekey test")
    case = replace(
        case,
        '    let yipd = Yipd::start(&b, &conf, &[("YIP_REKEY_INTERVAL_MS", "2000")]).await;',
        r"""
    let interval = std::env::var("YIP_REKEY_INTERVAL_MS").unwrap();
    let mode = std::env::var("REKEY_PIPELINE").unwrap();
    let conf = format!("pipeline={mode}\npipeline_workers=4\n{conf}");
    let yipd = Yipd::start(&b, &conf, &[("YIP_REKEY_INTERVAL_MS", &interval)]).await;""",
    )
    case = replace(
        case,
        '    assert!(got.0 >= 3950 && got.1 >= 3950, "{got:?} of 4000");',
        r"""
    let log = yipd._daemon.log();
    let active = log.contains("pipeline: on (workers=4)");
    assert_eq!(active, mode != "off");
    assert_eq!(log.contains("pipeline: on"), active);
    eprintln!("REKEY_RESULT {interval} {mode} {} {} {rekeys}", got.0, got.1);
    assert_eq!(got, (4000, 4000));""",
    )
    return before + name + case + end + after


def build(client, rev, root):
    # No edits, build artifacts or worktree metadata in the supplied checkout.
    commit = subprocess.check_output(
        ["git", "-C", client, "rev-parse", "--verify", "--end-of-options", rev + "^{commit}"],
        text=True,
    ).strip()
    src = root / "client"
    src.mkdir()
    archive = subprocess.check_output(["git", "-C", client, "archive", commit])
    subprocess.run(["tar", "-xf", "-"], cwd=src, input=archive, check=True)
    test = src / "crates/yip-core/tests/yipd_interop_tests.rs"
    test.write_text(instrument(test.read_text()))
    records = subprocess.check_output(
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "yip-core",
            "--test",
            test.stem,
            "--no-run",
            "--message-format=json-render-diagnostics",
        ],
        cwd=src,
        text=True,
    )
    (binary,) = (
        r["executable"]
        for r in map(json.loads, records.splitlines())
        if r.get("executable") and r["target"]["name"] == test.stem
    )
    shutil.copy2(binary, root / "probe")
    return commit


def result(log, status, interval, mode):
    matches = re.findall(r"^REKEY_RESULT (\d+) (\w+) (\d+) (\d+) (\d+)$", log, re.M)
    if len(matches) != 1 or matches[0][:2] != (str(interval), mode):
        return ("NA", "NA", "NA", "error")
    up, down, rekeys = map(int, matches[0][2:])
    if max(up, down) > 4000:
        return ("NA", "NA", rekeys, "error")
    passed = (
        status == 0 and up == down == 4000 and rekeys >= 2 and "test result: ok. 1 passed;" in log
    )
    return 4000 - up, 4000 - down, rekeys, "pass" if passed else "fail"


def trial(root, case):
    interval, mode = case
    env = dict(
        PATH=os.environ["PATH"],
        YIP_BIN_DIR=str(root),
        TOKIO_WORKER_THREADS="1",
        HOME="/run/home",
        TMPDIR="/run",
        YIP_REKEY_INTERVAL_MS=str(interval),
        REKEY_PIPELINE=mode,
    )
    try:
        run = subprocess.run(
            [
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
                "--mount",
                "--propagation",
                "private",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "sh",
                "-ec",
                'mount -t tmpfs tmpfs /run; mkdir /run/home; exec "$@"',
                "rekey",
                root / "probe",
                "--exact",
                TEST,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ],
            cwd=root,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return ("NA", "NA", "NA", "timeout")
    row = result(run.stdout, run.returncode, interval, mode)
    if row[-1] != "pass":
        print(f"{interval} ms, {mode}\n{run.stdout}", file=sys.stderr)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", type=Path, help="local yip-client Git checkout")
    parser.add_argument("daemon", type=Path, help="matching yipd executable")
    parser.add_argument("--rev", default="HEAD", help="client commit to export")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="yip-rekey-") as tmp:
        root = Path(tmp)
        shutil.copy2(args.daemon, root / "yipd")
        commit = build(args.client, args.rev, root)
        daemon = hashlib.sha256((root / "yipd").read_bytes()).hexdigest()
        phone = hashlib.sha256((root / "probe").read_bytes()).hexdigest()
        print(
            "client_commit\tdaemon_sha256\tprobe_sha256\ttrial\tinterval_ms\tpipeline\t"
            "expected_each_way\tup_missing\tdown_missing\trekeys\tstatus",
            flush=True,
        )
        failed = False
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            rows = pool.map(lambda case: trial(root, case), CASES)
            for i, ((interval, mode), row) in enumerate(zip(CASES, rows), 1):
                print(commit, daemon, phone, i, interval, mode, 4000, *row, sep="\t", flush=True)
                failed |= row[-1] != "pass"
        return int(failed)


if __name__ == "__main__":
    sys.exit(main())
