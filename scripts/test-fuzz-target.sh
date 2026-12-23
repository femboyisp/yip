#!/usr/bin/env bash
# Tests scripts/fuzz-target.sh with a stub `cargo` whose target crashes on
# purpose and prints its input the way libFuzzer and a Rust panic do (text,
# hex, Base64, crash file name). Nothing is built and no real bug is needed.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -f -- "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$work/bin" "$work/tree/fuzz/corpus/fuzz_crashy" "$work/tree/scripts"
cp "$repo/scripts/fuzz-target.sh" "$work/tree/scripts/"
# The stub: `cargo +nightly fuzz run <target> <corpus>... -- <libFuzzer flags>`.
# cargo-fuzz passes its own -artifact_prefix first; the stub also writes there,
# as libFuzzer would if a later flag did not override it.
cat >"$work/bin/cargo" <<'STUB'
#!/usr/bin/env bash
target=$4
prefix="fuzz/artifacts/$target/"
for a in "$@"; do case $a in -artifact_prefix=*) prefix=${a#-artifact_prefix=};; esac; done
mkdir -p "fuzz/artifacts/$target" "$prefix"
echo "INFO: Running with entropic power schedule (0xFF, 100)."
printf '#2\tINITED cov: 10 ft: 11 corp: 1/1b exec/s: 0 rss: 30Mb\n'
if [ "$target" = fuzz_ok ]; then
    printf '#99\tDONE   cov: 10 ft: 11 corp: 1/1b lim: 4 exec/s: 99 rss: 31Mb\n'
    exit 0
fi
echo "thread '<unnamed>' panicked at crates/x/src/lib.rs:7:5: bad header SECRETPAYLOAD" >&2
echo "==4242== ERROR: libFuzzer: deadly signal" >&2
echo "MS: 2 InsertByte-CopyPart-; base unit: 0123456789abcdef0123456789abcdef01234567" >&2
echo "0x53,0x45,0x43,0x52,0x45,0x54,0x50,0x41,0x59,0x4c,0x4f,0x41,0x44," >&2
printf 'SECRETPAYLOAD\\x1b[31m\033[31m\n' >&2
echo "artifact_prefix='$prefix'; Test unit written to ${prefix}crash-5ec7e7c0ffee" >&2
echo "Base64: U0VDUkVUUEFZTE9BRA==" >&2
printf 'SECRETPAYLOAD' >"${prefix}crash-5ec7e7c0ffee"
printf 'SECRETPAYLOAD' >"fuzz/artifacts/$target/crash-5ec7e7c0ffee"
exit 77
STUB
chmod +x "$work/bin/cargo"
cd "$work/tree"
export PATH="$work/bin:$PATH" RUNNER_TEMP="$work" GITHUB_SHA=abc123

# 1. Redacted (nightly/manual): fails, prints no trace of the input.
rc=0
out=$(FUZZ_REDACT=1 FUZZ_SEED=4242 scripts/fuzz-target.sh fuzz_crashy 90 fuzz/corpus/fuzz_crashy 2>&1) || rc=$?
[ "$rc" -eq 77 ] || { echo "$out"; fail "redacted run exited $rc, not the target's 77"; }
for leak in SECRET U0VDUkVU '0x53,0x45' 5ec7e7c0ffee 0123456789abcdef panicked 'lib.rs' $'\033'; do
    if printf '%s' "$out" | grep -aF -- "$leak" >/dev/null; then
        echo "$out"; fail "redacted output contains '$leak'"
    fi
done
printf '%s\n' "$out" | grep -F 'INITED cov: 10' >/dev/null || { echo "$out"; fail "progress line missing"; }
printf '%s\n' "$out" | grep -F 'fuzz target fuzz_crashy failed (exit 77)' >/dev/null || { echo "$out"; fail "no failure line"; }
printf '%s\n' "$out" | grep -F -- '-seed=4242' >/dev/null || { echo "$out"; fail "seed not printed"; }
printf '%s\n' "$out" | grep -F 'commit abc123' >/dev/null || { echo "$out"; fail "commit not printed"; }
[ -z "$(find fuzz/artifacts "$work" -name 'crash-*' 2>/dev/null)" ] || fail "a crash file was left behind"
[ -z "$(find "$work" -maxdepth 1 -name 'fuzz-private.*')" ] || fail "the private directory was left behind"
echo "PASS: redacted run hides the input, keeps no crash file, prints target, seed and commit"

# 2. Redacted, passing target: exit 0, progress shown, no failure line.
out=$(FUZZ_REDACT=1 scripts/fuzz-target.sh fuzz_ok 90 fuzz/corpus/fuzz_crashy 2>&1) || fail "passing target failed: $out"
printf '%s\n' "$out" | grep -F 'DONE   cov: 10' >/dev/null || { echo "$out"; fail "DONE line missing"; }
if printf '%s\n' "$out" | grep -F failed >/dev/null; then echo "$out"; fail "failure line on success"; fi
echo "PASS: redacted passing run shows progress only"

# 3. Pull request (no FUZZ_REDACT): libFuzzer's output and artifacts as before.
rc=0
out=$(scripts/fuzz-target.sh fuzz_crashy 15 fuzz/corpus/fuzz_crashy 2>&1) || rc=$?
[ "$rc" -eq 77 ] || fail "PR run exited $rc"
printf '%s\n' "$out" | grep -F 'Base64: U0VDUkVUUEFZTE9BRA==' >/dev/null || { echo "$out"; fail "PR run hid the output"; }
[ -f fuzz/artifacts/fuzz_crashy/crash-5ec7e7c0ffee ] || fail "PR run lost the crash artifact"
echo "PASS: PR run keeps libFuzzer's output and crash artifact"

# 4. Corpus cache: a target whose run failed (or was cut off) caches none of
# its new corpus, and of its last good corpus only the inputs that still pass
# against the current build; a passing target saves its new inputs.
cp "$repo/scripts/fuzz-corpus.sh" scripts/
nc="$work/nightly" snap="$work/good" st="$work/started" ps="$work/passed" bd="$work/fuzzbin"
mkdir -p "$bd"
# Stub fuzz binaries: libFuzzer runs a file argument once. An input holding
# SECRETPAYLOAD crashes, prints itself and writes a crash file, as libFuzzer
# would; the replay must discard both.
for t in fuzz_ok fuzz_crashy fuzz_cut fuzz_regressed; do
    cat >"$bd/$t" <<'BIN'
#!/usr/bin/env bash
prefix=./
for a in "$@"; do case $a in -artifact_prefix=*) prefix=${a#-artifact_prefix=};; -*) ;; *) in=$a;; esac; done
if grep -q SECRETPAYLOAD "$in"; then
    echo "panicked: SECRETPAYLOAD"; echo "Base64: U0VDUkVUUEFZTE9BRA==" >&2
    cp "$in" "${prefix}crash-5ec7e7c0ffee"
    exit 1
fi
exit 0
BIN
    chmod +x "$bd/$t"
done
mkdir -p "$nc/fuzz_ok" "$nc/fuzz_crashy" "$nc/fuzz_cut" "$nc/fuzz_regressed"
for t in fuzz_ok fuzz_crashy fuzz_cut fuzz_regressed; do echo old > "$nc/$t/a"; done
# An old input that the current code now crashes on: in the last good corpus.
printf 'SECRETPAYLOAD' > "$nc/fuzz_regressed/old-crasher"
scripts/fuzz-corpus.sh snapshot "$nc" "$snap"
: > "$st"; : > "$ps"
for t in fuzz_ok fuzz_crashy fuzz_regressed fuzz_cut; do
    echo "$t" >> "$st"
    [ "$t" = fuzz_cut ] && { echo grown > "$nc/$t/b"; break; }   # job cut off mid-target
    rc=0
    stub=$t; [ "$t" = fuzz_regressed ] && stub=fuzz_crashy
    FUZZ_REDACT=1 scripts/fuzz-target.sh "$stub" 90 "$nc/$t" >/dev/null 2>&1 || rc=$?
    echo grown > "$nc/$t/b"
    [ "$t" = fuzz_crashy ] && printf 'SECRETPAYLOAD' > "$nc/$t/crasher"
    [ "$rc" -eq 0 ] && echo "$t" >> "$ps"
done
out=$(cd "$work" && "$work/tree/scripts/fuzz-corpus.sh" keep-good "$nc" "$snap" "$st" "$ps" "$bd")
[ -f "$nc/fuzz_ok/b" ] || fail "a passing target's new corpus was not kept"
for t in fuzz_crashy fuzz_cut fuzz_regressed; do
    [ "$(ls "$nc/$t")" = a ] || fail "$t's cached corpus is not the passing last good input: $(ls "$nc/$t")"
done
if grep -rF SECRETPAYLOAD "$nc" >/dev/null; then fail "a crasher would be cached"; fi
if printf '%s' "$out" | grep -F -e SECRET -e U0VDUkVU >/dev/null; then echo "$out"; fail "the replay printed an input"; fi
[ -z "$(find "$work" -name 'crash-*')" ] || fail "the replay left a crash file"
printf '%s\n' "$out" | grep -F 'not caching the new corpus of fuzz_regressed (its run failed); kept 1 of the last good inputs that still pass, dropped 1' >/dev/null \
    || { echo "$out"; fail "no replay notice for fuzz_regressed"; }
printf '%s\n' "$out" | grep -F 'not caching the new corpus of fuzz_cut' >/dev/null || fail "no notice for fuzz_cut"
# No snapshot (never cached), or no build to replay with: nothing is cached.
mkdir -p "$nc/fuzz_new"; printf 'SECRETPAYLOAD' > "$nc/fuzz_new/crasher"
echo fuzz_new > "$st"; : > "$ps"
scripts/fuzz-corpus.sh keep-good "$nc" "$snap" "$st" "$ps" "$bd" >/dev/null
[ ! -e "$nc/fuzz_new" ] || fail "a new target's failed corpus would be cached"
echo fuzz_ok > "$st"
scripts/fuzz-corpus.sh keep-good "$nc" "$snap" "$st" "$ps" "$work/no-such-dir" >/dev/null
[ ! -e "$nc/fuzz_ok" ] || fail "a failed target's corpus was cached without a build to check it"
# Replay over budget: nothing is cached.
echo fuzz_regressed > "$st"
FUZZ_REPLAY_BUDGET=0 scripts/fuzz-corpus.sh keep-good "$nc" "$snap" "$st" "$ps" "$bd" >/dev/null
[ ! -e "$nc/fuzz_regressed" ] || fail "a corpus was cached after the replay ran out of time"
echo "PASS: a failed target caches only last good inputs that still pass; a crasher already in it is dropped"
