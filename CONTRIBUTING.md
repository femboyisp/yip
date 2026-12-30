# Contributing to yip

Contributions are welcome — code, review, testing, docs, and real-world deployment reports.
yip moves fast; the bar is high on correctness and honesty, relaxed on
everything else. Be kind, be rigorous, have fun.

## Getting set up

Linux, a recent stable Rust toolchain, plus a C toolchain, `cmake`, `clang` and libclang (the
REALITY TLS-mimicry crate links BoringSSL). The commit hooks also need `cargo-deny` and `cargo-shear`.

```sh
git clone https://github.com/femboyisp/yip && cd yip
cargo build --release --workspace
cargo test --workspace            # unit tests
pre-commit install                # runs fmt/clippy/tests/deny/shear/hygiene before each commit
```

## What "passing" means

Before you open a PR, all of these must be green:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The **network-namespace integration tests** need root and exercise both I/O drivers — they
run in CI and are how end-to-end behavior is actually proven. Run the ones near your change:

```sh
sudo bash bin/yipd/tests/run-netns-tunnel.sh "$(pwd)/target/release/yipd"
sudo YIP_USE_URING=1 bash bin/yipd/tests/run-netns-tunnel.sh "$(pwd)/target/release/yipd"
```

> [!WARNING]
> A plain `cargo test --workspace` **skips** the netns tests (they no-op without root), so a
> green unprivileged run is *not* proof the privileged paths work. Run them under `sudo`, or
> rely on the CI `integration` workflow.

## Code style

yip follows a set of [coding
guidelines](https://github.com/mullvad/mullvadvpn-app/blob/main/CODING_GUIDELINES.md):

- The workspace lint set with `-D warnings`. No bare `#[allow]` — use `#[expect(reason = "…")]`.
- No `as` casts for numeric conversion — use `From`/`TryFrom`. (The one exception is the
  enum-discriminant idiom `PacketType::X as u8` for wire serialization.)
- `#![forbid(unsafe_code)]` on every crate except `yip-io` (the packet-I/O layer), `yip-device`
  (TUN ioctls), `yip-verify` (test harness), `yip-ca`, `yip-transport`, `yip-windows` (Win32 named
  pipes, ACLs, SIDs, and Wintun FFI), and `yip-windows-testutil` (Win32 user/group/token test
  helpers). `yip-ca`'s
  library is `#![deny(unsafe_code)]` and only `locked_mem` (the locked memory for its secret
  keys) allows it; its binary is `#![forbid(unsafe_code)]`. `yip-transport` is
  `#![deny(unsafe_code)]`, and only its `rs_simd` module (the SIMD GF(256) kernels and their
  dispatch) may allow it; `tests/unsafe_confinement_test.rs` fails on `unsafe` anywhere else in
  the crate's `src/`, and on `#[path]` or `include!` anywhere in it. Any `unsafe` carries a
  `// SAFETY:` comment, does one unsafe operation per block, and inside an `unsafe fn` still
  needs its own block.
- Pinned dependency versions; `cargo-deny` and `cargo-shear` run in CI.
- Prefer small, focused files and functions. When a file grows unwieldy, splitting it is fair
  game.

## Tests are part of the change

- New behavior needs a test that would fail without it. Boundary conditions especially —
  the mutation-testing job (`cargo-mutants`) will find a `<` that should be `<=` that no test
  distinguishes.
- cargo-mutants only sees tests that run the mutated code **in process**. A test that starts
  the `yipd` binary (`CARGO_BIN_EXE_yipd`) runs a binary without the mutant, so it kills
  nothing in `bin/yipd/src/main.rs`. Code there that talks to the daemon or prints takes an
  injected query and `out`/`err` writers. `run_client_subcommand` passes
  `control::client_query`, stdout and stderr to `client_subcommand`. Unit tests in `main.rs`
  pass a scripted query and `Vec<u8>` buffers, then check the requests and the exact bytes
  (see `cert_renew` and `cli_at`). Keep a binary-level test, such as
  `bin/yipd/tests/cli_subcommands_test.rs`, to pin the output of the real binary. The
  `peer`, `cert` and `fec` subcommands work this way already. Move any other subcommand
  over when you change it (#437).
- Don't weaken or delete an existing test to make a change pass.
- Integration ("money") tests should carry a *positive* witness of the property under test,
  not just "nothing crashed."

## Docs and generated files

Some files are written by a script and checked in CI. Change their source, run the script, and
commit both:

| File | Script |
|---|---|
| Command reference in `docs/02-configuration.md` | `python3 scripts/generate-cli-reference.py` (after `cargo build --workspace`) |
| Benchmark charts, `assets/bench-*.svg` | `python3 crates/yip-bench/generate-graphs.py` |
| `assets/wire-format.svg` | `python3 crates/yip-bench/generate-wire-format.py` |

- `python3 scripts/check-md-links.py` checks every relative link and anchor.
- `cargo test -p yipd --test config_files_test` parses every `yipd` config in the docs.
- A benchmark number needs its raw output committed under `crates/yip-bench/`.

## Pull requests

- Branch off `main`; keep PRs focused. A short description of *what* and *why* beats a long one.
- Reference the issue you're closing. If you found a new problem, file an issue too.
- CI must be green (fmt, clippy, tests, coverage, mutation, the DPI-undetectability gate with its five engines,
  and the netns integration suite). Flaky-under-load netns tests are handled explicitly —
  don't paper over a real failure as flakiness.
- Security-relevant changes: see [`SECURITY.md`](SECURITY.md) before disclosing anything.

## Licensing

yip is [AGPL-3.0-or-later](LICENSE). By contributing you agree your contribution is licensed
under the same terms.
