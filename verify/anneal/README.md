# Anneal Formal Verification Units (`verify/anneal`)

This directory holds machine-checked Lean 4 / MIR formal verification proofs verified by [`cargo-anneal`](https://github.com/google/anneal) against unmodified `yip` Rust source files.

## Verified Units

| Unit | Target Rust Function | MIR Profile | Specification |
|---|---|---|---|
| `gf256-add` | `crates/yip-transport/src/gf256.rs::add` | v1 | Exact `GF(2^8)` addition (`BitVec.xor`), total termination |
| `pmtu-max-mss` | `crates/yip-transport/src/pmtu.rs::max_mss_for_mtu` | v2 | Exact saturating IPv4 (`mtu - 40`, floor `536`) and IPv6 (`mtu - 60`, floor `1220`) MSS clamp, frame-preserving |
| `pmtu-csum-update` | `crates/yip-transport/src/pmtu.rs::update_csum_16` | v2 | Exact RFC 1624 Eq. 3 one's-complement incremental TCP checksum update (`mod 65535`, `-0` normalized to `0xFFFF`), frame-preserving |
| `replay-window-bitmask` | `crates/yip-crypto/src/replay_math.rs::bit_mask` | v1 | Exact 64-bit replay window bitmask (`1 << (counter % 64)`), total termination |
| `dns-compression-ptr` | `crates/yip-dns/src/name_ptr.rs::checked_compression_target` | v1 | Exact RFC 1035 §4.1.4 compression-pointer validation (tag `0xC0`, jump bound `< 16`, header protection `>= 12`, strict backward progress `< pos`), total termination |

## Running Locally

```bash
# Install cargo-anneal and its Lean/MIR toolchain once
cargo install cargo-anneal --version 0.2.0-alpha.19 --locked
cargo-anneal setup

# Verify all units and assert untainted Receipt v3 (`status == "selected_unit_verified"`, `taint_reasons == []`)
./verify/anneal/run-anneal.sh
```

CI runs `./verify/anneal/run-anneal.sh` via `.github/workflows/anneal.yml`. On GitHub's `ubuntu-24.04` runners `cargo-anneal` elaborates in the `linux_landlock_seccomp` sandbox, and the script fails any receipt that reports a different `elaboration_sandbox`. Set `ANNEAL_EXPECTED_SANDBOX` to the value your machine reports (e.g. `linux_bwrap`) to run it locally.

The script verifies every directory here that has a `request.json`, so a new unit runs without being listed anywhere.

## Targets from #490 that cargo-anneal cannot verify yet

Issue #490 also lists `yip-wire`, `yip-obf`, the `yip-io` ring math and the
`yip-transport` FEC bitset. `cargo-anneal 0.2.0-alpha.19` cannot verify any of
them as unmodified source:

- The `--manifest-path` shortcut refuses any crate with normal dependencies or a
  `[lints]` table. The `--request` / `verify rustc` path compiles one crate from
  its own files and has no way to pass `--extern`, so every file it captures must
  build with only `core`/`std`.

| Target | Why it is not eligible (probed with a `--request` capture) |
|---|---|
| `crates/yip-wire/src/lib.rs` (`read_header`, `write_header_fields`, `xor_in_place`) | rustc in capture: unresolved `siphasher`, `subtle`, `thiserror`. `fragment.rs` needs `crate::WireError` from `lib.rs`, so it cannot be captured alone either. |
| `crates/yip-obf/src/lib.rs` (`XorShift64`, `peek_header`, `deobfuscate`) | rustc in capture: unresolved `blake3`, `getrandom`, `rand_core`, `enum_map`, `maybenot`, `maybenot_machines` (`daita.rs` is a module of `lib.rs`, so neither file builds alone). |
| `crates/yip-io/src/spsc.rs` ring index math (`head & (CAP - 1)`, `head.wrapping_sub(tail)`) | rustc in capture: unresolved `crossbeam_utils` (`CachePadded`). The index math is also inline in `push`/`pop`, which use atomics and `UnsafeCell<MaybeUninit<T>>`; Profile v2 has no atomics or aliasing model. Miri and Loom (`loom_spsc`) cover it instead. |
| `crates/yip-transport/src/fec.rs` `is_seen` / `mark_seen` (the `ObjState::seen_mask` bitset) | rustc in capture: unresolved `crate::rs`, and `FlowParams` and other items come from sibling modules through the crate root. Capturing the whole `yip-transport` crate instead would need `--extern` for `rustc-hash`, `zeroize` and `yip-verify`, which the request format has no field for. Miri runs the bitset tests instead. |

To bring one of these under Anneal, move the pure function into a module that
imports nothing outside `core`/`std`, like `gf256.rs` and `pmtu.rs`. Then add a
unit directory with a `request.json` (`run-anneal.sh` finds it), and add its
source file to the `paths:` filters in `.github/workflows/anneal.yml`.
