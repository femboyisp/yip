# Anneal Formal Verification Units (`verify/anneal`)

This directory holds machine-checked Lean 4 / MIR formal verification proofs verified by [`cargo-anneal`](https://github.com/google/anneal) against unmodified `yip` Rust source files.

## Verified Units

| Unit | Target Rust Function | MIR Profile | Specification |
|---|---|---|---|
| `gf256-add` | `crates/yip-transport/src/gf256.rs::add` | v1 | Exact `GF(2^8)` addition (`BitVec.xor`), total termination |
| `pmtu-max-mss` | `crates/yip-transport/src/pmtu.rs::max_mss_for_mtu` | v2 | Exact saturating IPv4 (`mtu - 40`, floor `536`) and IPv6 (`mtu - 60`, floor `1220`) MSS clamp, frame-preserving |

## Running Locally

```bash
# Install cargo-anneal and its Lean/MIR toolchain once
cargo install --git https://github.com/google/anneal --locked cargo-anneal
cargo-anneal setup

# Verify all units and assert untainted Receipt v3 (`status == "selected_unit_verified"`, `taint_reasons == []`)
./verify/anneal/run-anneal.sh
```

CI runs `./verify/anneal/run-anneal.sh` with `bubblewrap` (`linux_bwrap` ExecSeal Tier 1 sandbox) via `.github/workflows/anneal.yml`.
