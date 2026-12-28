# `lemmarium`

Core Rust workspace for the **Lemmarium** protocol, locked to `lemmarium-specs` tag **`spec-v1.0.0-rc14`** (`spec-vectors/golden_vectors.json` SHA-256 `34c73d4b4211300ea5476c25b0c54acd1eacf57649be6b3f5472e624c6e0c89b`).

## Workspace Layout (M1 Baseline)

- [`crates/lemmarium-crypto`](crates/lemmarium-crypto): `#![no_std] + alloc` crypto-agility primitives — SHA-256, `Ed25519` (`verify_strict`), `ML-DSA-44` (NIST FIPS 204 pure Rust, zero `unsafe`), and `BLS12-381` RFC 9380 (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, pure Rust default + optional `blst-backend` feature for Linux production).
- [`crates/lemmarium-protocol`](crates/lemmarium-protocol): `#![no_std] + alloc`, zero `async` / `tokio` / IO / clock / RNG pure deterministic core — hand-written strict RFC 8949 §4.2.1 Canonical CBOR, 39 protocol tags, 17 signature domains, `BlockHeader` (`≤ 512 B`) / `BlockBody` (`≤ 4,177,408 B`) separation, 256-bit path-compressed Binary SMT/JMT + static flat Merkle, S2d `16+4` Cauchy RS-FEC over `GF(2^8)/0x11D`, Channel A/B Option A (`U_tr_eff`) & Delta economics, Mode-2 `10^12` recursive cross-route settlement, Scheme A2 1D VRF & BFT safety, `0x03` Patch DAG, Lean 4.36.0 interpolation-stack canonicalizer, and synchronous `StateView` trait. Compiles cleanly to `wasm32-unknown-unknown`.

## Verification

```bash
cargo test --workspace
cargo check -p lemmarium-crypto -p lemmarium-protocol --target wasm32-unknown-unknown
```

## License

Dual-licensed under `Apache-2.0 OR MIT`.
