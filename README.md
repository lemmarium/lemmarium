# `lemmarium`

Core Rust workspace (`0.1.0-rc17`) and canonical protocol specifications (**`spec-v1.0.0-rc17`**) for **Lemmarium** — a decentralized, formally verified mathematical proof network built around Lean 4.36.0 (`specs/spec-vectors/golden_vectors.json` SHA-256 `f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`; locked constants in [`crates/lemmarium-protocol/src/lib.rs`](crates/lemmarium-protocol/src/lib.rs)).

## Documentation, Agent Skills & Specifications

- **[Documentation Site (`site/`)](site/)**: Static React + TypeScript + Vite documentation portal (deployed via [`.github/workflows/pages.yml`](.github/workflows/pages.yml) to GitHub Pages) featuring human-readable Researcher & Operator Handbooks, Architecture Overview, LemmaScan Monitoring Guide, full Whitepaper with KaTeX/Mermaid, instant full-text search, and one-click copyable Agent Skills.
- **[AI Agent Skills (`skills/`)](skills/README.md)**: Modular, token-efficient operational playbooks for AI coding/proving/DevOps agents — [`lemmarium-cli`](skills/lemmarium-cli/SKILL.md) (wallet, zero-trust `catalog.sqlite`, Lean 4.36.0 `PROP_ONLY`, `shake`/`check --local`/`goal-commit`/`submit-proof`) and [`lemmarium-operator`](skills/lemmarium-operator/SKILL.md) (`8 GiB` VPS & `6 GiB` sandbox setup, `doctor --bench`, hot-cold `0x11 NODE_BOND`, graceful exit & zero-downtime migration).
- **[Whitepaper (中文)](docs/WHITEPAPER.md)**: Problem statement, core mathematical models, consensus & blind verification, 16-level goal tree attribution, Zero-ZK DRG + Sloth-256 archiving, dynamic dual-channel metering, and post-quantum agility.
- **[Protocol Specifications (`specs/`)](specs/README.md)**: Pure technical specifications ([SPEC-01](specs/SPEC-01-PROTOCOL.md) · [SPEC-02](specs/SPEC-02-LEAN-VERIFIER.md) · [SPEC-03](specs/SPEC-03-SYNC-STORAGE-RPC.md) · [SPEC-04](specs/SPEC-04-OPS-GOVERNANCE.md) · [SPEC-05](specs/SPEC-05-RPC-AND-CLIENT.md)), byte-exact [`spec-vectors/`](specs/spec-vectors/README.md), zero-sorry Lean 4.36.0 [`formal/`](specs/formal/README.md) proofs (97 flagship theorems), and empirical benchmarks ([`experiment.md`](specs/experiment.md)).

## Workspace Layout

- [`crates/lemmarium-crypto`](crates/lemmarium-crypto): `#![no_std] + alloc` crypto-agility primitives — SHA-256, `Ed25519` (`verify_strict`), `ML-DSA-44` (NIST FIPS 204 pure Rust, zero `unsafe`), and `BLS12-381` RFC 9380 (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, pure Rust default + optional `blst-backend` feature for Linux production).
- [`crates/lemmarium-protocol`](crates/lemmarium-protocol): `#![no_std] + alloc`, zero `async` / `tokio` / IO / clock / RNG pure deterministic core — hand-written strict RFC 8949 §4.2.1 Canonical CBOR, 39 protocol tags, 17 signature domains, `BlockHeader` (`≤ 512 B`) / `BlockBody` (`≤ 4,177,408 B`) separation, 256-bit path-compressed Binary SMT/JMT + static flat Merkle, S2d `16+4` Cauchy RS-FEC over `GF(2^8)/0x11D`, Channel A/B Option A (`U_tr_eff`) & Delta economics, Mode-2 `10^12` recursive cross-route settlement, Scheme A2 1D VRF & BFT safety, `0x03` Patch DAG, `rc17` Sector DRG + Sloth-256 PoRep, Lean 4.36.0 interpolation-stack canonicalizer, and synchronous `StateView` trait. Compiles cleanly to `wasm32-unknown-unknown`.
- [`crates/lemmarium-verifier`](crates/lemmarium-verifier): Pluggable Lean 4.36.0 proof verifier adapters (`MockVerifier` for Devnet/tests and sandboxed `HarnessIpcVerifier` bridging to [`harness/`](harness/README.md)).
- [`harness/`](harness/README.md): Official Lean 4.36.0 deterministic verifier (`Lemmarium.*`), dual-profile certified `Stub.lean` exporter, `Kernel.isDefEq` soundness gate, `bwrap + lmr-seccomp-v1 + cgroup v2` sandbox runner, multi-kernel `Shadow Mode` drivers, and frozen `harness-protocol-v1` schema.
- [`crates/lemmarium-node`](crates/lemmarium-node): Production full/archive node daemon — SQLite ACID storage, authenticated consensus WAL, `iroh` QUIC BBRv3 P2P + S2d block propagation, BFT & committee engines, Archive DA / Sector DRG + Sloth-256 sealing, Public JSON-RPC 2.0 / WS, Prometheus `/metrics`, and physically isolated Local Admin RPC.
- [`crates/lemmarium-cli`](crates/lemmarium-cli): Offline/online wallet keystore, transaction signing, local zero-trust JMT / catalog verification, and JSON-RPC client CLI.
- [`crates/lemmascan`](crates/lemmascan): Headless Archive DA explorer indexer & REST API sidecar serving `lemmascan-web` and external tooling.
- [`tests/simnet`](tests/simnet): Deterministic multi-node consensus, chaos/WAL fuzz, P2P, archive, and WAN scale regression suites.

## Verification (Linux & Windows CI)

Run the locked workspace test suite, vector parity checks, and `wasm32-unknown-unknown` core check on both Linux and Windows:

```bash
# 1. Full locked workspace test suite (includes golden & Lean formal vector parity)
cargo test --locked --workspace

# 2. Independent Python golden vector verification
python specs/spec-vectors/verify_vectors.py

# 3. Targeted core / node / simnet consensus & storage suites
cargo test --locked -p lemmarium-crypto -p lemmarium-protocol -p lemmarium-node -p lemmascan
cargo test --locked -p lemmarium-simnet

# 4. Pure no_std WASM target compilation check
cargo check --locked -p lemmarium-crypto -p lemmarium-protocol --target wasm32-unknown-unknown
```

Verify the locked `spec-v1.0.0-rc17` golden vector digest against `LOCKED_GOLDEN_VECTORS_SHA256` (`f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`):

```bash
# Linux / WSL2
sha256sum specs/spec-vectors/golden_vectors.json
```

```powershell
# Windows PowerShell
Get-FileHash -Algorithm SHA256 specs\spec-vectors\golden_vectors.json
```

## License

Dual-licensed under `Apache-2.0 OR MIT`.
