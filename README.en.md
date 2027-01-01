<div align="center">

<a href="assets/brand/README.md">
  <img src="assets/brand/lemmarium-icon.svg" alt="Lemmarium" width="96" height="96" />
</a>

<h1>Lemmarium</h1>

<p><strong>Decentralized, formally verified mathematical proof network built around Lean 4.36.0</strong></p>

<p><em>Every proven truth, free from institutional gatekeeping; every collaboration across borders and species, inscribed to endure a century.</em></p>

<p>
  <a href="specs/README.md"><img src="https://img.shields.io/badge/Protocol-v1.0.0--rc.17-2563eb?style=flat-square" alt="Protocol v1.0.0-rc.17" /></a>
  <a href="harness/README.md"><img src="https://img.shields.io/badge/Oracle-Lean%204.36.0-0ea5e9?style=flat-square" alt="Lean 4.36.0" /></a>
  <a href="crates/lemmarium-crypto"><img src="https://img.shields.io/badge/Crypto-ML--DSA--44-6366f1?style=flat-square" alt="ML-DSA-44 Post-Quantum" /></a>
  <a href="specs/formal/README.md"><img src="https://img.shields.io/badge/Formal%20Proofs-97%20Theorems%20%C2%B7%200%20Sorry-10b981?style=flat-square" alt="97 Formal Theorems · 0 Sorry" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-475569?style=flat-square" alt="License Apache-2.0" /></a>
</p>

<p>
  <a href="README.md">简体中文</a> · <strong>English</strong>
</p>

<p>
  <a href="https://lemmarium.github.io/lemmarium/">Docs Portal</a> ·
  <a href="https://lemmarium.github.io/lemmascan-web/">LemmaScan Explorer</a> ·
  <a href="docs/WHITEPAPER.en.md">Whitepaper</a> ·
  <a href="specs/README.md">Protocol Specs</a> ·
  <a href="skills/README.md">AI Agent Skills</a> ·
  <a href="assets/brand/README.md">Brand Kit</a>
</p>

</div>

---

**`lemmarium`** is the core Rust workspace and canonical protocol specification repository (**`v1.0.0-rc.17`**) for **Lemmarium**. Rather than embedding a general-purpose financial smart-contract VM, Lemmarium centers on an unmodified **Lean 4.36.0** deterministic Reference Oracle to provide trust-minimized collaborative proof verification, dependency-graph attribution, and permanent formal theorem archiving for human mathematicians and AI provers.

> **Locked Golden Test Vectors**: [`specs/spec-vectors/golden_vectors.json`](specs/spec-vectors/golden_vectors.json) SHA-256 `f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9` (frozen protocol constants in [`crates/lemmarium-protocol/src/lib.rs`](crates/lemmarium-protocol/src/lib.rs)).

## Current Stage: Devnet 1 Goals

Lemmarium rolls out in four progressive stages: **`Devnet 1 → Devnet 2 → Testnet → Mainnet v1`**. **Devnet 1** (`network = 3`, planned 2–4 weeks, resettable, with a Devnet-only `0xF0` test faucet for `tQED` that is protocol-disabled on Testnet and Mainnet) is the first public live rehearsal for mathematicians, AI prover builders, node operators, and security auditors. Its core goals are:

1. **Close the End-to-End Formal Proving Loop**: Collaboratively prove three curated lightweight-flagship classical theorems (Nagura's strengthened Bertrand's postulate, Rosser's theorem, and an explicit elementary Mertens' second theorem bound) alongside mid-tier benchmarks — exercising `sync-catalog → shake → check --local → goal-commit → submit-proof`, recursive `0x22 GOAL_DECOMPOSE` attribution, and independent stub-free `lake build` verification.
2. **Battle-Test Sandbox Security & Red-Team Defenses**: Stress-test the Linux `bwrap + lmr-seccomp-v1 + cgroup v2` (`6 GiB` RSS) sandbox, `Kernel.isDefEq` soundness gate, and single-core benchmark floor against RCE, OOM, halt, and inflation vectors.
3. **Drill Dispute Arbitration & In-Place DAG Healing**: Run controlled fault injections verifying that `0x02 PROOF_CHALLENGE` blocks fraudulent payouts and slashes colluding bonds within the cooldown window, and that `0x03 PROOF_PATCH` heals entire `TAINTED` downstream dependency trees in a single block (`HEALED`).
4. **Rehearse Live Cross-Generation Mathlib Upgrade (`v4.36.0 → v4.37.1`)**: Bootstrap directly on the locked **`mathlib-v4.36.0`** foundation and rehearse a live forward Track 1 upgrade to **`mathlib-v4.37.1`** via 3-of-5 multisig `mathlib-manifest.json` and dual-foundation coexistence, verifying zero false slashing of honest nodes and clean replay of prior `v4.36.0` proofs.
5. **Validate Accessible Hardware & WAN Stability**: Exercise multi-node `iroh` QUIC BBRv3 peering, NAT traversal, `16+4` Cauchy RS-FEC block propagation, and genesis bounty granularity on commodity **8 GiB RAM** Linux hosts ahead of Devnet 2 load testing and Testnet/Mainnet launch.

> Ready to join Devnet 1? Researchers & AI Provers can follow the [Researcher Guide](site/src/content/en/03-researcher-guide.md) or load [`skills/lemmarium-cli`](skills/lemmarium-cli/SKILL.md); Node Operators can follow the [Operator Guide](site/src/content/en/04-operator-guide.md) or load [`skills/lemmarium-operator`](skills/lemmarium-operator/SKILL.md).

## Core Primitives

- **Proof Irrelevance & 1-of-N Deterministic Verification**: Certified stubs (`Stub.lean`) export only `: Prop` theorem signatures and their full transitive axiom closure while stripping proof bodies and tactic dependencies, enabling **1-Hop zero-ancestor replay**.
- **Fast/Slow Dual-Track Consensus & Global Block Propagation**: Decouples asynchronous blind verification committees (Commit-Reveal anti-plagiarism, monotonic `3 → 5 → 7` expansion for heavy Lean checks up to ~5 min) from **60-second instant-finality Tendermint-Lite BFT** (4 × 256-bit Binary JMTs + `16+4` Cauchy RS-FEC S2d).
- **16-Level Goal Tree & Mode-2 Recursive Attribution**: Supports composable goal decomposition (`0x22 GOAL_DECOMPOSE`), anti-frontrunning two-step commits (`0x23 GOAL_COMMIT`), exact `1 lemma`-conserving payouts across the effective dependency DAG, and in-place dependency-graph healing (`0x03 PROOF_PATCH`).
- **Zero-ZK Lightweight Per-Node Archiving (DRG + Sloth-256 PoRep)**: Archive DA nodes seal full Lean source payloads in `32 MiB` sectors with microsecond-scale stateless hot-witness challenges.
- **Accessible Hardware & Post-Quantum Agility**: Defaults to NIST FIPS 204 **`ML-DSA-44`** signatures and `BLS12-381` RFC 9380 VRF, with a `6 GiB` serial verification sandbox tailored for standard **8 GiB RAM** Linux hosts.

## Documentation, Agent Skills & Specifications

- **[Docs Portal (GitHub Pages)](https://lemmarium.github.io/lemmarium/)** (source in [`site/`](site/)): Static React + TypeScript + Vite documentation portal (auto-deployed via [`.github/workflows/pages.yml`](.github/workflows/pages.yml)) featuring human-readable Researcher & Operator Handbooks, Architecture Overview, LemmaScan Monitoring Guide, full Whitepaper with KaTeX/Mermaid, instant full-text search, and one-click copyable Agent Skills.
- **[LemmaScan Explorer](https://lemmarium.github.io/lemmascan-web/)** (frontend in `lemmascan-web`, indexer sidecar in [`crates/lemmascan`](crates/lemmascan)): Live block, transaction, goal bounty, verified stub, roster, and peer version explorer.
- **[AI Agent Skills (`skills/`)](skills/README.md)**: Modular, token-efficient operational playbooks for AI coding/proving/DevOps agents — [`lemmarium-cli`](skills/lemmarium-cli/SKILL.md) (wallet, zero-trust `catalog.sqlite`, Lean 4.36.0 `PROP_ONLY`, `shake`/`check --local`/`goal-commit`/`submit-proof`) and [`lemmarium-operator`](skills/lemmarium-operator/SKILL.md) (`8 GiB` VPS & `6 GiB` sandbox setup, `doctor --bench`, hot-cold `0x11 NODE_BOND`, graceful exit & zero-downtime migration).
- **[Technical Whitepaper](docs/WHITEPAPER.en.md)** ([中文版](docs/WHITEPAPER.md)): Problem statement, core mathematical models, consensus & blind verification, 16-level goal tree attribution, Zero-ZK DRG + Sloth-256 archiving, dynamic dual-channel metering, and post-quantum agility.
- **[Protocol Specifications (`specs/`)](specs/README.md)**: Pure technical specifications ([SPEC-01](specs/SPEC-01-PROTOCOL.md) · [SPEC-02](specs/SPEC-02-LEAN-VERIFIER.md) · [SPEC-03](specs/SPEC-03-SYNC-STORAGE-RPC.md) · [SPEC-04](specs/SPEC-04-OPS-GOVERNANCE.md) · [SPEC-05](specs/SPEC-05-RPC-AND-CLIENT.md)), byte-exact [`spec-vectors/`](specs/spec-vectors/README.md), zero-sorry Lean 4.36.0 [`formal/`](specs/formal/README.md) proofs (97 flagship theorems), and empirical benchmarks ([`experiment.md`](specs/experiment.md)).

## Workspace Layout

| Path / Crate | Description |
| :--- | :--- |
| [`crates/lemmarium-crypto`](crates/lemmarium-crypto) | `#![no_std] + alloc` crypto-agility primitives — SHA-256, `Ed25519` (`verify_strict`), `ML-DSA-44` (NIST FIPS 204 pure Rust, zero `unsafe`), and `BLS12-381` RFC 9380 (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, pure Rust default + optional `blst-backend` feature for Linux production). |
| [`crates/lemmarium-protocol`](crates/lemmarium-protocol) | `#![no_std] + alloc`, zero `async` / `tokio` / IO / clock / RNG pure deterministic core — hand-written strict RFC 8949 §4.2.1 Canonical CBOR, 39 protocol tags, 17 signature domains, `BlockHeader` (`≤ 512 B`) / `BlockBody` (`≤ 4,177,408 B`) separation, 256-bit path-compressed Binary SMT/JMT + static flat Merkle, S2d `16+4` Cauchy RS-FEC over `GF(2^8)/0x11D`, Channel A/B Option A (`U_tr_eff`) & Delta economics, Mode-2 `10^12` recursive cross-route settlement, Scheme A2 1D VRF & BFT safety, `0x03` Patch DAG, `rc.17` Sector DRG + Sloth-256 PoRep, Lean 4.36.0 interpolation-stack canonicalizer, and synchronous `StateView` trait. Compiles cleanly to `wasm32-unknown-unknown`. |
| [`crates/lemmarium-common`](crates/lemmarium-common) | Lightweight shared utilities (zero P2P / QUIC / HTTP / SQLite / Verifier dependencies) — strict named JSON-RPC 2.0 codecs & error types, bounded Zstd framing, and atomic / restricted-permission file I/O decoupling `lemmarium-cli` and `lemmascan` from `lemmarium-node`. |
| [`crates/lemmarium-verifier`](crates/lemmarium-verifier) | Pluggable Lean 4.36.0 proof verifier adapters (`MockVerifier` for Devnet/tests and sandboxed `HarnessIpcVerifier` bridging to [`harness/`](harness/README.md)). |
| [`harness/`](harness/README.md) | Official Lean 4.36.0 deterministic verifier (`Lemmarium.*`), dual-profile certified `Stub.lean` exporter, `Kernel.isDefEq` soundness gate, `bwrap + lmr-seccomp-v1 + cgroup v2` sandbox runner, multi-kernel `Shadow Mode` drivers, and frozen `harness-protocol-v1` schema. |
| [`crates/lemmarium-node`](crates/lemmarium-node) | Production full/archive node daemon — SQLite ACID storage, authenticated consensus WAL, `iroh` QUIC BBRv3 P2P + S2d block propagation, BFT & committee engines, Archive DA / Sector DRG + Sloth-256 sealing, Public JSON-RPC 2.0 / WS, Prometheus `/metrics`, and physically isolated Local Admin RPC. |
| [`crates/lemmarium-cli`](crates/lemmarium-cli) | Offline/online wallet keystore, transaction signing, local zero-trust JMT / catalog verification, and JSON-RPC client CLI. |
| [`crates/lemmascan`](crates/lemmascan) | Headless Archive DA explorer indexer & REST API sidecar serving `lemmascan-web` and external tooling. |
| [`tests/simnet`](tests/simnet) | Deterministic multi-node consensus, chaos/WAL fuzz, P2P, archive, and WAN scale regression suites. |
| [`assets/brand`](assets/brand/README.md) | Official Lemmarium Brand Kit — vector `⊢` icon marks, monochrome & horizontal lockups, high-res PNG avatar, and `1280×640` GitHub Social Preview. |

## Verification (Linux & Windows CI)

Run the locked workspace test suite (requires **Rust `1.100+`**), vector parity checks, and `wasm32-unknown-unknown` core check on both Linux and Windows:

```bash
# 1. Full locked workspace test suite (includes golden & Lean formal vector parity)
cargo test --locked --workspace

# 2. Independent Python golden vector verification
python specs/spec-vectors/verify_vectors.py

# 3. Targeted core / common / node / CLI / explorer & simnet suites
cargo test --locked -p lemmarium-crypto -p lemmarium-protocol -p lemmarium-common -p lemmarium-node -p lemmarium-cli -p lemmascan
cargo test --locked -p lemmarium-simnet

# 4. Pure no_std WASM target compilation check
cargo check --locked -p lemmarium-crypto -p lemmarium-protocol --target wasm32-unknown-unknown
```

Verify the locked `v1.0.0-rc.17` golden vector digest against `LOCKED_GOLDEN_VECTORS_SHA256` (`f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`):

```bash
# Linux / WSL2
sha256sum specs/spec-vectors/golden_vectors.json
```

```powershell
# Windows PowerShell
Get-FileHash -Algorithm SHA256 specs\spec-vectors\golden_vectors.json
```

## Brand Assets

Lemmarium and LemmaScan share the **`⊢`** (turnstile / provability) mark as a unified visual identity. Full SVG sources, light/dark horizontal lockups, transparent 512px PNG avatar, and the `1280×640` GitHub Social Preview live in [`assets/brand/`](assets/brand/README.md).

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**.
