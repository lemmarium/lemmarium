# Lemmarium Documentation

> **Let every proved truth stand without institutional endorsement; let every collaboration across borders and species leave an inscription verifiable for centuries.**

**Lemmarium** (protocol baseline `v1.0.0-rc.17`) is a decentralized protocol purpose-built for **formal mathematical collaboration, deterministic machine verification, and permanent source archiving**. Rather than embedding a general-purpose Turing-complete smart-contract VM, it centers on **Lean 4.36.0** as its sole deterministic verification oracle, focusing network compute, bandwidth, and storage on a shared public infrastructure of formalized theorems for humans and AI alike.

---

## Quick Start by Role

| Your Role | Recommended Path | What You Will Accomplish |
| :--- | :--- | :--- |
| **Mathematician / AI Prover** | [Researcher & AI Prover Guide](#/guide/researcher) | Install `lemmarium-cli`, sync a trustless `catalog.sqlite`, verify Lean 4.36.0 proofs offline with `shake` / `check --local`, and claim bounties with front-running protection |
| **Validator / Archive Operator** | [Node Operator & Staking Guide](#/guide/operator) | Deploy the `471.8 MiB` Mathlib foundation on an 8 GiB+ Linux server, pass `doctor --bench`, join with hot/cold-separated `0x11 NODE_BOND`, and migrate hardware cleanly |
| **Explorer & Infra Deployer** | [LemmaScan & Monitoring Guide](#/guide/explorer) | Run the headless `lemmascan` API sidecar, configure Caddy TLS reverse proxy & Prometheus alerts, and host the static `lemmascan-web` SPA |
| **AI Agent Developer** | [Agent Skills Integration Guide](#/skills) | Plug the modular `lemmarium-cli` and `lemmarium-operator` `SKILL.md` files into Claude Code, Codex, Cursor, or OpenClaw |
| **Protocol Researcher / Auditor** | [Technical Whitepaper](#/whitepaper) · [Specs & Formal Proofs Index](#/specs) | Study the complete mathematical derivations, `SPEC-01..05`, locked golden test vectors, and 97 zero-`sorry` Lean 4.36.0 formal proofs |

### Live Public Devnet Endpoints (Ready Out of the Box)

- **Public RPC / WebSocket**: `https://devnet-api.lemmarium.org` (built-in default for `lemmarium-cli`; no `--rpc` flag needed)
- **LemmaScan Block Explorer**: [lemmarium.github.io/lemmascan-web](https://lemmarium.github.io/lemmascan-web/) (connects to `https://devnet-scan.lemmarium.org` by default; browse live blocks, 92 official bounties, and the validator roster)
- **Genesis Bundle & Mathlib Mirror (R2)**: `https://r2.lemmarium.org/networks/devnet/` · `https://r2.lemmarium.org/mathlib/v4.36.0/`

---

## Six Core Primitives

1. **Proof Irrelevance & Certified Stubs (`Stub.lean`)**: Exports only `: Prop` type signatures and full transitive axiom closures (stripping proof bodies and tactic dependencies). Cold replay of a 100-hop dependency chain takes just `14.19 s`, delivering **1-Hop zero-ancestor recomputation** and **1-of-N deterministic soundness**.
2. **Fast/Slow Dual-Track Consensus**: Completely decouples the asynchronous blind verification committee (`m = 3, k = 2`, two-step Commit-Reveal anti-plagiarism, monotonic `3 → 5 → 7` expansion handling heavy Lean checks up to ~5 minutes) from **60-second instant-finality Tendermint-Lite BFT** (four 256-bit Binary JMTs + `16+4` Cauchy RS-FEC S2d global propagation).
3. **16-Level Goal Trees & Mode-2 Cross-Route Attribution**: Supports recursive goal decomposition (`0x22 GOAL_DECOMPOSE`, validating the curried bridge theorem $Q_1 \to \dots \to Q_m \to P$ on the spot), MEV-resistant two-step commitments (`0x23 GOAL_COMMIT`), and `1 lemma`-exact cross-route payout conservation traced along effective dependencies.
4. **Independent Review Court & In-Place DAG Healing (`0x03 PROOF_PATCH`)**: High-value bounties carry cooling periods and a 5-of-4 independent review court; once a tainted root is replaced by a valid proof with an identical exported interface hash, the entire tainted downstream dependency subtree automatically transitions to `HEALED` in a single block.
5. **Zero-ZK Lightweight Per-Node Archiving (DRG + Sloth-256 PoRep)**: Archive DA nodes seal full Lean source code into node-unique `32 MiB` sectors using depth-robust graphs and sequential delay encoding, verified every 5 blocks via stateless `3 µs` witness audits.
6. **Low Hardware Barrier, Post-Quantum Agility & Coinless Governance**: Single-lane serial verification by default (`node.json` `verifier.verify_lanes = 1`, `MemoryMax=6G`, `512 MiB` hot cache) runs smoothly on an ordinary **8 GiB RAM** Linux VPS; defaults to NIST FIPS 204 **`ML-DSA-44`** post-quantum signatures and coinless 1-active-node-1-vote 80% blind-tally governance.

---

## Key Protocol Parameters (`v1.0.0-rc.17`)

| Parameter | Normative Value | Notes |
| :--- | :--- | :--- |
| **Reference Oracle** | Official unmodified **Lean `v4.36.0`** | Single-threaded synchronous mode `-j 1 -DElab.async=false` |
| **Foundation Package (Stripped Mathlib)** | `471.8 MiB` (`.tar.zst`) → `2.14 GiB` | `.olean.private` stripped; 36,583-file Merkle root locked |
| **Genesis Export Profile (`export_profile`)** | `0` (`PROP_ONLY`) | Exports only `1..=128` public `: Prop` theorems/lemmas per module |
| **Monetary Unit** | `1 QED = 1,000,000,000 lemma` | All on-chain amounts and fees use exact `u64` integer `lemma` |
| **Block Cadence & Finality** | **60 s / block** · Instant Finality | Tendermint-Lite BFT, `W ∈ {4, 5}`, zero probabilistic forks |
| **Default Sandbox Resource Wall** | Single lane `6 GiB` RSS · `verify_lanes = 1` | Hard isolation via `bwrap + lmr-seccomp-v1 + cgroup v2` |
| **Node Bond Floor (`0x11 NODE_BOND`)** | Genesis floor `25 QED` | Pure anti-Sybil economic bond; refunded 24 h after graceful leave |
| **Single-Core Benchmark Floor (`doctor --bench`)** | `≤ 2,449 ms/CU` | Target reference baseline `2,041 ms/CU` |
| **Default Signature Scheme** | **`ML-DSA-44`** (Ed25519 retained for agility) | 17 strictly separated signing domains + per-block RFC 9380 `BLS12-381` VRF |
| **Golden Test Vector SHA-256** | `f8fc1638...81ba6b9` | Byte-for-byte locked across Rust, Python, and Lean |
