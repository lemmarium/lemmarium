# Protocol Specifications, Formal Proofs & Golden Test Vectors

Lemmarium's normative specification suite (**`v1.0.0-rc.17`**) lives in [`specs/`](specs/README.md) and consists of five technical specifications, byte-locked cross-language golden test vectors, a zero-dependency Lean 4.36.0 formal proof library, and empirical hardware benchmarks.

---

## 1. Five Normative Technical Specifications (`SPEC-01` – `SPEC-05`)

| Document | Normative Scope |
| :--- | :--- |
| **[`SPEC-01-PROTOCOL.md`](specs/SPEC-01-PROTOCOL.md)** | Cryptographic agility (17 signing domains, `ML-DSA-44` / `Ed25519` / `BLS12-381`), strict RFC 8949 Canonical CBOR, 39 protocol tags, Fast/Slow dual-track consensus & Tendermint-Lite BFT, four 256-bit JMT state trees, 16-level goal trees & Mode-2 attribution, `0x03` in-place healing, dual-channel dynamic fees, and anti-Sybil bonding |
| **[`SPEC-02-LEAN-VERIFIER.md`](specs/SPEC-02-LEAN-VERIFIER.md)** | Lean 4.36.0 Reference Oracle, interpolation-aware lexical canonicalizer, static pre-screen, `PROP_ONLY` / `SLIM_ROUTE_C` `Stub.lean` export with `Kernel.isDefEq` soundness wall, `bwrap + lmr-seccomp-v1 + cgroup v2` (`6 GiB` RSS) hard sandbox, `Shadow Mode` multi-kernel differential auditing, and frozen `harness-protocol-v1` |
| **[`SPEC-03-SYNC-STORAGE-RPC.md`](specs/SPEC-03-SYNC-STORAGE-RPC.md)** | `iroh` QUIC BBRv3 P2P networking, dual-isolated Gossip topics, `16+4` Cauchy RS-FEC S2d block distribution, SQLite ACID persistence, authenticated `consensus.wal`, Archive DA `32 MiB` Sector DRG + Sloth-256 PoRep, and stateless 5-block spot audits |
| **[`SPEC-04-OPS-GOVERNANCE.md`](specs/SPEC-04-OPS-GOVERNANCE.md)** | Certified hardware baseline & `doctor --bench`, multisig Stripped Mathlib foundation packaging & atomic installation, multi-party zero-secret genesis ceremony, coinless 1-node-1-vote 80% blind-tally LIP governance, and Layer-3 emergency social recovery (`recovery.toml`) |
| **[`SPEC-05-RPC-AND-CLIENT.md`](specs/SPEC-05-RPC-AND-CLIENT.md)** | 11 `O(1)` / bounded Public JSON-RPC 2.0 / WS methods (including `lmr_getPeers`), static sharded `GoalBundle / StubBundle` trustless catalog faucet, loopback-isolated `127.0.0.1` Admin RPC, and `lemmarium-cli` light-client specification |

---

## 2. Zero-Dependency Lean 4.36.0 Formal Proof Library (`specs/formal/`)

All six critical deterministic state machines of the protocol are machine-checked in pure Lean 4.36.0 (**zero third-party dependencies, 97 core theorems, `0 sorry`**):

- **BFT Quorum Intersection & Liveness** ($W \ge 3f + 1 \implies 2Q(W) - W \ge f + 1$: no double finality at the same height, and slashable evidence is always extractable);
- **1D VRF Permutation Invariance** (all $n!$ candidate orderings produce identical seat assignments);
- **Fast-Path Blind Committee Anti-Plagiarism & Monotonic Expansion**;
- **Cut-DAG `0x03 PROOF_PATCH` Taint Fixpoint & Acyclic Self-Healing**;
- **Mode-2 16-Level Recursive Cross-Route Attribution**: exact `1 lemma` conservation and zero `u128` overflow;
- **Goal-Race Total Order (`cand_key`) & Curve-A Ratchet Deposit Monotonicity**.

See [`specs/formal/README.md`](specs/formal/README.md) for module details and verification commands.

---

## 3. Locked Golden Test Vectors & Empirical Benchmarks

- **Cross-Language Golden Test Vectors**: [`specs/spec-vectors/golden_vectors.json`](specs/spec-vectors/golden_vectors.json)
  - Locked SHA-256: `f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`
  - Covers Canonical CBOR encoding, 17-domain signing preimages, JMT state roots, RS-FEC encoding, 1D VRF, Mode-2 settlement, and Sloth-256 delay encoding—verified jointly by the Rust test suite and the independent Python checker (`specs/spec-vectors/verify_vectors.py`).
- **Empirical Performance Report**: [`specs/experiment.md`](specs/experiment.md)
  - Documents 100-hop deep `Stub.lean` cold replay over Stripped Mathlib (`14.19 s`), heavy proof elaboration & sandbox RSS curves, `3.98 MiB` full-block S2d propagation across 6 continents under `1,000 ms` RTT / `5%` packet loss (`P99 4.46–5.92 s`), and Sloth-256 sealing plus `3 µs` witness spot checks.

---

## 4. Verify Whole-Repo Consistency Locally

```bash
# 1. Run the locked Rust workspace test suite (including golden vectors & formal parameter alignment)
cargo test --locked --workspace

# 2. Independent Python golden vector verification
python3 specs/spec-vectors/verify_vectors.py

# 3. Verify no_std core crates compile cleanly to WebAssembly
cargo check --locked -p lemmarium-crypto -p lemmarium-protocol --target wasm32-unknown-unknown

# 4. Verify golden vector byte digest
sha256sum specs/spec-vectors/golden_vectors.json
```
