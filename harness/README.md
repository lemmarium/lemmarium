# `lemmarium/harness`

Official Lean 4.36.0 deterministic verifier, dual-profile certified Stub exporter, kernel soundness gate, frozen **`harness-protocol-v1`** schema, two-layer pluggable verifier interfaces, and `MockProofVerifier` for the **Lemmarium** protocol ([`specs/SPEC-02-LEAN-VERIFIER.md`](../specs/SPEC-02-LEAN-VERIFIER.md), locked to **`spec-v1.0.0-rc17`**, `golden_vectors.json` SHA-256 `f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`).

## Dual Export Profiles (`export_profile`)

Controlled by on-chain `ProtocolParams.export_profile` (Track 2 LIP upgradeable):

| `export_profile` | Name | Intended Network | Public Exports (`0x01` / `0x03`) | Internal `private` Helpers |
| :---: | :--- | :--- | :--- | :--- |
| **`0`** | **`PROP_ONLY`** | **Mainnet safe baseline** | `1 ..= 128` public `: Prop` `theorem`/`lemma` (`kind = 1`) only; public `def`/`abbrev`/`structure`/`inductive`/`class`/`instance`/`opaque`/exported `notation` rejected at Priority 1 (`NON_PROP_EXPORT_FORBIDDEN`). | 100% unrestricted (`private def`, `structure`, `by ring`, `omega`, `decide +kernel`, etc. — stripped from Stubs). |
| **`1`** | **`SLIM_ROUTE_C`** | **Devnet experimental / LIP upgrade target** | Full Option A Slim Route C (`theorem`/`lemma`, `def`, `abbrev`, `structure`, `inductive`, `class`, `instance`, `notation`); bans `public opaque`, `autoImplicit`, and inline `by`/`decreasing_by`/`autoParam := by` in public non-theorems & theorem signatures. | 100% unrestricted. |

- **Strict forward compatibility**: Every valid `export_profile = 0` transaction produces byte-identical `Stub.lean`, `exported_decls`, `pe_iface_hash`, and `VerdictHash` under `export_profile = 1`.
- **Kernel Soundness Gate (`Lemmarium.KernelGate`)**: Every emitted `Lemmarium.Stub.tx<cid>.*` axiom is verified 1-to-1 against the original proved `.thmInfo` via Lean C++ **`Lean.Kernel.isDefEq`** before `PASS` is returned.
- **Kernel Module-Origin Axiom Audit (`Lemmarium.AxiomAudit`)**: Every upstream `Lemmarium.Stub.tx<up_cid>.*` axiom is verified fail-closed via `env.getModuleIdxFor?` against `modToCid` across `0x01`, `0x03`, and `0x22`.

## Frozen `harness-protocol-v1` & Two-Layer Pluggable Architecture

All verifier outputs conform strictly to [schema/harness-protocol-v1.schema.json](schema/harness-protocol-v1.schema.json) (`schema_version = "harness-protocol-v1"`):

```text
Layer 1: Node / BFT / SimNet / CLI  <──  ProofVerifier (ABC)
           ├── SandboxProofVerifier   (SPEC-02 §1 canonicalize + §2.1 prescreen -> Layer 2)
           ├── MockProofVerifier      (Zero-Lean cross-platform deterministic mock + fault injection)
           └── ShadowProofVerifier    (SPEC-02 §0 Shadow Mode: primary decides, shadow diffs locally)
                                               │
Layer 2: SandboxProofVerifier       <──  FoundationRegistry + KernelDriver (ABC)
           ├── Lean436SetupJsonDriver    (loader_mode = "setup_json_v436", bwrap + lmr-seccomp-v1 + cgroup v2)
           ├── ExternalNdjsonKernelDriver (Lean 4.36.0 `LeanExport.Basic` 3.1.0 NDJSON -> 5 bundled kernels):
           │     ├── `nanoda_v436`               (Rust `nanoda_bin 0.4.17`, Stripped Mathlib + 1-hop Stub)
           │     ├── `con_ron_v436`              (Rust verified `con-ron --verified`, standard axioms only)
           │     ├── `con_leche_v436`            (Lean verified `con-leche --verified`, standard axioms only)
           │     ├── `leanchecker_paranoid_v436` (C++ `leanchecker-paranoid --from-export`, Stripped Mathlib)
           │     └── `leanchecker_v436`          (C++ `leanchecker --from-export`, Stripped Mathlib)
           ├── LeanPathKernelDriver      (loader_mode = "lean_path", legacy multi-gen slot)
           └── MockKernelDriver          (loader_mode = "mock_v1")
```

### Using `MockProofVerifier` for Block-Production & Networking Tests

`MockProofVerifier` runs natively on **Windows, macOS, and Linux** with zero Lean/WSL dependency:
- **Deterministic honest baseline**: All honest nodes compute byte-identical `VerdictHash` & RFC 8949 `LMR_STUB_IFACE_V3` hashes, with optional simulated compute pacing (`ms_per_cu` / `delay_ms`).
- **Canonical-safe inline directives**: Embed `private def _m : String := "@mock verdict=REJECT reject=1 hb=90000000"` in test transactions (survives `SPEC-02 §1` canonicalization and `PROP_ONLY`).
- **Per-`(node_id, tx_cid)` Byzantine fault table**: Inject node-specific false rejects, `VerdictHash` tampering, `REJECT(6)` OOM/wall-clock kills, or Priority-0 `VerifierInfraError` without altering signed transaction bytes.
- **Unified JSON IPC CLI**: `python3 -m verifier.cli --backend=mock|sandbox|shadow|shadow-nanoda` reads a `harness-protocol-v1` JSON request (`op`: `verify_tx` | `verify_file` | `goal_create` | `subgoal_balance`) on stdin and emits a validated v1 response on stdout (`verify_tx` is the full `lemmarium-node` envelope handling upstream stub compilation and `0x01 GOAL_CLOSE`; `shadow-nanoda` runs official Lean 4.36.0 C++ primary + Rust `nanoda_bin` shadow in parallel isolation).

## Quick Start

```bash
# 1. Native Windows / macOS / Linux (zero Lean required): v1 schema + pluggability + MockVerifier
python3 tests/test_pluggable_and_mock.py --mock-only

# 2. WSL2 / Linux: build Lemmarium.* harness modules against Stripped Mathlib v4.36.0
python3 tools/build_harness.py --mathlib-arts-host ~/lemmanet-m0-wsl/import_arts_host.json

# 3. WSL2 / Linux: run all 6 full verification suites (including Phase-3 & lmr-seccomp-v1 hardening)
python3 tests/test_prop_only.py
python3 tests/test_slim_route_c_redteam.py
python3 tests/test_sandbox_and_vectors.py
python3 tests/test_pluggable_and_mock.py
python3 tests/test_multikernel_redteam.py
python3 tests/test_phase3_security_hardening.py
```

## License

Apache-2.0
