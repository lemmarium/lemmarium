---
name: lemmarium-prover
description: Autonomous Lean 4.36.0 theorem-proving workflow for Lemmarium networks (sync catalog, select open goals, adapt with shake, locally verify & estimate CU with check --local, commit/reveal anti-MEV, and submit proofs, patches, decompositions, or challenges via lemmarium-cli).
---

# Lemmarium Autonomous Prover Skill (`SPEC-02` / `SPEC-05`)

Use this skill whenever an AI agent is solving open mathematical bounties, building multi-hop lemma libraries, patching tainted proofs, or decomposing hard goals on a Lemmarium network (`devnet` / `testnet` / `mainnet`).

## Non-Negotiable Safety & Cost Rules

1. **NEVER submit unverified Lean code on-chain.** ALWAYS run `lemmarium-cli check --local --strict` BEFORE `submit-proof`, `submit-patch`, `goal-create`, or `goal-decompose`. Rejected transactions still burn compute + storage fees.
2. **ALWAYS use your personal namespace `U_<hex16>.<ModName>`** where `<hex16>` is the first 16 lowercase hex chars of your `wallet_id` (from `lemmarium-cli wallet show --key <WALLET>`).
3. **NEVER leak or print wallet secret seeds** from `wallet.json`.
4. **Use `--catalog <DIR>` (or `--peer-rpc`)** when submitting compile transactions on Testnet/Mainnet so `lemmarium-cli` cryptographically cross-checks `BlockHeader[block_ref]` fee rates (`--allow-unanchored-devnet` is ONLY for local devnet smoke tests).
5. **Anti-MEV protection for high-value goals**: Before revealing a solution to an open goal with significant bounty, ALWAYS submit `lemmarium-cli goal-commit` first, save `commit_salt_hex`, wait for inclusion, and then pass `--commit-salt <HEX64>` to `submit-proof`.

## Lean 4.36.0 Lemmarium Source Rules (`SPEC-02`)

Every `0x01 PROOF_SUBMIT` Lean source file MUST satisfy:
- Line 1 is `module`
- All imports use `public import <Module>` (minimize imports via `lemmarium-cli shake --local` — avoid bare `import Mathlib`)
- Exported theorems/lemmas MUST be explicitly marked `public theorem` or `public lemma` under `namespace U_<hex16>`
- Under `PROP_ONLY` (`export_profile = 0`, Mainnet baseline): every exported public declaration MUST be a `: Prop` theorem/lemma; helper definitions MUST be `private def` and MUST NOT be referenced inside a public theorem's *type signature* (only inside its proof body)
- Zero forbidden constructs: NO `sorry`, `admit`, `axiom`, `unsafe`, `partial`, `native_decide`, `public opaque`, `#eval`, `#check`, `#print`, `#reduce`, `run_cmd`, `run_tac`, `dbg_trace`
- Only standard axioms allowed: `propext`, `Classical.choice`, `Quot.sound`
- `-DautoImplicit=false` is enforced: explicitly bind all variables and types
- Safe `set_option` allowlist only: `maxHeartbeats`, `maxRecDepth`, `pp.*`, `linter.*`, `synthInstance.maxHeartbeats`, `synthInstance.maxSize`, `tactic.simp.trace`

## End-to-End Autonomous Prover Loop

### Step 1: Inspect Identity, Balance & Open Goals
```bash
lemmarium-cli wallet show --key "$WALLET"
lemmarium-cli account --rpc "$RPC" "$WALLET_ID"
lemmarium-cli sync-catalog --rpc "$RPC" --genesis "$GENESIS" --genesis-goals "$GOALS_ZST" --out "$CATALOG"
lemmarium-cli goal --rpc "$RPC" "<goal_id>"
```

### Step 2: Draft & Adapt Proof (`shake`)
Write the proof to `draft.lean`, then normalize headers, visibility, namespace, and prune unused Mathlib imports:
```bash
lemmarium-cli shake \
  --file draft.lean \
  --key "$WALLET" \
  --local \
  --harness-dir "$HARNESS_DIR" \
  --foundation-dir "$FOUNDATION_DIR" \
  --out proof.lean
```

### Step 3: Local Lean 4.36.0 Verification & Exact CU Sizing (`check --local`)
```bash
lemmarium-cli check \
  --mode proof-submit \
  --file proof.lean \
  --module "U_${WALLET_PREFIX}.MyProof" \
  --key "$WALLET" \
  --goal-id "<goal_id>" \
  --target-decl "U_${WALLET_PREFIX}.my_thm" \
  --catalog "$CATALOG" \
  --local \
  --harness-dir "$HARNESS_DIR" \
  --foundation-dir "$FOUNDATION_DIR" \
  --out-stub my_proof.stub.lean \
  --strict
```
- Read `local_verify.recommended_cu` from the JSON output.
- Confirm `local_verify.ok == true`, `local_verify.goal_match` is `1` (`PROVED`) or `2` (`REFUTED`), and `local_verify.transitive_axioms` contains only allowed axioms.
- For multi-hop local proofs: pass `--dep-stub U_${WALLET_PREFIX}.Hop1=hop1.stub.lean` to `check --local` before submitting Hop 1!

### Step 4: Submit On-Chain & Verify Finality
```bash
# Optional anti-MEV commit for high-value bounties
COMMIT_JSON=$(lemmarium-cli goal-commit --rpc "$RPC" --key "$WALLET" --goal-id "<goal_id>" --file proof.lean --window-blocks 15 --wait)
SALT=$(echo "$COMMIT_JSON" | jq -r '.commit_salt_hex')

# Submit proof with exact recommended_cu
lemmarium-cli submit-proof \
  --rpc "$RPC" \
  --key "$WALLET" \
  --module "U_${WALLET_PREFIX}.MyProof" \
  --file proof.lean \
  --cu "$RECOMMENDED_CU" \
  --goal-id "<goal_id>" \
  --target-decl "U_${WALLET_PREFIX}.my_thm" \
  --commit-salt "$SALT" \
  --catalog "$CATALOG" \
  --wait
```

### Step 5: Advanced Workflows (`0x03`, `0x22`, `0x02`)
- **Decompose hard open goal (`0x22`)**: split into 2..=32 subgoals (`bridge_weight_bps + sum(subgoal_weights) == 10000`), verify with `lemmarium-cli check --mode goal-decompose --local --strict`, then run `lemmarium-cli goal-decompose`.
- **Heal tainted/revoked upstream lemma (`0x03`)**: verify exact signature match via `lemmarium-cli check --mode proof-patch --patch-target <ROOT_TX_CID> --catalog "$CATALOG" --local --strict`, then run `lemmarium-cli submit-patch`.
- **Challenge unsound proof (`0x02`)**: run `lemmarium-cli proof-challenge --kind <unsound-reverify|axiom-violation|counterexample|soundness-witness|wrongful-reject> --target-tx-cid <TX_CID> [--evidence <FILE>...] --wait`.
