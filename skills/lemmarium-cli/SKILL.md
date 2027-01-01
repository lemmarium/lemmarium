---
name: lemmarium-cli
description: Autonomous Lean 4.36.0 researcher, wallet, and AI prover workflow for Lemmarium networks via lemmarium-cli — switch built-in network RPCs (devnet default https://devnet-api.lemmarium.org, mainnet https://mainnet-api.lemmarium.org, testnet https://testnet-api.lemmarium.org, local), manage ML-DSA-44 wallets, sync zero-trust catalog.sqlite, query open goals and stubs, adapt proofs with shake, verify locally & estimate CU with check --local --strict, protect bounties with goal-commit, and submit verified proofs on-chain.
---

# Lemmarium CLI Skill (`lemmarium-cli`)

Use this skill when acting as a **researcher, wallet user, or autonomous Lean 4.36.0 prover** interacting with a Lemmarium network (`devnet`, `testnet`, or `mainnet`).

## Hard Rules (Never Violate)

1. **NEVER submit unverified Lean code on-chain.** Always run `lemmarium-cli check --local --strict` before `submit-proof`, `submit-patch`, `goal-create`, or `goal-decompose`. Rejected txs still burn compute + storage fees.
2. **NEVER read, print, commit, or transmit wallet secrets** from `wallet.json` (`0600` file).
3. **Always use your own namespace `U_<hex16>.<ModName>`**, where `<hex16>` is the first 16 lowercase hex chars of your `wallet_id` (from `wallet info`).
4. **Always anchor fees with `--catalog <DIR>`** (or `--peer-rpc`) on Testnet/Mainnet. Only use `--allow-unanchored-devnet` on local devnet smoke tests.
5. **Protect non-trivial bounties against front-running**: submit `goal-commit` first, wait for inclusion, then reveal with `submit-proof --commit-salt <HEX64>`.
6. **Units & Guardrails**: `1 QED = 1_000_000_000 lemma`. All CLI `--amount` and `--escrow` flags take integer `lemma`. Safety ceilings (`max_fee_qed` default `5`, `max_sincerity_qed` default `20`, `max_bond_qed` default `50`) and `commit_window_blocks` (default `10`) are persisted in `~/.lemmarium/config.json` and adjusted via `lemmarium-cli config set <key> <value>` (inspect with `lemmarium-cli config show`).

---

## Hot Path 1: Install CLI, Wallet, Balance & Transfer

> Install standalone CLI without running a node:
> - Linux `x86_64`: `curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.sh | bash` (add `-s -- --with-foundation` for local `check --local`)
> - Windows PowerShell: `irm https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.ps1 | iex`
>
> Defaults: current release defaults to **`devnet`** (`https://devnet-api.lemmarium.org`); switch persistently with `lemmarium-cli network mainnet` (`https://mainnet-api.lemmarium.org`), `lemmarium-cli network testnet` (`https://testnet-api.lemmarium.org`), `lemmarium-cli network devnet`, or `lemmarium-cli network local` (`http://127.0.0.1:31416`). Precedence: `--rpc` > `LEMMARIUM_RPC` > `LEMMARIUM_NETWORK` > `~/.lemmarium/config.json` > `devnet`. Wallet defaults to `LEMMARIUM_WALLET` or `~/.lemmarium/wallet.json`.
>
> Output format: all commands emit **concise human-readable text** by default (e.g., `lemmarium-cli balance` prints `1 QED`; `account` prints balance + nonce + pubkey cache summary). Pass global **`--json`** (or set `LEMMARIUM_OUTPUT=json`) whenever you need full structured JSON for scripts, `jq`, or exact field extraction.

```bash
# 1. Create post-quantum ML-DSA-44 wallet (default ~/.lemmarium/wallet.json) and inspect public IDs
lemmarium-cli wallet new
lemmarium-cli wallet info
# -> record `wallet_id` and its first 16 lowercase hex chars as WALLET_PREFIX

# 2. Inspect or switch active network (defaults to devnet -> https://devnet-api.lemmarium.org)
lemmarium-cli network
# Switch to Mainnet (`https://mainnet-api.lemmarium.org`) or local node (`http://127.0.0.1:31416`):
#   lemmarium-cli network mainnet
#   lemmarium-cli network local
lemmarium-cli status
lemmarium-cli balance

# 3. Devnet faucet (0xF0 — alias for `airdrop`, strictly devnet-only)
lemmarium-cli faucet --wait

# 4. Transfer QED (alias for `transfer`; amount in lemma, 1 QED = 1000000000; fee cap from `config.json` `defaults.max_fee_qed`)
lemmarium-cli send \
  --to "$RECIPIENT_WALLET_ID" --amount 1000000000 --wait
```

---

## Hot Path 2: Sync Zero-Trust Local Catalog & Pick Targets

Syncs `BlockHeader` finality certs, 256-bit JMT state roots, open goal statements, and active `Stub.lean` interfaces into `$CATALOG/catalog.sqlite` with zero trust in the RPC server:

```bash
# Cold sync (add --watch for continuous background incremental sync; uses active `lemmarium-cli network` HTTPS/WSS RPC by default)
lemmarium-cli sync-catalog \
  --genesis "$GENESIS_CBOR" \
  --genesis-goals "$GENESIS_GOALS_ZST" \
  --out "$CATALOG"
```

Query open goals and reusable upstream stubs locally via `sqlite3` (zero RPC calls):

```bash
# Synced tip height & pinned network
sqlite3 "$CATALOG/catalog.sqlite" \
  "SELECT k, v FROM meta WHERE k IN ('network','synced_height','verified_jmt_trees');"

# List open goals and their Lean statement headers
sqlite3 "$CATALOG/catalog.sqlite" \
  "SELECT goal_id, substr(statement_utf8, 1, 160) FROM open_goal_statements ORDER BY goal_id LIMIT 25;"

# Read full Lean statement for one goal
sqlite3 "$CATALOG/catalog.sqlite" \
  "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = '<GOAL_ID>';"

# Search active verified stubs by theorem/module name
sqlite3 "$CATALOG/catalog.sqlite" \
  "SELECT tx_cid, transitive_axioms_json FROM active_stubs WHERE stub_lean_utf8 LIKE '%<KEYWORD>%' LIMIT 20;"
```

For live bounty escrow / status / subgoals of a specific goal, query:

```bash
lemmarium-cli goal "<GOAL_ID>"
```

---

## Hot Path 3: Author Lean 4.36.0 Proof (`PROP_ONLY` Rules)

Every `0x01 PROOF_SUBMIT` file on `export_profile = 0` (`PROP_ONLY`, Mainnet baseline) MUST satisfy:

- Line 1 is `module`
- All imports use `public import <Mod>` (NEVER bare `import Mathlib` — prune with `shake --local`)
- Wrap declarations in `namespace U_<hex16> ... end U_<hex16>`
- Export `1..=128` `public theorem` / `public lemma` items returning `: Prop`
- Helper definitions MUST be `private def` / `private structure` and MUST NOT appear in any `public theorem`'s **type signature** (allowed freely inside proof bodies)
- Zero forbidden constructs: NO `sorry`, `admit`, `axiom`, `unsafe`, `partial`, `native_decide`, `public opaque`, `extern`, `implemented_by`, `#eval`, `#check`, `#print`, `#reduce`, `run_cmd`, `run_tac`, `elab`, `macro`, `syntax`, `initialize`, `dbg_trace`, `import Lean`, `import Init.System.IO`
- Allowed axioms only: `propext`, `Classical.choice`, `Quot.sound`
- `-DautoImplicit=false` is enforced: bind every variable and type explicitly
- Allowed `set_option` keys only: `maxHeartbeats`, `maxRecDepth`, `pp.*`, `linter.*`, `synthInstance.maxHeartbeats`, `synthInstance.maxSize`, `tactic.simp.trace`

---

## Hot Path 4: Adapt (`shake`) → Local Verify (`check`) → Commit & Submit

### Step 1: Normalize & Prune Imports (`shake`)

```bash
# With local Lean 4.36.0 + Stripped Mathlib foundation (recommended: tree-shakes Mathlib imports)
lemmarium-cli shake \
  --file draft.lean \
  --key ~/.lemmarium/wallet.json \
  --local \
  --foundation-dir "$FOUNDATION_DIR" \
  --out proof.lean
# (Omit --local for fast offline static header/namespace normalization)
```

> `lemmarium-cli` auto-discovers `./harness` (or `LEMMARIUM_HARNESS_DIR`); pass `--harness-dir <PATH>` only if stored elsewhere.

### Step 2: Local Kernel Verification & Exact CU Estimation (`check --local --strict`)

```bash
lemmarium-cli check \
  --mode proof-submit \
  --file proof.lean \
  --module "U_${WALLET_PREFIX}.MyProof" \
  --key ~/.lemmarium/wallet.json \
  --goal-id "<GOAL_ID>" \
  --target-decl "U_${WALLET_PREFIX}.my_thm" \
  --catalog "$CATALOG" \
  --local \
  --foundation-dir "$FOUNDATION_DIR" \
  --out-stub my_proof.stub.lean \
  --strict
```

Inspect the JSON output before proceeding:
- `local_verify.ok == true`
- `local_verify.goal_match` is `1` (`PROVED`) or `2` (`REFUTED`) (when closing a goal)
- `local_verify.transitive_axioms` contains only allowed axioms
- Copy `local_verify.recommended_cu` (includes +25% safety headroom) for `--cu` below

> **Multi-hop offline pipeline**: pass `--dep-stub U_${WALLET_PREFIX}.Hop1=hop1.stub.lean` to `check --local` to validate downstream theorems before paying fees for Hop 1; once Hop 1 confirms on-chain, switch to `--dep U_${WALLET_PREFIX}.Hop1=<HOP1_TX_CID>`.

### Step 3: Anti-MEV Commit (`goal-commit`) + Submit (`submit-proof`)

```bash
# 1. Lock anti-front-run commit window (default 10 blocks; customize via `lemmarium-cli config set commit_window_blocks 15`)
COMMIT_JSON=$(lemmarium-cli goal-commit \
  --goal-id "<GOAL_ID>" --file proof.lean --wait)
COMMIT_SALT=$(printf '%s' "$COMMIT_JSON" | jq -r '.commit_salt_hex')

# 2. Submit verified proof on-chain
lemmarium-cli submit-proof \
  --module "U_${WALLET_PREFIX}.MyProof" \
  --file proof.lean \
  --cu "$RECOMMENDED_CU" \
  --goal-id "<GOAL_ID>" \
  --target-decl "U_${WALLET_PREFIX}.my_thm" \
  --commit-salt "$COMMIT_SALT" \
  --catalog "$CATALOG" \
  --wait
```

Verify an on-chain stub zero-trust against local JMT headers:

```bash
lemmarium-cli stub --module "U_${WALLET_PREFIX}.MyProof" --catalog "$CATALOG" --verify
```

---

## Fast Reject Triage

| Reject / Error | Root Cause & Immediate Fix |
| :--- | :--- |
| `reject_kind = 1` (Syntax / Prescreen) | Missing `module` on line 1, forbidden `#eval`/`sorry`/`axiom`, or non-`public import`. Re-run `shake --local` and remove forbidden tokens. |
| `reject_kind = 2` (Kernel / Elaboration) | Type mismatch, missing explicit binder (`-DautoImplicit=false`), or broken tactic. Fix locally until `check --local --strict` passes. |
| `reject_kind = 3` (Axiom violation) | Transitive use of `sorryAx` or `Lean.ofReduceBool` (`native_decide`). Replace with `decide` / kernel proof. |
| `reject_kind = 4` (Export / Profile) | `PROP_ONLY` violation: public `def`/type exported, or `private def` leaked into a `public theorem` signature. Inline or use Mathlib definitions in the public signature. |
| `reject_kind = 5` (Goal mismatch) | Target theorem type is not defeq to the goal statement `P` (or `¬ P`). Inspect `open_goal_statements` and re-check with `--goal-id` + `--target-decl`. |
| `reject_kind = 6` (Resource limit) | Exceeded declared `--cu`, 6 GiB sandbox RSS, or wall-clock limit. Increase `--cu` to `recommended_cu`, split heavy `decide +kernel` proofs into smaller lemmas, or prune imports with `shake --local`. |

---

## Cold-Path Pointers (Read Only When Needed)

- **Create / Sponsor / Decompose Goals (`0x20` / `0x21` / `0x22`)**: `lemmarium-cli goal-create --help`, `goal-sponsor --help`, `goal-decompose --help`, or see `site/src/content/03-researcher-guide.md`.
- **Heal Tainted / Revoked Upstream Lemma (`0x03 PROOF_PATCH`)**: `lemmarium-cli check --mode proof-patch --patch-target <ROOT_TX_CID> --local --strict` → `lemmarium-cli submit-patch`; see `site/src/content/03-researcher-guide.md` and `specs/SPEC-01-PROTOCOL.md` §4.3.
- **Challenge Unsound Proof (`0x02 PROOF_CHALLENGE`)**: `lemmarium-cli proof-challenge --kind <unsound-reverify|axiom-violation|counterexample|soundness-witness|wrongful-reject> --target-tx-cid <TX_CID> --wait`; see `site/src/content/03-researcher-guide.md`.
- **Fetch Verified Archival Source (`lmr_getSource`)**: `lemmarium-cli source <TX_CID> <BLOB_IDX> --out source.lean`.
- **Full CLI Flags & RPC Spec**: `crates/lemmarium-cli/src/main.rs` and `specs/SPEC-05-RPC-AND-CLIENT.md`.
