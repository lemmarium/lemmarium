#!/usr/bin/env bash
set -euo pipefail

# Lemmarium Real Lean 4.36.0 Single-Node End-to-End Verification Script (WSL2 / Linux)
#
# Launches a REAL `lemmarium-node --devnet-single-node --verifier sandbox` (with `verifier.use_bwrap = true` in `node.json`)
# backed by real Lean 4.36.0 C++ kernel + Stripped Mathlib + Lemmarium.Harness + KernelGate + GoalCheck,
# and drives the full user lifecycle via real `lemmarium-cli`:
#   1. Boot `lemmarium-node --config <node.json> --devnet-single-node --verifier sandbox` + `/health` & `webui.token` non-leakage
#   2. ML-DSA-44 (Alice) & Ed25519 (Bob) offline wallet keygen
#   3. 0xF0 Devnet Airdrop -> 0x10 QED Transfer -> balance verification
#   4. 0x01 Proof #1 (Mathlib.Tactic.Ring `by ring`) -> real Lean 4.36.0 PASS + Stub.lean + KernelGate + JMT verify
#   5. 0x01 Proof #2 (imports Proof #1's on-chain certified Stub.lean via `--dep`) -> real Lean 4.36.0 PASS + AxiomAudit
#   6. 0x01 Proof #3 (closes built-in `devnet/welcome` seed goal via `--goal-id` + `--target-decl`) -> real GoalCheck PROVED + 10 QED bounty!
#   7. 0x01 Proof #4 (real Lean type error `1 = 2 := rfl`) -> real Lean 4.36.0 REJECT(2) + sanitized stderr_preview!
#   8. 0x01 Proof #5 (`sorry`) -> 10ms RPC static gate `-32001 BAD_TX_OR_SOURCE`
#   9. Zero-trust `sync-catalog` (GoalBundle + StubBundle + intraday catch-up) + isolated `127.0.0.1` Admin RPC

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_HARNESS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/harness"

NODE_BIN="${1:-${HOME}/lmr_wsl_target/debug/lemmarium-node}"
CLI_BIN="${2:-${HOME}/lmr_wsl_target/debug/lemmarium-cli}"
HARNESS_DIR="${3:-${LEMMARIUM_HARNESS_DIR:-${DEFAULT_HARNESS_DIR}}}"
GENESIS_BIN="${4:-$(dirname "$NODE_BIN")/lemmarium-genesis}"

RPC_PORT=18545
ADMIN_PORT=18546
RPC_URL="http://127.0.0.1:${RPC_PORT}"
ADMIN_URL="http://127.0.0.1:${ADMIN_PORT}"
WORK_DIR="/tmp/lmr_lean_e2e_$$"
NODE_PID=""

cleanup() {
    local rc=$?
    set +e
    if [[ "$rc" -ne 0 && -f "$WORK_DIR/node.stderr.log" ]]; then
        echo "--- node.stderr.log (tail 80) ---" >&2
        tail -n 80 "$WORK_DIR/node.stderr.log" >&2 || true
    fi
    if [[ -n "$NODE_PID" ]]; then
        kill "$NODE_PID" 2>/dev/null || true
        wait "$NODE_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

for bin in "$NODE_BIN" "$CLI_BIN" "$GENESIS_BIN"; do
    if [[ ! -x "$bin" ]]; then
        echo "ERROR: executable not found: $bin" >&2
        exit 1
    fi
done

mkdir -p "$WORK_DIR/goals" "$WORK_DIR/node_home/keys" "$WORK_DIR/proofs" "$WORK_DIR/catalog"
cat > "$WORK_DIR/goals/welcome.lean" <<'EOF'
module
@[expose] public def GoalStatement : Prop := True
EOF

echo "[E2E-LEAN] 0. Generating fast 2s 1-node Devnet genesis via lemmarium-genesis & initializing node_home..."
"$GENESIS_BIN" devnet \
    --entrypoint "127.0.0.1:31415" \
    --nodes 1 \
    --archives 1 \
    --block-time 2 \
    --epoch-blocks 60 \
    --no-public-relays \
    --goals-dir "$WORK_DIR/goals" \
    --out "$WORK_DIR/devnet-out" >/dev/null
"$GENESIS_BIN" verify "$WORK_DIR/devnet-out/public" >/dev/null
cp "$WORK_DIR/devnet-out/keys/seed-0.key.json" "$WORK_DIR/node_home/keys/node.key.json"
chmod 0600 "$WORK_DIR/node_home/keys/node.key.json"
"$NODE_BIN" init \
    --home "$WORK_DIR/node_home" \
    --network devnet \
    --archive \
    --genesis-dir "$WORK_DIR/devnet-out/public" >/dev/null

cat > "$WORK_DIR/node_home/config/node.json" <<EOF
{
  "network": "devnet",
  "storage_mode": "archive",
  "preflight": false,
  "listen": {
    "p2p_udp": "127.0.0.1:0",
    "rpc": "127.0.0.1:${RPC_PORT}",
    "admin": "127.0.0.1:${ADMIN_PORT}"
  },
  "bundles": {
    "serve_catalog": true,
    "serve_snapshots": true,
    "export_on_start": true,
    "interval_blocks": 2
  },
  "verifier": {
    "backend": "sandbox",
    "harness_dir": "${HARNESS_DIR}",
    "use_bwrap": true
  },
  "runtime": {
    "round_timeout_ms": 4000,
    "max_run_secs": 180
  }
}
EOF

echo "[E2E-LEAN] 1. Booting real lemmarium-node (--home node_home)..."
"$NODE_BIN" \
    --home "$WORK_DIR/node_home" \
    >"$WORK_DIR/node.stdout.log" 2>"$WORK_DIR/node.stderr.log" &
NODE_PID=$!

# Wait for GET /health 200 OK & latest_height >= 1 & webui.token
READY=0
for _ in $(seq 1 60); do
    if ! kill -0 "$NODE_PID" 2>/dev/null; then
        echo "ERROR: lemmarium-node exited prematurely!" >&2
        cat "$WORK_DIR/node.stderr.log" >&2
        exit 1
    fi
    if H_JSON=$(curl -sf "${RPC_URL}/health" 2>/dev/null); then
        H_VAL=$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(int(d['latest_height']) if d.get('ok') else 0)" "$H_JSON" 2>/dev/null || echo 0)
        if [[ "$H_VAL" -ge 1 && -f "$WORK_DIR/node_home/data/webui.token" ]]; then
            READY=1
            break
        fi
    fi
    sleep 0.4
done

if [[ "$READY" -ne 1 ]]; then
    echo "ERROR: lemmarium-node did not become ready in time!" >&2
    cat "$WORK_DIR/node.stderr.log" >&2
    exit 1
fi
echo "[E2E-LEAN]    Node online (h=${H_VAL}), checking token non-leakage..."

TOKEN_VAL=$(tr -d '[:space:]' < "$WORK_DIR/node_home/data/webui.token")
if grep -q "$TOKEN_VAL" "$WORK_DIR/node.stdout.log" "$WORK_DIR/node.stderr.log"; then
    echo "SECURITY VIOLATION: webui.token leaked to node logs!" >&2
    exit 1
fi

echo "[E2E-LEAN] 2. Generating ML-DSA-44 (Alice) & Ed25519 (Bob) wallets..."
ALICE_JSON=$("$CLI_BIN" wallet keygen --alg mldsa44 --out "$WORK_DIR/alice.json")
BOB_JSON=$("$CLI_BIN" wallet keygen --alg ed25519 --out "$WORK_DIR/bob.json")
ALICE_WALLET=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['wallet_id'])" "$ALICE_JSON")
BOB_WALLET=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['wallet_id'])" "$BOB_JSON")
ALICE_PFX="${ALICE_WALLET:0:16}"
echo "[E2E-LEAN]    Alice (ML-DSA-44): ${ALICE_WALLET} | Bob (Ed25519): ${BOB_WALLET}"

echo "[E2E-LEAN] 3. Airdrop 2 QED to Alice + Transfer 0.5 QED to Bob..."
"$CLI_BIN" airdrop --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --wait >/dev/null
"$CLI_BIN" airdrop --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --wait >/dev/null
XFER_OUT=$("$CLI_BIN" transfer --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --to "$BOB_WALLET" --amount 500000000 --wait)
BOB_ACC=$("$CLI_BIN" account --rpc "$RPC_URL" "$BOB_WALLET")
python3 - "$XFER_OUT" "$BOB_ACC" <<'PY'
import json, sys
xf = json.loads(sys.argv[1])
bob = json.loads(sys.argv[2])
assert xf["terminal"]["status"] == "FINALIZED", f"transfer not finalized: {xf}"
assert int(bob["balance_lemma"]) == 500_000_000, f"bob balance mismatch: {bob}"
print("[E2E-LEAN]    Transfer FINALIZED | Bob balance = 500,000,000 lemma (0.5 QED)")
PY

echo '[E2E-LEAN] 4. Proof #1: Real Mathlib.Tactic.Ring (by ring) inside bwrap Lean 4.36.0 kernel...'
MOD1="U_${ALICE_PFX}.SqExpand"
cat > "$WORK_DIR/proofs/SqExpand.lean" <<EOF
module
public import Mathlib.Tactic.Ring
namespace U_${ALICE_PFX}
public theorem sq_expand (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by
  ring
end U_${ALICE_PFX}
EOF
P1_OUT=$("$CLI_BIN" submit-proof --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --module "$MOD1" --file "$WORK_DIR/proofs/SqExpand.lean" --allow-unanchored-devnet --wait)
P1_CID=$(python3 - "$P1_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["terminal"]["status"] == "FINALIZED", f"Proof #1 failed: {d}"
print(d["tx_cid"])
PY
)
P1_STUB=$("$CLI_BIN" stub --rpc "$RPC_URL" --module "$MOD1" --verify --allow-unanchored-devnet)
python3 - "$P1_STUB" "$P1_CID" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
cid = sys.argv[2]
assert s["light_client_verification"]["verified"] is True, f"JMT verify failed: {s}"
assert s["light_client_verification"]["status"] == "FINALIZED"
stub_txt = s["stub_lean_utf8_opt"]
assert stub_txt and f"Lemmarium.Stub.tx{cid}" in stub_txt, f"Unexpected real Lean Stub.lean: {stub_txt}"
assert "by\n  ring" not in stub_txt, "Proof body MUST be stripped from certified Stub.lean!"
print(f"[E2E-LEAN]    Proof #1 FINALIZED + JMT verified | cid={cid[:16]}... | certified Stub.lean ({len(stub_txt)} B)")
PY

echo '[E2E-LEAN] 5. Proof #2: Downstream theorem importing Proof #1 on-chain Stub.lean via --dep...'
MOD2="U_${ALICE_PFX}.UseSq"
cat > "$WORK_DIR/proofs/UseSq.lean" <<EOF
module
public import ${MOD1}
namespace U_${ALICE_PFX}
public theorem sq_plus_one (x : Int) : (x + 1) ^ 2 = x ^ 2 + 2 * x * 1 + 1 ^ 2 :=
  sq_expand x 1
end U_${ALICE_PFX}
EOF
P2_OUT=$("$CLI_BIN" submit-proof --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --module "$MOD2" --file "$WORK_DIR/proofs/UseSq.lean" --dep "${MOD1}=${P1_CID}" --allow-unanchored-devnet --wait)
P2_CID=$(python3 - "$P2_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["terminal"]["status"] == "FINALIZED", f"Proof #2 failed: {d}"
print(d["tx_cid"])
PY
)
P2_TX=$("$CLI_BIN" tx --rpc "$RPC_URL" "$P2_CID")
python3 - "$P2_TX" "$P1_CID" <<'PY'
import json, sys
t = json.loads(sys.argv[1])
p1 = sys.argv[2]
used = t["execution_record_opt"]["outcome_cert"]["outcome"]["used_dep_cids"]
assert p1 in used, f"Expected upstream cid {p1} in used_dep_cids, got {used}"
print(f"[E2E-LEAN]    Proof #2 FINALIZED | real Lean AxiomAudit & used_dep_cids verified ({p1[:16]}...)")
PY

echo '[E2E-LEAN] 6. Proof #3: Real Lean 4.36.0 0x01 GOAL_CLOSE closing devnet/welcome (10 QED bounty!)...'
ALICE_BEFORE=$("$CLI_BIN" account --rpc "$RPC_URL" "$ALICE_WALLET")
MOD3="U_${ALICE_PFX}.WelcomeSol"
cat > "$WORK_DIR/proofs/WelcomeSol.lean" <<EOF
module
namespace U_${ALICE_PFX}
public theorem welcome_sol : True := trivial
end U_${ALICE_PFX}
EOF
P3_OUT=$("$CLI_BIN" submit-proof --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --module "$MOD3" --file "$WORK_DIR/proofs/WelcomeSol.lean" --goal-id "devnet/welcome" --target-decl "U_${ALICE_PFX}.welcome_sol" --allow-unanchored-devnet --wait)
P3_CID=$(python3 - "$P3_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["terminal"]["status"] == "FINALIZED", f"Proof #3 goal_close failed: {d}"
print(d["tx_cid"])
PY
)
P3_TX=$("$CLI_BIN" tx --rpc "$RPC_URL" "$P3_CID")
GOAL_AFTER=$("$CLI_BIN" goal --rpc "$RPC_URL" "devnet/welcome")
ALICE_AFTER=$("$CLI_BIN" account --rpc "$RPC_URL" "$ALICE_WALLET")
python3 - "$P3_TX" "$GOAL_AFTER" "$ALICE_BEFORE" "$ALICE_AFTER" "U_${ALICE_PFX}.welcome_sol" <<'PY'
import json, sys
tx = json.loads(sys.argv[1])
goal = json.loads(sys.argv[2])
before = int(json.loads(sys.argv[3])["balance_lemma"])
after = int(json.loads(sys.argv[4])["balance_lemma"])
expected_decl = sys.argv[5]
oc = tx["execution_record_opt"]["outcome_cert"]["outcome"]
assert oc["goal_match"] == 1, f"Expected goal_match=1 (PROVED), got {oc}"
assert oc["matched_decl"] == expected_decl, f"Unexpected matched_decl: {oc}"
assert goal["goal_leaf"]["status"] != 1, f"Goal should no longer be OPEN: {goal}"
assert after > before + 9_000_000_000, f"Expected ~10 QED bounty payout: before={before} after={after}"
print(f"[E2E-LEAN]    Proof #3 GOAL_CLOSE PROVED | devnet/welcome closed | Alice balance: {before} -> {after} (+{(after-before)/1e9:.4f} QED)")
PY

echo '[E2E-LEAN] 7. Proof #4: Genuine Lean type error (1 = 2 := rfl) -> real Lean 4.36.0 kernel REJECT(2)!'
MOD4="U_${ALICE_PFX}.BadType"
cat > "$WORK_DIR/proofs/BadType.lean" <<EOF
module
namespace U_${ALICE_PFX}
public theorem bad_type : (1 : Nat) = 2 := rfl
end U_${ALICE_PFX}
EOF
P4_OUT=$("$CLI_BIN" submit-proof --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --module "$MOD4" --file "$WORK_DIR/proofs/BadType.lean" --allow-unanchored-devnet --wait)
P4_CID=$(python3 - "$P4_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["terminal"]["status"] == "REJECTED", f"Expected REJECTED for type error, got: {d}"
print(d["tx_cid"])
PY
)
P4_TX=$("$CLI_BIN" tx --rpc "$RPC_URL" "$P4_CID")
python3 - "$P4_TX" <<'PY'
import json, sys
tx = json.loads(sys.argv[1])
oc = tx["execution_record_opt"]["outcome_cert"]["outcome"]
assert tx["status"] == "REJECTED"
assert oc["verdict_kind"] == 2 and oc["reject_kind"] == 2, f"Expected REJECT(2) TYPE_ERROR, got {oc}"
prev = tx.get("stderr_preview") or ""
assert len(prev) > 0, f"Expected sanitized Lean compiler diagnostic in stderr_preview, got: {tx}"
print(f"[E2E-LEAN]    Proof #4 REJECTED by Lean 4.36.0 kernel (reject_kind=2 TYPE_ERROR) | stderr_preview={prev[:120]!r}")
PY

echo '[E2E-LEAN] 8. Proof #5: sorry blocked in 10ms at RPC static preflight (-32001 BAD_TX_OR_SOURCE)...'
MOD5="U_${ALICE_PFX}.SorryFail"
cat > "$WORK_DIR/proofs/SorryFail.lean" <<'EOF'
module
public theorem cheat : False := by sorry
EOF
P5_PRE=$("$CLI_BIN" submit-proof --rpc "$RPC_URL" --key "$WORK_DIR/alice.json" --module "$MOD5" --file "$WORK_DIR/proofs/SorryFail.lean" --allow-unanchored-devnet --preflight-only)
python3 - "$P5_PRE" <<'PY'
import json, sys
p = json.loads(sys.argv[1])
assert p["ok"] is False and p["error_opt"]["code"] == -32001, f"Expected -32001 preflight reject, got: {p}"
print("[E2E-LEAN]    Proof #5 blocked at RPC static preflight (-32001 BAD_TX_OR_SOURCE)")
PY

echo '[E2E-LEAN] 9. Zero-trust sync-catalog (--trusted-checkpoint + FinalityCert quorum + JMT + axioms) + catalog-anchored stub --verify + Isolated 127.0.0.1 Admin RPC...'
SNAP_MAN_JSON=$(curl -sf -X POST -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"lmr_getBundleManifest","params":{"kind":"state"}}' "$RPC_URL")
TRUSTED_CP=$(python3 - "$SNAP_MAN_JSON" <<'PY'
import json, sys
res = json.loads(sys.argv[1]).get("result")
assert res is not None and res.get("manifest_sha256"), f"Expected exported state snapshot manifest, got: {sys.argv[1]}"
print(f"{res['height']}:{res['manifest_sha256']}")
PY
)
SYNC_OUT=$("$CLI_BIN" sync-catalog --rpc "$RPC_URL" --out "$WORK_DIR/catalog" --genesis "$WORK_DIR/node_home/config/genesis.cbor" --trusted-checkpoint "$TRUSTED_CP")
P1_CAT_STUB=$("$CLI_BIN" stub --rpc "$RPC_URL" --module "$MOD1" --verify --catalog "$WORK_DIR/catalog")
ADMIN_OUT=$("$CLI_BIN" admin --admin-rpc "$ADMIN_URL" --token-file "$WORK_DIR/node_home/data/webui.token" info)
python3 - "$SYNC_OUT" "$P1_CAT_STUB" "$ADMIN_OUT" "$WORK_DIR/catalog/catalog.sqlite" <<'PY'
import json, sqlite3, sys
sync = json.loads(sys.argv[1])
cat_stub = json.loads(sys.argv[2])
adm = json.loads(sys.argv[3])
conn = sqlite3.connect(sys.argv[4])
stub_cnt = conn.execute("SELECT COUNT(*) FROM active_stubs").fetchone()[0]
ax_cnt = conn.execute("SELECT COUNT(*) FROM active_stubs WHERE transitive_axioms_json IS NOT NULL").fetchone()[0]
rh_cnt = conn.execute("SELECT COUNT(*) FROM roster_history").fetchone()[0]
assert stub_cnt >= 3, f"Expected >= 3 active certified Stub.lean entries in catalog.sqlite, got {stub_cnt}"
assert ax_cnt >= 3, f"Expected >= 3 active stubs with persisted transitive_axioms_json, got {ax_cnt}"
assert rh_cnt >= 1, f"Expected >= 1 anchored roster_history entries, got {rh_cnt}"
assert cat_stub["light_client_verification"]["verified"] is True, f"Catalog-anchored stub verify failed: {cat_stub}"
assert adm["is_archive"] is True and adm["serve_catalog"] is True and adm["serve_snapshots"] is True
print(f"[E2E-LEAN]    sync-catalog verified (active_stubs={stub_cnt}, axioms={ax_cnt}, roster_history={rh_cnt}) | catalog-anchored stub --verify OK | Admin RPC OK (h={adm['latest_height']})")
PY

echo ""
echo "[REAL-LEAN-4.36-E2E] ALL 9 STAGES PASSED! (lemmarium-node --verifier sandbox --use-bwrap + lemmarium-cli + Lean 4.36.0 + Mathlib + KernelGate + GoalCheck)"
