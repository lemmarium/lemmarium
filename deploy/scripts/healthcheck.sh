#!/usr/bin/env bash
set -euo pipefail

# Lemmarium Node Production Healthcheck (`SPEC-04` / `SPEC-05`)
# Checks:
#   1. Public JSON-RPC `lmr_getStatus` responsiveness & non-error response
#   2. Peer connectivity (`>= --min-peers`) and tip height (`>= --min-height`)
#   3. Local volume free disk headroom (`>= --min-free-gib`)
#   4. Orphaned / runaway `lean` / `bwrap` sandbox processes older than `--max-sandbox-age-sec`
#
# Exits 0 if healthy, 1 if any check fails. Zero external dependencies beyond `curl`, `df`, `ps`, `python3`.

RPC_URL="${LEMMARIUM_RPC:-http://127.0.0.1:31416}"
DATA_DIR="${LEMMARIUM_DATA_DIR:-./lemmarium-data}"
MIN_PEERS=0
MIN_HEIGHT=1
MIN_FREE_GIB=5
MAX_SANDBOX_AGE_SEC=1020
EMIT_JSON=0

usage() {
  cat <<'EOF'
Usage: healthcheck.sh [OPTIONS]
  --rpc-url <URL>              Public RPC endpoint (default: http://127.0.0.1:31416)
  --data-dir <PATH>            Node data directory for disk check (default: ./lemmarium-data)
  --min-peers <N>              Minimum connected peers (default: 0; set >= 1 for multi-node)
  --min-height <N>             Minimum finalized block height (default: 1)
  --min-free-gib <N>           Minimum free GiB on data volume (default: 5)
  --max-sandbox-age-sec <SEC>  Alert if any lean/bwrap process exceeds age in seconds (default: 1020)
  --json                       Print JSON health summary
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rpc-url) RPC_URL="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --min-peers) MIN_PEERS="$2"; shift 2 ;;
    --min-height) MIN_HEIGHT="$2"; shift 2 ;;
    --min-free-gib) MIN_FREE_GIB="$2"; shift 2 ;;
    --max-sandbox-age-sec) MAX_SANDBOX_AGE_SEC="$2"; shift 2 ;;
    --json) EMIT_JSON=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

RPC_RESP="$(curl -fsS --max-time 5 \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"lmr_getStatus","params":{}}' \
  "$RPC_URL" 2>/dev/null || true)"

CHECK_PATH="$DATA_DIR"
while [[ ! -e "$CHECK_PATH" && "$CHECK_PATH" != "/" ]]; do
  CHECK_PATH="$(dirname "$CHECK_PATH")"
done
FREE_KIB="$(df -Pk "$CHECK_PATH" | awk 'NR==2 {print $4}')"
FREE_KIB="${FREE_KIB:-0}"

# Inspect active lean/bwrap elapsed seconds via `ps`
PS_OUT="$(ps -eo pid,etimes,comm 2>/dev/null | awk '$3=="lean" || $3=="bwrap" {print $1 ":" $2 ":" $3}' || true)"

python3 - "$RPC_RESP" "$MIN_PEERS" "$MIN_HEIGHT" "$FREE_KIB" "$MIN_FREE_GIB" "$MAX_SANDBOX_AGE_SEC" "$PS_OUT" "$EMIT_JSON" <<'PY'
import json
import sys

rpc_raw, min_peers_s, min_height_s, free_kib_s, min_free_s, max_age_s, ps_raw, emit_json_s = sys.argv[1:9]
min_peers = int(min_peers_s)
min_height = int(min_height_s)
free_gib = int(free_kib_s) / (1024.0 * 1024.0)
min_free_gib = float(min_free_s)
max_age = int(max_age_s)
emit_json = emit_json_s == "1"

errors = []
status_res = {}
if not rpc_raw:
    errors.append("RPC unreachable or timed out")
else:
    try:
        doc = json.loads(rpc_raw)
        if "error" in doc and doc["error"] is not None:
            errors.append(f"RPC error: {doc['error']}")
        else:
            status_res = doc.get("result") or {}
    except Exception as exc:
        errors.append(f"Invalid RPC JSON: {exc}")

node_obj = status_res.get("node") or {}
chain_obj = status_res.get("chain") or {}
lip_alerts = status_res.get("unknown_lip_alerts") or []

node_ok = bool(node_obj.get("ok", False)) if status_res else False
chain_halted = bool(node_obj.get("chain_halted", False)) if status_res else False
height = int(chain_obj.get("latest_height", 0)) if status_res else 0
peers = int(node_obj.get("connected_peers", 0)) if status_res else 0
roster = int(chain_obj.get("active_roster_count", 0)) if status_res else 0

if status_res:
    if not node_ok:
        errors.append("node.ok is false")
    if chain_halted:
        errors.append("node.chain_halted is true (chain halted / recovery required)")
    if height < min_height:
        errors.append(f"latest_height {height} < min_height {min_height}")
    if peers < min_peers:
        errors.append(f"connected_peers {peers} < min_peers {min_peers}")

if free_gib < min_free_gib:
    errors.append(f"free disk {free_gib:.1f} GiB < {min_free_gib:.1f} GiB")

stuck = []
for line in ps_raw.splitlines():
    parts = line.strip().split(":")
    if len(parts) == 3:
        pid, etime_s, comm = parts
        try:
            et = int(etime_s)
            if et > max_age:
                stuck.append({"pid": int(pid), "comm": comm, "age_sec": et})
        except ValueError:
            pass
if stuck:
    errors.append(f"found {len(stuck)} stale sandbox process(es) > {max_age}s: {stuck}")

ok = len(errors) == 0
report = {
    "ok": ok,
    "node_ok": node_ok,
    "chain_halted": chain_halted,
    "latest_height": height,
    "connected_peers": peers,
    "active_roster_count": roster,
    "unknown_lip_alerts": len(lip_alerts),
    "free_disk_gib": round(free_gib, 2),
    "stuck_sandboxes": stuck,
    "errors": errors,
}
if emit_json:
    print(json.dumps(report, indent=2))
else:
    tag = "OK" if ok else "FAIL"
    print(
        f"[{tag}] height={height} peers={peers} roster={roster} halted={chain_halted} "
        f"free_disk={free_gib:.1f}GiB stuck_sandboxes={len(stuck)} lip_alerts={len(lip_alerts)}"
    )
    for err in errors:
        print(f"  - {err}")
sys.exit(0 if ok else 1)
PY
