#!/usr/bin/env bash
set -euo pipefail

# Lemmarium Coordinator Kit Packager (`pack_devnet_kit.sh`)
#
# Assembles ONE shared, zero-private-key bundle (`lemmarium-devnet1-kit.tar`) containing:
#   setup.sh, SHA256SUMS.txt, bin/, genesis/, harness/, deploy/
#   (+ optional toolchains/ & foundation/ for 100% air-gapped offline kits;
#    when omitted, `setup.sh` automatically pulls & SHA-256-verifies Stripped Mathlib v4.36.0
#    from https://r2.lemmarium.org/mathlib/v4.36.0/!)
#
# Usage (lightweight R2-backed kit, ~30 MiB — RECOMMENDED):
#   bash deploy/scripts/pack_devnet_kit.sh \
#     --bin-dir ./target/release \
#     --genesis-dir ./devnet-out/genesis \
#     --out ./lemmarium-devnet1-kit.tar
#
# Usage (full air-gapped offline kit, ~650 MiB):
#   bash deploy/scripts/pack_devnet_kit.sh \
#     --bin-dir ./target/release \
#     --lean-tarball ./lean-4.36.0-linux.tar.zst \
#     --foundation-dir ../release-artifacts/mathlib-v4.36.0 \
#     --genesis-dir ./devnet-out/genesis \
#     --out ./lemmarium-devnet1-kit.tar

BIN_DIR=""
LEAN_TAR=""
FOUNDATION_DIR=""
GENESIS_DIR=""
OUT_TAR="./lemmarium-devnet1-kit.tar"
README_OP=""

usage() {
  cat <<'EOF'
Usage: pack_devnet_kit.sh [OPTIONS]
  --bin-dir <DIR>          Directory containing release x86_64 binaries (lemmarium-node, lemmarium-cli, optional lemmascan)
  --genesis-dir <DIR>      Public-only genesis/ output directory from `lemmarium-node init-devnet` (MUST NOT contain private keys!)
  --foundation-dir <DIR>   Optional: bundle local foundation .tar.zst & manifest for offline install (omit to fetch from https://r2.lemmarium.org/mathlib/v4.36.0/)
  --lean-tarball <PATH>    Optional: bundle lean-4.36.0-linux.tar.zst for offline install (omit to auto-download official Lean 4.36.0)
  --readme <PATH>          Optional operator README to bundle as README-OPERATOR.md
  -o, --out <PATH>         Output .tar path (default: ./lemmarium-devnet1-kit.tar)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --lean-tarball) LEAN_TAR="$2"; shift 2 ;;
    --foundation-dir) FOUNDATION_DIR="$2"; shift 2 ;;
    --genesis-dir) GENESIS_DIR="$2"; shift 2 ;;
    --readme) README_OP="$2"; shift 2 ;;
    -o|--out) OUT_TAR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

for req_var in BIN_DIR GENESIS_DIR; do
  if [[ -z "${!req_var}" ]]; then
    echo "ERROR: missing required option for $req_var" >&2
    usage
    exit 2
  fi
done

# Hard safety guard: NEVER allow private keys inside the shared public kit!
if find "$GENESIS_DIR" -name '*.key.json' -o -name 'node.key.json' | grep -q .; then
  echo "SECURITY VIOLATION: private key file detected inside --genesis-dir ($GENESIS_DIR); refusing to pack!" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

STAGE_BASE="$(mktemp -d)"
trap 'rm -rf "$STAGE_BASE"' EXIT
KIT_NAME="lemmarium-devnet1-kit"
STAGE="${STAGE_BASE}/${KIT_NAME}"
mkdir -p "$STAGE"/{bin,toolchains,foundation,genesis}

cp -f "${BIN_DIR}/lemmarium-node" "$STAGE/bin/"
cp -f "${BIN_DIR}/lemmarium-cli" "$STAGE/bin/"
[[ -f "${BIN_DIR}/lemmascan" ]] && cp -f "${BIN_DIR}/lemmascan" "$STAGE/bin/"
chmod 0755 "$STAGE"/bin/*

if [[ -n "$LEAN_TAR" ]]; then
  cp -f "$LEAN_TAR" "$STAGE/toolchains/"
fi
if [[ -n "$FOUNDATION_DIR" ]]; then
  cp -f "$FOUNDATION_DIR"/lemmarium-foundation-*.tar.zst "$STAGE/foundation/"
  cp -f "$FOUNDATION_DIR"/foundation-manifest-*.json "$STAGE/foundation/"
fi

for f in genesis.cbor genesis.json genesis-goals.cbor.zst bootstrap.toml network-manifest.json; do
  [[ -f "${GENESIS_DIR}/${f}" ]] && cp -f "${GENESIS_DIR}/${f}" "$STAGE/genesis/"
done

cp -a "${REPO_ROOT}/harness" "$STAGE/harness"
rm -rf "$STAGE/harness/build" "$STAGE/harness/.lake"
find "$STAGE/harness" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true

cp -a "${REPO_ROOT}/deploy" "$STAGE/deploy"
install -m 0755 "${SCRIPT_DIR}/setup.sh" "$STAGE/setup.sh"
[[ -n "$README_OP" && -f "$README_OP" ]] && cp -f "$README_OP" "$STAGE/README-OPERATOR.md"

# Double-check zero private keys anywhere in staging tree
if find "$STAGE" -name '*.key.json' -o -name 'webui.token' | grep -q .; then
  echo "SECURITY VIOLATION: private secret detected in staging tree; aborting!" >&2
  exit 1
fi

(
  cd "$STAGE"
  find . -type f ! -name 'SHA256SUMS.txt' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS.txt
)

mkdir -p "$(dirname "$OUT_TAR")"
tar -cf "$OUT_TAR" -C "$STAGE_BASE" "$KIT_NAME"
echo "[pack] Ready: ${OUT_TAR} ($(du -h "$OUT_TAR" | awk '{print $1}'))"
echo "[pack] Zero private keys verified. Distribute this single archive to all operators + DM each seed-k.key.json privately."
