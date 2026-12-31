#!/usr/bin/env bash
set -euo pipefail

# Lemmarium Linux x86_64 Operator Bootstrap Installer
# Idempotently installs lemmarium-node (+ optional lemmarium-cli), harness/,
# Stripped Mathlib v4.36.0 Foundation Pack, 0600 node identity key, and systemd unit,
# then runs `lemmarium-node doctor` to certify host readiness (`SPEC-02 §2.2`, `SPEC-04 §3.2`).

# Official Cloudflare R2 Stripped Mathlib v4.36.0 mirror & pinned SHA-256 hashes (`SPEC-04 §3.2`)
DEFAULT_FOUNDATION_URL="https://r2.lemmarium.org/mathlib/v4.36.0/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst"
DEFAULT_FOUNDATION_SHA256="dce0392cfefadc7ce6628ebacd2fa1f76627392d8972ef89c87dd2565ac800c3"
DEFAULT_FOUNDATION_MANIFEST_SHA256="d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e"

MODE="user"
NETWORK="devnet"
NODE_BIN=""
CLI_BIN=""
HARNESS_SRC=""
FOUNDATION_SRC=""
FOUNDATION_SHA256=""
FOUNDATION_MANIFEST_SHA256=""
SKIP_FOUNDATION=0
LEAN_BIN=""
DIRECT_ADDR=""
ARCHIVE=0
RUN_BENCH=0

usage() {
  cat <<'EOF'
Usage: install_node.sh [OPTIONS]

Options:
  --mode user|system               Install mode (default: user; system requires root)
  --network devnet|testnet|mainnet Target network profile (default: devnet)
  --node-bin <PATH>                Path to prebuilt x86_64 Linux lemmarium-node binary
  --cli-bin <PATH>                 Optional path to prebuilt x86_64 Linux lemmarium-cli binary
  --harness-dir <PATH>             Path to harness directory (defaults to bundled ../harness)
  --foundation-tarball <PATH|URL>  Path or HTTPS URL to lemmarium-foundation-*.tar.zst
                                   (defaults to official R2 mirror https://r2.lemmarium.org/mathlib/v4.36.0/)
  --foundation-sha256 <HEX>        Expected SHA-256 of the foundation .tar.zst archive
  --foundation-manifest-sha256 <H> Expected SPEC-04 mathlib_manifest_sha256
  --skip-foundation                Skip downloading/installing foundation (assumes already installed)
  --lean-bin <PATH>                Explicit path to Lean 4.36.0 binary
  --direct-addr <HOST|IP:PORT>     Optional public UDP IP:PORT or hostname:PORT (only needed for bootstrap entrypoints)
  --archive                        Configure node in Archive DA mode
  --bench                          Run single-core ms/CU calibration during final doctor check
  -h, --help                       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --node-bin) NODE_BIN="$2"; shift 2 ;;
    --cli-bin) CLI_BIN="$2"; shift 2 ;;
    --harness-dir) HARNESS_SRC="$2"; shift 2 ;;
    --foundation-tarball) FOUNDATION_SRC="$2"; shift 2 ;;
    --foundation-sha256) FOUNDATION_SHA256="$2"; shift 2 ;;
    --foundation-manifest-sha256) FOUNDATION_MANIFEST_SHA256="$2"; shift 2 ;;
    --skip-foundation) SKIP_FOUNDATION=1; shift ;;
    --lean-bin) LEAN_BIN="$2"; shift 2 ;;
    --direct-addr) DIRECT_ADDR="$2"; shift 2 ;;
    --archive) ARCHIVE=1; shift ;;
    --bench) RUN_BENCH=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

# 1. Certified platform gate (SPEC-02 §2.2.1)
OS="$(uname -s)"
ARCH="$(uname -m)"
if [[ "$OS" != "Linux" || "$ARCH" != "x86_64" ]]; then
  echo "ERROR: Lemmarium validator requires x86_64 Linux (detected: ${OS} ${ARCH})." >&2
  exit 1
fi

# 2. Check OS runtime dependencies
MISSING_PKGS=()
command -v bwrap >/dev/null 2>&1 || MISSING_PKGS+=("bubblewrap")
command -v zstd >/dev/null 2>&1 || MISSING_PKGS+=("zstd")
command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=("python3")
command -v systemd-run >/dev/null 2>&1 || MISSING_PKGS+=("systemd")
if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
  echo "ERROR: Missing required system dependencies: ${MISSING_PKGS[*]}" >&2
  echo "Install on Ubuntu/Debian via: sudo apt-get update && sudo apt-get install -y ${MISSING_PKGS[*]}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "$MODE" == "system" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: --mode system requires root (use sudo or --mode user)." >&2
    exit 1
  fi
  BIN_DIR="/usr/local/bin"
  BASE_DIR="/var/lib/lemmarium"
  DATA_DIR="/var/lib/lemmarium/data"
  FOUNDATION_DIR="/var/lib/lemmarium/foundation"
  HARNESS_DST="/opt/lemmarium/harness"
  CFG_DIR="/etc/lemmarium"
  UNIT_DST="/etc/systemd/system/lemmarium-node.service"
  UNIT_SRC="${DEPLOY_DIR}/systemd/lemmarium-node.service"
  if ! id -u lemmarium >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/lemmarium --shell /usr/sbin/nologin --create-home lemmarium
  fi
elif [[ "$MODE" == "user" ]]; then
  BIN_DIR="${HOME}/.local/bin"
  BASE_DIR="${HOME}/.local/share/lemmarium"
  DATA_DIR="${BASE_DIR}/data"
  FOUNDATION_DIR="${BASE_DIR}/foundation"
  HARNESS_DST="${BASE_DIR}/harness"
  CFG_DIR="${HOME}/.config/lemmarium"
  UNIT_DST="${HOME}/.config/systemd/user/lemmarium-node.service"
  UNIT_SRC="${DEPLOY_DIR}/systemd/lemmarium-node-user.service"
else
  echo "ERROR: --mode must be 'user' or 'system' (got '${MODE}')" >&2
  exit 2
fi

mkdir -p "$BIN_DIR" "$DATA_DIR" "$CFG_DIR" "$(dirname "$UNIT_DST")" "$(dirname "$HARNESS_DST")"
chmod 0700 "$DATA_DIR"

# 3. Install binaries
if [[ -n "$NODE_BIN" ]]; then
  install -m 0755 "$NODE_BIN" "${BIN_DIR}/lemmarium-node"
  echo "[install] Installed lemmarium-node -> ${BIN_DIR}/lemmarium-node"
fi
if [[ -n "$CLI_BIN" ]]; then
  install -m 0755 "$CLI_BIN" "${BIN_DIR}/lemmarium-cli"
  echo "[install] Installed lemmarium-cli -> ${BIN_DIR}/lemmarium-cli"
fi
if [[ ! -x "${BIN_DIR}/lemmarium-node" ]]; then
  echo "ERROR: ${BIN_DIR}/lemmarium-node not found (pass --node-bin <PATH>)." >&2
  exit 1
fi

# 4. Install or refresh bundled harness/
if [[ -z "$HARNESS_SRC" && -f "${DEPLOY_DIR}/../harness/verifier/cli.py" ]]; then
  HARNESS_SRC="${DEPLOY_DIR}/../harness"
fi
if [[ -n "$HARNESS_SRC" ]]; then
  HARNESS_SRC_REAL="$(realpath "$HARNESS_SRC")"
  HARNESS_DST_REAL="$(realpath -m "$HARNESS_DST")"
  if [[ "$HARNESS_SRC_REAL" != "$HARNESS_DST_REAL" ]]; then
    rm -rf "$HARNESS_DST"
    cp -a "$HARNESS_SRC_REAL" "$HARNESS_DST"
  fi
  echo "[install] Installed harness -> ${HARNESS_DST}"
fi

# 5. Zero-trust atomic foundation installation (defaults to official R2 mirror if omitted)
if [[ "$SKIP_FOUNDATION" -eq 0 ]]; then
  if [[ ! -f "${HARNESS_DST}/tools/install_foundation.py" ]]; then
    echo "ERROR: ${HARNESS_DST}/tools/install_foundation.py missing (pass --harness-dir <PATH>)." >&2
    exit 1
  fi
  if [[ -z "$FOUNDATION_SRC" && -f "${FOUNDATION_DIR}/foundation-manifest.json" ]]; then
    VERIFY_ARGS=(--verify-only --dest "$FOUNDATION_DIR")
    VERIFY_MANIFEST="${FOUNDATION_MANIFEST_SHA256:-$DEFAULT_FOUNDATION_MANIFEST_SHA256}"
    VERIFY_ARGS+=(--expected-manifest-sha256 "$VERIFY_MANIFEST")
    if python3 "${HARNESS_DST}/tools/install_foundation.py" "${VERIFY_ARGS[@]}" >/dev/null 2>&1; then
      echo "[install] Existing foundation at ${FOUNDATION_DIR} verified intact; skipping re-download."
    else
      echo "[install] Existing foundation verification failed; re-fetching from official R2 mirror..."
      FOUNDATION_SRC="$DEFAULT_FOUNDATION_URL"
      FOUNDATION_SHA256="${FOUNDATION_SHA256:-$DEFAULT_FOUNDATION_SHA256}"
      FOUNDATION_MANIFEST_SHA256="${FOUNDATION_MANIFEST_SHA256:-$DEFAULT_FOUNDATION_MANIFEST_SHA256}"
    fi
  elif [[ -z "$FOUNDATION_SRC" ]]; then
    FOUNDATION_SRC="$DEFAULT_FOUNDATION_URL"
    FOUNDATION_SHA256="${FOUNDATION_SHA256:-$DEFAULT_FOUNDATION_SHA256}"
    FOUNDATION_MANIFEST_SHA256="${FOUNDATION_MANIFEST_SHA256:-$DEFAULT_FOUNDATION_MANIFEST_SHA256}"
  fi
  if [[ -n "$FOUNDATION_SRC" ]]; then
    INST_ARGS=(--source "$FOUNDATION_SRC" --dest "$FOUNDATION_DIR")
    [[ -n "$FOUNDATION_SHA256" ]] && INST_ARGS+=(--expected-sha256 "$FOUNDATION_SHA256")
    [[ -n "$FOUNDATION_MANIFEST_SHA256" ]] && INST_ARGS+=(--expected-manifest-sha256 "$FOUNDATION_MANIFEST_SHA256")
    [[ -n "$LEAN_BIN" ]] && INST_ARGS+=(--lean-bin "$LEAN_BIN")
    python3 "${HARNESS_DST}/tools/install_foundation.py" "${INST_ARGS[@]}"
    echo "[install] Verified & installed foundation -> ${FOUNDATION_DIR}"
  fi
fi

# 6. Install systemd unit + non-clobbering node.env
cp "$UNIT_SRC" "$UNIT_DST"
if [[ ! -f "${CFG_DIR}/node.env" ]]; then
  cp "${DEPLOY_DIR}/systemd/node.env.example" "${CFG_DIR}/node.env"
  sed -i "s/^LEMMARIUM_NETWORK=.*/LEMMARIUM_NETWORK=${NETWORK}/" "${CFG_DIR}/node.env"
  if [[ "$ARCHIVE" -eq 1 ]]; then
    sed -i "s/^LEMMARIUM_STORAGE_MODE=.*/LEMMARIUM_STORAGE_MODE=archive/" "${CFG_DIR}/node.env"
  fi
  echo "[install] Created initial ${CFG_DIR}/node.env"
else
  echo "[install] Preserved existing ${CFG_DIR}/node.env"
fi

# 7. Generate/inspect persistent 0600 node identity & export public ceremony JSON
KEYGEN_ARGS=(keygen --data-dir "$DATA_DIR" --out-pub "${CFG_DIR}/node.pub.json")
[[ "$ARCHIVE" -eq 1 ]] && KEYGEN_ARGS+=(--archive)
[[ -n "$DIRECT_ADDR" ]] && KEYGEN_ARGS+=(--direct-addr "$DIRECT_ADDR")
"${BIN_DIR}/lemmarium-node" "${KEYGEN_ARGS[@]}" >/dev/null
echo "[install] Public identity descriptor ready at ${CFG_DIR}/node.pub.json"

if [[ "$MODE" == "system" ]]; then
  chown -R lemmarium:lemmarium "$BASE_DIR" "$CFG_DIR"
  systemctl daemon-reload || true
  echo "[install] Reloaded systemd. Enable with: sudo systemctl enable --now lemmarium-node"
else
  systemctl --user daemon-reload || true
  echo "[install] Reloaded user systemd. Enable with: systemctl --user enable --now lemmarium-node"
fi

# 8. Final readiness doctor certification
DOC_ARGS=(doctor --network "$NETWORK" --data-dir "$DATA_DIR")
[[ -d "$HARNESS_DST" ]] && DOC_ARGS+=(--harness-dir "$HARNESS_DST")
[[ -d "$FOUNDATION_DIR" ]] && DOC_ARGS+=(--foundation-dir "$FOUNDATION_DIR")
[[ -n "$LEAN_BIN" ]] && DOC_ARGS+=(--lean-bin "$LEAN_BIN")
[[ "$ARCHIVE" -eq 1 ]] && DOC_ARGS+=(--archive)
[[ "$RUN_BENCH" -eq 1 ]] && DOC_ARGS+=(--bench)
echo "[install] Running lemmarium-node doctor..."
"${BIN_DIR}/lemmarium-node" "${DOC_ARGS[@]}"
