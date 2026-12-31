#!/usr/bin/env bash
set -euo pipefail

# Lemmarium Full Node Installer for Linux x86_64 (Validators & Archive DA Nodes)
# Self-contained: installs dependencies, binaries, Lean 4.36.0, Stripped Mathlib v4.36.0,
# systemd unit, persistent 0600 node identity (`node.pub.json`), and runs full offline
# `lemmarium-node doctor --bench` self-check — NEVER starts or joins any network automatically.
#
# Usage:
#   # Production VPS / Ubuntu 26.04 LTS KVM (system-wide install, recommended):
#   curl -sSfL https://r2.lemmarium.org/install-node.sh | sudo sh
#
#   # Rootless / WSL2 user-mode install:
#   curl -sSfL https://r2.lemmarium.org/install-node.sh | sh
#
#   # Archive DA mode (16 GiB RAM recommended):
#   curl -sSfL https://r2.lemmarium.org/install-node.sh | sudo sh -s -- --archive
#
#   # Install from a local source checkout (after `cargo build --release --locked`):
#   sudo bash deploy/scripts/install-node.sh --from-source .

readonly R2_BASE="https://r2.lemmarium.org"
readonly GH_REPO="lemmarium/lemmarium"
readonly FOUNDATION_URL="https://r2.lemmarium.org/mathlib/v4.36.0/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst"
readonly FOUNDATION_SHA256="dce0392cfefadc7ce6628ebacd2fa1f76627392d8972ef89c87dd2565ac800c3"
readonly FOUNDATION_MANIFEST_SHA256="d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e"
readonly LEAN_R2_URL="https://r2.lemmarium.org/toolchains/lean-4.36.0-linux.tar.zst"
readonly LEAN_GH_URL="https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst"

VERSION=""
NETWORK="devnet"
MODE=""
ARCHIVE=0
SKIP_BENCH=0
DIRECT_ADDR=""
FROM_SOURCE=""

usage() {
  cat <<'EOF'
Usage: install-node.sh [OPTIONS]

Options:
  --version <TAG>              Install a specific release tag (default: latest)
  --network <NET>              Target network profile (devnet|testnet|mainnet; default: devnet)
  --mode system|user           Install mode (default: system when root, user otherwise)
  --archive                    Configure node in permanent Archive DA mode (16 GiB RAM recommended)
  --direct-addr <HOST|IP:PORT> Optional public UDP entrypoint recorded in exported node.pub.json
  --from-source <REPO_DIR>     Install locally built binaries/harness/deploy instead of downloading a release
  --skip-bench                 Skip single-core ms/CU benchmark during final doctor self-check
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --archive) ARCHIVE=1; shift ;;
    --direct-addr) DIRECT_ADDR="$2"; shift 2 ;;
    --from-source) FROM_SOURCE="$2"; shift 2 ;;
    --skip-bench) SKIP_BENCH=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$MODE" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    MODE="system"
  else
    MODE="user"
  fi
fi

# 1. Certified platform gate (SPEC-02 §2.2.1)
OS="$(uname -s)"
ARCH="$(uname -m)"
if [[ "$OS" != "Linux" || "$ARCH" != "x86_64" ]]; then
  echo "ERROR: Lemmarium validator nodes require x86_64 Linux (detected: ${OS} ${ARCH})." >&2
  echo "For standalone researcher CLI on macOS/Windows, use install-cli.sh or install-cli.ps1 instead." >&2
  exit 1
fi

if [[ -r /proc/meminfo ]]; then
  MEM_MIB="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
  if [[ "$MEM_MIB" -lt 7400 ]]; then
    echo "WARN: Detected ${MEM_MIB} MiB RAM (< 8 GiB recommended minimum for 6 GiB Lean sandbox)." >&2
  fi
fi

# 2. Check & install OS sandbox dependencies + AppArmor + UFW UDP 31415
echo "[install-node] 1/7 Checking OS runtime dependencies..."
MISSING_PKGS=()
command -v curl >/dev/null 2>&1 || MISSING_PKGS+=("curl")
command -v zstd >/dev/null 2>&1 || MISSING_PKGS+=("zstd")
command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=("python3")
command -v bwrap >/dev/null 2>&1 || MISSING_PKGS+=("bubblewrap")
command -v tar >/dev/null 2>&1 || MISSING_PKGS+=("tar")
command -v sha256sum >/dev/null 2>&1 || MISSING_PKGS+=("coreutils")
command -v systemd-run >/dev/null 2>&1 || MISSING_PKGS+=("systemd")

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
  if [[ "$(id -u)" -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y "${MISSING_PKGS[@]}"
  else
    echo "ERROR: Missing required packages: ${MISSING_PKGS[*]}" >&2
    echo "Install them first: sudo apt-get update && sudo apt-get install -y ${MISSING_PKGS[*]}" >&2
    exit 1
  fi
fi

if [[ "$(id -u)" -eq 0 ]]; then
  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    ufw allow 31415/udp >/dev/null || true
  fi
  if [[ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] && \
     [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" == "1" ]]; then
    echo "[install-node] Enabling unprivileged userns for bubblewrap sandbox..."
    sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
    echo "kernel.apparmor_restrict_unprivileged_userns = 0" > /etc/sysctl.d/99-lemmarium-bwrap.conf
  fi
fi

# 3. Resolve directory layout (system vs user)
if [[ "$MODE" == "system" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: --mode system requires root (run with sudo or pass --mode user)." >&2
    exit 1
  fi
  BIN_DIR="/usr/local/bin"
  BASE_DIR="/var/lib/lemmarium"
  DATA_DIR="/var/lib/lemmarium/data"
  FOUNDATION_DIR="/var/lib/lemmarium/foundation"
  HARNESS_DST="/opt/lemmarium/harness"
  LEAN_DIR="/opt/lemmarium/lean-v4.36.0"
  CFG_DIR="/etc/lemmarium"
  UNIT_DST="/etc/systemd/system/lemmarium-node.service"
  UNIT_FILE="lemmarium-node.service"
  if ! id -u lemmarium >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/lemmarium --shell /usr/sbin/nologin --create-home lemmarium
  fi
elif [[ "$MODE" == "user" ]]; then
  BIN_DIR="${HOME}/.local/bin"
  BASE_DIR="${HOME}/.local/share/lemmarium"
  DATA_DIR="${BASE_DIR}/data"
  FOUNDATION_DIR="${BASE_DIR}/foundation"
  HARNESS_DST="${BASE_DIR}/harness"
  LEAN_DIR="${BASE_DIR}/lean-v4.36.0"
  CFG_DIR="${HOME}/.config/lemmarium"
  UNIT_DST="${HOME}/.config/systemd/user/lemmarium-node.service"
  UNIT_FILE="lemmarium-node-user.service"
else
  echo "ERROR: --mode must be 'system' or 'user' (got '${MODE}')." >&2
  exit 2
fi

mkdir -p "$BIN_DIR" "$DATA_DIR" "$CFG_DIR" "$(dirname "$UNIT_DST")" "$(dirname "$HARNESS_DST")"
chmod 0700 "$DATA_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 4. Acquire binaries, harness/ and systemd templates (release bundle OR --from-source)
if [[ -n "$FROM_SOURCE" ]]; then
  SRC_ROOT="$(realpath "$FROM_SOURCE")"
  BIN_SRC_DIR="${SRC_ROOT}/target/release"
  HARNESS_SRC="${SRC_ROOT}/harness"
  DEPLOY_SRC="${SRC_ROOT}/deploy"
  INSTALL_LABEL="source (${SRC_ROOT})"
  if [[ ! -x "${BIN_SRC_DIR}/lemmarium-node" ]]; then
    echo "ERROR: ${BIN_SRC_DIR}/lemmarium-node not found. Build first with:" >&2
    echo "  cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli" >&2
    exit 1
  fi
  echo "[install-node] 2/7 Using local build from ${SRC_ROOT}..."
else
  resolve_latest_version() {
    local json tag
    if json="$(curl -fsSL -A "lemmarium-installer/1.0" "${R2_BASE}/releases/latest.json" 2>/dev/null)"; then
      tag="$(printf '%s' "$json" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
      if [[ -n "$tag" ]]; then
        printf '%s' "$tag"
        return 0
      fi
    fi
    if json="$(curl -fsSL -A "lemmarium-installer/1.0" "https://api.github.com/repos/${GH_REPO}/releases/latest" 2>/dev/null)"; then
      tag="$(printf '%s' "$json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
      if [[ -n "$tag" ]]; then
        printf '%s' "$tag"
        return 0
      fi
    fi
    echo "ERROR: unable to resolve latest release tag (pass --version <TAG>)." >&2
    exit 1
  }

  download_asset() {
    local name="$1"
    local out="$2"
    local r2_url="${R2_BASE}/releases/${VERSION}/${name}"
    local gh_url="https://github.com/${GH_REPO}/releases/download/${VERSION}/${name}"
    if curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$r2_url" 2>/dev/null; then
      return 0
    fi
    echo "[install-node] Falling back to GitHub Releases for ${name}..." >&2
    curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$gh_url"
  }

  [[ -z "$VERSION" ]] && VERSION="$(resolve_latest_version)"
  INSTALL_LABEL="${VERSION}"
  ASSET="lemmarium-node-${VERSION}-x86_64-linux.tar.zst"

  echo "[install-node] 2/7 Downloading & verifying release ${VERSION}..."
  download_asset "$ASSET" "${TMP_DIR}/${ASSET}"
  download_asset "SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

  EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print tolower($1); exit}' "${TMP_DIR}/SHA256SUMS.txt")"
  if [[ -z "$EXPECTED_SHA" ]]; then
    echo "ERROR: SHA256SUMS.txt does not contain an entry for ${ASSET}." >&2
    exit 1
  fi
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print tolower($1)}')"
  if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
    echo "SECURITY VIOLATION: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
    exit 1
  fi
  echo "[install-node] Verified SHA-256 (${ACTUAL_SHA:0:16}...)."

  mkdir -p "${TMP_DIR}/bundle"
  tar --use-compress-program=zstd -xf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/bundle"
  BUNDLE_ROOT="$(find "${TMP_DIR}/bundle" -maxdepth 2 -type f -name 'lemmarium-node' -printf '%h/..\n' | head -n1)"
  if [[ -z "$BUNDLE_ROOT" || ! -x "${BUNDLE_ROOT}/bin/lemmarium-node" ]]; then
    echo "ERROR: release archive ${ASSET} missing bin/lemmarium-node." >&2
    exit 1
  fi
  BIN_SRC_DIR="${BUNDLE_ROOT}/bin"
  HARNESS_SRC="${BUNDLE_ROOT}/harness"
  DEPLOY_SRC="${BUNDLE_ROOT}/deploy"
fi

echo "[install-node] 3/7 Installing binaries, harness & systemd unit..."
install -m 0755 "${BIN_SRC_DIR}/lemmarium-node" "${BIN_DIR}/lemmarium-node"
[[ -x "${BIN_SRC_DIR}/lemmarium-cli" ]] && install -m 0755 "${BIN_SRC_DIR}/lemmarium-cli" "${BIN_DIR}/lemmarium-cli"
[[ -x "${BIN_SRC_DIR}/lemmascan" ]] && install -m 0755 "${BIN_SRC_DIR}/lemmascan" "${BIN_DIR}/lemmascan"

HARNESS_SRC_REAL="$(realpath "$HARNESS_SRC")"
HARNESS_DST_REAL="$(realpath -m "$HARNESS_DST")"
if [[ "$HARNESS_SRC_REAL" != "$HARNESS_DST_REAL" ]]; then
  rm -rf "$HARNESS_DST"
  cp -a "$HARNESS_SRC_REAL" "$HARNESS_DST"
fi

cp -f "${DEPLOY_SRC}/systemd/${UNIT_FILE}" "$UNIT_DST"
if [[ ! -f "${CFG_DIR}/node.json" ]]; then
  CFG_INIT_ARGS=(config init --out "${CFG_DIR}/node.json" --network "$NETWORK")
  [[ "$ARCHIVE" -eq 1 ]] && CFG_INIT_ARGS+=(--archive)
  "${BIN_DIR}/lemmarium-node" "${CFG_INIT_ARGS[@]}" >/dev/null
  python3 - "${CFG_DIR}/node.json" "$DATA_DIR" "$CFG_DIR" "$HARNESS_DST" "$FOUNDATION_DIR" <<'PY'
import json, pathlib, sys
p, data_dir, cfg_dir, harness_dir, foundation_dir = sys.argv[1:]
path = pathlib.Path(p)
cfg = json.loads(path.read_text(encoding="utf-8"))
cfg["data_dir"] = data_dir
cfg["genesis"] = str(pathlib.Path(cfg_dir) / "genesis.cbor")
cfg["genesis_goals"] = str(pathlib.Path(cfg_dir) / "genesis-goals.cbor.zst")
cfg["bootstrap"] = str(pathlib.Path(cfg_dir) / "bootstrap.toml")
cfg["status_out"] = str(pathlib.Path(data_dir) / "status.json")
cfg.setdefault("verifier", {})["harness_dir"] = harness_dir
cfg["verifier"]["foundation_dir"] = foundation_dir
path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY
fi
if [[ ! -f "${CFG_DIR}/node.env" ]]; then
  cp -f "${DEPLOY_SRC}/systemd/node.env.example" "${CFG_DIR}/node.env"
  sed -i "s|^LEMMARIUM_CONFIG=.*|LEMMARIUM_CONFIG=${CFG_DIR}/node.json|" "${CFG_DIR}/node.env"
  sed -i "s|^LEMMARIUM_NETWORK=.*|LEMMARIUM_NETWORK=${NETWORK}|" "${CFG_DIR}/node.env"
  sed -i "s|^LEMMARIUM_DATA_DIR=.*|LEMMARIUM_DATA_DIR=${DATA_DIR}|" "${CFG_DIR}/node.env"
  sed -i "s|^LEMMARIUM_HARNESS_DIR=.*|LEMMARIUM_HARNESS_DIR=${HARNESS_DST}|" "${CFG_DIR}/node.env"
  sed -i "s|^LEMMARIUM_FOUNDATION_DIR=.*|LEMMARIUM_FOUNDATION_DIR=${FOUNDATION_DIR}|" "${CFG_DIR}/node.env"
fi

# 5. Install official Lean 4.36.0 toolchain
LEAN_BIN="${LEAN_DIR}/bin/lean"
echo "[install-node] 4/7 Ensuring official Lean 4.36.0 toolchain..."
if [[ -x "$LEAN_BIN" ]]; then
  echo "[install-node] Reusing existing Lean 4.36.0 at ${LEAN_BIN}"
else
  TMP_LEAN="${TMP_DIR}/lean-4.36.0-linux.tar.zst"
  if curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$LEAN_R2_URL" 2>/dev/null; then
    echo "[install-node] Downloaded Lean 4.36.0 from R2 mirror."
  else
    echo "[install-node] Downloading Lean 4.36.0 from official GitHub Release..."
    curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$LEAN_GH_URL"
  fi
  mkdir -p "$LEAN_DIR"
  tar --use-compress-program=zstd -xf "$TMP_LEAN" -C "$LEAN_DIR" --strip-components=1
  chmod -R a+rX "$LEAN_DIR"
fi

# 6. Zero-trust Stripped Mathlib v4.36.0 foundation from R2 (skip download if already verified)
echo "[install-node] 5/7 Verifying / installing Stripped Mathlib v4.36.0 foundation..."
if [[ -f "${FOUNDATION_DIR}/foundation-manifest.json" ]] && \
   python3 "${HARNESS_DST}/tools/install_foundation.py" \
     --verify-only \
     --dest "$FOUNDATION_DIR" \
     --expected-manifest-sha256 "$FOUNDATION_MANIFEST_SHA256" >/dev/null 2>&1; then
  echo "[install-node] Existing foundation at ${FOUNDATION_DIR} verified intact; skipping download."
else
  python3 "${HARNESS_DST}/tools/install_foundation.py" \
    --source "$FOUNDATION_URL" \
    --expected-sha256 "$FOUNDATION_SHA256" \
    --expected-manifest-sha256 "$FOUNDATION_MANIFEST_SHA256" \
    --lean-bin "$LEAN_BIN" \
    --dest "$FOUNDATION_DIR"
fi

# 7. Generate/inspect persistent 0600 node identity & export public ceremony JSON
echo "[install-node] 6/7 Ensuring persistent 0600 node identity..."
KEYGEN_ARGS=(keygen --data-dir "$DATA_DIR" --out-pub "${CFG_DIR}/node.pub.json")
[[ "$ARCHIVE" -eq 1 ]] && KEYGEN_ARGS+=(--archive)
[[ -n "$DIRECT_ADDR" ]] && KEYGEN_ARGS+=(--direct-addr "$DIRECT_ADDR")
"${BIN_DIR}/lemmarium-node" "${KEYGEN_ARGS[@]}" >/dev/null

if [[ "$MODE" == "system" ]]; then
  chown -R lemmarium:lemmarium "$BASE_DIR" "$CFG_DIR"
  systemctl daemon-reload || true
else
  systemctl --user daemon-reload || true
fi

# 8. Full offline readiness self-check (`doctor --bench`) — NEVER auto-starts!
echo "[install-node] 7/7 Running full offline self-check (lemmarium-node doctor)..."
DOC_ARGS=(
  doctor
  --network "$NETWORK"
  --data-dir "$DATA_DIR"
  --harness-dir "$HARNESS_DST"
  --foundation-dir "$FOUNDATION_DIR"
  --lean-bin "$LEAN_BIN"
)
[[ "$ARCHIVE" -eq 1 ]] && DOC_ARGS+=(--archive)
[[ "$SKIP_BENCH" -eq 0 ]] && DOC_ARGS+=(--bench)
"${BIN_DIR}/lemmarium-node" "${DOC_ARGS[@]}"

JOIN_PREFIX=""
[[ "$MODE" == "system" ]] && JOIN_PREFIX="sudo "
ARCHIVE_FLAG=""
[[ "$ARCHIVE" -eq 1 ]] && ARCHIVE_FLAG=" --archive"

echo ""
echo "================================================================================"
echo " Lemmarium Node (${INSTALL_LABEL}) ready — offline self-check PASSED (NOT started)"
echo "================================================================================"
echo " Public node identity (safe to share for genesis ceremony, ZERO private keys):"
echo "   ${CFG_DIR}/node.pub.json"
echo ""
echo " Manually join the network when ready:"
echo "   ${JOIN_PREFIX}lemmarium-node join --network ${NETWORK}${ARCHIVE_FLAG}"
echo "   ${JOIN_PREFIX}lemmarium-node join --network ${NETWORK}${ARCHIVE_FLAG} --daemon"
echo "   ${JOIN_PREFIX}lemmarium-node join --network ${NETWORK}${ARCHIVE_FLAG} --genesis-dir ./genesis"
echo "================================================================================"
