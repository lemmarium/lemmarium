#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then
  echo "ERROR: please pipe this installer to 'bash' (not 'sh'), e.g.:" >&2
  echo "  curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash" >&2
  exit 1
fi
set -euo pipefail

# Lemmarium Shared Read-Only Runtime & Binary Installer for Linux x86_64
#
# Strict 3-layer separation:
#   1. THIS SCRIPT installs ONLY shared read-only software & verification stack:
#        - Binaries: `lemmarium-node`, `lemmarium-cli`, `lemmascan`
#        - Shared runtime: `/opt/lemmarium/{lean-v4.36.0/, harness/, foundation/}` (system mode)
#          or `~/.local/share/lemmarium-runtime/{lean-v4.36.0/, harness/, foundation/}` (user mode)
#        - Systemd unit template (`lemmarium-node.service`)
#      NEVER touches `<home>`, NEVER generates keys, NEVER writes `node.json`, and NEVER starts a node.
#   2. Next, initialize your node instance `<home>` (`config/`, `keys/`, `data/`):
#        sudo lemmarium-node init --network devnet [--archive]
#   3. Verify readiness & start the daemon:
#        sudo lemmarium-node doctor --bench
#        sudo systemctl enable --now lemmarium-node
#
# Usage:
#   # Production VPS / Ubuntu 26.04 LTS KVM (system-wide install, recommended):
#   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash
#
#   # Rootless / WSL2 user-mode install:
#   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | bash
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
MODE=""
FROM_SOURCE=""

usage() {
  cat <<'EOF'
Usage: install-node.sh [OPTIONS]

Installs shared read-only Lemmarium node binaries, Lean 4.36.0, harness,
Stripped Mathlib v4.36.0 foundation, and systemd unit.
Does NOT touch `<home>`, generate keys, or start any network service.

Options:
  --version <TAG>              Install a specific release tag (default: latest)
  --mode system|user           Install mode (default: system when root, user otherwise)
  --from-source <REPO_DIR>     Install locally built binaries/harness/deploy instead of downloading a release
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --from-source) FROM_SOURCE="$2"; shift 2 ;;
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
echo "[install-node] 1/5 Checking OS runtime dependencies..."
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

# 3. Resolve shared read-only runtime layout (system vs user) — NEVER touches `<home>`!
if [[ "$MODE" == "system" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: --mode system requires root (run with sudo or pass --mode user)." >&2
    exit 1
  fi
  BIN_DIR="/usr/local/bin"
  RUNTIME_DIR="/opt/lemmarium"
  LEAN_DIR="${RUNTIME_DIR}/lean-v4.36.0"
  HARNESS_DST="${RUNTIME_DIR}/harness"
  FOUNDATION_DIR="${RUNTIME_DIR}/foundation"
  UNIT_DST="/etc/systemd/system/lemmarium-node.service"
  UNIT_FILE="lemmarium-node.service"
  if ! id -u lemmarium >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/lemmarium --shell /usr/sbin/nologin --no-create-home lemmarium
  fi
  if command -v loginctl >/dev/null 2>&1; then
    loginctl enable-linger lemmarium >/dev/null 2>&1 || true
  fi
elif [[ "$MODE" == "user" ]]; then
  BIN_DIR="${HOME}/.local/bin"
  RUNTIME_DIR="${HOME}/.local/share/lemmarium-runtime"
  LEAN_DIR="${RUNTIME_DIR}/lean-v4.36.0"
  HARNESS_DST="${RUNTIME_DIR}/harness"
  FOUNDATION_DIR="${RUNTIME_DIR}/foundation"
  UNIT_DST="${HOME}/.config/systemd/user/lemmarium-node.service"
  UNIT_FILE="lemmarium-node-user.service"
else
  echo "ERROR: --mode must be 'system' or 'user' (got '${MODE}')." >&2
  exit 2
fi

mkdir -p "$BIN_DIR" "$RUNTIME_DIR" "$(dirname "$UNIT_DST")"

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
    echo "  cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli --bin lemmascan" >&2
    exit 1
  fi
  echo "[install-node] 2/5 Using local build from ${SRC_ROOT}..."
else
  resolve_latest_version() {
    local json tag
    for url in \
      "https://api.github.com/repos/${GH_REPO}/releases/latest" \
      "https://api.github.com/repos/${GH_REPO}/releases?per_page=1"; do
      if json="$(curl -fsSL -A "lemmarium-installer/1.0" "$url" 2>/dev/null)"; then
        tag="$(printf '%s' "$json" | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | awk -F'"' 'NR==1 { print $4 }' || true)"
        if [[ -n "$tag" ]]; then
          printf '%s' "$tag"
          return 0
        fi
      fi
    done
    if json="$(curl -fsSL -A "lemmarium-installer/1.0" "${R2_BASE}/releases/latest.json" 2>/dev/null)"; then
      tag="$(printf '%s' "$json" | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]*"' | awk -F'"' 'NR==1 { print $4 }' || true)"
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
    local gh_url="https://github.com/${GH_REPO}/releases/download/${VERSION}/${name}"
    local r2_url="${R2_BASE}/releases/${VERSION}/${name}"
    if curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$gh_url" 2>/dev/null; then
      return 0
    fi
    echo "[install-node] Falling back to R2 mirror for ${name}..." >&2
    curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$r2_url"
  }

  [[ -z "$VERSION" ]] && VERSION="$(resolve_latest_version)"
  INSTALL_LABEL="${VERSION}"
  ASSET="lemmarium-node-${VERSION}-x86_64-linux.tar.zst"

  echo "[install-node] 2/5 Downloading & verifying release ${VERSION}..."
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
  BUNDLE_ROOT="$(find "${TMP_DIR}/bundle" -maxdepth 4 -type f -name 'lemmarium-node' -printf '%h/..\n' | awk 'NR==1')"
  if [[ -z "$BUNDLE_ROOT" || ! -x "${BUNDLE_ROOT}/bin/lemmarium-node" ]]; then
    echo "ERROR: release archive ${ASSET} missing bin/lemmarium-node." >&2
    exit 1
  fi
  BIN_SRC_DIR="${BUNDLE_ROOT}/bin"
  HARNESS_SRC="${BUNDLE_ROOT}/harness"
  DEPLOY_SRC="${BUNDLE_ROOT}/deploy"
fi

echo "[install-node] 3/5 Installing binaries, shared harness & systemd unit..."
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
# Ensure unbraced $LEMMARIUM_EXTRA_ARGS (systemd passes empty ${VAR} as literal "" argv!)
sed -i 's/\${LEMMARIUM_EXTRA_ARGS}/\$LEMMARIUM_EXTRA_ARGS/g' "$UNIT_DST"
if [[ "$MODE" == "system" ]]; then
  LEMMARIUM_UID="$(id -u lemmarium)"
  if ! grep -q '^Environment=XDG_RUNTIME_DIR=' "$UNIT_DST"; then
    sed -i "/^Environment=RUST_LOG=/a Environment=XDG_RUNTIME_DIR=/run/user/${LEMMARIUM_UID}\nEnvironment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${LEMMARIUM_UID}/bus" "$UNIT_DST"
  fi
fi

# 5. Install official Lean 4.36.0 toolchain
LEAN_BIN="${LEAN_DIR}/bin/lean"
echo "[install-node] 4/5 Ensuring official Lean 4.36.0 toolchain..."
if [[ -x "$LEAN_BIN" ]]; then
  echo "[install-node] Reusing existing Lean 4.36.0 at ${LEAN_BIN}"
else
  TMP_LEAN="${TMP_DIR}/lean-4.36.0-linux.tar.zst"
  if curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$LEAN_GH_URL" 2>/dev/null; then
    echo "[install-node] Downloaded Lean 4.36.0 from official GitHub Release."
  else
    echo "[install-node] Falling back to R2 mirror for Lean 4.36.0..."
    curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$LEAN_R2_URL"
  fi
  mkdir -p "$LEAN_DIR"
  tar --use-compress-program=zstd -xf "$TMP_LEAN" -C "$LEAN_DIR" --strip-components=1
fi

# 6. Zero-trust Stripped Mathlib v4.36.0 foundation from R2 (skip download if already verified)
echo "[install-node] 5/5 Verifying / installing Stripped Mathlib v4.36.0 foundation..."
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

chmod -R a+rX "$RUNTIME_DIR"
if [[ "$MODE" == "system" ]]; then
  systemctl daemon-reload || true
else
  systemctl --user daemon-reload || true
fi

SUDO_PREFIX=""
SVC_CMD="systemctl --user enable --now lemmarium-node"
LOGS_CMD="journalctl --user -u lemmarium-node -f"
DEFAULT_HOME="${HOME}/.lemmarium/node"
if [[ "$MODE" == "system" ]]; then
  SUDO_PREFIX="sudo "
  SVC_CMD="sudo systemctl enable --now lemmarium-node"
  LOGS_CMD="sudo journalctl -u lemmarium-node -f"
  DEFAULT_HOME="/var/lib/lemmarium"
fi

echo ""
echo "================================================================================"
echo " Lemmarium Shared Runtime (${INSTALL_LABEL}) installed cleanly!"
echo "================================================================================"
echo " Binaries:       ${BIN_DIR}/{lemmarium-node, lemmarium-cli, lemmascan}"
echo " Shared Runtime: ${RUNTIME_DIR}/{lean-v4.36.0, harness, foundation}"
echo " Default Home:   ${DEFAULT_HOME} (untouched — initialize when ready)"
echo ""
echo " Next 3 steps:"
echo "   1. Initialize node home (fetches verified genesis, writes node.json & 0600 keys):"
echo "        ${SUDO_PREFIX}lemmarium-node init --network devnet"
echo "        # Add --archive for Archive DA, or --genesis-dir <DIR> for offline genesis"
echo "        # (For pre-genesis Testnet/Mainnet ceremonies, run \`${SUDO_PREFIX}lemmarium-node keygen --out-pub ./my-node.pub.json\` first)"
echo ""
echo "   2. Run full offline readiness & single-core benchmark self-check:"
echo "        ${SUDO_PREFIX}lemmarium-node doctor --bench"
echo ""
echo "   3. Start the node daemon:"
echo "        ${SVC_CMD}"
echo "        ${LOGS_CMD}"
echo "================================================================================"
