#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then
  echo "ERROR: please pipe this installer to 'bash' (not 'sh'), e.g.:" >&2
  echo "  curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash" >&2
  exit 1
fi
set -euo pipefail

# Lemmarium System-Wide Node & LemmaScan Runtime Installer for Linux x86_64
#
# Strict 3-layer separation:
#   1. THIS SCRIPT installs ONLY shared read-only software, verification stack & systemd units
#      into standard system paths:
#        - Binaries:       `/usr/local/bin/{lemmarium-node, lemmarium-cli, lemmascan}`
#        - Shared runtime: `/opt/lemmarium/{lean-v4.36.0/, harness/, foundation/}`
#        - Systemd units:  `/etc/systemd/system/{lemmarium-node.service, lemmascan.service}`
#        - System user:    `lemmarium` (with linger enabled for cgroup v2 user-bus scopes)
#      NEVER touches `/var/lib/lemmarium` (node home/keys), NEVER generates keys,
#      and NEVER starts any network service.
#   2. Next, initialize your node instance `/var/lib/lemmarium` (`config/`, `keys/`, `data/`):
#        sudo lemmarium-node init --network devnet --reward-wallet <YOUR_64_HEX_WALLET_ID> [--archive]
#   3. Verify readiness & start systemd services:
#        sudo lemmarium-node doctor --bench
#        sudo systemctl enable --now lemmarium-node
#        # Optional LemmaScan explorer sidecar (Archive DA nodes):
#        sudo lemmascan --init-config /etc/lemmarium/lemmascan.json
#        sudo systemctl enable --now lemmascan
#
# Usage (Ubuntu 26.04 LTS KVM or WSL2 with `[boot] systemd=true`):
#   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash
#
#   # Install from a local source checkout (after `cargo build --release --locked`):
#   sudo bash deploy/scripts/install-node.sh --from-source .

readonly R2_BASE="https://r2.lemmarium.org"
readonly GH_REPO="lemmarium/lemmarium"
readonly RAW_MAIN="https://raw.githubusercontent.com/${GH_REPO}/main"
readonly FOUNDATION_URL="https://r2.lemmarium.org/mathlib/v4.36.0/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst"
readonly FOUNDATION_SHA256="dce0392cfefadc7ce6628ebacd2fa1f76627392d8972ef89c87dd2565ac800c3"
readonly FOUNDATION_MANIFEST_SHA256="d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e"
readonly LEAN_R2_URL="https://r2.lemmarium.org/toolchains/lean-4.36.0-linux.tar.zst"
readonly LEAN_GH_URL="https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst"
readonly LEAN_SHA256="2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb"

VERSION=""
FROM_SOURCE=""

usage() {
  cat <<'EOF'
Usage: sudo bash install-node.sh [OPTIONS]

Installs system-wide Lemmarium binaries (/usr/local/bin), shared Lean 4.36.0 +
harness + Stripped Mathlib v4.36.0 (/opt/lemmarium), and systemd units
(lemmarium-node.service + lemmascan.service).
Does NOT touch `/var/lib/lemmarium`, generate keys, or start any service.

Options:
  --version <TAG>              Install a specific release tag (default: latest)
  --from-source <REPO_DIR>     Install locally built binaries/harness/deploy instead of downloading a release
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --from-source) FROM_SOURCE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

# 1. Certified platform & root gate (SPEC-02 §2.2.1)
OS="$(uname -s)"
ARCH="$(uname -m)"
if [[ "$OS" != "Linux" || "$ARCH" != "x86_64" ]]; then
  echo "ERROR: Lemmarium validator nodes require x86_64 Linux (detected: ${OS} ${ARCH})." >&2
  echo "For standalone researcher CLI on Windows/Linux, use install-cli.ps1 or install-cli.sh instead." >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: install-node.sh installs system-wide into /usr/local/bin, /opt/lemmarium, and /etc/systemd/system." >&2
  echo "Please re-run with sudo, e.g.:" >&2
  echo "  curl -sSfL ${RAW_MAIN}/deploy/scripts/install-node.sh | sudo bash" >&2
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
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y "${MISSING_PKGS[@]}"
  else
    echo "ERROR: Missing required packages: ${MISSING_PKGS[*]}" >&2
    exit 1
  fi
fi

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 31415/udp >/dev/null || true
fi
if [[ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] && \
   [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" == "1" ]]; then
  _bwrap_unpriv_ok() {
    if command -v runuser >/dev/null 2>&1 && id -u nobody >/dev/null 2>&1; then
      runuser -u nobody -- bwrap --unshare-all --proc /proc --dev /dev --ro-bind / / /usr/bin/true >/dev/null 2>&1
    else
      bwrap --unshare-all --proc /proc --dev /dev --ro-bind / / /usr/bin/true >/dev/null 2>&1
    fi
  }
  if _bwrap_unpriv_ok; then
    echo "[install-node] Existing AppArmor policy already permits unprivileged bwrap userns (kernel.apparmor_restrict_unprivileged_userns=1 preserved)."
  else
    _profile_ok=0
    if command -v apparmor_parser >/dev/null 2>&1 && [[ -d /etc/apparmor.d ]]; then
      echo "[install-node] Installing scoped AppArmor userns profile /etc/apparmor.d/lemmarium-bwrap..."
      cat > /etc/apparmor.d/lemmarium-bwrap <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile lemmarium-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
EOF
      chmod 0644 /etc/apparmor.d/lemmarium-bwrap
      if apparmor_parser -r /etc/apparmor.d/lemmarium-bwrap >/dev/null 2>&1 && _bwrap_unpriv_ok; then
        _profile_ok=1
        echo "[install-node] Loaded /etc/apparmor.d/lemmarium-bwrap (kernel.apparmor_restrict_unprivileged_userns=1 preserved)."
      else
        echo "WARN: /etc/apparmor.d/lemmarium-bwrap did not enable bwrap --unshare-all; unloading profile." >&2
        apparmor_parser -R /etc/apparmor.d/lemmarium-bwrap >/dev/null 2>&1 || true
        rm -f /etc/apparmor.d/lemmarium-bwrap
      fi
    fi
    if [[ "$_profile_ok" -ne 1 ]] && ! _bwrap_unpriv_ok; then
      echo "WARN: falling back to kernel.apparmor_restrict_unprivileged_userns=0 for bwrap userns." >&2
      sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
      echo "kernel.apparmor_restrict_unprivileged_userns = 0" > /etc/sysctl.d/99-lemmarium-bwrap.conf
    fi
  fi
fi

# 3. Prepare system-wide directories & dedicated `lemmarium` service account
readonly BIN_DIR="/usr/local/bin"
readonly RUNTIME_DIR="/opt/lemmarium"
readonly LEAN_DIR="${RUNTIME_DIR}/lean-v4.36.0"
readonly HARNESS_DST="${RUNTIME_DIR}/harness"
readonly FOUNDATION_DIR="${RUNTIME_DIR}/foundation"
readonly NODE_UNIT_DST="/etc/systemd/system/lemmarium-node.service"
readonly SCAN_UNIT_DST="/etc/systemd/system/lemmascan.service"

if ! id -u lemmarium >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/lemmarium --shell /usr/sbin/nologin --no-create-home lemmarium
fi
if command -v loginctl >/dev/null 2>&1; then
  loginctl enable-linger lemmarium >/dev/null 2>&1 || true
fi

mkdir -p "$BIN_DIR" "$RUNTIME_DIR" /etc/systemd/system /etc/lemmarium /var/lib/lemmascan
chown -R lemmarium:lemmarium /var/lib/lemmascan

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 4. Acquire binaries, harness/ and systemd units (release bundle OR --from-source)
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
      if json="$(curl --proto '=https' --proto-redir '=https' -fsSL -A "lemmarium-installer/1.0" "$url" 2>/dev/null)"; then
        tag="$(printf '%s' "$json" | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | awk -F'"' 'NR==1 { print $4 }' || true)"
        if [[ -n "$tag" ]]; then
          printf '%s' "$tag"
          return 0
        fi
      fi
    done
    if json="$(curl --proto '=https' --proto-redir '=https' -fsSL -A "lemmarium-installer/1.0" "${R2_BASE}/releases/latest.json" 2>/dev/null)"; then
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
    if curl --proto '=https' --proto-redir '=https' -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$gh_url" 2>/dev/null; then
      return 0
    fi
    echo "[install-node] Falling back to R2 mirror for ${name}..." >&2
    curl --proto '=https' --proto-redir '=https' -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -sS -o "$out" "$r2_url"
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

echo "[install-node] 3/5 Installing binaries, shared harness & systemd units (node + lemmascan)..."
install -m 0755 "${BIN_SRC_DIR}/lemmarium-node" "${BIN_DIR}/lemmarium-node"
[[ -x "${BIN_SRC_DIR}/lemmarium-cli" ]] && install -m 0755 "${BIN_SRC_DIR}/lemmarium-cli" "${BIN_DIR}/lemmarium-cli"
[[ -x "${BIN_SRC_DIR}/lemmascan" ]] && install -m 0755 "${BIN_SRC_DIR}/lemmascan" "${BIN_DIR}/lemmascan"

HARNESS_SRC_REAL="$(realpath "$HARNESS_SRC")"
HARNESS_DST_REAL="$(realpath -m "$HARNESS_DST")"
if [[ "$HARNESS_SRC_REAL" != "$HARNESS_DST_REAL" ]]; then
  HARNESS_STAGING="${RUNTIME_DIR}/.harness.staging.$$"
  HARNESS_OLD="${RUNTIME_DIR}/.harness.old.$$"
  rm -rf "$HARNESS_STAGING" "$HARNESS_OLD"
  cp -a "$HARNESS_SRC_REAL" "$HARNESS_STAGING"
  chmod -R a+rX "$HARNESS_STAGING"
  if [[ -e "$HARNESS_DST" ]]; then
    mv "$HARNESS_DST" "$HARNESS_OLD"
  fi
  mv "$HARNESS_STAGING" "$HARNESS_DST"
  rm -rf "$HARNESS_OLD"
fi

# Install `lemmarium-node.service` (patch unbraced $LEMMARIUM_EXTRA_ARGS + user D-Bus for cgroup v2)
cp -f "${DEPLOY_SRC}/systemd/lemmarium-node.service" "$NODE_UNIT_DST"
sed -i 's/\${LEMMARIUM_EXTRA_ARGS}/\$LEMMARIUM_EXTRA_ARGS/g' "$NODE_UNIT_DST"
LEMMARIUM_UID="$(id -u lemmarium)"
if ! grep -q '^Environment=XDG_RUNTIME_DIR=' "$NODE_UNIT_DST"; then
  sed -i "/^Environment=RUST_LOG=/a Environment=XDG_RUNTIME_DIR=/run/user/${LEMMARIUM_UID}\nEnvironment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${LEMMARIUM_UID}/bus" "$NODE_UNIT_DST"
fi

# Install `lemmascan.service` (bundled in release archive, with GitHub raw fallback for older tarballs)
if [[ -f "${DEPLOY_SRC}/systemd/lemmascan.service" ]]; then
  cp -f "${DEPLOY_SRC}/systemd/lemmascan.service" "$SCAN_UNIT_DST"
else
  curl --proto '=https' --proto-redir '=https' -fsSL -A "lemmarium-installer/1.0" "${RAW_MAIN}/deploy/systemd/lemmascan.service" -o "$SCAN_UNIT_DST"
fi
sed -i 's/\${LEMMASCAN_EXTRA_ARGS}/\$LEMMASCAN_EXTRA_ARGS/g' "$SCAN_UNIT_DST"

# 5. Install official Lean 4.36.0 toolchain
LEAN_BIN="${LEAN_DIR}/bin/lean"
echo "[install-node] 4/5 Ensuring official Lean 4.36.0 toolchain..."
if [[ -x "$LEAN_BIN" ]]; then
  echo "[install-node] Reusing existing Lean 4.36.0 at ${LEAN_BIN}"
else
  TMP_LEAN="${TMP_DIR}/lean-4.36.0-linux.tar.zst"
  if curl --proto '=https' --proto-redir '=https' -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$LEAN_GH_URL" 2>/dev/null; then
    echo "[install-node] Downloaded Lean 4.36.0 from official GitHub Release."
  else
    echo "[install-node] Falling back to R2 mirror for Lean 4.36.0..."
    curl --proto '=https' --proto-redir '=https' -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$LEAN_R2_URL"
  fi
  ACTUAL_LEAN_SHA="$(sha256sum "$TMP_LEAN" | awk '{print tolower($1)}')"
  if [[ "$ACTUAL_LEAN_SHA" != "$LEAN_SHA256" ]]; then
    echo "SECURITY VIOLATION: SHA-256 mismatch for lean-4.36.0-linux.tar.zst (expected ${LEAN_SHA256}, got ${ACTUAL_LEAN_SHA})." >&2
    exit 1
  fi
  echo "[install-node] Verified Lean 4.36.0 SHA-256 (${ACTUAL_LEAN_SHA:0:16}...)."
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
systemctl daemon-reload || true

echo ""
echo "================================================================================"
echo " Lemmarium System Runtime (${INSTALL_LABEL}) installed cleanly!"
echo "================================================================================"
echo " Binaries:       ${BIN_DIR}/{lemmarium-node, lemmarium-cli, lemmascan}"
echo " Shared Runtime: ${RUNTIME_DIR}/{lean-v4.36.0, harness, foundation}"
echo " Systemd Units:  ${NODE_UNIT_DST}"
echo "                 ${SCAN_UNIT_DST}"
echo " Node Home:      /var/lib/lemmarium (untouched — initialize when ready)"
echo ""
echo " Next 3 steps (Validator / Archive DA Node):"
echo "   1. Initialize node home (create your payout wallet offline via 'lemmarium-cli wallet new' first):"
echo "        sudo lemmarium-node init --network devnet --reward-wallet <YOUR_64_HEX_WALLET_ID>"
echo "        # Add --archive for Archive DA, or --genesis-dir <DIR> for offline genesis"
echo ""
echo "   2. Run full offline readiness & single-core benchmark self-check:"
echo "        sudo lemmarium-node doctor --bench"
echo ""
echo "   3. Start the node daemon:"
echo "        sudo systemctl enable --now lemmarium-node"
echo "        sudo journalctl -u lemmarium-node -f"
echo ""
echo " Optional (LemmaScan Explorer API Sidecar on Archive DA nodes):"
echo "        sudo lemmascan --init-config /etc/lemmarium/lemmascan.json"
echo "        sudo systemctl enable --now lemmascan"
echo "================================================================================"
