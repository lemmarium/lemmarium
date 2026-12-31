#!/usr/bin/env bash
set -euo pipefail

# Lemmarium One-Click Offline Kit Installer (`setup.sh`)
#
# Place this script at the root of an unpacked Lemmarium Devnet/Testnet offline kit.
# Core Devs run ONE command:
#   sudo ./setup.sh --key ./seed-1.key.json            # Hot validator node
#   sudo ./setup.sh --key ./seed-1.key.json --archive  # Archive DA node
#   sudo ./setup.sh                                    # Full node (auto-generates local key)

# Official Cloudflare R2 Stripped Mathlib v4.36.0 mirror & pinned SHA-256 hashes (`SPEC-04 §3.2`)
DEFAULT_FOUNDATION_URL="https://r2.lemmarium.org/mathlib/v4.36.0/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst"
DEFAULT_FOUNDATION_SHA256="dce0392cfefadc7ce6628ebacd2fa1f76627392d8972ef89c87dd2565ac800c3"
DEFAULT_FOUNDATION_MANIFEST_SHA256="d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e"
DEFAULT_LEAN_URL="https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst"

KEY_FILE=""
ARCHIVE=0
SKIP_BENCH=0
NO_START=0
NETWORK="devnet"
P2P_PORT=31415
FOUNDATION_URL=""

usage() {
  cat <<'EOF'
Usage: sudo ./setup.sh [OPTIONS]

Options:
  -k, --key <PATH>            Private 0600 node key file (e.g. ./seed-1.key.json)
      --archive               Configure as permanent Archive DA node (16 GiB RAM recommended)
      --network <NET>         Target network (default: devnet)
      --foundation-url <URL>  Override R2 foundation URL when ./foundation/ is not bundled locally
      --skip-bench            Skip single-core ms/CU benchmark during doctor check
      --no-start              Install & configure everything without starting systemd service
  -h, --help                  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -k|--key) KEY_FILE="$2"; shift 2 ;;
    --archive) ARCHIVE=1; shift ;;
    --network) NETWORK="$2"; shift 2 ;;
    --foundation-url) FOUNDATION_URL="$2"; shift 2 ;;
    --skip-bench) SKIP_BENCH=1; shift ;;
    --no-start) NO_START=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: please run with sudo (e.g. sudo ./setup.sh --key ./seed-1.key.json)" >&2
  exit 1
fi

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$KIT_DIR"

echo "[setup] 1/6 Verifying offline kit integrity..."
if [[ -f SHA256SUMS.txt ]]; then
  sha256sum -c SHA256SUMS.txt
fi

echo "[setup] 2/6 Installing required OS packages & opening UDP ${P2P_PORT}..."
MISSING_PKGS=()
command -v bwrap >/dev/null 2>&1 || MISSING_PKGS+=("bubblewrap")
command -v zstd >/dev/null 2>&1 || MISSING_PKGS+=("zstd")
command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=("python3")
command -v curl >/dev/null 2>&1 || MISSING_PKGS+=("curl")
if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
  apt-get update -qq
  apt-get install -y "${MISSING_PKGS[@]}"
fi
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${P2P_PORT}/udp" >/dev/null || true
fi

# Ubuntu 24.04 / 26.04 AppArmor unprivileged userns check for bwrap
if [[ -f /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] && \
   [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" == "1" ]]; then
  echo "[setup] Enabling unprivileged userns for bubblewrap sandbox..."
  sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
  echo "kernel.apparmor_restrict_unprivileged_userns = 0" > /etc/sysctl.d/99-lemmarium-bwrap.conf
fi

if [[ -n "$KEY_FILE" ]]; then
  if [[ ! -f "$KEY_FILE" ]]; then
    echo "ERROR: --key file not found: $KEY_FILE" >&2
    exit 1
  fi
  echo "[setup] 3/6 Installing provided 0600 node identity key..."
  mkdir -p /var/lib/lemmarium/data/keys
  install -m 0600 "$KEY_FILE" /var/lib/lemmarium/data/keys/node.key.json
else
  echo "[setup] 3/6 No --key provided; existing /var/lib/lemmarium/data/keys/node.key.json will be kept or freshly generated."
fi

echo "[setup] 4/6 Installing Lean 4.36.0 toolchain..."
LEAN_TAR="$(ls -1 toolchains/lean-*.tar.zst 2>/dev/null | head -n1 || true)"
LEAN_BIN="/opt/lemmarium/lean-v4.36.0/bin/lean"
if [[ -n "$LEAN_TAR" ]]; then
  mkdir -p /opt/lemmarium/lean-v4.36.0
  tar --use-compress-program=zstd -xf "$LEAN_TAR" -C /opt/lemmarium/lean-v4.36.0 --strip-components=1
  chmod -R a+rX /opt/lemmarium/lean-v4.36.0
elif [[ -x "$LEAN_BIN" ]]; then
  echo "[setup] Reusing existing Lean 4.36.0 at ${LEAN_BIN}"
else
  echo "[setup] Downloading official Lean 4.36.0 Linux toolchain..."
  TMP_LEAN="$(mktemp --suffix=.tar.zst)"
  curl -fL --retry 3 --retry-delay 2 -A "lemmarium-installer/1.0" -o "$TMP_LEAN" "$DEFAULT_LEAN_URL"
  mkdir -p /opt/lemmarium/lean-v4.36.0
  tar --use-compress-program=zstd -xf "$TMP_LEAN" -C /opt/lemmarium/lean-v4.36.0 --strip-components=1
  rm -f "$TMP_LEAN"
  chmod -R a+rX /opt/lemmarium/lean-v4.36.0
fi

echo "[setup] 5/6 Resolving Mathlib v4.36.0 foundation & running install_node.sh..."
FOUND_TAR="$(ls -1 foundation/lemmarium-foundation-*.tar.zst 2>/dev/null | head -n1 || true)"
FOUND_MANIFEST="$(ls -1 foundation/foundation-manifest-*.json 2>/dev/null | head -n1 || true)"
if [[ -n "$FOUND_TAR" && -n "$FOUND_MANIFEST" ]]; then
  echo "[setup] Using bundled offline foundation archive: ${FOUND_TAR}"
  FOUND_SRC="$FOUND_TAR"
  FOUND_SHA256="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("tarball_sha256",""))' "$FOUND_MANIFEST")"
  FOUND_MANIFEST_SHA256="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["mathlib_manifest_sha256"])' "$FOUND_MANIFEST")"
elif [[ -n "$FOUND_TAR" ]]; then
  echo "[setup] Using bundled offline foundation archive with pinned hashes: ${FOUND_TAR}"
  FOUND_SRC="$FOUND_TAR"
  FOUND_SHA256="$DEFAULT_FOUNDATION_SHA256"
  FOUND_MANIFEST_SHA256="$DEFAULT_FOUNDATION_MANIFEST_SHA256"
else
  FOUND_SRC="${FOUNDATION_URL:-$DEFAULT_FOUNDATION_URL}"
  FOUND_SHA256="$DEFAULT_FOUNDATION_SHA256"
  FOUND_MANIFEST_SHA256="$DEFAULT_FOUNDATION_MANIFEST_SHA256"
  echo "[setup] No local foundation bundled; will zero-trust download & verify from ${FOUND_SRC}"
fi

INST_ARGS=(
  --mode system
  --network "$NETWORK"
  --node-bin ./bin/lemmarium-node
  --harness-dir ./harness
  --foundation-tarball "$FOUND_SRC"
  --foundation-manifest-sha256 "$FOUND_MANIFEST_SHA256"
  --lean-bin "$LEAN_BIN"
)
[[ -f ./bin/lemmarium-cli ]] && INST_ARGS+=(--cli-bin ./bin/lemmarium-cli)
[[ -n "$FOUND_SHA256" ]] && INST_ARGS+=(--foundation-sha256 "$FOUND_SHA256")
[[ "$ARCHIVE" -eq 1 ]] && INST_ARGS+=(--archive)
[[ "$SKIP_BENCH" -eq 0 ]] && INST_ARGS+=(--bench)

bash ./deploy/scripts/install_node.sh "${INST_ARGS[@]}"

if [[ -f ./bin/lemmascan ]]; then
  install -m 0755 ./bin/lemmascan /usr/local/bin/lemmascan
fi

echo "[setup] 6/6 Installing genesis & bootstrap configuration..."
if [[ ! -f ./genesis/genesis.json || ! -f ./genesis/bootstrap.toml ]]; then
  echo "ERROR: ./genesis/genesis.json or ./genesis/bootstrap.toml missing from kit" >&2
  exit 1
fi
install -d -o lemmarium -g lemmarium /etc/lemmarium
cp -f ./genesis/genesis.cbor ./genesis/genesis.json ./genesis/genesis-goals.cbor.zst ./genesis/bootstrap.toml /etc/lemmarium/
[[ -f ./genesis/network-manifest.json ]] && cp -f ./genesis/network-manifest.json /etc/lemmarium/
chown -R lemmarium:lemmarium /etc/lemmarium

if [[ "$NO_START" -eq 0 ]]; then
  systemctl enable --now lemmarium-node
  echo ""
  echo "[setup] DONE! lemmarium-node is running (P2P UDP ${P2P_PORT}, RPC 127.0.0.1:31416)."
  echo "  Watch logs:   sudo journalctl -u lemmarium-node -f"
  echo "  Local status: lemmarium-cli status --rpc http://127.0.0.1:31416"
  echo "  Admin peers:  sudo lemmarium-cli admin peers"
  echo "  Health probe: bash ./deploy/scripts/healthcheck.sh --data-dir /var/lib/lemmarium/data --min-peers 1 --min-height 1"
else
  echo "[setup] DONE (--no-start). Start anytime with: sudo systemctl enable --now lemmarium-node"
fi
